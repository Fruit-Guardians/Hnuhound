"""Parity & fallback tests for v2.17.0 Rust acceleration kernels (Jacobi SVD, CP-ALS 3D, Causal SCM)."""

from __future__ import annotations

import math
import os
import unittest

from hnuhound.geometry_tensor import compute_matrix_effective_rank, cp_als_3d_decompose
from hnuhound.math_theory import analyze_intra_procedural_causality
import tempfile
from pathlib import Path

from hnuhound.math_theory import evaluate_hoare_k3_logic
from hnuhound.python_parser import parse_python_file
from hnuhound.rust_bridge import (
    get_rust_backend_info,
    rust_batch_causality,
    rust_batch_k3_prescreen,
    rust_cp_als_3d,
    rust_effective_ranks_batch,
    rust_prefilter_python_files,
)


class TestRustAccelV217Parity(unittest.TestCase):
    def test_jacobi_effective_rank_parity(self) -> None:
        shards = []
        for s in range(4):
            mat = [
                [(math.sin((i + 1) * (j + 2) * 0.41 + s) + 1.0) * (1.0 if (i + j + s) % 2 == 0 else 0.1) for j in range(12)]
                for i in range(12)
            ]
            shards.append({"shard_id": f"sh_{s}", "matrix": mat})

        py_res = {sh["shard_id"]: compute_matrix_effective_rank(sh["matrix"]) for sh in shards}
        rs_res = rust_effective_ranks_batch(shards)
        if get_rust_backend_info() is None:
            self.assertIsNone(rs_res)
            return

        self.assertIsNotNone(rs_res)
        assert rs_res is not None
        for sid, (py_r, py_sig, _) in py_res.items():
            rs_r, rs_sig, _ = rs_res[sid]
            self.assertAlmostEqual(py_r, rs_r, places=6)
            self.assertEqual(len(py_sig), len(rs_sig))
            for a, b in zip(py_sig, rs_sig):
                self.assertAlmostEqual(a, b, places=6)

    def test_cp_als_3d_parity(self) -> None:
        entries = {}
        for i in range(16):
            for j in range(0, 10, 2):
                entries[(i, j, (i + j) % 4)] = 1.0 + 0.3 * math.cos(i * 0.2 + j * 0.3)
        shape = (16, 10, 4)

        old_disable = os.environ.get("HNUHOUND_DISABLE_RUST")
        os.environ["HNUHOUND_DISABLE_RUST"] = "1"
        try:
            py_a, py_b, py_c, py_err = cp_als_3d_decompose(entries, shape, rank=2, n_iter=15)
        finally:
            if old_disable is None:
                os.environ.pop("HNUHOUND_DISABLE_RUST", None)
            else:
                os.environ["HNUHOUND_DISABLE_RUST"] = old_disable

        rs_res = rust_cp_als_3d(entries, shape, rank=2, n_iter=15)
        if get_rust_backend_info() is None:
            self.assertIsNone(rs_res)
            return

        self.assertIsNotNone(rs_res)
        assert rs_res is not None
        rs_a, rs_b, rs_c, rs_err = rs_res
        self.assertAlmostEqual(py_err, rs_err, places=6)
        self.assertEqual(len(py_a), len(rs_a))
        self.assertEqual(len(py_b), len(rs_b))
        self.assertEqual(len(py_c), len(rs_c))

    def test_batch_causality_parity(self) -> None:
        samples = [
            (
                "n1",
                "def handle(req):\n  cmd = req.args.get('c')\n  os.system(cmd)\n",
                True,
            ),
            (
                "n2",
                "void f(char *input) {\n  if (strlen(input) > 64) return;\n  memcpy(buf, input, strlen(input));\n}\n",
                False,
            ),
            (
                "n3",
                "def safe():\n  subprocess.run(['ls', '-la'])\n",
                False,
            ),
            (
                "n4",
                "public void onBind(Intent intent) {\n  String u = intent.getStringExtra(\"url\");\n  String p = u.trim();\n  webView.loadUrl(p);\n}\n",
                True,
            ),
        ]
        py_map = {
            nid: analyze_intra_procedural_causality(code, has_external_entry=ext).to_dict()
            for nid, code, ext in samples
        }
        rs_map = rust_batch_causality(
            [{"node_id": nid, "code": code, "has_external_entry": ext} for nid, code, ext in samples]
        )
        if get_rust_backend_info() is None:
            self.assertIsNone(rs_map)
            return

        self.assertIsNotNone(rs_map)
        assert rs_map is not None
        for nid, expected in py_map.items():
            self.assertEqual(rs_map[nid], expected)


    def test_prefilter_python_files_parity(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "clean.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
            (root / "risky.py").write_text(
                "import os, pickle\ndef run(x):\n    os.system(x)\n    return pickle.loads(x)\n",
                encoding="utf-8",
            )
            rels = ["clean.py", "risky.py"]
            kept = rust_prefilter_python_files(root, rels)
            if get_rust_backend_info() is None:
                self.assertIsNone(kept)
                return
            self.assertIsNotNone(kept)
            assert kept is not None
            self.assertNotIn("clean.py", kept)
            self.assertIn("risky.py", kept)
            py_nodes = parse_python_file(root / "risky.py", root, rel_path="risky.py")
            rs_nodes = parse_python_file(
                root / "risky.py", root, rel_path="risky.py", active_signal_mask=kept["risky.py"]
            )
            self.assertEqual([(n.node_id, n.signals) for n in py_nodes], [(n.node_id, n.signals) for n in rs_nodes])

    def test_batch_k3_prescreen_parity(self) -> None:
        samples = [
            ("k1", "void f() { webView.getSettings().setAllowUniversalAccessFromFileURLs(true); }", ["webview_config"], "f"),
            ("k2", "void g(char *p) { char *b = malloc(64); memcpy(b, p, 64); }", ["unsafe_mem_copy"], "g"),
            ("k3", "def safe(a, b):\n    return a + b\n", [], "safe"),
            ("k4", 'void h() { DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(in); }', ["ssrf_xxe_network"], "h"),
        ]
        masks = rust_batch_k3_prescreen([{"node_id": nid, "code": code} for nid, code, _, _ in samples])
        if get_rust_backend_info() is None:
            self.assertIsNone(masks)
            return
        self.assertIsNotNone(masks)
        assert masks is not None
        for nid, code, sigs, mname in samples:
            c = analyze_intra_procedural_causality(code)
            v_py = evaluate_hoare_k3_logic(code, sigs, c, method_name=mname).to_dict()
            v_rs = evaluate_hoare_k3_logic(code, sigs, c, method_name=mname, prescreen_mask=masks[nid]).to_dict()
            self.assertEqual(v_rs, v_py)

if __name__ == "__main__":
    unittest.main()
