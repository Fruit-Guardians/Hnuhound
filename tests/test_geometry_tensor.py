"""Unit tests for Forman-Ricci curvature, H1 call cycles, 3rd-order CP-ALS tensor, IRIS miner, and call chains."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from hnuhound.cli import main
from hnuhound.geometry_tensor import (
    build_call_chain_bundles,
    compute_cp_tensor_anomalies,
    compute_forman_ricci_curvature,
    cp_als_3d_decompose,
    find_h1_call_cycles,
    mine_repo_private_guards,
)
from hnuhound.models import SurfaceNode


class TestGeometryTensorAndIris(unittest.TestCase):
    def test_forman_ricci_bridge_vs_clique(self) -> None:
        # Two dense 4-cliques joined by a single bridge hub `hub` -> negative curvature at `hub`
        edges: list[tuple[str, str]] = []
        # Left clique K4: a0..a3
        for i in range(4):
            for j in range(i + 1, 4):
                edges.append((f"a{i}", f"a{j}"))
        # Right clique K4: b0..b3
        for i in range(4):
            for j in range(i + 1, 4):
                edges.append((f"b{i}", f"b{j}"))
        # Star bridge connecting unrelated leaves to `hub` (no triangles!)
        for k in range(8):
            edges.append(("hub", f"leaf{k}"))
        edges.append(("hub", "a0"))
        edges.append(("hub", "b0"))

        rep = compute_forman_ricci_curvature(edges)
        # Interior clique node (a1) has positive augmented Forman curvature: F#(e) = 4 - 3 - 3 + 3*2 = +4
        self.assertGreater(rep.node_curvature["a1"], 0.0)
        # Bridge hub has strongly negative curvature and is detected as a choke point
        self.assertLess(rep.node_curvature["hub"], -5.0)
        self.assertIn("hub", rep.choke_point_ids)

    def test_tarjan_h1_call_cycles(self) -> None:
        edges = [
            ("n1", "n2"),
            ("n2", "n3"),
            ("n3", "n1"),  # 3-cycle
            ("n3", "dag_leaf"),
            ("dag_root", "dag_leaf"),
        ]
        cycles = find_h1_call_cycles(edges)
        self.assertEqual(set(cycles.keys()), {"n1", "n2", "n3"})
        self.assertEqual(cycles["n1"], ["n1", "n2", "n3"])
        self.assertNotIn("dag_root", cycles)
        self.assertNotIn("dag_leaf", cycles)

    def test_cp_als_3d_exact_rank1_and_anomaly_detection(self) -> None:
        # 1. Exact rank-1 tensor X[i,j,k] = u[i] * v[j] * w[k] -> near-zero reconstruction error
        u = [1.0, 2.0, 3.0]
        v = [1.5, 0.5, 2.5]
        w = [1.0, 2.0]
        entries = {
            (i, j, k): u[i] * v[j] * w[k]
            for i in range(3)
            for j in range(3)
            for k in range(2)
        }
        _, _, _, rel_err = cp_als_3d_decompose(entries, (3, 3, 2), rank=1, n_iter=25)
        self.assertLess(rel_err, 0.05)

        # 2. Planted 3-way anomaly cell in a uniform background of (Shard x Signal x State)
        nodes: list[SurfaceNode] = []
        idx = 0
        for s in ("sh0", "sh1", "sh2", "sh3"):
            for sig in ("alloc_lifecycle", "concurrency_sync", "raw_pointer_cast"):
                for _ in range(3):
                    nodes.append(
                        SurfaceNode(
                            node_id=f"bg_{idx}", language="cpp", file_path=f"{s}/f.cpp",
                            module_name=s, class_name="C", method_name=f"m{idx}",
                            start_line=idx * 5, end_line=idx * 5 + 3, line_count=4,
                            signals=[sig], has_guard_check=True, priority_score=40.0,
                            shard_id=s, logic_verdict={"status": "SATISFIED"},
                        )
                    )
                    idx += 1
        # Plant a strong anomalous burst of UNPROVEN_UNBLOCKED `command_process` only in shard `sh2`
        for k in range(6):
            nodes.append(
                SurfaceNode(
                    node_id=f"anom_{k}", language="cpp", file_path="sh2/bad.cpp",
                    module_name="sh2", class_name="Bad", method_name=f"exec{k}",
                    start_line=100 + k * 5, end_line=103 + k * 5, line_count=4,
                    signals=["command_process"], has_guard_check=False, priority_score=80.0,
                    shard_id="sh2", logic_verdict={"status": "UNPROVEN"},
                    causal_analysis={"mediator_blocked": False},
                )
            )
        llrs, meta = compute_cp_tensor_anomalies(nodes, rank=2, z_threshold=1.2)
        self.assertTrue(meta["enabled"])
        self.assertGreater(len(llrs), 0)
        self.assertIn("anom_0", llrs)

    def test_iris_private_guard_miner_and_chains_export(self) -> None:
        nodes = [
            SurfaceNode(
                node_id=f"g{i}", language="cpp", file_path="svc/a.cpp", module_name="svc",
                class_name="Svc", method_name=f"api{i}", start_line=i * 10, end_line=i * 10 + 6,
                line_count=7, signals=["file_path_toctou"], priority_score=60.0,
                snippet="bool api() {\n    if (!CheckProprietaryPath(p)) {\n        return false;\n    }\n    return true;\n}",
            )
            for i in range(4)
        ]
        mined = mine_repo_private_guards(nodes, min_occurrences=3)
        self.assertIn("CheckProprietaryPath", mined)
        self.assertEqual(mined["CheckProprietaryPath"], 4)

        # Call-chain bundle packaging + CLI chains.json generation
        bundles = build_call_chain_bundles(nodes[:1], nodes, [("g1", "g0"), ("g0", "g2")])
        self.assertEqual(len(bundles), 1)
        self.assertEqual(bundles[0]["upstream_callers"][0]["node_id"], "g1")
        self.assertEqual(bundles[0]["downstream_callees"][0]["node_id"], "g2")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "src"
            out = root / "out"
            src.mkdir()
            (src / "demo.cpp").write_text(
                "void innerSink(char *a, char *b) {\n    memcpy(a, b, 32);\n}\n"
                "void outerEntry(char *a, char *b) {\n    innerSink(a, b);\n    system(a);\n}\n",
                encoding="utf-8",
            )
            rc = main(["--sources", str(src), "--out-dir", str(out), "--no-git-churn"])
            self.assertEqual(rc, 0)
            self.assertTrue((out / "chains.json").is_file())
            chains = json.loads((out / "chains.json").read_text(encoding="utf-8"))
            self.assertGreaterEqual(len(chains), 1)


if __name__ == "__main__":
    unittest.main()
