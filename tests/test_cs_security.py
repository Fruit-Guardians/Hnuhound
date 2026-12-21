"""Unit tests for single-file mode and CS/Security analysis primitives."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from hnuhound.cli import main, run_preprocess
from hnuhound.cs_security import (
    analyze_cpg_structural_patterns,
    compute_halstead_metrics,
    compute_mccabe_complexity,
    enrich_interprocedural_callgraph,
)
from hnuhound.models import SurfaceNode


class TestCsSecurityAndSingleFile(unittest.TestCase):
    def test_mccabe_and_halstead_metrics(self) -> None:
        code = """
        int process(int a, int b) {
            if (a > 0 && b > 0) {
                for (int i = 0; i < a; i++) {
                    if (i % 2 == 0) {
                        b += i;
                    }
                }
            }
            return b;
        }
        """
        v_g, nest = compute_mccabe_complexity(code)
        # 1 base + if + && + for + if = 5
        self.assertEqual(v_g, 5)
        self.assertEqual(nest, 3)

        hal = compute_halstead_metrics(code)
        self.assertGreater(hal.volume, 50.0)
        self.assertGreater(hal.difficulty, 1.0)
        self.assertGreater(hal.estimated_bugs, 0.01)

    def test_cpg_loop_growth_and_int_arith_alloc(self) -> None:
        loop_code = """
        bool UnzipStream(FILE *fp, std::ostream &dest) {
            while (remain > 0) {
                inflate(&zstream, Z_NO_FLUSH);
                dest.write(buf, outLen);
            }
            return true;
        }
        """
        pat = analyze_cpg_structural_patterns(loop_code)
        self.assertTrue(pat["unbounded_loop_growth"])

        bounded_loop_code = """
        bool ExtractBounded(unzFile zf, uint64_t remainingCapacity) {
            while (remainingCapacity > 0) {
                int n = unzReadCurrentFile(zf, buf, sizeof(buf));
                remainingCapacity -= n;
            }
            return true;
        }
        """
        pat_bounded = analyze_cpg_structural_patterns(bounded_loop_code)
        self.assertFalse(pat_bounded["unbounded_loop_growth"])

        arith_code = """
        void *allocImage(uint32_t w, uint32_t h) {
            return malloc(w * h * 4);
        }
        """
        pat2 = analyze_cpg_structural_patterns(arith_code)
        self.assertTrue(pat2["int_arith_before_alloc_or_copy"])

    def test_interprocedural_callgraph_propagation(self) -> None:
        callee = SurfaceNode(
            node_id="n1", language="cpp", file_path="zip.cpp", module_name="",
            class_name="Zip", method_name="UnzipPayload", start_line=10, end_line=25,
            line_count=16, signals=["stream_archive_decode"], priority_score=80.0,
            snippet="void UnzipPayload() { inflate(&z, 0); }",
        )
        caller = SurfaceNode(
            node_id="n2", language="cpp", file_path="host.cpp", module_name="",
            class_name="Host", method_name="HandleRequest", start_line=5, end_line=12,
            line_count=8, signals=["ipc_deserialization"], priority_score=50.0,
            snippet="void HandleRequest() { UnzipPayload(); }",
        )
        stats = enrich_interprocedural_callgraph([callee, caller])
        self.assertEqual(stats["edges"], 1)
        self.assertEqual(stats["propagated_callers"], 1)
        self.assertGreater(caller.priority_score, 50.0)
        self.assertEqual(callee.context["call_graph"]["fan_in"], 1)
        self.assertEqual(caller.context["call_graph"]["fan_out"], 1)

    def test_single_file_mode_for_cpp_and_js(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cpp_file = root / "parser.cpp"
            cpp_file.write_text(
                """
                #include <cstring>
                void copyData(char *dst, const char *src, size_t n) {
                    char *tmp = (char *)malloc(n * 2);
                    memcpy(tmp, src, n);
                }
                """,
                encoding="utf-8",
            )
            out = root / "out_cpp"
            rc = main(["--sources", str(cpp_file), "--out-dir", str(out), "--no-git-churn"])
            self.assertEqual(rc, 0)
            summary = json.loads((out / "summary.json").read_text(encoding="utf-8"))
            self.assertEqual(summary["stats"]["input_mode"], "single_file")
            self.assertEqual(summary["stats"]["cpp_files_scanned"], 1)
            self.assertEqual(summary["stats"]["total_nodes"], 1)

            nodes = json.loads((out / "nodes.json").read_text(encoding="utf-8"))
            self.assertEqual(nodes[0]["method_name"], "copyData")
            self.assertIn("integer_arith_alloc", nodes[0]["signals"])
            self.assertIn("cyclomatic_complexity", nodes[0]["cs_metrics"])

            js_file = root / "route.js"
            js_file.write_text(
                "function render(el, html) {\n    el.innerHTML = html;\n}\n",
                encoding="utf-8",
            )
            res_js = run_preprocess(js_file, use_git_churn=False)
            self.assertEqual(res_js["stats"]["input_mode"], "single_file")
            self.assertEqual(res_js["stats"]["js_ts_files_scanned"], 1)
            self.assertEqual(len(res_js["nodes"]), 1)


if __name__ == "__main__":
    unittest.main()
