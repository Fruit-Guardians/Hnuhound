"""Unit tests for counterfactual Git feature mining, attribution, 4-hop glue BFS, and base-rate calibration."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from hnuhound.cs_security import build_glue_symbol_reachability
from hnuhound.feature_miner import (
    _parse_diff_hunks,
    attribute_positive_nodes,
    compute_feature_stats,
)
from hnuhound.math_theory import bayesian_log_odds_update, evaluate_hoare_k3_logic, analyze_intra_procedural_causality
from hnuhound.models import SurfaceNode


SAMPLE_DIFF = """diff --git a/src/service.cpp b/src/service.cpp
--- a/src/service.cpp
+++ b/src/service.cpp
@@ -10,5 +10,8 @@ bool HandleData(char *ptr, size_t len) {
-    memcpy(dst, ptr, len);
+    if (ptr == nullptr || len > MAX_BUF_SIZE) {
+        return false;
+    }
+    memcpy_s(dst, sizeof(dst), ptr, len);
     return true;
 }
diff --git a/tests/unit_test.cpp b/tests/unit_test.cpp
--- a/tests/unit_test.cpp
+++ b/tests/unit_test.cpp
@@ -1,2 +1,3 @@
+    if (p == nullptr) return;
"""


class TestFeatureMinerAndCalibration(unittest.TestCase):
    def test_diff_hunk_parser_skips_tests_and_captures_counterfactuals(self) -> None:
        hunks = _parse_diff_hunks(SAMPLE_DIFF)
        self.assertEqual(len(hunks), 1)
        self.assertEqual(hunks[0]["file"], "src/service.cpp")
        self.assertTrue(any("nullptr" in line for line in hunks[0]["added"]))
        self.assertTrue(any("memcpy(" in line for line in hunks[0]["removed"]))

    def test_feature_stats_and_supervised_attribution(self) -> None:
        st_strong = compute_feature_stats(tp=9, fp=1, n_pos=10, n_neg=100)
        st_noise = compute_feature_stats(tp=1, fp=50, n_pos=10, n_neg=100)
        self.assertGreater(st_strong["llr"], 2.0)
        self.assertGreater(st_strong["info_gain"], st_noise["info_gain"])

        pos = SurfaceNode(
            node_id="p1", language="cpp", file_path="a.cpp", module_name="",
            class_name="Zip", method_name="Unzip", start_line=1, end_line=20,
            line_count=20, signals=["stream_archive_decode", "unbounded_loop_growth"],
            surprisal_bits=12.0,
            logic_verdict={"status": "VIOLATED", "explicit_violations": ["unbounded_archive_inflate_loop"]},
            cs_metrics={"cyclomatic_complexity": 12, "cpg_patterns": {"unbounded_loop_growth": True}},
        )
        negs = [
            SurfaceNode(
                node_id=f"n{i}", language="cpp", file_path="b.cpp", module_name="",
                class_name="Svc", method_name=f"op{i}", start_line=i * 5, end_line=i * 5 + 3,
                line_count=4, signals=["alloc_lifecycle"], has_guard_check=True,
                surprisal_bits=1.5, logic_verdict={"status": "SATISFIED"},
            )
            for i in range(10)
        ]
        attr = attribute_positive_nodes([pos, *negs], {"Zip::Unzip"})
        self.assertEqual(attr["positives_matched"], 1)
        top_feats = [r["feature"] for r in attr["ranked_features"][:6]]
        self.assertTrue(any("unbounded" in f or "VIOLATED" in f for f in top_feats))

    def test_4hop_glue_reachability_bridges_intermediate_wrappers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "chain.cpp").write_text(
                """
                void HandleIpcEntry() {
                    GlueParserLayer();
                }
                void GlueParserLayer() {
                    GlueExtractorLayer();
                }
                void GlueExtractorLayer() {
                    DeepUnzipSink();
                }
                void DeepUnzipSink() {
                    inflate(&z, 0);
                }
                """,
                encoding="utf-8",
            )
            entry = SurfaceNode(
                node_id="e1", language="cpp", file_path="chain.cpp", module_name="",
                class_name="chain", method_name="HandleIpcEntry", start_line=2, end_line=4,
                line_count=3, signals=["ipc_deserialization"],
            )
            sink = SurfaceNode(
                node_id="s1", language="cpp", file_path="chain.cpp", module_name="",
                class_name="chain", method_name="DeepUnzipSink", start_line=11, end_line=13,
                line_count=3, signals=["stream_archive_decode"],
            )
            reached = build_glue_symbol_reachability(
                root, ["chain.cpp"], [entry, sink], {"e1"}, max_hops=4
            )
            self.assertIn("s1", reached)
            self.assertEqual(reached["s1"], 3)

    def test_base_rate_intercept_spreads_background_vs_violated(self) -> None:
        _, bg_score = bayesian_log_odds_update(0.68, {"complexity": 0.2}, base_rate_intercept=-1.65)
        _, viol_score = bayesian_log_odds_update(
            0.90, {"hoare_k3": 1.65, "surprisal": 0.55}, base_rate_intercept=-1.65
        )
        self.assertLess(bg_score, 65.0)
        self.assertGreater(viol_score, 85.0)

    def test_data_mined_unchecked_find_iterator_deref(self) -> None:
        bad_code = """
        int lookup(std::map<int, int> &m, int k) {
            auto it = m.find(k);
            return it->second;
        }
        """
        c_bad = analyze_intra_procedural_causality(bad_code)
        v_bad = evaluate_hoare_k3_logic(bad_code, ["unchecked_container_access"], c_bad)
        self.assertEqual(v_bad.status, "VIOLATED")
        self.assertIn("unchecked_find_iterator_deref", v_bad.explicit_violations)

        safe_code = """
        int lookupSafe(std::map<int, int> &m, int k) {
            auto it = m.find(k);
            if (it == m.end()) { return -1; }
            return it->second;
        }
        """
        c_safe = analyze_intra_procedural_causality(safe_code)
        v_safe = evaluate_hoare_k3_logic(safe_code, ["unchecked_container_access"], c_safe)
        self.assertEqual(v_safe.status, "SATISFIED")


if __name__ == "__main__":
    unittest.main()
