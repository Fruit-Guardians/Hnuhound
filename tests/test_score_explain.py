"""Unit tests for per-scorer +/- score attribution, source-line code_evidence, and CLI --explain-*."""

from __future__ import annotations

import io
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from hnuhound.cli import main as cli_main
from hnuhound.models import SurfaceNode
from hnuhound.score_trace import (
    ScoreLedger,
    explain_score_trace,
    extract_code_evidence,
    format_node_score_breakdown_markdown,
    format_node_score_breakdown_terminal,
    load_score_trace_records,
)


class TestScoreExplainAttribution(unittest.TestCase):
    def _make_sample_node(self) -> SurfaceNode:
        snippet = "\n".join(
            [
                "def run_user_cmd(cmd):",
                "    if not cmd:",
                "        return ''",
                "    out = subprocess.Popen(cmd, shell=True)",
                "    return out",
            ]
        )
        return SurfaceNode(
            node_id="py:app.py:run_user_cmd:10",
            language="python",
            file_path="app.py",
            module_name="app",
            class_name="Runner",
            method_name="run_user_cmd",
            start_line=10,
            end_line=14,
            line_count=5,
            signals=["command_exec"],
            has_guard_check=False,
            priority_score=43.0,
            prior_probability=0.35,
            posterior_probability=0.43,
            context={
                "evidence_tier": "TIER_A_PROVEN",
                "caller_guarded": "validate_cmd",
                "disproofs": [
                    {
                        "kind": "caller_guarded",
                        "reason": "All callers sanitize cmd via validate_cmd()",
                    }
                ],
            },
            causal_analysis={
                "ace": 0.82,
                "causal_path_linked": True,
                "source_vars": ["cmd"],
                "sink_vars": ["Popen"],
            },
            logic_verdict={
                "status": "VIOLATED",
                "k4_status": "MANIFEST_VIOLATED",
                "explicit_violations": ["shell_command_injection"],
                "missing_preconditions": ["shell_arg_escape"],
            },
            snippet=snippet,
        )

    def test_positive_and_negative_scorers_record_waterfall_and_code_evidence(self) -> None:
        node = self._make_sample_node()
        ledger = ScoreLedger()
        ledger.record_bayesian_llr(
            node,
            prior_probability=0.35,
            eff_llrs={
                "hoare_k3": 1.60,
                "caller_guarded": -0.95,
                "causal_ace": 0.40,
            },
            base_rate_intercept=-0.4,
            final_score=43.0,
            dropped_keys=["eb_guard_anomaly"],
            raw_llrs={"hoare_k3": 1.60, "caller_guarded": -0.95, "causal_ace": 0.40, "eb_guard_anomaly": 0.55},
        )
        ledger.attach_to_nodes([node])

        st = node.context["score_trace"]
        events = st["events"]
        llr_events = [e for e in events if e["stage"] == "bayesian_llr"]
        self.assertEqual(len(llr_events), 3)

        # Every bayesian_llr event must carry running before_score -> after_score
        by_ch = {e["channel"]: e for e in llr_events}
        self.assertGreater(by_ch["hoare_k3"]["delta_score"], 0.0)
        self.assertLess(by_ch["caller_guarded"]["delta_score"], 0.0)
        for ev in llr_events:
            self.assertIsNotNone(ev.get("before_score"))
            self.assertIsNotNone(ev.get("after_score"))

        # hoare_k3 & causal_ace must pinpoint exact source line 13 (subprocess.Popen)
        hoare_lines = [c["line"] for c in by_ch["hoare_k3"].get("code_evidence", [])]
        self.assertIn(13, hoare_lines)
        ace_lines = [c["line"] for c in by_ch["causal_ace"].get("code_evidence", [])]
        self.assertIn(13, ace_lines)

        # caller_guarded must expose the disproof reason
        self.assertIn("validate_cmd", by_ch["caller_guarded"]["reason"])

        # Terminal and Markdown formatters render both + and - drivers and suppressed channel
        term = format_node_score_breakdown_terminal(node)
        self.assertIn("hoare_k3", term)
        self.assertIn("caller_guarded", term)
        self.assertIn("subprocess.Popen", term)
        self.assertIn("eb_guard_anomaly", term)

        md = "\n".join(format_node_score_breakdown_markdown(node))
        self.assertIn("<details>", md)
        self.assertIn("hoare_k3", md)
        self.assertIn("caller_guarded", md)
        self.assertIn("L13", md)

    def test_extract_code_evidence_with_prefixed_lines(self) -> None:
        node = SurfaceNode(
            node_id="c:buf.c:copy_pkt:40",
            language="c",
            file_path="buf.c",
            module_name=".",
            class_name="",
            method_name="copy_pkt",
            start_line=40,
            end_line=46,
            line_count=7,
            signals=["buffer_overflow"],
            snippet="40 | void copy_pkt(char *dst, const char *src, size_t n) {\n44 |     memcpy(dst, src, n);\n46 | }",
        )
        ev = {"checks": [{"check": "buffer_overflow", "result": "SAT", "expr": "n > 64"}]}
        code_ev = extract_code_evidence(node, "smt_z3", ev)
        self.assertTrue(code_ev)
        self.assertEqual(code_ev[0]["line"], 44)
        self.assertIn("memcpy", code_ev[0]["code"])

    def test_cli_scan_explain_top_and_offline_explain_from(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            src_dir = Path(tmp) / "src"
            out_dir = Path(tmp) / "out"
            src_dir.mkdir()
            (src_dir / "runner.py").write_text(
                "import subprocess\n\n"
                "def exec_payload(user_cmd):\n"
                "    return subprocess.Popen(user_cmd, shell=True)\n",
                encoding="utf-8",
            )

            buf_scan = io.StringIO()
            with redirect_stdout(buf_scan):
                rc = cli_main(
                    [
                        "--sources",
                        str(src_dir),
                        "--languages",
                        "python",
                        "--out-dir",
                        str(out_dir),
                        "--explain-top",
                        "1",
                        "--no-print-chains",
                    ]
                )
            self.assertEqual(rc, 0)
            scan_out = buf_scan.getvalue()
            self.assertIn("score_trace.jsonl", scan_out)
            self.assertIn("[Score Breakdown]", scan_out)
            self.assertIn("exec_payload", scan_out)

            # Report markdown should include collapsible per-scorer attribution details
            report_md = (out_dir / "report.md").read_text(encoding="utf-8")
            self.assertIn("Detailed Per-Scorer Attribution", report_md)
            self.assertIn("<details><summary>", report_md)

            # Offline query directly from output dir without --sources
            records = load_score_trace_records(out_dir)
            self.assertTrue(records)
            self.assertEqual(records[0]["start_line"], 3)

            buf_off = io.StringIO()
            with redirect_stdout(buf_off):
                rc2 = cli_main(
                    [
                        "--explain-from",
                        str(out_dir),
                        "--explain-node",
                        "exec_payload",
                    ]
                )
            self.assertEqual(rc2, 0)
            off_out = buf_off.getvalue()
            self.assertIn("[Score Breakdown]", off_out)
            self.assertIn("exec_payload", off_out)
            self.assertIn("Waterfall:", off_out)

            # Offline query from nodes.json directly also works
            text_nodes = explain_score_trace(out_dir / "nodes.json", query="exec_payload")
            self.assertIn("exec_payload", text_nodes)



    def test_exact_cancellation_preserves_signs_without_blowup(self) -> None:
        node = self._make_sample_node()
        ledger = ScoreLedger()
        # +1.50 and -1.50 cancel out cleanly (total_llr == 0.0)
        ledger.record_bayesian_llr(
            node,
            prior_probability=0.5,
            eff_llrs={"hoare_k3": 1.50, "caller_guarded": -1.50},
            base_rate_intercept=0.0,
            final_score=50.0,
        )
        ledger.attach_to_nodes([node])
        by_ch = {
            e["channel"]: e
            for e in node.context["score_trace"]["events"]
            if e["stage"] == "bayesian_llr"
        }
        self.assertGreater(by_ch["hoare_k3"]["delta_score"], 0.0)
        self.assertLess(by_ch["caller_guarded"]["delta_score"], 0.0)
        self.assertAlmostEqual(
            by_ch["hoare_k3"]["delta_score"] + by_ch["caller_guarded"]["delta_score"],
            0.0,
            places=2,
        )



class TestSixSystemicFixes(unittest.TestCase):
    def test_fixed_point_and_unreachable_attribution(self) -> None:
        from hnuhound.score_trace import (
            CHANNEL_TO_SCORER,
            extract_channel_evidence,
            extract_stage_evidence,
        )

        node = SurfaceNode(
            node_id="c:foo.c:bar:1",
            language="c",
            file_path="foo.c",
            module_name=".",
            class_name="",
            method_name="bar",
            start_line=1,
            end_line=10,
            line_count=10,
            context={
                "internal_refinement": {
                    "pass0_score": 40.0,
                    "refined_score": 46.2,
                    "delta": 6.2,
                    "reasons": ["risky_callee_pull(danger_sink)", "cluster_peer_pull(c3: 2V/0S)"],
                },
                "reachability_tier": "INTERNAL_NO_SOURCE",
            },
        )
        fp_ev, fp_reason = extract_stage_evidence(node, "internal_fixed_point")
        self.assertIn("risky_callee_pull(danger_sink)", fp_reason)
        self.assertIn("cluster_peer_pull(c3: 2V/0S)", fp_reason)
        self.assertIn("reasons", fp_ev)

        self.assertIn("internal_unreachable_no_source", CHANNEL_TO_SCORER)
        _, unreach_reason = extract_channel_evidence(node, "internal_unreachable_no_source")
        self.assertTrue(unreach_reason)
        self.assertNotEqual(unreach_reason, "internal_unreachable_no_source")

    def test_shallow_clone_git_churn_returns_empty(self) -> None:
        from unittest.mock import MagicMock, patch
        from hnuhound.cs_security import compute_git_churn_prior

        fake_proc = MagicMock(returncode=0, stdout="@@@initial commit\nsrc/app.py\n")
        with tempfile.TemporaryDirectory() as tmp:
            with patch("hnuhound.cs_security.subprocess.run", return_value=fake_proc):
                res = compute_git_churn_prior(Path(tmp))
        self.assertEqual(res, {})

    def test_causality_filters_macros_types_builtins_and_type_annotations(self) -> None:
        from hnuhound.math_core.causality import analyze_intra_procedural_causality

        py_code = (
            "def fetch_item(url: str, opts: RequestInit, extra: Any) -> None:\n"
            "    fd = open(url, O_RDONLY)\n"
            "    n = strlen(url)\n"
            "    fmt.Println(O_CREAT, JV_KIND_STRING)\n"
        )
        rep = analyze_intra_procedural_causality(py_code, has_external_entry=True)
        for junk in ("RequestInit", "Any", "O_RDONLY", "O_CREAT", "JV_KIND_STRING", "strlen", "fmt"):
            self.assertNotIn(junk, rep.source_vars)
            self.assertNotIn(junk, rep.sink_vars)
        self.assertIn("url", rep.source_vars)
        self.assertIn("url", rep.sink_vars)

    def test_matched_alloc_len_memcpy_safe_vs_unsafe(self) -> None:
        from hnuhound.math_core.logic_k3 import _is_matched_alloc_len_memcpy

        safe_strdup = (
            "char* uv__strdup(const char* s) {\n"
            "  size_t len = strlen(s) + 1;\n"
            "  char* m = uv__malloc(len);\n"
            "  if (m == NULL) return NULL;\n"
            "  return memcpy(m, s, len);\n"
            "}\n"
        )
        self.assertTrue(_is_matched_alloc_len_memcpy(safe_strdup))

        unsafe_no_null_check = (
            "char* bad_dup(const char* s) {\n"
            "  size_t len = strlen(s) + 1;\n"
            "  char* m = malloc(len);\n"
            "  return memcpy(m, s, len);\n"
            "}\n"
        )
        self.assertFalse(_is_matched_alloc_len_memcpy(unsafe_no_null_check))

        unsafe_mul_overflow = (
            "void bad_mul(const char* s, size_t len) {\n"
            "  char* m = malloc(len * 4);\n"
            "  if (!m) return;\n"
            "  memcpy(m, s, len);\n"
            "}\n"
        )
        self.assertFalse(_is_matched_alloc_len_memcpy(unsafe_mul_overflow))

    def test_smt_64bit_widening_cast_guard_proves_no_wrap(self) -> None:
        from hnuhound.smt import is_z3_available, verify_bv_alloc_overflow_z3

        if not is_z3_available():
            self.skipTest("z3 not installed")
        code = (
            "static jv jvp_string_append(jv string, const char* data, uint32_t len) {\n"
            "  uint32_t currlen = jvp_string_length(s);\n"
            "  if ((uint64_t)currlen + len >= INT_MAX - sizeof(jvp_string) / 2) {\n"
            "    abort();\n"
            "  }\n"
            "  char *buf = malloc(currlen + len + 1);\n"
            "  memcpy(buf + currlen, data, len);\n"
            "}\n"
        )
        res = verify_bv_alloc_overflow_z3(code)
        # Widening 64-bit guard must prevent false-positive SAT on 32-bit wraparound
        self.assertNotEqual(res.get("result"), "SAT")

    def test_fs_walk_skips_extra_maintenance_scripts(self) -> None:
        from hnuhound.fs_walk import NON_PROD_REL_PREFIXES

        self.assertIn("extra", NON_PROD_REL_PREFIXES)

if __name__ == "__main__":
    unittest.main()
