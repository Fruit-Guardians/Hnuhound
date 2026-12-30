"""Unit and integration tests for Hnuhound v3.0 refactor.

Covers:
1. Correlated LLR deduplication & legacy v2 math suppression.
2. Merlin -> K4 single-pass closed-loop promotion of verified sanitizers.
3. Strict Tier-A / Tier-B / Tier-C evidence stratification.
4. Tree-sitter multi-language AST backend via tree-sitter-language-pack (incl. Go).
5. End-to-end Go vulnerability scanning & Tier-A Exploitability Profile synthesis.
"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from hnuhound.ast_backend import get_available_ast_languages
from hnuhound.cli import render_markdown_report, run_preprocess
from hnuhound.models import SurfaceNode
from hnuhound.v3_scoring import (
    TIER_A_PROVEN,
    TIER_B_HEURISTIC,
    TIER_C_DISPROVEN,
    apply_merlin_closed_loop_refinement,
    deduplicate_correlated_llrs,
    stratify_evidence_tiers,
)


class TestV3Refactor(unittest.TestCase):
    def test_correlated_llr_deduplication_and_legacy_suppression(self) -> None:
        raw = {
            "hoare_k3": 1.65,
            "sibling_guard_anomaly": 1.15,
            "chucky_missing_check": 0.65,
            "eb_guard_anomaly": 0.50,
            "rolecast_missing_auth": 0.70,
            "sheaf_h1_obstruction": 0.45,
            "forman_choke_point": 0.30,
            "h1_call_cycle": 0.25,
            "tensor_cp_anomaly": 0.40,
        }
        eff, info = deduplicate_correlated_llrs(raw, legacy_v2_math=False)
        self.assertTrue(info["dedup_applied"])
        self.assertIn("hoare_k3", eff)
        self.assertEqual(eff["sibling_guard_anomaly"], 1.15)
        for suppressed in (
            "chucky_missing_check",
            "eb_guard_anomaly",
            "rolecast_missing_auth",
            "sheaf_h1_obstruction",
            "forman_choke_point",
            "h1_call_cycle",
            "tensor_cp_anomaly",
        ):
            self.assertNotIn(suppressed, eff)

        eff_legacy, info_legacy = deduplicate_correlated_llrs(raw, legacy_v2_math=True)
        self.assertFalse(info_legacy["dedup_applied"])
        self.assertEqual(len(eff_legacy), len(raw))

    def test_merlin_single_pass_closed_loop_promotion(self) -> None:
        n_unproven = SurfaceNode(
            node_id="app.py:fs::read:10",
            language="python",
            file_path="app.py",
            module_name="app",
            line_count=11,
            class_name="fs",
            method_name="read",
            start_line=10,
            end_line=20,
            signals=["path_traversal"],
            has_guard_check=False,
            prior_probability=0.6,
            logic_verdict={"status": "UNPROVEN", "k4_status": "UNPROVEN"},
            context={"merlin_sanitizer_attenuated": {"sanitizer": "fs::safejoin"}},
        )
        meta = {
            "merlin": {
                "discovered_sanitizers": [
                    {"symbol": "fs::safejoin", "posterior": 0.92},
                ]
            }
        }
        res = apply_merlin_closed_loop_refinement([n_unproven], meta)
        self.assertEqual(res["promoted_to_satisfied"], 1)
        self.assertEqual(n_unproven.logic_verdict["status"], "SATISFIED")
        self.assertEqual(n_unproven.logic_verdict["k4_status"], "SATISFIED")
        self.assertTrue(n_unproven.logic_verdict["merlin_closed_loop_verified"])

    def test_evidence_tier_stratification_enforces_hard_over_soft(self) -> None:
        proven = SurfaceNode(
            node_id="a:1", language="python", file_path="a.py", module_name="mod", line_count=5, class_name="A", method_name="f1",
            start_line=1, end_line=5, signals=["cmd_exec"], has_guard_check=False,
            prior_probability=0.7, priority_score=74.0,
            logic_verdict={"status": "VIOLATED", "k4_status": "MANIFEST_VIOLATED"},
        )
        heuristic = SurfaceNode(
            node_id="b:1", language="python", file_path="b.py", module_name="mod", line_count=5, class_name="B", method_name="f2",
            start_line=1, end_line=5, signals=["cmd_exec"], has_guard_check=False,
            prior_probability=0.7, priority_score=91.5,
            logic_verdict={"status": "UNPROVEN", "k4_status": "UNPROVEN"},
        )
        disproven = SurfaceNode(
            node_id="c:1", language="python", file_path="c.py", module_name="mod", line_count=5, class_name="C", method_name="f3",
            start_line=1, end_line=5, signals=["cmd_exec"], has_guard_check=True,
            prior_probability=0.7, priority_score=42.0,
            logic_verdict={"status": "SATISFIED", "k4_status": "SATISFIED"},
        )
        meta = stratify_evidence_tiers([proven, heuristic, disproven])
        self.assertEqual(proven.context["evidence_tier"], TIER_A_PROVEN)
        self.assertEqual(heuristic.context["evidence_tier"], TIER_B_HEURISTIC)
        self.assertEqual(disproven.context["evidence_tier"], TIER_C_DISPROVEN)
        self.assertGreaterEqual(proven.priority_score, 82.0)
        self.assertLessEqual(heuristic.priority_score, 79.9)
        self.assertLessEqual(disproven.priority_score, 19.9)
        self.assertGreater(proven.priority_score, heuristic.priority_score)
        self.assertGreater(heuristic.priority_score, disproven.priority_score)
        self.assertEqual(meta["tier_a_floored"], 1)
        self.assertEqual(meta["tier_b_capped"], 1)
        self.assertEqual(meta["tier_c_capped"], 1)

    def test_treesitter_language_pack_supports_go_and_core_languages(self) -> None:
        langs = set(get_available_ast_languages())
        for required in ("go", "python", "java", "js", "ts", "c", "cpp", "php"):
            self.assertIn(required, langs)

    def test_go_end_to_end_sqli_cmdi_and_exploitability_profile(self) -> None:
        go_code = """package server

import (
    "database/sql"
    "fmt"
    "net/http"
    "os"
    "os/exec"
    "path/filepath"
    "strings"
)

func RegisterRoutes(mux *http.ServeMux) {
    mux.HandleFunc("/api/user", GetUserHandler)
    mux.HandleFunc("/api/ping", PingHostHandler)
    mux.HandleFunc("/api/safe-file", SafeDownloadHandler)
}

func GetUserHandler(w http.ResponseWriter, r *http.Request) {
    uid := r.URL.Query().Get("id")
    query := fmt.Sprintf("SELECT name FROM users WHERE id = '%s'", uid)
    var db *sql.DB
    _, _ = db.Query(query)
}

func PingHostHandler(w http.ResponseWriter, r *http.Request) {
    host := r.FormValue("host")
    _ = exec.Command("sh", "-c", "ping -c 1 " + host).Run()
}

func SafeDownloadHandler(w http.ResponseWriter, r *http.Request) {
    name := r.URL.Query().Get("file")
    clean := filepath.Clean(filepath.Join("/srv/public", name))
    if !strings.HasPrefix(clean, "/srv/public/") {
        http.Error(w, "forbidden", 403)
        return
    }
    _, _ = os.ReadFile(clean)
}
"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "server.go").write_text(go_code, encoding="utf-8")
            res = run_preprocess(root)

        self.assertEqual(res["stats"]["go_files_scanned"], 1)
        by_fn = {n.method_name: n for n in res["nodes"]}
        self.assertIn("GetUserHandler", by_fn)
        self.assertIn("PingHostHandler", by_fn)

        # Exposed unguarded SQLi & CMDi must be TIER_A_PROVEN with exploitability profile
        for fn in ("GetUserHandler", "PingHostHandler"):
            nd = by_fn[fn]
            self.assertEqual(nd.logic_verdict["k4_status"], "MANIFEST_VIOLATED")
            self.assertEqual(nd.context["evidence_tier"], TIER_A_PROVEN)
            exp = nd.context.get("exploitability")
            self.assertIsInstance(exp, dict)
            self.assertIn("curl -i", exp["repro_skeleton"])

        # Guarded path traversal handler should be SATISFIED / TIER_C_DISPROVEN
        if "SafeDownloadHandler" in by_fn:
            self.assertEqual(by_fn["SafeDownloadHandler"].context["evidence_tier"], TIER_C_DISPROVEN)

        # Report markdown must include the Tier-A Exploitability Profiles table
        md = render_markdown_report(res)
        self.assertIn("## Exploitability Profiles (Tier-A Actionable)", md)
        self.assertIn("GetUserHandler", md)


    def test_score_trace_and_extensible_scoring_hook(self) -> None:
        from hnuhound.ranking import rank_and_enrich_nodes

        class _DemoBoostHook:
            name = "demo_tp_boost"
            def apply(self, nodes, pipeline_ctx):
                for n in nodes:
                    n.priority_score = min(99.0, n.priority_score + 5.0)
                return {"boosted": len(nodes)}

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "app.py").write_text(
                "import os\ndef handler(req):\n    os.system(req.args.get('cmd'))\n",
                encoding="utf-8",
            )
            res = run_preprocess(root)
            self.assertGreater(len(res["nodes"]), 0)
            n0 = res["nodes"][0]
            st = n0.context.get("score_trace")
            self.assertIsInstance(st, dict)
            self.assertIn("events", st)
            self.assertGreater(len(st["events"]), 0)
            self.assertIn("score_attribution", res["theory"])

            # Verify ScoringHook runs and is recorded in score_trace
            n_copy = SurfaceNode(
                node_id="app.py:mod::handler:2", language="python", file_path="app.py",
                module_name="app", line_count=3, class_name="mod", method_name="handler",
                start_line=2, end_line=4, signals=["cmd_exec"], has_guard_check=False,
                prior_probability=0.7,
            )
            ranked, _, meta = rank_and_enrich_nodes(
                root, [n_copy], ["app.py"], scoring_hooks=[_DemoBoostHook()]
            )
            self.assertEqual(len(meta["scoring_hooks"]), 1)
            self.assertEqual(meta["scoring_hooks"][0]["name"], "demo_tp_boost")
            hook_evs = [
                e for e in ranked[0].context["score_trace"]["events"]
                if e["stage"] == "hook:demo_tp_boost"
            ]
            self.assertEqual(len(hook_evs), 1)
            self.assertGreater(hook_evs[0]["delta_score"], 0.0)


if __name__ == "__main__":
    unittest.main()
