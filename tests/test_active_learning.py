"""Unit tests for Hnuhound v3 Active Learning & Human-in-the-Loop Feedback modules."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from hnuhound.cli import main as cli_main
from hnuhound.cybernetics import recommend_next_probes
from hnuhound.feedback_store import (
    HEURISTIC_CALIBRATABLE_CHANNELS,
    fit_online_channel_calibration,
    load_feedback_store,
    merge_feedback_updates,
    normalize_feedback,
    save_feedback_store,
)
from hnuhound.merlin_chucky_inference import run_merlin_chucky_inference
from hnuhound.models import SurfaceNode


def _make_node(
    nid: str,
    symbol: str,
    snippet: str,
    *,
    language: str = "python",
    signals: list[str] | None = None,
    score: float = 60.0,
    impact: float = 70.0,
    k3_status: str = "UNPROVEN",
    cluster_id: str = "",
) -> SurfaceNode:
    parts = symbol.split(".")
    cls_name = ".".join(parts[:-1]) if len(parts) > 1 else "App"
    meth_name = parts[-1]
    n = SurfaceNode(
        node_id=nid,
        language=language,
        file_path=f"src/{nid}.py",
        module_name="src",
        class_name=cls_name,
        method_name=meth_name,
        start_line=1,
        end_line=20,
        line_count=20,
        snippet=snippet,
        signals=list(signals or ["path_fs_io"]),
        priority_score=score,
        posterior_probability=score / 100.0,
        impact_score=impact,
        logic_verdict={"status": k3_status, "k4_status": k3_status},
    )
    if cluster_id:
        n.context["cluster_id"] = cluster_id
    return n


class TestActiveLearningModules(unittest.TestCase):
    def test_feedback_store_roundtrip_and_conflict_resolution(self) -> None:
        legacy = normalize_feedback({"tp": ["foo"], "fp": ["bar"]})
        self.assertEqual(legacy["tp"], ["foo"])
        self.assertEqual(legacy["fp"], ["bar"])
        self.assertEqual(legacy["custom_sanitizers"], [])

        updated = merge_feedback_updates(
            legacy,
            tp=["bar"],  # moves bar from fp -> tp
            custom_sanitizers=["verify_safe_path"],
            custom_sinks=["raw_exec"],
        )
        self.assertEqual(updated["tp"], ["foo", "bar"])
        self.assertEqual(updated["fp"], [])
        self.assertEqual(updated["custom_sanitizers"], ["verify_safe_path"])
        self.assertEqual(updated["custom_sinks"], ["raw_exec"])
        self.assertGreaterEqual(len(updated["history"]), 3)

        with tempfile.TemporaryDirectory() as td:
            store_path = Path(td) / "fb_store.json"
            save_feedback_store(store_path, updated)
            reloaded = load_feedback_store(store_path)
            self.assertEqual(reloaded["tp"], ["foo", "bar"])
            self.assertEqual(reloaded["custom_sanitizers"], ["verify_safe_path"])

    def test_online_channel_calibration_shrinkage_bounds_and_formal_isolation(self) -> None:
        # 5 FP nodes where causal_ace fired strongly positive, 1 TP node where it was 0,
        # plus 1 formal VIOLATED node that must NEVER be touched by heuristic calibration.
        nodes = [
            _make_node(f"fp_{i}", f"App.fp_{i}", "def fp(x): open(x)", score=65.0)
            for i in range(5)
        ]
        tp_node = _make_node("tp_1", "App.tp_1", "def tp(x): os.system(x)", score=75.0)
        unlabeled = _make_node("un_1", "App.un_1", "def un(x): open(x)", score=62.0)
        formal_node = _make_node(
            "formal_1",
            "App.formal_1",
            "def f(x): os.system(x)",
            score=92.0,
            k3_status="VIOLATED",
        )
        all_nodes = [*nodes, tp_node, unlabeled, formal_node]
        llr_by_node: dict[str, dict[str, float]] = {}
        for n in nodes:
            llr_by_node[n.node_id] = {"causal_ace": 1.2, "hoare_k3": 0.5}
        llr_by_node[tp_node.node_id] = {"causal_ace": 0.0, "shannon_surprisal": 0.9}
        llr_by_node[unlabeled.node_id] = {"causal_ace": 1.0, "hoare_k3": 0.4, "smt_z3": 1.5}
        llr_by_node[formal_node.node_id] = {"causal_ace": 1.2, "hoare_k3": 2.4}

        fb = {"tp": ["App.tp_1"], "fp": [f"App.fp_{i}" for i in range(5)]}
        weights, meta = fit_online_channel_calibration(all_nodes, llr_by_node, fb)

        self.assertTrue(meta["enabled"])
        self.assertIn("causal_ace", weights)
        self.assertLess(weights["causal_ace"], 1.0)
        self.assertGreaterEqual(weights["causal_ace"], 0.70)
        # Formal channels are never in calibratable set
        self.assertNotIn("hoare_k3", HEURISTIC_CALIBRATABLE_CHANNELS)
        self.assertNotIn("hoare_k3", weights)
        self.assertNotIn("smt_z3", weights)
        # Unlabeled node had causal_ace attenuated, while hoare_k3 & smt_z3 stayed exact
        self.assertLess(llr_by_node["un_1"]["causal_ace"], 1.0)
        self.assertEqual(llr_by_node["un_1"]["hoare_k3"], 0.4)
        self.assertEqual(llr_by_node["un_1"]["smt_z3"], 1.5)
        # Formal VIOLATED node was completely protected
        self.assertEqual(llr_by_node["formal_1"]["causal_ace"], 1.2)
        self.assertNotIn("active_learning_calibration", formal_node.context)

    def test_merlin_clamped_sanitizer_propagates_to_multiple_callers(self) -> None:
        callers = [
            _make_node(
                f"c_{i}",
                f"App.handler_{i}",
                f"def handler_{i}(req):\n    p = app_verify_path(req.path)\n    return open(p).read()\n",
                signals=["http_route_entry", "path_fs_io"],
            )
            for i in range(4)
        ]
        formal_viol = _make_node(
            "v_1",
            "App.formal_vuln",
            "def formal_vuln(req):\n    p = app_verify_path(req.path)\n    return open(p).read()\n",
            signals=["http_route_entry", "path_fs_io"],
            k3_status="VIOLATED",
        )
        all_nodes = [*callers, formal_viol]
        llr_by_node = {n.node_id: {} for n in all_nodes}

        fb = {"custom_sanitizers": ["app_verify_path"]}
        meta = run_merlin_chucky_inference(
            all_nodes, [], llr_by_node, feedback=fb, enable_clamping=True
        )
        bp = meta["merlin_belief_propagation"]
        self.assertEqual(bp["clamped_sanitizers"], 1)
        self.assertEqual(bp["nodes_attenuated_by_clamped_sanitizer"], 4)
        for c in callers:
            self.assertEqual(llr_by_node[c.node_id].get("merlin_clamped_sanitizer"), -1.35)
            self.assertTrue(c.context["merlin_clamped_sanitizer"]["clamped_by_feedback"])
        # Formal VIOLATED node is not overridden
        self.assertNotIn("merlin_clamped_sanitizer", llr_by_node["v_1"])

    def test_cluster_weighted_voi_prefers_high_leverage_cluster_and_diversity(self) -> None:
        big_cluster = [
            _make_node(
                f"big_{i}",
                f"App.big_{i}",
                "def f(x): open(x)",
                score=58.0,
                impact=70.0,
                cluster_id="C_BIG",
            )
            for i in range(8)
        ]
        med_cluster = [
            _make_node(
                f"med_{i}",
                f"App.med_{i}",
                "def g(x): exec(x)",
                score=58.0,
                impact=70.0,
                cluster_id="C_MED",
            )
            for i in range(3)
        ]
        iso = _make_node("iso_1", "App.iso_1", "def h(x): open(x)", score=58.0, impact=70.0, cluster_id="C_ISO")
        labeled_fp = _make_node("fp_done", "App.fp_done", "def d(x): open(x)", score=58.0, impact=70.0, cluster_id="C_BIG")
        labeled_fp.context["feedback_status"] = "confirmed_fp"

        all_nodes = [iso, *med_cluster, *big_cluster, labeled_fp]
        clusters = [
            {"cluster_id": "C_BIG", "member_count": 8},
            {"cluster_id": "C_MED", "member_count": 3},
            {"cluster_id": "C_ISO", "member_count": 1},
        ]
        probes = recommend_next_probes(
            all_nodes,
            max_probes=5,
            root_cause_clusters=clusters,
            use_cluster_voi=True,
        )
        self.assertGreaterEqual(len(probes), 3)
        # Rank #1 must come from the largest cluster (highest VOI leverage)
        self.assertEqual(probes[0]["cluster_id"], "C_BIG")
        self.assertEqual(probes[0]["cluster_size"], 8)
        self.assertEqual(probes[0]["query_strategy"], "cluster_weighted_voi")
        # Diversity penalty ensures Rank #2 comes from C_MED rather than duplicating C_BIG
        self.assertEqual(probes[1]["cluster_id"], "C_MED")
        # Already-labeled confirmed_fp must not be queried again
        self.assertNotIn("fp_done", {p["node_id"] for p in probes})

    def test_cli_feedback_store_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            src_dir = root / "repo"
            src_dir.mkdir()
            (src_dir / "handlers.py").write_text(
                "import os\n"
                "from corp_sec import vault_resolve_path\n\n"
                "def view_a(req):\n"
                "    p = vault_resolve_path(req.args['f'])\n"
                "    return open(p).read()\n\n"
                "def view_b(req):\n"
                "    p = vault_resolve_path(req.args['f'])\n"
                "    return open(p).read()\n\n"
                "def view_vuln(req):\n"
                "    return os.system(req.args['cmd'])\n",
                encoding="utf-8",
            )
            store_path = root / "al_feedback.json"
            out_base = root / "out_base"
            out_al = root / "out_al"

            rc0 = cli_main(["--sources", str(src_dir), "--out-dir", str(out_base), "--no-print-chains"])
            self.assertEqual(rc0, 0)
            base_nodes = json.loads((out_base / "nodes.json").read_text(encoding="utf-8"))
            base_scores = {n["method_name"]: n["priority_score"] for n in base_nodes}

            rc1 = cli_main([
                "--sources",
                str(src_dir),
                "--out-dir",
                str(out_al),
                "--feedback-store",
                str(store_path),
                "--mark-sanitizer",
                "vault_resolve_path",
                "--no-print-chains",
            ])
            self.assertEqual(rc1, 0)
            self.assertTrue(store_path.is_file())
            persisted = json.loads(store_path.read_text(encoding="utf-8"))
            self.assertIn("vault_resolve_path", persisted["custom_sanitizers"])

            al_nodes = json.loads((out_al / "nodes.json").read_text(encoding="utf-8"))
            al_scores = {n["method_name"]: n["priority_score"] for n in al_nodes}
            # Both callers of custom_jail_check should drop in score after clamping
            self.assertLess(al_scores["view_a"], base_scores["view_a"])
            self.assertLess(al_scores["view_b"], base_scores["view_b"])
            # Score trace should contain merlin_clamped_sanitizer attribution
            trace_text = (out_al / "score_trace.jsonl").read_text(encoding="utf-8")
            self.assertIn("merlin_clamped_sanitizer", trace_text)


if __name__ == "__main__":
    unittest.main()
