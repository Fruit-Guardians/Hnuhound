"""Unit tests for Hnuhound v1.5.0 Cybernetic Closed-Loop Runtime Belief Controller.

Covers:
1. Multi-round Kalman belief update with persistent `--state state.json`:
   - High-entropy `arg_obs` -> tainted_arg promotion + σ shrinkage
   - Constant `arg_obs` (50x `"api.mipay.com"`) -> const_arg attenuation + σ shrinkage
   - Round-2 ASan/GDB plaintext crash stacktrace -> further promotion + damped call-graph diffusion
2. Standard LCOV `.info` coverage ingestion (`hit` promotion vs conservative `miss` attenuation).
3. Expected Information Gain (EIG) active probe ranking (`next_probes.json`).
"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from hnuhound.cli import main as cli_main
from hnuhound.cybernetics import recommend_next_probes, run_internal_fixed_point_refinement
from hnuhound.disproof import attach_evidence_balance, detect_two_graph_energy_conflicts
from hnuhound.models import SurfaceNode


class TestCyberneticController(unittest.TestCase):
    def test_multi_round_kalman_closed_loop_state_and_diffusion(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "src"
            src.mkdir()
            (src / "service.cpp").write_text(
                """
void Entry::Dispatch(const char *arg, size_t n) {
    Parser::CopyDynamic(arg, n);
}
void Parser::CopyDynamic(const char *arg, size_t n) {
    char buf[128];
    memcpy(buf, arg, n);
}
void Config::LoadHost(const char *host) {
    char path[256];
    strcpy(path, host);
    open(path, O_RDONLY);
}
""",
                encoding="utf-8",
            )
            state_file = root / "audit_state.json"

            # Round 0: Pure static open-loop baseline -> produces next_probes.json
            out0 = root / "out0"
            rc0 = cli_main(
                [
                    "--sources", str(src),
                    "--languages", "cpp",
                    "--no-git-churn",
                    "--state", str(state_file),
                    "--out-dir", str(out0),
                ]
            )
            self.assertEqual(rc0, 0)
            self.assertTrue((out0 / "next_probes.json").is_file())
            self.assertTrue(state_file.is_file())
            nodes0 = {n["symbol"]: n for n in json.loads((out0 / "nodes.json").read_text(encoding="utf-8"))}
            s0_dyn = nodes0["Parser::CopyDynamic"]["priority_score"]
            s0_cfg = nodes0["Config::LoadHost"]["priority_score"]
            sig0_dyn = nodes0["Parser::CopyDynamic"]["context"]["cybernetics"]["uncertainty_sigma"]

            # Round 1: Feed runtime arg_obs JSONL (CopyDynamic gets high-entropy tainted args; LoadHost gets 50x constant)
            trace1 = root / "round1.jsonl"
            trace1.write_text(
                "\n".join(
                    [
                        json.dumps(
                            {
                                "symbol": "Parser::CopyDynamic",
                                "event": "arg_obs",
                                "count": 20,
                                "samples": ["p1", "p2", "p3", "p4", "p5", "p6"],
                            }
                        ),
                        json.dumps(
                            {
                                "symbol": "Config::LoadHost",
                                "event": "arg_obs",
                                "count": 50,
                                "unique_args": 1,
                                "samples": ["api.mipay.com", "api.mipay.com"],
                            }
                        ),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            out1 = root / "out1"
            rc1 = cli_main(
                [
                    "--sources", str(src),
                    "--languages", "cpp",
                    "--no-git-churn",
                    "--state", str(state_file),
                    "--runtime-trace", str(trace1),
                    "--out-dir", str(out1),
                ]
            )
            self.assertEqual(rc1, 0)
            nodes1 = {n["symbol"]: n for n in json.loads((out1 / "nodes.json").read_text(encoding="utf-8"))}
            s1_dyn = nodes1["Parser::CopyDynamic"]["priority_score"]
            s1_cfg = nodes1["Config::LoadHost"]["priority_score"]
            sig1_dyn = nodes1["Parser::CopyDynamic"]["context"]["cybernetics"]["uncertainty_sigma"]

            # Dynamic tainted arg boosted CopyDynamic; constant arg attenuated LoadHost; uncertainty shrank
            self.assertGreater(s1_dyn, s0_dyn + 10.0)
            self.assertLess(s1_cfg, s0_cfg - 15.0)
            self.assertLess(sig1_dyn, sig0_dyn)
            # Report shows Cybernetic section and Active Probes
            rep1 = (out1 / "report.md").read_text(encoding="utf-8")
            self.assertIn("Cybernetic Runtime Controller", rep1)
            self.assertIn("## Cybernetic Active Probes", rep1)

            # Round 2: Feed ASan crash stacktrace on CopyDynamic -> further lifts score + persists state
            crash_log = root / "asan_crash.log"
            crash_log.write_text(
                "ERROR: AddressSanitizer: stack-buffer-overflow\n"
                "    #0 0x7f1234 in Parser::CopyDynamic src/service.cpp:7\n",
                encoding="utf-8",
            )
            out2 = root / "out2"
            rc2 = cli_main(
                [
                    "--sources", str(src),
                    "--languages", "cpp",
                    "--no-git-churn",
                    "--state", str(state_file),
                    "--runtime-trace", str(crash_log),
                    "--out-dir", str(out2),
                ]
            )
            self.assertEqual(rc2, 0)
            nodes2 = {n["symbol"]: n for n in json.loads((out2 / "nodes.json").read_text(encoding="utf-8"))}
            self.assertGreater(nodes2["Parser::CopyDynamic"]["priority_score"], s1_dyn)
            self.assertEqual(nodes2["Parser::CopyDynamic"]["context"]["cybernetics"]["rounds_observed"], 2)
            # LoadHost remembers its Round-1 constant attenuation via --state even without re-passing round1.jsonl!
            self.assertLess(nodes2["Config::LoadHost"]["priority_score"], s0_cfg - 15.0)

    def test_lcov_coverage_ingestion(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "src"
            src.mkdir()
            (src / "io_mod.cpp").write_text(
                """
void Hot::OpenHot(const char *p) {
    open(p, O_RDWR);
}
void Cold::OpenCold(const char *p) {
    open(p, O_RDWR);
}
""",
                encoding="utf-8",
            )
            lcov = root / "coverage.info"
            lcov.write_text(
                "TN:\n"
                "SF:src/io_mod.cpp\n"
                "FN:2,Hot::OpenHot\n"
                "FN:5,Cold::OpenCold\n"
                "FNDA:40,Hot::OpenHot\n"
                "FNDA:0,Cold::OpenCold\n"
                "end_of_record\n",
                encoding="utf-8",
            )
            out_dir = root / "out_lcov"
            rc = cli_main(
                [
                    "--sources", str(src),
                    "--languages", "cpp",
                    "--no-git-churn",
                    "--runtime-trace", str(lcov),
                    "--out-dir", str(out_dir),
                ]
            )
            self.assertEqual(rc, 0)
            nodes = {n["symbol"]: n for n in json.loads((out_dir / "nodes.json").read_text(encoding="utf-8"))}
            self.assertGreater(
                nodes["Hot::OpenHot"]["priority_score"],
                nodes["Cold::OpenCold"]["priority_score"] + 15.0,
            )

    def test_internal_static_fixed_point_refinement_converges_and_refines(self) -> None:
        def _node(
            nid: str,
            sym: str,
            score: float,
            k3: str,
            signals: list[str],
            ctx: dict | None = None,
        ) -> SurfaceNode:
            cls, meth = sym.split("::", 1)
            return SurfaceNode(
                node_id=nid,
                language="cpp",
                file_path=f"src/{cls.lower()}.cpp",
                module_name="src",
                class_name=cls,
                method_name=meth,
                start_line=1,
                end_line=20,
                line_count=20,
                priority_score=score,
                posterior_probability=score / 100.0,
                signals=signals,
                logic_verdict={"status": k3},
                context=dict(ctx or {}),
            )

        n_entry = _node("e1", "Host::Entry", 55.0, "UNPROVEN", ["ipc_deserialization"])
        n_mid = _node("m1", "Helper::Mid", 55.0, "UNPROVEN", ["stream_archive_decode"])
        n_viol = _node("v1", "Zip::InflateBug", 97.0, "VIOLATED", ["unbounded_loop_growth"])
        n_spec = _node(
            "g1",
            "Host::GuardedIpc",
            72.0,
            "UNPROVEN",
            ["ipc_deserialization"],
            {"iris_mined_guards": ["CheckCustomAuth"]},
        )
        n_stale_caller = _node(
            "sc1",
            "Diag::RunDiag",
            68.0,
            "UNPROVEN",
            ["sql_provider"],
            {"call_graph": {"call_graph_llr": 0.50, "entry_reachable": False}},
        )
        n_disproved_callee = _node(
            "dc1",
            "Diag::GetCookie",
            22.0,
            "SATISFIED",
            ["sql_provider"],
            {"all_callers_constant_args": {"call_sites": 1}},
        )
        n_cl_safe = _node("cl1", "Stub::Safe", 20.0, "SATISFIED", ["ipc_deserialization"], {"cluster_id": "C099"})
        n_cl_sib = _node("cl2", "Stub::Sib", 70.0, "UNPROVEN", ["ipc_deserialization"], {"cluster_id": "C099"})

        nodes = [n_entry, n_mid, n_viol, n_spec, n_stale_caller, n_disproved_callee, n_cl_safe, n_cl_sib]
        edges = [("e1", "m1"), ("m1", "v1"), ("sc1", "dc1")]

        meta = run_internal_fixed_point_refinement(
            nodes,
            edges,
            mined_guards={"CheckCustomAuth": 8},
            max_iters=8,
            tol=0.01,
        )
        self.assertTrue(meta["enabled"])
        self.assertGreaterEqual(meta["iterations"], 1)
        self.assertGreaterEqual(meta["spec_guard_refined"], 1)
        self.assertEqual(meta["stale_risk_withdrawn"], 1)
        # Multi-hop upward pull from VIOLATED leaf lifted Mid (and Violated leaf stayed intact)
        self.assertGreater(n_mid.priority_score, 55.0)
        self.assertEqual(n_viol.priority_score, 97.0)
        # Spec-guard refinement lowered GuardedIpc
        self.assertLess(n_spec.priority_score, 72.0)
        # Stale callee risk withdrawal lowered RunDiag
        self.assertLess(n_stale_caller.priority_score, 68.0)
        # Cluster co-belief gently lowered Sib toward Safe peer
        self.assertLess(n_cl_sib.priority_score, 70.0)
        # Contraction trace shrinks monotonically
        trace = meta["max_delta_trace"]
        if len(trace) >= 2:
            self.assertLessEqual(trace[-1], trace[0])


    def test_two_graph_energy_gap_conflict_and_eig_trigger(self) -> None:
        def _mk(nid: str, fpath: str, meth: str, score: float, k3: str = "UNPROVEN") -> SurfaceNode:
            return SurfaceNode(
                node_id=nid,
                language="java",
                file_path=fpath,
                module_name="app",
                class_name="Svc",
                method_name=meth,
                start_line=1,
                end_line=15,
                line_count=15,
                priority_score=score,
                impact_score=75.0,
                posterior_probability=score / 100.0,
                signals=["sql_query"],
                logic_verdict={"status": k3},
                context={"cybernetics": {"uncertainty_sigma": 1.2, "rounds_observed": 0}},
            )

        # Case A (Global Tear vs Local Calm):
        # `n_tear` (score=55) sits among calm siblings (score=55) in `tear.java`,
        # yet its interprocedural call neighbors are extreme (score=98) -> large global energy vs 0 local energy.
        n_tear = _mk("tear_target", "app/tear.java", "handleQuery", 55.0)
        n_tear_sib1 = _mk("tear_sib1", "app/tear.java", "helperA", 55.0)
        n_tear_sib2 = _mk("tear_sib2", "app/tear.java", "helperB", 55.0)
        n_glob_hot = _mk("glob_hot", "app/hot.java", "rawExec", 98.0, "VIOLATED")
        n_glob_hot_sib = _mk("glob_hot_sib", "app/hot.java", "rawExec2", 98.0, "VIOLATED")

        # Case B (Dual-Graph Consistent):
        # `n_calm` has the EXACT SAME score=55, impact=75, sigma=1.2 as `n_tear`,
        # and both its local siblings and global caller agree at score=55 -> energy_gap == 0.
        n_calm = _mk("calm_target", "app/calm.java", "normalQuery", 55.0)
        n_calm_sib = _mk("calm_sib", "app/calm.java", "normalHelper", 55.0)
        n_calm_caller = _mk("calm_caller", "app/caller.java", "dispatch", 55.0)

        nodes = [
            n_tear, n_tear_sib1, n_tear_sib2, n_glob_hot, n_glob_hot_sib,
            n_calm, n_calm_sib, n_calm_caller,
        ]
        edges = [("n_tear_caller_unused", "x"), ("tear_target", "glob_hot"), ("calm_caller", "calm_target")]

        reports, meta = detect_two_graph_energy_conflicts(nodes, edges, clip_height=3.0, gap_threshold=0.15)
        self.assertTrue(meta["enabled"])
        self.assertIn("tear_target", reports)
        self.assertIn("calm_target", reports)

        rep_tear = reports["tear_target"]
        rep_calm = reports["calm_target"]
        self.assertAlmostEqual(rep_calm["energy_gap"], 0.0, places=4)
        self.assertFalse(rep_calm["is_conflict"])
        self.assertGreater(rep_tear["energy_gap"], 0.20)
        self.assertTrue(rep_tear["is_conflict"])
        self.assertEqual(rep_tear["conflict_type"], "global_tear_vs_local_calm")

        # Evidence balance surfaces two_graph_energy_gap
        attach_evidence_balance(nodes)
        self.assertTrue(n_tear.context["evidence_balance"]["two_graph_conflict"])
        self.assertFalse(n_calm.context["evidence_balance"]["two_graph_conflict"])

        # EIG probe recommender must strictly prioritize `tear_target` over identical-score `calm_target`
        probes = recommend_next_probes([n_calm, n_tear], max_probes=5)
        self.assertEqual(probes[0]["node_id"], "tear_target")
        self.assertGreater(probes[0]["eig_score"], probes[1]["eig_score"])
        self.assertTrue(probes[0]["two_graph_conflict"])
        self.assertEqual(probes[0]["recommended_probe"], "verify_cross_boundary_contract_or_caller_guard")

if __name__ == "__main__":
    unittest.main()
