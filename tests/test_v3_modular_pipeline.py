"""Tests for Hnuhound v3.0 modular package architecture, PipelineRunner, ParserRegistry & ablation."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from hnuhound.analysis import refine_nodes_with_z3, run_ir_ssa_multihop_analysis
from hnuhound.cli import render_markdown_report, run_preprocess
from hnuhound.frontends import ParserRegistry, get_default_parser_registry
from hnuhound.pipeline import (
    FunctionStage,
    PipelineConfig,
    PipelineContext,
    PipelineRunner,
    build_default_ranking_pipeline,
)
from hnuhound.ranking import rank_and_enrich_nodes
from hnuhound.reporting import (
    export_sarif_v210,
    render_exploitability_markdown,
    render_markdown_report,
    render_score_attribution_markdown,
    write_outputs,
    write_sarif_report,
    write_score_trace_artifact,
)
from hnuhound.scoring import ScoreLedger, stratify_evidence_tiers


class TestV3ModularPipeline(unittest.TestCase):
    def test_modular_subpackage_exports(self) -> None:
        self.assertTrue(callable(run_ir_ssa_multihop_analysis))
        self.assertTrue(callable(refine_nodes_with_z3))
        self.assertTrue(callable(stratify_evidence_tiers))
        self.assertTrue(callable(render_exploitability_markdown))
        self.assertTrue(callable(render_score_attribution_markdown))
        self.assertTrue(callable(write_score_trace_artifact))
        self.assertIsNotNone(ScoreLedger)

    def test_pipeline_runner_ordering_ablation_and_profiling(self) -> None:
        order: list[str] = []
        runner = PipelineRunner(
            [
                FunctionStage("stage_a", lambda c: order.append("a"), "First stage"),
                FunctionStage("stage_c", lambda c: order.append("c"), "Third stage"),
            ]
        )
        runner.insert_before("stage_c", FunctionStage("stage_b", lambda c: order.append("b"), "Middle stage"))
        runner.insert_after("stage_c", FunctionStage("stage_d", lambda c: order.append("d"), "Final stage"))

        self.assertEqual(runner.stage_names(), ["stage_a", "stage_b", "stage_c", "stage_d"])

        ctx = PipelineContext(
            source_root=Path("."),
            nodes=[],
            rel_files=[],
            config=PipelineConfig(disabled_stages=frozenset({"stage_b"})),
        )
        runner.execute(ctx)
        self.assertEqual(order, ["a", "c", "d"])
        self.assertEqual(ctx.stage_status["stage_b"], "disabled")
        self.assertEqual(ctx.stage_status["stage_a"], "executed")
        self.assertIn("stage_a", ctx.profiler.summary()["stages_ms"])
        self.assertNotIn("stage_b", ctx.profiler.summary()["stages_ms"])

    def test_parser_registry_defaults_and_custom_extension(self) -> None:
        reg = get_default_parser_registry()
        langs = set(reg.languages())
        for expected in ("java", "cpp", "js", "php", "python", "go", "smali"):
            self.assertIn(expected, langs)
        self.assertIsNotNone(reg.resolve_extension(".go"))
        self.assertEqual(reg.resolve_extension(".go").language, "go")

        custom = ParserRegistry()
        custom.register("rust", {".rs"}, lambda *a, **kw: [], description="Custom Rust frontend")
        self.assertEqual(custom.resolve_extension(".rs").language, "rust")

    def test_disabled_stages_and_score_attribution_report(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "app.py").write_text(
                "import os\ndef run(req):\n    os.system(req.args.get('c'))\n",
                encoding="utf-8",
            )
            res = run_preprocess(root, disabled_stages={"merlin_chucky", "sibling_guard"})
            th = res["theory"]
            self.assertEqual(th["disabled_stages"], ["merlin_chucky", "sibling_guard"])
            self.assertTrue(th["geometry_topology"]["classical_ai_inference"].get("disabled_by_flag"))
            self.assertTrue(th["geometry_topology"]["sibling_guard_anomaly"].get("disabled_by_flag"))

            md = render_markdown_report(res)
            self.assertIn("## Score Attribution & Traceability Summary", md)
            self.assertIn("Stage Latency Profile", md)


    def test_default_ranking_pipeline_7_stages_and_custom_runner_injection(self) -> None:
        runner = build_default_ranking_pipeline()
        expected_stages = [
            "ir_ssa_and_shards",
            "local_metrics",
            "global_graph_and_disproof",
            "bayesian_calibration",
            "cybernetic_cegar_and_smt",
            "selection_and_compression",
            "chains_stratification_and_finalize",
        ]
        self.assertEqual(runner.stage_names(), expected_stages)

        hook_ran: list[int] = []
        runner.insert_after(
            "bayesian_calibration",
            FunctionStage(
                "custom_audit_tagger",
                lambda ctx: hook_ran.append(len(ctx.nodes)),
                "Custom test stage",
            ),
        )
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            f = root / "app.py"
            f.write_text(
                "import os\ndef handle(req):\n    os.system(req.args.get('c'))\n",
                encoding="utf-8",
            )
            from hnuhound.python_parser import parse_python_file

            nodes = parse_python_file(f, root)
            ranked, _shards, theory = rank_and_enrich_nodes(
                source_root=root,
                rel_files=["app.py"],
                nodes=nodes,
                use_git_churn=False,
                pipeline_runner=runner,
            )
            self.assertGreaterEqual(len(ranked), 1)
            self.assertEqual(len(hook_ran), 1)
            stages_ms = theory["pipeline_profile"]["stages_ms"]
            for st_name in expected_stages:
                self.assertIn(st_name, stages_ms)
            self.assertIn("custom_audit_tagger", stages_ms)

    def test_reporting_subpackage_markdown_json_and_sarif_outputs(self) -> None:
        self.assertTrue(callable(render_markdown_report))
        self.assertTrue(callable(write_outputs))
        self.assertTrue(callable(write_sarif_report))
        self.assertTrue(callable(export_sarif_v210))

        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "src"
            out_dir = Path(td) / "out"
            root.mkdir()
            (root / "app.py").write_text(
                "import subprocess\ndef handle(req):\n    subprocess.check_output(req.args.get('c'), shell=True)\n",
                encoding="utf-8",
            )
            res = run_preprocess(root, use_git_churn=False)
            written = write_outputs(res, out_dir, export_sarif=True)
            for fname in ("summary.json", "nodes.json", "chains.json", "report.md", "report.sarif.json"):
                self.assertIn(fname, written)
                self.assertTrue((out_dir / fname).is_file())
            self.assertTrue((out_dir / "score_trace.jsonl").is_file())

    def test_ir_ssa_core_subpackage_and_solver_facade(self) -> None:
        from hnuhound.ir_ssa import solver as solver_facade
        from hnuhound.ir_ssa.core import (
            FunctionEvalState,
            SINK_MAP,
            SolverSharedState,
            analyze_ir_ssa,
            finalize_function_summary,
            init_empty_summary,
            init_function_state,
            join_logical_lines,
            new_vstate,
            step_call_dispatch,
            step_control_flow,
            step_stores_and_assignments,
        )

        self.assertIs(solver_facade._python_analyze_ir_ssa, analyze_ir_ssa)
        self.assertTrue(callable(step_control_flow))
        self.assertTrue(callable(step_stores_and_assignments))
        self.assertTrue(callable(step_call_dispatch))
        self.assertTrue(callable(finalize_function_summary))
        self.assertTrue(callable(init_function_state))
        self.assertIn("system", SINK_MAP)
        self.assertEqual(SINK_MAP["system"][0], "command_exec")
        self.assertIsNotNone(SolverSharedState)
        self.assertIsNotNone(FunctionEvalState)

        raw_lines, logical_lines = join_logical_lines("foo(\n  a,\n  b);")
        self.assertEqual(len(raw_lines), 3)
        self.assertEqual(len(logical_lines), 1)
        self.assertEqual(logical_lines[0][1], "foo( a, b);")

        vs = new_vstate(origins={("param", 0)}, guards={"path_guard"}, const=False)
        self.assertFalse(vs["const"])
        self.assertIn(("param", 0), vs["origins"])
        self.assertIn("path_guard", vs["guards"])

        sm = init_empty_summary()
        for key in ("param_to_sinks", "param_to_ret", "field_to_sinks", "param_guards"):
            self.assertIn(key, sm)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "vuln.c").write_text(
                "#include <string.h>\n"
                "void sink_copy(char *dst, const char *src, int n) { memcpy(dst, src, n); }\n"
                "void entry_fn(char *dst, const char *src, int n) { sink_copy(dst, src, n); }\n",
                encoding="utf-8",
            )
            out = analyze_ir_ssa(root, ["vuln.c"], set(), set())
            self.assertIn("findings", out)
            self.assertIn("ssa_const_disproofs", out)
            self.assertEqual(out["stats"]["functions_lowered"], 2)

    def test_smt_subpackage_and_smt_z3_facade(self) -> None:
        from hnuhound import smt_z3 as smt_facade
        from hnuhound.smt import (
            AllocWrapperSummary,
            CallerSiteBound,
            InterprocZ3Context,
            ValidatorSummary,
            build_interproc_z3_context,
            get_z3_version,
            is_z3_available,
            promote_custom_alloc_wrapper_callers,
            refine_nodes_with_z3,
            verify_buffer_bounds_z3,
            verify_bv_alloc_overflow_z3,
            verify_path_feasibility_z3,
            verify_signed_int_accum_overflow_z3,
        )
        from hnuhound.smt import constraints, interproc, refiner, syntax, verifiers

        self.assertIs(smt_facade.is_z3_available, is_z3_available)
        self.assertIs(smt_facade.get_z3_version, get_z3_version)
        self.assertIs(smt_facade.build_interproc_z3_context, build_interproc_z3_context)
        self.assertIs(smt_facade.promote_custom_alloc_wrapper_callers, promote_custom_alloc_wrapper_callers)
        self.assertIs(smt_facade.verify_bv_alloc_overflow_z3, verify_bv_alloc_overflow_z3)
        self.assertIs(smt_facade.verify_buffer_bounds_z3, verify_buffer_bounds_z3)
        self.assertIs(smt_facade.verify_path_feasibility_z3, verify_path_feasibility_z3)
        self.assertIs(smt_facade.verify_signed_int_accum_overflow_z3, verify_signed_int_accum_overflow_z3)
        self.assertIs(smt_facade.refine_nodes_with_z3, refine_nodes_with_z3)
        self.assertIs(smt_facade.AllocWrapperSummary, AllocWrapperSummary)
        self.assertIs(smt_facade.ValidatorSummary, ValidatorSummary)
        self.assertIs(smt_facade.CallerSiteBound, CallerSiteBound)
        self.assertIs(smt_facade.InterprocZ3Context, InterprocZ3Context)

        self.assertTrue(callable(syntax._clean_code_for_smt))
        self.assertTrue(callable(interproc._discover_alloc_wrappers))
        self.assertTrue(callable(constraints._extract_dominating_guard_constraints))
        self.assertTrue(callable(verifiers.verify_bv_alloc_overflow_z3))
        self.assertTrue(callable(refiner.refine_nodes_with_z3))

        if is_z3_available():
            self.assertIsNotNone(get_z3_version())
            res = verify_bv_alloc_overflow_z3(
                "void* f(uint32_t n) { return malloc(n * 16); }"
            )
            self.assertIsNotNone(res)
            self.assertEqual(res["result"], "SAT")
            dead = verify_path_feasibility_z3(
                "void g(int x) { if (x < 5) { if (x > 10) { sink(x); } } }"
            )
            self.assertIsNotNone(dead)
            self.assertEqual(dead["result"], "UNSAT")

    def test_ffi_subpackage_and_ffi_bridge_facade(self) -> None:
        from hnuhound import ffi_bridge as ffi_facade
        from hnuhound.ffi import (
            FFIEndpointSummary,
            FFIParamSpec,
            NativeFuncRecord,
            NativeSinkEffect,
            analyze_cross_language_ffi,
            decode_jni_overload_param_types,
            parse_cpython_arg_format,
        )
        from hnuhound.ffi import linker, models, native_sinks, parsers, verifiers

        self.assertIs(ffi_facade.analyze_cross_language_ffi, analyze_cross_language_ffi)
        self.assertIs(ffi_facade.parse_cpython_arg_format, parse_cpython_arg_format)
        self.assertIs(ffi_facade.decode_jni_overload_param_types, decode_jni_overload_param_types)
        self.assertIs(ffi_facade.FFIParamSpec, FFIParamSpec)
        self.assertIs(ffi_facade.NativeFuncRecord, NativeFuncRecord)
        self.assertIs(ffi_facade.NativeSinkEffect, NativeSinkEffect)
        self.assertIs(ffi_facade.FFIEndpointSummary, FFIEndpointSummary)

        self.assertTrue(callable(models._strip_c_comments_keep_lines))
        self.assertTrue(callable(parsers._extract_napi_param_specs))
        self.assertTrue(callable(native_sinks._summarize_native_taint_sinks))
        self.assertTrue(callable(verifiers._verify_min_length_obligation))
        self.assertTrue(callable(linker.analyze_cross_language_ffi))

        specs = parse_cpython_arg_format("s#i", ["&buf", "&buflen", "&count"])
        self.assertEqual(len(specs), 2)
        self.assertEqual(specs[0].c_ptr_var, "buf")
        self.assertEqual(specs[0].c_len_var, "buflen")
        self.assertEqual(specs[1].c_ptr_var, "count")
        self.assertEqual(decode_jni_overload_param_types("Java_com_acme_Foo_bar__Ljava_lang_String_2I"), ["String", "int"])

    def test_math_core_subpackage_and_math_theory_facade(self) -> None:
        from hnuhound import math_theory as math_facade
        from hnuhound.math_core import (
            CausalReport,
            FileRiskSummary,
            LogicVerdict,
            SIGNAL_PROBS,
            ShardCoupling,
            StackelbergAllocation,
            analyze_intra_procedural_causality,
            analyze_rolecast_consistency,
            bayesian_log_odds_update,
            celf_submodular_select,
            code_structural_entropy,
            compute_file_risk_rankings,
            compute_impact_and_risk_scores,
            compute_radon_nikodym_density,
            compute_structural_entropy_couplings,
            delta_2d_structural_entropy,
            empirical_bayes_guard_inconsistency,
            estimate_empirical_bayes_guard_prior,
            evaluate_hoare_k3_logic,
            exact_noisy_or_shapley,
            extract_backward_dependency_lines,
            is_xxe_dom_create_only,
            log_odds_to_prob,
            noisy_or_probability,
            prob_to_log_odds,
            shannon_entropy,
            solve_stackelberg_allocation,
        )
        from hnuhound.math_core import causality, game_measure, information, logic_k3, probability

        self.assertIs(math_facade.shannon_entropy, shannon_entropy)
        self.assertIs(math_facade.noisy_or_probability, noisy_or_probability)
        self.assertIs(math_facade.analyze_intra_procedural_causality, analyze_intra_procedural_causality)
        self.assertIs(math_facade.evaluate_hoare_k3_logic, evaluate_hoare_k3_logic)
        self.assertIs(math_facade.exact_noisy_or_shapley, exact_noisy_or_shapley)
        self.assertIs(math_facade.solve_stackelberg_allocation, solve_stackelberg_allocation)
        self.assertIs(math_facade.CausalReport, CausalReport)
        self.assertIs(math_facade.LogicVerdict, LogicVerdict)
        self.assertIs(math_facade.ShardCoupling, ShardCoupling)
        self.assertIs(math_facade.StackelbergAllocation, StackelbergAllocation)
        self.assertIs(math_facade.FileRiskSummary, FileRiskSummary)
        self.assertIs(math_facade.SIGNAL_PROBS, SIGNAL_PROBS)

        self.assertTrue(callable(information.code_structural_entropy))
        self.assertTrue(callable(probability.bayesian_log_odds_update))
        self.assertTrue(callable(causality.analyze_intra_procedural_causality))
        self.assertTrue(callable(logic_k3.evaluate_hoare_k3_logic))
        self.assertTrue(callable(game_measure.celf_submodular_select))

        self.assertAlmostEqual(shannon_entropy([1, 1]), 1.0, places=6)
        self.assertAlmostEqual(noisy_or_probability({"a": 0.5, "b": 0.5}), 0.75, places=6)
        self.assertAlmostEqual(log_odds_to_prob(prob_to_log_odds(0.25)), 0.25, places=6)

    def test_polyglot_subpackage_and_facade(self) -> None:
        from hnuhound import polyglot_v217 as pg_facade
        from hnuhound.polyglot import (
            _SARIF_RULE_CWE_MAP,
            build_counterfactual_proof_certificate,
            detect_electron_weak_postmessage,
            detect_js_code_eval,
            detect_js_cwe88_argument_injection,
            detect_js_prototype_pollution,
            detect_python_k3_violations,
            export_sarif_v210,
            link_polyglot_boundaries,
            pair_poiv_gadgets,
        )
        from hnuhound.polyglot import boundary_linker, js_rules, py_rules, sarif_export

        self.assertIs(pg_facade._SARIF_RULE_CWE_MAP, _SARIF_RULE_CWE_MAP)
        self.assertIs(pg_facade.detect_js_prototype_pollution, detect_js_prototype_pollution)
        self.assertIs(pg_facade.detect_js_cwe88_argument_injection, detect_js_cwe88_argument_injection)
        self.assertIs(pg_facade.detect_js_code_eval, detect_js_code_eval)
        self.assertIs(pg_facade.detect_electron_weak_postmessage, detect_electron_weak_postmessage)
        self.assertIs(pg_facade.pair_poiv_gadgets, pair_poiv_gadgets)
        self.assertIs(pg_facade.detect_python_k3_violations, detect_python_k3_violations)
        self.assertIs(pg_facade.link_polyglot_boundaries, link_polyglot_boundaries)
        self.assertIs(pg_facade.build_counterfactual_proof_certificate, build_counterfactual_proof_certificate)
        self.assertIs(pg_facade.export_sarif_v210, export_sarif_v210)

        self.assertTrue(callable(js_rules.detect_js_prototype_pollution))
        self.assertTrue(callable(py_rules.detect_python_k3_violations))
        self.assertTrue(callable(boundary_linker.link_polyglot_boundaries))
        self.assertTrue(callable(sarif_export.export_sarif_v210))

        self.assertTrue(detect_js_code_eval("function f(x) { return eval(x); }"))
        py_viols = detect_python_k3_violations("import pickle\ndef load(b):\n    return pickle.loads(b)\n", ["deserialization_reflect"])
        self.assertIn("python_unsafe_deserialization", py_viols)

    def test_rpc_ipc_subpackage_and_facade(self) -> None:
        from hnuhound import rpc_ipc_bridge as rpc_facade
        from hnuhound.rpc_ipc import analyze_cross_process_rpc_ipc
        from hnuhound.rpc_ipc import analyzer, electron_js, helpers, python_rpc

        self.assertIs(rpc_facade.analyze_cross_process_rpc_ipc, analyze_cross_process_rpc_ipc)
        self.assertTrue(callable(helpers._strip_js_comments_keep_lines))
        self.assertTrue(callable(electron_js._extract_ipc_handlers_in_js))
        self.assertTrue(callable(python_rpc._py_dotted))
        self.assertTrue(callable(analyzer.analyze_cross_process_rpc_ipc))
        self.assertEqual(helpers._split_top_args("a, fn(b, c), d"), ["a", "fn(b, c)", "d"])

    def test_score_explanation_and_evidence_attribution(self) -> None:
        from hnuhound.cli import run_preprocess
        from hnuhound.reporting import render_markdown_report
        from hnuhound.scoring import (
            build_score_trace_jsonl_records,
            extract_channel_evidence,
            extract_prior_evidence,
            extract_stage_evidence,
            format_score_explanation,
        )

        self.assertTrue(callable(extract_prior_evidence))
        self.assertTrue(callable(extract_channel_evidence))
        self.assertTrue(callable(extract_stage_evidence))
        self.assertTrue(callable(format_score_explanation))

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "vuln_api.py").write_text(
                "import pickle\n"
                "from flask import Flask, request\n"
                "app = Flask(__name__)\n"
                "@app.route('/load', methods=['POST'])\n"
                "def load_payload():\n"
                "    raw = request.data\n"
                "    return pickle.loads(raw)\n",
                encoding="utf-8",
            )
            res = run_preprocess([root], use_git_churn=False)
            nodes = res["nodes"]
            self.assertGreaterEqual(len(nodes), 1)
            top = nodes[0]
            st = top.context.get("score_trace") or {}
            self.assertTrue(st.get("explanation_summary"))
            self.assertIn("Base", st["explanation_summary"])
            self.assertIsInstance(st.get("score_factors"), list)
            self.assertGreaterEqual(len(st["score_factors"]), 1)

            # Prior event must include concrete signal inputs
            events = st.get("events") or []
            prior_ev = next((e for e in events if e.get("stage") == "prior"), None)
            self.assertIsNotNone(prior_ev)
            self.assertIn("signals", prior_ev.get("evidence", {}))
            self.assertIn("signal_probs", prior_ev.get("evidence", {}))

            # At least one non-prior scorer event must carry concrete evidence + reason
            non_prior_with_ev = [
                e for e in events if e.get("stage") != "prior" and e.get("evidence") and e.get("reason")
            ]
            self.assertGreaterEqual(len(non_prior_with_ev), 1)

            # JSONL records and Markdown report both include score explanations
            recs = build_score_trace_jsonl_records(nodes)
            self.assertTrue(recs[0].get("explanation_summary"))
            self.assertIsInstance(recs[0].get("score_factors"), list)

            md = render_markdown_report(res)
            self.assertIn("Per-Finding Score Explanations", md)

    def test_cross_language_scorer_calibration_and_smt_evidence(self) -> None:
        from hnuhound.cs_security import enrich_interprocedural_callgraph
        from hnuhound.fs_walk import index_sources
        from hnuhound.models import SurfaceNode
        from hnuhound.score_trace import CHANNEL_TO_SCORER, extract_stage_evidence
        from hnuhound.v3_scoring import deduplicate_correlated_llrs

        # 1. call_graph: not_entry_reachable node in an entry-bearing repo never gets positive LLR
        entry = SurfaceNode(
            node_id="e1", language="java", file_path="Main.java", module_name="com.app",
            class_name="Main", method_name="onCreate", start_line=1, end_line=10,
            line_count=10, signals=["exported_entry_lifecycle"], priority_score=55.0,
            snippet="void onCreate() { safeHelper(); }",
        )
        sink = SurfaceNode(
            node_id="s1", language="java", file_path="Sink.java", module_name="com.app",
            class_name="Sink", method_name="writeFile", start_line=1, end_line=10,
            line_count=10, signals=["file_write"], priority_score=85.0,
            snippet="void writeFile(String p) { new FileOutputStream(p); }",
        )
        unreachable_caller = SurfaceNode(
            node_id="u1", language="java", file_path="Dead.java", module_name="com.app",
            class_name="Dead", method_name="unusedHelper", start_line=1, end_line=10,
            line_count=10, signals=["file_write"], priority_score=40.0,
            snippet="void unusedHelper(String p) { writeFile(p); }",
        )
        enrich_interprocedural_callgraph(
            [entry, sink, unreachable_caller],
            entry_node_ids={"e1"},
            apply_direct_score_boost=False,
        )
        self.assertFalse(unreachable_caller.context["call_graph"]["entry_reachable"])
        self.assertLessEqual(unreachable_caller.context["call_graph"]["call_graph_llr"], 0.0)

        # 2. v3_scoring: cap shannon_surprisal and business_app_package on UNPROVEN only
        raw_llrs = {"shannon_surprisal": 0.55, "business_app_package": 0.65}
        eff_unproven, _ = deduplicate_correlated_llrs(raw_llrs, is_unproven=True)
        eff_proven, _ = deduplicate_correlated_llrs(raw_llrs, is_unproven=False)
        self.assertEqual(eff_unproven["shannon_surprisal"], 0.22)
        self.assertEqual(eff_unproven["business_app_package"], 0.22)
        self.assertEqual(eff_proven["shannon_surprisal"], 0.55)
        self.assertEqual(eff_proven["business_app_package"], 0.65)

        # 3. score_trace: business_app_package mapped & smt_z3 list evidence parsed
        self.assertEqual(CHANNEL_TO_SCORER["business_app_package"], "pipeline.app_package_affinity")
        z3_node = SurfaceNode(
            node_id="z1", language="cpp", file_path="parser.cpp", module_name="",
            class_name="Parser", method_name="Load", start_line=1, end_line=10,
            line_count=10, signals=["integer_arith_alloc"], priority_score=82.0,
            snippet="void Load(int n) { malloc(n + 1); }",
            context={
                "smt_z3": [{
                    "check": "smt_bv_alloc_overflow",
                    "result": "SAT",
                    "verdict": "VIOLATED",
                    "expr": "n + 1",
                    "witness": {"n": 4294967295},
                }]
            },
        )
        ev, reason = extract_stage_evidence(z3_node, "smt_z3")
        self.assertIn("smt_bv_alloc_overflow:SAT", reason)
        self.assertIn("n + 1", reason)
        self.assertEqual(ev["checks"][0]["check"], "smt_bv_alloc_overflow")

        # 4. fs_walk: non-prod dirs/files skipped & pure org/apache library auto-recovered
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "docs").mkdir()
            (root / "docs" / "jquery.js").write_text("function f() {}", encoding="utf-8")
            (root / "docs-util").mkdir()
            (root / "docs-util" / "helper.h").write_text("int h() { return 0; }", encoding="utf-8")
            (root / "fuzzing").mkdir()
            (root / "fuzzing" / "fuzz.c").write_text("int f() { return 0; }", encoding="utf-8")
            (root / "public" / "libs").mkdir(parents=True)
            (root / "public" / "libs" / "vendor.js").write_text("var x = 1;", encoding="utf-8")
            (root / "app.iife.js").write_text("(() => {})();", encoding="utf-8")
            (root / "src").mkdir()
            (root / "src" / "main.c").write_text("int main() { return 0; }", encoding="utf-8")
            idx = index_sources(root)
            all_names = [f.name for f in idx.all_source_files]
            self.assertEqual(all_names, ["main.c"])

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            apache_dir = root / "src" / "main" / "java" / "org" / "apache" / "commons" / "io"
            apache_dir.mkdir(parents=True)
            (apache_dir / "FileUtils.java").write_text("package org.apache.commons.io; class FileUtils {}", encoding="utf-8")
            idx_apache = index_sources(root)
            self.assertEqual(len(idx_apache.java_files), 1)
            self.assertEqual(idx_apache.java_files[0].name, "FileUtils.java")

    def test_java_library_serializable_hook_and_file_adapter_rules(self) -> None:
        from hnuhound.math_core.causality import analyze_intra_procedural_causality
        from hnuhound.math_core.logic_k3 import evaluate_hoare_k3_logic

        # 1. Benign Java Serializable field-restoration callback is NOT MANIFEST_VIOLATED
        benign_hook = (
            "private void readObject(final ObjectInputStream in) throws Exception {\n"
            "    this.fileTime = FileTime.from((Instant) in.readObject());\n"
            "}"
        )
        c1 = analyze_intra_procedural_causality(benign_hook, has_external_entry=False)
        v1 = evaluate_hoare_k3_logic(benign_hook, ["deserialization_reflect"], c1, method_name="readObject")
        self.assertNotIn("java_unfiltered_object_deserialization", v1.explicit_violations)

        # 2. Malicious readObject gadget calling Runtime.getRuntime().exec() IS still flagged
        gadget_hook = (
            "private void readObject(ObjectInputStream in) throws Exception {\n"
            "    String cmd = (String) in.readObject();\n"
            "    Runtime.getRuntime().exec(cmd);\n"
            "}"
        )
        c2 = analyze_intra_procedural_causality(gadget_hook, has_external_entry=False)
        v2 = evaluate_hoare_k3_logic(gadget_hook, ["deserialization_reflect"], c2, method_name="readObject")
        self.assertIn("java_unfiltered_object_deserialization", v2.explicit_violations)

        # 3. Direct ObjectInputStream deserialization entry (like Termux FileUtils) IS still flagged
        entry_deser = (
            "public static Object readObj(File f) throws Exception {\n"
            "    ObjectInputStream ois = new ObjectInputStream(new FileInputStream(f));\n"
            "    return ois.readObject();\n"
            "}"
        )
        c3 = analyze_intra_procedural_causality(entry_deser, has_external_entry=False)
        v3 = evaluate_hoare_k3_logic(entry_deser, ["deserialization_reflect"], c3, method_name="readObj")
        self.assertIn("java_unfiltered_object_deserialization", v3.explicit_violations)

    def test_p0_p3_cve_hardening_rules(self) -> None:
        from hnuhound.smt.verifiers import verify_bv_alloc_overflow_z3
        from hnuhound.math_core.causality import analyze_intra_procedural_causality
        from hnuhound.math_core.logic_k3 import evaluate_hoare_k3_logic

        # P0: Java ScriptEngine.eval with `== null` check must be VIOLATED without false mediator_blocked penalty
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            src = root / "src" / "main" / "java" / "org" / "demo" / "ScriptLookup.java"
            src.parent.mkdir(parents=True)
            src.write_text(
                "package org.demo;\n"
                "import javax.script.*;\n"
                "public class ScriptLookup {\n"
                "    public String lookup(String engineName, String script) throws Exception {\n"
                "        ScriptEngine engine = new ScriptEngineManager().getEngineByName(engineName);\n"
                "        if (engine == null) { throw new IllegalArgumentException(); }\n"
                "        return String.valueOf(engine.eval(script));\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            res = run_preprocess(root)
            nodes = [n.to_dict() for n in res["nodes"] if n.method_name == "lookup"]
            self.assertEqual(len(nodes), 1)
            self.assertIn("java_script_engine_eval", (nodes[0].get("logic_verdict") or {}).get("explicit_violations", []))
            self.assertFalse((nodes[0].get("causal_analysis") or {}).get("mediator_blocked", True))
            self.assertGreaterEqual(nodes[0]["priority_score"], 80.0)

        # P1: Go CWE-88 exec.CommandContext("git", args...) without `--` vs patched with `--`
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "git_ops.go").write_text(
                'package ops\n'
                'import ("context"; "os/exec")\n'
                'func CloneVuln(ctx context.Context, url, dst string) error {\n'
                '    args := []string{"clone", url, dst}\n'
                '    return exec.CommandContext(ctx, "git", args...).Run()\n'
                '}\n'
                'func CloneSafe(ctx context.Context, url, dst string) error {\n'
                '    args := []string{"clone", "--", url, dst}\n'
                '    return exec.CommandContext(ctx, "git", args...).Run()\n'
                '}\n',
                encoding="utf-8",
            )
            res = run_preprocess(root)
            by_name = {n.method_name: n.to_dict() for n in res["nodes"]}
            self.assertIn("go_command_arg_injection", (by_name["CloneVuln"].get("logic_verdict") or {}).get("explicit_violations", []))
            self.assertNotIn("go_command_arg_injection", (by_name["CloneSafe"].get("logic_verdict") or {}).get("explicit_violations", []))
            self.assertGreater(by_name["CloneVuln"]["priority_score"], by_name["CloneSafe"]["priority_score"] + 40.0)

        # P2: C 3-arg REALLOC(parser, ptr, bufSize) + ROUND_UP + signed int overflow
        c_code = (
            "static int storeRaw(Parser *parser, Tag *tag) {\n"
            "    while (tag) {\n"
            "        int bufSize;\n"
            "        int nameLen = sizeof(XML_Char) * (tag->name.strLen + 1);\n"
            "        bufSize = nameLen + ROUND_UP(tag->rawNameLength, sizeof(XML_Char));\n"
            "        char *tmp = (char *)REALLOC(parser, tag->buf, bufSize);\n"
            "        if (tmp == NULL) return 0;\n"
            "        tag = tag->parent;\n"
            "    }\n"
            "    return 1;\n"
            "}\n"
        )
        z3_res = verify_bv_alloc_overflow_z3(c_code)
        self.assertIsNotNone(z3_res)
        self.assertEqual(z3_res["result"], "SAT")
        self.assertEqual(z3_res["verdict"], "VIOLATED")

        # P3: PHP 5-arg mail(..., $params) and escapeshellcmd non-sanitizer
        php_mail = (
            "function sendRaw($to, $subj, $body, $hdr, $params) {\n"
            "    $safe = escapeshellcmd($params);\n"
            "    return @mail($to, $subj, $body, $hdr, $safe);\n"
            "}\n"
        )
        c_php = analyze_intra_procedural_causality(php_mail, has_external_entry=False)
        v_php = evaluate_hoare_k3_logic(php_mail, ["command_exec"], c_php, method_name="sendRaw")
        self.assertIn("php_mail_arg_injection", v_php.explicit_violations)
        self.assertEqual(v_php.status, "VIOLATED")

        php_cmd = "function runCmd($arg) { return popen(escapeshellcmd($arg), 'r'); }"
        c_cmd = analyze_intra_procedural_causality(php_cmd, has_external_entry=False)
        v_cmd = evaluate_hoare_k3_logic(php_cmd, ["command_exec"], c_cmd, method_name="runCmd")
        self.assertNotEqual(v_cmd.status, "SATISFIED")


    def test_precision_hardening_strdup_runtime_and_caller_guarded_private_helper(self) -> None:
        from hnuhound.smt.verifiers import verify_bv_alloc_overflow_z3

        # 1. C in-memory strdup-loop `while (s[count++] != 0) {} malloc(count * sizeof(T))` should not fire Z3 SAT
        strdup_c = (
            "static XML_Char *xcsdup(const XML_Char *s) {\n"
            "    int count = 0;\n"
            "    int numBytes;\n"
            "    while (s[count++] != 0) {}\n"
            "    numBytes = count * sizeof(XML_Char);\n"
            "    XML_Char *res = malloc(numBytes);\n"
            "    if (res == NULL) return NULL;\n"
            "    memcpy(res, s, numBytes);\n"
            "    return res;\n"
            "}\n"
        )
        self.assertIsNone(verify_bv_alloc_overflow_z3(strdup_c))

        # 2. Java Runtime.getRuntime().availableProcessors() must not trigger command_exec
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            jf = root / "src" / "main" / "java" / "org" / "demo" / "HwInfo.java"
            jf.parent.mkdir(parents=True)
            jf.write_text(
                "package org.demo;\n"
                "public class HwInfo {\n"
                "    public int cores() { return Runtime.getRuntime().availableProcessors(); }\n"
                "}\n",
                encoding="utf-8",
            )
            res = run_preprocess(root)
            self.assertEqual(len(res["nodes"]), 0)

        # 3. Private internal sink wrapper is demoted when 100% of its callers are SATISFIED,
        #    and stays VIOLATED when a caller is unguarded.
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "MailerSafe.php").write_text(
                "<?php\nclass MailerSafe {\n"
                "  private function mailPassthru($to, $subj, $body, $hdr, $params) {\n"
                "    return @mail($to, $subj, $body, $hdr, $params);\n"
                "  }\n"
                "  protected function mailSend($hdr, $body) {\n"
                "    if (self::isShellSafe($this->Sender)) {\n"
                "      $params = sprintf('-f%s', escapeshellarg($this->Sender));\n"
                "    }\n"
                "    return $this->mailPassthru($to, $subj, $body, $hdr, $params);\n"
                "  }\n"
                "}\n",
                encoding="utf-8",
            )
            res_safe = run_preprocess(root)
            by_safe = {n.method_name: n for n in res_safe["nodes"]}
            self.assertEqual(by_safe["mailSend"].logic_verdict.get("status"), "SATISFIED")
            self.assertEqual(by_safe["mailPassthru"].logic_verdict.get("status"), "SATISFIED")
            self.assertTrue(by_safe["mailPassthru"].context.get("disproof_all_callers_satisfied"))
            self.assertLess(by_safe["mailPassthru"].priority_score, 25.0)


if __name__ == "__main__":
    unittest.main()
