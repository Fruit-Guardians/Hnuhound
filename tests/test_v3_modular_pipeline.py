"""Tests for Hnuhound v3.0 modular package architecture, PipelineRunner, ParserRegistry & ablation."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from hnuhound.analysis import refine_nodes_with_z3, run_ir_ssa_multihop_analysis
from hnuhound.cli import render_markdown_report, run_preprocess
from hnuhound.frontends import ParserRegistry, get_default_parser_registry
from hnuhound.pipeline import FunctionStage, PipelineConfig, PipelineContext, PipelineRunner
from hnuhound.reporting import (
    render_exploitability_markdown,
    render_score_attribution_markdown,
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


if __name__ == "__main__":
    unittest.main()
