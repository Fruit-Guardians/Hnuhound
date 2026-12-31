"""Backward-compatible facade for Hnuhound v3.0 modular ranking & verification pipeline.

In v3.0, the monolithic 1,769-line `ranking.py` was decomposed into:
- `hnuhound.ranking_helpers`  — `ModuleShard`, repo sharding, IB slice compression, surprisal, deduplication & gating
- `hnuhound.pipeline.stages`  — 7 composable, profileable `PipelineStage` functions orchestrated by `PipelineRunner`
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .cybernetics import RuntimeObservation
from .models import SurfaceNode
from .pipeline.context import PipelineConfig, PipelineContext
from .pipeline.stage import PipelineRunner
from .pipeline.stages import build_default_ranking_pipeline
from .ranking_helpers import *  # noqa: F401,F403
from .ranking_helpers import ModuleShard
from .score_trace import ScoringHook


def rank_and_enrich_nodes(
    source_root: Path,
    nodes: list[SurfaceNode],
    rel_files: list[str],
    *,
    top_k: int = 200,
    compress_snippets: bool = True,
    max_snippet_lines: int = 100,
    max_chains: int = 50,
    use_submodular_selection: bool = True,
    use_git_churn: bool = True,
    mine_git_features: bool = False,
    feedback: dict[str, Any] | None = None,
    exclude_patterns: list[str] | None = None,
    exclude_feedback: bool = False,
    runtime_observations: list[RuntimeObservation] | None = None,
    prior_belief_state: dict[str, dict[str, Any]] | None = None,
    cegar_rounds: int = 3,
    cegar_max_probes: int = 60,
    use_metadata: bool = True,
    build_paired_dataset: bool = False,
    sort_by: str = "score",
    manifest_package: str = "",
    plugin_mode: bool = False,
    non_exported_classes: set[str] | None = None,
    reachable_only: bool = False,
    base_rate_intercept: float = -1.65,
    external_summaries: dict[str, dict[str, Any]] | None = None,
    auto_eig_second_pass: bool = True,
    threat_model: dict[str, Any] | None = None,
    use_smt: bool = True,
    legacy_v2_math: bool = False,
    scoring_hooks: list[ScoringHook] | None = None,
    disabled_stages: set[str] | frozenset[str] | None = None,
    pipeline_runner: PipelineRunner | None = None,
    al_merlin_clamping: bool = True,
    al_online_calibration: bool = True,
    al_cluster_voi: bool = True,
    al_posthoc_rerank: bool = True,
) -> tuple[list[SurfaceNode], dict[str, ModuleShard], dict[str, Any]]:
    """Enrich, prove, stratify, and rank vulnerability candidates via the modular v3 PipelineRunner."""
    cfg = PipelineConfig(
        top_k=top_k,
        compress_snippets=compress_snippets,
        max_snippet_lines=max_snippet_lines,
        max_chains=max_chains,
        use_submodular_selection=use_submodular_selection,
        use_git_churn=use_git_churn,
        mine_git_features=mine_git_features,
        feedback=feedback,
        exclude_patterns=exclude_patterns,
        exclude_feedback=exclude_feedback,
        runtime_observations=runtime_observations,
        prior_belief_state=prior_belief_state,
        cegar_rounds=cegar_rounds,
        cegar_max_probes=cegar_max_probes,
        use_metadata=use_metadata,
        build_paired_dataset=build_paired_dataset,
        sort_by=sort_by,
        manifest_package=manifest_package,
        plugin_mode=plugin_mode,
        non_exported_classes=non_exported_classes,
        reachable_only=reachable_only,
        base_rate_intercept=base_rate_intercept,
        external_summaries=external_summaries,
        auto_eig_second_pass=auto_eig_second_pass,
        threat_model=threat_model,
        use_smt=use_smt,
        legacy_v2_math=legacy_v2_math,
        disabled_stages=frozenset(disabled_stages or ()),
        scoring_hooks=list(scoring_hooks or ()),
        al_merlin_clamping=al_merlin_clamping,
        al_online_calibration=al_online_calibration,
        al_cluster_voi=al_cluster_voi,
        al_posthoc_rerank=al_posthoc_rerank,
    )
    ctx = PipelineContext(
        source_root=source_root,
        nodes=nodes,
        rel_files=rel_files,
        config=cfg,
    )
    runner = pipeline_runner if pipeline_runner is not None else build_default_ranking_pipeline()
    runner.execute(ctx)
    # Refresh final stage timing & execution status after PipelineRunner stops the last stage.
    ctx.meta["pipeline_profile"] = ctx.profiler.summary()
    ctx.meta["stage_status"] = dict(ctx.stage_status)
    return ctx.ordered_nodes, ctx.shards, ctx.meta


__all__ = [k for k in list(globals()) if not k.startswith("__")]
