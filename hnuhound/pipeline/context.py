"""Typed configuration and shared execution context for the v3 modular pipeline."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..models import SurfaceNode
from ..score_trace import ScoreLedger, ScoringHook
from ..v3_scoring import StageProfiler


@dataclass
class PipelineConfig:
    """Immutable-style configuration knobs for a single pipeline execution."""

    top_k: int = 200
    compress_snippets: bool = True
    max_snippet_lines: int = 100
    max_chains: int = 50
    use_submodular_selection: bool = True
    use_git_churn: bool = True
    mine_git_features: bool = False
    feedback: dict[str, Any] | None = None
    exclude_patterns: list[str] | None = None
    exclude_feedback: bool = False
    runtime_observations: list[Any] | None = None
    prior_belief_state: dict[str, dict[str, Any]] | None = None
    cegar_rounds: int = 3
    cegar_max_probes: int = 60
    use_metadata: bool = True
    build_paired_dataset: bool = False
    sort_by: str = "score"
    manifest_package: str = ""
    plugin_mode: bool = False
    non_exported_classes: set[str] | None = None
    reachable_only: bool = False
    base_rate_intercept: float = -1.65
    external_summaries: dict[str, dict[str, Any]] | None = None
    auto_eig_second_pass: bool = True
    threat_model: dict[str, Any] | None = None
    use_smt: bool = True
    legacy_v2_math: bool = False
    disabled_stages: frozenset[str] = field(default_factory=frozenset)
    scoring_hooks: list[ScoringHook] = field(default_factory=list)
    al_merlin_clamping: bool = True
    al_online_calibration: bool = True
    al_cluster_voi: bool = True
    al_posthoc_rerank: bool = True


@dataclass
class PipelineContext:
    """Mutable state container passed cleanly between modular PipelineStages."""

    source_root: Path
    nodes: list[SurfaceNode]
    rel_files: list[str]
    config: PipelineConfig = field(default_factory=PipelineConfig)
    shards: dict[str, Any] = field(default_factory=dict)
    all_nodes_for_chains: list[SurfaceNode] = field(default_factory=list)
    directed_edges: list[tuple[str, str]] = field(default_factory=list)
    llr_by_node: dict[str, dict[str, float]] = field(default_factory=dict)
    entry_node_ids: set[str] = field(default_factory=set)
    symbol_table: Any = None
    ir_ssa_res: dict[str, Any] = field(default_factory=dict)
    ordered_nodes: list[SurfaceNode] = field(default_factory=list)
    profiler: StageProfiler = field(default_factory=StageProfiler)
    score_ledger: ScoreLedger = field(default_factory=ScoreLedger)
    meta: dict[str, Any] = field(default_factory=dict)
    stage_status: dict[str, str] = field(default_factory=dict)
    state: dict[str, Any] = field(default_factory=dict)
