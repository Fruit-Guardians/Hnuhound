"""Modular Pipeline Architecture for Hnuhound v3.0."""

from .context import PipelineConfig, PipelineContext
from .registry import ParserRegistry, RegisteredParser, get_default_parser_registry
from .stage import FunctionStage, PipelineRunner, PipelineStage
from .stages import (
    build_default_ranking_pipeline,
    stage_bayesian_calibration,
    stage_chains_stratification_and_finalize,
    stage_cybernetic_cegar_and_smt,
    stage_global_graph_and_disproof,
    stage_ir_ssa_and_shards,
    stage_local_metrics,
    stage_selection_and_compression,
)

__all__ = [
    "FunctionStage",
    "ParserRegistry",
    "PipelineConfig",
    "PipelineContext",
    "PipelineRunner",
    "PipelineStage",
    "RegisteredParser",
    "build_default_ranking_pipeline",
    "get_default_parser_registry",
    "stage_bayesian_calibration",
    "stage_chains_stratification_and_finalize",
    "stage_cybernetic_cegar_and_smt",
    "stage_global_graph_and_disproof",
    "stage_ir_ssa_and_shards",
    "stage_local_metrics",
    "stage_selection_and_compression",
]
