"""Hnuhound v3.0 Scoring, Stratification, Traceability & Exploitability Subpackage."""

from ..exploitability import synthesize_exploitability_profiles
from ..score_trace import (
    CHANNEL_TO_SCORER,
    ScoreEvent,
    ScoreLedger,
    ScoringHook,
    build_score_trace_jsonl_records,
    extract_channel_evidence,
    extract_prior_evidence,
    extract_stage_evidence,
    format_score_explanation,
)
from ..v3_scoring import (
    LEGACY_V2_GUARD_CHANNELS,
    LEGACY_V2_TOPOLOGY_CHANNELS,
    MISSING_GUARD_FAMILY,
    TIER_A_LATENT,
    TIER_A_PROVEN,
    TIER_B_HEURISTIC,
    TIER_C_DISPROVEN,
    TIER_RANK,
    StageProfiler,
    apply_merlin_closed_loop_refinement,
    deduplicate_correlated_llrs,
    stratify_evidence_tiers,
)

__all__ = [
    "CHANNEL_TO_SCORER",
    "LEGACY_V2_GUARD_CHANNELS",
    "LEGACY_V2_TOPOLOGY_CHANNELS",
    "MISSING_GUARD_FAMILY",
    "ScoreEvent",
    "ScoreLedger",
    "ScoringHook",
    "StageProfiler",
    "TIER_A_LATENT",
    "TIER_A_PROVEN",
    "TIER_B_HEURISTIC",
    "TIER_C_DISPROVEN",
    "TIER_RANK",
    "apply_merlin_closed_loop_refinement",
    "build_score_trace_jsonl_records",
    "extract_channel_evidence",
    "extract_prior_evidence",
    "extract_stage_evidence",
    "format_score_explanation",
    "deduplicate_correlated_llrs",
    "stratify_evidence_tiers",
    "synthesize_exploitability_profiles",
]
