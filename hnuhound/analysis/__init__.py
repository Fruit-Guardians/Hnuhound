"""Hnuhound v3.0 Core Proof, Disproof, Cross-Boundary & Classical AI Analysis Subpackage."""

from ..derived_sinks import discover_derived_sink_wrappers
from ..disproof import (
    attach_evidence_balance,
    compute_infeasibility_disproofs,
    diagnose_false_positives,
    propagate_caller_guards,
)
from ..ir_ssa import run_ir_ssa_multihop_analysis
from ..merlin_chucky_inference import (
    build_merlin_eig_guard_candidates,
    run_merlin_chucky_inference,
)
from ..sibling_guard_anomaly import detect_sibling_guard_anomalies
from ..smt_z3 import refine_nodes_with_z3

__all__ = [
    "attach_evidence_balance",
    "build_merlin_eig_guard_candidates",
    "compute_infeasibility_disproofs",
    "detect_sibling_guard_anomalies",
    "diagnose_false_positives",
    "discover_derived_sink_wrappers",
    "propagate_caller_guards",
    "refine_nodes_with_z3",
    "run_ir_ssa_multihop_analysis",
    "run_merlin_chucky_inference",
]
