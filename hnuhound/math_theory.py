"""Backward-compatible facade for the modular `hnuhound.math_core` package.

The mathematical foundations implementation has been decomposed into `hnuhound/math_core/`:
- `hnuhound/math_core/information.py`
- `hnuhound/math_core/probability.py`
- `hnuhound/math_core/causality.py`
- `hnuhound/math_core/logic_k3.py`
- `hnuhound/math_core/game_measure.py`
"""

from __future__ import annotations

from .math_core import (
    CausalReport,
    FileRiskSummary,
    LogicVerdict,
    SIGNAL_IMPACT,
    SIGNAL_PROBS,
    ShardCoupling,
    StackelbergAllocation,
    VIOLATION_IMPACT,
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

__all__ = [
    "CausalReport",
    "FileRiskSummary",
    "LogicVerdict",
    "SIGNAL_IMPACT",
    "SIGNAL_PROBS",
    "ShardCoupling",
    "StackelbergAllocation",
    "VIOLATION_IMPACT",
    "analyze_intra_procedural_causality",
    "analyze_rolecast_consistency",
    "bayesian_log_odds_update",
    "celf_submodular_select",
    "code_structural_entropy",
    "compute_file_risk_rankings",
    "compute_impact_and_risk_scores",
    "compute_radon_nikodym_density",
    "compute_structural_entropy_couplings",
    "delta_2d_structural_entropy",
    "empirical_bayes_guard_inconsistency",
    "estimate_empirical_bayes_guard_prior",
    "evaluate_hoare_k3_logic",
    "exact_noisy_or_shapley",
    "extract_backward_dependency_lines",
    "is_xxe_dom_create_only",
    "log_odds_to_prob",
    "noisy_or_probability",
    "prob_to_log_odds",
    "shannon_entropy",
    "solve_stackelberg_allocation",
]
