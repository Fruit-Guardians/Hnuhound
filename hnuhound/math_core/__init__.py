"""Modular mathematical foundations package (`hnuhound.math_core`).

Decomposed from the legacy `hnuhound/math_theory.py` monolith into five focused modules:
- `information`: Shannon entropy, structural entropy, and 2D dependency coupling.
- `probability`: Signal priors, impact/risk scoring, Noisy-OR, and Empirical Bayes.
- `causality`: Intra-procedural structural causal model (SCM) and counterfactual ACE.
- `logic_k3`: Hoare preconditions and Kleene three-valued (K3) rule evaluation.
- `game_measure`: RoleCast, Shapley, Stackelberg, Radon-Nikodym, CELF, IB slicing, and file risk.
"""

from __future__ import annotations

from .causality import CausalReport, analyze_intra_procedural_causality
from .game_measure import (
    FileRiskSummary,
    StackelbergAllocation,
    analyze_rolecast_consistency,
    celf_submodular_select,
    compute_file_risk_rankings,
    compute_radon_nikodym_density,
    exact_noisy_or_shapley,
    extract_backward_dependency_lines,
    solve_stackelberg_allocation,
)
from .information import (
    ShardCoupling,
    code_structural_entropy,
    compute_structural_entropy_couplings,
    delta_2d_structural_entropy,
    shannon_entropy,
)
from .logic_k3 import (
    LogicVerdict,
    evaluate_hoare_k3_logic,
    is_xxe_dom_create_only,
)
from .probability import (
    SIGNAL_IMPACT,
    SIGNAL_PROBS,
    VIOLATION_IMPACT,
    bayesian_log_odds_update,
    compute_impact_and_risk_scores,
    empirical_bayes_guard_inconsistency,
    estimate_empirical_bayes_guard_prior,
    log_odds_to_prob,
    noisy_or_probability,
    prob_to_log_odds,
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
