"""Per-node Score Attribution, Traceability Ledger & Extensible Scoring Hook Interface (v3.0).

Answers the core audit question for every True Positive and False Positive:
    "Which scoring function added (or subtracted) the most points to this function,
     and how did each pipeline stage move its score from prior to final rank?"

Also defines the `ScoringHook` protocol so future analyzers/scorers can plug into
`rank_and_enrich_nodes(..., scoring_hooks=[...])` with automatic score-delta tracing.
"""

from __future__ import annotations

import math
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Any, Protocol, runtime_checkable

from .models import SurfaceNode

# Canonical mapping from LLR channel key -> owning scorer function/module
CHANNEL_TO_SCORER: dict[str, str] = {
    "hoare_k3": "math_theory.evaluate_hoare_k3_logic / ir_ssa",
    "ir_ssa": "ir_ssa.run_ir_ssa_multihop_analysis",
    "call_graph": "symbol_table.call_graph_reachability",
    "caller_guarded": "disproof.propagate_caller_guards",
    "unreachable_io_wrapper": "disproof.unreachable_io_wrapper",
    "all_callers_constant_args": "disproof.compute_infeasibility_disproofs",
    "const_false_feature_gate": "disproof.compute_infeasibility_disproofs",
    "debug_only_gate": "disproof.compute_infeasibility_disproofs",
    "opt_in_config_gated": "ranking._demote_opt_in_config_gated_nodes",
    "sibling_guard_anomaly": "sibling_guard_anomaly.detect_sibling_guard_anomalies",
    "merlin_sanitizer": "merlin_chucky_inference.merlin_bp",
    "merlin_inferred_sanitizer": "merlin_chucky_inference.merlin_bp",
    "merlin_sink_wrapper": "merlin_chucky_inference.merlin_bp",
    "complexity": "cs_security.cyclomatic_complexity",
    "causal_ace": "math_theory.intra_procedural_causal_ace",
    "iris_private_guard": "geometry_tensor.iris_private_guard",
    "constant_callers": "disproof.constant_callers",
    "merlin_source": "merlin_chucky_inference.merlin_bp",
    "merlin_sink": "merlin_chucky_inference.merlin_bp",
    "chucky_missing_check": "merlin_chucky_inference.chucky_anomaly",
    "shannon_surprisal": "ranking.compute_node_surprisal_bonuses",
    "eb_guard_anomaly": "math_theory.empirical_bayes_guard_inconsistency",
    "rolecast_missing_auth": "math_theory.analyze_rolecast_consistency",
    "forman_choke_point": "geometry_tensor.compute_forman_ricci_curvature",
    "h1_call_cycle": "geometry_tensor.find_h1_call_cycles",
    "tensor_cp_anomaly": "geometry_tensor.compute_cp_tensor_anomalies",
    "sheaf_h1_obstruction": "geometry_tensor.compute_sheaf_h1_obstructions",
    "field_taint_flow": "symbol_table.field_taint_flow",
    "indirect_js_bridge": "android_flows.analyze_indirect_js_bridges",
    "shared_prefs_taint_flow": "android_flows.analyze_shared_preferences_flows",
    "cross_component_intent_flow": "android_flows.analyze_cross_component_intent_and_webview_flows",
    "minified_third_party_sdk": "ranking.minified_third_party_sdk_penalty",
    "git_churn": "feature_miner.compute_git_churn_prior",
    "learned_git_prior": "feature_miner.mine_git_fix_features",
}


def _sigmoid_100(logit: float) -> float:
    clamped = max(-30.0, min(30.0, logit))
    return 100.0 / (1.0 + math.exp(-clamped))


@dataclass(slots=True)
class ScoreEvent:
    """Single traceable score mutation event on a SurfaceNode."""

    stage: str
    scorer: str
    channel: str
    delta_score: float
    delta_llr: float | None = None
    before_score: float | None = None
    after_score: float | None = None
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "stage": self.stage,
            "scorer": self.scorer,
            "channel": self.channel,
            "delta_score": round(self.delta_score, 3),
        }
        if self.delta_llr is not None:
            d["delta_llr"] = round(self.delta_llr, 4)
        if self.before_score is not None:
            d["before_score"] = round(self.before_score, 2)
        if self.after_score is not None:
            d["after_score"] = round(self.after_score, 2)
        if self.reason:
            d["reason"] = self.reason
        return d


@runtime_checkable
class ScoringHook(Protocol):
    """Extensible plugin interface for future v3 scoring / disproof / AI stages.

    Implementations receive the live node list and shared pipeline context dict,
    mutate ``priority_score`` / ``logic_verdict`` / ``context``, and have their
    exact per-node score deltas automatically recorded by ``ScoreLedger``.
    """

    name: str

    def apply(self, nodes: list[SurfaceNode], pipeline_ctx: dict[str, Any]) -> dict[str, Any] | None:
        ...


class ScoreLedger:
    """Per-node traceable score attribution ledger across the entire pipeline."""

    def __init__(self) -> None:
        self._events: dict[str, list[ScoreEvent]] = defaultdict(list)
        self._base_scores: dict[str, float] = {}
        self._suppressed: dict[str, list[str]] = {}

    def record_bayesian_llr(
        self,
        node: SurfaceNode,
        *,
        prior_probability: float,
        eff_llrs: dict[str, float],
        base_rate_intercept: float,
        final_score: float,
        dropped_keys: list[str] | None = None,
    ) -> None:
        """Attribute exact 0-100 score delta to each LLR channel via leave-one-out marginals."""
        p = max(1e-6, min(1.0 - 1e-6, float(prior_probability)))
        prior_logit = math.log(p / (1.0 - p)) + float(base_rate_intercept)
        base_score = _sigmoid_100(prior_logit)
        self._base_scores[node.node_id] = round(base_score, 2)
        if dropped_keys:
            self._suppressed[node.node_id] = list(dropped_keys)

        self._events[node.node_id].append(
            ScoreEvent(
                stage="prior",
                scorer="math_theory.noisy_or_probability",
                channel="prior_base_rate",
                delta_score=round(base_score, 3),
                before_score=0.0,
                after_score=round(base_score, 2),
                reason=f"prior_p={p:.3f},intercept={base_rate_intercept:.2f}",
            )
        )

        if not eff_llrs:
            return

        total_llr = sum(float(v) for v in eff_llrs.values())
        total_delta = float(final_score) - base_score
        # Compute leave-one-out marginal contributions and rescale proportionally so
        # they sum cleanly to total_delta (additive Shapley-like attribution).
        full_logit = prior_logit + total_llr
        raw_marginals: list[tuple[str, float, float]] = []
        for ch, val in eff_llrs.items():
            fv = float(val)
            if abs(fv) < 1e-9:
                continue
            without = _sigmoid_100(full_logit - fv)
            marg = float(final_score) - without
            raw_marginals.append((ch, fv, marg))

        sum_marg = sum(m for _, _, m in raw_marginals)
        scale = (total_delta / sum_marg) if abs(sum_marg) > 1e-6 else 1.0

        for ch, fv, marg in raw_marginals:
            attr_delta = marg * scale if abs(sum_marg) > 1e-6 else marg
            scorer_name = CHANNEL_TO_SCORER.get(ch, f"llr.{ch}")
            self._events[node.node_id].append(
                ScoreEvent(
                    stage="bayesian_llr",
                    scorer=scorer_name,
                    channel=ch,
                    delta_score=round(attr_delta, 3),
                    delta_llr=round(fv, 4),
                )
            )

    def record_stage_delta(
        self,
        nodes: list[SurfaceNode],
        *,
        stage: str,
        scorer: str,
        before_scores: dict[str, float],
        reason: str = "",
        min_abs_delta: float = 0.05,
    ) -> int:
        """Diff node scores before/after any post-Bayesian stage and log non-zero mutations."""
        changed = 0
        for n in nodes:
            b = before_scores.get(n.node_id)
            if b is None:
                continue
            a = float(n.priority_score)
            delta = a - b
            if abs(delta) >= min_abs_delta:
                self._events[n.node_id].append(
                    ScoreEvent(
                        stage=stage,
                        scorer=scorer,
                        channel=stage,
                        delta_score=round(delta, 3),
                        before_score=round(b, 2),
                        after_score=round(a, 2),
                        reason=reason,
                    )
                )
                changed += 1
        return changed

    def snapshot_scores(self, nodes: list[SurfaceNode]) -> dict[str, float]:
        return {n.node_id: float(n.priority_score) for n in nodes}

    def attach_to_nodes(self, nodes: list[SurfaceNode]) -> dict[str, Any]:
        """Attach `score_trace` dict to every node and return repo-wide attribution summary."""
        top_pos_counter: Counter[str] = Counter()
        top_neg_counter: Counter[str] = Counter()
        pos_mass_by_scorer: dict[str, float] = defaultdict(float)
        neg_mass_by_scorer: dict[str, float] = defaultdict(float)
        tier_top_scorers: dict[str, Counter[str]] = defaultdict(Counter)

        for n in nodes:
            evs = self._events.get(n.node_id, [])
            # Exclude initial prior baseline when finding which scorer *added* the most
            non_prior = [e for e in evs if e.stage != "prior"]
            pos_evs = [e for e in non_prior if e.delta_score > 0.0]
            neg_evs = [e for e in non_prior if e.delta_score < 0.0]

            top_pos = max(pos_evs, key=lambda e: e.delta_score) if pos_evs else None
            top_neg = min(neg_evs, key=lambda e: e.delta_score) if neg_evs else None

            tier = str((n.context or {}).get("evidence_tier") or "UNKNOWN")
            if top_pos is not None:
                top_pos_counter[top_pos.scorer] += 1
                tier_top_scorers[tier][top_pos.scorer] += 1
            if top_neg is not None:
                top_neg_counter[top_neg.scorer] += 1

            for e in non_prior:
                if e.delta_score > 0:
                    pos_mass_by_scorer[e.scorer] += e.delta_score
                elif e.delta_score < 0:
                    neg_mass_by_scorer[e.scorer] += e.delta_score

            n.context["score_trace"] = {
                "base_score": self._base_scores.get(n.node_id, 0.0),
                "final_score": round(float(n.priority_score), 2),
                "top_positive_scorer": top_pos.to_dict() if top_pos else None,
                "top_negative_scorer": top_neg.to_dict() if top_neg else None,
                "suppressed_channels": self._suppressed.get(n.node_id, []),
                "events": [e.to_dict() for e in evs],
            }

        return {
            "enabled": True,
            "nodes_traced": len(nodes),
            "top_positive_driver_counts": dict(top_pos_counter.most_common(12)),
            "top_negative_driver_counts": dict(top_neg_counter.most_common(12)),
            "total_positive_score_mass": {
                k: round(v, 2)
                for k, v in sorted(pos_mass_by_scorer.items(), key=lambda kv: -kv[1])[:12]
            },
            "total_negative_score_mass": {
                k: round(v, 2)
                for k, v in sorted(neg_mass_by_scorer.items(), key=lambda kv: kv[1])[:12]
            },
            "top_positive_by_tier": {
                t: dict(c.most_common(6)) for t, c in tier_top_scorers.items()
            },
        }


def build_score_trace_jsonl_records(nodes: list[SurfaceNode]) -> list[dict[str, Any]]:
    """Build compact per-node JSONL records for offline TP/FP scorer attribution analysis."""
    records: list[dict[str, Any]] = []
    for n in nodes:
        ctx = n.context or {}
        st = ctx.get("score_trace") or {}
        lv = n.logic_verdict or {}
        records.append(
            {
                "node_id": n.node_id,
                "file_path": n.file_path,
                "symbol": f"{n.class_name}::{n.method_name}" if n.class_name else n.method_name,
                "language": n.language,
                "k4_status": lv.get("k4_status") or lv.get("status", "UNPROVEN"),
                "evidence_tier": ctx.get("evidence_tier", "UNKNOWN"),
                "final_score": round(float(n.priority_score), 2),
                "top_positive_scorer": st.get("top_positive_scorer"),
                "top_negative_scorer": st.get("top_negative_scorer"),
                "suppressed_channels": st.get("suppressed_channels", []),
                "events": st.get("events", []),
            }
        )
    return records
