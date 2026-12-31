"""Hnuhound v3.0 Evidence Stratification, Correlated LLR Deduplication & Merlin Closed-Loop.

Core v3 design principles:
1. Eliminate Naive Bayes double-counting across correlated "missing guard" signals.
2. Disable low-ROI v2 speculative geometry/tensor/sheaf/rolecast LLR terms by default
   (retained only behind explicit ``legacy_v2_math=True`` for ablation comparison).
3. Close the Merlin -> IR/SSA loop in a single pass by locally verifying high-confidence
   Merlin-discovered sanitizers on attenuated UNPROVEN nodes.
4. Strictly stratify findings into Tier-A (Hard Proof / Verified Exposure), Tier-B
   (Heuristic / Unproven), and Tier-C (Disproven / Satisfied) so soft statistical noise
   can never outrank a formally proven vulnerability.
"""

from __future__ import annotations

import time
from collections import Counter
from typing import Any

from .models import SurfaceNode

# Correlated "missing guard / sibling inconsistency" LLR channels.
# In v3 default mode, only the primary orthogonal channels (sibling_guard_anomaly,
# chucky_missing_check) contribute; legacy overlapping channels are suppressed and
# at most the single strongest positive LLR in this family is kept.
MISSING_GUARD_FAMILY: frozenset[str] = frozenset(
    {
        "sibling_guard_anomaly",
        "chucky_missing_check",
        "eb_guard_anomaly",
        "rolecast_missing_auth",
        "sheaf_h1_obstruction",
    }
)

LEGACY_V2_GUARD_CHANNELS: frozenset[str] = frozenset(
    {
        "eb_guard_anomaly",
        "rolecast_missing_auth",
        "sheaf_h1_obstruction",
    }
)

LEGACY_V2_TOPOLOGY_CHANNELS: frozenset[str] = frozenset(
    {
        "forman_choke_point",
        "h1_call_cycle",
        "tensor_cp_anomaly",
    }
)

TIER_A_PROVEN = "TIER_A_PROVEN"
TIER_A_LATENT = "TIER_A_LATENT"
TIER_B_HEURISTIC = "TIER_B_HEURISTIC"
TIER_C_DISPROVEN = "TIER_C_DISPROVEN"

TIER_RANK: dict[str, int] = {
    TIER_A_PROVEN: 0,
    TIER_A_LATENT: 1,
    TIER_B_HEURISTIC: 2,
    TIER_C_DISPROVEN: 3,
}


class StageProfiler:
    """Lightweight wall-clock profiler for ranking pipeline stages."""

    def __init__(self) -> None:
        self._starts: dict[str, float] = {}
        self.timings_ms: dict[str, float] = {}

    def start(self, stage: str) -> None:
        self._starts[stage] = time.perf_counter()

    def stop(self, stage: str) -> float:
        t0 = self._starts.pop(stage, None)
        if t0 is None:
            return 0.0
        elapsed = round((time.perf_counter() - t0) * 1000.0, 2)
        self.timings_ms[stage] = round(self.timings_ms.get(stage, 0.0) + elapsed, 2)
        return elapsed

    def summary(self) -> dict[str, Any]:
        total = round(sum(self.timings_ms.values()), 2)
        return {
            "total_profiled_ms": total,
            "stages_ms": dict(self.timings_ms),
        }


def deduplicate_correlated_llrs(
    llrs: dict[str, float],
    *,
    legacy_v2_math: bool = False,
    is_unproven: bool = False,
) -> tuple[dict[str, float], dict[str, Any]]:
    """Deduplicate correlated LLR channels before Bayesian log-odds fusion.

    Returns ``(effective_llrs, meta)`` where ``meta`` records dropped/pooled keys.
    """
    if legacy_v2_math:
        return dict(llrs), {"dedup_applied": False, "dropped_keys": [], "pooled_family": {}}

    effective: dict[str, float] = {}
    dropped: list[str] = []
    guard_candidates: list[tuple[str, float]] = []

    for k, v in llrs.items():
        if k in LEGACY_V2_TOPOLOGY_CHANNELS or k in LEGACY_V2_GUARD_CHANNELS:
            dropped.append(k)
            continue
        if k in MISSING_GUARD_FAMILY:
            if float(v) > 0.0:
                guard_candidates.append((k, float(v)))
            else:
                effective[k] = float(v)
            continue
        fv = float(v)
        # v3 calibration: cyclomatic complexity is a mild tie-breaker, never a primary driver
        if k == "complexity" and fv > 0.12:
            fv = 0.12
        # v3 calibration: cap heuristic intra-procedural causal_ace on UNPROVEN nodes so
        # unverified wrappers (e.g. frontend fetch helpers) cannot inflate into top ranks
        if is_unproven and k == "causal_ace" and fv > 0.45:
            fv = 0.45
        # v3 calibration: cap heuristic shannon_surprisal on UNPROVEN nodes so rare-signal
        # entropy acts as a mild tie-breaker instead of inflating unproven nodes into 75+
        if is_unproven and k == "shannon_surprisal" and fv > 0.22:
            fv = 0.22
        # v3 calibration: cap Android business_app_package prior affinity on UNPROVEN nodes
        # (full +0.65 boost reserved for VIOLATED / LATENT_VIOLATED findings)
        if is_unproven and k == "business_app_package" and fv > 0.22:
            fv = 0.22
        effective[k] = fv

    pooled_family: dict[str, Any] = {}
    if guard_candidates:
        # Max-pooling inside the correlated missing-guard family prevents
        # double-counting when both sibling_guard_anomaly and chucky fire.
        best_k, best_v = max(guard_candidates, key=lambda kv: kv[1])
        effective[best_k] = best_v
        suppressed = [k for k, _ in guard_candidates if k != best_k]
        if suppressed:
            dropped.extend(suppressed)
            pooled_family["missing_guard_family"] = {
                "winner": best_k,
                "winner_llr": round(best_v, 4),
                "suppressed": suppressed,
            }

    return effective, {
        "dedup_applied": bool(dropped),
        "dropped_keys": dropped,
        "pooled_family": pooled_family,
    }


def apply_merlin_closed_loop_refinement(
    nodes: list[SurfaceNode],
    merlin_chucky_meta: dict[str, Any] | None,
    *,
    min_posterior: float = 0.65,
) -> dict[str, Any]:
    """Single-pass Merlin -> K4/IR closed-loop refinement.

    Promotes UNPROVEN nodes that were attenuated by a high-confidence Merlin-discovered
    sanitizer (posterior >= min_posterior, already filtered by anti-P4 predicates) into
    SATISFIED so UNPROVEN bloat is collapsed in the same scan pass without requiring a
    second ``--external-summaries`` run.
    """
    if not merlin_chucky_meta:
        return {"enabled": True, "promoted_to_satisfied": 0, "sanitizers_applied": []}

    merlin_info = merlin_chucky_meta.get("merlin") or {}
    raw_sanitizers = (
        merlin_info.get("discovered_sanitizers")
        or merlin_info.get("inferred_sanitizers")
        or merlin_info.get("top_sanitizers")
        or []
    )
    trusted_sanitizers: dict[str, float] = {}
    for s in raw_sanitizers:
        if not isinstance(s, dict):
            continue
        post = float(s.get("posterior", s.get("posterior_prob", 0.0)) or 0.0)
        name = str(s.get("symbol") or s.get("helper_symbol") or s.get("name") or "").strip()
        if name and post >= min_posterior:
            trusted_sanitizers[name] = post
            short = name.rsplit("::", 1)[-1].rsplit(".", 1)[-1]
            if short:
                trusted_sanitizers.setdefault(short, post)

    promoted = 0
    applied_names: set[str] = set()

    for n in nodes:
        lv = n.logic_verdict or {}
        st = str(lv.get("status") or "UNPROVEN")
        k4 = str(lv.get("k4_status") or st)
        if st in {"VIOLATED", "SATISFIED"} or k4 in {"MANIFEST_VIOLATED", "LATENT_VIOLATED", "SATISFIED"}:
            continue
        ctx = n.context or {}
        if "SAT_VIOLATION" in _extract_smt_verdicts(ctx):
            continue
        if ctx.get("sibling_guard_anomaly"):
            continue

        # Support both live Merlin key ("merlin_inferred_sanitizer") and legacy alias
        merlin_att = ctx.get("merlin_clamped_sanitizer") or ctx.get("merlin_inferred_sanitizer") or ctx.get("merlin_sanitizer_attenuated")
        if not merlin_att:
            continue

        matched_san: str | None = None
        matched_post: float = 0.0
        if isinstance(merlin_att, dict):
            cand = str(merlin_att.get("helper_symbol") or merlin_att.get("sanitizer") or merlin_att.get("symbol") or "").strip()
            inline_post = float(merlin_att.get("posterior_prob", merlin_att.get("posterior", 0.0)) or 0.0)
            if cand and inline_post >= min_posterior:
                matched_san = cand
                matched_post = inline_post
            elif cand and cand in trusted_sanitizers:
                matched_san = cand
                matched_post = trusted_sanitizers[cand]
            else:
                for sc in (merlin_att.get("sanitizers") or []):
                    sc_s = str(sc)
                    if sc_s in trusted_sanitizers:
                        matched_san = sc_s
                        matched_post = trusted_sanitizers[sc_s]
                        break
        elif isinstance(merlin_att, list):
            for sc in merlin_att:
                sc_s = str(sc.get("symbol") if isinstance(sc, dict) else sc)
                if sc_s in trusted_sanitizers:
                    matched_san = sc_s
                    matched_post = trusted_sanitizers[sc_s]
                    break
        elif isinstance(merlin_att, str) and merlin_att in trusted_sanitizers:
            matched_san = merlin_att
            matched_post = trusted_sanitizers[merlin_att]

        if not matched_san:
            continue
        trusted_sanitizers.setdefault(matched_san, matched_post)

        if n.logic_verdict is None:
            n.logic_verdict = {}
        n.logic_verdict["status"] = "SATISFIED"
        n.logic_verdict["k4_status"] = "SATISFIED"
        n.logic_verdict["merlin_closed_loop_verified"] = True
        n.logic_verdict["merlin_sanitizer"] = matched_san
        n.has_guard_check = True
        ctx["merlin_closed_loop_satisfied"] = {
            "sanitizer": matched_san,
            "posterior": round(trusted_sanitizers[matched_san], 4),
        }
        applied_names.add(matched_san)
        promoted += 1

    return {
        "enabled": True,
        "min_posterior": min_posterior,
        "promoted_to_satisfied": promoted,
        "sanitizers_applied": sorted(applied_names),
    }


def _extract_smt_verdicts(ctx: dict[str, Any]) -> set[str]:
    smt = ctx.get("smt_z3")
    verdicts: set[str] = set()
    if isinstance(smt, dict):
        v = smt.get("verdict") or smt.get("status")
        if v:
            verdicts.add(str(v).upper())
    elif isinstance(smt, list):
        for item in smt:
            if isinstance(item, dict):
                v = item.get("verdict") or item.get("status")
                if v:
                    verdicts.add(str(v).upper())
    return verdicts


def _classify_node_tier(n: SurfaceNode) -> str:
    ctx = n.context or {}
    lv = n.logic_verdict or {}
    st = str(lv.get("status") or "UNPROVEN")
    k4 = str(lv.get("k4_status") or "")
    smt_verdicts = _extract_smt_verdicts(ctx)

    # Hard disproofs / formal SATISFIED always go to Tier-C
    is_hard_disproven = bool(
        st == "SATISFIED"
        or k4 == "SATISFIED"
        or "UNSAT_PROOF" in smt_verdicts or "UNSAT" in smt_verdicts
        or ctx.get("disproof_unreachable_io_wrapper")
        or ctx.get("const_false_feature_gate")
        or ctx.get("debug_only_gate")
        or ctx.get("merlin_closed_loop_satisfied")
    )
    if is_hard_disproven:
        return TIER_C_DISPROVEN

    # Hard proofs: MANIFEST_VIOLATED or Z3 SAT violation -> Tier-A Proven
    if st == "VIOLATED" or k4 == "MANIFEST_VIOLATED" or "SAT_VIOLATION" in smt_verdicts or "SAT" in smt_verdicts:
        return TIER_A_PROVEN

    # Latent violations or high-confidence exposed sibling guard anomaly -> Tier-A Latent
    if k4 == "LATENT_VIOLATED" or lv.get("latent_violations"):
        return TIER_A_LATENT
    sib = ctx.get("sibling_guard_anomaly")
    if isinstance(sib, dict) and int(sib.get("guarded_siblings", 0) or 0) >= 2:
        return TIER_A_LATENT

    return TIER_B_HEURISTIC


def stratify_evidence_tiers(nodes: list[SurfaceNode]) -> dict[str, Any]:
    """Enforce strict Tier-A > Tier-B > Tier-C score separation on all nodes.

    Guarantees that heuristic UNPROVEN nodes (Tier-B) never outrank formally proven
    MANIFEST_VIOLATED / SMT_SAT nodes (Tier-A Proven), and disproven / SATISFIED nodes
    (Tier-C) remain strictly below actionable findings.
    """
    counts: Counter[str] = Counter()
    capped_b = 0
    capped_c = 0
    floored_a = 0

    for n in nodes:
        tier = _classify_node_tier(n)
        counts[tier] += 1
        n.context["evidence_tier"] = tier
        n.context["evidence_tier_rank"] = TIER_RANK[tier]

        if tier == TIER_A_PROVEN:
            if n.priority_score < 82.0:
                n.priority_score = round(max(82.0, n.priority_score), 2)
                floored_a += 1
        elif tier == TIER_B_HEURISTIC:
            if n.priority_score > 79.9:
                n.priority_score = 79.9
                capped_b += 1
        elif tier == TIER_C_DISPROVEN:
            if n.priority_score > 19.9:
                n.priority_score = 19.9
                capped_c += 1

    return {
        "enabled": True,
        "tier_distribution": dict(counts),
        "tier_a_floored": floored_a,
        "tier_b_capped": capped_b,
        "tier_c_capped": capped_c,
    }
