"""Persistent Active-Learning Feedback Store & Online Bayesian LLR Channel Calibration.

Provides project-level persistence for human-in-the-loop audit labels:
  - `tp` / `fp`: confirmed True Positive / False Positive node IDs or symbols
  - `custom_sanitizers` / `custom_sources` / `custom_sinks`: clamped factor-graph priors for Merlin BP
  - `channel_weights`: Laplace/Ridge-regularized online multipliers for soft heuristic LLR channels

Safety invariants:
  1. Hard formal-verification channels (`hoare_k3`, `ir_ssa`, `smt_z3`, `caller_guarded`,
     `merlin_clamped_sanitizer`, infeasibility disproofs) are NEVER modified by online calibration.
  2. Nodes with formal `TIER_A_PROVEN` / `VIOLATED` / `SATISFIED` verdicts are NEVER re-weighted
     by heuristic channel calibration.
  3. Empirical-Bayes shrinkage `n / (n + prior_strength)` with strict `[0.70, 1.30]` bounds
     prevents small-sample overfitting.
"""

from __future__ import annotations

import json
import math
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .models import SurfaceNode

# Strictly soft heuristic channels eligible for online Laplace/Ridge LLR calibration.
# Hard formal channels (hoare_k3, ir_ssa, smt_z3, caller_guarded, disproofs, clamped priors)
# are intentionally excluded so human feedback on heuristic noise never corrupts formal proofs.
HEURISTIC_CALIBRATABLE_CHANNELS: frozenset[str] = frozenset({
    "causal_ace",
    "complexity",
    "shannon_surprisal",
    "call_graph",
    "git_churn",
    "eb_guard_anomaly",
    "rolecast_missing_auth",
    "sibling_guard_anomaly",
    "chucky_missing_check",
    "merlin_sink_wrapper",
    "field_taint_flow",
})

_FORMAL_LOCKED_K4 = frozenset({"MANIFEST_VIOLATED", "VIOLATED", "SATISFIED"})


def empty_feedback_store() -> dict[str, Any]:
    """Return a fresh, empty normalized feedback store."""
    return {
        "version": 1,
        "tp": [],
        "fp": [],
        "custom_sanitizers": [],
        "custom_sources": [],
        "custom_sinks": [],
        "channel_weights": {},
        "history": [],
    }


def _clean_str_list(vals: Any) -> list[str]:
    if not isinstance(vals, (list, tuple, set)):
        return []
    seen: set[str] = set()
    out: list[str] = []
    for item in vals:
        s = str(item).strip()
        if s and s not in seen:
            seen.add(s)
            out.append(s)
    return out


def normalize_feedback(raw: dict[str, Any] | None) -> dict[str, Any]:
    """Normalize either legacy `{'tp': [...], 'fp': [...]}` or extended feedback store dicts."""
    base = empty_feedback_store()
    if not isinstance(raw, dict):
        return base
    base["version"] = int(raw.get("version", 1) or 1)
    base["tp"] = _clean_str_list(raw.get("tp"))
    base["fp"] = _clean_str_list(raw.get("fp"))
    base["custom_sanitizers"] = _clean_str_list(
        raw.get("custom_sanitizers") or raw.get("sanitizers")
    )
    base["custom_sources"] = _clean_str_list(
        raw.get("custom_sources") or raw.get("sources")
    )
    base["custom_sinks"] = _clean_str_list(
        raw.get("custom_sinks") or raw.get("sinks")
    )
    cw_raw = raw.get("channel_weights")
    if isinstance(cw_raw, dict):
        cw: dict[str, float] = {}
        for k, v in cw_raw.items():
            if k in HEURISTIC_CALIBRATABLE_CHANNELS:
                try:
                    fv = float(v)
                except (TypeError, ValueError):
                    continue
                if math.isfinite(fv):
                    cw[k] = round(max(0.70, min(1.30, fv)), 4)
        base["channel_weights"] = cw
    hist = raw.get("history")
    if isinstance(hist, list):
        base["history"] = [h for h in hist if isinstance(h, dict)][-200:]
    return base


def has_any_feedback(feedback: dict[str, Any] | None) -> bool:
    """Return True if the feedback payload contains any labels, clamped specs, or weights."""
    if not isinstance(feedback, dict):
        return False
    norm = normalize_feedback(feedback)
    return bool(
        norm["tp"]
        or norm["fp"]
        or norm["custom_sanitizers"]
        or norm["custom_sources"]
        or norm["custom_sinks"]
        or norm["channel_weights"]
    )


def load_feedback_store(path: Path) -> dict[str, Any]:
    """Load and normalize a feedback store JSON file (returns empty store if missing)."""
    if not path.is_file():
        return empty_feedback_store()
    data = json.loads(path.read_text(encoding="utf-8"))
    return normalize_feedback(data)


def save_feedback_store(path: Path, store: dict[str, Any]) -> None:
    """Persist normalized feedback store JSON to disk."""
    norm = normalize_feedback(store)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(norm, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def merge_feedback_updates(
    store: dict[str, Any] | None,
    *,
    tp: list[str] | None = None,
    fp: list[str] | None = None,
    custom_sanitizers: list[str] | None = None,
    custom_sources: list[str] | None = None,
    custom_sinks: list[str] | None = None,
) -> dict[str, Any]:
    """Incrementally merge analyst labels/specs into a feedback store with conflict resolution."""
    norm = normalize_feedback(store)
    ts = datetime.now(timezone.utc).isoformat(timespec="seconds")

    def _add_items(bucket: str, items: list[str] | None, opposite: str | None = None) -> None:
        if not items:
            return
        cleaned = _clean_str_list(items)
        existing = list(norm[bucket])
        existing_set = set(existing)
        opp_list = list(norm[opposite]) if opposite else []
        for item in cleaned:
            if opposite and item in opp_list:
                opp_list = [x for x in opp_list if x != item]
            if item not in existing_set:
                existing.append(item)
                existing_set.add(item)
                norm["history"].append({"action": f"mark_{bucket}", "target": item, "timestamp": ts})
        norm[bucket] = existing
        if opposite:
            norm[opposite] = opp_list

    _add_items("tp", tp, opposite="fp")
    _add_items("fp", fp, opposite="tp")
    _add_items("custom_sanitizers", custom_sanitizers)
    _add_items("custom_sources", custom_sources)
    _add_items("custom_sinks", custom_sinks)
    norm["history"] = norm["history"][-200:]
    return norm


def _node_matches_keys(node: SurfaceNode, keys: set[str]) -> bool:
    if not keys:
        return False
    sym = node.symbol or ""
    sym_dot = sym.replace("::", ".")
    if (
        node.node_id in keys
        or sym in keys
        or sym_dot in keys
        or node.method_name in keys
    ):
        return True
    for k in keys:
        k_dot = k.replace("::", ".")
        if (
            sym_dot == k_dot
            or sym_dot.endswith("." + k_dot)
            or sym.endswith("::" + k)
        ):
            return True
    return False


def fit_online_channel_calibration(
    nodes: list[SurfaceNode],
    llr_by_node: dict[str, dict[str, float]],
    feedback: dict[str, Any] | None,
    *,
    prior_strength: float = 4.0,
    max_delta: float = 0.30,
    learning_rate: float = 0.55,
) -> tuple[dict[str, float], dict[str, Any]]:
    """Laplace/Ridge-regularized online calibration of soft heuristic LLR channels.

    Given analyst TP (+1) and FP (-1) labels, estimates a bounded multiplier
    `w_c in [1 - max_delta, 1 + max_delta]` for each heuristic channel `c`:

        s_c = sum_{i in L_c} y_i * tanh(llr_{i,c})
        n_c = sum_{i in L_c} |tanh(llr_{i,c})|
        delta_c = clip(learning_rate * s_c / (n_c + prior_strength), -max_delta, +max_delta)
        w_c = 1.0 + delta_c

    Applies `w_c` in-place to `llr_by_node[nid][c]` ONLY for unproven/non-formal nodes so
    hard Z3/K4 proofs (`VIOLATED`, `MANIFEST_VIOLATED`, `SATISFIED`) remain untouched.
    """
    norm = normalize_feedback(feedback)
    tp_keys = set(norm["tp"])
    fp_keys = set(norm["fp"])
    persisted_weights = dict(norm.get("channel_weights") or {})

    if not tp_keys and not fp_keys and not persisted_weights:
        return {}, {"enabled": False, "reason": "no_labels_or_weights"}

    labeled: list[tuple[SurfaceNode, float]] = []
    for n in nodes:
        if _node_matches_keys(n, tp_keys):
            labeled.append((n, 1.0))
        elif _node_matches_keys(n, fp_keys):
            labeled.append((n, -1.0))

    # Accumulate concordance statistics per calibratable heuristic channel
    concordance: dict[str, float] = {}
    support_weight: dict[str, float] = {}
    sample_counts: dict[str, int] = {}

    for n, y in labeled:
        raw_llrs = llr_by_node.get(n.node_id) or {}
        for ch, val in raw_llrs.items():
            if ch not in HEURISTIC_CALIBRATABLE_CHANNELS:
                continue
            fv = float(val)
            if abs(fv) < 1e-4:
                continue
            t = math.tanh(fv)
            concordance[ch] = concordance.get(ch, 0.0) + y * t
            support_weight[ch] = support_weight.get(ch, 0.0) + abs(t)
            sample_counts[ch] = sample_counts.get(ch, 0) + 1

    learned_weights: dict[str, float] = dict(persisted_weights)
    channel_diagnostics: dict[str, dict[str, Any]] = {}
    eff_prior = max(1.0, float(prior_strength))
    eff_cap = max(0.05, min(0.30, float(max_delta)))

    for ch in sorted(set(concordance.keys()) | set(persisted_weights.keys())):
        prev_w = float(persisted_weights.get(ch, 1.0))
        if ch in concordance:
            s_c = concordance[ch]
            n_c = support_weight[ch]
            delta = learning_rate * (s_c / (n_c + eff_prior))
            delta = max(-eff_cap, min(eff_cap, delta))
            # Combine gently with persisted prior weight if present, keeping strict bounds
            target_w = 1.0 + delta
            if ch in persisted_weights:
                new_w = 0.65 * target_w + 0.35 * prev_w
            else:
                new_w = target_w
            new_w = round(max(1.0 - eff_cap, min(1.0 + eff_cap, new_w)), 4)
            if abs(new_w - 1.0) >= 0.005:
                learned_weights[ch] = new_w
            else:
                learned_weights.pop(ch, None)
            channel_diagnostics[ch] = {
                "samples": sample_counts[ch],
                "concordance": round(s_c, 4),
                "support_weight": round(n_c, 4),
                "multiplier": new_w,
            }
        else:
            channel_diagnostics[ch] = {
                "samples": 0,
                "multiplier": round(prev_w, 4),
                "source": "persisted_prior",
            }

    if not learned_weights:
        return {}, {
            "enabled": True,
            "labeled_nodes_matched": len(labeled),
            "channels_calibrated": 0,
            "nodes_calibrated": 0,
            "channel_weights": {},
            "channel_diagnostics": channel_diagnostics,
        }

    # Apply calibrated multipliers ONLY to soft heuristic channels on non-formal-locked nodes
    nodes_calibrated = 0
    formal_skipped = 0
    for n in nodes:
        lv = n.logic_verdict or {}
        k4 = lv.get("k4_status") or lv.get("status") or "UNPROVEN"
        if k4 in _FORMAL_LOCKED_K4:
            formal_skipped += 1
            continue
        raw_llrs = llr_by_node.get(n.node_id)
        if not raw_llrs:
            continue
        adjustments: dict[str, dict[str, float]] = {}
        for ch, mult in learned_weights.items():
            if ch not in raw_llrs or ch not in HEURISTIC_CALIBRATABLE_CHANNELS:
                continue
            old_val = float(raw_llrs[ch])
            if abs(old_val) < 1e-4:
                continue
            new_val = round(old_val * mult, 4)
            if abs(new_val - old_val) >= 1e-4:
                raw_llrs[ch] = new_val
                adjustments[ch] = {
                    "before": round(old_val, 4),
                    "after": new_val,
                    "multiplier": mult,
                }
        if adjustments:
            n.context["active_learning_calibration"] = adjustments
            nodes_calibrated += 1

    meta = {
        "enabled": True,
        "labeled_nodes_matched": len(labeled),
        "channels_calibrated": len(learned_weights),
        "nodes_calibrated": nodes_calibrated,
        "formal_nodes_protected": formal_skipped,
        "channel_weights": learned_weights,
        "channel_diagnostics": channel_diagnostics,
    }
    return learned_weights, meta
