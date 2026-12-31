"""Per-node Score Attribution, Input-Factor Explanation & Extensible Scoring Hook Interface (v3.0).

Answers both core audit questions for every True Positive and False Positive:
    1. "Which scoring function added (or subtracted) the most points to this function,
        and how did each pipeline stage move its score from prior to final rank?"
    2. "What concrete code, dataflow, guard, or context information drove each scorer's
        decision (signals, violated invariants, taint hops, causal vars, disproofs, SMT)?"

Also defines the `ScoringHook` protocol so future analyzers/scorers can plug into
`rank_and_enrich_nodes(..., scoring_hooks=[...])` with automatic score-delta tracing.
"""

from __future__ import annotations

import json
import math
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from .math_core.probability import SIGNAL_PROBS
from .models import SurfaceNode

# Canonical mapping from LLR channel key -> owning scorer function/module
CHANNEL_TO_SCORER: dict[str, str] = {
    "hoare_k3": "math_theory.evaluate_hoare_k3_logic / ir_ssa",
    "ir_ssa": "ir_ssa.run_ir_ssa_multihop_analysis",
    "call_graph": "symbol_table.call_graph_reachability",
    "caller_guarded": "disproof.propagate_caller_guards",
    "unreachable_io_wrapper": "disproof.unreachable_io_wrapper",
    "internal_unreachable_no_source": "disproof.compute_infeasibility_disproofs",
    "all_callers_constant_args": "disproof.compute_infeasibility_disproofs",
    "const_false_feature_gate": "disproof.compute_infeasibility_disproofs",
    "debug_only_gate": "disproof.compute_infeasibility_disproofs",
    "opt_in_config_gated": "ranking._demote_opt_in_config_gated_nodes",
    "sibling_guard_anomaly": "sibling_guard_anomaly.detect_sibling_guard_anomalies",
    "merlin_sanitizer": "merlin_chucky_inference.merlin_bp",
    "merlin_inferred_sanitizer": "merlin_chucky_inference.merlin_bp",
    "merlin_clamped_sanitizer": "merlin_chucky_inference.clamped_feedback_prior",
    "analyst_feedback": "data_pipeline.apply_feedback_rerank",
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
    "business_app_package": "pipeline.app_package_affinity",
    "framework_sdk_layer": "pipeline.app_package_affinity",
    "client_proxy": "pipeline.client_proxy_attenuation",
    "git_churn": "feature_miner.compute_git_churn_prior",
    "learned_git_prior": "feature_miner.mine_git_fix_features",
}


def _sigmoid_100(logit: float) -> float:
    clamped = max(-30.0, min(30.0, logit))
    return 100.0 / (1.0 + math.exp(-clamped))


def _trim_list(vals: Any, limit: int = 5) -> list[Any]:
    if not isinstance(vals, (list, tuple, set)):
        return []
    out = list(vals)[:limit]
    return out


def extract_prior_evidence(
    node: SurfaceNode,
    *,
    prior_probability: float,
    base_rate_intercept: float,
) -> tuple[dict[str, Any], str]:
    """Extract concrete input signals & exposure flags that determined the Noisy-OR prior."""
    ctx = node.context or {}
    sigs = list(node.signals or [])
    sig_probs = {s: round(float(SIGNAL_PROBS.get(s, 0.25)), 3) for s in sigs[:8]}
    exported = bool(ctx.get("exported") or ctx.get("component_class_exported"))
    route = ctx.get("route") or ""
    deeplinks = _trim_list(ctx.get("deeplinks"), 3)
    evidence: dict[str, Any] = {
        "signals": sigs[:8],
        "signal_probs": sig_probs,
        "has_guard_check": bool(node.has_guard_check),
        "prior_probability": round(float(prior_probability), 4),
        "base_rate_intercept": round(float(base_rate_intercept), 3),
    }
    if exported:
        evidence["exported"] = True
    if route:
        evidence["route"] = str(route)
    if deeplinks:
        evidence["deeplinks"] = deeplinks

    parts: list[str] = []
    if sigs:
        parts.append("signals=" + ",".join(sigs[:4]) + ("..." if len(sigs) > 4 else ""))
    parts.append(f"guard={bool(node.has_guard_check)}")
    if exported:
        parts.append("exported=True")
    if route:
        parts.append(f"route={route}")
    parts.append(f"prior_p={float(prior_probability):.3f}")
    return evidence, "; ".join(parts)


def extract_channel_evidence(
    node: SurfaceNode,
    channel: str,
    *,
    raw_llr: float | None = None,
    eff_llr: float | None = None,
) -> tuple[dict[str, Any], str]:
    """Extract the concrete code/analysis information that influenced a Bayesian LLR channel."""
    ctx = node.context or {}
    lv = node.logic_verdict or {}
    ca = node.causal_analysis or {}
    csm = node.cs_metrics or {}
    ev: dict[str, Any] = {}
    parts: list[str] = []

    if channel == "hoare_k3":
        status = str(lv.get("status") or "UNPROVEN")
        k4 = str(lv.get("k4_status") or status)
        viols = _trim_list(lv.get("explicit_violations") or (lv.get("explicit_violations") or lv.get("violated_invariants")), 5)
        latent = _trim_list(lv.get("latent_violations"), 5)
        obligations = lv.get("obligations") or []
        violated_obs = [
            str(o.get("obligation"))
            for o in obligations
            if isinstance(o, dict) and o.get("k3") == "VIOLATED" and o.get("obligation")
        ][:4]
        satisfied_obs = [
            str(o.get("obligation"))
            for o in obligations
            if isinstance(o, dict) and o.get("k3") == "SATISFIED" and o.get("obligation")
        ][:4]
        missing = violated_obs or _trim_list(lv.get("missing_preconditions"), 4)
        sats = satisfied_obs or _trim_list(lv.get("satisfied_invariants"), 4)
        ev = {
            "k3_status": status,
            "k4_status": k4,
            "explicit_violations": viols,
            "latent_violations": latent,
            "missing_obligations": missing,
            "satisfied_obligations": sats,
        }
        if lv.get("horn_rules_fired"):
            ev["horn_rules_fired"] = _trim_list(lv.get("horn_rules_fired"), 3)
        if lv.get("merlin_sanitizer"):
            ev["merlin_sanitizer"] = lv["merlin_sanitizer"]
        if viols:
            parts.append(f"{k4}: " + ",".join(str(v) for v in viols[:3]))
        elif latent:
            parts.append(f"LATENT: " + ",".join(str(v) for v in latent[:3]))
        elif sats:
            parts.append(f"{k4} (" + ",".join(str(s) for s in sats[:2]) + ")")
        else:
            parts.append(f"{k4}")
        if missing:
            parts.append("missing=" + ",".join(str(m) for m in missing[:2]))

    elif channel == "ir_ssa":
        flows = ctx.get("ir_ssa_flows") or ctx.get("ir_ssa_taint_flows") or []
        ssa_viols = [
            v for v in ((lv.get("explicit_violations") or lv.get("violated_invariants")) or [])
            if "ir_ssa" in str(v).lower()
        ]
        flow_summaries: list[str] = []
        if isinstance(flows, list):
            for fl in flows[:3]:
                if isinstance(fl, dict):
                    src = fl.get("source") or fl.get("entry") or fl.get("entry_symbol") or "?"
                    snk = fl.get("sink") or fl.get("sink_symbol") or "?"
                    hops = fl.get("hops") or fl.get("hop_count") or len(fl.get("steps") or [])
                    flow_summaries.append(f"{src}->{snk} ({hops}h)")
                else:
                    flow_summaries.append(str(fl)[:80])
        ev = {
            "flow_count": len(flows) if isinstance(flows, list) else 0,
            "flows": flow_summaries,
            "ir_ssa_violations": ssa_viols,
        }
        if flow_summaries:
            parts.append(f"{len(flows)} taint flow(s): " + "; ".join(flow_summaries[:2]))
        elif ssa_viols:
            parts.append("violations=" + ",".join(ssa_viols[:3]))
        else:
            parts.append("interprocedural SSA taint reachability")

    elif channel == "call_graph":
        cg = ctx.get("call_graph") or {}
        if isinstance(cg, dict):
            has_entries = cg.get("has_repo_entries", True)
            ev = {
                "is_entry_point": bool(cg.get("is_entry_point")),
                "entry_reachable": bool(cg.get("entry_reachable")),
                "has_repo_entries": bool(has_entries),
                "min_entry_hops": cg.get("min_entry_hops", cg.get("entry_distance")),
                "caller_count": cg.get("caller_count", cg.get("fan_in", cg.get("in_degree"))),
                "callee_count": cg.get("callee_count", cg.get("fan_out", cg.get("out_degree"))),
            }
            if ev["is_entry_point"]:
                parts.append("entry_point")
            elif ev["entry_reachable"]:
                hops = ev["min_entry_hops"]
                parts.append(f"entry_reachable(hops={hops})" if hops is not None else "entry_reachable")
            elif not has_entries and cg.get("risky_callees"):
                top_c = cg["risky_callees"][0].get("symbol", "") if isinstance(cg["risky_callees"][0], dict) else ""
                parts.append(f"library_mode(calls {top_c})" if top_c else "library_mode(calls risky callee)")
            else:
                parts.append("not_entry_reachable")
            if ev["caller_count"] is not None:
                parts.append(f"callers={ev['caller_count']}")

    elif channel == "causal_ace":
        ace = round(float(ca.get("ace", 0.0) or 0.0), 3)
        src_vars = _trim_list(ca.get("source_vars"), 4)
        snk_vars = _trim_list(ca.get("sink_vars"), 4)
        ev = {
            "ace": ace,
            "causal_path_linked": bool(ca.get("causal_path_linked", ace > 0)),
            "mediator_blocked": bool(ca.get("mediator_blocked", False)),
            "constant_sink_only": bool(ca.get("constant_sink_only", False)),
            "source_vars": src_vars,
            "sink_vars": snk_vars,
        }
        parts.append(f"ACE={ace:+.2f}")
        if ev["causal_path_linked"]:
            parts.append("linked=True")
        if ev["mediator_blocked"]:
            parts.append("mediator_blocked=True")
        if src_vars:
            parts.append("src=" + ",".join(str(x) for x in src_vars[:3]))
        if snk_vars:
            parts.append("sink=" + ",".join(str(x) for x in snk_vars[:3]))

    elif channel == "complexity":
        vg = csm.get("cyclomatic_complexity")
        hal = csm.get("halstead") if isinstance(csm.get("halstead"), dict) else {}
        hvol = hal.get("volume", csm.get("halstead_volume"))
        ev = {
            "cyclomatic_complexity": vg,
            "max_nesting_depth": csm.get("max_nesting_depth"),
            "halstead_volume": round(float(hvol), 1) if hvol is not None else None,
            "line_count": node.line_count,
        }
        parts.append(f"V(G)={vg}, lines={node.line_count}" + (f", H={float(hvol):.0f}" if hvol is not None else ""))

    elif channel == "sibling_guard_anomaly":
        sga = ctx.get("sibling_guard_anomaly")
        if isinstance(sga, dict):
            ev = {
                "missing_guards": _trim_list(sga.get("missing_guards") or sga.get("sibling_guards"), 4),
                "peer_count": sga.get("peer_count") or sga.get("sibling_count"),
                "cluster": sga.get("cluster") or sga.get("parent_scope"),
            }
            mg = ev["missing_guards"]
            parts.append(f"missing peer guard(s): {','.join(str(g) for g in mg)}" if mg else "sibling guard inconsistency")
        elif sga:
            ev = {"detail": str(sga)[:120]}
            parts.append(str(sga)[:80])

    elif channel == "chucky_missing_check":
        chk = ctx.get("chucky_missing_check")
        if isinstance(chk, dict):
            ev = {
                "missing_checks": _trim_list(chk.get("missing_checks") or chk.get("missing_guards"), 4),
                "anomaly_score": chk.get("anomaly_score") or chk.get("score"),
                "neighbors": chk.get("neighbor_count"),
            }
            mc = ev["missing_checks"]
            parts.append(f"missing neighbor check(s): {','.join(str(c) for c in mc)}" if mc else "Chucky k-NN missing check")

    elif channel in {"merlin_sanitizer", "merlin_inferred_sanitizer", "merlin_clamped_sanitizer", "merlin_sink_wrapper", "merlin_source", "merlin_sink"}:
        m_info = ctx.get(channel) or ctx.get("merlin_inferred_sanitizer") or ctx.get("merlin_sink_wrapper")
        if isinstance(m_info, dict):
            ev = {k: m_info[k] for k in ("helper_symbol", "sanitizer", "symbol", "posterior_prob", "posterior", "role") if k in m_info}
            sym = ev.get("helper_symbol") or ev.get("sanitizer") or ev.get("symbol") or channel
            post = ev.get("posterior_prob", ev.get("posterior"))
            parts.append(f"Merlin {sym}" + (f" (p={float(post):.2f})" if post is not None else ""))
        elif m_info:
            ev = {"detail": str(m_info)[:120]}
            parts.append(f"Merlin {str(m_info)[:60]}")

    elif channel in {
        "caller_guarded",
        "unreachable_io_wrapper",
        "internal_unreachable_no_source",
        "all_callers_constant_args",
        "constant_callers",
        "const_false_feature_gate",
        "debug_only_gate",
        "opt_in_config_gated",
    }:
        raw_val = ctx.get(channel) or ctx.get(f"disproof_{channel}")
        disproofs = ctx.get("disproofs") or []
        matching_dp = [
            d for d in disproofs
            if isinstance(d, dict) and channel in str(d.get("kind") or d.get("rule") or d.get("reason") or "")
        ]
        if raw_val is not None:
            ev["flag_detail"] = raw_val if isinstance(raw_val, (bool, int, float, str)) else str(raw_val)[:140]
        if matching_dp:
            ev["disproof"] = matching_dp[0]
            parts.append(str(matching_dp[0].get("reason") or matching_dp[0].get("kind") or channel)[:90])
        else:
            if channel == "internal_unreachable_no_source":
                parts.append("internal helper unreachable from external entry with no untrusted source")
            else:
                parts.append(f"disproof:{channel}")

    elif channel == "shannon_surprisal":
        bits = round(float(node.surprisal_bits or 0.0), 3)
        ev = {"surprisal_bits": bits, "signals": list(node.signals or [])[:5]}
        parts.append(f"surprisal={bits:.2f} bits")

    elif channel == "iris_private_guard":
        mg = _trim_list(ctx.get("iris_mined_guards"), 4)
        ev = {"iris_mined_guards": mg}
        parts.append("private_guards=" + ",".join(str(g) for g in mg) if mg else "repo-private guard matched")

    elif channel == "eb_guard_anomaly":
        eb = ctx.get("eb_sibling_guard_posterior")
        ev = {"eb_sibling_guard_posterior": eb, "guard_inconsistency_bits": round(float(node.guard_inconsistency_bits or 0.0), 3)}
        parts.append(f"guard_inconsistency={float(node.guard_inconsistency_bits or 0.0):.2f} bits")

    elif channel in {"forman_choke_point", "h1_call_cycle", "tensor_cp_anomaly", "sheaf_h1_obstruction"}:
        geom = ctx.get("geometry") or {}
        ev = {k: geom[k] for k in list(geom.keys())[:5]} if isinstance(geom, dict) else {}
        parts.append(f"geometry:{channel}")

    elif channel in {"field_taint_flow", "indirect_js_bridge", "shared_prefs_taint_flow", "cross_component_intent_flow"}:
        val = ctx.get(channel) or ctx.get("shared_state_flows")
        if isinstance(val, list):
            ev = {"flow_count": len(val), "sample": str(val[0])[:100] if val else ""}
            parts.append(f"{channel} ({len(val)} flow(s))")
        elif val:
            ev = {"detail": str(val)[:120]}
            parts.append(f"{channel}")

    elif channel == "git_churn":
        gc = ctx.get("git_churn") or {}
        if isinstance(gc, dict):
            ev = {k: gc[k] for k in ("commits", "churn_bonus", "bugfix_commits") if k in gc}
            parts.append(f"git_churn(bonus={gc.get('churn_bonus')})")

    elif channel == "learned_git_prior":
        ev = {"signals": list(node.signals or [])[:5]}
        parts.append("git fix-diff empirical signal prior")

    elif channel == "minified_third_party_sdk":
        ev = {"framework_sdk_layer": ctx.get("framework_sdk_layer"), "file_path": node.file_path}
        parts.append("minified/third-party SDK attenuation")

    elif channel == "business_app_package":
        ev = {"in_app_package": bool(ctx.get("in_app_package", True)), "module": node.module_name}
        parts.append(f"app_package({node.module_name})" if node.module_name else "in_app_package")

    elif channel == "framework_sdk_layer":
        ev = {"framework_sdk_layer": True, "module": node.module_name}
        parts.append(f"framework_sdk_layer({node.module_name})" if node.module_name else "framework_sdk_layer")

    elif channel == "client_proxy":
        ev = {"is_client_proxy": True}
        parts.append("client-side IPC/RPC proxy attenuation")

    else:
        if channel in ctx:
            val = ctx[channel]
            ev["context_value"] = val if isinstance(val, (bool, int, float, str)) else str(val)[:120]
        parts.append(channel)

    # Record v3 LLR calibration caps if applied (e.g., complexity <= 0.12 or unproven causal_ace <= 0.45)
    if raw_llr is not None and eff_llr is not None and abs(float(raw_llr) - float(eff_llr)) > 1e-6:
        ev["raw_llr"] = round(float(raw_llr), 4)
        ev["capped_llr"] = round(float(eff_llr), 4)
        parts.append(f"v3_capped({float(raw_llr):+.2f}->{float(eff_llr):+.2f})")

    return ev, "; ".join(p for p in parts if p)


def extract_stage_evidence(node: SurfaceNode, stage: str) -> tuple[dict[str, Any], str]:
    """Extract the concrete information that drove a post-Bayesian stage score change."""
    ctx = node.context or {}
    lv = node.logic_verdict or {}
    ev: dict[str, Any] = {}
    parts: list[str] = []

    if stage == "internal_fixed_point":
        ir = ctx.get("internal_refinement")
        if isinstance(ir, dict):
            ev = {k: ir[k] for k in list(ir.keys())[:6]}
            ir_reasons = _trim_list(ir.get("reasons"), 4)
            if ir_reasons:
                parts.extend(str(r) for r in ir_reasons)
        if ctx.get("pass2_mined_guard_spec_refined") and "mined_guard_spec_refined" not in parts:
            ev["pass2_mined_guard_spec_refined"] = True
            parts.append("mined-guard pass2 refined")
        if ctx.get("stale_callee_risk_withdrawn") and "stale_callee_risk_withdrawn" not in parts:
            ev["stale_callee_risk_withdrawn"] = True
            parts.append("stale callee risk withdrawn")
        if not parts:
            parts.append("fixed-point static refinement")

    elif stage == "feedback_rerank":
        st = ctx.get("feedback_status")
        if st:
            ev["feedback_status"] = st
            parts.append(f"user_feedback={st}")

    elif stage == "cybernetics_and_cegar":
        cyb = ctx.get("cybernetics")
        if isinstance(cyb, dict):
            ev = {
                k: cyb[k]
                for k in (
                    "static_score",
                    "dynamic_score",
                    "score_delta",
                    "events",
                    "rounds_observed",
                    "uncertainty_sigma",
                    "epistemic_sigma",
                    "kalman_gain_last",
                    "diffused_delta_logit",
                    "falsified_static_disproofs",
                )
                if k in cyb and cyb[k] not in (None, [], "")
            }
            cyb_events = _trim_list(cyb.get("events"), 4)
            cegar_ref = _trim_list(ctx.get("cegar_refinement"), 4)
            call_sites = _trim_list(ctx.get("cegar_call_sites"), 3)
            if cegar_ref:
                ev["cegar_refinement"] = cegar_ref
            if call_sites:
                ev["cegar_call_sites"] = [
                    f"{cs.get('caller', '?')}@{cs.get('location', '?')}(guarded={cs.get('pre_guarded', '?')})"
                    if isinstance(cs, dict)
                    else str(cs)[:80]
                    for cs in call_sites
                ]
            if cyb_events:
                parts.append("CEGAR/Kalman events=" + ", ".join(str(x) for x in cyb_events[:3]))
            elif cegar_ref:
                parts.append("CEGAR=" + ", ".join(str(x) for x in cegar_ref[:3]))
            obs_n = cyb.get("rounds_observed") or cyb.get("observations_applied")
            sig = cyb.get("uncertainty_sigma", cyb.get("epistemic_sigma"))
            if obs_n:
                parts.append(f"rounds={obs_n}")
            if sig is not None:
                parts.append(f"sigma={float(sig):.2f}")
            diff_l = cyb.get("diffused_delta_logit")
            if isinstance(diff_l, (int, float)) and abs(diff_l) >= 0.05:
                parts.append(f"diffused_logit={diff_l:+.2f}")
        if not parts:
            parts.append("Kalman/CEGAR belief update")

    elif stage == "attack_surface_and_quorum":
        if ctx.get("early_reachability_pre_auth"):
            ev["early_reachability_pre_auth"] = True
            parts.append("pre-auth entry reachability")
        q = ctx.get("three_axis_quorum")
        if isinstance(q, dict):
            axes = q.get("axes") if isinstance(q.get("axes"), dict) else {}
            passed_axis_names = [
                f"{ak}({','.join(str(x) for x in (av.get('evidence') or [])[:2])})"
                for ak, av in axes.items()
                if isinstance(av, dict) and av.get("vote")
            ]
            ev["three_axis_quorum"] = {
                k: q[k]
                for k in ("votes", "quorum_tier", "delta_llr", "passed_axes", "quorum_met", "multiplier")
                if k in q
            }
            if passed_axis_names:
                ev["three_axis_quorum"]["passed_axes_detail"] = passed_axis_names
            votes = q.get("votes", q.get("passed_axes"))
            tier_q = q.get("quorum_tier")
            if votes is not None:
                lbl = f"3-axis quorum={votes}/3" + (f" ({tier_q})" if tier_q else "")
                if passed_axis_names:
                    lbl += ": " + ", ".join(passed_axis_names[:3])
                parts.append(lbl)
            elif "quorum_met" in q:
                parts.append(f"3-axis quorum_met={q['quorum_met']}")
        ve = ctx.get("variant_expansion")
        if ve:
            ev["variant_expansion"] = ve if isinstance(ve, (bool, int, float, str)) else str(ve)[:100]
            parts.append("variant_expansion")
        tm = ctx.get("threat_model_adjustment")
        if tm:
            ev["threat_model_adjustment"] = tm if isinstance(tm, (bool, int, float, str)) else str(tm)[:100]
            parts.append("threat_model")
        if not parts:
            parts.append("attack-surface/quorum/boundary adjustment")

    elif stage == "smt_z3":
        smt = ctx.get("smt_z3")
        if isinstance(smt, list) and smt:
            verdicts: list[str] = []
            details: list[dict[str, Any]] = []
            for c in smt[:3]:
                if not isinstance(c, dict):
                    continue
                chk = str(c.get("check") or c.get("rule") or "smt")
                res = str(c.get("result") or c.get("verdict") or c.get("status") or "?")
                verd = str(c.get("verdict") or "")
                expr = c.get("expr") or c.get("length_expr") or c.get("buffer") or ""
                item_d: dict[str, Any] = {"check": chk, "result": res, "verdict": verd}
                if expr:
                    item_d["expr"] = str(expr)[:80]
                if c.get("capacity") is not None:
                    item_d["capacity"] = c.get("capacity")
                if isinstance(c.get("witness"), dict) and c["witness"]:
                    item_d["witness"] = {k: c["witness"][k] for k in list(c["witness"].keys())[:3]}
                details.append(item_d)
                tag = f"{chk}:{res}"
                if expr:
                    tag += f"({str(expr)[:40]})"
                verdicts.append(tag)
            ev = {"checks": details}
            if verdicts:
                parts.append("Z3 " + ", ".join(verdicts))
        elif isinstance(smt, dict):
            checks = smt.get("checks") or []
            verdicts = []
            for c in checks[:3]:
                if isinstance(c, dict):
                    verdicts.append(f"{c.get('rule', c.get('check', 'smt'))}:{c.get('verdict', c.get('status', '?'))}")
            ev = {
                "verdict": smt.get("verdict") or smt.get("status"),
                "checks": verdicts,
            }
            if verdicts:
                parts.append("Z3 " + ", ".join(verdicts))
            elif ev["verdict"]:
                parts.append(f"Z3 {ev['verdict']}")
        if not parts:
            parts.append("Z3 SMT refinement")

    elif stage == "tier_stratification":
        tier = str(ctx.get("evidence_tier") or "UNKNOWN")
        k4 = str(lv.get("k4_status") or lv.get("status") or "UNPROVEN")
        ev = {
            "evidence_tier": tier,
            "k4_status": k4,
            "violated_invariants": _trim_list((lv.get("explicit_violations") or lv.get("violated_invariants")), 3),
        }
        parts.append(f"stratified to {tier} (k4={k4})")

    elif stage.startswith("hook:"):
        hk_name = stage.split(":", 1)[1]
        ev = {"hook": hk_name}
        parts.append(f"custom hook `{hk_name}`")

    return ev, "; ".join(p for p in parts if p)


def format_score_explanation(
    node: SurfaceNode,
    *,
    base_score: float,
    final_score: float,
    events: list[ScoreEvent],
    suppressed_details: list[dict[str, Any]],
) -> str:
    """Build a crisp, auditable one-line waterfall explaining why this node received its score."""
    ctx = node.context or {}
    lv = node.logic_verdict or {}
    tier = str(ctx.get("evidence_tier") or "UNKNOWN")
    k4 = str(lv.get("k4_status") or lv.get("status") or "UNPROVEN")

    prior_ev = next((e for e in events if e.stage == "prior"), None)
    non_prior = [e for e in events if e.stage != "prior" and abs(e.delta_score) >= 0.05]
    top_factors = sorted(non_prior, key=lambda e: -abs(e.delta_score))[:4]

    prior_hint = ""
    if prior_ev and prior_ev.evidence.get("signals"):
        sigs = prior_ev.evidence["signals"]
        prior_hint = f" ({','.join(sigs[:3])})"

    segs = [f"Score {final_score:.2f} [{tier}/{k4}]: Base {base_score:.1f}{prior_hint}"]
    for e in top_factors:
        detail = f" ({e.reason})" if e.reason else ""
        segs.append(f"{e.delta_score:+.1f} {e.channel}{detail}")
    if suppressed_details:
        sup_names = [str(s.get("channel")) for s in suppressed_details[:3]]
        segs.append(f"[suppressed: {','.join(sup_names)}]")
    return " | ".join(segs)



_LINE_PREFIX_RE = re.compile(r"^\s*(?:L)?(\d+)\s*[:|]\s?(.*)$")
_IDENT_SPLIT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{2,}")

# Keyword hints mapped from signal/invariant substrings to representative code tokens
_SIGNAL_CODE_HINTS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("command", ("exec", "popen", "system", "spawn", "processbuilder", "shell", "cmd", "shlex")),
    ("exec", ("exec", "popen", "system", "spawn", "runtime", "processbuilder", "eval")),
    ("sql", ("select ", "insert ", "update ", "delete ", "execute", "query", "raw", "cursor", "statement")),
    ("path", ("open(", "filepath", "os.path", "join(", "readfile", "writefile", "file(", "getcanonical", "realpath", "clean(")),
    ("traversal", ("..", "filepath", "join(", "open(", "file(", "readfile", "writefile", "realpath")),
    ("zip", ("zip", "tar", "extract", "getname", "entry")),
    ("ssrf", ("http", "request", "fetch", "urlopen", "axios", "curl", "dial", "client.do", "newrequest")),
    ("url", ("http", "url", "request", "fetch", "redirect", "openconnection")),
    ("deserial", ("pickle", "yaml", "objectinputstream", "readobject", "unserialize", "marshal", "loads")),
    ("proto", ("__proto__", "constructor", "prototype", "assign", "merge", "extend")),
    ("xss", ("innerhtml", "dangerouslysetinnerhtml", "document.write", "eval(", "render", "template")),
    ("ssti", ("template", "render", "jinja", "freemarker", "velocity")),
    ("buffer", ("memcpy", "memmove", "strcpy", "strncpy", "sprintf", "snprintf", "strcat", "gets", "read(", "recv(")),
    ("mem_copy", ("memcpy", "memmove", "strcpy", "strncpy", "strcat", "sprintf", "snprintf", "bcopy")),
    ("alloc", ("malloc", "calloc", "realloc", "alloca", "mem_alloc", "alloc(", "new ")),
    ("overflow", ("malloc", "calloc", "realloc", "memcpy", "strcpy", "sprintf", "snprintf", "alloca")),
    ("null", ("null", "nullptr", "==", "!=", "->", "realloc", "malloc", "calloc")),
    ("uaf", ("free(", "delete", "realloc", "->")),
    ("format", ("printf", "sprintf", "snprintf", "fprintf", "syslog", "vsnprintf")),
    ("webview", ("webview", "loadurl", "addjavascriptinterface", "setjavascriptenabled", "evaluatejavascript")),
    ("intent", ("intent", "getintent", "getstringextra", "startactivity", "sendbroadcast", "pendingintent")),
    ("guard", ("if", "return", "throw", "raise", "valid", "check", "allow", "sanitize", "escape", "clean", "base(")),
    ("auth", ("auth", "permission", "role", "token", "session", "admin", "verify", "check")),
)

_CONTROL_FLOW_LINE_RE = re.compile(r"\b(if|else\s+if|elif|for|while|switch|case|catch|except|try)\b")


def _parse_snippet_lines(node: SurfaceNode) -> list[tuple[int, str]]:
    """Parse ``node.snippet`` into ``(1-based line_no, text)`` pairs."""
    snippet = node.snippet or ""
    if not snippet.strip():
        return []
    out: list[tuple[int, str]] = []
    cur_line = max(1, int(node.start_line or 1))
    in_docstring: str | None = None
    for raw in snippet.splitlines():
        s = raw.rstrip()
        stripped = s.strip()
        if not stripped:
            cur_line += 1
            continue
        if stripped.startswith("... (") and "omitted" in s:
            m_om = re.search(r"(\d+)", s)
            cur_line += int(m_om.group(1)) if m_om else 1
            continue
        m = _LINE_PREFIX_RE.match(s)
        if m:
            ln = int(m.group(1))
            txt = m.group(2)
            cur_line = ln + 1
        else:
            ln = cur_line
            txt = s
            cur_line += 1

        # Track Python triple-quoted docstrings so English prose is never misidentified as code
        t_strip = txt.strip()
        if in_docstring is not None:
            if in_docstring in t_strip:
                in_docstring = None
            continue
        for q_tok in ('"""', "'''"):
            if t_strip.startswith(q_tok) or t_strip.startswith("r" + q_tok) or t_strip.startswith("u" + q_tok):
                if t_strip.count(q_tok) == 1:
                    in_docstring = q_tok
                t_strip = ""
                break
        if not t_strip or t_strip.startswith((":param ", ":return", ":rtype", "@param ", "@return")):
            continue
        out.append((ln, txt))
    return out


def _collect_evidence_tokens(channel_or_stage: str, evidence: dict[str, Any], node: SurfaceNode) -> list[tuple[str, str]]:
    """Build prioritized ``(token, label)`` pairs describing what to highlight in source lines."""
    tokens: list[tuple[str, str]] = []
    seen: set[str] = set()

    def _add(tok: str, label: str) -> None:
        t = str(tok or "").strip()
        if len(t) < 2:
            return
        key = t.lower()
        if key in seen or key in {"true", "false", "none", "null", "self", "this", "unknown", "unproven", "violated", "satisfied"}:
            return
        seen.add(key)
        tokens.append((t, label))

    def _add_hints_for_name(name: str, label: str) -> None:
        low = name.lower()
        for key, kw_list in _SIGNAL_CODE_HINTS:
            if key in low:
                for kw in kw_list:
                    _add(kw, label)

    if channel_or_stage == "causal_ace":
        for v in (evidence.get("sink_vars") or []):
            _add(str(v), f"sink_var:{v}")
        for v in (evidence.get("source_vars") or []):
            _add(str(v), f"source_var:{v}")
    elif channel_or_stage == "smt_z3":
        for chk in (evidence.get("checks") or []):
            if isinstance(chk, dict):
                expr = str(chk.get("expr") or "")
                for ident in _IDENT_SPLIT_RE.findall(expr):
                    _add(ident, f"smt:{chk.get('check', 'expr')}")
                chk_name = str(chk.get("check") or "")
                _add_hints_for_name(chk_name, f"smt:{chk_name}")
        for kw in ("memcpy", "memmove", "strcpy", "strncpy", "snprintf", "sprintf", "malloc", "calloc", "realloc"):
            _add(kw, "smt_sink")
    elif channel_or_stage == "hoare_k3":
        for v in (evidence.get("explicit_violations") or []) + (evidence.get("latent_violations") or []):
            _add_hints_for_name(str(v), f"violation:{v}")
            for ident in _IDENT_SPLIT_RE.findall(str(v)):
                if len(ident) >= 4:
                    _add(ident, f"violation:{v}")
        for m in (evidence.get("missing_obligations") or []):
            _add_hints_for_name(str(m), f"missing:{m}")
        for s in (evidence.get("satisfied_obligations") or []):
            _add_hints_for_name(str(s), f"satisfied:{s}")
        if evidence.get("merlin_sanitizer"):
            _add(str(evidence["merlin_sanitizer"]).rsplit(".", 1)[-1].rsplit("::", 1)[-1], "merlin_sanitizer")
    elif channel_or_stage == "ir_ssa":
        for fl in (evidence.get("flows") or []):
            fl_s = str(fl)
            for part in re.split(r"->|\s+|\(|\)", fl_s):
                short = part.rsplit(".", 1)[-1].rsplit("::", 1)[-1].strip()
                if len(short) >= 3 and not short.endswith("h"):
                    _add(short, "ir_ssa_flow")
        for v in (evidence.get("ir_ssa_violations") or []):
            _add_hints_for_name(str(v), f"ir_ssa:{v}")
    elif channel_or_stage in {"merlin_sanitizer", "merlin_inferred_sanitizer", "merlin_clamped_sanitizer", "merlin_sink_wrapper", "merlin_source", "merlin_sink"}:
        for k in ("helper_symbol", "sanitizer", "symbol"):
            if evidence.get(k):
                short = str(evidence[k]).rsplit(".", 1)[-1].rsplit("::", 1)[-1]
                _add(short, channel_or_stage)
    elif channel_or_stage == "iris_private_guard":
        for g in (evidence.get("iris_mined_guards") or []):
            short = str(g).rsplit(".", 1)[-1].rsplit("::", 1)[-1]
            _add(short, f"private_guard:{short}")
    elif channel_or_stage in {"sibling_guard_anomaly", "chucky_missing_check"}:
        for g in (evidence.get("missing_guards") or []) + (evidence.get("missing_checks") or []):
            _add_hints_for_name(str(g), f"missing_check:{g}")
    elif channel_or_stage == "prior_base_rate":
        for sig in (evidence.get("signals") or node.signals or []):
            _add_hints_for_name(str(sig), f"signal:{sig}")
            for tok in str(sig).split("_"):
                if len(tok) >= 4:
                    _add(tok, f"signal:{sig}")
        if evidence.get("route"):
            _add(str(evidence["route"]), "route")
    elif channel_or_stage == "cybernetics_and_cegar":
        for item in (evidence.get("events") or []) + (evidence.get("cegar_refinement") or []):
            for ident in _IDENT_SPLIT_RE.findall(str(item)):
                if ident.lower() not in {"const_arg", "const_field", "cegar_const_field", "cegar", "kalman"}:
                    _add(ident, f"cegar:{ident}")
    elif channel_or_stage in {"git_churn", "shannon_surprisal", "learned_git_prior", "call_graph"}:
        # Repo/graph-level statistics are not driven by a single line of body code
        return []
    else:
        for sig in (node.signals or [])[:4]:
            _add_hints_for_name(str(sig), f"signal:{sig}")

    return tokens


def extract_code_evidence(
    node: SurfaceNode,
    channel_or_stage: str,
    evidence: dict[str, Any],
    *,
    max_lines: int = 3,
) -> list[dict[str, Any]]:
    """Locate concrete source lines inside ``node.snippet`` that triggered a scorer."""
    parsed = _parse_snippet_lines(node)
    if not parsed:
        return []

    matched: list[dict[str, Any]] = []
    used_lines: set[int] = set()

    if channel_or_stage == "complexity":
        # Highlight signature + deepest/branching control-flow lines (skip comments)
        for ln, txt in parsed:
            t_c = txt.strip()
            if not t_c or t_c.startswith(("//", "#", "/*", "*")):
                continue
            if _CONTROL_FLOW_LINE_RE.search(t_c):
                matched.append({"line": ln, "code": txt.strip()[:120], "match": "branch/control_flow"})
                used_lines.add(ln)
                if len(matched) >= max_lines:
                    break
        if not matched and parsed:
            ln, txt = parsed[0]
            matched.append({"line": ln, "code": txt.strip()[:120], "match": "signature"})
        return matched

    tokens = _collect_evidence_tokens(channel_or_stage, evidence, node)
    # Match lines against prioritized tokens
    for tok, label in tokens:
        is_ident = bool(re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", tok))
        pat = re.compile(r"\b" + re.escape(tok) + r"\b", re.IGNORECASE) if is_ident else None
        tok_low = tok.lower()
        for ln, txt in parsed:
            if ln in used_lines:
                continue
            code_clean = txt.strip()
            if not code_clean or code_clean.startswith(("//", "#", "/*", "*")):
                continue
            hit = bool(pat.search(code_clean)) if pat is not None else (tok_low in code_clean.lower())
            if hit:
                matched.append({"line": ln, "code": code_clean[:120], "match": label})
                used_lines.add(ln)
                break
        if len(matched) >= max_lines:
            break

    # Fallback: for entry/call_graph/disproof channels, include the function signature line for orientation
    if not matched and channel_or_stage in {
        "call_graph",
        "caller_guarded",
        "constant_callers",
        "all_callers_constant_args",
        "unreachable_io_wrapper",
        "opt_in_config_gated",
        "debug_only_gate",
        "const_false_feature_gate",
        "tier_stratification",
        "attack_surface_and_quorum",
    }:
        ln, txt = parsed[0]
        matched.append({"line": ln, "code": txt.strip()[:120], "match": "function_entry"})

    return matched[:max_lines]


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
    evidence: dict[str, Any] = field(default_factory=dict)
    code_evidence: list[dict[str, Any]] = field(default_factory=list)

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
        if self.evidence:
            d["evidence"] = self.evidence
        if self.code_evidence:
            d["code_evidence"] = self.code_evidence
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
    """Per-node traceable score attribution & input-factor explanation ledger across the pipeline."""

    def __init__(self) -> None:
        self._events: dict[str, list[ScoreEvent]] = defaultdict(list)
        self._base_scores: dict[str, float] = {}
        self._suppressed: dict[str, list[str]] = {}
        self._suppressed_details: dict[str, list[dict[str, Any]]] = {}

    def record_bayesian_llr(
        self,
        node: SurfaceNode,
        *,
        prior_probability: float,
        eff_llrs: dict[str, float],
        base_rate_intercept: float,
        final_score: float,
        dropped_keys: list[str] | None = None,
        raw_llrs: dict[str, float] | None = None,
        dedup_info: dict[str, Any] | None = None,
    ) -> None:
        """Attribute exact 0-100 score delta and concrete input evidence to each LLR channel."""
        p = max(1e-6, min(1.0 - 1e-6, float(prior_probability)))
        prior_logit = math.log(p / (1.0 - p)) + float(base_rate_intercept)
        base_score = _sigmoid_100(prior_logit)
        self._base_scores[node.node_id] = round(base_score, 2)
        if dropped_keys:
            self._suppressed[node.node_id] = list(dropped_keys)
            pooled = (dedup_info or {}).get("pooled_family") or {}
            pooled_map: dict[str, str] = {}
            for fam, finfo in pooled.items():
                winner = finfo.get("winner")
                for sup_k in finfo.get("suppressed") or []:
                    pooled_map[sup_k] = f"dedup_pooled_under:{winner} ({fam})"
            details: list[dict[str, Any]] = []
            for dk in dropped_keys:
                raw_v = raw_llrs.get(dk) if raw_llrs else None
                why = pooled_map.get(dk, "legacy_v2_channel_disabled_in_v3")
                item: dict[str, Any] = {
                    "channel": dk,
                    "scorer": CHANNEL_TO_SCORER.get(dk, f"llr.{dk}"),
                    "reason": why,
                }
                if raw_v is not None:
                    item["raw_llr"] = round(float(raw_v), 4)
                details.append(item)
            self._suppressed_details[node.node_id] = details

        prior_ev, prior_reason = extract_prior_evidence(
            node,
            prior_probability=p,
            base_rate_intercept=base_rate_intercept,
        )
        prior_code_ev = extract_code_evidence(node, "prior_base_rate", prior_ev, max_lines=3)
        self._events[node.node_id].append(
            ScoreEvent(
                stage="prior",
                scorer="math_theory.noisy_or_probability",
                channel="prior_base_rate",
                delta_score=round(base_score, 3),
                before_score=0.0,
                after_score=round(base_score, 2),
                reason=prior_reason,
                evidence=prior_ev,
                code_evidence=prior_code_ev,
            )
        )

        if not eff_llrs:
            return

        total_llr = sum(float(v) for v in eff_llrs.values())
        total_delta = float(final_score) - base_score
        # Exact Aumann-Shapley / Integrated-Gradients attribution along the sigmoid curve:
        # Since sigmoid_100 is strictly monotone with derivative in (0, 25], the average slope
        # s_bar > 0 guarantees: (1) sign preservation (positive LLR => +delta, negative => -delta),
        # (2) no cancellation blow-up when +/- LLRs offset each other, and (3) exact sum to total_delta.
        if abs(total_llr) > 1e-6 and (total_delta * total_llr) > 0.0:
            avg_slope = total_delta / total_llr
        else:
            p0 = base_score / 100.0
            avg_slope = max(0.5, 100.0 * p0 * (1.0 - p0))

        scored_marginals: list[tuple[str, float, float]] = []
        for ch, val in eff_llrs.items():
            fv = float(val)
            if abs(fv) < 1e-9:
                continue
            scored_marginals.append((ch, fv, fv * avg_slope))
        # Order by descending impact so the running waterfall highlights the strongest +/- drivers first
        scored_marginals.sort(key=lambda item: -abs(item[2]))
        running_score = base_score
        for ch, fv, attr_delta in scored_marginals:
            scorer_name = CHANNEL_TO_SCORER.get(ch, f"llr.{ch}")
            raw_v = raw_llrs.get(ch) if raw_llrs else None
            ch_ev, ch_reason = extract_channel_evidence(node, ch, raw_llr=raw_v, eff_llr=fv)
            ch_code_ev = extract_code_evidence(node, ch, ch_ev, max_lines=3)
            before_sc = running_score
            running_score = running_score + attr_delta
            self._events[node.node_id].append(
                ScoreEvent(
                    stage="bayesian_llr",
                    scorer=scorer_name,
                    channel=ch,
                    delta_score=round(attr_delta, 3),
                    delta_llr=round(fv, 4),
                    before_score=round(before_sc, 2),
                    after_score=round(running_score, 2),
                    reason=ch_reason,
                    evidence=ch_ev,
                    code_evidence=ch_code_ev,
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
        """Diff node scores before/after any post-Bayesian stage and log non-zero mutations with evidence."""
        changed = 0
        for n in nodes:
            b = before_scores.get(n.node_id)
            if b is None:
                continue
            a = float(n.priority_score)
            delta = a - b
            if abs(delta) >= min_abs_delta:
                st_ev, auto_reason = extract_stage_evidence(n, stage)
                st_code_ev = extract_code_evidence(n, stage, st_ev, max_lines=3)
                eff_reason = reason or auto_reason
                self._events[n.node_id].append(
                    ScoreEvent(
                        stage=stage,
                        scorer=scorer,
                        channel=stage,
                        delta_score=round(delta, 3),
                        before_score=round(b, 2),
                        after_score=round(a, 2),
                        reason=eff_reason,
                        evidence=st_ev,
                        code_evidence=st_code_ev,
                    )
                )
                changed += 1
        return changed

    def snapshot_scores(self, nodes: list[SurfaceNode]) -> dict[str, float]:
        return {n.node_id: float(n.priority_score) for n in nodes}

    def attach_to_nodes(self, nodes: list[SurfaceNode]) -> dict[str, Any]:
        """Attach enriched `score_trace` dict to every node and return repo-wide attribution summary."""
        top_pos_counter: Counter[str] = Counter()
        top_neg_counter: Counter[str] = Counter()
        pos_mass_by_scorer: dict[str, float] = defaultdict(float)
        neg_mass_by_scorer: dict[str, float] = defaultdict(float)
        tier_top_scorers: dict[str, Counter[str]] = defaultdict(Counter)
        signal_driver_counter: Counter[str] = Counter()
        invariant_driver_counter: Counter[str] = Counter()

        for n in nodes:
            evs = self._events.get(n.node_id, [])
            non_prior = [e for e in evs if e.stage != "prior"]
            pos_evs = [e for e in non_prior if e.delta_score > 0.0]
            neg_evs = [e for e in non_prior if e.delta_score < 0.0]

            top_pos = max(pos_evs, key=lambda e: e.delta_score) if pos_evs else None
            top_neg = min(neg_evs, key=lambda e: e.delta_score) if neg_evs else None

            ctx = n.context or {}
            lv = n.logic_verdict or {}
            tier = str(ctx.get("evidence_tier") or "UNKNOWN")
            k4 = str(lv.get("k4_status") or lv.get("status") or "UNPROVEN")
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

            for sig in (n.signals or []):
                signal_driver_counter[str(sig)] += 1
            for inv in ((lv.get("explicit_violations") or lv.get("violated_invariants")) or []):
                invariant_driver_counter[str(inv)] += 1

            base_sc = self._base_scores.get(n.node_id, 0.0)
            final_sc = round(float(n.priority_score), 2)
            sup_details = self._suppressed_details.get(n.node_id, [])
            score_factors = [
                e.to_dict()
                for e in sorted(non_prior, key=lambda x: -abs(x.delta_score))[:6]
            ]
            explanation_summary = format_score_explanation(
                n,
                base_score=base_sc,
                final_score=final_sc,
                events=evs,
                suppressed_details=sup_details,
            )

            n.context["score_trace"] = {
                "base_score": base_sc,
                "final_score": final_sc,
                "evidence_tier": tier,
                "k4_status": k4,
                "explanation_summary": explanation_summary,
                "top_positive_scorer": top_pos.to_dict() if top_pos else None,
                "top_negative_scorer": top_neg.to_dict() if top_neg else None,
                "score_factors": score_factors,
                "suppressed_channels": self._suppressed.get(n.node_id, []),
                "suppressed_details": sup_details,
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
            "top_influencing_signals": dict(signal_driver_counter.most_common(12)),
            "top_violated_invariants": dict(invariant_driver_counter.most_common(12)),
        }


def build_score_trace_jsonl_records(nodes: list[SurfaceNode]) -> list[dict[str, Any]]:
    """Build compact per-node JSONL records for offline TP/FP scorer & factor attribution analysis."""
    records: list[dict[str, Any]] = []
    for n in nodes:
        ctx = n.context or {}
        st = ctx.get("score_trace") or {}
        lv = n.logic_verdict or {}
        records.append(
            {
                "node_id": n.node_id,
                "file_path": n.file_path,
                "start_line": int(n.start_line),
                "end_line": int(n.end_line),
                "symbol": n.symbol,
                "language": n.language,
                "k4_status": lv.get("k4_status") or lv.get("status", "UNPROVEN"),
                "evidence_tier": ctx.get("evidence_tier", "UNKNOWN"),
                "base_score": st.get("base_score", 0.0),
                "final_score": round(float(n.priority_score), 2),
                "explanation_summary": st.get("explanation_summary", ""),
                "top_positive_scorer": st.get("top_positive_scorer"),
                "top_negative_scorer": st.get("top_negative_scorer"),
                "score_factors": st.get("score_factors", []),
                "suppressed_channels": st.get("suppressed_channels", []),
                "suppressed_details": st.get("suppressed_details", []),
                "events": st.get("events", []),
            }
        )
    return records


def _normalize_trace_record(record_or_node: SurfaceNode | dict[str, Any]) -> dict[str, Any]:
    """Normalize either a ``SurfaceNode``, a ``nodes.json`` dict, or a ``score_trace.jsonl`` dict."""
    if isinstance(record_or_node, SurfaceNode):
        return build_score_trace_jsonl_records([record_or_node])[0]
    if "events" in record_or_node and "base_score" in record_or_node:
        return record_or_node
    ctx = record_or_node.get("context") or {}
    st = ctx.get("score_trace") or {}
    lv = record_or_node.get("logic_verdict") or {}
    return {
        "node_id": record_or_node.get("node_id", ""),
        "file_path": record_or_node.get("file_path", ""),
        "start_line": int(record_or_node.get("start_line") or 0),
        "end_line": int(record_or_node.get("end_line") or 0),
        "symbol": record_or_node.get("symbol") or record_or_node.get("method_name") or "",
        "language": record_or_node.get("language", ""),
        "k4_status": lv.get("k4_status") or lv.get("status") or st.get("k4_status", "UNPROVEN"),
        "evidence_tier": ctx.get("evidence_tier") or st.get("evidence_tier", "UNKNOWN"),
        "base_score": st.get("base_score", 0.0),
        "final_score": round(float(record_or_node.get("priority_score", st.get("final_score", 0.0)) or 0.0), 2),
        "explanation_summary": st.get("explanation_summary", ""),
        "top_positive_scorer": st.get("top_positive_scorer"),
        "top_negative_scorer": st.get("top_negative_scorer"),
        "score_factors": st.get("score_factors", []),
        "suppressed_channels": st.get("suppressed_channels", []),
        "suppressed_details": st.get("suppressed_details", []),
        "events": st.get("events", []),
    }


def _format_evidence_compact(ev: dict[str, Any], max_items: int = 5) -> str:
    if not isinstance(ev, dict) or not ev:
        return ""
    parts: list[str] = []
    for k, v in ev.items():
        if v is None or v == [] or v == {} or v == "":
            continue
        if isinstance(v, list):
            s = "[" + ", ".join(str(x) for x in v[:4]) + ("..." if len(v) > 4 else "") + "]"
        elif isinstance(v, dict):
            inner = ", ".join(f"{ik}={iv}" for ik, iv in list(v.items())[:3])
            s = "{" + inner + "}"
        else:
            s = str(v)
        parts.append(f"{k}={s}")
        if len(parts) >= max_items:
            break
    return ", ".join(parts)


def format_node_score_breakdown_terminal(
    record_or_node: SurfaceNode | dict[str, Any],
    *,
    show_suppressed: bool = True,
    show_zero: bool = False,
) -> str:
    """Format a clear, per-scorer terminal breakdown explaining every +/- score delta and its evidence."""
    rec = _normalize_trace_record(record_or_node)
    sym = rec.get("symbol") or rec.get("node_id") or "<unknown>"
    fp = rec.get("file_path") or ""
    sl = int(rec.get("start_line") or 0)
    el = int(rec.get("end_line") or 0)
    loc = f"{fp}:{sl}-{el}" if (fp and sl) else fp
    lang = rec.get("language") or ""
    tier = rec.get("evidence_tier") or "UNKNOWN"
    k4 = rec.get("k4_status") or "UNPROVEN"
    base_sc = float(rec.get("base_score") or 0.0)
    final_sc = float(rec.get("final_score") or 0.0)
    events: list[dict[str, Any]] = list(rec.get("events") or [])
    sup_details: list[dict[str, Any]] = list(rec.get("suppressed_details") or [])

    lines: list[str] = [
        "=" * 78,
        f"[Score Breakdown] {sym}  |  Final Score: {final_sc:.2f}  [{tier} / {k4}]",
        f"Location: {loc} ({lang})  |  Node ID: {rec.get('node_id', '')}",
    ]

    wf_parts = [f"Base {base_sc:.2f}"]
    for ev in events:
        if ev.get("stage") == "prior":
            continue
        d = float(ev.get("delta_score") or 0.0)
        if not show_zero and abs(d) < 0.05:
            continue
        wf_parts.append(f"{d:+.2f} ({ev.get('channel') or ev.get('stage')})")
    wf_parts.append(f"Final {final_sc:.2f}")
    lines.append("Waterfall: " + " -> ".join(wf_parts))
    lines.append("-" * 78)

    for ev in events:
        stage = str(ev.get("stage") or "")
        d = float(ev.get("delta_score") or 0.0)
        if stage != "prior" and not show_zero and abs(d) < 0.05:
            continue
        tag = "[BASE]" if stage == "prior" else ("[+]" if d > 0 else ("[-]" if d < 0 else "[=]"))
        delta_str = f"{d:.2f}" if stage == "prior" else f"{d:+.2f}"
        ch = ev.get("channel") or stage
        scorer = ev.get("scorer") or ""
        header = f"{tag:>6} {delta_str:>7}  {ch}  (scorer: {scorer})"
        lines.append(header)

        meta_bits: list[str] = []
        if ev.get("before_score") is not None and ev.get("after_score") is not None:
            meta_bits.append(f"Score: {float(ev['before_score']):.2f} -> {float(ev['after_score']):.2f}")
        if ev.get("delta_llr") is not None:
            meta_bits.append(f"LLR: {float(ev['delta_llr']):+.4f}")
        if meta_bits:
            lines.append("       " + "  |  ".join(meta_bits))

        reason = str(ev.get("reason") or "").strip()
        if reason:
            lines.append(f"       依据: {reason}")
        ev_compact = _format_evidence_compact(ev.get("evidence") or {})
        if ev_compact:
            lines.append(f"       输入特征: {ev_compact}")
        code_ev = ev.get("code_evidence") or []
        if code_ev:
            lines.append("       源码证据:")
            for ce in code_ev:
                lines.append(f"         L{ce.get('line', '?')}: {ce.get('code', '')}   [{ce.get('match', '')}]")

    if show_suppressed and sup_details:
        lines.append("-" * 78)
        lines.append("已压制/去重通道 (未计入最终分值):")
        for sd in sup_details:
            raw_s = f" (raw_llr={float(sd['raw_llr']):+.3f})" if sd.get("raw_llr") is not None else ""
            lines.append(f"  - {sd.get('channel')}{raw_s}: {sd.get('reason', '')} [scorer: {sd.get('scorer', '')}]")

    return "\n".join(lines)


def format_node_score_breakdown_markdown(
    record_or_node: SurfaceNode | dict[str, Any],
    *,
    show_suppressed: bool = True,
) -> list[str]:
    """Render a collapsible Markdown ``<details>`` breakdown table for one scored node."""
    rec = _normalize_trace_record(record_or_node)
    sym = str(rec.get("symbol") or rec.get("node_id") or "<unknown>").replace("|", "/")
    fp = str(rec.get("file_path") or "").replace("|", "/")
    sl = int(rec.get("start_line") or 0)
    el = int(rec.get("end_line") or 0)
    loc = f"{fp}:{sl}-{el}" if (fp and sl) else fp
    final_sc = float(rec.get("final_score") or 0.0)
    tier = rec.get("evidence_tier") or "UNKNOWN"
    k4 = rec.get("k4_status") or "UNPROVEN"
    events: list[dict[str, Any]] = list(rec.get("events") or [])
    sup_details: list[dict[str, Any]] = list(rec.get("suppressed_details") or [])

    if not events:
        return []

    lines: list[str] = [
        f"<details><summary><code>{sym}</code> — Score <b>{final_sc:.2f}</b> (<code>{tier}/{k4}</code>, <code>{loc}</code>)</summary>",
        "",
        "| Delta | Score Flow | Channel / Scorer | 触发依据与输入特征 | 源码证据 |",
        "| ---: | :---: | :--- | :--- | :--- |",
    ]
    for ev in events:
        stage = str(ev.get("stage") or "")
        d = float(ev.get("delta_score") or 0.0)
        if stage != "prior" and abs(d) < 0.05:
            continue
        delta_s = f"Base `{d:.2f}`" if stage == "prior" else (f"**`{d:+.2f}`**")
        if ev.get("before_score") is not None and ev.get("after_score") is not None:
            flow_s = f"{float(ev['before_score']):.1f} -> {float(ev['after_score']):.1f}"
        else:
            flow_s = "-"
        ch = str(ev.get("channel") or stage).replace("|", "/")
        sc = str(ev.get("scorer") or "").replace("|", "/")
        llr_s = f" (LLR `{float(ev['delta_llr']):+.2f}`)" if ev.get("delta_llr") is not None else ""
        ch_col = f"`{ch}`{llr_s}<br><sub>`{sc}`</sub>"

        reason = str(ev.get("reason") or "").replace("|", "\|")
        ev_compact = _format_evidence_compact(ev.get("evidence") or {}, max_items=4).replace("|", "\|")
        basis_col = reason
        if ev_compact:
            basis_col = f"{reason}<br><sub>{ev_compact}</sub>" if reason else ev_compact

        code_ev = ev.get("code_evidence") or []
        if code_ev:
            code_parts = []
            for ce in code_ev[:2]:
                clean_c = str(ce.get("code", "")).replace("|", "/").replace("`", "'")[:72]
                code_parts.append(f"`L{ce.get('line', '?')}` `{clean_c}`")
            code_col = "<br>".join(code_parts)
        else:
            code_col = "-"

        lines.append(f"| {delta_s} | {flow_s} | {ch_col} | {basis_col} | {code_col} |")

    if show_suppressed and sup_details:
        sup_s = ", ".join(
            f"`{sd.get('channel')}` ({sd.get('reason', '')})" for sd in sup_details[:5]
        )
        lines.append("")
        lines.append(f"- **已压制/去重通道**: {sup_s}")

    lines.append("")
    lines.append("</details>")
    lines.append("")
    return lines


def load_score_trace_records(path: Path) -> list[dict[str, Any]]:
    """Load score trace records from an output dir, ``score_trace.jsonl``, or ``nodes.json``."""
    target = path
    if target.is_dir():
        cand_jsonl = target / "score_trace.jsonl"
        cand_nodes = target / "nodes.json"
        if cand_jsonl.is_file():
            target = cand_jsonl
        elif cand_nodes.is_file():
            target = cand_nodes
        else:
            raise FileNotFoundError(f"No score_trace.jsonl or nodes.json found in {path}")
    if not target.is_file():
        raise FileNotFoundError(f"Score trace file not found: {target}")

    raw_text = target.read_text(encoding="utf-8").strip()
    if not raw_text:
        return []
    if target.suffix.lower() == ".jsonl":
        return [_normalize_trace_record(json.loads(line)) for line in raw_text.splitlines() if line.strip()]
    data = json.loads(raw_text)
    if isinstance(data, list):
        return [_normalize_trace_record(item) for item in data if isinstance(item, dict)]
    if isinstance(data, dict) and isinstance(data.get("nodes"), list):
        return [_normalize_trace_record(item) for item in data["nodes"] if isinstance(item, dict)]
    return []


def filter_score_trace_records(
    records: list[dict[str, Any]],
    query: str | None = None,
    *,
    top_k: int = 5,
) -> list[dict[str, Any]]:
    """Filter trace records by symbol/node_id/file_path/file:line substring (case-insensitive)."""
    if query:
        q = query.strip().lower()
        exact: list[dict[str, Any]] = []
        partial: list[dict[str, Any]] = []
        for r in records:
            sym = str(r.get("symbol") or "").lower()
            nid = str(r.get("node_id") or "").lower()
            fp = str(r.get("file_path") or "").lower()
            loc = f"{fp}:{r.get('start_line', '')}"
            if q in {sym, nid, fp, loc}:
                exact.append(r)
            elif q in sym or q in nid or q in fp or q in loc:
                partial.append(r)
        matched = exact + partial
    else:
        matched = list(records)
    if top_k > 0:
        return matched[:top_k]
    return matched


def explain_score_trace(
    records_or_path: Path | list[SurfaceNode] | list[dict[str, Any]],
    *,
    query: str | None = None,
    top_k: int = 5,
    show_suppressed: bool = True,
) -> str:
    """High-level entry point to render per-scorer breakdowns for queried or Top-K nodes."""
    if isinstance(records_or_path, Path):
        records = load_score_trace_records(records_or_path)
    else:
        records = [_normalize_trace_record(x) for x in records_or_path]
    matched = filter_score_trace_records(records, query=query, top_k=top_k)
    if not matched:
        return f"[INFO] 未找到匹配 `{query}` 的函数评分记录。" if query else "[INFO] 没有可展示的函数评分记录。"
    return "\n\n".join(
        format_node_score_breakdown_terminal(r, show_suppressed=show_suppressed)
        for r in matched
    )
