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

import math
from collections import Counter, defaultdict
from dataclasses import dataclass, field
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

    elif channel in {"merlin_sanitizer", "merlin_inferred_sanitizer", "merlin_sink_wrapper", "merlin_source", "merlin_sink"}:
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
        if ctx.get("pass2_mined_guard_spec_refined"):
            ev["pass2_mined_guard_spec_refined"] = True
            parts.append("mined-guard pass2 refined")
        if ctx.get("stale_callee_risk_withdrawn"):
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
                for k in ("static_score", "dynamic_score", "score_delta", "epistemic_sigma", "observations_applied")
                if k in cyb
            }
            obs_n = cyb.get("observations_applied")
            sig = cyb.get("epistemic_sigma")
            if obs_n:
                parts.append(f"Kalman/CEGAR obs={obs_n}")
            if sig is not None:
                parts.append(f"sigma={float(sig):.2f}")
        if not parts:
            parts.append("Kalman/CEGAR belief update")

    elif stage == "attack_surface_and_quorum":
        if ctx.get("early_reachability_pre_auth"):
            ev["early_reachability_pre_auth"] = True
            parts.append("pre-auth entry reachability")
        q = ctx.get("three_axis_quorum")
        if isinstance(q, dict):
            ev["three_axis_quorum"] = {
                k: q[k] for k in ("passed_axes", "quorum_met", "exposure", "dataflow", "sink_proof", "multiplier")
                if k in q
            }
            if "passed_axes" in q:
                parts.append(f"3-axis quorum={q['passed_axes']}/3")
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
            raw_v = raw_llrs.get(ch) if raw_llrs else None
            ch_ev, ch_reason = extract_channel_evidence(node, ch, raw_llr=raw_v, eff_llr=fv)
            self._events[node.node_id].append(
                ScoreEvent(
                    stage="bayesian_llr",
                    scorer=scorer_name,
                    channel=ch,
                    delta_score=round(attr_delta, 3),
                    delta_llr=round(fv, 4),
                    reason=ch_reason,
                    evidence=ch_ev,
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
                "symbol": f"{n.class_name}::{n.method_name}" if n.class_name else n.method_name,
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
