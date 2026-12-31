"""Modular 7-stage ranking & verification pipeline for Hnuhound v3.0.

Decomposed from the monolithic 1,128-line `rank_and_enrich_nodes()` into
independently testable, profileable, and disableable PipelineStages:
  1. `ir_ssa_and_shards`                  — IR/SSA multi-hop flow, repo sharding, 2D structural entropy & IRIS guard mining
  2. `local_metrics`                      — Per-node CS metrics, Causal SCM, Hoare K3, Noisy-OR, Shapley & local LLRs
  3. `global_graph_and_disproof`          — Surprisal, Symbol/Type Table, Android/API flows, Call Graph, Disproofs, Sibling Guard & Merlin/Chucky
  4. `bayesian_calibration`               — Correlated-LLR deduplication, Bayesian Log-Odds, ScoreLedger attribution & Merlin closed-loop
  5. `cybernetic_cegar_and_smt`           — Metadata, Kalman controller, Mini-CEGAR, Exclusions, Quorum, Polyglot/POIV, Z3 SMT & ScoringHooks
  6. `selection_and_compression`          — Paired dataset/LTR, Radon-Nikodym, Stackelberg, IB snippet compression & CELF selection
  7. `chains_stratification_and_finalize` — Call-chain bundles, FP diagnosis, K4/Tier stratification, Exploitability profiles & meta assembly
"""

from __future__ import annotations

import math
import re
from collections import Counter
from pathlib import Path
from typing import Any

from ..android_flows import (
    analyze_cross_component_intent_and_webview_flows,
    analyze_indirect_js_bridges,
    analyze_shared_preferences_flows,
)
from ..api_surface import extract_api_surface
from ..ast_backend import get_available_ast_languages
from ..cegar_refiner import (
    extract_security_metadata,
    run_demand_driven_cegar,
)
from ..cs_security import (
    analyze_cpg_structural_patterns,
    build_glue_symbol_reachability,
    compute_git_churn_prior,
    compute_halstead_metrics,
    compute_mccabe_complexity,
    enrich_interprocedural_callgraph,
)
from ..cybernetics import (
    apply_cybernetic_control,
    recommend_next_probes,
    run_internal_fixed_point_refinement,
)
from ..feedback_store import fit_online_channel_calibration, has_any_feedback
from ..data_pipeline import (
    apply_feedback_rerank,
    build_paired_fix_dataset,
    cluster_root_causes,
    filter_excluded_nodes,
    train_pairwise_ltr,
)
from ..disproof import (
    attach_evidence_balance,
    compute_infeasibility_disproofs,
    detect_two_graph_energy_conflicts,
    diagnose_false_positives,
    propagate_caller_guards,
)
from ..exploitability import synthesize_exploitability_profiles
from ..feature_miner import mine_git_fix_features
from ..geometry_tensor import (
    build_call_chain_bundles,
    compute_cp_tensor_anomalies,
    compute_forman_ricci_curvature,
    compute_sheaf_h1_obstructions,
    compute_source_sink_restriction_ranks,
    find_h1_call_cycles,
    mine_repo_private_guards,
)
from ..ir_ssa_flow import run_ir_ssa_multihop_analysis
from ..math_theory import (
    CausalReport,
    SIGNAL_PROBS,
    analyze_intra_procedural_causality,
    analyze_rolecast_consistency,
    bayesian_log_odds_update,
    celf_submodular_select,
    code_structural_entropy,
    compute_file_risk_rankings,
    compute_impact_and_risk_scores,
    compute_radon_nikodym_density,
    compute_structural_entropy_couplings,
    empirical_bayes_guard_inconsistency,
    estimate_empirical_bayes_guard_prior,
    LogicVerdict,
    evaluate_hoare_k3_logic,
    exact_noisy_or_shapley,
    noisy_or_probability,
    solve_stackelberg_allocation,
)
from ..merlin_chucky_inference import build_merlin_eig_guard_candidates, run_merlin_chucky_inference
from ..models import SurfaceNode
from ..polyglot_v217 import (
    link_polyglot_boundaries,
    pair_poiv_gadgets,
)
from ..ranking_helpers import (
    _deduplicate_vendored_nodes,
    _demote_opt_in_config_gated_nodes,
    _is_exposed_entry,
    assign_shard_id,
    compress_code_slice,
    compute_node_surprisal_bonuses,
    partition_repo_shards,
)
from ..rust_bridge import (
    get_rust_backend_info,
    rust_batch_causality,
    rust_batch_k3_prescreen,
    rust_batch_metrics,
    rust_compress_slices,
)
from ..security_audit_v216 import (
    analyze_attack_surface_exposure,
    apply_threat_model,
    evaluate_three_axis_quorum,
    expand_confirmed_variants,
)
from ..sibling_guard_anomaly import detect_sibling_guard_anomalies
from ..smt_z3 import refine_nodes_with_z3
from ..symbol_table import build_repo_symbol_table
from ..v3_scoring import (
    apply_merlin_closed_loop_refinement,
    deduplicate_correlated_llrs,
    stratify_evidence_tiers,
)
from .context import PipelineContext
from .stage import FunctionStage, PipelineRunner


def stage_ir_ssa_and_shards(ctx: PipelineContext) -> None:
    """Stage 1: IR/SSA multi-hop taint flow, repository sharding, 2D entropy & IRIS guard mining."""
    source_root = ctx.source_root
    nodes = ctx.nodes
    rel_files = ctx.rel_files
    cfg = ctx.config
    manifest_package = cfg.manifest_package
    non_exported_classes = cfg.non_exported_classes
    external_summaries = cfg.external_summaries
    auto_eig_second_pass = cfg.auto_eig_second_pass
    exp_cls_for_ssa = {
        n.class_name.split("$", 1)[0]
        for n in nodes
        if n.class_name and (n.context.get("exported") or n.context.get("component_class_exported") or n.context.get("deeplinks"))
    }
    unexp_cls_for_ssa = set(non_exported_classes or ()) | {
        n.class_name.split("$", 1)[0]
        for n in nodes
        if n.class_name and (n.context.get("manifest_explicitly_unexported") or n.context.get("debug_only_gate"))
    }
    ir_ssa_res = run_ir_ssa_multihop_analysis(
        source_root,
        rel_files,
        nodes,
        app_package=manifest_package,
        exported_classes=exp_cls_for_ssa,
        unexported_classes=unexp_cls_for_ssa,
        external_summaries=external_summaries,
        auto_eig_second_pass=auto_eig_second_pass,
    )

    shards = partition_repo_shards(source_root, rel_files)
    for n in nodes:
        sid = assign_shard_id(n.file_path, shards)
        n.shard_id = sid
        if sid in shards:
            shards[sid].node_count += 1

    # 1. Information Theory: 2D Structural Entropy cross-shard coupling (Li & Pan 2016)
    shard_file_map = {sid: sh.files for sid, sh in shards.items()}
    couplings = compute_structural_entropy_couplings(source_root, shard_file_map)
    coupled_shards_map: dict[str, set[str]] = {}
    coupled_files_map: dict[str, list[str]] = {}
    for sid, edges in couplings.items():
        if sid in shards:
            shards[sid].coupled_shards = [e.to_dict() for e in edges]
        coupled_shards_map[sid] = {e.partner_shard for e in edges}
        partner_files: list[str] = []
        for e in edges:
            for cf in e.coupled_files:
                if cf not in partner_files:
                    partner_files.append(cf)
        coupled_files_map[sid] = partner_files[:6]

    # 1b. IRIS-inspired (ICLR 2025) repo-specific private fail-closed guard mining
    mined_guards = mine_repo_private_guards(nodes)
    mined_guard_re = (
        re.compile(r"\b(?:" + "|".join(re.escape(g) for g in mined_guards) + r")\s*\(")
        if mined_guards
        else None
    )

    ctx.ir_ssa_res = ir_ssa_res
    ctx.shards = shards
    ctx.state.update({
        "couplings": couplings,
        "coupled_shards_map": coupled_shards_map,
        "coupled_files_map": coupled_files_map,
        "mined_guards": mined_guards,
        "mined_guard_re": mined_guard_re,
    })


def stage_local_metrics(ctx: PipelineContext) -> None:
    """Stage 2: Per-node CS/Security metrics, Causal SCM, Hoare K3, Noisy-OR, Shapley & local LLRs."""
    nodes = ctx.nodes
    cfg = ctx.config
    manifest_package = cfg.manifest_package
    non_exported_classes = cfg.non_exported_classes
    plugin_mode = cfg.plugin_mode
    base_rate_intercept = cfg.base_rate_intercept
    ir_ssa_res = ctx.ir_ssa_res
    coupled_files_map = ctx.state.get("coupled_files_map", {})
    mined_guard_re = ctx.state.get("mined_guard_re")
    # 2. Local Stage: Per-node CS/Security metrics, Field-Sensitive Causal SCM,
    #    Check-Before-Use Hoare K3, Noisy-OR prior, Exact Shapley, & Local Log-Odds
    entry_node_ids: set[str] = set()
    llr_by_node: dict[str, dict[str, float]] = {}

    pierced_by_ssa = set(ir_ssa_res.get("pierced_unexported_classes") or ())
    eff_non_exported: set[str] = set(non_exported_classes or ()) - pierced_by_ssa
    for n in nodes:
        if n.context.get("debug_only_gate") or n.context.get("manifest_explicitly_unexported"):
            if n.class_name:
                root_cn = n.class_name.split("$", 1)[0]
                if root_cn not in pierced_by_ssa:
                    eff_non_exported.add(n.class_name)
                    eff_non_exported.add(root_cn)

    rust_metrics_map = rust_batch_metrics(
        [{"node_id": n.node_id, "method_name": n.method_name, "code": n.snippet} for n in nodes]
    )
    exposed_map = {n.node_id: _is_exposed_entry(n, plugin_mode=plugin_mode) for n in nodes}
    rust_causal_map = rust_batch_causality(
        [
            {"node_id": n.node_id, "code": n.snippet, "has_external_entry": exposed_map[n.node_id]}
            for n in nodes
        ]
    )
    rust_k3_masks = rust_batch_k3_prescreen(
        [{"node_id": n.node_id, "code": n.snippet} for n in nodes]
    )

    for n in nodes:
        raw_code = n.snippet
        exposed = exposed_map[n.node_id]
        if exposed:
            entry_node_ids.add(n.node_id)
        if coupled_files_map.get(n.shard_id):
            n.context["coupled_partner_files"] = coupled_files_map[n.shard_id]

        # Apply IRIS mined private guards before guard-inconsistency & logic calibration
        mined_hits: list[str] = []
        if mined_guard_re is not None:
            mined_hits = sorted(set(m.group(0).rstrip("( \t") for m in mined_guard_re.finditer(raw_code)))
            if mined_hits:
                n.has_guard_check = True
                n.context["iris_mined_guards"] = mined_hits

        rm = rust_metrics_map.get(n.node_id) if rust_metrics_map is not None else None
        if rm is not None:
            n.structural_entropy = float(rm["structural_entropy"])
            v_g = int(rm["cyclomatic_complexity"])
            max_nest = int(rm["max_nesting_depth"])
            hal_dict = rm["halstead"]
            est_bugs = float(hal_dict["estimated_bugs"])
            cpg_pat = rm["cpg_patterns"]
        else:
            n.structural_entropy = code_structural_entropy(raw_code)
            v_g, max_nest = compute_mccabe_complexity(raw_code)
            hal = compute_halstead_metrics(raw_code)
            hal_dict = hal.to_dict()
            est_bugs = hal.estimated_bugs
            cpg_pat = analyze_cpg_structural_patterns(raw_code, method_name=n.method_name)

        if cpg_pat["unbounded_loop_growth"] and "unbounded_loop_growth" not in n.signals:
            n.signals.append("unbounded_loop_growth")
        if cpg_pat["int_arith_before_alloc_or_copy"] and "integer_arith_alloc" not in n.signals:
            n.signals.append("integer_arith_alloc")

        n.cs_metrics = {
            "cyclomatic_complexity": v_g,
            "max_nesting_depth": max_nest,
            "halstead": hal_dict,
            "cpg_patterns": cpg_pat,
        }

        rc = rust_causal_map.get(n.node_id) if rust_causal_map is not None else None
        if rc is not None:
            causal = CausalReport(
                source_vars=list(rc.get("source_vars") or []),
                sink_vars=list(rc.get("sink_vars") or []),
                causal_path_linked=bool(rc.get("causal_path_linked", False)),
                mediator_blocked=bool(rc.get("mediator_blocked", False)),
                constant_sink_only=bool(rc.get("constant_sink_only", False)),
                ace=float(rc.get("ace", 0.0)),
            )
        else:
            causal = analyze_intra_procedural_causality(raw_code, has_external_entry=exposed)
        n.causal_analysis = causal.to_dict()

        logic = evaluate_hoare_k3_logic(
            raw_code,
            n.signals,
            causal,
            method_name=n.method_name,
            is_exposed_entry=exposed,
            context=n.context,
            prescreen_mask=(rust_k3_masks.get(n.node_id) if rust_k3_masks is not None else None),
        )
        if n.language == "go" and isinstance(n.logic_verdict, dict) and n.logic_verdict.get("status") in {"VIOLATED", "SATISFIED"}:
            go_lv = n.logic_verdict
            go_viols = list(go_lv.get("explicit_violations") or ())
            if go_lv.get("status") == "VIOLATED" and not go_viols and go_lv.get("reason"):
                go_viols = [str(go_lv["reason"])]
                go_lv["explicit_violations"] = go_viols
            # Merge any framework/K3 explicit violations discovered by evaluate_hoare_k3_logic
            for ev in logic.explicit_violations:
                if ev not in go_viols:
                    go_viols.append(ev)
            merged_status = "VIOLATED" if go_viols else str(go_lv.get("status", "UNPROVEN"))
            merged_k4 = (
                "MANIFEST_VIOLATED"
                if go_viols and str(go_lv.get("k4_status") or "") != "LATENT_VIOLATED"
                else str(go_lv.get("k4_status") or "")
            )
            logic = LogicVerdict(
                status=merged_status,
                obligations=list(go_lv.get("obligations") or logic.obligations or ()),
                horn_rules_fired=list(go_lv.get("horn_rules_fired") or logic.horn_rules_fired or ()),
                explicit_violations=go_viols,
                k4_status=merged_k4,
                latent_violations=list(go_lv.get("latent_violations") or logic.latent_violations or ()),
            )
            n.logic_verdict = logic.to_dict()
        else:
            n.logic_verdict = logic.to_dict()

        # Pure Noisy-OR prior (no double counting with raw parser BaseWeight)
        feat_probs: dict[str, float] = {}
        for sig in n.signals:
            feat_probs[sig] = SIGNAL_PROBS.get(sig, 0.30)
        if n.context.get("exported"):
            feat_probs["manifest_exported"] = 0.45 if not n.context.get("permission") else 0.22
        if n.context.get("deeplinks"):
            feat_probs["manifest_deeplink"] = 0.35
        if n.context.get("route"):
            feat_probs["http_route_handler"] = 0.30
        if causal.causal_path_linked and not causal.mediator_blocked:
            feat_probs["causal_unblocked_flow"] = 0.38
        for ev in logic.explicit_violations:
            feat_probs[f"violation:{ev}"] = 0.62
        for lv_tag in logic.latent_violations:
            feat_probs[f"latent_violation:{lv_tag}"] = 0.28

        p_prior = noisy_or_probability(feat_probs)
        if logic.status == "UNPROVEN":
            p_prior = round(min(p_prior, 0.78), 6)
        n.prior_probability = p_prior
        n.shapley_attribution = exact_noisy_or_shapley(feat_probs)

        # Local Log-Likelihood Ratio (LLR) evidence terms (Dual K4 calibration)
        if logic.status == "VIOLATED":
            k3_llr = 1.65 + min(0.90, max(0, len(logic.explicit_violations) - 1) * 0.45)
        elif logic.k4_status == "LATENT_VIOLATED":
            k3_llr = 0.55
        elif logic.status == "SATISFIED":
            k3_llr = -1.35
        else:
            k3_llr = 0.0
        # P0: A bare `== null` / `!= null` check is NOT a security mediator for explicit injection/eval/deser violations.
        if (
            logic.status == "VIOLATED"
            and causal.mediator_blocked
            and logic.explicit_violations
            and not any("null" in v for v in logic.explicit_violations)
            and re.search(r"(?:==|!=)\s*(?:null|nullptr|NULL)\b", raw_code)
            and not re.search(
                r"\b(?:getCanonicalPath|realpath|startsWith|equalsIgnoreCase|getHost|getScheme|"
                r"disallow-doctype-decl|FEATURE_SECURE_PROCESSING|ObjectInputFilter|SimpleEvaluationContext|"
                r"DOMPurify|sanitize|escapeHtml|htmlspecialchars|intval|basename|filter_var|prepare|bindParam|"
                r"escapeshellarg|allowed_classes|checkCallingPermission|VerifyPermission|jwt\.verify|"
                r"SafeMul|CheckOverflow|__builtin_mul_overflow|ClassFilter|isShellSafe)\b",
                raw_code,
                re.IGNORECASE,
            )
        ):
            causal.mediator_blocked = False
            n.causal_analysis["mediator_blocked"] = False
            if float(causal.ace) < 0.0:
                causal.ace = 0.0
                n.causal_analysis["ace"] = 0.0

        causal_llr = round(causal.ace * 2.2, 4)
        if causal.mediator_blocked and causal_llr > 0.0:
            # Blocked mediator (guard/sanitizer on path) must never contribute positive causal LLR
            causal_llr = -0.12 if causal.causal_path_linked else 0.0
            causal.ace = round(min(float(causal.ace), -0.05 if causal.causal_path_linked else 0.0), 3)
            n.causal_analysis["ace"] = causal.ace
        if causal.constant_sink_only and logic.status != "VIOLATED":
            causal_llr = min(causal_llr, -0.95)
        complexity_llr = round(
            min(0.45, 0.12 * math.log1p(max(0, v_g - 1)) + min(0.18, est_bugs * 0.22) + min(0.12, n.structural_entropy * 0.05)),
            4,
        )
        proxy_llr = -1.25 if (n.context.get("is_client_proxy") and logic.status != "VIOLATED") else 0.0

        local_llrs = {
            "hoare_k3": round(k3_llr, 4),
            "causal_ace": causal_llr,
            "complexity": complexity_llr,
        }
        if mined_hits and logic.status == "UNPROVEN":
            local_llrs["iris_private_guard"] = -0.22
        if proxy_llr != 0.0:
            local_llrs["client_proxy"] = proxy_llr
        # Business app-package affinity vs internal platform/SDK/framework/MIUI stub layer attenuation
        if manifest_package and n.language == "java":
            mod_name = n.module_name or ""
            mod_low = mod_name.lower()
            fp_low = "/" + n.file_path.lower() + "/"
            in_app_pkg = bool(
                mod_name == manifest_package or mod_name.startswith(manifest_package + ".")
            )
            is_framework_layer = bool(
                re.search(r"/(?:platform|sdk|framework|infra|common/base|thirdparty|third_party|libbase|miui|aidl)/", fp_low)
                or re.search(r"(?:^|\.)(?:platform|sdk|framework|infra|miui|aidl)\b", mod_low)
            )
            if in_app_pkg and not is_framework_layer:
                n.context["in_app_package"] = True
                local_llrs["business_app_package"] = 0.65
            elif is_framework_layer and not n.context.get("exported") and logic.status != "VIOLATED":
                n.context["framework_sdk_layer"] = True
                local_llrs["framework_sdk_layer"] = -0.65
        llr_by_node[n.node_id] = local_llrs

        # Preliminary local posterior score (used as input to backward call-graph propagation)
        p_local, score_local = bayesian_log_odds_update(
            p_prior, local_llrs, base_rate_intercept=base_rate_intercept
        )
        n.posterior_probability = p_local
        n.priority_score = score_local

    ctx.entry_node_ids = entry_node_ids
    ctx.llr_by_node = llr_by_node
    ctx.state["eff_non_exported"] = eff_non_exported


def stage_global_graph_and_disproof(ctx: PipelineContext) -> None:
    """Stage 3: Surprisal, Symbol Table, Cross-Method/Android Flows, Call Graph, Disproofs & Merlin/Chucky."""
    source_root = ctx.source_root
    nodes = ctx.nodes
    rel_files = ctx.rel_files
    cfg = ctx.config
    use_git_churn = cfg.use_git_churn
    mine_git_features = cfg.mine_git_features
    manifest_package = cfg.manifest_package
    legacy_v2_math = cfg.legacy_v2_math
    _disabled = cfg.disabled_stages
    shards = ctx.shards
    ir_ssa_res = ctx.ir_ssa_res
    llr_by_node = ctx.llr_by_node
    entry_node_ids = ctx.entry_node_ids
    coupled_shards_map = ctx.state.get("coupled_shards_map", {})
    eff_non_exported = ctx.state.get("eff_non_exported", set())
    # 3. Global Context Stage: Shannon Surprisal, Empirical Bayes Guard, RoleCast, Bidirectional Call-Graph, Git Churn
    sig_map = {n.node_id: n.signals for n in nodes}
    surprisals = compute_node_surprisal_bonuses(sig_map)
    for n in nodes:
        if n.node_id in surprisals:
            _, bits = surprisals[n.node_id]
            n.surprisal_bits = bits
            llr_by_node[n.node_id]["shannon_surprisal"] = round(min(0.55, 0.065 * bits), 4)

    by_file: dict[str, list[SurfaceNode]] = {}
    for n in nodes:
        by_file.setdefault(n.file_path, []).append(n)
    file_guard_stats = [
        (sum(1 for x in grp if x.has_guard_check), len(grp))
        for grp in by_file.values()
        if len(grp) >= 2
    ]
    alpha0, beta0 = estimate_empirical_bayes_guard_prior(file_guard_stats)
    for grp in by_file.values():
        if len(grp) < 3:
            continue
        guarded = sum(1 for x in grp if x.has_guard_check)
        bonus, bits, p_post = empirical_bayes_guard_inconsistency(
            guarded_siblings=guarded,
            total_siblings=len(grp),
            alpha0=alpha0,
            beta0=beta0,
        )
        if bonus <= 0.0:
            continue
        for n in grp:
            if not n.has_guard_check:
                n.guard_inconsistency_bits = bits
                n.context["eb_sibling_guard_posterior"] = p_post
                llr_by_node[n.node_id]["eb_guard_anomaly"] = round(min(0.75, 0.22 * bits), 4)

    # Sink-independent AuthZ & Resource-Ownership Consistency Matrix LLR
    for n in nodes:
        az_info = n.context.get("authz_matrix_anomaly")
        if isinstance(az_info, dict):
            az_bits = float(az_info.get("surprisal_bits", 0.0))
            az_mut = bool(az_info.get("mutating", False))
            llr_by_node[n.node_id]["authz_matrix_consistency"] = round(
                min(1.35, 0.35 * az_bits + (0.25 if az_mut else 0.0)), 4
            )

    # RoleCast consistency (record LLR instead of raw double-counted addition)
    rolecast_stats = analyze_rolecast_consistency(nodes, alpha0=alpha0, beta0=beta0)
    for n in nodes:
        rc_info = n.context.get("rolecast_missing_auth")
        if rc_info:
            llr_by_node[n.node_id]["rolecast_missing_auth"] = round(
                min(0.85, 0.25 * float(rc_info.get("surprisal_bits", 0.0))), 4
            )

    # Build dual-mode AST / Structural Symbol, Inheritance & Type Table (single pass, shared file cache)
    symbol_table = build_repo_symbol_table(source_root, rel_files)

    # Client-to-server business API & dynamic-testing attack-surface map (IDOR / State Machine / Signing / Device Sharing)
    api_surface_full = extract_api_surface(
        source_root, rel_files, file_texts=symbol_table.file_texts
    )
    api_surface_summary = {
        "files_with_api_surface": api_surface_full.get("files_with_api_surface", 0),
        "total_endpoints": api_surface_full.get("total_endpoints", 0),
        "by_category": api_surface_full.get("by_category", {}),
        "rn_native_bridges_count": api_surface_full.get("rn_native_bridges_count", 0),
        "signing_sites_count": api_surface_full.get("signing_sites_count", 0),
    }

    # Cross-method member-field taint flow (`onCreate` writes `this.mUrl` -> `initWebView` reads `mUrl`)
    field_taint_links = symbol_table.find_class_field_taint_links(
        nodes, entry_node_ids, eff_non_exported
    )
    field_taint_edges: list[tuple[str, str]] = []
    for w_node, r_node, fname in field_taint_links:
        field_taint_edges.append((w_node.node_id, r_node.node_id))
        r_node.context.setdefault("field_taint_flow", []).append(
            {"writer": w_node.symbol, "field": fname}
        )
        llr_by_node[r_node.node_id]["field_taint_flow"] = 0.85

    # Cross-method indirect `addJavascriptInterface` wrapper tracking + empty bridge detection
    bridge_edges, bridge_llrs, indirect_bridge_meta = analyze_indirect_js_bridges(
        source_root, rel_files, nodes, symbol_table
    )
    for nid, bllr in bridge_llrs.items():
        if nid in llr_by_node:
            llr_by_node[nid]["indirect_js_bridge"] = round(bllr, 4)

    # Cross-component SharedPreferences / MMKV literal-key write -> read state flow
    prefs_edges, prefs_llrs, shared_prefs_meta = analyze_shared_preferences_flows(
        source_root, rel_files, nodes, entry_node_ids, symbol_table
    )
    for nid, pllr in prefs_llrs.items():
        if nid in llr_by_node:
            llr_by_node[nid]["shared_prefs_taint_flow"] = round(pllr, 4)

    # v2.6.0 Cross-component Intent / DeepLink router -> target WebView & @JavascriptInterface sink flows
    intent_edges, intent_llrs, intent_flow_meta = analyze_cross_component_intent_and_webview_flows(
        source_root,
        rel_files,
        nodes,
        entry_node_ids,
        eff_non_exported,
        symbol_table,
        ir_ssa_boundary_contracts=ir_ssa_res.get("boundary_contracts"),
    )
    node_by_id_tmp = {n.node_id: n for n in nodes}
    for nid, illr in intent_llrs.items():
        if nid in llr_by_node:
            llr_by_node[nid]["cross_component_intent_flow"] = round(illr, 4)
            _nd = node_by_id_tmp.get(nid)
            if _nd is not None and _nd.logic_verdict.get("status") == "VIOLATED":
                llr_by_node[nid]["hoare_k3"] = 1.65

    for n in nodes:
        if n.context.get("minified_third_party_sdk") and not n.context.get("reachable_via_unvalidated_intent_router"):
            llr_by_node[n.node_id]["minified_third_party_sdk"] = -1.35

    extra_flow_edges = [*field_taint_edges, *bridge_edges, *prefs_edges, *intent_edges, *(ir_ssa_res.get('edges') or [])]

    # Type- & topology-disambiguated bidirectional call graph + 4-hop full-repo glue reachability
    glue_dist = build_glue_symbol_reachability(
        source_root,
        rel_files,
        nodes,
        entry_node_ids,
        max_hops=4,
        file_texts=symbol_table.file_texts,
        precomputed_glue_callees=symbol_table.glue_callees or None,
    )
    cg_raw = enrich_interprocedural_callgraph(
        nodes,
        entry_node_ids=entry_node_ids,
        coupled_shards_map=coupled_shards_map,
        glue_reachable_dist=glue_dist,
        symbol_table=symbol_table,
        extra_directed_edges=extra_flow_edges,
        apply_direct_score_boost=False,
        return_edges=True,
    )
    directed_edges: list[tuple[str, str]] = cg_raw.pop("directed_edges", [])
    cg_stats = cg_raw
    _direct_untrusted_src_re = re.compile(
        r"\b(?:getIntent|getStringExtra|getQueryParameter|getData|getDataString|parseUri|getLastPathSegment|getParcelableExtra)\s*\("
    )
    has_android_manifest = bool(manifest_package) or any(
        ("component_type" in x.context or "manifest_explicitly_unexported" in x.context) for x in nodes
    )
    for n in nodes:
        cg_info = n.context.get("call_graph") or {}
        cg_llr = float(cg_info.get("call_graph_llr", 0.0))
        if abs(cg_llr) > 1e-6:
            llr_by_node[n.node_id]["call_graph"] = round(cg_llr, 4)
        # Generalized Call-Graph Entry-Reachability & Library-Adapter Disambiguation for Java File-IO Wrappers
        _is_unreachable_app_io = bool(
            entry_node_ids
            and n.node_id not in entry_node_ids
            and cg_info.get("entry_reachable") is False
        )
        _is_pure_lib_io_adapter = bool(
            not entry_node_ids
            and not has_android_manifest
            and n.language == "java"
            and len(rel_files) >= 5
            and cg_info.get("fan_in", 0) == 0
            and (
                re.search(r"\bprivate\s+", (n.snippet or "").splitlines()[0] if n.snippet else "")
                or (
                    n.method_name == n.class_name.rsplit("$", 1)[-1]
                    and re.search(r"\((?:[^)]*\b(?:File|Path)\b)", n.snippet or "")
                    and not re.search(r"\bnew\s+File\s*\([^,)]+,", n.snippet or "")
                )
            )
        )
        if (
            (_is_unreachable_app_io or _is_pure_lib_io_adapter)
            and n.logic_verdict.get("status") == "VIOLATED"
            and n.logic_verdict.get("explicit_violations") == ["java_arbitrary_file_write"]
            and not n.context.get("exported")
            and not n.context.get("component_class_exported")
            and not n.context.get("deeplinks")
            and not n.context.get("route")
            and not n.context.get("reachable_via_unvalidated_intent_router")
            and not (set(n.signals) & {"webview_js_bridge", "rn_native_bridge", "exported_entry_lifecycle"})
            and "@JavascriptInterface" not in n.snippet
            and not _direct_untrusted_src_re.search(n.snippet)
        ):
            n.logic_verdict["status"] = "UNPROVEN"
            n.logic_verdict["k4_status"] = "LATENT_VIOLATED"
            n.logic_verdict["latent_violations"] = ["java_arbitrary_file_write"]
            n.logic_verdict["explicit_violations"] = []
            for ob in n.logic_verdict.get("obligations") or ():
                if ob.get("k3") == "VIOLATED":
                    ob["k3"] = "UNPROVEN"
            n.logic_verdict["horn_rules_fired"] = [
                hr for hr in (n.logic_verdict.get("horn_rules_fired") or ()) if "ExplicitSafetyViolation" not in hr
            ]
            n.context["disproof_unreachable_io_wrapper"] = True
            llr_by_node[n.node_id]["hoare_k3"] = 0.0
            llr_by_node[n.node_id]["unreachable_io_wrapper"] = -0.55
            re_feats = {sig: SIGNAL_PROBS.get(sig, 0.30) for sig in n.signals}
            n.prior_probability = round(min(noisy_or_probability(re_feats), 0.78), 6)

    # 3a. Symmetric Disproof Engine: Caller-Dominated Guard Propagation & Multi-Sink Infeasibility Disproofs
    caller_guard_llrs, caller_guard_meta = propagate_caller_guards(
        nodes, directed_edges, entry_node_ids
    )
    for nid, cg_pen in caller_guard_llrs.items():
        if nid in llr_by_node:
            llr_by_node[nid]["caller_guarded"] = cg_pen

    # 3a-bis. Reverse Caller-Guard Demotion for private/protected internal sink wrappers:
    # If an internal (private/protected, non-exported) sink helper has >=1 callers in the call graph
    # and 100% of its callers are SATISFIED (guarded), demote the internal wrapper from MANIFEST_VIOLATED.
    _node_by_id_cg = {x.node_id: x for x in nodes}
    _in_callers: dict[str, list[SurfaceNode]] = {}
    for _src_id, _dst_id in directed_edges:
        if _src_id != _dst_id and _src_id in _node_by_id_cg and _dst_id in _node_by_id_cg:
            _in_callers.setdefault(_dst_id, []).append(_node_by_id_cg[_src_id])
    for n in nodes:
        if (
            n.logic_verdict.get("status") != "VIOLATED"
            or n.context.get("exported")
            or n.context.get("route")
            or n.context.get("deeplinks")
        ):
            continue
        _first_line = (n.snippet or "").lstrip().splitlines()[0] if (n.snippet or "").strip() else ""
        if not re.search(r"\b(?:private|protected)\b", _first_line):
            continue
        _viols = list(n.logic_verdict.get("explicit_violations") or ())
        if not _viols or any(v.startswith("smt_") for v in _viols):
            continue
        _callers = _in_callers.get(n.node_id) or []
        if _callers and all((c.logic_verdict or {}).get("status") == "SATISFIED" for c in _callers):
            n.logic_verdict["status"] = "SATISFIED"
            n.logic_verdict["k4_status"] = "SATISFIED"
            n.logic_verdict["latent_violations"] = list(_viols)
            n.logic_verdict["explicit_violations"] = []
            for ob in n.logic_verdict.get("obligations") or ():
                if ob.get("k3") == "VIOLATED":
                    ob["k3"] = "SATISFIED"
            n.logic_verdict["horn_rules_fired"] = [
                hr for hr in (n.logic_verdict.get("horn_rules_fired") or ()) if "ExplicitSafetyViolation" not in hr
            ]
            n.logic_verdict["horn_rules_fired"].append("AllCallersSatisfied(m) ^ PrivateHelper(m) |- CallerGuarded(m)")
            n.context["disproof_all_callers_satisfied"] = True
            llr_by_node[n.node_id]["hoare_k3"] = -1.15
            llr_by_node[n.node_id]["caller_guarded"] = min(float(llr_by_node[n.node_id].get("caller_guarded", 0.0)), -0.65)
            re_feats = {sig: SIGNAL_PROBS.get(sig, 0.30) for sig in n.signals}
            n.prior_probability = round(min(noisy_or_probability(re_feats), 0.72), 6)

    infeas_llrs, infeas_meta = compute_infeasibility_disproofs(
        source_root,
        rel_files,
        nodes,
        entry_node_ids,
        len(directed_edges),
        file_texts=symbol_table.file_texts,
    )
    for nid, dmap in infeas_llrs.items():
        if nid not in llr_by_node:
            continue
        for k, v in dmap.items():
            if k == "hoare_k3_override":
                llr_by_node[nid]["hoare_k3"] = v
            else:
                llr_by_node[nid][k] = v

    _demote_opt_in_config_gated_nodes(
        source_root, rel_files, nodes, directed_edges, symbol_table.file_texts, llr_by_node
    )

    if "sibling_guard" in _disabled:
        sibling_new_nodes, sibling_anomaly_meta = [], {"enabled": False, "disabled_by_flag": True}
    else:
        sibling_new_nodes, sibling_anomaly_meta = detect_sibling_guard_anomalies(
            source_root, rel_files, nodes, symbol_table.file_texts, llr_by_node
        )
    for _sn in sibling_new_nodes:
        _sn.shard_id = assign_shard_id(_sn.file_path, shards)
        nodes.append(_sn)
        llr_by_node.setdefault(_sn.node_id, {})

    if "merlin_chucky" in _disabled:
        merlin_chucky_meta = {"enabled": False, "disabled_by_flag": True}
        merlin_eig_candidates, merlin_candidate_summaries = [], {}
        merlin_closed_loop_meta = {"enabled": False, "promoted_to_satisfied": 0, "sanitizers_applied": []}
    else:
        merlin_chucky_meta = run_merlin_chucky_inference(
            nodes,
            directed_edges,
            llr_by_node,
            symbol_table=symbol_table,
            source_root=source_root,
            rel_files=rel_files,
            feedback=cfg.feedback,
            enable_clamping=cfg.al_merlin_clamping,
        )
        merlin_eig_candidates, merlin_candidate_summaries = build_merlin_eig_guard_candidates(merlin_chucky_meta)
        merlin_closed_loop_meta = apply_merlin_closed_loop_refinement(nodes, merlin_chucky_meta)

    # Legacy v2 speculative geometry / tensor / sheaf layers: disabled by default in v3
    if legacy_v2_math:
        forman_rep = compute_forman_ricci_curvature(directed_edges)
        h1_cycles = find_h1_call_cycles(directed_edges)
        unique_cycles = {tuple(c) for c in h1_cycles.values()}
        for n in nodes:
            f_v = forman_rep.node_curvature.get(n.node_id)
            is_choke = n.node_id in forman_rep.choke_point_ids
            cyc_members = h1_cycles.get(n.node_id)
            if f_v is not None or cyc_members:
                n.context["geometry"] = {
                    "forman_ricci_curvature": f_v if f_v is not None else 0.0,
                    "is_choke_point": is_choke,
                    "in_h1_call_cycle": bool(cyc_members),
                    "h1_cycle_size": len(cyc_members) if cyc_members else 0,
                }
            if is_choke and f_v is not None and f_v < 0.0:
                llr_by_node[n.node_id]["forman_choke_point"] = round(min(0.45, 0.08 * math.log1p(-f_v)), 4)
            if cyc_members:
                llr_by_node[n.node_id]["h1_call_cycle"] = 0.25

        tensor_llrs, tensor_meta = compute_cp_tensor_anomalies(nodes)
        for nid, t_llr in tensor_llrs.items():
            if nid in llr_by_node:
                llr_by_node[nid]["tensor_cp_anomaly"] = t_llr

        sheaf_llrs, sheaf_h1_meta = compute_sheaf_h1_obstructions(nodes, directed_edges)
        for nid, s_llr in sheaf_llrs.items():
            if nid in llr_by_node:
                llr_by_node[nid]["sheaf_h1_obstruction"] = s_llr
    else:
        from types import SimpleNamespace
        forman_rep = SimpleNamespace(
            edges_analyzed=0,
            avg_node_curvature=0.0,
            min_edge_curvature=0.0,
            choke_point_ids=set(),
            node_curvature={},
        )
        h1_cycles = {}
        unique_cycles = set()
        tensor_meta = {"enabled": False, "skipped_in_v3": True}
        sheaf_h1_meta = {"enabled": False, "skipped_in_v3": True}

    churn_files_hit = 0
    if use_git_churn and nodes:
        churn_map = compute_git_churn_prior(source_root)
        if churn_map:
            for n in nodes:
                ch = churn_map.get(n.file_path)
                if ch is not None:
                    n.context["git_churn"] = ch
                    llr_by_node[n.node_id]["git_churn"] = round(min(0.40, 0.05 * float(ch["churn_bonus"])), 4)
                    churn_files_hit += 1

    # Optional counterfactual Git fix-diff feature mining & empirical LLR calibration
    git_feature_mining: dict[str, Any] = {"enabled": False}
    if mine_git_features and nodes:
        git_feature_mining = mine_git_fix_features(source_root)
        learned_llrs = git_feature_mining.get("learned_signal_llrs") or {}
        if learned_llrs:
            for n in nodes:
                if n.logic_verdict.get("status") == "SATISFIED":
                    continue
                matched_vals = [learned_llrs[s] for s in n.signals if s in learned_llrs]
                if matched_vals:
                    llr_by_node[n.node_id]["learned_git_prior"] = round(max(matched_vals), 4)

    ctx.symbol_table = symbol_table
    ctx.directed_edges = directed_edges
    ctx.state.update({
        "alpha0": alpha0,
        "beta0": beta0,
        "rolecast_stats": rolecast_stats,
        "api_surface_full": api_surface_full,
        "api_surface_summary": api_surface_summary,
        "field_taint_links": field_taint_links,
        "indirect_bridge_meta": indirect_bridge_meta,
        "shared_prefs_meta": shared_prefs_meta,
        "intent_flow_meta": intent_flow_meta,
        "cg_stats": cg_stats,
        "caller_guard_meta": caller_guard_meta,
        "infeas_meta": infeas_meta,
        "sibling_anomaly_meta": sibling_anomaly_meta,
        "merlin_chucky_meta": merlin_chucky_meta,
        "merlin_eig_candidates": merlin_eig_candidates,
        "merlin_candidate_summaries": merlin_candidate_summaries,
        "merlin_closed_loop_meta": merlin_closed_loop_meta,
        "forman_rep": forman_rep,
        "unique_cycles": unique_cycles,
        "h1_cycles": h1_cycles,
        "sheaf_h1_meta": sheaf_h1_meta,
        "tensor_meta": tensor_meta,
        "churn_files_hit": churn_files_hit,
        "git_feature_mining": git_feature_mining,
    })


def stage_bayesian_calibration(ctx: PipelineContext) -> None:
    """Stage 4: Correlated-LLR deduplication, Bayesian Log-Odds, ScoreLedger & internal fixed-point."""
    source_root = ctx.source_root
    nodes = ctx.nodes
    cfg = ctx.config
    base_rate_intercept = cfg.base_rate_intercept
    feedback = cfg.feedback
    legacy_v2_math = cfg.legacy_v2_math
    score_ledger = ctx.score_ledger
    llr_by_node = ctx.llr_by_node
    directed_edges = ctx.directed_edges
    mined_guards = ctx.state.get("mined_guards", [])
    # Active Learning Stage: Laplace/Ridge-regularized Online Bayesian LLR Channel Calibration
    al_calibration_meta: dict[str, Any] = {"enabled": False}
    al_learned_weights: dict[str, float] = {}
    if feedback and cfg.al_online_calibration and has_any_feedback(feedback):
        al_learned_weights, al_calibration_meta = fit_online_channel_calibration(
            nodes, llr_by_node, feedback
        )

    # Unified Bayesian Log-Odds Calibration with v3 correlated-LLR deduplication
    llr_dedup_dropped = 0
    for n in nodes:
        raw_llrs = llr_by_node[n.node_id]
        is_unproven_node = (n.logic_verdict or {}).get("status", "UNPROVEN") == "UNPROVEN" and not (n.logic_verdict or {}).get("latent_violations")
        eff_llrs, dedup_info = deduplicate_correlated_llrs(
            raw_llrs, legacy_v2_math=legacy_v2_math, is_unproven=is_unproven_node
        )
        if dedup_info.get("dedup_applied"):
            llr_dedup_dropped += len(dedup_info.get("dropped_keys") or [])
            n.context["llr_dedup"] = dedup_info
        post_p, score_100 = bayesian_log_odds_update(
            n.prior_probability, eff_llrs, base_rate_intercept=base_rate_intercept
        )
        n.posterior_probability = post_p
        n.priority_score = score_100
        n.context["llr_breakdown"] = eff_llrs
        score_ledger.record_bayesian_llr(
            n,
            prior_probability=n.prior_probability,
            eff_llrs=eff_llrs,
            base_rate_intercept=base_rate_intercept,
            final_score=score_100,
            dropped_keys=dedup_info.get("dropped_keys") or [],
            raw_llrs=raw_llrs,
            dedup_info=dedup_info,
        )

    # 3b. Vendored Multi-Plugin Duplicate Collapse + Structural Shingle Root-Cause Clustering
    nodes, vendored_dups_collapsed = _deduplicate_vendored_nodes(nodes)
    all_nodes_for_chains = list(nodes)
    root_cause_clusters, cluster_meta = cluster_root_causes(nodes)

    # 3b-0. Internal Static Closed-Loop Fixed-Point Refinement (Pass 0 -> Pass T)
    pre_fp_scores = score_ledger.snapshot_scores(all_nodes_for_chains)
    internal_fp_meta = run_internal_fixed_point_refinement(
        all_nodes_for_chains,
        directed_edges,
        mined_guards=mined_guards,
    )
    score_ledger.record_stage_delta(
        all_nodes_for_chains,
        stage="internal_fixed_point",
        scorer="cybernetics.run_internal_fixed_point_refinement",
        before_scores=pre_fp_scores,
    )
    if internal_fp_meta.get("nodes_refined", 0) > 0:
        root_cause_clusters, cluster_meta = cluster_root_causes(nodes)

    feedback_meta: dict[str, Any] = {"enabled": False}
    if feedback and cfg.al_posthoc_rerank:
        pre_fb_scores = score_ledger.snapshot_scores(nodes)
        nodes, feedback_meta = apply_feedback_rerank(
            nodes, feedback, base_rate_intercept=base_rate_intercept
        )
        score_ledger.record_stage_delta(
            nodes,
            stage="feedback_rerank",
            scorer="data_pipeline.apply_feedback_rerank",
            before_scores=pre_fb_scores,
        )
        root_cause_clusters, cluster_meta = cluster_root_causes(nodes)

    # Pre-compute initial Impact & Risk so EIG active probe selection has accurate stakes
    for n in all_nodes_for_chains:
        imp, rsk, tier = compute_impact_and_risk_scores(n)
        n.impact_score = imp
        n.risk_score = rsk
        n.context["severity_tier"] = tier

    ctx.nodes = nodes
    ctx.all_nodes_for_chains = all_nodes_for_chains
    ctx.state.update({
        "llr_dedup_dropped": llr_dedup_dropped,
        "vendored_dups_collapsed": vendored_dups_collapsed,
        "root_cause_clusters": root_cause_clusters,
        "cluster_meta": cluster_meta,
        "internal_fp_meta": internal_fp_meta,
        "feedback_meta": feedback_meta,
        "al_calibration_meta": al_calibration_meta,
        "al_learned_weights": al_learned_weights,
    })


def stage_cybernetic_cegar_and_smt(ctx: PipelineContext) -> None:
    """Stage 5: Metadata, Kalman controller, Mini-CEGAR, Exclusions, Quorum, Polyglot/POIV, Z3 SMT & Hooks."""
    source_root = ctx.source_root
    nodes = ctx.nodes
    rel_files = ctx.rel_files
    cfg = ctx.config
    use_metadata = cfg.use_metadata
    runtime_observations = cfg.runtime_observations
    prior_belief_state = cfg.prior_belief_state
    cegar_rounds = cfg.cegar_rounds
    cegar_max_probes = cfg.cegar_max_probes
    exclude_patterns = cfg.exclude_patterns
    exclude_feedback = cfg.exclude_feedback
    feedback = cfg.feedback
    reachable_only = cfg.reachable_only
    plugin_mode = cfg.plugin_mode
    threat_model = cfg.threat_model
    use_smt = cfg.use_smt
    legacy_v2_math = cfg.legacy_v2_math
    _disabled = cfg.disabled_stages
    scoring_hooks = cfg.scoring_hooks
    score_ledger = ctx.score_ledger
    all_nodes_for_chains = ctx.all_nodes_for_chains
    directed_edges = ctx.directed_edges
    entry_node_ids = ctx.entry_node_ids
    symbol_table = ctx.symbol_table
    eff_non_exported = ctx.state.get("eff_non_exported", set())
    merlin_chucky_meta = ctx.state.get("merlin_chucky_meta", {})
    root_cause_clusters = ctx.state.get("root_cause_clusters", [])
    cluster_meta = ctx.state.get("cluster_meta", {})
    # 3b-ia. Non-Code Security Metadata Injection (IDL / SA / CFG / XML / Middleware)
    meta_obs: list[RuntimeObservation] = []
    sec_metadata: dict[str, Any] = {"enabled": False}
    if use_metadata:
        meta_obs, sec_metadata = extract_security_metadata(source_root, all_nodes_for_chains)

    # 3b-ib. Cybernetic Closed-Loop Kalman Controller (Metadata + External Runtime Telemetry)
    pre_kalman_scores: dict[str, float] = score_ledger.snapshot_scores(all_nodes_for_chains)
    combined_init_obs = [*meta_obs, *(runtime_observations or [])]
    cyber_meta, next_belief_state = apply_cybernetic_control(
        all_nodes_for_chains,
        directed_edges,
        observations=combined_init_obs,
        prior_state=prior_belief_state,
    )

    # 3b-ic. Demand-Driven Mini-CEGAR Deep Refiner (Cross-File Call-Site + Validator Indexing)
    cegar_round_reports: list[dict[str, Any]] = []
    cegar_probed_ids: set[str] = set()
    cegar_total_obs = 0
    cegar_channel_totals: Counter[str] = Counter()
    shared_validator_index: dict[str, str] = {}
    if cegar_rounds > 0 and cegar_max_probes > 0:
        for r_idx in range(1, cegar_rounds + 1):
            c_obs, c_meta = run_demand_driven_cegar(
                source_root,
                all_nodes_for_chains,
                directed_edges,
                rel_files=rel_files,
                max_probes=cegar_max_probes,
                already_probed=cegar_probed_ids,
                shared_validator_index=shared_validator_index,
                symbol_table=symbol_table,
                non_exported_classes=eff_non_exported,
            )
            cegar_probed_ids.update(c_meta.get("probed_ids") or [])
            cegar_total_obs += len(c_obs)
            for ck, cv in (c_meta.get("by_channel") or {}).items():
                cegar_channel_totals[ck] += cv
            cegar_round_reports.append(
                {
                    "round": r_idx,
                    "probed": c_meta.get("probed_count", 0),
                    "new_observations": len(c_obs),
                    "by_channel": c_meta.get("by_channel", {}),
                }
            )
            if not c_obs:
                break
            r_cyb_meta, next_belief_state = apply_cybernetic_control(
                all_nodes_for_chains,
                directed_edges,
                observations=c_obs,
                prior_state=next_belief_state.get("nodes"),
                process_noise_q=0.0,
            )
            cyber_meta["enabled"] = True
            cyber_meta["observations_ingested"] = int(cyber_meta.get("observations_ingested", 0)) + len(c_obs)
            cyber_meta["nodes_directly_updated"] = int(cyber_meta.get("nodes_directly_updated", 0)) + int(r_cyb_meta.get("nodes_directly_updated", 0))
            cyber_meta["nodes_diffused"] = int(cyber_meta.get("nodes_diffused", 0)) + int(r_cyb_meta.get("nodes_diffused", 0))
            cyber_meta["avg_epistemic_sigma"] = r_cyb_meta.get("avg_epistemic_sigma", cyber_meta.get("avg_epistemic_sigma", 1.0))
            for n in all_nodes_for_chains:
                # Preserve cumulative static_score & score_delta across all CEGAR rounds
                cyb_n = n.context.get("cybernetics")
                if isinstance(cyb_n, dict) and n.node_id in pre_kalman_scores:
                    s0 = pre_kalman_scores[n.node_id]
                    cyb_n["static_score"] = s0
                    cyb_n["dynamic_score"] = n.priority_score
                    cyb_n["score_delta"] = round(n.priority_score - s0, 2)
                imp, rsk, tier = compute_impact_and_risk_scores(n)
                n.impact_score = imp
                n.risk_score = rsk
                n.context["severity_tier"] = tier

    if not legacy_v2_math:
        # Prevent soft Kalman diffusion from penalizing formally proven MANIFEST_VIOLATED nodes
        for n in all_nodes_for_chains:
            lv_st = (n.logic_verdict or {}).get("status")
            b_sc = pre_kalman_scores.get(n.node_id)
            if lv_st == "VIOLATED" and b_sc is not None and n.priority_score < b_sc:
                n.priority_score = b_sc
    score_ledger.record_stage_delta(
        all_nodes_for_chains,
        stage="cybernetics_and_cegar",
        scorer="cybernetics.apply_cybernetic_control + cegar_refiner",
        before_scores=pre_kalman_scores,
    )
    cegar_summary = {
        "enabled": cegar_rounds > 0,
        "rounds_requested": cegar_rounds,
        "rounds_executed": len(cegar_round_reports),
        "total_probed": len(cegar_probed_ids),
        "total_new_observations": cegar_total_obs,
        "by_channel": dict(cegar_channel_totals.most_common()),
        "rounds": cegar_round_reports,
    }
    if cyber_meta.get("enabled") or cegar_total_obs > 0:
        root_cause_clusters, cluster_meta = cluster_root_causes(nodes)

    # 3b-ii. Exclude already-audited / baseline findings AFTER context, variant, CEGAR & runtime updates
    eff_excludes: list[str] = list(exclude_patterns or [])
    if exclude_feedback and feedback:
        for n in nodes:
            if n.context.get("feedback_status") in {"confirmed_tp", "confirmed_fp"}:
                eff_excludes.append(n.node_id)
    excluded_meta: dict[str, Any] = {"enabled": False, "excluded_count": 0}
    if eff_excludes:
        nodes, excluded_meta = filter_excluded_nodes(nodes, eff_excludes)
        root_cause_clusters, cluster_meta = cluster_root_causes(nodes)

    # 3b-iii. Optional strict `--reachable-only` gate & reachability filter
    reachable_filter_meta: dict[str, Any] = {"enabled": bool(reachable_only), "filtered_out": 0}
    if reachable_only and nodes:
        kept_reach: list[SurfaceNode] = []
        for n in nodes:
            n_ctx = n.context or {}
            cg = n_ctx.get("call_graph") or {}
            is_dead_gated = bool(
                n_ctx.get("debug_only_gate")
                or n_ctx.get("const_false_feature_gate")
                or n_ctx.get("empty_js_bridge_impl")
                or n_ctx.get("empty_js_bridge_method")
                or (n_ctx.get("unexported_provider") and not n_ctx.get("exported"))
            )
            if is_dead_gated:
                continue
            is_reach = bool(
                n_ctx.get("exported")
                or cg.get("entry_reachable")
                or cg.get("is_entry_point")
                or n_ctx.get("route")
                or n_ctx.get("indirect_js_bridge")
                or any(
                    f.get("writer_exported") or f.get("writer_tainted")
                    for f in (n_ctx.get("shared_state_flows") or [])
                )
            )
            if is_reach:
                kept_reach.append(n)
        reachable_filter_meta["filtered_out"] = len(nodes) - len(kept_reach)
        reachable_filter_meta["kept_nodes"] = len(kept_reach)
        nodes = kept_reach
        root_cause_clusters, cluster_meta = cluster_root_causes(nodes)

    # v2.16.0: Early Reachability + Config Conflicts, 3-Axis Quorum Gate, Variant Expansion & Editable Threat Model
    pre_quorum_scores = score_ledger.snapshot_scores(all_nodes_for_chains)
    attack_surface_meta = analyze_attack_surface_exposure(
        all_nodes_for_chains, source_root, rel_files, entry_node_ids
    )
    quorum_meta = evaluate_three_axis_quorum(all_nodes_for_chains, entry_node_ids, directed_edges)
    variant_meta = expand_confirmed_variants(all_nodes_for_chains)
    threat_model_meta = apply_threat_model(all_nodes_for_chains, threat_model)
    # v2.17.0: POIV Gadget Pairing + Universal Cross-Language / Cross-Process BoundaryContract Linker
    poiv_meta = pair_poiv_gadgets(all_nodes_for_chains)
    boundary_linker_meta = link_polyglot_boundaries(source_root, all_nodes_for_chains, rel_files)
    score_ledger.record_stage_delta(
        all_nodes_for_chains,
        stage="attack_surface_and_quorum",
        scorer="security_audit_v216.quorum_and_boundary_linker",
        before_scores=pre_quorum_scores,
    )
    pre_smt_scores = score_ledger.snapshot_scores(all_nodes_for_chains)
    # Z3 SMT refinement (first-class in v3)
    smt_z3_meta = refine_nodes_with_z3(
        all_nodes_for_chains,
        enabled=(use_smt and "smt_z3" not in _disabled),
        source_root=source_root,
        rel_files=rel_files,
        entry_node_ids=entry_node_ids,
    )
    if smt_z3_meta.get("enabled") and (smt_z3_meta.get("sat_violations", 0) or smt_z3_meta.get("unsat_proofs", 0)):
        nodes.sort(key=lambda x: (-x.priority_score, -x.posterior_probability, x.file_path, x.start_line))
        all_nodes_for_chains.sort(key=lambda x: (-x.priority_score, -x.posterior_probability, x.file_path, x.start_line))

    score_ledger.record_stage_delta(
        all_nodes_for_chains,
        stage="smt_z3",
        scorer="smt_z3.refine_nodes_with_z3",
        before_scores=pre_smt_scores,
    )

    # Run any registered external v3 ScoringHooks with automatic score-delta tracing
    hook_reports: list[dict[str, Any]] = []
    if scoring_hooks:
        hook_ctx = {
            "source_root": source_root,
            "rel_files": rel_files,
            "directed_edges": directed_edges,
            "entry_node_ids": entry_node_ids,
            "merlin_chucky_meta": merlin_chucky_meta,
        }
        for hk in scoring_hooks:
            h_before = score_ledger.snapshot_scores(all_nodes_for_chains)
            h_meta = hk.apply(all_nodes_for_chains, hook_ctx)
            h_changed = score_ledger.record_stage_delta(
                all_nodes_for_chains,
                stage=f"hook:{hk.name}",
                scorer=f"hook.{hk.name}",
                before_scores=h_before,
            )
            hook_reports.append({"name": hk.name, "nodes_modified": h_changed, "meta": h_meta or {}})

    pre_tier_scores = score_ledger.snapshot_scores(all_nodes_for_chains)
    v3_tier_meta = stratify_evidence_tiers(all_nodes_for_chains)
    score_ledger.record_stage_delta(
        all_nodes_for_chains,
        stage="tier_stratification",
        scorer="v3_scoring.stratify_evidence_tiers",
        before_scores=pre_tier_scores,
    )
    score_attribution_meta = score_ledger.attach_to_nodes(all_nodes_for_chains)
    exploitability_meta = synthesize_exploitability_profiles(all_nodes_for_chains)
    if not legacy_v2_math:
        nodes.sort(key=lambda x: (-x.priority_score, int(x.context.get("evidence_tier_rank", 2)), -x.posterior_probability, x.file_path, x.start_line))
        all_nodes_for_chains.sort(key=lambda x: (-x.priority_score, int(x.context.get("evidence_tier_rank", 2)), -x.posterior_probability, x.file_path, x.start_line))

    # Finalize orthogonal Impact [0, 100], Expected Risk [0, 100], and symmetric Evidence Ledger
    _, two_graph_meta = detect_two_graph_energy_conflicts(all_nodes_for_chains, directed_edges)
    evidence_meta = attach_evidence_balance(all_nodes_for_chains)
    for n in all_nodes_for_chains:
        imp, rsk, tier = compute_impact_and_risk_scores(n)
        n.impact_score = imp
        n.risk_score = rsk
        n.context["severity_tier"] = tier

    # Active Exploration Controller: rank next highest-EIG targets (excluding already CEGAR-probed nodes when possible)
    unprobed_active = [n for n in nodes if n.node_id not in cegar_probed_ids]
    next_probes = recommend_next_probes(
        unprobed_active if len(unprobed_active) >= 10 else nodes,
        max_probes=20,
        root_cause_clusters=root_cause_clusters,
        directed_edges=directed_edges,
        merlin_chucky_meta=merlin_chucky_meta,
        feedback=feedback,
        use_cluster_voi=cfg.al_cluster_voi,
    )

    ctx.nodes = nodes
    ctx.state.update({
        "sec_metadata": sec_metadata,
        "cyber_meta": cyber_meta,
        "next_belief_state": next_belief_state,
        "cegar_summary": cegar_summary,
        "excluded_meta": excluded_meta,
        "reachable_filter_meta": reachable_filter_meta,
        "root_cause_clusters": root_cause_clusters,
        "cluster_meta": cluster_meta,
        "attack_surface_meta": attack_surface_meta,
        "quorum_meta": quorum_meta,
        "variant_meta": variant_meta,
        "threat_model_meta": threat_model_meta,
        "poiv_meta": poiv_meta,
        "boundary_linker_meta": boundary_linker_meta,
        "smt_z3_meta": smt_z3_meta,
        "hook_reports": hook_reports,
        "v3_tier_meta": v3_tier_meta,
        "exploitability_meta": exploitability_meta,
        "score_attribution_meta": score_attribution_meta,
        "evidence_meta": evidence_meta,
        "two_graph_meta": two_graph_meta,
        "next_probes": next_probes,
    })


def stage_selection_and_compression(ctx: PipelineContext) -> None:
    """Stage 6: Paired dataset/LTR, Radon-Nikodym, Stackelberg, IB snippet compression & CELF selection."""
    source_root = ctx.source_root
    nodes = ctx.nodes
    cfg = ctx.config
    build_paired_dataset = cfg.build_paired_dataset
    feedback = cfg.feedback
    sort_by = cfg.sort_by
    compress_snippets = cfg.compress_snippets
    max_snippet_lines = cfg.max_snippet_lines
    use_submodular_selection = cfg.use_submodular_selection
    top_k = cfg.top_k
    legacy_v2_math = cfg.legacy_v2_math
    shards = ctx.shards
    directed_edges = ctx.directed_edges
    # 3c. Optional PrimeVul-style Clean Paired Dataset Builder + Chronological Pairwise LTR
    paired_samples_dicts: list[dict[str, Any]] = []
    paired_dataset_meta: dict[str, Any] = {"enabled": False}
    pairwise_ltr_meta: dict[str, Any] = {"enabled": False}
    if build_paired_dataset:
        paired_samples, paired_dataset_meta = build_paired_fix_dataset(source_root)
        paired_samples_dicts = [p.to_dict() for p in paired_samples]
        if paired_samples:
            pairwise_ltr_meta = train_pairwise_ltr(paired_samples)
        else:
            pairwise_ltr_meta = {"enabled": False, "reason": paired_dataset_meta.get("reason", "no_pairs")}

    # 4. Measure Theory (Radon-Nikodym & File-Level Ranking) + Game Theory (Strong Stackelberg Equilibrium)
    shard_risk_mass: dict[str, float] = {sid: 0.0 for sid in shards}
    shard_code_mass: dict[str, float] = {sid: float(max(1, len(sh.files))) for sid, sh in shards.items()}
    shard_guarded_counts: Counter[str] = Counter()
    for n in nodes:
        shard_risk_mass[n.shard_id] = shard_risk_mass.get(n.shard_id, 0.0) + n.priority_score
        if n.has_guard_check:
            shard_guarded_counts[n.shard_id] += 1

    rn_densities = compute_radon_nikodym_density(shard_risk_mass, shard_code_mass)
    restriction_ranks, restriction_rank_meta = compute_source_sink_restriction_ranks(
        nodes, directed_edges
    )
    shard_payoffs: dict[str, tuple[float, float]] = {}
    for sid, sh in shards.items():
        sh.radon_nikodym_density = rn_densities.get(sid, 1.0)
        rank_rep = restriction_ranks.get(sid)
        rank_mult = rank_rep.stackelberg_multiplier if rank_rep is not None else 1.0
        if rank_rep is not None:
            sh.joint_restriction_rank = rank_rep.to_dict()
        base_r_a = shard_risk_mass.get(sid, 0.0) / max(1.0, math.sqrt(len(sh.files)))
        r_a = max(1.0, base_r_a * rank_mult)
        guard_ratio = shard_guarded_counts[sid] / float(max(1, sh.node_count))
        c_a = round(5.0 + 25.0 * guard_ratio, 3)
        shard_payoffs[sid] = (r_a, c_a)

    effective_slots = top_k if top_k > 0 else max(1, len(nodes))
    stackelberg_budget = max(1.0, len(shards) * 0.45)
    stackelberg_allocs = solve_stackelberg_allocation(
        shard_payoffs,
        total_budget=stackelberg_budget,
        total_slots=effective_slots,
    )
    stackelberg_shard_weights: dict[str, float] = {}
    for sid, alloc in stackelberg_allocs.items():
        if sid in shards:
            st_dict = alloc.to_dict()
            rank_rep = restriction_ranks.get(sid)
            if rank_rep is not None:
                st_dict["effective_rank"] = rank_rep.effective_rank
                st_dict["rank_multiplier"] = rank_rep.stackelberg_multiplier
            shards[sid].stackelberg = st_dict
            stackelberg_shard_weights[sid] = alloc.defense_coverage

    # Aggregated File-Level Risk Ranking (Concave Tail + Top-5 Noisy-OR)
    file_rankings = compute_file_risk_rankings(nodes, top_n_files=50)

    # 5. Information Bottleneck: Format/compress snippets with 2-hop backward dependency preservation
    if compress_snippets and nodes:
        rust_slices = rust_compress_slices(
            [
                {
                    "node_id": n.node_id,
                    "code": n.snippet,
                    "start_line": n.start_line,
                    "language": n.language,
                    "max_lines": max_snippet_lines,
                }
                for n in nodes
            ]
        )
        if rust_slices is not None:
            for n in nodes:
                if n.node_id in rust_slices:
                    n.snippet = rust_slices[n.node_id]
        else:
            for n in nodes:
                n.snippet = compress_code_slice(
                    n.snippet,
                    n.start_line,
                    language=n.language,
                    max_lines=max_snippet_lines,
                )
    else:
        for n in nodes:
            n.snippet = "\n".join(
                f"{n.start_line + i:>5}: {line}"
                for i, line in enumerate(n.snippet.splitlines())
            )

    # 6. Stackelberg -> CELF Closed-Loop Monotone Submodular Selection
    nodes.sort(key=lambda x: (-x.priority_score, x.file_path, x.start_line))
    if use_submodular_selection and len(nodes) > 1:
        ordered = celf_submodular_select(
            nodes,
            k=top_k if top_k > 0 else len(nodes),
            shard_weights=stackelberg_shard_weights,
        )
    else:
        ordered = nodes[:top_k] if top_k > 0 else nodes

    for celf_idx, n in enumerate(ordered, start=1):
        n.context["celf_rank"] = celf_idx

    if sort_by == "score":
        ordered = sorted(
            ordered,
            key=lambda x: (
                -x.priority_score,
                int(x.context.get("evidence_tier_rank", 2)) if not legacy_v2_math else 0,
                -x.risk_score,
                int(x.context.get("celf_rank", 999999)),
                x.file_path,
                x.start_line,
            ),
        )
    elif sort_by == "risk":
        ordered = sorted(
            ordered,
            key=lambda x: (
                -x.risk_score,
                -x.impact_score,
                -x.priority_score,
                x.file_path,
                x.start_line,
            ),
        )
    elif sort_by == "impact":
        ordered = sorted(
            ordered,
            key=lambda x: (
                -x.impact_score,
                -x.priority_score,
                x.file_path,
                x.start_line,
            ),
        )

    ctx.ordered_nodes = ordered
    ctx.state.update({
        "paired_dataset_meta": paired_dataset_meta,
        "paired_samples_dicts": paired_samples_dicts,
        "pairwise_ltr_meta": pairwise_ltr_meta,
        "file_rankings": file_rankings,
        "stackelberg_budget": stackelberg_budget,
        "restriction_rank_meta": restriction_rank_meta,
    })


def stage_chains_stratification_and_finalize(ctx: PipelineContext) -> None:
    """Stage 7: Call-chain bundles, FP root-cause diagnosis, K4 distribution & theory_meta assembly."""
    nodes = ctx.nodes
    ordered = ctx.ordered_nodes
    all_nodes_for_chains = ctx.all_nodes_for_chains
    directed_edges = ctx.directed_edges
    ir_ssa_res = ctx.ir_ssa_res
    symbol_table = ctx.symbol_table
    profiler = ctx.profiler
    cfg = ctx.config
    max_chains = cfg.max_chains
    feedback = cfg.feedback
    legacy_v2_math = cfg.legacy_v2_math
    _disabled = cfg.disabled_stages
    sort_by = cfg.sort_by
    base_rate_intercept = cfg.base_rate_intercept
    use_submodular_selection = cfg.use_submodular_selection

    st = ctx.state
    root_cause_clusters = st.get("root_cause_clusters", [])
    llr_dedup_dropped = st.get("llr_dedup_dropped", 0)
    merlin_closed_loop_meta = st.get("merlin_closed_loop_meta", {})
    v3_tier_meta = st.get("v3_tier_meta", {})
    exploitability_meta = st.get("exploitability_meta", {})
    score_attribution_meta = st.get("score_attribution_meta", {})
    hook_reports = st.get("hook_reports", [])
    alpha0 = st.get("alpha0", 1.0)
    beta0 = st.get("beta0", 1.0)
    rolecast_stats = st.get("rolecast_stats", {})
    mined_guards = st.get("mined_guards", [])
    forman_rep = st["forman_rep"]
    unique_cycles = st.get("unique_cycles", [])
    h1_cycles = st.get("h1_cycles", {})
    sheaf_h1_meta = st.get("sheaf_h1_meta", {})
    sibling_anomaly_meta = st.get("sibling_anomaly_meta", {})
    merlin_chucky_meta = st.get("merlin_chucky_meta", {})
    tensor_meta = st.get("tensor_meta", {})
    restriction_rank_meta = st.get("restriction_rank_meta", {})
    quorum_meta = st.get("quorum_meta", {})
    attack_surface_meta = st.get("attack_surface_meta", {})
    variant_meta = st.get("variant_meta", {})
    threat_model_meta = st.get("threat_model_meta", {})
    poiv_meta = st.get("poiv_meta", {})
    boundary_linker_meta = st.get("boundary_linker_meta", {})
    smt_z3_meta = st.get("smt_z3_meta", {})
    git_feature_mining = st.get("git_feature_mining", {})
    cluster_meta = st.get("cluster_meta", {})
    vendored_dups_collapsed = st.get("vendored_dups_collapsed", 0)
    infeas_meta = st.get("infeas_meta", {})
    caller_guard_meta = st.get("caller_guard_meta", {})
    evidence_meta = st.get("evidence_meta", {})
    two_graph_meta = st.get("two_graph_meta", {})
    cyber_meta = st.get("cyber_meta", {})
    internal_fp_meta = st.get("internal_fp_meta", {})
    sec_metadata = st.get("sec_metadata", {})
    cegar_summary = st.get("cegar_summary", {})
    next_probes = st.get("next_probes", [])
    next_belief_state = st.get("next_belief_state", {})
    feedback_meta = st.get("feedback_meta", {})
    excluded_meta = st.get("excluded_meta", {})
    paired_dataset_meta = st.get("paired_dataset_meta", {})
    pairwise_ltr_meta = st.get("pairwise_ltr_meta", {})
    couplings = st.get("couplings", {})
    field_taint_links = st.get("field_taint_links", [])
    merlin_eig_candidates = st.get("merlin_eig_candidates", [])
    merlin_candidate_summaries = st.get("merlin_candidate_summaries", [])
    indirect_bridge_meta = st.get("indirect_bridge_meta", {})
    shared_prefs_meta = st.get("shared_prefs_meta", {})
    intent_flow_meta = st.get("intent_flow_meta", {})
    reachable_filter_meta = st.get("reachable_filter_meta", {})
    api_surface_summary = st.get("api_surface_summary", {})
    api_surface_full = st.get("api_surface_full", {})
    cg_stats = st.get("cg_stats", {})
    churn_files_hit = st.get("churn_files_hit", 0)
    stackelberg_budget = st.get("stackelberg_budget", 0.0)
    file_rankings = st.get("file_rankings", [])
    paired_samples_dicts = st.get("paired_samples_dicts", [])
    # 7. Bottom-Up Call-Chain Bundles (LLMDFA 2024 / RepoAudit 2025) & FP Root-Cause Diagnosis
    # Keep full pre-exclusion node lookup so upstream/downstream call context remains intact
    call_chain_bundles = build_call_chain_bundles(
        ordered, all_nodes_for_chains, directed_edges, max_bundles=max_chains
    )
    fp_diagnosis = diagnose_false_positives(ordered, all_nodes_for_chains, root_cause_clusters, feedback=feedback)

    def _resolve_k4_label(nd: SurfaceNode) -> str:
        lv = nd.logic_verdict or {}
        st_k3 = str(lv.get("status", "UNPROVEN"))
        if st_k3 == "VIOLATED":
            return "MANIFEST_VIOLATED"
        if st_k3 == "SATISFIED":
            return "SATISFIED"
        st_k4 = str(lv.get("k4_status") or "")
        if st_k4 == "LATENT_VIOLATED" or lv.get("latent_violations"):
            return "LATENT_VIOLATED"
        return "UNPROVEN"

    for n in nodes:
        if n.logic_verdict is not None:
            n.logic_verdict["k4_status"] = _resolve_k4_label(n)

    k3_counts = Counter(n.logic_verdict.get("status", "UNPROVEN") for n in nodes)
    k4_counts = Counter(_resolve_k4_label(n) for n in nodes)
    nonzero_ace = sum(1 for n in nodes if abs(float(n.causal_analysis.get("ace", 0.0))) > 1e-6)
    ast_langs = get_available_ast_languages()
    rust_info = get_rust_backend_info()
    if rust_info and rust_info.get("ast") == "tree-sitter":
        r_langs = ",".join(rust_info.get("languages") or ["java", "c", "cpp", "js", "ts", "php"])
        parser_backend_label = f"rust_tree_sitter({r_langs})"
    elif ast_langs:
        parser_backend_label = f"tree_sitter({','.join(ast_langs)})"
    else:
        parser_backend_label = "regex_brace_zero_dep"
    theory_meta = {
        "scoring_model": "v3_stratified_bayesian_log_odds" if not legacy_v2_math else "bayesian_log_odds_bounded_0_100",
        "v3_scoring": {
            "legacy_v2_math": bool(legacy_v2_math),
            "llr_dedup_dropped_channels": llr_dedup_dropped,
            "merlin_closed_loop": merlin_closed_loop_meta,
            "evidence_tiers": v3_tier_meta,
        },
        "exploitability_profiles": exploitability_meta,
        "score_attribution": score_attribution_meta,
        "scoring_hooks": hook_reports,
        "disabled_stages": sorted(_disabled),
        "pipeline_profile": profiler.summary(),
        "empirical_bayes_guard_prior": {"alpha0": alpha0, "beta0": beta0},
        "logic_k3_distribution": dict(k3_counts),
        "logic_k4_distribution": dict(k4_counts),
        "causal_nonzero_ace_nodes": nonzero_ace,
        "rolecast": rolecast_stats,
        "iris_mined_guards": mined_guards,
        "geometry_topology": {
            "forman_edges_analyzed": forman_rep.edges_analyzed,
            "forman_avg_curvature": forman_rep.avg_node_curvature,
            "forman_min_edge_curvature": forman_rep.min_edge_curvature,
            "choke_points_count": len(forman_rep.choke_point_ids),
            "h1_call_cycles_count": len(unique_cycles),
            "nodes_in_h1_cycles": len(h1_cycles),
            "sheaf_h1_obstruction": sheaf_h1_meta,
            "sibling_guard_anomaly": sibling_anomaly_meta,
            "classical_ai_inference": merlin_chucky_meta,
        },
        "tensor_cp_als": tensor_meta,
        "joint_restriction_rank": restriction_rank_meta,
        "three_axis_quorum": quorum_meta,
        "attack_surface_reduction": attack_surface_meta,
        "variant_expansion": variant_meta,
        "threat_model": threat_model_meta,
        "poiv_gadgets": poiv_meta,
        "boundary_linker": boundary_linker_meta,
        "smt_z3": smt_z3_meta,
        "git_counterfactual_mining": git_feature_mining,
        "root_cause_clustering": cluster_meta,
        "vendored_duplicates_collapsed": vendored_dups_collapsed,
        "constant_caller_attenuated_nodes": int((infeas_meta.get("by_mechanism") or {}).get("all_callers_constant_args", 0)),
        "disproof_engine": {
            "caller_guard_propagation": caller_guard_meta,
            "infeasibility_disproofs": infeas_meta,
            "evidence_balance": evidence_meta,
            "two_graph_energy_gap": two_graph_meta,
        },
        "fp_diagnosis": {k: v for k, v in fp_diagnosis.items() if k != "fp_cases"},
        "fp_diagnosis_full": fp_diagnosis,
        "cybernetics": cyber_meta,
        "internal_fixed_point": internal_fp_meta,
        "security_metadata": sec_metadata,
        "mini_cegar": cegar_summary,
        "next_probes": next_probes,
        "cybernetic_state": next_belief_state,
        "sort_by": sort_by,
        "feedback_rerank": feedback_meta,
        "active_learning": {
            "merlin_clamping_enabled": bool(cfg.al_merlin_clamping),
            "online_calibration_enabled": bool(cfg.al_online_calibration),
            "cluster_voi_enabled": bool(cfg.al_cluster_voi),
            "posthoc_rerank_enabled": bool(cfg.al_posthoc_rerank),
            "online_calibration": st.get("al_calibration_meta", {"enabled": False}),
            "learned_channel_weights": st.get("al_learned_weights", {}),
        },
        "excluded_findings": excluded_meta,
        "paired_dataset": paired_dataset_meta,
        "pairwise_ltr": pairwise_ltr_meta,
        "base_rate_intercept": base_rate_intercept,
        "coupled_shard_pairs": sum(len(v) for v in couplings.values()) // 2,
        "symbol_table": {**symbol_table.summary_dict(), "class_field_taint_links": len(field_taint_links)},
        "ir_ssa": {
            "stats": ir_ssa_res.get("stats", {}),
            "jni_links": ir_ssa_res.get("jni_links", [])[:32],
            "boundary_contracts": sorted(ir_ssa_res.get("boundary_contracts", []), key=lambda b: 0 if b.get("status") in {"violated", "active_sink_summary", "guarded_by_contract", "discharged_by_profile"} else 1)[:256],
            "external_eig_summaries": (
                list(ir_ssa_res.get("external_eig_summaries", [])[:32])
                + [
                    c for c in merlin_eig_candidates
                    if c["external_symbol"] not in {
                        e.get("external_symbol") for e in ir_ssa_res.get("external_eig_summaries", [])
                    }
                ]
            )[:40],
            "auto_verified_summaries": ir_ssa_res.get("auto_verified_summaries", {}),
            "merlin_candidate_summaries": merlin_candidate_summaries,
            "comparator_kernel": ir_ssa_res.get("comparator_kernel", {}),
            "witness_chains": (ir_ssa_res.get("bundles") or [])[:max_chains if max_chains > 0 else 50],
        },
        "android_flows": {
            "indirect_js_bridges": indirect_bridge_meta,
            "shared_preferences_flows": shared_prefs_meta,
            "cross_component_intent_flows": intent_flow_meta,
            "reachable_only_filter": reachable_filter_meta,
        },
        "api_surface": api_surface_summary,
        "api_surface_full": api_surface_full,
        "call_graph": cg_stats,
        "git_churn_nodes_enriched": churn_files_hit,
        "parser_backend": parser_backend_label,
        "native_accelerator": rust_info or {"enabled": False},
        "selection_algorithm": "stackelberg_celf_submodular" if use_submodular_selection else "linear_sort",
        "stackelberg_total_budget": round(stackelberg_budget, 3),
        "top_files": [fr.to_dict() for fr in file_rankings],
        "call_chain_bundles": call_chain_bundles,
        "root_cause_clusters": root_cause_clusters,
        "paired_samples": paired_samples_dicts,
    }
    ctx.meta = theory_meta


def build_default_ranking_pipeline() -> PipelineRunner:
    """Build the default 7-stage Hnuhound v3 ranking & verification pipeline."""
    return PipelineRunner(
        [
            FunctionStage(
                "ir_ssa_and_shards",
                stage_ir_ssa_and_shards,
                "IR/SSA multi-hop flow, sharding, 2D structural entropy & IRIS private guard mining",
            ),
            FunctionStage(
                "local_metrics",
                stage_local_metrics,
                "Per-node CS metrics, Causal SCM, Hoare K3, Noisy-OR prior, Shapley & local LLRs",
            ),
            FunctionStage(
                "global_graph_and_disproof",
                stage_global_graph_and_disproof,
                "Surprisal, Symbol Table, Android/API flows, Call Graph, Disproofs, Sibling Guard & Merlin/Chucky",
            ),
            FunctionStage(
                "bayesian_calibration",
                stage_bayesian_calibration,
                "Correlated-LLR deduplication, Bayesian Log-Odds, ScoreLedger & internal fixed-point",
            ),
            FunctionStage(
                "cybernetic_cegar_and_smt",
                stage_cybernetic_cegar_and_smt,
                "Metadata, Kalman controller, Mini-CEGAR, Exclusions, Quorum, Polyglot/POIV, Z3 SMT & ScoringHooks",
            ),
            FunctionStage(
                "selection_and_compression",
                stage_selection_and_compression,
                "Paired dataset/LTR, Radon-Nikodym, Stackelberg, IB snippet compression & CELF selection",
            ),
            FunctionStage(
                "chains_stratification_and_finalize",
                stage_chains_stratification_and_finalize,
                "Call-chain bundles, FP diagnosis, K4/Tier stratification, Exploitability profiles & meta assembly",
            ),
        ]
    )


__all__ = [
    "build_default_ranking_pipeline",
    "stage_bayesian_calibration",
    "stage_chains_stratification_and_finalize",
    "stage_cybernetic_cegar_and_smt",
    "stage_global_graph_and_disproof",
    "stage_ir_ssa_and_shards",
    "stage_local_metrics",
    "stage_selection_and_compression",
]
