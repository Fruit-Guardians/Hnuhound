"""Markdown report rendering (Summary, Chains, Exploitability, Score Attribution) for Hnuhound v3.0."""

from __future__ import annotations

from typing import Any

from ..chain_explain import render_scored_chains_markdown
from ..models import SurfaceNode
from ..score_trace import format_node_score_breakdown_markdown


def render_exploitability_markdown(theory_meta: dict[str, Any], *, max_rows: int = 15) -> list[str]:
    """Render the Tier-A Actionable Exploitability Profiles Markdown table."""
    exp_meta = theory_meta.get("exploitability_profiles") or {}
    exp_profs = exp_meta.get("profiles") or []
    if not exp_profs:
        return []
    lines = [
        "## Exploitability Profiles (Tier-A Actionable)",
        "",
        "| Symbol | Tier | Score | Sink Class | Auth Barrier | Repro Skeleton |",
        "| :--- | :--- | ---: | :--- | :--- | :--- |",
    ]
    for ep in exp_profs[:max_rows]:
        sym = str(ep.get("symbol", "")).replace("|", "/")
        tier = str(ep.get("evidence_tier", ""))
        sc = f"{float(ep.get('priority_score', 0.0)):.2f}"
        scls = str(ep.get("sink_class", "")).replace("|", "/")
        auth = str(ep.get("auth_barrier", ""))
        repro = str(ep.get("repro_skeleton", "")).replace("|", "/")[:110]
        lines.append(f"| `{sym}` | `{tier}` | {sc} | {scls} | `{auth}` | `{repro}` |")
    lines.append("")
    return lines


def render_score_attribution_markdown(
    theory_meta: dict[str, Any],
    *,
    nodes: list[SurfaceNode] | None = None,
    max_rows: int = 8,
    max_explain_nodes: int = 12,
) -> list[str]:
    """Render a compact repo-wide Score Attribution & Stage Profile table for TP/FP diagnostics."""
    attr = theory_meta.get("score_attribution") or {}
    pos_mass = attr.get("total_positive_score_mass") or {}
    neg_mass = attr.get("total_negative_score_mass") or {}
    pos_cnt = attr.get("top_positive_driver_counts") or {}
    neg_cnt = attr.get("top_negative_driver_counts") or {}
    if not pos_mass and not neg_mass:
        return []

    lines = [
        "## Score Attribution & Traceability Summary",
        "",
        "| Scorer Function | Top+ Node Count | Total Positive Delta | Top- Node Count | Total Negative Delta |",
        "| :--- | ---: | ---: | ---: | ---: |",
    ]
    all_scorers = list(dict.fromkeys([*pos_mass.keys(), *neg_mass.keys()]))[:max_rows]
    for sc in all_scorers:
        lines.append(
            f"| `{sc}` | {int(pos_cnt.get(sc, 0))} | +{float(pos_mass.get(sc, 0.0)):.1f} "
            f"| {int(neg_cnt.get(sc, 0))} | {float(neg_mass.get(sc, 0.0)):.1f} |"
        )
    lines.append("")

    prof = (theory_meta.get("pipeline_profile") or {}).get("stages_ms") or {}
    if prof:
        stage_str = ", ".join(f"`{k}`={v:.1f}ms" for k, v in prof.items())
        lines.append(f"- **Stage Latency Profile**: {stage_str}")
        lines.append("")

    if nodes:
        explained_rows: list[str] = []
        for n in nodes[:max_explain_nodes]:
            st_trace = (n.context or {}).get("score_trace") or {}
            summary = str(st_trace.get("explanation_summary") or "").strip()
            if not summary:
                continue
            sym = str(n.symbol).replace("|", "/")
            summary_esc = summary.replace("|", "\\|")
            explained_rows.append(f"| `{sym}` | {n.priority_score:.2f} | {summary_esc} |")
        if explained_rows:
            lines.extend(
                [
                    "### Per-Finding Score Explanations (What Influenced Each Score)",
                    "",
                    "| Symbol | Score | Score Breakdown & Influencing Evidence |",
                    "| :--- | ---: | :--- |",
                    *explained_rows,
                    "",
                    "#### Detailed Per-Scorer Attribution (Click to Expand)",
                    "",
                ]
            )
            for n in nodes[:max_explain_nodes]:
                st_trace = (n.context or {}).get("score_trace") or {}
                if st_trace.get("events"):
                    lines.extend(format_node_score_breakdown_markdown(n))
    return lines


def render_markdown_report(
    result: dict[str, Any],
    *,
    max_preview_nodes: int = 40,
    collapse_clusters: bool = True,
) -> str:
    """Render a compact Markdown index of shards, theory diagnostics, and top nodes."""
    st = result["stats"]
    th = result.get("theory", {})
    mf = result["manifest"]
    shards = result["shards"]
    nodes: list[SurfaceNode] = result["nodes"]

    lines: list[str] = [
        "# Hnuhound Static Preprocessing Report",
        "",
        "## Overview",
        f"- **Source target**: `{st['source_root']}` (mode: `{st.get('input_mode', 'directory')}`)",
        f"- **Languages mode**: `{st['languages_mode']}`",
        (
            f"- **Files scanned**: Java `{st['java_files_scanned']}` | "
            f"C `{st['c_files_scanned']}` | C++ `{st['cpp_files_scanned']}` | "
            f"Headers `{st['header_files_scanned']}` | JS/TS `{st['js_ts_files_scanned']}` | "
            f"PHP `{st['php_files_scanned']}` | Python `{st.get('python_files_scanned', 0)}` | Go `{st.get('go_files_scanned', 0)}` "
            f"(skipped third-party dirs: `{st['skipped_third_party_dirs']}`, "
            f"minified JS: `{st['skipped_minified_files']}`)"
        ),
        (
            f"- **Manifest**: `{st['manifest_path'] or 'None'}` "
            f"(scope: `{st.get('manifest_scope', 'none')}`, "
            f"per-module manifests discovered: `{st.get('module_manifests_discovered', 0)}`)"
        ),
        f"- **Shards**: `{st['shards_count']}` (2D structural-entropy coupled pairs: `{th.get('coupled_shard_pairs', 0)}`)",
        f"- **Call graph & Git churn**: `{th.get('call_graph', {})}` | git-churn enriched nodes: `{th.get('git_churn_nodes_enriched', 0)}` | constant-caller attenuated: `{th.get('constant_caller_attenuated_nodes', 0)}`",
        f"- **Total tagged functions/methods**: `{st['total_nodes']}` (vendored duplicates merged: `{th.get('vendored_duplicates_collapsed', 0)}`, exported top-K: `{st['exported_nodes']}`, selection: `{th.get('selection_algorithm', 'celf')}`, display sort: `{th.get('sort_by', 'score')}`)",
        f"- **Nodes by language**: `{st['nodes_by_language']}`",
        f"- **Kleene K3 / Dual K4 logic distribution**: K3=`{th.get('logic_k3_distribution', {})}` | K4=`{th.get('logic_k4_distribution', {})}` | non-zero Causal ACE nodes: `{th.get('causal_nonzero_ace_nodes', 0)}`",
        f"- **RoleCast & Empirical Bayes**: rolecast=`{th.get('rolecast', {})}` | prior=`{th.get('empirical_bayes_guard_prior', {})}` | parser=`{th.get('parser_backend', 'regex_brace_zero_dep')}`",
        f"- **Geometry & Topology (Forman-Ricci / H1)**: `{th.get('geometry_topology', {})}`",
        f"- **Tensor CP-ALS (3rd-order)**: enabled=`{(th.get('tensor_cp_als') or {}).get('enabled')}`, shape=`{(th.get('tensor_cp_als') or {}).get('shape')}`, rel_err=`{(th.get('tensor_cp_als') or {}).get('relative_error')}`, anomalous_cells=`{(th.get('tensor_cp_als') or {}).get('anomalous_cells_count', 0)}`",
        f"- **IRIS Mined Private Guards**: `{len(th.get('iris_mined_guards') or {})}` discovered (top: `{list((th.get('iris_mined_guards') or {}).keys())[:6]}`)",
        (
            f"- **Disproof Engine**: caller_guarded=`{((th.get('disproof_engine') or {}).get('caller_guard_propagation') or {}).get('caller_guarded_nodes', 0)}` | "
            f"infeasibility=`{((th.get('disproof_engine') or {}).get('infeasibility_disproofs') or {}).get('by_mechanism', {})}` | "
            f"coverage=`{((th.get('disproof_engine') or {}).get('evidence_balance') or {}).get('disproof_coverage_ratio', 0.0):.1%}`"
        ),
        (
            f"- **Internal Fixed-Point Refinement**: iters=`{(th.get('internal_fixed_point') or {}).get('iterations', 0)}` "
            f"(converged=`{(th.get('internal_fixed_point') or {}).get('converged', True)}`) | "
            f"refined=`{(th.get('internal_fixed_point') or {}).get('nodes_refined', 0)}` "
            f"(+`{(th.get('internal_fixed_point') or {}).get('nodes_promoted', 0)}` / -`{(th.get('internal_fixed_point') or {}).get('nodes_attenuated', 0)}`) | "
            f"spec_guards=`{(th.get('internal_fixed_point') or {}).get('spec_guard_refined', 0)}` | "
            f"stale_withdrawn=`{(th.get('internal_fixed_point') or {}).get('stale_risk_withdrawn', 0)}`"
        ),
        (
            f"- **AST Symbol & Type Resolution**: engine=`{(th.get('symbol_table') or {}).get('engine', 'structural-fallback')}` | "
            f"classes=`{(th.get('symbol_table') or {}).get('classes_indexed', 0)}` | "
            f"bases_with_subclasses=`{(th.get('symbol_table') or {}).get('interfaces_or_bases_with_subclasses', 0)}` | "
            f"fields=`{(th.get('symbol_table') or {}).get('typed_fields_indexed', 0)}` | "
            f"methods=`{(th.get('symbol_table') or {}).get('methods_indexed', 0)}` | "
            f"typed_edges=`{(th.get('call_graph') or {}).get('typed_edges_resolved', 0)}` "
            f"(iface_dispatches=`{(th.get('call_graph') or {}).get('interface_dispatches_resolved', 0)}`)"
        ),
        (
            f"- **Cross-Method Android Flows**: indirect_js_wrappers=`{((th.get('android_flows') or {}).get('indirect_js_bridges') or {}).get('wrappers_found', 0)}` "
            f"(registrations=`{((th.get('android_flows') or {}).get('indirect_js_bridges') or {}).get('indirect_registrations', 0)}`, "
            f"empty_bridges=`{((th.get('android_flows') or {}).get('indirect_js_bridges') or {}).get('empty_bridge_nodes', 0)}`) | "
            f"shared_prefs_keys=`{((th.get('android_flows') or {}).get('shared_preferences_flows') or {}).get('shared_keys_linked', 0)}` "
            f"(flows=`{((th.get('android_flows') or {}).get('shared_preferences_flows') or {}).get('flows_linked', 0)}`)"
        ),
        (
            f"- **Business API & Dynamic-Testing Surface**: endpoints=`{(th.get('api_surface') or {}).get('total_endpoints', 0)}` "
            f"(by_cat=`{(th.get('api_surface') or {}).get('by_category', {})}`) | "
            f"rn_native_bridges=`{(th.get('api_surface') or {}).get('rn_native_bridges_count', 0)}` | "
            f"signing_sites=`{(th.get('api_surface') or {}).get('signing_sites_count', 0)}`"
        ),
        (
            f"- **Mini-CEGAR & Security Metadata**: cegar_rounds=`{(th.get('mini_cegar') or {}).get('rounds_executed', 0)}` "
            f"(probed=`{(th.get('mini_cegar') or {}).get('total_probed', 0)}`, new_obs=`{(th.get('mini_cegar') or {}).get('total_new_observations', 0)}`, "
            f"channels=`{(th.get('mini_cegar') or {}).get('by_channel', {})}`) | "
            f"metadata=`idl:{(th.get('security_metadata') or {}).get('idl_methods_found', 0)}, "
            f"sa:{(th.get('security_metadata') or {}).get('sa_profiles_found', 0)}, "
            f"cfg:{(th.get('security_metadata') or {}).get('service_cfgs_found', 0)}, "
            f"obs:{(th.get('security_metadata') or {}).get('metadata_observations_emitted', 0)}`"
        ),
        (
            f"- **Root-Cause Clustering**: `{(th.get('root_cause_clustering') or {}).get('total_nodes', 0)}` nodes -> "
            f"`{(th.get('root_cause_clustering') or {}).get('clusters_count', 0)}` clusters "
            f"(collapsed `{(th.get('root_cause_clustering') or {}).get('redundant_nodes_collapsed', 0)}`, "
            f"compression `{(th.get('root_cause_clustering') or {}).get('compression_ratio', 1.0)}x`)"
        ),
        f"- **Elapsed**: `{st['elapsed_ms']} ms`",
        "",
    ]

    if st.get("manifest_missing_warning"):
        lines.insert(
            -1,
            "> [!WARNING] 未检测到 `AndroidManifest.xml`：组件导出状态与不可达过滤未生效，Top-K 可能包含不可从外部触达的内部组件；建议传入 `--manifest <path>`（并可配合 `--reachable-only`）进行门禁过滤。",
        )
        lines.insert(-1, "")
    elif st.get("module_manifests_discovered", 0) > 0 and st.get("manifest_scope") == "multi_module_in_root":
        lines.insert(
            -1,
            f"> [!TIP] 已自动发现 `{st['module_manifests_discovered']}` 个模块/插件 Manifest，但未传入主 APK 宿主 Manifest；如需合并宿主导出入口与跨模块可达性，建议追加 `--manifest <host_AndroidManifest.xml>`。",
        )
        lines.insert(-1, "")

    fb = th.get("feedback_rerank") or {}
    if fb.get("enabled"):
        lines.insert(
            -2,
            f"- **Interactive Feedback Re-Rank**: TP=`{fb.get('confirmed_tp_matched', [])}` | "
            f"FP=`{fb.get('confirmed_fp_matched', [])}` | variants promoted=`{fb.get('variants_promoted', 0)}` | "
            f"nodes suppressed=`{fb.get('nodes_suppressed', 0)}`",
        )
    ex = th.get("excluded_findings") or {}
    if ex.get("enabled"):
        sample_ex = ex.get("excluded_findings") or []
        lines.insert(
            -2,
            f"- **Excluded Audited Findings**: `{ex.get('excluded_count', 0)}` hidden "
            f"(rules: `{ex.get('patterns_count', 0)}`, sample: `{sample_ex[:5]}`)",
        )
    cyb = th.get("cybernetics") or {}
    if cyb.get("enabled"):
        lines.insert(
            -2,
            f"- **Cybernetic Runtime Controller**: obs=`{cyb.get('observations_ingested', 0)}` | "
            f"updated=`{cyb.get('nodes_directly_updated', 0)}` (+diffused `{cyb.get('nodes_diffused', 0)}`) | "
            f"promoted=`{cyb.get('nodes_promoted', 0)}` / attenuated=`{cyb.get('nodes_attenuated', 0)}` | "
            f"events=`{cyb.get('event_type_counts', {})}` | avg_σ=`{cyb.get('avg_epistemic_sigma', 0.0)}`",
        )

    azm = result.get("authz_matrix") or th.get("authz_matrix") or {}
    if azm.get("total_endpoints", 0) > 0 or azm.get("anomaly_count", 0) > 0:
        lines.append("## AuthZ & Resource-Ownership Consistency Matrix (CWE-862 / CWE-863 / CWE-639)")
        lines.append(
            f"- **Endpoints inventoried (sink-independent)**: `{azm.get('total_endpoints', 0)}` | "
            f"**Auth-guarded**: `{azm.get('auth_guarded_endpoints', 0)}` | "
            f"**Role-guarded**: `{azm.get('role_guarded_endpoints', 0)}` | "
            f"**Ownership-guarded**: `{azm.get('ownership_guarded_endpoints', 0)}` | "
            f"**Public-exempt**: `{azm.get('public_exempt_endpoints', 0)}`"
        )
        lines.append(
            f"- **Sibling consistency anomalies**: `{azm.get('anomaly_count', 0)}` "
            f"(promoted=`{azm.get('promoted_nodes_count', 0)}`, "
            f"enriched=`{azm.get('enriched_existing_nodes_count', 0)}`, "
            f"types=`{azm.get('anomalies_by_type', {})}`)"
        )
        az_anoms = azm.get("anomalies") or []
        if az_anoms:
            lines.append("| CWE | Anomaly Type | Endpoint | Location | Peers Guarded | Conf | Mutating |")
            lines.append("| :--- | :--- | :--- | :--- | ---: | ---: | :---: |")
            for a in az_anoms[:15]:
                hname = str(a.get("handler_name", "")).replace("|", "/")
                loc = f"{a.get('file_path', '')}:{a.get('start_line', 0)}"
                peers = f"{a.get('peer_guarded', 0)}/{a.get('peer_total', 0)}"
                lines.append(
                    f"| `{a.get('cwe', '')}` | `{a.get('anomaly_type', '')}` | `{hname}` | "
                    f"`{loc}` | {peers} | {float(a.get('confidence', 0.0)):.2f} | "
                    f"{'yes' if a.get('mutating') else 'no'} |"
                )
        lines.append("")

    if mf.get("package_name") or mf.get("exported_components_count"):
        lines.extend(
            [
                "## Android Manifest Summary",
                f"- **Package**: `{mf.get('package_name') or 'unknown'}`",
                f"- **debuggable**: `{mf.get('debuggable')}` | **allowBackup**: `{mf.get('allow_backup')}` | **usesCleartextTraffic**: `{mf.get('uses_cleartext_traffic')}`",
                f"- **Exported components**: `{mf.get('exported_components_count', 0)}` / `{mf.get('total_components', 0)}`",
                "",
            ]
        )

    if shards:
        lines.append("## Shard Hotspots (Radon-Nikodym Density & Stackelberg Equilibrium)")
        lines.append("| Shard | Files | Nodes | dν/dμ | Stackelberg x* | Rec. Slots | Coupled Shards |")
        lines.append("| --- | ---: | ---: | ---: | ---: | ---: | --- |")
        for sh in shards[:20]:
            stk = sh.get("stackelberg") or {}
            coupled = ", ".join(c["partner_shard"] for c in sh.get("coupled_shards", [])) or "-"
            lines.append(
                f"| `{sh['shard_id']}` | {sh['file_count']} | {sh['node_count']} | "
                f"{sh.get('radon_nikodym_density', 1.0):.2f} | "
                f"{stk.get('defense_coverage', 0.0):.3f} | {stk.get('recommended_slots', 0)} | {coupled} |"
            )
        lines.append("")

    gm = th.get("git_counterfactual_mining") or {}
    if gm.get("enabled"):
        lines.append("## Counterfactual Git Fix-Diff Mined Features (VCCFinder / Empirical LLR)")
        lines.append(
            f"- **Code hunks analyzed**: `{gm.get('code_hunks_analyzed', 0)}` | "
            f"**Fail-open polarity flips**: `{gm.get('fail_open_polarity_flips', 0)}`"
        )
        lines.append("| Missing Invariant Feature | Added in Fix | Removed in Fix | Asymmetry | Empirical LLR | Info Gain |")
        lines.append("| --- | ---: | ---: | ---: | ---: | ---: |")
        for feat in gm.get("top_counterfactual_features", [])[:10]:
            lines.append(
                f"| `{feat['feature']}` | {feat['added_in_fix_hunks']} | {feat['removed_in_fix_hunks']} | "
                f"{feat['counterfactual_asymmetry']:.2f}x | {feat['empirical_llr']:+.2f} | {feat['info_gain']:.4f} |"
            )
        lines.append("")

    ltr = th.get("pairwise_ltr") or {}
    pds = th.get("paired_dataset") or {}
    if pds.get("enabled"):
        lines.append("## PrimeVul-Style Clean Paired Dataset & Chronological Pairwise LTR")
        lines.append(
            f"- **Commits scanned**: `{pds.get('commits_scanned', 0)}` | "
            f"**Skipped noisy large commits**: `{pds.get('skipped_noisy_large_commits', 0)}` | "
            f"**Skipped duplicates**: `{pds.get('skipped_duplicate_pairs', 0)}` | "
            f"**Clean pairs**: `{pds.get('clean_pairs_extracted', 0)}`"
        )
        if ltr.get("enabled"):
            hb = ltr.get("heuristic_baseline_test") or {}
            lt = ltr.get("ltr_chronological_test") or {}
            lines.append(
                f"- **Chronological Split**: train=`{ltr.get('train_pairs', 0)}` (older) / test=`{ltr.get('test_pairs', 0)}` (newer, zero leakage)"
            )
            lines.append(
                f"- **Heuristic Baseline (Test)**: win_rate=`{hb.get('win_rate', 0.0):.3f}` | "
                f"non_tie_win_rate=`{hb.get('non_tie_win_rate', 0.0):.3f}` (W={hb.get('wins', 0)} / T={hb.get('ties', 0)} / L={hb.get('losses', 0)})"
            )
            lines.append(
                f"- **Learned Pairwise LTR (Test)**: win_rate=`{lt.get('win_rate', 0.0):.3f}` | "
                f"non_tie_win_rate=`{lt.get('non_tie_win_rate', 0.0):.3f}` (W={lt.get('wins', 0)} / T={lt.get('ties', 0)} / L={lt.get('losses', 0)})"
            )
            top_w = list((ltr.get("learned_weights") or {}).items())[:8]
            if top_w:
                lines.append(
                    "- **Top Learned Weights w***: " + ", ".join(f"`{k}`={v:+.3f}" for k, v in top_w)
                )
        lines.append("")

    ai_inf = ((th.get("geometry_topology") or {}).get("classical_ai_inference") or {})
    bp_info = ai_inf.get("merlin_belief_propagation") or {}
    ch_info = ai_inf.get("chucky_missing_check") or {}
    san_details = bp_info.get("sanitizer_details") or []
    ch_findings = ch_info.get("findings") or []
    if san_details or ch_findings:
        lines.append("## Classical AI Inference: Merlin Sanitizer Candidates & Chucky Anomalies")
        lines.append(
            f"- **Merlin BP**: expanded_helpers=`{bp_info.get('expanded_helper_candidates', 0)}` | "
            f"inferred_sanitizers=`{bp_info.get('inferred_sanitizers', 0)}` | "
            f"attenuated_unproven_nodes=`{bp_info.get('nodes_attenuated_by_inferred_sanitizer', 0)}` | "
            f"inferred_sink_wrappers=`{bp_info.get('inferred_sink_wrappers', 0)}`"
        )
        if san_details:
            lines.append("")
            lines.append("| Candidate Sanitizer | Location | Posterior | Callers | Inferred Guards | Suggested EIG Role |")
            lines.append("| --- | --- | ---: | ---: | --- | --- |")
            for item in san_details[:12]:
                loc = f"{item.get('file_path', '')}:{item.get('start_line', 0)}" if item.get("file_path") else "-"
                guards_s = ", ".join(item.get("inferred_guards") or []) or "-"
                role_s = (item.get("suggested_contract") or {}).get("role", "validator")
                lines.append(
                    f"| `{item.get('symbol', '')}` | `{loc}` | {float(item.get('posterior_prob', 0.0)):.3f} | "
                    f"{int(item.get('supporting_callers', 0))} | `{guards_s}` | `{role_s}` |"
                )
            lines.append("")
            lines.append(
                "> Candidate guard contracts are exported to `merlin_guard_candidates.json` and `summary.json` (`ir_ssa.external_eig_summaries`, `verification_status=merlin_candidate_unapplied`). "
                "After manual review, reuse via `--external-summaries merlin_guard_candidates.json`."
            )
        if ch_findings:
            lines.append("")
            lines.append(
                f"- **Chucky Missing-Check Anomalies**: families=`{ch_info.get('families_analyzed', 0)}` | "
                f"anomalies=`{ch_info.get('anomalies_found', 0)}`"
            )
            lines.append("| Symbol | File | Sink Family | Missing Checks | Support | Distance |")
            lines.append("| --- | --- | --- | --- | :---: | ---: |")
            for cf in ch_findings[:12]:
                mchk = ", ".join(cf.get("missing_checks") or [])
                lines.append(
                    f"| `{cf.get('symbol', '')}` | `{cf.get('file_path', '')}` | `{cf.get('sink_family', '')}` | "
                    f"`{mchk}` | `{cf.get('support', '')}` | {float(cf.get('max_distance', 0.0)):.2f} |"
                )
        lines.append("")

    clusters = result.get("clusters") or []
    if clusters:
        lines.append("## Top Root-Cause Clusters (Structural Shingle Deduplication)")
        lines.append("| Cluster | Size | Rep Score | K3 | Representative Symbol | File:Lines | Shared Signals |")
        lines.append("| --- | ---: | ---: | :---: | --- | --- | --- |")
        for cl in clusters[:15]:
            rep = cl["representative"]
            sigs = ", ".join(cl.get("shared_signals", [])[:3]) or "-"
            lines.append(
                f"| `{cl['cluster_id']}` | {cl['cluster_size']} | {rep['score']:.1f} | "
                f"`{cl.get('k3_status', 'UNPROVEN')}` | `{rep['symbol']}` | "
                f"`{rep['file_path']}:{rep['lines']}` | `{sigs}` |"
            )
        lines.append("")

    fpd = th.get("fp_diagnosis") or {}
    de = th.get("disproof_engine") or {}
    if fpd or de:
        top_a = fpd.get("top_k_precision_audit") or {}
        eb = de.get("evidence_balance") or {}
        cg_dp = de.get("caller_guard_propagation") or {}
        lines.append("## Disproof & False-Positive Analysis")
        lines.append(
            f"- **Active Disproofs (Repo-wide)**: `{eb.get('nodes_with_active_disproofs', 0)}` nodes "
            f"(`{eb.get('disproof_coverage_ratio', 0.0):.1%}` coverage) | "
            f"caller-guarded=`{cg_dp.get('caller_guarded_nodes', 0)}` (`{cg_dp.get('by_guard_category', {})}`) | "
            f"tags=`{eb.get('disproof_tag_counts', {})}`"
        )
        lines.append(
            f"- **Top-{top_a.get('audited_top_k', 0)} Precision Health**: "
            f"VIOLATED ratio=`{top_a.get('violated_ratio', 0.0):.1%}` | "
            f"entry-reachable ratio=`{top_a.get('entry_reachable_ratio', 0.0):.1%}` | "
            f"residual FP-risk indicators=`{top_a.get('residual_fp_risk_indicators', {})}`"
        )
        if fpd.get("supervised_fp_count", 0) > 0:
            lines.append(
                f"- **Supervised FP Attribution ({fpd['supervised_fp_count']} labeled FPs)**: "
                f"root_causes=`{fpd.get('fp_root_causes', {})}` | top_fp_signals=`{fpd.get('top_fp_signals', {})}`"
            )
            recs = fpd.get("recommendations") or []
            if recs:
                lines.append("| FP Root Cause | Affected FPs | Recommended Disproof Action |")
                lines.append("| --- | ---: | --- |")
                for rec in recs:
                    lines.append(f"| `{rec['root_cause']}` | {rec['affected_fps']} | {rec['action']} |")
        lines.append("")

    api_surf = result.get("api_surface") or {}
    if (
        api_surf.get("total_endpoints", 0) > 0
        or api_surf.get("rn_native_bridges_count", 0) > 0
        or api_surf.get("signing_sites_count", 0) > 0
    ):
        lines.append("## Business API & Dynamic-Testing Surface (IDOR / State Machine / Signing / Device Sharing)")
        lines.append(
            "> Static reconnaissance map of client-to-server endpoints, RN `NativeModules` bridges, and signing points. "
            "Server-side ACL / state-machine enforcement must be verified dynamically (dual-account / replay / race)."
        )
        lines.append(
            f"- **Endpoints discovered**: `{api_surf.get('total_endpoints', 0)}` "
            f"(categories: `{api_surf.get('by_category', {})}`) | "
            f"**RN NativeModules**: `{api_surf.get('rn_native_bridges_count', 0)}` | "
            f"**Signing/Auth points**: `{api_surf.get('signing_sites_count', 0)}`"
        )
        eps = api_surf.get("endpoints") or []
        if eps:
            lines.append("| Method | Endpoint | Categories | IDOR / Trust Params | Source |")
            lines.append("| :---: | --- | --- | --- | --- |")
            for ep in eps[:25]:
                cats_s = ", ".join(ep.get("categories") or [])
                p_list = (ep.get("idor_id_params") or []) + [
                    f"!{tp}" for tp in (ep.get("client_trust_params") or [])
                ]
                p_s = ", ".join(p_list[:6]) or "-"
                lines.append(
                    f"| `{ep['http_method']}` | `{ep['endpoint']}` | `{cats_s}` | `{p_s}` | `{ep['file_path']}:{ep['line']}` |"
                )
        rnb = api_surf.get("rn_native_bridges") or []
        if rnb:
            lines.append("")
            lines.append(
                "- **RN NativeModules Bridges (sample)**: "
                + ", ".join(f"`{b['bridge']}`" for b in rnb[:15])
            )
        ssites = api_surf.get("signing_and_auth_sites") or []
        if ssites:
            lines.append("")
            lines.append("| Signing / Secret Site | Kind | Risk Flags | Location |")
            lines.append("| --- | --- | --- | --- |")
            for ss in ssites[:12]:
                fl_s = ", ".join(ss.get("flags") or []) or "-"
                lines.append(
                    f"| `{ss['symbol']}` | `{ss['kind']}` | `{fl_s}` | `{ss['file_path']}:{ss['line']}` |"
                )
        lines.append("")

    probes = result.get("next_probes") or []
    if probes:
        lines.append("## Cybernetic Active Probes (Next Highest-EIG Dynamic Targets)")
        lines.append("| Probe# | EIG | Score(P) | Impact | σ | K3 | Symbol | File:Lines | Recommended Probe |")
        lines.append("| ---: | ---: | ---: | ---: | ---: | :---: | --- | --- | --- |")
        for pr in probes[:10]:
            lines.append(
                f"| {pr['probe_rank']} | {pr['eig_score']:.3f} | {pr['score']:.1f} | {pr['impact_score']:.1f} | "
                f"{pr['uncertainty_sigma']:.2f} | `{pr['k3_status']}` | `{pr['symbol']}` | "
                f"`{pr['file_path']}:{pr['lines']}` | `{pr['recommended_probe']}` |"
            )
        lines.append("")

    top_files = th.get("top_files") or []
    if top_files:
        lines.append("## Top Risky Files (Concave Weighted File Ranking)")
        lines.append("| # | File | File Score | P(file) | Max Node | Violated | Nodes | Top Symbol |")
        lines.append("| ---: | --- | ---: | ---: | ---: | ---: | ---: | --- |")
        for idx, fr in enumerate(top_files[:20], start=1):
            lines.append(
                f"| {idx} | `{fr['file_path']}` | {fr['concave_weighted_score']:.1f} | "
                f"{fr['file_noisy_or_prob']:.2f} | {fr['max_node_score']:.1f} | "
                f"{fr['violated_count']} | {fr['node_count']} | `{fr['top_symbol']}` |"
            )
        lines.append("")

    if st["signal_counts"]:
        lines.append("## Signal Distribution")
        lines.append("| Signal | Count |")
        lines.append("| --- | ---: |")
        for sig, cnt in st["signal_counts"].items():
            lines.append(f"| `{sig}` | {cnt} |")
        lines.append("")

    cluster_size_map: dict[str, int] = {
        cl["cluster_id"]: int(cl.get("cluster_size", 1))
        for cl in (result.get("clusters") or [])
    }
    display_nodes: list[SurfaceNode] = []
    if collapse_clusters:
        seen_cids: set[str] = set()
        for n in nodes:
            cid = str(n.context.get("cluster_id") or "")
            is_viol = n.logic_verdict.get("status") == "VIOLATED"
            if cid and not is_viol and cid in seen_cids:
                continue
            if cid:
                seen_cids.add(cid)
            display_nodes.append(n)
            if len(display_nodes) >= max_preview_nodes:
                break
    else:
        display_nodes = nodes[:max_preview_nodes]

    md_chains = render_scored_chains_markdown(result.get("scored_chains") or [], max_display=15)
    if md_chains:
        lines.append(md_chains)

    lines.extend(render_score_attribution_markdown(th, nodes=display_nodes))
    collapse_note = ", 1 row per root-cause cluster" if collapse_clusters else ", all cluster members expanded"
    lines.append(f"## Top Ranked Nodes (sorted by `{th.get('sort_by', 'score')}`{collapse_note}, showing up to {max_preview_nodes})")
    lines.append("> `Score(P)` = posterior vulnerability likelihood (0-100) | `Impact` = potential CWE/CVSS severity (0-100) | `Risk` = expected risk $P^{0.6} \\cdot \\text{Impact}^{0.4}$ (0-100)")
    lines.append("")
    lines.append("| # | CELF# | Lang | Score(P) | Impact | Risk | K3 Logic | ACE | V(G) | File:Lines | Symbol | Top Shapley Driver |")
    lines.append("| ---: | ---: | :---: | ---: | ---: | ---: | :---: | ---: | ---: | --- | --- | --- |")
    for idx, n in enumerate(display_nodes, start=1):
        k3 = n.logic_verdict.get("status", "UNPROVEN")
        ace = n.causal_analysis.get("ace", 0.0)
        vg = n.cs_metrics.get("cyclomatic_complexity", 1)
        celf_r = n.context.get("celf_rank", idx)
        dup_cnt = int(n.context.get("duplicate_count", 1))
        cid = str(n.context.get("cluster_id") or "")
        cl_sz = cluster_size_map.get(cid, 1)
        badges: list[str] = []
        if dup_cnt > 1:
            badges.append(f"dup x{dup_cnt}")
        if collapse_clusters and cl_sz > 1:
            badges.append(f"{cid} x{cl_sz}")
        sym_disp = f"`{n.symbol}` ({', '.join(badges)})" if badges else f"`{n.symbol}`"
        cyb_n = n.context.get("cybernetics") or {}
        d_sc = float(cyb_n.get("score_delta", 0.0))
        score_disp = f"{n.priority_score:.1f} ({d_sc:+.1f})" if abs(d_sc) >= 0.5 else f"{n.priority_score:.1f}"
        top_driver = "-"
        if n.shapley_attribution:
            k_best, v_best = max(n.shapley_attribution.items(), key=lambda kv: kv[1])
            top_driver = f"`{k_best}` ({v_best:.2f})"
        lines.append(
            f"| {idx} | {celf_r} | `{n.language}` | {score_disp} | {n.impact_score:.1f} | {n.risk_score:.1f} | "
            f"`{k3}` | {ace:+.2f} | {vg} | `{n.file_path}:{n.start_line}-{n.end_line}` | {sym_disp} | {top_driver} |"
        )
    lines.append("")
    lines.extend(render_exploitability_markdown(th))
    return "\n".join(lines)


__all__ = [
    "render_exploitability_markdown",
    "render_markdown_report",
    "render_score_attribution_markdown",
]
