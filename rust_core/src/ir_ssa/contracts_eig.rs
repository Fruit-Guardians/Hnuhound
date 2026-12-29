//! Cross-Component Android Intent Extra-Key pairing, JNI BoundaryContracts, and Shannon EIG external summary inference.

use std::collections::{BTreeSet, HashMap, HashSet};

use super::domain::*;
use super::index_hierarchy::GlobalIrIndex;
use super::summary_composer::build_finding;

#[allow(clippy::too_many_arguments)]
pub(super) fn solve_contracts_and_eig(
    gidx: &GlobalIrIndex,
    summaries: &[FuncSummary],
    all_ipc_dispatches: &[ConcreteIpcDispatch],
    all_ext_obs: &[ExternalCallObs],
    jni_links: &[JniLinkRecord],
    c_funcs_by_name: &HashMap<String, usize>,
    boundary_contracts: &mut Vec<BoundaryContractRecord>,
    all_findings: &mut Vec<IrSsaFinding>,
    seen_finding_keys: &mut HashSet<(String, String, String)>,
) -> (usize, usize, usize, Vec<ExternalEigSummaryRecord>) {
    // Pass 3a: Cross-Component Android Intent Extra-Key & Data-URI `BoundaryContract` Pairing Solver!
    let mut funcs_by_short_cls: HashMap<String, Vec<usize>> = HashMap::new();
    for fn_m in &gidx.funcs {
        if fn_m.lang == "java" && !fn_m.class_name.is_empty() {
            let root_short = fn_m.class_name.split('$').next().unwrap_or(&fn_m.class_name).to_string();
            funcs_by_short_cls.entry(root_short).or_default().push(fn_m.func_id);
        }
    }
    let mut ipc_extra_pairs_matched: usize = 0;
    let mut seen_contract_keys: HashSet<(String, String, String, String)> = HashSet::new();

    for disp in all_ipc_dispatches {
        let entry_fn = &gidx.funcs[disp.entry_func_id];
        // Only pair dispatches originating from non-unexported entries
        if gidx.unexported_short_classes.contains(entry_fn.class_name.split('$').next().unwrap_or(&entry_fn.class_name))
            && !gidx.is_external_entry_function(disp.entry_func_id)
        {
            continue;
        }
        let Some(target_fids) = funcs_by_short_cls.get(&disp.target_cls) else {
            continue;
        };
        for &tfid in target_fids {
            let tfn = &gidx.funcs[tfid];
            if tfn.enclosing_parent.is_some() {
                continue;
            }
            for ik_sink in &summaries[tfid].intent_key_to_sinks {
                if ik_sink.extra_key != disp.extra_key {
                    continue;
                }
                ipc_extra_pairs_matched += 1;
                let probe_fact = SsaValFact {
                    vuln_class_mask: disp.vuln_mask,
                    char_danger_mask: disp.char_mask,
                    str_val: StrAbstractVal {
                        url_host_locked: disp.url_host_locked,
                        ..Default::default()
                    },
                    ..Default::default()
                };
                let comb_g = disp.guards | ik_sink.guards;
                let blocked_by_prof = is_sink_blocked_by_profile_or_lock(&probe_fact, ik_sink.sink_kind, &ik_sink.sink_api);
                let guarded = (comb_g & ik_sink.sink_kind.required_guards()) != 0;
                let status_str = if blocked_by_prof {
                    "discharged_by_profile"
                } else if guarded {
                    "guarded_by_contract"
                } else {
                    "violated"
                };
                let c_key = (
                    entry_fn.symbol.clone(),
                    tfn.symbol.clone(),
                    disp.extra_key.clone(),
                    status_str.to_string(),
                );
                if seen_contract_keys.insert(c_key) {
                    boundary_contracts.push(BoundaryContractRecord {
                        contract_kind: "android_intent_ipc".to_string(),
                        source_symbol: entry_fn.symbol.clone(),
                        target_symbol: tfn.symbol.clone(),
                        channel_keys: vec![disp.extra_key.clone()],
                        taint_profile: describe_taint_profile(disp.vuln_mask, disp.char_mask, disp.url_host_locked),
                        guards_applied: guard_mask_to_names(comb_g),
                        status: status_str.to_string(),
                    });
                }
                if !blocked_by_prof && !guarded {
                    let sink_fn = &gidx.funcs[ik_sink.sink_func_id];
                    let vkind = "ir_ssa_cross_component_ipc_taint_to_sink".to_string();
                    let f_key = (entry_fn.symbol.clone(), sink_fn.symbol.clone(), vkind.clone());
                    if seen_finding_keys.insert(f_key) {
                        let mut chain = vec![IrWitnessStep {
                            symbol: entry_fn.symbol.clone(),
                            rel_path: entry_fn.rel_path.clone(),
                            line: disp.source_line,
                            role: "entry_source".to_string(),
                            detail: format!("reads untrusted `{}`", disp.source_label),
                        }];
                        chain.extend(disp.steps.clone());
                        chain.push(IrWitnessStep {
                            symbol: tfn.symbol.clone(),
                            rel_path: tfn.rel_path.clone(),
                            line: tfn.start_line,
                            role: "ipc_boundary_receive".to_string(),
                            detail: format!("receives Intent extra `{}` in `{}`", disp.extra_key, tfn.symbol),
                        });
                        chain.extend(ik_sink.steps.clone());
                        all_findings.push(build_finding(
                            entry_fn,
                            sink_fn,
                            ik_sink.sink_kind,
                            ik_sink.sink_line,
                            disp.hops + ik_sink.hops + 1,
                            false,
                            Some(format!("intent_extra:{}", disp.extra_key)),
                            "cross_component_ipc_extra_contract_violation".to_string(),
                            Some("ir_ssa_cross_component_ipc_taint_to_sink"),
                            chain,
                        ));
                    }
                }
            }
        }
    }

    // Pass 3b: Record JNI `BoundaryContractRecord`s (`jni_java_to_native` & `jni_native_to_java_upcall`)
    let mut jni_upcalls_linked: usize = 0;
    for jl in jni_links {
        let is_upcall = jl.binding_kind == "jni_upcall";
        if is_upcall {
            jni_upcalls_linked += 1;
        }
        let kind_s = if is_upcall {
            "jni_native_to_java_upcall"
        } else {
            "jni_java_to_native"
        };
        let src_sym = if is_upcall {
            jl.native_func.clone()
        } else {
            format!("{}.{}", jl.java_class.rsplit('.').next().unwrap_or(&jl.java_class), jl.java_method)
        };
        let dst_sym = if is_upcall {
            format!("{}.{}", jl.java_class.rsplit('.').next().unwrap_or(&jl.java_class), jl.java_method)
        } else {
            jl.native_func.clone()
        };
        let mut prof_tag = "jni_ref_bridge".to_string();
        let mut status_s = "linked".to_string();
        let mut g_names = Vec::new();
        if !is_upcall {
            if let Some(&cfid) = c_funcs_by_name.get(&jl.native_func) {
                if gidx.jni_numeric_c_params.contains_key(&cfid) {
                    prof_tag = "numeric_jint_constrained".to_string();
                }
                let csum = &summaries[cfid];
                if !csum.param_to_sinks.is_empty() {
                    status_s = "active_sink_summary".to_string();
                }
                for &(_, gm) in &csum.normal_exit_param_guards {
                    for gn in guard_mask_to_names(gm) {
                        if !g_names.contains(&gn) {
                            g_names.push(gn);
                        }
                    }
                }
            }
        }
        if boundary_contracts.len() < 128 {
            boundary_contracts.push(BoundaryContractRecord {
                contract_kind: kind_s.to_string(),
                source_symbol: src_sym,
                target_symbol: dst_sym,
                channel_keys: vec![jl.binding_kind.clone()],
                taint_profile: prof_tag,
                guards_applied: g_names,
                status: status_s,
            });
        }
    }

    // Pass 3c: Shannon EIG (Expected Information Gain) Third-Party External Library Summary Ranker!
    fn bin_entropy_bits(p: f64) -> f64 {
        let pc = p.clamp(1e-6, 1.0 - 1e-6);
        -pc * pc.log2() - (1.0 - pc) * (1.0 - pc).log2()
    }
    let mut ext_agg: HashMap<String, (String, String, usize, usize, usize, usize, BTreeSet<String>)> = HashMap::new();
    for obs in all_ext_obs {
        let ent = ext_agg.entry(obs.ext_symbol.clone()).or_insert_with(|| {
            (obs.owner_type.clone(), obs.method_name.clone(), obs.arity, 0, 0, 0, BTreeSet::new())
        });
        if let Some(sk) = obs.sink_kind {
            ent.4 += 1;
            ent.6.insert(sk.signal_name().to_string());
        } else {
            ent.3 += 1;
            if obs.in_branch_guard {
                ent.5 += 1;
            }
        }
    }
    let mut external_eig_summaries: Vec<ExternalEigSummaryRecord> = Vec::new();
    for (ext_sym, (owner_t, meth_n, arity_v, call_cnt, sink_cnt, guard_cnt, dsinks)) in ext_agg {
        let ml = meth_n.to_ascii_lowercase();
        let (inferred_role, priors, p_prior, suggested) = if ml.starts_with("sanitize")
            || ml.starts_with("escape")
            || ml.starts_with("clean")
            || ml.starts_with("encode")
            || ml.starts_with("quote")
        {
            (
                "candidate_sanitizer_guard",
                [0.25, 0.65, 0.10],
                0.48,
                serde_json::json!({"role": "sanitizer", "guards": ["escape", "path"], "clear_chars": ["shell_meta", "sql_quote", "html_js", "path_sep"]}),
            )
        } else if ml.starts_with("isvalid")
            || ml.starts_with("validate")
            || ml.starts_with("verify")
            || ml.starts_with("check")
            || guard_cnt > 0
        {
            (
                "candidate_validator_predicate",
                [0.20, 0.70, 0.10],
                0.45,
                serde_json::json!({"role": "validator", "guards": ["path", "host", "escape"]}),
            )
        } else if ml.starts_with("toint") || ml.starts_with("parseint") || ml.starts_with("parselong") || ml.contains("hash") {
            (
                "numeric_coercion",
                [0.15, 0.60, 0.25],
                0.35,
                serde_json::json!({"role": "numeric_coercion"}),
            )
        } else {
            (
                "taint_passthrough",
                [0.72, 0.13, 0.15],
                0.56,
                serde_json::json!({"role": "passthrough"}),
            )
        };
        // Compute binary Shannon entropy reduction E[H(B) - H(B | M)] across affected call & sink paths
        let h_before = bin_entropy_bits(p_prior);
        let p_if_pass = (p_prior + 0.36_f64).min(0.96);
        let p_if_guard = (p_prior * 0.12_f64).max(0.03);
        let p_if_kill = 0.02_f64;
        let h_after = priors[0] * bin_entropy_bits(p_if_pass)
            + priors[1] * bin_entropy_bits(p_if_guard)
            + priors[2] * bin_entropy_bits(p_if_kill);
        let single_mi_bits = (h_before - h_after).max(0.05);
        let impact_mult = if !dsinks.is_empty() { 1.45 } else { 0.85 };
        let path_weight = ((call_cnt.max(1) as f64).ln_1p() + 1.6 * (sink_cnt as f64) + 0.9 * (guard_cnt as f64)).max(0.6);
        let eig_bits = ((single_mi_bits * impact_mult * path_weight) * 10000.0).round() / 10000.0;

        external_eig_summaries.push(ExternalEigSummaryRecord {
            rank: 0,
            external_symbol: ext_sym,
            owner_type: owner_t,
            method_name: meth_n,
            arity: arity_v,
            eig_bits,
            call_sites_count: call_cnt.max(1),
            affected_sink_paths: sink_cnt,
            downstream_sinks: dsinks.into_iter().collect(),
            inferred_role: inferred_role.to_string(),
            prior_probs: priors,
            suggested_contract: suggested,
        });
    }
    external_eig_summaries.sort_by(|a, b| {
        b.eig_bits
            .partial_cmp(&a.eig_bits)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.external_symbol.cmp(&b.external_symbol))
    });
    let external_eig_candidates_count = external_eig_summaries.len();
    external_eig_summaries.truncate(32);
    for (idx_e, rec) in external_eig_summaries.iter_mut().enumerate() {
        rec.rank = idx_e + 1;
    }


    (
        ipc_extra_pairs_matched,
        jni_upcalls_linked,
        external_eig_candidates_count,
        external_eig_summaries,
    )
}
