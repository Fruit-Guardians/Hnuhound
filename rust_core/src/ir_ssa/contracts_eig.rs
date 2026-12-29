//! Cross-Component Android Intent Extra-Key pairing, JNI BoundaryContracts,
//! Shannon EIG external summary inference, and static Auto-Verification Gate for Round-2 closed-loop solving.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use super::domain::*;
use super::index_hierarchy::GlobalIrIndex;
use super::summary_composer::build_finding;

pub(super) fn infer_external_sink_spec(owner_t: &str, meth_n: &str, arity: usize) -> Option<(&'static str, usize)> {
    if arity == 0 {
        return None;
    }
    let dot_short = owner_t.rsplit('.').next().unwrap_or(owner_t);
    let short_own = dot_short.rsplit("::").next().unwrap_or(dot_short);
    match meth_n {
        "execSQL" | "rawQuery" | "compileStatement" | "createNativeQuery" | "createSQLQuery" => {
            return Some(("sql_raw", 0));
        }
        "execute" | "executeQuery" | "executeUpdate" | "batchUpdate" | "query" | "queryForObject" | "queryForList" | "update"
            if matches!(
                short_own,
                "SupportSQLiteDatabase"
                    | "SQLiteDatabase"
                    | "JdbcTemplate"
                    | "NamedParameterJdbcTemplate"
                    | "Statement"
                    | "Connection"
            ) =>
        {
            return Some(("sql_raw", 0));
        }
        "load" | "loadAll" | "loadAs" if short_own == "Yaml" && (arity == 1 || meth_n != "loadAs") => {
            return Some(("deserialization", 0));
        }
        "lookup" if matches!(short_own, "InitialContext" | "DirContext" | "InitialDirContext") => {
            return Some(("deserialization", 0));
        }
        "setDataSourceName" if short_own == "JdbcRowSetImpl" => {
            return Some(("deserialization", 0));
        }
        "readObject" if short_own == "XMLDecoder" => {
            return Some(("deserialization", 0));
        }
        "load" if owner_t.contains("torch::jit") || short_own == "jit" => {
            return Some(("path_file_io", 0));
        }
        "writeStringToFile" | "writeByteArrayToFile" | "forceDelete" if short_own == "FileUtils" => {
            return Some(("path_file_io", 0));
        }
        "copyFile" | "copyInputStreamToFile" if short_own == "FileUtils" && arity >= 2 => {
            return Some(("path_file_io", 1));
        }
        "execute" if owner_t.contains("commons.exec") || short_own == "DefaultExecutor" => {
            return Some(("command_exec", 0));
        }
        _ => {}
    }
    None
}

pub(super) fn infer_domain_sanitizer_spec(owner_t: &str, meth_n: &str) -> Option<(Vec<&'static str>, Vec<&'static str>)> {
    let ml = meth_n.to_ascii_lowercase();
    let short_own = owner_t.rsplit('.').next().unwrap_or(owner_t);
    if ml.starts_with("escapehtml")
        || ml.starts_with("forhtml")
        || ml.starts_with("htmlescape")
        || ml.starts_with("escapexml")
        || (short_own == "Builder" && meth_n == "escape")
    {
        return Some((vec![], vec!["html_js"]));
    }
    if ml.starts_with("escapesql") || ml == "sqlescapestring" || ml == "quoteidentifier" {
        return Some((vec!["escape"], vec!["sql_quote"]));
    }
    if ml.starts_with("escapeshell") || ml == "quoteargument" || ml == "shellquote" {
        return Some((vec!["escape"], vec!["shell_meta"]));
    }
    if ml.starts_with("sanitizefilename") || ml == "cleanpath" || (short_own == "FilenameUtils" && meth_n == "getName") {
        return Some((vec!["path"], vec!["path_sep"]));
    }
    if ml.starts_with("sanitize") || ml.starts_with("escape") || ml.starts_with("encode") || ml.starts_with("quote") {
        return Some((vec!["escape"], vec!["shell_meta", "sql_quote", "html_js"]));
    }
    None
}

pub(super) fn infer_domain_validator_guards(meth_n: &str, arity: usize) -> Option<Vec<&'static str>> {
    if arity == 0 {
        return None;
    }
    let ml = meth_n.to_ascii_lowercase();
    let is_val_prefix = ml.starts_with("isvalid")
        || ml.starts_with("validate")
        || ml.starts_with("verify")
        || ml.starts_with("checkpath")
        || ml.starts_with("checkhost")
        || ml.starts_with("checkurl")
        || ml.starts_with("checkdomain")
        || ml.starts_with("checkpermission")
        || ml.starts_with("enforcepermission")
        || ml.starts_with("assertvalid");
    if !is_val_prefix {
        return None;
    }
    if ml.contains("path") || ml.contains("file") || ml.contains("entry") || ml.contains("dir") {
        Some(vec!["path"])
    } else if ml.contains("host") || ml.contains("url") || ml.contains("domain") || ml.contains("origin") || ml.contains("uri") {
        Some(vec!["host"])
    } else if ml.contains("sql") || ml.contains("cmd") || ml.contains("shell") || ml.contains("command") {
        Some(vec!["escape"])
    } else if ml.contains("permission") || ml.contains("caller") || ml.contains("signature") || ml.contains("auth") {
        Some(vec!["auth"])
    } else {
        Some(vec!["path", "host", "escape"])
    }
}

pub(super) fn is_high_confidence_data_passthrough(owner_t: &str, meth_n: &str, arity: usize, affected_sink_paths: usize) -> bool {
    let ml = meth_n.to_ascii_lowercase();
    if matches!(
        ml.as_str(),
        "equals"
            | "equalsignorecase"
            | "contains"
            | "containskey"
            | "containsvalue"
            | "startswith"
            | "endswith"
            | "isempty"
            | "isblank"
            | "matches"
            | "size"
            | "length"
            | "count"
            | "exists"
    ) || ml.starts_with("has")
        || ml.starts_with("is")
    {
        return false;
    }
    if affected_sink_paths >= 1 {
        return true;
    }
    let dot_short = owner_t.rsplit('.').next().unwrap_or(owner_t);
    let short_own = dot_short.rsplit("::").next().unwrap_or(dot_short);
    if matches!(
        meth_n,
        "GetStringFromJString"
            | "GetStringUTFChars"
            | "GetVecFromJStringArray"
            | "jstring2string"
            | "jstringToStdString"
            | "getParcelable"
            | "getParcelableExtra"
            | "getSerializable"
            | "getSerializableExtra"
            | "getOptionValue"
            | "getOptionValues"
            | "getLaunchIntentForPackage"
            | "getPathFileSaved"
            | "getPrefixFileSaved"
            | "toArray"
            | "item"
            | "getTextContent"
            | "getAttribute"
            | "readFileToString"
            | "fromJson"
            | "readTree"
            | "getAsString"
    ) {
        return true;
    }
    if meth_n == "toString" && short_own == "IOUtils" && arity >= 1 {
        return true;
    }
    if arity == 0
        && (ml.starts_with("getpath")
            || ml.starts_with("geturl")
            || ml.starts_with("geturi")
            || ml.starts_with("getcommand")
            || ml.starts_with("getquery")
            || ml.starts_with("getsql")
            || ml.starts_with("getfile"))
    {
        return true;
    }
    false
}

#[allow(clippy::too_many_arguments)]
pub(super) fn solve_ipc_and_jni_contracts(
    gidx: &GlobalIrIndex,
    summaries: &[FuncSummary],
    all_ipc_dispatches: &[ConcreteIpcDispatch],
    jni_links: &[JniLinkRecord],
    c_funcs_by_name: &HashMap<String, usize>,
    boundary_contracts: &mut Vec<BoundaryContractRecord>,
    all_findings: &mut Vec<IrSsaFinding>,
    seen_finding_keys: &mut HashSet<(String, String, String)>,
) -> (usize, usize) {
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
        if gidx
            .unexported_short_classes
            .contains(entry_fn.class_name.split('$').next().unwrap_or(&entry_fn.class_name))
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
        if status_s == "active_sink_summary" || is_upcall || boundary_contracts.len() < 192 {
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

    (ipc_extra_pairs_matched, jni_upcalls_linked)
}

pub(super) fn rank_and_verify_eig_summaries(
    all_ext_obs: &[ExternalCallObs],
    user_supplied: &HashMap<String, ExternalSummarySpec>,
    enable_auto_verify: bool,
) -> (
    usize,
    Vec<ExternalEigSummaryRecord>,
    BTreeMap<String, ExternalSummarySpec>,
) {
    fn bin_entropy_bits(p: f64) -> f64 {
        let pc = p.clamp(1e-6, 1.0 - 1e-6);
        -pc * pc.log2() - (1.0 - pc) * (1.0 - pc).log2()
    }

    // (owner_type, method_name, arity, call_cnt, sink_cnt, guard_cnt, tainted_arg_cnt, dsinks)
    let mut ext_agg: HashMap<String, (String, String, usize, usize, usize, usize, usize, BTreeSet<String>)> = HashMap::new();
    for obs in all_ext_obs {
        let ent = ext_agg.entry(obs.ext_symbol.clone()).or_insert_with(|| {
            (obs.owner_type.clone(), obs.method_name.clone(), obs.arity, 0, 0, 0, 0, BTreeSet::new())
        });
        if obs.arity > ent.2 {
            ent.2 = obs.arity;
        }
        if let Some(sk) = obs.sink_kind {
            ent.4 += 1;
            ent.7.insert(sk.signal_name().to_string());
        } else {
            ent.3 += 1;
            if obs.in_branch_guard {
                ent.5 += 1;
            }
            if obs.tainted_arg_present {
                ent.6 += 1;
            }
        }
    }

    let mut pending: Vec<(ExternalEigSummaryRecord, Option<ExternalSummarySpec>)> = Vec::new();
    for (ext_sym, (owner_t, meth_n, arity_v, call_cnt, sink_cnt, guard_cnt, _targ_cnt, mut dsinks)) in ext_agg {
        let ml = meth_n.to_ascii_lowercase();
        let (inferred_role, priors, p_prior, suggested, verified_opt, ver_label) =
            if let Some((sk_name, s_arg)) = infer_external_sink_spec(&owner_t, &meth_n, arity_v) {
                if let Some(sk_enum) = parse_sink_kind_name(sk_name) {
                    dsinks.insert(sk_enum.signal_name().to_string());
                }
                let spec = ExternalSummarySpec {
                    role: "sink".to_string(),
                    guards: Vec::new(),
                    clear_chars: Vec::new(),
                    sink_kind: sk_name.to_string(),
                    sink_arg: s_arg,
                };
                (
                    "candidate_external_sink",
                    [0.82, 0.08, 0.10],
                    0.64,
                    serde_json::json!({"role": "sink", "sink_kind": sk_name, "sink_arg": s_arg}),
                    Some(spec),
                    "auto_verified_sink",
                )
            } else if let Some((g_vec, c_vec)) = infer_domain_sanitizer_spec(&owner_t, &meth_n) {
                let spec = ExternalSummarySpec {
                    role: "sanitizer".to_string(),
                    guards: g_vec.iter().map(|s| (*s).to_string()).collect(),
                    clear_chars: c_vec.iter().map(|s| (*s).to_string()).collect(),
                    sink_kind: String::new(),
                    sink_arg: 0,
                };
                (
                    "candidate_sanitizer_guard",
                    [0.25, 0.65, 0.10],
                    0.48,
                    serde_json::json!({"role": "sanitizer", "guards": g_vec, "clear_chars": c_vec}),
                    Some(spec),
                    "auto_verified_sanitizer",
                )
            } else if let Some(v_guards) = infer_domain_validator_guards(&meth_n, arity_v) {
                let spec = ExternalSummarySpec {
                    role: "validator".to_string(),
                    guards: v_guards.iter().map(|s| (*s).to_string()).collect(),
                    clear_chars: Vec::new(),
                    sink_kind: String::new(),
                    sink_arg: 0,
                };
                (
                    "candidate_validator_predicate",
                    [0.20, 0.70, 0.10],
                    0.45,
                    serde_json::json!({"role": "validator", "guards": v_guards}),
                    Some(spec),
                    "auto_verified_validator",
                )
            } else if ml.starts_with("toint")
                || ml.starts_with("tolong")
                || ml.starts_with("parseint")
                || ml.starts_with("parselong")
                || ml == "ordinal"
                || meth_n == "GetVecFromJLongArray"
                || meth_n == "GetVecFromJIntArray"
                || meth_n == "GetVecFromJFloatArray"
                || ml.contains("hash")
            {
                let spec = ExternalSummarySpec {
                    role: "numeric_coercion".to_string(),
                    guards: Vec::new(),
                    clear_chars: Vec::new(),
                    sink_kind: String::new(),
                    sink_arg: 0,
                };
                (
                    "numeric_coercion",
                    [0.15, 0.60, 0.25],
                    0.35,
                    serde_json::json!({"role": "numeric_coercion"}),
                    Some(spec),
                    "auto_verified_coercion",
                )
            } else {
                let is_hi_pt = is_high_confidence_data_passthrough(&owner_t, &meth_n, arity_v, sink_cnt);
                let spec_opt = if is_hi_pt {
                    Some(ExternalSummarySpec {
                        role: "passthrough".to_string(),
                        guards: Vec::new(),
                        clear_chars: Vec::new(),
                        sink_kind: String::new(),
                        sink_arg: 0,
                    })
                } else {
                    None
                };
                (
                    "taint_passthrough",
                    [0.72, 0.13, 0.15],
                    0.56,
                    serde_json::json!({"role": "passthrough"}),
                    spec_opt,
                    if is_hi_pt { "auto_verified_passthrough" } else { "candidate_unapplied" },
                )
            };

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

        let already_user = user_supplied.contains_key(&ext_sym)
            || user_supplied.contains_key(&format!("{}.{meth_n}", owner_t.rsplit('.').next().unwrap_or(&owner_t)))
            || user_supplied.contains_key(&meth_n);
        let eligible_eig = eig_bits >= 0.25 || sink_cnt >= 1 || inferred_role == "candidate_external_sink";
        let final_spec = if enable_auto_verify && !already_user && eligible_eig {
            verified_opt
        } else {
            None
        };
        let final_status = if already_user {
            "user_supplied".to_string()
        } else if final_spec.is_some() {
            ver_label.to_string()
        } else {
            "candidate_unapplied".to_string()
        };

        pending.push((
            ExternalEigSummaryRecord {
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
                verification_status: final_status,
                auto_applied: false,
                round2_contracts_fired: 0,
            },
            final_spec,
        ));
    }

    pending.sort_by(|(a, _), (b, _)| {
        b.eig_bits
            .partial_cmp(&a.eig_bits)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.external_symbol.cmp(&b.external_symbol))
    });
    let external_eig_candidates_count = pending.len();

    let mut auto_verified_map: BTreeMap<String, ExternalSummarySpec> = BTreeMap::new();
    let mut external_eig_summaries: Vec<ExternalEigSummaryRecord> = Vec::new();
    for (idx_e, (mut rec, spec_opt)) in pending.into_iter().enumerate() {
        if let Some(sp) = spec_opt {
            if auto_verified_map.len() < 24 {
                rec.auto_applied = true;
                auto_verified_map.insert(rec.external_symbol.clone(), sp);
            } else {
                rec.verification_status = "budget_deferred".to_string();
            }
        }
        if idx_e < 32 {
            rec.rank = idx_e + 1;
            external_eig_summaries.push(rec);
        }
    }

    (external_eig_candidates_count, external_eig_summaries, auto_verified_map)
}
