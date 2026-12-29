//! v2.14.0 Unified Cross-Component & Cross-JNI BoundaryContract + Closed-Loop Shannon EIG External Summary Engine
//! (`hnuhound_analyze_ir_ssa_json`).

mod contracts_eig;
mod domain;
mod file_lowering;
mod index_hierarchy;
mod lexer_patterns;
mod solver;
mod ssa_builder_cfg;
mod ssa_builder_expr;
mod summary_composer;

use crate::{from_c_str, to_c_string_ptr};
use rayon::prelude::*;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::os::raw::c_char;
use std::path::Path;

use contracts_eig::{rank_and_verify_eig_summaries, solve_ipc_and_jni_contracts};
use domain::*;
use file_lowering::{extract_file_ir, PerFileIrExtract};
use index_hierarchy::{build_project_ir_graph, is_minified_third_party_pkg, GlobalIrIndex, ProjectIrGraph};
use solver::evaluate_function_ssa;

struct SccSolveRoundOutput {
    summaries: Vec<FuncSummary>,
    all_findings: Vec<IrSsaFinding>,
    all_disproofs: Vec<SsaConstDisproof>,
    all_verified_guards: Vec<VerifiedFunctionGuards>,
    all_ext_obs: Vec<ExternalCallObs>,
    boundary_contracts: Vec<BoundaryContractRecord>,
    ipc_extra_pairs_matched: usize,
    jni_upcalls_linked: usize,
}

fn execute_scc_solve_round(
    gidx: &GlobalIrIndex,
    sccs: &[Vec<usize>],
    jni_links: &[JniLinkRecord],
    c_funcs_by_name: &HashMap<String, usize>,
    max_hops: usize,
) -> SccSolveRoundOutput {
    let n_funcs = gidx.funcs.len();
    let mut summaries: Vec<FuncSummary> = vec![FuncSummary::default(); n_funcs];
    let mut global_tainted_fields: HashMap<(String, String), (String, usize, usize, GuardMask)> = HashMap::new();
    let mut global_intent_key_fields: HashMap<(String, String), (String, GuardMask)> = HashMap::new();

    // Pass 1: Bottom-up SCC fixed-point summary computation
    for comp in sccs {
        let iters = if comp.len() > 1 { 3 } else { 1 };
        for _ in 0..iters {
            for &fid in comp {
                let (sum, tflds, ikflds, _fnds, _disp, _vg, _ipcs, _eobs, _econtracts) =
                    evaluate_function_ssa(fid, gidx, &summaries, &global_tainted_fields, &global_intent_key_fields, max_hops);
                summaries[fid] = sum;
                for (cls, fld, lbl, wfid, wline, wg) in tflds {
                    global_tainted_fields.insert((cls, fld), (lbl, wfid, wline, wg));
                }
                for (cls, fld, ik, ig) in ikflds {
                    global_intent_key_fields.entry((cls, fld)).or_insert((ik, ig));
                }
            }
        }
    }

    // Pass 2: Second bottom-up sweep with cross-lifecycle/class-field & Intent-key field propagation
    let mut all_findings: Vec<IrSsaFinding> = Vec::new();
    let mut all_disproofs: Vec<SsaConstDisproof> = Vec::new();
    let mut all_verified_guards: Vec<VerifiedFunctionGuards> = Vec::new();
    let mut all_ipc_dispatches: Vec<ConcreteIpcDispatch> = Vec::new();
    let mut all_ext_obs: Vec<ExternalCallObs> = Vec::new();
    let mut boundary_contracts: Vec<BoundaryContractRecord> = Vec::new();
    let mut seen_finding_keys: HashSet<(String, String, String)> = HashSet::new();

    for comp in sccs {
        for &fid in comp {
            let is_min_sdk = gidx.funcs[fid].lang == "java"
                && is_minified_third_party_pkg(&gidx.funcs[fid].package_name, &gidx.app_package);
            let (sum, _tflds, _ikflds, fnds, disp, v_gmask, ipcs, eobs, econtracts) =
                evaluate_function_ssa(fid, gidx, &summaries, &global_tainted_fields, &global_intent_key_fields, max_hops);
            summaries[fid] = sum;
            if let Some(d) = disp {
                all_disproofs.push(d);
            }
            if v_gmask != GUARD_NONE && gidx.funcs[fid].enclosing_parent.is_none() {
                let gnames = guard_mask_to_names(v_gmask);
                if !gnames.is_empty() {
                    let fn_meta = &gidx.funcs[fid];
                    all_verified_guards.push(VerifiedFunctionGuards {
                        rel_path: fn_meta.rel_path.clone(),
                        symbol: fn_meta.symbol.clone(),
                        method_name: fn_meta.method_name.clone(),
                        start_line: fn_meta.start_line,
                        guards: gnames,
                    });
                }
            }
            if is_min_sdk {
                continue;
            }
            all_ipc_dispatches.extend(ipcs);
            all_ext_obs.extend(eobs);
            boundary_contracts.extend(econtracts);
            for fnd in fnds {
                if fnd.hop_count == 0
                    && fnd.entry_language == "java"
                    && !fnd.crosses_jni
                    && fnd.via_field_or_offset.is_none()
                    && fnd.guard_note == "unguarded_ssa_taint_path"
                {
                    continue;
                }
                let key = (
                    fnd.entry_symbol.clone(),
                    fnd.sink_symbol.clone(),
                    fnd.violation_kind.clone(),
                );
                if seen_finding_keys.insert(key) {
                    all_findings.push(fnd);
                }
            }
        }
    }

    let (ipc_extra_pairs_matched, jni_upcalls_linked) = solve_ipc_and_jni_contracts(
        gidx,
        &summaries,
        &all_ipc_dispatches,
        jni_links,
        c_funcs_by_name,
        &mut boundary_contracts,
        &mut all_findings,
        &mut seen_finding_keys,
    );

    SccSolveRoundOutput {
        summaries,
        all_findings,
        all_disproofs,
        all_verified_guards,
        all_ext_obs,
        boundary_contracts,
        ipc_extra_pairs_matched,
        jni_upcalls_linked,
    }
}

#[no_mangle]
pub extern "C" fn hnuhound_analyze_ir_ssa_json(req_ptr: *const c_char) -> *mut c_char {
    let req_str = match unsafe { from_c_str(req_ptr) } {
        Ok(s) => s,
        Err(e) => return to_c_string_ptr(format!("{{\"error\":\"{e}\"}}")),
    };
    let req: IrSsaReq = match serde_json::from_str(req_str) {
        Ok(r) => r,
        Err(e) => return to_c_string_ptr(format!("{{\"error\":\"json_parse:{e}\"}}")),
    };

    let root = Path::new(&req.source_root);
    let max_bytes = req.max_file_bytes;
    let max_hops = req.max_hops.clamp(2, 16);

    let per_files: Vec<PerFileIrExtract> = req
        .rel_files
        .par_iter()
        .filter(|r| {
            let ext = Path::new(r.as_str())
                .extension()
                .and_then(|s| s.to_str())
                .unwrap_or("");
            matches!(ext, "java" | "kt" | "c" | "cc" | "cpp" | "cxx")
        })
        .filter_map(|rel| {
            let fp = root.join(rel);
            let meta = fs::metadata(&fp).ok()?;
            if !meta.is_file() || meta.len() == 0 || meta.len() as usize > max_bytes {
                return None;
            }
            let raw = fs::read(&fp).ok()?;
            let text_cow = String::from_utf8_lossy(&raw);
            Some(extract_file_ir(rel, &text_cow))
        })
        .collect();

    let Some(ProjectIrGraph {
        mut gidx,
        sccs,
        jni_links,
        c_funcs_by_name,
        n_funcs,
        total_bbs,
        total_ssa,
        total_phis,
        polymorphic_types_indexed,
        cha_rta_call_edges,
    }) = build_project_ir_graph(&req, per_files)
    else {
        let empty = IrSsaResp {
            stats: IrSsaStats::default(),
            findings: Vec::new(),
            ssa_const_disproofs: Vec::new(),
            verified_guards: Vec::new(),
            jni_links: Vec::new(),
            boundary_contracts: Vec::new(),
            external_eig_summaries: Vec::new(),
            auto_verified_summaries: BTreeMap::new(),
        };
        return to_c_string_ptr(serde_json::to_string(&empty).unwrap());
    };

    let user_supplied_ext = gidx.external_summaries.clone();

    // Round 1: Initial SCC fixed-point + BoundaryContracts + Shannon EIG external summary inference
    let round1 = execute_scc_solve_round(&gidx, &sccs, &jni_links, &c_funcs_by_name, max_hops);
    let (external_eig_candidates_count, mut external_eig_summaries, auto_verified_summaries) =
        rank_and_verify_eig_summaries(&round1.all_ext_obs, &user_supplied_ext, req.auto_eig_second_pass);

    let r1_findings_cnt = round1.all_findings.len();
    let r1_guards_cnt = round1.all_verified_guards.len();
    let eig_auto_verified_count = auto_verified_summaries.len();
    let mut eig_second_pass_executed = false;
    let mut eig_round2_new_findings = 0usize;
    let mut eig_round2_new_verified_guards = 0usize;
    let mut eig_round2_contracts_activated = 0usize;

    let final_round = if req.auto_eig_second_pass && !auto_verified_summaries.is_empty() {
        eig_second_pass_executed = true;
        for (esym, espec) in &auto_verified_summaries {
            gidx.external_summaries.entry(esym.clone()).or_insert_with(|| espec.clone());
        }
        let round2 = execute_scc_solve_round(&gidx, &sccs, &jni_links, &c_funcs_by_name, max_hops);
        eig_round2_new_findings = round2.all_findings.len().saturating_sub(r1_findings_cnt);
        eig_round2_new_verified_guards = round2.all_verified_guards.len().saturating_sub(r1_guards_cnt);

        let mut fired_by_target: HashMap<String, usize> = HashMap::new();
        for bc in &round2.boundary_contracts {
            if bc.contract_kind == "external_library_summary" && !user_supplied_ext.contains_key(&bc.target_symbol) {
                *fired_by_target.entry(bc.target_symbol.clone()).or_insert(0) += 1;
                eig_round2_contracts_activated += 1;
            }
        }
        for rec in &mut external_eig_summaries {
            if let Some(&cnt) = fired_by_target.get(&rec.external_symbol) {
                rec.round2_contracts_fired = cnt;
            }
        }
        round2
    } else {
        round1
    };

    let closures_lowered = gidx
        .funcs
        .iter()
        .map(|fn_m| {
            fn_m.blocks
                .iter()
                .flat_map(|b| b.insts.iter())
                .filter(|ins| matches!(ins, IrInst::MakeClosure { .. } | IrInst::FuncRef { .. }))
                .count()
        })
        .sum();
    let callback_summaries_inferred = final_round
        .summaries
        .iter()
        .filter(|s| !s.callback_effects.is_empty())
        .count();
    let max_chain_hops = final_round.all_findings.iter().map(|f| f.hop_count).max().unwrap_or(0);

    let stats = IrSsaStats {
        functions_lowered: n_funcs,
        basic_blocks: total_bbs,
        ssa_values: total_ssa,
        phi_nodes: total_phis,
        scc_count: sccs.len(),
        jni_bridges_linked: jni_links.len(),
        max_chain_hops,
        findings_count: final_round.all_findings.len(),
        ssa_const_disproofs_count: final_round.all_disproofs.len(),
        verified_guard_functions_count: final_round.all_verified_guards.len(),
        polymorphic_types_indexed,
        cha_rta_call_edges,
        closures_lowered,
        callback_summaries_inferred,
        boundary_contracts_verified: final_round.boundary_contracts.len(),
        ipc_extra_pairs_matched: final_round.ipc_extra_pairs_matched,
        jni_upcalls_linked: final_round.jni_upcalls_linked,
        external_eig_candidates_count,
        eig_auto_verified_count,
        eig_second_pass_executed,
        eig_round2_new_findings,
        eig_round2_new_verified_guards,
        eig_round2_contracts_activated,
    };

    let resp = IrSsaResp {
        stats,
        findings: final_round.all_findings,
        ssa_const_disproofs: final_round.all_disproofs,
        verified_guards: final_round.all_verified_guards,
        jni_links,
        boundary_contracts: final_round.boundary_contracts,
        external_eig_summaries,
        auto_verified_summaries,
    };
    to_c_string_ptr(serde_json::to_string(&resp).unwrap_or_else(|e| format!("{{\"error\":\"{e}\"}}")))
}
