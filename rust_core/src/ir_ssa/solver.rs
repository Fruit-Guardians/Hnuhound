//! Intra-procedural RPO CFG-SSA abstract interpreter and interprocedural call/closure effect evaluator.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use super::domain::*;
use super::index_hierarchy::GlobalIrIndex;
use super::summary_composer::{build_finding, describe_guard_gap, extract_function_summary};

pub(super) fn compute_cfg_rpo(blocks: &[BasicBlock]) -> Vec<BlockId> {
    fn dfs(u: BlockId, blocks: &[BasicBlock], vis: &mut [bool], post: &mut Vec<BlockId>) {
        if u >= blocks.len() || vis[u] {
            return;
        }
        vis[u] = true;
        match blocks[u].term {
            Terminator::Jump(target) => dfs(target, blocks, vis, post),
            Terminator::Branch { true_bb, false_bb } => {
                dfs(false_bb, blocks, vis, post);
                dfs(true_bb, blocks, vis, post);
            }
            Terminator::Return(_, _) | Terminator::Throw | Terminator::None => {}
        }
        post.push(u);
    }
    let mut vis = vec![false; blocks.len()];
    let mut post = Vec::with_capacity(blocks.len());
    dfs(0, blocks, &mut vis, &mut post);
    post.reverse();
    for b in &blocks[..] {
        if !vis[b.id] {
            post.push(b.id);
        }
    }
    post
}

pub(super) fn compose_access_path(
    bv: ValueId,
    field: &str,
    val_access_path: &[Option<(ValueId, String)>],
) -> (ValueId, String) {
    if let Some((root_v, ref prefix)) = val_access_path[bv] {
        let depth = prefix.split('.').count();
        if depth < 3 {
            return (root_v, format!("{prefix}.{field}"));
        }
    }
    (bv, field.to_string())
}

pub(super) fn evaluate_function_ssa(
    fid: usize,
    idx: &GlobalIrIndex,
    summaries: &[FuncSummary],
    global_tainted_fields: &HashMap<(String, String), (String, usize, usize, GuardMask)>,
    global_intent_key_fields: &HashMap<(String, String), (String, GuardMask)>,
    max_hops: usize,
) -> (
    FuncSummary,
    Vec<(String, String, String, usize, usize, GuardMask)>,
    Vec<(String, String, String, GuardMask)>,
    Vec<IrSsaFinding>,
    Option<SsaConstDisproof>,
    GuardMask,
    Vec<ConcreteIpcDispatch>,
    Vec<ExternalCallObs>,
    Vec<BoundaryContractRecord>,
) {
    let f = &idx.funcs[fid];
    let mut facts: Vec<SsaValFact> = vec![SsaValFact::default(); f.num_ssa_values];
    let mut val_access_path: Vec<Option<(ValueId, String)>> = vec![None; f.num_ssa_values];
    let is_ext_entry = idx.is_external_entry_function(fid);
    let is_explicitly_unexported_java = f.lang == "java"
        && !is_ext_entry
        && idx.unexported_short_classes.contains(f.class_name.split('$').next().unwrap_or(&f.class_name));
    let mut local_arg_offset_taint: HashMap<(ValueId, String), BTreeSet<Origin>> = HashMap::new();
    let mut local_arg_offset_fn_targets: HashMap<(ValueId, String), BTreeSet<usize>> = HashMap::new();
    let mut new_tainted_fields = Vec::new();
    let mut new_intent_key_fields = Vec::new();
    let mut findings = Vec::new();
    let mut ipc_dispatches = Vec::new();
    let mut ext_call_obs = Vec::new();
    let mut ext_contracts_fired = Vec::new();
    let mut any_sink_saw_taint = false;
    let mut any_sink_saw_unguarded_taint = false;
    let mut any_sink_present = false;
    let mut saw_infeasible_pruned_sink = false;
    let mut verified_fn_guards: GuardMask = GUARD_NONE;
    let mut pending_selective_guards: GuardMask = GUARD_NONE;
    let mut called_throwing_validator = false;
    let mut saw_safe_pending_intent = false;
    let mut saw_vuln_pending_intent = false;
    let mut saw_benign_uri_grant_picker = false;
    let mut saw_tainted_uri_grant_redirect = false;

    let rpo_order = compute_cfg_rpo(&f.blocks);
    for pass in 0..2 {
        let emit_side_effects = pass == 1;
        for &bb_id in &rpo_order {
            let bb = &f.blocks[bb_id];
            let bb_is_feasible = is_atom_set_sat(&bb.path_atoms);

            for phi in &bb.phis {
                let mut merged = SsaValFact {
                    is_const: true,
                    lo: i128::MAX,
                    hi: i128::MIN,
                    ..Default::default()
                };
                let mut first_tainted_guard: Option<GuardMask> = None;
                let mut first_tainted_atoms: Option<BTreeSet<PathAtom>> = None;
                let mut saw_guarded_branch = false;
                let mut saw_unguarded_tainted_branch = false;
                let mut all_tainted_have_upper = true;
                let mut any_tainted_in = false;
                let mut vuln_union: VulnClassMask = 0;
                let mut char_union: CharDangerMask = 0;
                let mut phi_prefix: Option<String> = None;
                let mut all_host_locked = true;
                let mut all_intent_locked = true;
                let mut any_intent_implicit = false;
                let mut any_incoming_intent = false;
                let mut any_uri_grant = false;
                let mut any_live_in = false;
                let mut phi_flag_inputs: Vec<IntentFlagFact> = Vec::new();

                for &(pbb, iv) in &phi.incoming {
                    if !is_atom_set_sat(&f.blocks[pbb].path_atoms) {
                        continue;
                    }
                    any_live_in = true;
                    let inf = &facts[iv];
                    if !inf.is_const {
                        merged.is_const = false;
                    }
                    phi_prefix = Some(match phi_prefix {
                        Some(prev_p) => longest_common_prefix(&prev_p, &inf.str_val.prefix),
                        None => inf.str_val.prefix.clone(),
                    });
                    all_host_locked &= inf.str_val.url_host_locked;
                    all_intent_locked &= inf.str_val.intent_component_locked;
                    any_intent_implicit |= inf.str_val.intent_is_implicit;
                    any_incoming_intent |= inf.str_val.is_incoming_intent;
                    any_uri_grant |= inf.str_val.intent_has_uri_grant;
                    phi_flag_inputs.push(inf.flag_fact);
                    merged.concrete_types.extend(inf.concrete_types.iter().cloned());
                    merged.fn_targets.extend(inf.fn_targets.iter().copied());
                    for cb in &inf.closures {
                        if !merged.closures.contains(cb) {
                            merged.closures.push(cb.clone());
                        }
                    }
                    if inf.fixed_buf_cap.is_some() {
                        merged.is_fixed_buffer = true;
                        merged.fixed_buf_cap = inf.fixed_buf_cap;
                    }
                    if !inf.origins.is_empty() {
                        any_tainted_in = true;
                        vuln_union |= inf.vuln_class_mask;
                        char_union |= inf.char_danger_mask;
                        merged.origins.extend(inf.origins.iter().cloned());
                        merged.alloc_sized_by.extend(inf.alloc_sized_by.iter().cloned());
                        merged.lo = merged.lo.min(inf.lo);
                        merged.hi = merged.hi.max(inf.hi);
                        if !inf.has_upper_clamp {
                            all_tainted_have_upper = false;
                        }
                        if inf.guards != GUARD_NONE {
                            saw_guarded_branch = true;
                        } else {
                            saw_unguarded_tainted_branch = true;
                        }
                        first_tainted_guard = Some(match first_tainted_guard {
                            Some(g) => g & inf.guards,
                            None => inf.guards,
                        });
                        let mut edge_atoms = inf.taint_atoms.clone();
                        edge_atoms.extend(f.blocks[pbb].path_atoms.iter().cloned());
                        first_tainted_atoms = Some(match first_tainted_atoms {
                            Some(prev_a) => prev_a.intersection(&edge_atoms).cloned().collect(),
                            None => edge_atoms,
                        });
                    }
                }
                if !any_tainted_in {
                    merged.lo = i64::MIN as i128;
                    merged.hi = i64::MAX as i128;
                } else {
                    merged.has_upper_clamp = all_tainted_have_upper;
                }
                if any_tainted_in {
                    merged.vuln_class_mask = vuln_union;
                    merged.char_danger_mask = char_union;
                }
                let mut merged_target_cls = String::new();
                let mut merged_slots: BTreeMap<String, IntentExtraSlotFact> = BTreeMap::new();
                for &(pbb, iv) in &phi.incoming {
                    if !is_atom_set_sat(&f.blocks[pbb].path_atoms) {
                        continue;
                    }
                    merged.shadow_ext_calls.extend(facts[iv].shadow_ext_calls.iter().cloned());
                    if merged_target_cls.is_empty() && !facts[iv].str_val.intent_target_cls.is_empty() {
                        merged_target_cls = facts[iv].str_val.intent_target_cls.clone();
                    }
                    for (sk, sv_f) in &facts[iv].str_val.intent_extra_slots {
                        let ent = merged_slots.entry(sk.clone()).or_default();
                        ent.origins.extend(sv_f.origins.iter().cloned());
                        ent.guards |= sv_f.guards;
                        ent.vuln_mask |= sv_f.vuln_mask;
                        ent.char_mask |= sv_f.char_mask;
                        ent.url_host_locked &= sv_f.url_host_locked;
                    }
                }
                if any_live_in {
                    merged.flag_fact = IntentFlagFact::phi_join(&phi_flag_inputs, phi.is_sdk_branch);
                    merged.str_val = StrAbstractVal {
                        prefix: phi_prefix.unwrap_or_default(),
                        url_host_locked: all_host_locked,
                        intent_component_locked: all_intent_locked,
                        intent_is_implicit: any_intent_implicit && !all_intent_locked,
                        is_incoming_intent: any_incoming_intent,
                        intent_has_uri_grant: any_uri_grant || merged.flag_fact.has_any_uri_grant(),
                        intent_target_cls: if all_intent_locked { merged_target_cls } else { String::new() },
                        intent_extra_slots: merged_slots,
                    };
                }
                merged.guards = first_tainted_guard.unwrap_or(GUARD_NONE);
                merged.taint_atoms = first_tainted_atoms.unwrap_or_default();
                merged.has_partial_phi_guard = saw_guarded_branch && saw_unguarded_tainted_branch;
                facts[phi.dst] = merged;
            }

            for inst in &bb.insts {
                match inst {
                    IrInst::Const { dst } => {
                        facts[*dst] = SsaValFact {
                            is_const: true,
                            vuln_class_mask: 0,
                            char_danger_mask: CHAR_DANGER_NONE,
                            ..Default::default()
                        };
                    }
                    IrInst::ConstFlag { dst, bits } => {
                        facts[*dst] = SsaValFact {
                            is_const: true,
                            vuln_class_mask: 0,
                            char_danger_mask: CHAR_DANGER_NONE,
                            flag_fact: IntentFlagFact::exact(*bits),
                            ..Default::default()
                        };
                    }
                    IrInst::FlagBitOp { dst, lhs, rhs, op } => {
                        let lf = &facts[*lhs];
                        let rf = &facts[*rhs];
                        let ff = match op {
                            FlagBitOp::Or => lf.flag_fact.bit_or(rf.flag_fact),
                            FlagBitOp::And => lf.flag_fact.bit_and(rf.flag_fact),
                            FlagBitOp::AndNot => lf.flag_fact.bit_clear(rf.flag_fact),
                        };
                        let mut origs = lf.origins.clone();
                        origs.extend(rf.origins.iter().cloned());
                        facts[*dst] = SsaValFact {
                            is_const: lf.is_const && rf.is_const,
                            origins: origs,
                            guards: lf.guards & rf.guards,
                            vuln_class_mask: lf.vuln_class_mask | rf.vuln_class_mask,
                            char_danger_mask: lf.char_danger_mask | rf.char_danger_mask,
                            flag_fact: ff,
                            ..Default::default()
                        };
                    }
                    IrInst::FlagSdkJoin { dst, tv, fv } => {
                        let tf = &facts[*tv];
                        let ff_r = &facts[*fv];
                        let mut origs = tf.origins.clone();
                        origs.extend(ff_r.origins.iter().cloned());
                        facts[*dst] = SsaValFact {
                            is_const: tf.is_const && ff_r.is_const,
                            origins: origs,
                            guards: tf.guards & ff_r.guards,
                            vuln_class_mask: tf.vuln_class_mask | ff_r.vuln_class_mask,
                            char_danger_mask: tf.char_danger_mask | ff_r.char_danger_mask,
                            flag_fact: IntentFlagFact::phi_join(&[tf.flag_fact, ff_r.flag_fact], true),
                            ..Default::default()
                        };
                    }
                    IrInst::IncomingIntent { dst } => {
                        let mut sv = StrAbstractVal::default();
                        sv.is_incoming_intent = true;
                        facts[*dst] = SsaValFact {
                            is_const: false,
                            str_val: sv,
                            ..Default::default()
                        };
                    }
                    IrInst::PendingIntentCheck {
                        dst,
                        intent_val,
                        flags_val,
                        compat_mutable,
                        api_name,
                        line,
                    } => {
                        let int_f = &facts[*intent_val];
                        let flg_f = &facts[*flags_val];
                        let is_imm = match compat_mutable {
                            Some(false) => true,
                            Some(true) => false,
                            None => flg_f.flag_fact.is_effectively_immutable(),
                        };
                        let is_explicit = int_f.str_val.intent_component_locked;
                        let is_implicit = !is_explicit
                            && (int_f.str_val.intent_is_implicit || !int_f.origins.is_empty());
                        if emit_side_effects && bb_is_feasible {
                            any_sink_present = true;
                            if is_imm || is_explicit {
                                saw_safe_pending_intent = true;
                            } else if is_implicit {
                                saw_vuln_pending_intent = true;
                                any_sink_saw_taint = true;
                                any_sink_saw_unguarded_taint = true;
                                let chain = vec![
                                    IrWitnessStep {
                                        symbol: f.symbol.clone(),
                                        rel_path: f.rel_path.clone(),
                                        line: *line,
                                        role: "implicit_intent_init".to_string(),
                                        detail: "constructs implicit Intent without explicit component/package lock".to_string(),
                                    },
                                    IrWitnessStep {
                                        symbol: f.symbol.clone(),
                                        rel_path: f.rel_path.clone(),
                                        line: *line,
                                        role: "sink".to_string(),
                                        detail: format!("passes implicit Intent to `{api_name}` without `FLAG_IMMUTABLE`"),
                                    },
                                ];
                                findings.push(build_finding(
                                    f,
                                    f,
                                    SinkKind::IntentRedirect,
                                    *line,
                                    1,
                                    false,
                                    None,
                                    "implicit_mutable_pending_intent_bitfield".to_string(),
                                    Some("implicit_mutable_pending_intent"),
                                    chain,
                                ));
                            }
                        }
                        facts[*dst] = SsaValFact {
                            is_const: false,
                            ..Default::default()
                        };
                    }
                    IrInst::ConstStr { dst, lit } => {
                        let pfx: String = lit.chars().take(48).collect();
                        let host_locked = is_locked_http_url_prefix(lit);
                        facts[*dst] = SsaValFact {
                            is_const: true,
                            vuln_class_mask: 0,
                            char_danger_mask: CHAR_DANGER_NONE,
                            str_val: StrAbstractVal {
                                prefix: pfx,
                                url_host_locked: host_locked,
                                intent_component_locked: false,
                                intent_has_uri_grant: false,
                                ..Default::default()
                            },
                            ..Default::default()
                        };
                    }
                    IrInst::MakeClosure {
                        dst,
                        target_hint,
                        fn_name,
                        captured,
                    } => {
                        let mut cbs = Vec::new();
                        let mut cap_facts = Vec::new();
                        for (cname, cvid) in captured {
                            let cf = &facts[*cvid];
                            if !cf.origins.is_empty() && !cf.is_const {
                                cap_facts.push((
                                    cname.clone(),
                                    cf.origins.clone(),
                                    cf.guards,
                                    cf.vuln_class_mask,
                                    cf.char_danger_mask,
                                ));
                            }
                        }
                        let is_ctor_ref = fn_name == "<init>";
                        for (cfid, _) in idx.resolve_callees(fid, target_hint, fn_name, is_ctor_ref) {
                            let b = ClosureBinding {
                                func_id: cfid,
                                captured_facts: cap_facts.clone(),
                            };
                            if !cbs.contains(&b) {
                                cbs.push(b);
                            }
                        }
                        facts[*dst] = SsaValFact {
                            closures: cbs,
                            ..Default::default()
                        };
                    }
                    IrInst::MaskTaint {
                        dst,
                        src,
                        keep_vuln_mask,
                        clear_char_mask,
                    } => {
                        let mut out_f = facts[*src].clone();
                        out_f.vuln_class_mask &= *keep_vuln_mask;
                        out_f.char_danger_mask &= !*clear_char_mask;
                        facts[*dst] = out_f;
                    }
                    IrInst::IntentInit {
                        dst,
                        srcs,
                        component_locked,
                        target_cls,
                        data_uri_val,
                    } => {
                        let mut slots = BTreeMap::new();
                        if let Some(du_v) = data_uri_val {
                            let df = &facts[*du_v];
                            if !df.is_const && !df.origins.is_empty() {
                                slots.insert(
                                    "__DATA_URI__".to_string(),
                                    IntentExtraSlotFact {
                                        origins: df.origins.clone(),
                                        guards: df.guards,
                                        vuln_mask: df.vuln_class_mask,
                                        char_mask: df.char_danger_mask,
                                        url_host_locked: df.str_val.url_host_locked,
                                    },
                                );
                            }
                        }
                        let mut out_f = SsaValFact {
                            is_const: !srcs.is_empty() && srcs.iter().all(|&s| facts[s].is_const),
                            vuln_class_mask: 0,
                            char_danger_mask: CHAR_DANGER_NONE,
                            str_val: StrAbstractVal {
                                prefix: String::new(),
                                url_host_locked: false,
                                intent_component_locked: *component_locked,
                                intent_is_implicit: !*component_locked,
                                is_incoming_intent: false,
                                intent_has_uri_grant: false,
                                intent_target_cls: target_cls.clone(),
                                intent_extra_slots: slots,
                            },
                            ..Default::default()
                        };
                        let mut g_acc: Option<GuardMask> = None;
                        for &sv in srcs {
                            let sf = &facts[sv];
                            if !sf.origins.is_empty() && !sf.is_const {
                                out_f.origins.extend(sf.origins.iter().cloned());
                                out_f.vuln_class_mask |= sf.vuln_class_mask;
                                out_f.char_danger_mask |= sf.char_danger_mask;
                                out_f.taint_atoms.extend(sf.taint_atoms.iter().cloned());
                                g_acc = Some(match g_acc {
                                    Some(g) => g & sf.guards,
                                    None => sf.guards,
                                });
                            }
                        }
                        out_f.guards = g_acc.unwrap_or(GUARD_NONE);
                        facts[*dst] = out_f;
                    }
                    IrInst::IntentMutate {
                        dst,
                        base,
                        extra_key,
                        extra_val,
                        set_locked,
                        set_target_cls,
                        add_uri_grant,
                        flag_mut,
                    } => {
                        let mut out_f = facts[*base].clone();
                        if let Some(lock_v) = set_locked {
                            out_f.str_val.intent_component_locked = *lock_v;
                            out_f.str_val.intent_is_implicit = !*lock_v;
                        }
                        if let Some(tcls_new) = set_target_cls {
                            out_f.str_val.intent_target_cls = tcls_new.clone();
                        }
                        if let Some((mop, fvid)) = flag_mut {
                            let arg_ff = facts[*fvid].flag_fact;
                            out_f.flag_fact = match mop {
                                IntentFlagMutOp::SetFlags => IntentFlagFact::set_overwrite(arg_ff),
                                IntentFlagMutOp::AddFlags => out_f.flag_fact.bit_or(arg_ff),
                                IntentFlagMutOp::RemoveFlags => out_f.flag_fact.bit_clear(arg_ff),
                            };
                            out_f.str_val.intent_has_uri_grant = out_f.flag_fact.has_any_uri_grant();
                        } else if *add_uri_grant {
                            out_f.flag_fact = out_f.flag_fact.bit_or(IntentFlagFact::exact(IFLAG_GRANT_READ_URI));
                            out_f.str_val.intent_has_uri_grant = true;
                        }
                        if out_f.str_val.intent_has_uri_grant {
                            if let Some(uri_slot) = out_f.str_val.intent_extra_slots.get("__DATA_URI__") {
                                out_f.origins.extend(uri_slot.origins.iter().cloned());
                                out_f.vuln_class_mask |= uri_slot.vuln_mask;
                                out_f.char_danger_mask |= uri_slot.char_mask;
                            }
                        } else if flag_mut.is_some() && out_f.str_val.intent_component_locked {
                            out_f.origins.clear();
                        }
                        if let Some(ev) = extra_val {
                            let ef = &facts[*ev];
                            if !ef.is_const {
                                out_f.is_const = false;
                            }
                            if let Some(raw_ek) = extra_key {
                                let res_ek = idx.resolve_extra_key(&f.class_name, raw_ek);
                                if !res_ek.is_empty() {
                                    if ef.is_const || ef.origins.is_empty() {
                                        out_f.str_val.intent_extra_slots.remove(&res_ek);
                                    } else {
                                        out_f.str_val.intent_extra_slots.insert(
                                            res_ek,
                                            IntentExtraSlotFact {
                                                origins: ef.origins.clone(),
                                                guards: ef.guards,
                                                vuln_mask: ef.vuln_class_mask,
                                                char_mask: ef.char_danger_mask,
                                                url_host_locked: ef.str_val.url_host_locked,
                                            },
                                        );
                                    }
                                }
                            }
                            if (!out_f.str_val.intent_component_locked || out_f.str_val.intent_has_uri_grant)
                                && !ef.origins.is_empty()
                            {
                                out_f.origins.extend(ef.origins.iter().cloned());
                                out_f.vuln_class_mask |= ef.vuln_class_mask;
                                out_f.char_danger_mask |= ef.char_danger_mask;
                                out_f.taint_atoms.extend(ef.taint_atoms.iter().cloned());
                            }
                        }
                        facts[*dst] = out_f;
                    }
                    IrInst::IntentExtraSource {
                        dst,
                        raw_key,
                        label,
                        line,
                    } => {
                        let mut origs = BTreeSet::new();
                        let mut t_atoms = BTreeSet::new();
                        if bb_is_feasible {
                            let res_k = idx.resolve_extra_key(&f.class_name, raw_key);
                            if !res_k.is_empty() {
                                origs.insert(Origin::IntentExtra(res_k));
                            }
                            let root_short_cls = f.class_name.split('$').next().unwrap_or(&f.class_name);
                            let allow_direct_intent_src = is_ext_entry
                                || idx.exported_short_classes.contains(root_short_cls)
                                || (idx.exported_short_classes.is_empty() && !is_explicitly_unexported_java);
                            if allow_direct_intent_src {
                                origs.insert(Origin::DirectSource(label.clone(), *line));
                            }
                            t_atoms.extend(bb.path_atoms.iter().cloned());
                        }
                        let is_num = is_numeric_source_api(label);
                        facts[*dst] = SsaValFact {
                            origins: origs,
                            taint_atoms: t_atoms,
                            vuln_class_mask: if is_num { VULN_MASK_NUMERIC_ONLY } else { VULN_MASK_ALL },
                            char_danger_mask: if is_num { CHAR_DANGER_NONE } else { CHAR_DANGER_ALL },
                            ..Default::default()
                        };
                    }
                    IrInst::FuncRef { dst, fn_name } => {
                        let mut targets = BTreeSet::new();
                        if let Some(ids) = idx.by_bare_name.get(fn_name) {
                            for &cid in ids {
                                if idx.funcs[cid].lang != "java" {
                                    targets.insert(cid);
                                }
                            }
                        }
                        facts[*dst] = SsaValFact {
                            fn_targets: targets,
                            ..Default::default()
                        };
                    }
                    IrInst::Param { dst, idx: pidx } => {
                        let mut origs = BTreeSet::new();
                        origs.insert(Origin::Param(*pidx));
                        let is_tainted_entry_param = if f.lang != "java" && (f.is_jni_export || idx.jni_registered_c_funcs.contains(&fid)) {
                            is_ext_entry && *pidx >= 2
                        } else if f.annotations.iter().any(|a| {
                            matches!(
                                a.as_str(),
                                "JavascriptInterface" | "RequestMapping" | "GetMapping" | "PostMapping" | "PutMapping" | "DeleteMapping"
                            )
                        }) {
                            true
                        } else if is_ext_entry && matches!(f.method_name.as_str(), "query" | "openFile" | "call" | "onNewIntent" | "handleIntent" | "onReceive") {
                            true
                        } else {
                            false
                        };
                        if is_tainted_entry_param {
                            origs.insert(Origin::DirectSource(format!("param:{}", f.params.get(*pidx).cloned().unwrap_or_default()), f.start_line));
                        }
                        let is_jni_num_p = idx
                            .jni_numeric_c_params
                            .get(&fid)
                            .map(|s| s.contains(pidx))
                            .unwrap_or(false);
                        facts[*dst] = SsaValFact {
                            origins: origs,
                            vuln_class_mask: if is_jni_num_p { VULN_MASK_NUMERIC_ONLY } else { VULN_MASK_ALL },
                            char_danger_mask: if is_jni_num_p { CHAR_DANGER_NONE } else { CHAR_DANGER_ALL },
                            ..Default::default()
                        };
                    }
                    IrInst::FixedBuffer { dst, cap_bytes } => {
                        facts[*dst] = SsaValFact {
                            is_fixed_buffer: true,
                            fixed_buf_cap: *cap_bytes,
                            ..Default::default()
                        };
                    }
                    IrInst::DirectSource { dst, label, line } => {
                        let mut origs = BTreeSet::new();
                        let mut t_atoms = BTreeSet::new();
                        if bb_is_feasible {
                            origs.insert(Origin::DirectSource(label.clone(), *line));
                            t_atoms.extend(bb.path_atoms.iter().cloned());
                        }
                        let is_num = is_numeric_source_api(label);
                        facts[*dst] = SsaValFact {
                            origins: origs,
                            taint_atoms: t_atoms,
                            vuln_class_mask: if is_num { VULN_MASK_NUMERIC_ONLY } else { VULN_MASK_ALL },
                            char_danger_mask: if is_num { CHAR_DANGER_NONE } else { CHAR_DANGER_ALL },
                            ..Default::default()
                        };
                    }
                    IrInst::Copy { dst, srcs, add_guard } => {
                        let mut out_f = SsaValFact {
                            is_const: !srcs.is_empty() && srcs.iter().all(|&s| facts[s].is_const),
                            vuln_class_mask: 0,
                            char_danger_mask: CHAR_DANGER_NONE,
                            ..Default::default()
                        };
                        if let Some(&first_sv) = srcs.first() {
                            let f0 = &facts[first_sv];
                            if f0.str_val.url_host_locked {
                                out_f.str_val.prefix = f0.str_val.prefix.clone();
                                out_f.str_val.url_host_locked = true;
                            } else if srcs.len() == 1 {
                                out_f.str_val = f0.str_val.clone();
                                out_f.flag_fact = f0.flag_fact;
                            } else if srcs.len() >= 2 {
                                let arm_ffs: Vec<IntentFlagFact> = srcs.iter().map(|&s| facts[s].flag_fact).collect();
                                out_f.flag_fact = IntentFlagFact::phi_join(&arm_ffs, false);
                            }
                        }
                        let mut g_acc: Option<GuardMask> = None;
                        let mut atoms_acc: Option<BTreeSet<PathAtom>> = None;
                        for &sv in srcs {
                            let sf = &facts[sv];
                            out_f.shadow_ext_calls.extend(sf.shadow_ext_calls.iter().cloned());
                            out_f.concrete_types.extend(sf.concrete_types.iter().cloned());
                            out_f.fn_targets.extend(sf.fn_targets.iter().copied());
                            for cb in &sf.closures {
                                if !out_f.closures.contains(cb) {
                                    out_f.closures.push(cb.clone());
                                }
                            }
                            if sf.fixed_buf_cap.is_some() {
                                out_f.is_fixed_buffer = true;
                                out_f.fixed_buf_cap = sf.fixed_buf_cap;
                            }
                            if !sf.origins.is_empty() {
                                out_f.origins.extend(sf.origins.iter().cloned());
                                out_f.vuln_class_mask |= sf.vuln_class_mask;
                                out_f.char_danger_mask |= sf.char_danger_mask;
                                out_f.has_partial_phi_guard |= sf.has_partial_phi_guard;
                                if sf.has_upper_clamp {
                                    out_f.has_upper_clamp = true;
                                    out_f.hi = sf.hi;
                                    out_f.lo = sf.lo;
                                }
                                g_acc = Some(match g_acc {
                                    Some(g) => g & sf.guards,
                                    None => sf.guards,
                                });
                                atoms_acc = Some(match atoms_acc {
                                    Some(pa) => pa.intersection(&sf.taint_atoms).cloned().collect(),
                                    None => sf.taint_atoms.clone(),
                                });
                            }
                            out_f.alloc_sized_by.extend(sf.alloc_sized_by.iter().cloned());
                            if sf.alloc_wraps_32bit {
                                out_f.alloc_wraps_32bit = true;
                                out_f.alloc_mul_scale = sf.alloc_mul_scale;
                                out_f.alloc_add_offset = sf.alloc_add_offset;
                            }
                        }
                        if srcs.len() == 1 && val_access_path[srcs[0]].is_some() {
                            val_access_path[*dst] = val_access_path[srcs[0]].clone();
                        }
                        let mut eff_g = g_acc.unwrap_or(GUARD_NONE) | *add_guard;
                        if srcs.len() == 2 && (eff_g & GUARD_PATH_CANONICAL) == 0 {
                            let f0 = &facts[srcs[0]];
                            let f1 = &facts[srcs[1]];
                            let f0_param_only = !f0.origins.is_empty() && f0.origins.iter().all(|o| matches!(o, Origin::Param(_)));
                            let f1_param_only = !f1.origins.is_empty() && f1.origins.iter().all(|o| matches!(o, Origin::Param(_)));
                            if ((f0.guards & GUARD_PATH_CANONICAL) != 0 && f1_param_only)
                                || ((f1.guards & GUARD_PATH_CANONICAL) != 0 && f0_param_only)
                            {
                                eff_g |= GUARD_PATH_CANONICAL;
                            }
                        }
                        if out_f.origins.is_empty() && !out_f.is_const {
                            out_f.vuln_class_mask = VULN_MASK_ALL;
                            out_f.char_danger_mask = CHAR_DANGER_ALL;
                        }
                        out_f.guards = eff_g;
                        out_f.taint_atoms = atoms_acc.unwrap_or_default();
                        facts[*dst] = out_f;
                    }
                    IrInst::RefineGuard {
                        dst,
                        src,
                        add_guard,
                        clamp_lo,
                        clamp_hi,
                    } => {
                        let mut out_f = facts[*src].clone();
                        out_f.guards |= *add_guard;
                        if let Some(clo) = clamp_lo {
                            out_f.lo = out_f.lo.max(*clo);
                        }
                        if let Some(chi) = clamp_hi {
                            out_f.hi = if out_f.has_upper_clamp {
                                out_f.hi.min(*chi)
                            } else {
                                *chi
                            };
                            out_f.has_upper_clamp = true;
                        }
                        facts[*dst] = out_f;
                    }
                    IrInst::AllocDynamic {
                        dst,
                        size_val,
                        mul_scale,
                        add_offset,
                        wraps_32bit,
                    } => {
                        let sf = &facts[*size_val];
                        facts[*dst] = SsaValFact {
                            alloc_sized_by: sf.origins.clone(),
                            alloc_mul_scale: *mul_scale,
                            alloc_add_offset: *add_offset,
                            alloc_wraps_32bit: *wraps_32bit,
                            ..Default::default()
                        };
                    }
                    IrInst::LoadField { dst, base, owner_hint, field } => {
                        let mut origs = BTreeSet::new();
                        let mut g = GUARD_NONE;
                        let mut fn_targs = BTreeSet::new();
                        let mut load_ctypes = BTreeSet::new();
                        let is_local_slot = base.is_some()
                            && (field.starts_with("key:") || field.starts_with("idx:") || field.starts_with("off_"));

                        if let Some(bv) = base {
                            let (root_v, chained_fld) = compose_access_path(*bv, field, &val_access_path);
                            val_access_path[*dst] = Some((root_v, chained_fld.clone()));
                            if let Some(off_origs) = local_arg_offset_taint.get(&(root_v, chained_fld.clone())) {
                                origs.extend(off_origs.iter().cloned());
                            } else if let Some(off_origs) = local_arg_offset_taint.get(&(*bv, field.clone())) {
                                origs.extend(off_origs.iter().cloned());
                            }
                            if let Some(fts) = local_arg_offset_fn_targets.get(&(root_v, chained_fld.clone())) {
                                fn_targs.extend(fts.iter().copied());
                            } else if let Some(fts) = local_arg_offset_fn_targets.get(&(*bv, field.clone())) {
                                fn_targs.extend(fts.iter().copied());
                            }
                            for o in &facts[root_v].origins {
                                if let Origin::Param(pidx) = o {
                                    origs.insert(Origin::ArgOffset(*pidx, chained_fld.clone()));
                                }
                            }
                        }

                        if !is_local_slot {
                            let eff_cls = if base.is_none() || owner_hint.is_empty() || *owner_hint == f.class_name || *owner_hint == f.fqcn {
                                f.fqcn.clone()
                            } else {
                                idx.resolve_java_target_fqcns(f, owner_hint).into_iter().next().unwrap_or_else(|| owner_hint.clone())
                            };
                            if !eff_cls.is_empty() {
                                origs.insert(Origin::ClassField(eff_cls.clone(), field.clone()));
                                if let Some(xta_tys) = idx.xta_field_concrete_types.get(&(eff_cls.clone(), field.clone())) {
                                    load_ctypes.extend(xta_tys.iter().cloned());
                                }
                                if f.is_serializable_cls && matches!(f.method_name.as_str(), "finalize" | "readObject" | "readResolve") {
                                    origs.insert(Origin::DirectSource(format!("serializable_field:{field}"), f.start_line));
                                }
                                if let Some((ik_name, ik_g)) = global_intent_key_fields.get(&(eff_cls.clone(), field.clone())) {
                                    origs.insert(Origin::IntentExtra(ik_name.clone()));
                                    g |= *ik_g;
                                }
                                let f_root_fq = f.fqcn.split('$').next().unwrap_or(&f.fqcn);
                                let same_comp_writer = |wfid_chk: usize| -> bool {
                                    let w_fq = &idx.funcs[wfid_chk].fqcn;
                                    let w_root = w_fq.split('$').next().unwrap_or(w_fq);
                                    w_root == f_root_fq
                                        || idx.transitive_subtypes.get(w_root).map(|s| s.iter().any(|x| x == f_root_fq)).unwrap_or(false)
                                        || idx.transitive_subtypes.get(f_root_fq).map(|s| s.iter().any(|x| x == w_root)).unwrap_or(false)
                                };
                                if f.enclosing_parent.is_none() {
                                    if let Some((src_lbl, wfid, wline, wg)) = global_tainted_fields.get(&(eff_cls.clone(), field.clone())) {
                                        if same_comp_writer(*wfid) {
                                            origs.insert(Origin::DirectSource(src_lbl.clone(), *wline));
                                            g |= *wg;
                                        }
                                    } else if let Some(parents) = idx.direct_parents.get(&eff_cls) {
                                        for p_fq in parents {
                                            if let Some((src_lbl, wfid, wline, wg)) = global_tainted_fields.get(&(p_fq.clone(), field.clone())) {
                                                if same_comp_writer(*wfid) {
                                                    origs.insert(Origin::DirectSource(src_lbl.clone(), *wline));
                                                    g |= *wg;
                                                    break;
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        facts[*dst] = SsaValFact {
                            origins: origs,
                            guards: g,
                            concrete_types: load_ctypes,
                            fn_targets: fn_targs,
                            ..Default::default()
                        };
                    }
                    IrInst::StoreField { base, owner_hint, field, val, line } => {
                        let vf = &facts[*val];
                        let is_local_slot = base.is_some()
                            && (field.starts_with("key:") || field.starts_with("idx:") || field.starts_with("off_"));
                        if let Some(bv) = base {
                            let (root_v, chained_fld) = compose_access_path(*bv, field, &val_access_path);
                            if vf.is_const && vf.origins.is_empty() {
                                local_arg_offset_taint.remove(&(root_v, chained_fld.clone()));
                            } else if !vf.origins.is_empty() && bb_is_feasible {
                                local_arg_offset_taint
                                    .entry((root_v, chained_fld.clone()))
                                    .or_default()
                                    .extend(vf.origins.iter().cloned());
                            }
                            if !vf.fn_targets.is_empty() {
                                local_arg_offset_fn_targets
                                    .entry((root_v, chained_fld))
                                    .or_default()
                                    .extend(vf.fn_targets.iter().copied());
                            }
                        }
                        if emit_side_effects && !vf.origins.is_empty() && !is_local_slot && bb_is_feasible {
                            let eff_cls = if base.is_none() || owner_hint.is_empty() || *owner_hint == f.class_name || *owner_hint == f.fqcn {
                                f.fqcn.clone()
                            } else {
                                idx.resolve_java_target_fqcns(f, owner_hint).into_iter().next().unwrap_or_else(|| owner_hint.clone())
                            };
                            for o in &vf.origins {
                                if let Origin::IntentExtra(ik) = o {
                                    if !eff_cls.is_empty() {
                                        new_intent_key_fields.push((eff_cls.clone(), field.clone(), ik.clone(), vf.guards));
                                    }
                                }
                                if let Origin::DirectSource(lbl, _) = o {
                                    if !eff_cls.is_empty() {
                                        new_tainted_fields.push((
                                            eff_cls.clone(),
                                            field.clone(),
                                            format!("{lbl} -> {eff_cls}.{field}"),
                                            fid,
                                            *line,
                                            vf.guards,
                                        ));
                                    }
                                }
                            }
                        }
                    }
                    IrInst::StoreOutParam { .. } => {}
                    IrInst::Call {
                        dst,
                        receiver,
                        receiver_type_hint,
                        callee_name,
                        indirect_callee,
                        args,
                        out_writes,
                        line,
                        is_constructor,
                    } => {
                        if let Some(real_spec) = receiver_type_hint.strip_prefix("__GUARD_REFINE__:") {
                            let mut rparts = real_spec.rsplitn(3, "::");
                            let target_arg_idx = rparts.next().and_then(|s| s.parse::<usize>().ok()).unwrap_or(0);
                            let g_callee = rparts.next().unwrap_or(callee_name.as_str());
                            let g_recv = rparts.next().unwrap_or("");
                            if let (Some(d), Some(&av)) = (dst, args.first()) {
                                let mut out_f = facts[av].clone();
                                let mut cands: Vec<(usize, bool)> = Vec::new();
                                if f.lang == "java" {
                                    if let Some(rv) = receiver {
                                        for ct in &facts[*rv].concrete_types {
                                            for pair in idx.resolve_callees(fid, ct, g_callee, false) {
                                                if !cands.contains(&pair) {
                                                    cands.push(pair);
                                                }
                                            }
                                        }
                                    }
                                }
                                if cands.is_empty() {
                                    cands = idx.resolve_callees(fid, g_recv, g_callee, false);
                                }
                                let has_real = cands.iter().any(|&(cfid, _)| !idx.funcs[cfid].is_disabled_noop_stub);
                                let mut must_gm: Option<GuardMask> = None;
                                for &(cfid, _) in &cands {
                                    if has_real && idx.funcs[cfid].is_disabled_noop_stub {
                                        continue;
                                    }
                                    let mut cg_here = GUARD_NONE;
                                    for &(gp_idx, gm) in &summaries[cfid].param_guards {
                                        if gp_idx == target_arg_idx {
                                            cg_here |= gm;
                                        }
                                    }
                                    for &(gp_idx, gm) in &summaries[cfid].normal_exit_param_guards {
                                        if gp_idx == target_arg_idx {
                                            cg_here |= gm;
                                        }
                                    }
                                    must_gm = Some(match must_gm {
                                        Some(prev) => prev & cg_here,
                                        None => cg_here,
                                    });
                                }
                                let eff_gm = must_gm.unwrap_or(GUARD_NONE);
                                if eff_gm != GUARD_NONE {
                                    out_f.guards |= eff_gm;
                                    if bb_is_feasible && !any_sink_saw_unguarded_taint && !out_f.is_const {
                                        verified_fn_guards |= eff_gm;
                                    }
                                }
                                facts[*d] = out_f;
                            }
                            continue;
                        }

                        let mut callees: Vec<(usize, bool)> = Vec::new();
                        let mut invoked_closure_bindings: Vec<(ClosureBinding, Vec<SsaValFact>, bool)> = Vec::new();

                        if !*is_constructor && f.lang == "java" {
                            if let Some(rv) = receiver {
                                if !facts[*rv].closures.is_empty() {
                                    let call_arg_facts: Vec<SsaValFact> = args.iter().map(|&av| facts[av].clone()).collect();
                                    for cb in &facts[*rv].closures {
                                        invoked_closure_bindings.push((cb.clone(), call_arg_facts.clone(), true));
                                    }
                                }
                                if !facts[*rv].concrete_types.is_empty() {
                                    for ct in &facts[*rv].concrete_types {
                                        for pair in idx.resolve_callees(fid, ct, callee_name, false) {
                                            if !callees.contains(&pair) {
                                                callees.push(pair);
                                            }
                                        }
                                    }
                                }
                            }
                            let is_zero_arg_exec = matches!(
                                callee_name.as_str(),
                                "execute" | "submit" | "post" | "postDelayed" | "postAtFrontOfQueue" | "runOnUiThread" | "runAsync" | "supplyAsync" | "fromCallable" | "defer"
                            );
                            let is_elem_hof = matches!(
                                callee_name.as_str(),
                                "forEach" | "map" | "flatMap" | "filter" | "ifPresent" | "onSuccess" | "subscribe" | "doOnNext" | "doOnSuccess" | "let" | "also"
                            );
                            if is_zero_arg_exec || is_elem_hof {
                                let synth_args: Vec<SsaValFact> = if is_elem_hof {
                                    receiver.map(|rv| vec![facts[rv].clone()]).unwrap_or_default()
                                } else {
                                    Vec::new()
                                };
                                let flows_ret = matches!(callee_name.as_str(), "map" | "flatMap" | "supplyAsync" | "submit" | "fromCallable" | "defer" | "let" | "also" | "doOnNext" | "doOnSuccess");
                                for &av in args {
                                    for cb in &facts[av].closures {
                                        invoked_closure_bindings.push((cb.clone(), synth_args.clone(), flows_ret));
                                    }
                                }
                            }
                        }
                        if callees.is_empty() {
                            callees = idx.resolve_callees(fid, receiver_type_hint, callee_name, *is_constructor);
                        }
                        if let Some(ic_v) = indirect_callee {
                            for &tfid in &facts[*ic_v].fn_targets {
                                if !callees.contains(&(tfid, false)) {
                                    callees.push((tfid, false));
                                }
                            }
                        }

                        let mut ret_fact = SsaValFact::default();
                        if *is_constructor && !receiver_type_hint.is_empty() {
                            ret_fact.concrete_types.insert(receiver_type_hint.clone());
                            let short_ctor = receiver_type_hint.rsplit('.').next().unwrap_or(receiver_type_hint);
                            if matches!(short_ctor, "Thread" | "HandlerThread") {
                                for &av in args {
                                    for cb in &facts[av].closures {
                                        if !ret_fact.closures.contains(cb) {
                                            ret_fact.closures.push(cb.clone());
                                        }
                                    }
                                }
                            }
                        }
                        let mut out_accum: Vec<(SsaValFact, bool)> = vec![(SsaValFact::default(), false); out_writes.len()];
                        let has_real_callee = callees.iter().any(|&(cfid, _)| !idx.funcs[cfid].is_disabled_noop_stub);
                        let active_guard_callees: Vec<(usize, bool)> = callees
                            .iter()
                            .copied()
                            .filter(|&(cfid, _)| !has_real_callee || !idx.funcs[cfid].is_disabled_noop_stub)
                            .collect();

                        let mut post_call_param_guards: Option<HashMap<usize, GuardMask>> = None;
                        let mut must_bool_param_guards: Option<HashMap<usize, GuardMask>> = None;
                        let mut must_ret_callee_guard: Option<GuardMask> = None;

                        for &(cfid_chk, is_jni_chk) in &active_guard_callees {
                            let csum_chk = &summaries[cfid_chk];
                            let ashift = if is_jni_chk { 2usize } else { 0usize };
                            let mut cur_map: HashMap<usize, GuardMask> = HashMap::new();
                            for &(p_idx, gm) in &csum_chk.normal_exit_param_guards {
                                if p_idx >= ashift && gm != GUARD_NONE {
                                    *cur_map.entry(p_idx - ashift).or_insert(GUARD_NONE) |= gm;
                                }
                            }
                            post_call_param_guards = Some(match post_call_param_guards {
                                None => cur_map,
                                Some(prev) => prev
                                    .into_iter()
                                    .filter_map(|(k, v)| cur_map.get(&k).map(|&cv| (k, v & cv)))
                                    .filter(|&(_, m)| m != GUARD_NONE)
                                    .collect(),
                            });

                            let mut cur_bool_map: HashMap<usize, GuardMask> = HashMap::new();
                            for &(gp_idx, gm) in &csum_chk.param_guards {
                                if gp_idx >= ashift && gm != GUARD_NONE {
                                    *cur_bool_map.entry(gp_idx - ashift).or_insert(GUARD_NONE) |= gm;
                                }
                            }
                            must_bool_param_guards = Some(match must_bool_param_guards {
                                None => cur_bool_map,
                                Some(prev) => prev
                                    .into_iter()
                                    .filter_map(|(k, v)| cur_bool_map.get(&k).map(|&cv| (k, v & cv)))
                                    .filter(|&(_, m)| m != GUARD_NONE)
                                    .collect(),
                            });

                            let mut callee_ret_cg = GUARD_NONE;
                            for (p_idx, cg, _, _, _) in &csum_chk.param_to_ret {
                                if *p_idx >= ashift {
                                    if let Some(&caller_arg_v) = args.get(*p_idx - ashift) {
                                        callee_ret_cg |= facts[caller_arg_v].guards | *cg;
                                    }
                                }
                            }
                            must_ret_callee_guard = Some(match must_ret_callee_guard {
                                None => callee_ret_cg,
                                Some(prev) => prev & callee_ret_cg,
                            });
                        }

                        if !active_guard_callees.is_empty() {
                            let mut must_vmask_map: Option<HashMap<usize, (VulnClassMask, CharDangerMask)>> = None;
                            for &(cfid_chk, is_jni_chk) in &active_guard_callees {
                                let ashift = if is_jni_chk { 2usize } else { 0usize };
                                let mut cur_vm: HashMap<usize, (VulnClassMask, CharDangerMask)> = HashMap::new();
                                for &(p_idx, vm, cm) in &summaries[cfid_chk].normal_exit_param_vuln_masks {
                                    if p_idx >= ashift {
                                        cur_vm.insert(p_idx - ashift, (vm, cm));
                                    }
                                }
                                must_vmask_map = Some(match must_vmask_map {
                                    None => cur_vm,
                                    Some(prev) => prev
                                        .into_iter()
                                        .filter_map(|(k, (v1, c1))| cur_vm.get(&k).map(|&(v2, c2)| (k, (v1 | v2, c1 & c2))))
                                        .collect(),
                                });
                            }
                            if let Some(vmap) = must_vmask_map {
                                if !vmap.is_empty() {
                                    called_throwing_validator = true;
                                }
                                for (caller_arg_idx, (vm, cm)) in vmap {
                                    if let Some(&caller_arg_v) = args.get(caller_arg_idx) {
                                        if !facts[caller_arg_v].is_const {
                                            facts[caller_arg_v].vuln_class_mask &= vm;
                                            facts[caller_arg_v].char_danger_mask &= !cm;
                                        }
                                    }
                                }
                            }
                        }

                        if let Some(must_map) = post_call_param_guards {
                            if !must_map.is_empty() {
                                called_throwing_validator = true;
                            }
                            for (caller_arg_idx, gm) in must_map {
                                if let Some(&caller_arg_v) = args.get(caller_arg_idx) {
                                    if !facts[caller_arg_v].is_const {
                                        facts[caller_arg_v].guards |= gm;
                                        if bb_is_feasible && bb.path_atoms.is_empty() {
                                            if !any_sink_saw_unguarded_taint {
                                                verified_fn_guards |= gm;
                                            }
                                            let val_origs = facts[caller_arg_v].origins.clone();
                                            if !val_origs.is_empty() {
                                                for prev_vid in 0..caller_arg_v {
                                                    if !facts[prev_vid].is_const && facts[prev_vid].origins == val_origs {
                                                        facts[prev_vid].guards |= gm;
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }

                        if let Some(must_bmap) = must_bool_param_guards {
                            for (caller_arg_idx, gm) in must_bmap {
                                if let Some(&caller_arg_v) = args.get(caller_arg_idx) {
                                    let af = &facts[caller_arg_v];
                                    if !af.origins.is_empty() {
                                        ret_fact.bool_guard_on_origins.push((af.origins.clone(), gm));
                                    }
                                }
                            }
                        }
                        if let Some(must_rcg) = must_ret_callee_guard {
                            if must_rcg != GUARD_NONE {
                                ret_fact.guards |= must_rcg;
                                let any_nonconst_arg = args.iter().any(|&av| !facts[av].is_const);
                                if any_nonconst_arg && bb_is_feasible && bb.path_atoms.is_empty() && !any_sink_saw_unguarded_taint {
                                    verified_fn_guards |= must_rcg;
                                }
                            }
                        }

                        let mut ret_vuln_union: VulnClassMask = 0;
                        let mut ret_char_union: CharDangerMask = 0;
                        let mut saw_any_ret_flow = false;
                        let mut all_ret_host_locked = true;
                        let mut all_ret_intent_locked = true;
                        let mut any_ret_uri_grant = false;
                        let mut callee_ret_flags: Vec<IntentFlagFact> = Vec::new();
                        let mut any_ret_intent_implicit = false;
                        for &(cfid_fl, is_jni_fl) in &callees {
                            let ashift_fl = if is_jni_fl { 2usize } else { 0usize };
                            let csum_fl = &summaries[cfid_fl];
                            if csum_fl.ret_intent_is_implicit {
                                any_ret_intent_implicit = true;
                            }
                            if csum_fl.has_ret_flag_summary {
                                let mut cf = csum_fl.ret_flag_fact;
                                for &rp in &csum_fl.ret_flag_or_params {
                                    if rp >= ashift_fl {
                                        if let Some(&av) = args.get(rp - ashift_fl) {
                                            cf = cf.bit_or(facts[av].flag_fact);
                                        }
                                    }
                                }
                                callee_ret_flags.push(cf);
                            }
                            for &(pidx_f, pf_mut) in &csum_fl.normal_exit_param_flag_facts {
                                if pidx_f >= ashift_fl {
                                    if let Some(&av) = args.get(pidx_f - ashift_fl) {
                                        facts[av].flag_fact = IntentFlagFact {
                                            must_bits: (facts[av].flag_fact.must_bits & !pf_mut.cleared_bits) | pf_mut.must_bits,
                                            may_bits: (facts[av].flag_fact.may_bits & !pf_mut.cleared_bits) | pf_mut.may_bits,
                                            sdk_gated_immutable: facts[av].flag_fact.sdk_gated_immutable || pf_mut.sdk_gated_immutable,
                                            cleared_bits: facts[av].flag_fact.cleared_bits | pf_mut.cleared_bits,
                                        };
                                        facts[av].str_val.intent_has_uri_grant = facts[av].flag_fact.has_any_uri_grant();
                                    }
                                }
                            }
                        }
                        if !callee_ret_flags.is_empty() {
                            ret_fact.flag_fact = IntentFlagFact::phi_join(&callee_ret_flags, false);
                        }
                        if any_ret_intent_implicit {
                            ret_fact.str_val.intent_is_implicit = true;
                        }

                        for &(cfid_cb, is_jni_cb) in &callees {
                            let ashift_cb = if is_jni_cb { 2usize } else { 0usize };
                            for cb_eff in &summaries[cfid_cb].callback_effects {
                                if cb_eff.cb_param_idx >= ashift_cb {
                                    if let Some(&cb_arg_v) = args.get(cb_eff.cb_param_idx - ashift_cb) {
                                        let mut synth_facts = Vec::with_capacity(cb_eff.arg_specs.len());
                                        for spec in &cb_eff.arg_specs {
                                            let mut sf = SsaValFact {
                                                guards: spec.guards,
                                                vuln_class_mask: 0,
                                                char_danger_mask: CHAR_DANGER_NONE,
                                                str_val: spec.str_val.clone(),
                                                ..Default::default()
                                            };
                                            for o in &spec.origins {
                                                match o {
                                                    Origin::Param(src_p) if *src_p >= ashift_cb => {
                                                        if let Some(&outer_v) = args.get(*src_p - ashift_cb) {
                                                            let of = &facts[outer_v];
                                                            sf.origins.extend(of.origins.iter().cloned());
                                                            sf.guards |= of.guards;
                                                            sf.vuln_class_mask |= of.vuln_class_mask & spec.vuln_mask;
                                                            sf.char_danger_mask |= of.char_danger_mask & spec.char_mask;
                                                            sf.taint_atoms.extend(of.taint_atoms.iter().cloned());
                                                            if of.str_val.url_host_locked {
                                                                sf.str_val.url_host_locked = true;
                                                            }
                                                            if of.str_val.intent_component_locked {
                                                                sf.str_val.intent_component_locked = true;
                                                            }
                                                            sf.str_val.intent_has_uri_grant |= of.str_val.intent_has_uri_grant;
                                                        }
                                                    }
                                                    Origin::DirectSource(lbl, sln) => {
                                                        sf.origins.insert(Origin::DirectSource(lbl.clone(), *sln));
                                                        sf.vuln_class_mask |= spec.vuln_mask;
                                                        sf.char_danger_mask |= spec.char_mask;
                                                    }
                                                    _ => {}
                                                }
                                            }
                                            synth_facts.push(sf);
                                        }
                                        for cb_bind in &facts[cb_arg_v].closures {
                                            invoked_closure_bindings.push((cb_bind.clone(), synth_facts.clone(), cb_eff.ret_flows_to_ret));
                                        }
                                        for &fn_fid in &facts[cb_arg_v].fn_targets {
                                            invoked_closure_bindings.push((
                                                ClosureBinding {
                                                    func_id: fn_fid,
                                                    captured_facts: Vec::new(),
                                                },
                                                synth_facts.clone(),
                                                cb_eff.ret_flows_to_ret,
                                            ));
                                        }
                                    }
                                }
                            }
                        }

                        for (cb_bind, cb_args, flows_to_ret) in &invoked_closure_bindings {
                            let cb_fid = cb_bind.func_id;
                            let cb_sum = &summaries[cb_fid];
                            if *flows_to_ret {
                                for (p_idx, cg, vm, cm, sv) in &cb_sum.param_to_ret {
                                    if let Some(af) = cb_args.get(*p_idx) {
                                        if !af.origins.is_empty() {
                                            saw_any_ret_flow = true;
                                            ret_fact.origins.extend(af.origins.iter().cloned());
                                            ret_fact.guards |= af.guards | *cg;
                                            ret_vuln_union |= af.vuln_class_mask & *vm;
                                            ret_char_union |= af.char_danger_mask & *cm;
                                            all_ret_host_locked &= af.str_val.url_host_locked || sv.url_host_locked;
                                            all_ret_intent_locked &= af.str_val.intent_component_locked || sv.intent_component_locked;
                                            any_ret_uri_grant |= af.str_val.intent_has_uri_grant || sv.intent_has_uri_grant;
                                            if *cg != GUARD_NONE && bb_is_feasible && bb.path_atoms.is_empty() && !any_sink_saw_unguarded_taint {
                                                verified_fn_guards |= *cg;
                                            }
                                        }
                                    }
                                }
                                for (cap_name, cg, vm, cm) in &cb_sum.captured_to_ret {
                                    for (bname, borigs, bg, bvm, bcm) in &cb_bind.captured_facts {
                                        if bname == cap_name && !borigs.is_empty() {
                                            saw_any_ret_flow = true;
                                            ret_fact.origins.extend(borigs.iter().cloned());
                                            ret_fact.guards |= *bg | *cg;
                                            ret_vuln_union |= *bvm & *vm;
                                            ret_char_union |= *bcm & *cm;
                                            all_ret_host_locked = false;
                                            all_ret_intent_locked = false;
                                        }
                                    }
                                }
                            }
                            if emit_side_effects && bb_is_feasible {
                                for psink in &cb_sum.param_to_sinks {
                                    if psink.hops >= max_hops {
                                        continue;
                                    }
                                    if let Some(af) = cb_args.get(psink.param_idx) {
                                        if af.is_const || af.origins.is_empty() || !are_atoms_compatible(&af.taint_atoms, &bb.path_atoms) {
                                            continue;
                                        }
                                        any_sink_present = true;
                                        any_sink_saw_taint = true;
                                        if is_sink_blocked_by_profile_or_lock(af, psink.sink_kind, &psink.sink_api) {
                                            if psink.sink_kind != SinkKind::IntentRedirect { pending_selective_guards |= psink.sink_kind.primary_guard_bit(); }
                                            continue;
                                        }
                                        let tot_g = af.guards | psink.guards;
                                        if (tot_g & psink.sink_kind.required_guards()) != 0 {
                                            continue;
                                        }
                                        any_sink_saw_unguarded_taint = true;
                                        for o in &af.origins {
                                            if let Origin::DirectSource(slbl, sline) = o {
                                                let sink_fn = &idx.funcs[psink.sink_func_id];
                                                let mut chain = vec![
                                                    IrWitnessStep {
                                                        symbol: f.symbol.clone(),
                                                        rel_path: f.rel_path.clone(),
                                                        line: *sline,
                                                        role: "entry_source".to_string(),
                                                        detail: format!("reads untrusted `{slbl}`"),
                                                    },
                                                    IrWitnessStep {
                                                        symbol: idx.funcs[cb_fid].symbol.clone(),
                                                        rel_path: f.rel_path.clone(),
                                                        line: *line,
                                                        role: "closure_call_hop".to_string(),
                                                        detail: format!("invokes closure `{}` via `{callee_name}`", idx.funcs[cb_fid].symbol),
                                                    },
                                                ];
                                                chain.extend(psink.steps.clone());
                                                findings.push(build_finding(
                                                    f,
                                                    sink_fn,
                                                    psink.sink_kind,
                                                    psink.sink_line,
                                                    psink.hops + 1,
                                                    psink.crosses_jni,
                                                    None,
                                                    "unguarded_closure_callback_taint_path".to_string(),
                                                    None,
                                                    chain,
                                                ));
                                            }
                                        }
                                    }
                                }
                                for fsink in &cb_sum.field_to_sinks {
                                    if fsink.is_arg_offset.is_some() || fsink.hops >= max_hops {
                                        continue;
                                    }
                                    for (bname, borigs, bg, bvm, bcm) in &cb_bind.captured_facts {
                                        if bname == &fsink.field {
                                            any_sink_present = true;
                                            any_sink_saw_taint = true;
                                            let probe_f = SsaValFact {
                                                vuln_class_mask: *bvm,
                                                char_danger_mask: *bcm,
                                                ..Default::default()
                                            };
                                            if is_sink_blocked_by_profile_or_lock(&probe_f, fsink.sink_kind, "") {
                                                if fsink.sink_kind != SinkKind::IntentRedirect { pending_selective_guards |= fsink.sink_kind.primary_guard_bit(); }
                                                continue;
                                            }
                                            let tot_g = *bg | fsink.guards;
                                            if (tot_g & fsink.sink_kind.required_guards()) != 0 {
                                                continue;
                                            }
                                            any_sink_saw_unguarded_taint = true;
                                            for o in borigs {
                                                if let Origin::DirectSource(slbl, sline) = o {
                                                    let sink_fn = &idx.funcs[fsink.sink_func_id];
                                                    let mut chain = vec![
                                                        IrWitnessStep {
                                                            symbol: f.symbol.clone(),
                                                            rel_path: f.rel_path.clone(),
                                                            line: *sline,
                                                            role: "entry_source".to_string(),
                                                            detail: format!("captures tainted `{bname}` ({slbl})"),
                                                        },
                                                        IrWitnessStep {
                                                            symbol: idx.funcs[cb_fid].symbol.clone(),
                                                            rel_path: f.rel_path.clone(),
                                                            line: *line,
                                                            role: "closure_capture_hop".to_string(),
                                                            detail: format!("dispatches captured `{bname}` into closure `{}`", idx.funcs[cb_fid].symbol),
                                                        },
                                                    ];
                                                    chain.extend(fsink.steps.clone());
                                                    findings.push(build_finding(
                                                        f,
                                                        sink_fn,
                                                        fsink.sink_kind,
                                                        fsink.sink_line,
                                                        fsink.hops + 1,
                                                        false,
                                                        None,
                                                        "unguarded_closure_upvalue_taint_path".to_string(),
                                                        None,
                                                        chain,
                                                    ));
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }

                        for (cfid, is_jni_hop) in callees {
                            let csum = &summaries[cfid];
                            let arg_shift = if is_jni_hop { 2usize } else { 0usize };

                            ret_fact.concrete_types.extend(csum.ret_concrete_types.iter().cloned());
                            for &rc_fid in &csum.ret_closures {
                                let b = ClosureBinding {
                                    func_id: rc_fid,
                                    captured_facts: Vec::new(),
                                };
                                if !ret_fact.closures.contains(&b) {
                                    ret_fact.closures.push(b);
                                }
                            }
                            if !csum.ret_intent_target_cls.is_empty() {
                                ret_fact.str_val.intent_target_cls = csum.ret_intent_target_cls.clone();
                                ret_fact.str_val.intent_component_locked = true;
                            }
                            for (p_idx, _cg, vm, cm, sv) in &csum.param_to_ret {
                                if *p_idx >= arg_shift {
                                    if let Some(&caller_arg_v) = args.get(*p_idx - arg_shift) {
                                        let af = &facts[caller_arg_v];
                                        ret_fact.shadow_ext_calls.extend(af.shadow_ext_calls.iter().cloned());
                                        if !sv.intent_target_cls.is_empty() {
                                            ret_fact.str_val.intent_target_cls = sv.intent_target_cls.clone();
                                        }
                                        for (sk, slot_t) in &sv.intent_extra_slots {
                                            if slot_t.origins.contains(&Origin::Param(*p_idx)) && !af.is_const && !af.origins.is_empty() {
                                                ret_fact.str_val.intent_extra_slots.insert(
                                                    sk.clone(),
                                                    IntentExtraSlotFact {
                                                        origins: af.origins.clone(),
                                                        guards: af.guards | slot_t.guards,
                                                        vuln_mask: af.vuln_class_mask & slot_t.vuln_mask,
                                                        char_mask: af.char_danger_mask & slot_t.char_mask,
                                                        url_host_locked: af.str_val.url_host_locked || slot_t.url_host_locked,
                                                    },
                                                );
                                            }
                                        }
                                        if !af.origins.is_empty() {
                                            saw_any_ret_flow = true;
                                            ret_vuln_union |= af.vuln_class_mask & *vm;
                                            ret_char_union |= af.char_danger_mask & *cm;
                                            all_ret_host_locked &= af.str_val.url_host_locked || sv.url_host_locked;
                                            all_ret_intent_locked &= af.str_val.intent_component_locked || sv.intent_component_locked;
                                            any_ret_uri_grant |= af.str_val.intent_has_uri_grant || sv.intent_has_uri_grant;
                                        }
                                        ret_fact.origins.extend(af.origins.iter().cloned());
                                        ret_fact.taint_atoms.extend(af.taint_atoms.iter().cloned());
                                    }
                                }
                            }
                            if emit_side_effects && bb_is_feasible {
                                for pidisp in &csum.param_to_ipc_dispatches {
                                    if pidisp.param_idx >= arg_shift && pidisp.hops + 1 < max_hops {
                                        if let Some(&caller_arg_v) = args.get(pidisp.param_idx - arg_shift) {
                                            let af = &facts[caller_arg_v];
                                            if !af.is_const && !af.origins.is_empty() {
                                                let hop_st = IrWitnessStep {
                                                    symbol: idx.funcs[cfid].symbol.clone(),
                                                    rel_path: f.rel_path.clone(),
                                                    line: *line,
                                                    role: "call_hop".to_string(),
                                                    detail: format!("calls `{}` -> IPC `{}`", idx.funcs[cfid].symbol, pidisp.target_cls),
                                                };
                                                let mut dsteps = vec![hop_st];
                                                dsteps.extend(pidisp.steps.clone());
                                                for o in &af.origins {
                                                    if let Origin::DirectSource(slbl, sline) = o {
                                                        ipc_dispatches.push(ConcreteIpcDispatch {
                                                            entry_func_id: fid,
                                                            target_cls: pidisp.target_cls.clone(),
                                                            extra_key: pidisp.extra_key.clone(),
                                                            source_label: slbl.clone(),
                                                            source_line: *sline,
                                                            guards: af.guards | pidisp.guards,
                                                            vuln_mask: af.vuln_class_mask & pidisp.vuln_mask,
                                                            char_mask: af.char_danger_mask & pidisp.char_mask,
                                                            url_host_locked: af.str_val.url_host_locked || pidisp.url_host_locked,
                                                            hops: pidisp.hops + 1,
                                                            steps: dsteps.clone(),
                                                        });
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            for (slbl, sline, sg, svm, scm) in &csum.source_to_ret {
                                saw_any_ret_flow = true;
                                ret_fact.origins.insert(Origin::DirectSource(slbl.clone(), *sline));
                                ret_fact.guards |= *sg;
                                ret_vuln_union |= *svm;
                                ret_char_union |= *scm;
                                all_ret_host_locked = false;
                                all_ret_intent_locked = false;
                            }

                            // 1b. Compose SVF Output-Pointer Summaries (`extract_pkt(pkt, &cmd_ptr)`)
                            for (ow_slot, &(caller_out_idx, _out_v, _prev_v)) in out_writes.iter().enumerate() {
                                let callee_pidx = caller_out_idx + arg_shift;
                                for &(dst_p, ref slbl, sline, sg) in &csum.out_param_from_source {
                                    if dst_p == callee_pidx {
                                        out_accum[ow_slot].0.origins.insert(Origin::DirectSource(slbl.clone(), sline));
                                        out_accum[ow_slot].0.guards |= sg;
                                        out_accum[ow_slot].1 = true;
                                    }
                                }
                                for &(src_p, dst_p, og) in &csum.out_param_from_param {
                                    if dst_p == callee_pidx && src_p >= arg_shift {
                                        if let Some(&src_av) = args.get(src_p - arg_shift) {
                                            let sf = &facts[src_av];
                                            out_accum[ow_slot].0.origins.extend(sf.origins.iter().cloned());
                                            out_accum[ow_slot].0.guards |= sf.guards | og;
                                            out_accum[ow_slot].1 = true;
                                        }
                                    }
                                }
                            }

                            // 2. Compose `param_to_class_field`
                            if emit_side_effects && bb_is_feasible {
                                for (p_idx, fcls, ffld, fg, fline) in &csum.param_to_class_field {
                                    if *p_idx >= arg_shift {
                                        if let Some(&caller_arg_v) = args.get(*p_idx - arg_shift) {
                                            let af = &facts[caller_arg_v];
                                            for o in &af.origins {
                                                if let Origin::DirectSource(lbl, _) = o {
                                                    new_tainted_fields.push((
                                                        fcls.clone(),
                                                        ffld.clone(),
                                                        format!("{lbl} -> {fcls}.{ffld}"),
                                                        fid,
                                                        *fline,
                                                        af.guards | *fg,
                                                    ));
                                                }
                                            }
                                        }
                                    }
                                }
                            }

                            // 3. Compose `param_to_arg_offset` (including nested k=3 & key/index carriers)
                            for (src_p, base_p, off_fld, _og, _oline) in &csum.param_to_arg_offset {
                                if *src_p >= arg_shift && *base_p >= arg_shift {
                                    if let (Some(&sv), Some(&bv)) = (args.get(*src_p - arg_shift), args.get(*base_p - arg_shift)) {
                                        let sf = &facts[sv];
                                        if !sf.origins.is_empty() && bb_is_feasible {
                                            local_arg_offset_taint
                                                .entry((bv, off_fld.clone()))
                                                .or_default()
                                                .extend(sf.origins.iter().cloned());
                                        }
                                    }
                                }
                            }

                            // 4. Compose `field_to_sinks` (class fields + struct offsets + key/index containers)
                            if emit_side_effects && bb_is_feasible {
                                for fsink in &csum.field_to_sinks {
                                    if fsink.is_arg_offset.is_none() && !fsink.owner_class.is_empty() {
                                        if let Some((slbl, wfid, sline, wg)) = global_tainted_fields.get(&(fsink.owner_class.clone(), fsink.field.clone())) {
                                            let f_root_fq = f.fqcn.split('$').next().unwrap_or(&f.fqcn);
                                            let w_fq = &idx.funcs[*wfid].fqcn;
                                            let w_root_fq = w_fq.split('$').next().unwrap_or(w_fq);
                                            let same_comp = w_root_fq == f_root_fq
                                                || idx.transitive_subtypes.get(w_root_fq).map(|s| s.iter().any(|x| x == f_root_fq)).unwrap_or(false)
                                                || idx.transitive_subtypes.get(f_root_fq).map(|s| s.iter().any(|x| x == w_root_fq)).unwrap_or(false);
                                            if !same_comp {
                                                continue;
                                            }
                                            let tot_g = *wg | fsink.guards;
                                            if (tot_g & fsink.sink_kind.required_guards()) == 0 && fsink.hops < max_hops {
                                                let sink_fn = &idx.funcs[fsink.sink_func_id];
                                                let mut chain = vec![IrWitnessStep {
                                                    symbol: f.symbol.clone(),
                                                    rel_path: f.rel_path.clone(),
                                                    line: *sline,
                                                    role: "entry_source".to_string(),
                                                    detail: format!("tainted field `{}` ({slbl})", fsink.field),
                                                }];
                                                chain.push(IrWitnessStep {
                                                    symbol: idx.funcs[cfid].symbol.clone(),
                                                    rel_path: f.rel_path.clone(),
                                                    line: *line,
                                                    role: "field_reader_hop".to_string(),
                                                    detail: format!("calls `{}` reading `{}.{}`", idx.funcs[cfid].symbol, fsink.owner_class, fsink.field),
                                                });
                                                chain.extend(fsink.steps.clone());
                                                findings.push(build_finding(
                                                    f,
                                                    sink_fn,
                                                    fsink.sink_kind,
                                                    fsink.sink_line,
                                                    fsink.hops + 1,
                                                    is_jni_hop,
                                                    Some(format!("{}.{}", fsink.owner_class, fsink.field)),
                                                    "unguarded_class_field_flow".to_string(),
                                                    None,
                                                    chain,
                                                ));
                                            }
                                        }
                                    }
                                    if let Some(bp) = fsink.is_arg_offset {
                                        if bp >= arg_shift {
                                            if let Some(&bv) = args.get(bp - arg_shift) {
                                                if let Some(tainted_origs) = local_arg_offset_taint.get(&(bv, fsink.field.clone())) {
                                                    for o in tainted_origs {
                                                        if let Origin::DirectSource(slbl, sline) = o {
                                                            let tot_g = fsink.guards;
                                                            if (tot_g & fsink.sink_kind.required_guards()) == 0 && fsink.hops < max_hops {
                                                                let sink_fn = &idx.funcs[fsink.sink_func_id];
                                                                let mut chain = vec![IrWitnessStep {
                                                                    symbol: f.symbol.clone(),
                                                                    rel_path: f.rel_path.clone(),
                                                                    line: *sline,
                                                                    role: "entry_source".to_string(),
                                                                    detail: format!("source `{slbl}` stored into slot `{}`", fsink.field),
                                                                }];
                                                                chain.push(IrWitnessStep {
                                                                    symbol: idx.funcs[cfid].symbol.clone(),
                                                                    rel_path: f.rel_path.clone(),
                                                                    line: *line,
                                                                    role: "struct_offset_hop".to_string(),
                                                                    detail: format!("passes `{}` via `{}`", fsink.field, idx.funcs[cfid].symbol),
                                                                });
                                                                chain.extend(fsink.steps.clone());
                                                                findings.push(build_finding(
                                                                    f,
                                                                    sink_fn,
                                                                    fsink.sink_kind,
                                                                    fsink.sink_line,
                                                                    fsink.hops + 1,
                                                                    is_jni_hop,
                                                                    Some(fsink.field.clone()),
                                                                    "unguarded_struct_offset_flow".to_string(),
                                                                    None,
                                                                    chain,
                                                                ));
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }

                            // 5. Compose `param_to_sinks` (with Path-Predicate Feasibility + Symbolic Interval Capacity/Overflow!)
                            if emit_side_effects {
                                for psink in &csum.param_to_sinks {
                                    if psink.param_idx < arg_shift || psink.hops >= max_hops {
                                        continue;
                                    }
                                    let caller_idx = psink.param_idx - arg_shift;
                                    let Some(&arg_v) = args.get(caller_idx) else {
                                        continue;
                                    };
                                    let af = &facts[arg_v];
                                    if af.is_const || af.origins.is_empty() {
                                        continue;
                                    }
                                    any_sink_present = true;
                                    if !are_atoms_compatible(&af.taint_atoms, &bb.path_atoms) {
                                        saw_infeasible_pruned_sink = true;
                                        continue;
                                    }

                                    let mut override_vkind: Option<&'static str> = None;
                                    let mut override_gnote: Option<String> = None;

                                    if let Some((m_scale, a_off)) = psink.alloc_overflow_scale {
                                        if can_alloc_wrap_32bit(af, m_scale, a_off) {
                                            override_vkind = Some("ir_ssa_integer_overflow_alloc");
                                            override_gnote = Some(format!("alloc_size_integer_overflow_wraparound_scale_{m_scale}_add_{a_off}"));
                                        } else {
                                            continue;
                                        }
                                    }

                                    let total_guards = af.guards | psink.guards;
                                    let req_g = psink.sink_kind.required_guards();
                                    let cap_exceeded = if psink.sink_kind == SinkKind::MemCopyLength {
                                        if let Some(cap) = psink.dst_fixed_cap {
                                            if af.has_upper_clamp && af.hi > (cap as i128) {
                                                override_gnote = Some(format!("upper_bound_{}_exceeds_fixed_buffer_{cap}", af.hi));
                                                true
                                            } else {
                                                false
                                            }
                                        } else {
                                            false
                                        }
                                    } else {
                                        false
                                    };

                                    any_sink_saw_taint = true;
                                    if override_vkind.is_none()
                                        && !cap_exceeded
                                        && is_sink_blocked_by_profile_or_lock(af, psink.sink_kind, &psink.sink_api)
                                    {
                                        if psink.sink_kind != SinkKind::IntentRedirect { pending_selective_guards |= psink.sink_kind.primary_guard_bit(); }
                                        continue;
                                    }
                                    if override_vkind.is_none() && !cap_exceeded && (total_guards & req_g) != 0 {
                                        continue;
                                    }
                                    any_sink_saw_unguarded_taint = true;
                                    for o in &af.origins {
                                        if let Origin::DirectSource(slbl, sline) = o {
                                            let crosses_jni = is_jni_hop || psink.crosses_jni || (f.lang != idx.funcs[cfid].lang);
                                            let via_fld = if slbl.contains(" -> ") {
                                                Some(slbl.split(" -> ").nth(1).unwrap_or("").to_string())
                                            } else {
                                                None
                                            };
                                            let gnote = override_gnote.clone().unwrap_or_else(|| {
                                                describe_guard_gap(
                                                    total_guards,
                                                    af.has_partial_phi_guard || psink.has_partial_phi_guard,
                                                    psink.sink_kind,
                                                )
                                            });
                                            let sink_fn = &idx.funcs[psink.sink_func_id];
                                            let mut chain = vec![IrWitnessStep {
                                                symbol: f.symbol.clone(),
                                                rel_path: f.rel_path.clone(),
                                                line: *sline,
                                                role: "entry_source".to_string(),
                                                detail: format!("reads untrusted `{slbl}`"),
                                            }];
                                            chain.push(IrWitnessStep {
                                                symbol: idx.funcs[cfid].symbol.clone(),
                                                rel_path: f.rel_path.clone(),
                                                line: *line,
                                                role: if is_jni_hop { "jni_bridge_call" } else { "call_hop" }.to_string(),
                                                detail: format!(
                                                    "calls `{}` passing tainted arg #{}",
                                                    idx.funcs[cfid].symbol, caller_idx
                                                ),
                                            });
                                            chain.extend(psink.steps.clone());
                                            findings.push(build_finding(
                                                f,
                                                sink_fn,
                                                psink.sink_kind,
                                                psink.sink_line,
                                                psink.hops + 1,
                                                crosses_jni,
                                                via_fld,
                                                gnote,
                                                override_vkind,
                                                chain,
                                            ));
                                        }
                                    }
                                }
                            }
                        }

                        for (ow_slot, &(_arg_i, out_v, prev_opt)) in out_writes.iter().enumerate() {
                            if out_accum[ow_slot].1 {
                                facts[out_v] = out_accum[ow_slot].0.clone();
                            } else if let Some(pv) = prev_opt {
                                facts[out_v] = facts[pv].clone();
                            }
                        }

                        if saw_any_ret_flow {
                            ret_fact.vuln_class_mask = ret_vuln_union;
                            ret_fact.char_danger_mask = ret_char_union;
                            ret_fact.str_val.url_host_locked = all_ret_host_locked;
                            ret_fact.str_val.intent_component_locked = all_ret_intent_locked;
                            ret_fact.str_val.intent_has_uri_grant = any_ret_uri_grant;
                        }
                        let had_no_resolved_callee = active_guard_callees.is_empty() && invoked_closure_bindings.is_empty();
                        if had_no_resolved_callee && !*is_constructor {
                            if let Some((matched_ext_key, ext_spec)) = idx.lookup_external_summary(f, receiver_type_hint, callee_name) {
                                if emit_side_effects && bb_is_feasible {
                                    let raw_u = receiver_type_hint.trim();
                                    let clean_u = raw_u.trim_start_matches("__").trim();
                                    let is_wf_u = !clean_u.is_empty() && clean_u.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '$' | '.' | ':'));
                                    let ext_fq_u = if is_wf_u {
                                        f.imports.get(clean_u).cloned().unwrap_or_else(|| clean_u.to_string())
                                    } else {
                                        String::new()
                                    };
                                    let any_t_u = args.iter().chain(receiver.iter()).any(|&v| !facts[v].is_const && (!facts[v].origins.is_empty() || !facts[v].shadow_ext_calls.is_empty()));
                                    if !ext_fq_u.is_empty() && !raw_u.starts_with("__") && any_t_u {
                                        ext_call_obs.push(ExternalCallObs {
                                            ext_symbol: format!("{ext_fq_u}.{callee_name}"),
                                            owner_type: ext_fq_u,
                                            method_name: callee_name.clone(),
                                            arity: args.len(),
                                            sink_kind: None,
                                            in_branch_guard: dst.is_none(),
                                            tainted_arg_present: true,
                                        });
                                    }
                                }
                                let g_ext = guard_names_to_mask(&ext_spec.guards);
                                let c_ext = char_names_to_mask(&ext_spec.clear_chars);
                                match ext_spec.role.as_str() {
                                    "sink" => {
                                        if let Some(sk) = parse_sink_kind_name(&ext_spec.sink_kind) {
                                            if let Some(&sav) = args.get(ext_spec.sink_arg) {
                                                let sf = &facts[sav];
                                                if emit_side_effects && bb_is_feasible && !sf.shadow_ext_calls.is_empty() {
                                                    for (esym, eown, emeth, ear) in &sf.shadow_ext_calls {
                                                        ext_call_obs.push(ExternalCallObs {
                                                            ext_symbol: esym.clone(),
                                                            owner_type: eown.clone(),
                                                            method_name: emeth.clone(),
                                                            arity: *ear,
                                                            sink_kind: Some(sk),
                                                            in_branch_guard: false,
                                                            tainted_arg_present: true,
                                                        });
                                                    }
                                                }
                                                if emit_side_effects && bb_is_feasible && !sf.is_const && !sf.origins.is_empty()
                                                    && !is_sink_blocked_by_profile_or_lock(sf, sk, &matched_ext_key)
                                                    && (sf.guards & sk.required_guards()) == 0
                                                {
                                                    any_sink_present = true;
                                                    any_sink_saw_taint = true;
                                                    any_sink_saw_unguarded_taint = true;
                                                    ext_contracts_fired.push(BoundaryContractRecord {
                                                        contract_kind: "external_library_summary".to_string(),
                                                        source_symbol: f.symbol.clone(),
                                                        target_symbol: matched_ext_key.clone(),
                                                        channel_keys: vec![format!("arg{}", ext_spec.sink_arg)],
                                                        taint_profile: describe_taint_profile(sf.vuln_class_mask, sf.char_danger_mask, sf.str_val.url_host_locked),
                                                        guards_applied: Vec::new(),
                                                        status: "violated".to_string(),
                                                    });
                                                    for o in &sf.origins {
                                                        if let Origin::DirectSource(slbl, sline) = o {
                                                            let chain = vec![
                                                                IrWitnessStep {
                                                                    symbol: f.symbol.clone(),
                                                                    rel_path: f.rel_path.clone(),
                                                                    line: *sline,
                                                                    role: "entry_source".to_string(),
                                                                    detail: format!("tainted source `{slbl}`"),
                                                                },
                                                                IrWitnessStep {
                                                                    symbol: matched_ext_key.clone(),
                                                                    rel_path: f.rel_path.clone(),
                                                                    line: *line,
                                                                    role: "external_library_sink".to_string(),
                                                                    detail: format!("external summary sink `{matched_ext_key}`"),
                                                                },
                                                            ];
                                                            findings.push(build_finding(f, f, sk, *line, 1, false, None, "external_summary_sink".to_string(), None, chain));
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    "validator" => {
                                        if g_ext != GUARD_NONE && bb_is_feasible {
                                            if !any_sink_saw_unguarded_taint && bb.path_atoms.is_empty() {
                                                verified_fn_guards |= g_ext;
                                            }
                                            for &av in args {
                                                if !facts[av].is_const {
                                                    facts[av].guards |= g_ext;
                                                    let vo = facts[av].origins.clone();
                                                    if !vo.is_empty() && bb.path_atoms.is_empty() {
                                                        for pvid in 0..av {
                                                            if !facts[pvid].is_const && facts[pvid].origins == vo {
                                                                facts[pvid].guards |= g_ext;
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                            if emit_side_effects {
                                                ext_contracts_fired.push(BoundaryContractRecord {
                                                    contract_kind: "external_library_summary".to_string(),
                                                    source_symbol: f.symbol.clone(),
                                                    target_symbol: matched_ext_key.clone(),
                                                    channel_keys: vec!["arg0".to_string()],
                                                    taint_profile: "validated".to_string(),
                                                    guards_applied: guard_mask_to_names(g_ext),
                                                    status: "guarded_by_contract".to_string(),
                                                });
                                            }
                                        }
                                    }
                                    "sanitizer" | "passthrough" | "numeric_coercion" => {
                                        let is_num_c = ext_spec.role == "numeric_coercion";
                                        let mut comb_vm = 0;
                                        let mut comb_cm = 0;
                                        for &av in args.iter().chain(receiver.iter()) {
                                            let af = &facts[av];
                                            if !af.is_const && !af.origins.is_empty() {
                                                for ao in &af.origins {
                                                    match ao {
                                                        Origin::DirectSource(slbl, sline) if !slbl.contains(" -> ") => {
                                                            ret_fact.origins.insert(Origin::DirectSource(
                                                                format!("{slbl} -> ext:{matched_ext_key}"),
                                                                *sline,
                                                            ));
                                                        }
                                                        other => {
                                                            ret_fact.origins.insert(other.clone());
                                                        }
                                                    }
                                                }
                                                ret_fact.guards |= af.guards | g_ext;
                                                comb_vm |= if is_num_c { af.vuln_class_mask & VULN_MASK_NUMERIC_ONLY } else { af.vuln_class_mask };
                                                comb_cm |= if is_num_c { 0 } else { af.char_danger_mask & !c_ext };
                                            }
                                        }
                                        ret_fact.vuln_class_mask = comb_vm;
                                        ret_fact.char_danger_mask = comb_cm;
                                        if g_ext != GUARD_NONE && bb_is_feasible && bb.path_atoms.is_empty() && !any_sink_saw_unguarded_taint {
                                            verified_fn_guards |= g_ext;
                                        }
                                        if emit_side_effects && !ret_fact.origins.is_empty() {
                                            ext_contracts_fired.push(BoundaryContractRecord {
                                                contract_kind: "external_library_summary".to_string(),
                                                source_symbol: f.symbol.clone(),
                                                target_symbol: matched_ext_key.clone(),
                                                channel_keys: vec!["ret".to_string()],
                                                taint_profile: describe_taint_profile(comb_vm, comb_cm, false),
                                                guards_applied: guard_mask_to_names(g_ext),
                                                status: if g_ext != GUARD_NONE || c_ext != 0 || is_num_c { "guarded_by_contract".to_string() } else { "linked".to_string() },
                                            });
                                        }
                                    }
                                    "kill" => {
                                        ret_fact = SsaValFact { is_const: true, vuln_class_mask: 0, char_danger_mask: 0, ..Default::default() };
                                    }
                                    _ => {}
                                }
                            } else {
                                // Track shadow provenance of unresolved third-party external library calls touching tainted args!
                                let raw_oh = receiver_type_hint.trim();
                                let clean_oh = raw_oh.trim_start_matches("__").trim();
                                let is_well_formed_owner = !clean_oh.is_empty()
                                    && clean_oh
                                        .chars()
                                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '$' | '.' | ':'));
                                let ext_fq = if is_well_formed_owner {
                                    f.imports.get(clean_oh).cloned().unwrap_or_else(|| clean_oh.to_string())
                                } else {
                                    String::new()
                                };
                                let dot_short_oh = ext_fq.rsplit('.').next().unwrap_or(&ext_fq);
                                let short_oh = dot_short_oh.rsplit("::").next().unwrap_or(dot_short_oh);
                                let is_in_project_ui_noise = idx.known_type_fqcns.contains(&ext_fq)
                                    && matches!(
                                        callee_name.as_str(),
                                        "getString" | "getText" | "findViewById" | "getResources" | "getTheme" | "getContext" | "requireContext" | "requireActivity" | "getActivity" | "getLayoutInflater"
                                    );
                                let is_zero_channel_lifecycle = matches!(
                                    callee_name.as_str(),
                                    "equals"
                                        | "equalsIgnoreCase"
                                        | "hashCode"
                                        | "toString"
                                        | "length"
                                        | "isEmpty"
                                        | "size"
                                        | "get"
                                        | "put"
                                        | "add"
                                        | "addAll"
                                        | "append"
                                        | "println"
                                        | "print"
                                        | "info"
                                        | "warn"
                                        | "debug"
                                        | "error"
                                        | "trace"
                                        | "super"
                                        | "this"
                                        | "dispose"
                                        | "clear"
                                        | "close"
                                        | "flush"
                                        | "findViewById"
                                        | "getResources"
                                        | "setVisibility"
                                        | "setOnClickListener"
                                        | "setPositiveButton"
                                        | "setNegativeButton"
                                        | "setNeutralButton"
                                        | "setCancelable"
                                        | "setTitle"
                                        | "setText"
                                        | "animate"
                                        | "printHelp"
                                        | "addOption"
                                        | "mainThread"
                                        | "newThread"
                                        | "trampoline"
                                ) || (args.is_empty() && matches!(callee_name.as_str(), "io" | "computation" | "single"));
                                let is_third_party_owner = is_well_formed_owner
                                    && !raw_oh.starts_with("__")
                                    && !ext_fq.is_empty()
                                    && !is_in_project_ui_noise
                                    && !is_zero_channel_lifecycle
                                    && !ext_fq.starts_with("java.")
                                    && !(ext_fq.starts_with("javax.") && !ext_fq.starts_with("javax.naming") && !ext_fq.starts_with("javax.sql"))
                                    && !ext_fq.starts_with("kotlin.")
                                    && !ext_fq.starts_with("android.")
                                    && !ext_fq.starts_with("org.slf4j")
                                    && !matches!(
                                        short_oh,
                                        "" | "this" | "super" | "String" | "StringBuilder" | "Object" | "Integer" | "Long" | "Boolean" | "Double" | "Float" | "Math" | "System" | "Runtime" | "ProcessBuilder" | "Thread" | "File" | "Files" | "Paths" | "URI" | "URL" | "Collections" | "Arrays" | "Objects" | "Optional" | "Stream" | "Intent" | "Uri" | "Bundle" | "Log" | "LOG" | "logger" | "Toast" | "Shell" | "DigestUtils" | "Hex" | "Jsoup" | "DatabaseUtils" | "StringEscapeUtils" | "FilenameUtils" | "JNIEnv"
                                    );
                                if is_third_party_owner {
                                    let any_tainted_arg = args
                                        .iter()
                                        .any(|&v| !facts[v].is_const && (!facts[v].origins.is_empty() || !facts[v].shadow_ext_calls.is_empty()));
                                    let any_tainted_recv = receiver
                                        .iter()
                                        .any(|&v| !facts[v].is_const && (!facts[v].origins.is_empty() || !facts[v].shadow_ext_calls.is_empty()));
                                    if any_tainted_arg || any_tainted_recv {
                                        for &av in args.iter().chain(receiver.iter()) {
                                            if !facts[av].is_const {
                                                ret_fact.shadow_ext_calls.extend(facts[av].shadow_ext_calls.iter().cloned());
                                            }
                                        }
                                        let ext_sym = format!("{ext_fq}.{callee_name}");
                                        ret_fact.shadow_ext_calls.insert((
                                            ext_sym.clone(),
                                            ext_fq.clone(),
                                            callee_name.clone(),
                                            args.len(),
                                        ));
                                        if emit_side_effects {
                                            ext_call_obs.push(ExternalCallObs {
                                                ext_symbol: ext_sym,
                                                owner_type: ext_fq,
                                                method_name: callee_name.clone(),
                                                arity: args.len(),
                                                sink_kind: None,
                                                in_branch_guard: dst.is_none(),
                                                tainted_arg_present: any_tainted_arg,
                                            });
                                        }
                                    }
                                }
                            }
                        }
                        if let Some(d) = dst {
                            let is_jdk_wrapper_ctor = *is_constructor
                                && had_no_resolved_callee
                                && matches!(
                                    receiver_type_hint.rsplit('.').next().unwrap_or(receiver_type_hint),
                                    "File" | "StringBuilder" | "StringBuffer" | "String" | "URI" | "URL" | "ClipData" | "Item" | "ArrayList" | "LinkedList" | "HashSet"
                                );
                            if ret_fact.origins.is_empty()
                                && (is_jdk_wrapper_ctor
                                    || matches!(
                                        callee_name.as_str(),
                                        "of" | "ofNullable" | "asList" | "singletonList" | "singleton" | "unmodifiableList" | "just" | "completedFuture" | "valueOf" | "fromJson" | "readValue" | "format" | "getUriForFile" | "fromFile" | "withAppendedPath" | "newRawUri" | "newUri"
                                    ))
                            {
                                for &av in args {
                                    if !facts[av].is_const && !facts[av].origins.is_empty() {
                                        ret_fact.origins.extend(facts[av].origins.iter().cloned());
                                        ret_fact.guards |= facts[av].guards;
                                        ret_fact.vuln_class_mask |= facts[av].vuln_class_mask;
                                        ret_fact.char_danger_mask |= facts[av].char_danger_mask;
                                        ret_fact.taint_atoms.extend(facts[av].taint_atoms.iter().cloned());
                                    }
                                }
                            }
                            if let Some(rv) = receiver {
                                if ret_fact.origins.is_empty()
                                    && matches!(
                                        callee_name.as_str(),
                                        "getPath" | "getAbsolutePath" | "getHost" | "getAuthority" | "getLastPathSegment" | "getExtras" | "getText" | "c_str" | "data" | "stream" | "parallelStream" | "iterator" | "toArray" | "orElse" | "toString" | "trim" | "strip" | "replace" | "replaceAll" | "replaceFirst" | "substring" | "toLowerCase" | "toUpperCase" | "concat" | "subscribeOn" | "observeOn"
                                    )
                                {
                                    ret_fact.origins.extend(facts[*rv].origins.iter().cloned());
                                    ret_fact.guards |= facts[*rv].guards;
                                    ret_fact.vuln_class_mask = facts[*rv].vuln_class_mask;
                                    ret_fact.char_danger_mask = facts[*rv].char_danger_mask;
                                    ret_fact.taint_atoms.extend(facts[*rv].taint_atoms.iter().cloned());
                                }
                                if matches!(callee_name.as_str(), "data" | "c_str") && !facts[*rv].alloc_sized_by.is_empty() {
                                    ret_fact.alloc_sized_by.extend(facts[*rv].alloc_sized_by.iter().cloned());
                                    ret_fact.alloc_wraps_32bit |= facts[*rv].alloc_wraps_32bit;
                                    ret_fact.alloc_mul_scale = facts[*rv].alloc_mul_scale;
                                    ret_fact.alloc_add_offset = facts[*rv].alloc_add_offset;
                                }
                            }
                            facts[*d] = ret_fact;
                        }
                    }
                    IrInst::DirectSink {
                        kind,
                        tainted_val,
                        dst_buf,
                        line,
                        sink_api,
                    } => {
                        if !emit_side_effects {
                            continue;
                        }
                        any_sink_present = true;
                        let tf = &facts[*tainted_val];
                        if emit_side_effects
                            && bb_is_feasible
                            && *kind == SinkKind::IntentRedirect
                            && !tf.str_val.intent_target_cls.is_empty()
                            && !tf.str_val.intent_extra_slots.is_empty()
                        {
                            let tcls = &tf.str_val.intent_target_cls;
                            for (ekey, slot_f) in &tf.str_val.intent_extra_slots {
                                for o in &slot_f.origins {
                                    if let Origin::DirectSource(slbl, sline) = o {
                                        let step_send = IrWitnessStep {
                                            symbol: f.symbol.clone(),
                                            rel_path: f.rel_path.clone(),
                                            line: *line,
                                            role: "ipc_intent_send".to_string(),
                                            detail: format!("dispatches `{sink_api}` -> `{tcls}` [extra `{ekey}`]"),
                                        };
                                        ipc_dispatches.push(ConcreteIpcDispatch {
                                            entry_func_id: fid,
                                            target_cls: tcls.clone(),
                                            extra_key: ekey.clone(),
                                            source_label: slbl.clone(),
                                            source_line: *sline,
                                            guards: slot_f.guards,
                                            vuln_mask: slot_f.vuln_mask,
                                            char_mask: slot_f.char_mask,
                                            url_host_locked: slot_f.url_host_locked,
                                            hops: 1,
                                            steps: vec![step_send],
                                        });
                                    }
                                }
                            }
                        }
                        if emit_side_effects && bb_is_feasible && !tf.shadow_ext_calls.is_empty() {
                            for (esym, eown, emeth, ear) in &tf.shadow_ext_calls {
                                ext_call_obs.push(ExternalCallObs {
                                    ext_symbol: esym.clone(),
                                    owner_type: eown.clone(),
                                    method_name: emeth.clone(),
                                    arity: *ear,
                                    sink_kind: Some(*kind),
                                    in_branch_guard: false,
                                    tainted_arg_present: true,
                                });
                            }
                        }
                        if *kind == SinkKind::IntentRedirect && bb_is_feasible {
                            let has_uri_grant = tf.flag_fact.has_any_uri_grant() || tf.str_val.intent_has_uri_grant;
                            if sink_api == "setResult" && tf.str_val.is_incoming_intent {
                                if tf.flag_fact.cleared_read_uri_grant() {
                                    verified_fn_guards |= GUARD_URI_GRANT_CLEARED;
                                }
                                continue;
                            }
                            if tf.flag_fact.cleared_read_uri_grant() && !has_uri_grant {
                                verified_fn_guards |= GUARD_URI_GRANT_CLEARED;
                            }
                            let has_ext_taint = !tf.is_const
                                && tf
                                    .origins
                                    .iter()
                                    .any(|o| matches!(o, Origin::DirectSource(_, _) | Origin::IntentExtra(_)));
                            if has_uri_grant && !has_ext_taint && !tf.str_val.is_incoming_intent {
                                saw_benign_uri_grant_picker = true;
                            } else if has_uri_grant && has_ext_taint && (tf.guards & GUARD_CALLER_AUTH) == 0 {
                                saw_tainted_uri_grant_redirect = true;
                                any_sink_saw_taint = true;
                                any_sink_saw_unguarded_taint = true;
                                for o in &tf.origins {
                                    if let Origin::DirectSource(slbl, sline) = o {
                                        let chain = vec![
                                            IrWitnessStep {
                                                symbol: f.symbol.clone(),
                                                rel_path: f.rel_path.clone(),
                                                line: *sline,
                                                role: "entry_source".to_string(),
                                                detail: format!("untrusted URI/Intent source `{slbl}`"),
                                            },
                                            IrWitnessStep {
                                                symbol: f.symbol.clone(),
                                                rel_path: f.rel_path.clone(),
                                                line: *line,
                                                role: "sink".to_string(),
                                                detail: format!("grants URI permission via `{sink_api}` with active `FLAG_GRANT_*_URI_PERMISSION` bitmask"),
                                            },
                                        ];
                                        findings.push(build_finding(
                                            f,
                                            f,
                                            SinkKind::IntentRedirect,
                                            *line,
                                            1,
                                            false,
                                            None,
                                            "tainted_uri_grant_redirect_bitfield".to_string(),
                                            Some("android_intent_grant_uri_redirect"),
                                            chain,
                                        ));
                                        break;
                                    }
                                }
                                if sink_api == "setResult" {
                                    continue;
                                }
                            }
                            if sink_api == "setResult" {
                                continue;
                            }
                        }
                        if tf.is_const || tf.origins.is_empty() {
                            continue;
                        }
                        if !are_atoms_compatible(&tf.taint_atoms, &bb.path_atoms) {
                            saw_infeasible_pruned_sink = true;
                            continue;
                        }
                        if *kind == SinkKind::ArbitraryFree {
                            if let Some(bv) = dst_buf {
                                if !facts[*bv].alloc_sized_by.is_empty() {
                                    continue;
                                }
                            }
                        }

                        let mut override_vkind: Option<&'static str> = None;
                        let mut override_gnote: Option<String> = None;

                        if *kind == SinkKind::MemCopyLength {
                            if let Some(bv) = dst_buf {
                                let bf = &facts[*bv];
                                if !bf.is_fixed_buffer && !bf.alloc_sized_by.is_empty() && !bf.alloc_sized_by.is_disjoint(&tf.origins) {
                                    if bf.alloc_wraps_32bit && can_alloc_wrap_32bit(tf, bf.alloc_mul_scale, bf.alloc_add_offset) {
                                        override_vkind = Some("ir_ssa_integer_overflow_alloc");
                                        override_gnote = Some(format!(
                                            "alloc_size_integer_overflow_wraparound_scale_{}_add_{}",
                                            bf.alloc_mul_scale, bf.alloc_add_offset
                                        ));
                                    } else {
                                        continue;
                                    }
                                }
                                if let Some(cap) = bf.fixed_buf_cap {
                                    if tf.has_upper_clamp && tf.hi > (cap as i128) {
                                        override_gnote = Some(format!("upper_bound_{}_exceeds_fixed_buffer_{cap}", tf.hi));
                                    }
                                }
                            }
                        }
                        any_sink_saw_taint = true;
                        if override_vkind.is_none()
                            && override_gnote.is_none()
                            && is_sink_blocked_by_profile_or_lock(tf, *kind, sink_api)
                        {
                            if *kind != SinkKind::IntentRedirect { pending_selective_guards |= kind.primary_guard_bit(); }
                            continue;
                        }
                        if override_vkind.is_none() && override_gnote.is_none() && (tf.guards & kind.required_guards()) != 0 {
                            if !tf.has_partial_phi_guard {
                                pending_selective_guards |= tf.guards & kind.required_guards();
                            }
                            continue;
                        }
                        any_sink_saw_unguarded_taint = true;

                        for o in &tf.origins {
                            if let Origin::DirectSource(slbl, sline) = o {
                                let via_fld = if slbl.contains(" -> ") {
                                    Some(slbl.split(" -> ").nth(1).unwrap_or("").to_string())
                                } else {
                                    val_access_path[*tainted_val].as_ref().map(|(_, ap)| ap.clone())
                                };
                                let is_signedness_bypass = matches!(kind, SinkKind::MemCopyLength | SinkKind::MemCopyUnboundedSrc)
                                    && (tf.guards & GUARD_LOWER_BOUND) != 0;
                                let is_jni_c_entry = f.lang != "java" && (f.is_jni_export || idx.jni_registered_c_funcs.contains(&fid));
                                let in_switch_or_pred = !bb.path_atoms.is_empty();
                                if via_fld.is_some()
                                    || override_vkind.is_some()
                                    || override_gnote.is_some()
                                    || tf.has_partial_phi_guard
                                    || in_switch_or_pred
                                    || is_signedness_bypass
                                    || is_jni_c_entry
                                    || matches!(kind, SinkKind::MemCopyLength | SinkKind::MemCopyUnboundedSrc | SinkKind::FormatString)
                                {
                                    let gnote = override_gnote.clone().unwrap_or_else(|| {
                                        describe_guard_gap(tf.guards, tf.has_partial_phi_guard, *kind)
                                    });
                                    let chain = vec![
                                        IrWitnessStep {
                                            symbol: f.symbol.clone(),
                                            rel_path: f.rel_path.clone(),
                                            line: *sline,
                                            role: "entry_source".to_string(),
                                            detail: format!("tainted source `{slbl}`"),
                                        },
                                        IrWitnessStep {
                                            symbol: f.symbol.clone(),
                                            rel_path: f.rel_path.clone(),
                                            line: *line,
                                            role: "sink".to_string(),
                                            detail: format!("reaches `{sink_api}` ({gnote})"),
                                        },
                                    ];
                                    findings.push(build_finding(
                                        f,
                                        f,
                                        *kind,
                                        *line,
                                        0,
                                        is_jni_c_entry,
                                        via_fld,
                                        gnote,
                                        override_vkind,
                                        chain,
                                    ));
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // Build modular `FuncSummary` from converged SSA `facts`!
    if !any_sink_saw_unguarded_taint && pending_selective_guards != GUARD_NONE {
        verified_fn_guards |= pending_selective_guards;
    }
    if saw_safe_pending_intent && !saw_vuln_pending_intent {
        verified_fn_guards |= GUARD_PI_IMMUTABLE;
    }
    if saw_benign_uri_grant_picker && !saw_tainted_uri_grant_redirect {
        verified_fn_guards |= GUARD_URI_GRANT_BENIGN_PICKER;
    }


    let sum = extract_function_summary(
        fid,
        f,
        idx,
        &facts,
        &val_access_path,
        &local_arg_offset_taint,
        summaries,
        &new_intent_key_fields,
        global_intent_key_fields,
        called_throwing_validator,
        max_hops,
    );

    let disproof = if any_sink_present && !any_sink_saw_taint && !f.reassigned_from_nonconst_to_const.is_empty() {
        Some(SsaConstDisproof {
            rel_path: f.rel_path.clone(),
            symbol: f.symbol.clone(),
            method_name: f.method_name.clone(),
            start_line: f.start_line,
            overwritten_vars: f.reassigned_from_nonconst_to_const.clone(),
            disproof_kind: "const_overwrite".to_string(),
        })
    } else if any_sink_present && !any_sink_saw_taint && saw_infeasible_pruned_sink && findings.is_empty() {
        Some(SsaConstDisproof {
            rel_path: f.rel_path.clone(),
            symbol: f.symbol.clone(),
            method_name: f.method_name.clone(),
            start_line: f.start_line,
            overwritten_vars: vec!["<infeasible_branch_predicate>".to_string()],
            disproof_kind: "infeasible_path".to_string(),
        })
    } else {
        None
    };

    (sum, new_tainted_fields, new_intent_key_fields, findings, disproof, verified_fn_guards, ipc_dispatches, ext_call_obs, ext_contracts_fired)
}
