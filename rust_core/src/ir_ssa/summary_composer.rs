//! Post-fixpoint modular `FuncSummary` extraction and witness-chain `IrSsaFinding` construction.

use std::collections::{BTreeSet, HashMap, HashSet};

use super::domain::*;
use super::index_hierarchy::GlobalIrIndex;
use super::solver::compose_access_path;

#[allow(clippy::too_many_arguments)]
pub(super) fn extract_function_summary(
    fid: usize,
    f: &LoweredFunction,
    idx: &GlobalIrIndex,
    facts: &[SsaValFact],
    val_access_path: &[Option<(ValueId, String)>],
    local_arg_offset_taint: &HashMap<(ValueId, String), BTreeSet<Origin>>,
    summaries: &[FuncSummary],
    new_intent_key_fields: &[(String, String, String, GuardMask)],
    global_intent_key_fields: &HashMap<(String, String), (String, GuardMask)>,
    called_throwing_validator: bool,
    max_hops: usize,
) -> FuncSummary {
    let mut sum = FuncSummary::default();
    let mut returned_vids: HashSet<ValueId> = HashSet::new();
    let mut ret_flag_facts: Vec<IntentFlagFact> = Vec::new();

    for bb in &f.blocks {
        if !is_atom_set_sat(&bb.path_atoms) {
            continue;
        }
        if let Terminator::Return(Some(rv), _rline) = bb.term {
            returned_vids.insert(rv);
            let rf = &facts[rv];
            ret_flag_facts.push(rf.flag_fact);
            if rf.str_val.intent_is_implicit && !rf.str_val.intent_component_locked {
                sum.ret_intent_is_implicit = true;
            }
            for o in &rf.origins {
                if let Origin::Param(pidx) = o {
                    if !sum.ret_flag_or_params.contains(pidx) {
                        sum.ret_flag_or_params.push(*pidx);
                    }
                }
            }
            if !rf.str_val.intent_target_cls.is_empty() {
                sum.ret_intent_target_cls = rf.str_val.intent_target_cls.clone();
            }
            for slot_f in rf.str_val.intent_extra_slots.values() {
                for o in &slot_f.origins {
                    if let Origin::Param(pidx) = o {
                        if !sum.param_to_ret.iter().any(|(p, _, _, _, _)| *p == *pidx) {
                            sum.param_to_ret.push((
                                *pidx,
                                slot_f.guards,
                                slot_f.vuln_mask,
                                slot_f.char_mask,
                                rf.str_val.clone(),
                            ));
                        }
                    }
                }
            }
            sum.ret_concrete_types.extend(rf.concrete_types.iter().cloned());
            for cb in &rf.closures {
                if !sum.ret_closures.contains(&cb.func_id) {
                    sum.ret_closures.push(cb.func_id);
                }
            }
            for o in &rf.origins {
                match o {
                    Origin::Param(pidx) => {
                        if !sum.param_to_ret.iter().any(|(p, _, _, _, _)| *p == *pidx) {
                            sum.param_to_ret.push((
                                *pidx,
                                rf.guards,
                                rf.vuln_class_mask,
                                rf.char_danger_mask,
                                rf.str_val.clone(),
                            ));
                        }
                    }
                    Origin::ClassField(_, fld) => {
                        if !sum.captured_to_ret.iter().any(|(fn_s, _, _, _)| fn_s == fld) {
                            sum.captured_to_ret.push((
                                fld.clone(),
                                rf.guards,
                                rf.vuln_class_mask,
                                rf.char_danger_mask,
                            ));
                        }
                    }
                    Origin::DirectSource(lbl, sline) => {
                        if !sum.source_to_ret.iter().any(|(l, _, _, _, _)| l == lbl) && sum.source_to_ret.len() < 4 {
                            sum.source_to_ret.push((
                                lbl.clone(),
                                *sline,
                                rf.guards,
                                rf.vuln_class_mask,
                                rf.char_danger_mask,
                            ));
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    if !ret_flag_facts.is_empty() {
        let joined_rf = IntentFlagFact::phi_join(&ret_flag_facts, f.has_sdk_version_branch);
        if joined_rf != IntentFlagFact::default() || !sum.ret_flag_or_params.is_empty() {
            sum.has_ret_flag_summary = true;
            sum.ret_flag_fact = joined_rf;
        }
    }
    let non_false_exits: Vec<&Vec<(usize, ValueId)>> = f
        .normal_exit_param_vids
        .iter()
        .filter_map(|(t, snap)| if *t != Some(false) { Some(snap) } else { None })
        .collect();
    if !non_false_exits.is_empty() {
        for pidx in 0..f.params.len() {
            let mut p_flags = Vec::new();
            for snap in &non_false_exits {
                if let Some(&(_, vid)) = snap.iter().find(|&&(p, _)| p == pidx) {
                    p_flags.push(facts[vid].flag_fact);
                }
            }
            if !p_flags.is_empty() {
                let pf_join = IntentFlagFact::phi_join(&p_flags, f.has_sdk_version_branch);
                if pf_join != IntentFlagFact::default() {
                    sum.normal_exit_param_flag_facts.push((pidx, pf_join));
                }
            }
        }
    }

    for &(gv, gm) in &f.returned_guard_checks {
        for o in &facts[gv].origins {
            if let Origin::Param(pidx) = o {
                if !sum.param_guards.iter().any(|&(p, m)| p == *pidx && m == gm) {
                    sum.param_guards.push((*pidx, gm));
                }
            }
        }
    }

    for &prv in &f.positive_return_vals {
        for (origs, gm) in &facts[prv].bool_guard_on_origins {
            for o in origs {
                if let Origin::Param(pidx) = o {
                    if !sum.param_guards.iter().any(|&(p, m)| p == *pidx && (m & *gm) == *gm) {
                        sum.param_guards.push((*pidx, *gm));
                    }
                }
            }
        }
    }

    // Boolean `return true` vs `return false` predicate guard summary inference
    let has_false_exit = f.normal_exit_param_vids.iter().any(|(t, _)| *t == Some(false));
    let true_exits: Vec<&Vec<(usize, ValueId)>> = f
        .normal_exit_param_vids
        .iter()
        .filter_map(|(t, snap)| if *t == Some(true) { Some(snap) } else { None })
        .collect();
    if has_false_exit && !true_exits.is_empty() {
        for pidx in 0..f.params.len() {
            let mut inter_g: Option<GuardMask> = None;
            for snap in &true_exits {
                let g_here = snap
                    .iter()
                    .find(|&&(p, _)| p == pidx)
                    .map(|&(_, vid)| facts[vid].guards)
                    .unwrap_or(GUARD_NONE);
                inter_g = Some(match inter_g {
                    Some(prev) => prev & g_here,
                    None => g_here,
                });
            }
            if let Some(gm) = inter_g {
                if gm != GUARD_NONE && !sum.param_guards.iter().any(|&(p, m)| p == pidx && (m & gm) == gm) {
                    sum.param_guards.push((pidx, gm));
                }
            }
        }
    }

    // Exception-throwing (`void` / sanitizer-return) normal-exit postcondition guard summary inference
    if (f.has_throw_exit || called_throwing_validator) && !has_false_exit {
        let non_bool_exits: Vec<&Vec<(usize, ValueId)>> = f
            .normal_exit_param_vids
            .iter()
            .filter_map(|(t, snap)| if t.is_none() { Some(snap) } else { None })
            .collect();
        if !non_bool_exits.is_empty() {
            for pidx in 0..f.params.len() {
                let mut inter_g: Option<GuardMask> = None;
                for snap in &non_bool_exits {
                    let g_here = snap
                        .iter()
                        .find(|&&(p, _)| p == pidx)
                        .map(|&(_, vid)| facts[vid].guards)
                        .unwrap_or(GUARD_NONE);
                    inter_g = Some(match inter_g {
                        Some(prev) => prev & g_here,
                        None => g_here,
                    });
                }
                let mut final_g = inter_g.unwrap_or(GUARD_NONE);
                if non_bool_exits.len() == 1 {
                    for (rp, rg, _, _, _) in &sum.param_to_ret {
                        if *rp == pidx {
                            final_g |= *rg;
                        }
                    }
                }
                if final_g != GUARD_NONE {
                    sum.normal_exit_param_guards.push((pidx, final_g));
                }
                let mut union_vm: VulnClassMask = 0;
                let mut inter_clear_cm: Option<CharDangerMask> = None;
                for snap in &non_bool_exits {
                    if let Some(&(_, vid)) = snap.iter().find(|&&(p, _)| p == pidx) {
                        union_vm |= facts[vid].vuln_class_mask;
                        let cleared = CHAR_DANGER_ALL & !facts[vid].char_danger_mask;
                        inter_clear_cm = Some(match inter_clear_cm {
                            Some(prev) => prev & cleared,
                            None => cleared,
                        });
                    } else {
                        union_vm = VULN_MASK_ALL;
                        inter_clear_cm = Some(CHAR_DANGER_NONE);
                    }
                }
                let eff_clear = inter_clear_cm.unwrap_or(CHAR_DANGER_NONE);
                if union_vm != VULN_MASK_ALL || eff_clear != CHAR_DANGER_NONE {
                    sum.normal_exit_param_vuln_masks.push((pidx, union_vm, eff_clear));
                }
            }
        }
    }

    for bb in &f.blocks {
        if !is_atom_set_sat(&bb.path_atoms) {
            continue;
        }
        for inst in &bb.insts {
            match inst {
                IrInst::StoreOutParam { param_idx, val, line: store_ln } => {
                    let vf = &facts[*val];
                    for o in &vf.origins {
                        match o {
                            Origin::Param(src_p) => {
                                if !sum.out_param_from_param.iter().any(|&(sp, dp, _)| sp == *src_p && dp == *param_idx) {
                                    sum.out_param_from_param.push((*src_p, *param_idx, vf.guards));
                                }
                            }
                            Origin::DirectSource(lbl, sline) => {
                                if !sum.out_param_from_source.iter().any(|&(dp, ref l, _, _)| dp == *param_idx && l == lbl) {
                                    let eff_ln = if *sline > 0 { *sline } else { *store_ln };
                                    sum.out_param_from_source.push((*param_idx, lbl.clone(), eff_ln, vf.guards));
                                }
                            }
                            _ => {}
                        }
                    }
                }
                IrInst::StoreField { base, owner_hint, field, val, line } => {
                    let vf = &facts[*val];
                    let is_local_slot = base.is_some()
                        && (field.starts_with("key:") || field.starts_with("idx:") || field.starts_with("off_"));
                    for o in &vf.origins {
                        if let Origin::Param(pidx) = o {
                            if let Some(bv) = base {
                                let (root_v, chained_fld) = compose_access_path(*bv, field, &val_access_path);
                                for bo in &facts[root_v].origins {
                                    if let Origin::Param(base_p) = bo {
                                        sum.param_to_arg_offset.push((*pidx, *base_p, chained_fld.clone(), vf.guards, *line));
                                    }
                                }
                            } else if !f.fqcn.is_empty() && !is_local_slot {
                                let eff_cls = if owner_hint.is_empty() || *owner_hint == f.class_name || *owner_hint == f.fqcn {
                                    f.fqcn.clone()
                                } else {
                                    idx.resolve_java_target_fqcns(f, owner_hint).into_iter().next().unwrap_or_else(|| owner_hint.clone())
                                };
                                sum.param_to_class_field.push((*pidx, eff_cls, field.clone(), vf.guards, *line));
                            }
                        }
                    }
                }
                IrInst::DirectSink {
                    kind,
                    tainted_val,
                    dst_buf,
                    line,
                    sink_api,
                } => {
                    let tf = &facts[*tainted_val];
                    if *kind == SinkKind::IntentRedirect
                        && !tf.str_val.intent_target_cls.is_empty()
                        && !tf.str_val.intent_extra_slots.is_empty()
                    {
                        let tcls = &tf.str_val.intent_target_cls;
                        for (ekey, slot_f) in &tf.str_val.intent_extra_slots {
                            for o in &slot_f.origins {
                                if let Origin::Param(pidx) = o {
                                    if sum.param_to_ipc_dispatches.len() < 12 {
                                        sum.param_to_ipc_dispatches.push(ParamIpcDispatch {
                                            param_idx: *pidx,
                                            target_cls: tcls.clone(),
                                            extra_key: ekey.clone(),
                                            guards: slot_f.guards,
                                            vuln_mask: slot_f.vuln_mask,
                                            char_mask: slot_f.char_mask,
                                            url_host_locked: slot_f.url_host_locked,
                                            hops: 1,
                                            steps: vec![IrWitnessStep {
                                                symbol: f.symbol.clone(),
                                                rel_path: f.rel_path.clone(),
                                                line: *line,
                                                role: "ipc_intent_send".to_string(),
                                                detail: format!("dispatches `{sink_api}` -> `{tcls}` [extra `{ekey}`]"),
                                            }],
                                        });
                                    }
                                }
                            }
                        }
                    }
                    if tf.is_const || !are_atoms_compatible(&tf.taint_atoms, &bb.path_atoms) {
                        continue;
                    }
                    for o_ik in &tf.origins {
                        if let Origin::IntentExtra(ek) = o_ik {
                            if !sum.intent_key_to_sinks.iter().any(|x| x.extra_key == *ek && x.sink_kind == *kind)
                                && sum.intent_key_to_sinks.len() < 12
                            {
                                sum.intent_key_to_sinks.push(IntentKeySinkPath {
                                    extra_key: ek.clone(),
                                    sink_kind: *kind,
                                    sink_api: sink_api.clone(),
                                    guards: tf.guards,
                                    hops: 0,
                                    sink_func_id: fid,
                                    sink_line: *line,
                                    steps: vec![IrWitnessStep {
                                        symbol: f.symbol.clone(),
                                        rel_path: f.rel_path.clone(),
                                        line: *line,
                                        role: "sink".to_string(),
                                        detail: format!("reaches `{sink_api}`"),
                                    }],
                                });
                            }
                        }
                    }
                    let mut dst_cap: Option<u64> = None;
                    let mut alloc_ovf: Option<(u64, i64)> = None;
                    if *kind == SinkKind::MemCopyLength {
                        if let Some(bv) = dst_buf {
                            let bf = &facts[*bv];
                            dst_cap = bf.fixed_buf_cap;
                            if !bf.is_fixed_buffer && !bf.alloc_sized_by.is_empty() && !bf.alloc_sized_by.is_disjoint(&tf.origins) {
                                if bf.alloc_wraps_32bit && can_alloc_wrap_32bit(tf, bf.alloc_mul_scale, bf.alloc_add_offset) {
                                    alloc_ovf = Some((bf.alloc_mul_scale, bf.alloc_add_offset));
                                } else {
                                    continue;
                                }
                            }
                        }
                    }
                    let cap_exceeded = dst_cap.map(|c| tf.has_upper_clamp && tf.hi > c as i128).unwrap_or(false);
                    if alloc_ovf.is_none() && !cap_exceeded && is_sink_blocked_by_profile_or_lock(tf, *kind, sink_api) {
                        continue;
                    }
                    if alloc_ovf.is_none() && !cap_exceeded && (tf.guards & kind.required_guards()) != 0 {
                        continue;
                    }
                    let step = IrWitnessStep {
                        symbol: f.symbol.clone(),
                        rel_path: f.rel_path.clone(),
                        line: *line,
                        role: "sink".to_string(),
                        detail: format!("sink `{sink_api}`"),
                    };
                    for o in &tf.origins {
                        match o {
                            Origin::Param(pidx) => {
                                if !sum.param_to_sinks.iter().any(|x| x.param_idx == *pidx && x.sink_kind == *kind) {
                                    sum.param_to_sinks.push(ParamSinkPath {
                                        param_idx: *pidx,
                                        sink_kind: *kind,
                                        sink_api: sink_api.clone(),
                                        guards: tf.guards,
                                        dst_fixed_cap: dst_cap,
                                        alloc_overflow_scale: alloc_ovf,
                                        hops: 0,
                                        has_partial_phi_guard: tf.has_partial_phi_guard,
                                        sink_func_id: fid,
                                        sink_line: *line,
                                        crosses_jni: false,
                                        steps: vec![step.clone()],
                                    });
                                }
                            }
                            Origin::ClassField(cls, fld) => {
                                if sum.field_to_sinks.len() < 8 {
                                    sum.field_to_sinks.push(FieldSinkPath {
                                        owner_class: cls.clone(),
                                        field: fld.clone(),
                                        is_arg_offset: None,
                                        sink_kind: *kind,
                                        guards: tf.guards,
                                        hops: 0,
                                        sink_func_id: fid,
                                        sink_line: *line,
                                        steps: vec![step.clone()],
                                    });
                                }
                            }
                            Origin::ArgOffset(base_p, off_fld) => {
                                if sum.field_to_sinks.len() < 8 {
                                    sum.field_to_sinks.push(FieldSinkPath {
                                        owner_class: String::new(),
                                        field: off_fld.clone(),
                                        is_arg_offset: Some(*base_p),
                                        sink_kind: *kind,
                                        guards: tf.guards,
                                        hops: 0,
                                        sink_func_id: fid,
                                        sink_line: *line,
                                        steps: vec![step.clone()],
                                    });
                                }
                            }
                            Origin::IntentExtra(ek) => {
                                if !sum.intent_key_to_sinks.iter().any(|x| x.extra_key == *ek && x.sink_kind == *kind)
                                    && sum.intent_key_to_sinks.len() < 12
                                {
                                    sum.intent_key_to_sinks.push(IntentKeySinkPath {
                                        extra_key: ek.clone(),
                                        sink_kind: *kind,
                                        sink_api: sink_api.clone(),
                                        guards: tf.guards,
                                        hops: 0,
                                        sink_func_id: fid,
                                        sink_line: *line,
                                        steps: vec![step.clone()],
                                    });
                                }
                            }
                            _ => {}
                        }
                    }
                }
                IrInst::Call {
                    dst,
                    receiver,
                    receiver_type_hint,
                    callee_name,
                    indirect_callee,
                    args,
                    line,
                    is_constructor,
                    ..
                } => {
                    if receiver_type_hint.starts_with("__GUARD_REFINE__:") {
                        continue;
                    }
                    let mut callees: Vec<(usize, bool)> = Vec::new();
                    if !*is_constructor && f.lang == "java" {
                        if let Some(rv) = receiver {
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

                    if !*is_constructor && callees.is_empty() && sum.callback_effects.len() < 4 {
                        let cb_carrier_opt = if f.lang == "java" { *receiver } else { *indirect_callee };
                        if let Some(cb_v) = cb_carrier_opt {
                            if facts[cb_v].closures.is_empty() && !matches!(callee_name.as_str(), "toString" | "hashCode" | "equals" | "getClass") {
                                for o in &facts[cb_v].origins {
                                    if let Origin::Param(cb_pidx) = o {
                                        let arg_specs: Vec<CallbackArgSpec> = args
                                            .iter()
                                            .map(|&av| {
                                                let af = &facts[av];
                                                CallbackArgSpec {
                                                    origins: af.origins.clone(),
                                                    guards: af.guards,
                                                    vuln_mask: af.vuln_class_mask,
                                                    char_mask: af.char_danger_mask,
                                                    str_val: af.str_val.clone(),
                                                }
                                            })
                                            .collect();
                                        let ret_flows = dst.map(|d| returned_vids.contains(&d)).unwrap_or(false);
                                        sum.callback_effects.push(CallbackEffect {
                                            cb_param_idx: *cb_pidx,
                                            arg_specs,
                                            ret_flows_to_ret: ret_flows,
                                        });
                                    }
                                }
                            }
                        }
                    }

                    if !*is_constructor && f.lang == "java" {
                        let mut sum_closures: Vec<(ClosureBinding, Vec<ValueId>)> = Vec::new();
                        if let Some(rv) = receiver {
                            for cb in &facts[*rv].closures {
                                sum_closures.push((cb.clone(), args.clone()));
                            }
                        }
                        if matches!(
                            callee_name.as_str(),
                            "execute" | "submit" | "post" | "postDelayed" | "runOnUiThread" | "runAsync" | "supplyAsync" | "forEach" | "map" | "flatMap" | "filter" | "ifPresent"
                        ) {
                            let elem_args: Vec<ValueId> = if matches!(callee_name.as_str(), "forEach" | "map" | "flatMap" | "filter" | "ifPresent") {
                                receiver.map(|rv| vec![rv]).unwrap_or_default()
                            } else {
                                Vec::new()
                            };
                            for &av in args {
                                for cb in &facts[av].closures {
                                    sum_closures.push((cb.clone(), elem_args.clone()));
                                }
                            }
                        }
                        for (cb_b, cb_avids) in sum_closures {
                            let cb_sum = &summaries[cb_b.func_id];
                            for psink in &cb_sum.param_to_sinks {
                                if psink.hops + 1 < max_hops {
                                    if let Some(&av) = cb_avids.get(psink.param_idx) {
                                        let af = &facts[av];
                                        if !af.is_const
                                            && !is_sink_blocked_by_profile_or_lock(af, psink.sink_kind, &psink.sink_api)
                                            && ((af.guards | psink.guards) & psink.sink_kind.required_guards()) == 0
                                        {
                                            let mut ns = vec![IrWitnessStep {
                                                symbol: idx.funcs[cb_b.func_id].symbol.clone(),
                                                rel_path: f.rel_path.clone(),
                                                line: *line,
                                                role: "closure_call_hop".to_string(),
                                                detail: format!("invokes closure `{}`", idx.funcs[cb_b.func_id].symbol),
                                            }];
                                            ns.extend(psink.steps.clone());
                                            for o in &af.origins {
                                                if let Origin::IntentExtra(ek) = o {
                                                    if !sum.intent_key_to_sinks.iter().any(|x| x.extra_key == *ek && x.sink_kind == psink.sink_kind)
                                                        && sum.intent_key_to_sinks.len() < 12
                                                    {
                                                        sum.intent_key_to_sinks.push(IntentKeySinkPath {
                                                            extra_key: ek.clone(),
                                                            sink_kind: psink.sink_kind,
                                                            sink_api: psink.sink_api.clone(),
                                                            guards: af.guards | psink.guards,
                                                            hops: psink.hops + 1,
                                                            sink_func_id: psink.sink_func_id,
                                                            sink_line: psink.sink_line,
                                                            steps: ns.clone(),
                                                        });
                                                    }
                                                }
                                                if let Origin::Param(pidx) = o {
                                                    if !sum.param_to_sinks.iter().any(|x| x.param_idx == *pidx && x.sink_kind == psink.sink_kind)
                                                        && sum.param_to_sinks.len() < 12
                                                    {
                                                        sum.param_to_sinks.push(ParamSinkPath {
                                                            param_idx: *pidx,
                                                            sink_kind: psink.sink_kind,
                                                            sink_api: psink.sink_api.clone(),
                                                            guards: af.guards | psink.guards,
                                                            dst_fixed_cap: None,
                                                            alloc_overflow_scale: None,
                                                            hops: psink.hops + 1,
                                                            has_partial_phi_guard: af.has_partial_phi_guard,
                                                            sink_func_id: psink.sink_func_id,
                                                            sink_line: psink.sink_line,
                                                            crosses_jni: psink.crosses_jni,
                                                            steps: ns.clone(),
                                                        });
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            for ik_cb in &cb_sum.intent_key_to_sinks {
                                if ik_cb.hops + 1 < max_hops
                                    && !sum.intent_key_to_sinks.iter().any(|x| x.extra_key == ik_cb.extra_key && x.sink_kind == ik_cb.sink_kind)
                                    && sum.intent_key_to_sinks.len() < 12
                                {
                                    let mut nst = vec![IrWitnessStep {
                                        symbol: idx.funcs[cb_b.func_id].symbol.clone(),
                                        rel_path: f.rel_path.clone(),
                                        line: *line,
                                        role: "closure_call_hop".to_string(),
                                        detail: format!("spawns closure `{}`", idx.funcs[cb_b.func_id].symbol),
                                    }];
                                    nst.extend(ik_cb.steps.clone());
                                    sum.intent_key_to_sinks.push(IntentKeySinkPath {
                                        extra_key: ik_cb.extra_key.clone(),
                                        sink_kind: ik_cb.sink_kind,
                                        sink_api: ik_cb.sink_api.clone(),
                                        guards: ik_cb.guards,
                                        hops: ik_cb.hops + 1,
                                        sink_func_id: ik_cb.sink_func_id,
                                        sink_line: ik_cb.sink_line,
                                        steps: nst,
                                    });
                                }
                            }
                            for fsink in &cb_sum.field_to_sinks {
                                if fsink.is_arg_offset.is_none() && fsink.hops + 1 < max_hops {
                                    let mut matched_local_cap = false;
                                    for (bname, borigs, bg, bvm, bcm) in &cb_b.captured_facts {
                                        if bname == &fsink.field {
                                            matched_local_cap = true;
                                        }
                                        if bname == &fsink.field {
                                            let probe = SsaValFact {
                                                vuln_class_mask: *bvm,
                                                char_danger_mask: *bcm,
                                                ..Default::default()
                                            };
                                            if !is_sink_blocked_by_profile_or_lock(&probe, fsink.sink_kind, "")
                                                && ((*bg | fsink.guards) & fsink.sink_kind.required_guards()) == 0
                                            {
                                                let mut ns = vec![IrWitnessStep {
                                                    symbol: idx.funcs[cb_b.func_id].symbol.clone(),
                                                    rel_path: f.rel_path.clone(),
                                                    line: *line,
                                                    role: "closure_capture_hop".to_string(),
                                                    detail: format!("captures `{bname}` into closure `{}`", idx.funcs[cb_b.func_id].symbol),
                                                }];
                                                ns.extend(fsink.steps.clone());
                                                for o in borigs {
                                                    if let Origin::IntentExtra(ek) = o {
                                                        if !sum.intent_key_to_sinks.iter().any(|x| x.extra_key == *ek && x.sink_kind == fsink.sink_kind)
                                                            && sum.intent_key_to_sinks.len() < 12
                                                        {
                                                            sum.intent_key_to_sinks.push(IntentKeySinkPath {
                                                                extra_key: ek.clone(),
                                                                sink_kind: fsink.sink_kind,
                                                                sink_api: String::new(),
                                                                guards: *bg | fsink.guards,
                                                                hops: fsink.hops + 1,
                                                                sink_func_id: fsink.sink_func_id,
                                                                sink_line: fsink.sink_line,
                                                                steps: ns.clone(),
                                                            });
                                                        }
                                                    }
                                                    if let Origin::Param(pidx) = o {
                                                        if !sum.param_to_sinks.iter().any(|x| x.param_idx == *pidx && x.sink_kind == fsink.sink_kind)
                                                            && sum.param_to_sinks.len() < 12
                                                        {
                                                            sum.param_to_sinks.push(ParamSinkPath {
                                                                param_idx: *pidx,
                                                                sink_kind: fsink.sink_kind,
                                                                sink_api: String::new(),
                                                                guards: *bg | fsink.guards,
                                                                dst_fixed_cap: None,
                                                                alloc_overflow_scale: None,
                                                                hops: fsink.hops + 1,
                                                                has_partial_phi_guard: false,
                                                                sink_func_id: fsink.sink_func_id,
                                                                sink_line: fsink.sink_line,
                                                                crosses_jni: false,
                                                                steps: ns.clone(),
                                                            });
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    if !matched_local_cap && !fsink.owner_class.is_empty() && sum.field_to_sinks.len() < 8 {
                                        if !sum.field_to_sinks.iter().any(|x| x.is_arg_offset.is_none() && x.owner_class == fsink.owner_class && x.field == fsink.field && x.sink_kind == fsink.sink_kind) {
                                            let mut ns = vec![IrWitnessStep {
                                                symbol: idx.funcs[cb_b.func_id].symbol.clone(),
                                                rel_path: f.rel_path.clone(),
                                                line: *line,
                                                role: "closure_call_hop".to_string(),
                                                detail: format!("spawns closure `{}` reading `{}.{}`", idx.funcs[cb_b.func_id].symbol, fsink.owner_class, fsink.field),
                                            }];
                                            ns.extend(fsink.steps.clone());
                                            sum.field_to_sinks.push(FieldSinkPath {
                                                owner_class: fsink.owner_class.clone(),
                                                field: fsink.field.clone(),
                                                is_arg_offset: None,
                                                sink_kind: fsink.sink_kind,
                                                guards: fsink.guards,
                                                hops: fsink.hops + 1,
                                                sink_func_id: fsink.sink_func_id,
                                                sink_line: fsink.sink_line,
                                                steps: ns,
                                            });
                                        }
                                    }
                                }
                            }
                        }
                    }

                    if callees.is_empty() && !*is_constructor {
                        if let Some((matched_ext_key, ext_spec)) = idx.lookup_external_summary(f, receiver_type_hint, callee_name) {
                            if ext_spec.role == "sink" {
                                if let Some(sk) = parse_sink_kind_name(&ext_spec.sink_kind) {
                                    if let Some(&sav) = args.get(ext_spec.sink_arg) {
                                        let sf = &facts[sav];
                                        if !sf.is_const
                                            && are_atoms_compatible(&sf.taint_atoms, &bb.path_atoms)
                                            && !is_sink_blocked_by_profile_or_lock(sf, sk, &matched_ext_key)
                                            && (sf.guards & sk.required_guards()) == 0
                                        {
                                            let ext_step = vec![IrWitnessStep {
                                                symbol: matched_ext_key.clone(),
                                                rel_path: f.rel_path.clone(),
                                                line: *line,
                                                role: "external_library_sink".to_string(),
                                                detail: format!("external summary sink `{matched_ext_key}`"),
                                            }];
                                            for o in &sf.origins {
                                                match o {
                                                    Origin::Param(pidx) => {
                                                        if !sum.param_to_sinks.iter().any(|x| x.param_idx == *pidx && x.sink_kind == sk)
                                                            && sum.param_to_sinks.len() < 12
                                                        {
                                                            sum.param_to_sinks.push(ParamSinkPath {
                                                                param_idx: *pidx,
                                                                sink_kind: sk,
                                                                sink_api: matched_ext_key.clone(),
                                                                guards: sf.guards,
                                                                dst_fixed_cap: None,
                                                                alloc_overflow_scale: None,
                                                                hops: 0,
                                                                has_partial_phi_guard: sf.has_partial_phi_guard,
                                                                sink_func_id: fid,
                                                                sink_line: *line,
                                                                crosses_jni: false,
                                                                steps: ext_step.clone(),
                                                            });
                                                        }
                                                    }
                                                    Origin::IntentExtra(ek) => {
                                                        if !sum.intent_key_to_sinks.iter().any(|x| x.extra_key == *ek && x.sink_kind == sk)
                                                            && sum.intent_key_to_sinks.len() < 12
                                                        {
                                                            sum.intent_key_to_sinks.push(IntentKeySinkPath {
                                                                extra_key: ek.clone(),
                                                                sink_kind: sk,
                                                                sink_api: matched_ext_key.clone(),
                                                                guards: sf.guards,
                                                                hops: 0,
                                                                sink_func_id: fid,
                                                                sink_line: *line,
                                                                steps: ext_step.clone(),
                                                            });
                                                        }
                                                    }
                                                    Origin::ClassField(cls, fld) => {
                                                        if sum.field_to_sinks.len() < 8 {
                                                            sum.field_to_sinks.push(FieldSinkPath {
                                                                owner_class: cls.clone(),
                                                                field: fld.clone(),
                                                                is_arg_offset: None,
                                                                sink_kind: sk,
                                                                guards: sf.guards,
                                                                hops: 0,
                                                                sink_func_id: fid,
                                                                sink_line: *line,
                                                                steps: ext_step.clone(),
                                                            });
                                                        }
                                                    }
                                                    _ => {}
                                                }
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
                        for fsink in &csum.field_to_sinks {
                            if fsink.is_arg_offset.is_none() && !fsink.owner_class.is_empty() && fsink.hops + 1 < max_hops {
                                if let Some((_, _, ik_name, ik_g)) = new_intent_key_fields
                                    .iter()
                                    .rev()
                                    .find(|(c, fld, _, _)| c == &fsink.owner_class && fld == &fsink.field)
                                    .cloned()
                                    .or_else(|| {
                                        global_intent_key_fields
                                            .get(&(fsink.owner_class.clone(), fsink.field.clone()))
                                            .map(|(k, g)| (fsink.owner_class.clone(), fsink.field.clone(), k.clone(), *g))
                                    })
                                {
                                    if !sum.intent_key_to_sinks.iter().any(|x| x.extra_key == ik_name && x.sink_kind == fsink.sink_kind)
                                        && sum.intent_key_to_sinks.len() < 12
                                    {
                                        let mut ik_steps = vec![IrWitnessStep {
                                            symbol: idx.funcs[cfid].symbol.clone(),
                                            rel_path: f.rel_path.clone(),
                                            line: *line,
                                            role: "field_reader_hop".to_string(),
                                            detail: format!("calls `{}` reading `{}.{}`", idx.funcs[cfid].symbol, fsink.owner_class, fsink.field),
                                        }];
                                        ik_steps.extend(fsink.steps.clone());
                                        sum.intent_key_to_sinks.push(IntentKeySinkPath {
                                            extra_key: ik_name,
                                            sink_kind: fsink.sink_kind,
                                            sink_api: String::new(),
                                            guards: fsink.guards | ik_g,
                                            hops: fsink.hops + 1,
                                            sink_func_id: fsink.sink_func_id,
                                            sink_line: fsink.sink_line,
                                            steps: ik_steps,
                                        });
                                    }
                                }
                            }
                            if fsink.is_arg_offset.is_none() && !fsink.owner_class.is_empty() && fsink.hops + 1 < max_hops && sum.field_to_sinks.len() < 8 {
                                if !sum.field_to_sinks.iter().any(|x| x.is_arg_offset.is_none() && x.owner_class == fsink.owner_class && x.field == fsink.field && x.sink_kind == fsink.sink_kind) {
                                    let mut ns = vec![IrWitnessStep {
                                        symbol: idx.funcs[cfid].symbol.clone(),
                                        rel_path: f.rel_path.clone(),
                                        line: *line,
                                        role: "call_hop".to_string(),
                                        detail: format!("calls `{}` reading `{}.{}`", idx.funcs[cfid].symbol, fsink.owner_class, fsink.field),
                                    }];
                                    ns.extend(fsink.steps.clone());
                                    sum.field_to_sinks.push(FieldSinkPath {
                                        owner_class: fsink.owner_class.clone(),
                                        field: fsink.field.clone(),
                                        is_arg_offset: None,
                                        sink_kind: fsink.sink_kind,
                                        guards: fsink.guards,
                                        hops: fsink.hops + 1,
                                        sink_func_id: fsink.sink_func_id,
                                        sink_line: fsink.sink_line,
                                        steps: ns,
                                    });
                                }
                            }
                            if let Some(bp) = fsink.is_arg_offset {
                                if bp >= arg_shift && fsink.hops + 1 < max_hops {
                                    if let Some(&bv) = args.get(bp - arg_shift) {
                                        let hop_step = IrWitnessStep {
                                            symbol: idx.funcs[cfid].symbol.clone(),
                                            rel_path: f.rel_path.clone(),
                                            line: *line,
                                            role: "struct_offset_hop".to_string(),
                                            detail: format!("passes `{}` into `{}`", fsink.field, idx.funcs[cfid].symbol),
                                        };
                                        let mut next_steps = vec![hop_step];
                                        next_steps.extend(fsink.steps.clone());

                                        if let Some(tainted_origs) = local_arg_offset_taint.get(&(bv, fsink.field.clone())) {
                                            if (fsink.guards & fsink.sink_kind.required_guards()) == 0 {
                                                for o in tainted_origs {
                                                    if let Origin::Param(pidx) = o {
                                                        if !sum.param_to_sinks.iter().any(|x| x.param_idx == *pidx && x.sink_kind == fsink.sink_kind)
                                                            && sum.param_to_sinks.len() < 12
                                                        {
                                                            sum.param_to_sinks.push(ParamSinkPath {
                                                                param_idx: *pidx,
                                                                sink_kind: fsink.sink_kind,
                                                                sink_api: String::new(),
                                                                guards: fsink.guards,
                                                                dst_fixed_cap: None,
                                                                alloc_overflow_scale: None,
                                                                hops: fsink.hops + 1,
                                                                has_partial_phi_guard: false,
                                                                sink_func_id: fsink.sink_func_id,
                                                                sink_line: fsink.sink_line,
                                                                crosses_jni: is_jni_hop,
                                                                steps: next_steps.clone(),
                                                            });
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                        // Also forward `field_to_sinks` upward if `bv` itself is a formal container/struct parameter (`Map m` / `ctx`)!
                                        if (fsink.guards & fsink.sink_kind.required_guards()) == 0 && sum.field_to_sinks.len() < 8 {
                                            for bo in &facts[bv].origins {
                                                if let Origin::Param(caller_base_p) = bo {
                                                    sum.field_to_sinks.push(FieldSinkPath {
                                                        owner_class: String::new(),
                                                        field: fsink.field.clone(),
                                                        is_arg_offset: Some(*caller_base_p),
                                                        sink_kind: fsink.sink_kind,
                                                        guards: fsink.guards,
                                                        hops: fsink.hops + 1,
                                                        sink_func_id: fsink.sink_func_id,
                                                        sink_line: fsink.sink_line,
                                                        steps: next_steps.clone(),
                                                    });
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        for psink in &csum.param_to_sinks {
                            if psink.param_idx < arg_shift || psink.hops + 1 >= max_hops {
                                continue;
                            }
                            let caller_arg_idx = psink.param_idx - arg_shift;
                            let Some(&av) = args.get(caller_arg_idx) else {
                                continue;
                            };
                            let af = &facts[av];
                            if af.is_const || !are_atoms_compatible(&af.taint_atoms, &bb.path_atoms) {
                                continue;
                            }
                            let comb_g = af.guards | psink.guards;
                            let cap_ex = psink
                                .dst_fixed_cap
                                .map(|c| af.has_upper_clamp && af.hi > c as i128)
                                .unwrap_or(false);
                            let ovf_ok = psink
                                .alloc_overflow_scale
                                .map(|(ms, ao)| can_alloc_wrap_32bit(af, ms, ao))
                                .unwrap_or(false);
                            if psink.alloc_overflow_scale.is_some() && !ovf_ok {
                                continue;
                            }
                            if psink.alloc_overflow_scale.is_none()
                                && !cap_ex
                                && is_sink_blocked_by_profile_or_lock(af, psink.sink_kind, &psink.sink_api)
                            {
                                continue;
                            }
                            if psink.alloc_overflow_scale.is_none() && !cap_ex && (comb_g & psink.sink_kind.required_guards()) != 0 {
                                continue;
                            }
                            let hop_step = IrWitnessStep {
                                symbol: idx.funcs[cfid].symbol.clone(),
                                rel_path: f.rel_path.clone(),
                                line: *line,
                                role: if is_jni_hop { "jni_bridge_call" } else { "call_hop" }.to_string(),
                                detail: format!("forwards to `{}`", idx.funcs[cfid].symbol),
                            };
                            let mut next_steps = vec![hop_step];
                            next_steps.extend(psink.steps.clone());

                            for o in &af.origins {
                                match o {
                                    Origin::Param(pidx) => {
                                        if !sum.param_to_sinks.iter().any(|x| x.param_idx == *pidx && x.sink_kind == psink.sink_kind)
                                            && sum.param_to_sinks.len() < 12
                                        {
                                            sum.param_to_sinks.push(ParamSinkPath {
                                                param_idx: *pidx,
                                                sink_kind: psink.sink_kind,
                                                sink_api: psink.sink_api.clone(),
                                                guards: comb_g,
                                                dst_fixed_cap: psink.dst_fixed_cap,
                                                alloc_overflow_scale: psink.alloc_overflow_scale,
                                                hops: psink.hops + 1,
                                                has_partial_phi_guard: af.has_partial_phi_guard || psink.has_partial_phi_guard,
                                                sink_func_id: psink.sink_func_id,
                                                sink_line: psink.sink_line,
                                                crosses_jni: is_jni_hop || psink.crosses_jni,
                                                steps: next_steps.clone(),
                                            });
                                        }
                                    }
                                    Origin::ClassField(cls, fld) => {
                                        if sum.field_to_sinks.len() < 8 {
                                            sum.field_to_sinks.push(FieldSinkPath {
                                                owner_class: cls.clone(),
                                                field: fld.clone(),
                                                is_arg_offset: None,
                                                sink_kind: psink.sink_kind,
                                                guards: comb_g,
                                                hops: psink.hops + 1,
                                                sink_func_id: psink.sink_func_id,
                                                sink_line: psink.sink_line,
                                                steps: next_steps.clone(),
                                            });
                                        }
                                    }
                                    Origin::ArgOffset(base_p, off_fld) => {
                                        if sum.field_to_sinks.len() < 8 {
                                            sum.field_to_sinks.push(FieldSinkPath {
                                                owner_class: String::new(),
                                                field: off_fld.clone(),
                                                is_arg_offset: Some(*base_p),
                                                sink_kind: psink.sink_kind,
                                                guards: comb_g,
                                                hops: psink.hops + 1,
                                                sink_func_id: psink.sink_func_id,
                                                sink_line: psink.sink_line,
                                                steps: next_steps.clone(),
                                            });
                                        }
                                    }
                                    Origin::IntentExtra(ek) => {
                                        if !sum.intent_key_to_sinks.iter().any(|x| x.extra_key == *ek && x.sink_kind == psink.sink_kind)
                                            && sum.intent_key_to_sinks.len() < 12
                                        {
                                            sum.intent_key_to_sinks.push(IntentKeySinkPath {
                                                extra_key: ek.clone(),
                                                sink_kind: psink.sink_kind,
                                                sink_api: psink.sink_api.clone(),
                                                guards: comb_g,
                                                hops: psink.hops + 1,
                                                sink_func_id: psink.sink_func_id,
                                                sink_line: psink.sink_line,
                                                steps: next_steps.clone(),
                                            });
                                        }
                                    }
                                    _ => {}
                                }
                            }
                        }
                        if idx.funcs[cfid].class_name == f.class_name {
                            for ik_c in &csum.intent_key_to_sinks {
                                if ik_c.hops + 1 < max_hops
                                    && !sum.intent_key_to_sinks.iter().any(|x| x.extra_key == ik_c.extra_key && x.sink_kind == ik_c.sink_kind)
                                    && sum.intent_key_to_sinks.len() < 12
                                {
                                    let mut nst = vec![IrWitnessStep {
                                        symbol: idx.funcs[cfid].symbol.clone(),
                                        rel_path: f.rel_path.clone(),
                                        line: *line,
                                        role: "call_hop".to_string(),
                                        detail: format!("calls `{}`", idx.funcs[cfid].symbol),
                                    }];
                                    nst.extend(ik_c.steps.clone());
                                    sum.intent_key_to_sinks.push(IntentKeySinkPath {
                                        extra_key: ik_c.extra_key.clone(),
                                        sink_kind: ik_c.sink_kind,
                                        sink_api: ik_c.sink_api.clone(),
                                        guards: ik_c.guards,
                                        hops: ik_c.hops + 1,
                                        sink_func_id: ik_c.sink_func_id,
                                        sink_line: ik_c.sink_line,
                                        steps: nst,
                                    });
                                }
                            }
                        }
                        for pidisp in &csum.param_to_ipc_dispatches {
                            if pidisp.param_idx >= arg_shift && pidisp.hops + 1 < max_hops {
                                if let Some(&av) = args.get(pidisp.param_idx - arg_shift) {
                                    let af = &facts[av];
                                    if !af.is_const {
                                        let mut nst = vec![IrWitnessStep {
                                            symbol: idx.funcs[cfid].symbol.clone(),
                                            rel_path: f.rel_path.clone(),
                                            line: *line,
                                            role: "call_hop".to_string(),
                                            detail: format!("forwards to `{}` -> IPC `{}`", idx.funcs[cfid].symbol, pidisp.target_cls),
                                        }];
                                        nst.extend(pidisp.steps.clone());
                                        for o in &af.origins {
                                            if let Origin::Param(pidx) = o {
                                                if sum.param_to_ipc_dispatches.len() < 12 {
                                                    sum.param_to_ipc_dispatches.push(ParamIpcDispatch {
                                                        param_idx: *pidx,
                                                        target_cls: pidisp.target_cls.clone(),
                                                        extra_key: pidisp.extra_key.clone(),
                                                        guards: af.guards | pidisp.guards,
                                                        vuln_mask: af.vuln_class_mask & pidisp.vuln_mask,
                                                        char_mask: af.char_danger_mask & pidisp.char_mask,
                                                        url_host_locked: af.str_val.url_host_locked || pidisp.url_host_locked,
                                                        hops: pidisp.hops + 1,
                                                            steps: nst.clone(),
                                                    });
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }

    sum
}

pub(super) fn describe_guard_gap(guards: GuardMask, partial_phi: bool, sink_kind: SinkKind) -> String {
    if partial_phi {
        return "partial_phi_branch_guard_bypass".to_string();
    }
    if matches!(sink_kind, SinkKind::MemCopyLength | SinkKind::MemCopyUnboundedSrc) && (guards & GUARD_LOWER_BOUND) != 0 {
        return "signedness_only_lower_bound_without_upper_cap".to_string();
    }
    "unguarded_ssa_taint_path".to_string()
}

pub(super) fn build_finding(
    entry_fn: &LoweredFunction,
    sink_fn: &LoweredFunction,
    sink_kind: SinkKind,
    sink_line: usize,
    hop_count: usize,
    crosses_jni: bool,
    via_field_or_offset: Option<String>,
    guard_note: String,
    override_vkind: Option<&'static str>,
    witness_chain: Vec<IrWitnessStep>,
) -> IrSsaFinding {
    let violation_kind = if let Some(ov) = override_vkind {
        ov
    } else if crosses_jni {
        "ir_ssa_jni_native_taint_to_sink"
    } else if matches!(sink_kind, SinkKind::MemCopyLength | SinkKind::MemCopyUnboundedSrc | SinkKind::FormatString) {
        "ir_ssa_ida_unbounded_memcpy"
    } else if via_field_or_offset.is_some() {
        "ir_ssa_field_lifecycle_taint_to_sink"
    } else {
        "ir_ssa_multihop_taint_to_sink"
    }
    .to_string();

    IrSsaFinding {
        violation_kind,
        sink_kind,
        sink_signal: sink_kind.signal_name().to_string(),
        entry_symbol: entry_fn.symbol.clone(),
        entry_class: entry_fn.class_name.clone(),
        entry_method: entry_fn.method_name.clone(),
        entry_rel_path: entry_fn.rel_path.clone(),
        entry_start_line: entry_fn.start_line,
        entry_end_line: entry_fn.end_line,
        entry_language: entry_fn.lang.clone(),
        sink_symbol: sink_fn.enclosing_parent.as_ref().map(|p| p.0.clone()).unwrap_or_else(|| sink_fn.symbol.clone()),
        sink_class: sink_fn.class_name.clone(),
        sink_method: sink_fn.enclosing_parent.as_ref().map(|p| p.1.clone()).unwrap_or_else(|| sink_fn.method_name.clone()),
        sink_rel_path: sink_fn.rel_path.clone(),
        sink_start_line: sink_fn.enclosing_parent.as_ref().map(|p| p.2).unwrap_or(sink_fn.start_line),
        sink_end_line: sink_fn.enclosing_parent.as_ref().map(|p| p.3).unwrap_or(sink_fn.end_line),
        sink_line,
        sink_language: sink_fn.lang.clone(),
        hop_count,
        crosses_jni,
        via_field_or_offset,
        guard_note,
        witness_chain,
    }
}

