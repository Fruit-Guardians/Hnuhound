"""Interprocedural call-site dispatch, CHA/RTA/0-CFA resolution, and sink emission for IR-SSA core."""

from __future__ import annotations

import re
from typing import Any

import re
from pathlib import Path
from typing import Any

from ..comparator_kernel import filter_verified_external_summaries
from ..contracts_eig import finalize_py_contracts_and_eig
from ..domain import (
    _PY_CHAR_ALL,
    _PY_CHAR_HTML_JS,
    _PY_CHAR_NAME_MAP,
    _PY_CHAR_PATH_SEP,
    _PY_CHAR_SHELL_META,
    _PY_CHAR_SQL_QUOTE,
    _PY_CHAR_URL_SCHEME_HOST,
    _PY_CONST_RE,
    _PY_JNI_VTABLE_RE,
    _PY_NUMERIC_SRC_APIS,
    _PY_SINK_KIND_SIG,
    _PY_SINK_VULN_BIT,
    _PY_SRC_API_RE,
    _PY_VULN_ALL,
    _PY_VULN_CMD,
    _PY_VULN_INTENT,
    _PY_VULN_NUMERIC_ONLY,
    _PY_VULN_PATH,
    _PY_VULN_SQL,
    _PY_VULN_WEBVIEW,
    _py_describe_taint_profile,
    _py_extract_explicit_cls_target,
    _py_is_locked_http_url_prefix,
    _py_is_sink_blocked_by_profile_or_lock,
    _py_is_strict_alnum_regex,
    _py_lcp,
    _py_lookup_jni_offset,
    _PY_IFLAG_GRANT_ANY_URI,
    _PY_IFLAG_GRANT_READ_URI,
    _PY_IFLAG_PI_IMMUTABLE,
    _PY_IFLAG_PI_MUTABLE,
    _py_flag_clear,
    _py_flag_exact,
    _py_flag_is_immutable,
    _py_flag_join,
    _py_flag_or,
    _py_flag_set_overwrite,
    _py_is_sdk_cond,
    _py_parse_flag_atom,
    _py_req_guards_set,
)
from ..lexer_utils import (
    _PY_FIXED_ARR_RE,
    _PY_SHELL_LIT_RE,
    _find_brace_py,
    _py_atoms_compatible,
    _py_atoms_sat,
    _py_can_alloc_wrap_32,
    _py_clean_java_type,
    _py_extract_cond_atom,
    _py_find_matching_paren,
    _py_matching_outer_parens,
    _py_norm_lit,
    _py_parse_alloc_formula,
    _py_parse_ida_nested_offset,
    _py_parse_int,
    _py_parse_top_call,
    _py_split_top_args,
    _py_type_stride,
)
from ..lowering_index import build_py_ir_index

from .state import FunctionEvalState, SolverSharedState, eval_flag_expr, new_vstate as _new_vstate


def step_call_dispatch(fs: FunctionEvalState, ss: SolverSharedState) -> None:
    """Process indirect calls, Java Intent/PendingIntent checks, and all call-sites on the current line."""
    f = fs.f
    fid = fs.fid
    sweep = fs.sweep
    max_hops = ss.max_hops
    funcs = ss.funcs
    summaries = ss.summaries
    jni_reg_c = ss.jni_reg_c
    call_tok_re = ss.call_tok_re
    _lookup_ext_summary_py = ss.lookup_ext_summary
    _infer_recv_hint_py = ss.infer_recv_hint
    resolve_callees_py = ss.resolve_callees
    known_fqcns_py = ss.known_fqcns_py
    tainted_fields = ss.tainted_fields
    tainted_field_guards = ss.tainted_field_guards
    all_ipc_dispatches_py = ss.all_ipc_dispatches_py
    all_ext_obs_py = ss.all_ext_obs_py
    boundary_contracts_py = ss.boundary_contracts_py
    findings = ss.findings
    sink_map = ss.sink_map

    env = fs.env
    local_types = fs.local_types
    local_constructed = fs.local_constructed
    known_consts = fs.known_consts
    var_access_path = fs.var_access_path
    local_offsets = fs.local_offsets
    local_offset_fns = fs.local_offset_fns
    param_idx_by_name = fs.param_idx_by_name
    ever_tainted = fs.ever_tainted
    verified_fn_guards = fs.verified_fn_guards
    pending_selective_guards = fs.pending_selective_guards
    upcalls_by_line_f = fs.upcalls_by_line_f
    s_p2sinks = fs.s_p2sinks
    s_f2sinks = fs.s_f2sinks
    s_cap2sinks = fs.s_cap2sinks
    s_cb_effects = fs.s_cb_effects
    s_ik2sinks = fs.s_ik2sinks
    s_p2ipc = fs.s_p2ipc

    ln = fs.ln
    st = fs.st
    cur_atoms = fs.cur_atoms
    bb_feasible = fs.bb_feasible

    any_sink = fs.any_sink
    any_tainted_sink = fs.any_tainted_sink
    called_throwing_validator = fs.called_throwing_validator
    saw_benign_picker_py = fs.saw_benign_picker_py
    saw_infeasible_sink = fs.saw_infeasible_sink
    saw_safe_pi_py = fs.saw_safe_pi_py
    saw_tainted_uri_grant_py = fs.saw_tainted_uri_grant_py
    saw_unguarded_taint_sink = fs.saw_unguarded_taint_sink
    saw_vuln_pi_py = fs.saw_vuln_pi_py

    def _eval_flag_expr_py(expr_f: str, in_intent_ctx: bool = False) -> dict[str, Any]:
        return eval_flag_expr(fs, ss, expr_f, in_intent_ctx)

    try:
        indirect_targets_line: list[tuple[int, list[str]]] = []
        if f["lang"] != "java" and st.startswith("(") and ")(" in st:
            # Find split between `(<callee_expr>)` and `(<args>)`
            d_p = 0
            split_idx = -1
            for idx_ch, ch in enumerate(st):
                if ch == "(":
                    d_p += 1
                elif ch == ")":
                    d_p -= 1
                    if d_p == 0:
                        split_idx = idx_ch
                        break
            if split_idx != -1:
                callee_e = st[1:split_idx].strip()
                rest_args = st[split_idx + 1 :].rstrip(";").strip()
                if rest_args.startswith("(") and rest_args.endswith(")"):
                    i_args = _py_split_top_args(rest_args[1:-1])
                    off_ic = _py_parse_ida_nested_offset(callee_e)
                    if off_ic is not None:
                        for tfid in local_offset_fns.get(off_ic, set()):
                            indirect_targets_line.append((tfid, i_args))
                    else:
                        ic_clean = callee_e.lstrip("*").strip().strip("()")
                        if ic_clean in env:
                            for tfid in env[ic_clean]["fn_targets"]:
                                indirect_targets_line.append((tfid, i_args))

        # 8. Check direct, 0-CFA, function-pointer, & multi-hop calls on this line
        call_sites_on_line: list[tuple[bool, str, str, list[str], list[tuple[int, bool]]]] = []
        for tfid_ic, i_args in indirect_targets_line:
            call_sites_on_line.append((False, "", "<indirect>", i_args, [(tfid_ic, False)]))

        for uc_cls, uc_meth, u_args, u_lhs in upcalls_by_line_f.get(ln, ()):
            u_resolved = resolve_callees_py(fid, f"__JNI_UPCALL__:{uc_cls}", uc_meth, False)
            call_sites_on_line.append((False, f"__JNI_UPCALL__:{uc_cls}", uc_meth, u_args, u_resolved))
            if u_lhs and u_resolved:
                for jfid_r, _ in u_resolved:
                    if 0 in summaries[jfid_r]["param_to_ret"] and u_args:
                        for ut in re.findall(r"\b([A-Za-z_]\w*)\b", u_args[0]):
                            if ut in env and not env[ut]["const"]:
                                env[u_lhs] = dict(env[ut])

        for cm_c in call_tok_re.finditer(st):
            is_c = bool(cm_c.group(1))
            cname_c = cm_c.group(1) if is_c else (cm_c.group(3) or "")
            if cname_c in {"if", "for", "while", "switch", "return", "sizeof", "LODWORD"}:
                continue
            lp_i = st.find("(", cm_c.start())
            rp_i = _py_find_matching_paren(st, lp_i)
            cargs = _py_split_top_args(st[lp_i + 1 : rp_i]) if (lp_i != -1 and rp_i > lp_i) else []
            raw_recv = cm_c.group(2) or ""
            if not is_c and raw_recv == "INSTANCE" and cm_c.start() > 1 and st[cm_c.start() - 1] == ".":
                pref_inst = st[: cm_c.start() - 1].strip()
                m_oi = re.search(r"([A-Za-z_$][\w$]*)$", pref_inst)
                if m_oi:
                    raw_recv = m_oi.group(1)
            elif not is_c and not raw_recv and cm_c.start() > 0 and st[cm_c.start() - 1] == ".":
                raw_recv = st[: cm_c.start() - 1].strip()
            recv_c = cm_c.group(1) if is_c else (
                _infer_recv_hint_py(f, raw_recv, local_types) if f["lang"] == "java" else local_types.get(raw_recv, raw_recv)
            )
            resolved = resolve_callees_py(fid, recv_c, "<init>" if is_c else cname_c, is_c)
            if f["lang"] != "java" and not resolved:
                if not raw_recv and cname_c in env and env[cname_c]["fn_targets"]:
                    resolved = [(tf, False) for tf in env[cname_c]["fn_targets"]]
                elif raw_recv and (raw_recv, cname_c) in local_offset_fns:
                    resolved = [(tf, False) for tf in local_offset_fns[(raw_recv, cname_c)]]
            call_sites_on_line.append((is_c, recv_c, cname_c, cargs, resolved))

        # Helper to resolve closure bindings from an argument expression
        def _resolve_arg_closures(expr_c: str) -> list[tuple[int, dict[str, dict[str, Any]]]]:
            out_cb: list[tuple[int, dict[str, dict[str, Any]]]] = []
            for m_cl_a in re.finditer(r"__mk_closure__\((\d+)\)", expr_c):
                cid_a = int(m_cl_a.group(1))
                if 0 <= cid_a < len(funcs):
                    cap_a = {
                        cv: dict(env[cv])
                        for cv in (funcs[cid_a].get("captured_vars") or ())
                        if cv in env and not env[cv]["const"] and env[cv]["origins"]
                    }
                    out_cb.append((cid_a, cap_a))
            for m_mr_a in re.finditer(r'__mk_mref__\("([^"]+)",\s*"([^"]+)"\)', expr_c):
                ml, mf = m_mr_a.group(1), m_mr_a.group(2)
                mh = ml if mf == "<init>" else _infer_recv_hint_py(f, ml, local_types)
                for tid_a, _ in resolve_callees_py(fid, mh, mf, mf == "<init>"):
                    out_cb.append((tid_a, {}))
            ec_t = expr_c.strip()
            if ec_t in env and env[ec_t]["closures"]:
                out_cb.extend(env[ec_t]["closures"])
            return out_cb

        def _emit_finding_for_sink(
            entry_fn: dict[str, Any],
            sink_fid_i: int,
            skind_i: str,
            ssig_i: str,
            sline_i: int,
            hops_i: int,
            cj_i: bool,
            via_f_i: str | None,
            gnote_i: str,
            vkind_i: str,
            wchain_i: list[dict[str, Any]],
        ) -> None:
            sfn_i = funcs[sink_fid_i]
            ep = sfn_i.get("enclosing_parent")
            findings.append(
                {
                    "violation_kind": vkind_i,
                    "sink_kind": skind_i,
                    "sink_signal": ssig_i,
                    "entry_symbol": entry_fn["symbol"],
                    "entry_class": entry_fn["class_name"],
                    "entry_method": entry_fn["method_name"],
                    "entry_rel_path": entry_fn["rel_path"],
                    "entry_start_line": entry_fn["start_line"],
                    "entry_end_line": entry_fn["end_line"],
                    "entry_language": entry_fn["lang"],
                    "sink_symbol": ep[0] if ep else sfn_i["symbol"],
                    "sink_class": sfn_i["class_name"],
                    "sink_method": ep[1] if ep else sfn_i["method_name"],
                    "sink_rel_path": sfn_i["rel_path"],
                    "sink_start_line": ep[2] if ep else sfn_i["start_line"],
                    "sink_end_line": ep[3] if ep else sfn_i["end_line"],
                    "sink_line": sline_i,
                    "sink_language": sfn_i["lang"],
                    "hop_count": hops_i,
                    "crosses_jni": cj_i,
                    "via_field_or_offset": via_f_i,
                    "guard_note": gnote_i,
                    "witness_chain": wchain_i,
                }
            )

        if f["lang"] == "java" and bb_feasible:
            for m_pi in re.finditer(r"\b(PendingIntent|PendingIntentCompat)\.(getActivity|getActivities|getBroadcast|getService|getForegroundService)\s*\(", st):
                pi_cls, pi_m = m_pi.group(1), m_pi.group(2)
                lp_pi = st.find("(", m_pi.start())
                rp_pi = _py_find_matching_paren(st, lp_pi)
                pi_args = _py_split_top_args(st[lp_pi + 1 : rp_pi]) if (lp_pi != -1 and rp_pi > lp_pi) else []
                if len(pi_args) >= 4:
                    any_sink = True
                    i_arg_s, f_arg_s = pi_args[2].strip(), pi_args[3].strip()
                    i_locked = False
                    i_implicit = False
                    if i_arg_s in env:
                        i_locked = bool(env[i_arg_s]["intent_locked"])
                        i_implicit = bool(env[i_arg_s].get("intent_implicit")) or (not i_locked and bool(env[i_arg_s]["origins"]))
                    elif re.search(r"\bIntent\s*\(", i_arg_s):
                        i_locked = bool(_py_extract_explicit_cls_target(i_arg_s))
                        i_implicit = not i_locked
                    else:
                        tc_pi = _py_parse_top_call(i_arg_s)
                        if tc_pi is not None:
                            rh_pi = _infer_recv_hint_py(f, tc_pi[0], local_types)
                            for tf_pi, _ in resolve_callees_py(fid, rh_pi, tc_pi[1], False):
                                if summaries[tf_pi].get("ret_intent_locked"):
                                    i_locked = True
                                if summaries[tf_pi].get("ret_intent_implicit"):
                                    i_implicit = True
                    if pi_cls == "PendingIntentCompat" and len(pi_args) >= 5 and pi_args[-1].strip() in {"true", "false"}:
                        is_imm_py = pi_args[-1].strip() == "false"
                    else:
                        ff_pi = _eval_flag_expr_py(f_arg_s, False)
                        is_imm_py = _py_flag_is_immutable(ff_pi)
                    if is_imm_py or i_locked:
                        saw_safe_pi_py = True
                    elif i_implicit:
                        saw_vuln_pi_py = True
                        any_tainted_sink = True
                        saw_unguarded_taint_sink = True
                        if sweep == 1:
                            _emit_finding_for_sink(
                                f,
                                fid,
                                "intent_redirect",
                                "intent_redirection",
                                ln,
                                1,
                                False,
                                None,
                                "implicit_mutable_pending_intent_bitfield",
                                "implicit_mutable_pending_intent",
                                [
                                    {"symbol": f["symbol"], "rel_path": f["rel_path"], "line": ln, "role": "implicit_intent_init", "detail": "constructs implicit Intent without component/package lock"},
                                    {"symbol": f["symbol"], "rel_path": f["rel_path"], "line": ln, "role": "sink", "detail": f"passes implicit Intent to `{pi_cls}.{pi_m}` without `FLAG_IMMUTABLE`"},
                                ],
                            )

            if "setResult(" in st:
                m_sr = re.search(r"\bsetResult\s*\(", st)
                if m_sr:
                    lp_sr = st.find("(", m_sr.start())
                    rp_sr = _py_find_matching_paren(st, lp_sr)
                    sr_args = _py_split_top_args(st[lp_sr + 1 : rp_sr]) if (lp_sr != -1 and rp_sr > lp_sr) else []
                    if len(sr_args) >= 2:
                        sr_i = sr_args[1].strip()
                        if sr_i in env:
                            iv_st = env[sr_i]
                            ff_sr = iv_st["flag_fact"]
                            cleared_read = bool(ff_sr["cleared"] & _PY_IFLAG_GRANT_READ_URI) and not bool(ff_sr["may"] & _PY_IFLAG_GRANT_READ_URI)
                            has_grant_sr = bool(ff_sr["may"] & _PY_IFLAG_GRANT_ANY_URI) or bool(iv_st["intent_uri_grant"])
                            if iv_st.get("incoming_intent"):
                                if cleared_read:
                                    verified_fn_guards.add("uri_grant_cleared")
                            else:
                                if cleared_read and not has_grant_sr:
                                    verified_fn_guards.add("uri_grant_cleared")
                                has_ext_sr = (not iv_st["const"]) and any(o[0] in {"src", "intent_extra"} for o in iv_st["origins"])
                                if has_grant_sr and not has_ext_sr:
                                    saw_benign_picker_py = True
                                elif has_grant_sr and has_ext_sr and "auth" not in iv_st["guards"]:
                                    saw_tainted_uri_grant_py = True
                                    any_tainted_sink = True
                                    saw_unguarded_taint_sink = True
                                    if sweep == 1:
                                        src_o = next((o for o in iv_st["origins"] if o[0] == "src"), None)
                                        if src_o is not None:
                                            _emit_finding_for_sink(
                                                f,
                                                fid,
                                                "intent_redirect",
                                                "intent_redirection",
                                                ln,
                                                1,
                                                False,
                                                None,
                                                "tainted_uri_grant_redirect_bitfield",
                                                "android_intent_grant_uri_redirect",
                                                [
                                                    {"symbol": f["symbol"], "rel_path": f["rel_path"], "line": src_o[2], "role": "entry_source", "detail": f"untrusted URI/Intent source `{src_o[1]}`"},
                                                    {"symbol": f["symbol"], "rel_path": f["rel_path"], "line": ln, "role": "sink", "detail": "grants URI permission via `setResult` with active `FLAG_GRANT_*_URI_PERMISSION` bitmask"},
                                                ],
                                            )

        for is_c, _recv_c, cname_c, cargs, resolved_targets in call_sites_on_line:
            # Handle closure invocations: direct SAM (`cb.accept(x)`), async executors (`submit`, `execute`, `post`, `runOnUiThread`, `Thread`), collection HOFs (`forEach`, `ifPresent`, `map`, `also`, `let`)
            invoked_cbs: list[tuple[int, dict[str, dict[str, Any]], list[dict[str, Any]]]] = []
            if not is_c and cname_c in {"accept", "apply", "run", "call", "test", "onClick", "invoke", "onSuccess", "onResult"}:
                # Find raw receiver token before `.cname_c(`
                m_sam_r = re.search(rf"\b([A-Za-z_$][\w$]*)\s*\.\s*{re.escape(cname_c)}\s*\(", st)
                sam_rv = m_sam_r.group(1) if m_sam_r else ""
                if sam_rv in param_idx_by_name and bb_feasible:
                    cb_pidx = param_idx_by_name[sam_rv]
                    arg_srcs_cb = []
                    for ca_s in cargs:
                        ca_t = ca_s.strip()
                        if ca_t in param_idx_by_name:
                            arg_srcs_cb.append(("param", param_idx_by_name[ca_t]))
                        elif ca_t in env and env[ca_t]["origins"]:
                            arg_srcs_cb.extend(list(env[ca_t]["origins"]))
                    is_ret_sam = st.startswith("return ") or cname_c in {"apply", "get", "call"}
                    if not any(e["cb_param"] == cb_pidx for e in s_cb_effects):
                        s_cb_effects.append({"cb_param": cb_pidx, "arg_sources": arg_srcs_cb, "flows_to_ret": is_ret_sam})
                if sam_rv in env and env[sam_rv]["closures"]:
                    synth_a = []
                    for ca_s in cargs:
                        ca_t = ca_s.strip()
                        synth_a.append(dict(env[ca_t]) if ca_t in env else _new_vstate(const=bool(_PY_CONST_RE.match(ca_t))))
                    for cb_fid_i, cap_i in env[sam_rv]["closures"]:
                        invoked_cbs.append((cb_fid_i, cap_i, synth_a))
            elif (not is_c and cname_c in {"execute", "submit", "post", "postDelayed", "runOnUiThread", "runAsync", "supplyAsync"}) or (is_c and cname_c == "Thread"):
                if cargs:
                    for cb_fid_i, cap_i in _resolve_arg_closures(cargs[0]):
                        invoked_cbs.append((cb_fid_i, cap_i, []))
            elif not is_c and cname_c in {"forEach", "ifPresent", "map", "flatMap", "also", "let", "subscribe", "doOnNext", "doOnSuccess"} and cargs:
                # Receiver before `.forEach(` provides arg 0
                pos_fe = st.find(f".{cname_c}(")
                fe_pref = st[:pos_fe] if pos_fe != -1 else st
                fe_vs = [env[t] for t in re.findall(r"\b([A-Za-z_$][\w$]*)\b", fe_pref) if t in env and not env[t]["const"] and env[t]["origins"]]
                arg0_st = dict(fe_vs[0]) if fe_vs else _new_vstate()
                for cb_fid_i, cap_i in _resolve_arg_closures(cargs[0]):
                    invoked_cbs.append((cb_fid_i, cap_i, [arg0_st]))

            # Also expand user-defined HOF `callback_effects` on `resolved_targets`!
            for cf_hof, is_j_hof in resolved_targets:
                sh_hof = 2 if is_j_hof else 0
                for cbe in summaries[cf_hof]["callback_effects"]:
                    cbp = cbe["cb_param"] - sh_hof
                    if 0 <= cbp < len(cargs):
                        synth_u = []
                        for asrc in cbe["arg_sources"]:
                            if asrc[0] == "param" and 0 <= (asrc[1] - sh_hof) < len(cargs):
                                ca_u = cargs[asrc[1] - sh_hof].strip()
                                if ca_u in env:
                                    synth_u.append(dict(env[ca_u]))
                                else:
                                    u_origs = set()
                                    u_vm, u_cm = 0, 0
                                    for ut in re.findall(r"\b([A-Za-z_$][\w$]*)\b", ca_u):
                                        if ut in env and not env[ut]["const"] and env[ut]["origins"]:
                                            u_origs |= env[ut]["origins"]
                                            u_vm |= env[ut]["vuln_mask"]
                                            u_cm |= env[ut]["char_mask"]
                                    synth_u.append(_new_vstate(u_origs, vuln_mask=u_vm or _PY_VULN_ALL, char_mask=u_cm or _PY_CHAR_ALL))
                            elif asrc[0] == "src":
                                synth_u.append(_new_vstate({asrc}))
                        for cb_fid_u, cap_u in _resolve_arg_closures(cargs[cbp]):
                            invoked_cbs.append((cb_fid_u, cap_u, synth_u))

            if invoked_cbs and bb_feasible:
                for cb_fid_i, cap_i, cb_args_i in invoked_cbs:
                    cbsum_i = summaries[cb_fid_i]
                    for ik_cb_p in cbsum_i["intent_key_to_sinks"]:
                        if ik_cb_p["hops"] + 1 < max_hops and not any(x["extra_key"] == ik_cb_p["extra_key"] and x["sink_kind"] == ik_cb_p["sink_kind"] for x in s_ik2sinks):
                            step_ik_cb = {"symbol": funcs[cb_fid_i]["symbol"], "rel_path": f["rel_path"], "line": ln, "role": "closure_call_hop", "detail": f"spawns closure `{funcs[cb_fid_i]['symbol']}`"}
                            s_ik2sinks.append({**ik_cb_p, "hops": ik_cb_p["hops"] + 1, "steps": [step_ik_cb, *ik_cb_p["steps"]]})
                    # Throwing validator guards inside invoked callback (`runWithValidator(x, Validator::checkPath)`)
                    for p_ig, gm_cb in cbsum_i["normal_exit_param_guards"].items():
                        if p_ig < len(cb_args_i) and gm_cb and not cur_atoms:
                            origs_m = cb_args_i[p_ig]["origins"]
                            if origs_m:
                                verified_fn_guards |= gm_cb
                                for ek, ev in list(env.items()):
                                    if not ev["const"] and ev["origins"] == origs_m:
                                        env[ek] = {**ev, "guards": set(ev["guards"]) | gm_cb}
                    # 1) Parameter -> sink inside closure/method-ref
                    for ps_cb in cbsum_i["param_to_sinks"]:
                        if ps_cb["param_idx"] >= len(cb_args_i) or ps_cb["hops"] + 1 >= max_hops:
                            continue
                        ast_cb = cb_args_i[ps_cb["param_idx"]]
                        if ast_cb["const"] or not ast_cb["origins"]:
                            continue
                        any_sink = True
                        any_tainted_sink = True
                        if _py_is_sink_blocked_by_profile_or_lock(
                            ast_cb["vuln_mask"],
                            ast_cb["char_mask"],
                            ast_cb["url_host_locked"],
                            ast_cb["intent_locked"],
                            ast_cb["intent_uri_grant"],
                            ps_cb["sink_kind"],
                            ps_cb.get("sink_api", ""),
                        ):
                            if ps_cb["sink_kind"] != "intent_redirect":
                                pending_selective_guards.add({"path_file_io": "path", "web_view_load": "host"}.get(ps_cb["sink_kind"], "escape"))
                            continue
                        if ast_cb["guards"] & _py_req_guards_set(ps_cb["sink_kind"]):
                            continue
                        saw_unguarded_taint_sink = True
                        step_cb = {"symbol": funcs[cb_fid_i]["symbol"], "rel_path": f["rel_path"], "line": ln, "role": "closure_call_hop", "detail": f"invokes closure `{funcs[cb_fid_i]['symbol']}`"}
                        for o in ast_cb["origins"]:
                            if o[0] == "param":
                                s_p2sinks.append({**ps_cb, "param_idx": o[1], "hops": ps_cb["hops"] + 1, "steps": [step_cb, *ps_cb["steps"]]})
                            elif o[0] == "intent_extra":
                                s_ik2sinks.append({**ps_cb, "extra_key": o[1], "guards": set(ast_cb["guards"]), "hops": ps_cb["hops"] + 1, "steps": [step_cb, *ps_cb["steps"]]})
                            elif o[0] == "cap":
                                s_cap2sinks.append({**ps_cb, "cap_var": o[1], "hops": ps_cb["hops"] + 1, "steps": [step_cb, *ps_cb["steps"]]})
                            elif o[0] == "src" and sweep == 1:
                                _emit_finding_for_sink(
                                    f, ps_cb["sink_fid"], ps_cb["sink_kind"], ps_cb["sink_sig"], ps_cb["sink_line"],
                                    ps_cb["hops"] + 1, ps_cb["crosses_jni"], None, "unguarded_ssa_taint_path",
                                    "ir_ssa_multihop_taint_to_sink",
                                    [{"symbol": f["symbol"], "rel_path": f["rel_path"], "line": o[2], "role": "entry_source", "detail": o[1]}, step_cb, *ps_cb["steps"]],
                                )
                    # 2) Captured lexical upvalue -> sink inside closure (`executor.submit(() -> exec(cmd))`)
                    for cs_cb in cbsum_i["captured_to_sinks"]:
                        cap_vname = cs_cb["cap_var"]
                        if cap_vname not in cap_i or cs_cb["hops"] + 1 >= max_hops:
                            continue
                        cst = cap_i[cap_vname]
                        if cst["const"] or not cst["origins"]:
                            continue
                        any_sink = True
                        any_tainted_sink = True
                        if _py_is_sink_blocked_by_profile_or_lock(
                            cst["vuln_mask"],
                            cst["char_mask"],
                            cst["url_host_locked"],
                            cst["intent_locked"],
                            cst["intent_uri_grant"],
                            cs_cb["sink_kind"],
                            cs_cb.get("sink_api", ""),
                        ):
                            if cs_cb["sink_kind"] != "intent_redirect":
                                pending_selective_guards.add({"path_file_io": "path", "web_view_load": "host"}.get(cs_cb["sink_kind"], "escape"))
                            continue
                        if cst["guards"] & _py_req_guards_set(cs_cb["sink_kind"]):
                            continue
                        saw_unguarded_taint_sink = True
                        step_cap = {"symbol": funcs[cb_fid_i]["symbol"], "rel_path": f["rel_path"], "line": ln, "role": "closure_capture_hop", "detail": f"captures `{cap_vname}` into `{funcs[cb_fid_i]['symbol']}`"}
                        for o in cst["origins"]:
                            if o[0] == "param":
                                s_p2sinks.append({**cs_cb, "param_idx": o[1], "hops": cs_cb["hops"] + 1, "steps": [step_cap, *cs_cb["steps"]]})
                            elif o[0] == "intent_extra":
                                s_ik2sinks.append({**cs_cb, "extra_key": o[1], "guards": set(cst["guards"]), "hops": cs_cb["hops"] + 1, "steps": [step_cap, *cs_cb["steps"]]})
                            elif o[0] == "cap":
                                s_cap2sinks.append({**cs_cb, "cap_var": o[1], "hops": cs_cb["hops"] + 1, "steps": [step_cap, *cs_cb["steps"]]})
                            elif o[0] == "src" and sweep == 1:
                                _emit_finding_for_sink(
                                    f, cs_cb["sink_fid"], cs_cb["sink_kind"], cs_cb["sink_sig"], cs_cb["sink_line"],
                                    cs_cb["hops"] + 1, False, None, "unguarded_ssa_taint_path",
                                    "ir_ssa_multihop_taint_to_sink",
                                    [{"symbol": f["symbol"], "rel_path": f["rel_path"], "line": o[2], "role": "entry_source", "detail": o[1]}, step_cap, *cs_cb["steps"]],
                                )

            # Third-party external summary contracts ("sink" / "validator") on unresolved calls
            if not resolved_targets and not invoked_cbs and not is_c:
                ext_hit_c = _lookup_ext_summary_py(f, _recv_c, cname_c)
                if ext_hit_c is not None and bb_feasible:
                    ext_k_c, ext_sp_c = ext_hit_c
                    role_c = str(ext_sp_c.get("role") or "")
                    g_ext_c = {str(g) for g in (ext_sp_c.get("guards") or ()) if g}
                    if role_c == "validator" and g_ext_c:
                        if not cur_atoms and not saw_unguarded_taint_sink:
                            verified_fn_guards |= g_ext_c
                        for ca_v in cargs:
                            for tv_v in re.findall(r"\b([A-Za-z_$][\w$]*)\b", ca_v):
                                if tv_v in env and not env[tv_v]["const"]:
                                    vo_v = set(env[tv_v]["origins"])
                                    env[tv_v] = {**env[tv_v], "guards": set(env[tv_v]["guards"]) | g_ext_c}
                                    if vo_v and not cur_atoms:
                                        for ek_v, ev_v in list(env.items()):
                                            if not ev_v["const"] and ev_v["origins"] == vo_v:
                                                env[ek_v] = {**ev_v, "guards": set(ev_v["guards"]) | g_ext_c}
                        if sweep == 1:
                            boundary_contracts_py.append(
                                {
                                    "contract_kind": "external_library_summary",
                                    "source_symbol": f["symbol"],
                                    "target_symbol": ext_k_c,
                                    "channel_keys": ["arg0"],
                                    "taint_profile": "validated",
                                    "guards_applied": sorted(g_ext_c),
                                    "status": "guarded_by_contract",
                                }
                            )
                    elif role_c == "sink":
                        sk_name_e = str(ext_sp_c.get("sink_kind") or "")
                        s_arg_e = int(ext_sp_c.get("sink_arg") or 0)
                        if sk_name_e in _PY_SINK_KIND_SIG and s_arg_e < len(cargs):
                            sk_e, ssig_e = _PY_SINK_KIND_SIG[sk_name_e]
                            req_gs_e = _py_req_guards_set(sk_e)
                            eo_s: set[Any] = set()
                            eg_s: set[str] = set()
                            evm_s, ecm_s, ehl_s = 0, 0, False
                            for tk_e in re.findall(r"\b([A-Za-z_$][\w$]*)\b", cargs[s_arg_e]):
                                if tk_e in env and not env[tk_e]["const"] and env[tk_e]["origins"]:
                                    eo_s |= env[tk_e]["origins"]
                                    eg_s |= env[tk_e]["guards"]
                                    evm_s |= env[tk_e]["vuln_mask"]
                                    ecm_s |= env[tk_e]["char_mask"]
                                    ehl_s = ehl_s or env[tk_e]["url_host_locked"]
                            if sweep == 1:
                                for tk_sh in re.findall(r"\b([A-Za-z_$][\w$]*)\b", cargs[s_arg_e]):
                                    if tk_sh in env:
                                        for es_h, eo_h, em_h, ea_h in env[tk_sh].get("shadow_ext_calls", set()):
                                            all_ext_obs_py.append(
                                                {
                                                    "ext_symbol": es_h,
                                                    "owner_type": eo_h,
                                                    "method_name": em_h,
                                                    "arity": ea_h,
                                                    "sink_kind": ssig_e,
                                                    "in_branch_guard": False,
                                                }
                                            )
                            if eo_s and not (eg_s & req_gs_e) and not _py_is_sink_blocked_by_profile_or_lock(evm_s, ecm_s, ehl_s, False, False, sk_e, ext_k_c):
                                any_sink = True
                                any_tainted_sink = True
                                saw_unguarded_taint_sink = True
                                ext_step_py = {"symbol": ext_k_c, "rel_path": f["rel_path"], "line": ln, "role": "external_library_sink", "detail": f"external summary sink `{ext_k_c}`"}
                                for o_e in eo_s:
                                    if o_e[0] == "param":
                                        if not any(x["param_idx"] == o_e[1] and x["sink_kind"] == sk_e for x in s_p2sinks):
                                            s_p2sinks.append(
                                                {
                                                    "param_idx": o_e[1],
                                                    "sink_kind": sk_e,
                                                    "sink_sig": ssig_e,
                                                    "sink_api": ext_k_c,
                                                    "hops": 0,
                                                    "sink_fid": fid,
                                                    "sink_line": ln,
                                                    "crosses_jni": False,
                                                    "partial_phi": False,
                                                    "dst_fixed_cap": None,
                                                    "alloc_ovf": None,
                                                    "steps": [ext_step_py],
                                                }
                                            )
                                    elif o_e[0] == "intent_extra":
                                        if not any(x["extra_key"] == o_e[1] and x["sink_kind"] == sk_e for x in s_ik2sinks):
                                            s_ik2sinks.append(
                                                {
                                                    "extra_key": o_e[1],
                                                    "sink_kind": sk_e,
                                                    "sink_sig": ssig_e,
                                                    "sink_api": ext_k_c,
                                                    "guards": set(eg_s),
                                                    "hops": 0,
                                                    "sink_fid": fid,
                                                    "sink_line": ln,
                                                    "steps": [ext_step_py],
                                                }
                                            )
                                if sweep == 1:
                                    boundary_contracts_py.append(
                                        {
                                            "contract_kind": "external_library_summary",
                                            "source_symbol": f["symbol"],
                                            "target_symbol": ext_k_c,
                                            "channel_keys": [f"arg{s_arg_e}"],
                                            "taint_profile": _py_describe_taint_profile(evm_s, ecm_s, ehl_s),
                                            "guards_applied": [],
                                            "status": "violated",
                                        }
                                    )
                                    for o_e in eo_s:
                                        if o_e[0] == "src":
                                            _emit_finding_for_sink(
                                                f, fid, sk_e, ssig_e, ln, 1, False, None, "external_summary_sink",
                                                "ir_ssa_multihop_taint_to_sink",
                                                [
                                                    {"symbol": f["symbol"], "rel_path": f["rel_path"], "line": o_e[2], "role": "entry_source", "detail": o_e[1]},
                                                    ext_step_py,
                                                ],
                                            )
                elif ext_hit_c is None and bb_feasible and sweep == 1 and "=" not in st.split("(", 1)[0]:
                    clean_oh_v = _recv_c.lstrip("_").strip()
                    is_wf_v = bool(clean_oh_v) and bool(re.fullmatch(r"[A-Za-z_$][\w$.:]*", clean_oh_v))
                    imps_v = f.get("imports") or {}
                    ext_fq_v = imps_v.get(clean_oh_v, clean_oh_v) if is_wf_v else ""
                    short_oh_v = ext_fq_v.rsplit(".", 1)[-1].rsplit("::", 1)[-1]
                    is_ui_v = (ext_fq_v in known_fqcns_py) and cname_c in {"getString", "getText", "findViewById", "getResources", "getTheme", "getContext", "requireContext", "requireActivity", "getActivity"}
                    is_zero_v = cname_c in {"equals", "equalsIgnoreCase", "hashCode", "toString", "length", "isEmpty", "size", "get", "put", "add", "addAll", "append", "println", "print", "info", "warn", "debug", "error", "trace", "super", "this", "dispose", "clear", "close", "flush", "findViewById", "getResources", "setVisibility", "setOnClickListener", "setPositiveButton", "setNegativeButton", "setNeutralButton", "setCancelable", "setTitle", "setText", "animate", "printHelp", "addOption", "mainThread", "newThread", "trampoline"}
                    any_t_v = False
                    for ca_chk in [*cargs, _recv_c]:
                        for tk_chk in re.findall(r"\b([A-Za-z_$][\w$]*)\b", ca_chk):
                            if tk_chk in env and not env[tk_chk]["const"] and (env[tk_chk]["origins"] or env[tk_chk].get("shadow_ext_calls")):
                                any_t_v = True
                                break
                    if (
                        any_t_v
                        and ext_fq_v
                        and not _recv_c.startswith("__")
                        and not is_ui_v
                        and not is_zero_v
                        and not ext_fq_v.startswith(("java.", "kotlin.", "android.", "org.slf4j"))
                        and not (ext_fq_v.startswith("javax.") and not ext_fq_v.startswith(("javax.naming", "javax.sql")))
                        and short_oh_v not in {"", "this", "super", "String", "StringBuilder", "Object", "Integer", "Long", "Boolean", "Double", "Float", "Math", "System", "Runtime", "ProcessBuilder", "Thread", "File", "Files", "Paths", "URI", "URL", "Collections", "Arrays", "Objects", "Optional", "Stream", "Intent", "Uri", "Bundle", "Log", "LOG", "logger", "Toast", "Shell", "DigestUtils", "Hex", "Jsoup", "DatabaseUtils", "StringEscapeUtils", "FilenameUtils", "JNIEnv"}
                    ):
                        all_ext_obs_py.append(
                            {
                                "ext_symbol": f"{ext_fq_v}.{cname_c}",
                                "owner_type": ext_fq_v,
                                "method_name": cname_c,
                                "arity": len(cargs),
                                "sink_kind": None,
                                "in_branch_guard": st.startswith("if "),
                            }
                        )

            is_libsu_shell = (
                not is_c
                and cname_c in {"su", "sh", "cmd"}
                and _recv_c.lstrip("_").rsplit(".", 1)[-1] == "Shell"
            )
            if cname_c in {"sprintf", "snprintf"} and len(cargs) >= 3 and bb_feasible:
                dst_sp = cargs[0].strip()
                src_idx_sp = 3 if cname_c == "snprintf" and len(cargs) >= 4 else 2
                if dst_sp in env:
                    sp_o: set[Any] = set()
                    sp_vm, sp_cm = 0, 0
                    sp_g: set[str] = {"upper"} if cname_c == "snprintf" else set()
                    for ca_sp in cargs[src_idx_sp:]:
                        for tk_sp in re.findall(r"\b([A-Za-z_]\w*)\b", ca_sp):
                            if tk_sp in env and not env[tk_sp]["const"] and env[tk_sp]["origins"]:
                                sp_o |= env[tk_sp]["origins"]
                                sp_vm |= env[tk_sp]["vuln_mask"]
                                sp_cm |= env[tk_sp]["char_mask"]
                                sp_g |= env[tk_sp]["guards"]
                    if sp_o:
                        env[dst_sp] = _new_vstate(sp_o, sp_g, vuln_mask=sp_vm, char_mask=sp_cm)

            if cname_c in sink_map or is_libsu_shell:
                any_sink = True
                skind, ssig = ("command_exec", "command_exec") if is_libsu_shell else sink_map[cname_c]
                if cname_c == "ProcessBuilder" and len(cargs) >= 2:
                    cand_t_indices = list(range(len(cargs))) if _PY_SHELL_LIT_RE.match(cargs[0]) else [0]
                elif cname_c == "ProcessBuilder":
                    cand_t_indices = list(range(len(cargs)))
                else:
                    _single_t = (
                        2
                        if skind == "mem_copy_length"
                        else (1 if cname_c in {"strcpy", "sqlite3_exec", "loadDataWithBaseURL"} else (2 if cname_c == "sprintf" else 0))
                    )
                    cand_t_indices = [_single_t] if _single_t < len(cargs) else []
                for t_idx in cand_t_indices:
                    targ_expr = cargs[t_idx]
                    t_origs: set[Any] = set()
                    t_guards: set[str] = set()
                    p_phi = False
                    t_atoms: set[tuple[str, bool, str]] = set()
                    has_any_t_var = False
                    t_has_up = False
                    t_hi = 1 << 62
                    t_lo = -(1 << 62)
                    via_ap_sink: str | None = None
                    t_vuln_mask = 0
                    t_char_mask = 0
                    t_url_locked = False
                    t_intent_locked = bool(
                        re.search(r"\bIntent\s*\([^;\n]*(?:\.class\b|::class\.java\b)", targ_expr)
                        or re.search(r"\.setClass\s*\([^;\n]*(?:\.class\b|::class\.java\b)", targ_expr)
                    )
                    t_intent_uri_grant = "FLAG_GRANT_" in targ_expr
                    m_t_lead = re.match(r'^\s*"([^"]+)"', targ_expr)
                    if m_t_lead and _py_is_locked_http_url_prefix(m_t_lead.group(1)):
                        t_url_locked = True
                    else:
                        lead_t_v = targ_expr.split("+", 1)[0].strip()
                        if lead_t_v in env and env[lead_t_v]["url_host_locked"]:
                            t_url_locked = True

                    # Inline key/index read inside sink argument (`exec(m.get("payload"))`, `exec(arr[0])`)
                    m_in_k = re.match(r'^([A-Za-z_$][\w$]*)\.(get|getOrDefault|getString|optString|getStringExtra)\s*\(\s*"([^"]+)"\s*\)$', targ_expr)
                    m_in_a = re.match(r'^([A-Za-z_$][\w$]*)\s*\[\s*(\d+|"[^"]+")\s*\]$', targ_expr)
                    off_in_p = _py_parse_ida_nested_offset(targ_expr)
                    if m_in_k and (not m_in_k.group(2).endswith("Extra") or m_in_k.group(1) in local_constructed):
                        via_ap_sink = f"key:{m_in_k.group(3)}"
                        t_origs |= local_offsets.get((m_in_k.group(1), via_ap_sink), set())
                        t_vuln_mask = _PY_VULN_ALL
                        t_char_mask = _PY_CHAR_ALL
                        if m_in_k.group(1) in env:
                            for bo in env[m_in_k.group(1)]["origins"]:
                                if bo[0] == "param":
                                    t_origs.add(("offset", bo[1], via_ap_sink))
                    elif m_in_a:
                        via_ap_sink = f"idx:{_py_norm_lit(m_in_a.group(2))}"
                        t_origs |= local_offsets.get((m_in_a.group(1), via_ap_sink), set())
                        t_vuln_mask = _PY_VULN_ALL
                        t_char_mask = _PY_CHAR_ALL
                    elif off_in_p is not None:
                        b_in, o_in = off_in_p
                        if b_in in var_access_path:
                            r_v, p_ap = var_access_path[b_in]
                            if p_ap.count(".") < 2:
                                b_in, o_in = r_v, f"{p_ap}.{o_in}"
                        via_ap_sink = o_in
                        t_origs |= local_offsets.get((b_in, o_in), set())
                        t_vuln_mask = _PY_VULN_ALL
                        t_char_mask = _PY_CHAR_ALL
                        if b_in in env:
                            for bo in env[b_in]["origins"]:
                                if bo[0] == "param":
                                    t_origs.add(("offset", bo[1], o_in))
                    else:
                        t_target_cls = _py_extract_explicit_cls_target(targ_expr)
                        t_extra_slots: dict[str, dict[str, Any]] = {}
                        t_shadow_ext: set[tuple[str, str, str, int]] = set()
                        # Also check inline factory call inside sink arg e.g. `startActivity(InternalWebViewActivity.newIntent(this, uri))`
                        pc_t = _py_parse_top_call(targ_expr)
                        if pc_t is not None:
                            tr_r, tm_r, t_cargs = pc_t
                            th_r = _infer_recv_hint_py(f, tr_r, local_types) if f["lang"] == "java" else tr_r
                            tcands = resolve_callees_py(fid, th_r, tm_r, False)
                            if tcands and all(summaries[cf_t]["ret_intent_locked"] for cf_t, _ in tcands):
                                t_intent_locked = True
                            if tcands and any(summaries[cf_t]["ret_intent_uri_grant"] for cf_t, _ in tcands):
                                t_intent_uri_grant = True
                            if tcands and all(summaries[cf_t]["ret_url_host_locked"] for cf_t, _ in tcands):
                                t_url_locked = True
                            for cf_t, _ in tcands:
                                if summaries[cf_t]["ret_intent_target_cls"]:
                                    t_target_cls = summaries[cf_t]["ret_intent_target_cls"]
                                for sk_ft, slot_ft in summaries[cf_t]["ret_intent_extra_slots"].items():
                                    for o_ft in slot_ft["origins"]:
                                        if o_ft[0] == "param" and o_ft[1] < len(t_cargs):
                                            ca_ft = t_cargs[o_ft[1]]
                                            ft_o: set[Any] = set()
                                            ft_g: set[str] = set(slot_ft["guards"])
                                            ft_vm, ft_cm, ft_hl = 0, 0, bool(slot_ft["url_host_locked"])
                                            for tk_ft in re.findall(r"\b([A-Za-z_$][\w$]*)\b", ca_ft):
                                                if tk_ft in env and not env[tk_ft]["const"] and env[tk_ft]["origins"]:
                                                    ft_o |= env[tk_ft]["origins"]
                                                    ft_g |= env[tk_ft]["guards"]
                                                    ft_vm |= env[tk_ft]["vuln_mask"] & slot_ft["vuln_mask"]
                                                    ft_cm |= env[tk_ft]["char_mask"] & slot_ft["char_mask"]
                                                    ft_hl = ft_hl or env[tk_ft]["url_host_locked"]
                                            if ft_o:
                                                t_extra_slots[sk_ft] = {
                                                    "origins": ft_o,
                                                    "guards": ft_g,
                                                    "vuln_mask": ft_vm,
                                                    "char_mask": ft_cm,
                                                    "url_host_locked": ft_hl,
                                                }
                        for t in re.findall(r"\b([A-Za-z_$][\w$]*)\b", targ_expr):
                            if t in env:
                                if env[t]["intent_locked"] and targ_expr.strip() == t:
                                    t_intent_locked = True
                                if env[t].get("intent_target_cls") and not t_target_cls:
                                    t_target_cls = env[t]["intent_target_cls"]
                                if env[t].get("intent_extra_slots"):
                                    t_extra_slots.update(env[t]["intent_extra_slots"])
                                t_shadow_ext |= env[t].get("shadow_ext_calls", set())
                                if env[t]["intent_uri_grant"]:
                                    t_intent_uri_grant = True
                                if not env[t]["const"] and env[t]["origins"]:
                                    t_origs |= env[t]["origins"]
                                    t_guards |= env[t]["guards"]
                                    t_vuln_mask |= env[t]["vuln_mask"]
                                    t_char_mask |= env[t]["char_mask"]
                                    p_phi |= env[t]["partial_phi"]
                                    if env[t]["has_upper"]:
                                        t_has_up = True
                                        t_hi = env[t]["hi"]
                                        t_lo = env[t]["lo"]
                                    if env[t].get("via_ap") and via_ap_sink is None:
                                        via_ap_sink = env[t]["via_ap"]
                                    if not has_any_t_var:
                                        t_atoms = set(env[t]["atoms"])
                                        has_any_t_var = True
                                    else:
                                        t_atoms &= env[t]["atoms"]
                        # Inline encoder/coercion inside sink argument (`loadData(Html.escapeHtml(x), ...)`)
                        if re.search(r"\b(?:Integer|Long|Short|Byte|Double|Float)\.parse(?:Int|Long|Short|Byte|Double|Float)\s*\(|\.to(?:Int|Long)\s*\(\s*\)|\b(?:atoi|atol|atoll|strtol|strtoul|strtoll|parseBoolean)\s*\(", targ_expr):
                            t_vuln_mask &= _PY_VULN_NUMERIC_ONLY
                            t_char_mask = 0
                        elif "UUID.fromString(" in targ_expr:
                            t_vuln_mask = 0
                            t_char_mask = 0
                        elif re.search(r"\b(?:URLEncoder|Uri)\.encode\s*\(|\bencodeURIComponent\s*\(", targ_expr):
                            t_vuln_mask &= (_PY_VULN_ALL & ~_PY_VULN_PATH & ~_PY_VULN_WEBVIEW)
                            t_char_mask = 0
                        elif re.search(r"\b(?:escapeHtml|escapeHtml4|htmlEncode)\s*\(", targ_expr):
                            t_char_mask &= ~_PY_CHAR_HTML_JS

                    if t_origs and (not bb_feasible or not _py_atoms_compatible(t_atoms, cur_atoms)):
                        saw_infeasible_sink = True
                        continue

                    override_vkind: str | None = None
                    override_gnote: str | None = None
                    dst_cap_for_sum: int | None = None
                    alloc_ovf_for_sum: tuple[int, int] | None = None

                    if skind == "mem_copy_length" and cargs:
                        dst_b = cargs[0].strip()
                        if dst_b in env:
                            bf = env[dst_b]
                            dst_cap_for_sum = bf.get("fixed_buf_cap")
                            if not bf["fixed_buf"] and bf["alloc_by"] and (bf["alloc_by"] & t_origs):
                                aw = bf.get("alloc_wraps")
                                probe_st = {"has_upper": t_has_up, "lo": t_lo, "hi": t_hi, "guards": t_guards}
                                if aw and _py_can_alloc_wrap_32(probe_st, aw[0], aw[1]):
                                    override_vkind = "ir_ssa_integer_overflow_alloc"
                                    override_gnote = f"alloc_size_integer_overflow_wraparound_scale_{aw[0]}_add_{aw[1]}"
                                    alloc_ovf_for_sum = aw
                                else:
                                    continue
                            if dst_cap_for_sum is not None and t_has_up and t_hi > dst_cap_for_sum:
                                override_gnote = f"upper_bound_{t_hi}_exceeds_fixed_buffer_{dst_cap_for_sum}"

                    if bb_feasible and skind == "intent_redirect":
                        _ir_vname = targ_expr.strip()
                        if _ir_vname in env:
                            _ff_ir = env[_ir_vname]["flag_fact"]
                            _clr_r_ir = bool(_ff_ir["cleared"] & _PY_IFLAG_GRANT_READ_URI) and not bool(_ff_ir["may"] & _PY_IFLAG_GRANT_READ_URI)
                            _has_g_ir = bool(_ff_ir["may"] & _PY_IFLAG_GRANT_ANY_URI) or bool(env[_ir_vname]["intent_uri_grant"])
                            if _clr_r_ir and not _has_g_ir:
                                verified_fn_guards.add("uri_grant_cleared")
                            _has_ext_ir = (not env[_ir_vname]["const"]) and any(o[0] in {"src", "intent_extra"} for o in env[_ir_vname]["origins"])
                            if _has_g_ir and not _has_ext_ir and not env[_ir_vname].get("incoming_intent"):
                                saw_benign_picker_py = True
                            elif _has_g_ir and _has_ext_ir and "auth" not in env[_ir_vname]["guards"]:
                                saw_tainted_uri_grant_py = True
                    req_g = {
                        "mem_copy_length": "upper",
                        "mem_copy_unbounded_src": "upper",
                        "path_file_io": "path",
                        "web_view_load": "host",
                        "intent_redirect": "host",
                        "command_exec": "escape",
                        "dlopen_load": "path",
                        "sql_raw": "escape",
                    }.get(skind, "auth")
                    if bb_feasible and skind == "intent_redirect" and locals().get("t_target_cls") and locals().get("t_extra_slots"):
                        step_ipc_s = {
                            "symbol": f["symbol"],
                            "rel_path": f["rel_path"],
                            "line": ln,
                            "role": "ipc_intent_send",
                            "detail": f"dispatches `{cname_c}` -> `{t_target_cls}`",
                        }
                        for ekey_d, slot_d in t_extra_slots.items():
                            for o_d in slot_d["origins"]:
                                if o_d[0] == "param":
                                    s_p2ipc.append(
                                        {
                                            "param_idx": o_d[1],
                                            "target_cls": t_target_cls,
                                            "extra_key": ekey_d,
                                            "guards": set(slot_d["guards"]),
                                            "vuln_mask": slot_d["vuln_mask"],
                                            "char_mask": slot_d["char_mask"],
                                            "url_host_locked": slot_d["url_host_locked"],
                                            "hops": 1,
                                            "steps": [step_ipc_s],
                                        }
                                    )
                                elif o_d[0] == "src" and sweep == 1:
                                    all_ipc_dispatches_py.append(
                                        {
                                            "entry_fid": fid,
                                            "target_cls": t_target_cls,
                                            "extra_key": ekey_d,
                                            "source_label": o_d[1],
                                            "source_line": o_d[2],
                                            "guards": set(slot_d["guards"]),
                                            "vuln_mask": slot_d["vuln_mask"],
                                            "char_mask": slot_d["char_mask"],
                                            "url_host_locked": slot_d["url_host_locked"],
                                            "hops": 1,
                                            "steps": [step_ipc_s],
                                        }
                                    )
                    if sweep == 1 and bb_feasible and locals().get("t_shadow_ext"):
                        for esym_s, eown_s, emeth_s, ear_s in t_shadow_ext:
                            all_ext_obs_py.append(
                                {
                                    "ext_symbol": esym_s,
                                    "owner_type": eown_s,
                                    "method_name": emeth_s,
                                    "arity": ear_s,
                                    "sink_kind": skind,
                                    "in_branch_guard": False,
                                }
                            )
                    if bb_feasible and t_origs:
                        for o_ik_p in t_origs:
                            if o_ik_p[0] == "intent_extra" and not any(x["extra_key"] == o_ik_p[1] and x["sink_kind"] == skind for x in s_ik2sinks):
                                s_ik2sinks.append(
                                    {
                                        "extra_key": o_ik_p[1],
                                        "sink_kind": skind,
                                        "sink_sig": ssig,
                                        "sink_api": cname_c,
                                        "guards": set(t_guards),
                                        "hops": 0,
                                        "sink_fid": fid,
                                        "sink_line": ln,
                                        "steps": [{"symbol": f["symbol"], "rel_path": f["rel_path"], "line": ln, "role": "sink", "detail": f"sink `{cname_c}`"}],
                                    }
                                )
                    if False:
                        for esym_s, eown_s, emeth_s, ear_s in t_shadow_ext:
                            all_ext_obs_py.append(
                                {
                                    "ext_symbol": esym_s,
                                    "owner_type": eown_s,
                                    "method_name": emeth_s,
                                    "arity": ear_s,
                                    "sink_kind": ssig,
                                    "in_branch_guard": False,
                                }
                            )
                    if t_origs:
                        any_tainted_sink = True
                        if not override_vkind and not override_gnote and _py_is_sink_blocked_by_profile_or_lock(
                            t_vuln_mask, t_char_mask, t_url_locked, t_intent_locked, t_intent_uri_grant, skind, cname_c
                        ):
                            if skind != "intent_redirect":
                                pending_selective_guards.add(req_g)
                            continue
                    if t_origs and (override_vkind or override_gnote or not (t_guards & _py_req_guards_set(skind))):
                        saw_unguarded_taint_sink = True
                        for o in t_origs:
                            if o[0] == "param":
                                s_p2sinks.append(
                                    {
                                        "param_idx": o[1],
                                        "sink_kind": skind,
                                        "sink_sig": ssig,
                                        "sink_api": cname_c,
                                        "hops": 0,
                                        "sink_fid": fid,
                                        "sink_line": ln,
                                        "crosses_jni": False,
                                        "partial_phi": p_phi,
                                        "dst_fixed_cap": dst_cap_for_sum,
                                        "alloc_ovf": alloc_ovf_for_sum,
                                        "steps": [{"symbol": f["symbol"], "rel_path": f["rel_path"], "line": ln, "role": "sink", "detail": f"sink `{cname_c}`"}],
                                    }
                                )
                            elif o[0] == "cap":
                                s_cap2sinks.append(
                                    {
                                        "cap_var": o[1],
                                        "sink_kind": skind,
                                        "sink_sig": ssig,
                                        "sink_api": cname_c,
                                        "hops": 0,
                                        "sink_fid": fid,
                                        "sink_line": ln,
                                        "crosses_jni": False,
                                        "partial_phi": p_phi,
                                        "dst_fixed_cap": dst_cap_for_sum,
                                        "alloc_ovf": alloc_ovf_for_sum,
                                        "steps": [{"symbol": f["symbol"], "rel_path": f["rel_path"], "line": ln, "role": "sink", "detail": f"sink `{cname_c}`"}],
                                    }
                                )
                            elif o[0] == "intent_extra":
                                s_ik2sinks.append(
                                    {
                                        "extra_key": o[1],
                                        "sink_kind": skind,
                                        "sink_sig": ssig,
                                        "sink_api": cname_c,
                                        "guards": set(t_guards),
                                        "hops": 0,
                                        "sink_fid": fid,
                                        "sink_line": ln,
                                        "steps": [{"symbol": f["symbol"], "rel_path": f["rel_path"], "line": ln, "role": "sink", "detail": f"sink `{cname_c}`"}],
                                    }
                                )
                            elif o[0] == "offset":
                                s_f2sinks.append(
                                    {
                                        "base_param": o[1],
                                        "field": o[2],
                                        "sink_kind": skind,
                                        "sink_sig": ssig,
                                        "hops": 0,
                                        "sink_fid": fid,
                                        "sink_line": ln,
                                        "steps": [{"symbol": f["symbol"], "rel_path": f["rel_path"], "line": ln, "role": "sink", "detail": f"sink `{cname_c}`"}],
                                    }
                                )
                            elif o[0] == "src" and sweep == 1:
                                via_f = (o[1].split(" -> ")[1] if " -> " in o[1] else None) or via_ap_sink
                                is_jni_e = f["lang"] != "java" and (f["is_jni_export"] or fid in jni_reg_c)
                                gnote = override_gnote or (
                                    "partial_phi_branch_guard_bypass"
                                    if p_phi
                                    else ("signedness_only_lower_bound_without_upper_cap" if "lower" in t_guards else "unguarded_ssa_taint_path")
                                )
                                if via_f or override_vkind or override_gnote or p_phi or "lower" in t_guards or is_jni_e or skind.startswith("mem_copy") or _py_is_locked_http_url_prefix("") is not None:
                                    # Note: preserve pre-v2.11 intra-procedural finding emission criteria (plus closure/direct findings when needed)
                                    if via_f or override_vkind or override_gnote or p_phi or "lower" in t_guards or is_jni_e or skind.startswith("mem_copy"):
                                        vkind = override_vkind or (
                                            "ir_ssa_jni_native_taint_to_sink"
                                            if is_jni_e
                                            else (
                                                "ir_ssa_ida_unbounded_memcpy"
                                                if skind.startswith("mem_copy")
                                                else ("ir_ssa_field_lifecycle_taint_to_sink" if via_f else "ir_ssa_multihop_taint_to_sink")
                                            )
                                        )
                                        _emit_finding_for_sink(
                                            f, fid, skind, ssig, ln, 0, is_jni_e, via_f, gnote, vkind,
                                            [
                                                {"symbol": f["symbol"], "rel_path": f["rel_path"], "line": o[2], "role": "entry_source", "detail": o[1]},
                                                {"symbol": f["symbol"], "rel_path": f["rel_path"], "line": ln, "role": "sink", "detail": cname_c},
                                            ],
                                        )

            if resolved_targets and bb_feasible:
                has_real_chk = any(not funcs[cf_chk].get("is_disabled_noop_stub") for cf_chk, _ in resolved_targets)
                act_targets = [
                    (cf_chk, ij) for cf_chk, ij in resolved_targets
                    if not has_real_chk or not funcs[cf_chk].get("is_disabled_noop_stub")
                ]
                must_post_g: dict[int, set[str]] | None = None
                for cf_chk, is_j_chk in act_targets:
                    sh_chk = 2 if is_j_chk else 0
                    cur_pg: dict[int, set[str]] = {}
                    for p_idx_g, gm_set in summaries[cf_chk]["normal_exit_param_guards"].items():
                        if p_idx_g >= sh_chk and gm_set:
                            cur_pg[p_idx_g - sh_chk] = set(gm_set)
                    if must_post_g is None:
                        must_post_g = cur_pg
                    else:
                        must_post_g = {
                            k_g: (v_g & cur_pg[k_g])
                            for k_g, v_g in must_post_g.items()
                            if k_g in cur_pg and (v_g & cur_pg[k_g])
                        }
                if must_post_g:
                    called_throwing_validator = True
                    for ca_idx, gm_set in must_post_g.items():
                        if ca_idx < len(cargs) and not _PY_CONST_RE.match(cargs[ca_idx]):
                            if not cur_atoms and not saw_unguarded_taint_sink:
                                verified_fn_guards |= gm_set
                            matched_origs: set[Any] = set()
                            for tok_g in re.findall(r"\b([A-Za-z_$][\w$]*)\b", cargs[ca_idx]):
                                if tok_g in env and not env[tok_g]["const"]:
                                    env[tok_g] = {**env[tok_g], "guards": set(env[tok_g]["guards"]) | gm_set}
                                    matched_origs |= env[tok_g]["origins"]
                            if matched_origs and not cur_atoms:
                                for ev_k, ev_v in list(env.items()):
                                    if not ev_v["const"] and ev_v["origins"] == matched_origs:
                                        env[ev_k] = {**ev_v, "guards": set(ev_v["guards"]) | gm_set}

            for cf_c, is_j in resolved_targets:
                sh = 2 if is_j else 0
                if funcs[cf_c]["class_name"] == f["class_name"] and bb_feasible:
                    for ik_c_p in summaries[cf_c]["intent_key_to_sinks"]:
                        if ik_c_p["hops"] + 1 < max_hops and not any(x["extra_key"] == ik_c_p["extra_key"] and x["sink_kind"] == ik_c_p["sink_kind"] for x in s_ik2sinks):
                            step_ik_c = {"symbol": funcs[cf_c]["symbol"], "rel_path": f["rel_path"], "line": ln, "role": "call_hop", "detail": f"calls `{funcs[cf_c]['symbol']}`"}
                            s_ik2sinks.append({**ik_c_p, "hops": ik_c_p["hops"] + 1, "steps": [step_ik_c, *ik_c_p["steps"]]})
                # Compose SVF output-pointer summaries (`extract_pkt(pkt, &cmd_ptr)`)
                if f["lang"] != "java" and bb_feasible:
                    for idx_ca, ca_raw in enumerate(cargs):
                        ca_t = ca_raw.strip()
                        if ca_t.startswith("&") and re.fullmatch(r"[A-Za-z_]\w*", ca_t[1:].strip()):
                            out_var = ca_t[1:].strip()
                            callee_p = idx_ca + sh
                            out_o: set[Any] = set()
                            for dst_p, slbl, sln in summaries[cf_c]["out_param_from_source"]:
                                if dst_p == callee_p:
                                    out_o.add(("src", slbl, sln))
                            for src_p, dst_p in summaries[cf_c]["out_param_from_param"]:
                                if dst_p == callee_p and src_p >= sh and (src_p - sh) < len(cargs):
                                    for st_tok in re.findall(r"\b([A-Za-z_]\w*)\b", cargs[src_p - sh]):
                                        if st_tok in env and not env[st_tok]["const"]:
                                            out_o |= env[st_tok]["origins"]
                            if out_o:
                                ever_tainted.add(out_var)
                                known_consts.pop(out_var, None)
                                env[out_var] = _new_vstate(out_o, atoms=cur_atoms)

                for src_p, base_p, boff, _oln in summaries[cf_c]["param_to_offset"]:
                    if src_p >= sh and base_p >= sh and (src_p - sh) < len(cargs) and (base_p - sh) < len(cargs) and bb_feasible:
                        b_toks = re.findall(r"\b([A-Za-z_]\w*)\b", cargs[base_p - sh])
                        b_arg = b_toks[-1] if b_toks else cargs[base_p - sh]
                        for t in re.findall(r"\b([A-Za-z_]\w*)\b", cargs[src_p - sh]):
                            if t in env and not env[t]["const"]:
                                local_offsets.setdefault((b_arg, boff), set()).update(env[t]["origins"])

                for fs_entry in summaries[cf_c]["field_to_sinks"]:
                    bp = fs_entry["base_param"]
                    if bp >= sh and (bp - sh) < len(cargs) and bb_feasible:
                        b_arg_raw = cargs[bp - sh]
                        b_toks = re.findall(r"\b([A-Za-z_]\w*)\b", b_arg_raw)
                        b_arg = b_toks[-1] if b_toks else b_arg_raw
                        step_fs = {
                            "symbol": funcs[cf_c]["symbol"],
                            "rel_path": f["rel_path"],
                            "line": ln,
                            "role": "struct_offset_hop",
                            "detail": f"passes `{fs_entry['field']}` into `{funcs[cf_c]['symbol']}`",
                        }
                        for o in local_offsets.get((b_arg, fs_entry["field"]), set()):
                            if o[0] == "param":
                                s_p2sinks.append(
                                    {
                                        "param_idx": o[1],
                                        "sink_kind": fs_entry["sink_kind"],
                                        "sink_sig": fs_entry["sink_sig"],
                                        "hops": fs_entry["hops"] + 1,
                                        "sink_fid": fs_entry["sink_fid"],
                                        "sink_line": fs_entry["sink_line"],
                                        "crosses_jni": is_j,
                                        "partial_phi": False,
                                        "dst_fixed_cap": None,
                                        "alloc_ovf": None,
                                        "steps": [step_fs, *fs_entry["steps"]],
                                    }
                                )
                            elif o[0] == "src" and sweep == 1:
                                sfn = funcs[fs_entry["sink_fid"]]
                                findings.append(
                                    {
                                        "violation_kind": "ir_ssa_jni_native_taint_to_sink"
                                        if is_j
                                        else ("ir_ssa_ida_unbounded_memcpy" if fs_entry["sink_kind"].startswith("mem_copy") else "ir_ssa_field_lifecycle_taint_to_sink"),
                                        "sink_kind": fs_entry["sink_kind"],
                                        "sink_signal": fs_entry["sink_sig"],
                                        "entry_symbol": f["symbol"],
                                        "entry_class": f["class_name"],
                                        "entry_method": f["method_name"],
                                        "entry_rel_path": f["rel_path"],
                                        "entry_start_line": f["start_line"],
                                        "entry_end_line": f["end_line"],
                                        "entry_language": f["lang"],
                                        "sink_symbol": sfn["symbol"],
                                        "sink_class": sfn["class_name"],
                                        "sink_method": sfn["method_name"],
                                        "sink_rel_path": sfn["rel_path"],
                                        "sink_start_line": sfn["start_line"],
                                        "sink_end_line": sfn["end_line"],
                                        "sink_line": fs_entry["sink_line"],
                                        "sink_language": sfn["lang"],
                                        "hop_count": fs_entry["hops"] + 1,
                                        "crosses_jni": is_j,
                                        "via_field_or_offset": fs_entry["field"],
                                        "guard_note": "unguarded_struct_offset_flow",
                                        "witness_chain": [
                                            {"symbol": f["symbol"], "rel_path": f["rel_path"], "line": o[2], "role": "entry_source", "detail": o[1]},
                                            step_fs,
                                            *fs_entry["steps"],
                                        ],
                                    }
                                )
                        # Also propagate container/struct carrier parameter upward
                        if b_arg in env:
                            for bo in env[b_arg]["origins"]:
                                if bo[0] == "param":
                                    s_f2sinks.append(
                                        {
                                            "base_param": bo[1],
                                            "field": fs_entry["field"],
                                            "sink_kind": fs_entry["sink_kind"],
                                            "sink_sig": fs_entry["sink_sig"],
                                            "hops": fs_entry["hops"] + 1,
                                            "sink_fid": fs_entry["sink_fid"],
                                            "sink_line": fs_entry["sink_line"],
                                            "steps": [step_fs, *fs_entry["steps"]],
                                        }
                                    )

                # Apply interprocedural throwing coercion masks (`normal_exit_param_masks`)
                if bb_feasible and not cur_atoms and len(resolved_targets) == 1:
                    for p_im, (m_vm, m_cm) in summaries[cf_c]["normal_exit_param_masks"].items():
                        if p_im >= sh and (p_im - sh) < len(cargs):
                            called_throwing_validator = True
                            ca_m = cargs[p_im - sh].strip()
                            if ca_m in env:
                                origs_dm = set(env[ca_m]["origins"])
                                env[ca_m] = {**env[ca_m], "vuln_mask": env[ca_m]["vuln_mask"] & m_vm, "char_mask": env[ca_m]["char_mask"] & m_cm}
                                for ek, ev in list(env.items()):
                                    if not ev["const"] and ev["origins"] == origs_dm:
                                        env[ek] = {**ev, "vuln_mask": ev["vuln_mask"] & m_vm, "char_mask": ev["char_mask"] & m_cm}

                for pidisp in summaries[cf_c]["param_to_ipc_dispatches"]:
                    if pidisp["param_idx"] >= sh and pidisp["hops"] + 1 < max_hops and (pidisp["param_idx"] - sh) < len(cargs) and bb_feasible:
                        ca_ipc = cargs[pidisp["param_idx"] - sh]
                        step_ipc_h = {
                            "symbol": funcs[cf_c]["symbol"],
                            "rel_path": f["rel_path"],
                            "line": ln,
                            "role": "call_hop",
                            "detail": f"calls `{funcs[cf_c]['symbol']}` -> IPC `{pidisp['target_cls']}`",
                        }
                        for tk_ipc in re.findall(r"\b([A-Za-z_$][\w$]*)\b", ca_ipc):
                            if tk_ipc in env and not env[tk_ipc]["const"] and env[tk_ipc]["origins"]:
                                for o_ip in env[tk_ipc]["origins"]:
                                    if o_ip[0] == "param":
                                        s_p2ipc.append(
                                            {
                                                "param_idx": o_ip[1],
                                                "target_cls": pidisp["target_cls"],
                                                "extra_key": pidisp["extra_key"],
                                                "guards": set(env[tk_ipc]["guards"]) | set(pidisp["guards"]),
                                                "vuln_mask": env[tk_ipc]["vuln_mask"] & pidisp["vuln_mask"],
                                                "char_mask": env[tk_ipc]["char_mask"] & pidisp["char_mask"],
                                                "url_host_locked": env[tk_ipc]["url_host_locked"] or pidisp["url_host_locked"],
                                                "hops": pidisp["hops"] + 1,
                                                "steps": [step_ipc_h, *pidisp["steps"]],
                                            }
                                        )
                                    elif o_ip[0] == "src" and sweep == 1:
                                        all_ipc_dispatches_py.append(
                                            {
                                                "entry_fid": fid,
                                                "target_cls": pidisp["target_cls"],
                                                "extra_key": pidisp["extra_key"],
                                                "source_label": o_ip[1],
                                                "source_line": o_ip[2],
                                                "guards": set(env[tk_ipc]["guards"]) | set(pidisp["guards"]),
                                                "vuln_mask": env[tk_ipc]["vuln_mask"] & pidisp["vuln_mask"],
                                                "char_mask": env[tk_ipc]["char_mask"] & pidisp["char_mask"],
                                                "url_host_locked": env[tk_ipc]["url_host_locked"] or pidisp["url_host_locked"],
                                                "hops": pidisp["hops"] + 1,
                                                "steps": [step_ipc_h, *pidisp["steps"]],
                                            }
                                        )

                for ps in summaries[cf_c]["param_to_sinks"]:
                    if ps["param_idx"] < sh or ps["hops"] + 1 >= max_hops or (ps["param_idx"] - sh) >= len(cargs):
                        continue
                    arg_e = cargs[ps["param_idx"] - sh]
                    a_origs: set[Any] = set()
                    a_guards: set[str] = set()
                    p_phi = ps["partial_phi"]
                    a_atoms: set[tuple[str, bool, str]] = set()
                    has_a_var = False
                    a_has_up = False
                    a_hi = 1 << 62
                    a_lo = -(1 << 62)
                    a_vuln_mask = 0
                    a_char_mask = 0
                    a_url_locked = False
                    a_intent_locked = bool(
                        re.search(r"\bIntent\s*\([^;\n]*(?:\.class\b|::class\.java\b)", arg_e)
                        or re.search(r"\.setClass\s*\([^;\n]*(?:\.class\b|::class\.java\b)", arg_e)
                    )
                    a_intent_uri_grant = "FLAG_GRANT_" in arg_e
                    m_a_lead = re.match(r'^\s*"([^"]+)"', arg_e)
                    if m_a_lead and _py_is_locked_http_url_prefix(m_a_lead.group(1)):
                        a_url_locked = True
                    else:
                        lead_a_v = arg_e.split("+", 1)[0].strip()
                        if lead_a_v in env and env[lead_a_v]["url_host_locked"]:
                            a_url_locked = True

                    m_ak = re.match(r'^([A-Za-z_$][\w$]*)\.(get|getOrDefault|getString|optString|getStringExtra)\s*\(\s*"([^"]+)"\s*\)$', arg_e)
                    m_aa = re.match(r'^([A-Za-z_$][\w$]*)\s*\[\s*(\d+|"[^"]+")\s*\]$', arg_e)
                    off_ap = _py_parse_ida_nested_offset(arg_e)
                    if m_ak and (not m_ak.group(2).endswith("Extra") or m_ak.group(1) in local_constructed):
                        a_origs |= local_offsets.get((m_ak.group(1), f"key:{m_ak.group(3)}"), set())
                        a_vuln_mask = _PY_VULN_ALL
                        a_char_mask = _PY_CHAR_ALL
                    elif m_aa:
                        a_origs |= local_offsets.get((m_aa.group(1), f"idx:{_py_norm_lit(m_aa.group(2))}"), set())
                        a_vuln_mask = _PY_VULN_ALL
                        a_char_mask = _PY_CHAR_ALL
                    elif off_ap is not None:
                        b_in, o_in = off_ap
                        if b_in in var_access_path:
                            r_v, p_ap = var_access_path[b_in]
                            if p_ap.count(".") < 2:
                                b_in, o_in = r_v, f"{p_ap}.{o_in}"
                        a_origs |= local_offsets.get((b_in, o_in), set())
                        a_vuln_mask = _PY_VULN_ALL
                        a_char_mask = _PY_CHAR_ALL
                        if b_in in env:
                            for bo in env[b_in]["origins"]:
                                if bo[0] == "param":
                                    a_origs.add(("offset", bo[1], o_in))
                    else:
                        # Evaluate Kotlin `${Callee.fn(x)}` interpolations inside `arg_e`
                        for m_kt_i in re.finditer(r"\$\{([^}]+)\}", arg_e):
                            pc_ki = _py_parse_top_call(m_kt_i.group(1).strip())
                            if pc_ki is not None:
                                kr_r, km_r, kc_args = pc_ki
                                kh_r = _infer_recv_hint_py(f, kr_r, local_types) if f["lang"] == "java" else kr_r
                                for k_cf, _ in resolve_callees_py(fid, kh_r, km_r, False):
                                    for kp_i in summaries[k_cf]["param_to_ret"]:
                                        if kp_i < len(kc_args):
                                            for kt_v in re.findall(r"\b([A-Za-z_$][\w$]*)\b", kc_args[kp_i]):
                                                if kt_v in env and not env[kt_v]["const"] and env[kt_v]["origins"]:
                                                    a_origs |= env[kt_v]["origins"]
                                                    a_guards |= env[kt_v]["guards"] | set(summaries[k_cf]["param_to_ret_guards"].get(kp_i, set()))
                                                    a_vuln_mask |= env[kt_v]["vuln_mask"] & summaries[k_cf]["param_to_ret_vuln"].get(kp_i, _PY_VULN_ALL)
                                                    a_char_mask |= env[kt_v]["char_mask"] & summaries[k_cf]["param_to_ret_char"].get(kp_i, _PY_CHAR_ALL)
                        for t in re.findall(r"\b([A-Za-z_$][\w$]*)\b", arg_e):
                            if t in env:
                                if env[t]["intent_locked"] and arg_e.strip() == t:
                                    a_intent_locked = True
                                if env[t]["intent_uri_grant"]:
                                    a_intent_uri_grant = True
                                if sweep == 1 and bb_feasible and env[t].get("shadow_ext_calls"):
                                    for esym_m, eown_m, emeth_m, ear_m in env[t]["shadow_ext_calls"]:
                                        all_ext_obs_py.append(
                                            {
                                                "ext_symbol": esym_m,
                                                "owner_type": eown_m,
                                                "method_name": emeth_m,
                                                "arity": ear_m,
                                                "sink_kind": ps["sink_sig"],
                                                "in_branch_guard": False,
                                            }
                                        )
                                if not env[t]["const"] and env[t]["origins"]:
                                    a_origs |= env[t]["origins"]
                                    a_guards |= env[t]["guards"]
                                    a_vuln_mask |= env[t]["vuln_mask"]
                                    a_char_mask |= env[t]["char_mask"]
                                    p_phi |= env[t]["partial_phi"]
                                    if env[t]["has_upper"]:
                                        a_has_up = True
                                        a_hi = env[t]["hi"]
                                        a_lo = env[t]["lo"]
                                    if not has_a_var:
                                        a_atoms = set(env[t]["atoms"])
                                        has_a_var = True
                                    else:
                                        a_atoms &= env[t]["atoms"]
                            if (f["class_name"], t) in tainted_fields:
                                sl_tf, swl_tf = tainted_fields[(f["class_name"], t)]
                                a_origs.add(("src", sl_tf, swl_tf))
                                a_guards |= tainted_field_guards.get((f["class_name"], t), set())
                                a_vuln_mask |= _PY_VULN_ALL
                                a_char_mask |= _PY_CHAR_ALL
                        if re.search(r"\b(?:Integer|Long|Short|Byte|Double|Float)\.parse(?:Int|Long|Short|Byte|Double|Float)\s*\(|\.to(?:Int|Long)\s*\(\s*\)|\b(?:atoi|atol|atoll|strtol|strtoul|strtoll|parseBoolean)\s*\(", arg_e):
                            a_vuln_mask &= _PY_VULN_NUMERIC_ONLY
                            a_char_mask = 0
                        elif "UUID.fromString(" in arg_e:
                            a_vuln_mask = 0
                            a_char_mask = 0
                        elif re.search(r"\b(?:URLEncoder|Uri)\.encode\s*\(|\bencodeURIComponent\s*\(", arg_e):
                            a_vuln_mask &= (_PY_VULN_ALL & ~_PY_VULN_PATH & ~_PY_VULN_WEBVIEW)
                            a_char_mask = 0
                        elif re.search(r"\b(?:escapeHtml|escapeHtml4|htmlEncode)\s*\(", arg_e):
                            a_char_mask &= ~_PY_CHAR_HTML_JS

                    if a_origs and (not bb_feasible or not _py_atoms_compatible(a_atoms, cur_atoms)):
                        any_sink = True
                        saw_infeasible_sink = True
                        continue

                    ov_vkind_h: str | None = None
                    ov_gnote_h: str | None = None
                    dcap = ps.get("dst_fixed_cap")
                    aovf = ps.get("alloc_ovf")
                    if aovf:
                        if _py_can_alloc_wrap_32({"has_upper": a_has_up, "lo": a_lo, "hi": a_hi, "guards": a_guards}, aovf[0], aovf[1]):
                            ov_vkind_h = "ir_ssa_integer_overflow_alloc"
                            ov_gnote_h = f"alloc_size_integer_overflow_wraparound_scale_{aovf[0]}_add_{aovf[1]}"
                        else:
                            continue
                    if dcap is not None and a_has_up and a_hi > dcap:
                        ov_gnote_h = f"upper_bound_{a_hi}_exceeds_fixed_buffer_{dcap}"

                    req_g = {
                        "mem_copy_length": "upper",
                        "mem_copy_unbounded_src": "upper",
                        "path_file_io": "path",
                        "web_view_load": "host",
                        "intent_redirect": "host",
                        "command_exec": "escape",
                        "dlopen_load": "path",
                        "sql_raw": "escape",
                    }.get(ps["sink_kind"], "auth")
                    if a_origs:
                        any_sink = True
                        any_tainted_sink = True
                        if not ov_vkind_h and not ov_gnote_h and _py_is_sink_blocked_by_profile_or_lock(
                            a_vuln_mask, a_char_mask, a_url_locked, a_intent_locked, a_intent_uri_grant, ps["sink_kind"], ps.get("sink_api", "")
                        ):
                            if ps["sink_kind"] != "intent_redirect":
                                pending_selective_guards.add(req_g)
                            continue
                    if not ov_vkind_h and not ov_gnote_h and (a_guards & _py_req_guards_set(ps["sink_kind"])):
                        continue
                    if a_origs:
                        saw_unguarded_taint_sink = True
                    step = {
                        "symbol": funcs[cf_c]["symbol"],
                        "rel_path": f["rel_path"],
                        "line": ln,
                        "role": "jni_bridge_call" if is_j else "call_hop",
                        "detail": f"calls `{funcs[cf_c]['symbol']}`",
                    }
                    for o in a_origs:
                        if o[0] == "param":
                            s_p2sinks.append(
                                {
                                    "param_idx": o[1],
                                    "sink_kind": ps["sink_kind"],
                                    "sink_sig": ps["sink_sig"],
                                    "hops": ps["hops"] + 1,
                                    "sink_fid": ps["sink_fid"],
                                    "sink_line": ps["sink_line"],
                                    "crosses_jni": is_j or ps["crosses_jni"],
                                    "partial_phi": p_phi,
                                    "dst_fixed_cap": dcap,
                                    "alloc_ovf": aovf,
                                    "steps": [step, *ps["steps"]],
                                }
                            )
                        elif o[0] == "cap":
                            s_cap2sinks.append(
                                {
                                    "cap_var": o[1],
                                    "sink_kind": ps["sink_kind"],
                                    "sink_sig": ps["sink_sig"],
                                    "sink_api": ps.get("sink_api", ""),
                                    "hops": ps["hops"] + 1,
                                    "sink_fid": ps["sink_fid"],
                                    "sink_line": ps["sink_line"],
                                    "crosses_jni": is_j or ps["crosses_jni"],
                                    "partial_phi": p_phi,
                                    "dst_fixed_cap": dcap,
                                    "alloc_ovf": aovf,
                                    "steps": [step, *ps["steps"]],
                                }
                            )
                        elif o[0] == "intent_extra":
                            s_ik2sinks.append(
                                {
                                    "extra_key": o[1],
                                    "sink_kind": ps["sink_kind"],
                                    "sink_sig": ps["sink_sig"],
                                    "sink_api": ps.get("sink_api", ""),
                                    "guards": set(a_guards),
                                    "hops": ps["hops"] + 1,
                                    "sink_fid": ps["sink_fid"],
                                    "sink_line": ps["sink_line"],
                                    "steps": [step, *ps["steps"]],
                                }
                            )
                        elif o[0] == "offset":
                            s_f2sinks.append(
                                {
                                    "base_param": o[1],
                                    "field": o[2],
                                    "sink_kind": ps["sink_kind"],
                                    "sink_sig": ps["sink_sig"],
                                    "hops": ps["hops"] + 1,
                                    "sink_fid": ps["sink_fid"],
                                    "sink_line": ps["sink_line"],
                                    "steps": [step, *ps["steps"]],
                                }
                            )
                        elif o[0] == "src" and sweep == 1:
                            cj = is_j or ps["crosses_jni"] or (f["lang"] != funcs[cf_c]["lang"])
                            via_f = o[1].split(" -> ")[1] if " -> " in o[1] else None
                            vkind = ov_vkind_h or (
                                "ir_ssa_jni_native_taint_to_sink"
                                if cj
                                else (
                                    "ir_ssa_ida_unbounded_memcpy"
                                    if ps["sink_kind"].startswith("mem_copy")
                                    else ("ir_ssa_field_lifecycle_taint_to_sink" if via_f else "ir_ssa_multihop_taint_to_sink")
                                )
                            )
                            _emit_finding_for_sink(
                                f,
                                ps["sink_fid"],
                                ps["sink_kind"],
                                ps["sink_sig"],
                                ps["sink_line"],
                                ps["hops"] + 1,
                                cj,
                                via_f,
                                ov_gnote_h or ("partial_phi_branch_guard_bypass" if p_phi else "unguarded_ssa_taint_path"),
                                vkind,
                                [
                                    {"symbol": f["symbol"], "rel_path": f["rel_path"], "line": o[2], "role": "entry_source", "detail": o[1]},
                                    step,
                                    *ps["steps"],
                                ],
                            )


    finally:
        fs.any_sink = any_sink
        fs.any_tainted_sink = any_tainted_sink
        fs.called_throwing_validator = called_throwing_validator
        fs.saw_benign_picker_py = saw_benign_picker_py
        fs.saw_infeasible_sink = saw_infeasible_sink
        fs.saw_safe_pi_py = saw_safe_pi_py
        fs.saw_tainted_uri_grant_py = saw_tainted_uri_grant_py
        fs.saw_unguarded_taint_sink = saw_unguarded_taint_sink
        fs.saw_vuln_pi_py = saw_vuln_pi_py
