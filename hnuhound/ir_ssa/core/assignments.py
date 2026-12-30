"""Stores, returns, SSA assignments, and object/container mutators for IR-SSA core."""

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


def step_stores_and_assignments(fs: FunctionEvalState, ss: SolverSharedState) -> bool:
    """Process IDA offset stores, field stores, returns, SSA assignments, and mutators.

    Returns True if the line was fully handled and callers should skip call-site dispatch.
    """
    f = fs.f
    fid = fs.fid
    sweep = fs.sweep
    funcs = ss.funcs
    summaries = ss.summaries
    c_by_name = ss.c_by_name
    call_tok_re = ss.call_tok_re
    _resolve_extra_key_py = ss.resolve_extra_key
    _lookup_ext_summary_py = ss.lookup_ext_summary
    _infer_recv_hint_py = ss.infer_recv_hint
    resolve_callees_py = ss.resolve_callees
    known_fqcns_py = ss.known_fqcns_py
    tainted_fields = ss.tainted_fields
    tainted_field_guards = ss.tainted_field_guards
    intent_key_fields_py = ss.intent_key_fields_py
    all_ext_obs_py = ss.all_ext_obs_py
    boundary_contracts_py = ss.boundary_contracts_py

    env = fs.env
    local_types = fs.local_types
    local_constructed = fs.local_constructed
    known_consts = fs.known_consts
    pts_to = fs.pts_to
    var_access_path = fs.var_access_path
    local_offsets = fs.local_offsets
    local_offset_fns = fs.local_offset_fns
    param_idx_by_name = fs.param_idx_by_name
    ever_tainted = fs.ever_tainted
    overwritten_const = fs.overwritten_const
    derived_from_vars = fs.derived_from_vars
    canonical_path_vars = fs.canonical_path_vars
    checked_non_abs_vars = fs.checked_non_abs_vars
    true_return_guards = fs.true_return_guards
    non_bool_exit_guards = fs.non_bool_exit_guards
    verified_fn_guards = fs.verified_fn_guards
    s_ret_flag_facts = fs.s_ret_flag_facts
    s_ret_flag_or_params = fs.s_ret_flag_or_params
    s_p2r = fs.s_p2r
    s_p2r_guards = fs.s_p2r_guards
    s_p2r_vuln = fs.s_p2r_vuln
    s_p2r_char = fs.s_p2r_char
    s_ret_url_locked_list = fs.s_ret_url_locked_list
    s_ret_intent_locked_list = fs.s_ret_intent_locked_list
    s_ret_closures = fs.s_ret_closures
    s_s2r = fs.s_s2r
    s_ret_types = fs.s_ret_types
    s_pguards = fs.s_pguards
    s_p2f = fs.s_p2f
    s_p2off = fs.s_p2off
    s_out_p2p = fs.s_out_p2p
    s_out_src = fs.s_out_src
    s_cap2ret = fs.s_cap2ret
    s_cb_effects = fs.s_cb_effects
    s_ret_intent_extra_slots = fs.s_ret_intent_extra_slots
    block_stack = fs.block_stack
    switch_var_stack = fs.switch_var_stack
    is_explicitly_unexported_py = fs.is_explicitly_unexported_py
    saw_unguarded_taint_sink = fs.saw_unguarded_taint_sink

    ln = fs.ln
    st = fs.st
    post_cond_depth = fs.post_cond_depth
    cur_atoms = fs.cur_atoms
    bb_feasible = fs.bb_feasible
    _pop_inline = fs.pop_inline

    ended_with_terminal = fs.ended_with_terminal
    has_false_return = fs.has_false_return
    has_throw_exit = fs.has_throw_exit
    s_ret_intent_implicit = fs.s_ret_intent_implicit
    s_ret_intent_target_cls = fs.s_ret_intent_target_cls
    s_ret_uri_grant = fs.s_ret_uri_grant

    def _eval_flag_expr_py(expr_f: str, in_intent_ctx: bool = False) -> dict[str, Any]:
        return eval_flag_expr(fs, ss, expr_f, in_intent_ctx)

    try:
        # 1. Nested or 1-level IDA pointer-offset store `*(_QWORD *)(...) = rhs;`
        if st.startswith("*") and "=" in st and not st.startswith("*(") is False or (st.startswith("*") and "=" in st):
            eq_i = st.find("=")
            if eq_i > 0 and st[eq_i - 1] not in "!<>=" and (eq_i + 1 >= len(st) or st[eq_i + 1] != "="):
                lhs_p = st[:eq_i].strip()
                rhs_p = st[eq_i + 1 :].rstrip(";").strip()
                off_parsed = _py_parse_ida_nested_offset(lhs_p)
                if off_parsed is not None:
                    bvar, boff = off_parsed
                    if bvar in var_access_path:
                        r_v, p_ap = var_access_path[bvar]
                        if p_ap.count(".") < 2:
                            bvar, boff = r_v, f"{p_ap}.{boff}"
                    if _PY_CONST_RE.match(rhs_p):
                        local_offsets.pop((bvar, boff), None)
                    else:
                        origs_r: set[Any] = set()
                        fn_t_r: set[int] = set()
                        for t in re.findall(r"\b([A-Za-z_]\w*)\b", rhs_p):
                            if t in env and not env[t]["const"]:
                                origs_r |= env[t]["origins"]
                                fn_t_r |= env[t]["fn_targets"]
                            elif t in c_by_name:
                                fn_t_r.add(c_by_name[t])
                        if bb_feasible and origs_r:
                            local_offsets.setdefault((bvar, boff), set()).update(origs_r)
                        if fn_t_r:
                            local_offset_fns.setdefault((bvar, boff), set()).update(fn_t_r)
                        if bvar in env and bb_feasible:
                            for bo in env[bvar]["origins"]:
                                if bo[0] == "param":
                                    for ro in origs_r:
                                        if ro[0] == "param":
                                            s_p2off.append((ro[1], bo[1], boff, ln))
                    _pop_inline()
                    return True

                # SVF dereference store `*p = rhs;` (local strong update or formal out-parameter!)
                deref_v = lhs_p[1:].strip().strip("()")
                if re.fullmatch(r"[A-Za-z_]\w*", deref_v):
                    if deref_v in pts_to:
                        targ_v = pts_to[deref_v]
                        if _PY_CONST_RE.match(rhs_p):
                            if targ_v in ever_tainted:
                                overwritten_const.add(targ_v)
                            known_consts[targ_v] = _py_norm_lit(rhs_p)
                            env[targ_v] = _new_vstate(const=True)
                        else:
                            ro_set: set[Any] = set()
                            rg_set: set[str] = set()
                            if _PY_SRC_API_RE.search(rhs_p):
                                ro_set.add(("src", _PY_SRC_API_RE.search(rhs_p).group(1), ln))
                            for t in re.findall(r"\b([A-Za-z_]\w*)\b", rhs_p):
                                if t in env and not env[t]["const"]:
                                    ro_set |= env[t]["origins"]
                                    rg_set |= env[t]["guards"]
                            if ro_set:
                                ever_tainted.add(targ_v)
                            known_consts.pop(targ_v, None)
                            env[targ_v] = _new_vstate(ro_set, rg_set, atoms=cur_atoms if ro_set else set())
                        _pop_inline()
                        return True
                    if deref_v in param_idx_by_name and bb_feasible:
                        out_pidx = param_idx_by_name[deref_v]
                        if _PY_SRC_API_RE.search(rhs_p):
                            s_out_src.append((out_pidx, _PY_SRC_API_RE.search(rhs_p).group(1), ln))
                        for t in re.findall(r"\b([A-Za-z_]\w*)\b", rhs_p):
                            if t in env and not env[t]["const"]:
                                for ro in env[t]["origins"]:
                                    if ro[0] == "param":
                                        s_out_p2p.append((ro[1], out_pidx))
                                    elif ro[0] == "src":
                                        s_out_src.append((out_pidx, ro[1], ro[2]))
                        _pop_inline()
                        return True

        # 2. Array index store `arr[0] = rhs;`
        m_ais = re.match(r"^([A-Za-z_$][\w$]*)\s*\[\s*(\d+|\"[^\"]+\")\s*\]\s*=\s*(.+?);?$", st)
        if m_ais:
            ab, aidx, rhs_s = m_ais.group(1), _py_norm_lit(m_ais.group(2)), m_ais.group(3).strip()
            slot_k = f"idx:{aidx}"
            if _PY_CONST_RE.match(rhs_s):
                local_offsets.pop((ab, slot_k), None)
            elif bb_feasible:
                ro_s: set[Any] = set()
                if _PY_SRC_API_RE.search(rhs_s):
                    ro_s.add(("src", _PY_SRC_API_RE.search(rhs_s).group(1), ln))
                for t in re.findall(r"\b([A-Za-z_$][\w$]*)\b", rhs_s):
                    if t in env and not env[t]["const"]:
                        ro_s |= env[t]["origins"]
                if ro_s:
                    local_offsets.setdefault((ab, slot_k), set()).update(ro_s)
            _pop_inline()
            return True

        # 3. Class field store `this.f = rhs;`
        m_fstore = re.match(r"^(?:this|[A-Za-z_$][\w$]*\.this)\.([A-Za-z_$][\w$]*)\s*=\s*(.+?);?$", st)
        if m_fstore:
            fld_n, rhs_s = m_fstore.group(1), m_fstore.group(2)
            if bb_feasible:
                m_fex_k = re.search(
                    r"\bget(?:String|Int|Long|Short|Byte|Boolean|Float|Double|CharSequence|ByteArray|StringArray|Parcelable|Serializable)Extra\s*\(\s*([^,)]+)",
                    rhs_s,
                )
                if m_fex_k:
                    rk_fex = _resolve_extra_key_py(f["class_name"], m_fex_k.group(1), known_consts)
                    if rk_fex:
                        intent_key_fields_py[(f["class_name"], fld_n)] = (rk_fex, set())
                    if not is_explicitly_unexported_py:
                        m_fsrc = _PY_SRC_API_RE.search(rhs_s)
                        flbl = m_fsrc.group(1) if m_fsrc else "getStringExtra"
                        tainted_fields[(f["class_name"], fld_n)] = (f"{flbl} -> {f['class_name']}.{fld_n}", ln)
                elif re.search(r"\bgetData(?:String)?\s*\(", rhs_s) or "intent.data" in rhs_s or "intent?.data" in rhs_s:
                    intent_key_fields_py[(f["class_name"], fld_n)] = ("__DATA_URI__", set())
                    if not is_explicitly_unexported_py:
                        tainted_fields[(f["class_name"], fld_n)] = (f"getData -> {f['class_name']}.{fld_n}", ln)
                elif _PY_SRC_API_RE.search(rhs_s) and not is_explicitly_unexported_py:
                    flbl2 = _PY_SRC_API_RE.search(rhs_s).group(1)
                    tainted_fields[(f["class_name"], fld_n)] = (f"{flbl2} -> {f['class_name']}.{fld_n}", ln)
                for t in re.findall(r"\b([A-Za-z_$][\w$]*)\b", rhs_s):
                    if t in env:
                        for ro in env[t]["origins"]:
                            if ro[0] == "param":
                                s_p2f.append((ro[1], f["class_name"], fld_n, ln))
                            elif ro[0] == "src":
                                tainted_fields[(f["class_name"], fld_n)] = (f"{ro[1]} -> {f['class_name']}.{fld_n}", ln)
                            elif ro[0] == "intent_extra":
                                intent_key_fields_py[(f["class_name"], fld_n)] = (ro[1], set(env[t]["guards"]))
            _pop_inline()
            return True

        # 4. Throw / Return statements
        if st.startswith("throw "):
            has_throw_exit = True
            if sum(1 for k, _ in block_stack if k == "cond") == 0:
                ended_with_terminal = True
            _pop_inline()
            return True

        if st == "return;" or st.startswith("return "):
            rexpr = "" if st == "return;" else st[7:].rstrip(";").strip()
            if sum(1 for k, _ in block_stack if k == "cond") == 0:
                ended_with_terminal = True
            if bb_feasible:
                snap_g = {
                    pidx_s: set(env.get(pn_s, {}).get("guards", set()))
                    for pidx_s, pn_s in enumerate(f["params"])
                }
                if rexpr == "false":
                    has_false_return = True
                elif rexpr == "true":
                    true_return_guards.append(snap_g)
                else:
                    non_bool_exit_guards.append(snap_g)

                m_rnew = re.search(r"\bnew\s+([A-Za-z_$][\w$]*)\s*\(", rexpr)
                if m_rnew:
                    s_ret_types.add(m_rnew.group(1))
                if ".exists(" in rexpr and ".isFile(" in rexpr and not rexpr.startswith("!") and canonical_path_vars:
                    for cvar_p in canonical_path_vars:
                        for dv_p in ({cvar_p} | derived_from_vars.get(cvar_p, set())):
                            if dv_p in env:
                                for ro in env[dv_p]["origins"]:
                                    if ro[0] == "param":
                                        s_pguards.setdefault(ro[1], set()).add("path")
                is_canon_ret = bool(
                    re.search(r"\b(?:getCanonicalPath|getCanonicalFile|toRealPath|realpath)\b", rexpr)
                    or (
                        ".startsWith(" in rexpr
                        and not rexpr.startswith("!")
                        and any(
                            id_r in canonical_path_vars
                            for id_r in re.findall(r"\b([A-Za-z_$][\w$]*)\b", rexpr.split(".startsWith(", 1)[0])
                        )
                    )
                )
                if is_canon_ret:
                    for t in re.findall(r"\b([A-Za-z_$][\w$]*)\b", rexpr):
                        cand_vs = {t} | derived_from_vars.get(t, set())
                        for cv_n in cand_vs:
                            if cv_n in env:
                                for ro in env[cv_n]["origins"]:
                                    if ro[0] == "param":
                                        if ".startsWith(" in rexpr:
                                            s_pguards.setdefault(ro[1], set()).add("path")
                                        else:
                                            s_p2r_guards.setdefault(ro[1], set()).add("path")
                if (
                    re.search(r"\.(?:equals|equalsIgnoreCase)\s*\(\s*\"(?:https?://)?[A-Za-z0-9.-]+\.[A-Za-z]{2,}[^\"]*\"", rexpr)
                    or re.search(r'\b(?:host|authority)\s*==\s*"(?:https?://)?[A-Za-z0-9.-]+\.[A-Za-z]{2,}[^"]*"', rexpr)
                    or re.search(r"(?:<=|<)\s*(?:0x[0-9A-Fa-f]+|[1-9]\d*)", rexpr)
                ):
                    gk = "host" if ("equals" in rexpr or "==" in rexpr) else "upper"
                    for t in re.findall(r"\b([A-Za-z_$][\w$]*)\b", rexpr):
                        if t in env:
                            for ro in env[t]["origins"]:
                                if ro[0] == "param":
                                    s_pguards.setdefault(ro[1], set()).add(gk)
                if not rexpr.startswith("!"):
                    parsed_rd = _py_parse_top_call(rexpr.split("&&", 1)[0].strip())
                    rd_sites: list[tuple[str, str, list[str]]] = []
                    if parsed_rd is not None:
                        rd_sites.append(parsed_rd)
                    else:
                        for cm_d in call_tok_re.finditer(rexpr):
                            if not cm_d.group(1):
                                lp_d = rexpr.find("(", cm_d.start())
                                rp_d = rexpr.rfind(")")
                                ad = _py_split_top_args(rexpr[lp_d + 1 : rp_d]) if (lp_d != -1 and rp_d > lp_d) else []
                                rd_sites.append((cm_d.group(2) or "", cm_d.group(3) or "", ad))
                    for raw_rd, m_d, args_d in rd_sites:
                        r_d = _infer_recv_hint_py(f, raw_rd, local_types) if f["lang"] == "java" else local_types.get(raw_rd, raw_rd)
                        cands_d = resolve_callees_py(fid, r_d, m_d, False)
                        if cands_d:
                            has_real_d = any(not funcs[cf_d].get("is_disabled_noop_stub") for cf_d, _ in cands_d)
                            act_d = [
                                (cf_d, ij) for cf_d, ij in cands_d
                                if not has_real_d or not funcs[cf_d].get("is_disabled_noop_stub")
                            ]
                            for gp_i in range(len(args_d)):
                                arg_dn = args_d[gp_i].strip()
                                if arg_dn in env:
                                    must_dg: set[str] | None = None
                                    must_rg: set[str] | None = None
                                    any_p2r_d = False
                                    for cf_d, _ in act_d:
                                        gd_here = set(summaries[cf_d]["param_guards"].get(gp_i, set()))
                                        must_dg = gd_here if must_dg is None else (must_dg & gd_here)
                                        if gp_i in summaries[cf_d]["param_to_ret"]:
                                            any_p2r_d = True
                                            rg_here = set(summaries[cf_d]["param_to_ret_guards"].get(gp_i, set()))
                                            must_rg = rg_here if must_rg is None else (must_rg & rg_here)
                                    if must_dg:
                                        for ro in env[arg_dn]["origins"]:
                                            if ro[0] == "param":
                                                s_pguards.setdefault(ro[1], set()).update(must_dg)
                                    if any_p2r_d:
                                        for ro in env[arg_dn]["origins"]:
                                            if ro[0] == "param":
                                                s_p2r.add(ro[1])
                                                if must_rg:
                                                    s_p2r_guards.setdefault(ro[1], set()).update(must_rg)
                m_rx_ret = re.search(r'\.matches\s*\(\s*("[^"]+")\s*\)|Pattern\.matches\s*\(\s*("[^"]+")\s*,\s*([A-Za-z_$][\w$]*)', rexpr)
                if m_rx_ret and not rexpr.startswith("!") and _py_is_strict_alnum_regex(m_rx_ret.group(1) or m_rx_ret.group(2) or ""):
                    has_false_return = True
                    for t_rx in re.findall(r"\b([A-Za-z_$][\w$]*)\b", rexpr):
                        if t_rx in env:
                            for ro in env[t_rx]["origins"]:
                                if ro[0] == "param":
                                    s_pguards.setdefault(ro[1], set()).update({"path", "escape", "host"})

                ret_intent_l = bool(
                    re.search(r"\bIntent\s*\([^;\n]*(?:\.class\b|::class\.java\b)", rexpr)
                    or re.search(r"\.setClass\s*\([^;\n]*(?:\.class\b|::class\.java\b)", rexpr)
                )
                r_ff = _eval_flag_expr_py(rexpr, False)
                s_ret_flag_facts.append(r_ff)
                for t_rf in re.findall(r"\b([A-Za-z_$][\w$]*)\b", rexpr):
                    if t_rf in param_idx_by_name:
                        s_ret_flag_or_params.add(param_idx_by_name[t_rf])
                    if t_rf in env and env[t_rf].get("intent_implicit") and not env[t_rf].get("intent_locked"):
                        s_ret_intent_implicit = True
                if re.search(r"\bIntent\s*\(", rexpr) and not re.search(r"\bIntent\s*\([^;\n]*(?:\.class\b|::class\.java\b)", rexpr):
                    s_ret_intent_implicit = True
                ret_uri_g = bool(r_ff["may"] & _PY_IFLAG_GRANT_ANY_URI) or ("FLAG_GRANT_" in rexpr)
                ret_url_l = False
                m_rlit = re.match(r'^\s*"([^"]+)"', rexpr)
                if m_rlit and _py_is_locked_http_url_prefix(m_rlit.group(1)):
                    ret_url_l = True
                for m_rcl in re.finditer(r"__mk_closure__\((\d+)\)", rexpr):
                    cid_r = int(m_rcl.group(1))
                    if cid_r not in s_ret_closures:
                        s_ret_closures.append(cid_r)

                # Check inline sanitizer/coercion on return expression (`return URLEncoder.encode(x);`, `return Integer.parseInt(x);`)
                ret_vm_override: int | None = None
                ret_cm_clear = 0
                if re.search(r"\b(?:Integer|Long|Short|Byte|Double|Float)\.parse(?:Int|Long|Short|Byte|Double|Float)\s*\(|\.to(?:Int|Long)\s*\(\s*\)|\b(?:atoi|atol|atoll|strtol|strtoul|strtoll|parseBoolean)\s*\(", rexpr):
                    ret_vm_override = _PY_VULN_NUMERIC_ONLY
                    ret_cm_clear = _PY_CHAR_ALL
                elif "UUID.fromString(" in rexpr:
                    ret_vm_override = 0
                    ret_cm_clear = _PY_CHAR_ALL
                elif re.search(r"\b(?:URLEncoder|Uri)\.encode\s*\(|\bencodeURIComponent\s*\(", rexpr):
                    ret_vm_override = _PY_VULN_ALL & ~_PY_VULN_PATH & ~_PY_VULN_WEBVIEW
                    ret_cm_clear = _PY_CHAR_ALL
                elif re.search(r"\b(?:escapeHtml|escapeHtml4|htmlEncode)\s*\(", rexpr):
                    ret_cm_clear = _PY_CHAR_HTML_JS

                if _PY_SRC_API_RE.search(rexpr):
                    s_s2r.append((_PY_SRC_API_RE.search(rexpr).group(1), ln))
                saw_ret_var = False
                for t in re.findall(r"\b([A-Za-z_$][\w$]*)\b", rexpr):
                    if t in local_types:
                        s_ret_types.add(local_types[t])
                    if t in env:
                        saw_ret_var = True
                        if env[t]["intent_locked"]:
                            ret_intent_l = True
                        if env[t]["intent_uri_grant"]:
                            ret_uri_g = True
                        if env[t]["url_host_locked"] and (rexpr.strip().startswith(t) or m_rlit):
                            ret_url_l = True
                        for cb_f, _ in env[t]["closures"]:
                            if cb_f not in s_ret_closures:
                                s_ret_closures.append(cb_f)
                        eff_vm = (env[t]["vuln_mask"] & ret_vm_override) if ret_vm_override is not None else env[t]["vuln_mask"]
                        eff_cm = env[t]["char_mask"] & ~ret_cm_clear
                        for ro in env[t]["origins"]:
                            if ro[0] == "param":
                                if not (ret_intent_l and not ret_uri_g and ".putExtra(" in rexpr and ro[1] > 0):
                                    s_p2r.add(ro[1])
                                s_p2r_vuln[ro[1]] = s_p2r_vuln.get(ro[1], 0) | eff_vm
                                s_p2r_char[ro[1]] = s_p2r_char.get(ro[1], 0) | eff_cm
                                if env[t]["guards"]:
                                    s_p2r_guards.setdefault(ro[1], set()).update(env[t]["guards"])
                            elif ro[0] == "cap":
                                s_cap2ret.append((ro[1], set(env[t]["guards"]), eff_vm, eff_cm))
                            elif ro[0] == "src":
                                s_s2r.append((ro[1], ro[2]))
                if rexpr:
                    r_tcls = _py_extract_explicit_cls_target(rexpr)
                    if not r_tcls:
                        for t_rc in re.findall(r"\b([A-Za-z_$][\w$]*)\b", rexpr):
                            if t_rc in env and env[t_rc].get("intent_target_cls"):
                                r_tcls = env[t_rc]["intent_target_cls"]
                                break
                    if r_tcls:
                        s_ret_intent_target_cls = r_tcls
                    for t_rs in re.findall(r"\b([A-Za-z_$][\w$]*)\b", rexpr):
                        if t_rs in env and env[t_rs].get("intent_extra_slots"):
                            s_ret_intent_extra_slots.update(env[t_rs]["intent_extra_slots"])
                    for m_pe_r in re.finditer(r"\.putExtra\s*\(\s*([^,]+)\s*,\s*([^)]+)\)", rexpr):
                        rk_r = _resolve_extra_key_py(f["class_name"], m_pe_r.group(1), known_consts)
                        rv_e = m_pe_r.group(2).strip()
                        if rk_r and not _PY_CONST_RE.match(rv_e):
                            sl_o: set[Any] = set()
                            sl_g: set[str] = set()
                            sl_vm, sl_cm, sl_hl = 0, 0, False
                            for tr_v in re.findall(r"\b([A-Za-z_$][\w$]*)\b", rv_e):
                                if tr_v in env and not env[tr_v]["const"] and env[tr_v]["origins"]:
                                    sl_o |= env[tr_v]["origins"]
                                    sl_g |= env[tr_v]["guards"]
                                    sl_vm |= env[tr_v]["vuln_mask"]
                                    sl_cm |= env[tr_v]["char_mask"]
                                    sl_hl = sl_hl or env[tr_v]["url_host_locked"]
                            if sl_o:
                                s_ret_intent_extra_slots[rk_r] = {
                                    "origins": sl_o,
                                    "guards": sl_g,
                                    "vuln_mask": sl_vm or _PY_VULN_ALL,
                                    "char_mask": sl_cm or _PY_CHAR_ALL,
                                    "url_host_locked": sl_hl,
                                }
                                for o_sl in sl_o:
                                    if o_sl[0] == "param":
                                        s_p2r.add(o_sl[1])
                    s_ret_url_locked_list.append(ret_url_l)
                    s_ret_intent_locked_list.append(ret_intent_l)
                    s_ret_uri_grant = s_ret_uri_grant or ret_uri_g

        # 5. Assignment `lhs = rhs`
        if "=" in st and not st.startswith(("if", "while", "for", "switch")):
            parts_eq = st.rstrip(";").split("=", 1)
            if len(parts_eq) == 2 and not parts_eq[0].endswith(("!", "<", ">", "=")) and not parts_eq[1].startswith("="):
                lhs_s, rhs_s = parts_eq[0].strip(), parts_eq[1].strip()
                op_plus_eq = lhs_s.endswith("+")
                if op_plus_eq:
                    lhs_s = lhs_s[:-1].strip()
                lhs_clean = re.sub(r"<[^<>]*>", " ", lhs_s).replace("[]", " ")
                lhs_toks = lhs_clean.replace("*", " ").split()
                vname = lhs_toks[-1] if lhs_toks else ""
                if len(lhs_toks) >= 2 and lhs_toks[-2] not in {"val", "var", "const", "final", "unsigned", "signed"}:
                    local_types[vname] = lhs_toks[-2]
                if "uint32_t" in lhs_s or "unsigned int" in lhs_s or "_DWORD" in lhs_s:
                    local_types[vname] = "uint32_t"

                m_new = re.match(r"^new\s+([A-Za-z_$][\w$]*)", rhs_s)
                if m_new:
                    local_types[vname] = m_new.group(1)
                    local_constructed.add(vname)
                    m_new_arr = re.match(r"^new\s+([A-Za-z_$][\w$]*)\s*\[\s*(0x[0-9A-Fa-f]+|\d+)\s*\]$", rhs_s)
                    if m_new_arr:
                        cnt_a = _py_parse_int(m_new_arr.group(2)) or 0
                        env[vname] = _new_vstate(fixed_buf_cap=cnt_a * _py_type_stride(m_new_arr.group(1)))
                        _pop_inline()
                        return True

                # Address-of `pp = &cmd;`
                rhs_nocast = re.sub(r"^\(\s*[^()]+\s*\)\s*", "", rhs_s).strip()
                if rhs_nocast.startswith("&") and re.fullmatch(r"[A-Za-z_]\w*", rhs_nocast[1:].strip()):
                    pts_to[vname] = rhs_nocast[1:].strip()
                    env[vname] = _new_vstate()
                    _pop_inline()
                    return True

                if _PY_CONST_RE.match(rhs_s) and not op_plus_eq:
                    if switch_var_stack and vname in env and env[vname]["origins"]:
                        # Phi-union across sibling `switch` arms preserves taint from earlier `case` arm
                        _pop_inline()
                        return True
                    if vname in ever_tainted and not cur_atoms:
                        overwritten_const.add(vname)
                    norm_c = _py_norm_lit(rhs_s)
                    is_str_c = rhs_s.strip().startswith('"')
                    if not cur_atoms:
                        known_consts[vname] = norm_c
                    env[vname] = _new_vstate(
                        const=True,
                        str_prefix=norm_c if is_str_c else "",
                        url_host_locked=_py_is_locked_http_url_prefix(norm_c) if is_str_c else False,
                    )
                    _pop_inline()
                    return True

                known_consts.pop(vname, None)
                deps_rhs: set[str] = set()
                for id_d in re.findall(r"\b([A-Za-z_$][\w$]*)\b", rhs_s):
                    if id_d in env and id_d != vname:
                        deps_rhs.add(id_d)
                    for sd_d in derived_from_vars.get(id_d, ()):
                        if sd_d != vname:
                            deps_rhs.add(sd_d)
                if deps_rhs:
                    derived_from_vars[vname] = deps_rhs
                else:
                    derived_from_vars.pop(vname, None)
                if (
                    re.search(r"\b(?:getCanonicalPath|getCanonicalFile|toRealPath|realpath|CanonicalizePath)\b", rhs_s)
                    or (".toAbsolutePath(" in rhs_s and ".normalize(" in rhs_s)
                    or (".normalize(" in rhs_s and any((d in canonical_path_vars or d in checked_non_abs_vars) for d in deps_rhs))
                ):
                    canonical_path_vars.add(vname)
                else:
                    canonical_path_vars.discard(vname)
                new_origs: set[Any] = set()
                new_guards: set[str] = set()
                alloc_by: set[Any] = set()
                alloc_wraps: tuple[int, int] | None = None
                p_phi = False
                fn_targs: set[int] = set()
                new_closures: list[tuple[int, dict[str, dict[str, Any]]]] = []
                via_ap: str | None = None
                v_lo, v_hi, v_has_up = -(1 << 62), (1 << 62), False
                new_vuln_mask = 0
                is_hof_rhs = False
                new_char_mask = 0
                new_str_prefix = ""
                new_url_locked = False
                new_intent_target_cls = _py_extract_explicit_cls_target(rhs_s) if ("Intent" in rhs_s or ".setClass(" in rhs_s) else ""
                new_intent_extra_slots: dict[str, dict[str, Any]] = {}
                new_shadow_ext: set[tuple[str, str, str, int]] = set()
                new_intent_locked = bool(new_intent_target_cls) or bool(
                    re.search(r"\bIntent\s*\([^;\n]*(?:\.class\b|::class\.java\b)", rhs_s)
                    or re.search(r"\.setClass\s*\([^;\n]*(?:\.class\b|::class\.java\b)", rhs_s)
                    or re.search(r"\.setPackage\s*\(", rhs_s)
                )
                is_intent_ctor_rhs = bool(re.match(r"^(?:new\s+)?Intent\s*\(", rhs_s.strip()))
                new_intent_implicit = is_intent_ctor_rhs and not new_intent_locked
                new_incoming_intent = bool(re.match(r"^(?:(?:this|getActivity\(\)|requireActivity\(\))\.)?getIntent\s*\(\s*\)$", rhs_s.strip()))
                new_flag_fact = _eval_flag_expr_py(rhs_s, False)
                new_intent_uri_grant = bool(new_flag_fact["may"] & _PY_IFLAG_GRANT_ANY_URI) or ("FLAG_GRANT_" in rhs_s)
                taint_atoms: set[tuple[str, bool, str]] = set(cur_atoms) if bb_feasible else {("__DEAD__", True, "1")}
                prev_branch_state = env.get(vname) if (post_cond_depth > 0 and vname in env and not op_plus_eq) else None

                # Ternary `cond ? a : b`
                ternary_both_arms: tuple[str, str] | None = None
                if "?" in rhs_s and ":" in rhs_s:
                    q_i = rhs_s.find("?")
                    c_i = rhs_s.rfind(":")
                    if 0 < q_i < c_i:
                        c_part, t_part, f_part = rhs_s[:q_i].strip(), rhs_s[q_i + 1 : c_i].strip(), rhs_s[c_i + 1 :].strip()
                        c_atom = _py_extract_cond_atom(c_part, known_consts)
                        if c_atom == ("__DEAD__", True, "1"):
                            rhs_s = f_part
                        elif c_atom is None and c_part.strip() in known_consts and known_consts[c_part.strip()] == "true":
                            rhs_s = t_part
                        else:
                            ternary_both_arms = (t_part, f_part)

                # Detect URL host-locked prefix on left-hand side of concatenation (`"https://api.acme.com/v1/" + id` or `baseUrl + id`)
                if ternary_both_arms is not None:
                    def _arm_url_locked(arm_s: str) -> tuple[str, bool]:
                        am = re.match(r'^\s*"([^"]+)"', arm_s)
                        if am:
                            return (am.group(1)[:48], _py_is_locked_http_url_prefix(am.group(1)))
                        av = arm_s.split("+", 1)[0].strip()
                        if av in env:
                            return (env[av]["str_prefix"], bool(env[av]["url_host_locked"]))
                        return ("", False)
                    p1, l1 = _arm_url_locked(ternary_both_arms[0])
                    p2, l2 = _arm_url_locked(ternary_both_arms[1])
                    new_str_prefix = _py_lcp(p1, p2)
                    new_url_locked = (l1 and l2) or _py_is_locked_http_url_prefix(new_str_prefix)
                else:
                    m_lead_str = re.match(r'^\s*"([^"]+)"', rhs_s)
                    if m_lead_str:
                        new_str_prefix = m_lead_str.group(1)[:48]
                        new_url_locked = _py_is_locked_http_url_prefix(m_lead_str.group(1))
                    elif op_plus_eq and vname in env:
                        new_str_prefix = env[vname]["str_prefix"]
                        new_url_locked = bool(env[vname]["url_host_locked"])
                    else:
                        lead_tok = rhs_s.split("+", 1)[0].strip()
                        if lead_tok in env and env[lead_tok]["url_host_locked"]:
                            new_str_prefix = env[lead_tok]["str_prefix"]
                            new_url_locked = True

                # Check closure construction `__mk_closure__(fid)` & method references `__mk_mref__(lhs, fn)`
                for m_cl_r in re.finditer(r"__mk_closure__\((\d+)\)", rhs_s):
                    cid_r = int(m_cl_r.group(1))
                    if 0 <= cid_r < len(funcs):
                        cap_snap = {
                            cv: dict(env[cv])
                            for cv in (funcs[cid_r].get("captured_vars") or ())
                            if cv in env and not env[cv]["const"] and env[cv]["origins"]
                        }
                        new_closures.append((cid_r, cap_snap))
                for m_mr_r in re.finditer(r'__mk_mref__\("([^"]+)",\s*"([^"]+)"\)', rhs_s):
                    mr_lhs, mr_fn = m_mr_r.group(1), m_mr_r.group(2)
                    is_ctor_mr = mr_fn == "<init>"
                    mr_hint = mr_lhs if is_ctor_mr else _infer_recv_hint_py(f, mr_lhs, local_types)
                    for tid_m, _ in resolve_callees_py(fid, mr_hint, mr_fn, is_ctor_mr):
                        new_closures.append((tid_m, {}))

                # Function-pointer symbol assignment `fp = sub_sink;`
                if f["lang"] != "java" and rhs_nocast in c_by_name:
                    fn_targs.add(c_by_name[rhs_nocast])

                # Dereference load `x = *p;`
                if rhs_nocast.startswith("*") and re.fullmatch(r"[A-Za-z_]\w*", rhs_nocast[1:].strip()):
                    pt_var = pts_to.get(rhs_nocast[1:].strip())
                    if pt_var and pt_var in env:
                        st_pt = env[pt_var]
                        env[vname] = dict(st_pt, origins=set(st_pt["origins"]), guards=set(st_pt["guards"]), atoms=set(st_pt["atoms"]))
                        _pop_inline()
                        return True

                # Key-sensitive container read `m.get("payload")` / `b.getString("payload")` / local `intent.getStringExtra("k")`
                m_kget = re.match(
                    r'^([A-Za-z_$][\w$]*)\.(get|getOrDefault|getString|optString|getStringExtra|getIntExtra|getLongExtra)\s*\(\s*"([^"]+)"',
                    rhs_s,
                )
                handled_slot_read = False
                if m_kget:
                    r_var, m_api, k_str = m_kget.group(1), m_kget.group(2), m_kget.group(3)
                    if not m_api.endswith("Extra") or r_var in local_constructed:
                        handled_slot_read = True
                        slot_f = f"key:{k_str}"
                        via_ap = slot_f
                        new_origs |= local_offsets.get((r_var, slot_f), set())
                        if r_var in env:
                            for bo in env[r_var]["origins"]:
                                if bo[0] == "param":
                                    new_origs.add(("offset", bo[1], slot_f))

                # Array index read `arr[0]`
                m_aget = re.match(r'^([A-Za-z_$][\w$]*)\s*\[\s*(\d+|"[^"]+")\s*\]$', rhs_s)
                if m_aget and not handled_slot_read:
                    r_var, idx_s = m_aget.group(1), _py_norm_lit(m_aget.group(2))
                    handled_slot_read = True
                    slot_f = f"idx:{idx_s}"
                    via_ap = slot_f
                    new_origs |= local_offsets.get((r_var, slot_f), set())
                    if r_var in env:
                        for bo in env[r_var]["origins"]:
                            if bo[0] == "param":
                                new_origs.add(("offset", bo[1], slot_f))

                # Nested or single IDA pointer offset load `*(_QWORD *)(...)`
                off_load = _py_parse_ida_nested_offset(rhs_s) if not handled_slot_read else None
                if off_load is not None:
                    handled_slot_read = True
                    b_n, b_o = off_load
                    if b_n in var_access_path:
                        r_v, p_ap = var_access_path[b_n]
                        if p_ap.count(".") < 2:
                            b_n, b_o = r_v, f"{p_ap}.{b_o}"
                    var_access_path[vname] = (b_n, b_o)
                    via_ap = b_o
                    new_origs |= local_offsets.get((b_n, b_o), set())
                    fn_targs |= local_offset_fns.get((b_n, b_o), set())
                    if b_n in env:
                        for bo in env[b_n]["origins"]:
                            if bo[0] == "param":
                                new_origs.add(("offset", bo[1], b_o))

                if not handled_slot_read:
                    mv = _PY_JNI_VTABLE_RE.search(rhs_s)
                    if mv:
                        off_i = int(mv.group(3), 0)
                        japi = _py_lookup_jni_offset(
                            off_i,
                            mv.group(1) in {"_DWORD", "int"},
                            mv.group(1) in {"_QWORD", "long"} or "LL" in rhs_s,
                        )
                        vargs = _py_split_top_args(mv.group(4))
                        if japi and len(vargs) >= 2 and vargs[1] in env:
                            new_origs |= env[vargs[1]]["origins"]
                            new_guards |= env[vargs[1]]["guards"]

                    if _PY_SRC_API_RE.search(rhs_s) or "intent.data" in rhs_s or "intent?.data" in rhs_s:
                        m_src_a = _PY_SRC_API_RE.search(rhs_s)
                        lbl = m_src_a.group(1) if m_src_a else "intent.data"
                        if bb_feasible:
                            m_ex_k = re.search(
                                r"\bget(?:String|Int|Long|Short|Byte|Boolean|Float|Double|CharSequence|ByteArray|StringArray|Parcelable|Serializable)Extra\s*\(\s*([^,)]+)",
                                rhs_s,
                            )
                            if m_ex_k:
                                rk_ex = _resolve_extra_key_py(f["class_name"], m_ex_k.group(1), known_consts)
                                if rk_ex:
                                    new_origs.add(("intent_extra", rk_ex))
                            elif lbl in {"getData", "getDataString", "intent.data"}:
                                new_origs.add(("intent_extra", "__DATA_URI__"))
                            if not is_explicitly_unexported_py or lbl not in {
                                "getIntent", "getData", "getDataString", "intent.data",
                                "getStringExtra", "getIntExtra", "getLongExtra", "getShortExtra",
                                "getByteExtra", "getBooleanExtra", "getFloatExtra", "getDoubleExtra",
                                "getByteArrayExtra", "getStringArrayExtra", "getParcelableExtra", "getSerializableExtra",
                            }:
                                new_origs.add(("src", lbl, ln))
                            if lbl in _PY_NUMERIC_SRC_APIS:
                                new_vuln_mask |= _PY_VULN_NUMERIC_ONLY
                            else:
                                new_vuln_mask |= _PY_VULN_ALL
                                new_char_mask |= _PY_CHAR_ALL

                    for fm_l in re.finditer(r"(?:this\.)?([A-Za-z_$][\w$]*)", rhs_s):
                        fn_cand = fm_l.group(1)
                        if (f["class_name"], fn_cand) in intent_key_fields_py:
                            ik_f, ig_f = intent_key_fields_py[(f["class_name"], fn_cand)]
                            new_origs.add(("intent_extra", ik_f))
                            new_guards |= ig_f
                            new_vuln_mask |= _PY_VULN_ALL
                            new_char_mask |= _PY_CHAR_ALL
                        if (f["class_name"], fn_cand) in tainted_fields:
                            sl, swl = tainted_fields[(f["class_name"], fn_cand)]
                            new_origs.add(("src", sl, swl))
                            new_guards |= tainted_field_guards.get((f["class_name"], fn_cand), set())
                            new_vuln_mask |= _PY_VULN_ALL
                            new_char_mask |= _PY_CHAR_ALL

                    m_alloc = re.search(r"\b(malloc|calloc|alloca|kmalloc)\s*\((.+)\)", rhs_s)
                    if m_alloc:
                        acall, ainner = m_alloc.group(1), m_alloc.group(2).strip()
                        for t in re.findall(r"\b([A-Za-z_]\w*)\b", ainner):
                            if t in env:
                                alloc_by |= env[t]["origins"]
                        if acall != "calloc":
                            afm = _py_parse_alloc_formula(ainner, local_types)
                            if afm is not None:
                                _, sc, ao, wr = afm
                                if wr:
                                    alloc_wraps = (sc, ao)
                            elif ainner in env and env[ainner].get("alloc_wraps"):
                                alloc_wraps = env[ainner]["alloc_wraps"]
                    else:
                        afm_var = _py_parse_alloc_formula(rhs_s, local_types, force_32=(local_types.get(vname) == "uint32_t"))
                        if afm_var is not None:
                            _, sc, ao, wr = afm_var
                            if wr:
                                alloc_wraps = (sc, ao)
                        # Copy closures when aliasing a closure variable `cb2 = cb1;`
                        if re.fullmatch(r"[A-Za-z_$][\w$]*", rhs_s) and rhs_s in env and env[rhs_s]["closures"]:
                            new_closures.extend(env[rhs_s]["closures"])
                        if re.fullmatch(r"[A-Za-z_$][\w$]*", rhs_s) and rhs_s in env:
                            if env[rhs_s]["intent_locked"]:
                                new_intent_locked = True
                            if env[rhs_s]["intent_uri_grant"]:
                                new_intent_uri_grant = True
                            if env[rhs_s]["intent_target_cls"]:
                                new_intent_target_cls = env[rhs_s]["intent_target_cls"]
                            if env[rhs_s]["intent_extra_slots"]:
                                new_intent_extra_slots.update(env[rhs_s]["intent_extra_slots"])
                        # Track chained `.putExtra(k, v)` on RHS (`Intent(ctx, Target.class).putExtra(K, v)`)
                        base_pe_var = rhs_s.split(".putExtra(", 1)[0].strip()
                        if base_pe_var in env:
                            if env[base_pe_var]["intent_target_cls"] and not new_intent_target_cls:
                                new_intent_target_cls = env[base_pe_var]["intent_target_cls"]
                            if env[base_pe_var]["intent_extra_slots"]:
                                new_intent_extra_slots.update(env[base_pe_var]["intent_extra_slots"])
                        for m_pe_a in re.finditer(r"\.putExtra\s*\(\s*([^,]+)\s*,\s*([^)]+)\)", rhs_s):
                            rk_a = _resolve_extra_key_py(f["class_name"], m_pe_a.group(1), known_consts)
                            rv_a = m_pe_a.group(2).strip()
                            if rk_a:
                                if _PY_CONST_RE.match(rv_a):
                                    new_intent_extra_slots.pop(rk_a, None)
                                else:
                                    sl_o2: set[Any] = set()
                                    sl_g2: set[str] = set()
                                    sl_vm2, sl_cm2, sl_hl2 = 0, 0, False
                                    for tr_a in re.findall(r"\b([A-Za-z_$][\w$]*)\b", rv_a):
                                        if tr_a in env and not env[tr_a]["const"] and env[tr_a]["origins"]:
                                            sl_o2 |= env[tr_a]["origins"]
                                            sl_g2 |= env[tr_a]["guards"]
                                            sl_vm2 |= env[tr_a]["vuln_mask"]
                                            sl_cm2 |= env[tr_a]["char_mask"]
                                            sl_hl2 = sl_hl2 or env[tr_a]["url_host_locked"]
                                    if sl_o2:
                                        new_intent_extra_slots[rk_a] = {
                                            "origins": sl_o2,
                                            "guards": sl_g2,
                                            "vuln_mask": sl_vm2 or _PY_VULN_ALL,
                                            "char_mask": sl_cm2 or _PY_CHAR_ALL,
                                            "url_host_locked": sl_hl2,
                                        }
                        is_hof_rhs = bool(re.search(r"\.(?:map|flatMap|filter|let)\s*\(", rhs_s))
                        tainted_refs = [t for t in re.findall(r"\b([A-Za-z_$][\w$]*)\b", rhs_s) if t in env and not env[t]["const"] and env[t]["origins"]]
                        for t_sh in re.findall(r"\b([A-Za-z_$][\w$]*)\b", rhs_s):
                            if t_sh in env:
                                new_shadow_ext |= env[t_sh].get("shadow_ext_calls", set())
                        if not is_hof_rhs:
                            for idx_tr, t in enumerate(tainted_refs):
                                if new_intent_locked and not new_intent_uri_grant and ".putExtra(" in rhs_s and t != rhs_s.split(".putExtra(", 1)[0].strip():
                                    continue
                                new_origs |= env[t]["origins"]
                                new_guards |= env[t]["guards"]
                                new_vuln_mask |= env[t]["vuln_mask"]
                                new_char_mask |= env[t]["char_mask"]
                                p_phi |= env[t]["partial_phi"]
                                fn_targs |= env[t]["fn_targets"]
                                if env[t]["intent_locked"]:
                                    new_intent_locked = True
                                if env[t]["intent_uri_grant"]:
                                    new_intent_uri_grant = True
                                if env[t]["has_upper"]:
                                    v_has_up = True
                                    v_hi = env[t]["hi"]
                                    v_lo = env[t]["lo"]
                                if env[t].get("via_ap") and via_ap is None:
                                    via_ap = env[t]["via_ap"]
                                if idx_tr == 0:
                                    taint_atoms = set(env[t]["atoms"]) | (cur_atoms if not env[t]["atoms"] else set())
                                else:
                                    taint_atoms &= env[t]["atoms"]

                    # Interprocedural return & 0-CFA concrete return types on RHS call
                    for cm_r in call_tok_re.finditer(rhs_s):
                        is_c = bool(cm_r.group(1))
                        cname_r = "<init>" if is_c else (cm_r.group(3) or "")
                        raw_rr = cm_r.group(2) or ""
                        recv_r = cm_r.group(1) if is_c else (
                            _infer_recv_hint_py(f, raw_rr, local_types) if f["lang"] == "java" else local_types.get(raw_rr, raw_rr)
                        )
                        lp_i = rhs_s.find("(", cm_r.start())
                        rp_i = _py_find_matching_paren(rhs_s, lp_i)
                        cargs = _py_split_top_args(rhs_s[lp_i + 1 : rp_i]) if (lp_i != -1 and rp_i > lp_i) else []
                        cands_r = resolve_callees_py(fid, recv_r, cname_r, is_c)
                        has_real_r = any(not funcs[cf_r].get("is_disabled_noop_stub") for cf_r, _ in cands_r)
                        act_r = [
                            (cf_r, ij) for cf_r, ij in cands_r
                            if not has_real_r or not funcs[cf_r].get("is_disabled_noop_stub")
                        ]
                        must_ret_g: set[str] | None = None
                        for cf_rg, is_jg in act_r:
                            sh_g = 2 if is_jg else 0
                            cg_here: set[str] = set()
                            for p_ig in summaries[cf_rg]["param_to_ret"]:
                                if p_ig >= sh_g and (p_ig - sh_g) < len(cargs):
                                    cg_here |= set(summaries[cf_rg]["param_to_ret_guards"].get(p_ig, set()))
                            must_ret_g = cg_here if must_ret_g is None else (must_ret_g & cg_here)
                        if must_ret_g:
                            new_guards |= must_ret_g
                            if any(not _PY_CONST_RE.match(ca) for ca in cargs) and bb_feasible and not cur_atoms and not saw_unguarded_taint_sink:
                                verified_fn_guards |= must_ret_g
                        # Stream/Optional/Scope HOFs on RHS (`x = list.stream().map(Sanitizer::clean)...` / `cb.apply(x)`)
                        if cname_r in {"map", "flatMap", "filter", "let"} and cargs:
                            cb_expr = cargs[0].strip()
                            cb_list_h: list[tuple[int, dict[str, dict[str, Any]]]] = []
                            for m_cl_h in re.finditer(r"__mk_closure__\((\d+)\)", cb_expr):
                                cid_h = int(m_cl_h.group(1))
                                cap_h = {cv: dict(env[cv]) for cv in (funcs[cid_h].get("captured_vars") or ()) if cv in env and not env[cv]["const"] and env[cv]["origins"]}
                                cb_list_h.append((cid_h, cap_h))
                            for m_mr_h in re.finditer(r'__mk_mref__\("([^"]+)",\s*"([^"]+)"\)', cb_expr):
                                mh = m_mr_h.group(1) if m_mr_h.group(2) == "<init>" else _infer_recv_hint_py(f, m_mr_h.group(1), local_types)
                                for tid_h, _ in resolve_callees_py(fid, mh, m_mr_h.group(2), m_mr_h.group(2) == "<init>"):
                                    cb_list_h.append((tid_h, {}))
                            if cb_expr in env and env[cb_expr]["closures"]:
                                cb_list_h.extend(env[cb_expr]["closures"])
                            base_toks = [t for t in re.findall(r"\b([A-Za-z_$][\w$]*)\b", rhs_s[: cm_r.start()]) if t in env and not env[t]["const"] and env[t]["origins"]]
                            for cb_fid_h, cap_h in cb_list_h:
                                cbsum = summaries[cb_fid_h]
                                if cname_r == "filter":
                                    for bt in base_toks:
                                        new_origs |= env[bt]["origins"]
                                        new_guards |= env[bt]["guards"] | set(cbsum["param_guards"].get(0, set()))
                                        new_vuln_mask |= env[bt]["vuln_mask"]
                                        new_char_mask |= env[bt]["char_mask"]
                                else:
                                    if 0 in cbsum["param_to_ret"]:
                                        for bt in base_toks:
                                            new_origs |= env[bt]["origins"]
                                            cg_h = set(cbsum["param_to_ret_guards"].get(0, set()))
                                            new_guards |= env[bt]["guards"] | cg_h
                                            if cg_h and bb_feasible and not cur_atoms and not saw_unguarded_taint_sink:
                                                verified_fn_guards |= cg_h
                                            new_vuln_mask |= env[bt]["vuln_mask"] & cbsum["param_to_ret_vuln"].get(0, _PY_VULN_ALL)
                                            new_char_mask |= env[bt]["char_mask"] & cbsum["param_to_ret_char"].get(0, _PY_CHAR_ALL)
                                    for cap_k, cg_k, vm_k, cm_k in cbsum["captured_to_ret"]:
                                        if cap_k in cap_h:
                                            new_origs |= cap_h[cap_k]["origins"]
                                            new_guards |= cap_h[cap_k]["guards"] | cg_k
                                            new_vuln_mask |= cap_h[cap_k]["vuln_mask"] & vm_k
                                            new_char_mask |= cap_h[cap_k]["char_mask"] & cm_k
                                    if cbsum["ret_url_host_locked"]:
                                        new_url_locked = True
                                    if cbsum["ret_intent_locked"]:
                                        new_intent_locked = True

                        # Direct SAM invocation on RHS (`res = fn.apply(x)` / `res = sup.get()` / `res = call.call()`)
                        if cname_r in {"apply", "get", "call", "invoke"} and raw_rr in env:
                            if raw_rr in param_idx_by_name:
                                cb_pidx = param_idx_by_name[raw_rr]
                                arg_srcs_cb = []
                                for ca_s in cargs:
                                    ca_t = ca_s.strip()
                                    if ca_t in param_idx_by_name:
                                        arg_srcs_cb.append(("param", param_idx_by_name[ca_t]))
                                    elif ca_t in env and env[ca_t]["origins"]:
                                        arg_srcs_cb.extend(list(env[ca_t]["origins"]))
                                s_cb_effects.append({"cb_param": cb_pidx, "arg_sources": arg_srcs_cb, "flows_to_ret": True})
                            for cb_fid_s, cap_s in env[raw_rr]["closures"]:
                                cbsum = summaries[cb_fid_s]
                                for p_i in cbsum["param_to_ret"]:
                                    if p_i < len(cargs):
                                        for ca_tok in re.findall(r"\b([A-Za-z_$][\w$]*)\b", cargs[p_i]):
                                            if ca_tok in env and not env[ca_tok]["const"]:
                                                new_origs |= env[ca_tok]["origins"]
                                                cg_s = set(cbsum["param_to_ret_guards"].get(p_i, set()))
                                                new_guards |= env[ca_tok]["guards"] | cg_s
                                                if cg_s and bb_feasible and not cur_atoms and not saw_unguarded_taint_sink:
                                                    verified_fn_guards |= cg_s
                                                new_vuln_mask |= env[ca_tok]["vuln_mask"] & cbsum["param_to_ret_vuln"].get(p_i, _PY_VULN_ALL)
                                                new_char_mask |= env[ca_tok]["char_mask"] & cbsum["param_to_ret_char"].get(p_i, _PY_CHAR_ALL)
                                for cap_k, cg_k, vm_k, cm_k in cbsum["captured_to_ret"]:
                                    if cap_k in cap_s:
                                        new_origs |= cap_s[cap_k]["origins"]
                                        new_guards |= cap_s[cap_k]["guards"] | cg_k
                                        new_vuln_mask |= cap_s[cap_k]["vuln_mask"] & vm_k
                                        new_char_mask |= cap_s[cap_k]["char_mask"] & cm_k

                        if not cands_r and not is_c:
                            ext_hit = _lookup_ext_summary_py(f, recv_r, cname_r)
                            if ext_hit is not None:
                                ext_k_r, ext_sp_r = ext_hit
                                if sweep == 1 and (new_origs or new_shadow_ext) and not recv_r.strip().startswith("__"):
                                    raw_u_r = recv_r.strip()
                                    if re.fullmatch(r"[A-Za-z_$][\w$.:]*", raw_u_r):
                                        fq_u_r = (f.get("imports") or {}).get(raw_u_r, raw_u_r)
                                        all_ext_obs_py.append(
                                            {
                                                "ext_symbol": f"{fq_u_r}.{cname_r}",
                                                "owner_type": fq_u_r,
                                                "method_name": cname_r,
                                                "arity": len(cargs),
                                                "sink_kind": None,
                                                "in_branch_guard": False,
                                            }
                                        )
                                role_r = str(ext_sp_r.get("role") or "")
                                g_ext_r = {str(g) for g in (ext_sp_r.get("guards") or ()) if g}
                                c_ext_r = 0
                                for cn_e in (ext_sp_r.get("clear_chars") or ()):
                                    c_ext_r |= _PY_CHAR_NAME_MAP.get(str(cn_e), 0)
                                if role_r == "kill":
                                    new_origs.clear()
                                    new_vuln_mask = 0
                                    new_char_mask = 0
                                elif role_r in {"sanitizer", "passthrough", "numeric_coercion"}:
                                    new_origs = {
                                        ("src", f"{o_e[1]} -> ext:{ext_k_r}", o_e[2])
                                        if (o_e[0] == "src" and " -> " not in o_e[1])
                                        else o_e
                                        for o_e in new_origs
                                    }
                                    new_guards |= g_ext_r
                                    if g_ext_r and bb_feasible and not cur_atoms and not saw_unguarded_taint_sink:
                                        verified_fn_guards |= g_ext_r
                                    if role_r == "numeric_coercion":
                                        new_vuln_mask &= _PY_VULN_NUMERIC_ONLY
                                        new_char_mask = 0
                                    else:
                                        new_char_mask &= ~c_ext_r
                                    if sweep == 1 and new_origs:
                                        boundary_contracts_py.append(
                                            {
                                                "contract_kind": "external_library_summary",
                                                "source_symbol": f["symbol"],
                                                "target_symbol": ext_k_r,
                                                "channel_keys": ["ret"],
                                                "taint_profile": _py_describe_taint_profile(new_vuln_mask, new_char_mask, False),
                                                "guards_applied": sorted(g_ext_r),
                                                "status": "guarded_by_contract" if (g_ext_r or c_ext_r or role_r == "numeric_coercion") else "linked",
                                            }
                                        )
                            else:
                                # Non-resolved external call on RHS: track shadow EIG provenance and withhold raw taint on unverified third-party calls!
                                had_rhs_taint = bool(new_origs or new_shadow_ext)
                                raw_oh_r = recv_r.strip()
                                clean_oh_r = "" if raw_oh_r.startswith("__") else raw_oh_r
                                is_wf_r = bool(clean_oh_r) and bool(re.fullmatch(r"[A-Za-z_$][\w$.:]*", clean_oh_r))
                                imps_f = f.get("imports") or {}
                                ext_fq_r = imps_f.get(clean_oh_r, clean_oh_r) if is_wf_r else ""
                                short_oh_r = ext_fq_r.rsplit(".", 1)[-1].rsplit("::", 1)[-1]
                                is_ui_noise_r = (ext_fq_r in known_fqcns_py) and cname_r in {"getString", "getText", "findViewById", "getResources", "getTheme", "getContext", "requireContext", "requireActivity", "getActivity", "getLayoutInflater"}
                                is_zero_ch_r = cname_r in {"equals", "equalsIgnoreCase", "hashCode", "toString", "length", "isEmpty", "size", "get", "put", "add", "addAll", "append", "println", "print", "info", "warn", "debug", "error", "trace", "super", "this", "dispose", "clear", "close", "flush", "findViewById", "getResources", "setVisibility", "setOnClickListener", "setPositiveButton", "setNegativeButton", "setNeutralButton", "setCancelable", "setTitle", "setText", "animate", "printHelp", "addOption", "mainThread", "newThread", "trampoline"} or (not cargs and cname_r in {"io", "computation", "single"})
                                is_jdk_passthrough_r = short_oh_r in {"String", "StringBuilder", "StringBuffer", "File", "Files", "Paths", "URI", "URL", "Optional", "Stream", "Intent", "Uri", "Bundle", "ClipData", "Item", "ArrayList", "LinkedList", "HashSet", "PendingIntent", "PendingIntentCompat"} or cname_r in {"getPath", "getAbsolutePath", "getHost", "getAuthority", "getLastPathSegment", "getExtras", "getText", "c_str", "data", "stream", "parallelStream", "iterator", "orElse", "toString", "trim", "strip", "replace", "replaceAll", "replaceFirst", "substring", "toLowerCase", "toUpperCase", "concat", "subscribeOn", "observeOn", "of", "ofNullable", "asList", "singletonList", "valueOf", "fromJson", "readValue", "format", "getUriForFile", "fromFile", "withAppendedPath", "newRawUri", "newUri"}
                                is_sam_or_hof_r = is_hof_rhs or (cname_r in {"apply", "get", "call", "invoke"} and raw_rr in env)
                                is_third_party_r = (
                                    bool(ext_fq_r)
                                    and not raw_oh_r.startswith("__")
                                    and ext_fq_r not in known_fqcns_py
                                    and not is_ui_noise_r
                                    and not is_zero_ch_r
                                    and not is_sam_or_hof_r
                                    and not ext_fq_r.startswith(("java.", "kotlin.", "android.", "org.slf4j"))
                                    and not (ext_fq_r.startswith("javax.") and not ext_fq_r.startswith(("javax.naming", "javax.sql")))
                                    and short_oh_r not in {"", "this", "super", "String", "StringBuilder", "StringBuffer", "Object", "Integer", "Long", "Boolean", "Double", "Float", "Math", "System", "Runtime", "ProcessBuilder", "Thread", "File", "Files", "Paths", "URI", "URL", "Collections", "Arrays", "Objects", "Optional", "Stream", "Intent", "Uri", "Bundle", "ClipData", "Item", "ArrayList", "LinkedList", "HashSet", "PendingIntent", "PendingIntentCompat", "Log", "LOG", "logger", "Toast", "Shell", "DigestUtils", "Hex", "Jsoup", "DatabaseUtils", "StringEscapeUtils", "FilenameUtils", "JNIEnv"}
                                )
                                top_pc_r = _py_parse_top_call(rhs_s)
                                if (
                                    is_third_party_r
                                    and not is_jdk_passthrough_r
                                    and top_pc_r is not None
                                    and top_pc_r[1] == cname_r
                                    and not _PY_SRC_API_RE.search(rhs_s)
                                ):
                                    new_origs.clear()
                                if is_third_party_r and had_rhs_taint:
                                    esym_r = f"{ext_fq_r}.{cname_r}"
                                    new_shadow_ext.add((esym_r, ext_fq_r, cname_r, len(cargs)))
                                    if sweep == 1:
                                        all_ext_obs_py.append(
                                            {
                                                "ext_symbol": esym_r,
                                                "owner_type": ext_fq_r,
                                                "method_name": cname_r,
                                                "arity": len(cargs),
                                                "sink_kind": None,
                                                "in_branch_guard": False,
                                            }
                                        )

                        for cf_r, is_j in cands_r:
                            sh = 2 if is_j else 0
                            if len(cands_r) == 1 and summaries[cf_r]["ret_concrete_types"]:
                                local_types[vname] = next(iter(summaries[cf_r]["ret_concrete_types"]))
                            elif vname not in local_types and funcs[cf_r].get("declared_return_type"):
                                local_types[vname] = funcs[cf_r]["declared_return_type"]
                            if summaries[cf_r]["ret_url_host_locked"]:
                                new_url_locked = True
                            if summaries[cf_r]["ret_intent_locked"]:
                                new_intent_locked = True
                            if summaries[cf_r]["ret_intent_target_cls"]:
                                new_intent_target_cls = summaries[cf_r]["ret_intent_target_cls"]
                                new_intent_locked = True
                            for sk_f, slot_f_t in summaries[cf_r]["ret_intent_extra_slots"].items():
                                for o_sf in slot_f_t["origins"]:
                                    if o_sf[0] == "param" and o_sf[1] >= sh and (o_sf[1] - sh) < len(cargs):
                                        ca_sf = cargs[o_sf[1] - sh]
                                        sf_o: set[Any] = set()
                                        sf_g: set[str] = set(slot_f_t["guards"])
                                        sf_vm, sf_cm, sf_hl = 0, 0, bool(slot_f_t["url_host_locked"])
                                        for tk_sf in re.findall(r"\b([A-Za-z_$][\w$]*)\b", ca_sf):
                                            if tk_sf in env and not env[tk_sf]["const"] and env[tk_sf]["origins"]:
                                                sf_o |= env[tk_sf]["origins"]
                                                sf_g |= env[tk_sf]["guards"]
                                                sf_vm |= env[tk_sf]["vuln_mask"] & slot_f_t["vuln_mask"]
                                                sf_cm |= env[tk_sf]["char_mask"] & slot_f_t["char_mask"]
                                                sf_hl = sf_hl or env[tk_sf]["url_host_locked"]
                                        if sf_o:
                                            new_intent_extra_slots[sk_f] = {
                                                "origins": sf_o,
                                                "guards": sf_g,
                                                "vuln_mask": sf_vm,
                                                "char_mask": sf_cm,
                                                "url_host_locked": sf_hl,
                                            }
                            if summaries[cf_r]["ret_intent_uri_grant"]:
                                new_intent_uri_grant = True
                            for rc_fid in summaries[cf_r]["ret_closures"]:
                                new_closures.append((rc_fid, {}))
                            # User-defined HOF return propagation (`res = transform(tainted, SafeCleaner::clean)`)
                            for cbe in summaries[cf_r]["callback_effects"]:
                                if cbe.get("flows_to_ret") and (cbe["cb_param"] - sh) < len(cargs) and cbe["cb_param"] >= sh:
                                    cb_arg_s = cargs[cbe["cb_param"] - sh].strip()
                                    hof_cbs: list[tuple[int, dict[str, dict[str, Any]]]] = []
                                    for m_cl_u in re.finditer(r"__mk_closure__\((\d+)\)", cb_arg_s):
                                        cid_u = int(m_cl_u.group(1))
                                        cap_u = {cv: dict(env[cv]) for cv in (funcs[cid_u].get("captured_vars") or ()) if cv in env and not env[cv]["const"] and env[cv]["origins"]}
                                        hof_cbs.append((cid_u, cap_u))
                                    for m_mr_u in re.finditer(r'__mk_mref__\("([^"]+)",\s*"([^"]+)"\)', cb_arg_s):
                                        mh_u = m_mr_u.group(1) if m_mr_u.group(2) == "<init>" else _infer_recv_hint_py(f, m_mr_u.group(1), local_types)
                                        for tid_u, _ in resolve_callees_py(fid, mh_u, m_mr_u.group(2), m_mr_u.group(2) == "<init>"):
                                            hof_cbs.append((tid_u, {}))
                                    if cb_arg_s in env and env[cb_arg_s]["closures"]:
                                        hof_cbs.extend(env[cb_arg_s]["closures"])
                                    # Clear default passthrough from `tainted_refs` so HOF callback return controls masks/guards!
                                    new_origs.clear()
                                    new_vuln_mask = 0
                                    new_char_mask = 0
                                    for cb_fid_u, cap_u in hof_cbs:
                                        cbsum_u = summaries[cb_fid_u]
                                        if 0 in cbsum_u["param_to_ret"]:
                                            for asrc in cbe["arg_sources"]:
                                                if asrc[0] == "param" and (asrc[1] - sh) < len(cargs) and asrc[1] >= sh:
                                                    for ca_tok in re.findall(r"\b([A-Za-z_$][\w$]*)\b", cargs[asrc[1] - sh]):
                                                        if ca_tok in env and not env[ca_tok]["const"]:
                                                            new_origs |= env[ca_tok]["origins"]
                                                            cg_u = set(cbsum_u["param_to_ret_guards"].get(0, set()))
                                                            new_guards |= env[ca_tok]["guards"] | cg_u
                                                            if cg_u and bb_feasible and not cur_atoms and not saw_unguarded_taint_sink:
                                                                verified_fn_guards |= cg_u
                                                            new_vuln_mask |= env[ca_tok]["vuln_mask"] & cbsum_u["param_to_ret_vuln"].get(0, _PY_VULN_ALL)
                                                            new_char_mask |= env[ca_tok]["char_mask"] & cbsum_u["param_to_ret_char"].get(0, _PY_CHAR_ALL)
                                        for cap_k, cg_k, vm_k, cm_k in cbsum_u["captured_to_ret"]:
                                            if cap_k in cap_u:
                                                new_origs |= cap_u[cap_k]["origins"]
                                                new_guards |= cap_u[cap_k]["guards"] | cg_k
                                                new_vuln_mask |= cap_u[cap_k]["vuln_mask"] & vm_k
                                                new_char_mask |= cap_u[cap_k]["char_mask"] & cm_k

                            for p_i in summaries[cf_r]["param_to_ret"]:
                                if p_i >= sh and (p_i - sh) < len(cargs):
                                    ca = cargs[p_i - sh].strip()
                                    for ca_tok in re.findall(r"\b([A-Za-z_$][\w$]*)\b", ca):
                                        if ca_tok in env and not env[ca_tok]["const"]:
                                            new_origs |= env[ca_tok]["origins"]
                                            new_guards |= env[ca_tok]["guards"]
                                            new_vuln_mask |= env[ca_tok]["vuln_mask"] & summaries[cf_r]["param_to_ret_vuln"].get(p_i, _PY_VULN_ALL)
                                            new_char_mask |= env[ca_tok]["char_mask"] & summaries[cf_r]["param_to_ret_char"].get(p_i, _PY_CHAR_ALL)
                                            taint_atoms |= env[ca_tok]["atoms"]
                            for sl, swl in summaries[cf_r]["source_to_ret"]:
                                new_origs.add(("src", sl, swl))
                                new_vuln_mask |= _PY_VULN_NUMERIC_ONLY if sl in _PY_NUMERIC_SRC_APIS else _PY_VULN_ALL
                                new_char_mask |= 0 if sl in _PY_NUMERIC_SRC_APIS else _PY_CHAR_ALL
                            for p_i, fcls, ffld, fln in summaries[cf_r]["param_to_field"]:
                                if p_i >= sh and (p_i - sh) < len(cargs):
                                    for ca_t in re.findall(r"\b([A-Za-z_$][\w$]*)\b", cargs[p_i - sh]):
                                        if ca_t in env:
                                            for ro in env[ca_t]["origins"]:
                                                if ro[0] == "src":
                                                    tainted_fields[(fcls, ffld)] = (f"{ro[1]} -> {fcls}.{ffld}", fln)

                if op_plus_eq and vname in env and not env[vname]["const"]:
                    new_origs |= env[vname]["origins"]
                    new_vuln_mask |= env[vname]["vuln_mask"]
                    new_char_mask |= env[vname]["char_mask"]

                if new_origs and new_vuln_mask == 0 and not is_hof_rhs:
                    new_vuln_mask = _PY_VULN_ALL
                    new_char_mask = _PY_CHAR_ALL

                # TaintProfile selective coercions & encoders on RHS!
                m_strict_c = re.search(
                    r"\b(?:(Integer|Long|Short|Byte|Double|Float)\.parse(?:Int|Long|Short|Byte|Double|Float)|(UUID)\.fromString)\s*\(\s*([^)]+)\)|\b([A-Za-z_$][\w$]*)\.to(?:Int|Long)\s*\(\s*\)",
                    rhs_s,
                )
                if m_strict_c:
                    has_throw_exit = True
                    keep_vm_c = 0 if m_strict_c.group(2) == "UUID" else _PY_VULN_NUMERIC_ONLY
                    new_vuln_mask &= keep_vm_c
                    new_char_mask = 0
                    dom_arg = (m_strict_c.group(3) or m_strict_c.group(4) or "").strip()
                    if dom_arg in env and not cur_atoms and bb_feasible:
                        dom_origs = set(env[dom_arg]["origins"])
                        env[dom_arg] = {**env[dom_arg], "vuln_mask": env[dom_arg]["vuln_mask"] & keep_vm_c, "char_mask": 0}
                        if dom_origs:
                            for ek, ev in list(env.items()):
                                if not ev["const"] and ev["origins"] == dom_origs:
                                    env[ek] = {**ev, "vuln_mask": ev["vuln_mask"] & keep_vm_c, "char_mask": 0}
                elif re.search(r"\b(?:atoi|atol|atoll|strtol|strtoul|strtoll|parseBoolean)\s*\(", rhs_s):
                    # Non-throwing/truncating conversion: narrow ONLY return value, NEVER original string!
                    new_vuln_mask &= _PY_VULN_NUMERIC_ONLY
                    new_char_mask = 0
                elif re.search(r"\b(?:URLEncoder|Uri)\.encode\s*\(|\bencodeURIComponent\s*\(", rhs_s):
                    new_vuln_mask &= (_PY_VULN_ALL & ~_PY_VULN_PATH & ~_PY_VULN_WEBVIEW)
                    new_char_mask = 0
                elif re.search(r"\b(?:md5Hex|sha1Hex|sha256Hex|sha512Hex|encodeHexString|nameUUIDFromBytes)\s*\(", rhs_s):
                    new_vuln_mask = 0
                    new_char_mask = 0
                elif re.search(r"\b(?:escapeHtml|escapeHtml4|htmlEncode|Jsoup\.clean)\s*\(", rhs_s):
                    new_char_mask &= ~_PY_CHAR_HTML_JS
                elif re.search(r"\b(?:sqlEscapeString|escapeSql)\s*\(", rhs_s):
                    new_char_mask &= ~_PY_CHAR_SQL_QUOTE
                elif re.search(r"\bFilenameUtils\.getName\s*\(", rhs_s):
                    new_char_mask &= ~_PY_CHAR_PATH_SEP

                if re.search(r"\b(?:getCanonicalPath|realpath)\b", rhs_s):
                    new_guards.add("path")
                if re.search(r"\b(?:escapeshellarg|quote|escapeEcmaScript)\b", rhs_s):
                    new_guards.add("escape")
                if not bb_feasible:
                    new_origs.clear()
                    new_vuln_mask = 0
                    new_char_mask = 0

                # Phi join if reassigning an existing variable inside a conditional branch
                if prev_branch_state is not None and not switch_var_stack:
                    new_str_prefix = _py_lcp(prev_branch_state["str_prefix"], new_str_prefix)
                    new_url_locked = bool(prev_branch_state["url_host_locked"] and new_url_locked)
                    new_intent_locked = bool(prev_branch_state["intent_locked"] and new_intent_locked)
                    new_intent_uri_grant = bool(prev_branch_state["intent_uri_grant"] or new_intent_uri_grant)
                    if not prev_branch_state["const"] and prev_branch_state["origins"]:
                        new_origs |= prev_branch_state["origins"]
                        new_vuln_mask |= prev_branch_state["vuln_mask"]
                        new_char_mask |= prev_branch_state["char_mask"]

                if new_origs:
                    ever_tainted.add(vname)
                env[vname] = _new_vstate(
                    new_origs,
                    new_guards,
                    alloc_by=alloc_by,
                    alloc_wraps=alloc_wraps,
                    partial_phi=p_phi,
                    atoms=taint_atoms if new_origs else set(),
                    lo=v_lo,
                    hi=v_hi,
                    has_upper=v_has_up,
                    fn_targets=fn_targs,
                    via_ap=via_ap,
                    vuln_mask=new_vuln_mask,
                    char_mask=new_char_mask,
                    str_prefix=new_str_prefix,
                    url_host_locked=new_url_locked,
                    intent_locked=new_intent_locked,
                    intent_uri_grant=new_intent_uri_grant,
                    intent_target_cls=new_intent_target_cls,
                    intent_extra_slots=new_intent_extra_slots,
                    shadow_ext_calls=new_shadow_ext,
                    closures=new_closures,
                    intent_implicit=new_intent_implicit,
                    incoming_intent=new_incoming_intent,
                    flag_fact=new_flag_fact,
                )
                if bb_feasible and vname in (f.get("class_fields") or {}) and new_origs:
                    for ro_cf in new_origs:
                        if ro_cf[0] == "intent_extra":
                            intent_key_fields_py[(f["class_name"], vname)] = (ro_cf[1], set(new_guards))
                        elif ro_cf[0] == "src":
                            tainted_fields[(f["class_name"], vname)] = (f"{ro_cf[1]} -> {f['class_name']}.{vname}", ln)
                            tainted_field_guards[(f["class_name"], vname)] = set(new_guards)

        # Bare throwing coercion statement `Integer.parseInt(raw);` / `UUID.fromString(raw);`
        m_bare_coerce = re.match(
            r"^(?:(Integer|Long|Short|Byte|Double|Float)\.parse(?:Int|Long|Short|Byte|Double|Float)|(UUID)\.fromString)\s*\(\s*([A-Za-z_$][\w$]*)\s*\)\s*;?$",
            st,
        )
        if m_bare_coerce and bb_feasible:
            has_throw_exit = True
            keep_vm_b = 0 if m_bare_coerce.group(2) == "UUID" else _PY_VULN_NUMERIC_ONLY
            b_arg = m_bare_coerce.group(3)
            if b_arg in env and not cur_atoms:
                dom_origs = set(env[b_arg]["origins"])
                env[b_arg] = {**env[b_arg], "vuln_mask": env[b_arg]["vuln_mask"] & keep_vm_b, "char_mask": 0}
                for ek, ev in list(env.items()):
                    if not ev["const"] and ev["origins"] == dom_origs:
                        env[ek] = {**ev, "vuln_mask": ev["vuln_mask"] & keep_vm_b, "char_mask": 0}

        # Intent component/flag mutators `intent.setClass(...)` / `setPackage(...)` / `addFlags(...)` / `setFlags(...)` / `removeFlags(...)` / `setClipData(...)`
        m_imut = re.match(r"^([A-Za-z_$][\w$]*)\.(setClass|setClassName|setComponent|setPackage|addFlags|setFlags|removeFlags|setClipData)\s*\((.+)\)\s*;?$", st)
        if m_imut and m_imut.group(1) in env and bb_feasible:
            iv_n, im_api, im_args_s = m_imut.group(1), m_imut.group(2), m_imut.group(3)
            im_args = _py_split_top_args(im_args_s)
            if im_api == "setClass":
                tcls_im = _py_extract_explicit_cls_target(im_args[1]) if len(im_args) >= 2 else ""
                env[iv_n]["intent_locked"] = bool(tcls_im)
                env[iv_n]["intent_implicit"] = not bool(tcls_im)
                if tcls_im:
                    env[iv_n]["intent_target_cls"] = tcls_im
            elif im_api in {"setClassName", "setComponent", "setPackage"}:
                all_c = bool(im_args) and all(_PY_CONST_RE.match(a) for a in im_args)
                pkg_self = im_api == "setPackage" and ("getPackageName" in im_args_s or im_args_s.strip() == "packageName")
                locked_here = (im_api == "setClassName" and len(im_args) >= 2 and all_c) or (im_api in {"setComponent", "setPackage"} and (all_c or pkg_self))
                env[iv_n]["intent_locked"] = locked_here
                env[iv_n]["intent_implicit"] = not locked_here
                if not locked_here:
                    for a_im in im_args:
                        for t_im in re.findall(r"\b([A-Za-z_$][\w$]*)\b", a_im):
                            if t_im in env and not env[t_im]["const"]:
                                env[iv_n]["origins"] |= env[t_im]["origins"]
                                env[iv_n]["vuln_mask"] |= env[t_im]["vuln_mask"]
                                env[iv_n]["char_mask"] |= env[t_im]["char_mask"]
            elif im_api == "setClipData":
                for t_cd in re.findall(r"\b([A-Za-z_$][\w$]*)\b", im_args_s):
                    if t_cd in env and not env[t_cd]["const"]:
                        env[iv_n]["origins"] |= env[t_cd]["origins"]
                        env[iv_n]["vuln_mask"] |= env[t_cd]["vuln_mask"]
                        env[iv_n]["char_mask"] |= env[t_cd]["char_mask"]
            elif im_api in {"addFlags", "setFlags", "removeFlags"}:
                arg_ff_py = _eval_flag_expr_py(im_args[0] if im_args else im_args_s, True)
                if im_api == "setFlags":
                    env[iv_n]["flag_fact"] = _py_flag_set_overwrite(arg_ff_py)
                elif im_api == "addFlags":
                    env[iv_n]["flag_fact"] = _py_flag_or(env[iv_n]["flag_fact"], arg_ff_py)
                else:
                    env[iv_n]["flag_fact"] = _py_flag_clear(env[iv_n]["flag_fact"], arg_ff_py)
                env[iv_n]["intent_uri_grant"] = bool(env[iv_n]["flag_fact"]["may"] & _PY_IFLAG_GRANT_ANY_URI)
                if env[iv_n]["intent_uri_grant"] and "__DATA_URI__" in env[iv_n]["intent_extra_slots"]:
                    dslot = env[iv_n]["intent_extra_slots"]["__DATA_URI__"]
                    env[iv_n]["origins"] |= dslot["origins"]
                    env[iv_n]["vuln_mask"] |= dslot["vuln_mask"]
                    env[iv_n]["char_mask"] |= dslot["char_mask"]
                elif not env[iv_n]["intent_uri_grant"] and env[iv_n]["intent_locked"]:
                    env[iv_n]["origins"].clear()

        # 5b. Collection / StringBuilder mutator `cmd.add(val)` / `cmd.addAll(val)` / `sb.append(val)`
        m_cadd = re.match(r"^([A-Za-z_$][\w$]*)\.(add|addAll|append)\s*\((.+)\)\s*;?$", st)
        if m_cadd and m_cadd.group(1) in env and bb_feasible:
            cv_n, _capi_a, ca_expr = m_cadd.group(1), m_cadd.group(2), m_cadd.group(3)
            for tk_a in re.findall(r"\b([A-Za-z_$][\w$]*)\b", ca_expr):
                if tk_a in env and not env[tk_a]["const"] and env[tk_a]["origins"]:
                    env[cv_n]["const"] = False
                    env[cv_n]["origins"] |= env[tk_a]["origins"]
                    env[cv_n]["vuln_mask"] |= env[tk_a]["vuln_mask"]
                    env[cv_n]["char_mask"] |= env[tk_a]["char_mask"]
                    env[cv_n]["shadow_ext_calls"] |= env[tk_a].get("shadow_ext_calls", set())

        # 6. Key-sensitive container mutator `m.put("k", val)` / `b.putString("k", val)` / `intent.putExtra(K, val)`
        m_kput = re.search(r'\b([A-Za-z_$][\w$]*)\.(put|putString|putCharSequence|putInt|putLong|putExtra)\s*\(\s*([^,]+)\s*,\s*(.+)\)\s*;?$', st)
        if m_kput and "=" not in st.split(m_kput.group(1), 1)[0]:
            rv_n, papi, k_raw, v_expr = m_kput.group(1), m_kput.group(2), m_kput.group(3).strip(), m_kput.group(4).strip()
            k_str = _py_norm_lit(k_raw)
            slot_f = f"key:{k_str}"
            if _PY_CONST_RE.match(v_expr):
                local_offsets.pop((rv_n, slot_f), None)
            elif bb_feasible:
                vo: set[Any] = set()
                v_vm = 0
                v_cm = 0
                if _PY_SRC_API_RE.search(v_expr):
                    slbl_p = _PY_SRC_API_RE.search(v_expr).group(1)
                    vo.add(("src", slbl_p, ln))
                    v_vm |= _PY_VULN_NUMERIC_ONLY if slbl_p in _PY_NUMERIC_SRC_APIS else _PY_VULN_ALL
                    v_cm |= 0 if slbl_p in _PY_NUMERIC_SRC_APIS else _PY_CHAR_ALL
                for t in re.findall(r"\b([A-Za-z_$][\w$]*)\b", v_expr):
                    if t in env and not env[t]["const"]:
                        vo |= env[t]["origins"]
                        v_vm |= env[t]["vuln_mask"]
                        v_cm |= env[t]["char_mask"]
                if vo:
                    local_offsets.setdefault((rv_n, slot_f), set()).update(vo)
                    if rv_n in env:
                        for bo in env[rv_n]["origins"]:
                            if bo[0] == "param":
                                for ro in vo:
                                    if ro[0] == "param":
                                        s_p2off.append((ro[1], bo[1], slot_f, ln))
                    if papi == "putExtra" and rv_n in env:
                        res_ek_p = _resolve_extra_key_py(f["class_name"], k_raw, known_consts)
                        if res_ek_p:
                            v_g_p: set[str] = set()
                            v_hl_p = False
                            for t_p in re.findall(r"\b([A-Za-z_$][\w$]*)\b", v_expr):
                                if t_p in env and not env[t_p]["const"]:
                                    v_g_p |= env[t_p]["guards"]
                                    v_hl_p = v_hl_p or env[t_p]["url_host_locked"]
                            env[rv_n]["intent_extra_slots"][res_ek_p] = {
                                "origins": set(vo),
                                "guards": v_g_p,
                                "vuln_mask": v_vm or _PY_VULN_ALL,
                                "char_mask": v_cm or _PY_CHAR_ALL,
                                "url_host_locked": v_hl_p,
                            }
                        if not env[rv_n]["intent_locked"] or env[rv_n]["intent_uri_grant"]:
                            env[rv_n]["origins"] |= vo
                            env[rv_n]["vuln_mask"] |= v_vm or _PY_VULN_ALL
                            env[rv_n]["char_mask"] |= v_cm or _PY_CHAR_ALL
                            ever_tainted.add(rv_n)
            _pop_inline()
            return True

        # Mutator `sb.append(x)` / `intent.setData(x)`
        m_app = re.search(r"\b([A-Za-z_$][\w$]*)\.(append|setData|setDataAndType)\s*\((.+)\)", st)
        if m_app and m_app.group(1) in env and bb_feasible:
            rv_n, m_api_a, m_arg_a = m_app.group(1), m_app.group(2), m_app.group(3)
            for t in re.findall(r"\b([A-Za-z_$][\w$]*)\b", m_arg_a):
                if t in env and t != rv_n and not env[t]["const"]:
                    if m_api_a != "append":
                        if env[t]["origins"]:
                            env[rv_n]["intent_extra_slots"]["__DATA_URI__"] = {
                                "origins": set(env[t]["origins"]),
                                "guards": set(env[t]["guards"]),
                                "vuln_mask": env[t]["vuln_mask"],
                                "char_mask": env[t]["char_mask"],
                                "url_host_locked": env[t]["url_host_locked"],
                            }
                        if env[rv_n]["intent_locked"] and not env[rv_n]["intent_uri_grant"]:
                            continue
                    env[rv_n]["origins"] |= env[t]["origins"]
                    env[rv_n]["vuln_mask"] |= env[t]["vuln_mask"]
                    env[rv_n]["char_mask"] |= env[t]["char_mask"]
                    if env[rv_n]["origins"]:
                        ever_tainted.add(rv_n)

        # 7. Indirect C/IDA function-pointer / struct-offset call `(*fp)(arg)` or `(*(void (**)(...))(ops + 16))(arg)`

        return False
    finally:
        fs.ended_with_terminal = ended_with_terminal
        fs.has_false_return = has_false_return
        fs.has_throw_exit = has_throw_exit
        fs.s_ret_intent_implicit = s_ret_intent_implicit
        fs.s_ret_intent_target_cls = s_ret_intent_target_cls
        fs.s_ret_uri_grant = s_ret_uri_grant
