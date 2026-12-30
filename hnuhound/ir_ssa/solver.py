"""Pure-Python 2-pass bottom-up Tarjan SCC micro-SSA abstract interpreter (`HNUHOUND_DISABLE_RUST=1`)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from .comparator_kernel import filter_verified_external_summaries
from .contracts_eig import finalize_py_contracts_and_eig
from .domain import (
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
from .lexer_utils import (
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
from .lowering_index import build_py_ir_index


def _python_analyze_ir_ssa(
    source_root: Path,
    rel_files: list[str],
    exported_classes: list[str],
    unexported_classes: list[str],
    max_hops: int = 12,
    external_summaries: dict[str, dict[str, Any]] | None = None,
    auto_eig_second_pass: bool = True,
    _prebuilt_idx: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Self-contained pure-Python v2.14.0 micro-SSA + BoundaryContract + Closed-Loop EIG + Tarjan SCC analyzer."""
    user_ext_copy: dict[str, dict[str, Any]] = dict(external_summaries or {})
    idx_ctx = _prebuilt_idx if _prebuilt_idx is not None else build_py_ir_index(
        source_root,
        rel_files,
        exported_classes,
        unexported_classes,
        user_ext_copy,
    )
    if "funcs" not in idx_ctx:
        return idx_ctx
    funcs = idx_ctx["funcs"]
    sccs = idx_ctx["sccs"]
    has_java = idx_ctx["has_java"]
    closures_lowered_py = idx_ctx["closures_lowered_py"]
    cha_rta_edges_py = idx_ctx["cha_rta_edges_py"]
    trans_subtypes_py = idx_ctx["trans_subtypes_py"]
    direct_parents_py = idx_ctx["direct_parents_py"]
    xta_field_types_py = idx_ctx["xta_field_types_py"]
    c_by_name = idx_ctx["c_by_name"]
    jni_reg_c = idx_ctx["jni_reg_c"]
    jni_links = idx_ctx["jni_links"]
    jni_numeric_c_params_py = idx_ctx["jni_numeric_c_params_py"]
    jni_upcalls_by_cfid = idx_ctx["jni_upcalls_by_cfid"]
    exp_short = idx_ctx["exp_short"]
    unexp_short = idx_ctx["unexp_short"]
    call_tok_re = idx_ctx["call_tok_re"]
    _resolve_extra_key_py = idx_ctx["_resolve_extra_key_py"]
    _lookup_ext_summary_py = idx_ctx["_lookup_ext_summary_py"]
    _infer_recv_hint_py = idx_ctx["_infer_recv_hint_py"]
    resolve_callees_py = idx_ctx["resolve_callees_py"]
    known_fqcns_py = idx_ctx.get("known_fqcns_py") or set()

    summaries: list[dict[str, Any]] = [
        {
            "param_to_ret": set(),
            "param_to_ret_guards": {},
            "param_to_ret_vuln": {},
            "param_to_ret_char": {},
            "ret_url_host_locked": False,
            "ret_intent_locked": False,
            "ret_intent_uri_grant": False,
            "ret_closures": [],
            "source_to_ret": [],
            "ret_concrete_types": set(),
            "param_guards": {},
            "normal_exit_param_guards": {},
            "normal_exit_param_masks": {},
            "param_to_field": [],
            "param_to_offset": [],
            "out_param_from_param": [],
            "out_param_from_source": [],
            "param_to_sinks": [],
            "field_to_sinks": [],
            "captured_to_sinks": [],
            "captured_to_ret": [],
            "callback_effects": [],
            "ret_intent_target_cls": "",
            "ret_intent_extra_slots": {},
            "intent_key_to_sinks": [],
            "param_to_ipc_dispatches": [],
            "has_ret_flag": False,
            "ret_flag_fact": _py_flag_exact(0),
            "ret_flag_or_params": set(),
            "ret_intent_implicit": False,
        }
        for _ in funcs
    ]
    tainted_fields: dict[tuple[str, str], tuple[str, int]] = {}
    tainted_field_guards: dict[tuple[str, str], set[str]] = {}
    intent_key_fields_py: dict[tuple[str, str], tuple[str, set[str]]] = {}
    all_ipc_dispatches_py: list[dict[str, Any]] = []
    all_ext_obs_py: list[dict[str, Any]] = []
    boundary_contracts_py: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    disproofs: list[dict[str, Any]] = []
    verified_guards_out: list[dict[str, Any]] = []

    sink_map = {
        "exec": ("command_exec", "command_exec"),
        "system": ("command_exec", "command_exec"),
        "popen": ("command_exec", "command_exec"),
        "ProcessBuilder": ("command_exec", "command_exec"),
        "dlopen": ("dlopen_load", "command_process"),
        "loadUrl": ("web_view_load", "webview_config"),
        "postUrl": ("web_view_load", "webview_config"),
        "loadData": ("web_view_load", "webview_config"),
        "loadDataWithBaseURL": ("web_view_load", "webview_config"),
        "evaluateJavascript": ("web_view_load", "webview_config"),
        "rawQuery": ("sql_raw", "sql_provider"),
        "execSQL": ("sql_raw", "sql_provider"),
        "sqlite3_exec": ("sql_raw", "sql_provider"),
        "startActivity": ("intent_redirect", "intent_redirection"),
        "startActivityForResult": ("intent_redirect", "intent_redirection"),
        "startService": ("intent_redirect", "intent_redirection"),
        "startForegroundService": ("intent_redirect", "intent_redirection"),
        "sendBroadcast": ("intent_redirect", "intent_redirection"),
        "fopen": ("path_file_io", "path_file_zip"),
        "FileInputStream": ("path_file_io", "path_file_zip"),
        "FileOutputStream": ("path_file_io", "path_file_zip"),
        "memcpy": ("mem_copy_length", "unsafe_mem_copy"),
        "memmove": ("mem_copy_length", "unsafe_mem_copy"),
        "qmemcpy": ("mem_copy_length", "unsafe_mem_copy"),
        "strcpy": ("mem_copy_unbounded_src", "unsafe_mem_copy"),
        "sprintf": ("mem_copy_unbounded_src", "unsafe_mem_copy"),
        "free": ("arbitrary_free", "alloc_lifecycle"),
    }

    def _new_vstate(
        origins: set[Any] | None = None,
        guards: set[str] | None = None,
        *,
        const: bool = False,
        fixed_buf_cap: int | None = None,
        alloc_by: set[Any] | None = None,
        alloc_wraps: tuple[int, int] | None = None,
        partial_phi: bool = False,
        atoms: set[tuple[str, bool, str]] | None = None,
        lo: int = -(1 << 62),
        hi: int = (1 << 62),
        has_upper: bool = False,
        fn_targets: set[int] | None = None,
        via_ap: str | None = None,
        vuln_mask: int = _PY_VULN_ALL,
        char_mask: int = _PY_CHAR_ALL,
        str_prefix: str = "",
        url_host_locked: bool = False,
        intent_locked: bool = False,
        intent_uri_grant: bool = False,
        intent_target_cls: str = "",
        intent_extra_slots: dict[str, dict[str, Any]] | None = None,
        shadow_ext_calls: set[tuple[str, str, str, int]] | None = None,
        closures: list[tuple[int, dict[str, dict[str, Any]]]] | None = None,
        intent_implicit: bool = False,
        incoming_intent: bool = False,
        flag_fact: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        return {
            "origins": set(origins or ()),
            "guards": set(guards or ()),
            "const": const,
            "fixed_buf": fixed_buf_cap is not None,
            "fixed_buf_cap": fixed_buf_cap,
            "alloc_by": set(alloc_by or ()),
            "alloc_wraps": alloc_wraps,
            "partial_phi": partial_phi,
            "atoms": set(atoms or ()),
            "lo": lo,
            "hi": hi,
            "has_upper": has_upper,
            "fn_targets": set(fn_targets or ()),
            "via_ap": via_ap,
            "vuln_mask": 0 if const else vuln_mask,
            "char_mask": 0 if const else char_mask,
            "str_prefix": str_prefix[:48],
            "url_host_locked": url_host_locked,
            "intent_locked": intent_locked,
            "intent_uri_grant": intent_uri_grant,
            "intent_target_cls": intent_target_cls,
            "intent_extra_slots": dict(intent_extra_slots or {}),
            "shadow_ext_calls": set(shadow_ext_calls or ()),
            "closures": list(closures or ()),
            "intent_implicit": intent_implicit,
            "incoming_intent": incoming_intent,
            "flag_fact": dict(flag_fact) if flag_fact is not None else _py_flag_exact(0),
        }

    for sweep in range(2):
        for comp in sccs:
            for fid in comp:
                f = funcs[fid]
                is_entry = bool(
                    set(f["annotations"]) & {"JavascriptInterface", "RequestMapping", "GetMapping", "PostMapping"}
                    or (f["lang"] != "java" and (f["is_jni_export"] or fid in jni_reg_c) and (not has_java or not exp_short))
                    or (
                        f["lang"] == "java"
                        and f["method_name"] in {"onCreate", "onNewIntent", "onResume", "onReceive", "handleIntent", "query", "openFile"}
                        and (f["class_name"] in exp_short or (not exp_short and f["class_name"] not in unexp_short))
                    )
                )

                env: dict[str, dict[str, Any]] = {}
                local_types: dict[str, str] = dict(f.get("param_types") or {})
                local_constructed: set[str] = set()
                known_consts: dict[str, str] = {}
                pts_to: dict[str, str] = {}
                var_access_path: dict[str, tuple[str, str]] = {}
                local_offsets: dict[tuple[str, str], set[Any]] = {}
                local_offset_fns: dict[tuple[str, str], set[int]] = {}
                param_idx_by_name = {pn: idx_p for idx_p, pn in enumerate(f["params"])}

                ever_tainted: set[str] = set()
                overwritten_const: set[str] = set()
                any_sink = False
                any_tainted_sink = False
                saw_unguarded_taint_sink = False
                saw_infeasible_sink = False
                derived_from_vars: dict[str, set[str]] = {}
                canonical_path_vars: set[str] = set()
                checked_non_abs_vars: set[str] = set()
                has_throw_exit = False
                called_throwing_validator = False
                has_false_return = False
                true_return_guards: list[dict[int, set[str]]] = []
                non_bool_exit_guards: list[dict[int, set[str]]] = []
                verified_fn_guards: set[str] = set()
                pending_selective_guards: set[str] = set()
                has_sdk_branch_py = _py_is_sdk_cond(f["body"])
                s_ret_flag_facts: list[dict[str, Any]] = []
                s_ret_flag_or_params: set[int] = set()
                s_ret_intent_implicit = False
                saw_safe_pi_py = False
                saw_vuln_pi_py = False
                saw_benign_picker_py = False
                saw_tainted_uri_grant_py = False
                ended_with_terminal = False

                # Check static final boolean/int class constants in enclosing file
                for fcm_k in re.finditer(
                    r"\bfinal\s+(?:static\s+)?(?:boolean|int|String)\s+([A-Za-z_$][\w$]*)\s*=\s*(true|false|-?\d+|\"[^\"]*\")\s*;",
                    f["file_clean"],
                ):
                    known_consts[fcm_k.group(1)] = _py_norm_lit(fcm_k.group(2))

                if f.get("is_serializable") and f["method_name"] in {"finalize", "readObject"}:
                    for fm_s in re.finditer(r"\bprivate\s+(?:long|int|String)\s+([A-Za-z_$][\w$]*)\s*;", f["file_clean"]):
                        fn_s = fm_s.group(1)
                        env[fn_s] = _new_vstate({("src", f"serializable_field:{fn_s}", f["start_line"])})

                is_explicitly_unexported_py = (
                    f["lang"] == "java"
                    and not is_entry
                    and f["class_name"].split("$", 1)[0] in unexp_short
                )
                upcalls_by_line_f: dict[int, list[tuple[str, str, list[str], str]]] = {}
                for ln_u, uc_cls, uc_meth, u_args, u_lhs in jni_upcalls_by_cfid.get(fid, ()):
                    upcalls_by_line_f.setdefault(ln_u, []).append((uc_cls, uc_meth, u_args, u_lhs))

                if f.get("is_closure"):
                    for cv_n in f.get("captured_vars") or ():
                        c_origs: set[Any] = {("cap", cv_n)}
                        c_guards: set[str] = set()
                        if (f["class_name"], cv_n) in intent_key_fields_py:
                            ik_c, ig_c = intent_key_fields_py[(f["class_name"], cv_n)]
                            c_origs.add(("intent_extra", ik_c))
                            c_guards |= ig_c
                        if (f["class_name"], cv_n) in tainted_fields:
                            sl_c, swl_c = tainted_fields[(f["class_name"], cv_n)]
                            c_origs.add(("src", sl_c, swl_c))
                            c_guards |= tainted_field_guards.get((f["class_name"], cv_n), set())
                        env[cv_n] = _new_vstate(c_origs, c_guards)
                for idx_p, pn in enumerate(f["params"]):
                    origs: set[Any] = {("param", idx_p)}
                    pt_raw = (f.get("param_types") or {}).get(pn, "")
                    is_jni_num_c = idx_p in jni_numeric_c_params_py.get(fid, set())
                    is_num_pt = is_jni_num_c or pt_raw in {"int", "long", "short", "byte", "boolean", "float", "double", "Int", "Long", "Boolean", "Double", "Float", "uint32_t", "int32_t", "_DWORD"}
                    if (f["lang"] != "java" and is_entry and idx_p >= 2) or (
                        f["lang"] == "java" and set(f["annotations"]) & {"JavascriptInterface", "RequestMapping", "GetMapping", "PostMapping"}
                    ):
                        origs.add(("src", f"param:{pn}", f["start_line"]))
                    env[pn] = _new_vstate(
                        origs,
                        vuln_mask=_PY_VULN_NUMERIC_ONLY if is_num_pt else _PY_VULN_ALL,
                        char_mask=0 if is_num_pt else _PY_CHAR_ALL,
                    )

                s_p2r: set[int] = set()
                s_p2r_guards: dict[int, set[str]] = {}
                s_p2r_vuln: dict[int, int] = {}
                s_p2r_char: dict[int, int] = {}
                s_ret_url_locked_list: list[bool] = []
                s_ret_intent_locked_list: list[bool] = []
                s_ret_uri_grant = False
                s_ret_closures: list[int] = []
                s_s2r: list[tuple[str, int]] = []
                s_ret_types: set[str] = set()
                s_pguards: dict[int, set[str]] = {}
                s_normal_pguards: dict[int, set[str]] = {}
                s_normal_pmasks: dict[int, tuple[int, int]] = {}
                s_p2f: list[tuple[int, str, str, int]] = []
                s_p2off: list[tuple[int, int, str, int]] = []
                s_out_p2p: list[tuple[int, int]] = []
                s_out_src: list[tuple[int, str, int]] = []
                s_p2sinks: list[dict[str, Any]] = []
                s_f2sinks: list[dict[str, Any]] = []
                s_cap2sinks: list[dict[str, Any]] = []
                s_cap2ret: list[tuple[str, set[str], int, int]] = []
                s_cb_effects: list[dict[str, Any]] = []
                s_ret_intent_target_cls = ""
                s_ret_intent_extra_slots: dict[str, dict[str, Any]] = {}
                s_ik2sinks: list[dict[str, Any]] = []
                s_p2ipc: list[dict[str, Any]] = []

                raw_lines_f = f["body"].splitlines()
                lines = list(raw_lines_f)
                logical_lines_py: list[tuple[int, str]] = []
                _li_p = 0
                while _li_p < len(raw_lines_f):
                    _s0 = raw_lines_f[_li_p].strip()
                    if not _s0:
                        _li_p += 1
                        continue
                    _is_ctrl = _s0.startswith(("if ", "if(", "else ", "while ", "while(", "for ", "for(", "switch ", "switch(", "when ", "when(", "try", "catch"))
                    _acc = _s0
                    if not _is_ctrl:
                        def _pdepth_py(txt_p: str) -> int:
                            dp_v, iq_v, es_v = 0, "", False
                            for ch_v in txt_p:
                                if iq_v:
                                    if es_v:
                                        es_v = False
                                    elif ch_v == "\\":
                                        es_v = True
                                    elif ch_v == iq_v:
                                        iq_v = ""
                                    continue
                                if ch_v in ('"', "'"):
                                    iq_v = ch_v
                                elif ch_v == "(":
                                    dp_v += 1
                                elif ch_v == ")":
                                    dp_v -= 1
                            return dp_v
                        def _needs_cont_py(cur_s: str, nxt_s: str, pd_i: int) -> bool:
                            if pd_i > 0:
                                return True
                            ct_s = cur_s.rstrip()
                            tr_eq = ct_s.endswith("=") and not ct_s.endswith(("==", "!=", "<=", ">="))
                            return tr_eq or ct_s.endswith(("|", " or", "+")) or nxt_s.startswith(".")

                        _pd = _pdepth_py(_acc)
                        _jcnt = 0
                        while _li_p + 1 < len(raw_lines_f) and _jcnt < 16:
                            _nxt = raw_lines_f[_li_p + 1].strip()
                            if _nxt in {"{", "}"} or not _needs_cont_py(_acc, _nxt, _pd):
                                break
                            _li_p += 1
                            _jcnt += 1
                            if _nxt:
                                _acc = (_acc + _nxt) if _nxt.startswith(".") else (_acc + " " + _nxt)
                                _pd = _pdepth_py(_acc)
                    logical_lines_py.append((_li_p, _acc))
                    _li_p += 1
                # Stack of (kind, optional PathAtom)
                block_stack: list[tuple[str, tuple[str, bool, str] | None]] = []
                switch_var_stack: list[str] = []
                active_case_atom: tuple[str, bool, str] | None = None
                in_partial_if = False
                partial_if_vars: set[str] = set()

                def _cur_atoms() -> set[tuple[str, bool, str]]:
                    ats = {a for _, a in block_stack if a is not None}
                    if active_case_atom is not None:
                        ats.add(active_case_atom)
                    return ats

                def _eval_flag_expr_py(expr_f: str, in_intent_ctx: bool = False) -> dict[str, Any]:
                    ef = expr_f.strip().rstrip(";")
                    while _py_matching_outer_parens(ef):
                        ef = ef[1:-1].strip()
                    if "?" in ef and ":" in ef:
                        qi = ef.find("?")
                        ci = ef.rfind(":")
                        if 0 < qi < ci:
                            cp_f, tp_f, fp_f = ef[:qi].strip(), ef[qi + 1 : ci].strip(), ef[ci + 1 :].strip()
                            return _py_flag_join(
                                [_eval_flag_expr_py(tp_f, in_intent_ctx), _eval_flag_expr_py(fp_f, in_intent_ctx)],
                                _py_is_sdk_cond(cp_f),
                            )
                    # Split top-level `|` or Kotlin ` or `
                    or_parts = re.split(r"\s*(?:\|(?!\|)|\bor\b)\s*", ef)
                    if len(or_parts) > 1 and "(" not in ef:
                        acc_f = _eval_flag_expr_py(or_parts[0], in_intent_ctx)
                        for op_p in or_parts[1:]:
                            acc_f = _py_flag_or(acc_f, _eval_flag_expr_py(op_p, in_intent_ctx))
                        return acc_f
                    if "&" in ef and "&&" not in ef and "(" not in ef:
                        lhs_a, rhs_a = ef.split("&", 1)
                        rhs_t = rhs_a.strip()
                        if rhs_t.startswith("~"):
                            return _py_flag_clear(_eval_flag_expr_py(lhs_a, in_intent_ctx), _eval_flag_expr_py(rhs_t[1:], in_intent_ctx))
                    atom_b = _py_parse_flag_atom(ef, in_intent_ctx)
                    if atom_b is not None:
                        return _py_flag_exact(atom_b)
                    if ef in env:
                        return dict(env[ef]["flag_fact"])
                    tc = _py_parse_top_call(ef)
                    if tc is not None:
                        rc_f, mn_f, args_f = tc
                        r_hint_f = _infer_recv_hint_py(f, rc_f, local_types) if f["lang"] == "java" else rc_f
                        targs_f = resolve_callees_py(fid, r_hint_f, mn_f, False)
                        cf_list: list[dict[str, Any]] = []
                        for tfid_f, is_j_f in targs_f:
                            ash_f = 2 if is_j_f else 0
                            cs_f = summaries[tfid_f]
                            if cs_f.get("has_ret_flag"):
                                cur_cf = dict(cs_f["ret_flag_fact"])
                                for rp_f in cs_f.get("ret_flag_or_params", ()):
                                    if rp_f >= ash_f and (rp_f - ash_f) < len(args_f):
                                        cur_cf = _py_flag_or(cur_cf, _eval_flag_expr_py(args_f[rp_f - ash_f], in_intent_ctx))
                                cf_list.append(cur_cf)
                        if cf_list:
                            return _py_flag_join(cf_list, False)
                    return _py_flag_exact(0)

                for l_off, raw_ln in logical_lines_py:
                    ln = f["start_line"] + l_off + 1
                    st = raw_ln.strip()
                    if not st:
                        continue

                    pre_depth = sum(1 for k, _ in block_stack if k == "cond")
                    closes_b = st.count("}")
                    last_popped_atom: tuple[str, bool, str] | None = None
                    for _ in range(closes_b):
                        if block_stack:
                            pk, pa = block_stack.pop()
                            last_popped_atom = pa
                            if pk == "switch":
                                active_case_atom = None
                                popped_sw = switch_var_stack.pop() if switch_var_stack else ""
                                if popped_sw:
                                    for ev_st in env.values():
                                        ev_st["atoms"] = {a for a in ev_st["atoms"] if a[0] != popped_sw}

                    # Switch statement header `switch (sel) {`
                    m_sw = re.match(r"^switch\s*\((.+)\)\s*\{?", st)
                    if m_sw:
                        sel_s = m_sw.group(1).strip()
                        sw_var = sel_s if re.fullmatch(r"[A-Za-z_$][\w$]*", sel_s) else ""
                        switch_var_stack.append(sw_var)
                        if "{" in st:
                            block_stack.append(("switch", None))
                        active_case_atom = None
                        continue

                    # Switch case label `case X:` / `default:`
                    m_case = re.match(r"^case\s+([^:]+?)\s*:\s*(.*)$", st)
                    if m_case:
                        clit = _py_norm_lit(m_case.group(1))
                        sw_v = switch_var_stack[-1] if switch_var_stack else ""
                        if sw_v:
                            if sw_v in known_consts and known_consts[sw_v] != clit:
                                active_case_atom = ("__DEAD__", True, "1")
                            else:
                                active_case_atom = (sw_v, True, clit)
                        st = m_case.group(2).strip()
                        if not st or st == "break;":
                            if st == "break;":
                                active_case_atom = None
                            continue
                    elif st.startswith("default:"):
                        active_case_atom = None
                        st = st[8:].strip()
                        if not st or st == "break;":
                            continue
                    elif st == "break;":
                        active_case_atom = None
                        continue

                    # Parse `if (...)` / `else if (...)` / `else`
                    pushed_this_line = False
                    if re.match(r"^(?:\}\s*)?else\s+if\s*\(", st) or st.startswith(("if ", "if(")):
                        lp_c = st.find("(")
                        rp_c = st.rfind(")")
                        if "{" in st:
                            rp_c = st[: st.find("{")].rfind(")")
                        cond_s = st[lp_c + 1 : rp_c].strip() if (lp_c != -1 and rp_c > lp_c) else ""
                        b_atom = _py_extract_cond_atom(cond_s, known_consts) if cond_s else None

                        has_throw_near = any(
                            ("throw " in lines[j] or "abort(" in lines[j] or "exit(" in lines[j])
                            for j in range(l_off, min(len(lines), l_off + 5))
                        )
                        if has_throw_near:
                            has_throw_exit = True
                        has_exit = has_throw_near or any(
                            ("return" in lines[j])
                            for j in range(l_off, min(len(lines), l_off + 5))
                        )
                        if ".isAbsolute(" in cond_s and has_exit:
                            for id_abs in re.findall(r"\b([A-Za-z_$][\w$]*)\b", cond_s):
                                if id_abs in env:
                                    checked_non_abs_vars.add(id_abs)
                                for d_abs in derived_from_vars.get(id_abs, ()):
                                    checked_non_abs_vars.add(d_abs)

                        if "{" in st and not has_exit:
                            for _ in range(st.count("{")):
                                block_stack.append(("cond", b_atom))
                            pushed_this_line = True
                        elif "{" in st:
                            for _ in range(st.count("{")):
                                block_stack.append(("cond", b_atom))
                            pushed_this_line = True

                        # Numeric interval & upper/lower guard extraction on early-return or condition
                        gkind = None
                        clamp_hi_val: int | None = None
                        clamp_lo_val: int | None = None
                        if re.search(r"\b(?:isWikimediaAuthority|isTrustedHost|isAllowedHost|verifyHost|equals)\b|\.endsWith\s*\(\s*\"\.", st):
                            gkind = "host"
                        elif re.search(r"\b(?:getCanonicalPath|getCanonicalFile|toRealPath|realpath|PathToRealPath)\b", st) or (
                            ".startsWith(" in cond_s
                            and any(
                                id_sw in canonical_path_vars
                                for id_sw in re.findall(r"\b([A-Za-z_$][\w$]*)\b", cond_s.split(".startsWith(", 1)[0])
                            )
                        ):
                            gkind = "path"
                        else:
                            # Check numeric bounds e.g. `if ((unsigned int)n > 256) return;` or `if (n < 0 || n > 64) return;`
                            for m_nb in re.finditer(
                                r"(?:\(\s*(unsigned[^)]*|uint32_t|size_t)\s*\)\s*)?\b([A-Za-z_]\w*)\s*(<=|<|>=|>)\s*(?:sizeof\s*\(\s*([A-Za-z_]\w*)\s*\)|(-?(?:0x[0-9A-Fa-f]+|\d+))[uUlL]*)",
                                cond_s,
                            ):
                                is_u = bool(m_nb.group(1))
                                vn_b = m_nb.group(2)
                                op_b = m_nb.group(3)
                                if m_nb.group(4) and m_nb.group(4) in env and env[m_nb.group(4)]["fixed_buf_cap"] is not None:
                                    bound_v = int(env[m_nb.group(4)]["fixed_buf_cap"])
                                else:
                                    bound_v = _py_parse_int(m_nb.group(5) or "")
                                if bound_v is None or vn_b not in env:
                                    continue
                                if has_exit and pre_depth == 0:
                                    # Negated fall-through after early exit!
                                    if op_b in {">", ">="} and bound_v > 0:
                                        eff_hi = bound_v if op_b == ">" else bound_v - 1
                                        clamp_hi_val = eff_hi
                                        gkind = "upper"
                                        if is_u:
                                            clamp_lo_val = 0
                                    elif op_b in {"<", "<="} and bound_v <= 0:
                                        clamp_lo_val = bound_v if op_b == "<" else bound_v + 1
                                        if gkind != "upper":
                                            gkind = "lower"
                                else:
                                    # Inside true branch `if (n <= 64) { memcpy(..., n); }`
                                    if op_b in {"<=", "<"} and bound_v > 0:
                                        clamp_hi_val = bound_v if op_b == "<=" else bound_v - 1
                                        gkind = "upper"
                                        if is_u:
                                            clamp_lo_val = 0
                            if not gkind:
                                core_c = cond_s.strip()
                                while _py_matching_outer_parens(core_c):
                                    core_c = core_c[1:-1].strip()
                                for sfx_c in ("== false", "== 0", "!= 0", "== true"):
                                    if core_c.endswith(sfx_c):
                                        core_c = core_c[: -len(sfx_c)].strip()
                                if core_c.startswith("!"):
                                    core_c = core_c[1:].strip()
                                parsed_cg = _py_parse_top_call(core_c)
                                cg_sites: list[tuple[str, str, list[str]]] = []
                                if parsed_cg is not None:
                                    cg_sites.append(parsed_cg)
                                else:
                                    for cm_g in call_tok_re.finditer(cond_s):
                                        if not cm_g.group(1):
                                            lp_g = cond_s.find("(", cm_g.start())
                                            rp_g = _py_find_matching_paren(cond_s, lp_g)
                                            ag = _py_split_top_args(cond_s[lp_g + 1 : rp_g]) if (lp_g != -1 and rp_g > lp_g) else []
                                            cg_sites.append((cm_g.group(2) or "", cm_g.group(3) or "", ag))
                                for raw_rg, m_g, args_g in cg_sites:
                                    r_g = _infer_recv_hint_py(f, raw_rg, local_types) if f["lang"] == "java" else local_types.get(raw_rg, raw_rg)
                                    cands_g = resolve_callees_py(fid, r_g, m_g, False)
                                    if cands_g:
                                        has_real_g = any(not funcs[cf_g].get("is_disabled_noop_stub") for cf_g, _ in cands_g)
                                        act_g = [
                                            (cf_g, ij) for cf_g, ij in cands_g
                                            if not has_real_g or not funcs[cf_g].get("is_disabled_noop_stub")
                                        ]
                                        for ai_g, av_g in enumerate(args_g):
                                            av_t = av_g.strip()
                                            if av_t not in env:
                                                av_root = re.split(r"[.?(]", av_t, maxsplit=1)[0].strip()
                                                if av_root in env:
                                                    av_t = av_root
                                            if av_t in env:
                                                must_s: set[str] | None = None
                                                for cf_g, _ in act_g:
                                                    gs_here = set(summaries[cf_g]["param_guards"].get(ai_g, set())) | set(
                                                        summaries[cf_g]["normal_exit_param_guards"].get(ai_g, set())
                                                    )
                                                    must_s = gs_here if must_s is None else (must_s & gs_here)
                                                if must_s:
                                                    gkind = next(iter(must_s))
                                                    if has_exit and pre_depth == 0 and not saw_unguarded_taint_sink:
                                                        verified_fn_guards |= must_s
                        # Strict regex allowlist check `x.matches("^[A-Za-z0-9_-]+$")` / `Pattern.matches("...", x)`
                        m_rx = re.search(r'\.matches\s*\(\s*("[^"]+")\s*\)|Pattern\.matches\s*\(\s*("[^"]+")\s*,\s*([A-Za-z_$][\w$]*)', cond_s)
                        if m_rx and _py_is_strict_alnum_regex(m_rx.group(1) or m_rx.group(2) or ""):
                            is_neg_rx = cond_s.lstrip("(").strip().startswith("!") or "== false" in cond_s
                            rx_toks = {m_rx.group(3)} if m_rx.group(3) else set(re.findall(r"\b([A-Za-z_$][\w$]*)\b", cond_s.split(".matches", 1)[0]))
                            for rt_v in list(rx_toks):
                                rx_toks |= derived_from_vars.get(rt_v, set())
                            if (has_exit and pre_depth == 0 and is_neg_rx) or (not has_exit and not is_neg_rx):
                                for rt_v in rx_toks:
                                    if rt_v in env:
                                        env[rt_v] = {
                                            **env[rt_v],
                                            "vuln_mask": env[rt_v]["vuln_mask"] & _PY_VULN_NUMERIC_ONLY,
                                            "char_mask": 0,
                                            "guards": set(env[rt_v]["guards"]) | {"path", "escape", "host"},
                                        }
                                if has_exit and pre_depth == 0 and not saw_unguarded_taint_sink:
                                    verified_fn_guards |= {"path", "escape", "host"}
                            elif not is_neg_rx and "return true" in "\n".join(lines[l_off : min(len(lines), l_off + 4)]):
                                for rt_v in rx_toks:
                                    if rt_v in env:
                                        env[rt_v] = {**env[rt_v], "guards": set(env[rt_v]["guards"]) | {"path", "escape", "host"}}

                        if gkind:
                            is_neg_cond = cond_s.lstrip("(").strip().startswith("!") or "!= " in cond_s or "== false" in cond_s
                            cand_toks: set[str] = set()
                            for tok in re.findall(r"\b([A-Za-z_$][\w$]*)\b", cond_s):
                                if tok in env:
                                    cand_toks.add(tok)
                                for d_tok in derived_from_vars.get(tok, ()):
                                    if d_tok in env:
                                        cand_toks.add(d_tok)
                            for tok in cand_toks:
                                if (has_exit and pre_depth == 0) or (not is_neg_cond and "return true" in "\n".join(lines[l_off : min(len(lines), l_off + 4)])):
                                    ng = set(env[tok]["guards"]) | {gkind}
                                    if clamp_lo_val is not None and clamp_lo_val >= 0:
                                        ng.add("lower")
                                    nhi = min(env[tok]["hi"], clamp_hi_val) if (clamp_hi_val is not None and env[tok]["has_upper"]) else (clamp_hi_val if clamp_hi_val is not None else env[tok]["hi"])
                                    nlo = max(env[tok]["lo"], clamp_lo_val) if clamp_lo_val is not None else env[tok]["lo"]
                                    env[tok] = {
                                        **env[tok],
                                        "guards": ng,
                                        "hi": nhi,
                                        "lo": nlo,
                                        "has_upper": env[tok]["has_upper"] or (clamp_hi_val is not None),
                                    }
                                elif gkind != "lower":
                                    in_partial_if = True
                                    partial_if_vars.add(tok)
                        # If inline single-line `if (cond) stmt;` without `{`, execute trailing stmt under `b_atom`!
                        if "{" not in st and rp_c != -1 and rp_c + 1 < len(st):
                            trailing = st[rp_c + 1 :].strip()
                            if trailing and not trailing.startswith(("return", "throw")):
                                block_stack.append(("inline_if", b_atom))
                                st = trailing
                                pushed_this_line = True
                            else:
                                continue
                        else:
                            continue
                    elif re.match(r"^(?:\}\s*)?else\b", st) and "{" in st:
                        neg_atom = (last_popped_atom[0], not last_popped_atom[1], last_popped_atom[2]) if (last_popped_atom and last_popped_atom[0] != "__DEAD__") else None
                        for _ in range(st.count("{")):
                            block_stack.append(("cond", neg_atom))
                        pushed_this_line = True
                        continue

                    if st.startswith("while"):
                        m_wa = re.search(r"\(\s*([A-Za-z_$][\w$]*)\s*=\s*([^=][^;\n]*?)\)\s*!=", st)
                        if m_wa:
                            wa_var, wa_rhs = m_wa.group(1), m_wa.group(2).strip()
                            wa_origs: set[Any] = set()
                            if _PY_SRC_API_RE.search(wa_rhs):
                                wa_origs.add(("src", _PY_SRC_API_RE.search(wa_rhs).group(1), ln))
                            for wt in re.findall(r"\b([A-Za-z_$][\w$]*)\b", wa_rhs):
                                if wt in env and not env[wt]["const"]:
                                    wa_origs |= env[wt]["origins"]
                            if wa_origs:
                                ever_tainted.add(wa_var)
                            env[wa_var] = _new_vstate(wa_origs)

                    opens_b = st.count("{")
                    if opens_b > 0 and not pushed_this_line:
                        bkind = "try" if (st.startswith(("try", "while", "for", "synchronized")) or "catch" in st or "finally" in st) else "cond"
                        for _ in range(opens_b):
                            block_stack.append((bkind, None))

                    post_cond_depth = sum(1 for k, _ in block_stack if k == "cond")
                    if post_cond_depth == 0 and in_partial_if:
                        for pv in partial_if_vars:
                            if pv in env:
                                env[pv] = {**env[pv], "guards": set(), "partial_phi": True}
                        in_partial_if = False
                        partial_if_vars.clear()
                    if st == "}":
                        continue

                    cur_atoms = _cur_atoms()
                    bb_feasible = _py_atoms_sat(cur_atoms)

                    # Pop inline one-line `if` atom at end of this iteration via helper flag
                    has_inline_if = bool(block_stack and block_stack[-1][0] == "inline_if")

                    def _pop_inline() -> None:
                        if has_inline_if and block_stack and block_stack[-1][0] == "inline_if":
                            block_stack.pop()

                    m_arr = _PY_FIXED_ARR_RE.search(st)
                    if m_arr and "=" not in st:
                        elem_stride = _py_type_stride(m_arr.group(1))
                        cnt_v = _py_parse_int(m_arr.group(3))
                        cap_b = (cnt_v * elem_stride) if cnt_v is not None else 64
                        env[m_arr.group(2)] = _new_vstate(fixed_buf_cap=cap_b)
                        _pop_inline()
                        continue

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
                                continue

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
                                    continue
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
                                    continue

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
                        continue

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
                        continue

                    # 4. Throw / Return statements
                    if st.startswith("throw "):
                        has_throw_exit = True
                        if sum(1 for k, _ in block_stack if k == "cond") == 0:
                            ended_with_terminal = True
                        _pop_inline()
                        continue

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
                                    continue

                            # Address-of `pp = &cmd;`
                            rhs_nocast = re.sub(r"^\(\s*[^()]+\s*\)\s*", "", rhs_s).strip()
                            if rhs_nocast.startswith("&") and re.fullmatch(r"[A-Za-z_]\w*", rhs_nocast[1:].strip()):
                                pts_to[vname] = rhs_nocast[1:].strip()
                                env[vname] = _new_vstate()
                                _pop_inline()
                                continue

                            if _PY_CONST_RE.match(rhs_s) and not op_plus_eq:
                                if switch_var_stack and vname in env and env[vname]["origins"]:
                                    # Phi-union across sibling `switch` arms preserves taint from earlier `case` arm
                                    _pop_inline()
                                    continue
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
                                continue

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
                                    continue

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
                        continue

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

                            for fs in summaries[cf_c]["field_to_sinks"]:
                                bp = fs["base_param"]
                                if bp >= sh and (bp - sh) < len(cargs) and bb_feasible:
                                    b_arg_raw = cargs[bp - sh]
                                    b_toks = re.findall(r"\b([A-Za-z_]\w*)\b", b_arg_raw)
                                    b_arg = b_toks[-1] if b_toks else b_arg_raw
                                    step_fs = {
                                        "symbol": funcs[cf_c]["symbol"],
                                        "rel_path": f["rel_path"],
                                        "line": ln,
                                        "role": "struct_offset_hop",
                                        "detail": f"passes `{fs['field']}` into `{funcs[cf_c]['symbol']}`",
                                    }
                                    for o in local_offsets.get((b_arg, fs["field"]), set()):
                                        if o[0] == "param":
                                            s_p2sinks.append(
                                                {
                                                    "param_idx": o[1],
                                                    "sink_kind": fs["sink_kind"],
                                                    "sink_sig": fs["sink_sig"],
                                                    "hops": fs["hops"] + 1,
                                                    "sink_fid": fs["sink_fid"],
                                                    "sink_line": fs["sink_line"],
                                                    "crosses_jni": is_j,
                                                    "partial_phi": False,
                                                    "dst_fixed_cap": None,
                                                    "alloc_ovf": None,
                                                    "steps": [step_fs, *fs["steps"]],
                                                }
                                            )
                                        elif o[0] == "src" and sweep == 1:
                                            sfn = funcs[fs["sink_fid"]]
                                            findings.append(
                                                {
                                                    "violation_kind": "ir_ssa_jni_native_taint_to_sink"
                                                    if is_j
                                                    else ("ir_ssa_ida_unbounded_memcpy" if fs["sink_kind"].startswith("mem_copy") else "ir_ssa_field_lifecycle_taint_to_sink"),
                                                    "sink_kind": fs["sink_kind"],
                                                    "sink_signal": fs["sink_sig"],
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
                                                    "sink_line": fs["sink_line"],
                                                    "sink_language": sfn["lang"],
                                                    "hop_count": fs["hops"] + 1,
                                                    "crosses_jni": is_j,
                                                    "via_field_or_offset": fs["field"],
                                                    "guard_note": "unguarded_struct_offset_flow",
                                                    "witness_chain": [
                                                        {"symbol": f["symbol"], "rel_path": f["rel_path"], "line": o[2], "role": "entry_source", "detail": o[1]},
                                                        step_fs,
                                                        *fs["steps"],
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
                                                        "field": fs["field"],
                                                        "sink_kind": fs["sink_kind"],
                                                        "sink_sig": fs["sink_sig"],
                                                        "hops": fs["hops"] + 1,
                                                        "sink_fid": fs["sink_fid"],
                                                        "sink_line": fs["sink_line"],
                                                        "steps": [step_fs, *fs["steps"]],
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

                    _pop_inline()

                if not ended_with_terminal:
                    non_bool_exit_guards.append(
                        {
                            pidx_s: set(env.get(pn_s, {}).get("guards", set()))
                            for pidx_s, pn_s in enumerate(f["params"])
                        }
                    )
                if has_false_return and true_return_guards:
                    for pidx_s in range(len(f["params"])):
                        inter_s: set[str] | None = None
                        for snap_t in true_return_guards:
                            gh = snap_t.get(pidx_s, set())
                            inter_s = set(gh) if inter_s is None else (inter_s & gh)
                        if inter_s:
                            s_pguards.setdefault(pidx_s, set()).update(inter_s)
                if not saw_unguarded_taint_sink and pending_selective_guards:
                    verified_fn_guards |= pending_selective_guards
                if saw_safe_pi_py and not saw_vuln_pi_py:
                    verified_fn_guards.add("pending_intent_immutable")
                if saw_benign_picker_py and not saw_tainted_uri_grant_py:
                    verified_fn_guards.add("intent_grant_benign_picker")
                joined_rff = _py_flag_join(s_ret_flag_facts, has_sdk_branch_py) if s_ret_flag_facts else _py_flag_exact(0)
                has_rff = bool(s_ret_flag_facts) and (joined_rff["may"] != 0 or joined_rff["cleared"] != 0 or bool(s_ret_flag_or_params))

                if (has_throw_exit or called_throwing_validator) and not has_false_return and non_bool_exit_guards:
                    for pidx_s, pn_s in enumerate(f["params"]):
                        inter_n: set[str] | None = None
                        for snap_n in non_bool_exit_guards:
                            gh = snap_n.get(pidx_s, set())
                            inter_n = set(gh) if inter_n is None else (inter_n & gh)
                        fin_n = set(inter_n or ())
                        if len(non_bool_exit_guards) == 1:
                            fin_n |= s_p2r_guards.get(pidx_s, set())
                        if fin_n:
                            s_normal_pguards[pidx_s] = fin_n
                        if pn_s in env and (env[pn_s]["vuln_mask"] != _PY_VULN_ALL or env[pn_s]["char_mask"] != _PY_CHAR_ALL):
                            s_normal_pmasks[pidx_s] = (env[pn_s]["vuln_mask"], env[pn_s]["char_mask"])

                summaries[fid] = {
                    "param_to_ret": s_p2r,
                    "param_to_ret_guards": s_p2r_guards,
                    "param_to_ret_vuln": s_p2r_vuln,
                    "param_to_ret_char": s_p2r_char,
                    "ret_url_host_locked": bool(s_ret_url_locked_list) and all(s_ret_url_locked_list),
                    "ret_intent_locked": bool(s_ret_intent_locked_list) and all(s_ret_intent_locked_list),
                    "ret_intent_uri_grant": s_ret_uri_grant,
                    "ret_closures": s_ret_closures,
                    "source_to_ret": s_s2r,
                    "ret_concrete_types": s_ret_types,
                    "param_guards": s_pguards,
                    "normal_exit_param_guards": s_normal_pguards,
                    "normal_exit_param_masks": s_normal_pmasks,
                    "param_to_field": s_p2f,
                    "param_to_offset": s_p2off,
                    "out_param_from_param": s_out_p2p,
                    "out_param_from_source": s_out_src,
                    "param_to_sinks": s_p2sinks,
                    "field_to_sinks": s_f2sinks,
                    "captured_to_sinks": s_cap2sinks,
                    "captured_to_ret": s_cap2ret,
                    "callback_effects": s_cb_effects,
                    "ret_intent_target_cls": s_ret_intent_target_cls,
                    "ret_intent_extra_slots": s_ret_intent_extra_slots,
                    "intent_key_to_sinks": s_ik2sinks,
                    "param_to_ipc_dispatches": s_p2ipc,
                    "has_ret_flag": has_rff,
                    "ret_flag_fact": joined_rff,
                    "ret_flag_or_params": s_ret_flag_or_params,
                    "ret_intent_implicit": s_ret_intent_implicit,
                }
                if sweep == 1 and verified_fn_guards:
                    verified_guards_out.append(
                        {
                            "rel_path": f["rel_path"],
                            "symbol": f["symbol"],
                            "method_name": f["method_name"],
                            "start_line": f["start_line"],
                            "guards": sorted(verified_fn_guards),
                        }
                    )
                if sweep == 1 and any_sink and not any_tainted_sink:
                    if overwritten_const:
                        disproofs.append(
                            {
                                "rel_path": f["rel_path"],
                                "symbol": f["symbol"],
                                "method_name": f["method_name"],
                                "start_line": f["start_line"],
                                "overwritten_vars": sorted(overwritten_const),
                                "disproof_kind": "const_overwrite",
                            }
                        )
                    elif saw_infeasible_sink:
                        disproofs.append(
                            {
                                "rel_path": f["rel_path"],
                                "symbol": f["symbol"],
                                "method_name": f["method_name"],
                                "start_line": f["start_line"],
                                "overwritten_vars": ["<infeasible_branch_predicate>"],
                                "disproof_kind": "infeasible_path",
                            }
                        )


    round1_res = finalize_py_contracts_and_eig(
        funcs=funcs,
        sccs=sccs,
        summaries=summaries,
        all_ipc_dispatches_py=all_ipc_dispatches_py,
        all_ext_obs_py=all_ext_obs_py,
        boundary_contracts_py=boundary_contracts_py,
        findings=findings,
        disproofs=disproofs,
        verified_guards_out=verified_guards_out,
        jni_links=jni_links,
        c_by_name=c_by_name,
        jni_numeric_c_params_py=jni_numeric_c_params_py,
        trans_subtypes_py=trans_subtypes_py,
        cha_rta_edges_py=cha_rta_edges_py,
        closures_lowered_py=closures_lowered_py,
        exp_short=exp_short,
        unexp_short=unexp_short,
        user_supplied_ext=user_ext_copy,
        enable_auto_verify=auto_eig_second_pass,
    )
    raw_auto_ver_map = round1_res.get("auto_verified_summaries") or {}
    auto_ver_map, _rej_r1_auto = filter_verified_external_summaries(raw_auto_ver_map, trust_tier="auto_eig")
    round1_res["auto_verified_summaries"] = auto_ver_map
    if auto_eig_second_pass and _prebuilt_idx is None and auto_ver_map:
        ext_map_ref = idx_ctx["ext_summaries_map"]
        for ek_a, esp_a in auto_ver_map.items():
            ext_map_ref.setdefault(ek_a, esp_a)
        round2_res = _python_analyze_ir_ssa(
            source_root,
            rel_files,
            exported_classes,
            unexported_classes,
            max_hops=max_hops,
            external_summaries=user_ext_copy,
            auto_eig_second_pass=False,
            _prebuilt_idx=idx_ctx,
        )
        r1_eigs = round1_res["external_eig_summaries"]
        fired_by_t: dict[str, int] = {}
        act_total = 0
        for bc_r2 in round2_res["boundary_contracts"]:
            if bc_r2["contract_kind"] == "external_library_summary" and bc_r2["target_symbol"] not in user_ext_copy:
                fired_by_t[bc_r2["target_symbol"]] = fired_by_t.get(bc_r2["target_symbol"], 0) + 1
                act_total += 1
        for rec_r1 in r1_eigs:
            rec_r1["round2_contracts_fired"] = fired_by_t.get(rec_r1["external_symbol"], 0)
        round2_res["external_eig_summaries"] = r1_eigs
        round2_res["auto_verified_summaries"] = auto_ver_map
        st_r2 = round2_res["stats"]
        st_r2["external_eig_candidates_count"] = round1_res["stats"]["external_eig_candidates_count"]
        st_r2["eig_auto_verified_count"] = len(auto_ver_map)
        st_r2["eig_second_pass_executed"] = True
        st_r2["eig_round2_new_findings"] = max(0, len(round2_res["findings"]) - len(round1_res["findings"]))
        st_r2["eig_round2_new_verified_guards"] = max(0, len(round2_res["verified_guards"]) - len(round1_res["verified_guards"]))
        st_r2["eig_round2_contracts_activated"] = act_total
        return round2_res
    return round1_res
