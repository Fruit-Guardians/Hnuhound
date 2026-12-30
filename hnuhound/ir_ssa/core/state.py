"""Shared & per-function abstract interpreter state for Hnuhound IR-SSA core."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
import re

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


SINK_MAP: dict[str, tuple[str, str]] = {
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


def init_empty_summary() -> dict[str, Any]:
    return {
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


def new_vstate(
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


def join_logical_lines(body: str) -> tuple[list[str], list[tuple[int, str]]]:
    """Stitch multi-line expressions and chained method calls into logical lines."""
    raw_lines_f = body.splitlines()
    lines = list(raw_lines_f)
    logical_lines_py: list[tuple[int, str]] = []
    _li_p = 0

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

    while _li_p < len(raw_lines_f):
        _s0 = raw_lines_f[_li_p].strip()
        if not _s0:
            _li_p += 1
            continue
        _is_ctrl = _s0.startswith(("if ", "if(", "else ", "while ", "while(", "for ", "for(", "switch ", "switch(", "when ", "when(", "try", "catch"))
        _acc = _s0
        if not _is_ctrl:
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
    return lines, logical_lines_py


@dataclass(slots=True)
class SolverSharedState:
    """Repo-wide index, summaries, and cross-function outputs shared across both SCC sweeps."""

    idx_ctx: dict[str, Any]
    max_hops: int
    funcs: list[dict[str, Any]]
    sccs: list[list[int]]
    has_java: bool
    closures_lowered_py: int
    cha_rta_edges_py: int
    trans_subtypes_py: dict[str, set[str]]
    direct_parents_py: dict[str, set[str]]
    xta_field_types_py: dict[Any, Any]
    c_by_name: dict[str, list[int]]
    jni_reg_c: set[int]
    jni_links: list[dict[str, Any]]
    jni_numeric_c_params_py: dict[int, set[int]]
    jni_upcalls_by_cfid: dict[int, list[Any]]
    exp_short: set[str]
    unexp_short: set[str]
    call_tok_re: Any
    resolve_extra_key: Any
    lookup_ext_summary: Any
    infer_recv_hint: Any
    resolve_callees: Any
    known_fqcns_py: set[str]
    summaries: list[dict[str, Any]] = field(default_factory=list)
    tainted_fields: dict[tuple[str, str], tuple[str, int]] = field(default_factory=dict)
    tainted_field_guards: dict[tuple[str, str], set[str]] = field(default_factory=dict)
    intent_key_fields_py: dict[tuple[str, str], tuple[str, set[str]]] = field(default_factory=dict)
    all_ipc_dispatches_py: list[dict[str, Any]] = field(default_factory=list)
    all_ext_obs_py: list[dict[str, Any]] = field(default_factory=list)
    boundary_contracts_py: list[dict[str, Any]] = field(default_factory=list)
    findings: list[dict[str, Any]] = field(default_factory=list)
    disproofs: list[dict[str, Any]] = field(default_factory=list)
    verified_guards_out: list[dict[str, Any]] = field(default_factory=list)
    sink_map: dict[str, tuple[str, str]] = field(default_factory=lambda: dict(SINK_MAP))

    @classmethod
    def from_index(cls, idx_ctx: dict[str, Any], max_hops: int) -> "SolverSharedState":
        funcs = idx_ctx["funcs"]
        return cls(
            idx_ctx=idx_ctx,
            max_hops=max_hops,
            funcs=funcs,
            sccs=idx_ctx["sccs"],
            has_java=idx_ctx["has_java"],
            closures_lowered_py=idx_ctx["closures_lowered_py"],
            cha_rta_edges_py=idx_ctx["cha_rta_edges_py"],
            trans_subtypes_py=idx_ctx["trans_subtypes_py"],
            direct_parents_py=idx_ctx["direct_parents_py"],
            xta_field_types_py=idx_ctx["xta_field_types_py"],
            c_by_name=idx_ctx["c_by_name"],
            jni_reg_c=idx_ctx["jni_reg_c"],
            jni_links=idx_ctx["jni_links"],
            jni_numeric_c_params_py=idx_ctx["jni_numeric_c_params_py"],
            jni_upcalls_by_cfid=idx_ctx["jni_upcalls_by_cfid"],
            exp_short=idx_ctx["exp_short"],
            unexp_short=idx_ctx["unexp_short"],
            call_tok_re=idx_ctx["call_tok_re"],
            resolve_extra_key=idx_ctx["_resolve_extra_key_py"],
            lookup_ext_summary=idx_ctx["_lookup_ext_summary_py"],
            infer_recv_hint=idx_ctx["_infer_recv_hint_py"],
            resolve_callees=idx_ctx["resolve_callees_py"],
            known_fqcns_py=idx_ctx.get("known_fqcns_py") or set(),
            summaries=[init_empty_summary() for _ in funcs],
        )


@dataclass(slots=True)
class FunctionEvalState:
    """Per-function micro-SSA symbolic evaluation state."""

    sweep: int
    fid: int
    f: dict[str, Any]
    is_entry: bool
    is_explicitly_unexported_py: bool
    env: dict[str, dict[str, Any]]
    local_types: dict[str, str]
    local_constructed: set[str]
    known_consts: dict[str, str]
    pts_to: dict[str, str]
    var_access_path: dict[str, tuple[str, str]]
    local_offsets: dict[tuple[str, str], set[Any]]
    local_offset_fns: dict[tuple[str, str], set[int]]
    param_idx_by_name: dict[str, int]
    ever_tainted: set[str]
    overwritten_const: set[str]
    derived_from_vars: dict[str, set[str]]
    canonical_path_vars: set[str]
    checked_non_abs_vars: set[str]
    true_return_guards: list[dict[int, set[str]]]
    non_bool_exit_guards: list[dict[int, set[str]]]
    verified_fn_guards: set[str]
    pending_selective_guards: set[str]
    has_sdk_branch_py: bool
    s_ret_flag_facts: list[dict[str, Any]]
    s_ret_flag_or_params: set[int]
    upcalls_by_line_f: dict[int, list[tuple[str, str, list[str], str]]]
    s_p2r: set[int]
    s_p2r_guards: dict[int, set[str]]
    s_p2r_vuln: dict[int, int]
    s_p2r_char: dict[int, int]
    s_ret_url_locked_list: list[bool]
    s_ret_intent_locked_list: list[bool]
    s_ret_closures: list[int]
    s_s2r: list[tuple[str, int]]
    s_ret_types: set[str]
    s_pguards: dict[int, set[str]]
    s_normal_pguards: dict[int, set[str]]
    s_normal_pmasks: dict[int, tuple[int, int]]
    s_p2f: list[tuple[int, str, str, int]]
    s_p2off: list[tuple[int, int, str, int]]
    s_out_p2p: list[tuple[int, int]]
    s_out_src: list[tuple[int, str, int]]
    s_p2sinks: list[dict[str, Any]]
    s_f2sinks: list[dict[str, Any]]
    s_cap2sinks: list[dict[str, Any]]
    s_cap2ret: list[tuple[str, set[str], int, int]]
    s_cb_effects: list[dict[str, Any]]
    s_ret_intent_extra_slots: dict[str, dict[str, Any]]
    s_ik2sinks: list[dict[str, Any]]
    s_p2ipc: list[dict[str, Any]]
    lines: list[str]
    logical_lines: list[tuple[int, str]]
    block_stack: list[tuple[str, tuple[str, bool, str] | None]] = field(default_factory=list)
    switch_var_stack: list[str] = field(default_factory=list)
    active_case_atom: tuple[str, bool, str] | None = None
    in_partial_if: bool = False
    partial_if_vars: set[str] = field(default_factory=set)
    # Mutable scalar flags synced across stages
    any_sink: bool = False
    any_tainted_sink: bool = False
    saw_unguarded_taint_sink: bool = False
    saw_infeasible_sink: bool = False
    has_throw_exit: bool = False
    called_throwing_validator: bool = False
    has_false_return: bool = False
    s_ret_uri_grant: bool = False
    s_ret_intent_target_cls: str = ""
    s_ret_intent_implicit: bool = False
    saw_safe_pi_py: bool = False
    saw_vuln_pi_py: bool = False
    saw_benign_picker_py: bool = False
    saw_tainted_uri_grant_py: bool = False
    ended_with_terminal: bool = False
    # Per-line transient state passed from control_flow -> assignments -> call_dispatch
    ln: int = 0
    st: str = ""
    post_cond_depth: int = 0
    cur_atoms: set[tuple[str, bool, str]] = field(default_factory=set)
    bb_feasible: bool = True
    has_inline_if: bool = False

    def current_atoms(self) -> set[tuple[str, bool, str]]:
        ats = {a for _, a in self.block_stack if a is not None}
        if self.active_case_atom is not None:
            ats.add(self.active_case_atom)
        return ats

    def pop_inline(self) -> None:
        if self.has_inline_if and self.block_stack and self.block_stack[-1][0] == "inline_if":
            self.block_stack.pop()


def eval_flag_expr(fs: FunctionEvalState, ss: SolverSharedState, expr_f: str, in_intent_ctx: bool = False) -> dict[str, Any]:
    """Evaluate PendingIntent / Intent flag bitfield expressions interprocedurally."""
    ef = expr_f.strip().rstrip(";")
    while _py_matching_outer_parens(ef):
        ef = ef[1:-1].strip()
    if "?" in ef and ":" in ef:
        qi = ef.find("?")
        ci = ef.rfind(":")
        if 0 < qi < ci:
            cp_f, tp_f, fp_f = ef[:qi].strip(), ef[qi + 1 : ci].strip(), ef[ci + 1 :].strip()
            return _py_flag_join(
                [eval_flag_expr(fs, ss, tp_f, in_intent_ctx), eval_flag_expr(fs, ss, fp_f, in_intent_ctx)],
                _py_is_sdk_cond(cp_f),
            )
    or_parts = re.split(r"\s*(?:\|(?!\|)|\bor\b)\s*", ef)
    if len(or_parts) > 1 and "(" not in ef:
        acc_f = eval_flag_expr(fs, ss, or_parts[0], in_intent_ctx)
        for op_p in or_parts[1:]:
            acc_f = _py_flag_or(acc_f, eval_flag_expr(fs, ss, op_p, in_intent_ctx))
        return acc_f
    if "&" in ef and "&&" not in ef and "(" not in ef:
        lhs_a, rhs_a = ef.split("&", 1)
        rhs_t = rhs_a.strip()
        if rhs_t.startswith("~"):
            return _py_flag_clear(
                eval_flag_expr(fs, ss, lhs_a, in_intent_ctx),
                eval_flag_expr(fs, ss, rhs_t[1:], in_intent_ctx),
            )
    atom_b = _py_parse_flag_atom(ef, in_intent_ctx)
    if atom_b is not None:
        return _py_flag_exact(atom_b)
    if ef in fs.env:
        return dict(fs.env[ef]["flag_fact"])
    tc = _py_parse_top_call(ef)
    if tc is not None:
        rc_f, mn_f, args_f = tc
        r_hint_f = ss.infer_recv_hint(fs.f, rc_f, fs.local_types) if fs.f["lang"] == "java" else rc_f
        targs_f = ss.resolve_callees(fs.fid, r_hint_f, mn_f, False)
        cf_list: list[dict[str, Any]] = []
        for tfid_f, is_j_f in targs_f:
            ash_f = 2 if is_j_f else 0
            cs_f = ss.summaries[tfid_f]
            if cs_f.get("has_ret_flag"):
                cur_cf = dict(cs_f["ret_flag_fact"])
                for rp_f in cs_f.get("ret_flag_or_params", ()):
                    if rp_f >= ash_f and (rp_f - ash_f) < len(args_f):
                        cur_cf = _py_flag_or(cur_cf, eval_flag_expr(fs, ss, args_f[rp_f - ash_f], in_intent_ctx))
                cf_list.append(cur_cf)
        if cf_list:
            return _py_flag_join(cf_list, False)
    return _py_flag_exact(0)


def init_function_state(ss: SolverSharedState, sweep: int, fid: int) -> FunctionEvalState:
    """Initialize per-function symbolic environment, closures, parameters, and logical lines."""
    f = ss.funcs[fid]
    is_entry = bool(
        set(f["annotations"]) & {"JavascriptInterface", "RequestMapping", "GetMapping", "PostMapping"}
        or (f["lang"] != "java" and (f["is_jni_export"] or fid in ss.jni_reg_c) and (not ss.has_java or not ss.exp_short))
        or (
            f["lang"] == "java"
            and f["method_name"] in {"onCreate", "onNewIntent", "onResume", "onReceive", "handleIntent", "query", "openFile"}
            and (f["class_name"] in ss.exp_short or (not ss.exp_short and f["class_name"] not in ss.unexp_short))
        )
    )
    env: dict[str, dict[str, Any]] = {}
    local_types: dict[str, str] = dict(f.get("param_types") or {})
    known_consts: dict[str, str] = {}
    for fcm_k in re.finditer(
        r"\bfinal\s+(?:static\s+)?(?:boolean|int|String)\s+([A-Za-z_$][\w$]*)\s*=\s*(true|false|-?\d+|\"[^\"]*\")\s*;",
        f["file_clean"],
    ):
        known_consts[fcm_k.group(1)] = _py_norm_lit(fcm_k.group(2))

    if f.get("is_serializable") and f["method_name"] in {"finalize", "readObject"}:
        for fm_s in re.finditer(r"\bprivate\s+(?:long|int|String)\s+([A-Za-z_$][\w$]*)\s*;", f["file_clean"]):
            fn_s = fm_s.group(1)
            env[fn_s] = new_vstate({("src", f"serializable_field:{fn_s}", f["start_line"])})

    is_explicitly_unexported_py = (
        f["lang"] == "java"
        and not is_entry
        and f["class_name"].split("$", 1)[0] in ss.unexp_short
    )
    upcalls_by_line_f: dict[int, list[tuple[str, str, list[str], str]]] = {}
    for ln_u, uc_cls, uc_meth, u_args, u_lhs in ss.jni_upcalls_by_cfid.get(fid, ()):
        upcalls_by_line_f.setdefault(ln_u, []).append((uc_cls, uc_meth, u_args, u_lhs))

    if f.get("is_closure"):
        for cv_n in f.get("captured_vars") or ():
            c_origs: set[Any] = {("cap", cv_n)}
            c_guards: set[str] = set()
            if (f["class_name"], cv_n) in ss.intent_key_fields_py:
                ik_c, ig_c = ss.intent_key_fields_py[(f["class_name"], cv_n)]
                c_origs.add(("intent_extra", ik_c))
                c_guards |= ig_c
            if (f["class_name"], cv_n) in ss.tainted_fields:
                sl_c, swl_c = ss.tainted_fields[(f["class_name"], cv_n)]
                c_origs.add(("src", sl_c, swl_c))
                c_guards |= ss.tainted_field_guards.get((f["class_name"], cv_n), set())
            env[cv_n] = new_vstate(c_origs, c_guards)

    for idx_p, pn in enumerate(f["params"]):
        origs: set[Any] = {("param", idx_p)}
        pt_raw = (f.get("param_types") or {}).get(pn, "")
        is_jni_num_c = idx_p in ss.jni_numeric_c_params_py.get(fid, set())
        is_num_pt = is_jni_num_c or pt_raw in {
            "int", "long", "short", "byte", "boolean", "float", "double",
            "Int", "Long", "Boolean", "Double", "Float", "uint32_t", "int32_t", "_DWORD",
        }
        if (f["lang"] != "java" and is_entry and idx_p >= 2) or (
            f["lang"] == "java" and set(f["annotations"]) & {"JavascriptInterface", "RequestMapping", "GetMapping", "PostMapping"}
        ):
            origs.add(("src", f"param:{pn}", f["start_line"]))
        env[pn] = new_vstate(
            origs,
            vuln_mask=_PY_VULN_NUMERIC_ONLY if is_num_pt else _PY_VULN_ALL,
            char_mask=0 if is_num_pt else _PY_CHAR_ALL,
        )

    lines, logical_lines = join_logical_lines(f["body"])
    return FunctionEvalState(
        sweep=sweep,
        fid=fid,
        f=f,
        is_entry=is_entry,
        is_explicitly_unexported_py=is_explicitly_unexported_py,
        env=env,
        local_types=local_types,
        local_constructed=set(),
        known_consts=known_consts,
        pts_to={},
        var_access_path={},
        local_offsets={},
        local_offset_fns={},
        param_idx_by_name={pn: idx_p for idx_p, pn in enumerate(f["params"])},
        ever_tainted=set(),
        overwritten_const=set(),
        derived_from_vars={},
        canonical_path_vars=set(),
        checked_non_abs_vars=set(),
        true_return_guards=[],
        non_bool_exit_guards=[],
        verified_fn_guards=set(),
        pending_selective_guards=set(),
        has_sdk_branch_py=_py_is_sdk_cond(f["body"]),
        s_ret_flag_facts=[],
        s_ret_flag_or_params=set(),
        upcalls_by_line_f=upcalls_by_line_f,
        s_p2r=set(),
        s_p2r_guards={},
        s_p2r_vuln={},
        s_p2r_char={},
        s_ret_url_locked_list=[],
        s_ret_intent_locked_list=[],
        s_ret_closures=[],
        s_s2r=[],
        s_ret_types=set(),
        s_pguards={},
        s_normal_pguards={},
        s_normal_pmasks={},
        s_p2f=[],
        s_p2off=[],
        s_out_p2p=[],
        s_out_src=[],
        s_p2sinks=[],
        s_f2sinks=[],
        s_cap2sinks=[],
        s_cap2ret=[],
        s_cb_effects=[],
        s_ret_intent_extra_slots={},
        s_ik2sinks=[],
        s_p2ipc=[],
        lines=lines,
        logical_lines=logical_lines,
    )
