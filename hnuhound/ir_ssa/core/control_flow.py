"""Control-flow, branch-stack, path-predicate, and guard-lifting stage for IR-SSA core."""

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

from .state import FunctionEvalState, SolverSharedState, new_vstate as _new_vstate


def step_control_flow(fs: FunctionEvalState, ss: SolverSharedState, l_off: int, raw_ln: str) -> bool:
    """Process switch/case/if/else/brace control-flow and path feasibility for one logical line.

    Returns True if the line was fully handled and callers should advance to the next logical line.
    """
    f = fs.f
    fid = fs.fid
    funcs = ss.funcs
    summaries = ss.summaries
    call_tok_re = ss.call_tok_re
    _infer_recv_hint_py = ss.infer_recv_hint
    resolve_callees_py = ss.resolve_callees

    env = fs.env
    local_types = fs.local_types
    known_consts = fs.known_consts
    ever_tainted = fs.ever_tainted
    derived_from_vars = fs.derived_from_vars
    canonical_path_vars = fs.canonical_path_vars
    checked_non_abs_vars = fs.checked_non_abs_vars
    verified_fn_guards = fs.verified_fn_guards
    saw_unguarded_taint_sink = fs.saw_unguarded_taint_sink
    lines = fs.lines
    block_stack = fs.block_stack
    switch_var_stack = fs.switch_var_stack
    active_case_atom = fs.active_case_atom
    in_partial_if = fs.in_partial_if
    partial_if_vars = fs.partial_if_vars
    has_throw_exit = fs.has_throw_exit

    ln = fs.ln
    st = fs.st
    post_cond_depth = fs.post_cond_depth
    cur_atoms = fs.cur_atoms
    bb_feasible = fs.bb_feasible
    has_inline_if = False

    def _cur_atoms() -> set[tuple[str, bool, str]]:
        ats = {a for _, a in block_stack if a is not None}
        if active_case_atom is not None:
            ats.add(active_case_atom)
        return ats

    try:
        ln = f["start_line"] + l_off + 1
        st = raw_ln.strip()
        if not st:
            return True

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
            return True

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
                return True
        elif st.startswith("default:"):
            active_case_atom = None
            st = st[8:].strip()
            if not st or st == "break;":
                return True
        elif st == "break;":
            active_case_atom = None
            return True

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
                    return True
            else:
                return True
        elif re.match(r"^(?:\}\s*)?else\b", st) and "{" in st:
            neg_atom = (last_popped_atom[0], not last_popped_atom[1], last_popped_atom[2]) if (last_popped_atom and last_popped_atom[0] != "__DEAD__") else None
            for _ in range(st.count("{")):
                block_stack.append(("cond", neg_atom))
            pushed_this_line = True
            return True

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
            return True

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
            return True


        return False
    finally:
        fs.ln = ln
        fs.st = st
        fs.active_case_atom = active_case_atom
        fs.in_partial_if = in_partial_if
        fs.has_throw_exit = has_throw_exit
        fs.post_cond_depth = post_cond_depth
        fs.cur_atoms = cur_atoms
        fs.bb_feasible = bb_feasible
        fs.has_inline_if = has_inline_if
