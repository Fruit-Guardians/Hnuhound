"""Z3 AST expression parsing, dominating guard extraction, and caller disjunction builders."""

from __future__ import annotations

import re
from typing import Any

from ..models import SurfaceNode

from .syntax import (
    _C_ASSERT_RE,
    _C_BITMASK_ASSIGN_RE,
    _C_CLAMP_IF_RE,
    _C_EARLY_EXIT_IF_RE,
    _C_MIN_CLAMP_RE,
    _C_NON_VAR_KEYWORDS,
    _IDENT_RE,
    _MACRO_CONST_RE,
    _MACRO_CONST_VALS,
    _UNSIGNED_PROMO_RE,
    _expand_with_aliases,
    _extract_call_at,
    _extract_top_level_aliases,
    _normalize_sizeof,
    _parse_int_lit,
    _strip_casts,
    _strip_outer_parens,
    _substitute_params,
    _z3,
)
from .interproc import (
    InterprocZ3Context,
    ValidatorSummary,
    _ParsedFuncRecord,
    _SIMPLE_CMP_CHECK_RE,
)

# ---------------------------------------------------------------------------
# Z3 AST Builders & Interprocedural Guard / Caller Constraint Translators
# ---------------------------------------------------------------------------

def _parse_linear_or_mul_int_expr(
    expr: str,
    vars_map: dict[str, Any],
    *,
    bv_bits: int | None = None,
    var_prefix: str = "",
) -> Any | None:
    """Safely parse a simple arithmetic expression (`+`, `-`, `*`, `/`, parens, vars, ints) into a Z3 AST."""
    if _z3 is None:
        return None
    cleaned = _strip_casts(_normalize_sizeof(expr)).strip()
    if not cleaned or len(cleaned) > 160:
        return None
    cleaned = _MACRO_CONST_RE.sub(lambda m: str(_MACRO_CONST_VALS[m.group(0)]), cleaned)
    if re.search(r"->|\.|\[|\]|&|\||\^|~|\?|:|\"|'", cleaned):
        return None
    if re.search(r"\b[A-Za-z_]\w*\s*\(", cleaned):
        return None

    tokens = re.findall(r"0x[0-9a-fA-F]+|\d+|[A-Za-z_]\w*|[+\-*/()]", cleaned)
    if "".join(tokens) != re.sub(r"\s+", "", cleaned):
        return None

    pos = 0

    def _mk_const(v: int) -> Any:
        return _z3.BitVecVal(v, bv_bits) if bv_bits is not None else _z3.IntVal(v)

    def _mk_var(name: str) -> Any:
        key = f"{var_prefix}{name}"
        if key not in vars_map:
            vars_map[key] = _z3.BitVec(key, bv_bits) if bv_bits is not None else _z3.Int(key)
        return vars_map[key]

    def _parse_expr() -> Any | None:
        nonlocal pos
        left = _parse_term()
        if left is None:
            return None
        while pos < len(tokens) and tokens[pos] in {"+", "-"}:
            op = tokens[pos]
            pos += 1
            right = _parse_term()
            if right is None:
                return None
            left = (left + right) if op == "+" else (left - right)
        return left

    def _parse_term() -> Any | None:
        nonlocal pos
        left = _parse_factor()
        if left is None:
            return None
        while pos < len(tokens) and tokens[pos] in {"*", "/"}:
            op = tokens[pos]
            pos += 1
            right = _parse_factor()
            if right is None:
                return None
            if op == "*":
                left = left * right
            else:
                if bv_bits is not None:
                    left = _z3.UDiv(left, right)
                else:
                    left = left / right
        return left

    def _parse_factor() -> Any | None:
        nonlocal pos
        if pos >= len(tokens):
            return None
        tok = tokens[pos]
        if tok == "(":
            pos += 1
            inner = _parse_expr()
            if inner is None or pos >= len(tokens) or tokens[pos] != ")":
                return None
            pos += 1
            return inner
        if tok == "-":
            pos += 1
            inner = _parse_factor()
            return (-inner) if inner is not None else None
        lit = _parse_int_lit(tok)
        if lit is not None:
            pos += 1
            return _mk_const(lit)
        if re.fullmatch(r"[A-Za-z_]\w*", tok) and tok not in _C_NON_VAR_KEYWORDS:
            pos += 1
            return _mk_var(tok)
        return None

    res = _parse_expr()
    if res is None or pos != len(tokens):
        return None
    return res


def _parse_cmp_atom(
    atom: str,
    vars_map: dict[str, Any],
    *,
    bv_bits: int | None = None,
    unsigned_vars: set[str] | None = None,
    negate: bool = False,
    var_prefix: str = "",
) -> Any | None:
    """Parse a single comparison `lhs OP rhs` into a Z3 BoolRef with C99 unsigned promotion."""
    if _z3 is None:
        return None
    s = _strip_outer_parens(atom)
    m = _SIMPLE_CMP_CHECK_RE.match(s)
    if not m:
        return None
    lhs_s, op, rhs_s = m.group(1), m.group(2), m.group(3)
    lhs = _parse_linear_or_mul_int_expr(lhs_s, vars_map, bv_bits=bv_bits, var_prefix=var_prefix)
    rhs = _parse_linear_or_mul_int_expr(rhs_s, vars_map, bv_bits=bv_bits, var_prefix=var_prefix)
    if lhs is None or rhs is None:
        return None

    use_unsigned = False
    if bv_bits is not None:
        # C99 usual arithmetic conversions: unsigned constants (`UINT_MAX`, `SIZE_MAX`, `sizeof`, `0xFFFFFFFF`, `1U`) promote to unsigned
        if _UNSIGNED_PROMO_RE.search(lhs_s + " " + rhs_s):
            use_unsigned = True
        elif unsigned_vars:
            ids = set(_IDENT_RE.findall(lhs_s + " " + rhs_s))
            if ids & unsigned_vars:
                use_unsigned = True

    # Fast exact 64-bit division-free identity for 32-bit unsigned `lhs OP (num / den)` overflow guards
    if bv_bits == 32 and use_unsigned and op in {"<", "<=", ">", ">="} and "/" in rhs_s and "+" not in rhs_s and "-" not in rhs_s:
        m_div = re.match(r"^\s*(.+?)\s*/\s*(.+?)\s*$", rhs_s)
        if m_div:
            num32 = _parse_linear_or_mul_int_expr(m_div.group(1), vars_map, bv_bits=32, var_prefix=var_prefix)
            den32 = _parse_linear_or_mul_int_expr(m_div.group(2), vars_map, bv_bits=32, var_prefix=var_prefix)
            if num32 is not None and den32 is not None:
                lhs64 = _z3.ZeroExt(32, lhs)
                num64 = _z3.ZeroExt(32, num32)
                den64 = _z3.ZeroExt(32, den32)
                one64 = _z3.BitVecVal(1, 64)
                if op == ">":
                    fast_c = _z3.UGT(lhs64 * den64, num64)
                    fb_c = _z3.UGT(lhs, rhs)
                elif op == "<=":
                    fast_c = _z3.ULE(lhs64 * den64, num64)
                    fb_c = _z3.ULE(lhs, rhs)
                elif op == ">=":
                    fast_c = _z3.UGT((lhs64 + one64) * den64, num64)
                    fb_c = _z3.UGE(lhs, rhs)
                else:  # "<"
                    fast_c = _z3.ULE((lhs64 + one64) * den64, num64)
                    fb_c = _z3.ULT(lhs, rhs)
                cond = _z3.If(den32 == _z3.BitVecVal(0, 32), fb_c, fast_c)
                return _z3.Not(cond) if negate else cond

    # Preserve 64-bit widening casts like `(uint64_t)currlen + len >= INT_MAX - sizeof(...) / 2`
    # so 32-bit BV wrap-around cannot bypass an explicit 64-bit overflow guard.
    if bv_bits == 32 and op in {"<", "<=", ">", ">="} and re.search(
        r"\(\s*(?:u?int64_t|unsigned\s+long\s+long|size_t)\s*\)", lhs_s
    ):
        widened_map = {k: _z3.ZeroExt(32, v) for k, v in vars_map.items()}
        lhs64 = _parse_linear_or_mul_int_expr(lhs_s, widened_map, bv_bits=64, var_prefix=var_prefix)
        rhs64 = _z3.ZeroExt(32, rhs)
        if lhs64 is not None:
            if op == "<":
                cond = _z3.ULT(lhs64, rhs64)
            elif op == "<=":
                cond = _z3.ULE(lhs64, rhs64)
            elif op == ">":
                cond = _z3.UGT(lhs64, rhs64)
            else:
                cond = _z3.UGE(lhs64, rhs64)
            return _z3.Not(cond) if negate else cond

    if op == "==":
        cond = lhs == rhs
    elif op == "!=":
        cond = lhs != rhs
    elif op == "<":
        cond = _z3.ULT(lhs, rhs) if (bv_bits is not None and use_unsigned) else (lhs < rhs)
    elif op == "<=":
        cond = _z3.ULE(lhs, rhs) if (bv_bits is not None and use_unsigned) else (lhs <= rhs)
    elif op == ">":
        cond = _z3.UGT(lhs, rhs) if (bv_bits is not None and use_unsigned) else (lhs > rhs)
    else:  # >=
        cond = _z3.UGE(lhs, rhs) if (bv_bits is not None and use_unsigned) else (lhs >= rhs)

    return _z3.Not(cond) if negate else cond


def _find_open_enclosing_ifs(prefix_code: str) -> list[str]:
    """Return conditions of `if (COND) {` blocks whose `{` remains open at the end of `prefix_code`."""
    open_ifs: list[tuple[int, str]] = []
    stack_depths = 0
    idx = 0
    n = len(prefix_code)
    if_hdr_re = re.compile(r"\bif\s*\(")

    # Scan sequentially tracking `{` and `}` so closed `if` blocks are popped
    pos_to_if: dict[int, str] = {}
    for m in if_hdr_re.finditer(prefix_code):
        parsed = _extract_call_at(prefix_code, m.end() - 1)
        if parsed is None:
            continue
        _, close_p = parsed
        cond_s = prefix_code[m.end() : close_p].strip()
        # Look for `{` immediately following `)`
        rest = prefix_code[close_p + 1 :]
        m_brace = re.match(r"^\s*\{", rest)
        if m_brace:
            brace_idx = close_p + 1 + m_brace.end() - 1
            pos_to_if[brace_idx] = cond_s

    brace_stack: list[str | None] = []
    while idx < n:
        ch = prefix_code[idx]
        if ch == "{":
            brace_stack.append(pos_to_if.get(idx))
        elif ch == "}":
            if brace_stack:
                brace_stack.pop()
        idx += 1

    return [c for c in brace_stack if c]


def _instantiate_validator_postconditions(
    vsum: ValidatorSummary,
    actual_args: list[str],
    vars_map: dict[str, Any],
    *,
    bv_bits: int | None = None,
    unsigned_vars: set[str] | None = None,
    var_prefix: str = "",
) -> list[Any]:
    if _z3 is None or len(actual_args) != len(vsum.params):
        return []
    pmap = dict(zip(vsum.params, actual_args))
    eff_unsigned = set(unsigned_vars or ())
    # Propagate unsignedness from validator formal parameter to single-identifier actual argument
    for fp, aa in pmap.items():
        if fp in vsum.unsigned_params and re.fullmatch(r"[A-Za-z_]\w*", aa.strip()):
            eff_unsigned.add(aa.strip())

    out: list[Any] = []
    for kind, payload, neg in vsum.postconditions:
        if kind == "cmp":
            inst = _substitute_params(str(payload), pmap)
            c = _parse_cmp_atom(
                inst,
                vars_map,
                bv_bits=bv_bits,
                unsigned_vars=eff_unsigned,
                negate=neg,
                var_prefix=var_prefix,
            )
            if c is not None:
                out.append(c)
        elif kind == "not_and":
            sub_cs = []
            for sub_atom in payload:
                inst = _substitute_params(str(sub_atom), pmap)
                c = _parse_cmp_atom(
                    inst,
                    vars_map,
                    bv_bits=bv_bits,
                    unsigned_vars=eff_unsigned,
                    negate=False,
                    var_prefix=var_prefix,
                )
                if c is not None:
                    sub_cs.append(c)
                else:
                    sub_cs = []
                    break
            if sub_cs:
                out.append(_z3.Not(_z3.And(*sub_cs)))
    return out


def _extract_dominating_guard_constraints(
    prefix_code: str,
    vars_map: dict[str, Any],
    *,
    bv_bits: int | None = None,
    unsigned_vars: set[str] | None = None,
    interproc: InterprocZ3Context | None = None,
    applied_validators: list[str] | None = None,
    var_prefix: str = "",
) -> list[Any]:
    """Extract Z3 constraints from local guards, clamps, bitmasks, and cross-function validator calls."""
    if _z3 is None:
        return []
    constraints: list[Any] = []
    aliases = _extract_top_level_aliases(prefix_code)

    # 1. Early-exit guards: `if (A || B) return;` => NOT(A) AND NOT(B)
    for m in _C_EARLY_EXIT_IF_RE.finditer(prefix_code):
        cond_str = _substitute_params(m.group(1).strip(), aliases) if aliases else m.group(1).strip()
        if "||" in cond_str and "&&" not in cond_str:
            parts = [p.strip() for p in cond_str.split("||") if p.strip()]
            for p in parts:
                c = _parse_cmp_atom(
                    p, vars_map, bv_bits=bv_bits, unsigned_vars=unsigned_vars, negate=True, var_prefix=var_prefix
                )
                if c is not None:
                    constraints.append(c)
        elif "&&" in cond_str and "||" not in cond_str:
            parts = [p.strip() for p in cond_str.split("&&") if p.strip()]
            parsed = [
                _parse_cmp_atom(
                    p, vars_map, bv_bits=bv_bits, unsigned_vars=unsigned_vars, negate=False, var_prefix=var_prefix
                )
                for p in parts
            ]
            if parsed and all(x is not None for x in parsed):
                constraints.append(_z3.Not(_z3.And(*parsed)))
        else:
            c = _parse_cmp_atom(
                cond_str, vars_map, bv_bits=bv_bits, unsigned_vars=unsigned_vars, negate=True, var_prefix=var_prefix
            )
            if c is not None:
                constraints.append(c)

    # 2. Enclosing open positive `if (COND) { ... <sink>` blocks
    open_if_conds = _find_open_enclosing_ifs(prefix_code)
    for raw_oc in open_if_conds:
        oc = _substitute_params(raw_oc, aliases) if aliases else raw_oc
        if "||" not in oc:
            for part in [p.strip() for p in oc.split("&&") if p.strip()]:
                c = _parse_cmp_atom(
                    part, vars_map, bv_bits=bv_bits, unsigned_vars=unsigned_vars, negate=False, var_prefix=var_prefix
                )
                if c is not None:
                    constraints.append(c)

    # 3. Positive assertions: `assert(cond)` => cond
    for m in _C_ASSERT_RE.finditer(prefix_code):
        cond_str = _substitute_params(m.group(1).strip(), aliases) if aliases else m.group(1).strip()
        is_neg = m.group(0).startswith(("BUG_ON", "WARN_ON"))
        for p in [x.strip() for x in cond_str.split("&&") if x.strip()]:
            c = _parse_cmp_atom(
                p, vars_map, bv_bits=bv_bits, unsigned_vars=unsigned_vars, negate=is_neg, var_prefix=var_prefix
            )
            if c is not None:
                constraints.append(c)

    # 4. Clamping (`if (x > MAX) x = MAX;` / `x = MIN(x, MAX);`) & Bitmasks (`x = y & 0xFF;`)
    for mc in _C_CLAMP_IF_RE.finditer(prefix_code):
        v_cl, cap_cl = mc.group(1), mc.group(2)
        c = _parse_cmp_atom(
            f"{v_cl} <= {cap_cl}",
            vars_map,
            bv_bits=bv_bits,
            unsigned_vars=unsigned_vars,
            negate=False,
            var_prefix=var_prefix,
        )
        if c is not None:
            constraints.append(c)

    for mm in _C_MIN_CLAMP_RE.finditer(prefix_code):
        lhs_v, a1, a2 = mm.group(1), mm.group(2).strip(), mm.group(3).strip()
        bound_s = a2 if a1 == lhs_v else (a1 if a2 == lhs_v else None)
        if bound_s:
            c = _parse_cmp_atom(
                f"{lhs_v} <= {bound_s}",
                vars_map,
                bv_bits=bv_bits,
                unsigned_vars=unsigned_vars,
                negate=False,
                var_prefix=var_prefix,
            )
            if c is not None:
                constraints.append(c)

    for mu16 in re.finditer(
        r"\b(?:\w*(?:getShort|getUShort|ReadUint16|read_u16)\s*\([^;\n]*&\s*([A-Za-z_]\w*)\s*\)|([A-Za-z_]\w*)\s*=\s*(?:ntohs|htons|le16toh|be16toh)\s*\()",
        prefix_code,
    ):
        v16 = mu16.group(1) or mu16.group(2)
        if v16:
            c16 = _parse_cmp_atom(
                f"{v16} <= 65535",
                vars_map,
                bv_bits=bv_bits,
                unsigned_vars=(unsigned_vars or set()) | {v16},
                negate=False,
                var_prefix=var_prefix,
            )
            c16_lo = _parse_cmp_atom(
                f"{v16} >= 0",
                vars_map,
                bv_bits=bv_bits,
                unsigned_vars=None,
                negate=False,
                var_prefix=var_prefix,
            )
            if c16 is not None:
                constraints.append(c16)
            if c16_lo is not None:
                constraints.append(c16_lo)

    for mb in _C_BITMASK_ASSIGN_RE.finditer(prefix_code):
        v_bm = mb.group(1)
        mask_val = _parse_int_lit(mb.group(2))
        if mask_val is not None and 0 < mask_val <= 0x7FFFFFFF:
            c_hi = _parse_cmp_atom(
                f"{v_bm} <= {mask_val}",
                vars_map,
                bv_bits=bv_bits,
                unsigned_vars=(unsigned_vars or set()) | {v_bm},
                negate=False,
                var_prefix=var_prefix,
            )
            c_lo = _parse_cmp_atom(
                f"{v_bm} >= 0",
                vars_map,
                bv_bits=bv_bits,
                unsigned_vars=None,
                negate=False,
                var_prefix=var_prefix,
            )
            if c_hi is not None:
                constraints.append(c_hi)
            if c_lo is not None:
                constraints.append(c_lo)

    # 5. Cross-function validator summaries (`if (!check_bounds(a, b)) return;`, `ensure_bounds(a, b);`, etc.)
    if interproc and interproc.validators:
        v_names = sorted(interproc.validators.keys(), key=len, reverse=True)
        v_call_re = re.compile(r"\b(" + "|".join(re.escape(v) for v in v_names) + r")\s*\(")

        # 5a. Early-exit validator checks
        for em in _C_EARLY_EXIT_IF_RE.finditer(prefix_code):
            cond_raw = em.group(1).strip()
            for vm in v_call_re.finditer(cond_raw):
                vname = vm.group(1)
                vsum = interproc.validators[vname]
                parsed_call = _extract_call_at(cond_raw, vm.end() - 1)
                if parsed_call is None:
                    continue
                v_args, close_idx = parsed_call
                before_call = cond_raw[: vm.start()].strip()
                after_call = cond_raw[close_idx + 1 :].strip()

                triggered = False
                if vsum.success_mode == "truthy":
                    if before_call.endswith("!") or re.match(r"^==\s*(?:false|FALSE|0|NULL|nullptr)\b", after_call):
                        triggered = True
                elif vsum.success_mode == "zero":
                    if re.match(r"^(?:!=\s*(?:0|OK|ERR_OK|Z_OK)|<\s*0)\b", after_call):
                        triggered = True

                if triggered:
                    res_args = [_expand_with_aliases(a, aliases) for a in v_args]
                    inst_cs = _instantiate_validator_postconditions(
                        vsum,
                        res_args,
                        vars_map,
                        bv_bits=bv_bits,
                        unsigned_vars=unsigned_vars,
                        var_prefix=var_prefix,
                    )
                    if inst_cs:
                        constraints.extend(inst_cs)
                        if applied_validators is not None and vname not in applied_validators:
                            applied_validators.append(vname)

        # 5b. Enclosing open positive `if (validator(a, b)) {` or `assert(validator(a, b))`
        pos_contexts = list(open_if_conds) + [m.group(1).strip() for m in _C_ASSERT_RE.finditer(prefix_code)]
        for pctx in pos_contexts:
            for vm in v_call_re.finditer(pctx):
                vname = vm.group(1)
                vsum = interproc.validators[vname]
                parsed_call = _extract_call_at(pctx, vm.end() - 1)
                if parsed_call is None:
                    continue
                v_args, close_idx = parsed_call
                before_call = pctx[: vm.start()].strip()
                after_call = pctx[close_idx + 1 :].strip()
                if before_call.endswith("!"):
                    continue
                ok_pos = (
                    vsum.success_mode == "truthy"
                    and (not after_call or re.match(r"^(?:&&|==\s*(?:true|TRUE|1)\b|!=\s*(?:false|0)\b)", after_call))
                ) or (
                    vsum.success_mode == "zero"
                    and bool(re.match(r"^==\s*(?:0|OK|ERR_OK|Z_OK)\b", after_call))
                )
                if ok_pos:
                    res_args = [_expand_with_aliases(a, aliases) for a in v_args]
                    inst_cs = _instantiate_validator_postconditions(
                        vsum,
                        res_args,
                        vars_map,
                        bv_bits=bv_bits,
                        unsigned_vars=unsigned_vars,
                        var_prefix=var_prefix,
                    )
                    if inst_cs:
                        constraints.extend(inst_cs)
                        if applied_validators is not None and vname not in applied_validators:
                            applied_validators.append(vname)

        # 5c. Standalone void throwing/aborting validator calls (`ensure_bounds(off, len, cap);`)
        for vm in v_call_re.finditer(prefix_code):
            vname = vm.group(1)
            vsum = interproc.validators[vname]
            if vsum.success_mode != "no_throw":
                continue
            parsed_call = _extract_call_at(prefix_code, vm.end() - 1)
            if parsed_call is None:
                continue
            v_args, _ = parsed_call
            res_args = [_expand_with_aliases(a, aliases) for a in v_args]
            inst_cs = _instantiate_validator_postconditions(
                vsum,
                res_args,
                vars_map,
                bv_bits=bv_bits,
                unsigned_vars=unsigned_vars,
                var_prefix=var_prefix,
            )
            if inst_cs:
                constraints.extend(inst_cs)
                if applied_validators is not None and vname not in applied_validators:
                    applied_validators.append(vname)

    return constraints


def _is_closed_world_internal_callee(
    func_rec: _ParsedFuncRecord | None,
    node: SurfaceNode | None,
    interproc: InterprocZ3Context | None,
) -> bool:
    """True iff all reachable callers of `func_rec`/`node` are visible inside the repository."""
    if interproc is None or func_rec is None:
        return False
    fname = func_rec.name
    if not fname or fname == "main":
        return False
    if fname in interproc.address_taken_funcs:
        return False
    sites = interproc.caller_sites.get(fname)
    if not sites:
        return False

    ctx = (node.context or {}) if node is not None else {}
    if ctx.get("exported") or ctx.get("is_web_entry") or ctx.get("route"):
        return False

    # Explicit internal linkage (`static`, `local`, `private`, `ZLIB_INTERNAL`, `__hidden`) is always closed-world
    if func_rec.is_internal or ctx.get("manifest_explicitly_unexported") or ctx.get("entry_scope") == "INTERNAL":
        return True

    # In an application with `main(...)`, non-header-declared internal functions not in entry_node_ids are closed-world
    if (
        interproc.has_main_entry
        and fname not in interproc.header_declared_funcs
        and (node is None or node.node_id not in interproc.entry_node_ids)
    ):
        return True

    return False


def _build_caller_disjunction_constraint(
    func_rec: _ParsedFuncRecord | None,
    node: SurfaceNode | None,
    vars_map: dict[str, Any],
    *,
    bv_bits: int | None,
    interproc: InterprocZ3Context | None,
    applied_validators: list[str] | None = None,
) -> tuple[Any | None, int]:
    """Build closed-world upstream caller precondition disjunction `Or_c Phi_c(formal_params)`."""
    if _z3 is None or interproc is None or func_rec is None:
        return None, 0
    if not _is_closed_world_internal_callee(func_rec, node, interproc):
        return None, 0

    target_params = [(idx, p) for idx, p in enumerate(func_rec.params) if p in vars_map]
    if not target_params:
        return None, 0

    sites = interproc.caller_sites.get(func_rec.name) or []
    if not sites:
        return None, 0

    site_formulas: list[Any] = []
    for s_idx, site in enumerate(sites[:16]):
        v_pref = f"__c{s_idx}_"
        site_vars: dict[str, Any] = {}
        branch_cs: list[Any] = []
        bound_any_param = False

        for p_idx, p_name in target_params:
            if p_idx >= len(site.args):
                continue
            arg_ast = _parse_linear_or_mul_int_expr(
                site.args[p_idx], site_vars, bv_bits=bv_bits, var_prefix=v_pref
            )
            if arg_ast is not None:
                branch_cs.append(vars_map[p_name] == arg_ast)
                bound_any_param = True

        # If a call site passes an unparseable/opaque expression for every target parameter,
        # that call site leaves the callee completely unconstrained -> disjunction collapses to True.
        if not bound_any_param:
            return None, len(sites)

        # Extract caller's dominating guards & cross-function validators before this call site
        caller_guards = _extract_dominating_guard_constraints(
            site.caller_prefix,
            site_vars,
            bv_bits=bv_bits,
            unsigned_vars=site.caller_unsigned,
            interproc=interproc,
            applied_validators=applied_validators,
            var_prefix=v_pref,
        )
        branch_cs.extend(caller_guards)

        # Non-negativity domain for caller variables
        for sv_key, sv_z3 in site_vars.items():
            raw_v = sv_key[len(v_pref) :] if sv_key.startswith(v_pref) else sv_key
            if bv_bits is not None:
                if raw_v in site.caller_signed:
                    branch_cs.append(sv_z3 >= 0)
            else:
                if raw_v in site.caller_unsigned:
                    branch_cs.append(sv_z3 >= 0)

        site_formulas.append(_z3.And(*branch_cs) if len(branch_cs) > 1 else branch_cs[0])

    if not site_formulas:
        return None, 0
    disj = _z3.Or(*site_formulas) if len(site_formulas) > 1 else site_formulas[0]
    return disj, len(site_formulas)
