"""Bounded Z3 QF_BV / QF_LIA verifiers for allocation overflow, buffer bounds, path feasibility, and signed accumulation."""

from __future__ import annotations

import re
from typing import Any

from ..cpp_parser import CPP_KEYWORDS
from ..models import SurfaceNode

from .syntax import (
    _C_FIXED_BUF_RE,
    _C_MEMCPY_OFF_RE,
    _C_NON_VAR_KEYWORDS,
    _C_POSITIVE_IF_RE,
    _C_SIGNED_DECL_RE,
    _C_UNSIGNED_DECL_RE,
    _IDENT_RE,
    _MACRO_CONST_VALS,
    _SIZEOF_RE,
    _clean_code_for_smt,
    _expand_with_aliases,
    _extract_top_level_aliases,
    _is_pure_arith_expr,
    _parse_int_lit,
    _substitute_params,
    _z3,
    is_z3_available,
)
from .interproc import InterprocZ3Context, _extract_base_alloc_sites, _parse_c_func_signature_and_body
from .constraints import (
    _build_caller_disjunction_constraint,
    _extract_dominating_guard_constraints,
    _parse_cmp_atom,
    _parse_linear_or_mul_int_expr,
)

# ---------------------------------------------------------------------------
# Verifier 1: 32-bit BitVector Allocation Integer Overflow (Direct + Custom Wrappers)
# ---------------------------------------------------------------------------

def verify_bv_alloc_overflow_z3(
    code: str,
    *,
    timeout_ms: int = 300,
    node: SurfaceNode | None = None,
    interproc: InterprocZ3Context | None = None,
) -> dict[str, Any] | None:
    """Use Z3 QF_BV (32-bit vs 64-bit exact) to prove or refute integer overflow in malloc/calloc & custom wrappers."""
    if not is_z3_available() or _z3 is None:
        return None

    cleaned = _clean_code_for_smt(code)
    func_rec = _parse_c_func_signature_and_body(
        cleaned, fallback_name=(node.method_name if node else "")
    )
    known_wrappers = interproc.alloc_wrappers if interproc else None
    search_region = cleaned[cleaned.find('{') :] if '{' in cleaned else cleaned
    hdr_offset = cleaned.find('{') if '{' in cleaned else 0
    filtered_wrappers = (
        {k: v for k, v in known_wrappers.items() if func_rec is None or k != func_rec.name}
        if known_wrappers
        else None
    )
    sites = [(pos + hdr_offset, ex, wn, wg) for pos, ex, wn, wg in _extract_base_alloc_sites(search_region, known_wrappers=filtered_wrappers)]
    if not sites:
        return None

    unsigned_vars = set(_C_UNSIGNED_DECL_RE.findall(cleaned))
    signed_vars = set(_C_SIGNED_DECL_RE.findall(cleaned)) - unsigned_vars
    if func_rec is not None:
        unsigned_vars |= func_rec.unsigned_vars
        signed_vars |= func_rec.signed_vars - unsigned_vars

    best_unsat: dict[str, Any] | None = None
    best_unknown: dict[str, Any] | None = None

    for pos, raw_alloc_expr, wrapper_name, wrapper_guard_prefix in sites:
        # Avoid re-verifying inside a wrapper's own base `malloc(sz)` if `sz` has no arithmetic,
        # while verifying every arithmetic site across the function.
        prefix = cleaned[:pos]
        aliases = _extract_top_level_aliases(prefix)
        alloc_expr = _expand_with_aliases(raw_alloc_expr, aliases).strip()

        if interproc and interproc.macro_consts:
            alloc_expr = _substitute_params(alloc_expr, {k: str(v) for k, v in interproc.macro_consts.items()})
        runtime_ids = [
            tok
            for tok in _IDENT_RE.findall(_SIZEOF_RE.sub("", alloc_expr))
            if tok not in _MACRO_CONST_VALS and tok not in _C_NON_VAR_KEYWORDS and not re.fullmatch(r"[A-Z][A-Z0-9_]{2,}", tok)
        ]
        if not re.search(r"[*+]", alloc_expr) or not runtime_ids:
            continue

        # Skip 64-bit `size_t len; ... len = strlen(s); malloc(len + small_const)` noise (both C99 & C89 split decl)
        if "*" not in alloc_expr:
            m_add = re.fullmatch(r"\(?([A-Za-z_]\w*)\)?\s*\+\s*\(?(\d+)\)?", alloc_expr.strip())
            if m_add:
                v_add, c_add = m_add.group(1), int(m_add.group(2))
                is_sizet = bool(re.search(rf"\b(?:[A-Za-z_]*size_t|gsize)\s+[^;]*\b{re.escape(v_add)}\b", cleaned[:pos]))
                is_from_strlen = bool(
                    re.search(
                        rf"\b{re.escape(v_add)}\s*=\s*(?:\([^;)=]*\)\s*)*(?:strn?len|wcslen|wcstombs)\s*\(",
                        prefix,
                    )
                )
                if c_add <= 64 and is_sizet and is_from_strlen:
                    continue

        # Skip pure in-memory NUL-terminated string-duplication loops and encoding-length queries:
        # e.g. `while (s[count++] != 0) {} malloc(count * sizeof(T))`
        # or `length = MultiByteToWideChar(...); malloc((size_t)length * sizeof(wchar_t))`
        if len(runtime_ids) == 1:
            _v_dup = runtime_ids[0]
            if re.search(
                rf"\bwhile\s*\([^;\n]*\[\s*{re.escape(_v_dup)}(?:\s*\+\+)?\s*\]\s*!=\s*(?:0|'\\0'|NULL|XML_T\s*\(\s*'\\0'\s*\))",
                prefix,
            ) or re.search(
                rf"\b{re.escape(_v_dup)}\s*=\s*(?:\([^;)=]*\)\s*)*(?:MultiByteToWideChar|WideCharToMultiByte|mbstowcs|wcstombs)\s*\(",
                prefix,
            ):
                continue

        vars_bv32: dict[str, Any] = {}
        alloc_bv32 = _parse_linear_or_mul_int_expr(alloc_expr, vars_bv32, bv_bits=32)
        if alloc_bv32 is None or not vars_bv32:
            continue

        vars_bv64: dict[str, Any] = {k: _z3.ZeroExt(32, v) for k, v in vars_bv32.items()}
        alloc_bv64_exact = _parse_linear_or_mul_int_expr(alloc_expr, vars_bv64, bv_bits=64)
        if alloc_bv64_exact is None:
            continue

        solver = _z3.Solver()
        solver.set("timeout", timeout_ms)

        for vname, v32 in vars_bv32.items():
            if vname in signed_vars:
                solver.add(v32 >= 0)
            solver.add(_z3.UGT(v32, 0))

        eff_unsigned = unsigned_vars | (set(vars_bv32.keys()) - signed_vars)
        applied_validators: list[str] = []
        guards = _extract_dominating_guard_constraints(
            prefix,
            vars_bv32,
            bv_bits=32,
            unsigned_vars=eff_unsigned,
            interproc=interproc,
            applied_validators=applied_validators,
        )
        if wrapper_guard_prefix:
            w_guards = _extract_dominating_guard_constraints(
                wrapper_guard_prefix,
                vars_bv32,
                bv_bits=32,
                unsigned_vars=eff_unsigned,
                interproc=interproc,
                applied_validators=applied_validators,
            )
            guards.extend(w_guards)

        for g in guards:
            solver.add(g)

        caller_disj, caller_sites_cnt = _build_caller_disjunction_constraint(
            func_rec,
            node,
            vars_bv32,
            bv_bits=32,
            interproc=interproc,
            applied_validators=applied_validators,
        )
        if caller_disj is not None:
            solver.add(caller_disj)

        if raw_alloc_expr.strip() in signed_vars:
            solver.add(
                _z3.Or(
                    _z3.ZeroExt(32, alloc_bv32) != alloc_bv64_exact,
                    _z3.UGT(alloc_bv64_exact, _z3.BitVecVal(0x7FFFFFFF, 64)),
                )
            )
        else:
            solver.add(_z3.ZeroExt(32, alloc_bv32) != alloc_bv64_exact)

        res = solver.check()
        extra_meta: dict[str, Any] = {}
        if wrapper_name:
            extra_meta["alloc_wrapper"] = wrapper_name
        if applied_validators:
            extra_meta["interproc_validators_applied"] = list(applied_validators)
        if caller_disj is not None and caller_sites_cnt > 0:
            extra_meta["caller_sites_modeled"] = caller_sites_cnt

        if res == _z3.sat:
            model = solver.model()
            witness = {
                k: int(model.eval(v32, model_completion=True).as_long())
                for k, v32 in vars_bv32.items()
            }
            wrapped_val = int(model.eval(alloc_bv32, model_completion=True).as_long())
            exact_val = int(model.eval(alloc_bv64_exact, model_completion=True).as_long())
            return {
                "check": "smt_bv_alloc_overflow",
                "result": "SAT",
                "verdict": "VIOLATED",
                "expr": alloc_expr,
                "witness": witness,
                "wrapped_alloc_bytes": wrapped_val,
                "exact_required_bytes": exact_val,
                "guards_modeled": len(guards),
                **extra_meta,
            }
        if res == _z3.unsat:
            best_unsat = {
                "check": "smt_bv_alloc_overflow",
                "result": "UNSAT",
                "verdict": "SATISFIED",
                "expr": alloc_expr,
                "guards_modeled": len(guards),
                **extra_meta,
            }
        elif best_unknown is None:
            best_unknown = {
                "check": "smt_bv_alloc_overflow",
                "result": "UNKNOWN",
                "verdict": "UNPROVEN",
                "expr": alloc_expr,
                "guards_modeled": len(guards),
                **extra_meta,
            }

    return best_unsat or best_unknown


# ---------------------------------------------------------------------------
# Verifier 2: Multi-Variable Buffer Copy Bounds (Fixed Arrays + Dynamic/Custom Alloc Buffers)
# ---------------------------------------------------------------------------

def verify_buffer_bounds_z3(
    code: str,
    *,
    timeout_ms: int = 300,
    node: SurfaceNode | None = None,
    interproc: InterprocZ3Context | None = None,
) -> dict[str, Any] | None:
    """Use Z3 QF_LIA to prove or refute `memcpy(buf + off, src, len)` against `char buf[CAP]` or `buf = alloc(cap)`."""
    if not is_z3_available() or _z3 is None:
        return None

    cleaned = _clean_code_for_smt(code)
    func_rec = _parse_c_func_signature_and_body(
        cleaned, fallback_name=(node.method_name if node else "")
    )

    # Map buffer variable -> (capacity_expr_str, optional_wrapper_name)
    buf_caps: dict[str, tuple[str, str | None]] = {}
    for m in _C_FIXED_BUF_RE.finditer(cleaned):
        cap_lit = _parse_int_lit(m.group(2))
        if cap_lit is not None and cap_lit > 0:
            buf_caps[m.group(1)] = (str(cap_lit), None)

    # Also discover dynamic heap buffers `buf = malloc(cap_expr)` / `buf = my_alloc(args...)`
    known_wrappers = interproc.alloc_wrappers if interproc else None
    alloc_sites = _extract_base_alloc_sites(cleaned, known_wrappers=known_wrappers)
    for pos, raw_cap_expr, wname, _ in alloc_sites:
        line_start = cleaned.rfind("\n", 0, pos) + 1
        lhs_prefix = cleaned[line_start:pos]
        m_lhs = re.search(r"\b([A-Za-z_]\w*)\s*=\s*(?:\([^;=\n]{1,48}\)\s*)*$", lhs_prefix)
        if m_lhs:
            bname = m_lhs.group(1)
            if bname not in CPP_KEYWORDS and bname not in buf_caps:
                aliases = _extract_top_level_aliases(cleaned[:line_start])
                resolved_cap = _expand_with_aliases(raw_cap_expr, aliases)
                if _is_pure_arith_expr(resolved_cap):
                    buf_caps[bname] = (resolved_cap, wname)

    if not buf_caps:
        return None

    unsigned_vars = set(_C_UNSIGNED_DECL_RE.findall(cleaned))
    if func_rec is not None:
        unsigned_vars |= func_rec.unsigned_vars

    best_unsat: dict[str, Any] | None = None

    for m in _C_MEMCPY_OFF_RE.finditer(cleaned):
        buf_name = m.group(1)
        if buf_name not in buf_caps:
            continue
        cap_s, wname = buf_caps[buf_name]
        cap_const = _parse_int_lit(cap_s)
        off_s = (m.group(2) or "0").strip()
        len_s = m.group(3).strip()

        raw_prefix = cleaned[: m.start()]
        if cap_const is not None:
            prefix = re.sub(rf"\bsizeof\s*\(\s*{re.escape(buf_name)}\s*\)", str(cap_const), raw_prefix)
            len_s_norm = re.sub(rf"\bsizeof\s*\(\s*{re.escape(buf_name)}\s*\)", str(cap_const), len_s)
        else:
            prefix = raw_prefix
            len_s_norm = len_s

        aliases = _extract_top_level_aliases(prefix)
        off_s_exp = _expand_with_aliases(off_s, aliases)
        len_s_exp = _expand_with_aliases(len_s_norm, aliases)

        vars_int: dict[str, Any] = {}
        cap_expr = _parse_linear_or_mul_int_expr(cap_s, vars_int, bv_bits=None)
        off_expr = _parse_linear_or_mul_int_expr(off_s_exp, vars_int, bv_bits=None)
        len_expr = _parse_linear_or_mul_int_expr(len_s_exp, vars_int, bv_bits=None)
        if cap_expr is None or off_expr is None or len_expr is None or not vars_int:
            continue

        solver = _z3.Solver()
        solver.set("timeout", timeout_ms)
        solver.add(cap_expr > 0)

        for vname, vint in vars_int.items():
            if vname in unsigned_vars:
                solver.add(vint >= 0)

        applied_validators: list[str] = []
        guards = _extract_dominating_guard_constraints(
            prefix,
            vars_int,
            bv_bits=None,
            unsigned_vars=unsigned_vars,
            interproc=interproc,
            applied_validators=applied_validators,
        )
        for g in guards:
            solver.add(g)

        caller_disj, caller_sites_cnt = _build_caller_disjunction_constraint(
            func_rec,
            node,
            vars_int,
            bv_bits=None,
            interproc=interproc,
            applied_validators=applied_validators,
        )
        if caller_disj is not None:
            solver.add(caller_disj)

        oob = _z3.Or(
            off_expr < 0,
            len_expr < 0,
            _z3.And(len_expr > 0, off_expr + len_expr > cap_expr),
        )
        solver.add(oob)

        extra_meta: dict[str, Any] = {}
        if wname:
            extra_meta["alloc_wrapper"] = wname
        if applied_validators:
            extra_meta["interproc_validators_applied"] = list(applied_validators)
        if caller_disj is not None and caller_sites_cnt > 0:
            extra_meta["caller_sites_modeled"] = caller_sites_cnt

        res = solver.check()
        cap_out: int | str = cap_const if cap_const is not None else cap_s
        if res == _z3.sat:
            model = solver.model()
            witness = {k: int(model.eval(v, model_completion=True).as_long()) for k, v in vars_int.items()}
            return {
                "check": "smt_buffer_bounds",
                "result": "SAT",
                "verdict": "VIOLATED",
                "buffer": buf_name,
                "capacity": cap_out,
                "offset_expr": off_s,
                "length_expr": len_s,
                "witness": witness,
                "guards_modeled": len(guards),
                **extra_meta,
            }
        if res == _z3.unsat:
            best_unsat = {
                "check": "smt_buffer_bounds",
                "result": "UNSAT",
                "verdict": "SATISFIED",
                "buffer": buf_name,
                "capacity": cap_out,
                "offset_expr": off_s,
                "length_expr": len_s,
                "guards_modeled": len(guards),
                **extra_meta,
            }

    return best_unsat


# ---------------------------------------------------------------------------
# Verifier 3: Contradictory Nested Path Feasibility (`if (x > 10) { if (x < 5) sink(); }`)
# ---------------------------------------------------------------------------

def verify_path_feasibility_z3(code: str, *, timeout_ms: int = 100) -> dict[str, Any] | None:
    """Detect mathematically contradictory nested branch conditions (dead sink path) via Z3 UNSAT."""
    if not is_z3_available() or _z3 is None:
        return None

    cleaned = _clean_code_for_smt(code)
    conds = list(_C_POSITIVE_IF_RE.finditer(cleaned))
    if len(conds) < 2:
        return None

    for i in range(len(conds) - 1):
        m1, m2 = conds[i], conds[i + 1]
        if m1.group(1) != m2.group(1):
            continue
        between = cleaned[m1.end() - 1 : m2.start()]
        if between.count("{") <= between.count("}"):
            continue
        vars_int: dict[str, Any] = {}
        c1 = _parse_cmp_atom(f"{m1.group(1)} {m1.group(2)} {m1.group(3)}", vars_int)
        c2 = _parse_cmp_atom(f"{m2.group(1)} {m2.group(2)} {m2.group(3)}", vars_int)
        if c1 is None or c2 is None:
            continue
        solver = _z3.Solver()
        solver.set("timeout", timeout_ms)
        solver.add(c1, c2)
        if solver.check() == _z3.unsat:
            return {
                "check": "smt_path_feasibility",
                "result": "UNSAT",
                "verdict": "SATISFIED",
                "contradictory_conditions": [
                    f"{m1.group(1)} {m1.group(2)} {m1.group(3)}",
                    f"{m2.group(1)} {m2.group(2)} {m2.group(3)}",
                ],
            }
    return None


# ---------------------------------------------------------------------------
# Verifier 4: Signed 32-bit Integer Accumulation Overflow (`v += delta`)
# ---------------------------------------------------------------------------

_C_SIGNED_INT_ACCUM_RE = re.compile(
    r"\b([A-Za-z_]\w*)\s*\+=\s*([A-Za-z_]\w*|\d+)\s*;"
)


def verify_signed_int_accum_overflow_z3(
    code: str,
    *,
    timeout_ms: int = 300,
    node: SurfaceNode | None = None,
    interproc: InterprocZ3Context | None = None,
) -> dict[str, Any] | None:
    """Detect signed 32-bit `int` accumulation overflow (`v += delta` past INT_MAX, e.g. CVE-2022-23852)."""
    if not is_z3_available() or _z3 is None:
        return None

    cleaned = _clean_code_for_smt(code)
    known_wrappers = interproc.alloc_wrappers if interproc else None
    has_mem_sink = bool(
        re.search(r"\b(?:malloc|MALLOC|realloc|REALLOC|memcpy|memmove)\s*\(", cleaned)
        or (known_wrappers and _extract_base_alloc_sites(cleaned, known_wrappers=known_wrappers))
    )
    if not has_mem_sink:
        return None

    func_rec = _parse_c_func_signature_and_body(
        cleaned, fallback_name=(node.method_name if node else "")
    )
    signed_ints = set(re.findall(r"\b(?:int|int32_t)\s+([A-Za-z_]\w*)\b", cleaned))
    if func_rec is not None:
        signed_ints |= func_rec.signed_vars
    if not signed_ints:
        return None

    for m in _C_SIGNED_INT_ACCUM_RE.finditer(cleaned):
        var_name = m.group(1)
        delta_tok = m.group(2)
        if var_name not in signed_ints:
            continue
        prefix = cleaned[: m.start()]
        aliases = _extract_top_level_aliases(prefix)
        origin_var = aliases.get(var_name, var_name).strip()

        has_local_nonneg = bool(
            re.search(rf"\bif\s*\(\s*{re.escape(var_name)}\s*<\s*0\s*\)", prefix)
            or (
                re.fullmatch(r"[A-Za-z_]\w*", origin_var)
                and re.search(rf"\bif\s*\(\s*{re.escape(origin_var)}\s*<\s*0\s*\)", prefix)
            )
        )
        has_interproc_guard = bool(
            interproc
            and interproc.validators
            and any(re.search(rf"\b{re.escape(vn)}\s*\(", prefix) for vn in interproc.validators)
        )
        if not (has_local_nonneg or has_interproc_guard):
            continue

        vars_bv32: dict[str, Any] = {}
        v32 = _z3.BitVec(var_name, 32)
        vars_bv32[var_name] = v32

        # Link single-assignment alias (`int neededSize = len;`) so guards/caller bounds on `len` constrain `neededSize`!
        if re.fullmatch(r"[A-Za-z_]\w*", origin_var) and origin_var != var_name:
            orig32 = _z3.BitVec(origin_var, 32)
            vars_bv32[origin_var] = orig32

        delta_lit = _parse_int_lit(delta_tok)
        if delta_lit is not None:
            if delta_lit <= 0:
                continue
            d32 = _z3.BitVecVal(delta_lit, 32)
        else:
            d32 = _z3.BitVec(delta_tok, 32)
            vars_bv32[delta_tok] = d32

        solver = _z3.Solver()
        solver.set("timeout", timeout_ms)
        if re.fullmatch(r"[A-Za-z_]\w*", origin_var) and origin_var != var_name:
            solver.add(v32 == vars_bv32[origin_var])
        solver.add(v32 >= 0)
        if delta_lit is None:
            solver.add(d32 > 0)

        applied_validators: list[str] = []
        guards = _extract_dominating_guard_constraints(
            prefix,
            vars_bv32,
            bv_bits=32,
            unsigned_vars=set(),
            interproc=interproc,
            applied_validators=applied_validators,
        )
        for g in guards:
            solver.add(g)

        caller_disj, caller_sites_cnt = _build_caller_disjunction_constraint(
            func_rec,
            node,
            vars_bv32,
            bv_bits=32,
            interproc=interproc,
            applied_validators=applied_validators,
        )
        if caller_disj is not None:
            solver.add(caller_disj)

        sum64 = _z3.SignExt(32, v32) + _z3.SignExt(32, d32)
        solver.add(sum64 > _z3.BitVecVal(0x7FFFFFFF, 64))

        extra_meta: dict[str, Any] = {}
        if applied_validators:
            extra_meta["interproc_validators_applied"] = list(applied_validators)
        if caller_disj is not None and caller_sites_cnt > 0:
            extra_meta["caller_sites_modeled"] = caller_sites_cnt

        res = solver.check()
        if res == _z3.sat:
            model = solver.model()
            witness = {
                k: int(model.eval(v, model_completion=True).as_signed_long())
                for k, v in vars_bv32.items()
            }
            return {
                "check": "smt_signed_int_accum_overflow",
                "result": "SAT",
                "verdict": "VIOLATED",
                "expr": f"{var_name} += {delta_tok}",
                "witness": witness,
                "guards_modeled": len(guards),
                **extra_meta,
            }
        if res == _z3.unsat:
            return {
                "check": "smt_signed_int_accum_overflow",
                "result": "UNSAT",
                "verdict": "SATISFIED",
                "expr": f"{var_name} += {delta_tok}",
                "guards_modeled": len(guards),
                **extra_meta,
            }
    return None
