"""Optional Z3 SMT Solver plugin (`pip install hnuhound[smt]`).

Keeps Hnuhound's default installation 100% zero-dependency (`dependencies = []`).
When `z3-solver` is installed (and `HNUHOUND_NO_Z3 != "1"`), this module runs
strictly bounded (per-query millisecond timeout) BitVector & Linear Integer
Arithmetic (QF_BV / QF_LIA) verification on top candidate nodes to:

1. Prove or refute 32-bit/64-bit allocation integer overflow (`malloc(a * b + c)`)
   with concrete counterexample witnesses (`SAT`) or formal proofs (`UNSAT`).
2. Solve relational multi-variable buffer bounds (`memcpy(buf + off, src, len)`
   against `char buf[CAP]` or `malloc(cap)`) that single-variable interval
   analysis cannot resolve precisely.
3. Disprove mathematically infeasible / dead-code sink paths (`if (x > 10)`
   dominated by `if (x < 5)`) via path-condition `UNSAT`.
"""

from __future__ import annotations

import os
import re
from typing import Any

from .models import SurfaceNode

try:
    import z3 as _z3  # type: ignore[import-not-found]
except Exception:  # pragma: no cover - optional dependency
    _z3 = None


def is_z3_available() -> bool:
    """Return True iff `z3-solver` is importable and not disabled by env."""
    if os.environ.get("HNUHOUND_NO_Z3", "").strip() in {"1", "true", "yes"}:
        return False
    return _z3 is not None


def get_z3_version() -> str | None:
    """Return Z3 version string if available, else None."""
    if not is_z3_available() or _z3 is None:
        return None
    try:
        return str(_z3.get_version_string())
    except Exception:
        return "unknown"


# ---------------------------------------------------------------------------
# Lightweight C/C++/Java/Python/JS expression & guard extractors for Z3
# ---------------------------------------------------------------------------

_C_FIXED_BUF_RE = re.compile(
    r"\b(?:char|unsigned\s+char|uint8_t|int8_t|byte)\s+([A-Za-z_]\w*)\s*\[\s*(\d+|0x[0-9a-fA-F]+)\s*\]"
)
_C_MALLOC_EXPR_RE = re.compile(
    r"\b(?:malloc|kmalloc|kzalloc|vmalloc|safemalloc|av_malloc|OPENSSL_malloc|cJSON_malloc|g_malloc|xmalloc)\s*\(\s*([^;){]+?)\s*\)"
    r"|\b(?:realloc|krealloc|saferealloc|MALLOC)\s*\(\s*[^,;]+?\s*,\s*([^;){]+?)\s*\)"
)
_C_CALLOC_EXPR_RE = re.compile(
    r"\b(?:calloc|kcalloc)\s*\(\s*([^,;]+?)\s*,\s*([^;)]+?)\s*\)"
)
_C_MEMCPY_OFF_RE = re.compile(
    r"\b(?:memcpy|memmove|strncpy)\s*\(\s*([A-Za-z_]\w*)(?:\s*\+\s*([A-Za-z_]\w*|\d+))?\s*,\s*[^,]+?,\s*([^;)]+?)\s*\)"
)
_C_EARLY_EXIT_IF_RE = re.compile(
    r"\bif\s*\(\s*([^)\n]{1,180})\s*\)\s*(?:\{[^{}]{0,220}?|\s*)(?:return\b|goto\b|break\b|throw\b|exit\s*\(|abort\s*\()",
    re.MULTILINE | re.DOTALL,
)
_C_ASSERT_RE = re.compile(r"\b(?:assert|BUG_ON|WARN_ON|CHECK)\s*\(\s*([^)\n]{1,140})\s*\)")
_C_POSITIVE_IF_RE = re.compile(
    r"\bif\s*\(\s*([A-Za-z_]\w*)\s*(<=|<|>=|>|==|!=)\s*(\d+|0x[0-9a-fA-F]+)\s*\)\s*\{"
)
_C_UNSIGNED_DECL_RE = re.compile(
    r"\b(?:unsigned\s+(?:int|long|short|char)?|size_t|uint(?:8|16|32|64)_t)\s+([A-Za-z_]\w*)"
)
_C_SIGNED_DECL_RE = re.compile(
    r"\b(?:int|long|short|ssize_t|int(?:8|16|32|64)_t)\s+([A-Za-z_]\w*)"
)
_SIZEOF_MAP = {
    "char": 1,
    "uint8_t": 1,
    "int8_t": 1,
    "short": 2,
    "uint16_t": 2,
    "int16_t": 2,
    "int": 4,
    "unsigned int": 4,
    "uint32_t": 4,
    "int32_t": 4,
    "float": 4,
    "long": 8,
    "size_t": 8,
    "uint64_t": 8,
    "int64_t": 8,
    "double": 8,
    "void*": 8,
    "void *": 8,
    "char*": 8,
    "char *": 8,
}
_SIZEOF_RE = re.compile(r"\bsizeof\s*\(\s*([^)]+?)\s*\)")
_MACRO_CONST_RE = re.compile(
    r"\b(?:SIZE_MAX|UINT32_MAX|UINT_MAX|INT_MAX|INT32_MAX|USHRT_MAX|UINT16_MAX)\b"
)
_MACRO_CONST_VALS = {
    "SIZE_MAX": 0xFFFFFFFF,
    "UINT32_MAX": 0xFFFFFFFF,
    "UINT_MAX": 0xFFFFFFFF,
    "INT_MAX": 0x7FFFFFFF,
    "INT32_MAX": 0x7FFFFFFF,
    "USHRT_MAX": 0xFFFF,
    "UINT16_MAX": 0xFFFF,
}


def _parse_int_lit(tok: str) -> int | None:
    t = tok.strip().rstrip("uUlL")
    if t in _MACRO_CONST_VALS:
        return _MACRO_CONST_VALS[t]
    try:
        return int(t, 0)
    except ValueError:
        return None


def _normalize_sizeof(expr: str) -> str:
    def _rep(m: re.Match[str]) -> str:
        inner = re.sub(r"\s+", " ", m.group(1).strip())
        if inner in _SIZEOF_MAP:
            return str(_SIZEOF_MAP[inner])
        if inner.endswith("*"):
            return "8"
        return "4"

    return _SIZEOF_RE.sub(_rep, expr)


def _strip_casts(expr: str) -> str:
    return re.sub(
        r"\(\s*(?:unsigned\s+|signed\s+)?(?:int|long|short|char|size_t|ssize_t|uint(?:8|16|32|64)_t|int(?:8|16|32|64)_t)\s*\)",
        "",
        expr,
    )


def _parse_linear_or_mul_int_expr(
    expr: str,
    vars_map: dict[str, Any],
    *,
    bv_bits: int | None = None,
) -> Any | None:
    """Safely parse a simple arithmetic expression (`+`, `-`, `*`, `/`, parens, vars, ints) into a Z3 AST."""
    if _z3 is None:
        return None
    cleaned = _strip_casts(_normalize_sizeof(expr)).strip()
    if not cleaned or len(cleaned) > 120:
        return None
    # Replace known macro constants
    cleaned = _MACRO_CONST_RE.sub(lambda m: str(_MACRO_CONST_VALS[m.group(0)]), cleaned)
    # Reject anything with function calls, array indexing, arrows, or weird tokens
    if re.search(r"->|\.|\[|\]|&|\||\^|~|\?|:|\"|'", cleaned):
        return None

    # Tokenize
    tokens = re.findall(r"0x[0-9a-fA-F]+|\d+|[A-Za-z_]\w*|[+\-*/()]", cleaned)
    if "".join(tokens) != re.sub(r"\s+", "", cleaned):
        return None

    pos = 0

    def _mk_const(v: int) -> Any:
        return _z3.BitVecVal(v, bv_bits) if bv_bits is not None else _z3.IntVal(v)

    def _mk_var(name: str) -> Any:
        if name not in vars_map:
            vars_map[name] = _z3.BitVec(name, bv_bits) if bv_bits is not None else _z3.Int(name)
        return vars_map[name]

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
        if re.fullmatch(r"[A-Za-z_]\w*", tok):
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
) -> Any | None:
    """Parse a single comparison `lhs OP rhs` into a Z3 BoolRef."""
    if _z3 is None:
        return None
    m = re.match(r"^\s*(.+?)\s*(<=|>=|==|!=|<|>)\s*(.+?)\s*$", atom)
    if not m:
        return None
    lhs_s, op, rhs_s = m.group(1), m.group(2), m.group(3)
    lhs = _parse_linear_or_mul_int_expr(lhs_s, vars_map, bv_bits=bv_bits)
    rhs = _parse_linear_or_mul_int_expr(rhs_s, vars_map, bv_bits=bv_bits)
    if lhs is None or rhs is None:
        return None

    use_unsigned = False
    if bv_bits is not None and unsigned_vars:
        ids = set(re.findall(r"\b[A-Za-z_]\w*\b", lhs_s + " " + rhs_s))
        if ids & unsigned_vars:
            use_unsigned = True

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


def _extract_dominating_guard_constraints(
    prefix_code: str,
    vars_map: dict[str, Any],
    *,
    bv_bits: int | None = None,
    unsigned_vars: set[str] | None = None,
) -> list[Any]:
    """Extract Z3 constraints from early-return `if (...) return;` and `assert(...)` before a sink."""
    if _z3 is None:
        return []
    constraints: list[Any] = []

    # 1. Early-exit guards: `if (A || B) return;` => NOT(A) AND NOT(B)
    for m in _C_EARLY_EXIT_IF_RE.finditer(prefix_code):
        cond_str = m.group(1).strip()
        if "||" in cond_str and "&&" not in cond_str:
            parts = [p.strip() for p in cond_str.split("||") if p.strip()]
            for p in parts:
                c = _parse_cmp_atom(p, vars_map, bv_bits=bv_bits, unsigned_vars=unsigned_vars, negate=True)
                if c is not None:
                    constraints.append(c)
        elif "&&" in cond_str and "||" not in cond_str:
            parts = [p.strip() for p in cond_str.split("&&") if p.strip()]
            parsed = [
                _parse_cmp_atom(p, vars_map, bv_bits=bv_bits, unsigned_vars=unsigned_vars, negate=False)
                for p in parts
            ]
            if parsed and all(x is not None for x in parsed):
                constraints.append(_z3.Not(_z3.And(*parsed)))
        else:
            c = _parse_cmp_atom(cond_str, vars_map, bv_bits=bv_bits, unsigned_vars=unsigned_vars, negate=True)
            if c is not None:
                constraints.append(c)

    # 2. Positive assertions: `assert(cond)` => cond
    for m in _C_ASSERT_RE.finditer(prefix_code):
        cond_str = m.group(1).strip()
        is_neg = m.group(0).startswith(("BUG_ON", "WARN_ON"))
        for p in [x.strip() for x in cond_str.split("&&") if x.strip()]:
            c = _parse_cmp_atom(p, vars_map, bv_bits=bv_bits, unsigned_vars=unsigned_vars, negate=is_neg)
            if c is not None:
                constraints.append(c)

    return constraints


# ---------------------------------------------------------------------------
# Verifier 1: 32-bit BitVector Allocation Integer Overflow
# ---------------------------------------------------------------------------

def verify_bv_alloc_overflow_z3(code: str, *, timeout_ms: int = 150) -> dict[str, Any] | None:
    """Use Z3 QF_BV (32-bit vs 64-bit exact) to prove or refute integer overflow in malloc/calloc."""
    if not is_z3_available() or _z3 is None:
        return None

    m = _C_MALLOC_EXPR_RE.search(code)
    if m:
        alloc_expr = (m.group(1) or m.group(2) or "").strip()
    else:
        mc = _C_CALLOC_EXPR_RE.search(code)
        if not mc:
            return None
        m = mc
        alloc_expr = f"({mc.group(1).strip()}) * ({mc.group(2).strip()})" 
    # Only interesting if there is arithmetic (`*` or `+`) with at least one variable
    if not re.search(r"[*+]", alloc_expr) or not re.search(r"[A-Za-z_]\w*", _SIZEOF_RE.sub("", alloc_expr)):
        return None

    prefix = code[: m.start()]
    # Skip 64-bit `size_t len = strlen(s); malloc(len + small_const)` (practically unreachable on 64-bit)
    if "*" not in alloc_expr:
        m_add = re.fullmatch(r"([A-Za-z_]\w*)\s*\+\s*(\d+)", alloc_expr.strip())
        if m_add:
            v_add, c_add = m_add.group(1), int(m_add.group(2))
            if c_add <= 64 and re.search(
                rf"\bsize_t\s+{re.escape(v_add)}\s*=\s*(?:strn?len|wcslen)\s*\(",
                prefix,
            ):
                return None
    unsigned_vars = set(_C_UNSIGNED_DECL_RE.findall(code))
    signed_vars = set(_C_SIGNED_DECL_RE.findall(code)) - unsigned_vars

    vars_bv32: dict[str, Any] = {}
    alloc_bv32 = _parse_linear_or_mul_int_expr(alloc_expr, vars_bv32, bv_bits=32)
    if alloc_bv32 is None or not vars_bv32:
        return None

    # Build 64-bit exact counterpart using zero-extension of the same 32-bit variables
    vars_bv64: dict[str, Any] = {
        k: _z3.ZeroExt(32, v) for k, v in vars_bv32.items()
    }
    alloc_bv64_exact = _parse_linear_or_mul_int_expr(alloc_expr, vars_bv64, bv_bits=64)
    if alloc_bv64_exact is None:
        return None

    solver = _z3.Solver()
    solver.set("timeout", timeout_ms)

    # All variables are non-negative (or constrained by dominating guards)
    for vname, v32 in vars_bv32.items():
        if vname in signed_vars:
            # Exclude negative inputs unless explicitly allowed; realistic non-negative domain
            solver.add(v32 >= 0)
        # Require at least positive input to avoid trivial 0*0
        solver.add(_z3.UGT(v32, 0))

    # Add dominating guard constraints in 32-bit
    guards = _extract_dominating_guard_constraints(
        prefix, vars_bv32, bv_bits=32, unsigned_vars=unsigned_vars | (set(vars_bv32.keys()) - signed_vars)
    )
    for g in guards:
        solver.add(g)

    # Overflow condition: 64-bit exact mathematical byte count > 0xFFFFFFFF (wraps modulo 2^32)
    # OR wrapped 32-bit result is strictly smaller than exact 64-bit result
    solver.add(_z3.ZeroExt(32, alloc_bv32) != alloc_bv64_exact)

    res = solver.check()
    if res == _z3.sat:
        model = solver.model()
        witness: dict[str, int] = {}
        for k, v32 in vars_bv32.items():
            val = model.eval(v32, model_completion=True)
            witness[k] = int(val.as_long())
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
        }
    if res == _z3.unsat:
        return {
            "check": "smt_bv_alloc_overflow",
            "result": "UNSAT",
            "verdict": "SATISFIED",
            "expr": alloc_expr,
            "guards_modeled": len(guards),
        }
    return {
        "check": "smt_bv_alloc_overflow",
        "result": "UNKNOWN",
        "verdict": "UNPROVEN",
        "expr": alloc_expr,
        "guards_modeled": len(guards),
    }


# ---------------------------------------------------------------------------
# Verifier 2: Multi-Variable Buffer Copy Bounds (`memcpy(buf + off, src, len)`)
# ---------------------------------------------------------------------------

def verify_buffer_bounds_z3(code: str, *, timeout_ms: int = 150) -> dict[str, Any] | None:
    """Use Z3 QF_LIA to prove or refute `memcpy(buf + off, src, len)` against `char buf[CAP]`."""
    if not is_z3_available() or _z3 is None:
        return None

    buf_caps: dict[str, int] = {}
    for m in _C_FIXED_BUF_RE.finditer(code):
        cap = _parse_int_lit(m.group(2))
        if cap is not None and cap > 0:
            buf_caps[m.group(1)] = cap
    if not buf_caps:
        return None

    for m in _C_MEMCPY_OFF_RE.finditer(code):
        buf_name = m.group(1)
        if buf_name not in buf_caps:
            continue
        cap = buf_caps[buf_name]
        off_s = (m.group(2) or "0").strip()
        len_s = m.group(3).strip()

        # Replace `sizeof(buf_name)` with cap in prefix & len_s
        prefix = re.sub(rf"\bsizeof\s*\(\s*{re.escape(buf_name)}\s*\)", str(cap), code[: m.start()])
        len_s_norm = re.sub(rf"\bsizeof\s*\(\s*{re.escape(buf_name)}\s*\)", str(cap), len_s)

        vars_int: dict[str, Any] = {}
        off_expr = _parse_linear_or_mul_int_expr(off_s, vars_int, bv_bits=None)
        len_expr = _parse_linear_or_mul_int_expr(len_s_norm, vars_int, bv_bits=None)
        if off_expr is None or len_expr is None or not vars_int:
            continue

        solver = _z3.Solver()
        solver.set("timeout", timeout_ms)

        unsigned_vars = set(_C_UNSIGNED_DECL_RE.findall(code))
        for vname, vint in vars_int.items():
            if vname in unsigned_vars:
                solver.add(vint >= 0)

        guards = _extract_dominating_guard_constraints(prefix, vars_int, bv_bits=None)
        for g in guards:
            solver.add(g)

        # Out-of-bounds write condition: off < 0 OR len < 0 OR off + len > cap
        # (also allow len > 0 so zero-length no-op doesn't spuriously trigger on off == cap)
        oob = _z3.Or(
            off_expr < 0,
            len_expr < 0,
            _z3.And(len_expr > 0, off_expr + len_expr > cap),
        )
        solver.add(oob)

        res = solver.check()
        if res == _z3.sat:
            model = solver.model()
            witness = {k: int(model.eval(v, model_completion=True).as_long()) for k, v in vars_int.items()}
            return {
                "check": "smt_buffer_bounds",
                "result": "SAT",
                "verdict": "VIOLATED",
                "buffer": buf_name,
                "capacity": cap,
                "offset_expr": off_s,
                "length_expr": len_s,
                "witness": witness,
                "guards_modeled": len(guards),
            }
        if res == _z3.unsat:
            return {
                "check": "smt_buffer_bounds",
                "result": "UNSAT",
                "verdict": "SATISFIED",
                "buffer": buf_name,
                "capacity": cap,
                "offset_expr": off_s,
                "length_expr": len_s,
                "guards_modeled": len(guards),
            }
    return None


# ---------------------------------------------------------------------------
# Verifier 3: Contradictory Nested Path Feasibility (`if (x > 10) { if (x < 5) sink(); }`)
# ---------------------------------------------------------------------------

def verify_path_feasibility_z3(code: str, *, timeout_ms: int = 100) -> dict[str, Any] | None:
    """Detect mathematically contradictory nested branch conditions (dead sink path) via Z3 UNSAT."""
    if not is_z3_available() or _z3 is None:
        return None

    # Find nested `if (x OP c1) { ... if (x OP c2) {`
    conds = list(_C_POSITIVE_IF_RE.finditer(code))
    if len(conds) < 2:
        return None

    for i in range(len(conds) - 1):
        m1, m2 = conds[i], conds[i + 1]
        if m1.group(1) != m2.group(1):
            continue
        # Ensure m2 is inside m1's open block (more `{` than `}` between m1 and m2)
        between = code[m1.end() - 1 : m2.start()]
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
# Verifier 4: Signed 32-bit Integer Accumulation Overflow (`v += delta` after `if (v < 0)`)
# ---------------------------------------------------------------------------

_C_SIGNED_INT_ACCUM_RE = re.compile(
    r"\b([A-Za-z_]\w*)\s*\+=\s*([A-Za-z_]\w*|\d+)\s*;"
)


def verify_signed_int_accum_overflow_z3(code: str, *, timeout_ms: int = 150) -> dict[str, Any] | None:
    """Detect signed 32-bit `int` accumulation overflow (`v += delta` past INT_MAX, e.g. CVE-2022-23852).

    Only activates on signed `int` size/length variables that were previously
    non-negativity guarded (`if (v < 0) return ...;`) and flow into a memory/buffer
    operation (`malloc`/`MALLOC`/`memcpy`/`memmove`).
    """
    if not is_z3_available() or _z3 is None:
        return None
    if not re.search(r"\b(?:malloc|MALLOC|realloc|REALLOC|memcpy|memmove)\s*\(", code):
        return None

    signed_ints = set(re.findall(r"\b(?:int|int32_t)\s+([A-Za-z_]\w*)\b", code))
    if not signed_ints:
        return None

    for m in _C_SIGNED_INT_ACCUM_RE.finditer(code):
        var_name = m.group(1)
        delta_tok = m.group(2)
        if var_name not in signed_ints:
            continue
        prefix = code[: m.start()]
        # Must have a prior non-negativity guard `if (var_name < 0) ... return`
        if not re.search(rf"\bif\s*\(\s*{re.escape(var_name)}\s*<\s*0\s*\)", prefix):
            continue

        vars_bv32: dict[str, Any] = {}
        v32 = _z3.BitVec(var_name, 32)
        vars_bv32[var_name] = v32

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
        # Domain: v in [0, INT_MAX], delta in [1, INT_MAX]
        solver.add(v32 >= 0)
        if delta_lit is None:
            solver.add(d32 > 0)

        # Add dominating guard constraints before `var += delta`
        guards = _extract_dominating_guard_constraints(prefix, vars_bv32, bv_bits=32, unsigned_vars=set())
        for g in guards:
            solver.add(g)

        # Signed 32-bit overflow check: SignExt(32, v) + SignExt(32, delta) > INT_MAX (0x7FFFFFFF)
        sum64 = _z3.SignExt(32, v32) + _z3.SignExt(32, d32)
        solver.add(sum64 > _z3.BitVecVal(0x7FFFFFFF, 64))

        res = solver.check()
        if res == _z3.sat:
            model = solver.model()
            witness = {k: int(model.eval(v, model_completion=True).as_signed_long()) for k, v in vars_bv32.items()}
            return {
                "check": "smt_signed_int_accum_overflow",
                "result": "SAT",
                "verdict": "VIOLATED",
                "expr": f"{var_name} += {delta_tok}",
                "witness": witness,
                "guards_modeled": len(guards),
            }
        if res == _z3.unsat:
            return {
                "check": "smt_signed_int_accum_overflow",
                "result": "UNSAT",
                "verdict": "SATISFIED",
                "expr": f"{var_name} += {delta_tok}",
                "guards_modeled": len(guards),
            }
    return None

# ---------------------------------------------------------------------------
# Pipeline Entry Point
# ---------------------------------------------------------------------------

def refine_nodes_with_z3(
    nodes: list[SurfaceNode],
    *,
    enabled: bool = True,
    max_nodes: int = 40,
    timeout_ms: int = 150,
) -> dict[str, Any]:
    """Run optional Z3 SMT refinement on top candidate nodes.

    Gracefully returns `enabled=False` when `z3-solver` is not installed or
    `enabled=False` / `HNUHOUND_NO_Z3=1`.
    """
    if not enabled or not is_z3_available():
        return {
            "enabled": False,
            "available": is_z3_available(),
            "z3_version": get_z3_version(),
            "nodes_checked": 0,
            "sat_violations": 0,
            "unsat_proofs": 0,
            "unknowns": 0,
        }

    checked = 0
    sat_violations = 0
    unsat_proofs = 0
    unknowns = 0

    # Prioritize C/C++ and high-risk nodes
    candidates = [
        n for n in nodes
        if n.language in {"c", "cpp", "java", "kotlin", "js", "ts", "php", "python"}
    ]
    candidates.sort(key=lambda x: (-float(x.priority_score), x.file_path, x.start_line))

    for n in candidates[:max_nodes]:
        code = n.snippet or ""
        if not code:
            continue

        smt_results: list[dict[str, Any]] = []
        if n.language in {"c", "cpp"}:
            r_buf = verify_buffer_bounds_z3(code, timeout_ms=timeout_ms)
            if r_buf is not None:
                smt_results.append(r_buf)
            r_alloc = verify_bv_alloc_overflow_z3(code, timeout_ms=timeout_ms)
            if r_alloc is not None:
                smt_results.append(r_alloc)
            r_sacc = verify_signed_int_accum_overflow_z3(code, timeout_ms=timeout_ms)
            if r_sacc is not None:
                smt_results.append(r_sacc)
        r_path = verify_path_feasibility_z3(code, timeout_ms=timeout_ms)
        if r_path is not None:
            smt_results.append(r_path)

        if not smt_results:
            continue

        checked += 1
        n.context["smt_z3"] = smt_results
        lv = n.logic_verdict or {}
        viols = list(lv.get("explicit_violations") or ())

        has_sat_viol = False
        has_unsat_proof = False
        for r in smt_results:
            if r["result"] == "SAT" and r["verdict"] == "VIOLATED":
                has_sat_viol = True
                sat_violations += 1
                tag = r["check"]
                if tag not in viols:
                    viols.append(tag)
            elif r["result"] == "UNSAT" and r["verdict"] == "SATISFIED":
                has_unsat_proof = True
                unsat_proofs += 1
            else:
                unknowns += 1

        if has_sat_viol:
            lv["status"] = "VIOLATED"
            lv["explicit_violations"] = viols
            lv["smt_proven"] = "SAT_COUNTEREXAMPLE"
            n.logic_verdict = lv
            _cur = float(n.priority_score)
            n.priority_score = round(max(_cur + (100.0 - _cur) * 0.20, 74.0 + _cur * 0.10), 2)
        elif has_unsat_proof and lv.get("status") != "VIOLATED":
            # Only upgrade UNPROVEN -> SATISFIED if no other explicit violations exist
            if not viols:
                lv["status"] = "SATISFIED"
                lv["smt_proven"] = "UNSAT_PROOF"
                n.logic_verdict = lv
                n.priority_score = min(float(n.priority_score), 32.0)

    return {
        "enabled": True,
        "available": True,
        "z3_version": get_z3_version(),
        "nodes_checked": checked,
        "sat_violations": sat_violations,
        "unsat_proofs": unsat_proofs,
        "unknowns": unknowns,
    }
