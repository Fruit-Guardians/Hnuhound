"""Formal Z3 / algebraic FFI buffer-bounds, UTF-16 unit, and JNI integer-overflow verifiers."""

from __future__ import annotations

import ast
import re
from pathlib import Path
from typing import Any

from .models import (
    NativeFuncRecord,
    _extract_call_args_at,
    _strip_c_comments_keep_lines,
    _z3,
    _z3_enabled,
)
from .native_sinks import (
    _C_CODE_UNIT_WRITE_API_RE,
    _C_CONST_INT_DECL_RE,
    _C_TYPED_ARRAY_DECL_RE,
    _ELEM_TYPE_STRIDE,
)

# ---------------------------------------------------------------------------
# 5. Formal Z3 / Algebraic FFI Bounds & Overflow Verifiers
# ---------------------------------------------------------------------------


def _extract_open_enclosing_conditions(prefix_code: str) -> list[str]:
    """Return conditions of `if (COND) {` and `while (COND) {` blocks still open at the end of `prefix_code`."""
    pos_to_cond: dict[int, str] = {}
    for m in re.finditer(r"\b(?:if|while)\s*\(", prefix_code):
        parsed = _extract_call_args_at(prefix_code, m.end() - 1)
        if parsed is None:
            continue
        _, close_p = parsed
        cond_s = prefix_code[m.end() : close_p].strip()
        rest = prefix_code[close_p + 1 :]
        m_b = re.match(r"^\s*\{", rest)
        if m_b:
            brace_idx = close_p + 1 + m_b.end() - 1
            pos_to_cond[brace_idx] = cond_s

    stack: list[str | None] = []
    for idx, ch in enumerate(prefix_code):
        if ch == "{":
            stack.append(pos_to_cond.get(idx))
        elif ch == "}":
            if stack:
                stack.pop()
    return [c for c in stack if c]


def _extract_early_exit_conditions(prefix_code: str) -> list[str]:
    out: list[str] = []
    pat = re.compile(
        r"\bif\s*\(\s*((?:[^()\n]|\((?:[^()\n]|\([^()\n]*\))*\)){1,200})\s*\)\s*"
        r"(?:\{[^{}]{0,280}?(?:return\b|goto\b|throw\b|abort\s*\(|exit\s*\()|[^{};\n]{0,120}?(?:return\b|goto\b|throw\b))",
        re.MULTILINE | re.DOTALL,
    )
    for m in pat.finditer(prefix_code):
        out.append(m.group(1).strip())
    return out


def _verify_min_length_obligation(
    len_var: str,
    req_bytes: int,
    c_prefix: str,
    caller_min_lens: list[int | None],
    *,
    use_smt: bool = True,
) -> tuple[str, dict[str, Any]]:
    """Prove or refute `0 <= len_var < req_bytes` under C guards + host caller length bounds."""
    early_exits = _extract_early_exit_conditions(c_prefix)
    open_conds = _extract_open_enclosing_conditions(c_prefix)

    # Extract linear comparisons on `len_var` (`len_var OP K`)
    cmp_re = re.compile(rf"^\s*{re.escape(len_var)}\s*(==|!=|<|<=|>|>=)\s*(\d+)\s*$")

    # If every known host caller enforces `len >= req_bytes` (or passes a constant >= req_bytes), add caller precondition
    all_callers_bounded = bool(caller_min_lens) and all(
        (ml is not None and ml >= req_bytes) for ml in caller_min_lens
    )
    caller_guaranteed_min = min((ml for ml in caller_min_lens if ml is not None), default=0) if all_callers_bounded else 0

    if _z3_enabled(use_smt):
        lv = _z3.Int(len_var)
        s = _z3.Solver()
        s.set("timeout", 120)
        s.add(lv >= 0)
        if all_callers_bounded and caller_guaranteed_min > 0:
            s.add(lv >= caller_guaranteed_min)

        for ec in early_exits:
            for part in ([p.strip() for p in ec.split("||")] if ("||" in ec and "&&" not in ec) else [ec]):
                p_clean = part.strip("() \t")
                mc = cmp_re.match(p_clean)
                if mc:
                    op, kval = mc.group(1), int(mc.group(2))
                    if op == "!=":
                        s.add(lv == kval)
                    elif op == "==":
                        s.add(lv != kval)
                    elif op == "<":
                        s.add(lv >= kval)
                    elif op == "<=":
                        s.add(lv > kval)
                    elif op == ">":
                        s.add(lv <= kval)
                    elif op == ">=":
                        s.add(lv < kval)

        for oc in open_conds:
            if "||" not in oc:
                for part in [p.strip("() \t") for p in oc.split("&&")]:
                    mc = cmp_re.match(part)
                    if mc:
                        op, kval = mc.group(1), int(mc.group(2))
                        if op == "==":
                            s.add(lv == kval)
                        elif op == "!=":
                            s.add(lv != kval)
                        elif op == ">=":
                            s.add(lv >= kval)
                        elif op == ">":
                            s.add(lv > kval)
                        elif op == "<=":
                            s.add(lv <= kval)
                        elif op == "<":
                            s.add(lv < kval)

        s.add(lv < req_bytes)
        res = s.check()
        if res == _z3.sat:
            w = int(s.model().eval(lv, model_completion=True).as_long())
            return "VIOLATED", {"result": "SAT", "witness": {len_var: w, "required_bytes": req_bytes}}
        if res == _z3.unsat:
            return "SATISFIED", {"result": "UNSAT", "required_bytes": req_bytes}

    # Exact deterministic Zero-Dep interval/equality solver for `0 <= len_var`
    lo = max(0, caller_guaranteed_min if all_callers_bounded else 0)
    hi = 10**12
    forbidden: set[int] = set()
    for ec in early_exits:
        for part in ([p.strip() for p in ec.split("||")] if ("||" in ec and "&&" not in ec) else [ec]):
            mc = cmp_re.match(part.strip("() \t"))
            if not mc:
                continue
            op, kval = mc.group(1), int(mc.group(2))
            if op == "!=":
                lo = max(lo, kval)
                hi = min(hi, kval)
            elif op == "==":
                forbidden.add(kval)
            elif op == "<":
                lo = max(lo, kval)
            elif op == "<=":
                lo = max(lo, kval + 1)
            elif op == ">":
                hi = min(hi, kval)
            elif op == ">=":
                hi = min(hi, kval - 1)
    for oc in open_conds:
        if "||" not in oc:
            for part in [p.strip("() \t") for p in oc.split("&&")]:
                mc = cmp_re.match(part)
                if not mc:
                    continue
                op, kval = mc.group(1), int(mc.group(2))
                if op == "==":
                    lo = max(lo, kval)
                    hi = min(hi, kval)
                elif op == "!=":
                    forbidden.add(kval)
                elif op == ">=":
                    lo = max(lo, kval)
                elif op == ">":
                    lo = max(lo, kval + 1)
                elif op == "<=":
                    hi = min(hi, kval)
                elif op == "<":
                    hi = min(hi, kval - 1)

    witness_val: int | None = None
    for cand in range(lo, min(hi + 1, req_bytes)):
        if cand not in forbidden:
            witness_val = cand
            break
    if witness_val is not None:
        return "VIOLATED", {"result": "SAT", "witness": {len_var: witness_val, "required_bytes": req_bytes}}
    return "SATISFIED", {"result": "UNSAT", "required_bytes": req_bytes}


def _collect_typed_buffers_and_consts(
    fn: NativeFuncRecord,
    raw_files_by_rel: dict[str, str],
    source_root: Path | None = None,
) -> tuple[dict[str, tuple[int, int]], dict[str, int]]:
    """Return `(buffers[name] -> (elem_cap, elem_stride), int_consts[name] -> val)` from local & companion headers."""
    search_texts: list[str] = []
    rel_p = Path(fn.rel_path)
    # Companion headers (`foo.h`, `foo.hpp`, same stem in `include/` or same dir)
    cand_rels = [
        rel_p.with_suffix(".h").as_posix(),
        rel_p.with_suffix(".hpp").as_posix(),
        (Path("include") / (rel_p.stem + ".h")).as_posix(),
        (Path("include") / (rel_p.stem + ".hpp")).as_posix(),
        fn.rel_path,
    ]
    for r_other in raw_files_by_rel:
        if r_other.endswith((".h", ".hpp")) and Path(r_other).stem == rel_p.stem and r_other not in cand_rels:
            cand_rels.insert(0, r_other)

    for cr in cand_rels:
        if cr in raw_files_by_rel:
            search_texts.append(_strip_c_comments_keep_lines(raw_files_by_rel[cr]))
        elif source_root is not None:
            hp = source_root / cr
            if hp.is_file():
                try:
                    if hp.stat().st_size <= 512_000:
                        htxt = hp.read_text(encoding="utf-8", errors="ignore").replace("\r\n", "\n")
                        raw_files_by_rel[cr] = htxt
                        search_texts.append(_strip_c_comments_keep_lines(htxt))
                except OSError:
                    pass
    search_texts.append(fn.clean_body)

    int_consts: dict[str, int] = {}
    for txt in search_texts:
        for mc in _C_CONST_INT_DECL_RE.finditer(txt):
            cname = mc.group(1) or mc.group(3)
            cval = mc.group(2) or mc.group(4)
            if cname and cval:
                try:
                    int_consts[cname] = int(cval, 0)
                except ValueError:
                    pass

    buffers: dict[str, tuple[int, int]] = {}
    for txt in search_texts:
        for mb in _C_TYPED_ARRAY_DECL_RE.finditer(txt):
             raw_ty = re.sub(r"\s+", " ", mb.group(1).strip())
             bname = mb.group(2)
             cap_tok = mb.group(3).strip()
             stride = _ELEM_TYPE_STRIDE.get(raw_ty, 1)
             elem_cap: int | None = None
             if cap_tok in int_consts:
                 elem_cap = int_consts[cap_tok]
             else:
                 try:
                     elem_cap = int(cap_tok, 0)
                 except ValueError:
                     elem_cap = None
             if elem_cap is not None and elem_cap > 0:
                 buffers[bname] = (elem_cap, stride)

    return buffers, int_consts


def _eval_cap_expr_units(
    cap_expr: str,
    buffers: dict[str, tuple[int, int]],
    int_consts: dict[str, int],
) -> int | None:
    """Evaluate a C capacity expression (`sizeof(buf)`, `sizeof(buf)/sizeof(char16_t)`, `textBufferLength`, literal)."""
    expr = cap_expr.strip()

    def _repl_sizeof(m: re.Match[str]) -> str:
        inner = re.sub(r"\s+", " ", m.group(1).strip())
        if inner in buffers:
            ec, st = buffers[inner]
            return str(ec * st)
        if inner in _ELEM_TYPE_STRIDE:
            return str(_ELEM_TYPE_STRIDE[inner])
        if inner.startswith("*") and inner[1:].strip() in buffers:
            _, st = buffers[inner[1:].strip()]
            return str(st)
        if inner.endswith("[0]"):
            b0 = inner[:-3].strip()
            if b0 in buffers:
                return str(buffers[b0][1])
        return m.group(0)

    expr = re.sub(r"\bsizeof\s*\(\s*([^()]+)\s*\)", _repl_sizeof, expr)
    for k, v in int_consts.items():
        expr = re.sub(rf"\b{re.escape(k)}\b", str(v), expr)
    if not re.fullmatch(r"[\d\s+\-*/()]+", expr):
        return None
    try:
        # Replace `/` with integer division `//`
        py_expr = re.sub(r"/(?!/)", "//", expr)
        val = int(eval(compile(py_expr, "<cap>", "eval"), {"__builtins__": {}}, {}))
        return val if val >= 0 else None
    except Exception:
        return None


def _verify_code_unit_write_bounds(
    fn: NativeFuncRecord,
    raw_files_by_rel: dict[str, str],
    *,
    source_root: Path | None = None,
    use_smt: bool = True,
) -> list[dict[str, Any]]:
    """Verify code-unit-counted buffer write APIs (`napi_get_value_string_utf16`, `wcsncpy`, `wmemcpy`, `swprintf`)."""
    buffers, int_consts = _collect_typed_buffers_and_consts(fn, raw_files_by_rel, source_root=source_root)
    if not buffers:
        return []

    results: list[dict[str, Any]] = []
    b_idx = fn.clean_body.find("{")
    body_only = fn.clean_body[b_idx + 1 :] if b_idx != -1 else fn.clean_body
    base_line = fn.start_line + (fn.clean_body[: b_idx + 1].count("\n") if b_idx != -1 else 0)

    for m in _C_CODE_UNIT_WRITE_API_RE.finditer(body_only):
        api = m.group(1)
        parsed = _extract_call_args_at(body_only, m.end() - 1)
        if parsed is None:
            continue
        cargs, _ = parsed
        if api == "napi_get_value_string_utf16" and len(cargs) >= 4:
            dst_raw, cap_raw = cargs[2].strip(), cargs[3].strip()
            api_unit_stride = 2
        elif api in {"wcsncpy", "wmemcpy"} and len(cargs) >= 3:
            dst_raw, cap_raw = cargs[0].strip(), cargs[2].strip()
            api_unit_stride = 2
        elif api == "swprintf" and len(cargs) >= 3:
            dst_raw, cap_raw = cargs[0].strip(), cargs[1].strip()
            api_unit_stride = 2
        else:
            continue

        dst_name = dst_raw.split("->", 1)[-1].split(".", 1)[-1].strip()
        if dst_name not in buffers:
            continue
        elem_cap, elem_stride = buffers[dst_name]
        byte_capacity = elem_cap * elem_stride
        eff_unit_stride = max(api_unit_stride, elem_stride)
        unit_cap_val = _eval_cap_expr_units(cap_raw, buffers, int_consts)
        if unit_cap_val is None:
            continue

        ln = base_line + body_only[: m.start()].count("\n")
        max_write_bytes = unit_cap_val * eff_unit_stride

        is_sat = False
        if _z3_enabled(use_smt):
            s = _z3.Solver()
            s.set("timeout", 100)
            uc = _z3.Int("unit_cap")
            s.add(uc == unit_cap_val)
            s.add(uc * eff_unit_stride > byte_capacity)
            is_sat = s.check() == _z3.sat
        else:
            is_sat = max_write_bytes > byte_capacity

        if is_sat:
            results.append(
                {
                    "check": "smt_napi_utf16_unit_overflow",
                    "result": "SAT",
                    "verdict": "VIOLATED",
                    "line": ln,
                    "expr": f"{api}(..., {dst_name}, {cap_raw})",
                    "witness": {
                        "unit_cap": unit_cap_val,
                        "unit_stride_bytes": eff_unit_stride,
                        "max_write_bytes": max_write_bytes,
                        "buffer_byte_capacity": byte_capacity,
                    },
                }
            )
        else:
            results.append(
                {
                    "check": "smt_napi_utf16_unit_overflow",
                    "result": "UNSAT",
                    "verdict": "SATISFIED",
                    "line": ln,
                    "expr": f"{api}(..., {dst_name}, {cap_raw})",
                }
            )
    return results


# ---------------------------------------------------------------------------
# 6. Python & JS Caller Length Precondition Extractors
# ---------------------------------------------------------------------------


def _extract_python_caller_min_len(func_ast: ast.AST, call_lineno: int, arg_expr: ast.AST) -> int | None:
    """Return guaranteed minimum byte length of `arg_expr` at `call_lineno` inside `func_ast`, or None."""
    if isinstance(arg_expr, ast.Constant) and isinstance(arg_expr.value, (bytes, str)):
        return len(arg_expr.value)
    if (
        isinstance(arg_expr, ast.Call)
        and isinstance(arg_expr.func, ast.Attribute)
        and arg_expr.func.attr == "urandom"
        and arg_expr.args
        and isinstance(arg_expr.args[0], ast.Constant)
        and isinstance(arg_expr.args[0].value, int)
    ):
        return int(arg_expr.args[0].value)

    if not isinstance(arg_expr, ast.Name):
        return None
    vname = arg_expr.id
    stmts = getattr(func_ast, "body", [])
    for st in stmts:
        if getattr(st, "lineno", 0) >= call_lineno:
            break
        # Assign `mask = os.urandom(4)` or constant literal
        if isinstance(st, ast.Assign):
            for tgt in st.targets:
                if isinstance(tgt, ast.Name) and tgt.id == vname:
                    sub_len = _extract_python_caller_min_len(func_ast, st.lineno, st.value)
                    if sub_len is not None:
                        return sub_len
        # Dominating early-raise guard `if len(mask) != 4: raise ...` or `if len(mask) < 4: raise ...`
        if isinstance(st, ast.If) and any(isinstance(b, (ast.Raise, ast.Return)) for b in st.body):
            tst = st.test
            if (
                isinstance(tst, ast.Compare)
                and len(tst.ops) == 1
                and len(tst.comparators) == 1
                and isinstance(tst.left, ast.Call)
                and isinstance(tst.left.func, ast.Name)
                and tst.left.func.id == "len"
                and len(tst.left.args) == 1
                and isinstance(tst.left.args[0], ast.Name)
                and tst.left.args[0].id == vname
                and isinstance(tst.comparators[0], ast.Constant)
                and isinstance(tst.comparators[0].value, int)
            ):
                k = int(tst.comparators[0].value)
                op = tst.ops[0]
                if isinstance(op, (ast.NotEq, ast.Lt)):
                    return k
                if isinstance(op, ast.LtE):
                    return k + 1
    return None


# ---------------------------------------------------------------------------
# 7. Java-to-JNI Arithmetic Overflow, Truncated Array & Caller-Guard Analyzers
# ---------------------------------------------------------------------------

_JAVA_METHOD_HDR_RE = re.compile(
    r"(?m)^[ \t]*(?:@[A-Za-z_][\w.]*(?:\([^)\n]{0,120}\))?\s+)*"
    r"(?:(?:public|protected|private|static|final|synchronized)\s+)+"
    r"(?!native\b)(?:<[^>{;\n]+>\s+)?"
    r"([\w$.<>\[\]]+)\s+([A-Za-z_$][\w$]*)\s*\(([^;{}]{0,420})\)\s*"
    r"(?:throws\s+[\w$.\s,]+)?\s*\{"
)
_JAVA_CLASS_HDR_RE = re.compile(
    r"\b(class|interface)\s+([A-Za-z_$][\w$]*)(?:\s+extends\s+([A-Za-z_$][\w$.]*))?(?:\s+implements\s+([^{\n]+))?"
)


def _verify_java_jni_int_mul_overflow(
    param_arr: str,
    scale_k: int,
    prefix_code: str,
    *,
    use_smt: bool = True,
) -> tuple[str, dict[str, Any]]:
    """Verify whether 32-bit signed `param_arr.length * scale_k` can wrap negative (`< 0`) before JNI."""
    # Detect dominating Java early-throw guards in `prefix_code`
    alias_vars: set[str] = set()
    for ma in re.finditer(
        rf"\b(?:int|final\s+int)\s+([A-Za-z_$][\w$]*)\s*=\s*{re.escape(param_arr)}\.length\s*\*\s*{scale_k}\b",
        prefix_code,
    ):
        alias_vars.add(ma.group(1))

    has_less_than_len_guard = False
    has_less_than_zero_guard = False
    max_cap_bound: int | None = None

    for ec in _extract_early_exit_conditions(prefix_code):
        # `input.length * K < input.length` or `byteSize < input.length`
        if re.search(
            rf"(?:{re.escape(param_arr)}\.length\s*\*\s*{scale_k}"
            + (rf"|{'|'.join(re.escape(v) for v in alias_vars)}" if alias_vars else "")
            + rf")\s*<\s*{re.escape(param_arr)}\.length\b",
            ec,
        ):
            has_less_than_len_guard = True
        if re.search(
            rf"(?:{re.escape(param_arr)}\.length\s*\*\s*{scale_k}"
            + (rf"|{'|'.join(re.escape(v) for v in alias_vars)}" if alias_vars else "")
            + r")\s*<\s*0\b",
            ec,
        ):
            has_less_than_zero_guard = True
        m_cap = re.search(
            rf"\b{re.escape(param_arr)}\.length\s*>\s*(?:Integer\.MAX_VALUE\s*/\s*(\d+)|(\d+))",
            ec,
        )
        if m_cap:
            if m_cap.group(1):
                max_cap_bound = 0x7FFFFFFF // max(1, int(m_cap.group(1)))
            elif m_cap.group(2):
                max_cap_bound = int(m_cap.group(2))
        if re.search(
            rf"\(\s*long\s*\)\s*{re.escape(param_arr)}\.length\s*\*\s*{scale_k}\s*>\s*Integer\.MAX_VALUE",
            ec,
        ):
            max_cap_bound = 0x7FFFFFFF // scale_k

    if _z3_enabled(use_smt):
        n = _z3.BitVec("array_len", 32)
        s = _z3.Solver()
        s.set("timeout", 120)
        s.add(n >= 0)
        prod32 = n * _z3.BitVecVal(scale_k, 32)
        if has_less_than_len_guard:
            s.add(_z3.Not(prod32 < n))
        if has_less_than_zero_guard:
            s.add(_z3.Not(prod32 < 0))
        if max_cap_bound is not None:
            s.add(n <= _z3.BitVecVal(max_cap_bound, 32))
        s.add(prod32 < 0)
        res = s.check()
        if res == _z3.sat:
            w = int(s.model().eval(n, model_completion=True).as_signed_long())
            return "VIOLATED", {
                "check": "smt_jni_arg_int_overflow",
                "result": "SAT",
                "verdict": "VIOLATED",
                "expr": f"{param_arr}.length * {scale_k}",
                "witness": {"array_len": w, "scale": scale_k},
            }
        return "SATISFIED", {
            "check": "smt_jni_arg_int_overflow",
            "result": "UNSAT",
            "verdict": "SATISFIED",
            "expr": f"{param_arr}.length * {scale_k}",
        }

    # Exact Zero-Dep algebraic parity:
    # Since `n >= 0`, `prod32 >= n` (or `prod32 >= 0` or `n <= INT_MAX // scale_k`) makes `prod32 < 0` unsatisfiable!
    if has_less_than_len_guard or has_less_than_zero_guard or (max_cap_bound is not None and max_cap_bound <= 0x7FFFFFFF // scale_k):
        return "SATISFIED", {
            "check": "smt_jni_arg_int_overflow",
            "result": "UNSAT",
            "verdict": "SATISFIED",
            "expr": f"{param_arr}.length * {scale_k}",
        }
    witness_n = (0x7FFFFFFF // scale_k) + 1
    return "VIOLATED", {
        "check": "smt_jni_arg_int_overflow",
        "result": "SAT",
        "verdict": "VIOLATED",
        "expr": f"{param_arr}.length * {scale_k}",
        "witness": {"array_len": witness_n, "scale": scale_k},
    }


def _verify_java_jni_truncated_array_alloc(
    len_var: str,
    elem_stride: int,
    prefix_code: str,
    alignment_validators: set[str],
    *,
    use_smt: bool = True,
) -> tuple[str, dict[str, Any]]:
    """Verify whether `new T[len_var / elem_stride]` under-allocates `(len_var / K) * K < len_var` before JNI."""
    has_mod_guard = False
    for ec in _extract_early_exit_conditions(prefix_code):
        if re.search(rf"\b{re.escape(len_var)}\s*%\s*{elem_stride}\s*!=\s*0\b", ec):
            has_mod_guard = True
    for av in alignment_validators:
        if re.search(rf"\b{re.escape(av)}\s*\(\s*{re.escape(len_var)}\s*,\s*{elem_stride}\s*\)", prefix_code):
            has_mod_guard = True

    if _z3_enabled(use_smt):
        ul = _z3.Int(len_var)
        s = _z3.Solver()
        s.set("timeout", 120)
        s.add(ul > 0)
        if has_mod_guard:
            s.add(ul % elem_stride == 0)
        alloc_bytes = (ul / elem_stride) * elem_stride
        s.add(alloc_bytes < ul)
        res = s.check()
        if res == _z3.sat:
            w = int(s.model().eval(ul, model_completion=True).as_long())
            return "VIOLATED", {
                "check": "smt_jni_truncated_array_alloc",
                "result": "SAT",
                "verdict": "VIOLATED",
                "expr": f"new[{len_var} / {elem_stride}]",
                "witness": {len_var: w, "elem_stride": elem_stride, "allocated_bytes": (w // elem_stride) * elem_stride},
            }
        return "SATISFIED", {
            "check": "smt_jni_truncated_array_alloc",
            "result": "UNSAT",
            "verdict": "SATISFIED",
            "expr": f"new[{len_var} / {elem_stride}]",
        }

    if has_mod_guard:
        return "SATISFIED", {
            "check": "smt_jni_truncated_array_alloc",
            "result": "UNSAT",
            "verdict": "SATISFIED",
            "expr": f"new[{len_var} / {elem_stride}]",
        }
    return "VIOLATED", {
        "check": "smt_jni_truncated_array_alloc",
        "result": "SAT",
        "verdict": "VIOLATED",
        "expr": f"new[{len_var} / {elem_stride}]",
        "witness": {len_var: 1, "elem_stride": elem_stride, "allocated_bytes": 0},
    }


# ---------------------------------------------------------------------------
