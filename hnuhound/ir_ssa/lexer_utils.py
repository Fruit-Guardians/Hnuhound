"""Lexical comment stripping, zero-dependency expression/call tokenizers, IDA struct-offset & 32-bit overflow parsers."""

from __future__ import annotations

import re
from typing import Any

_PY_COMMENT_OR_STR_RE = re.compile(
    r'("(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\')|//[^\n]*|/\*[\s\S]*?\*/'
)


def _strip_comments_keep_strings_py(text: str) -> str:
    return _PY_COMMENT_OR_STR_RE.sub(
        lambda m: m.group(1) if m.group(1) is not None else ("\n" * m.group(0).count("\n")),
        text,
    )



_PY_SHELL_LIT_RE = re.compile(
    r'^\s*["\x27](?:(?:/usr|/system)?/s?bin/)?(?:sh|bash|zsh|dash|ksh|ash|cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh|su)["\x27]\s*$',
    re.IGNORECASE,
)
_PY_FIXED_ARR_RE = re.compile(
    r"\b(char|unsigned\s+char|uint8_t|int8_t|_BYTE|wchar_t|short|_WORD|int|uint32_t|int32_t|_DWORD|long|uint64_t|int64_t|__int64|_QWORD)\s+([A-Za-z_]\w*)\s*\[\s*(0x[0-9A-Fa-f]+|\d+)\s*\]"
)


def _py_type_stride(ty: str) -> int:
    t = " ".join(ty.strip().split())
    if "*" in t or t in {"_QWORD", "long", "uint64_t", "int64_t", "__int64"}:
        return 8
    if t in {"_DWORD", "int", "uint32_t", "int32_t"}:
        return 4
    if t in {"_WORD", "short", "wchar_t"}:
        return 2
    return 1


def _py_parse_int(raw: str) -> int | None:
    s = raw.strip().rstrip("uUlL")
    if not s:
        return None
    try:
        return int(s, 0)
    except ValueError:
        return None


def _py_norm_lit(raw: str) -> str:
    s = raw.strip().strip('"').strip("'")
    iv = _py_parse_int(s)
    return str(iv) if iv is not None else s


def _py_atoms_sat(atoms: set[tuple[str, bool, str]]) -> bool:
    eq_map: dict[str, str] = {}
    neq_map: dict[str, set[str]] = {}
    for var, is_eq, lit in atoms:
        if var == "__DEAD__":
            return False
        if is_eq:
            if var in eq_map and eq_map[var] != lit:
                return False
            if lit in neq_map.get(var, ()):
                return False
            eq_map[var] = lit
        else:
            if eq_map.get(var) == lit:
                return False
            neq_map.setdefault(var, set()).add(lit)
    return True


def _py_atoms_compatible(a: set[tuple[str, bool, str]], b: set[tuple[str, bool, str]]) -> bool:
    if not a and not b:
        return True
    return _py_atoms_sat(a | b)


def _py_split_top_args(arg_s: str) -> list[str]:
    out: list[str] = []
    cur: list[str] = []
    depth = 0
    in_q = ""
    esc = False
    for ch in arg_s:
        if in_q:
            cur.append(ch)
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == in_q:
                in_q = ""
            continue
        if ch in ('"', "'"):
            in_q = ch
            cur.append(ch)
        elif ch in "([{":
            depth += 1
            cur.append(ch)
        elif ch in ")]}":
            depth = max(0, depth - 1)
            cur.append(ch)
        elif ch == "," and depth == 0:
            s = "".join(cur).strip()
            if s:
                out.append(s)
            cur = []
        else:
            cur.append(ch)
    tail = "".join(cur).strip()
    if tail:
        out.append(tail)
    return out


def _py_matching_outer_parens(s: str) -> bool:
    if len(s) < 2 or s[0] != "(" or s[-1] != ")":
        return False
    depth = 0
    in_q = ""
    esc = False
    for idx, ch in enumerate(s):
        if in_q:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == in_q:
                in_q = ""
            continue
        if ch in ('"', "'"):
            in_q = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0 and idx + 1 < len(s):
                return False
    return depth == 0


def _py_parse_ida_nested_offset(expr: str) -> tuple[str, str] | None:
    """Parse 1-to-3 level IDA deref offset: `*(_QWORD *)(*(_QWORD *)(ctx + 24) + 16)` -> `(ctx, 'off_24.off_16')`."""
    s = expr.strip()
    while _py_matching_outer_parens(s):
        s = s[1:-1].strip()
    if not s.startswith("*"):
        return None
    rest = s[1:].strip()
    if not rest.startswith("("):
        return None
    depth = 0
    rp = -1
    for i, ch in enumerate(rest):
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                rp = i
                break
    if rp == -1:
        return None
    inside_first = rest[1:rp].strip()
    after_first = rest[rp + 1 :].strip()
    target = after_first if after_first else (inside_first if _py_matching_outer_parens(rest) else "")
    if not target:
        return None
    if _py_matching_outer_parens(target):
        target = target[1:-1].strip()
    # Split top-level `+`
    d2 = 0
    plus_pos = -1
    for i, ch in enumerate(target):
        if ch == "(":
            d2 += 1
        elif ch == ")":
            d2 = max(0, d2 - 1)
        elif ch == "+" and d2 == 0:
            plus_pos = i
    if plus_pos == -1:
        if re.fullmatch(r"[A-Za-z_]\w*", target) and "*" in inside_first:
            return (target, "off_0")
        return None
    lhs_b = target[:plus_pos].strip()
    rhs_o = _py_parse_int(target[plus_pos + 1 :])
    if rhs_o is None:
        return None
    mult = 1
    m_cast = re.match(r"^\(\s*([^()]+?)\s*\*\s*\)\s*(.+)$", lhs_b)
    if m_cast:
        mult = _py_type_stride(m_cast.group(1))
        lhs_b = m_cast.group(2).strip()
    off_tok = f"off_{rhs_o * mult}"
    inner_res = _py_parse_ida_nested_offset(lhs_b)
    if inner_res is not None:
        root_b, prev_off = inner_res
        if prev_off.count(".") < 2:
            return (root_b, f"{prev_off}.{off_tok}")
    if re.fullmatch(r"[A-Za-z_]\w*", lhs_b):
        return (lhs_b, off_tok)
    return None


def _py_extract_cond_atom(cond_s: str, known_consts: dict[str, str]) -> tuple[str, bool, str] | None:
    t = cond_s.strip()
    while _py_matching_outer_parens(t):
        t = t[1:-1].strip()
    if "&&" in t or "||" in t:
        return None
    m_eq = re.fullmatch(
        r'([A-Za-z_$][\w$]*)\s*(==|!=)\s*(-?(?:0x[0-9A-Fa-f]+|\d+)|true|false|"[A-Za-z0-9_./:-]+"|\'[A-Za-z0-9_]\')',
        t,
    )
    if m_eq:
        v, op, raw_l = m_eq.group(1), (m_eq.group(2) == "=="), _py_norm_lit(m_eq.group(3))
        if v in known_consts:
            ok = (known_consts[v] == raw_l) if op else (known_consts[v] != raw_l)
            return ("__DEAD__", True, "1") if not ok else None
        return (v, op, raw_l)
    m_seq = re.fullmatch(r'(!?)\s*([A-Za-z_$][\w$]*)\.equals\s*\(\s*"([A-Za-z0-9_./:-]+)"\s*\)', t)
    if m_seq:
        neg = m_seq.group(1) == "!"
        v, raw_l = m_seq.group(2), m_seq.group(3)
        if v in known_consts:
            ok = (known_consts[v] != raw_l) if neg else (known_consts[v] == raw_l)
            return ("__DEAD__", True, "1") if not ok else None
        return (v, not neg, raw_l)
    neg = False
    if t.startswith("!"):
        neg = True
        t = t[1:].strip()
    if re.fullmatch(r"[A-Za-z_$][\w$]*", t) and t not in {"true", "false", "null", "NULL"}:
        if t in known_consts:
            kv = known_consts[t]
            is_truthy = kv not in {"false", "0", "null", "NULL"}
            ok = (not is_truthy) if neg else is_truthy
            return ("__DEAD__", True, "1") if not ok else None
        return (t, not neg, "true")
    return None


def _py_parse_alloc_formula(expr: str, local_types: dict[str, str], force_32: bool = False) -> tuple[str, int, int, bool] | None:
    s = expr.strip()
    exp32 = force_32
    while True:
        if _py_matching_outer_parens(s):
            s = s[1:-1].strip()
            continue
        if s.startswith("LODWORD(") and s.endswith(")"):
            exp32 = True
            s = s[8:-1].strip()
            continue
        m_c = re.match(r"^\(\s*(unsigned\s+int|uint32_t|int|_DWORD|size_t|unsigned\s+long|__int64)\s*\)\s*(.+)$", s)
        if m_c:
            if m_c.group(1) in {"unsigned int", "uint32_t", "int", "_DWORD"}:
                exp32 = True
            s = m_c.group(2).strip()
            continue
        break
    m_mul_add = re.fullmatch(r"([A-Za-z_]\w*)\s*\*\s*(0x[0-9A-Fa-f]+|\d+)[uUlL]*\s*\+\s*(0x[0-9A-Fa-f]+|\d+)[uUlL]*", s)
    if m_mul_add:
        kv = _py_parse_int(m_mul_add.group(2))
        ov = _py_parse_int(m_mul_add.group(3)) or 0
        if kv is not None and kv >= 2:
            return (m_mul_add.group(1), kv, ov, True)
    m_mul = re.fullmatch(r"(0x[0-9A-Fa-f]+|\d+)[uUlL]*\s*\*\s*([A-Za-z_]\w*)|([A-Za-z_]\w*)\s*\*\s*(0x[0-9A-Fa-f]+|\d+)[uUlL]*", s)
    if m_mul:
        k_s = m_mul.group(1) or m_mul.group(4)
        vn = m_mul.group(2) or m_mul.group(3)
        kv = _py_parse_int(k_s)
        if kv is not None and kv >= 2:
            return (vn, kv, 0, True)
    m_sz = re.fullmatch(r"sizeof\s*\(([^)]+)\)\s*\*\s*([A-Za-z_]\w*)|([A-Za-z_]\w*)\s*\*\s*sizeof\s*\(([^)]+)\)", s)
    if m_sz:
        ty_s = m_sz.group(1) or m_sz.group(4)
        vn = m_sz.group(2) or m_sz.group(3)
        return (vn, max(4, _py_type_stride(ty_s)), 0, True)
    m_shl = re.fullmatch(r"([A-Za-z_]\w*)\s*<<\s*(\d+)", s)
    if m_shl:
        sh = int(m_shl.group(2))
        if 1 <= sh <= 16:
            return (m_shl.group(1), 1 << sh, 0, True)
    m_add = re.fullmatch(r"([A-Za-z_]\w*)\s*\+\s*(0x[0-9A-Fa-f]+|\d+)[uUlL]*", s)
    if m_add:
        vn = m_add.group(1)
        kv = _py_parse_int(m_add.group(2))
        if kv and kv > 0 and (exp32 or local_types.get(vn) in {"uint32_t", "_DWORD", "unsigned int"}):
            return (vn, 1, kv, True)
    return None


def _py_can_alloc_wrap_32(vstate: dict[str, Any], scale: int, add_off: int) -> bool:
    if scale > 1 and add_off == 0:
        safe_max = 0xFFFFFFFF // scale
    elif add_off > 0:
        safe_max = (0xFFFFFFFF - add_off) // max(1, scale)
    else:
        return False
    if not vstate.get("has_upper", False):
        return True
    lo = vstate.get("lo", -(1 << 63))
    hi = vstate.get("hi", (1 << 63))
    if lo < 0 and "lower" not in vstate.get("guards", set()):
        return True
    return hi > safe_max


def _find_brace_py(text: str, ob: int) -> int:
    depth = 0
    in_q = ""
    esc = False
    for i in range(ob, len(text)):
        ch = text[i]
        if in_q:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == in_q:
                in_q = ""
            continue
        if ch in ('"', "'"):
            in_q = ch
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return i
    return -1


_PY_IMPORT_RE = re.compile(r"(?m)^\s*import\s+(?:static\s+)?([A-Za-z_][\w.]*\.[A-Za-z_$][\w$]*)\s*;?")
_PY_JDK_NOISE_TYPES = {
    "Object", "Runnable", "Callable", "Comparator", "Comparable", "Iterable", "Iterator",
    "Collection", "List", "Set", "Map", "Entry", "Stream", "Consumer", "BiConsumer",
    "Function", "BiFunction", "Predicate", "BiPredicate", "Supplier", "Closeable",
    "AutoCloseable", "Serializable", "Externalizable", "Cloneable", "CharSequence",
    "Appendable", "OnClickListener", "OnLongClickListener", "Parcelable", "Creator",
}
_PY_JDK_NOISE_METHODS = {
    "toString", "hashCode", "equals", "compareTo", "compare", "clone", "close", "iterator",
}


def _py_clean_java_type(raw: str) -> str:
    out_chars: list[str] = []
    d = 0
    for ch in raw:
        if ch == "<":
            d += 1
        elif ch == ">":
            d = max(0, d - 1)
        elif d == 0:
            out_chars.append(ch)
    cleaned = "".join(out_chars).replace("[]", " ").replace("...", " ").replace("?", " ")
    skip_kw = {
        "extends", "implements", "public", "private", "protected", "static", "final",
        "abstract", "volatile", "transient", "sealed", "open", "internal", "val", "var",
        "override", "synchronized",
    }
    toks = [t for t in cleaned.split() if not t.startswith("@") and t not in skip_kw]
    if not toks:
        return ""
    return toks[-1].strip("(),;{}:")


def _py_is_disabled_noop_stub(short_cls: str, body: str) -> bool:
    leaf = short_cls.rsplit("$", 1)[-1]
    if not leaf.startswith(("Disabled", "NoOp", "Noop", "Mock", "Fake", "Dummy")):
        return False
    if "throw " in body:
        return False
    # Check for any call `( ... )` inside body statements
    if re.search(r"\b[A-Za-z_$][\w$]*\s*\(", body):
        return False
    return True


def _py_find_matching_paren(s: str, lp: int) -> int:
    if lp < 0 or lp >= len(s) or s[lp] != "(":
        return -1
    d = 0
    in_q = ""
    esc = False
    for idx_p in range(lp, len(s)):
        ch = s[idx_p]
        if in_q:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == in_q:
                in_q = ""
            continue
        if ch in ('"', "'"):
            in_q = ch
        elif ch == "(":
            d += 1
        elif ch == ")":
            d -= 1
            if d == 0:
                return idx_p
    return -1


def _py_parse_top_call(expr: str) -> tuple[str, str, list[str]] | None:
    t = expr.strip()
    while _py_matching_outer_parens(t):
        t = t[1:-1].strip()
    if not t.endswith(")"):
        return None
    d = 0
    in_q = ""
    esc = False
    open_lp = -1
    for i, ch in enumerate(t):
        if in_q:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == in_q:
                in_q = ""
            continue
        if ch in ('"', "'"):
            in_q = ch
        elif ch == "(":
            if d == 0:
                open_lp = i
            d += 1
        elif ch == ")":
            d -= 1
            if d == 0 and i + 1 < len(t):
                open_lp = -1
    if open_lp <= 0:
        return None
    head = t[:open_lp].strip()
    args = _py_split_top_args(t[open_lp + 1 : -1])
    if "." in head:
        recv_s, meth_s = head.rsplit(".", 1)
        recv_s = recv_s.strip().rstrip("?")
        meth_s = meth_s.strip()
        if re.fullmatch(r"[A-Za-z_$][\w$]*", meth_s):
            return (recv_s, meth_s, args)
    if re.fullmatch(r"[A-Za-z_$][\w$]*", head) and head not in {"if", "for", "while", "switch", "return", "sizeof"}:
        return ("", head, args)
    return None


