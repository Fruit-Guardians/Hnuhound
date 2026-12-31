"""Z3 availability checks, C/C++ lexical regexes, and expression cleaners for SMT."""

from __future__ import annotations

import os
import re

from ..cpp_parser import CPP_KEYWORDS

try:
    import z3 as _z3  # type: ignore[import-not-found]
except Exception:  # pragma: no cover - optional dependency
    _z3 = None


def is_z3_available() -> bool:
    """Return True iff `z3-solver` is importable and not disabled by env."""
    if os.environ.get("HNUHOUND_NO_Z3", "").strip().lower() in {"1", "true", "yes"}:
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
# Regexes, C99 Type Maps & Expression Cleaners
# ---------------------------------------------------------------------------

_LINE_PREFIX_RE = re.compile(r"(?m)^[ \t]*\d+[ \t]*:[ \t]?")
_BLOCK_COMMENT_RE = re.compile(r"/\*[\s\S]*?\*/")
_LINE_COMMENT_RE = re.compile(r"//[^\n]*")

_C_FIXED_BUF_RE = re.compile(
    r"\b(?:char|unsigned\s+char|uint8_t|int8_t|byte)\s+([A-Za-z_]\w*)\s*\[\s*(\d+|0x[0-9a-fA-F]+)\s*\]"
)
_STD_ALLOC_NAMES: frozenset[str] = frozenset(
    {
        "malloc",
        "kmalloc",
        "kzalloc",
        "vmalloc",
        "kvmalloc",
        "safemalloc",
        "av_malloc",
        "OPENSSL_malloc",
        "cJSON_malloc",
        "g_malloc",
        "xmalloc",
        "calloc",
        "kcalloc",
        "g_malloc0_n",
        "realloc",
        "krealloc",
        "saferealloc",
        "g_realloc",
        "xrealloc",
        "MALLOC",
        "REALLOC",
        "alloca",
        "valloc",
    }
)
_C_MALLOC_EXPR_RE = re.compile(
    r"\b(?:malloc|kmalloc|kzalloc|vmalloc|kvmalloc|safemalloc|av_malloc|OPENSSL_malloc|cJSON_malloc|g_malloc|xmalloc|alloca|valloc)\s*\(\s*([^;){]+?)\s*\)"
    r"|\b(?:realloc|krealloc|saferealloc|g_realloc|xrealloc|MALLOC|REALLOC)\s*\(\s*[^,;]+?\s*,\s*([^;){]+?)\s*\)"
    r"|(?:->|\.)\s*(?:allocate|malloc_fcn|alloc_fn)\s*\(\s*([^;){]+?)\s*\)"
    r"|(?:->|\.)\s*(?:reallocate|realloc_fcn|realloc_fn)\s*\(\s*[^,;]+?\s*,\s*([^;){]+?)\s*\)"
    r"|\bnew\s+(?:unsigned\s+)?(?:char|uint8_t|int8_t|byte)\s*\[\s*([^;\]]+?)\s*\]"
)
_C_CALLOC_EXPR_RE = re.compile(
    r"\b(?:calloc|kcalloc|g_malloc0_n|g_malloc_n)\s*\(\s*([^,;]+?)\s*,\s*([^;)]+?)\s*\)"
)
_C_DYN_BUF_ASSIGN_RE = re.compile(
    r"\b([A-Za-z_]\w*)\s*=\s*(?:\([^;=\n]{1,48}\)\s*)*([A-Za-z_]\w*)\s*\("
)
_C_MEMCPY_OFF_RE = re.compile(
    r"\b(?:memcpy|memmove|strncpy)\s*\(\s*([A-Za-z_]\w*)(?:\s*\+\s*([A-Za-z_]\w*|\d+))?\s*,\s*[^,]+?,\s*([^;)]+?)\s*\)"
)
_C_EARLY_EXIT_IF_RE = re.compile(
    r"\bif\s*\(\s*((?:[^()\n]|\((?:[^()\n]|\([^()\n]*\))*\)){1,220})\s*\)\s*(?:\{[^{}]{0,260}?|\s*)(?:return\b|goto\b|break\b|throw\b|exit\s*\(|abort\s*\(|__assert_fail\s*\()",
    re.MULTILINE | re.DOTALL,
)
_C_ASSERT_RE = re.compile(
    r"\b(?:assert|BUG_ON|WARN_ON|CHECK)\s*\(\s*((?:[^()\n]|\((?:[^()\n]|\([^()\n]*\))*\)){1,180})\s*\)"
)
_C_POSITIVE_IF_RE = re.compile(
    r"\bif\s*\(\s*([A-Za-z_]\w*)\s*(<=|<|>=|>|==|!=)\s*(\d+|0x[0-9a-fA-F]+)\s*\)\s*\{"
)
_C_CLAMP_IF_RE = re.compile(
    r"\bif\s*\(\s*([A-Za-z_]\w*)\s*(?:>|>=)\s*([A-Za-z_]\w*|\d+|0x[0-9a-fA-F]+)\s*\)\s*\{?\s*\1\s*=\s*\2\s*;?\s*\}?"
)
_C_MIN_CLAMP_RE = re.compile(
    r"\b([A-Za-z_]\w*)\s*=\s*(?:std::)?(?:MIN|min)\s*\(\s*([^,)\n]+?)\s*,\s*([^)\n]+?)\s*\)\s*;"
)
_C_BITMASK_ASSIGN_RE = re.compile(
    r"\b([A-Za-z_]\w*)\s*(?:=\s*[^;&\n]{1,80}&|&=)\s*(0x[0-9a-fA-F]+|\d+)\s*;"
)
_C_UNSIGNED_DECL_RE = re.compile(
    r"\b(?:unsigned(?:\s+(?:int|long(?:\s+long)?|short|char))?|size_t|uint(?:8|16|32|64)_t|"
    r"uInt|uLong|uLongf|DWORD|ULONG|UINT|WORD|BYTE|gsize|guint(?:32|64)?|apr_size_t|XML_Size)\s+\**\s*([A-Za-z_]\w*)"
)
_C_SIGNED_DECL_RE = re.compile(
    r"\b(?:signed(?:\s+(?:int|long|short|char))?|int|long|short|ssize_t|int(?:8|16|32|64)_t|gint|XML_Index)\s+\**\s*([A-Za-z_]\w*)"
)
_INTERNAL_LINKAGE_HDR_RE = re.compile(
    r"\b(?:static|local|private|ZLIB_INTERNAL|__hidden|INTERNAL)\b"
)
_KR_C_FUNC_RE = re.compile(
    r"^[ \t]*(?:[A-Za-z_]\w*[ \t]+){1,4}([A-Za-z_]\w*)[ \t]*\(([A-Za-z_,\s\w]{1,160})\)[ \t]*\r?\n"
    r"(?:[ \t]+[\w\s,*]+[ \t]*;\r?\n){1,6}[ \t]*\{",
    re.MULTILINE,
)
_MACRO_ALLOC_DEF_RE = re.compile(
    r"^[ \t]*#[ \t]*define[ \t]+([A-Za-z_]\w*)\(\s*([A-Za-z_,\s\w]{1,120})\)[ \t]+((?:[^\n\\]|\\\r?\n){1,260})",
    re.MULTILINE,
)
_HEADER_PROTO_RE = re.compile(
    r"\b([A-Za-z_]\w*)\s*\([^;{}]{0,240}\)\s*;"
)
_IDENT_RE = re.compile(r"\b([A-Za-z_]\w*)\b")

_SIZEOF_MAP = {
    "char": 1,
    "unsigned char": 1,
    "uint8_t": 1,
    "int8_t": 1,
    "byte": 1,
    "Byte": 1,
    "Bytef": 1,
    "uch": 1,
    "short": 2,
    "unsigned short": 2,
    "uint16_t": 2,
    "int16_t": 2,
    "Pos": 2,
    "int": 4,
    "unsigned": 4,
    "unsigned int": 4,
    "uInt": 4,
    "uint32_t": 4,
    "int32_t": 4,
    "float": 4,
    "long": 8,
    "unsigned long": 8,
    "uLong": 8,
    "size_t": 8,
    "ssize_t": 8,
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
    r"\b(?:SIZE_MAX|UINT32_MAX|UINT_MAX|INT_MAX|INT32_MAX|USHRT_MAX|UINT16_MAX|NULL|nullptr)\b"
)
_UNSIGNED_PROMO_RE = re.compile(
    r"\b(?:SIZE_MAX|UINT32_MAX|UINT_MAX|USHRT_MAX|UINT16_MAX|0x[fF]{8}|sizeof)\b|[0-9][uU]\b"
)
_MACRO_CONST_VALS = {
    "SIZE_MAX": 0xFFFFFFFF,
    "UINT32_MAX": 0xFFFFFFFF,
    "UINT_MAX": 0xFFFFFFFF,
    "INT_MAX": 0x7FFFFFFF,
    "INT32_MAX": 0x7FFFFFFF,
    "USHRT_MAX": 0xFFFF,
    "UINT16_MAX": 0xFFFF,
    "NULL": 0,
    "nullptr": 0,
}


def _clean_code_for_smt(code: str) -> str:
    """Strip optional snippet line-number prefixes and C/C++ comments (preserving line breaks)."""
    no_ln = _LINE_PREFIX_RE.sub("", code)
    no_blk = _BLOCK_COMMENT_RE.sub(lambda m: "\n" * m.group(0).count("\n"), no_ln)
    return _LINE_COMMENT_RE.sub("", no_blk)



def _strip_outer_parens(s: str) -> str:
    """Strip outer `(...)` ONLY when the leading `(` matches the trailing `)`."""
    t = s.strip()
    while t.startswith("(") and t.endswith(")"):
        depth = 0
        wraps_all = True
        for i, ch in enumerate(t):
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0 and i < len(t) - 1:
                    wraps_all = False
                    break
        if wraps_all and depth == 0:
            t = t[1:-1].strip()
        else:
            break
    return t

def _parse_int_lit(tok: str) -> int | None:
    t = tok.strip().rstrip("uUlL")
    if t in _MACRO_CONST_VALS:
        return _MACRO_CONST_VALS[t]
    try:
        return int(t, 0)
    except ValueError:
        return None


_ROUND_UP_MACRO_RE = re.compile(
    r"\b(?:ROUND_UP|ALIGN_UP)\s*\(\s*([^,()]+(?:\([^()]*\)[^,()]*)*)\s*,\s*([^()]+)\s*\)"
)
_STRUCT_FIELD_CHAIN_RE = re.compile(
    r"\b([A-Za-z_]\w*(?:(?:->|\.)[A-Za-z_]\w*)+)\b(?!\s*\()"
)


def _normalize_sizeof(expr: str) -> str:
    def _rep(m: re.Match[str]) -> str:
        inner = re.sub(r"\s+", " ", m.group(1).strip())
        if inner in _SIZEOF_MAP:
            return str(_SIZEOF_MAP[inner])
        if inner.endswith("*"):
            return "8"
        return "4"

    out = _SIZEOF_RE.sub(_rep, expr)
    # Normalize alignment macros like ROUND_UP(x, align) -> ((x) + (align)) for linear BV analysis
    out = _ROUND_UP_MACRO_RE.sub(lambda m: f"(({m.group(1).strip()}) + ({m.group(2).strip()}))", out)
    # Canonicalize pure struct field accesses (e.g. tag->rawNameLength -> tag__rawNameLength)
    out = _STRUCT_FIELD_CHAIN_RE.sub(lambda m: m.group(1).replace("->", "__").replace(".", "__"), out)
    return out


_C_NON_VAR_KEYWORDS: frozenset[str] = frozenset(
    {
        "unsigned", "signed", "int", "long", "short", "char", "void", "float", "double",
        "size_t", "ssize_t", "uint8_t", "uint16_t", "uint32_t", "uint64_t",
        "int8_t", "int16_t", "int32_t", "int64_t", "uInt", "uLong", "uLongf",
        "Byte", "Bytef", "voidp", "voidpf", "const", "struct", "enum", "union",
        "return", "sizeof",
    }
)


def _strip_casts(expr: str) -> str:
    out = re.sub(
        r"\(\s*(?:const\s+)?(?:(?:unsigned|signed)(?:\s+(?:int|long(?:\s+long)?|short|char))?|"
        r"int|long(?:\s+long)?|short|char|size_t|ssize_t|"
        r"uint(?:8|16|32|64)_t|int(?:8|16|32|64)_t|uInt|uLong|DWORD|ULONG|UINT|gsize|voidpf?|Bytef?)\s*\*?\s*\)",
        "",
        expr,
    )
    return out


def _split_call_args(arg_str: str) -> list[str]:
    """Split a call's argument list on top-level commas respecting nested `()`, `[]`, `{}`."""
    parts: list[str] = []
    depth = 0
    cur: list[str] = []
    in_quote: str | None = None
    esc = False
    for ch in arg_str:
        if in_quote is not None:
            cur.append(ch)
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == in_quote:
                in_quote = None
            continue
        if ch in {'"', "'"}:
            in_quote = ch
            cur.append(ch)
        elif ch in "([{":
            depth += 1
            cur.append(ch)
        elif ch in ")]}":
            depth = max(0, depth - 1)
            cur.append(ch)
        elif ch == "," and depth == 0:
            parts.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    tail = "".join(cur).strip()
    if tail or parts:
        parts.append(tail)
    return [p for p in parts if p != ""] if len(parts) == 1 and parts[0] == "" else parts


def _extract_call_at(text: str, open_paren_idx: int) -> tuple[list[str], int] | None:
    """Given index of `(` in `text`, return `(split_args, close_paren_idx)` or None."""
    if open_paren_idx < 0 or open_paren_idx >= len(text) or text[open_paren_idx] != "(":
        return None
    depth = 0
    in_quote: str | None = None
    esc = False
    for idx in range(open_paren_idx, len(text)):
        ch = text[idx]
        if in_quote is not None:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == in_quote:
                in_quote = None
            continue
        if ch in {'"', "'"}:
            in_quote = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                inner = text[open_paren_idx + 1 : idx]
                return _split_call_args(inner), idx
    return None


def _substitute_params(expr: str, param_map: dict[str, str]) -> str:
    """Substitute formal parameter names (including type params inside `sizeof(T)`) cleanly."""
    if not param_map:
        return expr

    # First substitute exact type parameter inside `sizeof(T)` without extra parens
    def _rep_sz(m: re.Match[str]) -> str:
        inner = m.group(1).strip()
        if inner in param_map:
            return f"sizeof({param_map[inner]})"
        return m.group(0)

    step1 = _SIZEOF_RE.sub(_rep_sz, expr)
    norm = _normalize_sizeof(step1)

    def _rep(m: re.Match[str]) -> str:
        tok = m.group(1)
        if tok in param_map:
            return f"({param_map[tok]})"
        return tok

    return _IDENT_RE.sub(_rep, norm)


def _is_pure_arith_expr(expr: str) -> bool:
    """True iff `expr` can be parsed as pure integer/sizeof arithmetic without calls or dereferences."""
    cleaned = _strip_casts(_normalize_sizeof(expr)).strip()
    if not cleaned or len(cleaned) > 120:
        return False
    cleaned = _MACRO_CONST_RE.sub("1", cleaned)
    if re.search(r"->|\.|\[|\]|&|\||\^|~|\?|:|\"|'", cleaned):
        return False
    # Reject function calls `foo(...)`: identifier followed immediately by `(`
    if re.search(r"\b[A-Za-z_]\w*\s*\(", cleaned):
        return False
    depth = 0
    for ch in cleaned:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth < 0:
                return False
    if depth != 0:
        return False
    tokens = re.findall(r"0x[0-9a-fA-F]+|\d+|[A-Za-z_]\w*|[+\-*/()]", cleaned)
    return bool(tokens) and "".join(tokens) == re.sub(r"\s+", "", cleaned)


_ASSIGN_STMT_RE = re.compile(
    r"(?:^|[;{])\s*(?:(?:const|register|volatile)\s+)*"
    r"(?:(?:unsigned|signed)\s+(?:int|long(?:\s+long)?|short|char)?\s+|"
    r"(?:size_t|ssize_t|int|long|short|uint(?:8|16|32|64)_t|int(?:8|16|32|64)_t|uInt|uLong|DWORD|ULONG|UINT|gsize)\s+)?"
    r"([A-Za-z_]\w*)\s*=\s*([^;=!\n]+?)\s*;",
    re.MULTILINE,
)
_MUTATION_RE_FMT = r"\b{var}\s*(?:\+\+|--|[+\-*/%&|^]=)|(?:\+\+|--)\s*{var}\b"


def _extract_top_level_aliases(prefix_code: str) -> dict[str, str]:
    """Extract SSA-safe top-level single-assignment arithmetic aliases in `prefix_code`.

    Only keeps `var = rhs;` when `var` is assigned once at top block level (not inside
    conditional `if`/`else`/loop braces) and never mutated by `+=`, `++`, etc.
    """
    brace_first = prefix_code.find("{")
    body_prefix = prefix_code[brace_first + 1 :] if brace_first != -1 else prefix_code

    # Compute brace depth at every character offset in body_prefix
    depths = [0] * (len(body_prefix) + 1)
    d = 0
    for i, ch in enumerate(body_prefix):
        if ch == "{":
            d += 1
        elif ch == "}":
            d = max(0, d - 1)
        depths[i + 1] = d

    all_assign_counts: dict[str, int] = {}
    for m_any in re.finditer(r"\b([A-Za-z_]\w*)\s*(?:=(?!=)|[+\-*/%&|^]=)", body_prefix):
        # Skip `==`, `!=`, `<=`, `>=`
        start_pos = m_any.start()
        eq_pos = m_any.end() - 1
        if eq_pos > 0 and body_prefix[eq_pos - 1] in "!<>=":
            continue
        v = m_any.group(1)
        all_assign_counts[v] = all_assign_counts.get(v, 0) + 1

    aliases: dict[str, str] = {}
    for m in _ASSIGN_STMT_RE.finditer(body_prefix):
        var = m.group(1)
        rhs = m.group(2).strip()
        # Allow assignments in enclosing blocks that remain open (strictly dominate the end of prefix)
        assign_depth = depths[m.start(1)]
        if var in CPP_KEYWORDS or min(depths[m.start(1) :]) < assign_depth:
            continue
        cnt = all_assign_counts.get(var, 0)
        if cnt != 1:
            # Allow `var = expr; if (var < SMALL_CONST) var = SMALL_CONST;` floor-clamp idiom
            # (never increases overflow upper bound above max(expr, SMALL_CONST)).
            tail_after = body_prefix[m.end() :]
            fc_m = re.search(
                rf"\bif\s*\(\s*{re.escape(var)}\s*<=?\s*(\d+)\s*\)\s*(?:\{{\s*)?{re.escape(var)}\s*=\s*(\d+)\s*;",
                tail_after,
            )
            if not (cnt == 2 and fc_m and int(fc_m.group(2)) <= 65536):
                continue
        if re.search(_MUTATION_RE_FMT.format(var=re.escape(var)), body_prefix):
            continue
        if not _is_pure_arith_expr(rhs):
            continue
        rhs_ids = set(_IDENT_RE.findall(_normalize_sizeof(rhs)))
        if var in rhs_ids:
            continue
        # Reject if any referenced variable in rhs is mutated AFTER this assignment
        tail = body_prefix[m.end() :]
        if any(
            re.search(rf"\b{re.escape(rv)}\s*(?:=(?!=)|[+\-*/%&|^]=|\+\+|--)", tail)
            for rv in rhs_ids
        ):
            continue
        aliases[var] = rhs

    # Expand up to 2 hops
    for _ in range(2):
        for k in list(aliases.keys()):
            expanded = _substitute_params(aliases[k], {ak: av for ak, av in aliases.items() if ak != k})
            if _is_pure_arith_expr(expanded):
                aliases[k] = expanded
    return aliases


def _expand_with_aliases(expr: str, aliases: dict[str, str]) -> str:
    if not aliases:
        return expr
    cand = _substitute_params(expr, aliases)
    return cand if _is_pure_arith_expr(cand) else expr
