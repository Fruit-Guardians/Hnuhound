"""Optional Z3 SMT Solver plugin (`pip install hnuhound[smt]`).

Keeps Hnuhound's default installation 100% zero-dependency (`dependencies = []`).
When `z3-solver` is installed (and `HNUHOUND_NO_Z3 != "1"`), this module runs
strictly bounded (per-query millisecond timeout) BitVector & Linear Integer
Arithmetic (QF_BV / QF_LIA) verification on top candidate nodes, including
interprocedural summary & caller-bound propagation:

1. Prove or refute 32-bit/64-bit allocation integer overflow (`malloc(a * b + c)`
   as well as intra-repo custom allocation wrappers & macro allocators) with
   concrete counterexample witnesses (`SAT`) or formal proofs (`UNSAT`).
2. Solve relational multi-variable buffer bounds (`memcpy(buf + off, src, len)`
   against fixed `char buf[CAP]`, `malloc(cap)`, or custom allocator `my_alloc(cap)`)
   that single-variable interval analysis cannot resolve precisely.
3. Propagate cross-function length/bounds validator postconditions (boolean,
   POSIX 0-status, and throwing/aborting void validators) and closed-world
   upstream caller argument preconditions (`Or_c Phi_c`) into Z3 solvers.
4. Disprove mathematically infeasible / dead-code sink paths (`if (x > 10)`
   dominated by `if (x < 5)`) via path-condition `UNSAT`.
"""

from __future__ import annotations

import hashlib
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .cpp_parser import CPP_FUNC_DEF_RE, CPP_KEYWORDS
from .java_parser import find_matching_brace_c_style, offset_to_line
from .models import SurfaceNode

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


def _normalize_sizeof(expr: str) -> str:
    def _rep(m: re.Match[str]) -> str:
        inner = re.sub(r"\s+", " ", m.group(1).strip())
        if inner in _SIZEOF_MAP:
            return str(_SIZEOF_MAP[inner])
        if inner.endswith("*"):
            return "8"
        return "4"

    return _SIZEOF_RE.sub(_rep, expr)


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
    r"([A-Za-z_]\w*)\s*=\s*([^;=!\n]+?)\s*;"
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
        if var in CPP_KEYWORDS or depths[m.start(1)] != 0:
            continue
        if all_assign_counts.get(var, 0) != 1:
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


# ---------------------------------------------------------------------------
# Interprocedural Summaries (Custom Alloc Wrappers, Validators, Caller Sites)
# ---------------------------------------------------------------------------

@dataclass(slots=True)
class AllocWrapperSummary:
    name: str
    kind: str  # "function" | "macro"
    params: list[str]
    unsigned_params: set[str]
    signed_params: set[str]
    alloc_expr: str
    guard_prefix: str = ""


@dataclass(slots=True)
class ValidatorSummary:
    name: str
    params: list[str]
    unsigned_params: set[str]
    success_mode: str  # "truthy" | "zero" | "no_throw"
    # Each item is either ("cmp", atom_str, negate_bool) or ("not_and", [atom_strs], True)
    postconditions: list[tuple[str, Any, bool]] = field(default_factory=list)


@dataclass(slots=True)
class CallerSiteBound:
    caller_name: str
    caller_file: str
    args: list[str]
    caller_prefix: str
    caller_unsigned: set[str]
    caller_signed: set[str]


@dataclass(slots=True)
class InterprocZ3Context:
    alloc_wrappers: dict[str, AllocWrapperSummary] = field(default_factory=dict)
    validators: dict[str, ValidatorSummary] = field(default_factory=dict)
    caller_sites: dict[str, list[CallerSiteBound]] = field(default_factory=dict)
    address_taken_funcs: set[str] = field(default_factory=set)
    header_declared_funcs: set[str] = field(default_factory=set)
    has_main_entry: bool = False
    entry_node_ids: set[str] = field(default_factory=set)
    macro_consts: dict[str, int] = field(default_factory=dict)


@dataclass(slots=True)
class _ParsedFuncRecord:
    name: str
    file_path: str
    start_line: int
    end_line: int
    params: list[str]
    unsigned_vars: set[str]
    signed_vars: set[str]
    is_internal: bool
    is_void_return: bool
    header: str
    body: str
    full_code: str


def _parse_c_func_signature_and_body(code: str, fallback_name: str = "", file_path: str = "", start_line: int = 1, end_line: int = 1) -> _ParsedFuncRecord | None:
    cleaned = _clean_code_for_smt(code)
    brace = cleaned.find("{")
    if brace == -1:
        return None
    header = cleaned[:brace]
    close_b = cleaned.rfind("}")
    body = cleaned[brace + 1 : close_b if close_b > brace else len(cleaned)]

    lp = header.find("(")
    rp = header.rfind(")")
    if lp == -1 or rp == -1 or rp < lp:
        return None

    # Extract function name immediately before `(`
    pre_paren = header[:lp].strip()
    m_fn = re.search(r"([A-Za-z_]\w*)\s*$", pre_paren)
    fn_name = m_fn.group(1) if m_fn else fallback_name
    if not fn_name or fn_name in CPP_KEYWORDS:
        return None

    ret_prefix = pre_paren[: m_fn.start()].strip() if m_fn else pre_paren
    is_internal = bool(_INTERNAL_LINKAGE_HDR_RE.search(ret_prefix))
    is_void_return = bool(re.search(r"\bvoid\b", ret_prefix) and "*" not in ret_prefix and "voidp" not in ret_prefix)

    raw_param_str = header[lp + 1 : rp].strip()
    kr_decls = header[rp + 1 :].strip()

    params: list[str] = []
    unsigned_vars = set(_C_UNSIGNED_DECL_RE.findall(cleaned))
    signed_vars = set(_C_SIGNED_DECL_RE.findall(cleaned)) - unsigned_vars

    if raw_param_str and raw_param_str != "void":
        for part in _split_call_args(raw_param_str):
            p_clean = part.split("=", 1)[0].strip()
            # Strip array brackets `char buf[16]` -> `char buf`
            p_clean = re.sub(r"\[[^\]]*\]", "", p_clean).strip()
            ids = _IDENT_RE.findall(p_clean)
            if not ids:
                continue
            pname = ids[-1]
            if pname == "void" and len(ids) == 1:
                continue
            params.append(pname)
            if re.search(
                r"\b(?:unsigned|size_t|uint(?:8|16|32|64)_t|uInt|uLong|uLongf|DWORD|ULONG|UINT|WORD|BYTE|gsize|guint|apr_size_t|XML_Size)\b",
                p_clean,
            ):
                unsigned_vars.add(pname)
            elif re.search(r"\b(?:int|long|short|ssize_t|int(?:8|16|32|64)_t|gint|XML_Index)\b", p_clean):
                signed_vars.add(pname)

    # K&R C parameter type declarations between `)` and `{`
    if kr_decls:
        unsigned_vars.update(_C_UNSIGNED_DECL_RE.findall(kr_decls))
        signed_vars.update(set(_C_SIGNED_DECL_RE.findall(kr_decls)) - unsigned_vars)

    return _ParsedFuncRecord(
        name=fn_name,
        file_path=file_path,
        start_line=start_line,
        end_line=end_line,
        params=params,
        unsigned_vars=unsigned_vars,
        signed_vars=signed_vars,
        is_internal=is_internal,
        is_void_return=is_void_return,
        header=header,
        body=body,
        full_code=cleaned,
    )


_FAST_FUNC_HEAD_RE = re.compile(
    r"^[ \t]*(?:[A-Za-z_~][\w:<>&*, \t]{0,160}?)"
    r"([A-Za-z_]\w*)[ \t]*\(([^;{}]{0,420})\)"
    r"(?:[ \t]*(?:const|override|final|noexcept)[ \t]*)*"
    r"(?:\r?\n(?:[ \t]+[A-Za-z_][\w \t,*]*;[ \t]*\r?\n){1,6})?"
    r"[ \t]*\r?\n?[ \t]*\{",
    re.MULTILINE,
)


def _extract_functions_from_c_text(text: str, rel_path: str) -> list[_ParsedFuncRecord]:
    if "{" not in text or "(" not in text:
        return []
    cleaned = _clean_code_for_smt(text)
    out: list[_ParsedFuncRecord] = []
    seen_spans: set[tuple[int, int]] = set()
    next_min_pos = 0

    for m in _FAST_FUNC_HEAD_RE.finditer(cleaned):
        if m.start() < next_min_pos:
            continue
        fn_cand = m.group(1).strip()
        if not fn_cand or fn_cand in CPP_KEYWORDS:
            continue
        # Reject struct/array initializer `= {`
        head_prefix = cleaned[m.start() : m.end() - 1]
        if "=" in head_prefix.split("(")[0]:
            continue
        open_b = m.end() - 1
        if open_b < 0 or open_b >= len(cleaned) or cleaned[open_b] != "{":
            continue
        close_b = find_matching_brace_c_style(cleaned, open_b)
        if close_b == -1:
            continue
        next_min_pos = close_b + 1
        s_ln = offset_to_line(cleaned, m.start())
        e_ln = offset_to_line(cleaned, close_b)
        if (s_ln, e_ln) in seen_spans:
            continue
        seen_spans.add((s_ln, e_ln))
        rec = _parse_c_func_signature_and_body(
            cleaned[m.start() : close_b + 1],
            fallback_name=fn_cand,
            file_path=rel_path,
            start_line=s_ln,
            end_line=e_ln,
        )
        if rec is not None:
            out.append(rec)
    return out


_BASE_ONE_ARG_ALLOC_RE = re.compile(
    r"(?:\b(?:malloc|kmalloc|kzalloc|vmalloc|kvmalloc|safemalloc|av_malloc|OPENSSL_malloc|cJSON_malloc|g_malloc|xmalloc|alloca|valloc)"
    r"|(?:->|\.)\s*(?:allocate|malloc_fcn|alloc_fn))\s*\("
)
_BASE_TWO_ARG_REALLOC_RE = re.compile(
    r"(?:\b(?:realloc|krealloc|saferealloc|g_realloc|xrealloc|MALLOC|REALLOC)"
    r"|(?:->|\.)\s*(?:reallocate|realloc_fcn|realloc_fn))\s*\("
)
_BASE_CALLOC_HEAD_RE = re.compile(
    r"\b(?:calloc|kcalloc|g_malloc0_n|g_malloc_n)\s*\("
)
_BASE_NEW_ARR_RE = re.compile(
    r"\bnew\s+(?:unsigned\s+)?(?:char|uint8_t|int8_t|byte)\s*\[\s*([^;\]]+?)\s*\]"
)


def _extract_base_alloc_sites(
    code: str,
    known_wrappers: dict[str, AllocWrapperSummary] | None = None,
) -> list[tuple[int, str, str | None, str]]:
    """Find allocation sites in `code`: returns `(match_start, alloc_expr, wrapper_name, wrapper_guard_prefix)`."""
    sites: list[tuple[int, str, str | None, str]] = []
    for m1 in _BASE_ONE_ARG_ALLOC_RE.finditer(code):
        pc = _extract_call_at(code, m1.end() - 1)
        if pc and len(pc[0]) >= 1 and pc[0][0]:
            sites.append((m1.start(), pc[0][0].strip(), None, ""))
    for m2 in _BASE_TWO_ARG_REALLOC_RE.finditer(code):
        pc = _extract_call_at(code, m2.end() - 1)
        if pc and len(pc[0]) >= 2 and pc[0][1]:
            sites.append((m2.start(), pc[0][1].strip(), None, ""))
    for mc in _BASE_CALLOC_HEAD_RE.finditer(code):
        pc = _extract_call_at(code, mc.end() - 1)
        if pc and len(pc[0]) >= 2 and pc[0][0] and pc[0][1]:
            sites.append((mc.start(), f"({pc[0][0].strip()}) * ({pc[0][1].strip()})", None, ""))
    for mn in _BASE_NEW_ARR_RE.finditer(code):
        if mn.group(1).strip():
            sites.append((mn.start(), mn.group(1).strip(), None, ""))

    if known_wrappers:
        w_names = sorted(known_wrappers.keys(), key=len, reverse=True)
        if w_names:
            w_pat = re.compile(r"\b(" + "|".join(re.escape(w) for w in w_names) + r")\s*\(")
            for wm in w_pat.finditer(code):
                wname = wm.group(1)
                wsum = known_wrappers[wname]
                parsed_call = _extract_call_at(code, wm.end() - 1)
                if parsed_call is None:
                    continue
                args, _ = parsed_call
                if len(args) != len(wsum.params):
                    continue
                aliases = _extract_top_level_aliases(code[: wm.start()])
                resolved_args = [_expand_with_aliases(a, aliases) for a in args]
                pmap = dict(zip(wsum.params, resolved_args))
                inst_expr = _substitute_params(wsum.alloc_expr, pmap)
                inst_guards = _substitute_params(wsum.guard_prefix, pmap) if wsum.guard_prefix else ""
                sites.append((wm.start(), inst_expr, wname, inst_guards))

    sites.sort(key=lambda x: x[0])
    return sites


def _discover_alloc_wrappers(
    funcs: list[_ParsedFuncRecord],
    raw_texts: list[str],
) -> dict[str, AllocWrapperSummary]:
    """Discover custom function & `#define` macro allocation wrappers (2-hop transitive closure)."""
    wrappers: dict[str, AllocWrapperSummary] = {}

    # 1. Macro allocator wrappers: `#define MY_ALLOC(ctx, n, sz) ...`
    for txt in raw_texts:
        for mm in _MACRO_ALLOC_DEF_RE.finditer(txt):
            mname = mm.group(1).strip()
            if mname in _STD_ALLOC_NAMES or mname in {"FREE", "ZFREE", "SAFE_FREE"}:
                continue
            params = [p.strip() for p in mm.group(2).split(",") if p.strip() and re.fullmatch(r"[A-Za-z_]\w*", p.strip())]
            if not params:
                continue
            rhs = mm.group(3).replace("\\\n", " ").replace("\\\r\n", " ").strip()
            alloc_expr = ""
            sub_sites = _extract_base_alloc_sites(rhs)
            if sub_sites:
                alloc_expr = sub_sites[0][1]
            elif re.search(r"->\s*zalloc\b", rhs) and len(params) >= 3:
                # zlib-style `(*((strm)->zalloc))((strm)->opaque, (items), (size))`
                alloc_expr = f"({params[-2]}) * ({params[-1]})"
            if alloc_expr:
                used_ids = set(_IDENT_RE.findall(_normalize_sizeof(alloc_expr)))
                if (used_ids & set(params)) and _is_pure_arith_expr(alloc_expr):
                    wrappers[mname] = AllocWrapperSummary(
                        name=mname,
                        kind="macro",
                        params=params,
                        unsigned_params=set(),
                        signed_params=set(),
                        alloc_expr=alloc_expr,
                        guard_prefix="",
                    )

    # 2. Function allocation wrappers (2 passes for wrapper-calling-wrapper)
    for _pass in range(2):
        added = False
        for fn in funcs:
            if (
                fn.name in wrappers
                or fn.name in _STD_ALLOC_NAMES
                or fn.name == "main"
                or fn.is_void_return
                or not fn.params
            ):
                continue
            # Must look like an allocator wrapper: returns allocated pointer (not a large unrelated business function)
            if fn.end_line - fn.start_line > 65:
                continue
            sites = _extract_base_alloc_sites(fn.body, known_wrappers=wrappers)
            if not sites:
                continue
            pos, raw_expr, _, sub_guard = sites[0]
            prefix = fn.body[:pos]
            aliases = _extract_top_level_aliases(prefix)
            resolved_expr = _expand_with_aliases(raw_expr, aliases)
            if not _is_pure_arith_expr(resolved_expr):
                continue
            expr_ids = set(_IDENT_RE.findall(_normalize_sizeof(resolved_expr)))
            param_set = set(fn.params)
            # Every symbolic variable in the wrapper's alloc expression must be one of its formal parameters (or macro const)
            non_const_ids = {x for x in expr_ids if x not in _MACRO_CONST_VALS}
            if not non_const_ids or not non_const_ids.issubset(param_set):
                continue
            # Ensure the function returns a pointer/result (not freeing and returning an int status without returning buffer)
            if "return" not in fn.body:
                continue
            combined_guard_prefix = (sub_guard + "\n" + prefix).strip() if sub_guard else prefix
            wrappers[fn.name] = AllocWrapperSummary(
                name=fn.name,
                kind="function",
                params=list(fn.params),
                unsigned_params=set(fn.unsigned_vars & param_set),
                signed_params=set(fn.signed_vars & param_set),
                alloc_expr=resolved_expr,
                guard_prefix=combined_guard_prefix,
            )
            added = True
        if not added:
            break

    return wrappers


_SIMPLE_CMP_CHECK_RE = re.compile(r"^\s*(.+?)\s*(<=|>=|==|!=|<|>)\s*(.+?)\s*$")


def _is_valid_param_cmp_atom(atom: str, allowed_params: set[str]) -> bool:
    m = _SIMPLE_CMP_CHECK_RE.match(atom)
    if not m:
        return False
    lhs, rhs = m.group(1), m.group(3)
    if not (_is_pure_arith_expr(lhs) and _is_pure_arith_expr(rhs)):
        return False
    ids = {
        x
        for x in _IDENT_RE.findall(_normalize_sizeof(lhs + " " + rhs))
        if x not in _MACRO_CONST_VALS
    }
    return bool(ids) and ids.issubset(allowed_params)


def _discover_validator_summaries(funcs: list[_ParsedFuncRecord]) -> dict[str, ValidatorSummary]:
    """Summarize cross-function length/bounds validator postconditions over formal parameters."""
    summaries: dict[str, ValidatorSummary] = {}

    for fn in funcs:
        if not fn.params or len(fn.params) > 6 or fn.end_line - fn.start_line > 60:
            continue
        if fn.name in _STD_ALLOC_NAMES or fn.name == "main":
            continue

        param_set = set(fn.params)
        aliases = _extract_top_level_aliases(fn.body)

        # Case 1: Single direct boolean return `return a >= 0 && a <= max_a && a + b <= cap;`
        ret_matches = list(re.finditer(r"\breturn\s+([^;]+?)\s*;", fn.body))
        if len(ret_matches) == 1 and not fn.is_void_return and "if" not in fn.body[: ret_matches[0].start()]:
            ret_expr = _expand_with_aliases(ret_matches[0].group(1).strip(), aliases)
            # Strip outer parens if balanced
            ret_expr = _strip_outer_parens(ret_expr)
            if "||" not in ret_expr:
                conjuncts = [c.strip() for c in ret_expr.split("&&") if c.strip()]
                post: list[tuple[str, Any, bool]] = []
                ok_all = True
                for cj in conjuncts:
                    cj_clean = _strip_outer_parens(cj)
                    if _is_valid_param_cmp_atom(cj_clean, param_set):
                        post.append(("cmp", cj_clean, False))
                    else:
                        ok_all = False
                        break
                if ok_all and post:
                    summaries[fn.name] = ValidatorSummary(
                        name=fn.name,
                        params=list(fn.params),
                        unsigned_params=set(fn.unsigned_vars & param_set),
                        success_mode="truthy",
                        postconditions=post,
                    )
                    continue

        # Case 2: Early-exit guard validator (`if (bad) return false / -1 / abort(); ... return true / 0;`)
        success_mode: str | None = None
        if fn.is_void_return:
            if re.search(r"\b(?:abort|exit|__assert_fail|throw)\b", fn.body):
                success_mode = "no_throw"
        elif ret_matches:
            final_ret = ret_matches[-1].group(1).strip()
            early_rets = [rm.group(1).strip() for rm in ret_matches[:-1]]
            if not early_rets:
                continue
            if final_ret in {"true", "TRUE", "1"} and all(
                er in {"false", "FALSE", "0", "NULL", "nullptr"} for er in early_rets
            ):
                success_mode = "truthy"
            elif final_ret in {"0", "OK", "ERR_OK", "Z_OK"} and all(
                (er.startswith("-") or er.startswith("ERR_") or (er.isdigit() and int(er) != 0))
                for er in early_rets
            ):
                success_mode = "zero"

        if success_mode is None:
            continue

        post_guards: list[tuple[str, Any, bool]] = []
        for em in _C_EARLY_EXIT_IF_RE.finditer(fn.body):
            cond_raw = _expand_with_aliases(em.group(1).strip(), aliases)
            if "||" in cond_raw and "&&" not in cond_raw:
                for part in [p.strip() for p in cond_raw.split("||") if p.strip()]:
                    p_clean = _strip_outer_parens(part)
                    if _is_valid_param_cmp_atom(p_clean, param_set):
                        post_guards.append(("cmp", p_clean, True))
            elif "&&" in cond_raw and "||" not in cond_raw:
                parts = []
                for part in [p.strip() for p in cond_raw.split("&&") if p.strip()]:
                    p_clean = _strip_outer_parens(part)
                    if _is_valid_param_cmp_atom(p_clean, param_set):
                        parts.append(p_clean)
                    else:
                        parts = []
                        break
                if parts:
                    post_guards.append(("not_and", parts, True))
            else:
                c_clean = _strip_outer_parens(cond_raw)
                if _is_valid_param_cmp_atom(c_clean, param_set):
                    post_guards.append(("cmp", c_clean, True))

        if post_guards:
            summaries[fn.name] = ValidatorSummary(
                name=fn.name,
                params=list(fn.params),
                unsigned_params=set(fn.unsigned_vars & param_set),
                success_mode=success_mode,
                postconditions=post_guards,
            )

    return summaries


def build_interproc_z3_context(
    nodes: list[SurfaceNode],
    *,
    source_root: Path | None = None,
    rel_files: list[str] | None = None,
    entry_node_ids: set[str] | None = None,
    max_scan_files: int = 220,
) -> InterprocZ3Context:
    """Build interprocedural summaries (custom allocators, bounds validators, caller sites) for Z3."""
    ctx = InterprocZ3Context(entry_node_ids=set(entry_node_ids or ()))
    funcs: list[_ParsedFuncRecord] = []
    seen_func_keys: set[tuple[str, str, int]] = set()
    raw_texts: list[str] = []

    # 1. Scan C/C++/header files from source_root if available (captures helper validators & macros not in SurfaceNodes)
    if source_root is not None and source_root.is_dir():
        cand_rels: list[str] = []
        if rel_files:
            cand_rels = [
                r for r in rel_files
                if Path(r).suffix.lower() in {".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".hh"}
            ]
        else:
            cand_rels = sorted(
                {
                    n.file_path
                    for n in nodes
                    if Path(n.file_path).suffix.lower() in {".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".hh"}
                }
            )
        # Prioritize headers and files containing candidate nodes
        node_files = {n.file_path for n in nodes}
        cand_rels.sort(key=lambda r: (0 if r in node_files else (1 if r.endswith((".h", ".hpp")) else 2), r))

        for rel in cand_rels[:max_scan_files]:
            fp = source_root / rel
            try:
                if not fp.is_file() or fp.stat().st_size > 300_000:
                    continue
                txt = fp.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            cleaned_txt = _clean_code_for_smt(txt)
            raw_texts.append(cleaned_txt)
            if rel.lower().endswith((".h", ".hpp", ".hh", ".hxx")):
                for pm in _HEADER_PROTO_RE.finditer(cleaned_txt):
                    fn_p = pm.group(1)
                    if fn_p not in CPP_KEYWORDS:
                        ctx.header_declared_funcs.add(fn_p)
            for rec in _extract_functions_from_c_text(txt, rel):
                key = (rec.file_path, rec.name, rec.start_line)
                if key not in seen_func_keys:
                    seen_func_keys.add(key)
                    funcs.append(rec)

    # 2. Always also parse every C/C++/Java SurfaceNode snippet (handles standalone unit tests with no source_root)
    for n in nodes:
        if n.language not in {"c", "cpp", "java", "kotlin"} or not n.snippet:
            continue
        cleaned_snip = _clean_code_for_smt(n.snippet)
        raw_texts.append(cleaned_snip)
        rec = _parse_c_func_signature_and_body(
            n.snippet,
            fallback_name=n.method_name,
            file_path=n.file_path,
            start_line=n.start_line,
            end_line=n.end_line,
        )
        if rec is not None:
            key = (rec.file_path, rec.name, rec.start_line)
            if key not in seen_func_keys:
                seen_func_keys.add(key)
                funcs.append(rec)

    if any(f.name == "main" for f in funcs):
        ctx.has_main_entry = True

    # 2b. Harvest simple integer `#define MACRO_CONST (0x400)` definitions
    for txt in raw_texts:
        for mc_m in re.finditer(r"^[ \t]*#[ \t]*define[ \t]+([A-Z][A-Z0-9_]{2,})[ \t]+\(?\s*(0x[0-9a-fA-F]+|\d+)[uUlL]*\s*\)?[ \t]*$", txt, re.MULTILINE):
            val_m = _parse_int_lit(mc_m.group(2))
            if val_m is not None:
                ctx.macro_consts.setdefault(mc_m.group(1), val_m)

    # 3. Discover custom allocation wrappers & cross-function bounds validators
    ctx.alloc_wrappers = _discover_alloc_wrappers(funcs, raw_texts)
    ctx.validators = _discover_validator_summaries(funcs)

    # 4. Collect address-taken function names & direct intra-repo call sites for candidate callees
    known_func_names = {f.name for f in funcs if f.name not in CPP_KEYWORDS and f.name != "main"}
    for n in nodes:
        if n.method_name and n.method_name not in CPP_KEYWORDS and n.method_name != "main":
            known_func_names.add(n.method_name)

    if known_func_names:
        # Detect function-pointer escapes (`= fn;`, `= &fn`, `, fn)`, `, &fn,`) where `fn` is NOT followed by `(`
        for txt in raw_texts:
            for m_fp in re.finditer(r"(?:=|,|\()\s*&?([A-Za-z_]\w*)\b(?!\s*\()", txt):
                cand_fn = m_fp.group(1)
                if cand_fn in known_func_names:
                    ctx.address_taken_funcs.add(cand_fn)

        # Index call sites inside all discovered functions
        call_pat = re.compile(
            r"\b(" + "|".join(re.escape(fn) for fn in sorted(known_func_names, key=len, reverse=True)) + r")\s*\("
        )
        for caller in funcs:
            for cm in call_pat.finditer(caller.body):
                callee_name = cm.group(1)
                if callee_name == caller.name:
                    continue  # Skip self-recursion for base precondition
                parsed_call = _extract_call_at(caller.body, cm.end() - 1)
                if parsed_call is None:
                    continue
                args, _ = parsed_call
                caller_prefix = caller.body[: cm.start()]
                aliases = _extract_top_level_aliases(caller_prefix)
                resolved_args = [_expand_with_aliases(a, aliases) for a in args]
                ctx.caller_sites.setdefault(callee_name, []).append(
                    CallerSiteBound(
                        caller_name=caller.name,
                        caller_file=caller.file_path,
                        args=resolved_args,
                        caller_prefix=caller_prefix,
                        caller_unsigned=set(caller.unsigned_vars),
                        caller_signed=set(caller.signed_vars),
                    )
                )

    return ctx


def promote_custom_alloc_wrapper_callers(
    nodes: list[SurfaceNode],
    indexed_file_entries: list[tuple[Path, str]],
    *,
    source_root: Path,
) -> int:
    """Materialize or enrich C/C++ caller SurfaceNodes invoking custom allocation wrappers with arithmetic sizes."""
    c_entries = [
        (fp, rel)
        for fp, rel in indexed_file_entries
        if fp.suffix.lower() in {".c", ".cc", ".cpp", ".cxx", ".h", ".hpp"}
    ]
    if not c_entries:
        return 0

    funcs: list[_ParsedFuncRecord] = []
    raw_texts: list[str] = []
    full_texts_by_rel: dict[str, str] = {}
    for fp, rel in c_entries[:220]:
        try:
            if not fp.is_file() or fp.stat().st_size > 300_000:
                continue
            txt = fp.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        full_texts_by_rel[rel] = txt
        raw_texts.append(_clean_code_for_smt(txt))
        funcs.extend(_extract_functions_from_c_text(txt, rel))

    wrappers = _discover_alloc_wrappers(funcs, raw_texts)
    if not wrappers:
        return 0

    existing_by_key: dict[tuple[str, str], SurfaceNode] = {
        (n.file_path, n.method_name): n for n in nodes
    }
    w_pat = re.compile(
        r"\b(" + "|".join(re.escape(w) for w in sorted(wrappers.keys(), key=len, reverse=True)) + r")\s*\("
    )

    promoted = 0
    for fn in funcs:
        hit_wrapper: str | None = None
        for wm in w_pat.finditer(fn.body):
            wname = wm.group(1)
            if wname == fn.name:
                continue
            wsum = wrappers[wname]
            parsed_call = _extract_call_at(fn.body, wm.end() - 1)
            if parsed_call is None:
                continue
            args, _ = parsed_call
            if len(args) != len(wsum.params):
                continue
            aliases = _extract_top_level_aliases(fn.body[: wm.start()])
            resolved_args = [_expand_with_aliases(a, aliases) for a in args]
            inst_expr = _substitute_params(wsum.alloc_expr, dict(zip(wsum.params, resolved_args)))
            if re.search(r"[*+]", inst_expr) and _is_pure_arith_expr(inst_expr):
                hit_wrapper = wname
                break
            # Also promote if this wrapper allocates a buffer used in memcpy in the same function
            if _C_MEMCPY_OFF_RE.search(fn.body[wm.start() :]):
                hit_wrapper = wname
                break

        if hit_wrapper is None:
            continue

        existing = existing_by_key.get((fn.file_path, fn.name))
        if existing is not None:
            if "alloc_lifecycle" not in existing.signals:
                existing.signals.append("alloc_lifecycle")
            if "integer_arith_alloc" not in existing.signals:
                existing.signals.append("integer_arith_alloc")
            existing.context["custom_alloc_wrapper_callee"] = hit_wrapper
            continue

        raw_file = full_texts_by_rel.get(fn.file_path, "")
        raw_lines = raw_file.splitlines()
        raw_snip = (
            "\n".join(raw_lines[max(0, fn.start_line - 1) : min(len(raw_lines), fn.end_line)])
            if raw_lines
            else fn.full_code
        )
        lang = "cpp" if Path(fn.file_path).suffix.lower() in {".cc", ".cpp", ".cxx", ".hpp"} else "c"
        cls_name = Path(fn.file_path).stem
        mod_name = str(Path(fn.file_path).parent).replace("\\", "/")
        if mod_name == ".":
            mod_name = ""
        nid = hashlib.sha1(f"{lang}:{fn.file_path}:{fn.start_line}:{fn.name}".encode("utf-8")).hexdigest()[:12]
        new_node = SurfaceNode(
            node_id=nid,
            language=lang,
            file_path=fn.file_path,
            module_name=mod_name,
            class_name=cls_name,
            method_name=fn.name,
            start_line=fn.start_line,
            end_line=fn.end_line,
            line_count=max(1, fn.end_line - fn.start_line + 1),
            signals=["alloc_lifecycle", "integer_arith_alloc"],
            has_guard_check=bool("if" in fn.body),
            priority_score=28.0,
            context={"custom_alloc_wrapper_callee": hit_wrapper},
            snippet=raw_snip,
        )
        nodes.append(new_node)
        existing_by_key[(fn.file_path, fn.name)] = new_node
        promoted += 1

    return promoted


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
        cond_str = _expand_with_aliases(m.group(1).strip(), aliases)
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
        oc = _expand_with_aliases(raw_oc, aliases)
        if "||" not in oc:
            for part in [p.strip() for p in oc.split("&&") if p.strip()]:
                c = _parse_cmp_atom(
                    part, vars_map, bv_bits=bv_bits, unsigned_vars=unsigned_vars, negate=False, var_prefix=var_prefix
                )
                if c is not None:
                    constraints.append(c)

    # 3. Positive assertions: `assert(cond)` => cond
    for m in _C_ASSERT_RE.finditer(prefix_code):
        cond_str = _expand_with_aliases(m.group(1).strip(), aliases)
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


# ---------------------------------------------------------------------------
# Pipeline Entry Point
# ---------------------------------------------------------------------------

def refine_nodes_with_z3(
    nodes: list[SurfaceNode],
    *,
    enabled: bool = True,
    max_nodes: int = 48,
    timeout_ms: int = 300,
    source_root: Path | None = None,
    rel_files: list[str] | None = None,
    entry_node_ids: set[str] | None = None,
) -> dict[str, Any]:
    """Run optional Z3 SMT refinement (with interprocedural wrappers, validators & caller bounds) on top nodes."""
    if not enabled or not is_z3_available():
        return {
            "enabled": False,
            "available": is_z3_available(),
            "z3_version": get_z3_version(),
            "nodes_checked": 0,
            "sat_violations": 0,
            "unsat_proofs": 0,
            "unknowns": 0,
            "alloc_wrappers_discovered": 0,
            "validator_summaries_discovered": 0,
            "interproc_proofs": 0,
        }

    interproc = build_interproc_z3_context(
        nodes,
        source_root=source_root,
        rel_files=rel_files,
        entry_node_ids=entry_node_ids,
    )

    checked = 0
    sat_violations = 0
    unsat_proofs = 0
    unknowns = 0
    interproc_proofs = 0

    candidates = [
        n for n in nodes
        if n.language in {"c", "cpp", "java", "kotlin", "js", "ts", "php", "python"}
    ]
    # Boost custom-alloc-wrapper callers into candidate window even if initial base score was modest
    candidates.sort(
        key=lambda x: (
            0 if ((x.context or {}).get("custom_alloc_wrapper_callee") or (x.context or {}).get("smt_z3")) else 1,
            -float(x.priority_score),
            x.file_path,
            x.start_line,
        )
    )

    for n in candidates[:max_nodes]:
        code = n.snippet or ""
        if not code:
            continue

        smt_results: list[dict[str, Any]] = list((n.context or {}).get("smt_z3") or [])
        if n.language in {"c", "cpp"}:
            r_buf = verify_buffer_bounds_z3(code, timeout_ms=timeout_ms, node=n, interproc=interproc)
            if r_buf is not None:
                smt_results.append(r_buf)
            r_alloc = verify_bv_alloc_overflow_z3(code, timeout_ms=timeout_ms, node=n, interproc=interproc)
            if r_alloc is not None:
                smt_results.append(r_alloc)
            r_sacc = verify_signed_int_accum_overflow_z3(code, timeout_ms=timeout_ms, node=n, interproc=interproc)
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
        used_interproc = False
        for r in smt_results:
            if (
                r.get("alloc_wrapper")
                or r.get("interproc_validators_applied")
                or r.get("caller_sites_modeled")
                or str(r.get("check", "")).startswith(("smt_ffi_", "smt_napi_", "smt_jni_"))
            ):
                used_interproc = True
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

        if used_interproc:
            interproc_proofs += 1

        if has_sat_viol:
            lv["status"] = "VIOLATED"
            lv["k4_status"] = "MANIFEST_VIOLATED"
            lv["explicit_violations"] = viols
            lv["smt_proven"] = "SAT_COUNTEREXAMPLE"
            n.logic_verdict = lv
            _cur = float(n.priority_score)
            n.priority_score = round(max(_cur + (100.0 - _cur) * 0.20, 74.0 + _cur * 0.10), 2)
        elif has_unsat_proof:
            # Allow formal Z3 UNSAT proof to discharge heuristic arithmetic/alloc suspicions when no non-SMT violation holds
            non_arith_viols = [
                v for v in viols
                if v not in {
                    "unchecked_alloc_before_copy",
                    "cold_path_loop_overflow",
                    "smt_bv_alloc_overflow",
                    "smt_buffer_bounds",
                    "smt_signed_int_accum_overflow",
                    "smt_ffi_buffer_bounds",
                    "smt_napi_utf16_unit_overflow",
                    "smt_jni_arg_int_overflow",
                    "smt_jni_truncated_array_alloc",
                }
            ]
            if not non_arith_viols:
                lv["status"] = "SATISFIED"
                lv["k4_status"] = "SATISFIED"
                lv["explicit_violations"] = []
                lv["smt_proven"] = "UNSAT_PROOF"
                n.logic_verdict = lv
                n.priority_score = round(min(float(n.priority_score), 24.0), 2)

    return {
        "enabled": True,
        "available": True,
        "z3_version": get_z3_version(),
        "nodes_checked": checked,
        "sat_violations": sat_violations,
        "unsat_proofs": unsat_proofs,
        "unknowns": unknowns,
        "alloc_wrappers_discovered": len(interproc.alloc_wrappers),
        "alloc_wrappers": sorted(interproc.alloc_wrappers.keys())[:20],
        "validator_summaries_discovered": len(interproc.validators),
        "validator_summaries": sorted(interproc.validators.keys())[:20],
        "interproc_proofs": interproc_proofs,
    }
