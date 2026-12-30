"""Core FFI dataclasses, Z3 gating, and C/C++ lexical argument helpers."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field

try:
    import z3 as _z3  # type: ignore[import-not-found]
except Exception:  # pragma: no cover
    _z3 = None


def _z3_enabled(use_smt: bool = True) -> bool:
    if not use_smt or _z3 is None:
        return False
    if os.environ.get("HNUHOUND_NO_Z3", "").strip().lower() in {"1", "true", "yes"}:
        return False
    if os.environ.get("HNUHOUND_DISABLE_Z3", "").strip().lower() in {"1", "true", "yes"}:
        return False
    return True


# ---------------------------------------------------------------------------
# Comment Stripping & Lexical Helpers
# ---------------------------------------------------------------------------

_C_COMMENT_STR_RE = re.compile(
    r'//[^\n]*|/\*[\s\S]*?\*/|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'',
    re.MULTILINE,
)


def _strip_c_comments_keep_lines(text: str) -> str:
    def _repl(m: re.Match[str]) -> str:
        s = m.group(0)
        if s.startswith("//") or s.startswith("/*"):
            return "\n" * s.count("\n")
        return s

    return _C_COMMENT_STR_RE.sub(_repl, text)


def _split_top_level_args(arg_str: str) -> list[str]:
    parts: list[str] = []
    cur: list[str] = []
    depth = 0
    in_q = ""
    esc = False
    for ch in arg_str:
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
        elif ch in "([{<":
            # Avoid treating `<` comparison as generic bracket unless paired nicely; limit to `([{`
            if ch in "([{":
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
    if tail:
        parts.append(tail)
    return parts


def _extract_call_args_at(text: str, open_paren_idx: int) -> tuple[list[str], int] | None:
    if open_paren_idx < 0 or open_paren_idx >= len(text) or text[open_paren_idx] != "(":
        return None
    depth = 0
    in_q = ""
    esc = False
    for i in range(open_paren_idx, min(len(text), open_paren_idx + 4000)):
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
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                inner = text[open_paren_idx + 1 : i]
                return _split_top_level_args(inner), i
    return None


def _clean_c_out_var(raw_arg: str) -> str:
    """Extract target C identifier from `&mask`, `(void **)&source`, `&pybuf`, etc."""
    s = re.sub(r"^\s*(?:\([^()]+\)\s*)+", "", raw_arg.strip())
    s = s.lstrip("&* \t")
    m = re.match(r"^([A-Za-z_]\w*)$", s)
    return m.group(1) if m else ""


# ---------------------------------------------------------------------------
# Data Structures
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class FFIParamSpec:
    host_arg_idx: int
    kind: str  # "buffer_with_len" | "py_buffer" | "cstring" | "utf16_buf" | "numeric" | "py_object"
    c_ptr_var: str = ""
    c_len_var: str = ""
    numeric_narrowed: bool = False
    unsigned: bool = False
    unit_stride: int = 1
    cap_expr: str = ""


@dataclass(slots=True)
class NativeFuncRecord:
    symbol: str
    class_name: str
    method_name: str
    rel_path: str
    language: str
    start_line: int
    end_line: int
    params: list[tuple[str, str]]
    body: str
    clean_body: str


@dataclass(slots=True)
class NativeSinkEffect:
    host_arg_idx: int
    sink_kind: str
    sink_signal: str
    required_guard: str
    sink_api: str
    sink_line: int
    native_func: NativeFuncRecord


@dataclass(slots=True)
class FFIEndpointSummary:
    uri: str
    protocol: str  # "pyext" | "napi" | "jni"
    module_or_class: str
    exported_name: str
    native_func: NativeFuncRecord
    param_specs: list[FFIParamSpec] = field(default_factory=list)
    sink_effects: list[NativeSinkEffect] = field(default_factory=list)
    param_to_return: set[int] = field(default_factory=set)
    divides_len_by_typesize: bool = False
