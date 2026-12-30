"""Lexical JS helpers and SurfaceNode materializer for cross-process RPC/IPC analysis."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

from ..models import SurfaceNode

# ---------------------------------------------------------------------------
# Lexical & AST Helpers
# ---------------------------------------------------------------------------

_JS_COMMENT_STR_RE = re.compile(
    r"//[^\n]*|/\*[\s\S]*?\*/|`(?:\\.|[^`\\])*`|\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'"
    r"|(?<=[=(:,\[?!&|;\n])[ \t]*/(?![/*])(?:\\.|\[(?:\\.|[^\]\\])*\]|[^/\\\n])+/[gimsuy]*",
    re.MULTILINE,
)


def _strip_js_comments_keep_lines(text: str) -> str:
    def _repl(m: re.Match[str]) -> str:
        s = m.group(0)
        if s.startswith("//"):
            return " " * len(s)
        if s.startswith("/*"):
            return "".join("\n" if ch == "\n" else " " for ch in s)
        stripped = s.lstrip(" \t")
        if stripped.startswith("/"):
            lead = s[: len(s) - len(stripped)]
            pad_len = max(0, len(stripped) - 2)
            return lead + "/" + ("x" * pad_len) + ("/" if len(stripped) >= 2 else "")
        return s

    return _JS_COMMENT_STR_RE.sub(_repl, text)


def _find_matching_paren(text: str, open_idx: int, max_scan: int = 120_000) -> int:
    if open_idx < 0 or open_idx >= len(text) or text[open_idx] != "(":
        return -1
    depth = 0
    in_q = ""
    esc = False
    end_lim = min(len(text), open_idx + max_scan)
    for i in range(open_idx, end_lim):
        ch = text[i]
        if in_q:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == in_q:
                in_q = ""
            continue
        if ch in ('"', "'", "`"):
            in_q = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return i
    return -1


def _split_top_args(arg_str: str) -> list[str]:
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
        if ch in ('"', "'", "`"):
            in_q = ch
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
    if tail:
        parts.append(tail)
    return parts


def _ensure_rpc_ipc_node(
    root: Path,
    nodes: list[SurfaceNode],
    by_file_line: dict[tuple[str, int], SurfaceNode],
    by_file_meth: dict[tuple[str, str], SurfaceNode],
    *,
    rel_path: str,
    class_name: str,
    method_name: str,
    start_line: int,
    end_line: int,
    language: str,
    signal: str,
    raw_snippet: str,
    exported: bool = True,
) -> SurfaceNode:
    existing = by_file_line.get((rel_path, start_line)) or by_file_meth.get((rel_path, method_name))
    if existing is not None:
        if signal and signal not in existing.signals:
            existing.signals.append(signal)
        if exported:
            existing.context["exported"] = True
        return existing

    sym = f"{class_name}::{method_name}" if class_name else method_name
    raw_id = f"{language}:{rel_path}:{start_line}:{sym}"
    nid = hashlib.sha1(raw_id.encode("utf-8")).hexdigest()[:12]
    mod_name = str(Path(rel_path).parent).replace("\\", "/").lstrip(".")
    snip_lines = raw_snippet.splitlines()
    numbered = "\n".join(f"{start_line + idx:5d}: {ln}" for idx, ln in enumerate(snip_lines[:80]))
    nd = SurfaceNode(
        node_id=nid,
        language=language,
        file_path=rel_path,
        module_name="" if mod_name == "." else mod_name,
        class_name=class_name,
        method_name=method_name,
        start_line=max(1, start_line),
        end_line=max(start_line, end_line),
        line_count=max(1, end_line - start_line + 1),
        signals=[signal] if signal else ["electron_ipc"],
        has_guard_check=False,
        priority_score=52.0,
        context={
            "materialized_by_rpc_ipc_bridge": True,
            "exported": exported,
        },
        snippet=numbered or f"// {sym} ({rel_path}:{start_line})",
    )
    nodes.append(nd)
    by_file_line[(rel_path, start_line)] = nd
    by_file_meth[(rel_path, method_name)] = nd
    return nd
