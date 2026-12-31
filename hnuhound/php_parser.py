"""Deterministic PHP function/method & procedural script chunker and static tagger.

Handles OOP PHP classes/methods as well as procedural top-level PHP endpoints
(which are very common in legacy web apps and entry scripts).
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any

from .java_parser import mask_ast_noise_spans, offset_to_line
from .models import SurfaceNode

PHP_NAMESPACE_RE = re.compile(r"^\s*namespace\s+([A-Za-z_][\w\\]*)\s*[;{]", re.MULTILINE)
PHP_CLASS_RE = re.compile(r"\b(?:class|trait|interface)\s+([A-Za-z_]\w*)\b")

PHP_FUNC_RE = re.compile(
    r"^[ \t]*(?:(?:public|protected|private|static|final|abstract)\s+)*"
    r"function\s+&?\s*([A-Za-z_]\w*)\s*"
    r"\(([^;{}]{0,600})\)\s*(?::\s*\??[A-Za-z_\\|]+)?\s*\{",
    re.MULTILINE,
)

PHP_SIGNAL_RULES: tuple[tuple[str, float, re.Pattern[str]], ...] = (
    (
        "command_exec",
        25.0,
        re.compile(
            r"\b(?:system|exec|shell_exec|passthru|proc_open|popen|pcntl_exec)\s*\(|"
            r"@?\bmail\s*\((?:[^;\n,]+,){4}[^;\n)]*\$"
        ),
    ),
    (
        "code_eval",
        25.0,
        re.compile(
            r"\b(?:eval|assert|create_function)\s*\(|"
            r"\bcall_user_func(?:_array)?\s*\(\s*(?!"
            r"['\"][A-Za-z0-9_\\:]+['\"]\s*(?:,|\))|"
            r"(?:\[|array\s*\()\s*(?:\$this|self::class|static::class|['\"][A-Za-z0-9_\\]+['\"])\s*,\s*['\"][A-Za-z0-9_]+['\"]\s*(?:\]|\)))|"
            r"\bpreg_replace\s*\([^;\n]{1,120}/[a-z]*e[a-z]*['\"]"
        ),
    ),
    (
        "deserialization",
        24.0,
        re.compile(r"(?<!->)(?<!::)(?<!function\s)(?<!function\s&)\b@?unserialize\s*\(|\b(?:__wakeup|__destruct)\s*\(|phar://"),
    ),
    (
        "template_ssti",
        23.0,
        re.compile(
            r"->\s*createTemplate\s*\(|->\s*(?:fetch|display)\s*\(\s*['\"]string:['\"]|\bBlade::render\s*\("
        ),
    ),
    (
        "file_inclusion",
        22.0,
        re.compile(
            r"\b(?:include|include_once|require|require_once)\s*(?:\(\s*)?[^;\n]*\$"
        ),
    ),
    (
        "path_file_upload",
        19.0,
        re.compile(
            r"\b(?:file_get_contents|file_put_contents|fopen|readfile|unlink|"
            r"move_uploaded_file|copy|rename|ZipArchive)\s*\(|\$_FILES\b"
        ),
    ),
    (
        "sql_query",
        20.0,
        re.compile(
            r"\b(?:mysqli?_query|pg_query|sqlite_query|DB::(?:select|raw|statement|unprepared))\s*\(|"
            r"(?:->|::)\s*(?:query|exec|whereRaw|orderByRaw|selectRaw|havingRaw)\s*\(|"
            r"\$this->db->table\s*\([^)]*\)\s*->\s*eq\s*\(\s*['\"]id['\"]\s*,\s*\$session"
        ),
    ),
    (
        "ssrf_xxe_network",
        18.0,
        re.compile(
            r"\b(?:curl_init|curl_exec|curl_setopt|fsockopen|get_headers|Http::(?:get|post|put|delete|head)|"
            r"simplexml_load_string|simplexml_load_file|DOMDocument)\b|LIBXML_NOENT"
        ),
    ),
    (
        "xss_redirect",
        16.0,
        re.compile(
            r"\b(?:echo|print)\s+[^;\n]*\$_(?:GET|POST|REQUEST|COOKIE|SERVER)\b|"
            r"\bheader\s*\(\s*['\"]Location:"
        ),
    ),
    (
        "superglobal_input",
        12.0,
        re.compile(
            r"\$_(?:GET|POST|REQUEST|COOKIE|FILES|SERVER)\b|php://input|"
            r"\$this->request->(?:getValues|getString|getInt|getRawValue|getJson|getBody|getQuery|getPost|getParam)\s*\(|"
            r"\$request->(?:input|all|post|query|get|json|only|except)\s*\("
        ),
    ),
    (
        "access_control_gate",
        14.0,
        re.compile(
            r"\b(?:isAdmin|checkPermission|hasPermission|checkRole|isAuthenticated|authorize|requireAuth|"
            r"checkCSRFForm|checkCSRFParam|validateCsrf|verifyCsrfToken)\s*\(|"
            r"\$this->get(?:Project|User)\s*\("
        ),
    ),
    (
        "crypto_auth_config",
        16.0,
        re.compile(
            r"\b(?:extract|parse_str)\s*\(|"
            r"CURLOPT_SSL_VERIFYPEER\s*,\s*(?:false|0)\b"
        ),
    ),
)

PHP_GUARD_CHECK_RE = re.compile(
    r"\b(?:htmlspecialchars|htmlentities|intval|floatval|basename|realpath|"
    r"filter_var|filter_input|prepare\s*\(|bindParam|bindValue|bind_param|"
    r"in_array\s*\(|hash_equals\s*\(|escapeshellarg|"
    r"allowed_classes|csrf|checkCSRFForm|checkCSRFParam|checkPermission|isAdmin|isAuthenticated|authorize)\b",
    re.IGNORECASE,
)


def find_matching_brace_php(text: str, open_idx: int) -> int:
    """Find closing `}` matching `text[open_idx] == '{'`, skipping PHP strings and comments."""
    n = len(text)
    depth = 0
    i = open_idx
    in_line_comment = False
    in_block_comment = False
    in_single = False
    in_double = False

    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""

        if in_line_comment:
            if ch == "\n":
                in_line_comment = False
            i += 1
            continue
        if in_block_comment:
            if ch == "*" and nxt == "/":
                in_block_comment = False
                i += 2
            else:
                i += 1
            continue
        if in_single:
            if ch == "\\":
                i += 2
                continue
            if ch == "'":
                in_single = False
            i += 1
            continue
        if in_double:
            if ch == "\\":
                i += 2
                continue
            if ch == '"':
                in_double = False
            i += 1
            continue

        if (ch == "/" and nxt == "/") or ch == "#":
            in_line_comment = True
            i += 2 if ch == "/" else 1
            continue
        if ch == "/" and nxt == "*":
            in_block_comment = True
            i += 2
            continue
        if ch == "'":
            in_single = True
            i += 1
            continue
        if ch == '"':
            in_double = True
            i += 1
            continue

        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return i
        i += 1

    return -1


def _score_php_body(body: str) -> tuple[list[str], float]:
    signals: list[str] = []
    score = 0.0
    for sig_name, weight, pat in PHP_SIGNAL_RULES:
        if pat.search(body):
            signals.append(sig_name)
            score += weight
    return signals, score


def _mask_covered_spans(text: str, spans: list[tuple[int, int]]) -> str:
    """Replace function spans with blank lines so top-level procedural code can be scanned cleanly."""
    if not spans:
        return text
    chars = list(text)
    for start, end in spans:
        for idx in range(max(0, start), min(len(chars), end)):
            if chars[idx] != "\n":
                chars[idx] = " "
    return "".join(chars)


def parse_php_file(
    file_path: Path,
    source_root: Path,
    *,
    min_func_lines: int = 1,
    max_file_bytes: int = 512_000,
    rel_path: str | None = None,
    ast_methods: list[dict[str, Any]] | None = None,
) -> list[SurfaceNode]:
    """Parse a single PHP file into function/method nodes plus procedural top-level node if needed.

    When `ast_methods` from the Rust `tree-sitter` engine is provided, exact AST spans
    and enclosing classes are used directly instead of regex + brace-stack scanning.
    """
    try:
        size = file_path.stat().st_size
        if size == 0 or size > max_file_bytes:
            return []
        text = file_path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return []

    if rel_path is None:
        try:
            rel_path = file_path.resolve().relative_to(source_root.resolve()).as_posix()
        except ValueError:
            rel_path = file_path.as_posix()

    ns_m = PHP_NAMESPACE_RE.search(text)
    module_name = ns_m.group(1).replace("\\", "/") if ns_m else str(Path(rel_path).parent).replace("\\", "/")
    if module_name == ".":
        module_name = ""
    cls_m = PHP_CLASS_RE.search(text)
    default_class_name = cls_m.group(1) if cls_m else file_path.stem

    nodes: list[SurfaceNode] = []
    seen_spans: set[tuple[int, int]] = set()
    func_byte_spans: list[tuple[int, int]] = []

    # Unified candidate list: (class_name, func_name, start_char, end_char, start_line, end_line, body, match_body)
    parsed_items: list[tuple[str, str, int, int, int, int, str, str]] = []
    if ast_methods is not None:
        for am in ast_methods:
            func_name = str(am.get("method_name") or "")
            if not func_name:
                continue
            sc = int(am["start_char"])
            ec = int(am["end_char"])
            start_line = int(am["start_line"])
            end_line = int(am["end_line"])
            if end_line - start_line + 1 < min_func_lines or ec <= sc:
                continue
            cls_name = str(am.get("class_name") or "") or default_class_name
            body = text[sc:ec]
            match_body = mask_ast_noise_spans(body, am.get("mask_spans"))
            parsed_items.append((cls_name, func_name, sc, ec, start_line, end_line, body, match_body))
    else:
        for m in PHP_FUNC_RE.finditer(text):
            func_name = m.group(1)
            open_brace = m.end() - 1
            close_brace = find_matching_brace_php(text, open_brace)
            if close_brace == -1:
                continue

            start_line = offset_to_line(text, m.start())
            end_line = offset_to_line(text, close_brace)
            if end_line - start_line + 1 < min_func_lines:
                continue
            body = text[m.start() : close_brace + 1]
            parsed_items.append(
                (default_class_name, func_name, m.start(), close_brace + 1, start_line, end_line, body, body)
            )

    for class_name, func_name, sc, ec, start_line, end_line, body, match_body in parsed_items:
        line_count = end_line - start_line + 1
        span = (start_line, end_line)
        if span in seen_spans:
            continue
        seen_spans.add(span)
        func_byte_spans.append((sc, ec))

        signals, base_score = _score_php_body(match_body)
        if not signals:
            continue

        has_guard = bool(PHP_GUARD_CHECK_RE.search(match_body))
        combo_bonus = min(15.0, max(0, len(signals) - 1) * 5.0)
        priority = round(base_score + combo_bonus, 2)

        raw_id = f"php:{rel_path}:{start_line}:{func_name}"
        node_id = hashlib.sha1(raw_id.encode("utf-8")).hexdigest()[:12]

        nodes.append(
            SurfaceNode(
                node_id=node_id,
                language="php",
                file_path=rel_path,
                module_name=module_name,
                class_name=class_name,
                method_name=func_name,
                start_line=start_line,
                end_line=end_line,
                line_count=line_count,
                signals=signals,
                has_guard_check=has_guard,
                priority_score=priority,
                context={"magic_method": func_name.startswith("__")},
                snippet=body,
            )
        )

    # Scan procedural top-level PHP code outside any function/method definition
    top_level_masked = _mask_covered_spans(text, func_byte_spans)
    top_signals, top_score = _score_php_body(top_level_masked)
    if top_signals:
        total_lines = text.count("\n") + 1
        has_guard = bool(PHP_GUARD_CHECK_RE.search(top_level_masked))
        combo_bonus = min(15.0, max(0, len(top_signals) - 1) * 5.0)
        priority = round(top_score + combo_bonus, 2)
        node_id = hashlib.sha1(f"php:{rel_path}:1:<top-level>".encode("utf-8")).hexdigest()[:12]
        nodes.append(
            SurfaceNode(
                node_id=node_id,
                language="php",
                file_path=rel_path,
                module_name=module_name,
                class_name=file_path.stem,
                method_name="<top-level>",
                start_line=1,
                end_line=total_lines,
                line_count=total_lines,
                signals=top_signals,
                has_guard_check=has_guard,
                priority_score=priority,
                context={"top_level_script": True},
                snippet=text,
            )
        )

    return nodes
