"""Deterministic JavaScript / TypeScript / ArkTS function chunker and static tagger.

Supports standard function declarations, arrow functions, class/object methods,
Express/Koa/Fastify route handlers, and top-level script fallback while skipping
braces inside quotes, template literals, and comments.
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any

from .java_parser import mask_ast_noise_spans, offset_to_line
from .models import SurfaceNode

JS_CLASS_RE = re.compile(r"\bclass\s+([A-Za-z_$][\w$]*)\b")

# 1. Standard function declarations: `export async function foo(...) {`
JS_FUNC_DECL_RE = re.compile(
    r"^[ \t]*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s*\*?\s*"
    r"([A-Za-z_$][\w$]*)\s*(?:<[^<>;{}\r\n]{1,120}>)?\s*\([^;{}]{0,400}\)"
    r"(?:\s*:\s*[^{;]{1,120})?\s*\{",
    re.MULTILINE,
)

# 2. Assigned arrow / function expressions: `const foo = async (...) => {` or `exports.foo = function(...) {`
JS_ASSIGNED_FN_RE = re.compile(
    r"^[ \t]*(?:(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)|"
    r"(?:exports|module\.exports)\.([A-Za-z_$][\w$]*))\s*"
    r"(?::\s*[^=\n]{1,80})?=\s*(?:async\s+)?"
    r"(?:function(?:\s+[A-Za-z_$][\w$]*)?\s*\([^;{}]{0,400}\)|"
    r"\([^;{}]{0,400}\)\s*(?::\s*[^{;]{1,80})?=>|"
    r"[A-Za-z_$][\w$]*\s*=>)\s*\{",
    re.MULTILINE,
)

# 3. Class / object methods: `public async handle(req, res) {`
JS_METHOD_RE = re.compile(
    r"^[ \t]{2,8}(?:(?:public|private|protected|static|readonly|override|async|get|set)\s+)*"
    r"([A-Za-z_$][\w$]*)\s*(?:<[^<>;{}\r\n]{1,120}>)?\s*\([^;{}]{0,400}\)"
    r"(?:\s*:\s*[^{;]{1,120})?\s*\{",
    re.MULTILINE,
)

# 4. Express / Koa / Fastify route handlers: `router.post('/login', async (req, res) => {`
JS_ROUTE_RE = re.compile(
    r"^[ \t]*[A-Za-z_$][\w$.]*\.(get|post|put|delete|patch|all|use)\s*\(\s*"
    r"['\"`]([^'\"`\r\n]{1,120})['\"`][^\n{]{0,240}\{\s*$",
    re.MULTILINE | re.IGNORECASE,
)

JS_KEYWORDS: frozenset[str] = frozenset(
    {
        "if",
        "else",
        "for",
        "while",
        "switch",
        "catch",
        "try",
        "finally",
        "with",
        "return",
        "throw",
        "new",
        "class",
        "function",
        "constructor",
        "super",
        "typeof",
        "delete",
        "void",
    }
)

JS_SIGNAL_RULES: tuple[tuple[str, float, re.Pattern[str]], ...] = (
    (
        "code_eval",
        24.0,
        re.compile(
            r"\b(?:eval\s*\(|new\s+Function\s*\(|vm\.runIn(?:New|This)?Context\s*\(|"
            r"set(?:Timeout|Interval)\s*\(\s*['\"`])"
        ),
    ),
    (
        "command_exec",
        24.0,
        re.compile(
            r"\b(?:child_process|execSync\s*\(|spawnSync\s*\(|execFileSync\s*\(|"
            r"(?:cp|child_process|execa)\.(?:exec|spawn|execFile)\s*\(|"
            r"(?:^|[^\w.])exec\s*\(\s*[^,\n]{1,120}(?:\+|\$\{))"
        ),
    ),
    (
        "dom_xss",
        20.0,
        re.compile(
            r"\b(?:innerHTML|outerHTML|dangerouslySetInnerHTML|v-html|"
            r"document\.write(?:ln)?\s*\(|insertAdjacentHTML\s*\(|\$\([^)\n]{1,80}\)\.html\s*\()"
        ),
    ),
    (
        "ssrf_network",
        16.0,
        re.compile(
            r"\b(?:fetch\s*\(|axios(?:\.(?:get|post|put|delete|request))?\s*\(|"
            r"https?\.request\s*\(|got(?:\.(?:get|post))?\s*\(|urllib\.request\s*\()"
        ),
    ),
    (
        "path_fs_io",
        18.0,
        re.compile(
            r"\b(?:fs\.(?:readFile|readFileSync|writeFile|writeFileSync|createReadStream|"
            r"createWriteStream|unlink|unlinkSync|open|openSync|rm|rmSync)\s*\(|"
            r"res\.(?:sendFile|download)\s*\(|fileIo\.open\s*\(|path\.join\s*\()"
        ),
    ),
    (
        "sql_nosql_query",
        19.0,
        re.compile(
            r"\b(?:sequelize\.query\s*\(|\$where\b|\$regex\b|"
            r"(?:db|pool|conn|connection|client|knex|mysql|pg)\.(?:query|execute|raw)\s*\()"
        ),
    ),
    (
        "prototype_deser",
        20.0,
        re.compile(
            r"\b(?:__proto__|constructor\.prototype|lodash\.merge|_\.merge|deepmerge|"
            r"node-serialize|serialize-javascript|yaml\.load\s*\(|JSON\.parse\s*\()"
        ),
    ),
    (
        "auth_jwt_crypto",
        18.0,
        re.compile(
            r"\b(?:jwt\.decode\s*\(|rejectUnauthorized\s*:\s*false|"
            r"NODE_TLS_REJECT_UNAUTHORIZED|createHash\s*\(\s*['\"](?:md5|sha1)['\"]\s*\))"
        ),
    ),
    (
        "postmessage_webview",
        16.0,
        re.compile(
            r"\b(?:postMessage\s*\(|addEventListener\s*\(\s*['\"]message['\"]|"
            r"loadUrl\s*\(|runJavaScript\s*\(|window\.open\s*\(|want\.uri\b)"
        ),
    ),
    (
        "access_control_gate",
        14.0,
        re.compile(
            r"\b(?:requireAuth|isAuthenticated|isAdmin|checkPermission|hasPermission|"
            r"checkRole|authorize|verifyRole)\s*\("
        ),
    ),
    (
        "http_route_entry",
        12.0,
        re.compile(
            r"\b(?:req\.(?:query|body|params|headers|cookies)|"
            r"ctx\.(?:query|request\.body|params)|"
            r"(?:app|router)\.(?:get|post|put|delete|patch|all)\s*\()"
        ),
    ),
)

JS_GUARD_CHECK_RE = re.compile(
    r"\b(?:event\.origin|allowedOrigins?|DOMPurify|sanitize|escapeHtml|"
    r"isValid|validate|validator|zod|Joi|yup|path\.resolve\s*\(|startsWith\s*\(|"
    r"requireAuth|isAuthenticated|verifyToken|jwt\.verify\s*\(|"
    r"checkPermission|authorize|whitelist|allowlist|csrf)\b",
    re.IGNORECASE,
)


def find_matching_brace_js(text: str, open_idx: int) -> int:
    """Find closing `}` matching `text[open_idx] == '{'`, skipping JS strings, template literals & comments."""
    n = len(text)
    depth = 0
    i = open_idx
    in_line_comment = False
    in_block_comment = False
    in_single = False
    in_double = False
    in_template = False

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
        if in_template:
            if ch == "\\":
                i += 2
                continue
            if ch == "`":
                in_template = False
            i += 1
            continue

        if ch == "/" and nxt == "/":
            in_line_comment = True
            i += 2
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
        if ch == "`":
            in_template = True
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


def _detect_js_language(file_path: Path) -> str:
    ext = file_path.suffix.lower()
    if ext in {".ts", ".tsx", ".ets"}:
        return "ts"
    return "js"


_JS_CONST_FETCH_ONLY_RE = re.compile(
    r"""\bfetch\s*\(\s*['"][^'"]+['"]\s*(?:,|\))"""
)
_JS_DYNAMIC_NET_RE = re.compile(
    r"""\b(?:fetch|axios(?:\.(?:get|post|put|delete|request))?|https?\.request|got(?:\.(?:get|post))?)\s*\(\s*(?!['"][^'"]+['"]\s*(?:,|\)))"""
)
_JS_REAL_FS_CALL_RE = re.compile(
    r"\b(?:fs\.(?:readFile|readFileSync|writeFile|writeFileSync|createReadStream|"
    r"createWriteStream|unlink|unlinkSync|open|openSync|rm|rmSync)|res\.(?:sendFile|download)|fileIo\.open)\s*\("
)
_JS_PATH_JOIN_CALL_RE = re.compile(r"\bpath\.join\s*\(([^)\n]{1,200})\)")
_JS_STATIC_PATH_ARG_RE = re.compile(r"""^\s*(?:__dirname|__filename|['"][^'"$]+['"])\s*$""")


def _has_dynamic_path_join(body: str) -> bool:
    for m in _JS_PATH_JOIN_CALL_RE.finditer(body):
        args = [a.strip() for a in m.group(1).split(",") if a.strip()]
        if any(not _JS_STATIC_PATH_ARG_RE.match(a) for a in args):
            return True
    return False


def _score_js_body(body: str) -> tuple[list[str], float]:
    signals: list[str] = []
    score = 0.0
    for sig_name, weight, pat in JS_SIGNAL_RULES:
        if pat.search(body):
            if sig_name == "ssrf_network" and _JS_CONST_FETCH_ONLY_RE.search(body) and not _JS_DYNAMIC_NET_RE.search(body):
                continue
            if sig_name == "path_fs_io" and not _JS_REAL_FS_CALL_RE.search(body) and not _has_dynamic_path_join(body):
                continue
            signals.append(sig_name)
            score += weight
    return signals, score


def parse_js_file(
    file_path: Path,
    source_root: Path,
    *,
    min_func_lines: int = 1,
    max_file_bytes: int = 512_000,
    rel_path: str | None = None,
    ast_methods: list[dict[str, Any]] | None = None,
) -> list[SurfaceNode]:
    """Parse a single JS/TS/JSX/TSX/ETS file and emit function/route `SurfaceNode` items.

    When `ast_methods` from the Rust `tree-sitter` engine is provided, exact AST spans
    for functions, methods, arrow functions, and Express/Koa routes are used directly.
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

    lang = _detect_js_language(file_path)
    module_name = str(Path(rel_path).parent).replace("\\", "/")
    if module_name == ".":
        module_name = ""
    cls_m = JS_CLASS_RE.search(text)
    default_class_name = cls_m.group(1) if cls_m else file_path.stem

    nodes: list[SurfaceNode] = []
    seen_spans: set[tuple[int, int]] = set()

    # Unified candidate list: (cls_name, method_name, start_line, end_line, body, match_body, extra_ctx)
    parsed_items: list[tuple[str, str, int, int, str, str, dict[str, str]]] = []
    if ast_methods is not None:
        for am in ast_methods:
            method_name = str(am.get("method_name") or "")
            if not method_name or method_name in JS_KEYWORDS:
                continue
            sc = int(am["start_char"])
            ec = int(am["end_char"])
            start_line = int(am["start_line"])
            end_line = int(am["end_line"])
            if end_line - start_line + 1 < min_func_lines or ec <= sc:
                continue
            cls_name = str(am.get("class_name") or "") or default_class_name
            extra_ctx: dict[str, str] = {}
            if am.get("http_method"):
                extra_ctx["http_method"] = str(am["http_method"])
            if am.get("route"):
                extra_ctx["route"] = str(am["route"])
            body = text[sc:ec]
            match_body = mask_ast_noise_spans(body, am.get("mask_spans"))
            parsed_items.append((cls_name, method_name, start_line, end_line, body, match_body, extra_ctx))
    else:
        candidates: list[tuple[int, int, str, dict[str, str]]] = []
        for m in JS_ROUTE_RE.finditer(text):
            http_verb = m.group(1).upper()
            route_path = m.group(2)
            open_brace = m.end() - 1
            candidates.append(
                (m.start(), open_brace, f"route_{http_verb}_{route_path}", {"http_method": http_verb, "route": route_path})
            )
        for m in JS_FUNC_DECL_RE.finditer(text):
            name = m.group(1)
            if name not in JS_KEYWORDS:
                candidates.append((m.start(), m.end() - 1, name, {}))
        for m in JS_ASSIGNED_FN_RE.finditer(text):
            name = m.group(1) or m.group(2) or ""
            if name and name not in JS_KEYWORDS:
                candidates.append((m.start(), m.end() - 1, name, {}))
        for m in JS_METHOD_RE.finditer(text):
            name = m.group(1)
            if name not in JS_KEYWORDS:
                candidates.append((m.start(), m.end() - 1, name, {}))

        candidates.sort(key=lambda item: item[0])
        for start_off, open_brace, method_name, extra_ctx in candidates:
            close_brace = find_matching_brace_js(text, open_brace)
            if close_brace == -1:
                continue
            start_line = offset_to_line(text, start_off)
            end_line = offset_to_line(text, close_brace)
            if end_line - start_line + 1 < min_func_lines:
                continue
            body = text[start_off : close_brace + 1]
            parsed_items.append((default_class_name, method_name, start_line, end_line, body, body, extra_ctx))

    for class_name, method_name, start_line, end_line, body, match_body, extra_ctx in parsed_items:
        line_count = end_line - start_line + 1
        span = (start_line, end_line)
        if span in seen_spans:
            continue
        seen_spans.add(span)

        signals, base_score = _score_js_body(match_body)
        if not signals:
            continue

        route_bonus = 10.0 if extra_ctx.get("route") else 0.0
        has_guard = bool(JS_GUARD_CHECK_RE.search(match_body))
        combo_bonus = min(15.0, max(0, len(signals) - 1) * 5.0)
        priority = round(base_score + route_bonus + combo_bonus, 2)

        raw_id = f"{lang}:{rel_path}:{start_line}:{method_name}"
        node_id = hashlib.sha1(raw_id.encode("utf-8")).hexdigest()[:12]

        nodes.append(
            SurfaceNode(
                node_id=node_id,
                language=lang,
                file_path=rel_path,
                module_name=module_name,
                class_name=class_name,
                method_name=method_name,
                start_line=start_line,
                end_line=end_line,
                line_count=line_count,
                signals=signals,
                has_guard_check=has_guard,
                priority_score=priority,
                context=extra_ctx,
                snippet=body,
            )
        )

    # Top-level fallback for scripts that run dangerous sinks outside any function block
    if not nodes:
        signals, base_score = _score_js_body(text)
        if signals:
            total_lines = text.count("\n") + 1
            has_guard = bool(JS_GUARD_CHECK_RE.search(text))
            combo_bonus = min(15.0, max(0, len(signals) - 1) * 5.0)
            priority = round(base_score + combo_bonus, 2)
            node_id = hashlib.sha1(f"{lang}:{rel_path}:1:<top-level>".encode("utf-8")).hexdigest()[:12]
            nodes.append(
                SurfaceNode(
                    node_id=node_id,
                    language=lang,
                    file_path=rel_path,
                    module_name=module_name,
                    class_name=default_class_name,
                    method_name="<top-level>",
                    start_line=1,
                    end_line=total_lines,
                    line_count=total_lines,
                    signals=signals,
                    has_guard_check=has_guard,
                    priority_score=priority,
                    context={"top_level_script": True},
                    snippet=text,
                )
            )

    return nodes
