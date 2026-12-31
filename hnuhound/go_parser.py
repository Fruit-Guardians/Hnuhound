"""Tree-sitter powered Go static attack-surface and vulnerability parser (v3.0).

Extracts HTTP/RPC entry handlers (net/http, gin, echo, fiber, chi, gRPC),
vulnerability sinks (SQLi, OS command injection, path traversal, SSRF, template XSS,
unsafe/cgo), and Go-idiomatic security guards using exact tree-sitter AST nodes.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from .ast_backend import parse_ast_tree
from .models import SurfaceNode

_GO_HTTP_HANDLER_PARAMS_RE = re.compile(
    r"(?:http\.ResponseWriter|\*gin\.Context|echo\.Context|\*fiber\.Ctx|\*fasthttp\.RequestCtx|\*connect\.Request)"
)
_GO_ROUTE_REG_RE = re.compile(
    r"\b(?:http\.HandleFunc|http\.Handle|\w+\.(?:HandleFunc|Handle|GET|POST|PUT|DELETE|PATCH|Any))\s*\(\s*[\"`]([^\"`]+)[\"`]\s*,\s*([A-Za-z_][A-Za-z0-9_.]*)"
)

_GO_SQL_SINK_RE = re.compile(
    r"\b(?:Query|QueryRow|QueryContext|QueryRowContext|Exec|ExecContext|Raw|Where)\s*\("
)
_GO_SQL_DYNAMIC_RE = re.compile(
    r"(?:fmt\.Sprintf\s*\([^)]*(?:SELECT|INSERT|UPDATE|DELETE|WHERE)|(?:SELECT|INSERT|UPDATE|DELETE|WHERE)[^;\n]*\+)"
    ,
    re.IGNORECASE,
)
_GO_SQL_PARAMETERIZED_RE = re.compile(
    r"\b(?:Query|QueryRow|Exec|Raw)\s*\(\s*[\"`][^\"`]*(?:\?|\$\d+)[^\"`]*[\"`]\s*,"
)

_GO_CMD_SINK_RE = re.compile(
    r"\b(?:exec\.Command|exec\.CommandContext|syscall\.Exec|os\.StartProcess)\s*\("
)
_GO_ARG_INJECT_CMD_RE = re.compile(
    r'\bexec\.Command(?:Context)?\s*\([^;\n]{0,120}"(git|hg|ssh|scp|tar|curl|rsync|find)"\s*,([^)\n]{1,220})\)'
)
_GO_ARG_INJECT_GUARD_RE = re.compile(
    r"""(?:"--"|'--'|\bstrings\.HasPrefix\s*\([^;\n]{0,80}"-"|\bcheckFlag|\bpreventProtocolOverride|\bvalidateArgs|\bsanitizeArgs)"""
)


def _has_go_command_arg_injection(body_text: str) -> bool:
    """Detect CWE-88 argument injection in Go exec.Command/CommandContext calling sensitive CLIs without `--`."""
    if _GO_ARG_INJECT_GUARD_RE.search(body_text):
        return False
    for m in _GO_ARG_INJECT_CMD_RE.finditer(body_text):
        rest_args = m.group(2)
        non_lit = re.sub(r'"[^"]*"|`[^`]*`', "", rest_args)
        if re.search(r"\b[A-Za-z_]\w*", non_lit):
            return True
    return False
_GO_PATH_SINK_RE = re.compile(
    r"\b(?:os\.Open|os\.OpenFile|os\.ReadFile|os\.WriteFile|os\.Create|os\.Remove|os\.RemoveAll|ioutil\.ReadFile|ioutil\.WriteFile|http\.ServeFile)\s*\("
)
_GO_SSRF_SINK_RE = re.compile(
    r"\b(?:http\.Get|http\.Post|http\.Head|http\.NewRequest|http\.NewRequestWithContext|\.Do)\s*\("
)
_GO_RELATIVE_NEW_REQ_RE = re.compile(
    r'\bhttp\.NewRequest(?:WithContext)?\s*\([^;\n]{0,120},\s*["`]/[^"`\s]*["`]\s*(?:,|\))'
)


def _has_dynamic_go_ssrf(body_text: str) -> bool:
    """Return True if Go function performs an outbound HTTP call (excluding hardcoded relative-path requests)."""
    for m in _GO_SSRF_SINK_RE.finditer(body_text):
        snippet = body_text[m.start() : m.start() + 220]
        if snippet.startswith("http.NewRequest") and _GO_RELATIVE_NEW_REQ_RE.match(snippet):
            continue
        return True
    return False
_GO_XSS_SINK_RE = re.compile(
    r"\b(?:template\.HTML|template\.JS|template\.URL)\s*\(|text/template"
)
_GO_SSTI_SINK_RE = re.compile(
    r"\btemplate\.New\s*\([^)\n]*\)\s*(?:\.[A-Za-z_]\w*\([^)\n]*\)\s*)*\.Parse\s*\("
)
_GO_ZIP_SINK_RE = re.compile(
    r"\b(?:zip\.OpenReader|zip\.NewReader|tar\.NewReader)\s*\("
)
_GO_REDIRECT_SINK_RE = re.compile(
    r"\b(?:http\.Redirect|c\.Redirect)\s*\("
)
_GO_UNSAFE_SINK_RE = re.compile(r"\bunsafe\.Pointer\b|import\s+\"C\"")

_GO_INPUT_SOURCE_RE = re.compile(
    r"\b(?:r\.URL\.Query|r\.FormValue|r\.PostFormValue|r\.Header\.Get|r\.Body|"
    r"c\.Query|c\.Param|c\.Params|c\.PostForm|c\.ShouldBind|c\.BindJSON|c\.QueryParam|c\.FormValue|"
    r"req\.Get[A-Z]\w*|request\.Get[A-Z]\w*|req\.Msg\.|"
    r"io\.ReadAll|json\.NewDecoder|os\.Args|os\.Getenv)\b"
)

_GO_GUARD_RE = re.compile(
    r"\b(?:filepath\.Clean|filepath\.Rel|strings\.HasPrefix|strconv\.Atoi|strconv\.ParseInt|"
    r"regexp\.MatchString|url\.Parse|RequireAuth|AuthMiddleware|VerifyToken|CheckPermission|"
    r"jwt\.Parse|csrf|Sanitize|Validate)\b",
    re.IGNORECASE,
)

_GO_SIGNAL_WEIGHTS: dict[str, float] = {
    "go_sql_injection": 0.82,
    "go_command_injection": 0.86,
    "go_path_traversal": 0.76,
    "go_ssrf": 0.74,
    "go_template_xss": 0.65,
    "go_ssti": 0.80,
    "go_zip_slip": 0.78,
    "go_open_redirect": 0.64,
    "go_unsafe_pointer": 0.55,
    "http_route_handler": 0.35,
}


def _extract_receiver_type(raw: bytes, node: Any) -> str:
    recv = node.child_by_field_name("receiver")
    if recv is None:
        return ""
    txt = raw[recv.start_byte : recv.end_byte].decode("utf-8", errors="ignore")
    m = re.search(r"\*?([A-Za-z_][A-Za-z0-9_]*)\s*\)", txt)
    return m.group(1) if m else ""


def _extract_package_name(text: str) -> str:
    m = re.search(r"^\s*package\s+([A-Za-z_][A-Za-z0-9_]*)", text, re.MULTILINE)
    return m.group(1) if m else "main"


def parse_go_file(
    file_path: Path,
    source_root: Path,
    *,
    rel_path: str | None = None,
) -> list[SurfaceNode]:
    """Parse a Go source file into Hnuhound SurfaceNodes using tree-sitter."""
    try:
        text = file_path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return []

    if not text.strip():
        return []

    rpath = rel_path or str(file_path.relative_to(source_root)).replace("\\", "/")
    pkg = _extract_package_name(text)

    # Collect route registrations in this file: handler_name -> route_path
    route_map: dict[str, str] = {}
    for m in _GO_ROUTE_REG_RE.finditer(text):
        r_url, handler_ref = m.group(1), m.group(2)
        short = handler_ref.rsplit(".", 1)[-1]
        route_map[handler_ref] = r_url
        route_map[short] = r_url

    parsed = parse_ast_tree(text, "go")
    if parsed is None:
        return []
    tree, raw = parsed

    nodes: list[SurfaceNode] = []
    stack = [tree.root_node]
    while stack:
        node = stack.pop()
        if node.type in {"function_declaration", "method_declaration"}:
            name_node = node.child_by_field_name("name")
            if name_node is None:
                continue
            fn_name = raw[name_node.start_byte : name_node.end_byte].decode("utf-8", errors="ignore").strip()
            if not fn_name or fn_name.startswith("Test") or fn_name.startswith("Benchmark"):
                continue

            recv_type = _extract_receiver_type(raw, node) if node.type == "method_declaration" else ""
            cls_name = f"{pkg}.{recv_type}" if recv_type else pkg
            body_text = raw[node.start_byte : node.end_byte].decode("utf-8", errors="ignore")
            params_node = node.child_by_field_name("parameters")
            params_text = (
                raw[params_node.start_byte : params_node.end_byte].decode("utf-8", errors="ignore")
                if params_node is not None
                else ""
            )

            is_http_handler = bool(
                _GO_HTTP_HANDLER_PARAMS_RE.search(params_text)
                or fn_name in route_map
                or f"{recv_type}.{fn_name}" in route_map
            )
            has_user_input = bool(_GO_INPUT_SOURCE_RE.search(body_text)) or is_http_handler

            signals: list[str] = []
            if is_http_handler:
                signals.append("http_route_handler")

            # SQLi: dynamic query building without parameterized placeholder
            if _GO_SQL_SINK_RE.search(body_text) and _GO_SQL_DYNAMIC_RE.search(body_text):
                if not _GO_SQL_PARAMETERIZED_RE.search(body_text):
                    signals.append("go_sql_injection")

            is_go_arg_inj = False
            if _GO_CMD_SINK_RE.search(body_text):
                signals.append("go_command_injection")
                if _has_go_command_arg_injection(body_text):
                    is_go_arg_inj = True
                    signals.append("argument_injection")

            if _GO_PATH_SINK_RE.search(body_text) and has_user_input:
                signals.append("go_path_traversal")

            if _has_dynamic_go_ssrf(body_text) and has_user_input:
                signals.append("go_ssrf")

            if _GO_XSS_SINK_RE.search(body_text) and has_user_input:
                signals.append("go_template_xss")

            if _GO_SSTI_SINK_RE.search(body_text) and has_user_input:
                signals.append("go_ssti")

            if _GO_ZIP_SINK_RE.search(body_text):
                signals.append("go_zip_slip")

            if _GO_REDIRECT_SINK_RE.search(body_text) and has_user_input:
                signals.append("go_open_redirect")

            if _GO_UNSAFE_SINK_RE.search(body_text):
                signals.append("go_unsafe_pointer")

            # Keep nodes that have at least one vulnerability sink signal
            sink_signals = [s for s in signals if s != "http_route_handler"]
            if not sink_signals:
                continue

            has_guard = bool(_GO_GUARD_RE.search(body_text))
            # Check path traversal specific guards:
            # 1) filepath.Clean + strings.HasPrefix
            # 2) filepath.Base(x) != x or strings.ContainsAny(x, "/\")
            if "go_path_traversal" in sink_signals and (
                ("filepath.Clean" in body_text and "strings.HasPrefix" in body_text)
                or bool(re.search(r"\bfilepath\.Base\s*\([^)]+\)\s*!=", body_text))
                or bool(re.search(r'\bstrings\.ContainsAny\s*\([^,\n]+,\s*["`][^"`]*/[^"`]*["`]\)', body_text))
            ):
                has_guard = True

            # Compute Noisy-OR prior
            prod_safe = 1.0
            for s in signals:
                prod_safe *= 1.0 - _GO_SIGNAL_WEIGHTS.get(s, 0.35)
            prior = round(min(0.92, max(0.10, 1.0 - prod_safe)), 6)

            start_line = node.start_point[0] + 1
            end_line = node.end_point[0] + 1
            route = route_map.get(f"{recv_type}.{fn_name}") or route_map.get(fn_name)

            # Clear K3/K4 verdict when exposed HTTP handler flows user input straight into unguarded sink
            # or when exec.Command invokes sensitive CLIs (git/hg/ssh/tar/curl/rsync/find) with dynamic args and no `--`
            logic_verdict: dict[str, Any] = {"status": "UNPROVEN", "k4_status": "UNPROVEN"}
            if is_go_arg_inj:
                logic_verdict = {
                    "status": "VIOLATED",
                    "k4_status": "MANIFEST_VIOLATED",
                    "explicit_violations": ["go_command_arg_injection"],
                    "obligations": [
                        {
                            "signal": "argument_injection",
                            "obligation": "END_OF_OPTIONS_DELIMITER_AND_FLAG_GUARD",
                            "k3": "VIOLATED",
                        }
                    ],
                    "horn_rules_fired": ["ExplicitSafetyViolation(m) |- ManifestSafetyViolated(m)"],
                    "reason": "go_exec_sensitive_binary_missing_end_of_options",
                }
            elif is_http_handler and has_user_input and not has_guard and any(
                s in sink_signals for s in ("go_sql_injection", "go_command_injection", "go_path_traversal", "go_ssrf")
            ):
                logic_verdict = {
                    "status": "VIOLATED",
                    "k4_status": "MANIFEST_VIOLATED",
                    "explicit_violations": [f"go_ast_direct_http_to_{sink_signals[0]}"],
                    "reason": f"go_ast_direct_http_to_{sink_signals[0]}",
                }
            elif has_guard and not any(s in sink_signals for s in ("go_sql_injection", "go_command_injection", "go_ssti", "go_zip_slip")):
                logic_verdict = {
                    "status": "SATISFIED",
                    "k4_status": "SATISFIED",
                    "reason": "go_ast_guard_detected",
                }

            node_id = f"{rpath}:{cls_name}::{fn_name}:{start_line}"
            nodes.append(
                SurfaceNode(
                    node_id=node_id,
                    language="go",
                    file_path=rpath,
                    module_name=pkg,
                    line_count=max(1, end_line - start_line + 1),
                    class_name=cls_name,
                    method_name=fn_name,
                    start_line=start_line,
                    end_line=end_line,
                    signals=signals,
                    has_guard_check=has_guard,
                    prior_probability=prior,
                    snippet=body_text[:4000],
                    logic_verdict=logic_verdict,
                    context={
                        "exported": is_http_handler or fn_name[0].isupper(),
                        "route": route,
                        "go_package": pkg,
                        "go_receiver": recv_type,
                        "ast_engine": "tree-sitter-go",
                    },
                )
            )
        else:
            for ch in reversed(node.children):
                stack.append(ch)

    return nodes
