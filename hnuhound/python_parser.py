"""Buildless, zero-dependency Python frontend for Hnuhound (v2.17.0).

Uses Python's stdlib `ast.parse` paired with a fault-tolerant pre-healer so even
incomplete or PyInstaller-decompiled `.py` files produce clean CFG/AST function
nodes, decorator-aware entrypoints (FastAPI/Flask/Django/AI Agent `@tool`), and
high-SNR security signals with zero third-party dependencies.
"""

from __future__ import annotations

import ast
import hashlib
import re
from pathlib import Path
from typing import Any

from .models import SurfaceNode


def make_node_id(*parts: object) -> str:
    key = ":".join(str(x) for x in parts)
    return hashlib.sha1(key.encode("utf-8")).hexdigest()[:12]


_PY_EVAL_CALL_TOKEN_RE = re.compile(r"(?<!\.)\b(eval|exec|compile)\s*\(")
_PY_DEF_PREFIX_RE = re.compile(r"\bdef\s+$")
_PY_STR_LITERAL_ONLY_ARG_RE = re.compile(
    r"""^\s*[rRbBuU]{0,2}(?:'''[\s\S]*?'''|\"\"\"[\s\S]*?\"\"\"|'[^'\\]*(?:\\.[^'\\]*)*'|\"[^\"\\]*(?:\\.[^\"\\]*)*\")\s*\)"""
)


def has_real_python_eval_call(
    code: str,
    *,
    include_compile: bool = True,
    require_non_literal: bool = True,
) -> bool:
    """True iff `code` contains an actual `eval(...)`/`exec(...)`[/`compile(...)`] call.

    Rejects method calls (`model.eval()`), function/method definitions (`def eval(self, tokens):`),
    and pure constant string literals (`eval("1 + 1")`) when `require_non_literal=True`.
    """
    allowed = {"eval", "exec", "compile"} if include_compile else {"eval", "exec"}
    for m in _PY_EVAL_CALL_TOKEN_RE.finditer(code):
        if m.group(1) not in allowed:
            continue
        prefix = code[max(0, m.start() - 24) : m.start()]
        if _PY_DEF_PREFIX_RE.search(prefix):
            continue
        if require_non_literal:
            tail = code[m.end() : m.end() + 240]
            if _PY_STR_LITERAL_ONLY_ARG_RE.match(tail):
                continue
        return True
    return False


PYTHON_SIGNAL_RULES: tuple[tuple[str, float, re.Pattern[str]], ...] = (
    (
        "deserialization_reflect",
        26.0,
        re.compile(
            r"\b(?:pickle|cPickle|dill|cloudpickle|shelve|marshal)\.(?:loads?|Unpickler)\s*\(|"
            r"\btorch\.load\s*\(|"
            r"\bjoblib\.load\s*\(|"
            r"\b(?:numpy|np)\.load\s*\(|"
            r"\bjsonpickle\.decode\s*\(|"
            r"\byaml\.(?:unsafe_load|full_load|load)\s*\("
        ),
    ),
    (
        "command_exec",
        26.0,
        re.compile(
            r"\bos\.(?:system|popen|exec[lv]p?e?|spawn[lv]p?e?)\s*\(|"
            r"\bsubprocess\.(?:Popen|run|call|check_call|check_output|getoutput|getstatusoutput)\s*\("
        ),
    ),
    (
        "code_eval",
        25.0,
        re.compile(r"(?<!\.)\b(?:eval|exec|compile)\s*\("),
    ),
    (
        "template_ssti",
        24.0,
        re.compile(
            r"\b(?:render_template_string|jinja2\.Template|mako\.template\.Template|"
            r"tornado\.template\.Template|django\.template\.Template|PageTemplate|Template)\s*\(|"
            r"\.from_string\s*\("
        ),
    ),
    (
        "sql_query",
        22.0,
        re.compile(
            r"\.execute\s*\(|"
            r"\.(?:raw|extra)\s*\(|"
            r"\b(?:RawSQL|sqlalchemy\.text|text)\s*\("
        ),
    ),
    (
        "dynamic_attr_pollution",
        22.0,
        re.compile(
            r"\bsetattr\s*\(|\.__dict__\s*\[|\bgetattr\s*\("
        ),
    ),
    (
        "path_file_zip",
        19.0,
        re.compile(
            r"\b(?:open|os\.remove|os\.unlink|shutil\.(?:copy|move|rmtree|unpack_archive)|"
            r"zipfile\.ZipFile|tarfile\.open|send_file|FileResponse)\s*\("
        ),
    ),
    (
        "ssrf_xxe_network",
        19.0,
        re.compile(
            r"\b(?:requests\.(?:get|post|put|delete|head|patch|request)|urllib\.request\.urlopen|"
            r"httpx\.(?:get|post|put|delete|request|AsyncClient)|aiohttp\.ClientSession|"
            r"flask\.redirect|HttpResponseRedirect|RedirectResponse|"
            r"xml\.etree\.ElementTree\.(?:parse|fromstring)|lxml\.etree\.(?:parse|fromstring))\b"
        ),
    ),
    (
        "access_control_gate",
        14.0,
        re.compile(
            r"\b(?:Depends|login_required|permission_required|user_passes_test|"
            r"require_auth|verify_token|check_permission|is_authenticated|is_admin)\b"
        ),
    ),
    (
        "argument_injection",
        24.0,
        re.compile(
            r"\b(?:subprocess\.(?:Popen|run|call|check_call|check_output)|os\.(?:execv|execve|execvp|execvpe|spawnv|spawnve|spawnvp|spawnvpe)|(?:asyncio\.)?create_subprocess_exec)\s*\(\s*(?:\*\s*[\(\[]\s*|\[\s*)?(?:['\"](?:[^'\"]*[/\\])?(?:git|g?tar|bsdtar|rsync|scp|ssh|sftp|curl|wget|zip|7z[ar]?|g?find)(?:\.exe)?['\"]|(?:GIT|TAR|RSYNC|SCP|SSH|SFTP|CURL|WGET|FIND)_(?:BIN|CMD|EXE|PATH)\b|(?:git|tar|rsync|scp|ssh|sftp|curl|wget|find)_(?:bin|cmd|exe|path)\b)|"
            r"\bgit\.(?:clone|fetch|pull|push|ls_remote|archive|remote)\s*\("
        ),
    ),
)

PYTHON_GUARD_CHECK_RE = re.compile(
    r"\b(?:isinstance\s*\([^)]*(?:int|float|bool|UUID)|"
    r"SafeLoader|CSafeLoader|weights_only\s*=\s*True|"
    r"ImmutableSandboxedEnvironment|SandboxedEnvironment|"
    r"check_unsafe_options|check_unsafe_protocols|"
    r"shlex\.quote|markupsafe\.escape|html\.escape|"
    r"os\.path\.realpath|os\.path\.commonpath|Path\([^)]*\)\.resolve|"
    r"BaseModel|Field\s*\(|verify_token|login_required|permission_required|check_permission)\b"
)

_PY_WEB_ENTRY_DECORATOR_RE = re.compile(
    r"@\s*(?:[A-Za-z_][\w.]*\.)?(?:route|get|post|put|delete|patch|api_view|websocket|tool|mcp\.tool|action)\b"
)
_PY_AUTH_DECORATOR_RE = re.compile(
    r"@\s*(?:[A-Za-z_][\w.]*\.)?(?:login_required|permission_required|user_passes_test|requires_auth|admin_required)\b|"
    r"\bDepends\s*\(\s*[A-Za-z_]\w*(?:auth|token|user|perm|admin|verify)\w*\s*\)",
    re.IGNORECASE,
)


def _heal_python_source(source: str, max_fixes: int = 12) -> tuple[ast.Module | None, int]:
    """Fault-tolerant pre-healer for incomplete or decompiled Python files.

    Attempts `ast.parse`; on `SyntaxError`, replaces the broken line (preserving
    its indentation) with `pass  # __hnuhound_healed__` and retries up to
    `max_fixes` times.
    """
    lines = source.splitlines()
    healed = 0
    for _ in range(max_fixes + 1):
        candidate = "\n".join(lines)
        try:
            return ast.parse(candidate), healed
        except SyntaxError as exc:
            lineno = exc.lineno
            if not lineno or lineno < 1 or lineno > len(lines) or healed >= max_fixes:
                return None, healed
            raw = lines[lineno - 1]
            indent = raw[: len(raw) - len(raw.lstrip(" \t"))]
            # If the broken line ends a block header like `if x:`, keep it as `if True:`
            stripped = raw.strip()
            if stripped.endswith(":"):
                lines[lineno - 1] = f"{indent}if True:  # __hnuhound_healed__"
            else:
                lines[lineno - 1] = f"{indent}pass  # __hnuhound_healed__"
            healed += 1
    return None, healed


def _filter_python_signals(code: str, *, active_signal_mask: int | None = None) -> list[str]:
    """Extract high-SNR Python signals with safe-idiom filtering."""
    signals: list[str] = []
    for idx, (name, _weight, pat) in enumerate(PYTHON_SIGNAL_RULES):
        if active_signal_mask is not None and not (active_signal_mask & (1 << idx)):
            continue
        if not pat.search(code):
            continue
        if name == "deserialization_reflect":
            # Exclude safe `yaml.load(..., Loader=SafeLoader)` and `torch.load(..., weights_only=True)` if they are the only matches
            has_pickle = bool(re.search(r"\b(?:pickle|cPickle|dill|cloudpickle|shelve|marshal)\.(?:loads?|Unpickler)\s*\(", code))
            has_unsafe_yaml = bool(
                re.search(r"\byaml\.(?:unsafe_load|full_load|load)\s*\(", code)
                and not re.search(r"\b(?:SafeLoader|CSafeLoader)\b", code)
            )
            has_unsafe_torch = bool(
                re.search(r"\btorch\.load\s*\(", code)
                and not re.search(r"\bweights_only\s*=\s*True\b", code)
            )
            if not (has_pickle or has_unsafe_yaml or has_unsafe_torch):
                continue
        elif name == "command_exec":
            # `subprocess.run(["ls", arg])` without shell=True and with literal argv[0] is safe from shell injection
            has_os_cmd = bool(re.search(r"\bos\.(?:system|popen|exec[lv]p?e?|spawn[lv]p?e?)\s*\(", code))
            has_shell_true = bool(re.search(r"\bshell\s*=\s*True\b", code))
            has_dynamic_subproc_cmd = bool(
                re.search(
                    r"\bsubprocess\.(?:Popen|run|call|check_call|check_output|getoutput|getstatusoutput)\s*\(\s*(?!\[\s*['\"])[A-Za-z_]",
                    code,
                )
            )
            if not (has_os_cmd or has_shell_true or has_dynamic_subproc_cmd):
                continue
        elif name == "code_eval":
            # Exclude method declarations `def eval(self, ...)` and pure literal `eval("1+1")`
            if not has_real_python_eval_call(code, include_compile=True, require_non_literal=True):
                continue
        elif name == "template_ssti":
            # Ensure `.from_string(` belongs to a template/environment context rather than unrelated deserializers
            if not re.search(
                r"\b(?:render_template_string|jinja2|Environment|SandboxedEnvironment|Template|template|render)\b",
                code,
                re.IGNORECASE,
            ):
                continue
        elif name == "argument_injection":
            # Exclude read-only `git.remote(...)` non-URL subcommands and OpenSSH `-G` dry-run config dumps
            non_remote_matches = list(
                re.finditer(
                    r"\b(?:subprocess\.(?:Popen|run|call|check_call|check_output)|os\.(?:execv|execve|execvp|execvpe|spawnv|spawnve|spawnvp|spawnvpe)|(?:asyncio\.)?create_subprocess_exec)\s*\(\s*(?:\*\s*[\(\[]\s*|\[\s*)?(?:['\"](?:[^'\"]*[/\\])?(?:git|g?tar|bsdtar|rsync|scp|ssh|sftp|curl|wget|zip|7z[ar]?|g?find)(?:\.exe)?['\"]|(?:GIT|TAR|RSYNC|SCP|SSH|SFTP|CURL|WGET|FIND)_(?:BIN|CMD|EXE|PATH)\b|(?:git|tar|rsync|scp|ssh|sftp|curl|wget|find)_(?:bin|cmd|exe|path)\b)",
                    code,
                )
            )
            has_active_cli_sink = False
            for m_cli in non_remote_matches:
                window = code[m_cli.start() : m_cli.end() + 180]
                if re.search(r"['\"](?:[^'\"]*[/\\])?ssh(?:\.exe)?['\"]|\bSSH_(?:BIN|CMD|EXE|PATH)\b|\bssh_(?:bin|cmd|exe|path)\b", m_cli.group(0)):
                    if re.search(r"['\"]-G['\"]", window):
                        continue
                has_active_cli_sink = True
                break
            has_git_wrapper = bool(re.search(r"\bgit\.(?:clone|fetch|pull|push|ls_remote|archive)\s*\(", code))
            has_url_remote = bool(
                re.search(r"\bgit\.remote\s*\(", code)
                and (
                    re.search(r"\bgit\.remote\s*\(\s*['\"](?:add|set-url)['\"]", code)
                    or re.search(r"\bscmd\s*=\s*['\"](?:add|set-url)['\"]", code)
                )
            )
            if not (has_active_cli_sink or has_git_wrapper or has_url_remote):
                continue
        signals.append(name)
    return signals


_PY_PROTOCOL_HOOK_DUNDERS: frozenset[str] = frozenset(
    {
        "__setstate__", "__getstate__", "__reduce__", "__reduce_ex__",
        "__repr__", "__str__", "__hash__", "__del__", "__sizeof__",
        "__copy__", "__deepcopy__", "__dir__",
    }
)


def _extract_module_exports(tree: ast.Module) -> set[str] | None:
    """Return static `__all__` symbol set if explicitly defined with string literals, else `None`."""
    exports: set[str] | None = None
    for stmt in tree.body:
        if isinstance(stmt, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
            tgts = (
                stmt.targets if isinstance(stmt, ast.Assign)
                else ([stmt.target] if getattr(stmt, "target", None) is not None else [])
            )
            if any(isinstance(t, ast.Name) and t.id == "__all__" for t in tgts):
                val = stmt.value
                if isinstance(val, (ast.List, ast.Tuple, ast.Set)) and all(
                    isinstance(e, ast.Constant) and isinstance(e.value, str) for e in val.elts
                ):
                    if exports is None:
                        exports = set()
                    exports.update(e.value for e in val.elts if isinstance(e, ast.Constant) and isinstance(e.value, str))
                else:
                    return None
    return exports


def parse_python_file(
    file_path: Path,
    source_root: Path,
    *,
    rel_path: str | None = None,
    active_signal_mask: int | None = None,
) -> list[SurfaceNode]:
    """Parse a Python source file into SurfaceNodes using stdlib `ast` + pre-healer."""
    try:
        raw_text = file_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    if not raw_text.strip():
        return []

    rel = rel_path or file_path.relative_to(source_root).as_posix()
    lines = raw_text.splitlines()
    mod_name = file_path.stem
    tree, healed_lines = _heal_python_source(raw_text)
    if tree is None:
        return []

    exports = _extract_module_exports(tree)
    nodes: list[SurfaceNode] = []

    def _emit_func(
        fn_node: ast.FunctionDef | ast.AsyncFunctionDef,
        class_name: str,
    ) -> None:
        start_ln = fn_node.lineno
        if fn_node.decorator_list:
            start_ln = min(start_ln, min(d.lineno for d in fn_node.decorator_list))
        end_ln = getattr(fn_node, "end_lineno", None) or start_ln
        snippet_lines = lines[max(0, start_ln - 1) : min(len(lines), end_ln)]
        code = "\n".join(snippet_lines)
        signals = _filter_python_signals(code, active_signal_mask=active_signal_mask)
        if not signals:
            return

        has_guard = bool(PYTHON_GUARD_CHECK_RE.search(code))
        is_web_entry = bool(_PY_WEB_ENTRY_DECORATOR_RE.search(code))
        has_auth_decorator = bool(_PY_AUTH_DECORATOR_RE.search(code))
        if fn_node.name in _PY_PROTOCOL_HOOK_DUNDERS:
            is_exported = False
        elif class_name:
            cls_exported = (not class_name.startswith("_")) and (exports is None or class_name in exports)
            meth_public = (not fn_node.name.startswith("_")) or fn_node.name in {"__init__", "__new__", "__call__"}
            is_exported = cls_exported and meth_public
        else:
            is_exported = (not fn_node.name.startswith("_")) and (exports is None or fn_node.name in exports)
        if has_auth_decorator:
            has_guard = True
            if "access_control_gate" not in signals:
                signals.append("access_control_gate")

        ctx: dict[str, Any] = {
            "is_async": isinstance(fn_node, ast.AsyncFunctionDef),
            "is_web_entry": is_web_entry,
            "exported": is_web_entry or is_exported,
            "entry_scope": "APP_REACHABLE" if is_web_entry else ("PACKAGE_EXPORT_REACHABLE" if is_exported else "INTERNAL"),
            "healed_syntax_lines": healed_lines,
        }
        if fn_node.decorator_list:
            ctx["decorators"] = [
                ast.unparse(d) if hasattr(ast, "unparse") else ""
                for d in fn_node.decorator_list[:5]
            ]

        formatted_snippet = "\n".join(
            f"{ln:5d}: {text}"
            for ln, text in enumerate(snippet_lines, start=start_ln)
        )
        cls_label = class_name or mod_name
        nodes.append(
            SurfaceNode(
                node_id=make_node_id("python", rel, cls_label, fn_node.name, start_ln),
                language="python",
                file_path=rel,
                module_name=mod_name,
                class_name=cls_label,
                method_name=fn_node.name,
                start_line=start_ln,
                end_line=end_ln,
                line_count=max(1, end_ln - start_ln + 1),
                signals=signals,
                has_guard_check=has_guard,
                context=ctx,
                snippet=formatted_snippet,
            )
        )

    top_level_lines: list[int] = []
    for stmt in tree.body:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            _emit_func(stmt, "")
        elif isinstance(stmt, ast.ClassDef):
            for item in stmt.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    _emit_func(item, stmt.name)
        else:
            s_ln = getattr(stmt, "lineno", None)
            e_ln = getattr(stmt, "end_lineno", s_ln)
            if s_ln and e_ln:
                top_level_lines.extend(range(s_ln, e_ln + 1))

    # Synthesize `__module_init__` (\Gamma_0) when top-level script carries risky signals
    if top_level_lines:
        tl_set = sorted(set(top_level_lines))
        tl_code = "\n".join(lines[i - 1] for i in tl_set if 1 <= i <= len(lines))
        tl_signals = _filter_python_signals(tl_code, active_signal_mask=active_signal_mask)
        if tl_signals:
            s_ln, e_ln = tl_set[0], tl_set[-1]
            formatted = "\n".join(f"{i:5d}: {lines[i - 1]}" for i in tl_set if 1 <= i <= len(lines))
            nodes.append(
                SurfaceNode(
                    node_id=make_node_id("python", rel, mod_name, "__module_init__", s_ln),
                    language="python",
                    file_path=rel,
                    module_name=mod_name,
                    class_name=mod_name,
                    method_name="__module_init__",
                    start_line=s_ln,
                    end_line=e_ln,
                    line_count=len(tl_set),
                    signals=tl_signals,
                    has_guard_check=bool(PYTHON_GUARD_CHECK_RE.search(tl_code)),
                    context={
                        "is_module_init": True,
                        "exported": True,
                        "entry_scope": "PACKAGE_EXPORT_REACHABLE",
                        "healed_syntax_lines": healed_lines,
                    },
                    snippet=formatted,
                )
            )

    return nodes
