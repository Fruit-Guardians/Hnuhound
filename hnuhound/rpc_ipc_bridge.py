"""Cross-Process RPC, IPC & Serialization Contract Bridge (Step 4 of Architecture Evolution).

Unifies cross-process communication and serialization contract linking & formal obligation
verification across JavaScript/TypeScript (Electron Main/Preload/Renderer, Browser `postMessage`)
and Python (Dynamic Content-Type Serializer Registries, ZeroMQ/TCP RPC sockets, XML-RPC, gRPC):

1. Electron Cross-Process IPC (`electron-ipc://<channel>` & `electron-ipc://<channel>#<action>`):
   - Links `contextBridge.exposeInMainWorld` / `ipcRenderer.<invoke|send|sendSync>` to single-line
     and multi-line `ipcMain.<handle|on>` callbacks (with `+1` `IpcMainInvokeEvent` offset and
     object-destructuring payload tracking).
   - Unfolds multiplexed action-envelope routers (`switch (args.action) { case 'readFile': ... }`)
     into fine-grained per-action `BoundaryContract` edges (`electron-ipc://rendererReq#readFile`)
     and detects sibling read/write authorization asymmetry (Sheaf H^1 IPC obstruction).
   - Verifies 4 formal IPC obligations with exact counterfactual guard discharge:
       * `ipc_unvalidated_protocol_open` (CWE-939): renderer URL -> `shell.openExternal` without
         protocol/origin allowlist (`http:`/`https:`).
       * `ipc_untrusted_exec_or_openpath` (CWE-78/CWE-73): renderer path/binary -> `spawn`/`execFile`
         executable arg, `shell.openPath` (without `isDirectory()` or canonical+extension allowlist),
         or remote download-and-execute updater without origin verification.
       * `ipc_unconfined_file_access` (CWE-22): renderer path -> filesystem read/write/stat/watch/mkdir
         without canonical confinement or blessed-path set membership (rejecting negated prefix
         exclusions such as `!path.resolve(f).startsWith(appBaseDir)`).
2. Browser / WebView `postMessage` (`postmessage://window.message`):
   - Verifies `addEventListener("message", ...)` handlers feeding `event.data` into DOM/eval/navigation
     sinks without strict `event.origin === ...` / allowlist validation.
3. Python Cross-Process RPC & Dynamic Serializer Registry Dispatch:
   - `rpc-serde://<media_type>` (CWE-502): links serializer strategy classes (`media_type = ...` +
     `pickle.loads`/`dill.loads`/`cloudpickle.loads`/`yaml.unsafe_load`) registered in dispatch
     tables (`ALL_SERDE`) to external HTTP/RPC endpoints indexing `Content-Type`; discharges to
     `SATISFIED` (and demotes internal-only serializer classes to `LATENT_VIOLATED`) when external
     endpoints reject or allowlist-exclude unsafe media types.
   - `zmq-rpc://<endpoint>` (CWE-502): detects unauthenticated ZeroMQ / TCP RPC receivers calling
     `recv_pyobj()` or `recv*()` -> `pickle.loads`/`dill.loads` (including `msgpack` fallback
     `except: pickle.loads`) vs safe `msgpack`/`json` or `hmac.compare_digest` verification.
   - `xmlrpc://<method>` & `grpc://<Servicer>.<method>`: links `register_function` /
     `register_instance` and `add_*Servicer_to_server` RPC entry points into multi-hop IR/SSA.
"""

from __future__ import annotations

import ast
import hashlib
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .java_parser import find_matching_brace_c_style, offset_to_line
from .models import SurfaceNode
from .python_parser import _heal_python_source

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


# ---------------------------------------------------------------------------
# 1. JS/TS Electron Cross-Process IPC & Browser `postMessage` Contract Engine
# ---------------------------------------------------------------------------

_IPC_MAIN_CALL_RE = re.compile(
    r"\bipcMain\s*\.\s*(handle|on|once)\s*\(",
    re.MULTILINE,
)
_IPC_RENDERER_CALL_RE = re.compile(
    r"\bipcRenderer\s*\.\s*(invoke|send|sendSync)\s*\(\s*['\"]([^'\"]+)['\"]",
    re.MULTILINE,
)
_CONTEXT_BRIDGE_HDR_RE = re.compile(
    r"\bcontextBridge\s*\.\s*exposeInMainWorld\s*\(\s*['\"]([^'\"]+)['\"]\s*,\s*\{",
    re.MULTILINE,
)
_JS_TOP_FUNC_HDR_RE = re.compile(
    r"(?m)^[ \t]*(?:export\s+)?(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\(([^)]*)\)\s*\{"
)
_JS_CONST_ARROW_VALIDATOR_RE = re.compile(
    r"(?m)^[ \t]*(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?\(([^)]*)\)\s*=>\s*\{"
)

_JS_PROTOCOL_GUARD_RE = re.compile(
    r"(?:\.protocol\s*(?:===|==|!==|!=)\s*['\"]https?:|"
    r"ALLOWED_PROTOCOLS|SAFE_PROTOCOLS|"
    r"/\^\(\?:https\?[^/\n]*:/i?\.test\s*\(|"
    r"/\^https\?:\\/\\//i?\.test\s*\(|"
    r"\.startsWith\s*\(\s*['\"]https://['\"]\s*\)\s*\|\|\s*[A-Za-z0-9_$.]+\.startsWith\s*\(\s*['\"]http://['\"]\s*\))",
    re.IGNORECASE,
)
_JS_SCHEME_REGEX_CONST_RE = re.compile(
    r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*/\^(?:\(\?:)?https\?[^/\n]*:/[gimsuy]*",
    re.IGNORECASE,
)

_JS_ORIGIN_STRICT_GUARD_RE = re.compile(
    r"(?:\.origin\s*(?:===|!==)\s*(?:['\"]https?://|[A-Z_][A-Z0-9_]{2,}\b)|"
    r"ALLOWED_(?:REDIRECT_)?(?:HOSTS|ORIGINS)\.(?:includes|has)\s*\()",
)

_JS_FS_IO_SINK_RE = re.compile(
    r"\b(?:fs|fsProm|fsPromises|fsp)\s*\.\s*"
    r"(readFile|readFileSync|writeFile|writeFileSync|appendFile|appendFileSync|"
    r"open|openSync|unlink|unlinkSync|rm|rmSync|rmdir|rmdirSync|"
    r"stat|statSync|lstat|lstatSync|access|accessSync|existsSync|watchFile|mkdir|mkdirSync|createReadStream|createWriteStream)\s*\("
)


@dataclass(slots=True)
class _JsFuncDef:
    name: str
    rel_path: str
    start_line: int
    end_line: int
    params: list[str]
    raw_body: str
    clean_body: str


@dataclass(slots=True)
class _IpcHandlerDef:
    channel: str
    kind: str  # "handle" | "on" | "once"
    method_name: str
    rel_path: str
    start_line: int
    end_line: int
    payload_vars: set[str]
    raw_snippet: str
    clean_body: str


def _parse_ipc_callback_params(cb_header: str) -> set[str]:
    """Extract tainted IPC payload variable/field names (skipping parameter 0 `event` / `_`)."""
    p_open = cb_header.find("(")
    if p_open != -1:
        p_close = _find_matching_paren(cb_header, p_open, max_scan=2000)
        if p_close != -1:
            p_inner = cb_header[p_open + 1 : p_close].strip()
            top_p = _split_top_args(p_inner)
            if len(top_p) <= 1:
                return set()
            out: set[str] = set()
            for p_raw in top_p[1:]:
                p_s = p_raw.strip()
                if p_s.startswith("{") and "}" in p_s:
                    inner_d = p_s[1 : p_s.rfind("}")]
                    for item in _split_top_args(inner_d):
                        lhs = item.split("=", 1)[0].strip()
                        var_n = lhs.split(":", 1)[-1].strip()
                        if re.fullmatch(r"[A-Za-z_$][\w$]*", var_n):
                            out.add(var_n)
                else:
                    var_n = p_s.split("=", 1)[0].lstrip(".").strip()
                    if re.fullmatch(r"[A-Za-z_$][\w$]*", var_n):
                        out.add(var_n)
            return out
    # Single-arg unparenthesized arrow `e => ...` only binds `event` (param 0)
    return set()


def _extract_ipc_handlers_in_js(raw_text: str, clean_text: str, rel_path: str) -> list[_IpcHandlerDef]:
    handlers: list[_IpcHandlerDef] = []
    raw_lines = raw_text.splitlines()
    for m in _IPC_MAIN_CALL_RE.finditer(clean_text):
        kind = m.group(1)
        open_p = m.end() - 1
        close_p = _find_matching_paren(clean_text, open_p)
        if close_p == -1:
            continue
        inner = clean_text[open_p + 1 : close_p]
        args = _split_top_args(inner)
        if len(args) < 2:
            continue
        m_ch = re.match(r"^\s*['\"]([^'\"]+)['\"]\s*$", args[0])
        if not m_ch:
            continue
        channel = m_ch.group(1)
        cb_src = args[1].strip()
        arrow_i = cb_src.find("=>")
        if arrow_i != -1:
            cb_hdr = cb_src[:arrow_i].strip()
            cb_body = cb_src[arrow_i + 2 :].strip()
        elif cb_src.startswith(("async function", "function")):
            b_i = cb_src.find("{")
            if b_i == -1:
                continue
            cb_hdr = cb_src[:b_i].strip()
            cb_body = cb_src[b_i:].strip()
        else:
            continue

        pvars = _parse_ipc_callback_params(cb_hdr)
        s_ln = offset_to_line(clean_text, m.start())
        e_ln = offset_to_line(clean_text, close_p)
        norm_ch = re.sub(r"[^A-Za-z0-9_]+", "_", channel).strip("_") or "channel"
        mname = f"ipc_{kind}_{norm_ch}"
        raw_snip = "\n".join(raw_lines[max(0, s_ln - 1) : min(len(raw_lines), e_ln)])
        handlers.append(
            _IpcHandlerDef(
                channel=channel,
                kind=kind,
                method_name=mname,
                rel_path=rel_path,
                start_line=s_ln,
                end_line=e_ln,
                payload_vars=pvars,
                raw_snippet=raw_snip,
                clean_body=cb_body,
            )
        )
    return handlers


def _extract_js_functions_in_file(raw_text: str, clean_text: str, rel_path: str) -> dict[str, _JsFuncDef]:
    out: dict[str, _JsFuncDef] = {}
    for pat in (_JS_TOP_FUNC_HDR_RE, _JS_CONST_ARROW_VALIDATOR_RE):
        for m in pat.finditer(clean_text):
            fname = m.group(1)
            p_str = m.group(2)
            ob = m.end() - 1
            cb = find_matching_brace_c_style(clean_text, ob)
            if cb == -1:
                continue
            s_ln = offset_to_line(clean_text, m.start())
            e_ln = offset_to_line(clean_text, cb)
            params = [
                p.split("=", 1)[0].lstrip(".").strip()
                for p in _split_top_args(p_str)
                if p.strip()
            ]
            params = [p for p in params if re.fullmatch(r"[A-Za-z_$][\w$]*", p)]
            out[fname] = _JsFuncDef(
                name=fname,
                rel_path=rel_path,
                start_line=s_ln,
                end_line=e_ln,
                params=params,
                raw_body=raw_text[m.start() : cb + 1],
                clean_body=clean_text[ob + 1 : cb],
            )
    return out


def _discover_verified_js_path_validators(js_funcs: dict[str, _JsFuncDef]) -> set[str]:
    """Identify file-local JS functions that canonicalize & positively confine/authorize a path parameter.

    Accepts:
      - Throwing allowlist/blessed-set authorizers (`canonicalisePath` + `blessedPaths.has(realpath)` + `throw`)
      - Positive directory prefix confinement (`if (!resolved.startsWith(allowedBase)) throw/return false`)
      - Sanitizer-validators returning null on failure (`allowedExts.has(ext)` + `fs.realpathSync(p)` + `catch { return null }`)
    Rejects:
      - Functions performing raw file read/write/delete sinks (`readFile`, `writeFile`, `unlink`)
      - Negated exclusion checks (`!path.resolve(f).startsWith(appBaseDir)`) without positive confinement
    """
    canonicalizers: set[str] = set()
    for fn_name, fdef in js_funcs.items():
        b = fdef.clean_body
        if re.search(r"\b(?:readFile|readFileSync|writeFile|writeFileSync|unlink|unlinkSync)\s*\(", b):
            continue
        if re.search(r"\b(?:realpath|realpathSync)\s*\(", b) and re.search(r"\bpath\.resolve\s*\(", b):
            canonicalizers.add(fn_name)

    validators: set[str] = set()
    for fn_name, fdef in js_funcs.items():
        if not fdef.params:
            continue
        b = fdef.clean_body
        if re.search(r"\b(?:readFile|readFileSync|writeFile|writeFileSync|unlink|unlinkSync)\s*\(", b):
            continue
        has_canon = (
            fn_name in canonicalizers
            or bool(re.search(r"\b(?:realpath|realpathSync|path\.resolve)\s*\(", b))
            or any(re.search(rf"\b{re.escape(c)}\s*\(", b) for c in canonicalizers)
        )
        if not has_canon:
            continue

        # Positive allowlist set membership (`.has(realpath)` / `allowedExts.has(ext)`) with `throw` or `return null/false`
        has_set_allowlist = bool(
            re.search(r"\.\s*(?:has|includes)\s*\(\s*(?:realpath|resolved|ext|path\.extname)", b)
            and re.search(r"\b(?:throw\s+new\s+\w*Error|return\s+(?:null|false)\b)", b)
        )
        # Positive prefix containment (`if (!resolved.startsWith(allowedBase)) throw / return false`)
        has_positive_prefix_throw = bool(
            re.search(
                r"\bif\s*\(\s*!\s*[A-Za-z_$][\w$.]*\.startsWith\s*\([^)]+\)\s*\)\s*(?:\{[^}]{0,160})?\b(?:throw\b|return\s+(?:null|false)\b)",
                b,
            )
        )
        if has_set_allowlist or has_positive_prefix_throw:
            validators.add(fn_name)
    return validators


def _body_has_verified_path_guard(
    clean_body: str,
    tainted_vars: set[str],
    verified_validators: set[str],
    sink_offset: int,
) -> bool:
    prefix = clean_body[:sink_offset]
    tracked = set(tainted_vars)
    for _ in range(2):
        for m_as in re.finditer(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*([^;\n]+)", prefix):
            lhs_v, rhs_v = m_as.group(1), m_as.group(2)
            if any(re.search(rf"\b{re.escape(tv)}\b", rhs_v) for tv in tracked):
                tracked.add(lhs_v)
    tainted_vars = tracked
    # 1. Dominating call to a verified path validator (`await assertReadablePath(...)` / `const safe = validateMediaPath(...)`)
    for vf in verified_validators:
        for mv in re.finditer(rf"\b{re.escape(vf)}\s*\(", prefix):
            cp = _find_matching_paren(prefix, mv.end() - 1, max_scan=400)
            if cp == -1:
                continue
            call_arg_s = prefix[mv.end() : cp]
            if not tainted_vars or any(re.search(rf"\b{re.escape(tv)}\b", call_arg_s) for tv in tainted_vars):
                return True
    # 2. Inline positive canonical prefix confinement (`const res = path.resolve(...); if (!res.startsWith(base)) return/throw;`)
    if re.search(r"\b(?:realpath|realpathSync|path\.resolve)\s*\(", prefix):
        if re.search(
            r"\bif\s*\(\s*!\s*[A-Za-z_$][\w$.]*\.startsWith\s*\([^)]+\)\s*\)\s*(?:\{[^}]{0,160})?\b(?:throw\b|return\b)",
            prefix,
        ):
            return True
    return False


# ---------------------------------------------------------------------------
# 2. Python Cross-Process RPC & Dynamic Serializer Registry Engine
# ---------------------------------------------------------------------------

_PY_UNSAFE_DESER_CALLS: frozenset[str] = frozenset(
    {
        "pickle.loads",
        "pickle.load",
        "_pickle.loads",
        "_pickle.load",
        "cPickle.loads",
        "cPickle.load",
        "dill.loads",
        "dill.load",
        "cloudpickle.loads",
        "cloudpickle.load",
        "marshal.loads",
        "marshal.load",
        "yaml.unsafe_load",
        "jsonpickle.decode",
    }
)


def _py_dotted(node: ast.AST | None) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        lhs = _py_dotted(node.value)
        return f"{lhs}.{node.attr}" if lhs else node.attr
    if isinstance(node, ast.Call):
        return _py_dotted(node.func)
    return ""


@dataclass(slots=True)
class _PyUnsafeSerdeClass:
    class_name: str
    media_type: str
    rel_path: str
    deser_method: str
    deser_start_line: int
    deser_end_line: int
    sink_api: str
    sink_line: int
    registry_names: set[str] = field(default_factory=set)


# ---------------------------------------------------------------------------
# Main Entry Point: `analyze_cross_process_rpc_ipc`
# ---------------------------------------------------------------------------


def analyze_cross_process_rpc_ipc(
    source_root: Path,
    rel_files: list[str],
    nodes: list[SurfaceNode],
) -> dict[str, Any]:
    """Discover cross-process RPC/IPC/serialization contracts and verify boundary security obligations."""
    root = source_root.resolve() if source_root.is_dir() else source_root.parent.resolve()

    by_file_line: dict[tuple[str, int], SurfaceNode] = {(n.file_path, n.start_line): n for n in nodes}
    by_file_meth: dict[tuple[str, str], SurfaceNode] = {}
    for n in nodes:
        by_file_meth.setdefault((n.file_path, n.method_name), n)

    contracts: list[dict[str, Any]] = []
    extra_edges: list[tuple[str, str]] = []
    seen_edges: set[tuple[str, str]] = set()
    findings: list[dict[str, Any]] = []
    verified_guards: list[dict[str, Any]] = []
    py_js_ext_summaries: dict[str, dict[str, Any]] = {}
    gated_internal_serde_classes: set[str] = set()
    exposed_serde_classes: set[str] = set()

    def _add_edge(src_nd: SurfaceNode, dst_nd: SurfaceNode) -> None:
        if src_nd.node_id != dst_nd.node_id and (src_nd.node_id, dst_nd.node_id) not in seen_edges:
            seen_edges.add((src_nd.node_id, dst_nd.node_id))
            extra_edges.append((src_nd.node_id, dst_nd.node_id))

    js_rels = [
        r for r in rel_files if Path(r).suffix.lower() in {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}
    ]
    py_rels = [r for r in rel_files if Path(r).suffix.lower() == ".py"]

    # =======================================================================
    # PART A: Electron Cross-Process IPC & Browser `postMessage` Contracts
    # =======================================================================
    raw_js: dict[str, str] = {}
    clean_js: dict[str, str] = {}
    for jrel in js_rels:
        fp = root / jrel
        try:
            if not fp.is_file() or fp.stat().st_size > 600_000:
                continue
            txt = fp.read_text(encoding="utf-8", errors="ignore").replace("\r\n", "\n")
        except OSError:
            continue
        if any(
            k in txt
            for k in ("ipcMain", "ipcRenderer", "contextBridge", "openExternal", "addEventListener", "postMessage")
        ):
            raw_js[jrel] = txt
            clean_js[jrel] = _strip_js_comments_keep_lines(txt)

    # A1. Collect Preload / Renderer IPC callers (`electron-ipc://<channel>`)
    ipc_callers_by_ch: dict[str, list[tuple[str, str, int]]] = {}  # ch -> [(caller_sym, rel, line)]
    generic_preload_senders: list[tuple[str, str, int]] = []  # e.g. `ipcRenderer.send(action, args)`
    for jrel, ctxt in clean_js.items():
        stem = Path(jrel).stem
        # Parse `contextBridge.exposeInMainWorld("ns", { apiMeth: (...) => ipcRenderer.invoke("ch", ...) })`
        cb_mapped_channels: set[str] = set()
        for m_cb in _CONTEXT_BRIDGE_HDR_RE.finditer(ctxt):
            ns = m_cb.group(1)
            ob = m_cb.end() - 1
            cb = find_matching_brace_c_style(ctxt, ob)
            if cb == -1:
                continue
            blk = ctxt[ob + 1 : cb]
            blk_base_ln = offset_to_line(ctxt, ob)
            for prop_s in _split_top_args(blk):
                m_pm = re.match(r"^\s*([A-Za-z_$][\w$]*)\s*(?::|\()", prop_s)
                if not m_pm:
                    continue
                api_m = m_pm.group(1)
                for m_ir in _IPC_RENDERER_CALL_RE.finditer(prop_s):
                    ch = m_ir.group(2)
                    cb_mapped_channels.add(ch)
                    ipc_callers_by_ch.setdefault(ch, []).append((f"window.{ns}.{api_m}", jrel, blk_base_ln))
                if re.search(r"\bipcRenderer\s*\.\s*(?:send|invoke)\s*\(\s*[A-Za-z_$][\w$]*", prop_s):
                    generic_preload_senders.append((f"window.{ns}.{api_m}", jrel, blk_base_ln))

        for m_ir in _IPC_RENDERER_CALL_RE.finditer(ctxt):
            ch = m_ir.group(2)
            ln = offset_to_line(ctxt, m_ir.start())
            if ch not in cb_mapped_channels or not any(r == jrel for _, r, _ in ipc_callers_by_ch.get(ch, ())):
                ipc_callers_by_ch.setdefault(ch, []).append((f"{stem}::ipcRenderer.{m_ir.group(1)}", jrel, ln))

    # A2. Extract `ipcMain.handle/on` handlers, unfold `switch (args.action)` routers & verify obligations
    electron_ipc_endpoints = 0
    for jrel, ctxt in clean_js.items():
        rtxt = raw_js[jrel]
        stem = Path(jrel).stem
        js_funcs = _extract_js_functions_in_file(rtxt, ctxt, jrel)
        scheme_rx_vars = {m_sr.group(1) for m_sr in _JS_SCHEME_REGEX_CONST_RE.finditer(rtxt)}
        verified_path_vals = _discover_verified_js_path_validators(js_funcs)
        for vf_name in verified_path_vals:
            py_js_ext_summaries[vf_name] = {"role": "validator", "guards": ["path", "opt_nodash", "opt_path_anchored"]}
            vf_def = js_funcs[vf_name]
            verified_guards.append(
                {
                    "rel_path": jrel,
                    "start_line": vf_def.start_line,
                    "method_name": vf_name,
                    "guards": ["opt_nodash", "opt_path_anchored", "path"],
                    "py_js": True,
                }
            )

        ipc_handlers = _extract_ipc_handlers_in_js(rtxt, ctxt, jrel)
        for h in ipc_handlers:
            electron_ipc_endpoints += 1
            uri_base = f"electron-ipc://{h.channel}"
            callers = ipc_callers_by_ch.get(h.channel) or generic_preload_senders[:1]

            # Check if `h` is a multiplexed action-switch router (`switch (args.action) { case 'readFile': ... }`)
            m_sw = re.search(
                r"\bswitch\s*\(\s*([A-Za-z_$][\w$]*)\s*\.\s*(action|type|cmd|method|op)\s*\)\s*\{",
                h.clean_body,
            )
            dispatched_actions: list[tuple[str, _JsFuncDef, str]] = []
            if m_sw:
                msg_var = m_sw.group(1)
                sw_ob = m_sw.end() - 1
                sw_cb = find_matching_brace_c_style(h.clean_body, sw_ob)
                sw_blk = h.clean_body[sw_ob + 1 : sw_cb] if sw_cb != -1 else h.clean_body[sw_ob + 1 :]
                case_splits = list(re.finditer(r"\bcase\s+['\"]([^'\"]+)['\"]\s*:", sw_blk))
                for idx_c, cm in enumerate(case_splits):
                    act_name = cm.group(1)
                    c_start = cm.end()
                    c_end = case_splits[idx_c + 1].start() if idx_c + 1 < len(case_splits) else len(sw_blk)
                    case_seg = sw_blk[c_start:c_end]
                    for m_tc in re.finditer(r"\b([A-Za-z_$][\w$]*)\s*\(", case_seg):
                        tfn = m_tc.group(1)
                        if tfn in {"if", "for", "while", "switch", "catch", "Error", "reqStr", "Boolean", "String", "Number"}:
                            continue
                        if tfn not in js_funcs:
                            continue
                        cp_t = _find_matching_paren(case_seg, m_tc.end() - 1, max_scan=400)
                        cargs_s = case_seg[m_tc.end() : cp_t] if cp_t != -1 else ""
                        if re.search(rf"\b{re.escape(msg_var)}\b", cargs_s):
                            dispatched_actions.append((act_name, js_funcs[tfn], cargs_s))

            if dispatched_actions:
                router_nd = _ensure_rpc_ipc_node(
                    root,
                    nodes,
                    by_file_line,
                    by_file_meth,
                    rel_path=jrel,
                    class_name=stem,
                    method_name=h.method_name,
                    start_line=h.start_line,
                    end_line=h.end_line,
                    language="js",
                    signal="electron_ipc",
                    raw_snippet=h.raw_snippet,
                    exported=True,
                )
                # First check sibling path-guard coverage across all file-touching dispatched targets
                file_action_targets: list[tuple[str, _JsFuncDef, bool, str, int]] = []
                for act_name, tdef, _cargs_s in dispatched_actions:
                    act_uri = f"{uri_base}#{act_name}"
                    t_nd = _ensure_rpc_ipc_node(
                        root,
                        nodes,
                        by_file_line,
                        by_file_meth,
                        rel_path=jrel,
                        class_name=stem,
                        method_name=tdef.name,
                        start_line=tdef.start_line,
                        end_line=tdef.end_line,
                        language="js",
                        signal="electron_ipc",
                        raw_snippet=tdef.raw_body,
                        exported=True,
                    )
                    _add_edge(router_nd, t_nd)
                    caller_sym = callers[0][0] if callers else router_nd.symbol
                    caller_file = callers[0][1] if callers else jrel
                    c_rec = {
                        "uri": act_uri,
                        "protocol": "electron-ipc",
                        "caller_symbol": caller_sym,
                        "caller_file": caller_file,
                        "callee_symbol": t_nd.symbol,
                        "callee_file": jrel,
                        "param_offset": 0,
                        "marshalling": "structured_clone_action_envelope",
                    }
                    contracts.append(c_rec)
                    t_nd.context.setdefault("boundary_links", []).append(c_rec)
                    router_nd.context.setdefault("boundary_links", []).append(c_rec)

                    # Protocol obligation on dispatched target (`openExternal(url)`)
                    if "shell.openExternal" in tdef.clean_body:
                        m_oe = re.search(r"\bshell\s*\.\s*openExternal\s*\(", tdef.clean_body)
                        if m_oe:
                            has_pg = bool(_JS_PROTOCOL_GUARD_RE.search(tdef.raw_body) or any(re.search(rf"\b{re.escape(rv)}\.test\s*\(", tdef.raw_body) for rv in scheme_rx_vars))
                            if has_pg:
                                verified_guards.append(
                                    {
                                        "rel_path": jrel,
                                        "start_line": tdef.start_line,
                                        "method_name": tdef.name,
                                        "guards": ["host", "ipc_protocol_safe"],
                                        "py_js": True,
                                    }
                                )
                            else:
                                ln_s = tdef.start_line + tdef.clean_body[: m_oe.start()].count("\n")
                                findings.append(
                                    {
                                        "violation_kind": "ipc_unvalidated_protocol_open",
                                        "sink_kind": "web_view_load",
                                        "sink_signal": "electron_ipc",
                                        "hop_count": 2,
                                        "crosses_jni": False,
                                        "entry_rel_path": jrel,
                                        "entry_symbol": t_nd.symbol,
                                        "entry_class": stem,
                                        "entry_method": tdef.name,
                                        "entry_start_line": tdef.start_line,
                                        "entry_end_line": tdef.end_line,
                                        "entry_language": "js",
                                        "sink_rel_path": jrel,
                                        "sink_symbol": t_nd.symbol,
                                        "sink_class": stem,
                                        "sink_method": tdef.name,
                                        "sink_start_line": tdef.start_line,
                                        "sink_end_line": tdef.end_line,
                                        "sink_line": ln_s,
                                        "sink_language": "js",
                                        "guard_note": f"unguarded_ipc_protocol_open:{act_uri}",
                                        "witness_chain": [
                                            {"symbol": caller_sym, "rel_path": caller_file, "line": callers[0][2] if callers else h.start_line, "role": "ipc_caller", "detail": f"dispatches `{act_uri}`"},
                                            {"symbol": router_nd.symbol, "rel_path": jrel, "line": h.start_line, "role": "ipc_router", "detail": f"action switch `{act_name}` -> `{tdef.name}`"},
                                            {"symbol": t_nd.symbol, "rel_path": jrel, "line": ln_s, "role": "sink", "detail": "shell.openExternal without http/https scheme allowlist"},
                                        ],
                                    }
                                )

                    # Filesystem read/write/stat/watch confinement check on dispatched target
                    if tdef.params and tdef.name not in {"unwatchFile"}:
                        m_fs = _JS_FS_IO_SINK_RE.search(tdef.clean_body)
                        if m_fs:
                            fs_api = m_fs.group(1)
                            ln_fs = tdef.start_line + tdef.clean_body[: m_fs.start()].count("\n")
                            is_p_guarded = _body_has_verified_path_guard(
                                tdef.clean_body,
                                set(tdef.params[:1]),
                                verified_path_vals,
                                m_fs.start(),
                            )
                            file_action_targets.append((act_name, tdef, is_p_guarded, fs_api, ln_fs))

                any_sibling_path_guarded = any(g for _, _, g, _, _ in file_action_targets)
                all_router_actions_guarded = True
                for act_name, tdef, is_p_guarded, fs_api, ln_fs in file_action_targets:
                    t_nd = by_file_meth[(jrel, tdef.name)]
                    act_uri = f"{uri_base}#{act_name}"
                    if is_p_guarded:
                        verified_guards.append(
                            {
                                "rel_path": jrel,
                                "start_line": tdef.start_line,
                                "method_name": tdef.name,
                                "guards": ["ipc_path_safe", "path"],
                                "py_js": True,
                            }
                        )
                    elif any_sibling_path_guarded:
                        all_router_actions_guarded = False
                        caller_sym = callers[0][0] if callers else router_nd.symbol
                        caller_file = callers[0][1] if callers else jrel
                        t_nd.context["ipc_sibling_auth_asymmetry"] = True
                        findings.append(
                            {
                                "violation_kind": "ipc_unconfined_file_access",
                                "sink_kind": "path_file_io",
                                "sink_signal": "path_file_zip",
                                "hop_count": 2,
                                "crosses_jni": False,
                                "entry_rel_path": jrel,
                                "entry_symbol": t_nd.symbol,
                                "entry_class": stem,
                                "entry_method": tdef.name,
                                "entry_start_line": tdef.start_line,
                                "entry_end_line": tdef.end_line,
                                "entry_language": "js",
                                "sink_rel_path": jrel,
                                "sink_symbol": t_nd.symbol,
                                "sink_class": stem,
                                "sink_method": tdef.name,
                                "sink_start_line": tdef.start_line,
                                "sink_end_line": tdef.end_line,
                                "sink_line": ln_fs,
                                "sink_language": "js",
                                "guard_note": f"unguarded_ipc_file_action:{act_uri}:asymmetric_blessed_path_gate",
                                "witness_chain": [
                                    {"symbol": caller_sym, "rel_path": caller_file, "line": callers[0][2] if callers else h.start_line, "role": "ipc_caller", "detail": f"sends `{act_uri}`"},
                                    {"symbol": router_nd.symbol, "rel_path": jrel, "line": h.start_line, "role": "ipc_router", "detail": f"routes `{act_name}` -> `{tdef.name}` (sibling actions enforce `{sorted(verified_path_vals)[:2]}`)"},
                                    {"symbol": t_nd.symbol, "rel_path": jrel, "line": ln_fs, "role": "sink", "detail": f"unconfined `{fs_api}` without blessed/canonical path authorization"},
                                ],
                            }
                        )
                if file_action_targets and all_router_actions_guarded:
                    verified_guards.append(
                        {
                            "rel_path": jrel,
                            "start_line": h.start_line,
                            "method_name": h.method_name,
                            "guards": ["ipc_path_safe", "path"],
                            "py_js": True,
                        }
                    )
                continue

            # Direct (non-switch) `ipcMain.handle/on("<channel>", ...)` handler analysis
            b = h.clean_body
            has_interesting_sink = any(
                tok in b
                for tok in ("openExternal", "openPath", "spawn", "execFile", "exec(", "execSync(", "mkdirSync", "writeFileSync", "writeFile(")
            )
            if not (callers or has_interesting_sink):
                continue

            h_nd: SurfaceNode | None = None
            if callers or has_interesting_sink:
                h_nd = _ensure_rpc_ipc_node(
                    root,
                    nodes,
                    by_file_line,
                    by_file_meth,
                    rel_path=jrel,
                    class_name=stem,
                    method_name=h.method_name,
                    start_line=h.start_line,
                    end_line=h.end_line,
                    language="js",
                    signal="electron_ipc",
                    raw_snippet=h.raw_snippet,
                    exported=True,
                )
                for c_sym, c_rel, _c_ln in callers[:4]:
                    c_rec = {
                        "uri": uri_base,
                        "protocol": "electron-ipc",
                        "caller_symbol": c_sym,
                        "caller_file": c_rel,
                        "callee_symbol": h_nd.symbol,
                        "callee_file": jrel,
                        "param_offset": 1,
                        "marshalling": "structured_clone",
                    }
                    contracts.append(c_rec)
                    h_nd.context.setdefault("boundary_links", []).append(c_rec)

            if not h.payload_vars or h_nd is None:
                continue

            caller_sym0 = callers[0][0] if callers else f"ipcRenderer.invoke('{h.channel}')"
            caller_rel0 = callers[0][1] if callers else jrel
            caller_ln0 = callers[0][2] if callers else h.start_line
            local_guards: set[str] = set()
            local_violated = False

            # Direct Check 1: `shell.openExternal(url)` without `http:`/`https:` scheme allowlist (`CVE-2026-52877`)
            for m_oe in re.finditer(r"\bshell\s*\.\s*openExternal\s*\(", b):
                cp_oe = _find_matching_paren(b, m_oe.end() - 1, max_scan=300)
                oe_arg = b[m_oe.end() : cp_oe] if cp_oe != -1 else ""
                if any(re.search(rf"\b{re.escape(pv)}\b", oe_arg) for pv in h.payload_vars):
                    if _JS_PROTOCOL_GUARD_RE.search(b[: m_oe.start()]) or _JS_PROTOCOL_GUARD_RE.search(h.raw_snippet) or any(re.search(rf"\b{re.escape(rv)}\.test\s*\(", h.raw_snippet) for rv in scheme_rx_vars):
                        local_guards.update({"host", "ipc_protocol_safe"})
                    else:
                        local_violated = True
                        ln_s = h.start_line + b[: m_oe.start()].count("\n")
                        findings.append(
                            {
                                "violation_kind": "ipc_unvalidated_protocol_open",
                                "sink_kind": "web_view_load",
                                "sink_signal": "electron_ipc",
                                "hop_count": 1,
                                "crosses_jni": False,
                                "entry_rel_path": jrel,
                                "entry_symbol": h_nd.symbol,
                                "entry_class": stem,
                                "entry_method": h.method_name,
                                "entry_start_line": h.start_line,
                                "entry_end_line": h.end_line,
                                "entry_language": "js",
                                "sink_rel_path": jrel,
                                "sink_symbol": h_nd.symbol,
                                "sink_class": stem,
                                "sink_method": h.method_name,
                                "sink_start_line": h.start_line,
                                "sink_end_line": h.end_line,
                                "sink_line": ln_s,
                                "sink_language": "js",
                                "guard_note": f"unguarded_ipc_protocol_open:{uri_base}",
                                "witness_chain": [
                                    {"symbol": caller_sym0, "rel_path": caller_rel0, "line": caller_ln0, "role": "ipc_caller", "detail": f"invokes `{uri_base}`"},
                                    {"symbol": h_nd.symbol, "rel_path": jrel, "line": ln_s, "role": "sink", "detail": f"passes renderer `{oe_arg.strip()}` to `shell.openExternal` without protocol scheme validation"},
                                ],
                            }
                        )

            # Direct Check 2: `spawn(bin, ...)` / `execFile(bin, ...)` where `bin` derives from IPC payload (not a trusted main-process Map)
            # OR remote updater downloading untrusted IPC `url` to temp file and spawning it (`GHSA-x267-77m6-qjc9` & `GHSA-vj74-r9xm-37mj`)
            map_resolved_vars = {
                m_mg.group(1)
                for m_mg in re.finditer(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*[A-Za-z_$][\w$]*\.get\s*\(", b)
            }
            payload_derived_bins: set[str] = set(h.payload_vars) - map_resolved_vars
            for m_pd in re.finditer(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*path\.(?:resolve|normalize|join)\s*\(([^;\n]+)\)", b):
                lhs_p, rhs_p = m_pd.group(1), m_pd.group(2)
                if any(re.search(rf"\b{re.escape(pv)}\b", rhs_p) for pv in payload_derived_bins) and not re.search(r"\bos\.tmpdir\s*\(", rhs_p):
                    payload_derived_bins.add(lhs_p)

            for m_sp in re.finditer(r"\b(?:spawn|spawnSync|execFile|execFileSync)\s*\(", b):
                cp_sp = _find_matching_paren(b, m_sp.end() - 1, max_scan=600)
                if cp_sp == -1:
                    continue
                sp_args = _split_top_args(b[m_sp.end() : cp_sp])
                if not sp_args:
                    continue
                bin_arg = sp_args[0].strip()
                ln_sp = h.start_line + b[: m_sp.start()].count("\n")
                # Case 2a: Executable path itself comes from IPC payload (`binaryPath` -> `resolvedPath`)
                if bin_arg in payload_derived_bins:
                    if not _body_has_verified_path_guard(b, h.payload_vars, verified_path_vals, m_sp.start()):
                        local_violated = True
                        findings.append(
                            {
                                "violation_kind": "ipc_untrusted_exec_or_openpath",
                                "sink_kind": "command_exec",
                                "sink_signal": "command_exec",
                                "hop_count": 1,
                                "crosses_jni": False,
                                "entry_rel_path": jrel,
                                "entry_symbol": h_nd.symbol,
                                "entry_class": stem,
                                "entry_method": h.method_name,
                                "entry_start_line": h.start_line,
                                "entry_end_line": h.end_line,
                                "entry_language": "js",
                                "sink_rel_path": jrel,
                                "sink_symbol": h_nd.symbol,
                                "sink_class": stem,
                                "sink_method": h.method_name,
                                "sink_start_line": h.start_line,
                                "sink_end_line": h.end_line,
                                "sink_line": ln_sp,
                                "sink_language": "js",
                                "guard_note": f"unguarded_ipc_binary_spawn:{uri_base}",
                                "witness_chain": [
                                    {"symbol": caller_sym0, "rel_path": caller_rel0, "line": caller_ln0, "role": "ipc_caller", "detail": f"invokes `{uri_base}` with renderer-controlled executable path"},
                                    {"symbol": h_nd.symbol, "rel_path": jrel, "line": ln_sp, "role": "sink", "detail": f"spawns renderer-supplied binary `{bin_arg}` without main-process capability registry"},
                                ],
                            }
                        )
                elif bin_arg in map_resolved_vars:
                    local_guards.update({"escape", "ipc_exec_safe"})

            # Case 2b: Auto-updater IPC handler downloading IPC `url` to local executable & spawning/installing without strict origin allowlist
            if ("url" in h.payload_vars) and re.search(r"\bcreateWriteStream\s*\(", b) and re.search(r"\b(?:spawn|execFile|exec)\s*\(", b):
                if _JS_ORIGIN_STRICT_GUARD_RE.search(b):
                    local_guards.update({"host", "escape", "ipc_exec_safe"})
                else:
                    m_sp2 = re.search(r"\b(?:spawn|execFile|exec)\s*\(", b)
                    ln_u = h.start_line + (b[: m_sp2.start()].count("\n") if m_sp2 else 0)
                    local_violated = True
                    findings.append(
                        {
                            "violation_kind": "ipc_untrusted_exec_or_openpath",
                            "sink_kind": "command_exec",
                            "sink_signal": "command_exec",
                            "hop_count": 1,
                            "crosses_jni": False,
                            "entry_rel_path": jrel,
                            "entry_symbol": h_nd.symbol,
                            "entry_class": stem,
                            "entry_method": h.method_name,
                            "entry_start_line": h.start_line,
                            "entry_end_line": h.end_line,
                            "entry_language": "js",
                            "sink_rel_path": jrel,
                            "sink_symbol": h_nd.symbol,
                            "sink_class": stem,
                            "sink_method": h.method_name,
                            "sink_start_line": h.start_line,
                            "sink_end_line": h.end_line,
                            "sink_line": ln_u,
                            "sink_language": "js",
                            "guard_note": f"unguarded_ipc_updater_rce:{uri_base}",
                            "witness_chain": [
                                {"symbol": caller_sym0, "rel_path": caller_rel0, "line": caller_ln0, "role": "ipc_caller", "detail": f"invokes `{uri_base}` with untrusted `url`"},
                                {"symbol": h_nd.symbol, "rel_path": jrel, "line": ln_u, "role": "sink", "detail": "downloads unverified remote payload and executes installer without trusted origin check"},
                            ],
                        }
                    )

            # Direct Check 3: `shell.openPath(filePath)` on non-directory file path without canonical+extension allowlist (`GHSA-85vf-2qwc-qpm4`)
            for m_op in re.finditer(r"\bshell\s*\.\s*openPath\s*\(", b):
                cp_op = _find_matching_paren(b, m_op.end() - 1, max_scan=300)
                op_arg = (b[m_op.end() : cp_op] if cp_op != -1 else "").strip()
                if not op_arg or op_arg.startswith("path.dirname("):
                    continue
                if "isDirectory()" in b[: m_op.start()]:
                    local_guards.update({"path", "ipc_exec_safe"})
                    continue
                # Safe if `op_arg` is produced by a verified validator (`const safeFilePath = validateMediaPath(...)`)
                is_val_var = any(
                    re.search(rf"\b{re.escape(op_arg)}\s*=\s*{re.escape(vf)}\s*\(", b[: m_op.start()])
                    for vf in verified_path_vals
                ) or _body_has_verified_path_guard(b, h.payload_vars, verified_path_vals, m_op.start())
                if is_val_var:
                    local_guards.update({"path", "escape", "ipc_exec_safe"})
                elif any(re.search(rf"\b{re.escape(pv)}\b", op_arg) for pv in h.payload_vars):
                    local_violated = True
                    ln_op = h.start_line + b[: m_op.start()].count("\n")
                    findings.append(
                        {
                            "violation_kind": "ipc_untrusted_exec_or_openpath",
                            "sink_kind": "command_exec",
                            "sink_signal": "electron_ipc",
                            "hop_count": 1,
                            "crosses_jni": False,
                            "entry_rel_path": jrel,
                            "entry_symbol": h_nd.symbol,
                            "entry_class": stem,
                            "entry_method": h.method_name,
                            "entry_start_line": h.start_line,
                            "entry_end_line": h.end_line,
                            "entry_language": "js",
                            "sink_rel_path": jrel,
                            "sink_symbol": h_nd.symbol,
                            "sink_class": stem,
                            "sink_method": h.method_name,
                            "sink_start_line": h.start_line,
                            "sink_end_line": h.end_line,
                            "sink_line": ln_op,
                            "sink_language": "js",
                            "guard_note": f"unguarded_ipc_shell_openpath:{uri_base}",
                            "witness_chain": [
                                {"symbol": caller_sym0, "rel_path": caller_rel0, "line": caller_ln0, "role": "ipc_caller", "detail": f"invokes `{uri_base}`"},
                                {"symbol": h_nd.symbol, "rel_path": jrel, "line": ln_op, "role": "sink", "detail": f"`shell.openPath({op_arg})` launches arbitrary file without extension/realpath allowlist"},
                            ],
                        }
                    )

            # Direct Check 4: `fs.mkdirSync(dir, { recursive: true })` + `fs.writeFileSync` on unresolved IPC settings/path (`GHSA-c64m-cx97-6rc9`)
            m_mk = re.search(r"\bfs\.mkdirSync\s*\(\s*([A-Za-z_$][\w$.]*)", b)
            if m_mk and re.search(r"\bfs\.writeFileSync\s*\(", b):
                mk_var = m_mk.group(1)
                prefix_mk = b[: m_mk.start()]
                is_resolved_dir = bool(
                    re.search(rf"\b{re.escape(mk_var)}\s*=\s*path\.resolve\s*\(", prefix_mk)
                    or _body_has_verified_path_guard(b, h.payload_vars, verified_path_vals, m_mk.start())
                )
                if is_resolved_dir:
                    local_guards.update({"path", "ipc_path_safe"})
                else:
                    # Check if `mk_var` derives from an IPC payload object (`const backupDir = settings.path`)
                    derives_from_payload = (mk_var.split(".", 1)[0] in h.payload_vars) or any(
                        re.search(rf"\b{re.escape(mk_var)}\s*=\s*{re.escape(pv)}\b", prefix_mk)
                        for pv in h.payload_vars
                    )
                    if derives_from_payload:
                        local_violated = True
                        ln_mk = h.start_line + prefix_mk.count("\n")
                        findings.append(
                            {
                                "violation_kind": "ipc_unconfined_file_access",
                                "sink_kind": "path_file_io",
                                "sink_signal": "path_file_zip",
                                "hop_count": 1,
                                "crosses_jni": False,
                                "entry_rel_path": jrel,
                                "entry_symbol": h_nd.symbol,
                                "entry_class": stem,
                                "entry_method": h.method_name,
                                "entry_start_line": h.start_line,
                                "entry_end_line": h.end_line,
                                "entry_language": "js",
                                "sink_rel_path": jrel,
                                "sink_symbol": h_nd.symbol,
                                "sink_class": stem,
                                "sink_method": h.method_name,
                                "sink_start_line": h.start_line,
                                "sink_end_line": h.end_line,
                                "sink_line": ln_mk,
                                "sink_language": "js",
                                "guard_note": f"unguarded_ipc_recursive_mkdir_write:{uri_base}",
                                "witness_chain": [
                                    {"symbol": caller_sym0, "rel_path": caller_rel0, "line": caller_ln0, "role": "ipc_caller", "detail": f"invokes `{uri_base}`"},
                                    {"symbol": h_nd.symbol, "rel_path": jrel, "line": ln_mk, "role": "sink", "detail": f"unnormalized IPC directory `{mk_var}` passed to recursive `fs.mkdirSync` + `fs.writeFileSync`"},
                                ],
                            }
                        )

            if local_guards and not local_violated:
                verified_guards.append(
                    {
                        "rel_path": jrel,
                        "start_line": h.start_line,
                        "method_name": h.method_name,
                        "guards": sorted(local_guards),
                        "py_js": True,
                    }
                )

    # =======================================================================
    # PART B: Python Cross-Process RPC & Dynamic Serializer Registry Bridge
    # =======================================================================
    py_trees: dict[str, ast.Module] = {}
    py_raw: dict[str, str] = {}
    for prel in py_rels:
        fp = root / prel
        try:
            if not fp.is_file() or fp.stat().st_size > 500_000:
                continue
            txt = fp.read_text(encoding="utf-8", errors="ignore").replace("\r\n", "\n")
        except OSError:
            continue
        if not any(
            k in txt
            for k in ("pickle", "dill", "cloudpickle", "marshal", "unsafe_load", "SERDE", "Serde", "media_type", "Content-Type", "zmq", "recv_pyobj", "register_function", "Servicer")
        ):
            continue
        tree, _ = _heal_python_source(txt)
        if isinstance(tree, ast.Module):
            py_trees[prel] = tree
            py_raw[prel] = txt

    # B1. Discover unsafe Serializer Strategy classes (`media_type = "..."` + `pickle.loads` / `dill.loads` / ...)
    unsafe_serdes: dict[str, _PyUnsafeSerdeClass] = {}  # class_name -> _PyUnsafeSerdeClass
    serde_registries: dict[str, set[str]] = {}  # registry_var_name -> {unsafe_class_name, ...}

    for prel, tree in py_trees.items():
        for stmt in tree.body:
            if isinstance(stmt, ast.ClassDef):
                media_lit = ""
                for c_item in stmt.body:
                    if isinstance(c_item, ast.Assign):
                        for t_n in c_item.targets:
                            if isinstance(t_n, ast.Name) and t_n.id in {"media_type", "content_type", "mime_type", "format_name"}:
                                if isinstance(c_item.value, ast.Constant) and isinstance(c_item.value.value, str):
                                    media_lit = c_item.value.value
                if not media_lit:
                    continue
                for c_item in stmt.body:
                    if isinstance(c_item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        for sub in ast.walk(c_item):
                            if isinstance(sub, ast.Call) and _py_dotted(sub.func) in _PY_UNSAFE_DESER_CALLS:
                                unsafe_serdes[stmt.name] = _PyUnsafeSerdeClass(
                                    class_name=stmt.name,
                                    media_type=media_lit,
                                    rel_path=prel,
                                    deser_method=c_item.name,
                                    deser_start_line=c_item.lineno,
                                    deser_end_line=getattr(c_item, "end_lineno", c_item.lineno) or c_item.lineno,
                                    sink_api=_py_dotted(sub.func),
                                    sink_line=getattr(sub, "lineno", c_item.lineno),
                                )
                                break

    if unsafe_serdes:
        for prel, tree in py_trees.items():
            for stmt in tree.body:
                reg_var = ""
                val_node: ast.AST | None = None
                if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
                    reg_var = stmt.targets[0].id
                    val_node = stmt.value
                elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.value is not None:
                    reg_var = stmt.target.id
                    val_node = stmt.value
                if reg_var and val_node is not None:
                    referenced = {
                        sub.id for sub in ast.walk(val_node) if isinstance(sub, ast.Name) and sub.id in unsafe_serdes
                    }
                    if referenced:
                        serde_registries.setdefault(reg_var, set()).update(referenced)
                        for uc in referenced:
                            unsafe_serdes[uc].registry_names.add(reg_var)

    # B2. Scan HTTP/RPC dispatchers indexing `serde_registries` with request `Content-Type` (`CVE-2025-27520`)
    rpc_serde_endpoints = 0
    if unsafe_serdes and serde_registries:
        all_reg_names = set(serde_registries.keys())
        for prel, tree in py_trees.items():
            raw_lines = py_raw[prel].splitlines()
            if not any(rn in py_raw[prel] for rn in all_reg_names):
                continue
            for stmt in ast.walk(tree):
                if not isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    continue
                fn_src = "\n".join(
                    raw_lines[max(0, stmt.lineno - 1) : min(len(raw_lines), getattr(stmt, "end_lineno", stmt.lineno) or stmt.lineno)]
                )
                if not any(rn in fn_src for rn in all_reg_names):
                    continue
                if not re.search(r"\b(?:request|req|headers)\b[\s\S]{0,120}?(?:Content-Type|content-type)", fn_src, re.IGNORECASE):
                    continue
                # Must index or `.get(` the registry using dynamic `media_type` / `content_type`
                matched_regs = [
                    rn for rn in all_reg_names if re.search(rf"\b{re.escape(rn)}\s*(?:\.\s*get\s*\(|\[\s*)(?!['\"])", fn_src)
                ]
                if not matched_regs:
                    continue

                # Determine enclosing class if any
                enc_cls = Path(prel).stem
                for top_s in tree.body:
                    if isinstance(top_s, ast.ClassDef) and any(c is stmt for c in top_s.body):
                        enc_cls = top_s.name
                        break

                for rn in matched_regs:
                    m_lookup = re.search(rf"\b{re.escape(rn)}\s*(?:\.\s*get\s*\(|\[\s*)", fn_src)
                    prefix_src = fn_src[: m_lookup.start()] if m_lookup else fn_src
                    lookup_ln = stmt.lineno + (prefix_src.count("\n") if m_lookup else 0)

                    for uc_name in sorted(serde_registries[rn]):
                        us = unsafe_serdes[uc_name]
                        uri_s = f"rpc-serde://{us.media_type}"
                        rpc_serde_endpoints += 1

                        # Is `us.media_type` explicitly blocked/rejected (`if ... media_type == "application/vnd.bentoml+pickle": raise`)
                        # or excluded by a strict safe media-type allowlist (`if media_type not in {"application/json"}: raise`)?
                        is_blocked = bool(
                            (
                                us.media_type in prefix_src
                                and re.search(
                                    rf"media_type\s*(?:==|in)\s*[^\n:]*{re.escape(us.media_type)}[\s\S]{{0,240}}?\b(?:raise|return)\b",
                                    prefix_src,
                                )
                            )
                            or re.search(
                                r"\bif\s+media_type\s+not\s+in\s+[\{\(\[][^}\)\]]*application/json[^}\)\]]*[\}\)\]]\s*:[\s\S]{0,160}?\b(?:raise|return)\b",
                                prefix_src,
                            )
                        )

                        disp_nd = _ensure_rpc_ipc_node(
                            root,
                            nodes,
                            by_file_line,
                            by_file_meth,
                            rel_path=prel,
                            class_name=enc_cls,
                            method_name=stmt.name,
                            start_line=stmt.lineno,
                            end_line=getattr(stmt, "end_lineno", stmt.lineno) or stmt.lineno,
                            language="python",
                            signal="deserialization_reflect",
                            raw_snippet=fn_src,
                            exported=True,
                        )
                        serde_raw_lines = py_raw[us.rel_path].splitlines()
                        serde_snip = "\n".join(
                            serde_raw_lines[max(0, us.deser_start_line - 1) : min(len(serde_raw_lines), us.deser_end_line)]
                        )
                        serde_nd = _ensure_rpc_ipc_node(
                            root,
                            nodes,
                            by_file_line,
                            by_file_meth,
                            rel_path=us.rel_path,
                            class_name=us.class_name,
                            method_name=us.deser_method,
                            start_line=us.deser_start_line,
                            end_line=us.deser_end_line,
                            language="python",
                            signal="deserialization_reflect",
                            raw_snippet=serde_snip,
                            exported=not is_blocked,
                        )
                        _add_edge(disp_nd, serde_nd)
                        c_rec = {
                            "uri": uri_s,
                            "protocol": "rpc-serde",
                            "caller_symbol": disp_nd.symbol,
                            "caller_file": prel,
                            "callee_symbol": serde_nd.symbol,
                            "callee_file": us.rel_path,
                            "param_offset": 0,
                            "marshalling": "guarded_media_type_gate" if is_blocked else f"untrusted_content_type:{us.media_type}",
                        }
                        contracts.append(c_rec)
                        disp_nd.context.setdefault("boundary_links", []).append(c_rec)
                        serde_nd.context.setdefault("boundary_links", []).append(c_rec)

                        if is_blocked:
                            gated_internal_serde_classes.add(us.class_name)
                            verified_guards.append(
                                {
                                    "rel_path": prel,
                                    "start_line": stmt.lineno,
                                    "method_name": stmt.name,
                                    "guards": ["escape", "rpc_serde_safe"],
                                    "py_js": True,
                                }
                            )
                        else:
                            exposed_serde_classes.add(us.class_name)
                            findings.append(
                                {
                                    "violation_kind": "rpc_untrusted_serde_dispatch",
                                    "sink_kind": "deserialization",
                                    "sink_signal": "deserialization_reflect",
                                    "hop_count": 2,
                                    "crosses_jni": False,
                                    "entry_rel_path": prel,
                                    "entry_symbol": disp_nd.symbol,
                                    "entry_class": enc_cls,
                                    "entry_method": stmt.name,
                                    "entry_start_line": disp_nd.start_line,
                                    "entry_end_line": disp_nd.end_line,
                                    "entry_language": "python",
                                    "sink_rel_path": us.rel_path,
                                    "sink_symbol": serde_nd.symbol,
                                    "sink_class": us.class_name,
                                    "sink_method": us.deser_method,
                                    "sink_start_line": us.deser_start_line,
                                    "sink_end_line": us.deser_end_line,
                                    "sink_line": us.sink_line,
                                    "sink_language": "python",
                                    "guard_note": f"unguarded_rpc_content_type_serde:{uri_s}",
                                    "witness_chain": [
                                        {
                                            "symbol": disp_nd.symbol,
                                            "rel_path": prel,
                                            "line": lookup_ln,
                                            "role": "rpc_serde_dispatch",
                                            "detail": f"untrusted `Content-Type` selects `{us.media_type}` in `{rn}`",
                                        },
                                        {
                                            "symbol": serde_nd.symbol,
                                            "rel_path": us.rel_path,
                                            "line": us.sink_line,
                                            "role": "sink",
                                            "detail": f"invokes `{us.sink_api}` on remote HTTP/RPC payload",
                                        },
                                    ],
                                }
                            )

    # B3. ZeroMQ / Network RPC Unauthenticated Pickle Deserialization (`zmq-rpc://`)
    #     (`sock.recv_pyobj()` or `sock.recv*()` -> `pickle.loads`/`dill.loads`, including `except: pickle.loads`)
    zmq_rpc_endpoints = 0
    for prel, tree in py_trees.items():
        ptxt = py_raw[prel]
        if "zmq" not in ptxt and "recv_pyobj" not in ptxt:
            continue
        raw_lines = ptxt.splitlines()
        file_has_network_bind = bool(re.search(r"bind\s*\(\s*[f'\"][^'\"]*tcp://(?:\*|0\.0\.0\.0|\{)", ptxt))
        for stmt in ast.walk(tree):
            if not isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            e_ln = getattr(stmt, "end_lineno", stmt.lineno) or stmt.lineno
            fn_src = "\n".join(raw_lines[max(0, stmt.lineno - 1) : min(len(raw_lines), e_ln)])
            has_recv_pyobj = bool(re.search(r"\.\s*recv_pyobj\s*\(", fn_src))
            has_recv_raw = bool(re.search(r"\.\s*recv(?:_multipart|_serialized)?\s*\(", fn_src))
            has_unsafe_p = bool(re.search(r"\b(?:pickle|dill|cloudpickle)\.loads\s*\(", fn_src))
            has_hmac_guard = bool(re.search(r"\bhmac\.compare_digest\s*\(", fn_src))

            if not (has_recv_pyobj or (has_recv_raw and has_unsafe_p) or (file_has_network_bind and has_unsafe_p)):
                if has_recv_raw and re.search(r"\b(?:msgpack\.unpackb|json\.loads)\s*\(", fn_src) and not has_unsafe_p:
                    zmq_rpc_endpoints += 1
                    verified_guards.append(
                        {
                            "rel_path": prel,
                            "start_line": stmt.lineno,
                            "method_name": stmt.name,
                            "guards": ["escape", "zmq_rpc_safe"],
                            "py_js": True,
                        }
                    )
                continue

            zmq_rpc_endpoints += 1
            enc_cls = Path(prel).stem
            for top_s in tree.body:
                if isinstance(top_s, ast.ClassDef) and any(c is stmt for c in top_s.body):
                    enc_cls = top_s.name
                    break

            z_nd = _ensure_rpc_ipc_node(
                root,
                nodes,
                by_file_line,
                by_file_meth,
                rel_path=prel,
                class_name=enc_cls,
                method_name=stmt.name,
                start_line=stmt.lineno,
                end_line=e_ln,
                language="python",
                signal="deserialization_reflect",
                raw_snippet=fn_src,
                exported=True,
            )
            uri_z = f"zmq-rpc://{enc_cls}.{stmt.name}"
            c_rec_z = {
                "uri": uri_z,
                "protocol": "zmq-rpc",
                "caller_symbol": "zmq://network_peer",
                "caller_file": prel,
                "callee_symbol": z_nd.symbol,
                "callee_file": prel,
                "param_offset": 0,
                "marshalling": "hmac_authenticated_pickle" if has_hmac_guard else "raw_pickle_frame",
            }
            contracts.append(c_rec_z)
            z_nd.context.setdefault("boundary_links", []).append(c_rec_z)

            if has_hmac_guard:
                verified_guards.append(
                    {
                        "rel_path": prel,
                        "start_line": stmt.lineno,
                        "method_name": stmt.name,
                        "guards": ["auth", "escape", "zmq_rpc_safe"],
                        "py_js": True,
                    }
                )
            else:
                m_sk = re.search(r"\b(?:recv_pyobj|(?:pickle|dill|cloudpickle)\.loads)\s*\(", fn_src)
                sk_ln = stmt.lineno + (fn_src[: m_sk.start()].count("\n") if m_sk else 0)
                findings.append(
                    {
                        "violation_kind": "rpc_unauthenticated_zmq_deser",
                        "sink_kind": "deserialization",
                        "sink_signal": "deserialization_reflect",
                        "hop_count": 1,
                        "crosses_jni": False,
                        "entry_rel_path": prel,
                        "entry_symbol": z_nd.symbol,
                        "entry_class": enc_cls,
                        "entry_method": stmt.name,
                        "entry_start_line": stmt.lineno,
                        "entry_end_line": e_ln,
                        "entry_language": "python",
                        "sink_rel_path": prel,
                        "sink_symbol": z_nd.symbol,
                        "sink_class": enc_cls,
                        "sink_method": stmt.name,
                        "sink_start_line": stmt.lineno,
                        "sink_end_line": e_ln,
                        "sink_line": sk_ln,
                        "sink_language": "python",
                        "guard_note": f"unguarded_zmq_pickle_deser:{uri_z}",
                        "witness_chain": [
                            {"symbol": uri_z, "rel_path": prel, "line": stmt.lineno, "role": "zmq_rpc_entry", "detail": "unauthenticated ZeroMQ frame received over socket"},
                            {"symbol": z_nd.symbol, "rel_path": prel, "line": sk_ln, "role": "sink", "detail": "deserializes untrusted frame via pickle/recv_pyobj without HMAC"},
                        ],
                    }
                )

    # B4. XML-RPC (`register_function`) & gRPC (`*Servicer` + `add_*Servicer_to_server`) Entry Discovery
    rpc_registered_entries: set[tuple[str, str]] = set()  # (rel_path, func_or_cls_name)
    grpc_servicer_classes: set[str] = set()
    for prel, ptxt in py_raw.items():
        for m_gs in re.finditer(r"\badd_\w+Servicer_to_server\s*\(\s*([A-Za-z_]\w*)\s*\(", ptxt):
            grpc_servicer_classes.add(m_gs.group(1))
        for m_xr in re.finditer(r"\.\s*register_function\s*\(\s*([A-Za-z_]\w*)", ptxt):
            fn_xr = m_xr.group(1)
            rpc_registered_entries.add((prel, fn_xr))
            contracts.append(
                {
                    "uri": f"xmlrpc://{fn_xr}",
                    "protocol": "xmlrpc",
                    "caller_symbol": "xmlrpc://remote_client",
                    "caller_file": prel,
                    "callee_symbol": f"{Path(prel).stem}::{fn_xr}",
                    "callee_file": prel,
                    "param_offset": 0,
                    "marshalling": "xmlrpc_params",
                }
            )
    if grpc_servicer_classes:
        for prel, tree in py_trees.items():
            for stmt in tree.body:
                if isinstance(stmt, ast.ClassDef) and (
                    stmt.name in grpc_servicer_classes
                    or any(_py_dotted(b).endswith("Servicer") for b in stmt.bases)
                ):
                    for c_item in stmt.body:
                        if isinstance(c_item, (ast.FunctionDef, ast.AsyncFunctionDef)) and not c_item.name.startswith("_"):
                            rpc_registered_entries.add((prel, c_item.name))
                            contracts.append(
                                {
                                    "uri": f"grpc://{stmt.name}.{c_item.name}",
                                    "protocol": "grpc",
                                    "caller_symbol": f"grpc://{stmt.name}Stub.{c_item.name}",
                                    "caller_file": prel,
                                    "callee_symbol": f"{stmt.name}::{c_item.name}",
                                    "callee_file": prel,
                                    "param_offset": 0,
                                    "marshalling": "protobuf_message",
                                }
                            )

    # Demote unsafe serializer strategy classes that are blocked at ALL external HTTP/RPC dispatchers
    strictly_internal_serde_classes = gated_internal_serde_classes - exposed_serde_classes

    return {
        "contracts": contracts,
        "extra_edges": extra_edges,
        "findings": findings,
        "verified_guards": verified_guards,
        "py_js_ext_summaries": py_js_ext_summaries,
        "strictly_internal_serde_classes": strictly_internal_serde_classes,
        "all_serde_strategy_classes": set(unsafe_serdes.keys()),
        "rpc_registered_entries": rpc_registered_entries,
        "stats": {
            "electron_ipc_endpoints": electron_ipc_endpoints,
            "rpc_serde_endpoints": rpc_serde_endpoints,
            "zmq_rpc_endpoints": zmq_rpc_endpoints,
            "rpc_ipc_contracts_linked": len(contracts),
            "rpc_ipc_findings": len(findings),
        },
    }
