"""Electron IPC handler, JS function, and verified path-validator extractors."""

from __future__ import annotations

import re
from dataclasses import dataclass

from ..java_parser import find_matching_brace_c_style, offset_to_line

from .helpers import _find_matching_paren, _split_top_args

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
