"""Symmetric 1-hop derived sink-wrapper discovery and unsanitized caller promotion (v2.4.0).

Complements IRIS private-guard mining with symmetric private-sink discovery:
1. Identifies thin intra-repo sink wrappers (functions/methods that forward a formal
   parameter directly into a command, SQL, path, or raw shell-protocol stream sink
   without internal sanitization).
2. Scans indexed source files for 1-hop callers passing dynamic concatenations or
   unsanitized variables (especially when sibling calls in the same function/file
   apply a project sanitizer such as `sanitizeShellString`, `escapeshellarg`, etc.).
3. Emits missing caller `SurfaceNode`s or enriches existing callers so inter-procedural
   1-hop vulnerabilities are not lost during per-file parser pre-filtering.
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any

from .cpp_parser import CPP_FUNC_DEF_RE, CPP_KEYWORDS
from .java_parser import (
    JAVA_CONTROL_KEYWORDS,
    JAVA_GUARD_CHECK_RE,
    JAVA_METHOD_RE,
    KOTLIN_FUN_RE,
    find_matching_brace_c_style,
    offset_to_line,
)
from .js_parser import (
    JS_ASSIGNED_FN_RE,
    JS_CLASS_RE,
    JS_FUNC_DECL_RE,
    JS_GUARD_CHECK_RE,
    JS_KEYWORDS,
    JS_METHOD_RE,
    find_matching_brace_js,
    is_js_bundle_file,
)
from .models import SurfaceNode
from .rust_bridge import rust_scan_derived_sinks
from .php_parser import PHP_CLASS_RE, PHP_FUNC_RE, PHP_GUARD_CHECK_RE, find_matching_brace_php

_PASSTHROUGH_SINK_SIGNALS: tuple[str, ...] = (
    "command_exec",
    "command_process",
    "sql_provider",
    "sql_query",
    "sql_nosql_query",
)

_INTERNAL_SANITIZER_RE = re.compile(
    r"\b(?:sanitize\w*|escape\w*|escapeshellarg|escapeshellcmd|shellEscape|"
    r"verifyWhere|SQLiteTokenizer|allowlist|whitelist|Pattern\.matches)\b",
    re.IGNORECASE,
)

_GENERIC_WRAPPER_NAMES: frozenset[str] = frozenset(
    {
        "exec",
        "execute",
        "run",
        "call",
        "apply",
        "get",
        "set",
        "read",
        "write",
        "open",
        "close",
        "init",
        "main",
        "query",
        "update",
        "delete",
        "insert",
        "load",
        "save",
        "send",
        "handle",
        "process",
        "onCreate",
        "onUpgrade",
        "onDowngrade",
    }
)

_MIGRATION_CALLER_RE = re.compile(
    r"^(?:onCreate|onUpgrade|onDowngrade|migrate\w*|create\w*Table|drop\w*Table)$",
    re.IGNORECASE,
)

_SANITIZER_CALL_EXTRACT_RE = re.compile(
    r"\b([A-Za-z_$][\w$]*)\s*=\s*[^;\n]{0,160}\b(?:sanitize\w*|escape\w*|quote\w*|clean\w*)\s*\(",
    re.IGNORECASE,
)
_CONST_VAR_ASSIGN_RE = re.compile(
    r"""\b([A-Za-z_$][\w$]*)\s*=\s*(?:['"`][^'"`${}+]*['"`]|[A-Z_][A-Z0-9_]{2,}|\d+|true|false|null)\s*;"""
)
_STRING_LIT_ONLY_RE = re.compile(
    r"""^\s*(?:['"`][^'"`${}+]*['"`]|[A-Z_][A-Z0-9_]{2,}|null|nullptr|true|false|\d+)\s*$"""
)
_STREAM_OR_CTX_ARG_RE = re.compile(
    r"\b(?:getOutputStream|getInputStream|getSerial|getAdbHost|getAdbPort|outputStream|inputStream)\b"
)
_CONCAT_OR_TEMPLATE_ARG_RE = re.compile(r"(?:\+|\$\{)")
_IDENT_RE = re.compile(r"\b([A-Za-z_$][\w$]*)\b")
_LOG_OR_THROW_STMT_RE = re.compile(
    r"(?:\b(?:Log|LOG|logger|Logger|Timber|System\.(?:out|err)|console)\s*\.\s*\w+\s*\([^;\n]*\)\s*;?|"
    r"\bthrow\s+new\s+[\w$.<>]+\s*\([^;\n]*\)\s*;?)"
)
_DIRECT_SHELL_EXEC_API_RE = re.compile(
    r"\b(?:Runtime\.getRuntime\s*\(\s*\)\s*\.\s*exec|execSync|spawnSync|shell_exec|passthru|popen|system)\s*\("
)
_SHELL_INTERPRETER_LIT_RE = re.compile(
    r'''^\s*["'](?:(?:/usr|/system)?/s?bin/)?(?:sh|bash|zsh|dash|ksh|ash|cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh|su)["']\s*$''',
    re.IGNORECASE,
)


def _extract_param_specs(header: str, lang: str) -> list[tuple[str, str]]:
    """Return list of `(param_type_hint, param_name)` tuples."""
    lp = header.find("(")
    rp = header.rfind(")")
    if lp == -1 or rp == -1 or rp <= lp:
        return []
    raw_params = header[lp + 1 : rp]
    specs: list[tuple[str, str]] = []
    for part in raw_params.split(","):
        tok = part.strip()
        if not tok:
            continue
        tok = tok.split("=", 1)[0].strip()
        type_hint = ""
        if ":" in tok and "::" not in tok:
            lhs, rhs = tok.split(":", 1)
            tok = lhs.strip()
            type_hint = rhs.strip()
        tok = tok.lstrip(".&*")
        m_all = _IDENT_RE.findall(tok)
        if m_all:
            if not type_hint and len(m_all) >= 2:
                type_hint = " ".join(m_all[:-1])
            specs.append((type_hint, m_all[-1]))
    return specs


def discover_derived_sink_wrappers(nodes: list[SurfaceNode]) -> dict[str, dict[str, Any]]:
    """Return `{wrapper_method_name: {'signal': sig, 'language': lang, 'param_indices': set[int]}}`."""
    wrappers: dict[str, dict[str, Any]] = {}
    for n in nodes:
        if n.line_count > 55:
            continue
        if n.method_name in _GENERIC_WRAPPER_NAMES or len(n.method_name) < 5:
            continue
        if (
            "$r8$lambda$" in n.method_name
            or "$$ExternalSyntheticLambda" in n.class_name
            or n.method_name.startswith("access$")
            or "/* synthetic */" in n.snippet
        ):
            continue
        if _MIGRATION_CALLER_RE.match(n.method_name):
            continue
        matched_sig = next((s for s in _PASSTHROUGH_SINK_SIGNALS if s in n.signals), None)
        if matched_sig is None:
            continue
        code = n.snippet
        brace_idx = code.find("{")
        header = code[:brace_idx] if brace_idx != -1 else code[:240]
        body = code[brace_idx + 1 :] if brace_idx != -1 else code
        if _INTERNAL_SANITIZER_RE.search(body):
            continue
        if (
            matched_sig == "sql_provider"
            and n.context.get("file_has_provider_where_guard")
            and re.match(r"\s*(?:\d+\s*:\s*)?(?:@\w+(?:\([^)]*\))?\s+)*private\b", header)
        ):
            continue
        specs = _extract_param_specs(header, n.language)
        if not specs or len(specs) > 5:
            continue
        sink_body = _LOG_OR_THROW_STMT_RE.sub(" ", body)
        pb_argv0_exprs: list[str] = []
        only_non_shell_multiarg_pb = False
        if matched_sig == "command_exec" and "ProcessBuilder" in sink_body and not _DIRECT_SHELL_EXEC_API_RE.search(sink_body):
            pb_matches = list(re.finditer(r"\bnew\s+ProcessBuilder\s*\(", sink_body))
            if pb_matches:
                all_non_shell_multi = True
                for pbm in pb_matches:
                    lp_pb = pbm.end() - 1
                    depth_pb = 0
                    in_q_pb = ""
                    rp_pb = -1
                    k_pb = lp_pb
                    while k_pb < len(sink_body):
                        ch_pb = sink_body[k_pb]
                        if in_q_pb:
                            if ch_pb == "\\" and k_pb + 1 < len(sink_body):
                                k_pb += 2
                                continue
                            if ch_pb == in_q_pb:
                                in_q_pb = ""
                        else:
                            if ch_pb in ('"', "'"):
                                in_q_pb = ch_pb
                            elif ch_pb == "(":
                                depth_pb += 1
                            elif ch_pb == ")":
                                depth_pb -= 1
                                if depth_pb == 0:
                                    rp_pb = k_pb
                                    break
                        k_pb += 1
                    if rp_pb != -1:
                        pb_args = _split_call_args(sink_body[lp_pb + 1 : rp_pb])
                        if len(pb_args) >= 2 and not _SHELL_INTERPRETER_LIT_RE.match(pb_args[0]):
                            pb_argv0_exprs.append(pb_args[0])
                        else:
                            all_non_shell_multi = False
                    else:
                        all_non_shell_multi = False
                only_non_shell_multiarg_pb = all_non_shell_multi and bool(pb_argv0_exprs)

        used_indices: set[int] = set()
        for idx, (thint, pname) in enumerate(specs):
            if len(pname) < 2:
                continue
            if re.search(r"(?:Stream|Socket|Connection|Callback|Context|SQLiteDatabase)\b", thint) or pname in {
                "serial",
                "callback",
                "cb",
                "db",
                "outputStream",
                "inputStream",
            }:
                continue
            if not re.search(rf"\b{re.escape(pname)}\b", sink_body):
                continue
            if only_non_shell_multiarg_pb:
                if not any(re.search(rf"\b{re.escape(pname)}\b", a0) for a0 in pb_argv0_exprs):
                    continue
            # For SQL wrappers, require the parameter to participate in SQL string concatenation/interpolation
            # (never classify parameterized `where = COL + "=?"` + `selectionArgs = new String[]{pname}` DAO helpers
            # whose only `+ pname` is inside a `Log.e(...)` or `throw new ...` statement as unsafe SQL sinks!)
            if matched_sig in {"sql_provider", "sql_query", "sql_nosql_query"}:
                if not re.search(
                    rf"(?:\+\s*[^;\n]{{0,80}}\b{re.escape(pname)}\b|\b{re.escape(pname)}\b\s*\+|\$\{{\s*{re.escape(pname)}\b|\.\s*\${re.escape(pname)}\b)",
                    sink_body,
                ):
                    continue
            used_indices.add(idx)
        if not used_indices:
            continue
        if n.method_name in wrappers:
            wrappers[n.method_name]["param_indices"].update(used_indices)
        else:
            wrappers[n.method_name] = {
                "signal": matched_sig,
                "language": n.language,
                "class_name": n.class_name,
                "param_indices": used_indices,
                "file_path": n.file_path,
            }
    return wrappers


def _split_call_args(arg_str: str) -> list[str]:
    args: list[str] = []
    depth = 0
    cur: list[str] = []
    in_q = ""
    i = 0
    while i < len(arg_str):
        ch = arg_str[i]
        if in_q:
            cur.append(ch)
            if ch == "\\" and i + 1 < len(arg_str):
                i += 1
                cur.append(arg_str[i])
            elif ch == in_q:
                in_q = ""
        else:
            if ch in {"'", '"', "`"}:
                in_q = ch
                cur.append(ch)
            elif ch in "([{":
                depth += 1
                cur.append(ch)
            elif ch in ")]}":
                depth = max(0, depth - 1)
                cur.append(ch)
            elif ch == "," and depth == 0:
                args.append("".join(cur).strip())
                cur = []
            else:
                cur.append(ch)
        i += 1
    if cur:
        args.append("".join(cur).strip())
    return args


def _iter_file_functions(text: str, ext: str, default_cls: str) -> list[tuple[str, str, int, int, str]]:
    """Lightweight function extractor returning `(class_name, method_name, start_line, end_line, body)`."""
    out: list[tuple[str, str, int, int, str]] = []
    if ext in {".java", ".kt"}:
        it = KOTLIN_FUN_RE.finditer(text) if ext == ".kt" else JAVA_METHOD_RE.finditer(text)
        for m in it:
            name = m.group(1)
            if name in JAVA_CONTROL_KEYWORDS:
                continue
            ob = m.end() - 1
            if ob < 0 or ob >= len(text) or text[ob] != "{":
                continue
            cb = find_matching_brace_c_style(text, ob)
            if cb == -1:
                continue
            out.append((default_cls, name, offset_to_line(text, m.start()), offset_to_line(text, cb), text[m.start() : cb + 1]))
    elif ext in {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".ets"}:
        cands: list[tuple[int, int, str]] = []
        for m in JS_FUNC_DECL_RE.finditer(text):
            if m.group(1) not in JS_KEYWORDS:
                cands.append((m.start(), m.end() - 1, m.group(1)))
        for m in JS_ASSIGNED_FN_RE.finditer(text):
            nm = m.group(1) or m.group(2) or ""
            if nm and nm not in JS_KEYWORDS:
                cands.append((m.start(), m.end() - 1, nm))
        for m in JS_METHOD_RE.finditer(text):
            if m.group(1) not in JS_KEYWORDS:
                cands.append((m.start(), m.end() - 1, m.group(1)))
        cands.sort(key=lambda x: x[0])
        seen: set[tuple[int, int]] = set()
        for so, ob, nm in cands:
            cb = find_matching_brace_js(text, ob)
            if cb == -1:
                continue
            sl, el = offset_to_line(text, so), offset_to_line(text, cb)
            if (sl, el) not in seen:
                seen.add((sl, el))
                out.append((default_cls, nm, sl, el, text[so : cb + 1]))
    elif ext in {".php", ".phtml", ".inc"}:
        for m in PHP_FUNC_RE.finditer(text):
            nm = m.group(1)
            ob = m.end() - 1
            cb = find_matching_brace_php(text, ob)
            if cb != -1:
                out.append((default_cls, nm, offset_to_line(text, m.start()), offset_to_line(text, cb), text[m.start() : cb + 1]))
    elif ext in {".c", ".cc", ".cpp", ".cxx", ".h", ".hpp"}:
        for m in CPP_FUNC_DEF_RE.finditer(text):
            raw_sym = m.group(1).strip()
            nm = raw_sym.rsplit("::", 1)[-1].lstrip("~")
            if nm in CPP_KEYWORDS:
                continue
            ob = m.end() - 1
            cb = find_matching_brace_c_style(text, ob)
            if cb != -1:
                out.append((default_cls, nm, offset_to_line(text, m.start()), offset_to_line(text, cb), text[m.start() : cb + 1]))
    return out


def promote_unsanitized_sink_wrapper_callers(
    nodes: list[SurfaceNode],
    file_entries: list[tuple[Path, str]],
    *,
    source_root: Path | None = None,
) -> int:
    """Promote or enrich 1-hop callers passing unsanitized dynamic data into derived sink wrappers."""
    wrappers = discover_derived_sink_wrappers(nodes)
    if not wrappers:
        return 0

    existing_by_span: dict[tuple[str, int, int], SurfaceNode] = {
        (n.file_path, n.start_line, n.end_line): n for n in nodes
    }

    # Fast path: 32-core Rayon + Tree-sitter AST native Rust caller scanner
    if source_root is not None and file_entries:
        rel_list = [rel for _, rel in file_entries]
        rust_hits = rust_scan_derived_sinks(source_root, rel_list, wrappers)
        if rust_hits is not None:
            promoted = 0
            for h in rust_hits:
                hm = str(h.get("method_name") or "")
                hc = str(h.get("class_name") or "")
                if "$r8$lambda$" in hm or "$$ExternalSyntheticLambda" in hc or hm.startswith("access$"):
                    continue
                rel_path = h["rel_path"]
                sl = int(h["start_line"])
                el = int(h["end_line"])
                matched_sig = h["signal"]
                matched_wrapper = h["wrapper_name"]
                high_conf = bool(h["high_conf_unsanitized"])
                existing = existing_by_span.get((rel_path, sl, el))
                if existing is not None:
                    if matched_sig not in existing.signals:
                        existing.signals.append(matched_sig)
                    existing.context["derived_sink_wrapper"] = matched_wrapper
                    if high_conf:
                        existing.context["unsanitized_derived_sink_flow"] = True
                    promoted += 1
                else:
                    lang_tag = h["language"]
                    body = h["snippet"]
                    meth_name = h["method_name"]
                    has_guard = bool(
                        JAVA_GUARD_CHECK_RE.search(body)
                        if lang_tag == "java"
                        else (JS_GUARD_CHECK_RE.search(body) if lang_tag in {"js", "ts"} else PHP_GUARD_CHECK_RE.search(body))
                    )
                    raw_id = f"{lang_tag}:{rel_path}:{sl}:{meth_name}"
                    node_id = hashlib.sha1(raw_id.encode("utf-8")).hexdigest()[:12]
                    ctx: dict[str, Any] = {"derived_sink_wrapper": matched_wrapper}
                    if high_conf:
                        ctx["unsanitized_derived_sink_flow"] = True
                    new_node = SurfaceNode(
                        node_id=node_id,
                        language=lang_tag,
                        file_path=rel_path,
                        module_name=str(Path(rel_path).parent).replace("\\", "/").lstrip("."),
                        class_name=h["class_name"],
                        method_name=meth_name,
                        start_line=sl,
                        end_line=el,
                        line_count=el - sl + 1,
                        signals=[matched_sig],
                        has_guard_check=has_guard,
                        priority_score=32.0 if high_conf else 22.0,
                        context=ctx,
                        snippet=body,
                    )
                    nodes.append(new_node)
                    existing_by_span[(rel_path, sl, el)] = new_node
                    promoted += 1
            return promoted

    wrapper_names = sorted(wrappers.keys(), key=len, reverse=True)
    call_re = re.compile(r"\b(" + "|".join(re.escape(w) for w in wrapper_names) + r")\s*\(([^;]{1,280})\)")

    promoted = 0

    for fpath, rel_path in file_entries:
        ext = fpath.suffix.lower()
        try:
            if fpath.stat().st_size > 512_000:
                continue
            if ext in {".js", ".bundle", ".jsbundle"} and is_js_bundle_file(fpath):
                continue
            text = fpath.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

        if not any(w in text for w in wrapper_names):
            continue

        file_has_sanitizer = bool(_INTERNAL_SANITIZER_RE.search(text))
        default_cls = fpath.stem
        if ext in {".js", ".ts", ".jsx", ".tsx"}:
            cm = JS_CLASS_RE.search(text[:32768])
            if cm:
                default_cls = cm.group(1)
        elif ext in {".php", ".phtml"}:
            cm = PHP_CLASS_RE.search(text[:32768])
            if cm:
                default_cls = cm.group(1)

        for cls_name, meth_name, sl, el, body in _iter_file_functions(text, ext, default_cls):
            if (
                meth_name in wrappers
                or _MIGRATION_CALLER_RE.match(meth_name)
                or "$r8$lambda$" in meth_name
                or "$$ExternalSyntheticLambda" in cls_name
                or meth_name.startswith("access$")
            ):
                continue
            sanitized_vars: set[str] = set(_SANITIZER_CALL_EXTRACT_RE.findall(body))
            const_vars: set[str] = set(_CONST_VAR_ASSIGN_RE.findall(body))
            # Propagate sanitization 1 hop through character-copy / slice / trim assignments (e.g. `out = out + t[i]`)
            for am in re.finditer(r"\b([A-Za-z_$][\w$]*)\s*\+?=\s*([^;\n]{2,200})", body):
                lhs, rhs = am.group(1), am.group(2)
                src_ids = [
                    tok
                    for tok in _IDENT_RE.findall(rhs)
                    if not tok.isupper() and tok not in {lhs, "i", "j", "k", "idx", "trim", "slice", "substring", "undefined"}
                ]
                if src_ids and all(tok in sanitized_vars for tok in src_ids):
                    sanitized_vars.add(lhs)
            concat_vars: set[str] = set()
            for am in re.finditer(r"\b([A-Za-z_$][\w$]*)\s*(\+?=)\s*([^;\n]{3,200})", body):
                lhs, op, rhs = am.group(1), am.group(2), am.group(3)
                if (op == "+=" or _CONCAT_OR_TEMPLATE_ARG_RE.search(rhs)) and lhs not in sanitized_vars:
                    rhs_ids = [
                        tok
                        for tok in _IDENT_RE.findall(rhs)
                        if not tok.isupper() and tok not in {"String", "format", "new", "true", "false"}
                    ]
                    if rhs_ids:
                        concat_vars.add(lhs)
                        const_vars.discard(lhs)

            brace_pos = body.find("{")
            fn_header = body[:brace_pos] if brace_pos != -1 else body[:200]
            lang_tag = (
                "java"
                if ext in {".java", ".kt"}
                else ("ts" if ext in {".ts", ".tsx", ".ets"} else ("js" if ext in {".js", ".mjs", ".cjs", ".jsx"} else ("php" if ext in {".php", ".phtml", ".inc"} else ("c" if ext == ".c" else "cpp"))))
            )
            fn_params = {
                nm
                for ty, nm in _extract_param_specs(fn_header, lang_tag)
                if nm not in {"callback", "cb", "metrics", "preferences"}
                and ty not in {"Metrics", "SharedPreferences", "Progress", "Context", "Trainer", "MainWindow", "StoredFileHelper"}
            }

            matched_wrapper: str | None = None
            matched_sig: str | None = None
            high_conf_unsanitized = False
            has_regex_guard = bool(re.search(r"\b(?:matcher\.find|Pattern\.matches|isValid\w*|verify\w*)\s*\(", body))

            for cm in call_re.finditer(body):
                wname = cm.group(1)
                winfo = wrappers[wname]
                args = _split_call_args(cm.group(2))
                if not args:
                    continue
                cand_args = [args[i] for i in sorted(winfo["param_indices"]) if i < len(args)] or args
                for a in cand_args:
                    if (
                        _STRING_LIT_ONLY_RE.match(a)
                        or _STREAM_OR_CTX_ARG_RE.search(a)
                        or a.lstrip().startswith("{")
                        or "->" in a
                    ):
                        continue
                    if _INTERNAL_SANITIZER_RE.search(a):
                        continue
                    arg_ids = [
                        tok
                        for tok in _IDENT_RE.findall(a)
                        if not tok.isupper()
                        and not (tok[0].isupper() and f"{tok}." in a)
                        and tok not in {"this", "self", "util", "String", "info", "metrics", "preferences"}
                    ]
                    if not arg_ids:
                        continue
                    if all(tok in sanitized_vars or tok in const_vars for tok in arg_ids):
                        continue

                    matched_wrapper = wname
                    matched_sig = winfo["signal"]
                    has_ext_in = bool(
                        fn_params
                        or re.search(r"\b(?:getIntent|getStringExtra|getQueryParameter)\s*\(|\breq\.|\$_", body)
                    )
                    is_swing_ui = "javax.swing." in text or "JOptionPane" in body
                    if not has_regex_guard and has_ext_in and not is_swing_ui and (
                        _CONCAT_OR_TEMPLATE_ARG_RE.search(a)
                        or any(tok in concat_vars for tok in arg_ids)
                        or (any(tok in fn_params for tok in arg_ids) and not _INTERNAL_SANITIZER_RE.search(body))
                        or (file_has_sanitizer and bool(sanitized_vars))
                    ):
                        high_conf_unsanitized = True
                        break
                if high_conf_unsanitized:
                    break

            if not matched_wrapper or not matched_sig:
                continue

            existing = existing_by_span.get((rel_path, sl, el))
            if existing is not None:
                if matched_sig not in existing.signals:
                    existing.signals.append(matched_sig)
                existing.context["derived_sink_wrapper"] = matched_wrapper
                if high_conf_unsanitized:
                    existing.context["unsanitized_derived_sink_flow"] = True
                promoted += 1
            else:
                has_guard = bool(
                    JAVA_GUARD_CHECK_RE.search(body)
                    if lang_tag == "java"
                    else (JS_GUARD_CHECK_RE.search(body) if lang_tag in {"js", "ts"} else PHP_GUARD_CHECK_RE.search(body))
                )
                raw_id = f"{lang_tag}:{rel_path}:{sl}:{meth_name}"
                node_id = hashlib.sha1(raw_id.encode("utf-8")).hexdigest()[:12]
                ctx: dict[str, Any] = {"derived_sink_wrapper": matched_wrapper}
                if high_conf_unsanitized:
                    ctx["unsanitized_derived_sink_flow"] = True
                new_node = SurfaceNode(
                    node_id=node_id,
                    language=lang_tag,
                    file_path=rel_path,
                    module_name=str(Path(rel_path).parent).replace("\\", "/").lstrip("."),
                    class_name=cls_name,
                    method_name=meth_name,
                    start_line=sl,
                    end_line=el,
                    line_count=el - sl + 1,
                    signals=[matched_sig],
                    has_guard_check=has_guard,
                    priority_score=32.0 if high_conf_unsanitized else 22.0,
                    context=ctx,
                    snippet=body,
                )
                nodes.append(new_node)
                existing_by_span[(rel_path, sl, el)] = new_node
                promoted += 1

    return promoted
