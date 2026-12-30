"""JS / TS -> Micro-IR Lowerer (extracted from py_js_multihop.py in v3.0)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from .ir_models import *  # noqa: F401,F403
from .python_lowerer import _atom_mentions_var, _atoms_conflict, _purge_atoms_for_var  # shared helpers

# ---------------------------------------------------------------------------
# 2. JS / TS -> Micro-IR Lowerer (ESM + CommonJS + Express/Electron Routes)
# ---------------------------------------------------------------------------

def _js_strip_comments_quote_aware(text: str) -> str:
    """Strip `//...` and `/*...*/` comments outside string/template literals while preserving line numbers."""
    out: list[str] = []
    i = 0
    n = len(text)
    q: str | None = None
    esc = False
    while i < n:
        ch = text[i]
        if q is not None:
            out.append(ch)
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == q:
                q = None
            i += 1
            continue
        if ch in {"'", '"', "`"}:
            q = ch
            out.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < n:
            nxt = text[i + 1]
            if nxt == "/":
                i += 2
                while i < n and text[i] != "\n":
                    i += 1
                continue
            if nxt == "*":
                i += 2
                while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                    if text[i] == "\n":
                        out.append("\n")
                    i += 1
                i += 2
                continue
        out.append(ch)
        i += 1
    return "".join(out)


_JS_BLOCK_COMMENT_RE = re.compile(r"/\*[\s\S]*?\*/")
_JS_LINE_COMMENT_RE = re.compile(r"//[^\n]*")

_JS_ESM_IMPORT_RE = re.compile(
    r"""^\s*import\s+(?:\{\s*([^}]+)\s*\}|([A-Za-z_$][\w$]*)|\*\s+as\s+([A-Za-z_$][\w$]*))\s+from\s+['"]([^'"]+)['"]""",
    re.MULTILINE,
)
_JS_CJS_REQUIRE_RE = re.compile(
    r"""\b(?:const|let|var)\s+(?:\{\s*([^}]+)\s*\}|([A-Za-z_$][\w$]*))\s*=\s*require\s*\(\s*['"]([^'"]+)['"]\s*\)"""
)
_JS_FN_HEADER_RE = re.compile(
    r"""^[ \t]*(?:export\s+(?:default\s+)?)?(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\(([^)]*)\)\s*(?::\s*(?:[^{=;]|<[^{};]*>)+)?\s*\{"""
    r"""|^[ \t]*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?(?:\(([^)]*)\)|([A-Za-z_$][\w$]*))\s*(?::\s*[^=]+)?=>\s*\{"""
    r"""|^[ \t]*(?:module\.)?exports\.([A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?function\s*\(([^)]*)\)\s*\{"""
    r"""|^[ \t]*(?:module\.)?exports\.([A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?\(([^)]*)\)\s*=>\s*\{"""
    r"""|^[ \t]*(module\.exports)\s*=\s*(?:async\s+)?function(?:\s+([A-Za-z_$][\w$]*))?\s*\(([^)]*)\)\s*\{"""
    r"""|^[ \t]*(module\.exports)\s*=\s*(?:async\s+)?\(([^)]*)\)\s*=>\s*\{""",
    re.MULTILINE,
)
_JS_ONE_LINE_ARROW_RE = re.compile(
    r"""^[ \t]*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?(?:\(([^)]*)\)|([A-Za-z_$][\w$]*))\s*=>\s*([^\n{;]+);?""",
    re.MULTILINE,
)
_JS_ROUTE_INLINE_RE = re.compile(
    r"""\b(?:app|router|server|fastify)\.(get|post|put|delete|patch|all|use)\s*\(\s*['"]([^'"]+)['"]\s*,\s*(?:async\s+)?\(([^)]*)\)\s*(?:=>)?\s*\{"""
    r"""|\bipcMain\.(handle|on)\s*\(\s*['"]([^'"]+)['"]\s*,\s*(?:async\s+)?\(([^)]*)\)\s*(?:=>)?\s*\{"""
)
_JS_ROUTE_REF_RE = re.compile(
    r"""\b(?:app|router|server|fastify)\.(?:get|post|put|delete|patch|all)\s*\(\s*['"][^'"]+['"]\s*,\s*([A-Za-z_$][\w$]*)\s*\)"""
    r"""|\bipcMain\.(?:handle|on)\s*\(\s*['"][^'"]+['"]\s*,\s*([A-Za-z_$][\w$]*)\s*\)"""
)
_JS_CLASS_HDR_RE = re.compile(
    r"""^[ \t]*(?:export\s+)?class\s+([A-Za-z_$][\w$]*)(?:\s+extends\s+([A-Za-z_$][\w$]*))?\s*\{""",
    re.MULTILINE,
)
_JS_CLASS_METH_RE = re.compile(
    r"""^[ \t]*(?:(?:public|private|protected|static|readonly|override|async)\s+)*([A-Za-z_$][\w$]*)\s*(?:<[^<>;{}\r\n]{1,120}>)?\s*\(((?:[^;{}()]|\{[^{};]{0,120}\}){0,450})\)\s*(?::\s*(?:[^{=;]|<[^{};]*>){1,160})?\s*\{""",
    re.MULTILINE,
)
_JS_KEYWORDS_SKIP: frozenset[str] = frozenset(
    {"if", "for", "while", "switch", "catch", "function", "return", "else", "try", "constructor"}
)
_JS_IDENT_RE = re.compile(r"\b([A-Za-z_$][\w$]*)\b")
_JS_CALL_RE = re.compile(r"\b((?:[A-Za-z_$][\w$]*\.)*[A-Za-z_$][\w$]*)\s*\(")
_JS_CONST_LIT_RE = re.compile(
    r"""^\s*(?:'[^']*'|"[^"]*"|`[^`${}]*`|-?\d+(?:\.\d+)?|true|false|null|undefined)\s*$"""
)


def _js_module_key_from_rel(rel_path: str) -> str:
    p = rel_path.replace("\\", "/")
    for ext in (".tsx", ".ts", ".jsx", ".mjs", ".cjs", ".js"):
        if p.endswith(ext):
            p = p[: -len(ext)]
            break
    if p.endswith("/index"):
        p = p[: -len("/index")]
    return p.strip("/")


def _resolve_js_import_key(cur_rel: str, spec: str) -> str:
    if not spec.startswith("."):
        return spec
    parts = cur_rel.replace("\\", "/").split("/")[:-1]
    for seg in spec.split("/"):
        if seg in {"", "."}:
            continue
        if seg == "..":
            if parts:
                parts.pop()
        else:
            parts.append(seg)
    joined = "/".join(parts)
    return _js_module_key_from_rel(joined)


def _js_split_top_args(arg_s: str) -> list[str]:
    out: list[str] = []
    depth = 0
    cur: list[str] = []
    q: str | None = None
    esc = False
    for ch in arg_s:
        if q is not None:
            cur.append(ch)
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == q:
                q = None
            continue
        if ch in {'"', "'", "`"}:
            q = ch
            cur.append(ch)
        elif ch in "([{":
            depth += 1
            cur.append(ch)
        elif ch in ")]}":
            depth = max(0, depth - 1)
            cur.append(ch)
        elif ch == "," and depth == 0:
            out.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    tail = "".join(cur).strip()
    if tail:
        out.append(tail)
    return out


def _js_extract_paren(text: str, open_idx: int) -> tuple[str, int] | None:
    if open_idx < 0 or open_idx >= len(text) or text[open_idx] != "(":
        return None
    depth = 0
    q: str | None = None
    esc = False
    for i in range(open_idx, len(text)):
        ch = text[i]
        if q is not None:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == q:
                q = None
            continue
        if ch in {'"', "'", "`"}:
            q = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return text[open_idx + 1 : i], i
    return None


def _js_clean_param_names(param_str: str) -> list[str]:
    params: list[str] = []
    for raw in _js_split_top_args(param_str):
        p = raw.split("=", 1)[0].split(":", 1)[0].strip().lstrip(".")
        if p and re.fullmatch(r"[A-Za-z_$][\w$]*", p):
            params.append(p)
    return params


_JS_BUILTIN_GLOBALS: frozenset[str] = frozenset(
    {
        "true", "false", "null", "undefined", "new", "await", "return", "typeof", "const", "let", "var",
        "void", "delete", "in", "instanceof", "throw", "Error", "TypeError", "RangeError", "SyntaxError",
        "Object", "Array", "String", "Number", "Boolean", "BigInt", "RegExp", "Function", "Math", "JSON",
        "Date", "Promise", "Map", "Set", "Buffer", "URL", "console", "path", "fs", "os", "util", "utils",
        "DOMPurify", "sqlstring", "validator",
    }
)

_JS_PROP_CHAIN_RE = re.compile(
    r"""\b([A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*|\s*\[\s*(?:'[^'\.\]]+'|"[^"\.\]]+")\s*\])*)"""
)

_JS_DIRECT_INLINE_ESCAPE_CALL_RE = re.compile(
    r"^\s*(?:JSON\.stringify|shellEscape|escapeshellarg|sanitizeShellString|DOMPurify\.sanitize|escapeHtml|sqlstring\.escape|parseInt|parseFloat|Number|BigInt)\s*\("
)


def _js_normalize_access_chain(raw_chain: str) -> str:
    s = re.sub(r"\s+", "", raw_chain)
    s = re.sub(r"""\[(?:'([^'\.\]]+)'|"([^"\.\]]+)")\]""", lambda m: "." + (m.group(1) or m.group(2)), s)
    return s


def _js_is_const_expr(expr: str) -> bool:
    s = expr.strip()
    if not s:
        return True
    if _JS_CONST_LIT_RE.match(s):
        return True
    # Multi-part string concatenation `'a' + '\n' + "b"`
    if "+" in s:
        parts = _js_split_top_binop(s, "+")
        if len(parts) >= 2 and all(_JS_CONST_LIT_RE.match(p) for p in parts):
            return True
    return False


def _js_split_top_binop(expr: str, op_ch: str) -> list[str]:
    out: list[str] = []
    depth = 0
    cur: list[str] = []
    q: str | None = None
    esc = False
    i = 0
    n = len(expr)
    while i < n:
        ch = expr[i]
        if q is not None:
            cur.append(ch)
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == q:
                q = None
            i += 1
            continue
        if ch in {'"', "'", "`"}:
            q = ch
            cur.append(ch)
        elif ch in "([{":
            depth += 1
            cur.append(ch)
        elif ch in ")]}":
            depth = max(0, depth - 1)
            cur.append(ch)
        elif depth == 0 and ch == op_ch and (i + 1 >= n or expr[i + 1] != "=") and (i == 0 or expr[i - 1] != op_ch):
            out.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
        i += 1
    tail = "".join(cur).strip()
    if tail:
        out.append(tail)
    return out


def _js_split_top_ternary(expr: str) -> tuple[str, str, str] | None:
    s = expr.strip()
    if "?" not in s or ":" not in s:
        return None
    depth = 0
    q: str | None = None
    esc = False
    q_idx = -1
    ternary_nesting = 0
    i = 0
    n = len(s)
    while i < n:
        ch = s[i]
        if q is not None:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == q:
                q = None
            i += 1
            continue
        if ch in {'"', "'", "`"}:
            q = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth = max(0, depth - 1)
        elif depth == 0:
            if ch == "?" and (i + 1 >= n or s[i + 1] not in {".", "?"}):
                if q_idx == -1:
                    q_idx = i
                else:
                    ternary_nesting += 1
            elif ch == ":" and q_idx != -1:
                if ternary_nesting == 0:
                    return s[:q_idx].strip(), s[q_idx + 1 : i].strip(), s[i + 1 :].strip()
                ternary_nesting -= 1
        i += 1
    return None


def _js_is_wrapped_sanitizer_term(term: str) -> set[str]:
    t = term.strip()
    if not _JS_DIRECT_INLINE_ESCAPE_CALL_RE.match(t):
        if re.match(r"^\s*path\.basename\s*\(", t):
            open_p = t.find("(")
            pc = _js_extract_paren(t, open_p)
            if pc is not None and pc[1] == len(t) - 1:
                return {"path"}
        return set()
    open_p = t.find("(")
    pc = _js_extract_paren(t, open_p)
    if pc is None or pc[1] != len(t) - 1:
        return set()
    if re.match(r"^\s*(?:parseInt|parseFloat|Number|BigInt)\s*\(", t):
        return {"escape", "path", "host", "opt_nodash"}
    return {"escape"}


def _js_collect_vars(
    expr: str,
    *,
    skip_inline_sanitized_subtrees: bool = False,
    mod_func_names: set[str] | None = None,
) -> set[str]:
    s = expr.strip()
    if not s or _js_is_const_expr(s):
        return set()

    if skip_inline_sanitized_subtrees:
        if _js_is_wrapped_sanitizer_term(s):
            return set()
        plus_terms = _js_split_top_binop(s, "+")
        if len(plus_terms) >= 2:
            acc_v: set[str] = set()
            for pt in plus_terms:
                acc_v |= _js_collect_vars(pt, skip_inline_sanitized_subtrees=True, mod_func_names=mod_func_names)
            return acc_v

    fn_syms = mod_func_names or set()
    interp_vars: set[str] = set()
    for tm in re.finditer(r"`(?:\\.|[^`\\])*`", s):
        for im in re.finditer(r"\$\{([^}]+)\}", tm.group(0)):
            interp_vars |= _js_collect_vars(
                im.group(1),
                skip_inline_sanitized_subtrees=skip_inline_sanitized_subtrees,
                mod_func_names=mod_func_names,
            )

    # Strip regex literals `/.../flags` and string/template literals before scanning identifiers
    no_str = re.sub(r"""'[^']*'|"[^"]*"|`(?:\\.|[^`\\])*`""", " '' ", s)
    no_rx = re.sub(r"(?<=[=(!,?:&|])\s*/(?![/*])(?:\\.|[^/\\\n])+/[gimsuy]*", " ", no_str)

    out: set[str] = set()
    for m in _JS_PROP_CHAIN_RE.finditer(no_rx):
        raw_c = m.group(1)
        norm_c = _js_normalize_access_chain(raw_c)
        after = no_rx[m.end() :].lstrip()
        is_call_head = after.startswith("(")
        parts = norm_c.split(".")
        root = parts[0]
        if root in _JS_BUILTIN_GLOBALS or root in fn_syms:
            continue
        if is_call_head:
            # e.g. `shellEscape(x)` -> skip callee `shellEscape`; `escapeFn.toString()` on `*Fn` callback -> skip;
            # `str.trim()` -> keep receiver `str`
            if len(parts) >= 2:
                recv_chain = ".".join(parts[:-1])
                meth = parts[-1]
                if meth == "toString" and (
                    recv_chain in fn_syms or re.search(r"(?:Fn|Function|Callback)$", recv_chain)
                ):
                    continue
                if recv_chain != "this" and root not in _JS_BUILTIN_GLOBALS:
                    out.add(recv_chain)
            continue
        if norm_c == "this":
            continue
        if len(parts) >= 2 and parts[-1] == "length":
            out.add(".".join(parts[:-1]))
            continue
        out.add(norm_c)
    return out | interp_vars


def _js_extract_bracket(text: str, open_idx: int) -> tuple[str, int] | None:
    if open_idx < 0 or open_idx >= len(text) or text[open_idx] != "[":
        return None
    depth = 0
    q: str | None = None
    esc = False
    for i in range(open_idx, len(text)):
        ch = text[i]
        if q is not None:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == q:
                q = None
            continue
        if ch in {'"', "'", "`"}:
            q = ch
        elif ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
            if depth == 0:
                return text[open_idx + 1 : i], i
    return None


def _js_expr_is_anchored_path(expr: str) -> bool:
    s = expr.strip()
    if re.match(r"^(?:['\"]\.?/|`\.?/)", s):
        return True
    if re.search(r"\b(?:path\.resolve|(?:fs\.)?realpathSync)\s*\(", s):
        return True
    if re.search(r"\b(?:resolve|join)\s*\(\s*['\"]\.?/", s):
        return True
    return False


def _js_effective_inline_guards(expr: str) -> set[str] | None:
    s = expr.strip()
    if not s or _js_is_const_expr(s):
        return None
    tern = _js_split_top_ternary(s)
    if tern is not None:
        _, t_e, f_e = tern
        g1 = _js_effective_inline_guards(t_e)
        g2 = _js_effective_inline_guards(f_e)
        return g2 if g1 is None else (g1 if g2 is None else (g1 & g2))
    direct = _js_is_wrapped_sanitizer_term(s)
    if direct:
        return set(direct)
    if s.startswith("`") and s.endswith("`") and len(s) >= 2:
        inter_t: set[str] | None = None
        for im in re.finditer(r"\$\{([^}]+)\}", s):
            gi = _js_effective_inline_guards(im.group(1))
            if gi is not None:
                inter_t = set(gi) if inter_t is None else (inter_t & gi)
        if _js_expr_is_anchored_path(s):
            inter_t = set(inter_t or set()) | {"path", "opt_nodash", "opt_path_anchored"}
        return inter_t
    plus_terms = _js_split_top_binop(s, "+")
    if len(plus_terms) >= 2:
        inter_p: set[str] | None = None
        for pt in plus_terms:
            gp = _js_effective_inline_guards(pt)
            if gp is not None:
                inter_p = set(gp) if inter_p is None else (inter_p & gp)
        if _js_expr_is_anchored_path(s):
            inter_p = set(inter_p or set()) | {"path", "opt_nodash", "opt_path_anchored"}
        return inter_p
    return set()


def _js_inline_guards(expr: str, *, file_has_proto_keys: bool = False) -> tuple[set[str], set[str]]:
    eff = _js_effective_inline_guards(expr)
    guards: set[str] = set(eff) if eff else set()
    origins: set[str] = set()
    if _js_expr_is_anchored_path(expr):
        guards |= {"path", "opt_nodash", "opt_path_anchored"}
    if re.search(r"\b(?:Object\.hasOwn|\.hasOwnProperty|Object\.create\s*\(\s*null\s*\)|createNullProtoObjWherePossible)\b", expr):
        guards.add("proto")
    if file_has_proto_keys and re.search(r"\.includes\s*\(", expr):
        guards.add("proto")
    if re.search(r"['\"]__proto__['\"]", expr) and re.search(r"['\"]constructor['\"]", expr):
        guards.add("proto")
    m_res = re.search(r"\b(?:path\.(?:resolve|normalize|join)|(?:fs\.)?realpathSync|new\s+URL)\s*\(([^)]+)\)", expr)
    if m_res:
        origins |= _js_collect_vars(m_res.group(1))
    return guards, origins


def _js_mask_strings_same_len(expr: str) -> str:
    chars = list(expr)
    q: str | None = None
    esc = False
    for idx, ch in enumerate(chars):
        if q is not None:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == q:
                q = None
            chars[idx] = " "
            continue
        if ch in {"'", '"', "`"}:
            q = ch
            chars[idx] = " "
    return "".join(chars)


def _js_extract_calls(expr: str, line_no: int) -> list[_IrCall]:
    out: list[_IrCall] = []
    masked = _js_mask_strings_same_len(expr)
    for m in _JS_CALL_RE.finditer(masked):
        raw = m.group(1)
        if raw in {"if", "for", "while", "switch", "catch", "function", "return", "typeof", "with"}:
            continue
        pc = _js_extract_paren(expr, m.end() - 1)
        if pc is None:
            continue
        args = _js_split_top_args(pc[0])
        if "." in raw:
            recv, bare = raw.rsplit(".", 1)
        else:
            recv, bare = "", raw
        out.append(
            _IrCall(
                raw_callee=raw,
                bare_name=bare,
                receiver=recv,
                arg_vars=[_js_collect_vars(a) for a in args],
                arg_is_const=[bool(_JS_CONST_LIT_RE.match(a)) for a in args],
                line=line_no,
                arg_inline_guards=[set(_js_effective_inline_guards(a) or ()) for a in args],
            )
        )
    return out


_JS_SPAWN_CALL_RE = re.compile(
    r"\b(?:(?:cp|child_process|execa)\.|this\._?)?(?:_?spawn(?:Sync|Async)?|_?execFile(?:Sync|Async)?|execa)\s*\("
)


def _js_extract_cwe88_sinks(
    body_text: str,
    base_line: int,
    *,
    mod_str_consts: dict[str, str],
    mod_const_arrays: set[str],
) -> list[_Cwe88Sink]:
    """Extract structured `_Cwe88Sink` items from non-shell JS/TS `spawn`/`execFile` calls (single or multi-line)."""
    sinks: list[_Cwe88Sink] = []
    local_arrays: dict[str, str] = {}
    for m_arr in re.finditer(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(\[[^;]{1,300}\])", body_text):
        local_arrays[m_arr.group(1)] = m_arr.group(2)

    for m in _JS_SPAWN_CALL_RE.finditer(body_text):
        open_p = m.end() - 1
        pc = _js_extract_paren(body_text, open_p)
        if pc is None:
            continue
        call_inner, _ = pc
        top_args = _js_split_top_args(call_inner)
        if len(top_args) < 2:
            continue
        # Skip explicit `{ ..., shell: true }` (handled by CWE-78 `command_exec`)
        if len(top_args) >= 3 and re.search(r"\bshell\s*:\s*true\b", top_args[2]):
            continue
        bin_base = _normalize_cwe88_binary_name(top_args[0], mod_str_consts)
        if bin_base not in _CWE88_SENSITIVE_BINS:
            continue

        arr_arg = top_args[1].strip()
        if not arr_arg.startswith("[") and arr_arg in local_arrays:
            arr_arg = local_arrays[arr_arg]
        if not arr_arg.startswith("["):
            # Raw dynamic array variable `spawn('tar', userArgs)` without inline array literal
            vs_raw = _js_collect_vars(arr_arg)
            if vs_raw and not (vs_raw <= mod_const_arrays):
                ln = base_line + body_text[: m.start()].count("\n")
                sinks.append(
                    _Cwe88Sink(
                        line=ln,
                        binary=bin_base,
                        subcmd="",
                        unseparated_pos_vars=[vs_raw],
                        option_bag_vars=[vs_raw],
                    )
                )
            continue

        bc = _js_extract_bracket(arr_arg, 0)
        if bc is None:
            continue
        elts = _js_split_top_args(bc[0])
        lit_tokens: list[str | None] = []
        for e in elts:
            es = e.strip()
            if len(es) >= 2 and es[0] in {"'", '"'} and es[-1] == es[0]:
                lit_tokens.append(es[1:-1])
            elif es in mod_str_consts:
                lit_tokens.append(mod_str_consts[es])
            else:
                lit_tokens.append(None)

        if bin_base == "ssh" and "-G" in lit_tokens:
            continue
        subcmd = lit_tokens[0] if (lit_tokens and lit_tokens[0] is not None and not lit_tokens[0].startswith("-")) else ""
        if bin_base == "git" and subcmd and subcmd not in {"clone", "fetch", "pull", "push", "ls-remote", "archive", "remote"}:
            continue

        unsep: list[set[str]] = []
        opt_bags: list[set[str]] = []
        post_delim_pos: list[set[str]] = []
        all_dyn_pos: list[set[str]] = []
        all_dyn_exprs: list[tuple[str, set[str]]] = []
        seen_delim = False
        consume_safe = False
        consume_danger = False
        has_curl_proto_lock = False

        for idx_e, elt_raw in enumerate(elts):
            es = elt_raw.strip()
            lit_v = lit_tokens[idx_e]
            if lit_v == "--":
                seen_delim = True
                consume_safe = False
                consume_danger = False
                continue
            if idx_e == 0 and subcmd:
                continue

            if not seen_delim and lit_v is not None:
                if bin_base == "curl" and (lit_v == "--proto" or lit_v.startswith("--proto=")):
                    has_curl_proto_lock = True
                if consume_safe or consume_danger:
                    consume_safe = False
                    consume_danger = False
                    continue
                if lit_v in _CWE88_DANGEROUS_SINK_FLAGS.get(bin_base, ()):
                    consume_danger = True
                    continue
                if _is_cwe88_safe_value_flag(bin_base, lit_v):
                    consume_safe = True
                    continue
                continue

            if bin_base == "find" and lit_v is not None:
                if consume_safe or consume_danger:
                    consume_safe = False
                    consume_danger = False
                    continue
                if lit_v in _CWE88_DANGEROUS_SINK_FLAGS["find"]:
                    consume_danger = True
                    continue
                if _is_cwe88_safe_value_flag("find", lit_v):
                    consume_safe = True
                    continue
                continue

            if es.startswith("..."):
                consume_safe = False
                consume_danger = False
                sp_expr = es[3:].strip()
                if sp_expr in mod_const_arrays:
                    continue
                vs = _js_collect_vars(sp_expr) - mod_const_arrays
                if vs:
                    if not seen_delim or bin_base == "find":
                        unsep.append(vs)
                        opt_bags.append(vs)
                    else:
                        post_delim_pos.append(vs)
                    all_dyn_pos.append(vs)
                    all_dyn_exprs.append((es, vs))
                continue

            if _JS_CONST_LIT_RE.match(es):
                consume_safe = False
                consume_danger = False
                continue

            vs = _js_collect_vars(es) - mod_const_arrays
            if consume_danger:
                consume_danger = False
                if vs:
                    opt_bags.append(vs)
                continue
            if consume_safe:
                consume_safe = False
                continue

            d_pat = _CWE88_DANGEROUS_INLINE_FLAG_RE.get(bin_base)
            if not seen_delim and d_pat is not None and d_pat.search(es) and (("+" in es) or ("${" in es)):
                if vs:
                    opt_bags.append(vs)
                continue
            if _js_expr_is_anchored_path(es):
                continue
            if vs:
                if not seen_delim or bin_base == "find":
                    unsep.append(vs)
                else:
                    post_delim_pos.append(vs)
                all_dyn_pos.append(vs)
                all_dyn_exprs.append((es, vs))

        proto_vars: list[set[str]] = []
        if bin_base == "git" and subcmd in {"clone", "fetch", "pull", "push", "ls-remote"}:
            cand_pos = post_delim_pos if seen_delim else all_dyn_pos
            if cand_pos:
                proto_vars.append(cand_pos[0])
        elif bin_base == "curl" and not has_curl_proto_lock:
            cand_pos = post_delim_pos if seen_delim else all_dyn_pos
            if cand_pos:
                proto_vars.append(cand_pos[-1])
        elif bin_base == "scp":
            has_remote_tpl = any((":" in ex and ("${" in ex or "+" in ex)) for ex, _ in all_dyn_exprs)
            if has_remote_tpl:
                for ex, ex_vs in all_dyn_exprs:
                    if not (":" in ex and ("${" in ex or "+" in ex)) and not _js_expr_is_anchored_path(ex):
                        proto_vars.append(ex_vs)
            elif len(all_dyn_exprs) == 1 and all_dyn_exprs[0][0].startswith("..."):
                # Spread tuple/pair `['--', ...paths]` on `scp` -> verify `opt_proto` on `paths` (or caller local-path element)
                proto_vars.append(all_dyn_exprs[0][1])

        ln = base_line + body_text[: m.start()].count("\n")
        sinks.append(
            _Cwe88Sink(
                line=ln,
                binary=bin_base,
                subcmd=subcmd,
                unseparated_pos_vars=unsep,
                protocol_arg_vars=proto_vars,
                option_bag_vars=opt_bags,
            )
        )
    return sinks


_JS_CONT_END_OP_RE = re.compile(r"(?:\+=|=|\+|\?|:|\|\||&&|,)\s*$")
_JS_CONT_START_OP_RE = re.compile(r"^(?:\+(?!=)|\?(?!\.)|:|\|\||&&)")


def _js_coalesce_multiline_statements(body_text: str) -> list[tuple[int, str]]:
    """Coalesce multi-line expressions, object literals (`const o = { ... };`), and `+`/`?:` continuations."""
    raw_lines = body_text.splitlines()
    out: list[tuple[int, str]] = []
    i = 0
    n = len(raw_lines)
    while i < n:
        s = raw_lines[i].strip()
        if not s or s in {"{", "}"}:
            i += 1
            continue
        is_ctrl = s.startswith(("if ", "if(", "else ", "else{", "for ", "for(", "while ", "while(", "switch ", "try", "catch", "finally"))
        is_obj_lit_assign = (not is_ctrl) and bool(
            re.match(r"""^(?:(?:const|let|var)\s+)?[A-Za-z_$][\w$.\[\]'"\s]*=(?!=)\s*\{""", s)
            or re.match(r"^return\s+\{", s)
        )
        if is_ctrl or (s.endswith((";", "}")) and not is_obj_lit_assign) or (s.endswith("{") and not is_obj_lit_assign):
            out.append((i, s))
            i += 1
            continue

        def _net_bal(line_s: str, count_braces: bool) -> int:
            sq = re.sub(r"""'[^']*'|"[^"]*"|`(?:\\.|[^`\\])*`""", "", line_s)
            b = sq.count("(") - sq.count(")") + sq.count("[") - sq.count("]")
            if count_braces:
                b += sq.count("{") - sq.count("}")
            return b

        bal = _net_bal(s, is_obj_lit_assign)
        start_i = i
        acc = [s]
        while (i + 1) < n and (i - start_i) < 28:
            nxt = raw_lines[i + 1].strip()
            if not nxt:
                i += 1
                continue
            cur_joined = " ".join(acc)
            need_more = (
                bal > 0
                or bool(_JS_CONT_END_OP_RE.search(cur_joined))
                or bool(_JS_CONT_START_OP_RE.match(nxt))
            )
            if not need_more:
                break
            if bal == 0 and nxt.startswith(("if ", "if(", "for ", "for(", "while ", "while(", "try", "return ", "throw ")):
                break
            i += 1
            acc.append(nxt)
            bal += _net_bal(nxt, is_obj_lit_assign)
            if bal <= 0 and nxt.endswith(";"):
                break
        out.append((start_i, " ".join(acc)))
        i += 1
    return out


def _js_extract_path_atoms(
    cond: str,
    bool_aliases: dict[str, tuple[set[str], set[str]]] | None = None,
) -> tuple[set[str], set[str]]:
    bmap = bool_aliases or {}
    c = cond.strip()
    while c.startswith("(") and c.endswith(")"):
        pc = _js_extract_paren(c, 0)
        if pc is not None and pc[1] == len(c) - 1:
            c = pc[0].strip()
        else:
            break
    if c.startswith("!"):
        p, n = _js_extract_path_atoms(c[1:], bmap)
        return n, p
    if "&&" in c and "||" not in c:
        pos_all: set[str] = set()
        neg_all: set[str] = set()
        for part in c.split("&&"):
            p, n = _js_extract_path_atoms(part, bmap)
            pos_all |= p
            neg_all |= n
        return pos_all, neg_all
    if re.fullmatch(r"[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*", c):
        if c in bmap:
            return set(bmap[c][0]), set(bmap[c][1])
        return {f"truthy:{c}"}, set()
    m_eq = re.fullmatch(r"""([A-Za-z_$][\w$]*)\s*(===|==|!==|!=)\s*('[^']*'|"[^"]*"|-?\d+|true|false|null)""", c)
    if m_eq:
        v, op, raw_lit = m_eq.group(1), m_eq.group(2), m_eq.group(3)
        if raw_lit == "null":
            lit_norm = "None"
        elif raw_lit in {"true", "false"}:
            lit_norm = "True" if raw_lit == "true" else "False"
        elif raw_lit.startswith(('"', "'")):
            lit_norm = repr(raw_lit[1:-1])
        else:
            lit_norm = str(int(raw_lit))
        if op in {"===", "=="}:
            return {f"eq:{v}:{lit_norm}"}, set()
        return set(), {f"eq:{v}:{lit_norm}"}
    m_cmp = re.fullmatch(r"([A-Za-z_$][\w$]*)\s*(>=|<=|>|<)\s*(-?\d+)", c)
    if m_cmp:
        v, op, iv = m_cmp.group(1), m_cmp.group(2), int(m_cmp.group(3))
        if op == ">=":
            return {f"ge:{v}:{iv}"}, set()
        if op == "<":
            return set(), {f"ge:{v}:{iv}"}
        if op == "<=":
            return {f"le:{v}:{iv}"}, set()
        if op == ">":
            return set(), {f"le:{v}:{iv}"}
    return set(), set()


def _js_text_has_any_sink(text: str) -> bool:
    return bool(
        re.search(
            r"\b(?:exec|execSync|spawn|spawnSync|execFile|execFileSync|eval|Function|readFile|readFileSync|writeFile|writeFileSync|unlink|unlinkSync|sendFile|loadURL|executeJavaScript|query)\s*\(",
            text,
        )
        or _JS_TWO_LEVEL_WRITE_CHECK_RE.search(text)
    )


_JS_TWO_LEVEL_WRITE_CHECK_RE = re.compile(
    r"\b[A-Za-z_$][\w$]*\s*\[\s*[A-Za-z_$][\w$]*\s*\]\s*\[\s*[A-Za-z_$][\w$]*\s*\]\s*(?<![=!<>])=(?!=)"
)


def _js_parse_object_literal_entries(rhs: str) -> list[tuple[str | None, str]] | None:
    """Parse `{ k1: v1, k2, ...spread }` into `[(key_or_None_for_spread, value_expr), ...]`."""
    s = rhs.strip()
    if not (s.startswith("{") and s.endswith("}")):
        return None
    close_b = find_matching_brace_c_style(s, 0)
    if close_b != len(s) - 1:
        return None
    inner = s[1:-1].strip()
    if not inner:
        return []
    entries: list[tuple[str | None, str]] = []
    for item in _js_split_top_args(inner):
        it = item.strip()
        if not it:
            continue
        if it.startswith("..."):
            entries.append((None, it[3:].strip()))
            continue
        # Find top-level `:` separating property key from value
        depth = 0
        q: str | None = None
        esc = False
        colon_idx = -1
        for idx_c, ch in enumerate(it):
            if q is not None:
                if esc:
                    esc = False
                elif ch == "\\":
                    esc = True
                elif ch == q:
                    q = None
                continue
            if ch in {'"', "'", "`"}:
                q = ch
            elif ch in "([{":
                depth += 1
            elif ch in ")]}":
                depth = max(0, depth - 1)
            elif ch == ":" and depth == 0:
                colon_idx = idx_c
                break
        if colon_idx != -1:
            raw_k = it[:colon_idx].strip()
            val_s = it[colon_idx + 1 :].strip()
            if (raw_k.startswith(("'", '"')) and raw_k.endswith(raw_k[0])) and len(raw_k) >= 2:
                raw_k = raw_k[1:-1]
            if re.fullmatch(r"[A-Za-z0-9_$-]+", raw_k) and "." not in raw_k:
                entries.append((raw_k, val_s))
        elif re.fullmatch(r"[A-Za-z_$][\w$]*", it):
            entries.append((it, it))
    return entries


def _js_stmts_always_exit(stmts: list[_Stmt]) -> bool:
    if not stmts:
        return False
    last = stmts[-1]
    if isinstance(last, (_ReturnStmt, _RaiseStmt)):
        return True
    if isinstance(last, _BranchStmt):
        return last.then_exits and last.else_exits
    return False


def _js_raw_block_always_exits(block_text: str) -> bool:
    if "try" in block_text and "catch" in block_text:
        return False
    lines = [s.strip() for s in block_text.splitlines() if s.strip() and s.strip() not in {"{", "}"}]
    if not lines:
        return False
    return bool(re.match(r"^(?:return\b|throw\b|continue\b|break\b)", lines[-1]))


def _js_lower_body_statements(
    body_text: str,
    base_line: int,
    *,
    file_has_proto_keys: bool = False,
    file_regex_vars: set[str] | None = None,
    mod_func_names: set[str] | None = None,
    falsy_init_fields: set[str] | None = None,
) -> tuple[list[_Stmt], dict[str, str], bool, dict[str, str]]:
    local_types: dict[str, str] = {}
    alias_origins: dict[str, set[str]] = {}
    bool_aliases: dict[str, tuple[set[str], set[str]]] = {}
    container_slots: dict[str, set[str]] = {}
    container_aliases: dict[str, str] = {}
    elem_to_collection: dict[str, str] = {}
    func_ctor_aliases: set[str] = set()
    pruned_dead_sink = False
    fn_syms = mod_func_names or set()
    falsy_fields = falsy_init_fields or set()

    def _resolve_alias_path(ap: str) -> str:
        parts = ap.split(".")
        if parts[0] in container_aliases:
            return container_aliases[parts[0]] + ("." + ".".join(parts[1:]) if len(parts) > 1 else "")
        return ap

    def _exp_orig(vs: set[str]) -> set[str]:
        r: set[str] = set()
        for v in vs:
            r.add(v)
            ra = _resolve_alias_path(v)
            r.add(ra)
            r |= alias_origins.get(v, set())
            if v in elem_to_collection:
                coll = elem_to_collection[v]
                r.add(coll)
                r.add(_resolve_alias_path(coll))
        return r

    def _extract_js_cond_guard(cond: str, *, negated: bool, ln: int) -> tuple[set[str], set[str], list[tuple[_IrCall, bool]]]:
        gv: set[str] = set()
        dm: set[str] = set()
        gcalls: list[tuple[_IrCall, bool]] = []
        c_strip = cond.strip()
        chain_pat = r"([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)"

        if negated:
            m_dash = re.search(rf"\b{chain_pat}\.startsWith\s*\(\s*['\"]-['\"]\s*\)", c_strip)
            if m_dash and not c_strip.startswith("!"):
                gv |= _exp_orig({m_dash.group(1)})
                dm |= {"opt_nodash", "opt_flags"}
            m_colon = re.search(rf"\b{chain_pat}\.(?:includes|indexOf)\s*\(\s*['\"]:['\"]\s*\)", c_strip)
            if m_colon and ("!==" in c_strip or ">=" in c_strip or not c_strip.startswith("!")):
                gv |= _exp_orig({m_colon.group(1)})
                dm.add("opt_proto")
            m_sw = re.search(rf"!\s*{chain_pat}\.startsWith\s*\(([^)]*)\)", c_strip)
            if m_sw:
                gv |= _exp_orig({m_sw.group(1)})
                sw_arg = m_sw.group(2)
                if "http://" in sw_arg or "https://" in sw_arg:
                    dm |= {"host", "opt_proto", "opt_nodash"}
                elif "'/'" in sw_arg or '"/"' in sw_arg or "'./'" in sw_arg or '"./"' in sw_arg:
                    dm |= {"path", "opt_nodash", "opt_path_anchored"}
                else:
                    dm.add("path")
            m_inc = re.search(rf"!\s*([^()&|]+)\.(?:includes|has|test)\s*\(\s*{chain_pat}\s*\)", c_strip)
            if m_inc:
                pat_lhs, v_tested = m_inc.group(1).strip(), m_inc.group(2)
                # Ensure any `&&` sibling conjunct only tests existence/type of `v_tested` itself (e.g. `if (opts.localsName && !_JS_IDENTIFIER.test(opts.localsName)) throw`)
                conj_ok = True
                if "||" not in c_strip and "&&" in c_strip:
                    for cj in c_strip.split("&&"):
                        if ".test(" in cj or ".includes(" in cj or ".has(" in cj:
                            continue
                        cj_vars = _js_collect_vars(cj, mod_func_names=fn_syms)
                        if cj_vars and not all(cv == v_tested or v_tested.startswith(cv + ".") for cv in cj_vars):
                            conj_ok = False
                            break
                if conj_ok:
                    gv |= _exp_orig({v_tested})
                    dm |= {"escape", "path", "host"}
                    if re.search(r"\^\[[A-Za-z0-9_.@:/]+", pat_lhs) or not pat_lhs.startswith("/"):
                        dm.add("opt_nodash")
                    if "https?" in pat_lhs:
                        dm |= {"opt_proto", "opt_nodash"}
            m_ty = re.search(rf"typeof\s+{chain_pat}\s*!==?\s*['\"]number['\"]", c_strip)
            if m_ty:
                gv |= _exp_orig({m_ty.group(1)})
                dm |= {"escape", "path", "host"}
            m_host = re.search(rf"{chain_pat}\.(?:hostname|host|origin)\s*!==?\s*['\"]", c_strip)
            if m_host:
                gv |= _exp_orig({m_host.group(1)})
                dm.add("host")
            if re.search(r"['\"]__proto__['\"]", c_strip) and re.search(r"['\"]constructor['\"]", c_strip):
                gv |= _exp_orig(_js_collect_vars(c_strip, mod_func_names=fn_syms))
                dm.add("proto")
            if c_strip.startswith("!"):
                cs = _js_extract_calls(c_strip[1:], ln)
                if cs:
                    gcalls.append((cs[0], True))
        else:
            m_sw_p = re.search(rf"\b{chain_pat}\.startsWith\s*\(([^)]*)\)", c_strip)
            if m_sw_p and not c_strip.startswith("!"):
                gv |= _exp_orig({m_sw_p.group(1)})
                sw_p_arg = m_sw_p.group(2)
                if "'/'" in sw_p_arg or '"/"' in sw_p_arg or "'./'" in sw_p_arg or '"./"' in sw_p_arg:
                    dm |= {"path", "opt_nodash", "opt_path_anchored"}
                else:
                    dm.add("path")
            m_test_p = re.search(rf"^([^()!&|]+)\.(?:includes|has|test)\s*\(\s*{chain_pat}\s*\)$", c_strip)
            if m_test_p:
                gv |= _exp_orig({m_test_p.group(2)})
                dm |= {"escape", "path", "host"}
            if not c_strip.startswith("!"):
                cs = _js_extract_calls(c_strip, ln)
                if cs:
                    gcalls.append((cs[0], True))
        return gv, dm, gcalls

    def _make_js_assign(tgt: str, rhs: str, ln: int) -> _Stmt:
        tern = _js_split_top_ternary(rhs)
        if tern is not None:
            _, t_e, f_e = tern
            return _BranchStmt(
                line=ln,
                then_stmts=[_make_js_assign(tgt, t_e, ln)],
                else_stmts=[_make_js_assign(tgt, f_e, ln)],
            )
        is_c = _js_is_const_expr(rhs)
        src_t = bool(
            re.search(
                r"\b(?:req|request)\.(?:query|body|params|headers|cookies)|"
                r"\b(?:event|ev)\.data\b|\bprocess\.argv\b|\bURLSearchParams\b",
                rhs,
            )
        )
        dyn_cat = ("+" in rhs and not is_c) or ("${" in rhs and not is_c)
        ig, origs = _js_inline_guards(rhs, file_has_proto_keys=file_has_proto_keys)
        evars_raw = _js_collect_vars(rhs, skip_inline_sanitized_subtrees=True, mod_func_names=fn_syms)
        evars = set(evars_raw) | {_resolve_alias_path(v) for v in evars_raw if _resolve_alias_path(v) != v}
        if origs:
            alias_origins[tgt] = set(origs)
        elif len(evars_raw) == 1 and not is_c:
            alias_origins[tgt] = set(evars_raw)
        return _AssignStmt(
            target=tgt,
            line=ln,
            is_const=is_c,
            source_taint=src_t,
            is_dynamic_concat=dyn_cat,
            expr_vars=evars,
            calls=_js_extract_calls(rhs, ln),
            sanitized_guards=ig,
            alias_origin_vars=origs,
        )

    def _emit_js_object_slots(tgt: str, rhs: str, ln: int, out_s: list[_Stmt]) -> None:
        obj_entries = _js_parse_object_literal_entries(rhs)
        if obj_entries is not None:
            new_slots: set[str] = set()
            for k_opt, v_s in obj_entries:
                if k_opt is None:
                    sp_src = _js_normalize_access_chain(v_s)
                    sp_res = _resolve_alias_path(sp_src)
                    for sk in sorted(container_slots.get(sp_src, set()) | container_slots.get(sp_res, set())):
                        src_slot = f"{sp_res}.{sk}" if sk in container_slots.get(sp_res, ()) else f"{sp_src}.{sk}"
                        out_s.append(_AssignStmt(target=f"{tgt}.{sk}", line=ln, expr_vars={src_slot}))
                        new_slots.add(sk)
                else:
                    out_s.append(_make_js_assign(f"{tgt}.{k_opt}", v_s, ln))
                    new_slots.add(k_opt)
            if new_slots:
                container_slots[tgt] = new_slots
            return

        # Container alias `var opts = this.opts;` or `this.opts = options;`
        rhs_clean = rhs.split("||", 1)[0].strip()
        if re.fullmatch(r"[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*", rhs_clean):
            src_norm = _js_normalize_access_chain(rhs_clean)
            if src_norm not in _JS_BUILTIN_GLOBALS:
                container_aliases[tgt] = _resolve_alias_path(src_norm)
                for sk in sorted(container_slots.get(src_norm, ())):
                    out_s.append(_AssignStmt(target=f"{tgt}.{sk}", line=ln, expr_vars={f"{src_norm}.{sk}"}))
                    container_slots.setdefault(tgt, set()).add(sk)

    def _consume_braced_or_single_stmt(lines_raw: list[str], start_rel: int, after_paren_tail: str) -> tuple[str, int, bool]:
        """Extract `(inner_block_text, end_rel_idx, was_braced)` starting from `after_paren_tail` on `lines_raw[start_rel]`."""
        t = after_paren_tail.strip()
        if t.startswith("{"):
            sub_txt = "\n".join([t] + lines_raw[start_rel + 1 :])
            b_close = find_matching_brace_c_style(sub_txt, 0)
            if b_close != -1:
                inner = sub_txt[1:b_close]
                end_rel = start_rel + sub_txt[:b_close].count("\n")
                return inner, end_rel, True
        if t:
            return t, start_rel, False
        if start_rel + 1 < len(lines_raw):
            nxt_s = lines_raw[start_rel + 1].strip()
            if nxt_s.startswith("{"):
                sub_txt = "\n".join(lines_raw[start_rel + 1 :])
                b_open = sub_txt.find("{")
                b_close = find_matching_brace_c_style(sub_txt, b_open)
                if b_close != -1:
                    inner = sub_txt[b_open + 1 : b_close]
                    end_rel = start_rel + 1 + sub_txt[:b_close].count("\n")
                    return inner, end_rel, True
            return nxt_s, start_rel + 1, False
        return "", start_rel, False

    def _lower_block(block_txt: str, blk_base_ln: int, p_atoms: set[str], n_atoms: set[str]) -> list[_Stmt]:
        nonlocal pruned_dead_sink
        out_s: list[_Stmt] = []
        blk_lines = block_txt.splitlines()
        coalesced = _js_coalesce_multiline_statements(block_txt)
        idx_c = 0
        skip_until = -1

        def _inv_var(vname: str) -> None:
            nonlocal p_atoms, n_atoms
            p_atoms = _purge_atoms_for_var(p_atoms, vname)
            n_atoms = _purge_atoms_for_var(n_atoms, vname)
            bool_aliases.pop(vname, None)
            for bk in list(bool_aliases.keys()):
                bp, bn = bool_aliases[bk]
                if any(_atom_mentions_var(a, vname) for a in (bp | bn)):
                    bool_aliases.pop(bk, None)

        while idx_c < len(coalesced):
            rel_idx, line = coalesced[idx_c]
            idx_c += 1
            if rel_idx <= skip_until:
                continue
            ln = blk_base_ln + rel_idx

            # 0. `try { ... } catch (...) { ... }`
            if line.startswith("try") and (line == "try" or line[3:].lstrip().startswith("{")):
                tail_try = line[3:].strip()
                try_inner, try_end_rel, _ = _consume_braced_or_single_stmt(blk_lines, rel_idx, tail_try)
                skip_until = try_end_rel
                try_ir = _lower_block(try_inner, blk_base_ln + rel_idx, set(p_atoms), set(n_atoms))
                # Check for immediately following `catch`
                rem_try_line = blk_lines[try_end_rel].strip() if try_end_rel < len(blk_lines) else ""
                catch_src = ""
                if "catch" in rem_try_line:
                    c_pos = rem_try_line.find("catch")
                    catch_src = rem_try_line[c_pos:]
                    c_rel = try_end_rel
                elif try_end_rel + 1 < len(blk_lines) and blk_lines[try_end_rel + 1].strip().startswith("catch"):
                    catch_src = blk_lines[try_end_rel + 1].strip()
                    c_rel = try_end_rel + 1
                else:
                    c_rel = -1
                if c_rel != -1 and catch_src:
                    after_c = catch_src[5:].strip()
                    if after_c.startswith("("):
                        pc_c = _js_extract_paren(after_c, 0)
                        after_c = after_c[pc_c[1] + 1 :].strip() if pc_c else ""
                    catch_inner, catch_end_rel, _ = _consume_braced_or_single_stmt(blk_lines, c_rel, after_c)
                    skip_until = catch_end_rel
                    catch_ir = _lower_block(catch_inner, blk_base_ln + c_rel, set(p_atoms), set(n_atoms))
                    out_s.append(
                        _BranchStmt(
                            line=ln,
                            then_stmts=try_ir,
                            else_stmts=catch_ir,
                            then_exits=_js_stmts_always_exit(try_ir) or _js_raw_block_always_exits(try_inner),
                            else_exits=_js_stmts_always_exit(catch_ir) or _js_raw_block_always_exits(catch_inner),
                        )
                    )
                else:
                    out_s.extend(try_ir)
                continue

            # 1. Structured `if (...) { ... } [else if / else ...]`
            if line.startswith("if ") or line.startswith("if("):
                open_p = line.find("(")
                pc = _js_extract_paren(line, open_p)
                if pc is not None:
                    cond, close_p = pc
                    tail = line[close_p + 1 :].strip()
                    then_inner, then_end_rel, _ = _consume_braced_or_single_stmt(blk_lines, rel_idx, tail)
                    skip_until = then_end_rel

                    # Check attached `else` / `else if`
                    else_inner = ""
                    has_else = False
                    end_line_txt = blk_lines[then_end_rel].strip() if then_end_rel < len(blk_lines) else ""
                    m_same_else = re.search(r"\}\s*else\b(.*)$", end_line_txt)
                    else_rel = -1
                    else_tail = ""
                    if m_same_else:
                        has_else = True
                        else_rel = then_end_rel
                        else_tail = m_same_else.group(1).strip()
                    elif then_end_rel + 1 < len(blk_lines) and re.match(r"^else\b", blk_lines[then_end_rel + 1].strip()):
                        has_else = True
                        else_rel = then_end_rel + 1
                        else_tail = blk_lines[else_rel].strip()[4:].strip()

                    if has_else and else_rel != -1:
                        if else_tail.startswith(("if ", "if(")):
                            op2 = else_tail.find("(")
                            pc2 = _js_extract_paren(else_tail, op2)
                            if pc2 is not None:
                                t2 = else_tail[pc2[1] + 1 :].strip()
                                elif_lines = [else_tail] + blk_lines[else_rel + 1 :]
                                _, e2_rel, _ = _consume_braced_or_single_stmt(elif_lines, 0, t2)
                                cur_end = else_rel + e2_rel
                                for _ in range(64):
                                    el_line = blk_lines[cur_end].strip() if cur_end < len(blk_lines) else ""
                                    m_se = re.search(r"\}\s*else\b(.*)$", el_line)
                                    if m_se:
                                        et = m_se.group(1).strip()
                                        if et.startswith(("if ", "if(")):
                                            pc3 = _js_extract_paren(et, et.find("("))
                                            t3 = et[pc3[1] + 1 :].strip() if pc3 else ""
                                            _, ee, _ = _consume_braced_or_single_stmt(blk_lines, cur_end, t3)
                                        else:
                                            _, ee, _ = _consume_braced_or_single_stmt(blk_lines, cur_end, et)
                                        if ee <= cur_end:
                                            break
                                        cur_end = ee
                                    elif cur_end + 1 < len(blk_lines) and re.match(r"^else\b", blk_lines[cur_end + 1].strip()):
                                        et = blk_lines[cur_end + 1].strip()[4:].strip()
                                        if et.startswith(("if ", "if(")):
                                            pc3 = _js_extract_paren(et, et.find("("))
                                            t3 = et[pc3[1] + 1 :].strip() if pc3 else ""
                                            _, ee, _ = _consume_braced_or_single_stmt(blk_lines, cur_end + 1, t3)
                                        else:
                                            _, ee, _ = _consume_braced_or_single_stmt(blk_lines, cur_end + 1, et)
                                        if ee <= cur_end:
                                            cur_end = cur_end + 1
                                            break
                                        cur_end = ee
                                    else:
                                        break
                                else_inner = "\n".join([else_tail] + blk_lines[else_rel + 1 : cur_end + 1])
                                skip_until = max(skip_until, cur_end)
                        else:
                            else_inner, else_end_rel, _ = _consume_braced_or_single_stmt(blk_lines, else_rel, else_tail)
                            skip_until = else_end_rel

                    req_p, req_n = _js_extract_path_atoms(cond, bool_aliases)
                    then_dead = _atoms_conflict(p_atoms | req_p, n_atoms | req_n)
                    else_dead = _atoms_conflict(p_atoms | req_n, n_atoms | req_p)

                    if then_dead and else_dead:
                        if _js_text_has_any_sink(then_inner + "\n" + else_inner):
                            pruned_dead_sink = True
                        continue
                    if then_dead:
                        if _js_text_has_any_sink(then_inner):
                            pruned_dead_sink = True
                        if has_else:
                            out_s.extend(_lower_block(else_inner, blk_base_ln + max(rel_idx, else_rel), set(p_atoms | req_n), set(n_atoms | req_p)))
                        continue
                    if else_dead:
                        if has_else and _js_text_has_any_sink(else_inner):
                            pruned_dead_sink = True
                        gv_p, dm_p, gc_p = _extract_js_cond_guard(cond, negated=False, ln=ln)
                        if gv_p or dm_p or gc_p:
                            out_s.append(_GuardStmt(line=ln, guarded_vars=gv_p, guards=dm_p, guard_calls=gc_p))
                        for a_eq in req_p:
                            peq = a_eq.split(":", 2)
                            if len(peq) == 3 and peq[0] in {"eq", "in"} and peq[2] != "None":
                                out_s.append(_AssignStmt(target=peq[1], line=ln, is_const=True))
                        out_s.extend(_lower_block(then_inner, ln, set(p_atoms | req_p), set(n_atoms | req_n)))
                        continue

                    then_ir: list[_Stmt] = []
                    gv_t, dm_t, gc_t = _extract_js_cond_guard(cond, negated=False, ln=ln)
                    if gv_t or dm_t or gc_t:
                        then_ir.append(_GuardStmt(line=ln, guarded_vars=gv_t, guards=dm_t, guard_calls=gc_t))
                    for a_eq in req_p:
                        peq = a_eq.split(":", 2)
                        if len(peq) == 3 and peq[0] in {"eq", "in"} and peq[2] != "None":
                            then_ir.append(_AssignStmt(target=peq[1], line=ln, is_const=True))
                    # Inside `if (!this.field)` where `this.field` was falsy-initialized in constructor, seed `this.field` as constant empty before `then` body runs
                    m_lazy = re.fullmatch(r"!\s*(this\.[A-Za-z_$][\w$]*)", cond.strip())
                    lazy_field = m_lazy.group(1) if m_lazy else ""
                    if lazy_field and lazy_field in falsy_fields:
                        then_ir.append(_AssignStmt(target=lazy_field, line=ln, is_const=True))
                    then_ir.extend(_lower_block(then_inner, ln, set(p_atoms | req_p), set(n_atoms | req_n)))
                    t_exits = _js_stmts_always_exit(then_ir) or _js_raw_block_always_exits(then_inner)

                    if t_exits and not has_else:
                        out_s.append(_BranchStmt(line=ln, then_stmts=then_ir, else_stmts=[], then_exits=True))
                        p_atoms |= set(req_n)
                        n_atoms |= set(req_p)
                        for a_eq in req_n:
                            peq = a_eq.split(":", 2)
                            if len(peq) == 3 and peq[0] in {"eq", "in"} and peq[2] != "None":
                                out_s.append(_AssignStmt(target=peq[1], line=ln, is_const=True))
                        gv_n, dm_n, gc_n = _extract_js_cond_guard(cond, negated=True, ln=ln)
                        if gv_n or dm_n or gc_n:
                            out_s.append(_GuardStmt(line=ln, guarded_vars=gv_n, guards=dm_n, guard_calls=gc_n))
                        continue

                    else_ir: list[_Stmt] = []
                    for a_f in req_p:
                        if a_f.startswith("truthy:"):
                            vf = a_f.split(":", 1)[1]
                            vf_res = _resolve_alias_path(vf)
                            else_ir.append(_AssignStmt(target=vf, line=ln, is_const=True))
                            if vf_res != vf:
                                else_ir.append(_AssignStmt(target=vf_res, line=ln, is_const=True))
                    if has_else:
                        gv_e, dm_e, gc_e = _extract_js_cond_guard(cond, negated=True, ln=ln)
                        if gv_e or dm_e or gc_e:
                            else_ir.append(_GuardStmt(line=ln, guarded_vars=gv_e, guards=dm_e, guard_calls=gc_e))
                        for a_eq in req_n:
                            peq = a_eq.split(":", 2)
                            if len(peq) == 3 and peq[0] in {"eq", "in"} and peq[2] != "None":
                                else_ir.append(_AssignStmt(target=peq[1], line=ln, is_const=True))
                        else_ir.extend(_lower_block(else_inner, blk_base_ln + max(rel_idx, else_rel), set(p_atoms | req_n), set(n_atoms | req_p)))
                    e_exits = (_js_stmts_always_exit(else_ir) or _js_raw_block_always_exits(else_inner)) if has_else else False

                    is_idemp_lazy = bool(
                        not has_else
                        and lazy_field
                        and lazy_field in falsy_fields
                        and any(isinstance(ts, _AssignStmt) and ts.target == lazy_field and not ts.is_const for ts in then_ir)
                    )
                    out_s.append(
                        _BranchStmt(
                            line=ln,
                            then_stmts=then_ir,
                            else_stmts=else_ir,
                            then_exits=t_exits,
                            else_exits=e_exits,
                            idempotent_lazy_init=is_idemp_lazy,
                        )
                    )
                    continue

            # 1b. Structured `for (...) { ... }` / `while (...) { ... }`
            if line.startswith(("for ", "for(", "while ", "while(")):
                open_p = line.find("(")
                pc_l = _js_extract_paren(line, open_p)
                if pc_l is not None:
                    hdr_in, close_pl = pc_l
                    m_for_of = re.match(r"^(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s+of\s+([A-Za-z_$][\w$.]*)", hdr_in.strip())
                    if m_for_of:
                        elem_to_collection[m_for_of.group(1)] = _resolve_alias_path(m_for_of.group(2))
                    tail_l = line[close_pl + 1 :].strip()
                    loop_inner, loop_end_rel, _ = _consume_braced_or_single_stmt(blk_lines, rel_idx, tail_l)
                    skip_until = loop_end_rel
                    out_s.extend(_lower_block(loop_inner, ln, set(p_atoms), set(n_atoms)))
                    continue

            if line.startswith("throw ") or line.startswith("throw new ") or line == "throw;":
                out_s.append(_RaiseStmt(line=ln))
                continue

            # Track `ctor = Function;` / `ctor = (new Function('return (async function(){}).constructor;'))();`
            m_ctor_fn = re.match(
                r"^(?:(?:const|let|var)\s+)?([A-Za-z_$][\w$]*)\s*=\s*(?:Function\b|\(\s*new\s+Function\s*\([^)]*\)\s*\)\s*\(\s*\))",
                line,
            )
            if m_ctor_fn:
                func_ctor_aliases.add(m_ctor_fn.group(1))

            # 2. Sinks check on line (Command, Dynamic Code Eval / `new Function` / `new ctor`, SQL, FS Path, Electron)
            for call in _js_extract_calls(line, ln):
                bare = call.bare_name
                raw_c = call.raw_callee
                m_pos = line.find(raw_c)
                open_idx = line.find("(", m_pos + len(raw_c)) if m_pos != -1 else -1
                pc_arg = _js_extract_paren(line, open_idx) if open_idx != -1 else None
                raw_args = _js_split_top_args(pc_arg[0]) if pc_arg else []
                a0_str = raw_args[0] if raw_args else ""
                a0_vars = _js_collect_vars(a0_str, skip_inline_sanitized_subtrees=True, mod_func_names=fn_syms)
                a0_vars |= {_resolve_alias_path(v) for v in list(a0_vars)}

                _recv_tail = (call.receiver or "").rsplit(".", 1)[-1]
                _is_regex_exec = bool(
                    raw_c == "RegExp.exec"
                    or re.search(r"(?:/[^/]+/[gimsuy]*|new\s+RegExp\s*\([^)]*\))\.exec\s*\(", line)
                    or (_recv_tail and file_regex_vars and _recv_tail in file_regex_vars)
                    or (
                        _recv_tail
                        and (
                            _recv_tail.lower() in {"pat", "re", "regex", "regexp", "rx", "pattern", "matcher"}
                            or "regex" in _recv_tail.lower()
                            or bool(re.search(r"(?:_RE|_RX|_REGEX|_REGEXP|_PATTERN|Regex|RegExp|Pattern|Matcher)$", _recv_tail))
                        )
                    )
                )
                if bare in {"exec", "execSync"} and not _is_regex_exec:
                    if True:
                        ig, _ = _js_inline_guards(a0_str, file_has_proto_keys=file_has_proto_keys)
                        out_s.append(
                            _SinkStmt(
                                line=ln,
                                sink_kind="command_exec",
                                sink_signal="command_exec",
                                required_guard="escape",
                                arg_vars=a0_vars,
                                inline_calls=_js_extract_calls(a0_str, ln),
                                inline_guards=ig,
                                is_const_arg=_js_is_const_expr(a0_str),
                                detail=f"{raw_c}(...)",
                            )
                        )
                elif bare in {"spawn", "spawnSync"} and "shell" in line and "true" in line:
                    ig, _ = _js_inline_guards(a0_str, file_has_proto_keys=file_has_proto_keys)
                    out_s.append(
                        _SinkStmt(
                            line=ln,
                            sink_kind="command_exec",
                            sink_signal="command_exec",
                            required_guard="escape",
                            arg_vars=a0_vars,
                            inline_calls=_js_extract_calls(a0_str, ln),
                            inline_guards=ig,
                            is_const_arg=_js_is_const_expr(a0_str),
                            detail=f"{raw_c}(..., shell:true)",
                        )
                    )
                elif raw_c in {"eval", "Function", "vm.runInNewContext", "vm.runInThisContext"} or (
                    raw_c in func_ctor_aliases and re.search(rf"\bnew\s+{re.escape(raw_c)}\s*\(", line)
                ):
                    # `new Function(p1, ..., body)` compiles ALL arguments!
                    all_eval_const = all(_js_is_const_expr(a) for a in raw_args) if raw_args else True
                    all_eval_vars: set[str] = set()
                    inter_eval_ig: set[str] | None = None
                    eval_icalls: list[_IrCall] = []
                    for ra in raw_args:
                        if _js_is_const_expr(ra):
                            continue
                        rvs = _js_collect_vars(ra, skip_inline_sanitized_subtrees=True, mod_func_names=fn_syms)
                        rvs |= {_resolve_alias_path(v) for v in list(rvs)}
                        all_eval_vars |= rvs
                        rig, _ = _js_inline_guards(ra, file_has_proto_keys=file_has_proto_keys)
                        inter_eval_ig = set(rig) if inter_eval_ig is None else (inter_eval_ig & rig)
                        eval_icalls.extend(_js_extract_calls(ra, ln))
                    out_s.append(
                        _SinkStmt(
                            line=ln,
                            sink_kind="command_exec",
                            sink_signal="code_eval",
                            required_guard="escape",
                            arg_vars=all_eval_vars,
                            inline_calls=eval_icalls,
                            inline_guards=(inter_eval_ig or set()),
                            is_const_arg=all_eval_const,
                            detail=f"{raw_c}(...)",
                        )
                    )
                elif bare in {"readFile", "readFileSync", "writeFile", "writeFileSync", "unlink", "unlinkSync", "sendFile", "createReadStream"}:
                    ig, _ = _js_inline_guards(a0_str, file_has_proto_keys=file_has_proto_keys)
                    out_s.append(
                        _SinkStmt(
                            line=ln,
                            sink_kind="path_file_io",
                            sink_signal="path_file_zip",
                            required_guard="path",
                            arg_vars=a0_vars,
                            inline_calls=_js_extract_calls(a0_str, ln),
                            inline_guards=ig,
                            is_const_arg=_js_is_const_expr(a0_str),
                            detail=f"{raw_c}(...)",
                        )
                    )
                elif bare == "query" and call.receiver and not _js_is_const_expr(a0_str):
                    ig, _ = _js_inline_guards(a0_str, file_has_proto_keys=file_has_proto_keys)
                    is_inline_cat = ("+" in a0_str) or ("${" in a0_str)
                    out_s.append(
                        _SinkStmt(
                            line=ln,
                            sink_kind="sql_raw",
                            sink_signal="sql_query",
                            required_guard="escape",
                            arg_vars=a0_vars,
                            inline_calls=_js_extract_calls(a0_str, ln),
                            inline_guards=ig,
                            is_const_arg=False,
                            requires_concat_for_sql=not is_inline_cat,
                            detail=f"{raw_c}(dynamic_sql)",
                        )
                    )
                elif bare in {"loadURL", "executeJavaScript"}:
                    ig, _ = _js_inline_guards(a0_str, file_has_proto_keys=file_has_proto_keys)
                    out_s.append(
                        _SinkStmt(
                            line=ln,
                            sink_kind="web_view_load",
                            sink_signal="electron_ipc",
                            required_guard="host" if bare == "loadURL" else "escape",
                            arg_vars=a0_vars,
                            inline_calls=_js_extract_calls(a0_str, ln),
                            inline_guards=ig,
                            is_const_arg=_js_is_const_expr(a0_str),
                            detail=f"{raw_c}(...)",
                        )
                    )

            # 3. Return statement (including ternary `return cond ? a : b;`)
            if line.startswith("return ") or line == "return;":
                rhs = line[len("return") :].rstrip(";").strip()
                tern_r = _js_split_top_ternary(rhs)
                if tern_r is not None:
                    tmp_rv = f"__js_ret_{ln}"
                    out_s.append(_make_js_assign(tmp_rv, rhs, ln))
                    out_s.append(_ReturnStmt(line=ln, ret_vars={tmp_rv}, is_const=_js_is_const_expr(rhs)))
                    continue
                ig, _ = _js_inline_guards(rhs, file_has_proto_keys=file_has_proto_keys)
                if re.search(r"\.startsWith\s*\(", rhs):
                    ig.add("path")
                elif re.search(r"\.(?:includes|has|test)\s*\(", rhs):
                    ig |= {"escape", "path", "host"}
                    if file_has_proto_keys:
                        ig.add("proto")
                elif re.search(r"\.(?:hostname|origin)\s*===", rhs):
                    ig.add("host")
                out_s.append(
                    _ReturnStmt(
                        line=ln,
                        ret_vars=_js_collect_vars(rhs, skip_inline_sanitized_subtrees=True, mod_func_names=fn_syms),
                        ret_calls=_js_extract_calls(rhs, ln),
                        ret_guards=ig,
                        is_const=_js_is_const_expr(rhs),
                    )
                )
                continue

            # 4. Property-sensitive destructuring `const { a, b: localB, c = 'def' } = rhs;`
            m_destr = re.match(r"^(?:const|let|var)\s*\{\s*([^}]+)\s*\}\s*=\s*(.+?);?$", line)
            if m_destr:
                raw_fields, rhs = m_destr.group(1), m_destr.group(2).strip()
                src_t = bool(re.search(r"\b(?:req|request)\.(?:query|body|params|headers)|process\.argv|location\.search", rhs))
                rhs_is_simple = bool(re.fullmatch(r"[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*", rhs))
                rhs_base = _resolve_alias_path(_js_normalize_access_chain(rhs)) if rhs_is_simple else ""
                evars_rhs = _js_collect_vars(rhs, mod_func_names=fn_syms)
                for fpart in _js_split_top_args(raw_fields):
                    def_expr = ""
                    if "=" in fpart:
                        lhs_f, def_expr = [x.strip() for x in fpart.split("=", 1)]
                    else:
                        lhs_f = fpart.strip()
                    if ":" in lhs_f:
                        prop_k, tgt = [x.strip() for x in lhs_f.split(":", 1)]
                    else:
                        prop_k = tgt = lhs_f
                    if re.fullmatch(r"[A-Za-z_$][\w$]*", tgt) and re.fullmatch(r"[A-Za-z_$][\w$]*", prop_k):
                        _inv_var(tgt)
                        prop_evars = {f"{rhs_base}.{prop_k}"} if (rhs_base and not src_t) else set(evars_rhs)
                        if def_expr and not _js_is_const_expr(def_expr):
                            prop_evars |= _js_collect_vars(def_expr, mod_func_names=fn_syms)
                        out_s.append(
                            _AssignStmt(
                                target=tgt,
                                line=ln,
                                is_const=False,
                                source_taint=src_t,
                                expr_vars=prop_evars,
                                calls=_js_extract_calls(rhs, ln),
                            )
                        )
                continue

            # 5a. Compound `+=` assignment: `prepended += rhs;` / `this.source += rhs;`
            m_aug = re.match(
                r"""^([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*|\[(?:'[^'\.\]]+'|"[^"\.\]]+")\])*)\s*\+=\s*(.+?);?$""",
                line,
            )
            if m_aug:
                tgt_aug = _js_normalize_access_chain(m_aug.group(1))
                tgt_res = _resolve_alias_path(tgt_aug)
                rhs_aug = m_aug.group(2).strip()
                _inv_var(tgt_aug)
                rhs_c = _js_is_const_expr(rhs_aug)
                ig_a, _ = _js_inline_guards(rhs_aug, file_has_proto_keys=file_has_proto_keys)
                rhs_ev = _js_collect_vars(rhs_aug, skip_inline_sanitized_subtrees=True, mod_func_names=fn_syms)
                rhs_ev |= {_resolve_alias_path(v) for v in list(rhs_ev)}
                # Emit temp for RHS when RHS is a sanitized sub-expression so `tgt += sanitizedTerm` intersects `{tgt, tmp_rhs}` cleanly
                if ig_a and not rhs_ev and not rhs_c:
                    tmp_aug = f"__aug_rhs_{ln}"
                    out_s.append(_AssignStmt(target=tmp_aug, line=ln, sanitized_guards=ig_a, calls=_js_extract_calls(rhs_aug, ln)))
                    rhs_ev = {tmp_aug}
                if "." not in tgt_aug:
                    container_aliases.pop(tgt_aug, None)
                    tgt_res = tgt_aug
                for write_t in ({tgt_aug, tgt_res} if ("." in tgt_aug and tgt_res != tgt_aug) else {tgt_aug}):
                    out_s.append(
                        _AssignStmt(
                            target=write_t,
                            line=ln,
                            is_const=False,
                            source_taint=bool(re.search(r"\b(?:req|request)\.(?:query|body|params|headers)", rhs_aug)),
                            is_dynamic_concat=True,
                            expr_vars={write_t} | rhs_ev,
                            calls=_js_extract_calls(rhs_aug, ln),
                        )
                    )
                continue

            # 5b. Standard & property/bracket assignment `(const|let|var)? target = rhs;` / `obj.prop = rhs;` / `obj['prop'] = rhs;`
            m_asgn = re.match(
                r"^(?:(?:const|let|var)\s+)?([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*|\[[^\];=]+\])*)\s*=\s*(?!=)(.+?);?$",
                line,
            )
            if m_asgn:
                raw_lhs, rhs = m_asgn.group(1).strip(), m_asgn.group(2).strip()
                # Check dynamic bracket write `obj[dynKey] = rhs` (excluding two-level prototype-pollution writes handled separately)
                m_dyn_brk = re.fullmatch(r"""([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)\[([^'"\]]+)\]""", raw_lhs)
                if m_dyn_brk:
                    b_dyn = _resolve_alias_path(_js_normalize_access_chain(m_dyn_brk.group(1)))
                    weak_s: list[_Stmt] = [_make_js_assign(b_dyn, rhs, ln)]
                    for sk in sorted(container_slots.get(b_dyn, ())):
                        weak_s.append(_make_js_assign(f"{b_dyn}.{sk}", rhs, ln))
                    out_s.append(_BranchStmt(line=ln, then_stmts=weak_s, else_stmts=[]))
                    continue

                if "[" in raw_lhs and not re.search(r"""\[(?:'[^'\.\]]+'|"[^"\.\]]+")\]$""", raw_lhs):
                    continue

                tgt = _js_normalize_access_chain(raw_lhs)
                if "." not in tgt:
                    container_aliases.pop(tgt, None)
                tgt_res = _resolve_alias_path(tgt) if "." in tgt else tgt
                if "." in tgt:
                    b_o, k_s = tgt.rsplit(".", 1)
                    container_slots.setdefault(b_o, set()).add(k_s)
                if "." in tgt_res:
                    b_o2, k_s2 = tgt_res.rsplit(".", 1)
                    container_slots.setdefault(b_o2, set()).add(k_s2)

                m_new = re.match(r"^new\s+([A-Z][\w$]*)\s*\(", rhs)
                if m_new:
                    local_types[tgt] = m_new.group(1)

                # Record array indexing `var name = opts.destructuredLocals[i];` for element->collection guard propagation
                m_elem = re.fullmatch(r"""([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)\[[^'"\]]+\]""", rhs)
                if m_elem:
                    coll_norm = _js_normalize_access_chain(m_elem.group(1))
                    elem_to_collection[tgt] = _resolve_alias_path(coll_norm)
                    rhs = coll_norm

                p_rhs_atoms, n_rhs_atoms = _js_extract_path_atoms(rhs, bool_aliases)
                _inv_var(tgt)
                if (p_rhs_atoms or n_rhs_atoms) and not re.fullmatch(r"[A-Za-z_$][\w$]*", rhs):
                    bool_aliases[tgt] = (p_rhs_atoms, n_rhs_atoms)

                out_s.append(_make_js_assign(tgt, rhs, ln))
                if tgt_res != tgt:
                    out_s.append(_make_js_assign(tgt_res, rhs, ln))
                _emit_js_object_slots(tgt, rhs, ln, out_s)
                continue

            # 6. `Object.assign(target, { ... })`
            m_oa = re.match(r"^Object\.assign\s*\(\s*([A-Za-z_$][\w$.]*)\s*,\s*(.+)\)\s*;?$", line)
            if m_oa:
                oa_tgt = _js_normalize_access_chain(m_oa.group(1))
                for oa_arg in _js_split_top_args(m_oa.group(2)):
                    _emit_js_object_slots(oa_tgt, oa_arg, ln, out_s)
                continue

            # 7. Standalone call statement (`assertSafePath(base, p);`)
            cs_line = _js_extract_calls(line, ln)
            for c in cs_line:
                out_s.append(_CallStmt(line=ln, call=c))

        return out_s

    top_stmts = _lower_block(body_text, base_line, set(), set())
    return top_stmts, local_types, pruned_dead_sink, elem_to_collection


def _lower_js_ts_file(
    file_path: Path,
    rel_path: str,
    class_bases: dict[str, list[str]],
) -> list[_IrFunc]:
    if is_js_bundle_file(file_path):
        return []
    try:
        if file_path.stat().st_size > 400_000:
            return []
        raw_text = file_path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return []
    if not raw_text.strip():
        return []

    cleaned = _js_strip_comments_quote_aware(raw_text)

    lang = "ts" if file_path.suffix.lower() in {".ts", ".tsx"} else "js"
    mod_key = _js_module_key_from_rel(rel_path)
    mod_stem = Path(rel_path).stem
    file_has_proto_keys = bool(
        re.search(r"getOwnPropertyNames\s*\(\s*Object\.prototype\s*\)|Object\.prototype\b", cleaned)
    )
    file_regex_vars: set[str] = set(
        re.findall(
            r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:new\s+RegExp\s*\(|/(?![/*]))",
            cleaned,
        )
    )
    file_has_explicit_exports = bool(
        re.search(
            r"\b(?:export\s+(?:default|function|async|class|const|let|var|\{)|module\.exports\b|exports\.[A-Za-z_$])",
            cleaned,
        )
    )

    # 1. Imports (ESM + CommonJS)
    imports_map: dict[str, tuple[str, str]] = {}
    for m in _JS_ESM_IMPORT_RE.finditer(cleaned):
        named_s, def_s, ns_s, spec = m.group(1), m.group(2), m.group(3), m.group(4)
        tmod = _resolve_js_import_key(rel_path, spec)
        if named_s:
            for part in named_s.split(","):
                p = part.strip()
                if not p:
                    continue
                if " as " in p:
                    orig, alias = [x.strip() for x in p.split(" as ", 1)]
                else:
                    orig = alias = p
                imports_map[alias] = (tmod, orig)
        elif def_s:
            imports_map[def_s] = (tmod, "*")
        elif ns_s:
            imports_map[ns_s] = (tmod, "*")

    for m in _JS_CJS_REQUIRE_RE.finditer(cleaned):
        named_s, mod_var, spec = m.group(1), m.group(2), m.group(3)
        tmod = _resolve_js_import_key(rel_path, spec)
        if named_s:
            for part in named_s.split(","):
                p = part.strip()
                if not p:
                    continue
                if ":" in p:
                    orig, alias = [x.strip() for x in p.split(":", 1)]
                else:
                    orig = alias = p
                imports_map[alias] = (tmod, orig)
        elif mod_var:
            imports_map[mod_var] = (tmod, "*")

    route_ref_handlers: set[str] = {
        (m.group(1) or m.group(2)) for m in _JS_ROUTE_REF_RE.finditer(cleaned) if (m.group(1) or m.group(2))
    }

    # Collect module-level constant strings/binaries & constant flag arrays (`const STRICT_HOST_KEY_CHECKING = ['-o', ...]`)
    mod_str_consts: dict[str, str] = {}
    mod_const_arrays: set[str] = set()
    for m_mc in re.finditer(
        r"\b(?:export\s+)?const\s+([A-Za-z_$][\w$]*)\s*=\s*(?:'([^']*)'|\"([^\"]*)\"|resolveExecutable\s*\(\s*['\"]([^'\"]+)['\"]\s*\))",
        cleaned,
    ):
        val_s = m_mc.group(2) or m_mc.group(3) or m_mc.group(4) or ""
        if val_s:
            mod_str_consts[m_mc.group(1)] = val_s
    for m_ma in re.finditer(r"\b(?:export\s+)?const\s+([A-Za-z_$][\w$]*)\s*=\s*\[([^\]]{0,240})\]", cleaned):
        arr_items = _js_split_top_args(m_ma.group(2))
        if arr_items and all(_JS_CONST_LIT_RE.match(x) for x in arr_items):
            mod_const_arrays.add(m_ma.group(1))

    def _augment_js_cwe88_validators(body_slice: str, s_ln: int, params: list[str], stmts: list[_Stmt]) -> None:
        if not params:
            return
        has_throw = any(isinstance(s, _RaiseStmt) for s in stmts) or ("throw " in body_slice)
        has_ret_false = bool(re.search(r"\breturn\s+false\b", body_slice))
        if not (has_throw or has_ret_false):
            return
        if has_throw and not any(isinstance(s, _RaiseStmt) for s in stmts):
            stmts.append(_RaiseStmt(line=s_ln))
        # 1. Local-path colon-before-separator validator (`indexOf(':')` + separator check + throw, e.g. `_assertLocalPath`)
        if re.search(r"indexOf\s*\(\s*['\"]:['\"]\s*\)|includes\s*\(\s*['\"]:['\"]\s*\)", body_slice):
            stmts.insert(0, _GuardStmt(line=s_ln, guarded_vars={params[0]}, guards={"opt_proto"}))
        # 2. Protocol validator (`https?://` or `::` / `protocol`)
        if re.search(r"\^https?:\\/\\/|protocol\s*!==?\s*['\"]https?:", body_slice, re.IGNORECASE):
            stmts.insert(0, _GuardStmt(line=s_ln, guarded_vars={params[0]}, guards={"opt_proto", "opt_nodash", "host"}))
        elif re.search(r"ext::|::", body_slice) and re.search(r"\.(?:test|match)\s*\(", body_slice):
            stmts.insert(0, _GuardStmt(line=s_ln, guarded_vars={params[0]}, guards={"opt_proto"}))
        # 3. Host / identifier whitelist disallowing leading `-` (`/^[A-Za-z0-9_.@:]/.test(p)`)
        if re.search(r"/\^\[[A-Za-z0-9_.@:/]+\]", body_slice) and re.search(r"\.test\s*\(", body_slice):
            stmts.insert(0, _GuardStmt(line=s_ln, guarded_vars={params[0]}, guards={"opt_nodash"}))
        # 4. Binary-specific complete option-bag validator (`opt_flags:<bin>`)
        inf_g = _infer_nameless_cwe88_option_validator_guards(body_slice)
        if inf_g:
            if "opt_nodash" in inf_g and re.search(r"\b(?:for\s*\(|\.every\s*\(|\.some\s*\(|\.forEach\s*\()", body_slice):
                inf_g = set(inf_g) | {"opt_flags"}
            stmts.insert(0, _GuardStmt(line=s_ln, guarded_vars={params[0]}, guards=inf_g))
        # 5. Throwing / boolean canonical & blessed-set path validators (excluding raw file I/O sink functions)
        if not re.search(r"\b(?:readFile|readFileSync|writeFile|writeFileSync|unlink|unlinkSync)\s*\(", body_slice):
            has_canon_p = bool(re.search(r"\b(?:realpath|realpathSync|path\.resolve|canonicali[sz]ePath)\s*\(", body_slice))
            has_pos_allow = bool(
                re.search(r"\.\s*(?:has|includes)\s*\(\s*(?:realpath|resolved|ext|path\.extname)", body_slice)
                or re.search(r"\bif\s*\(\s*!\s*[A-Za-z_$][\w$.]*\.startsWith\s*\([^)]+\)\s*\)\s*(?:\{[^}]{0,160})?\b(?:throw\b|return\s+(?:null|false)\b)", body_slice)
            )
            if has_canon_p and has_pos_allow:
                stmts.insert(0, _GuardStmt(line=s_ln, guarded_vars={params[0]}, guards={"path", "opt_nodash", "opt_path_anchored"}))

    # Collect module-level declared function names (`function rethrow(...)`) & ES5 prototype classes (`Template.prototype = { ... }`)
    mod_func_names: set[str] = {
        m_fn.group(1)
        for m_fn in re.finditer(r"^[ \t]*(?:export\s+)?(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\(", cleaned, re.MULTILINE)
    }
    proto_classes: set[str] = {
        m_pc.group(1)
        for m_pc in re.finditer(r"\b([A-Za-z_$][\w$]*)\.prototype\b\s*(?:=\s*\{|\.[A-Za-z_$][\w$]*\s*=\s*(?:async\s+)?function\b)", cleaned)
    }
    falsy_init_by_cls: dict[str, set[str]] = {}
    for pc_name in proto_classes:
        m_ctor_hdr = re.search(rf"^[ \t]*(?:export\s+)?function\s+{re.escape(pc_name)}\s*\([^)]*\)\s*\{{", cleaned, re.MULTILINE)
        if m_ctor_hdr:
            c_open = m_ctor_hdr.end() - 1
            c_close = find_matching_brace_c_style(cleaned, c_open)
            if c_close != -1:
                ctor_body = cleaned[c_open + 1 : c_close]
                for m_fi in re.finditer(r"""\b(this\.[A-Za-z_$][\w$]*)\s*=\s*(?:''|""|null|false|0)\s*;""", ctor_body):
                    falsy_init_by_cls.setdefault(pc_name, set()).add(m_fi.group(1))
    for cm_pre in _JS_CLASS_HDR_RE.finditer(cleaned):
        cn_pre = cm_pre.group(1)
        co_pre = cm_pre.end() - 1
        cc_pre = find_matching_brace_c_style(cleaned, co_pre)
        if cc_pre != -1:
            cb_pre = cleaned[co_pre + 1 : cc_pre]
            for m_fi in re.finditer(r"""\b(this\.[A-Za-z_$][\w$]*)\s*=\s*(?:''|""|null|false|0)\s*;""", cb_pre):
                falsy_init_by_cls.setdefault(cn_pre, set()).add(m_fi.group(1))

    funcs: list[_IrFunc] = []
    seen_spans: set[tuple[int, int]] = set()

    # 2. Class methods
    class_spans: list[tuple[int, int]] = []
    for cm in _JS_CLASS_HDR_RE.finditer(cleaned):
        cname, parent = cm.group(1), cm.group(2)
        if parent:
            class_bases[cname] = [parent]
        open_c = cm.end() - 1
        close_c = find_matching_brace_c_style(cleaned, open_c)
        if close_c == -1:
            continue
        class_spans.append((open_c, close_c))
        cls_hdr = cleaned[cm.start() : open_c]
        cls_is_exp = (not cname.startswith("_")) and (
            (not file_has_explicit_exports)
            or ("export " in cls_hdr)
            or bool(re.search(rf"\b{re.escape(cname)}\b", cleaned[close_c:]))
        )
        c_body = cleaned[open_c + 1 : close_c]
        c_base_offset = open_c + 1
        for mm in _JS_CLASS_METH_RE.finditer(c_body):
            mname = mm.group(1)
            if mname in _JS_KEYWORDS_SKIP:
                continue
            abs_open = c_base_offset + mm.end() - 1
            abs_close = find_matching_brace_c_style(cleaned, abs_open)
            if abs_close == -1:
                continue
            s_ln = offset_to_line(cleaned, c_base_offset + mm.start())
            e_ln = offset_to_line(cleaned, abs_close)
            if (s_ln, e_ln) in seen_spans:
                continue
            seen_spans.add((s_ln, e_ln))
            params = _js_clean_param_names(mm.group(2))
            m_body_slice = cleaned[abs_open + 1 : abs_close]
            m_base_ln = offset_to_line(cleaned, abs_open)
            stmts, ltypes, js_pruned_m, elem_map_m = _js_lower_body_statements(
                m_body_slice,
                m_base_ln,
                file_has_proto_keys=file_has_proto_keys,
                file_regex_vars=file_regex_vars,
                mod_func_names=mod_func_names,
                falsy_init_fields=falsy_init_by_cls.get(cname),
            )
            _augment_js_cwe88_validators(m_body_slice, s_ln, params, stmts)
            js_c88 = [] if js_pruned_m and not any(isinstance(s, _SinkStmt) for s in _iter_all_stmts(stmts)) else _js_extract_cwe88_sinks(
                m_body_slice,
                m_base_ln,
                mod_str_consts=mod_str_consts,
                mod_const_arrays=mod_const_arrays,
            )
            has_live_m_sink = bool(js_c88) or any(isinstance(s, _SinkStmt) for s in _iter_all_stmts(stmts))
            funcs.append(
                _IrFunc(
                    func_id=f"{lang}:{rel_path}:{cname}:{mname}:{s_ln}",
                    language=lang,
                    rel_path=rel_path,
                    module_key=mod_key,
                    class_name=cname,
                    method_name=mname,
                    symbol=f"{cname}.{mname}",
                    start_line=s_ln,
                    end_line=e_ln,
                    params=params,
                    is_method=True,
                    is_entry=False,
                    is_exported=cls_is_exp and not mname.startswith("_"),
                    imports_map=dict(imports_map),
                    local_var_types=ltypes,
                    stmts=stmts,
                    elem_to_collection=elem_map_m,
                    cwe88_sinks=js_c88,
                    infeasible_sink_pruned=(js_pruned_m and not has_live_m_sink),
                )
            )

    # 2b. ES5 `ClassName.prototype = { m: function(...) { ... } }` & `ClassName.prototype.m = function(...) { ... }`
    for pm in re.finditer(r"\b([A-Za-z_$][\w$]*)\.prototype\s*=\s*\{", cleaned):
        p_cls = pm.group(1)
        p_open = pm.end() - 1
        p_close = find_matching_brace_c_style(cleaned, p_open)
        if p_close == -1:
            continue
        class_spans.append((p_open, p_close))
        p_cls_exp = (not p_cls.startswith("_")) and (
            (not file_has_explicit_exports)
            or bool(re.search(rf"(?:exports\.{re.escape(p_cls)}|module\.exports\s*=\s*{re.escape(p_cls)})\b", cleaned))
        )
        obj_slice = cleaned[p_open + 1 : p_close]
        p_base_off = p_open + 1
        for pfm in re.finditer(r"^[ \t]*([A-Za-z_$][\w$]*)\s*:\s*(?:async\s+)?function\b[^({]*\(([^)]*)\)\s*\{", obj_slice, re.MULTILINE):
            mname = pfm.group(1)
            if mname in _JS_KEYWORDS_SKIP:
                continue
            abs_start = p_base_off + pfm.start()
            abs_open = p_base_off + pfm.end() - 1
            abs_close = find_matching_brace_c_style(cleaned, abs_open)
            if abs_close == -1 or abs_close > p_close:
                continue
            s_ln = offset_to_line(cleaned, abs_start)
            e_ln = offset_to_line(cleaned, abs_close)
            if (s_ln, e_ln) in seen_spans:
                continue
            seen_spans.add((s_ln, e_ln))
            params = _js_clean_param_names(pfm.group(2))
            m_body_slice = cleaned[abs_open + 1 : abs_close]
            m_base_ln = offset_to_line(cleaned, abs_open)
            stmts, ltypes, js_pruned_p, elem_map_p = _js_lower_body_statements(
                m_body_slice,
                m_base_ln,
                file_has_proto_keys=file_has_proto_keys,
                file_regex_vars=file_regex_vars,
                mod_func_names=mod_func_names,
                falsy_init_fields=falsy_init_by_cls.get(p_cls),
            )
            _augment_js_cwe88_validators(m_body_slice, s_ln, params, stmts)
            js_c88_p = _js_extract_cwe88_sinks(m_body_slice, m_base_ln, mod_str_consts=mod_str_consts, mod_const_arrays=mod_const_arrays)
            has_live_p_sink = bool(js_c88_p) or any(isinstance(s, _SinkStmt) for s in _iter_all_stmts(stmts))
            funcs.append(
                _IrFunc(
                    func_id=f"{lang}:{rel_path}:{p_cls}:{mname}:{s_ln}",
                    language=lang,
                    rel_path=rel_path,
                    module_key=mod_key,
                    class_name=p_cls,
                    method_name=mname,
                    symbol=f"{p_cls}.{mname}",
                    start_line=s_ln,
                    end_line=e_ln,
                    params=params,
                    is_method=True,
                    is_entry=False,
                    is_exported=p_cls_exp and not mname.startswith("_"),
                    imports_map=dict(imports_map),
                    local_var_types=ltypes,
                    stmts=stmts,
                    elem_to_collection=elem_map_p,
                    cwe88_sinks=js_c88_p,
                    infeasible_sink_pruned=(js_pruned_p and not has_live_p_sink),
                )
            )
    for dpm in re.finditer(r"^[ \t]*([A-Za-z_$][\w$]*)\.prototype\.([A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?function\b[^({]*\(([^)]*)\)\s*\{", cleaned, re.MULTILINE):
        p_cls, mname = dpm.group(1), dpm.group(2)
        if mname in _JS_KEYWORDS_SKIP:
            continue
        abs_open = dpm.end() - 1
        abs_close = find_matching_brace_c_style(cleaned, abs_open)
        if abs_close == -1:
            continue
        class_spans.append((dpm.start(), abs_close))
        s_ln = offset_to_line(cleaned, dpm.start())
        e_ln = offset_to_line(cleaned, abs_close)
        if (s_ln, e_ln) in seen_spans:
            continue
        seen_spans.add((s_ln, e_ln))
        p_cls_exp = (not p_cls.startswith("_")) and (
            (not file_has_explicit_exports)
            or bool(re.search(rf"(?:exports\.{re.escape(p_cls)}|module\.exports\s*=\s*{re.escape(p_cls)})\b", cleaned))
        )
        params = _js_clean_param_names(dpm.group(3))
        m_body_slice = cleaned[abs_open + 1 : abs_close]
        m_base_ln = offset_to_line(cleaned, abs_open)
        stmts, ltypes, js_pruned_dp, elem_map_dp = _js_lower_body_statements(
            m_body_slice,
            m_base_ln,
            file_has_proto_keys=file_has_proto_keys,
                file_regex_vars=file_regex_vars,
            mod_func_names=mod_func_names,
            falsy_init_fields=falsy_init_by_cls.get(p_cls),
        )
        _augment_js_cwe88_validators(m_body_slice, s_ln, params, stmts)
        js_c88_dp = _js_extract_cwe88_sinks(m_body_slice, m_base_ln, mod_str_consts=mod_str_consts, mod_const_arrays=mod_const_arrays)
        has_live_dp_sink = bool(js_c88_dp) or any(isinstance(s, _SinkStmt) for s in _iter_all_stmts(stmts))
        funcs.append(
            _IrFunc(
                func_id=f"{lang}:{rel_path}:{p_cls}:{mname}:{s_ln}",
                language=lang,
                rel_path=rel_path,
                module_key=mod_key,
                class_name=p_cls,
                method_name=mname,
                symbol=f"{p_cls}.{mname}",
                start_line=s_ln,
                end_line=e_ln,
                params=params,
                is_method=True,
                is_entry=False,
                is_exported=p_cls_exp and not mname.startswith("_"),
                imports_map=dict(imports_map),
                local_var_types=ltypes,
                stmts=stmts,
                elem_to_collection=elem_map_dp,
                cwe88_sinks=js_c88_dp,
                infeasible_sink_pruned=(js_pruned_dp and not has_live_dp_sink),
            )
        )

    # 3. Top-level named functions, CommonJS default `module.exports = function(...)`, & block arrow functions
    for fm in _JS_FN_HEADER_RE.finditer(cleaned):
        if any(cs <= fm.start() <= ce for cs, ce in class_spans):
            continue
        if fm.group(10):
            fname = fm.group(11) or "exports"
            pstr = fm.group(12) or ""
        elif fm.group(13):
            fname = "exports"
            pstr = fm.group(14) or ""
        else:
            fname = fm.group(1) or fm.group(3) or fm.group(6) or fm.group(8) or ""
            pstr = fm.group(2) or fm.group(4) or fm.group(5) or fm.group(7) or fm.group(9) or ""
        if not fname or fname in _JS_KEYWORDS_SKIP:
            continue
        open_b = fm.end() - 1
        close_b = find_matching_brace_c_style(cleaned, open_b)
        if close_b == -1:
            continue
        s_ln = offset_to_line(cleaned, fm.start())
        e_ln = offset_to_line(cleaned, close_b)
        if (s_ln, e_ln) in seen_spans:
            continue
        seen_spans.add((s_ln, e_ln))
        params = _js_clean_param_names(pstr)
        is_route = fname in route_ref_handlers or (len(params) >= 2 and params[0] in {"req", "request"} and params[1] in {"res", "reply"})
        tainted_p = {0} if (is_route and params) else set()
        body_slice = cleaned[open_b + 1 : close_b]
        fn_base_ln = offset_to_line(cleaned, open_b)
        is_es5_ctor = fname in proto_classes
        top_cls = fname if is_es5_ctor else mod_stem
        stmts, ltypes, js_pruned_top, elem_map_top = _js_lower_body_statements(
            body_slice,
            fn_base_ln,
            file_has_proto_keys=file_has_proto_keys,
                file_regex_vars=file_regex_vars,
            mod_func_names=mod_func_names,
            falsy_init_fields=falsy_init_by_cls.get(top_cls),
        )
        _augment_js_cwe88_validators(body_slice, s_ln, params, stmts)
        js_c88_top = [] if js_pruned_top and not any(isinstance(s, _SinkStmt) for s in _iter_all_stmts(stmts)) else _js_extract_cwe88_sinks(
            body_slice,
            fn_base_ln,
            mod_str_consts=mod_str_consts,
            mod_const_arrays=mod_const_arrays,
        )
        has_live_top_sink = bool(js_c88_top) or any(isinstance(s, _SinkStmt) for s in _iter_all_stmts(stmts))
        hdr_line = cleaned[fm.start() : open_b]
        # True export boundary check: `export ...`, `exports.<fname> =`, `module.exports = <fname>`, or `{ ..., <fname> }` in `module.exports = { ... }` / `export { ... }`
        tail_after_fn = cleaned[close_b:]
        is_explicitly_reexported = bool(
            re.search(
                rf"(?:(?:module\.)?exports\.{re.escape(fname)}\s*=|"
                rf"module\.exports\s*=\s*{re.escape(fname)}\b|"
                rf"(?:module\.exports\s*=\s*\{{|export\s*\{{)[^}}]*\b{re.escape(fname)}\b)",
                cleaned,
            )
        )
        is_exp = (
            is_route
            or (not file_has_explicit_exports)
            or ("export " in hdr_line)
            or ("exports" in hdr_line)
            or is_explicitly_reexported
        )
        has_task_spread = bool(
            re.search(
                r"\[\s*['\"](?:clone|fetch|pull|push|ls-remote)['\"]\s*,\s*\.\.\.|"
                r"\[\s*['\"]remote['\"]\s*,\s*['\"](?:add|set-url)['\"]\s*,\s*\.\.\.|"
                r"\[\s*\.\.\.[A-Za-z_$][\w$]*\s*\][\s\S]{0,180}?\.unshift\s*\(\s*['\"](?:clone|fetch|pull|push|ls-remote)['\"]\s*\)",
                body_slice,
            )
        )
        funcs.append(
            _IrFunc(
                func_id=f"{lang}:{rel_path}:{top_cls}:{fname}:{s_ln}",
                language=lang,
                rel_path=rel_path,
                module_key=mod_key,
                class_name=top_cls,
                method_name=fname,
                symbol=f"{top_cls}.{fname}",
                start_line=s_ln,
                end_line=e_ln,
                params=params,
                is_method=is_es5_ctor,
                is_entry=is_route,
                is_exported=is_exp and not fname.startswith("_"),
                tainted_entry_params=tainted_p,
                imports_map=dict(imports_map),
                local_var_types=ltypes,
                stmts=stmts,
                elem_to_collection=elem_map_top,
                cwe88_sinks=js_c88_top,
                has_js_git_task_spread=has_task_spread,
                infeasible_sink_pruned=(js_pruned_top and not has_live_top_sink),
            )
        )

    # 4. Single-expression arrow helpers: `const clean = (x) => shellEscape(x);`
    for am in _JS_ONE_LINE_ARROW_RE.finditer(cleaned):
        fname = am.group(1)
        pstr = am.group(2) or am.group(3) or ""
        expr = am.group(4).strip()
        s_ln = offset_to_line(cleaned, am.start())
        if any(s <= s_ln <= e for s, e in seen_spans):
            continue
        seen_spans.add((s_ln, s_ln))
        params = _js_clean_param_names(pstr)
        stmts, ltypes, _, _ = _js_lower_body_statements(
            f"return {expr};",
            s_ln,
            file_has_proto_keys=file_has_proto_keys,
                file_regex_vars=file_regex_vars,
            mod_func_names=mod_func_names,
        )
        funcs.append(
            _IrFunc(
                func_id=f"{lang}:{rel_path}:{mod_stem}:{fname}:{s_ln}",
                language=lang,
                rel_path=rel_path,
                module_key=mod_key,
                class_name=mod_stem,
                method_name=fname,
                symbol=f"{mod_stem}.{fname}",
                start_line=s_ln,
                end_line=s_ln,
                params=params,
                is_entry=False,
                is_exported=not fname.startswith("_"),
                imports_map=dict(imports_map),
                local_var_types=ltypes,
                stmts=stmts,
            )
        )

    # 5. Inline anonymous route & Electron IPC handlers: `app.post('/run', (req, res) => { ... })`
    for rm in _JS_ROUTE_INLINE_RE.finditer(cleaned):
        open_b = rm.end() - 1
        close_b = find_matching_brace_c_style(cleaned, open_b)
        if close_b == -1:
            continue
        s_ln = offset_to_line(cleaned, rm.start())
        e_ln = offset_to_line(cleaned, close_b)
        if (s_ln, e_ln) in seen_spans:
            continue
        seen_spans.add((s_ln, e_ln))
        if rm.group(1):
            verb, route_path, pstr = rm.group(1).upper(), rm.group(2), rm.group(3)
            clean_r = re.sub(r"[^A-Za-z0-9_]+", "_", route_path).strip("_") or "root"
            mname = f"{verb}_{clean_r}"
            params = _js_clean_param_names(pstr)
            tainted_p = {0} if params else set()
        else:
            ipc_kind, chan, pstr = rm.group(4), rm.group(5), rm.group(6)
            clean_c = re.sub(r"[^A-Za-z0-9_]+", "_", chan).strip("_") or "channel"
            mname = f"ipc_{ipc_kind}_{clean_c}"
            params = _js_clean_param_names(pstr)
            tainted_p = set(range(1, len(params))) if len(params) >= 2 else ({0} if params else set())

        stmts, ltypes, _, elem_map_rt = _js_lower_body_statements(
            cleaned[open_b + 1 : close_b],
            offset_to_line(cleaned, open_b),
            file_has_proto_keys=file_has_proto_keys,
                file_regex_vars=file_regex_vars,
            mod_func_names=mod_func_names,
        )
        funcs.append(
            _IrFunc(
                func_id=f"{lang}:{rel_path}:{mod_stem}:{mname}:{s_ln}",
                language=lang,
                rel_path=rel_path,
                module_key=mod_key,
                class_name=mod_stem,
                method_name=mname,
                symbol=f"{mod_stem}.{mname}",
                start_line=s_ln,
                end_line=e_ln,
                params=params,
                is_entry=True,
                is_exported=True,
                tainted_entry_params=tainted_p,
                imports_map=dict(imports_map),
                local_var_types=ltypes,
                stmts=stmts,
            )
        )

    return funcs

__all__ = [k for k in list(globals()) if not k.startswith("__")]
