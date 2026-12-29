"""v2.12.0 Cross-Component IPC & Bidirectional JNI BoundaryContracts + EIG Micro-IR / CFG-SSA (StrAbstractVal, TaintProfile, MakeClosure/CallbackEffect, CHA/RTA & Exception Guard Summaries).

Bridges `rust_core::ir_ssa` (`hnuhound_analyze_ir_ssa_json`) into Hnuhound's `SurfaceNode`
graph, Kleene K3 formal verdicts, and `chains.json` witness bundles, with a self-contained
pure-Python micro-SSA + Tarjan SCC fallback when `HNUHOUND_DISABLE_RUST=1`.
"""

from __future__ import annotations

import hashlib
import math
import re
from pathlib import Path
from typing import Any

from .models import SurfaceNode
from .rust_bridge import rust_analyze_ir_ssa

_PY_COMMENT_OR_STR_RE = re.compile(
    r'("(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\')|//[^\n]*|/\*[\s\S]*?\*/'
)


def _strip_comments_keep_strings_py(text: str) -> str:
    return _PY_COMMENT_OR_STR_RE.sub(
        lambda m: m.group(1) if m.group(1) is not None else ("\n" * m.group(0).count("\n")),
        text,
    )


# Subset of official Oracle/NDK 233-slot JNINativeInterface vtable indices used in pure-Python fallback
_PY_JNI_VTABLE_SLOTS: dict[int, str] = {
    6: "FindClass",
    31: "GetObjectClass",
    33: "GetMethodID",
    34: "CallObjectMethod",
    37: "CallBooleanMethod",
    49: "CallIntMethod",
    61: "CallVoidMethod",
    113: "GetStaticMethodID",
    114: "CallStaticObjectMethod",
    117: "CallStaticBooleanMethod",
    129: "CallStaticIntMethod",
    141: "CallStaticVoidMethod",
    94: "GetFieldID",
    95: "GetObjectField",
    163: "NewString",
    164: "GetStringLength",
    165: "GetStringChars",
    167: "NewStringUTF",
    168: "GetStringUTFLength",
    169: "GetStringUTFChars",
    171: "GetArrayLength",
    184: "GetByteArrayElements",
    187: "GetIntArrayElements",
    200: "GetByteArrayRegion",
    215: "RegisterNatives",
    220: "GetStringRegion",
    221: "GetStringUTFRegion",
    222: "GetPrimitiveArrayCritical",
    224: "GetStringCritical",
    230: "GetDirectBufferAddress",
}


def _py_lookup_jni_offset(byte_offset: int, is_32bit: bool, is_64bit: bool) -> str | None:
    if is_32bit:
        return _PY_JNI_VTABLE_SLOTS.get(byte_offset // 4) if byte_offset % 4 == 0 else None
    if is_64bit or byte_offset >= 932:
        return _PY_JNI_VTABLE_SLOTS.get(byte_offset // 8) if byte_offset % 8 == 0 else None
    if byte_offset % 8 == 0 and (byte_offset // 8) in _PY_JNI_VTABLE_SLOTS:
        return _PY_JNI_VTABLE_SLOTS[byte_offset // 8]
    if byte_offset % 4 == 0 and (byte_offset // 4) in _PY_JNI_VTABLE_SLOTS:
        return _PY_JNI_VTABLE_SLOTS[byte_offset // 4]
    return None


def _unmangle_jni_c_name(c_name: str) -> str | None:
    if not c_name.startswith("Java_"):
        return None
    rest = c_name[5:].split("__", 1)[0]
    return rest.replace("_1", "\x01").replace("_", ".").replace("\x01", "_")


def _tarjan_scc_py(n: int, adj: list[list[int]]) -> list[list[int]]:
    index = 0
    indices = [-1] * n
    lowlink = [0] * n
    on_stack = [False] * n
    stack: list[int] = []
    sccs: list[list[int]] = []

    def strongconnect(v: int) -> None:
        nonlocal index
        indices[v] = index
        lowlink[v] = index
        index += 1
        stack.append(v)
        on_stack[v] = True
        for w in adj[v]:
            if indices[w] == -1:
                strongconnect(w)
                if lowlink[w] < lowlink[v]:
                    lowlink[v] = lowlink[w]
            elif on_stack[w]:
                if indices[w] < lowlink[v]:
                    lowlink[v] = indices[w]
        if lowlink[v] == indices[v]:
            comp: list[int] = []
            while True:
                w = stack.pop()
                on_stack[w] = False
                comp.append(w)
                if w == v:
                    break
            sccs.append(comp)

    for i in range(n):
        if indices[i] == -1:
            strongconnect(i)
    return sccs


# ============================================================================
# Pure-Python Micro-SSA & Tarjan SCC Fallback (`HNUHOUND_DISABLE_RUST=1`)
# ============================================================================

_PY_PKG_RE = re.compile(r"(?m)^\s*package\s+([A-Za-z_][\w.]*)(?:\s*;|\s*$)")
_PY_NATIVE_DECL_RE = re.compile(
    r"(?m)^[ \t]*(?:(?:public|protected|private|static|final|synchronized)\s+)*native\s+[\w$.<>\[\]]+\s+([A-Za-z_$][\w$]*)\s*\(([^;{}]{0,360})\)\s*;|"
    r"^[ \t]*(?:(?:public|protected|private|internal|override)\s+)*external\s+fun\s+([A-Za-z_$][\w$]*)\s*\(([^;{}]{0,360})\)"
)
_PY_REG_NATIVES_RE = re.compile(
    r'\{\s*(?:\([^{},]{1,32}\)\s*)?"([A-Za-z_$][\w$]*)"\s*,\s*(?:\([^{},]{1,32}\)\s*)?"\([^"]*\)[A-Za-z\[\]/;$]*"\s*,\s*(?:\([^{},]{1,48}\)\s*)*&?([A-Za-z_]\w*)(?:\s*\+\s*1)?\s*\}'
)
_PY_STACK_RN_RE = re.compile(
    r'=\s*(?:\([^;=\n]{1,32}\)\s*)?"([A-Za-z_$][\w$]*)"\s*;\s*[^;\n]{1,64}=\s*(?:\([^;=\n]{1,32}\)\s*)?"\([^"]*\)[A-Za-z\[\]/;$]*"\s*;\s*[^;\n]{1,64}=\s*(?:\([^;=\n]{1,48}\)\s*)*&?([A-Za-z_]\w*)(?:\s*\+\s*1)?\s*;'
)
_PY_FIND_CLASS_RE = re.compile(r'(?:FindClass|\+\s*(?:48|24)(?:LL|L|U)?\s*\)\s*\))[^;\n]{0,80}"([A-Za-z0-9_/$]+)"')
_PY_JNI_VTABLE_RE = re.compile(
    r'\(\s*\*\s*(?:\([^()]{0,140}\([^()]{0,140}\)\s*\([^()]{0,180}\)\s*\)|\(\s*(?:_QWORD|_DWORD|long|int|void)\s*\*\s*\*\s*\))?\s*\(\s*\*\s*(?:\(\s*(_QWORD|_DWORD|long|int|uint64_t|uint32_t)\s*\*\s*\))?\s*([A-Za-z_]\w*)\s*\+\s*(0x[0-9A-Fa-f]+|\d+)[uUlL]{0,3}\s*\)\s*\)\s*\(((?:"(?:\\.|[^"\\])*"|[^;\n"]){0,320})\)'
)
_PY_CONST_RE = re.compile(
    r'^\s*(?:"(?:\\.|[^"\\+$])*"|\'(?:\\.|[^\'\\])*\'|-?(?:0x[0-9A-Fa-f]+|\d+(?:\.\d+)?)[uUlLfF]*|true|false|null|nullptr|NULL)\s*$'
)
_PY_SRC_API_RE = re.compile(
    r"\b(getIntent|getData|getDataString|getStringExtra|getIntExtra|getLongExtra|getShortExtra|getByteExtra|getBooleanExtra|getFloatExtra|getDoubleExtra|getByteArrayExtra|getStringArrayExtra|getParcelableExtra|getSerializableExtra|getQueryParameter|parseUri|getNextEntry|getNextZipEntry|getNextTarEntry|ReadString|ReadBuffer|ReadRawData|ReadUint32|ReadInt32|ReadInt64|ReadUint64|copy_from_user|recv|getenv)\s*\("
)

# v2.11.0 TaintProfile masks & StrAbstractVal helpers for pure-Python fallback parity
_PY_VULN_ALL = 0x7FF
_PY_VULN_MEM_LEN = 1 << 0
_PY_VULN_MEM_SRC = 1 << 1
_PY_VULN_PATH = 1 << 2
_PY_VULN_CMD = 1 << 3
_PY_VULN_SQL = 1 << 4
_PY_VULN_WEBVIEW = 1 << 5
_PY_VULN_INTENT = 1 << 6
_PY_VULN_FREE = 1 << 7
_PY_VULN_NUMERIC_ONLY = _PY_VULN_MEM_LEN

_PY_CHAR_PATH_SEP = 1 << 0
_PY_CHAR_SHELL_META = 1 << 1
_PY_CHAR_SQL_QUOTE = 1 << 2
_PY_CHAR_URL_SCHEME_HOST = 1 << 3
_PY_CHAR_HTML_JS = 1 << 4
_PY_CHAR_ALL = 0x1F

_PY_NUMERIC_SRC_APIS = {
    "getIntExtra", "getLongExtra", "getShortExtra", "getByteExtra",
    "getBooleanExtra", "getFloatExtra", "getDoubleExtra",
    "ReadUint32", "ReadInt32", "ReadInt64", "ReadUint64",
}

_PY_SINK_VULN_BIT = {
    "mem_copy_length": _PY_VULN_MEM_LEN,
    "mem_copy_unbounded_src": _PY_VULN_MEM_SRC,
    "path_file_io": _PY_VULN_PATH,
    "dlopen_load": _PY_VULN_PATH,
    "command_exec": _PY_VULN_CMD,
    "sql_raw": _PY_VULN_SQL,
    "web_view_load": _PY_VULN_WEBVIEW,
    "intent_redirect": _PY_VULN_INTENT,
    "arbitrary_free": _PY_VULN_FREE,
}


def _py_is_locked_http_url_prefix(s: str) -> bool:
    if s.startswith("https://"):
        rest = s[8:]
    elif s.startswith("http://"):
        rest = s[7:]
    else:
        return False
    slash_idx = rest.find("/")
    if slash_idx == -1:
        return False
    host = rest[:slash_idx].split(":", 1)[0]
    if len(host) < 3 or host.startswith(".") or host.endswith("."):
        return False
    return ("." in host or host == "localhost") and all(
        ch.isalnum() or ch in ".-" for ch in host
    )


def _py_lcp(a: str, b: str) -> str:
    out: list[str] = []
    for ca, cb in zip(a, b):
        if ca == cb and len(out) < 48:
            out.append(ca)
        else:
            break
    return "".join(out)


def _py_is_strict_alnum_regex(pat_raw: str) -> bool:
    p = pat_raw.strip()
    if len(p) >= 2 and p[0] == '"' and p[-1] == '"':
        p = p[1:-1]
    if not (p.startswith("^") and p.endswith("$")):
        return False
    inner = p[1:-1]
    if inner.endswith("+") or inner.endswith("*"):
        inner = inner[:-1]
    if not (inner.startswith("[") and inner.endswith("]")):
        return False
    charset = inner[1:-1].replace("\\d", "0-9").replace("\\w", "A-Za-z0-9_")
    forbidden = set("/\\.;|&$`'\"<>:?*")
    if any(ch in forbidden for ch in charset):
        return False
    cleaned = (
        charset.replace("A-Z", "")
        .replace("a-z", "")
        .replace("0-9", "")
        .replace("_", "")
        .replace("-", "")
    )
    return all(ch.isalnum() for ch in cleaned)


def _py_extract_explicit_cls_target(expr: str) -> str:
    m = re.search(r"\b([A-Za-z_$][\w$]*)(?:\.class\b|::class(?:\.java)?\b)", expr)
    return m.group(1).split("$", 1)[0] if m else ""


def _py_describe_taint_profile(vm: int, cm: int, host_locked: bool) -> str:
    if host_locked:
        return "url_host_locked"
    if vm == 0:
        return "discharged_zero_vuln"
    if (vm & ~_PY_VULN_NUMERIC_ONLY) == 0:
        return "numeric_only"
    if cm == 0:
        return "alnum_char_safe"
    if (cm & _PY_CHAR_HTML_JS) == 0:
        return "html_escaped"
    if (cm & _PY_CHAR_SQL_QUOTE) == 0:
        return "sql_escaped"
    if (cm & _PY_CHAR_PATH_SEP) == 0:
        return "basename_only"
    return "full_untrusted_string"


def _py_bin_entropy_bits(p: float) -> float:
    pc = min(max(p, 1e-6), 1.0 - 1e-6)
    return -pc * math.log2(pc) - (1.0 - pc) * math.log2(1.0 - pc)


_PY_CHAR_NAME_MAP = {
    "path_sep": _PY_CHAR_PATH_SEP,
    "shell_meta": _PY_CHAR_SHELL_META,
    "sql_quote": _PY_CHAR_SQL_QUOTE,
    "url_scheme_host": _PY_CHAR_URL_SCHEME_HOST,
    "html_js": _PY_CHAR_HTML_JS,
    "all": _PY_CHAR_ALL,
}

_PY_SINK_KIND_SIG = {
    "command_exec": ("command_exec", "command_exec"),
    "web_view_load": ("web_view_load", "webview_config"),
    "sql_raw": ("sql_raw", "sql_provider"),
    "path_file_io": ("path_file_io", "path_file_zip"),
    "intent_redirect": ("intent_redirect", "intent_redirection"),
    "mem_copy_length": ("mem_copy_length", "unsafe_mem_copy"),
    "mem_copy_unbounded_src": ("mem_copy_unbounded_src", "unsafe_mem_copy"),
    "dlopen_load": ("dlopen_load", "command_process"),
    "arbitrary_free": ("arbitrary_free", "alloc_lifecycle"),
}


def _py_req_guards_set(skind: str) -> set[str]:
    if skind in {"mem_copy_length", "mem_copy_unbounded_src"}:
        return {"upper"}
    if skind in {"path_file_io", "dlopen_load"}:
        return {"path"}
    if skind in {"web_view_load", "intent_redirect"}:
        return {"host"}
    if skind == "command_exec":
        return {"escape", "path"}
    if skind == "sql_raw":
        return {"escape"}
    return {"auth"}


def _py_req_char_danger(skind: str, sink_api: str) -> int:
    if skind in {"command_exec", "dlopen_load"}:
        return _PY_CHAR_SHELL_META | _PY_CHAR_PATH_SEP
    if skind == "sql_raw":
        return _PY_CHAR_SQL_QUOTE
    if skind == "path_file_io":
        return _PY_CHAR_PATH_SEP
    if skind == "web_view_load":
        if sink_api in {"loadData", "loadDataWithBaseURL"}:
            return _PY_CHAR_HTML_JS
        if sink_api == "evaluateJavascript":
            return 0
        return _PY_CHAR_URL_SCHEME_HOST
    return 0


def _py_is_sink_blocked_by_profile_or_lock(
    vuln_mask: int,
    char_mask: int,
    url_host_locked: bool,
    intent_locked: bool,
    intent_uri_grant: bool,
    skind: str,
    sink_api: str,
) -> bool:
    vbit = _PY_SINK_VULN_BIT.get(skind, 0)
    if vbit and (vuln_mask & vbit) == 0:
        return True
    req_c = _PY_req_c = _py_req_char_danger(skind, sink_api)
    if req_c and (char_mask & req_c) == 0:
        return True
    if skind == "intent_redirect" and intent_locked and not intent_uri_grant:
        return True
    if skind == "web_view_load" and url_host_locked and sink_api in {"loadUrl", "postUrl", "openConnection", "openStream"}:
        return True
    return False


_PY_JAVA_KEYWORDS = {
    "if", "else", "for", "while", "switch", "case", "default", "return", "throw", "new",
    "true", "false", "null", "this", "super", "try", "catch", "finally", "final", "val",
    "var", "fun", "int", "long", "boolean", "String", "Intent", "Uri", "File", "UUID",
    "Integer", "Long", "Double", "Float", "Short", "Byte", "URLEncoder", "Html", "TextUtils",
}


def _py_extract_closures_from_java_body(
    f_dict: dict[str, Any],
    funcs_out: list[dict[str, Any]],
) -> int:
    """Extract Java 8+ lambdas (`x -> ...`, `(a, b) -> { ... }`), Kotlin brace lambdas (`{ x -> ... }` /
    `.forEach { ... }`), and method references (`this::fn`, `Cls::fn`, `Cls::new`) into first-class
    lowered closure functions and rewrite call-site expressions into `__mk_closure__(fid)` / `__mk_mref__(recv, fn)`."""
    body = f_dict["body"]
    if "->" not in body and "::" not in body and not (f_dict["rel_path"].endswith(".kt") and "{" in body):
        return 0
    spawned = 0
    enc_parent = (f_dict["symbol"], f_dict["method_name"], f_dict["start_line"], f_dict["end_line"])

    def _spawn_closure_func(lam_params: list[str], lam_body: str, line_no: int) -> int:
        nonlocal spawned
        spawned += 1
        cfid = len(funcs_out)
        lam_mname = f"{f_dict['method_name']}$lambda${spawned}"
        bt = lam_body.strip()
        if bt.startswith("{") and bt.endswith("}"):
            inner_b = bt[1:-1].strip()
        else:
            inner_b = bt.rstrip(";").strip()
            if inner_b and not inner_b.startswith(("return ", "throw ", "if ", "if(", "for ", "while ")):
                inner_b = f"return {inner_b};"
        pset = set(lam_params)
        cap_vars: list[str] = []
        for id_m in re.findall(r"\b([A-Za-z_$][\w$]*)\b", inner_b):
            if id_m not in pset and id_m not in _PY_JAVA_KEYWORDS and id_m not in cap_vars:
                cap_vars.append(id_m)
        funcs_out.append(
            {
                "id": cfid,
                "lang": "java",
                "rel_path": f_dict["rel_path"],
                "package_name": f_dict.get("package_name", ""),
                "fqcn": f_dict.get("fqcn", ""),
                "imports": f_dict.get("imports") or {},
                "class_fields": f_dict.get("class_fields") or {},
                "param_types": {},
                "declared_return_type": "",
                "is_disabled_noop_stub": False,
                "class_name": f_dict["class_name"],
                "method_name": lam_mname,
                "symbol": f"{f_dict['class_name']}.{lam_mname}",
                "enclosing_parent": enc_parent,
                "is_closure": True,
                "captured_vars": cap_vars,
                "start_line": line_no,
                "end_line": line_no,
                "params": lam_params,
                "annotations": [],
                "body": inner_b,
                "file_clean": f_dict["file_clean"],
                "is_jni_export": False,
                "is_serializable": False,
            }
        )
        return cfid

    # 1. Extract Java `->` lambdas (iteratively from innermost/leftmost)
    arrow_re = re.compile(r"(?:\(\s*([^()\n;{}]{0,120})\s*\)|\b([A-Za-z_$][\w$]*))\s*->\s*")
    guard_iters = 0
    while "->" in body and guard_iters < 32:
        guard_iters += 1
        m_ar = arrow_re.search(body)
        if not m_ar:
            break
        # Skip Kotlin `when` arm `'x' ->` or `else ->` if not a valid lambda parameter header
        raw_ps = m_ar.group(1) if m_ar.group(1) is not None else m_ar.group(2)
        if m_ar.group(2) in {"else", "case", "default"}:
            body = body[: m_ar.start()] + body[m_ar.start() : m_ar.end()].replace("->", "=>") + body[m_ar.end() :]
            continue
        p_list: list[str] = []
        if raw_ps and raw_ps.strip():
            for seg_p in _py_split_top_args(raw_ps):
                toks_p = seg_p.replace(":", " ").split()
                if toks_p:
                    p_list.append(toks_p[-1].strip())
        rhs_pos = m_ar.end()
        if rhs_pos >= len(body):
            break
        line_here = f_dict["start_line"] + body.count("\n", 0, m_ar.start())
        if body[rhs_pos] == "{":
            # Distinguish Kotlin brace lambda `{ x -> body }` vs Java `(x) -> { body }`
            before_start = body[: m_ar.start()].rstrip()
            cb_lam = _find_brace_py(body, rhs_pos)
            if cb_lam == -1:
                break
            lam_b_str = body[rhs_pos : cb_lam + 1]
            end_pos = cb_lam + 1
            start_pos = m_ar.start()
        else:
            # Check if enclosed in Kotlin `{ x -> ... }`
            before_pre = body[: m_ar.start()]
            last_ob = before_pre.rfind("{")
            is_kt_brace = False
            if f_dict["rel_path"].endswith(".kt") and last_ob != -1 and ";" not in before_pre[last_ob + 1 :] and "\n" not in before_pre[last_ob + 1 :]:
                cb_kt = _find_brace_py(body, last_ob)
                if cb_kt != -1:
                    is_kt_brace = True
                    lam_b_str = "{" + body[rhs_pos:cb_kt] + "}"
                    start_pos = last_ob
                    end_pos = cb_kt + 1
            if not is_kt_brace:
                # Scan expression lambda until top-level `,`, `)`, or `;`
                dp = 0
                in_q = ""
                esc = False
                end_pos = len(body)
                for k_i in range(rhs_pos, len(body)):
                    ch = body[k_i]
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
                    elif ch in "([{":
                        dp += 1
                    elif ch in ")]}":
                        if dp == 0:
                            end_pos = k_i
                            break
                        dp -= 1
                    elif ch in ",;" and dp == 0:
                        end_pos = k_i
                        break
                lam_b_str = body[rhs_pos:end_pos]
                start_pos = m_ar.start()
        cfid_new = _spawn_closure_func(p_list, lam_b_str, line_here)
        nl_pad = "\n" * body[start_pos:end_pos].count("\n")
        tail_s = body[end_pos:]
        semi_rel = tail_s.find(";")
        nl_rel = tail_s.find("\n")
        ins_off = (semi_rel + 1) if (semi_rel != -1 and (nl_rel == -1 or semi_rel < nl_rel)) else 0
        body = body[:start_pos] + f"__mk_closure__({cfid_new})" + tail_s[:ins_off] + nl_pad + tail_s[ins_off:]

    # 2. Extract Kotlin trailing implicit-`it` lambdas: `.forEach { ... }`, `.map { ... }`, `runOnUiThread { ... }`
    if f_dict["rel_path"].endswith(".kt") and "{" in body:
        kt_trail_re = re.compile(r"\b(forEach|map|flatMap|filter|let|also|ifPresent|runOnUiThread|execute|submit|post|Thread)\s*\{")
        kt_iters = 0
        while kt_iters < 24:
            kt_iters += 1
            mk = kt_trail_re.search(body)
            if not mk:
                break
            api_k = mk.group(1)
            ob_k = mk.end() - 1
            cb_k = _find_brace_py(body, ob_k)
            if cb_k == -1:
                break
            lam_b_k = body[ob_k : cb_k + 1]
            line_here = f_dict["start_line"] + body.count("\n", 0, mk.start())
            k_params = [] if api_k in {"runOnUiThread", "execute", "submit", "post", "Thread"} else ["it"]
            cfid_k = _spawn_closure_func(k_params, lam_b_k, line_here)
            nl_pad = "\n" * body[ob_k : cb_k + 1].count("\n")
            body = body[: mk.start()] + f"{api_k}(__mk_closure__({cfid_k}))" + nl_pad + body[cb_k + 1 :]

    # 3. Rewrite Java method references `Target::method` / `Cls::new` (skip Kotlin `Cls::class`)
    def _repl_mref(m: re.Match[str]) -> str:
        lhs_m, rhs_m = m.group(1), m.group(2)
        if rhs_m == "class":
            return m.group(0)
        eff_fn = "<init>" if rhs_m == "new" else rhs_m
        return f'__mk_mref__("{lhs_m}", "{eff_fn}")'

    body = re.sub(r"\b([A-Za-z_$][\w$.]*)\s*::\s*([A-Za-z_$][\w$]*|new)\b", _repl_mref, body)
    f_dict["body"] = body
    return spawned

_PY_SHELL_LIT_RE = re.compile(
    r'^\s*["\x27](?:(?:/usr|/system)?/s?bin/)?(?:sh|bash|zsh|dash|ksh|ash|cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh|su)["\x27]\s*$',
    re.IGNORECASE,
)
_PY_FIXED_ARR_RE = re.compile(
    r"\b(char|unsigned\s+char|uint8_t|int8_t|_BYTE|wchar_t|short|_WORD|int|uint32_t|int32_t|_DWORD|long|uint64_t|int64_t|__int64|_QWORD)\s+([A-Za-z_]\w*)\s*\[\s*(0x[0-9A-Fa-f]+|\d+)\s*\]"
)


def _py_type_stride(ty: str) -> int:
    t = " ".join(ty.strip().split())
    if "*" in t or t in {"_QWORD", "long", "uint64_t", "int64_t", "__int64"}:
        return 8
    if t in {"_DWORD", "int", "uint32_t", "int32_t"}:
        return 4
    if t in {"_WORD", "short", "wchar_t"}:
        return 2
    return 1


def _py_parse_int(raw: str) -> int | None:
    s = raw.strip().rstrip("uUlL")
    if not s:
        return None
    try:
        return int(s, 0)
    except ValueError:
        return None


def _py_norm_lit(raw: str) -> str:
    s = raw.strip().strip('"').strip("'")
    iv = _py_parse_int(s)
    return str(iv) if iv is not None else s


def _py_atoms_sat(atoms: set[tuple[str, bool, str]]) -> bool:
    eq_map: dict[str, str] = {}
    neq_map: dict[str, set[str]] = {}
    for var, is_eq, lit in atoms:
        if var == "__DEAD__":
            return False
        if is_eq:
            if var in eq_map and eq_map[var] != lit:
                return False
            if lit in neq_map.get(var, ()):
                return False
            eq_map[var] = lit
        else:
            if eq_map.get(var) == lit:
                return False
            neq_map.setdefault(var, set()).add(lit)
    return True


def _py_atoms_compatible(a: set[tuple[str, bool, str]], b: set[tuple[str, bool, str]]) -> bool:
    if not a and not b:
        return True
    return _py_atoms_sat(a | b)


def _py_split_top_args(arg_s: str) -> list[str]:
    out: list[str] = []
    cur: list[str] = []
    depth = 0
    in_q = ""
    esc = False
    for ch in arg_s:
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
        elif ch in "([{":
            depth += 1
            cur.append(ch)
        elif ch in ")]}":
            depth = max(0, depth - 1)
            cur.append(ch)
        elif ch == "," and depth == 0:
            s = "".join(cur).strip()
            if s:
                out.append(s)
            cur = []
        else:
            cur.append(ch)
    tail = "".join(cur).strip()
    if tail:
        out.append(tail)
    return out


def _py_matching_outer_parens(s: str) -> bool:
    if len(s) < 2 or s[0] != "(" or s[-1] != ")":
        return False
    depth = 0
    in_q = ""
    esc = False
    for idx, ch in enumerate(s):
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
            if depth == 0 and idx + 1 < len(s):
                return False
    return depth == 0


def _py_parse_ida_nested_offset(expr: str) -> tuple[str, str] | None:
    """Parse 1-to-3 level IDA deref offset: `*(_QWORD *)(*(_QWORD *)(ctx + 24) + 16)` -> `(ctx, 'off_24.off_16')`."""
    s = expr.strip()
    while _py_matching_outer_parens(s):
        s = s[1:-1].strip()
    if not s.startswith("*"):
        return None
    rest = s[1:].strip()
    if not rest.startswith("("):
        return None
    depth = 0
    rp = -1
    for i, ch in enumerate(rest):
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                rp = i
                break
    if rp == -1:
        return None
    inside_first = rest[1:rp].strip()
    after_first = rest[rp + 1 :].strip()
    target = after_first if after_first else (inside_first if _py_matching_outer_parens(rest) else "")
    if not target:
        return None
    if _py_matching_outer_parens(target):
        target = target[1:-1].strip()
    # Split top-level `+`
    d2 = 0
    plus_pos = -1
    for i, ch in enumerate(target):
        if ch == "(":
            d2 += 1
        elif ch == ")":
            d2 = max(0, d2 - 1)
        elif ch == "+" and d2 == 0:
            plus_pos = i
    if plus_pos == -1:
        if re.fullmatch(r"[A-Za-z_]\w*", target) and "*" in inside_first:
            return (target, "off_0")
        return None
    lhs_b = target[:plus_pos].strip()
    rhs_o = _py_parse_int(target[plus_pos + 1 :])
    if rhs_o is None:
        return None
    mult = 1
    m_cast = re.match(r"^\(\s*([^()]+?)\s*\*\s*\)\s*(.+)$", lhs_b)
    if m_cast:
        mult = _py_type_stride(m_cast.group(1))
        lhs_b = m_cast.group(2).strip()
    off_tok = f"off_{rhs_o * mult}"
    inner_res = _py_parse_ida_nested_offset(lhs_b)
    if inner_res is not None:
        root_b, prev_off = inner_res
        if prev_off.count(".") < 2:
            return (root_b, f"{prev_off}.{off_tok}")
    if re.fullmatch(r"[A-Za-z_]\w*", lhs_b):
        return (lhs_b, off_tok)
    return None


def _py_extract_cond_atom(cond_s: str, known_consts: dict[str, str]) -> tuple[str, bool, str] | None:
    t = cond_s.strip()
    while _py_matching_outer_parens(t):
        t = t[1:-1].strip()
    if "&&" in t or "||" in t:
        return None
    m_eq = re.fullmatch(
        r'([A-Za-z_$][\w$]*)\s*(==|!=)\s*(-?(?:0x[0-9A-Fa-f]+|\d+)|true|false|"[A-Za-z0-9_./:-]+"|\'[A-Za-z0-9_]\')',
        t,
    )
    if m_eq:
        v, op, raw_l = m_eq.group(1), (m_eq.group(2) == "=="), _py_norm_lit(m_eq.group(3))
        if v in known_consts:
            ok = (known_consts[v] == raw_l) if op else (known_consts[v] != raw_l)
            return ("__DEAD__", True, "1") if not ok else None
        return (v, op, raw_l)
    m_seq = re.fullmatch(r'(!?)\s*([A-Za-z_$][\w$]*)\.equals\s*\(\s*"([A-Za-z0-9_./:-]+)"\s*\)', t)
    if m_seq:
        neg = m_seq.group(1) == "!"
        v, raw_l = m_seq.group(2), m_seq.group(3)
        if v in known_consts:
            ok = (known_consts[v] != raw_l) if neg else (known_consts[v] == raw_l)
            return ("__DEAD__", True, "1") if not ok else None
        return (v, not neg, raw_l)
    neg = False
    if t.startswith("!"):
        neg = True
        t = t[1:].strip()
    if re.fullmatch(r"[A-Za-z_$][\w$]*", t) and t not in {"true", "false", "null", "NULL"}:
        if t in known_consts:
            kv = known_consts[t]
            is_truthy = kv not in {"false", "0", "null", "NULL"}
            ok = (not is_truthy) if neg else is_truthy
            return ("__DEAD__", True, "1") if not ok else None
        return (t, not neg, "true")
    return None


def _py_parse_alloc_formula(expr: str, local_types: dict[str, str], force_32: bool = False) -> tuple[str, int, int, bool] | None:
    s = expr.strip()
    exp32 = force_32
    while True:
        if _py_matching_outer_parens(s):
            s = s[1:-1].strip()
            continue
        if s.startswith("LODWORD(") and s.endswith(")"):
            exp32 = True
            s = s[8:-1].strip()
            continue
        m_c = re.match(r"^\(\s*(unsigned\s+int|uint32_t|int|_DWORD|size_t|unsigned\s+long|__int64)\s*\)\s*(.+)$", s)
        if m_c:
            if m_c.group(1) in {"unsigned int", "uint32_t", "int", "_DWORD"}:
                exp32 = True
            s = m_c.group(2).strip()
            continue
        break
    m_mul_add = re.fullmatch(r"([A-Za-z_]\w*)\s*\*\s*(0x[0-9A-Fa-f]+|\d+)[uUlL]*\s*\+\s*(0x[0-9A-Fa-f]+|\d+)[uUlL]*", s)
    if m_mul_add:
        kv = _py_parse_int(m_mul_add.group(2))
        ov = _py_parse_int(m_mul_add.group(3)) or 0
        if kv is not None and kv >= 2:
            return (m_mul_add.group(1), kv, ov, True)
    m_mul = re.fullmatch(r"(0x[0-9A-Fa-f]+|\d+)[uUlL]*\s*\*\s*([A-Za-z_]\w*)|([A-Za-z_]\w*)\s*\*\s*(0x[0-9A-Fa-f]+|\d+)[uUlL]*", s)
    if m_mul:
        k_s = m_mul.group(1) or m_mul.group(4)
        vn = m_mul.group(2) or m_mul.group(3)
        kv = _py_parse_int(k_s)
        if kv is not None and kv >= 2:
            return (vn, kv, 0, True)
    m_sz = re.fullmatch(r"sizeof\s*\(([^)]+)\)\s*\*\s*([A-Za-z_]\w*)|([A-Za-z_]\w*)\s*\*\s*sizeof\s*\(([^)]+)\)", s)
    if m_sz:
        ty_s = m_sz.group(1) or m_sz.group(4)
        vn = m_sz.group(2) or m_sz.group(3)
        return (vn, max(4, _py_type_stride(ty_s)), 0, True)
    m_shl = re.fullmatch(r"([A-Za-z_]\w*)\s*<<\s*(\d+)", s)
    if m_shl:
        sh = int(m_shl.group(2))
        if 1 <= sh <= 16:
            return (m_shl.group(1), 1 << sh, 0, True)
    m_add = re.fullmatch(r"([A-Za-z_]\w*)\s*\+\s*(0x[0-9A-Fa-f]+|\d+)[uUlL]*", s)
    if m_add:
        vn = m_add.group(1)
        kv = _py_parse_int(m_add.group(2))
        if kv and kv > 0 and (exp32 or local_types.get(vn) in {"uint32_t", "_DWORD", "unsigned int"}):
            return (vn, 1, kv, True)
    return None


def _py_can_alloc_wrap_32(vstate: dict[str, Any], scale: int, add_off: int) -> bool:
    if scale > 1 and add_off == 0:
        safe_max = 0xFFFFFFFF // scale
    elif add_off > 0:
        safe_max = (0xFFFFFFFF - add_off) // max(1, scale)
    else:
        return False
    if not vstate.get("has_upper", False):
        return True
    lo = vstate.get("lo", -(1 << 63))
    hi = vstate.get("hi", (1 << 63))
    if lo < 0 and "lower" not in vstate.get("guards", set()):
        return True
    return hi > safe_max


def _find_brace_py(text: str, ob: int) -> int:
    depth = 0
    in_q = ""
    esc = False
    for i in range(ob, len(text)):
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
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return i
    return -1


_PY_IMPORT_RE = re.compile(r"(?m)^\s*import\s+([A-Za-z_][\w.]*\.[A-Za-z_$][\w$]*)\s*;?")
_PY_JDK_NOISE_TYPES = {
    "Object", "Runnable", "Callable", "Comparator", "Comparable", "Iterable", "Iterator",
    "Collection", "List", "Set", "Map", "Entry", "Stream", "Consumer", "BiConsumer",
    "Function", "BiFunction", "Predicate", "BiPredicate", "Supplier", "Closeable",
    "AutoCloseable", "Serializable", "Externalizable", "Cloneable", "CharSequence",
    "Appendable", "OnClickListener", "OnLongClickListener", "Parcelable", "Creator",
}
_PY_JDK_NOISE_METHODS = {
    "toString", "hashCode", "equals", "compareTo", "compare", "clone", "close", "iterator",
}


def _py_clean_java_type(raw: str) -> str:
    out_chars: list[str] = []
    d = 0
    for ch in raw:
        if ch == "<":
            d += 1
        elif ch == ">":
            d = max(0, d - 1)
        elif d == 0:
            out_chars.append(ch)
    cleaned = "".join(out_chars).replace("[]", " ").replace("...", " ").replace("?", " ")
    skip_kw = {
        "extends", "implements", "public", "private", "protected", "static", "final",
        "abstract", "volatile", "transient", "sealed", "open", "internal", "val", "var",
        "override", "synchronized",
    }
    toks = [t for t in cleaned.split() if not t.startswith("@") and t not in skip_kw]
    if not toks:
        return ""
    return toks[-1].strip("(),;{}:")


def _py_is_disabled_noop_stub(short_cls: str, body: str) -> bool:
    leaf = short_cls.rsplit("$", 1)[-1]
    if not leaf.startswith(("Disabled", "NoOp", "Noop", "Mock", "Fake", "Dummy")):
        return False
    if "throw " in body:
        return False
    # Check for any call `( ... )` inside body statements
    if re.search(r"\b[A-Za-z_$][\w$]*\s*\(", body):
        return False
    return True


def _py_find_matching_paren(s: str, lp: int) -> int:
    if lp < 0 or lp >= len(s) or s[lp] != "(":
        return -1
    d = 0
    in_q = ""
    esc = False
    for idx_p in range(lp, len(s)):
        ch = s[idx_p]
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
            d += 1
        elif ch == ")":
            d -= 1
            if d == 0:
                return idx_p
    return -1


def _py_parse_top_call(expr: str) -> tuple[str, str, list[str]] | None:
    t = expr.strip()
    while _py_matching_outer_parens(t):
        t = t[1:-1].strip()
    if not t.endswith(")"):
        return None
    d = 0
    in_q = ""
    esc = False
    open_lp = -1
    for i, ch in enumerate(t):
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
            if d == 0:
                open_lp = i
            d += 1
        elif ch == ")":
            d -= 1
            if d == 0 and i + 1 < len(t):
                open_lp = -1
    if open_lp <= 0:
        return None
    head = t[:open_lp].strip()
    args = _py_split_top_args(t[open_lp + 1 : -1])
    if "." in head:
        recv_s, meth_s = head.rsplit(".", 1)
        recv_s = recv_s.strip().rstrip("?")
        meth_s = meth_s.strip()
        if re.fullmatch(r"[A-Za-z_$][\w$]*", meth_s):
            return (recv_s, meth_s, args)
    if re.fullmatch(r"[A-Za-z_$][\w$]*", head) and head not in {"if", "for", "while", "switch", "return", "sizeof"}:
        return ("", head, args)
    return None


def _python_analyze_ir_ssa(
    source_root: Path,
    rel_files: list[str],
    exported_classes: list[str],
    unexported_classes: list[str],
    max_hops: int = 12,
    external_summaries: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Self-contained pure-Python v2.12.0 micro-SSA + BoundaryContract + EIG + Tarjan SCC analyzer for `HNUHOUND_DISABLE_RUST=1`."""
    root = source_root.resolve() if source_root.is_dir() else source_root.parent.resolve()
    ext_summaries_map: dict[str, dict[str, Any]] = dict(external_summaries or {})
    funcs: list[dict[str, Any]] = []
    type_decls_py: list[dict[str, Any]] = []
    rta_raw_insts_py: list[tuple[str, dict[str, str], str]] = []
    native_decls: list[tuple[str, str, str, str]] = []
    native_param_types_py: list[tuple[str, str, list[str]]] = []
    string_consts_py: dict[str, str] = {}
    reg_natives: list[tuple[str, str, str, str, int]] = []
    has_java = False

    java_hdr_re = re.compile(
        r"(?m)^[ \t]*(?:@[A-Za-z_][\w.]*(?:\([^)\n]{0,120}\))?\s+)*(?:(?:public|protected|private|internal|open|override|static|final|synchronized|suspend)\s+)*(?:fun\s+([A-Za-z_$][\w$]*)\s*\(([^;{}]{0,360})\)\s*(?::\s*[A-Za-z_$][\w$.<>?,\s]{0,80}?)?\s*(?:\{|=\s*([^\n{]+))|(?:[\w$.<>\[\]]+\s+)?([A-Za-z_$][\w$]*)\s*\(([^;{}]{0,360})\)[^{;=]{0,80}\{)"
    )
    c_hdr_re = re.compile(
        r"(?m)^[ \t]*(?:(?:static|inline|extern|JNIEXPORT|__noreturn|__hidden)\s+)*[\w\s*]+?(?:\s+|\*\s*)(?:(?:JNICALL|__fastcall|__cdecl|__stdcall|__usercall)\s+)?([A-Za-z_]\w*)\s*\(([^;{}]{0,480})\)\s*\{"
    )

    for rel in rel_files:
        ext = Path(rel).suffix.lower().lstrip(".")
        if ext not in {"java", "kt", "c", "cc", "cpp", "cxx"}:
            continue
        fp = root / rel
        try:
            if not fp.is_file() or fp.stat().st_size > 512_000:
                continue
            raw = fp.read_text(encoding="utf-8", errors="ignore").replace("\r\n", "\n")
        except OSError:
            continue
        clean = _strip_comments_keep_strings_py(raw)
        pkg_m = _PY_PKG_RE.search(clean)
        pkg = pkg_m.group(1) if pkg_m else ""
        stem = Path(rel).stem

        if ext in {"java", "kt"}:
            has_java = True
            file_imports: dict[str, str] = {}
            for im_m in _PY_IMPORT_RE.finditer(clean):
                imp_fq = im_m.group(1)
                file_imports[imp_fq.rsplit(".", 1)[-1]] = imp_fq

            cm = re.search(r"\b(?:class|object|interface|enum)\s+([A-Za-z_$][\w$]*)\b", clean)
            outer_cls = cm.group(1) if cm else stem
            fqcn = f"{pkg}.{outer_cls}" if pkg else outer_cls
            # Collect global static final String / Kotlin const val constants for IPC Extra-key resolution
            for scm in re.finditer(
                r'(?:\bstatic\s+final\s+String|\bfinal\s+static\s+String|\bconst\s+val)\s+([A-Za-z_$][\w$]*)(?:\s*:\s*String)?\s*=\s*"((?:\\.|[^"\\])*)"',
                clean,
            ):
                cname_s, clit_s = scm.group(1), scm.group(2)
                string_consts_py[f"{outer_cls}.{cname_s}"] = clit_s
                string_consts_py.setdefault(cname_s, clit_s)

            for nm in _PY_NATIVE_DECL_RE.finditer(clean):
                mname = nm.group(1) or nm.group(3)
                praw_n = nm.group(2) if nm.group(1) else (nm.group(4) or "")
                if mname:
                    native_decls.append((fqcn, outer_cls, mname, rel))
                    ptys_n: list[str] = []
                    for seg_n in [x.strip() for x in _py_split_top_args(praw_n) if x.strip()]:
                        b_eq_n = seg_n.split("=")[0].strip()
                        if ":" in b_eq_n and ext == "kt":
                            ptys_n.append(_py_clean_java_type(b_eq_n.split(":", 1)[1]))
                        else:
                            toks_n = re.sub(r"<[^<>]*>", " ", b_eq_n).split()
                            toks_n = [w for w in toks_n if not w.startswith("@") and w != "final"]
                            ptys_n.append(toks_n[-2] if len(toks_n) >= 2 else "")
                    native_param_types_py.append((outer_cls, mname, ptys_n))

            cls_spans: list[tuple[int, int, str, dict[str, str]]] = []
            type_hdr_py = re.compile(
                r"(?m)^[ \t]*(?:@[A-Za-z_][\w.]*(?:\([^)\n]{0,120}\))?\s+)*(?:(?:public|protected|private|internal|abstract|open|sealed|data|static|final)\s+)*(class|interface|object|enum)\s+([A-Za-z_$][\w$]*)(?:\s*<[^<>{}\n]+>)?(?:\s*\(([^){}\n]*)\))?([^{;]*)\{"
            )
            field_decl_py = re.compile(
                r"(?m)^[ \t]*(?:(?:private|protected|public|static|final|volatile|transient)\s+)+([A-Za-z_$][\w$.<>\[\]]*)\s+([A-Za-z_$][\w$]*)(?:\s*=\s*([^;]+))?\s*;"
            )
            kt_prop_py = re.compile(
                r"(?m)^[ \t]*(?:(?:private|protected|public|internal|override|lateinit|final)\s+)*(?:val|var)\s+([A-Za-z_$][\w$]*)\s*:\s*([A-Za-z_$][\w$.<>?]*)(?:\s*=\s*([^\n;]+))?"
            )

            for icm in type_hdr_py.finditer(clean):
                kw_t, cn_t, ctor_ps_t, sup_tail_t = icm.group(1), icm.group(2), (icm.group(3) or ""), (icm.group(4) or "")
                ob_t = icm.end() - 1
                cb_t = _find_brace_py(clean, ob_t)
                if cb_t == -1:
                    continue
                # Check if nested inside an already seen class span
                parent_cn = ""
                best_pl = 10**9
                parent_flds: dict[str, str] = {}
                for pcs, pce, pcn, pflds in cls_spans:
                    if pcs < ob_t < pce and (pce - pcs) < best_pl:
                        best_pl = pce - pcs
                        parent_cn = pcn
                        parent_flds = dict(pflds)
                full_short = f"{parent_cn}${cn_t}" if parent_cn else cn_t
                t_fqcn = f"{pkg}.{full_short}" if pkg else full_short
                hdr_prefix = icm.group(0)
                is_abs_t = (kw_t == "interface") or bool(re.search(r"\babstract\b", hdr_prefix))
                if kw_t in {"object", "enum"}:
                    rta_raw_insts_py.append((t_fqcn, file_imports, pkg))

                supers_t: list[str] = []
                if sup_tail_t.strip():
                    norm_sup = re.sub(r"\b(?:extends|implements)\b", ",", sup_tail_t)
                    for s_item in _py_split_top_args(norm_sup):
                        s_base = _py_clean_java_type(s_item.split("(", 1)[0])
                        if s_base and s_base not in supers_t:
                            supers_t.append(s_base)

                cbody_t = clean[ob_t + 1 : cb_t]
                decl_fields_t: dict[str, tuple[str, list[str]]] = {}
                local_cls_flds = dict(parent_flds)
                if ext == "kt":
                    for seg_c in _py_split_top_args(ctor_ps_t):
                        if ("val " in seg_c or "var " in seg_c) and ":" in seg_c:
                            lp_s, rp_s = seg_c.split(":", 1)
                            fn_c = lp_s.split()[-1].strip()
                            ft_c = _py_clean_java_type(rp_s.split("=", 1)[0])
                            if fn_c and ft_c:
                                local_cls_flds[fn_c] = ft_c
                                decl_fields_t[fn_c] = (ft_c, [])
                    for kpm in kt_prop_py.finditer(cbody_t):
                        fn_c, ft_c = kpm.group(1), _py_clean_java_type(kpm.group(2))
                        init_c = kpm.group(3) or ""
                        inits_l = [_py_clean_java_type(x) for x in re.findall(r"\bnew\s+([A-Za-z_$][\w$.]*)|\b([A-Za-z_$][\w$.]*)\.INSTANCE\b", init_c) for x in x if x]
                        if fn_c and ft_c:
                            local_cls_flds[fn_c] = ft_c
                            decl_fields_t[fn_c] = (ft_c, [x for x in inits_l if x])
                else:
                    for fdm in field_decl_py.finditer(cbody_t):
                        ft_c = _py_clean_java_type(fdm.group(1))
                        fn_c = fdm.group(2)
                        init_c = fdm.group(3) or ""
                        if not ft_c or ft_c in {"return", "throw", "new"}:
                            continue
                        inits_l: list[str] = []
                        for m_ni in re.finditer(r"\bnew\s+([A-Za-z_$][\w$.]*)\s*\(|\b([A-Za-z_$][\w$.]*)\.INSTANCE\b", init_c):
                            it_s = _py_clean_java_type(m_ni.group(1) or m_ni.group(2) or "")
                            if it_s and it_s not in inits_l:
                                inits_l.append(it_s)
                                rta_raw_insts_py.append((it_s, file_imports, pkg))
                        if fn_c == "INSTANCE":
                            rta_raw_insts_py.append((t_fqcn, file_imports, pkg))
                        local_cls_flds[fn_c] = ft_c
                        decl_fields_t[fn_c] = (ft_c, inits_l)

                cls_spans.append((ob_t, cb_t, full_short, local_cls_flds))
                type_decls_py.append(
                    {
                        "fqcn": t_fqcn,
                        "short_name": full_short,
                        "package_name": pkg,
                        "is_abs": is_abs_t,
                        "supertypes": supers_t,
                        "imports": file_imports,
                        "fields": decl_fields_t,
                    }
                )

            # Detect anonymous inner classes `new Type(...) { ... }` and RTA instantiations `new Type(...)`
            for m_new_all in re.finditer(r"\bnew\s+([A-Za-z_$][\w$.<>]*)\s*\(", clean):
                raw_nt = _py_clean_java_type(m_new_all.group(1))
                if not raw_nt:
                    continue
                rta_raw_insts_py.append((raw_nt, file_imports, pkg))
                # Find matching `)` of constructor args
                lp_n = m_new_all.end() - 1
                dp_n = 0
                rp_n = -1
                for idx_n in range(lp_n, min(len(clean), lp_n + 400)):
                    if clean[idx_n] == "(":
                        dp_n += 1
                    elif clean[idx_n] == ")":
                        dp_n -= 1
                        if dp_n == 0:
                            rp_n = idx_n
                            break
                if rp_n != -1:
                    after_rp = clean[rp_n + 1 : min(len(clean), rp_n + 40)].lstrip()
                    if after_rp.startswith("{"):
                        ob_anon = clean.find("{", rp_n + 1)
                        cb_anon = _find_brace_py(clean, ob_anon)
                        if ob_anon != -1 and cb_anon != -1:
                            parent_cn = outer_cls
                            best_pl = 10**9
                            parent_flds = {}
                            for pcs, pce, pcn, pflds in cls_spans:
                                if pcs < ob_anon < pce and (pce - pcs) < best_pl:
                                    best_pl = pce - pcs
                                    parent_cn = pcn
                                    parent_flds = dict(pflds)
                            anon_short = f"{parent_cn}$Anon{m_new_all.start()}"
                            anon_fq = f"{pkg}.{anon_short}" if pkg else anon_short
                            cls_spans.append((ob_anon, cb_anon, anon_short, parent_flds))
                            rta_raw_insts_py.append((anon_fq, file_imports, pkg))
                            type_decls_py.append(
                                {
                                    "fqcn": anon_fq,
                                    "short_name": anon_short,
                                    "package_name": pkg,
                                    "is_abs": False,
                                    "supertypes": [raw_nt],
                                    "imports": file_imports,
                                    "fields": {},
                                }
                            )

            for mm in java_hdr_re.finditer(clean):
                mname = mm.group(1) or mm.group(4) or ""
                praw = mm.group(2) if mm.group(1) else (mm.group(5) or "")
                kt_single_expr = (mm.group(3) or "").strip() if mm.group(1) else ""
                if not mname or mname in {"if", "for", "while", "switch", "catch", "when", "synchronized", "new"} or "$r8$lambda$" in mname:
                    continue
                if kt_single_expr:
                    ob = -1
                    cb = mm.end()
                else:
                    ob = mm.end() - 1
                    cb = _find_brace_py(clean, ob)
                    if cb == -1:
                        continue
                enc_cls = outer_cls
                enc_flds: dict[str, str] = {}
                best_l = 10**9
                for cs, ce, cn, cflds in cls_spans:
                    if cs < mm.start() < ce and (ce - cs) < best_l:
                        best_l = ce - cs
                        enc_cls = cn
                        enc_flds = cflds
                enc_leaf = enc_cls.rsplit("$", 1)[-1]
                if mname in {enc_cls, enc_leaf}:
                    mname = "<init>"
                hdr_txt_m = mm.group(0)
                decl_ret_m = ""
                if mname != "<init>":
                    if mm.group(1):
                        after_p = hdr_txt_m.rsplit(")", 1)[-1].rstrip("{").strip()
                        if ":" in after_p:
                            rt_c = _py_clean_java_type(after_p.split(":", 1)[1])
                            if rt_c not in {"", "Unit", "Boolean", "Int", "Long"}:
                                decl_ret_m = rt_c
                    else:
                        before_m = hdr_txt_m[: hdr_txt_m.find(mname)].strip()
                        rt_c = _py_clean_java_type(before_m)
                        if rt_c not in {"", "void", "boolean", "int", "long", "short", "byte", "float", "double", "char"}:
                            decl_ret_m = rt_c

                pnames: list[str] = []
                ptypes: dict[str, str] = {}
                praw_nog = re.sub(r'<[^<>]*>', ' ', re.sub(r'<[^<>]*>', ' ', praw))
                for seg in [x.strip() for x in _py_split_top_args(praw_nog) if x.strip()]:
                    b_eq = seg.split("=")[0].strip()
                    if ":" in b_eq and ext == "kt":
                        pn_i = b_eq.split(":")[0].split()[-1]
                        pt_i = _py_clean_java_type(b_eq.split(":", 1)[1])
                        pnames.append(pn_i)
                        if pt_i:
                            ptypes[pn_i] = pt_i
                    else:
                        toks = re.sub(r"<[^<>]*>", " ", b_eq).replace("[]", " ").replace("...", " ").split()
                        toks = [w for w in toks if not w.startswith("@") and w != "final"]
                        if toks:
                            pn_i = toks[-1]
                            pnames.append(pn_i)
                            if len(toks) >= 2:
                                ptypes[pn_i] = _py_clean_java_type(toks[-2])
                anns = re.findall(r"@([A-Za-z_]\w*)", raw[max(0, mm.start() - 120) : mm.end()])
                sline = clean.count("\n", 0, mm.start()) + 1
                eline = clean.count("\n", 0, cb) + 1
                if kt_single_expr:
                    f_body = f"return {kt_single_expr};"
                else:
                    f_body_chars = list(clean[ob + 1 : cb])
                    for cs_i, ce_i, cn_i, _ in cls_spans:
                        if ob < cs_i and ce_i <= cb and cn_i != enc_cls:
                            rel_s = cs_i - (ob + 1)
                            rel_e = ce_i - (ob + 1)
                            for k_idx in range(rel_s + 1, min(len(f_body_chars), rel_e)):
                                if f_body_chars[k_idx] != "\n":
                                    f_body_chars[k_idx] = " "
                    f_body = "".join(f_body_chars)
                f_fqcn = f"{pkg}.{enc_cls}" if pkg else enc_cls
                funcs.append(
                    {
                        "id": len(funcs),
                        "lang": "java",
                        "rel_path": rel,
                        "package_name": pkg,
                        "fqcn": f_fqcn,
                        "imports": file_imports,
                        "class_fields": enc_flds,
                        "param_types": ptypes,
                        "declared_return_type": decl_ret_m,
                        "is_disabled_noop_stub": _py_is_disabled_noop_stub(enc_cls, f_body),
                        "class_name": enc_cls,
                        "method_name": mname,
                        "symbol": f"{enc_cls}.{mname}",
                        "start_line": sline,
                        "end_line": eline,
                        "params": pnames,
                        "annotations": anns,
                        "body": f_body,
                        "file_clean": clean,
                        "is_jni_export": False,
                        "is_serializable": ("implements Serializable" in clean or ": Serializable" in clean),
                    }
                )
        else:
            fcm = _PY_FIND_CLASS_RE.search(clean)
            jni_cls = fcm.group(1).replace("/", ".") if fcm else ""
            for rm in _PY_REG_NATIVES_RE.finditer(clean):
                reg_natives.append((jni_cls, rm.group(1), rm.group(2), rel, clean.count("\n", 0, rm.start()) + 1))
            for sm in _PY_STACK_RN_RE.finditer(clean):
                reg_natives.append((jni_cls, sm.group(1), sm.group(2), rel, clean.count("\n", 0, sm.start()) + 1))
            for cm in c_hdr_re.finditer(clean):
                fname = cm.group(1)
                if fname in {"if", "for", "while", "switch", "return", "sizeof"}:
                    continue
                ob = cm.end() - 1
                cb = _find_brace_py(clean, ob)
                if cb == -1:
                    continue
                pnames = []
                for seg in [x.strip() for x in cm.group(2).split(",") if x.strip() and x.strip() != "void"]:
                    toks = seg.replace("*", " ").replace("&", " ").split()
                    if toks:
                        pnames.append(toks[-1].split("[")[0])
                sline = clean.count("\n", 0, cm.start()) + 1
                eline = clean.count("\n", 0, cb) + 1
                funcs.append(
                    {
                        "id": len(funcs),
                        "lang": "c" if ext == "c" else "cpp",
                        "rel_path": rel,
                        "class_name": stem,
                        "method_name": fname,
                        "symbol": f"{stem}::{fname}" if stem else fname,
                        "start_line": sline,
                        "end_line": eline,
                        "params": pnames,
                        "annotations": [],
                        "body": clean[ob + 1 : cb],
                        "file_clean": clean,
                        "is_jni_export": fname.startswith("Java_"),
                    }
                )

    if not funcs:
        return {
            "stats": {"functions_lowered": 0},
            "findings": [],
            "ssa_const_disproofs": [],
            "verified_guards": [],
            "jni_links": [],
            "boundary_contracts": [],
            "external_eig_summaries": [],
        }

    closures_lowered_py = 0
    base_func_count = len(funcs)
    for idx_bf in range(base_func_count):
        if funcs[idx_bf]["lang"] == "java":
            closures_lowered_py += _py_extract_closures_from_java_body(funcs[idx_bf], funcs)

    by_fqcn_m: dict[tuple[str, str], list[int]] = {}
    by_cls_m: dict[tuple[str, str], list[int]] = {}
    by_name: dict[str, list[int]] = {}
    c_by_name: dict[str, int] = {}
    known_fqcns_py: set[str] = set()
    fqcns_by_short_py: dict[str, list[str]] = {}

    for td in type_decls_py:
        tfq = td["fqcn"]
        known_fqcns_py.add(tfq)
        leaf_s = td["short_name"].rsplit("$", 1)[-1]
        if tfq not in fqcns_by_short_py.setdefault(leaf_s, []):
            fqcns_by_short_py[leaf_s].append(tfq)
        if "$" in td["short_name"] and tfq not in fqcns_by_short_py.setdefault(td["short_name"], []):
            fqcns_by_short_py[td["short_name"]].append(tfq)

    for f in funcs:
        if f["lang"] == "java" and f.get("fqcn"):
            by_fqcn_m.setdefault((f["fqcn"], f["method_name"]), []).append(f["id"])
            known_fqcns_py.add(f["fqcn"])
            leaf_s = f["class_name"].rsplit("$", 1)[-1]
            if f["fqcn"] not in fqcns_by_short_py.setdefault(leaf_s, []):
                fqcns_by_short_py[leaf_s].append(f["fqcn"])
        by_cls_m.setdefault((f["class_name"], f["method_name"]), []).append(f["id"])
        by_name.setdefault(f["method_name"], []).append(f["id"])
        if f["lang"] != "java":
            c_by_name[f["method_name"]] = f["id"]

    def _resolve_ty_ctx_py(raw_t: str, pkg_s: str, outer_fq: str, imps: dict[str, str]) -> str:
        cl = _py_clean_java_type(raw_t)
        if not cl:
            return ""
        if "." in cl:
            if cl in known_fqcns_py:
                return cl
            op, ip = cl.split(".", 1)
            if op in imps:
                dc = f"{imps[op]}${ip.replace('.', '$')}"
                if dc in known_fqcns_py:
                    return dc
            return cl
        if outer_fq:
            ro = outer_fq.split("$", 1)[0]
            for cand_in in (f"{outer_fq}${cl}", f"{ro}${cl}"):
                if cand_in in known_fqcns_py:
                    return cand_in
        if cl in imps:
            return imps[cl]
        if pkg_s and f"{pkg_s}.{cl}" in known_fqcns_py:
            return f"{pkg_s}.{cl}"
        if len(cl) >= 4 and len(fqcns_by_short_py.get(cl, ())) == 1:
            return fqcns_by_short_py[cl][0]
        return f"{pkg_s}.{cl}" if pkg_s else cl

    direct_parents_py: dict[str, list[str]] = {}
    direct_children_py: dict[str, list[str]] = {}
    abs_fqcns_py: set[str] = set()
    class_field_types_py: dict[tuple[str, str], str] = {}
    raw_field_inits_py: dict[tuple[str, str], list[str]] = {}
    field_non_concrete_py: set[tuple[str, str]] = set()

    for td in type_decls_py:
        tfq = td["fqcn"]
        if td["is_abs"]:
            abs_fqcns_py.add(tfq)
        for sup_r in td["supertypes"]:
            sfq = _resolve_ty_ctx_py(sup_r, td["package_name"], tfq, td["imports"])
            if sfq and sfq != tfq:
                if sfq not in direct_parents_py.setdefault(tfq, []):
                    direct_parents_py[tfq].append(sfq)
                if tfq not in direct_children_py.setdefault(sfq, []):
                    direct_children_py[sfq].append(tfq)
        for fn_k, (ft_r, inits_r) in td["fields"].items():
            rf_t = _resolve_ty_ctx_py(ft_r, td["package_name"], tfq, td["imports"])
            if rf_t:
                class_field_types_py[(tfq, fn_k)] = rf_t
            for ir in inits_r:
                ri = _resolve_ty_ctx_py(ir, td["package_name"], tfq, td["imports"])
                if ri and ri not in raw_field_inits_py.setdefault((tfq, fn_k), []):
                    raw_field_inits_py[(tfq, fn_k)].append(ri)

    # Scan constructor/method field assignments `this.f = ...` for XTA field concrete types vs parameter DI
    for f in funcs:
        if f["lang"] != "java":
            continue
        tfq = f["fqcn"]
        for m_fs in re.finditer(r"(?:this|[A-Za-z_$][\w$]*\.this)\.([A-Za-z_$][\w$]*)\s*=\s*([^;]+);", f["body"]):
            fn_k, rhs_f = m_fs.group(1), m_fs.group(2).strip()
            if _PY_CONST_RE.match(rhs_f):
                continue
            inits_f = [
                _resolve_ty_ctx_py(m_i.group(1) or m_i.group(2) or "", f["package_name"], tfq, f["imports"])
                for m_i in re.finditer(r"new\s+([A-Za-z_$][\w$.]*)\s*\(|([A-Za-z_$][\w$.]*)\.INSTANCE", rhs_f)
            ]
            inits_f = [x for x in inits_f if x]
            if inits_f and ("?" in rhs_f or rhs_f.startswith("new ") or rhs_f.endswith(".INSTANCE")):
                for ri in inits_f:
                    if ri not in raw_field_inits_py.setdefault((tfq, fn_k), []):
                        raw_field_inits_py[(tfq, fn_k)].append(ri)
            else:
                field_non_concrete_py.add((tfq, fn_k))

    xta_field_types_py: dict[tuple[str, str], list[str]] = {
        k: v for k, v in raw_field_inits_py.items() if k not in field_non_concrete_py and 0 < len(v) <= 6
    }

    trans_subtypes_py: dict[str, list[str]] = {}
    for bfq in direct_children_py:
        subs_l: list[str] = []
        seen_s = {bfq}
        q_s = list(direct_children_py.get(bfq, ()))
        for x in q_s:
            seen_s.add(x)
        while q_s and len(subs_l) < 64:
            cur_s = q_s.pop(0)
            subs_l.append(cur_s)
            for ch_s in direct_children_py.get(cur_s, ()):
                if ch_s not in seen_s:
                    seen_s.add(ch_s)
                    q_s.append(ch_s)
        if subs_l:
            trans_subtypes_py[bfq] = subs_l

    rta_inst_fqcns_py: set[str] = set()
    for r_ty, r_imps, r_pkg in rta_raw_insts_py:
        res_r = _resolve_ty_ctx_py(r_ty, r_pkg, "", r_imps)
        if res_r:
            rta_inst_fqcns_py.add(res_r)

    jni_map: dict[tuple[str, str], int] = {}
    jni_reg_c: set[int] = set()
    jni_links: list[dict[str, Any]] = []
    for f in funcs:
        if f["is_jni_export"]:
            um = _unmangle_jni_c_name(f["method_name"])
            if um:
                for fqcn, scls, jm, jrel in native_decls:
                    if um == f"{fqcn}.{jm}" or um.endswith(f".{scls}.{jm}"):
                        jni_map[(scls, jm)] = f["id"]
                        jni_links.append(
                            {
                                "java_class": fqcn,
                                "java_method": jm,
                                "java_rel_path": jrel,
                                "native_func": f["method_name"],
                                "native_rel_path": f["rel_path"],
                                "native_line": f["start_line"],
                                "binding_kind": "static_mangled",
                            }
                        )
    for jcls_fq, jm, cfn, _rrel, _rln in reg_natives:
        if cfn not in c_by_name:
            continue
        cfid = c_by_name[cfn]
        jni_reg_c.add(cfid)
        scls_hint = jcls_fq.rsplit(".", 1)[-1] if jcls_fq else ""
        matched = False
        for fqcn, scls, nm, jrel in native_decls:
            if nm == jm and (not scls_hint or scls == scls_hint):
                jni_map[(scls, jm)] = cfid
                jni_links.append(
                    {
                        "java_class": fqcn,
                        "java_method": jm,
                        "java_rel_path": jrel,
                        "native_func": cfn,
                        "native_rel_path": funcs[cfid]["rel_path"],
                        "native_line": funcs[cfid]["start_line"],
                        "binding_kind": "register_natives",
                    }
                )
                matched = True
        if not matched and scls_hint:
            jni_map[(scls_hint, jm)] = cfid

    jni_numeric_c_params_py: dict[int, set[int]] = {}
    for scls_n, mname_n, ptys_n in native_param_types_py:
        cfid_n = jni_map.get((scls_n, mname_n))
        if cfid_n is not None:
            for j_idx_n, pty_n in enumerate(ptys_n):
                if pty_n in {"int", "long", "short", "byte", "boolean", "float", "double", "Int", "Long", "Short", "Byte", "Boolean", "Float", "Double"}:
                    jni_numeric_c_params_py.setdefault(cfid_n, set()).add(j_idx_n + 2)

    # Scan C/C++ bodies for JNI Upcalls (`FindClass` + `GetMethodID`/`GetStaticMethodID` + `Call*Method` or IDA raw vtable slots)
    jni_upcalls_by_cfid: dict[int, list[tuple[int, str, str, list[str], str]]] = {}
    for f in funcs:
        if f["lang"] == "java":
            continue
        cls_vars_c: dict[str, str] = {}
        mid_vars_c: dict[str, tuple[str, str]] = {}
        default_fcls = ""
        fcm_b = _PY_FIND_CLASS_RE.search(f["file_clean"])
        if fcm_b:
            default_fcls = fcm_b.group(1).replace("/", ".").replace("$", ".")
        for l_idx_u, raw_u in enumerate(f["body"].splitlines()):
            ln_u = f["start_line"] + l_idx_u + 1
            st_u = raw_u.strip()
            if not st_u:
                continue
            # Detect FindClass assignment `cls = (*env)->FindClass(env, "com/acme/Bridge")` or IDA vtable +48/+24
            m_fc_u = re.search(r'([A-Za-z_]\w*)\s*=\s*[^;]*(?:FindClass|\+\s*(?:48|24)[uUlL]*\s*\)\s*\))\s*\([^;"]*"([A-Za-z0-9_/$]+)"', st_u)
            if m_fc_u:
                cls_vars_c[m_fc_u.group(1)] = m_fc_u.group(2).replace("/", ".").replace("$", ".")
                continue
            # Detect GetMethodID / GetStaticMethodID (named or IDA vtable slot 33 -> +264/+132, slot 113 -> +904/+452)
            m_gm_u = re.search(
                r'([A-Za-z_]\w*)\s*=\s*[^;]*(?:Get(?:Static)?MethodID|\+\s*(?:264|132|904|452)[uUlL]*\s*\)\s*\))\s*\((.+)\)\s*;?$',
                st_u,
            )
            if m_gm_u:
                mvar_u = m_gm_u.group(1)
                gargs_u = _py_split_top_args(m_gm_u.group(2))
                has_env0 = len(gargs_u) >= 4
                b_i = 1 if has_env0 else 0
                if len(gargs_u) >= b_i + 2:
                    c_arg_u = re.sub(r"^\([^)]+\)\s*", "", gargs_u[b_i].strip())
                    m_lit_u = _py_norm_lit(gargs_u[b_i + 1])
                    jcls_u = cls_vars_c.get(c_arg_u, default_fcls)
                    if m_lit_u:
                        mid_vars_c[mvar_u] = (jcls_u, m_lit_u)
                continue
            # Detect Call*Method / CallStatic*Method (named or IDA vtable slots 34,37,49,61,114,117,129,141 -> +272,+296,+392,+488,+912,+936,+1032,+1128 / 32-bit half)
            japi_u = ""
            cargs_raw_u = ""
            lhs_dest_u = ""
            if "=" in st_u and not st_u.startswith(("if", "while")):
                p_lhs_u, p_rhs_u = st_u.split("=", 1)
                if not p_lhs_u.endswith(("!", "<", ">", "=")) and not p_rhs_u.startswith("="):
                    lhs_toks_u = p_lhs_u.replace("*", " ").split()
                    if lhs_toks_u:
                        lhs_dest_u = lhs_toks_u[-1]
            m_named_cu = re.search(r"\b(Call(?:Static)?(?:Object|Boolean|Byte|Char|Short|Int|Long|Float|Double|Void)Method)\s*\((.+)\)\s*;?$", st_u)
            if m_named_cu:
                japi_u = m_named_cu.group(1)
                cargs_raw_u = m_named_cu.group(2)
            else:
                mv_u = _PY_JNI_VTABLE_RE.search(st_u)
                if mv_u:
                    off_u = int(mv_u.group(3), 0)
                    j_cand = _py_lookup_jni_offset(
                        off_u,
                        mv_u.group(1) in {"_DWORD", "int"},
                        mv_u.group(1) in {"_QWORD", "long"} or "LL" in st_u,
                    )
                    if j_cand and j_cand.startswith("Call"):
                        japi_u = j_cand
                        cargs_raw_u = mv_u.group(4)
            if japi_u and cargs_raw_u:
                u_args = _py_split_top_args(cargs_raw_u)
                # Try both `(*env)->Call*(env, obj, mid, ...)` (mid at idx 2) and `env->Call*(obj, mid, ...)` (mid at idx 1)
                mid_idx_u = 2 if (len(u_args) >= 3 and re.sub(r"^\([^)]+\)\s*", "", u_args[2].strip()) in mid_vars_c) else (
                    1 if (len(u_args) >= 2 and re.sub(r"^\([^)]+\)\s*", "", u_args[1].strip()) in mid_vars_c) else -1
                )
                if mid_idx_u != -1:
                    mid_tok_u = re.sub(r"^\([^)]+\)\s*", "", u_args[mid_idx_u].strip())
                    uc_cls, uc_meth = mid_vars_c[mid_tok_u]
                    j_call_args = u_args[mid_idx_u + 1 :]
                    jni_upcalls_by_cfid.setdefault(f["id"], []).append((ln_u, uc_cls, uc_meth, j_call_args, lhs_dest_u))

    def _resolve_extra_key_py(caller_cls: str, raw_k: str, local_kc: dict[str, str] | None = None) -> str:
        rk = raw_k.strip()
        if rk == "__DATA_URI__":
            return rk
        if len(rk) >= 2 and rk[0] == '"' and rk[-1] == '"':
            return rk[1:-1]
        if local_kc and rk in local_kc:
            return local_kc[rk]
        if rk in string_consts_py:
            return string_consts_py[rk]
        short_rk = rk.rsplit(".", 1)[-1]
        if f"{caller_cls}.{short_rk}" in string_consts_py:
            return string_consts_py[f"{caller_cls}.{short_rk}"]
        if short_rk in string_consts_py:
            return string_consts_py[short_rk]
        return rk

    def _lookup_ext_summary_py(caller: dict[str, Any], recv_hint: str, cname: str) -> tuple[str, dict[str, Any]] | None:
        if not ext_summaries_map:
            return None
        clean_r = recv_hint.lstrip("_").strip()
        imps = caller.get("imports") or {}
        fq_r = imps.get(clean_r, clean_r)
        short_r = fq_r.rsplit(".", 1)[-1] if fq_r else ""
        for cand in (f"{fq_r}.{cname}", f"{short_r}.{cname}", cname):
            if cand in ext_summaries_map:
                return (cand, ext_summaries_map[cand])
        return None

    exp_short = {c.rsplit(".", 1)[-1] for c in exported_classes}
    unexp_short = {c.rsplit(".", 1)[-1] for c in unexported_classes}

    def _lookup_field_hierarchy_py(owner_fq: str, fld_n: str) -> str | None:
        q_f = [owner_fq]
        seen_f = {owner_fq}
        while q_f:
            cur_f = q_f.pop(0)
            if (cur_f, fld_n) in class_field_types_py:
                return class_field_types_py[(cur_f, fld_n)]
            for pf in direct_parents_py.get(cur_f, ()):
                if pf not in seen_f and len(seen_f) < 16:
                    seen_f.add(pf)
                    q_f.append(pf)
        return None

    def _find_method_fids_fqcn_py(fq: str, mname: str, caller_fid: int | None) -> list[int]:
        out_ids: list[int] = []
        for i in by_fqcn_m.get((fq, mname), ()):
            if i != caller_fid and i not in out_ids:
                out_ids.append(i)
        if not out_ids and mname != "<init>":
            q_a = list(direct_parents_py.get(fq, ()))
            seen_a = set(q_a)
            while q_a:
                anc = q_a.pop(0)
                a_ids = [i for i in by_fqcn_m.get((anc, mname), ()) if i != caller_fid]
                if a_ids:
                    out_ids.extend(a_ids)
                    break
                for pa in direct_parents_py.get(anc, ()):
                    if pa not in seen_a and len(seen_a) < 16:
                        seen_a.add(pa)
                        q_a.append(pa)
        short_t = fq.rsplit(".", 1)[-1].rsplit("$", 1)[-1]
        if (
            mname != "<init>"
            and short_t not in _PY_JDK_NOISE_TYPES
            and mname not in _PY_JDK_NOISE_METHODS
            and (not out_ids or fq in abs_fqcns_py or fq in trans_subtypes_py)
        ):
            subs = trans_subtypes_py.get(fq, ())
            if subs:
                rta_ids: list[int] = []
                conc_ids: list[int] = []
                for sfq in subs:
                    s_ids = by_fqcn_m.get((sfq, mname), ())
                    if not s_ids:
                        continue
                    is_rta = sfq in rta_inst_fqcns_py
                    is_abs = sfq in abs_fqcns_py
                    for sid in s_ids:
                        if sid == caller_fid:
                            continue
                        if is_rta and sid not in rta_ids:
                            rta_ids.append(sid)
                        if not is_abs and sid not in conc_ids:
                            conc_ids.append(sid)
                chosen = rta_ids if rta_ids else conc_ids
                if 0 < len(chosen) <= 8:
                    if fq in abs_fqcns_py:
                        out_ids = []
                    for cid in chosen:
                        if cid not in out_ids:
                            out_ids.append(cid)
        return out_ids

    def _infer_recv_hint_py(caller: dict[str, Any], raw_recv: str, local_types: dict[str, str], depth: int = 0) -> str:
        if depth > 4:
            return ""
        rt = raw_recv.strip().rstrip("?")
        while _py_matching_outer_parens(rt):
            rt = rt[1:-1].strip()
        if rt.startswith("(") and ")" in rt:
            rp_i = rt.find(")")
            ct = _py_clean_java_type(rt[1:rp_i])
            if ct and rt[rp_i + 1 :].strip() and "(" not in ct:
                return ct
        if rt in {"", "this"} or rt.endswith(".this"):
            return caller["fqcn"]
        if rt == "super" or rt.endswith(".super"):
            return f"__SUPER_OF__({caller['fqcn']})"
        if rt in local_types:
            return local_types[rt]
        cflds = caller.get("class_fields") or {}
        if rt in cflds:
            xta_l = xta_field_types_py.get((caller["fqcn"], rt))
            if xta_l and len(xta_l) == 1:
                return xta_l[0]
            return cflds[rt]
        if rt.startswith("this."):
            fn_s = rt[5:].strip()
            xta_l = xta_field_types_py.get((caller["fqcn"], fn_s))
            if xta_l and len(xta_l) == 1:
                return xta_l[0]
            if fn_s in cflds:
                return cflds[fn_s]
            return f"__FLD_OF__({caller['fqcn']}.{fn_s})"
        if rt.startswith("new "):
            m_nw = re.match(r"^new\s+([A-Za-z_$][\w$.]*)", rt)
            if m_nw:
                return m_nw.group(1)
        if rt.endswith(")"):
            pc = _py_parse_top_call(rt)
            if pc is not None:
                sub_r, sub_m, _ = pc
                bh = _infer_recv_hint_py(caller, sub_r, local_types, depth + 1) if sub_r else caller["fqcn"]
                if bh:
                    return f"__RET_OF__({bh}.{sub_m})"
        if "(" not in rt and "." in rt:
            bs, fs = rt.rsplit(".", 1)
            bs_t, fs_t = bs.strip().rstrip("?"), fs.strip()
            if fs_t == "INSTANCE" and bs_t:
                return bs_t
            if bs_t in {"this"} or bs_t.endswith(".this") or bs_t in local_types or bs_t in cflds or bs_t.endswith(")"):
                bh = _infer_recv_hint_py(caller, bs_t, local_types, depth + 1)
                return f"__FLD_OF__({bh}.{fs_t})" if bh else ""
            if fs_t[:1].isupper():
                return rt
            bh = _infer_recv_hint_py(caller, bs_t, local_types, depth + 1)
            if bh:
                return f"__FLD_OF__({bh}.{fs_t})"
        if re.fullmatch(r"[a-z_][\w$]*", rt) and caller.get("fqcn"):
            return f"__FLD_OF__({caller['fqcn']}.{rt})"
        return rt

    def _unwrap_hint_fqcns_py(caller: dict[str, Any], hint: str, depth: int = 0) -> list[str]:
        if depth > 5:
            return []
        if hint in {"", "this", caller["class_name"], caller.get("fqcn", "")}:
            return [caller["fqcn"]] if caller.get("fqcn") else []
        if hint.startswith("__SUPER_OF__(") and hint.endswith(")"):
            out_s: list[str] = []
            for bfq in _unwrap_hint_fqcns_py(caller, hint[13:-1], depth + 1):
                for p_fq in direct_parents_py.get(bfq, ()):
                    if p_fq not in out_s:
                        out_s.append(p_fq)
            return out_s
        if hint.startswith("__FLD_OF__(") and hint.endswith(")"):
            inner_f = hint[11:-1]
            if "." in inner_f:
                bh, fn_s = inner_f.rsplit(".", 1)
                out_f: list[str] = []
                for bfq in _unwrap_hint_fqcns_py(caller, bh, depth + 1):
                    xta_l = xta_field_types_py.get((bfq, fn_s))
                    if xta_l:
                        for xt in xta_l:
                            if xt not in out_f:
                                out_f.append(xt)
                        continue
                    ft = _lookup_field_hierarchy_py(bfq, fn_s)
                    if ft and ft not in out_f:
                        out_f.append(ft)
                if not out_f and bh in {caller.get("fqcn", ""), caller["class_name"]}:
                    return _unwrap_hint_fqcns_py(caller, fn_s, depth + 1)
                return out_f
            return []
        if hint.startswith("__RET_OF__(") and hint.endswith(")"):
            inner_r = hint[11:-1]
            if "." in inner_r:
                bh, mn_s = inner_r.rsplit(".", 1)
                out_r: list[str] = []
                for bfq in _unwrap_hint_fqcns_py(caller, bh, depth + 1):
                    for mfid in _find_method_fids_fqcn_py(bfq, mn_s, None):
                        mf = funcs[mfid]
                        drt = mf.get("declared_return_type", "")
                        if drt:
                            rrt = _resolve_ty_ctx_py(drt, mf.get("package_name", ""), mf.get("fqcn", ""), mf.get("imports") or {})
                            if rrt and rrt not in out_r:
                                out_r.append(rrt)
                return out_r
            return []
        res_direct = _resolve_ty_ctx_py(hint, caller.get("package_name", ""), caller.get("fqcn", ""), caller.get("imports") or {})
        return [res_direct] if res_direct else []

    def resolve_callees_py(fid: int, recv_hint: str, cname: str, is_ctor: bool) -> list[tuple[int, bool]]:
        caller = funcs[fid]
        if caller["lang"] != "java":
            if recv_hint.startswith("__JNI_UPCALL__:"):
                j_cls_u = recv_hint[len("__JNI_UPCALL__:") :]
                short_ju = j_cls_u.rsplit(".", 1)[-1]
                if (j_cls_u, cname) in by_fqcn_m:
                    return [(i, False) for i in by_fqcn_m[(j_cls_u, cname)]]
                if (short_ju, cname) in by_cls_m:
                    return [(i, False) for i in by_cls_m[(short_ju, cname)]]
                return [(i, False) for i in by_name.get(cname, ()) if funcs[i]["lang"] == "java"]
            if cname in c_by_name:
                return [(c_by_name[cname], False)]
            return []
        target_m = "<init>" if is_ctor else cname
        is_sym = recv_hint.startswith("__")
        eff_cls = caller["class_name"] if (not is_sym and recv_hint in {"", "this"}) else ("" if is_sym else recv_hint.rsplit(".", 1)[-1])
        if not is_ctor and eff_cls and (eff_cls, cname) in jni_map:
            return [(jni_map[(eff_cls, cname)], True)]

        out_p: list[tuple[int, bool]] = []
        for fq_cand in _unwrap_hint_fqcns_py(caller, recv_hint, 0):
            if is_ctor:
                c_ids = by_fqcn_m.get((fq_cand, "<init>"), ())
                if c_ids:
                    return [(i, False) for i in c_ids]
                continue
            for mid in _find_method_fids_fqcn_py(fq_cand, target_m, fid):
                if (mid, False) not in out_p:
                    out_p.append((mid, False))
            if out_p:
                return out_p

        if not is_ctor and recv_hint in {"", "this", caller["class_name"], caller.get("fqcn", "")} and caller.get("fqcn"):
            for mid in _find_method_fids_fqcn_py(caller["fqcn"], target_m, fid):
                if (mid, False) not in out_p:
                    out_p.append((mid, False))
            if out_p:
                return out_p

        if eff_cls and len(eff_cls) >= 4 and (eff_cls, target_m) in by_cls_m and len(by_cls_m[(eff_cls, target_m)]) <= 2:
            return [(i, False) for i in by_cls_m[(eff_cls, target_m)] if i != fid]
        return []

    # Build adjacency (including 0-CFA constructors + C function references) & Tarjan SCC
    adj: list[list[int]] = [[] for _ in funcs]
    call_tok_re = re.compile(r"\b(?:new\s+([A-Za-z_$][\w$]*)|(?:([A-Za-z_$][\w$]*)\s*(?:\.|->)\s*)?([A-Za-z_$][\w$]*))\s*\(")
    cha_rta_edges_py = 0
    for f in funcs:
        seen_c: set[int] = set()
        local_new_cls: set[str] = set()
        called_mnames: set[str] = set()
        pre_ltypes: dict[str, str] = dict(f.get("param_types") or {})
        if f["lang"] == "java":
            for m_ld in re.finditer(r"(?m)^[ \t]*(?:final\s+)?([A-Za-z_$][\w$.<>]*)\s+([A-Za-z_$][\w$]*)\s*=", f["body"]):
                lt_c = _py_clean_java_type(m_ld.group(1))
                if lt_c and lt_c not in {"return", "throw", "if", "while", "var", "val"}:
                    pre_ltypes[m_ld.group(2)] = lt_c
        for cm in call_tok_re.finditer(f["body"]):
            if cm.group(1):
                local_new_cls.add(cm.group(1))
                targets = resolve_callees_py(f["id"], cm.group(1), "<init>", True)
            else:
                m_nm = cm.group(3) or ""
                called_mnames.add(m_nm)
                r_raw = cm.group(2) or ""
                # Check if preceded by chained call `...).m_nm(`
                pos_s = cm.start()
                if not r_raw and pos_s > 1 and f["body"][pos_s - 1] == ".":
                    line_s = f["body"].rfind("\n", 0, pos_s) + 1
                    pref_s = f["body"][line_s : pos_s - 1].strip()
                    for p_tok in ("if (", "if(", "!", "return "):
                        if pref_s.startswith(p_tok):
                            pref_s = pref_s[len(p_tok) :].strip()
                    r_raw = pref_s
                r_hint = _infer_recv_hint_py(f, r_raw, pre_ltypes) if f["lang"] == "java" else r_raw
                targets = resolve_callees_py(f["id"], r_hint, m_nm, False)
                is_poly = f["lang"] == "java" and (
                    r_hint.startswith("__")
                    or any(fq in trans_subtypes_py for fq in _unwrap_hint_fqcns_py(f, r_hint, 0))
                )
                for tid, _ in targets:
                    if tid != f["id"] and tid not in seen_c:
                        seen_c.add(tid)
                        if is_poly:
                            cha_rta_edges_py += 1
                        adj[f["id"]].append(tid)
                continue
            for tid, _ in targets:
                if tid != f["id"] and tid not in seen_c:
                    seen_c.add(tid)
                    adj[f["id"]].append(tid)
        if f["lang"] == "java":
            for m_cl in re.finditer(r"__mk_closure__\((\d+)\)", f["body"]):
                cid_l = int(m_cl.group(1))
                if 0 <= cid_l < len(funcs) and cid_l != f["id"] and cid_l not in seen_c:
                    seen_c.add(cid_l)
                    adj[f["id"]].append(cid_l)
            for m_mr in re.finditer(r'__mk_mref__\("([^"]+)",\s*"([^"]+)"\)', f["body"]):
                mr_lhs, mr_fn = m_mr.group(1), m_mr.group(2)
                is_ctor_mr = mr_fn == "<init>"
                mr_hint = mr_lhs if is_ctor_mr else _infer_recv_hint_py(f, mr_lhs, pre_ltypes)
                for tid, _ in resolve_callees_py(f["id"], mr_hint, mr_fn, is_ctor_mr):
                    if tid != f["id"] and tid not in seen_c:
                        seen_c.add(tid)
                        adj[f["id"]].append(tid)
            for ct in local_new_cls:
                for mn in called_mnames:
                    for tid, _ in resolve_callees_py(f["id"], ct, mn, False):
                        if tid != f["id"] and tid not in seen_c:
                            seen_c.add(tid)
                            adj[f["id"]].append(tid)
        else:
            for tok in re.findall(r"\b([A-Za-z_]\w*)\b", f["body"]):
                if tok in c_by_name and c_by_name[tok] != f["id"] and c_by_name[tok] not in seen_c:
                    seen_c.add(c_by_name[tok])
                    adj[f["id"]].append(c_by_name[tok])
            for ln_u, uc_cls, uc_meth, _uargs, _ulhs in jni_upcalls_by_cfid.get(f["id"], ()):
                for jfid_u, _ in resolve_callees_py(f["id"], f"__JNI_UPCALL__:{uc_cls}", uc_meth, False):
                    if jfid_u not in seen_c:
                        seen_c.add(jfid_u)
                        adj[f["id"]].append(jfid_u)
                    jf_u = funcs[jfid_u]
                    if not any(
                        l["native_func"] == f["method_name"] and l["java_method"] == jf_u["method_name"] and l["binding_kind"] == "jni_upcall"
                        for l in jni_links
                    ):
                        jni_links.append(
                            {
                                "java_class": jf_u.get("fqcn") or jf_u["class_name"],
                                "java_method": jf_u["method_name"],
                                "java_rel_path": jf_u["rel_path"],
                                "native_func": f["method_name"],
                                "native_rel_path": f["rel_path"],
                                "native_line": ln_u,
                                "binding_kind": "jni_upcall",
                            }
                        )

    sccs = _tarjan_scc_py(len(funcs), adj)
    summaries: list[dict[str, Any]] = [
        {
            "param_to_ret": set(),
            "param_to_ret_guards": {},
            "param_to_ret_vuln": {},
            "param_to_ret_char": {},
            "ret_url_host_locked": False,
            "ret_intent_locked": False,
            "ret_intent_uri_grant": False,
            "ret_closures": [],
            "source_to_ret": [],
            "ret_concrete_types": set(),
            "param_guards": {},
            "normal_exit_param_guards": {},
            "normal_exit_param_masks": {},
            "param_to_field": [],
            "param_to_offset": [],
            "out_param_from_param": [],
            "out_param_from_source": [],
            "param_to_sinks": [],
            "field_to_sinks": [],
            "captured_to_sinks": [],
            "captured_to_ret": [],
            "callback_effects": [],
            "ret_intent_target_cls": "",
            "ret_intent_extra_slots": {},
            "intent_key_to_sinks": [],
            "param_to_ipc_dispatches": [],
        }
        for _ in funcs
    ]
    tainted_fields: dict[tuple[str, str], tuple[str, int]] = {}
    tainted_field_guards: dict[tuple[str, str], set[str]] = {}
    intent_key_fields_py: dict[tuple[str, str], tuple[str, set[str]]] = {}
    all_ipc_dispatches_py: list[dict[str, Any]] = []
    all_ext_obs_py: list[dict[str, Any]] = []
    boundary_contracts_py: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    disproofs: list[dict[str, Any]] = []
    verified_guards_out: list[dict[str, Any]] = []

    sink_map = {
        "exec": ("command_exec", "command_exec"),
        "system": ("command_exec", "command_exec"),
        "popen": ("command_exec", "command_exec"),
        "ProcessBuilder": ("command_exec", "command_exec"),
        "dlopen": ("dlopen_load", "command_process"),
        "loadUrl": ("web_view_load", "webview_config"),
        "postUrl": ("web_view_load", "webview_config"),
        "loadData": ("web_view_load", "webview_config"),
        "loadDataWithBaseURL": ("web_view_load", "webview_config"),
        "evaluateJavascript": ("web_view_load", "webview_config"),
        "rawQuery": ("sql_raw", "sql_provider"),
        "execSQL": ("sql_raw", "sql_provider"),
        "sqlite3_exec": ("sql_raw", "sql_provider"),
        "startActivity": ("intent_redirect", "intent_redirection"),
        "startActivityForResult": ("intent_redirect", "intent_redirection"),
        "startService": ("intent_redirect", "intent_redirection"),
        "startForegroundService": ("intent_redirect", "intent_redirection"),
        "sendBroadcast": ("intent_redirect", "intent_redirection"),
        "fopen": ("path_file_io", "path_file_zip"),
        "FileInputStream": ("path_file_io", "path_file_zip"),
        "FileOutputStream": ("path_file_io", "path_file_zip"),
        "memcpy": ("mem_copy_length", "unsafe_mem_copy"),
        "memmove": ("mem_copy_length", "unsafe_mem_copy"),
        "qmemcpy": ("mem_copy_length", "unsafe_mem_copy"),
        "strcpy": ("mem_copy_unbounded_src", "unsafe_mem_copy"),
        "sprintf": ("mem_copy_unbounded_src", "unsafe_mem_copy"),
        "free": ("arbitrary_free", "alloc_lifecycle"),
    }

    def _new_vstate(
        origins: set[Any] | None = None,
        guards: set[str] | None = None,
        *,
        const: bool = False,
        fixed_buf_cap: int | None = None,
        alloc_by: set[Any] | None = None,
        alloc_wraps: tuple[int, int] | None = None,
        partial_phi: bool = False,
        atoms: set[tuple[str, bool, str]] | None = None,
        lo: int = -(1 << 62),
        hi: int = (1 << 62),
        has_upper: bool = False,
        fn_targets: set[int] | None = None,
        via_ap: str | None = None,
        vuln_mask: int = _PY_VULN_ALL,
        char_mask: int = _PY_CHAR_ALL,
        str_prefix: str = "",
        url_host_locked: bool = False,
        intent_locked: bool = False,
        intent_uri_grant: bool = False,
        intent_target_cls: str = "",
        intent_extra_slots: dict[str, dict[str, Any]] | None = None,
        shadow_ext_calls: set[tuple[str, str, str, int]] | None = None,
        closures: list[tuple[int, dict[str, dict[str, Any]]]] | None = None,
    ) -> dict[str, Any]:
        return {
            "origins": set(origins or ()),
            "guards": set(guards or ()),
            "const": const,
            "fixed_buf": fixed_buf_cap is not None,
            "fixed_buf_cap": fixed_buf_cap,
            "alloc_by": set(alloc_by or ()),
            "alloc_wraps": alloc_wraps,
            "partial_phi": partial_phi,
            "atoms": set(atoms or ()),
            "lo": lo,
            "hi": hi,
            "has_upper": has_upper,
            "fn_targets": set(fn_targets or ()),
            "via_ap": via_ap,
            "vuln_mask": 0 if const else vuln_mask,
            "char_mask": 0 if const else char_mask,
            "str_prefix": str_prefix[:48],
            "url_host_locked": url_host_locked,
            "intent_locked": intent_locked,
            "intent_uri_grant": intent_uri_grant,
            "intent_target_cls": intent_target_cls,
            "intent_extra_slots": dict(intent_extra_slots or {}),
            "shadow_ext_calls": set(shadow_ext_calls or ()),
            "closures": list(closures or ()),
        }

    for sweep in range(2):
        for comp in sccs:
            for fid in comp:
                f = funcs[fid]
                is_entry = bool(
                    set(f["annotations"]) & {"JavascriptInterface", "RequestMapping", "GetMapping", "PostMapping"}
                    or (f["lang"] != "java" and (f["is_jni_export"] or fid in jni_reg_c) and not has_java)
                    or (
                        f["lang"] == "java"
                        and f["method_name"] in {"onCreate", "onNewIntent", "onResume", "onReceive", "handleIntent", "query", "openFile"}
                        and (f["class_name"] in exp_short or (not exp_short and f["class_name"] not in unexp_short))
                    )
                )

                env: dict[str, dict[str, Any]] = {}
                local_types: dict[str, str] = dict(f.get("param_types") or {})
                local_constructed: set[str] = set()
                known_consts: dict[str, str] = {}
                pts_to: dict[str, str] = {}
                var_access_path: dict[str, tuple[str, str]] = {}
                local_offsets: dict[tuple[str, str], set[Any]] = {}
                local_offset_fns: dict[tuple[str, str], set[int]] = {}
                param_idx_by_name = {pn: idx_p for idx_p, pn in enumerate(f["params"])}

                ever_tainted: set[str] = set()
                overwritten_const: set[str] = set()
                any_sink = False
                any_tainted_sink = False
                saw_unguarded_taint_sink = False
                saw_infeasible_sink = False
                derived_from_vars: dict[str, set[str]] = {}
                canonical_path_vars: set[str] = set()
                checked_non_abs_vars: set[str] = set()
                has_throw_exit = False
                called_throwing_validator = False
                has_false_return = False
                true_return_guards: list[dict[int, set[str]]] = []
                non_bool_exit_guards: list[dict[int, set[str]]] = []
                verified_fn_guards: set[str] = set()
                pending_selective_guards: set[str] = set()
                ended_with_terminal = False

                # Check static final boolean/int class constants in enclosing file
                for fcm_k in re.finditer(
                    r"\bfinal\s+(?:static\s+)?(?:boolean|int|String)\s+([A-Za-z_$][\w$]*)\s*=\s*(true|false|-?\d+|\"[^\"]*\")\s*;",
                    f["file_clean"],
                ):
                    known_consts[fcm_k.group(1)] = _py_norm_lit(fcm_k.group(2))

                if f.get("is_serializable") and f["method_name"] in {"finalize", "readObject"}:
                    for fm_s in re.finditer(r"\bprivate\s+(?:long|int|String)\s+([A-Za-z_$][\w$]*)\s*;", f["file_clean"]):
                        fn_s = fm_s.group(1)
                        env[fn_s] = _new_vstate({("src", f"serializable_field:{fn_s}", f["start_line"])})

                is_explicitly_unexported_py = (
                    f["lang"] == "java"
                    and not is_entry
                    and f["class_name"].split("$", 1)[0] in unexp_short
                )
                upcalls_by_line_f: dict[int, list[tuple[str, str, list[str], str]]] = {}
                for ln_u, uc_cls, uc_meth, u_args, u_lhs in jni_upcalls_by_cfid.get(fid, ()):
                    upcalls_by_line_f.setdefault(ln_u, []).append((uc_cls, uc_meth, u_args, u_lhs))

                if f.get("is_closure"):
                    for cv_n in f.get("captured_vars") or ():
                        c_origs: set[Any] = {("cap", cv_n)}
                        c_guards: set[str] = set()
                        if (f["class_name"], cv_n) in intent_key_fields_py:
                            ik_c, ig_c = intent_key_fields_py[(f["class_name"], cv_n)]
                            c_origs.add(("intent_extra", ik_c))
                            c_guards |= ig_c
                        if (f["class_name"], cv_n) in tainted_fields:
                            sl_c, swl_c = tainted_fields[(f["class_name"], cv_n)]
                            c_origs.add(("src", sl_c, swl_c))
                            c_guards |= tainted_field_guards.get((f["class_name"], cv_n), set())
                        env[cv_n] = _new_vstate(c_origs, c_guards)
                for idx_p, pn in enumerate(f["params"]):
                    origs: set[Any] = {("param", idx_p)}
                    pt_raw = (f.get("param_types") or {}).get(pn, "")
                    is_jni_num_c = idx_p in jni_numeric_c_params_py.get(fid, set())
                    is_num_pt = is_jni_num_c or pt_raw in {"int", "long", "short", "byte", "boolean", "float", "double", "Int", "Long", "Boolean", "Double", "Float", "uint32_t", "int32_t", "_DWORD"}
                    if (f["lang"] != "java" and is_entry and idx_p >= 2) or (
                        f["lang"] == "java" and set(f["annotations"]) & {"JavascriptInterface", "RequestMapping", "GetMapping", "PostMapping"}
                    ):
                        origs.add(("src", f"param:{pn}", f["start_line"]))
                    env[pn] = _new_vstate(
                        origs,
                        vuln_mask=_PY_VULN_NUMERIC_ONLY if is_num_pt else _PY_VULN_ALL,
                        char_mask=0 if is_num_pt else _PY_CHAR_ALL,
                    )

                s_p2r: set[int] = set()
                s_p2r_guards: dict[int, set[str]] = {}
                s_p2r_vuln: dict[int, int] = {}
                s_p2r_char: dict[int, int] = {}
                s_ret_url_locked_list: list[bool] = []
                s_ret_intent_locked_list: list[bool] = []
                s_ret_uri_grant = False
                s_ret_closures: list[int] = []
                s_s2r: list[tuple[str, int]] = []
                s_ret_types: set[str] = set()
                s_pguards: dict[int, set[str]] = {}
                s_normal_pguards: dict[int, set[str]] = {}
                s_normal_pmasks: dict[int, tuple[int, int]] = {}
                s_p2f: list[tuple[int, str, str, int]] = []
                s_p2off: list[tuple[int, int, str, int]] = []
                s_out_p2p: list[tuple[int, int]] = []
                s_out_src: list[tuple[int, str, int]] = []
                s_p2sinks: list[dict[str, Any]] = []
                s_f2sinks: list[dict[str, Any]] = []
                s_cap2sinks: list[dict[str, Any]] = []
                s_cap2ret: list[tuple[str, set[str], int, int]] = []
                s_cb_effects: list[dict[str, Any]] = []
                s_ret_intent_target_cls = ""
                s_ret_intent_extra_slots: dict[str, dict[str, Any]] = {}
                s_ik2sinks: list[dict[str, Any]] = []
                s_p2ipc: list[dict[str, Any]] = []

                raw_lines_f = f["body"].splitlines()
                lines = list(raw_lines_f)
                logical_lines_py: list[tuple[int, str]] = []
                _li_p = 0
                while _li_p < len(raw_lines_f):
                    _s0 = raw_lines_f[_li_p].strip()
                    if not _s0:
                        _li_p += 1
                        continue
                    _is_ctrl = _s0.startswith(("if ", "if(", "else ", "while ", "while(", "for ", "for(", "switch ", "switch(", "when ", "when(", "try", "catch"))
                    _acc = _s0
                    if not _is_ctrl:
                        def _pdepth_py(txt_p: str) -> int:
                            dp_v, iq_v, es_v = 0, "", False
                            for ch_v in txt_p:
                                if iq_v:
                                    if es_v:
                                        es_v = False
                                    elif ch_v == "\\":
                                        es_v = True
                                    elif ch_v == iq_v:
                                        iq_v = ""
                                    continue
                                if ch_v in ('"', "'"):
                                    iq_v = ch_v
                                elif ch_v == "(":
                                    dp_v += 1
                                elif ch_v == ")":
                                    dp_v -= 1
                            return dp_v
                        _pd = _pdepth_py(_acc)
                        _jcnt = 0
                        while _pd > 0 and _li_p + 1 < len(raw_lines_f) and _jcnt < 12:
                            _nxt = raw_lines_f[_li_p + 1].strip()
                            if _nxt in {"{", "}"}:
                                break
                            _li_p += 1
                            _jcnt += 1
                            if _nxt:
                                _acc = _acc + " " + _nxt
                                _pd = _pdepth_py(_acc)
                    logical_lines_py.append((_li_p, _acc))
                    _li_p += 1
                # Stack of (kind, optional PathAtom)
                block_stack: list[tuple[str, tuple[str, bool, str] | None]] = []
                switch_var_stack: list[str] = []
                active_case_atom: tuple[str, bool, str] | None = None
                in_partial_if = False
                partial_if_vars: set[str] = set()

                def _cur_atoms() -> set[tuple[str, bool, str]]:
                    ats = {a for _, a in block_stack if a is not None}
                    if active_case_atom is not None:
                        ats.add(active_case_atom)
                    return ats

                for l_off, raw_ln in logical_lines_py:
                    ln = f["start_line"] + l_off + 1
                    st = raw_ln.strip()
                    if not st:
                        continue

                    pre_depth = sum(1 for k, _ in block_stack if k == "cond")
                    closes_b = st.count("}")
                    last_popped_atom: tuple[str, bool, str] | None = None
                    for _ in range(closes_b):
                        if block_stack:
                            pk, pa = block_stack.pop()
                            last_popped_atom = pa
                            if pk == "switch":
                                active_case_atom = None
                                popped_sw = switch_var_stack.pop() if switch_var_stack else ""
                                if popped_sw:
                                    for ev_st in env.values():
                                        ev_st["atoms"] = {a for a in ev_st["atoms"] if a[0] != popped_sw}

                    # Switch statement header `switch (sel) {`
                    m_sw = re.match(r"^switch\s*\((.+)\)\s*\{?", st)
                    if m_sw:
                        sel_s = m_sw.group(1).strip()
                        sw_var = sel_s if re.fullmatch(r"[A-Za-z_$][\w$]*", sel_s) else ""
                        switch_var_stack.append(sw_var)
                        if "{" in st:
                            block_stack.append(("switch", None))
                        active_case_atom = None
                        continue

                    # Switch case label `case X:` / `default:`
                    m_case = re.match(r"^case\s+([^:]+?)\s*:\s*(.*)$", st)
                    if m_case:
                        clit = _py_norm_lit(m_case.group(1))
                        sw_v = switch_var_stack[-1] if switch_var_stack else ""
                        if sw_v:
                            if sw_v in known_consts and known_consts[sw_v] != clit:
                                active_case_atom = ("__DEAD__", True, "1")
                            else:
                                active_case_atom = (sw_v, True, clit)
                        st = m_case.group(2).strip()
                        if not st or st == "break;":
                            if st == "break;":
                                active_case_atom = None
                            continue
                    elif st.startswith("default:"):
                        active_case_atom = None
                        st = st[8:].strip()
                        if not st or st == "break;":
                            continue
                    elif st == "break;":
                        active_case_atom = None
                        continue

                    # Parse `if (...)` / `else if (...)` / `else`
                    pushed_this_line = False
                    if re.match(r"^(?:\}\s*)?else\s+if\s*\(", st) or st.startswith(("if ", "if(")):
                        lp_c = st.find("(")
                        rp_c = st.rfind(")")
                        if "{" in st:
                            rp_c = st[: st.find("{")].rfind(")")
                        cond_s = st[lp_c + 1 : rp_c].strip() if (lp_c != -1 and rp_c > lp_c) else ""
                        b_atom = _py_extract_cond_atom(cond_s, known_consts) if cond_s else None

                        has_throw_near = any(
                            ("throw " in lines[j] or "abort(" in lines[j] or "exit(" in lines[j])
                            for j in range(l_off, min(len(lines), l_off + 5))
                        )
                        if has_throw_near:
                            has_throw_exit = True
                        has_exit = has_throw_near or any(
                            ("return" in lines[j])
                            for j in range(l_off, min(len(lines), l_off + 5))
                        )
                        if ".isAbsolute(" in cond_s and has_exit:
                            for id_abs in re.findall(r"\b([A-Za-z_$][\w$]*)\b", cond_s):
                                if id_abs in env:
                                    checked_non_abs_vars.add(id_abs)
                                for d_abs in derived_from_vars.get(id_abs, ()):
                                    checked_non_abs_vars.add(d_abs)

                        if "{" in st and not has_exit:
                            for _ in range(st.count("{")):
                                block_stack.append(("cond", b_atom))
                            pushed_this_line = True
                        elif "{" in st:
                            for _ in range(st.count("{")):
                                block_stack.append(("cond", b_atom))
                            pushed_this_line = True

                        # Numeric interval & upper/lower guard extraction on early-return or condition
                        gkind = None
                        clamp_hi_val: int | None = None
                        clamp_lo_val: int | None = None
                        if re.search(r"\b(?:isWikimediaAuthority|isTrustedHost|isAllowedHost|verifyHost|equals)\b|\.endsWith\s*\(\s*\"\.", st):
                            gkind = "host"
                        elif re.search(r"\b(?:getCanonicalPath|getCanonicalFile|toRealPath|realpath|PathToRealPath)\b", st) or (
                            ".startsWith(" in cond_s
                            and any(
                                id_sw in canonical_path_vars
                                for id_sw in re.findall(r"\b([A-Za-z_$][\w$]*)\b", cond_s.split(".startsWith(", 1)[0])
                            )
                        ):
                            gkind = "path"
                        else:
                            # Check numeric bounds e.g. `if ((unsigned int)n > 256) return;` or `if (n < 0 || n > 64) return;`
                            for m_nb in re.finditer(
                                r"(?:\(\s*(unsigned[^)]*|uint32_t|size_t)\s*\)\s*)?\b([A-Za-z_]\w*)\s*(<=|<|>=|>)\s*(?:sizeof\s*\(\s*([A-Za-z_]\w*)\s*\)|(-?(?:0x[0-9A-Fa-f]+|\d+))[uUlL]*)",
                                cond_s,
                            ):
                                is_u = bool(m_nb.group(1))
                                vn_b = m_nb.group(2)
                                op_b = m_nb.group(3)
                                if m_nb.group(4) and m_nb.group(4) in env and env[m_nb.group(4)]["fixed_buf_cap"] is not None:
                                    bound_v = int(env[m_nb.group(4)]["fixed_buf_cap"])
                                else:
                                    bound_v = _py_parse_int(m_nb.group(5) or "")
                                if bound_v is None or vn_b not in env:
                                    continue
                                if has_exit and pre_depth == 0:
                                    # Negated fall-through after early exit!
                                    if op_b in {">", ">="} and bound_v > 0:
                                        eff_hi = bound_v if op_b == ">" else bound_v - 1
                                        clamp_hi_val = eff_hi
                                        gkind = "upper"
                                        if is_u:
                                            clamp_lo_val = 0
                                    elif op_b in {"<", "<="} and bound_v <= 0:
                                        clamp_lo_val = bound_v if op_b == "<" else bound_v + 1
                                        if gkind != "upper":
                                            gkind = "lower"
                                else:
                                    # Inside true branch `if (n <= 64) { memcpy(..., n); }`
                                    if op_b in {"<=", "<"} and bound_v > 0:
                                        clamp_hi_val = bound_v if op_b == "<=" else bound_v - 1
                                        gkind = "upper"
                                        if is_u:
                                            clamp_lo_val = 0
                            if not gkind:
                                core_c = cond_s.strip()
                                while _py_matching_outer_parens(core_c):
                                    core_c = core_c[1:-1].strip()
                                for sfx_c in ("== false", "== 0", "!= 0", "== true"):
                                    if core_c.endswith(sfx_c):
                                        core_c = core_c[: -len(sfx_c)].strip()
                                if core_c.startswith("!"):
                                    core_c = core_c[1:].strip()
                                parsed_cg = _py_parse_top_call(core_c)
                                cg_sites: list[tuple[str, str, list[str]]] = []
                                if parsed_cg is not None:
                                    cg_sites.append(parsed_cg)
                                else:
                                    for cm_g in call_tok_re.finditer(cond_s):
                                        if not cm_g.group(1):
                                            lp_g = cond_s.find("(", cm_g.start())
                                            rp_g = _py_find_matching_paren(cond_s, lp_g)
                                            ag = _py_split_top_args(cond_s[lp_g + 1 : rp_g]) if (lp_g != -1 and rp_g > lp_g) else []
                                            cg_sites.append((cm_g.group(2) or "", cm_g.group(3) or "", ag))
                                for raw_rg, m_g, args_g in cg_sites:
                                    r_g = _infer_recv_hint_py(f, raw_rg, local_types) if f["lang"] == "java" else local_types.get(raw_rg, raw_rg)
                                    cands_g = resolve_callees_py(fid, r_g, m_g, False)
                                    if cands_g:
                                        has_real_g = any(not funcs[cf_g].get("is_disabled_noop_stub") for cf_g, _ in cands_g)
                                        act_g = [
                                            (cf_g, ij) for cf_g, ij in cands_g
                                            if not has_real_g or not funcs[cf_g].get("is_disabled_noop_stub")
                                        ]
                                        for ai_g, av_g in enumerate(args_g):
                                            av_t = av_g.strip()
                                            if av_t not in env:
                                                av_root = re.split(r"[.?(]", av_t, maxsplit=1)[0].strip()
                                                if av_root in env:
                                                    av_t = av_root
                                            if av_t in env:
                                                must_s: set[str] | None = None
                                                for cf_g, _ in act_g:
                                                    gs_here = set(summaries[cf_g]["param_guards"].get(ai_g, set())) | set(
                                                        summaries[cf_g]["normal_exit_param_guards"].get(ai_g, set())
                                                    )
                                                    must_s = gs_here if must_s is None else (must_s & gs_here)
                                                if must_s:
                                                    gkind = next(iter(must_s))
                                                    if has_exit and pre_depth == 0 and not saw_unguarded_taint_sink:
                                                        verified_fn_guards |= must_s
                        # Strict regex allowlist check `x.matches("^[A-Za-z0-9_-]+$")` / `Pattern.matches("...", x)`
                        m_rx = re.search(r'\.matches\s*\(\s*("[^"]+")\s*\)|Pattern\.matches\s*\(\s*("[^"]+")\s*,\s*([A-Za-z_$][\w$]*)', cond_s)
                        if m_rx and _py_is_strict_alnum_regex(m_rx.group(1) or m_rx.group(2) or ""):
                            is_neg_rx = cond_s.lstrip("(").strip().startswith("!") or "== false" in cond_s
                            rx_toks = {m_rx.group(3)} if m_rx.group(3) else set(re.findall(r"\b([A-Za-z_$][\w$]*)\b", cond_s.split(".matches", 1)[0]))
                            for rt_v in list(rx_toks):
                                rx_toks |= derived_from_vars.get(rt_v, set())
                            if (has_exit and pre_depth == 0 and is_neg_rx) or (not has_exit and not is_neg_rx):
                                for rt_v in rx_toks:
                                    if rt_v in env:
                                        env[rt_v] = {
                                            **env[rt_v],
                                            "vuln_mask": env[rt_v]["vuln_mask"] & _PY_VULN_NUMERIC_ONLY,
                                            "char_mask": 0,
                                            "guards": set(env[rt_v]["guards"]) | {"path", "escape", "host"},
                                        }
                                if has_exit and pre_depth == 0 and not saw_unguarded_taint_sink:
                                    verified_fn_guards |= {"path", "escape", "host"}
                            elif not is_neg_rx and "return true" in "\n".join(lines[l_off : min(len(lines), l_off + 4)]):
                                for rt_v in rx_toks:
                                    if rt_v in env:
                                        env[rt_v] = {**env[rt_v], "guards": set(env[rt_v]["guards"]) | {"path", "escape", "host"}}

                        if gkind:
                            is_neg_cond = cond_s.lstrip("(").strip().startswith("!") or "!= " in cond_s or "== false" in cond_s
                            cand_toks: set[str] = set()
                            for tok in re.findall(r"\b([A-Za-z_$][\w$]*)\b", cond_s):
                                if tok in env:
                                    cand_toks.add(tok)
                                for d_tok in derived_from_vars.get(tok, ()):
                                    if d_tok in env:
                                        cand_toks.add(d_tok)
                            for tok in cand_toks:
                                if (has_exit and pre_depth == 0) or (not is_neg_cond and "return true" in "\n".join(lines[l_off : min(len(lines), l_off + 4)])):
                                    ng = set(env[tok]["guards"]) | {gkind}
                                    if clamp_lo_val is not None and clamp_lo_val >= 0:
                                        ng.add("lower")
                                    nhi = min(env[tok]["hi"], clamp_hi_val) if (clamp_hi_val is not None and env[tok]["has_upper"]) else (clamp_hi_val if clamp_hi_val is not None else env[tok]["hi"])
                                    nlo = max(env[tok]["lo"], clamp_lo_val) if clamp_lo_val is not None else env[tok]["lo"]
                                    env[tok] = {
                                        **env[tok],
                                        "guards": ng,
                                        "hi": nhi,
                                        "lo": nlo,
                                        "has_upper": env[tok]["has_upper"] or (clamp_hi_val is not None),
                                    }
                                elif gkind != "lower":
                                    in_partial_if = True
                                    partial_if_vars.add(tok)
                        # If inline single-line `if (cond) stmt;` without `{`, execute trailing stmt under `b_atom`!
                        if "{" not in st and rp_c != -1 and rp_c + 1 < len(st):
                            trailing = st[rp_c + 1 :].strip()
                            if trailing and not trailing.startswith(("return", "throw")):
                                block_stack.append(("inline_if", b_atom))
                                st = trailing
                                pushed_this_line = True
                            else:
                                continue
                        else:
                            continue
                    elif re.match(r"^(?:\}\s*)?else\b", st) and "{" in st:
                        neg_atom = (last_popped_atom[0], not last_popped_atom[1], last_popped_atom[2]) if (last_popped_atom and last_popped_atom[0] != "__DEAD__") else None
                        for _ in range(st.count("{")):
                            block_stack.append(("cond", neg_atom))
                        pushed_this_line = True
                        continue

                    if st.startswith("while"):
                        m_wa = re.search(r"\(\s*([A-Za-z_$][\w$]*)\s*=\s*([^=][^;\n]*?)\)\s*!=", st)
                        if m_wa:
                            wa_var, wa_rhs = m_wa.group(1), m_wa.group(2).strip()
                            wa_origs: set[Any] = set()
                            if _PY_SRC_API_RE.search(wa_rhs):
                                wa_origs.add(("src", _PY_SRC_API_RE.search(wa_rhs).group(1), ln))
                            for wt in re.findall(r"\b([A-Za-z_$][\w$]*)\b", wa_rhs):
                                if wt in env and not env[wt]["const"]:
                                    wa_origs |= env[wt]["origins"]
                            if wa_origs:
                                ever_tainted.add(wa_var)
                            env[wa_var] = _new_vstate(wa_origs)

                    opens_b = st.count("{")
                    if opens_b > 0 and not pushed_this_line:
                        bkind = "try" if (st.startswith(("try", "while", "for", "synchronized")) or "catch" in st or "finally" in st) else "cond"
                        for _ in range(opens_b):
                            block_stack.append((bkind, None))

                    post_cond_depth = sum(1 for k, _ in block_stack if k == "cond")
                    if post_cond_depth == 0 and in_partial_if:
                        for pv in partial_if_vars:
                            if pv in env:
                                env[pv] = {**env[pv], "guards": set(), "partial_phi": True}
                        in_partial_if = False
                        partial_if_vars.clear()
                    if st == "}":
                        continue

                    cur_atoms = _cur_atoms()
                    bb_feasible = _py_atoms_sat(cur_atoms)

                    # Pop inline one-line `if` atom at end of this iteration via helper flag
                    has_inline_if = bool(block_stack and block_stack[-1][0] == "inline_if")

                    def _pop_inline() -> None:
                        if has_inline_if and block_stack and block_stack[-1][0] == "inline_if":
                            block_stack.pop()

                    m_arr = _PY_FIXED_ARR_RE.search(st)
                    if m_arr and "=" not in st:
                        elem_stride = _py_type_stride(m_arr.group(1))
                        cnt_v = _py_parse_int(m_arr.group(3))
                        cap_b = (cnt_v * elem_stride) if cnt_v is not None else 64
                        env[m_arr.group(2)] = _new_vstate(fixed_buf_cap=cap_b)
                        _pop_inline()
                        continue

                    # 1. Nested or 1-level IDA pointer-offset store `*(_QWORD *)(...) = rhs;`
                    if st.startswith("*") and "=" in st and not st.startswith("*(") is False or (st.startswith("*") and "=" in st):
                        eq_i = st.find("=")
                        if eq_i > 0 and st[eq_i - 1] not in "!<>=" and (eq_i + 1 >= len(st) or st[eq_i + 1] != "="):
                            lhs_p = st[:eq_i].strip()
                            rhs_p = st[eq_i + 1 :].rstrip(";").strip()
                            off_parsed = _py_parse_ida_nested_offset(lhs_p)
                            if off_parsed is not None:
                                bvar, boff = off_parsed
                                if bvar in var_access_path:
                                    r_v, p_ap = var_access_path[bvar]
                                    if p_ap.count(".") < 2:
                                        bvar, boff = r_v, f"{p_ap}.{boff}"
                                if _PY_CONST_RE.match(rhs_p):
                                    local_offsets.pop((bvar, boff), None)
                                else:
                                    origs_r: set[Any] = set()
                                    fn_t_r: set[int] = set()
                                    for t in re.findall(r"\b([A-Za-z_]\w*)\b", rhs_p):
                                        if t in env and not env[t]["const"]:
                                            origs_r |= env[t]["origins"]
                                            fn_t_r |= env[t]["fn_targets"]
                                        elif t in c_by_name:
                                            fn_t_r.add(c_by_name[t])
                                    if bb_feasible and origs_r:
                                        local_offsets.setdefault((bvar, boff), set()).update(origs_r)
                                    if fn_t_r:
                                        local_offset_fns.setdefault((bvar, boff), set()).update(fn_t_r)
                                    if bvar in env and bb_feasible:
                                        for bo in env[bvar]["origins"]:
                                            if bo[0] == "param":
                                                for ro in origs_r:
                                                    if ro[0] == "param":
                                                        s_p2off.append((ro[1], bo[1], boff, ln))
                                _pop_inline()
                                continue

                            # SVF dereference store `*p = rhs;` (local strong update or formal out-parameter!)
                            deref_v = lhs_p[1:].strip().strip("()")
                            if re.fullmatch(r"[A-Za-z_]\w*", deref_v):
                                if deref_v in pts_to:
                                    targ_v = pts_to[deref_v]
                                    if _PY_CONST_RE.match(rhs_p):
                                        if targ_v in ever_tainted:
                                            overwritten_const.add(targ_v)
                                        known_consts[targ_v] = _py_norm_lit(rhs_p)
                                        env[targ_v] = _new_vstate(const=True)
                                    else:
                                        ro_set: set[Any] = set()
                                        rg_set: set[str] = set()
                                        if _PY_SRC_API_RE.search(rhs_p):
                                            ro_set.add(("src", _PY_SRC_API_RE.search(rhs_p).group(1), ln))
                                        for t in re.findall(r"\b([A-Za-z_]\w*)\b", rhs_p):
                                            if t in env and not env[t]["const"]:
                                                ro_set |= env[t]["origins"]
                                                rg_set |= env[t]["guards"]
                                        if ro_set:
                                            ever_tainted.add(targ_v)
                                        known_consts.pop(targ_v, None)
                                        env[targ_v] = _new_vstate(ro_set, rg_set, atoms=cur_atoms if ro_set else set())
                                    _pop_inline()
                                    continue
                                if deref_v in param_idx_by_name and bb_feasible:
                                    out_pidx = param_idx_by_name[deref_v]
                                    if _PY_SRC_API_RE.search(rhs_p):
                                        s_out_src.append((out_pidx, _PY_SRC_API_RE.search(rhs_p).group(1), ln))
                                    for t in re.findall(r"\b([A-Za-z_]\w*)\b", rhs_p):
                                        if t in env and not env[t]["const"]:
                                            for ro in env[t]["origins"]:
                                                if ro[0] == "param":
                                                    s_out_p2p.append((ro[1], out_pidx))
                                                elif ro[0] == "src":
                                                    s_out_src.append((out_pidx, ro[1], ro[2]))
                                    _pop_inline()
                                    continue

                    # 2. Array index store `arr[0] = rhs;`
                    m_ais = re.match(r"^([A-Za-z_$][\w$]*)\s*\[\s*(\d+|\"[^\"]+\")\s*\]\s*=\s*(.+?);?$", st)
                    if m_ais:
                        ab, aidx, rhs_s = m_ais.group(1), _py_norm_lit(m_ais.group(2)), m_ais.group(3).strip()
                        slot_k = f"idx:{aidx}"
                        if _PY_CONST_RE.match(rhs_s):
                            local_offsets.pop((ab, slot_k), None)
                        elif bb_feasible:
                            ro_s: set[Any] = set()
                            if _PY_SRC_API_RE.search(rhs_s):
                                ro_s.add(("src", _PY_SRC_API_RE.search(rhs_s).group(1), ln))
                            for t in re.findall(r"\b([A-Za-z_$][\w$]*)\b", rhs_s):
                                if t in env and not env[t]["const"]:
                                    ro_s |= env[t]["origins"]
                            if ro_s:
                                local_offsets.setdefault((ab, slot_k), set()).update(ro_s)
                        _pop_inline()
                        continue

                    # 3. Class field store `this.f = rhs;`
                    m_fstore = re.match(r"^(?:this|[A-Za-z_$][\w$]*\.this)\.([A-Za-z_$][\w$]*)\s*=\s*(.+?);?$", st)
                    if m_fstore:
                        fld_n, rhs_s = m_fstore.group(1), m_fstore.group(2)
                        if bb_feasible:
                            m_fex_k = re.search(
                                r"\bget(?:String|Int|Long|Short|Byte|Boolean|Float|Double|CharSequence|ByteArray|StringArray|Parcelable|Serializable)Extra\s*\(\s*([^,)]+)",
                                rhs_s,
                            )
                            if m_fex_k:
                                rk_fex = _resolve_extra_key_py(f["class_name"], m_fex_k.group(1), known_consts)
                                if rk_fex:
                                    intent_key_fields_py[(f["class_name"], fld_n)] = (rk_fex, set())
                                if not is_explicitly_unexported_py:
                                    m_fsrc = _PY_SRC_API_RE.search(rhs_s)
                                    flbl = m_fsrc.group(1) if m_fsrc else "getStringExtra"
                                    tainted_fields[(f["class_name"], fld_n)] = (f"{flbl} -> {f['class_name']}.{fld_n}", ln)
                            elif re.search(r"\bgetData(?:String)?\s*\(", rhs_s) or "intent.data" in rhs_s or "intent?.data" in rhs_s:
                                intent_key_fields_py[(f["class_name"], fld_n)] = ("__DATA_URI__", set())
                                if not is_explicitly_unexported_py:
                                    tainted_fields[(f["class_name"], fld_n)] = (f"getData -> {f['class_name']}.{fld_n}", ln)
                            elif _PY_SRC_API_RE.search(rhs_s) and not is_explicitly_unexported_py:
                                flbl2 = _PY_SRC_API_RE.search(rhs_s).group(1)
                                tainted_fields[(f["class_name"], fld_n)] = (f"{flbl2} -> {f['class_name']}.{fld_n}", ln)
                            for t in re.findall(r"\b([A-Za-z_$][\w$]*)\b", rhs_s):
                                if t in env:
                                    for ro in env[t]["origins"]:
                                        if ro[0] == "param":
                                            s_p2f.append((ro[1], f["class_name"], fld_n, ln))
                                        elif ro[0] == "src":
                                            tainted_fields[(f["class_name"], fld_n)] = (f"{ro[1]} -> {f['class_name']}.{fld_n}", ln)
                                        elif ro[0] == "intent_extra":
                                            intent_key_fields_py[(f["class_name"], fld_n)] = (ro[1], set(env[t]["guards"]))
                        _pop_inline()
                        continue

                    # 4. Throw / Return statements
                    if st.startswith("throw "):
                        has_throw_exit = True
                        if sum(1 for k, _ in block_stack if k == "cond") == 0:
                            ended_with_terminal = True
                        _pop_inline()
                        continue

                    if st == "return;" or st.startswith("return "):
                        rexpr = "" if st == "return;" else st[7:].rstrip(";").strip()
                        if sum(1 for k, _ in block_stack if k == "cond") == 0:
                            ended_with_terminal = True
                        if bb_feasible:
                            snap_g = {
                                pidx_s: set(env.get(pn_s, {}).get("guards", set()))
                                for pidx_s, pn_s in enumerate(f["params"])
                            }
                            if rexpr == "false":
                                has_false_return = True
                            elif rexpr == "true":
                                true_return_guards.append(snap_g)
                            else:
                                non_bool_exit_guards.append(snap_g)

                            m_rnew = re.search(r"\bnew\s+([A-Za-z_$][\w$]*)\s*\(", rexpr)
                            if m_rnew:
                                s_ret_types.add(m_rnew.group(1))
                            if ".exists(" in rexpr and ".isFile(" in rexpr and not rexpr.startswith("!") and canonical_path_vars:
                                for cvar_p in canonical_path_vars:
                                    for dv_p in ({cvar_p} | derived_from_vars.get(cvar_p, set())):
                                        if dv_p in env:
                                            for ro in env[dv_p]["origins"]:
                                                if ro[0] == "param":
                                                    s_pguards.setdefault(ro[1], set()).add("path")
                            is_canon_ret = bool(
                                re.search(r"\b(?:getCanonicalPath|getCanonicalFile|toRealPath|realpath)\b", rexpr)
                                or (
                                    ".startsWith(" in rexpr
                                    and not rexpr.startswith("!")
                                    and any(
                                        id_r in canonical_path_vars
                                        for id_r in re.findall(r"\b([A-Za-z_$][\w$]*)\b", rexpr.split(".startsWith(", 1)[0])
                                    )
                                )
                            )
                            if is_canon_ret:
                                for t in re.findall(r"\b([A-Za-z_$][\w$]*)\b", rexpr):
                                    cand_vs = {t} | derived_from_vars.get(t, set())
                                    for cv_n in cand_vs:
                                        if cv_n in env:
                                            for ro in env[cv_n]["origins"]:
                                                if ro[0] == "param":
                                                    if ".startsWith(" in rexpr:
                                                        s_pguards.setdefault(ro[1], set()).add("path")
                                                    else:
                                                        s_p2r_guards.setdefault(ro[1], set()).add("path")
                            if (
                                re.search(r"\.(?:equals|equalsIgnoreCase)\s*\(\s*\"(?:https?://)?[A-Za-z0-9.-]+\.[A-Za-z]{2,}[^\"]*\"", rexpr)
                                or re.search(r'\b(?:host|authority)\s*==\s*"(?:https?://)?[A-Za-z0-9.-]+\.[A-Za-z]{2,}[^"]*"', rexpr)
                                or re.search(r"(?:<=|<)\s*(?:0x[0-9A-Fa-f]+|[1-9]\d*)", rexpr)
                            ):
                                gk = "host" if ("equals" in rexpr or "==" in rexpr) else "upper"
                                for t in re.findall(r"\b([A-Za-z_$][\w$]*)\b", rexpr):
                                    if t in env:
                                        for ro in env[t]["origins"]:
                                            if ro[0] == "param":
                                                s_pguards.setdefault(ro[1], set()).add(gk)
                            if not rexpr.startswith("!"):
                                parsed_rd = _py_parse_top_call(rexpr.split("&&", 1)[0].strip())
                                rd_sites: list[tuple[str, str, list[str]]] = []
                                if parsed_rd is not None:
                                    rd_sites.append(parsed_rd)
                                else:
                                    for cm_d in call_tok_re.finditer(rexpr):
                                        if not cm_d.group(1):
                                            lp_d = rexpr.find("(", cm_d.start())
                                            rp_d = rexpr.rfind(")")
                                            ad = _py_split_top_args(rexpr[lp_d + 1 : rp_d]) if (lp_d != -1 and rp_d > lp_d) else []
                                            rd_sites.append((cm_d.group(2) or "", cm_d.group(3) or "", ad))
                                for raw_rd, m_d, args_d in rd_sites:
                                    r_d = _infer_recv_hint_py(f, raw_rd, local_types) if f["lang"] == "java" else local_types.get(raw_rd, raw_rd)
                                    cands_d = resolve_callees_py(fid, r_d, m_d, False)
                                    if cands_d:
                                        has_real_d = any(not funcs[cf_d].get("is_disabled_noop_stub") for cf_d, _ in cands_d)
                                        act_d = [
                                            (cf_d, ij) for cf_d, ij in cands_d
                                            if not has_real_d or not funcs[cf_d].get("is_disabled_noop_stub")
                                        ]
                                        for gp_i in range(len(args_d)):
                                            arg_dn = args_d[gp_i].strip()
                                            if arg_dn in env:
                                                must_dg: set[str] | None = None
                                                must_rg: set[str] | None = None
                                                any_p2r_d = False
                                                for cf_d, _ in act_d:
                                                    gd_here = set(summaries[cf_d]["param_guards"].get(gp_i, set()))
                                                    must_dg = gd_here if must_dg is None else (must_dg & gd_here)
                                                    if gp_i in summaries[cf_d]["param_to_ret"]:
                                                        any_p2r_d = True
                                                        rg_here = set(summaries[cf_d]["param_to_ret_guards"].get(gp_i, set()))
                                                        must_rg = rg_here if must_rg is None else (must_rg & rg_here)
                                                if must_dg:
                                                    for ro in env[arg_dn]["origins"]:
                                                        if ro[0] == "param":
                                                            s_pguards.setdefault(ro[1], set()).update(must_dg)
                                                if any_p2r_d:
                                                    for ro in env[arg_dn]["origins"]:
                                                        if ro[0] == "param":
                                                            s_p2r.add(ro[1])
                                                            if must_rg:
                                                                s_p2r_guards.setdefault(ro[1], set()).update(must_rg)
                            m_rx_ret = re.search(r'\.matches\s*\(\s*("[^"]+")\s*\)|Pattern\.matches\s*\(\s*("[^"]+")\s*,\s*([A-Za-z_$][\w$]*)', rexpr)
                            if m_rx_ret and not rexpr.startswith("!") and _py_is_strict_alnum_regex(m_rx_ret.group(1) or m_rx_ret.group(2) or ""):
                                has_false_return = True
                                for t_rx in re.findall(r"\b([A-Za-z_$][\w$]*)\b", rexpr):
                                    if t_rx in env:
                                        for ro in env[t_rx]["origins"]:
                                            if ro[0] == "param":
                                                s_pguards.setdefault(ro[1], set()).update({"path", "escape", "host"})

                            ret_intent_l = bool(
                                re.search(r"\bIntent\s*\([^;\n]*(?:\.class\b|::class\.java\b)", rexpr)
                                or re.search(r"\.setClass\s*\([^;\n]*(?:\.class\b|::class\.java\b)", rexpr)
                            )
                            ret_uri_g = "FLAG_GRANT_" in rexpr
                            ret_url_l = False
                            m_rlit = re.match(r'^\s*"([^"]+)"', rexpr)
                            if m_rlit and _py_is_locked_http_url_prefix(m_rlit.group(1)):
                                ret_url_l = True
                            for m_rcl in re.finditer(r"__mk_closure__\((\d+)\)", rexpr):
                                cid_r = int(m_rcl.group(1))
                                if cid_r not in s_ret_closures:
                                    s_ret_closures.append(cid_r)

                            # Check inline sanitizer/coercion on return expression (`return URLEncoder.encode(x);`, `return Integer.parseInt(x);`)
                            ret_vm_override: int | None = None
                            ret_cm_clear = 0
                            if re.search(r"\b(?:Integer|Long|Short|Byte|Double|Float)\.parse(?:Int|Long|Short|Byte|Double|Float)\s*\(|\.to(?:Int|Long)\s*\(\s*\)|\b(?:atoi|atol|atoll|strtol|strtoul|strtoll|parseBoolean)\s*\(", rexpr):
                                ret_vm_override = _PY_VULN_NUMERIC_ONLY
                                ret_cm_clear = _PY_CHAR_ALL
                            elif "UUID.fromString(" in rexpr:
                                ret_vm_override = 0
                                ret_cm_clear = _PY_CHAR_ALL
                            elif re.search(r"\b(?:URLEncoder|Uri)\.encode\s*\(|\bencodeURIComponent\s*\(", rexpr):
                                ret_vm_override = _PY_VULN_ALL & ~_PY_VULN_PATH & ~_PY_VULN_WEBVIEW
                                ret_cm_clear = _PY_CHAR_ALL
                            elif re.search(r"\b(?:escapeHtml|escapeHtml4|htmlEncode)\s*\(", rexpr):
                                ret_cm_clear = _PY_CHAR_HTML_JS

                            if _PY_SRC_API_RE.search(rexpr):
                                s_s2r.append((_PY_SRC_API_RE.search(rexpr).group(1), ln))
                            saw_ret_var = False
                            for t in re.findall(r"\b([A-Za-z_$][\w$]*)\b", rexpr):
                                if t in local_types:
                                    s_ret_types.add(local_types[t])
                                if t in env:
                                    saw_ret_var = True
                                    if env[t]["intent_locked"]:
                                        ret_intent_l = True
                                    if env[t]["intent_uri_grant"]:
                                        ret_uri_g = True
                                    if env[t]["url_host_locked"] and (rexpr.strip().startswith(t) or m_rlit):
                                        ret_url_l = True
                                    for cb_f, _ in env[t]["closures"]:
                                        if cb_f not in s_ret_closures:
                                            s_ret_closures.append(cb_f)
                                    eff_vm = (env[t]["vuln_mask"] & ret_vm_override) if ret_vm_override is not None else env[t]["vuln_mask"]
                                    eff_cm = env[t]["char_mask"] & ~ret_cm_clear
                                    for ro in env[t]["origins"]:
                                        if ro[0] == "param":
                                            if not (ret_intent_l and not ret_uri_g and ".putExtra(" in rexpr and ro[1] > 0):
                                                s_p2r.add(ro[1])
                                            s_p2r_vuln[ro[1]] = s_p2r_vuln.get(ro[1], 0) | eff_vm
                                            s_p2r_char[ro[1]] = s_p2r_char.get(ro[1], 0) | eff_cm
                                            if env[t]["guards"]:
                                                s_p2r_guards.setdefault(ro[1], set()).update(env[t]["guards"])
                                        elif ro[0] == "cap":
                                            s_cap2ret.append((ro[1], set(env[t]["guards"]), eff_vm, eff_cm))
                                        elif ro[0] == "src":
                                            s_s2r.append((ro[1], ro[2]))
                            if rexpr:
                                r_tcls = _py_extract_explicit_cls_target(rexpr)
                                if not r_tcls:
                                    for t_rc in re.findall(r"\b([A-Za-z_$][\w$]*)\b", rexpr):
                                        if t_rc in env and env[t_rc].get("intent_target_cls"):
                                            r_tcls = env[t_rc]["intent_target_cls"]
                                            break
                                if r_tcls:
                                    s_ret_intent_target_cls = r_tcls
                                for t_rs in re.findall(r"\b([A-Za-z_$][\w$]*)\b", rexpr):
                                    if t_rs in env and env[t_rs].get("intent_extra_slots"):
                                        s_ret_intent_extra_slots.update(env[t_rs]["intent_extra_slots"])
                                for m_pe_r in re.finditer(r"\.putExtra\s*\(\s*([^,]+)\s*,\s*([^)]+)\)", rexpr):
                                    rk_r = _resolve_extra_key_py(f["class_name"], m_pe_r.group(1), known_consts)
                                    rv_e = m_pe_r.group(2).strip()
                                    if rk_r and not _PY_CONST_RE.match(rv_e):
                                        sl_o: set[Any] = set()
                                        sl_g: set[str] = set()
                                        sl_vm, sl_cm, sl_hl = 0, 0, False
                                        for tr_v in re.findall(r"\b([A-Za-z_$][\w$]*)\b", rv_e):
                                            if tr_v in env and not env[tr_v]["const"] and env[tr_v]["origins"]:
                                                sl_o |= env[tr_v]["origins"]
                                                sl_g |= env[tr_v]["guards"]
                                                sl_vm |= env[tr_v]["vuln_mask"]
                                                sl_cm |= env[tr_v]["char_mask"]
                                                sl_hl = sl_hl or env[tr_v]["url_host_locked"]
                                        if sl_o:
                                            s_ret_intent_extra_slots[rk_r] = {
                                                "origins": sl_o,
                                                "guards": sl_g,
                                                "vuln_mask": sl_vm or _PY_VULN_ALL,
                                                "char_mask": sl_cm or _PY_CHAR_ALL,
                                                "url_host_locked": sl_hl,
                                            }
                                            for o_sl in sl_o:
                                                if o_sl[0] == "param":
                                                    s_p2r.add(o_sl[1])
                                s_ret_url_locked_list.append(ret_url_l)
                                s_ret_intent_locked_list.append(ret_intent_l)
                                s_ret_uri_grant = s_ret_uri_grant or ret_uri_g

                    # 5. Assignment `lhs = rhs`
                    if "=" in st and not st.startswith(("if", "while", "for", "switch")):
                        parts_eq = st.rstrip(";").split("=", 1)
                        if len(parts_eq) == 2 and not parts_eq[0].endswith(("!", "<", ">", "=")) and not parts_eq[1].startswith("="):
                            lhs_s, rhs_s = parts_eq[0].strip(), parts_eq[1].strip()
                            op_plus_eq = lhs_s.endswith("+")
                            if op_plus_eq:
                                lhs_s = lhs_s[:-1].strip()
                            lhs_clean = re.sub(r"<[^<>]*>", " ", lhs_s).replace("[]", " ")
                            lhs_toks = lhs_clean.replace("*", " ").split()
                            vname = lhs_toks[-1] if lhs_toks else ""
                            if len(lhs_toks) >= 2 and lhs_toks[-2] not in {"val", "var", "const", "final", "unsigned", "signed"}:
                                local_types[vname] = lhs_toks[-2]
                            if "uint32_t" in lhs_s or "unsigned int" in lhs_s or "_DWORD" in lhs_s:
                                local_types[vname] = "uint32_t"

                            m_new = re.match(r"^new\s+([A-Za-z_$][\w$]*)", rhs_s)
                            if m_new:
                                local_types[vname] = m_new.group(1)
                                local_constructed.add(vname)
                                m_new_arr = re.match(r"^new\s+([A-Za-z_$][\w$]*)\s*\[\s*(0x[0-9A-Fa-f]+|\d+)\s*\]$", rhs_s)
                                if m_new_arr:
                                    cnt_a = _py_parse_int(m_new_arr.group(2)) or 0
                                    env[vname] = _new_vstate(fixed_buf_cap=cnt_a * _py_type_stride(m_new_arr.group(1)))
                                    _pop_inline()
                                    continue

                            # Address-of `pp = &cmd;`
                            rhs_nocast = re.sub(r"^\(\s*[^()]+\s*\)\s*", "", rhs_s).strip()
                            if rhs_nocast.startswith("&") and re.fullmatch(r"[A-Za-z_]\w*", rhs_nocast[1:].strip()):
                                pts_to[vname] = rhs_nocast[1:].strip()
                                env[vname] = _new_vstate()
                                _pop_inline()
                                continue

                            if _PY_CONST_RE.match(rhs_s) and not op_plus_eq:
                                if switch_var_stack and vname in env and env[vname]["origins"]:
                                    # Phi-union across sibling `switch` arms preserves taint from earlier `case` arm
                                    _pop_inline()
                                    continue
                                if vname in ever_tainted and not cur_atoms:
                                    overwritten_const.add(vname)
                                norm_c = _py_norm_lit(rhs_s)
                                is_str_c = rhs_s.strip().startswith('"')
                                if not cur_atoms:
                                    known_consts[vname] = norm_c
                                env[vname] = _new_vstate(
                                    const=True,
                                    str_prefix=norm_c if is_str_c else "",
                                    url_host_locked=_py_is_locked_http_url_prefix(norm_c) if is_str_c else False,
                                )
                                _pop_inline()
                                continue

                            known_consts.pop(vname, None)
                            deps_rhs: set[str] = set()
                            for id_d in re.findall(r"\b([A-Za-z_$][\w$]*)\b", rhs_s):
                                if id_d in env and id_d != vname:
                                    deps_rhs.add(id_d)
                                for sd_d in derived_from_vars.get(id_d, ()):
                                    if sd_d != vname:
                                        deps_rhs.add(sd_d)
                            if deps_rhs:
                                derived_from_vars[vname] = deps_rhs
                            else:
                                derived_from_vars.pop(vname, None)
                            if (
                                re.search(r"\b(?:getCanonicalPath|getCanonicalFile|toRealPath|realpath|CanonicalizePath)\b", rhs_s)
                                or (".toAbsolutePath(" in rhs_s and ".normalize(" in rhs_s)
                                or (".normalize(" in rhs_s and any((d in canonical_path_vars or d in checked_non_abs_vars) for d in deps_rhs))
                            ):
                                canonical_path_vars.add(vname)
                            else:
                                canonical_path_vars.discard(vname)
                            new_origs: set[Any] = set()
                            new_guards: set[str] = set()
                            alloc_by: set[Any] = set()
                            alloc_wraps: tuple[int, int] | None = None
                            p_phi = False
                            fn_targs: set[int] = set()
                            new_closures: list[tuple[int, dict[str, dict[str, Any]]]] = []
                            via_ap: str | None = None
                            v_lo, v_hi, v_has_up = -(1 << 62), (1 << 62), False
                            new_vuln_mask = 0
                            is_hof_rhs = False
                            new_char_mask = 0
                            new_str_prefix = ""
                            new_url_locked = False
                            new_intent_target_cls = _py_extract_explicit_cls_target(rhs_s) if ("Intent" in rhs_s or ".setClass(" in rhs_s) else ""
                            new_intent_extra_slots: dict[str, dict[str, Any]] = {}
                            new_shadow_ext: set[tuple[str, str, str, int]] = set()
                            new_intent_locked = bool(new_intent_target_cls) or bool(
                                re.search(r"\bIntent\s*\([^;\n]*(?:\.class\b|::class\.java\b)", rhs_s)
                                or re.search(r"\.setClass\s*\([^;\n]*(?:\.class\b|::class\.java\b)", rhs_s)
                            )
                            new_intent_uri_grant = "FLAG_GRANT_" in rhs_s
                            taint_atoms: set[tuple[str, bool, str]] = set(cur_atoms) if bb_feasible else {("__DEAD__", True, "1")}
                            prev_branch_state = env.get(vname) if (post_cond_depth > 0 and vname in env and not op_plus_eq) else None

                            # Ternary `cond ? a : b`
                            ternary_both_arms: tuple[str, str] | None = None
                            if "?" in rhs_s and ":" in rhs_s:
                                q_i = rhs_s.find("?")
                                c_i = rhs_s.rfind(":")
                                if 0 < q_i < c_i:
                                    c_part, t_part, f_part = rhs_s[:q_i].strip(), rhs_s[q_i + 1 : c_i].strip(), rhs_s[c_i + 1 :].strip()
                                    c_atom = _py_extract_cond_atom(c_part, known_consts)
                                    if c_atom == ("__DEAD__", True, "1"):
                                        rhs_s = f_part
                                    elif c_atom is None and c_part.strip() in known_consts and known_consts[c_part.strip()] == "true":
                                        rhs_s = t_part
                                    else:
                                        ternary_both_arms = (t_part, f_part)

                            # Detect URL host-locked prefix on left-hand side of concatenation (`"https://api.acme.com/v1/" + id` or `baseUrl + id`)
                            if ternary_both_arms is not None:
                                def _arm_url_locked(arm_s: str) -> tuple[str, bool]:
                                    am = re.match(r'^\s*"([^"]+)"', arm_s)
                                    if am:
                                        return (am.group(1)[:48], _py_is_locked_http_url_prefix(am.group(1)))
                                    av = arm_s.split("+", 1)[0].strip()
                                    if av in env:
                                        return (env[av]["str_prefix"], bool(env[av]["url_host_locked"]))
                                    return ("", False)
                                p1, l1 = _arm_url_locked(ternary_both_arms[0])
                                p2, l2 = _arm_url_locked(ternary_both_arms[1])
                                new_str_prefix = _py_lcp(p1, p2)
                                new_url_locked = (l1 and l2) or _py_is_locked_http_url_prefix(new_str_prefix)
                            else:
                                m_lead_str = re.match(r'^\s*"([^"]+)"', rhs_s)
                                if m_lead_str:
                                    new_str_prefix = m_lead_str.group(1)[:48]
                                    new_url_locked = _py_is_locked_http_url_prefix(m_lead_str.group(1))
                                elif op_plus_eq and vname in env:
                                    new_str_prefix = env[vname]["str_prefix"]
                                    new_url_locked = bool(env[vname]["url_host_locked"])
                                else:
                                    lead_tok = rhs_s.split("+", 1)[0].strip()
                                    if lead_tok in env and env[lead_tok]["url_host_locked"]:
                                        new_str_prefix = env[lead_tok]["str_prefix"]
                                        new_url_locked = True

                            # Check closure construction `__mk_closure__(fid)` & method references `__mk_mref__(lhs, fn)`
                            for m_cl_r in re.finditer(r"__mk_closure__\((\d+)\)", rhs_s):
                                cid_r = int(m_cl_r.group(1))
                                if 0 <= cid_r < len(funcs):
                                    cap_snap = {
                                        cv: dict(env[cv])
                                        for cv in (funcs[cid_r].get("captured_vars") or ())
                                        if cv in env and not env[cv]["const"] and env[cv]["origins"]
                                    }
                                    new_closures.append((cid_r, cap_snap))
                            for m_mr_r in re.finditer(r'__mk_mref__\("([^"]+)",\s*"([^"]+)"\)', rhs_s):
                                mr_lhs, mr_fn = m_mr_r.group(1), m_mr_r.group(2)
                                is_ctor_mr = mr_fn == "<init>"
                                mr_hint = mr_lhs if is_ctor_mr else _infer_recv_hint_py(f, mr_lhs, local_types)
                                for tid_m, _ in resolve_callees_py(fid, mr_hint, mr_fn, is_ctor_mr):
                                    new_closures.append((tid_m, {}))

                            # Function-pointer symbol assignment `fp = sub_sink;`
                            if f["lang"] != "java" and rhs_nocast in c_by_name:
                                fn_targs.add(c_by_name[rhs_nocast])

                            # Dereference load `x = *p;`
                            if rhs_nocast.startswith("*") and re.fullmatch(r"[A-Za-z_]\w*", rhs_nocast[1:].strip()):
                                pt_var = pts_to.get(rhs_nocast[1:].strip())
                                if pt_var and pt_var in env:
                                    st_pt = env[pt_var]
                                    env[vname] = dict(st_pt, origins=set(st_pt["origins"]), guards=set(st_pt["guards"]), atoms=set(st_pt["atoms"]))
                                    _pop_inline()
                                    continue

                            # Key-sensitive container read `m.get("payload")` / `b.getString("payload")` / local `intent.getStringExtra("k")`
                            m_kget = re.match(
                                r'^([A-Za-z_$][\w$]*)\.(get|getOrDefault|getString|optString|getStringExtra|getIntExtra|getLongExtra)\s*\(\s*"([^"]+)"',
                                rhs_s,
                            )
                            handled_slot_read = False
                            if m_kget:
                                r_var, m_api, k_str = m_kget.group(1), m_kget.group(2), m_kget.group(3)
                                if not m_api.endswith("Extra") or r_var in local_constructed:
                                    handled_slot_read = True
                                    slot_f = f"key:{k_str}"
                                    via_ap = slot_f
                                    new_origs |= local_offsets.get((r_var, slot_f), set())
                                    if r_var in env:
                                        for bo in env[r_var]["origins"]:
                                            if bo[0] == "param":
                                                new_origs.add(("offset", bo[1], slot_f))

                            # Array index read `arr[0]`
                            m_aget = re.match(r'^([A-Za-z_$][\w$]*)\s*\[\s*(\d+|"[^"]+")\s*\]$', rhs_s)
                            if m_aget and not handled_slot_read:
                                r_var, idx_s = m_aget.group(1), _py_norm_lit(m_aget.group(2))
                                handled_slot_read = True
                                slot_f = f"idx:{idx_s}"
                                via_ap = slot_f
                                new_origs |= local_offsets.get((r_var, slot_f), set())
                                if r_var in env:
                                    for bo in env[r_var]["origins"]:
                                        if bo[0] == "param":
                                            new_origs.add(("offset", bo[1], slot_f))

                            # Nested or single IDA pointer offset load `*(_QWORD *)(...)`
                            off_load = _py_parse_ida_nested_offset(rhs_s) if not handled_slot_read else None
                            if off_load is not None:
                                handled_slot_read = True
                                b_n, b_o = off_load
                                if b_n in var_access_path:
                                    r_v, p_ap = var_access_path[b_n]
                                    if p_ap.count(".") < 2:
                                        b_n, b_o = r_v, f"{p_ap}.{b_o}"
                                var_access_path[vname] = (b_n, b_o)
                                via_ap = b_o
                                new_origs |= local_offsets.get((b_n, b_o), set())
                                fn_targs |= local_offset_fns.get((b_n, b_o), set())
                                if b_n in env:
                                    for bo in env[b_n]["origins"]:
                                        if bo[0] == "param":
                                            new_origs.add(("offset", bo[1], b_o))

                            if not handled_slot_read:
                                mv = _PY_JNI_VTABLE_RE.search(rhs_s)
                                if mv:
                                    off_i = int(mv.group(3), 0)
                                    japi = _py_lookup_jni_offset(
                                        off_i,
                                        mv.group(1) in {"_DWORD", "int"},
                                        mv.group(1) in {"_QWORD", "long"} or "LL" in rhs_s,
                                    )
                                    vargs = _py_split_top_args(mv.group(4))
                                    if japi and len(vargs) >= 2 and vargs[1] in env:
                                        new_origs |= env[vargs[1]]["origins"]
                                        new_guards |= env[vargs[1]]["guards"]

                                if _PY_SRC_API_RE.search(rhs_s) or "intent.data" in rhs_s or "intent?.data" in rhs_s:
                                    m_src_a = _PY_SRC_API_RE.search(rhs_s)
                                    lbl = m_src_a.group(1) if m_src_a else "intent.data"
                                    if bb_feasible:
                                        m_ex_k = re.search(
                                            r"\bget(?:String|Int|Long|Short|Byte|Boolean|Float|Double|CharSequence|ByteArray|StringArray|Parcelable|Serializable)Extra\s*\(\s*([^,)]+)",
                                            rhs_s,
                                        )
                                        if m_ex_k:
                                            rk_ex = _resolve_extra_key_py(f["class_name"], m_ex_k.group(1), known_consts)
                                            if rk_ex:
                                                new_origs.add(("intent_extra", rk_ex))
                                        elif lbl in {"getData", "getDataString", "intent.data"}:
                                            new_origs.add(("intent_extra", "__DATA_URI__"))
                                        if not is_explicitly_unexported_py or lbl not in {
                                            "getIntent", "getData", "getDataString", "intent.data",
                                            "getStringExtra", "getIntExtra", "getLongExtra", "getShortExtra",
                                            "getByteExtra", "getBooleanExtra", "getFloatExtra", "getDoubleExtra",
                                            "getByteArrayExtra", "getStringArrayExtra", "getParcelableExtra", "getSerializableExtra",
                                        }:
                                            new_origs.add(("src", lbl, ln))
                                        if lbl in _PY_NUMERIC_SRC_APIS:
                                            new_vuln_mask |= _PY_VULN_NUMERIC_ONLY
                                        else:
                                            new_vuln_mask |= _PY_VULN_ALL
                                            new_char_mask |= _PY_CHAR_ALL

                                for fm_l in re.finditer(r"(?:this\.)?([A-Za-z_$][\w$]*)", rhs_s):
                                    fn_cand = fm_l.group(1)
                                    if (f["class_name"], fn_cand) in intent_key_fields_py:
                                        ik_f, ig_f = intent_key_fields_py[(f["class_name"], fn_cand)]
                                        new_origs.add(("intent_extra", ik_f))
                                        new_guards |= ig_f
                                        new_vuln_mask |= _PY_VULN_ALL
                                        new_char_mask |= _PY_CHAR_ALL
                                    if (f["class_name"], fn_cand) in tainted_fields:
                                        sl, swl = tainted_fields[(f["class_name"], fn_cand)]
                                        new_origs.add(("src", sl, swl))
                                        new_guards |= tainted_field_guards.get((f["class_name"], fn_cand), set())
                                        new_vuln_mask |= _PY_VULN_ALL
                                        new_char_mask |= _PY_CHAR_ALL

                                m_alloc = re.search(r"\b(malloc|calloc|alloca|kmalloc)\s*\((.+)\)", rhs_s)
                                if m_alloc:
                                    acall, ainner = m_alloc.group(1), m_alloc.group(2).strip()
                                    for t in re.findall(r"\b([A-Za-z_]\w*)\b", ainner):
                                        if t in env:
                                            alloc_by |= env[t]["origins"]
                                    if acall != "calloc":
                                        afm = _py_parse_alloc_formula(ainner, local_types)
                                        if afm is not None:
                                            _, sc, ao, wr = afm
                                            if wr:
                                                alloc_wraps = (sc, ao)
                                        elif ainner in env and env[ainner].get("alloc_wraps"):
                                            alloc_wraps = env[ainner]["alloc_wraps"]
                                else:
                                    afm_var = _py_parse_alloc_formula(rhs_s, local_types, force_32=(local_types.get(vname) == "uint32_t"))
                                    if afm_var is not None:
                                        _, sc, ao, wr = afm_var
                                        if wr:
                                            alloc_wraps = (sc, ao)
                                    # Copy closures when aliasing a closure variable `cb2 = cb1;`
                                    if re.fullmatch(r"[A-Za-z_$][\w$]*", rhs_s) and rhs_s in env and env[rhs_s]["closures"]:
                                        new_closures.extend(env[rhs_s]["closures"])
                                    if re.fullmatch(r"[A-Za-z_$][\w$]*", rhs_s) and rhs_s in env:
                                        if env[rhs_s]["intent_locked"]:
                                            new_intent_locked = True
                                        if env[rhs_s]["intent_uri_grant"]:
                                            new_intent_uri_grant = True
                                        if env[rhs_s]["intent_target_cls"]:
                                            new_intent_target_cls = env[rhs_s]["intent_target_cls"]
                                        if env[rhs_s]["intent_extra_slots"]:
                                            new_intent_extra_slots.update(env[rhs_s]["intent_extra_slots"])
                                    # Track chained `.putExtra(k, v)` on RHS (`Intent(ctx, Target.class).putExtra(K, v)`)
                                    base_pe_var = rhs_s.split(".putExtra(", 1)[0].strip()
                                    if base_pe_var in env:
                                        if env[base_pe_var]["intent_target_cls"] and not new_intent_target_cls:
                                            new_intent_target_cls = env[base_pe_var]["intent_target_cls"]
                                        if env[base_pe_var]["intent_extra_slots"]:
                                            new_intent_extra_slots.update(env[base_pe_var]["intent_extra_slots"])
                                    for m_pe_a in re.finditer(r"\.putExtra\s*\(\s*([^,]+)\s*,\s*([^)]+)\)", rhs_s):
                                        rk_a = _resolve_extra_key_py(f["class_name"], m_pe_a.group(1), known_consts)
                                        rv_a = m_pe_a.group(2).strip()
                                        if rk_a:
                                            if _PY_CONST_RE.match(rv_a):
                                                new_intent_extra_slots.pop(rk_a, None)
                                            else:
                                                sl_o2: set[Any] = set()
                                                sl_g2: set[str] = set()
                                                sl_vm2, sl_cm2, sl_hl2 = 0, 0, False
                                                for tr_a in re.findall(r"\b([A-Za-z_$][\w$]*)\b", rv_a):
                                                    if tr_a in env and not env[tr_a]["const"] and env[tr_a]["origins"]:
                                                        sl_o2 |= env[tr_a]["origins"]
                                                        sl_g2 |= env[tr_a]["guards"]
                                                        sl_vm2 |= env[tr_a]["vuln_mask"]
                                                        sl_cm2 |= env[tr_a]["char_mask"]
                                                        sl_hl2 = sl_hl2 or env[tr_a]["url_host_locked"]
                                                if sl_o2:
                                                    new_intent_extra_slots[rk_a] = {
                                                        "origins": sl_o2,
                                                        "guards": sl_g2,
                                                        "vuln_mask": sl_vm2 or _PY_VULN_ALL,
                                                        "char_mask": sl_cm2 or _PY_CHAR_ALL,
                                                        "url_host_locked": sl_hl2,
                                                    }
                                    is_hof_rhs = bool(re.search(r"\.(?:map|flatMap|filter|let)\s*\(", rhs_s))
                                    tainted_refs = [t for t in re.findall(r"\b([A-Za-z_$][\w$]*)\b", rhs_s) if t in env and not env[t]["const"] and env[t]["origins"]]
                                    for t_sh in re.findall(r"\b([A-Za-z_$][\w$]*)\b", rhs_s):
                                        if t_sh in env:
                                            new_shadow_ext |= env[t_sh].get("shadow_ext_calls", set())
                                    if not is_hof_rhs:
                                        for idx_tr, t in enumerate(tainted_refs):
                                            if new_intent_locked and not new_intent_uri_grant and ".putExtra(" in rhs_s and t != rhs_s.split(".putExtra(", 1)[0].strip():
                                                continue
                                            new_origs |= env[t]["origins"]
                                            new_guards |= env[t]["guards"]
                                            new_vuln_mask |= env[t]["vuln_mask"]
                                            new_char_mask |= env[t]["char_mask"]
                                            p_phi |= env[t]["partial_phi"]
                                            fn_targs |= env[t]["fn_targets"]
                                            if env[t]["intent_locked"]:
                                                new_intent_locked = True
                                            if env[t]["intent_uri_grant"]:
                                                new_intent_uri_grant = True
                                            if env[t]["has_upper"]:
                                                v_has_up = True
                                                v_hi = env[t]["hi"]
                                                v_lo = env[t]["lo"]
                                            if env[t].get("via_ap") and via_ap is None:
                                                via_ap = env[t]["via_ap"]
                                            if idx_tr == 0:
                                                taint_atoms = set(env[t]["atoms"]) | (cur_atoms if not env[t]["atoms"] else set())
                                            else:
                                                taint_atoms &= env[t]["atoms"]

                                # Interprocedural return & 0-CFA concrete return types on RHS call
                                for cm_r in call_tok_re.finditer(rhs_s):
                                    is_c = bool(cm_r.group(1))
                                    cname_r = "<init>" if is_c else (cm_r.group(3) or "")
                                    raw_rr = cm_r.group(2) or ""
                                    recv_r = cm_r.group(1) if is_c else (
                                        _infer_recv_hint_py(f, raw_rr, local_types) if f["lang"] == "java" else local_types.get(raw_rr, raw_rr)
                                    )
                                    lp_i = rhs_s.find("(", cm_r.start())
                                    rp_i = _py_find_matching_paren(rhs_s, lp_i)
                                    cargs = _py_split_top_args(rhs_s[lp_i + 1 : rp_i]) if (lp_i != -1 and rp_i > lp_i) else []
                                    cands_r = resolve_callees_py(fid, recv_r, cname_r, is_c)
                                    has_real_r = any(not funcs[cf_r].get("is_disabled_noop_stub") for cf_r, _ in cands_r)
                                    act_r = [
                                        (cf_r, ij) for cf_r, ij in cands_r
                                        if not has_real_r or not funcs[cf_r].get("is_disabled_noop_stub")
                                    ]
                                    must_ret_g: set[str] | None = None
                                    for cf_rg, is_jg in act_r:
                                        sh_g = 2 if is_jg else 0
                                        cg_here: set[str] = set()
                                        for p_ig in summaries[cf_rg]["param_to_ret"]:
                                            if p_ig >= sh_g and (p_ig - sh_g) < len(cargs):
                                                cg_here |= set(summaries[cf_rg]["param_to_ret_guards"].get(p_ig, set()))
                                        must_ret_g = cg_here if must_ret_g is None else (must_ret_g & cg_here)
                                    if must_ret_g:
                                        new_guards |= must_ret_g
                                        if any(not _PY_CONST_RE.match(ca) for ca in cargs) and bb_feasible and not cur_atoms and not saw_unguarded_taint_sink:
                                            verified_fn_guards |= must_ret_g
                                    # Stream/Optional/Scope HOFs on RHS (`x = list.stream().map(Sanitizer::clean)...` / `cb.apply(x)`)
                                    if cname_r in {"map", "flatMap", "filter", "let"} and cargs:
                                        cb_expr = cargs[0].strip()
                                        cb_list_h: list[tuple[int, dict[str, dict[str, Any]]]] = []
                                        for m_cl_h in re.finditer(r"__mk_closure__\((\d+)\)", cb_expr):
                                            cid_h = int(m_cl_h.group(1))
                                            cap_h = {cv: dict(env[cv]) for cv in (funcs[cid_h].get("captured_vars") or ()) if cv in env and not env[cv]["const"] and env[cv]["origins"]}
                                            cb_list_h.append((cid_h, cap_h))
                                        for m_mr_h in re.finditer(r'__mk_mref__\("([^"]+)",\s*"([^"]+)"\)', cb_expr):
                                            mh = m_mr_h.group(1) if m_mr_h.group(2) == "<init>" else _infer_recv_hint_py(f, m_mr_h.group(1), local_types)
                                            for tid_h, _ in resolve_callees_py(fid, mh, m_mr_h.group(2), m_mr_h.group(2) == "<init>"):
                                                cb_list_h.append((tid_h, {}))
                                        if cb_expr in env and env[cb_expr]["closures"]:
                                            cb_list_h.extend(env[cb_expr]["closures"])
                                        base_toks = [t for t in re.findall(r"\b([A-Za-z_$][\w$]*)\b", rhs_s[: cm_r.start()]) if t in env and not env[t]["const"] and env[t]["origins"]]
                                        for cb_fid_h, cap_h in cb_list_h:
                                            cbsum = summaries[cb_fid_h]
                                            if cname_r == "filter":
                                                for bt in base_toks:
                                                    new_origs |= env[bt]["origins"]
                                                    new_guards |= env[bt]["guards"] | set(cbsum["param_guards"].get(0, set()))
                                                    new_vuln_mask |= env[bt]["vuln_mask"]
                                                    new_char_mask |= env[bt]["char_mask"]
                                            else:
                                                if 0 in cbsum["param_to_ret"]:
                                                    for bt in base_toks:
                                                        new_origs |= env[bt]["origins"]
                                                        cg_h = set(cbsum["param_to_ret_guards"].get(0, set()))
                                                        new_guards |= env[bt]["guards"] | cg_h
                                                        if cg_h and bb_feasible and not cur_atoms and not saw_unguarded_taint_sink:
                                                            verified_fn_guards |= cg_h
                                                        new_vuln_mask |= env[bt]["vuln_mask"] & cbsum["param_to_ret_vuln"].get(0, _PY_VULN_ALL)
                                                        new_char_mask |= env[bt]["char_mask"] & cbsum["param_to_ret_char"].get(0, _PY_CHAR_ALL)
                                                for cap_k, cg_k, vm_k, cm_k in cbsum["captured_to_ret"]:
                                                    if cap_k in cap_h:
                                                        new_origs |= cap_h[cap_k]["origins"]
                                                        new_guards |= cap_h[cap_k]["guards"] | cg_k
                                                        new_vuln_mask |= cap_h[cap_k]["vuln_mask"] & vm_k
                                                        new_char_mask |= cap_h[cap_k]["char_mask"] & cm_k
                                                if cbsum["ret_url_host_locked"]:
                                                    new_url_locked = True
                                                if cbsum["ret_intent_locked"]:
                                                    new_intent_locked = True

                                    # Direct SAM invocation on RHS (`res = fn.apply(x)` / `res = sup.get()` / `res = call.call()`)
                                    if cname_r in {"apply", "get", "call", "invoke"} and raw_rr in env:
                                        if raw_rr in param_idx_by_name:
                                            cb_pidx = param_idx_by_name[raw_rr]
                                            arg_srcs_cb = []
                                            for ca_s in cargs:
                                                ca_t = ca_s.strip()
                                                if ca_t in param_idx_by_name:
                                                    arg_srcs_cb.append(("param", param_idx_by_name[ca_t]))
                                                elif ca_t in env and env[ca_t]["origins"]:
                                                    arg_srcs_cb.extend(list(env[ca_t]["origins"]))
                                            s_cb_effects.append({"cb_param": cb_pidx, "arg_sources": arg_srcs_cb, "flows_to_ret": True})
                                        for cb_fid_s, cap_s in env[raw_rr]["closures"]:
                                            cbsum = summaries[cb_fid_s]
                                            for p_i in cbsum["param_to_ret"]:
                                                if p_i < len(cargs):
                                                    for ca_tok in re.findall(r"\b([A-Za-z_$][\w$]*)\b", cargs[p_i]):
                                                        if ca_tok in env and not env[ca_tok]["const"]:
                                                            new_origs |= env[ca_tok]["origins"]
                                                            cg_s = set(cbsum["param_to_ret_guards"].get(p_i, set()))
                                                            new_guards |= env[ca_tok]["guards"] | cg_s
                                                            if cg_s and bb_feasible and not cur_atoms and not saw_unguarded_taint_sink:
                                                                verified_fn_guards |= cg_s
                                                            new_vuln_mask |= env[ca_tok]["vuln_mask"] & cbsum["param_to_ret_vuln"].get(p_i, _PY_VULN_ALL)
                                                            new_char_mask |= env[ca_tok]["char_mask"] & cbsum["param_to_ret_char"].get(p_i, _PY_CHAR_ALL)
                                            for cap_k, cg_k, vm_k, cm_k in cbsum["captured_to_ret"]:
                                                if cap_k in cap_s:
                                                    new_origs |= cap_s[cap_k]["origins"]
                                                    new_guards |= cap_s[cap_k]["guards"] | cg_k
                                                    new_vuln_mask |= cap_s[cap_k]["vuln_mask"] & vm_k
                                                    new_char_mask |= cap_s[cap_k]["char_mask"] & cm_k

                                    if not cands_r and not is_c:
                                        ext_hit = _lookup_ext_summary_py(f, recv_r, cname_r)
                                        if ext_hit is not None:
                                            ext_k_r, ext_sp_r = ext_hit
                                            role_r = str(ext_sp_r.get("role") or "")
                                            g_ext_r = {str(g) for g in (ext_sp_r.get("guards") or ()) if g}
                                            c_ext_r = 0
                                            for cn_e in (ext_sp_r.get("clear_chars") or ()):
                                                c_ext_r |= _PY_CHAR_NAME_MAP.get(str(cn_e), 0)
                                            if role_r == "kill":
                                                new_origs.clear()
                                                new_vuln_mask = 0
                                                new_char_mask = 0
                                            elif role_r in {"sanitizer", "passthrough", "numeric_coercion"}:
                                                new_origs = {
                                                    ("src", f"{o_e[1]} -> ext:{ext_k_r}", o_e[2])
                                                    if (o_e[0] == "src" and " -> " not in o_e[1])
                                                    else o_e
                                                    for o_e in new_origs
                                                }
                                                new_guards |= g_ext_r
                                                if g_ext_r and bb_feasible and not cur_atoms and not saw_unguarded_taint_sink:
                                                    verified_fn_guards |= g_ext_r
                                                if role_r == "numeric_coercion":
                                                    new_vuln_mask &= _PY_VULN_NUMERIC_ONLY
                                                    new_char_mask = 0
                                                else:
                                                    new_char_mask &= ~c_ext_r
                                                if sweep == 1 and new_origs:
                                                    boundary_contracts_py.append(
                                                        {
                                                            "contract_kind": "external_library_summary",
                                                            "source_symbol": f["symbol"],
                                                            "target_symbol": ext_k_r,
                                                            "channel_keys": ["ret"],
                                                            "taint_profile": _py_describe_taint_profile(new_vuln_mask, new_char_mask, False),
                                                            "guards_applied": sorted(g_ext_r),
                                                            "status": "guarded_by_contract" if (g_ext_r or c_ext_r or role_r == "numeric_coercion") else "linked",
                                                        }
                                                    )
                                        else:
                                            clean_oh_r = recv_r.lstrip("_").strip()
                                            imps_f = f.get("imports") or {}
                                            ext_fq_r = imps_f.get(clean_oh_r, clean_oh_r)
                                            if (
                                                ext_fq_r
                                                and not recv_r.startswith("__")
                                                and not ext_fq_r.startswith(("java.", "javax.", "kotlin.", "android.", "org.slf4j"))
                                                and ext_fq_r.rsplit(".", 1)[-1] not in {"", "this", "String", "StringBuilder", "Object", "Integer", "Long", "Boolean", "Double", "Float", "Math", "System", "Runtime", "ProcessBuilder", "Thread", "File", "Files", "Paths", "URI", "URL", "Collections", "Arrays", "Objects", "Optional", "Stream", "Intent", "Uri", "Bundle", "Log", "LOG", "logger", "Toast", "Shell", "DigestUtils", "Hex", "Jsoup", "DatabaseUtils", "StringEscapeUtils", "FilenameUtils"}
                                                and cname_r not in {"equals", "hashCode", "toString", "length", "isEmpty", "size", "get", "put", "add", "append", "println", "info", "warn", "debug", "error"}
                                                and new_origs
                                            ):
                                                esym_r = f"{ext_fq_r}.{cname_r}"
                                                new_shadow_ext.add((esym_r, ext_fq_r, cname_r, len(cargs)))
                                                if sweep == 1:
                                                    all_ext_obs_py.append(
                                                        {
                                                            "ext_symbol": esym_r,
                                                            "owner_type": ext_fq_r,
                                                            "method_name": cname_r,
                                                            "arity": len(cargs),
                                                            "sink_kind": None,
                                                            "in_branch_guard": False,
                                                        }
                                                    )

                                    for cf_r, is_j in cands_r:
                                        sh = 2 if is_j else 0
                                        if len(cands_r) == 1 and summaries[cf_r]["ret_concrete_types"]:
                                            local_types[vname] = next(iter(summaries[cf_r]["ret_concrete_types"]))
                                        elif vname not in local_types and funcs[cf_r].get("declared_return_type"):
                                            local_types[vname] = funcs[cf_r]["declared_return_type"]
                                        if summaries[cf_r]["ret_url_host_locked"]:
                                            new_url_locked = True
                                        if summaries[cf_r]["ret_intent_locked"]:
                                            new_intent_locked = True
                                        if summaries[cf_r]["ret_intent_target_cls"]:
                                            new_intent_target_cls = summaries[cf_r]["ret_intent_target_cls"]
                                            new_intent_locked = True
                                        for sk_f, slot_f_t in summaries[cf_r]["ret_intent_extra_slots"].items():
                                            for o_sf in slot_f_t["origins"]:
                                                if o_sf[0] == "param" and o_sf[1] >= sh and (o_sf[1] - sh) < len(cargs):
                                                    ca_sf = cargs[o_sf[1] - sh]
                                                    sf_o: set[Any] = set()
                                                    sf_g: set[str] = set(slot_f_t["guards"])
                                                    sf_vm, sf_cm, sf_hl = 0, 0, bool(slot_f_t["url_host_locked"])
                                                    for tk_sf in re.findall(r"\b([A-Za-z_$][\w$]*)\b", ca_sf):
                                                        if tk_sf in env and not env[tk_sf]["const"] and env[tk_sf]["origins"]:
                                                            sf_o |= env[tk_sf]["origins"]
                                                            sf_g |= env[tk_sf]["guards"]
                                                            sf_vm |= env[tk_sf]["vuln_mask"] & slot_f_t["vuln_mask"]
                                                            sf_cm |= env[tk_sf]["char_mask"] & slot_f_t["char_mask"]
                                                            sf_hl = sf_hl or env[tk_sf]["url_host_locked"]
                                                    if sf_o:
                                                        new_intent_extra_slots[sk_f] = {
                                                            "origins": sf_o,
                                                            "guards": sf_g,
                                                            "vuln_mask": sf_vm,
                                                            "char_mask": sf_cm,
                                                            "url_host_locked": sf_hl,
                                                        }
                                        if summaries[cf_r]["ret_intent_uri_grant"]:
                                            new_intent_uri_grant = True
                                        for rc_fid in summaries[cf_r]["ret_closures"]:
                                            new_closures.append((rc_fid, {}))
                                        # User-defined HOF return propagation (`res = transform(tainted, SafeCleaner::clean)`)
                                        for cbe in summaries[cf_r]["callback_effects"]:
                                            if cbe.get("flows_to_ret") and (cbe["cb_param"] - sh) < len(cargs) and cbe["cb_param"] >= sh:
                                                cb_arg_s = cargs[cbe["cb_param"] - sh].strip()
                                                hof_cbs: list[tuple[int, dict[str, dict[str, Any]]]] = []
                                                for m_cl_u in re.finditer(r"__mk_closure__\((\d+)\)", cb_arg_s):
                                                    cid_u = int(m_cl_u.group(1))
                                                    cap_u = {cv: dict(env[cv]) for cv in (funcs[cid_u].get("captured_vars") or ()) if cv in env and not env[cv]["const"] and env[cv]["origins"]}
                                                    hof_cbs.append((cid_u, cap_u))
                                                for m_mr_u in re.finditer(r'__mk_mref__\("([^"]+)",\s*"([^"]+)"\)', cb_arg_s):
                                                    mh_u = m_mr_u.group(1) if m_mr_u.group(2) == "<init>" else _infer_recv_hint_py(f, m_mr_u.group(1), local_types)
                                                    for tid_u, _ in resolve_callees_py(fid, mh_u, m_mr_u.group(2), m_mr_u.group(2) == "<init>"):
                                                        hof_cbs.append((tid_u, {}))
                                                if cb_arg_s in env and env[cb_arg_s]["closures"]:
                                                    hof_cbs.extend(env[cb_arg_s]["closures"])
                                                # Clear default passthrough from `tainted_refs` so HOF callback return controls masks/guards!
                                                new_origs.clear()
                                                new_vuln_mask = 0
                                                new_char_mask = 0
                                                for cb_fid_u, cap_u in hof_cbs:
                                                    cbsum_u = summaries[cb_fid_u]
                                                    if 0 in cbsum_u["param_to_ret"]:
                                                        for asrc in cbe["arg_sources"]:
                                                            if asrc[0] == "param" and (asrc[1] - sh) < len(cargs) and asrc[1] >= sh:
                                                                for ca_tok in re.findall(r"\b([A-Za-z_$][\w$]*)\b", cargs[asrc[1] - sh]):
                                                                    if ca_tok in env and not env[ca_tok]["const"]:
                                                                        new_origs |= env[ca_tok]["origins"]
                                                                        cg_u = set(cbsum_u["param_to_ret_guards"].get(0, set()))
                                                                        new_guards |= env[ca_tok]["guards"] | cg_u
                                                                        if cg_u and bb_feasible and not cur_atoms and not saw_unguarded_taint_sink:
                                                                            verified_fn_guards |= cg_u
                                                                        new_vuln_mask |= env[ca_tok]["vuln_mask"] & cbsum_u["param_to_ret_vuln"].get(0, _PY_VULN_ALL)
                                                                        new_char_mask |= env[ca_tok]["char_mask"] & cbsum_u["param_to_ret_char"].get(0, _PY_CHAR_ALL)
                                                    for cap_k, cg_k, vm_k, cm_k in cbsum_u["captured_to_ret"]:
                                                        if cap_k in cap_u:
                                                            new_origs |= cap_u[cap_k]["origins"]
                                                            new_guards |= cap_u[cap_k]["guards"] | cg_k
                                                            new_vuln_mask |= cap_u[cap_k]["vuln_mask"] & vm_k
                                                            new_char_mask |= cap_u[cap_k]["char_mask"] & cm_k

                                        for p_i in summaries[cf_r]["param_to_ret"]:
                                            if p_i >= sh and (p_i - sh) < len(cargs):
                                                ca = cargs[p_i - sh].strip()
                                                for ca_tok in re.findall(r"\b([A-Za-z_$][\w$]*)\b", ca):
                                                    if ca_tok in env and not env[ca_tok]["const"]:
                                                        new_origs |= env[ca_tok]["origins"]
                                                        new_guards |= env[ca_tok]["guards"]
                                                        new_vuln_mask |= env[ca_tok]["vuln_mask"] & summaries[cf_r]["param_to_ret_vuln"].get(p_i, _PY_VULN_ALL)
                                                        new_char_mask |= env[ca_tok]["char_mask"] & summaries[cf_r]["param_to_ret_char"].get(p_i, _PY_CHAR_ALL)
                                                        taint_atoms |= env[ca_tok]["atoms"]
                                        for sl, swl in summaries[cf_r]["source_to_ret"]:
                                            new_origs.add(("src", sl, swl))
                                            new_vuln_mask |= _PY_VULN_NUMERIC_ONLY if sl in _PY_NUMERIC_SRC_APIS else _PY_VULN_ALL
                                            new_char_mask |= 0 if sl in _PY_NUMERIC_SRC_APIS else _PY_CHAR_ALL
                                        for p_i, fcls, ffld, fln in summaries[cf_r]["param_to_field"]:
                                            if p_i >= sh and (p_i - sh) < len(cargs):
                                                for ca_t in re.findall(r"\b([A-Za-z_$][\w$]*)\b", cargs[p_i - sh]):
                                                    if ca_t in env:
                                                        for ro in env[ca_t]["origins"]:
                                                            if ro[0] == "src":
                                                                tainted_fields[(fcls, ffld)] = (f"{ro[1]} -> {fcls}.{ffld}", fln)

                            if op_plus_eq and vname in env and not env[vname]["const"]:
                                new_origs |= env[vname]["origins"]
                                new_vuln_mask |= env[vname]["vuln_mask"]
                                new_char_mask |= env[vname]["char_mask"]

                            if new_origs and new_vuln_mask == 0 and not is_hof_rhs:
                                new_vuln_mask = _PY_VULN_ALL
                                new_char_mask = _PY_CHAR_ALL

                            # TaintProfile selective coercions & encoders on RHS!
                            m_strict_c = re.search(
                                r"\b(?:(Integer|Long|Short|Byte|Double|Float)\.parse(?:Int|Long|Short|Byte|Double|Float)|(UUID)\.fromString)\s*\(\s*([^)]+)\)|\b([A-Za-z_$][\w$]*)\.to(?:Int|Long)\s*\(\s*\)",
                                rhs_s,
                            )
                            if m_strict_c:
                                has_throw_exit = True
                                keep_vm_c = 0 if m_strict_c.group(2) == "UUID" else _PY_VULN_NUMERIC_ONLY
                                new_vuln_mask &= keep_vm_c
                                new_char_mask = 0
                                dom_arg = (m_strict_c.group(3) or m_strict_c.group(4) or "").strip()
                                if dom_arg in env and not cur_atoms and bb_feasible:
                                    dom_origs = set(env[dom_arg]["origins"])
                                    env[dom_arg] = {**env[dom_arg], "vuln_mask": env[dom_arg]["vuln_mask"] & keep_vm_c, "char_mask": 0}
                                    if dom_origs:
                                        for ek, ev in list(env.items()):
                                            if not ev["const"] and ev["origins"] == dom_origs:
                                                env[ek] = {**ev, "vuln_mask": ev["vuln_mask"] & keep_vm_c, "char_mask": 0}
                            elif re.search(r"\b(?:atoi|atol|atoll|strtol|strtoul|strtoll|parseBoolean)\s*\(", rhs_s):
                                # Non-throwing/truncating conversion: narrow ONLY return value, NEVER original string!
                                new_vuln_mask &= _PY_VULN_NUMERIC_ONLY
                                new_char_mask = 0
                            elif re.search(r"\b(?:URLEncoder|Uri)\.encode\s*\(|\bencodeURIComponent\s*\(", rhs_s):
                                new_vuln_mask &= (_PY_VULN_ALL & ~_PY_VULN_PATH & ~_PY_VULN_WEBVIEW)
                                new_char_mask = 0
                            elif re.search(r"\b(?:md5Hex|sha1Hex|sha256Hex|sha512Hex|encodeHexString|nameUUIDFromBytes)\s*\(", rhs_s):
                                new_vuln_mask = 0
                                new_char_mask = 0
                            elif re.search(r"\b(?:escapeHtml|escapeHtml4|htmlEncode|Jsoup\.clean)\s*\(", rhs_s):
                                new_char_mask &= ~_PY_CHAR_HTML_JS
                            elif re.search(r"\b(?:sqlEscapeString|escapeSql)\s*\(", rhs_s):
                                new_char_mask &= ~_PY_CHAR_SQL_QUOTE
                            elif re.search(r"\bFilenameUtils\.getName\s*\(", rhs_s):
                                new_char_mask &= ~_PY_CHAR_PATH_SEP

                            if re.search(r"\b(?:getCanonicalPath|realpath)\b", rhs_s):
                                new_guards.add("path")
                            if re.search(r"\b(?:escapeshellarg|quote|escapeEcmaScript)\b", rhs_s):
                                new_guards.add("escape")
                            if not bb_feasible:
                                new_origs.clear()
                                new_vuln_mask = 0
                                new_char_mask = 0

                            # Phi join if reassigning an existing variable inside a conditional branch
                            if prev_branch_state is not None and not switch_var_stack:
                                new_str_prefix = _py_lcp(prev_branch_state["str_prefix"], new_str_prefix)
                                new_url_locked = bool(prev_branch_state["url_host_locked"] and new_url_locked)
                                new_intent_locked = bool(prev_branch_state["intent_locked"] and new_intent_locked)
                                new_intent_uri_grant = bool(prev_branch_state["intent_uri_grant"] or new_intent_uri_grant)
                                if not prev_branch_state["const"] and prev_branch_state["origins"]:
                                    new_origs |= prev_branch_state["origins"]
                                    new_vuln_mask |= prev_branch_state["vuln_mask"]
                                    new_char_mask |= prev_branch_state["char_mask"]

                            if new_origs:
                                ever_tainted.add(vname)
                            env[vname] = _new_vstate(
                                new_origs,
                                new_guards,
                                alloc_by=alloc_by,
                                alloc_wraps=alloc_wraps,
                                partial_phi=p_phi,
                                atoms=taint_atoms if new_origs else set(),
                                lo=v_lo,
                                hi=v_hi,
                                has_upper=v_has_up,
                                fn_targets=fn_targs,
                                via_ap=via_ap,
                                vuln_mask=new_vuln_mask,
                                char_mask=new_char_mask,
                                str_prefix=new_str_prefix,
                                url_host_locked=new_url_locked,
                                intent_locked=new_intent_locked,
                                intent_uri_grant=new_intent_uri_grant,
                                intent_target_cls=new_intent_target_cls,
                                intent_extra_slots=new_intent_extra_slots,
                                shadow_ext_calls=new_shadow_ext,
                                closures=new_closures,
                            )
                            if bb_feasible and vname in (f.get("class_fields") or {}) and new_origs:
                                for ro_cf in new_origs:
                                    if ro_cf[0] == "intent_extra":
                                        intent_key_fields_py[(f["class_name"], vname)] = (ro_cf[1], set(new_guards))
                                    elif ro_cf[0] == "src":
                                        tainted_fields[(f["class_name"], vname)] = (f"{ro_cf[1]} -> {f['class_name']}.{vname}", ln)
                                        tainted_field_guards[(f["class_name"], vname)] = set(new_guards)

                    # Bare throwing coercion statement `Integer.parseInt(raw);` / `UUID.fromString(raw);`
                    m_bare_coerce = re.match(
                        r"^(?:(Integer|Long|Short|Byte|Double|Float)\.parse(?:Int|Long|Short|Byte|Double|Float)|(UUID)\.fromString)\s*\(\s*([A-Za-z_$][\w$]*)\s*\)\s*;?$",
                        st,
                    )
                    if m_bare_coerce and bb_feasible:
                        has_throw_exit = True
                        keep_vm_b = 0 if m_bare_coerce.group(2) == "UUID" else _PY_VULN_NUMERIC_ONLY
                        b_arg = m_bare_coerce.group(3)
                        if b_arg in env and not cur_atoms:
                            dom_origs = set(env[b_arg]["origins"])
                            env[b_arg] = {**env[b_arg], "vuln_mask": env[b_arg]["vuln_mask"] & keep_vm_b, "char_mask": 0}
                            for ek, ev in list(env.items()):
                                if not ev["const"] and ev["origins"] == dom_origs:
                                    env[ek] = {**ev, "vuln_mask": ev["vuln_mask"] & keep_vm_b, "char_mask": 0}

                    # Intent component/flag mutators `intent.setClass(...)` / `setComponent(...)` / `setClassName(...)` / `addFlags(...)`
                    m_imut = re.match(r"^([A-Za-z_$][\w$]*)\.(setClass|setClassName|setComponent|setPackage|addFlags|setFlags)\s*\((.+)\)\s*;?$", st)
                    if m_imut and m_imut.group(1) in env and bb_feasible:
                        iv_n, im_api, im_args_s = m_imut.group(1), m_imut.group(2), m_imut.group(3)
                        im_args = _py_split_top_args(im_args_s)
                        if im_api == "setClass":
                            tcls_im = _py_extract_explicit_cls_target(im_args[1]) if len(im_args) >= 2 else ""
                            env[iv_n]["intent_locked"] = bool(tcls_im)
                            if tcls_im:
                                env[iv_n]["intent_target_cls"] = tcls_im
                        elif im_api in {"setClassName", "setComponent", "setPackage"}:
                            all_c = all(_PY_CONST_RE.match(a) for a in im_args)
                            env[iv_n]["intent_locked"] = (im_api == "setClassName" and len(im_args) >= 2 and all_c)
                            if not all_c:
                                for a_im in im_args:
                                    for t_im in re.findall(r"\b([A-Za-z_$][\w$]*)\b", a_im):
                                        if t_im in env and not env[t_im]["const"]:
                                            env[iv_n]["origins"] |= env[t_im]["origins"]
                                            env[iv_n]["vuln_mask"] |= env[t_im]["vuln_mask"]
                                            env[iv_n]["char_mask"] |= env[t_im]["char_mask"]
                        elif im_api in {"addFlags", "setFlags"}:
                            if "FLAG_GRANT_" in im_args_s:
                                env[iv_n]["intent_uri_grant"] = True

                    # 6. Key-sensitive container mutator `m.put("k", val)` / `b.putString("k", val)` / `intent.putExtra(K, val)`
                    m_kput = re.search(r'\b([A-Za-z_$][\w$]*)\.(put|putString|putCharSequence|putInt|putLong|putExtra)\s*\(\s*([^,]+)\s*,\s*(.+)\)\s*;?$', st)
                    if m_kput and "=" not in st.split(m_kput.group(1), 1)[0]:
                        rv_n, papi, k_raw, v_expr = m_kput.group(1), m_kput.group(2), m_kput.group(3).strip(), m_kput.group(4).strip()
                        k_str = _py_norm_lit(k_raw)
                        slot_f = f"key:{k_str}"
                        if _PY_CONST_RE.match(v_expr):
                            local_offsets.pop((rv_n, slot_f), None)
                        elif bb_feasible:
                            vo: set[Any] = set()
                            v_vm = 0
                            v_cm = 0
                            if _PY_SRC_API_RE.search(v_expr):
                                slbl_p = _PY_SRC_API_RE.search(v_expr).group(1)
                                vo.add(("src", slbl_p, ln))
                                v_vm |= _PY_VULN_NUMERIC_ONLY if slbl_p in _PY_NUMERIC_SRC_APIS else _PY_VULN_ALL
                                v_cm |= 0 if slbl_p in _PY_NUMERIC_SRC_APIS else _PY_CHAR_ALL
                            for t in re.findall(r"\b([A-Za-z_$][\w$]*)\b", v_expr):
                                if t in env and not env[t]["const"]:
                                    vo |= env[t]["origins"]
                                    v_vm |= env[t]["vuln_mask"]
                                    v_cm |= env[t]["char_mask"]
                            if vo:
                                local_offsets.setdefault((rv_n, slot_f), set()).update(vo)
                                if rv_n in env:
                                    for bo in env[rv_n]["origins"]:
                                        if bo[0] == "param":
                                            for ro in vo:
                                                if ro[0] == "param":
                                                    s_p2off.append((ro[1], bo[1], slot_f, ln))
                                if papi == "putExtra" and rv_n in env:
                                    res_ek_p = _resolve_extra_key_py(f["class_name"], k_raw, known_consts)
                                    if res_ek_p:
                                        v_g_p: set[str] = set()
                                        v_hl_p = False
                                        for t_p in re.findall(r"\b([A-Za-z_$][\w$]*)\b", v_expr):
                                            if t_p in env and not env[t_p]["const"]:
                                                v_g_p |= env[t_p]["guards"]
                                                v_hl_p = v_hl_p or env[t_p]["url_host_locked"]
                                        env[rv_n]["intent_extra_slots"][res_ek_p] = {
                                            "origins": set(vo),
                                            "guards": v_g_p,
                                            "vuln_mask": v_vm or _PY_VULN_ALL,
                                            "char_mask": v_cm or _PY_CHAR_ALL,
                                            "url_host_locked": v_hl_p,
                                        }
                                    if not env[rv_n]["intent_locked"] or env[rv_n]["intent_uri_grant"]:
                                        env[rv_n]["origins"] |= vo
                                        env[rv_n]["vuln_mask"] |= v_vm or _PY_VULN_ALL
                                        env[rv_n]["char_mask"] |= v_cm or _PY_CHAR_ALL
                                        ever_tainted.add(rv_n)
                        _pop_inline()
                        continue

                    # Mutator `sb.append(x)` / `intent.setData(x)`
                    m_app = re.search(r"\b([A-Za-z_$][\w$]*)\.(append|setData|setDataAndType)\s*\((.+)\)", st)
                    if m_app and m_app.group(1) in env and bb_feasible:
                        rv_n, m_api_a, m_arg_a = m_app.group(1), m_app.group(2), m_app.group(3)
                        for t in re.findall(r"\b([A-Za-z_$][\w$]*)\b", m_arg_a):
                            if t in env and t != rv_n and not env[t]["const"]:
                                if m_api_a != "append" and env[rv_n]["intent_locked"] and not env[rv_n]["intent_uri_grant"]:
                                    continue
                                env[rv_n]["origins"] |= env[t]["origins"]
                                env[rv_n]["vuln_mask"] |= env[t]["vuln_mask"]
                                env[rv_n]["char_mask"] |= env[t]["char_mask"]
                                if env[rv_n]["origins"]:
                                    ever_tainted.add(rv_n)

                    # 7. Indirect C/IDA function-pointer / struct-offset call `(*fp)(arg)` or `(*(void (**)(...))(ops + 16))(arg)`
                    indirect_targets_line: list[tuple[int, list[str]]] = []
                    if f["lang"] != "java" and st.startswith("(") and ")(" in st:
                        # Find split between `(<callee_expr>)` and `(<args>)`
                        d_p = 0
                        split_idx = -1
                        for idx_ch, ch in enumerate(st):
                            if ch == "(":
                                d_p += 1
                            elif ch == ")":
                                d_p -= 1
                                if d_p == 0:
                                    split_idx = idx_ch
                                    break
                        if split_idx != -1:
                            callee_e = st[1:split_idx].strip()
                            rest_args = st[split_idx + 1 :].rstrip(";").strip()
                            if rest_args.startswith("(") and rest_args.endswith(")"):
                                i_args = _py_split_top_args(rest_args[1:-1])
                                off_ic = _py_parse_ida_nested_offset(callee_e)
                                if off_ic is not None:
                                    for tfid in local_offset_fns.get(off_ic, set()):
                                        indirect_targets_line.append((tfid, i_args))
                                else:
                                    ic_clean = callee_e.lstrip("*").strip().strip("()")
                                    if ic_clean in env:
                                        for tfid in env[ic_clean]["fn_targets"]:
                                            indirect_targets_line.append((tfid, i_args))

                    # 8. Check direct, 0-CFA, function-pointer, & multi-hop calls on this line
                    call_sites_on_line: list[tuple[bool, str, str, list[str], list[tuple[int, bool]]]] = []
                    for tfid_ic, i_args in indirect_targets_line:
                        call_sites_on_line.append((False, "", "<indirect>", i_args, [(tfid_ic, False)]))

                    for uc_cls, uc_meth, u_args, u_lhs in upcalls_by_line_f.get(ln, ()):
                        u_resolved = resolve_callees_py(fid, f"__JNI_UPCALL__:{uc_cls}", uc_meth, False)
                        call_sites_on_line.append((False, f"__JNI_UPCALL__:{uc_cls}", uc_meth, u_args, u_resolved))
                        if u_lhs and u_resolved:
                            for jfid_r, _ in u_resolved:
                                if 0 in summaries[jfid_r]["param_to_ret"] and u_args:
                                    for ut in re.findall(r"\b([A-Za-z_]\w*)\b", u_args[0]):
                                        if ut in env and not env[ut]["const"]:
                                            env[u_lhs] = dict(env[ut])

                    for cm_c in call_tok_re.finditer(st):
                        is_c = bool(cm_c.group(1))
                        cname_c = cm_c.group(1) if is_c else (cm_c.group(3) or "")
                        if cname_c in {"if", "for", "while", "switch", "return", "sizeof", "LODWORD"}:
                            continue
                        lp_i = st.find("(", cm_c.start())
                        rp_i = _py_find_matching_paren(st, lp_i)
                        cargs = _py_split_top_args(st[lp_i + 1 : rp_i]) if (lp_i != -1 and rp_i > lp_i) else []
                        raw_recv = cm_c.group(2) or ""
                        if not is_c and raw_recv == "INSTANCE" and cm_c.start() > 1 and st[cm_c.start() - 1] == ".":
                            pref_inst = st[: cm_c.start() - 1].strip()
                            m_oi = re.search(r"([A-Za-z_$][\w$]*)$", pref_inst)
                            if m_oi:
                                raw_recv = m_oi.group(1)
                        elif not is_c and not raw_recv and cm_c.start() > 0 and st[cm_c.start() - 1] == ".":
                            raw_recv = st[: cm_c.start() - 1].strip()
                        recv_c = cm_c.group(1) if is_c else (
                            _infer_recv_hint_py(f, raw_recv, local_types) if f["lang"] == "java" else local_types.get(raw_recv, raw_recv)
                        )
                        resolved = resolve_callees_py(fid, recv_c, "<init>" if is_c else cname_c, is_c)
                        if f["lang"] != "java" and not resolved:
                            if not raw_recv and cname_c in env and env[cname_c]["fn_targets"]:
                                resolved = [(tf, False) for tf in env[cname_c]["fn_targets"]]
                            elif raw_recv and (raw_recv, cname_c) in local_offset_fns:
                                resolved = [(tf, False) for tf in local_offset_fns[(raw_recv, cname_c)]]
                        call_sites_on_line.append((is_c, recv_c, cname_c, cargs, resolved))

                    # Helper to resolve closure bindings from an argument expression
                    def _resolve_arg_closures(expr_c: str) -> list[tuple[int, dict[str, dict[str, Any]]]]:
                        out_cb: list[tuple[int, dict[str, dict[str, Any]]]] = []
                        for m_cl_a in re.finditer(r"__mk_closure__\((\d+)\)", expr_c):
                            cid_a = int(m_cl_a.group(1))
                            if 0 <= cid_a < len(funcs):
                                cap_a = {
                                    cv: dict(env[cv])
                                    for cv in (funcs[cid_a].get("captured_vars") or ())
                                    if cv in env and not env[cv]["const"] and env[cv]["origins"]
                                }
                                out_cb.append((cid_a, cap_a))
                        for m_mr_a in re.finditer(r'__mk_mref__\("([^"]+)",\s*"([^"]+)"\)', expr_c):
                            ml, mf = m_mr_a.group(1), m_mr_a.group(2)
                            mh = ml if mf == "<init>" else _infer_recv_hint_py(f, ml, local_types)
                            for tid_a, _ in resolve_callees_py(fid, mh, mf, mf == "<init>"):
                                out_cb.append((tid_a, {}))
                        ec_t = expr_c.strip()
                        if ec_t in env and env[ec_t]["closures"]:
                            out_cb.extend(env[ec_t]["closures"])
                        return out_cb

                    def _emit_finding_for_sink(
                        entry_fn: dict[str, Any],
                        sink_fid_i: int,
                        skind_i: str,
                        ssig_i: str,
                        sline_i: int,
                        hops_i: int,
                        cj_i: bool,
                        via_f_i: str | None,
                        gnote_i: str,
                        vkind_i: str,
                        wchain_i: list[dict[str, Any]],
                    ) -> None:
                        sfn_i = funcs[sink_fid_i]
                        ep = sfn_i.get("enclosing_parent")
                        findings.append(
                            {
                                "violation_kind": vkind_i,
                                "sink_kind": skind_i,
                                "sink_signal": ssig_i,
                                "entry_symbol": entry_fn["symbol"],
                                "entry_class": entry_fn["class_name"],
                                "entry_method": entry_fn["method_name"],
                                "entry_rel_path": entry_fn["rel_path"],
                                "entry_start_line": entry_fn["start_line"],
                                "entry_end_line": entry_fn["end_line"],
                                "entry_language": entry_fn["lang"],
                                "sink_symbol": ep[0] if ep else sfn_i["symbol"],
                                "sink_class": sfn_i["class_name"],
                                "sink_method": ep[1] if ep else sfn_i["method_name"],
                                "sink_rel_path": sfn_i["rel_path"],
                                "sink_start_line": ep[2] if ep else sfn_i["start_line"],
                                "sink_end_line": ep[3] if ep else sfn_i["end_line"],
                                "sink_line": sline_i,
                                "sink_language": sfn_i["lang"],
                                "hop_count": hops_i,
                                "crosses_jni": cj_i,
                                "via_field_or_offset": via_f_i,
                                "guard_note": gnote_i,
                                "witness_chain": wchain_i,
                            }
                        )

                    for is_c, _recv_c, cname_c, cargs, resolved_targets in call_sites_on_line:
                        # Handle closure invocations: direct SAM (`cb.accept(x)`), async executors (`submit`, `execute`, `post`, `runOnUiThread`, `Thread`), collection HOFs (`forEach`, `ifPresent`, `map`, `also`, `let`)
                        invoked_cbs: list[tuple[int, dict[str, dict[str, Any]], list[dict[str, Any]]]] = []
                        if not is_c and cname_c in {"accept", "apply", "run", "call", "test", "onClick", "invoke", "onSuccess", "onResult"}:
                            # Find raw receiver token before `.cname_c(`
                            m_sam_r = re.search(rf"\b([A-Za-z_$][\w$]*)\s*\.\s*{re.escape(cname_c)}\s*\(", st)
                            sam_rv = m_sam_r.group(1) if m_sam_r else ""
                            if sam_rv in param_idx_by_name and bb_feasible:
                                cb_pidx = param_idx_by_name[sam_rv]
                                arg_srcs_cb = []
                                for ca_s in cargs:
                                    ca_t = ca_s.strip()
                                    if ca_t in param_idx_by_name:
                                        arg_srcs_cb.append(("param", param_idx_by_name[ca_t]))
                                    elif ca_t in env and env[ca_t]["origins"]:
                                        arg_srcs_cb.extend(list(env[ca_t]["origins"]))
                                is_ret_sam = st.startswith("return ") or cname_c in {"apply", "get", "call"}
                                if not any(e["cb_param"] == cb_pidx for e in s_cb_effects):
                                    s_cb_effects.append({"cb_param": cb_pidx, "arg_sources": arg_srcs_cb, "flows_to_ret": is_ret_sam})
                            if sam_rv in env and env[sam_rv]["closures"]:
                                synth_a = []
                                for ca_s in cargs:
                                    ca_t = ca_s.strip()
                                    synth_a.append(dict(env[ca_t]) if ca_t in env else _new_vstate(const=bool(_PY_CONST_RE.match(ca_t))))
                                for cb_fid_i, cap_i in env[sam_rv]["closures"]:
                                    invoked_cbs.append((cb_fid_i, cap_i, synth_a))
                        elif (not is_c and cname_c in {"execute", "submit", "post", "postDelayed", "runOnUiThread", "runAsync", "supplyAsync"}) or (is_c and cname_c == "Thread"):
                            if cargs:
                                for cb_fid_i, cap_i in _resolve_arg_closures(cargs[0]):
                                    invoked_cbs.append((cb_fid_i, cap_i, []))
                        elif not is_c and cname_c in {"forEach", "ifPresent", "map", "flatMap", "also", "let", "subscribe", "doOnNext", "doOnSuccess"} and cargs:
                            # Receiver before `.forEach(` provides arg 0
                            pos_fe = st.find(f".{cname_c}(")
                            fe_pref = st[:pos_fe] if pos_fe != -1 else st
                            fe_vs = [env[t] for t in re.findall(r"\b([A-Za-z_$][\w$]*)\b", fe_pref) if t in env and not env[t]["const"] and env[t]["origins"]]
                            arg0_st = dict(fe_vs[0]) if fe_vs else _new_vstate()
                            for cb_fid_i, cap_i in _resolve_arg_closures(cargs[0]):
                                invoked_cbs.append((cb_fid_i, cap_i, [arg0_st]))

                        # Also expand user-defined HOF `callback_effects` on `resolved_targets`!
                        for cf_hof, is_j_hof in resolved_targets:
                            sh_hof = 2 if is_j_hof else 0
                            for cbe in summaries[cf_hof]["callback_effects"]:
                                cbp = cbe["cb_param"] - sh_hof
                                if 0 <= cbp < len(cargs):
                                    synth_u = []
                                    for asrc in cbe["arg_sources"]:
                                        if asrc[0] == "param" and 0 <= (asrc[1] - sh_hof) < len(cargs):
                                            ca_u = cargs[asrc[1] - sh_hof].strip()
                                            if ca_u in env:
                                                synth_u.append(dict(env[ca_u]))
                                            else:
                                                u_origs = set()
                                                u_vm, u_cm = 0, 0
                                                for ut in re.findall(r"\b([A-Za-z_$][\w$]*)\b", ca_u):
                                                    if ut in env and not env[ut]["const"] and env[ut]["origins"]:
                                                        u_origs |= env[ut]["origins"]
                                                        u_vm |= env[ut]["vuln_mask"]
                                                        u_cm |= env[ut]["char_mask"]
                                                synth_u.append(_new_vstate(u_origs, vuln_mask=u_vm or _PY_VULN_ALL, char_mask=u_cm or _PY_CHAR_ALL))
                                        elif asrc[0] == "src":
                                            synth_u.append(_new_vstate({asrc}))
                                    for cb_fid_u, cap_u in _resolve_arg_closures(cargs[cbp]):
                                        invoked_cbs.append((cb_fid_u, cap_u, synth_u))

                        if invoked_cbs and bb_feasible:
                            for cb_fid_i, cap_i, cb_args_i in invoked_cbs:
                                cbsum_i = summaries[cb_fid_i]
                                for ik_cb_p in cbsum_i["intent_key_to_sinks"]:
                                    if ik_cb_p["hops"] + 1 < max_hops and not any(x["extra_key"] == ik_cb_p["extra_key"] and x["sink_kind"] == ik_cb_p["sink_kind"] for x in s_ik2sinks):
                                        step_ik_cb = {"symbol": funcs[cb_fid_i]["symbol"], "rel_path": f["rel_path"], "line": ln, "role": "closure_call_hop", "detail": f"spawns closure `{funcs[cb_fid_i]['symbol']}`"}
                                        s_ik2sinks.append({**ik_cb_p, "hops": ik_cb_p["hops"] + 1, "steps": [step_ik_cb, *ik_cb_p["steps"]]})
                                # Throwing validator guards inside invoked callback (`runWithValidator(x, Validator::checkPath)`)
                                for p_ig, gm_cb in cbsum_i["normal_exit_param_guards"].items():
                                    if p_ig < len(cb_args_i) and gm_cb and not cur_atoms:
                                        origs_m = cb_args_i[p_ig]["origins"]
                                        if origs_m:
                                            verified_fn_guards |= gm_cb
                                            for ek, ev in list(env.items()):
                                                if not ev["const"] and ev["origins"] == origs_m:
                                                    env[ek] = {**ev, "guards": set(ev["guards"]) | gm_cb}
                                # 1) Parameter -> sink inside closure/method-ref
                                for ps_cb in cbsum_i["param_to_sinks"]:
                                    if ps_cb["param_idx"] >= len(cb_args_i) or ps_cb["hops"] + 1 >= max_hops:
                                        continue
                                    ast_cb = cb_args_i[ps_cb["param_idx"]]
                                    if ast_cb["const"] or not ast_cb["origins"]:
                                        continue
                                    any_sink = True
                                    any_tainted_sink = True
                                    if _py_is_sink_blocked_by_profile_or_lock(
                                        ast_cb["vuln_mask"],
                                        ast_cb["char_mask"],
                                        ast_cb["url_host_locked"],
                                        ast_cb["intent_locked"],
                                        ast_cb["intent_uri_grant"],
                                        ps_cb["sink_kind"],
                                        ps_cb.get("sink_api", ""),
                                    ):
                                        if ps_cb["sink_kind"] != "intent_redirect":
                                            pending_selective_guards.add({"path_file_io": "path", "web_view_load": "host"}.get(ps_cb["sink_kind"], "escape"))
                                        continue
                                    if ast_cb["guards"] & _py_req_guards_set(ps_cb["sink_kind"]):
                                        continue
                                    saw_unguarded_taint_sink = True
                                    step_cb = {"symbol": funcs[cb_fid_i]["symbol"], "rel_path": f["rel_path"], "line": ln, "role": "closure_call_hop", "detail": f"invokes closure `{funcs[cb_fid_i]['symbol']}`"}
                                    for o in ast_cb["origins"]:
                                        if o[0] == "param":
                                            s_p2sinks.append({**ps_cb, "param_idx": o[1], "hops": ps_cb["hops"] + 1, "steps": [step_cb, *ps_cb["steps"]]})
                                        elif o[0] == "intent_extra":
                                            s_ik2sinks.append({**ps_cb, "extra_key": o[1], "guards": set(ast_cb["guards"]), "hops": ps_cb["hops"] + 1, "steps": [step_cb, *ps_cb["steps"]]})
                                        elif o[0] == "cap":
                                            s_cap2sinks.append({**ps_cb, "cap_var": o[1], "hops": ps_cb["hops"] + 1, "steps": [step_cb, *ps_cb["steps"]]})
                                        elif o[0] == "src" and sweep == 1:
                                            _emit_finding_for_sink(
                                                f, ps_cb["sink_fid"], ps_cb["sink_kind"], ps_cb["sink_sig"], ps_cb["sink_line"],
                                                ps_cb["hops"] + 1, ps_cb["crosses_jni"], None, "unguarded_ssa_taint_path",
                                                "ir_ssa_multihop_taint_to_sink",
                                                [{"symbol": f["symbol"], "rel_path": f["rel_path"], "line": o[2], "role": "entry_source", "detail": o[1]}, step_cb, *ps_cb["steps"]],
                                            )
                                # 2) Captured lexical upvalue -> sink inside closure (`executor.submit(() -> exec(cmd))`)
                                for cs_cb in cbsum_i["captured_to_sinks"]:
                                    cap_vname = cs_cb["cap_var"]
                                    if cap_vname not in cap_i or cs_cb["hops"] + 1 >= max_hops:
                                        continue
                                    cst = cap_i[cap_vname]
                                    if cst["const"] or not cst["origins"]:
                                        continue
                                    any_sink = True
                                    any_tainted_sink = True
                                    if _py_is_sink_blocked_by_profile_or_lock(
                                        cst["vuln_mask"],
                                        cst["char_mask"],
                                        cst["url_host_locked"],
                                        cst["intent_locked"],
                                        cst["intent_uri_grant"],
                                        cs_cb["sink_kind"],
                                        cs_cb.get("sink_api", ""),
                                    ):
                                        if cs_cb["sink_kind"] != "intent_redirect":
                                            pending_selective_guards.add({"path_file_io": "path", "web_view_load": "host"}.get(cs_cb["sink_kind"], "escape"))
                                        continue
                                    if cst["guards"] & _py_req_guards_set(cs_cb["sink_kind"]):
                                        continue
                                    saw_unguarded_taint_sink = True
                                    step_cap = {"symbol": funcs[cb_fid_i]["symbol"], "rel_path": f["rel_path"], "line": ln, "role": "closure_capture_hop", "detail": f"captures `{cap_vname}` into `{funcs[cb_fid_i]['symbol']}`"}
                                    for o in cst["origins"]:
                                        if o[0] == "param":
                                            s_p2sinks.append({**cs_cb, "param_idx": o[1], "hops": cs_cb["hops"] + 1, "steps": [step_cap, *cs_cb["steps"]]})
                                        elif o[0] == "intent_extra":
                                            s_ik2sinks.append({**cs_cb, "extra_key": o[1], "guards": set(cst["guards"]), "hops": cs_cb["hops"] + 1, "steps": [step_cap, *cs_cb["steps"]]})
                                        elif o[0] == "cap":
                                            s_cap2sinks.append({**cs_cb, "cap_var": o[1], "hops": cs_cb["hops"] + 1, "steps": [step_cap, *cs_cb["steps"]]})
                                        elif o[0] == "src" and sweep == 1:
                                            _emit_finding_for_sink(
                                                f, cs_cb["sink_fid"], cs_cb["sink_kind"], cs_cb["sink_sig"], cs_cb["sink_line"],
                                                cs_cb["hops"] + 1, False, None, "unguarded_ssa_taint_path",
                                                "ir_ssa_multihop_taint_to_sink",
                                                [{"symbol": f["symbol"], "rel_path": f["rel_path"], "line": o[2], "role": "entry_source", "detail": o[1]}, step_cap, *cs_cb["steps"]],
                                            )

                        # Third-party external summary contracts ("sink" / "validator") on unresolved calls
                        if not resolved_targets and not invoked_cbs and not is_c:
                            ext_hit_c = _lookup_ext_summary_py(f, _recv_c, cname_c)
                            if ext_hit_c is not None and bb_feasible:
                                ext_k_c, ext_sp_c = ext_hit_c
                                role_c = str(ext_sp_c.get("role") or "")
                                g_ext_c = {str(g) for g in (ext_sp_c.get("guards") or ()) if g}
                                if role_c == "validator" and g_ext_c:
                                    if not cur_atoms and not saw_unguarded_taint_sink:
                                        verified_fn_guards |= g_ext_c
                                    for ca_v in cargs:
                                        for tv_v in re.findall(r"\b([A-Za-z_$][\w$]*)\b", ca_v):
                                            if tv_v in env and not env[tv_v]["const"]:
                                                vo_v = set(env[tv_v]["origins"])
                                                env[tv_v] = {**env[tv_v], "guards": set(env[tv_v]["guards"]) | g_ext_c}
                                                if vo_v and not cur_atoms:
                                                    for ek_v, ev_v in list(env.items()):
                                                        if not ev_v["const"] and ev_v["origins"] == vo_v:
                                                            env[ek_v] = {**ev_v, "guards": set(ev_v["guards"]) | g_ext_c}
                                    if sweep == 1:
                                        boundary_contracts_py.append(
                                            {
                                                "contract_kind": "external_library_summary",
                                                "source_symbol": f["symbol"],
                                                "target_symbol": ext_k_c,
                                                "channel_keys": ["arg0"],
                                                "taint_profile": "validated",
                                                "guards_applied": sorted(g_ext_c),
                                                "status": "guarded_by_contract",
                                            }
                                        )
                                elif role_c == "sink":
                                    sk_name_e = str(ext_sp_c.get("sink_kind") or "")
                                    s_arg_e = int(ext_sp_c.get("sink_arg") or 0)
                                    if sk_name_e in _PY_SINK_KIND_SIG and s_arg_e < len(cargs):
                                        sk_e, ssig_e = _PY_SINK_KIND_SIG[sk_name_e]
                                        req_gs_e = _py_req_guards_set(sk_e)
                                        eo_s: set[Any] = set()
                                        eg_s: set[str] = set()
                                        evm_s, ecm_s, ehl_s = 0, 0, False
                                        for tk_e in re.findall(r"\b([A-Za-z_$][\w$]*)\b", cargs[s_arg_e]):
                                            if tk_e in env and not env[tk_e]["const"] and env[tk_e]["origins"]:
                                                eo_s |= env[tk_e]["origins"]
                                                eg_s |= env[tk_e]["guards"]
                                                evm_s |= env[tk_e]["vuln_mask"]
                                                ecm_s |= env[tk_e]["char_mask"]
                                                ehl_s = ehl_s or env[tk_e]["url_host_locked"]
                                        if eo_s and not (eg_s & req_gs_e) and not _py_is_sink_blocked_by_profile_or_lock(evm_s, ecm_s, ehl_s, False, False, sk_e, ext_k_c):
                                            if sweep == 1:
                                                boundary_contracts_py.append(
                                                    {
                                                        "contract_kind": "external_library_summary",
                                                        "source_symbol": f["symbol"],
                                                        "target_symbol": ext_k_c,
                                                        "channel_keys": [f"arg{s_arg_e}"],
                                                        "taint_profile": _py_describe_taint_profile(evm_s, ecm_s, ehl_s),
                                                        "guards_applied": [],
                                                        "status": "violated",
                                                    }
                                                )
                                                for o_e in eo_s:
                                                    if o_e[0] == "src":
                                                        _emit_finding_for_sink(
                                                            f, fid, sk_e, ssig_e, ln, 1, False, None, "external_summary_sink",
                                                            "ir_ssa_multihop_taint_to_sink",
                                                            [
                                                                {"symbol": f["symbol"], "rel_path": f["rel_path"], "line": o_e[2], "role": "entry_source", "detail": o_e[1]},
                                                                {"symbol": ext_k_c, "rel_path": f["rel_path"], "line": ln, "role": "external_library_sink", "detail": f"external summary sink `{ext_k_c}`"},
                                                            ],
                                                        )

                        is_libsu_shell = (
                            not is_c
                            and cname_c in {"su", "sh", "cmd"}
                            and _recv_c.lstrip("_").rsplit(".", 1)[-1] == "Shell"
                        )
                        if cname_c in {"sprintf", "snprintf"} and len(cargs) >= 3 and bb_feasible:
                            dst_sp = cargs[0].strip()
                            src_idx_sp = 3 if cname_c == "snprintf" and len(cargs) >= 4 else 2
                            if dst_sp in env:
                                sp_o: set[Any] = set()
                                sp_vm, sp_cm = 0, 0
                                sp_g: set[str] = {"upper"} if cname_c == "snprintf" else set()
                                for ca_sp in cargs[src_idx_sp:]:
                                    for tk_sp in re.findall(r"\b([A-Za-z_]\w*)\b", ca_sp):
                                        if tk_sp in env and not env[tk_sp]["const"] and env[tk_sp]["origins"]:
                                            sp_o |= env[tk_sp]["origins"]
                                            sp_vm |= env[tk_sp]["vuln_mask"]
                                            sp_cm |= env[tk_sp]["char_mask"]
                                            sp_g |= env[tk_sp]["guards"]
                                if sp_o:
                                    env[dst_sp] = _new_vstate(sp_o, sp_g, vuln_mask=sp_vm, char_mask=sp_cm)

                        if cname_c in sink_map or is_libsu_shell:
                            any_sink = True
                            skind, ssig = ("command_exec", "command_exec") if is_libsu_shell else sink_map[cname_c]
                            if cname_c == "ProcessBuilder" and len(cargs) >= 2:
                                cand_t_indices = list(range(len(cargs))) if _PY_SHELL_LIT_RE.match(cargs[0]) else [0]
                            elif cname_c == "ProcessBuilder":
                                cand_t_indices = list(range(len(cargs)))
                            else:
                                _single_t = (
                                    2
                                    if skind == "mem_copy_length"
                                    else (1 if cname_c in {"strcpy", "sqlite3_exec", "loadDataWithBaseURL"} else (2 if cname_c == "sprintf" else 0))
                                )
                                cand_t_indices = [_single_t] if _single_t < len(cargs) else []
                            for t_idx in cand_t_indices:
                                targ_expr = cargs[t_idx]
                                t_origs: set[Any] = set()
                                t_guards: set[str] = set()
                                p_phi = False
                                t_atoms: set[tuple[str, bool, str]] = set()
                                has_any_t_var = False
                                t_has_up = False
                                t_hi = 1 << 62
                                t_lo = -(1 << 62)
                                via_ap_sink: str | None = None
                                t_vuln_mask = 0
                                t_char_mask = 0
                                t_url_locked = False
                                t_intent_locked = bool(
                                    re.search(r"\bIntent\s*\([^;\n]*(?:\.class\b|::class\.java\b)", targ_expr)
                                    or re.search(r"\.setClass\s*\([^;\n]*(?:\.class\b|::class\.java\b)", targ_expr)
                                )
                                t_intent_uri_grant = "FLAG_GRANT_" in targ_expr
                                m_t_lead = re.match(r'^\s*"([^"]+)"', targ_expr)
                                if m_t_lead and _py_is_locked_http_url_prefix(m_t_lead.group(1)):
                                    t_url_locked = True
                                else:
                                    lead_t_v = targ_expr.split("+", 1)[0].strip()
                                    if lead_t_v in env and env[lead_t_v]["url_host_locked"]:
                                        t_url_locked = True

                                # Inline key/index read inside sink argument (`exec(m.get("payload"))`, `exec(arr[0])`)
                                m_in_k = re.match(r'^([A-Za-z_$][\w$]*)\.(get|getOrDefault|getString|optString|getStringExtra)\s*\(\s*"([^"]+)"\s*\)$', targ_expr)
                                m_in_a = re.match(r'^([A-Za-z_$][\w$]*)\s*\[\s*(\d+|"[^"]+")\s*\]$', targ_expr)
                                off_in_p = _py_parse_ida_nested_offset(targ_expr)
                                if m_in_k and (not m_in_k.group(2).endswith("Extra") or m_in_k.group(1) in local_constructed):
                                    via_ap_sink = f"key:{m_in_k.group(3)}"
                                    t_origs |= local_offsets.get((m_in_k.group(1), via_ap_sink), set())
                                    t_vuln_mask = _PY_VULN_ALL
                                    t_char_mask = _PY_CHAR_ALL
                                    if m_in_k.group(1) in env:
                                        for bo in env[m_in_k.group(1)]["origins"]:
                                            if bo[0] == "param":
                                                t_origs.add(("offset", bo[1], via_ap_sink))
                                elif m_in_a:
                                    via_ap_sink = f"idx:{_py_norm_lit(m_in_a.group(2))}"
                                    t_origs |= local_offsets.get((m_in_a.group(1), via_ap_sink), set())
                                    t_vuln_mask = _PY_VULN_ALL
                                    t_char_mask = _PY_CHAR_ALL
                                elif off_in_p is not None:
                                    b_in, o_in = off_in_p
                                    if b_in in var_access_path:
                                        r_v, p_ap = var_access_path[b_in]
                                        if p_ap.count(".") < 2:
                                            b_in, o_in = r_v, f"{p_ap}.{o_in}"
                                    via_ap_sink = o_in
                                    t_origs |= local_offsets.get((b_in, o_in), set())
                                    t_vuln_mask = _PY_VULN_ALL
                                    t_char_mask = _PY_CHAR_ALL
                                    if b_in in env:
                                        for bo in env[b_in]["origins"]:
                                            if bo[0] == "param":
                                                t_origs.add(("offset", bo[1], o_in))
                                else:
                                    t_target_cls = _py_extract_explicit_cls_target(targ_expr)
                                    t_extra_slots: dict[str, dict[str, Any]] = {}
                                    t_shadow_ext: set[tuple[str, str, str, int]] = set()
                                    # Also check inline factory call inside sink arg e.g. `startActivity(InternalWebViewActivity.newIntent(this, uri))`
                                    pc_t = _py_parse_top_call(targ_expr)
                                    if pc_t is not None:
                                        tr_r, tm_r, t_cargs = pc_t
                                        th_r = _infer_recv_hint_py(f, tr_r, local_types) if f["lang"] == "java" else tr_r
                                        tcands = resolve_callees_py(fid, th_r, tm_r, False)
                                        if tcands and all(summaries[cf_t]["ret_intent_locked"] for cf_t, _ in tcands):
                                            t_intent_locked = True
                                        if tcands and any(summaries[cf_t]["ret_intent_uri_grant"] for cf_t, _ in tcands):
                                            t_intent_uri_grant = True
                                        if tcands and all(summaries[cf_t]["ret_url_host_locked"] for cf_t, _ in tcands):
                                            t_url_locked = True
                                        for cf_t, _ in tcands:
                                            if summaries[cf_t]["ret_intent_target_cls"]:
                                                t_target_cls = summaries[cf_t]["ret_intent_target_cls"]
                                            for sk_ft, slot_ft in summaries[cf_t]["ret_intent_extra_slots"].items():
                                                for o_ft in slot_ft["origins"]:
                                                    if o_ft[0] == "param" and o_ft[1] < len(t_cargs):
                                                        ca_ft = t_cargs[o_ft[1]]
                                                        ft_o: set[Any] = set()
                                                        ft_g: set[str] = set(slot_ft["guards"])
                                                        ft_vm, ft_cm, ft_hl = 0, 0, bool(slot_ft["url_host_locked"])
                                                        for tk_ft in re.findall(r"\b([A-Za-z_$][\w$]*)\b", ca_ft):
                                                            if tk_ft in env and not env[tk_ft]["const"] and env[tk_ft]["origins"]:
                                                                ft_o |= env[tk_ft]["origins"]
                                                                ft_g |= env[tk_ft]["guards"]
                                                                ft_vm |= env[tk_ft]["vuln_mask"] & slot_ft["vuln_mask"]
                                                                ft_cm |= env[tk_ft]["char_mask"] & slot_ft["char_mask"]
                                                                ft_hl = ft_hl or env[tk_ft]["url_host_locked"]
                                                        if ft_o:
                                                            t_extra_slots[sk_ft] = {
                                                                "origins": ft_o,
                                                                "guards": ft_g,
                                                                "vuln_mask": ft_vm,
                                                                "char_mask": ft_cm,
                                                                "url_host_locked": ft_hl,
                                                            }
                                    for t in re.findall(r"\b([A-Za-z_$][\w$]*)\b", targ_expr):
                                        if t in env:
                                            if env[t]["intent_locked"] and targ_expr.strip() == t:
                                                t_intent_locked = True
                                            if env[t].get("intent_target_cls") and not t_target_cls:
                                                t_target_cls = env[t]["intent_target_cls"]
                                            if env[t].get("intent_extra_slots"):
                                                t_extra_slots.update(env[t]["intent_extra_slots"])
                                            t_shadow_ext |= env[t].get("shadow_ext_calls", set())
                                            if env[t]["intent_uri_grant"]:
                                                t_intent_uri_grant = True
                                            if not env[t]["const"] and env[t]["origins"]:
                                                t_origs |= env[t]["origins"]
                                                t_guards |= env[t]["guards"]
                                                t_vuln_mask |= env[t]["vuln_mask"]
                                                t_char_mask |= env[t]["char_mask"]
                                                p_phi |= env[t]["partial_phi"]
                                                if env[t]["has_upper"]:
                                                    t_has_up = True
                                                    t_hi = env[t]["hi"]
                                                    t_lo = env[t]["lo"]
                                                if env[t].get("via_ap") and via_ap_sink is None:
                                                    via_ap_sink = env[t]["via_ap"]
                                                if not has_any_t_var:
                                                    t_atoms = set(env[t]["atoms"])
                                                    has_any_t_var = True
                                                else:
                                                    t_atoms &= env[t]["atoms"]
                                    # Inline encoder/coercion inside sink argument (`loadData(Html.escapeHtml(x), ...)`)
                                    if re.search(r"\b(?:Integer|Long|Short|Byte|Double|Float)\.parse(?:Int|Long|Short|Byte|Double|Float)\s*\(|\.to(?:Int|Long)\s*\(\s*\)|\b(?:atoi|atol|atoll|strtol|strtoul|strtoll|parseBoolean)\s*\(", targ_expr):
                                        t_vuln_mask &= _PY_VULN_NUMERIC_ONLY
                                        t_char_mask = 0
                                    elif "UUID.fromString(" in targ_expr:
                                        t_vuln_mask = 0
                                        t_char_mask = 0
                                    elif re.search(r"\b(?:URLEncoder|Uri)\.encode\s*\(|\bencodeURIComponent\s*\(", targ_expr):
                                        t_vuln_mask &= (_PY_VULN_ALL & ~_PY_VULN_PATH & ~_PY_VULN_WEBVIEW)
                                        t_char_mask = 0
                                    elif re.search(r"\b(?:escapeHtml|escapeHtml4|htmlEncode)\s*\(", targ_expr):
                                        t_char_mask &= ~_PY_CHAR_HTML_JS

                                if t_origs and (not bb_feasible or not _py_atoms_compatible(t_atoms, cur_atoms)):
                                    saw_infeasible_sink = True
                                    continue

                                override_vkind: str | None = None
                                override_gnote: str | None = None
                                dst_cap_for_sum: int | None = None
                                alloc_ovf_for_sum: tuple[int, int] | None = None

                                if skind == "mem_copy_length" and cargs:
                                    dst_b = cargs[0].strip()
                                    if dst_b in env:
                                        bf = env[dst_b]
                                        dst_cap_for_sum = bf.get("fixed_buf_cap")
                                        if not bf["fixed_buf"] and bf["alloc_by"] and (bf["alloc_by"] & t_origs):
                                            aw = bf.get("alloc_wraps")
                                            probe_st = {"has_upper": t_has_up, "lo": t_lo, "hi": t_hi, "guards": t_guards}
                                            if aw and _py_can_alloc_wrap_32(probe_st, aw[0], aw[1]):
                                                override_vkind = "ir_ssa_integer_overflow_alloc"
                                                override_gnote = f"alloc_size_integer_overflow_wraparound_scale_{aw[0]}_add_{aw[1]}"
                                                alloc_ovf_for_sum = aw
                                            else:
                                                continue
                                        if dst_cap_for_sum is not None and t_has_up and t_hi > dst_cap_for_sum:
                                            override_gnote = f"upper_bound_{t_hi}_exceeds_fixed_buffer_{dst_cap_for_sum}"

                                req_g = {
                                    "mem_copy_length": "upper",
                                    "mem_copy_unbounded_src": "upper",
                                    "path_file_io": "path",
                                    "web_view_load": "host",
                                    "intent_redirect": "host",
                                    "command_exec": "escape",
                                    "dlopen_load": "path",
                                    "sql_raw": "escape",
                                }.get(skind, "auth")
                                if bb_feasible and skind == "intent_redirect" and locals().get("t_target_cls") and locals().get("t_extra_slots"):
                                    step_ipc_s = {
                                        "symbol": f["symbol"],
                                        "rel_path": f["rel_path"],
                                        "line": ln,
                                        "role": "ipc_intent_send",
                                        "detail": f"dispatches `{cname_c}` -> `{t_target_cls}`",
                                    }
                                    for ekey_d, slot_d in t_extra_slots.items():
                                        for o_d in slot_d["origins"]:
                                            if o_d[0] == "param":
                                                s_p2ipc.append(
                                                    {
                                                        "param_idx": o_d[1],
                                                        "target_cls": t_target_cls,
                                                        "extra_key": ekey_d,
                                                        "guards": set(slot_d["guards"]),
                                                        "vuln_mask": slot_d["vuln_mask"],
                                                        "char_mask": slot_d["char_mask"],
                                                        "url_host_locked": slot_d["url_host_locked"],
                                                        "hops": 1,
                                                        "steps": [step_ipc_s],
                                                    }
                                                )
                                            elif o_d[0] == "src" and sweep == 1:
                                                all_ipc_dispatches_py.append(
                                                    {
                                                        "entry_fid": fid,
                                                        "target_cls": t_target_cls,
                                                        "extra_key": ekey_d,
                                                        "source_label": o_d[1],
                                                        "source_line": o_d[2],
                                                        "guards": set(slot_d["guards"]),
                                                        "vuln_mask": slot_d["vuln_mask"],
                                                        "char_mask": slot_d["char_mask"],
                                                        "url_host_locked": slot_d["url_host_locked"],
                                                        "hops": 1,
                                                        "steps": [step_ipc_s],
                                                    }
                                                )
                                if sweep == 1 and bb_feasible and locals().get("t_shadow_ext"):
                                    for esym_s, eown_s, emeth_s, ear_s in t_shadow_ext:
                                        all_ext_obs_py.append(
                                            {
                                                "ext_symbol": esym_s,
                                                "owner_type": eown_s,
                                                "method_name": emeth_s,
                                                "arity": ear_s,
                                                "sink_kind": skind,
                                                "in_branch_guard": False,
                                            }
                                        )
                                if bb_feasible and t_origs:
                                    for o_ik_p in t_origs:
                                        if o_ik_p[0] == "intent_extra" and not any(x["extra_key"] == o_ik_p[1] and x["sink_kind"] == skind for x in s_ik2sinks):
                                            s_ik2sinks.append(
                                                {
                                                    "extra_key": o_ik_p[1],
                                                    "sink_kind": skind,
                                                    "sink_sig": ssig,
                                                    "sink_api": cname_c,
                                                    "guards": set(t_guards),
                                                    "hops": 0,
                                                    "sink_fid": fid,
                                                    "sink_line": ln,
                                                    "steps": [{"symbol": f["symbol"], "rel_path": f["rel_path"], "line": ln, "role": "sink", "detail": f"sink `{cname_c}`"}],
                                                }
                                            )
                                if False:
                                    for esym_s, eown_s, emeth_s, ear_s in t_shadow_ext:
                                        all_ext_obs_py.append(
                                            {
                                                "ext_symbol": esym_s,
                                                "owner_type": eown_s,
                                                "method_name": emeth_s,
                                                "arity": ear_s,
                                                "sink_kind": ssig,
                                                "in_branch_guard": False,
                                            }
                                        )
                                if t_origs:
                                    any_tainted_sink = True
                                    if not override_vkind and not override_gnote and _py_is_sink_blocked_by_profile_or_lock(
                                        t_vuln_mask, t_char_mask, t_url_locked, t_intent_locked, t_intent_uri_grant, skind, cname_c
                                    ):
                                        if skind != "intent_redirect":
                                            pending_selective_guards.add(req_g)
                                        continue
                                if t_origs and (override_vkind or override_gnote or not (t_guards & _py_req_guards_set(skind))):
                                    saw_unguarded_taint_sink = True
                                    for o in t_origs:
                                        if o[0] == "param":
                                            s_p2sinks.append(
                                                {
                                                    "param_idx": o[1],
                                                    "sink_kind": skind,
                                                    "sink_sig": ssig,
                                                    "sink_api": cname_c,
                                                    "hops": 0,
                                                    "sink_fid": fid,
                                                    "sink_line": ln,
                                                    "crosses_jni": False,
                                                    "partial_phi": p_phi,
                                                    "dst_fixed_cap": dst_cap_for_sum,
                                                    "alloc_ovf": alloc_ovf_for_sum,
                                                    "steps": [{"symbol": f["symbol"], "rel_path": f["rel_path"], "line": ln, "role": "sink", "detail": f"sink `{cname_c}`"}],
                                                }
                                            )
                                        elif o[0] == "cap":
                                            s_cap2sinks.append(
                                                {
                                                    "cap_var": o[1],
                                                    "sink_kind": skind,
                                                    "sink_sig": ssig,
                                                    "sink_api": cname_c,
                                                    "hops": 0,
                                                    "sink_fid": fid,
                                                    "sink_line": ln,
                                                    "crosses_jni": False,
                                                    "partial_phi": p_phi,
                                                    "dst_fixed_cap": dst_cap_for_sum,
                                                    "alloc_ovf": alloc_ovf_for_sum,
                                                    "steps": [{"symbol": f["symbol"], "rel_path": f["rel_path"], "line": ln, "role": "sink", "detail": f"sink `{cname_c}`"}],
                                                }
                                            )
                                        elif o[0] == "intent_extra":
                                            s_ik2sinks.append(
                                                {
                                                    "extra_key": o[1],
                                                    "sink_kind": skind,
                                                    "sink_sig": ssig,
                                                    "sink_api": cname_c,
                                                    "guards": set(t_guards),
                                                    "hops": 0,
                                                    "sink_fid": fid,
                                                    "sink_line": ln,
                                                    "steps": [{"symbol": f["symbol"], "rel_path": f["rel_path"], "line": ln, "role": "sink", "detail": f"sink `{cname_c}`"}],
                                                }
                                            )
                                        elif o[0] == "offset":
                                            s_f2sinks.append(
                                                {
                                                    "base_param": o[1],
                                                    "field": o[2],
                                                    "sink_kind": skind,
                                                    "sink_sig": ssig,
                                                    "hops": 0,
                                                    "sink_fid": fid,
                                                    "sink_line": ln,
                                                    "steps": [{"symbol": f["symbol"], "rel_path": f["rel_path"], "line": ln, "role": "sink", "detail": f"sink `{cname_c}`"}],
                                                }
                                            )
                                        elif o[0] == "src" and sweep == 1:
                                            via_f = (o[1].split(" -> ")[1] if " -> " in o[1] else None) or via_ap_sink
                                            is_jni_e = f["lang"] != "java" and (f["is_jni_export"] or fid in jni_reg_c)
                                            gnote = override_gnote or (
                                                "partial_phi_branch_guard_bypass"
                                                if p_phi
                                                else ("signedness_only_lower_bound_without_upper_cap" if "lower" in t_guards else "unguarded_ssa_taint_path")
                                            )
                                            if via_f or override_vkind or override_gnote or p_phi or "lower" in t_guards or is_jni_e or skind.startswith("mem_copy") or _py_is_locked_http_url_prefix("") is not None:
                                                # Note: preserve pre-v2.11 intra-procedural finding emission criteria (plus closure/direct findings when needed)
                                                if via_f or override_vkind or override_gnote or p_phi or "lower" in t_guards or is_jni_e or skind.startswith("mem_copy"):
                                                    vkind = override_vkind or (
                                                        "ir_ssa_jni_native_taint_to_sink"
                                                        if is_jni_e
                                                        else (
                                                            "ir_ssa_ida_unbounded_memcpy"
                                                            if skind.startswith("mem_copy")
                                                            else ("ir_ssa_field_lifecycle_taint_to_sink" if via_f else "ir_ssa_multihop_taint_to_sink")
                                                        )
                                                    )
                                                    _emit_finding_for_sink(
                                                        f, fid, skind, ssig, ln, 0, is_jni_e, via_f, gnote, vkind,
                                                        [
                                                            {"symbol": f["symbol"], "rel_path": f["rel_path"], "line": o[2], "role": "entry_source", "detail": o[1]},
                                                            {"symbol": f["symbol"], "rel_path": f["rel_path"], "line": ln, "role": "sink", "detail": cname_c},
                                                        ],
                                                    )

                        if resolved_targets and bb_feasible:
                            has_real_chk = any(not funcs[cf_chk].get("is_disabled_noop_stub") for cf_chk, _ in resolved_targets)
                            act_targets = [
                                (cf_chk, ij) for cf_chk, ij in resolved_targets
                                if not has_real_chk or not funcs[cf_chk].get("is_disabled_noop_stub")
                            ]
                            must_post_g: dict[int, set[str]] | None = None
                            for cf_chk, is_j_chk in act_targets:
                                sh_chk = 2 if is_j_chk else 0
                                cur_pg: dict[int, set[str]] = {}
                                for p_idx_g, gm_set in summaries[cf_chk]["normal_exit_param_guards"].items():
                                    if p_idx_g >= sh_chk and gm_set:
                                        cur_pg[p_idx_g - sh_chk] = set(gm_set)
                                if must_post_g is None:
                                    must_post_g = cur_pg
                                else:
                                    must_post_g = {
                                        k_g: (v_g & cur_pg[k_g])
                                        for k_g, v_g in must_post_g.items()
                                        if k_g in cur_pg and (v_g & cur_pg[k_g])
                                    }
                            if must_post_g:
                                called_throwing_validator = True
                                for ca_idx, gm_set in must_post_g.items():
                                    if ca_idx < len(cargs) and not _PY_CONST_RE.match(cargs[ca_idx]):
                                        if not cur_atoms and not saw_unguarded_taint_sink:
                                            verified_fn_guards |= gm_set
                                        matched_origs: set[Any] = set()
                                        for tok_g in re.findall(r"\b([A-Za-z_$][\w$]*)\b", cargs[ca_idx]):
                                            if tok_g in env and not env[tok_g]["const"]:
                                                env[tok_g] = {**env[tok_g], "guards": set(env[tok_g]["guards"]) | gm_set}
                                                matched_origs |= env[tok_g]["origins"]
                                        if matched_origs and not cur_atoms:
                                            for ev_k, ev_v in list(env.items()):
                                                if not ev_v["const"] and ev_v["origins"] == matched_origs:
                                                    env[ev_k] = {**ev_v, "guards": set(ev_v["guards"]) | gm_set}

                        for cf_c, is_j in resolved_targets:
                            sh = 2 if is_j else 0
                            if funcs[cf_c]["class_name"] == f["class_name"] and bb_feasible:
                                for ik_c_p in summaries[cf_c]["intent_key_to_sinks"]:
                                    if ik_c_p["hops"] + 1 < max_hops and not any(x["extra_key"] == ik_c_p["extra_key"] and x["sink_kind"] == ik_c_p["sink_kind"] for x in s_ik2sinks):
                                        step_ik_c = {"symbol": funcs[cf_c]["symbol"], "rel_path": f["rel_path"], "line": ln, "role": "call_hop", "detail": f"calls `{funcs[cf_c]['symbol']}`"}
                                        s_ik2sinks.append({**ik_c_p, "hops": ik_c_p["hops"] + 1, "steps": [step_ik_c, *ik_c_p["steps"]]})
                            # Compose SVF output-pointer summaries (`extract_pkt(pkt, &cmd_ptr)`)
                            if f["lang"] != "java" and bb_feasible:
                                for idx_ca, ca_raw in enumerate(cargs):
                                    ca_t = ca_raw.strip()
                                    if ca_t.startswith("&") and re.fullmatch(r"[A-Za-z_]\w*", ca_t[1:].strip()):
                                        out_var = ca_t[1:].strip()
                                        callee_p = idx_ca + sh
                                        out_o: set[Any] = set()
                                        for dst_p, slbl, sln in summaries[cf_c]["out_param_from_source"]:
                                            if dst_p == callee_p:
                                                out_o.add(("src", slbl, sln))
                                        for src_p, dst_p in summaries[cf_c]["out_param_from_param"]:
                                            if dst_p == callee_p and src_p >= sh and (src_p - sh) < len(cargs):
                                                for st_tok in re.findall(r"\b([A-Za-z_]\w*)\b", cargs[src_p - sh]):
                                                    if st_tok in env and not env[st_tok]["const"]:
                                                        out_o |= env[st_tok]["origins"]
                                        if out_o:
                                            ever_tainted.add(out_var)
                                            known_consts.pop(out_var, None)
                                            env[out_var] = _new_vstate(out_o, atoms=cur_atoms)

                            for src_p, base_p, boff, _oln in summaries[cf_c]["param_to_offset"]:
                                if src_p >= sh and base_p >= sh and (src_p - sh) < len(cargs) and (base_p - sh) < len(cargs) and bb_feasible:
                                    b_toks = re.findall(r"\b([A-Za-z_]\w*)\b", cargs[base_p - sh])
                                    b_arg = b_toks[-1] if b_toks else cargs[base_p - sh]
                                    for t in re.findall(r"\b([A-Za-z_]\w*)\b", cargs[src_p - sh]):
                                        if t in env and not env[t]["const"]:
                                            local_offsets.setdefault((b_arg, boff), set()).update(env[t]["origins"])

                            for fs in summaries[cf_c]["field_to_sinks"]:
                                bp = fs["base_param"]
                                if bp >= sh and (bp - sh) < len(cargs) and bb_feasible:
                                    b_arg_raw = cargs[bp - sh]
                                    b_toks = re.findall(r"\b([A-Za-z_]\w*)\b", b_arg_raw)
                                    b_arg = b_toks[-1] if b_toks else b_arg_raw
                                    step_fs = {
                                        "symbol": funcs[cf_c]["symbol"],
                                        "rel_path": f["rel_path"],
                                        "line": ln,
                                        "role": "struct_offset_hop",
                                        "detail": f"passes `{fs['field']}` into `{funcs[cf_c]['symbol']}`",
                                    }
                                    for o in local_offsets.get((b_arg, fs["field"]), set()):
                                        if o[0] == "param":
                                            s_p2sinks.append(
                                                {
                                                    "param_idx": o[1],
                                                    "sink_kind": fs["sink_kind"],
                                                    "sink_sig": fs["sink_sig"],
                                                    "hops": fs["hops"] + 1,
                                                    "sink_fid": fs["sink_fid"],
                                                    "sink_line": fs["sink_line"],
                                                    "crosses_jni": is_j,
                                                    "partial_phi": False,
                                                    "dst_fixed_cap": None,
                                                    "alloc_ovf": None,
                                                    "steps": [step_fs, *fs["steps"]],
                                                }
                                            )
                                        elif o[0] == "src" and sweep == 1:
                                            sfn = funcs[fs["sink_fid"]]
                                            findings.append(
                                                {
                                                    "violation_kind": "ir_ssa_jni_native_taint_to_sink"
                                                    if is_j
                                                    else ("ir_ssa_ida_unbounded_memcpy" if fs["sink_kind"].startswith("mem_copy") else "ir_ssa_field_lifecycle_taint_to_sink"),
                                                    "sink_kind": fs["sink_kind"],
                                                    "sink_signal": fs["sink_sig"],
                                                    "entry_symbol": f["symbol"],
                                                    "entry_class": f["class_name"],
                                                    "entry_method": f["method_name"],
                                                    "entry_rel_path": f["rel_path"],
                                                    "entry_start_line": f["start_line"],
                                                    "entry_end_line": f["end_line"],
                                                    "entry_language": f["lang"],
                                                    "sink_symbol": sfn["symbol"],
                                                    "sink_class": sfn["class_name"],
                                                    "sink_method": sfn["method_name"],
                                                    "sink_rel_path": sfn["rel_path"],
                                                    "sink_start_line": sfn["start_line"],
                                                    "sink_end_line": sfn["end_line"],
                                                    "sink_line": fs["sink_line"],
                                                    "sink_language": sfn["lang"],
                                                    "hop_count": fs["hops"] + 1,
                                                    "crosses_jni": is_j,
                                                    "via_field_or_offset": fs["field"],
                                                    "guard_note": "unguarded_struct_offset_flow",
                                                    "witness_chain": [
                                                        {"symbol": f["symbol"], "rel_path": f["rel_path"], "line": o[2], "role": "entry_source", "detail": o[1]},
                                                        step_fs,
                                                        *fs["steps"],
                                                    ],
                                                }
                                            )
                                    # Also propagate container/struct carrier parameter upward
                                    if b_arg in env:
                                        for bo in env[b_arg]["origins"]:
                                            if bo[0] == "param":
                                                s_f2sinks.append(
                                                    {
                                                        "base_param": bo[1],
                                                        "field": fs["field"],
                                                        "sink_kind": fs["sink_kind"],
                                                        "sink_sig": fs["sink_sig"],
                                                        "hops": fs["hops"] + 1,
                                                        "sink_fid": fs["sink_fid"],
                                                        "sink_line": fs["sink_line"],
                                                        "steps": [step_fs, *fs["steps"]],
                                                    }
                                                )

                            # Apply interprocedural throwing coercion masks (`normal_exit_param_masks`)
                            if bb_feasible and not cur_atoms and len(resolved_targets) == 1:
                                for p_im, (m_vm, m_cm) in summaries[cf_c]["normal_exit_param_masks"].items():
                                    if p_im >= sh and (p_im - sh) < len(cargs):
                                        called_throwing_validator = True
                                        ca_m = cargs[p_im - sh].strip()
                                        if ca_m in env:
                                            origs_dm = set(env[ca_m]["origins"])
                                            env[ca_m] = {**env[ca_m], "vuln_mask": env[ca_m]["vuln_mask"] & m_vm, "char_mask": env[ca_m]["char_mask"] & m_cm}
                                            for ek, ev in list(env.items()):
                                                if not ev["const"] and ev["origins"] == origs_dm:
                                                    env[ek] = {**ev, "vuln_mask": ev["vuln_mask"] & m_vm, "char_mask": ev["char_mask"] & m_cm}

                            for pidisp in summaries[cf_c]["param_to_ipc_dispatches"]:
                                if pidisp["param_idx"] >= sh and pidisp["hops"] + 1 < max_hops and (pidisp["param_idx"] - sh) < len(cargs) and bb_feasible:
                                    ca_ipc = cargs[pidisp["param_idx"] - sh]
                                    step_ipc_h = {
                                        "symbol": funcs[cf_c]["symbol"],
                                        "rel_path": f["rel_path"],
                                        "line": ln,
                                        "role": "call_hop",
                                        "detail": f"calls `{funcs[cf_c]['symbol']}` -> IPC `{pidisp['target_cls']}`",
                                    }
                                    for tk_ipc in re.findall(r"\b([A-Za-z_$][\w$]*)\b", ca_ipc):
                                        if tk_ipc in env and not env[tk_ipc]["const"] and env[tk_ipc]["origins"]:
                                            for o_ip in env[tk_ipc]["origins"]:
                                                if o_ip[0] == "param":
                                                    s_p2ipc.append(
                                                        {
                                                            "param_idx": o_ip[1],
                                                            "target_cls": pidisp["target_cls"],
                                                            "extra_key": pidisp["extra_key"],
                                                            "guards": set(env[tk_ipc]["guards"]) | set(pidisp["guards"]),
                                                            "vuln_mask": env[tk_ipc]["vuln_mask"] & pidisp["vuln_mask"],
                                                            "char_mask": env[tk_ipc]["char_mask"] & pidisp["char_mask"],
                                                            "url_host_locked": env[tk_ipc]["url_host_locked"] or pidisp["url_host_locked"],
                                                            "hops": pidisp["hops"] + 1,
                                                            "steps": [step_ipc_h, *pidisp["steps"]],
                                                        }
                                                    )
                                                elif o_ip[0] == "src" and sweep == 1:
                                                    all_ipc_dispatches_py.append(
                                                        {
                                                            "entry_fid": fid,
                                                            "target_cls": pidisp["target_cls"],
                                                            "extra_key": pidisp["extra_key"],
                                                            "source_label": o_ip[1],
                                                            "source_line": o_ip[2],
                                                            "guards": set(env[tk_ipc]["guards"]) | set(pidisp["guards"]),
                                                            "vuln_mask": env[tk_ipc]["vuln_mask"] & pidisp["vuln_mask"],
                                                            "char_mask": env[tk_ipc]["char_mask"] & pidisp["char_mask"],
                                                            "url_host_locked": env[tk_ipc]["url_host_locked"] or pidisp["url_host_locked"],
                                                            "hops": pidisp["hops"] + 1,
                                                            "steps": [step_ipc_h, *pidisp["steps"]],
                                                        }
                                                    )

                            for ps in summaries[cf_c]["param_to_sinks"]:
                                if ps["param_idx"] < sh or ps["hops"] + 1 >= max_hops or (ps["param_idx"] - sh) >= len(cargs):
                                    continue
                                arg_e = cargs[ps["param_idx"] - sh]
                                a_origs: set[Any] = set()
                                a_guards: set[str] = set()
                                p_phi = ps["partial_phi"]
                                a_atoms: set[tuple[str, bool, str]] = set()
                                has_a_var = False
                                a_has_up = False
                                a_hi = 1 << 62
                                a_lo = -(1 << 62)
                                a_vuln_mask = 0
                                a_char_mask = 0
                                a_url_locked = False
                                a_intent_locked = bool(
                                    re.search(r"\bIntent\s*\([^;\n]*(?:\.class\b|::class\.java\b)", arg_e)
                                    or re.search(r"\.setClass\s*\([^;\n]*(?:\.class\b|::class\.java\b)", arg_e)
                                )
                                a_intent_uri_grant = "FLAG_GRANT_" in arg_e
                                m_a_lead = re.match(r'^\s*"([^"]+)"', arg_e)
                                if m_a_lead and _py_is_locked_http_url_prefix(m_a_lead.group(1)):
                                    a_url_locked = True
                                else:
                                    lead_a_v = arg_e.split("+", 1)[0].strip()
                                    if lead_a_v in env and env[lead_a_v]["url_host_locked"]:
                                        a_url_locked = True

                                m_ak = re.match(r'^([A-Za-z_$][\w$]*)\.(get|getOrDefault|getString|optString|getStringExtra)\s*\(\s*"([^"]+)"\s*\)$', arg_e)
                                m_aa = re.match(r'^([A-Za-z_$][\w$]*)\s*\[\s*(\d+|"[^"]+")\s*\]$', arg_e)
                                off_ap = _py_parse_ida_nested_offset(arg_e)
                                if m_ak and (not m_ak.group(2).endswith("Extra") or m_ak.group(1) in local_constructed):
                                    a_origs |= local_offsets.get((m_ak.group(1), f"key:{m_ak.group(3)}"), set())
                                    a_vuln_mask = _PY_VULN_ALL
                                    a_char_mask = _PY_CHAR_ALL
                                elif m_aa:
                                    a_origs |= local_offsets.get((m_aa.group(1), f"idx:{_py_norm_lit(m_aa.group(2))}"), set())
                                    a_vuln_mask = _PY_VULN_ALL
                                    a_char_mask = _PY_CHAR_ALL
                                elif off_ap is not None:
                                    b_in, o_in = off_ap
                                    if b_in in var_access_path:
                                        r_v, p_ap = var_access_path[b_in]
                                        if p_ap.count(".") < 2:
                                            b_in, o_in = r_v, f"{p_ap}.{o_in}"
                                    a_origs |= local_offsets.get((b_in, o_in), set())
                                    a_vuln_mask = _PY_VULN_ALL
                                    a_char_mask = _PY_CHAR_ALL
                                    if b_in in env:
                                        for bo in env[b_in]["origins"]:
                                            if bo[0] == "param":
                                                a_origs.add(("offset", bo[1], o_in))
                                else:
                                    # Evaluate Kotlin `${Callee.fn(x)}` interpolations inside `arg_e`
                                    for m_kt_i in re.finditer(r"\$\{([^}]+)\}", arg_e):
                                        pc_ki = _py_parse_top_call(m_kt_i.group(1).strip())
                                        if pc_ki is not None:
                                            kr_r, km_r, kc_args = pc_ki
                                            kh_r = _infer_recv_hint_py(f, kr_r, local_types) if f["lang"] == "java" else kr_r
                                            for k_cf, _ in resolve_callees_py(fid, kh_r, km_r, False):
                                                for kp_i in summaries[k_cf]["param_to_ret"]:
                                                    if kp_i < len(kc_args):
                                                        for kt_v in re.findall(r"\b([A-Za-z_$][\w$]*)\b", kc_args[kp_i]):
                                                            if kt_v in env and not env[kt_v]["const"] and env[kt_v]["origins"]:
                                                                a_origs |= env[kt_v]["origins"]
                                                                a_guards |= env[kt_v]["guards"] | set(summaries[k_cf]["param_to_ret_guards"].get(kp_i, set()))
                                                                a_vuln_mask |= env[kt_v]["vuln_mask"] & summaries[k_cf]["param_to_ret_vuln"].get(kp_i, _PY_VULN_ALL)
                                                                a_char_mask |= env[kt_v]["char_mask"] & summaries[k_cf]["param_to_ret_char"].get(kp_i, _PY_CHAR_ALL)
                                    for t in re.findall(r"\b([A-Za-z_$][\w$]*)\b", arg_e):
                                        if t in env:
                                            if env[t]["intent_locked"] and arg_e.strip() == t:
                                                a_intent_locked = True
                                            if env[t]["intent_uri_grant"]:
                                                a_intent_uri_grant = True
                                            if sweep == 1 and bb_feasible and env[t].get("shadow_ext_calls"):
                                                for esym_m, eown_m, emeth_m, ear_m in env[t]["shadow_ext_calls"]:
                                                    all_ext_obs_py.append(
                                                        {
                                                            "ext_symbol": esym_m,
                                                            "owner_type": eown_m,
                                                            "method_name": emeth_m,
                                                            "arity": ear_m,
                                                            "sink_kind": ps["sink_sig"],
                                                            "in_branch_guard": False,
                                                        }
                                                    )
                                            if not env[t]["const"] and env[t]["origins"]:
                                                a_origs |= env[t]["origins"]
                                                a_guards |= env[t]["guards"]
                                                a_vuln_mask |= env[t]["vuln_mask"]
                                                a_char_mask |= env[t]["char_mask"]
                                                p_phi |= env[t]["partial_phi"]
                                                if env[t]["has_upper"]:
                                                    a_has_up = True
                                                    a_hi = env[t]["hi"]
                                                    a_lo = env[t]["lo"]
                                                if not has_a_var:
                                                    a_atoms = set(env[t]["atoms"])
                                                    has_a_var = True
                                                else:
                                                    a_atoms &= env[t]["atoms"]
                                        if (f["class_name"], t) in tainted_fields:
                                            sl_tf, swl_tf = tainted_fields[(f["class_name"], t)]
                                            a_origs.add(("src", sl_tf, swl_tf))
                                            a_guards |= tainted_field_guards.get((f["class_name"], t), set())
                                            a_vuln_mask |= _PY_VULN_ALL
                                            a_char_mask |= _PY_CHAR_ALL
                                    if re.search(r"\b(?:Integer|Long|Short|Byte|Double|Float)\.parse(?:Int|Long|Short|Byte|Double|Float)\s*\(|\.to(?:Int|Long)\s*\(\s*\)|\b(?:atoi|atol|atoll|strtol|strtoul|strtoll|parseBoolean)\s*\(", arg_e):
                                        a_vuln_mask &= _PY_VULN_NUMERIC_ONLY
                                        a_char_mask = 0
                                    elif "UUID.fromString(" in arg_e:
                                        a_vuln_mask = 0
                                        a_char_mask = 0
                                    elif re.search(r"\b(?:URLEncoder|Uri)\.encode\s*\(|\bencodeURIComponent\s*\(", arg_e):
                                        a_vuln_mask &= (_PY_VULN_ALL & ~_PY_VULN_PATH & ~_PY_VULN_WEBVIEW)
                                        a_char_mask = 0
                                    elif re.search(r"\b(?:escapeHtml|escapeHtml4|htmlEncode)\s*\(", arg_e):
                                        a_char_mask &= ~_PY_CHAR_HTML_JS

                                if a_origs and (not bb_feasible or not _py_atoms_compatible(a_atoms, cur_atoms)):
                                    any_sink = True
                                    saw_infeasible_sink = True
                                    continue

                                ov_vkind_h: str | None = None
                                ov_gnote_h: str | None = None
                                dcap = ps.get("dst_fixed_cap")
                                aovf = ps.get("alloc_ovf")
                                if aovf:
                                    if _py_can_alloc_wrap_32({"has_upper": a_has_up, "lo": a_lo, "hi": a_hi, "guards": a_guards}, aovf[0], aovf[1]):
                                        ov_vkind_h = "ir_ssa_integer_overflow_alloc"
                                        ov_gnote_h = f"alloc_size_integer_overflow_wraparound_scale_{aovf[0]}_add_{aovf[1]}"
                                    else:
                                        continue
                                if dcap is not None and a_has_up and a_hi > dcap:
                                    ov_gnote_h = f"upper_bound_{a_hi}_exceeds_fixed_buffer_{dcap}"

                                req_g = {
                                    "mem_copy_length": "upper",
                                    "mem_copy_unbounded_src": "upper",
                                    "path_file_io": "path",
                                    "web_view_load": "host",
                                    "intent_redirect": "host",
                                    "command_exec": "escape",
                                    "dlopen_load": "path",
                                    "sql_raw": "escape",
                                }.get(ps["sink_kind"], "auth")
                                if a_origs:
                                    any_sink = True
                                    any_tainted_sink = True
                                    if not ov_vkind_h and not ov_gnote_h and _py_is_sink_blocked_by_profile_or_lock(
                                        a_vuln_mask, a_char_mask, a_url_locked, a_intent_locked, a_intent_uri_grant, ps["sink_kind"], ps.get("sink_api", "")
                                    ):
                                        if ps["sink_kind"] != "intent_redirect":
                                            pending_selective_guards.add(req_g)
                                        continue
                                if not ov_vkind_h and not ov_gnote_h and (a_guards & _py_req_guards_set(ps["sink_kind"])):
                                    continue
                                if a_origs:
                                    saw_unguarded_taint_sink = True
                                step = {
                                    "symbol": funcs[cf_c]["symbol"],
                                    "rel_path": f["rel_path"],
                                    "line": ln,
                                    "role": "jni_bridge_call" if is_j else "call_hop",
                                    "detail": f"calls `{funcs[cf_c]['symbol']}`",
                                }
                                for o in a_origs:
                                    if o[0] == "param":
                                        s_p2sinks.append(
                                            {
                                                "param_idx": o[1],
                                                "sink_kind": ps["sink_kind"],
                                                "sink_sig": ps["sink_sig"],
                                                "hops": ps["hops"] + 1,
                                                "sink_fid": ps["sink_fid"],
                                                "sink_line": ps["sink_line"],
                                                "crosses_jni": is_j or ps["crosses_jni"],
                                                "partial_phi": p_phi,
                                                "dst_fixed_cap": dcap,
                                                "alloc_ovf": aovf,
                                                "steps": [step, *ps["steps"]],
                                            }
                                        )
                                    elif o[0] == "cap":
                                        s_cap2sinks.append(
                                            {
                                                "cap_var": o[1],
                                                "sink_kind": ps["sink_kind"],
                                                "sink_sig": ps["sink_sig"],
                                                "sink_api": ps.get("sink_api", ""),
                                                "hops": ps["hops"] + 1,
                                                "sink_fid": ps["sink_fid"],
                                                "sink_line": ps["sink_line"],
                                                "crosses_jni": is_j or ps["crosses_jni"],
                                                "partial_phi": p_phi,
                                                "dst_fixed_cap": dcap,
                                                "alloc_ovf": aovf,
                                                "steps": [step, *ps["steps"]],
                                            }
                                        )
                                    elif o[0] == "intent_extra":
                                        s_ik2sinks.append(
                                            {
                                                "extra_key": o[1],
                                                "sink_kind": ps["sink_kind"],
                                                "sink_sig": ps["sink_sig"],
                                                "sink_api": ps.get("sink_api", ""),
                                                "guards": set(a_guards),
                                                "hops": ps["hops"] + 1,
                                                "sink_fid": ps["sink_fid"],
                                                "sink_line": ps["sink_line"],
                                                "steps": [step, *ps["steps"]],
                                            }
                                        )
                                    elif o[0] == "offset":
                                        s_f2sinks.append(
                                            {
                                                "base_param": o[1],
                                                "field": o[2],
                                                "sink_kind": ps["sink_kind"],
                                                "sink_sig": ps["sink_sig"],
                                                "hops": ps["hops"] + 1,
                                                "sink_fid": ps["sink_fid"],
                                                "sink_line": ps["sink_line"],
                                                "steps": [step, *ps["steps"]],
                                            }
                                        )
                                    elif o[0] == "src" and sweep == 1:
                                        cj = is_j or ps["crosses_jni"] or (f["lang"] != funcs[cf_c]["lang"])
                                        via_f = o[1].split(" -> ")[1] if " -> " in o[1] else None
                                        vkind = ov_vkind_h or (
                                            "ir_ssa_jni_native_taint_to_sink"
                                            if cj
                                            else (
                                                "ir_ssa_ida_unbounded_memcpy"
                                                if ps["sink_kind"].startswith("mem_copy")
                                                else ("ir_ssa_field_lifecycle_taint_to_sink" if via_f else "ir_ssa_multihop_taint_to_sink")
                                            )
                                        )
                                        _emit_finding_for_sink(
                                            f,
                                            ps["sink_fid"],
                                            ps["sink_kind"],
                                            ps["sink_sig"],
                                            ps["sink_line"],
                                            ps["hops"] + 1,
                                            cj,
                                            via_f,
                                            ov_gnote_h or ("partial_phi_branch_guard_bypass" if p_phi else "unguarded_ssa_taint_path"),
                                            vkind,
                                            [
                                                {"symbol": f["symbol"], "rel_path": f["rel_path"], "line": o[2], "role": "entry_source", "detail": o[1]},
                                                step,
                                                *ps["steps"],
                                            ],
                                        )

                    _pop_inline()

                if not ended_with_terminal:
                    non_bool_exit_guards.append(
                        {
                            pidx_s: set(env.get(pn_s, {}).get("guards", set()))
                            for pidx_s, pn_s in enumerate(f["params"])
                        }
                    )
                if has_false_return and true_return_guards:
                    for pidx_s in range(len(f["params"])):
                        inter_s: set[str] | None = None
                        for snap_t in true_return_guards:
                            gh = snap_t.get(pidx_s, set())
                            inter_s = set(gh) if inter_s is None else (inter_s & gh)
                        if inter_s:
                            s_pguards.setdefault(pidx_s, set()).update(inter_s)
                if not saw_unguarded_taint_sink and pending_selective_guards:
                    verified_fn_guards |= pending_selective_guards

                if (has_throw_exit or called_throwing_validator) and not has_false_return and non_bool_exit_guards:
                    for pidx_s, pn_s in enumerate(f["params"]):
                        inter_n: set[str] | None = None
                        for snap_n in non_bool_exit_guards:
                            gh = snap_n.get(pidx_s, set())
                            inter_n = set(gh) if inter_n is None else (inter_n & gh)
                        fin_n = set(inter_n or ())
                        if len(non_bool_exit_guards) == 1:
                            fin_n |= s_p2r_guards.get(pidx_s, set())
                        if fin_n:
                            s_normal_pguards[pidx_s] = fin_n
                        if pn_s in env and (env[pn_s]["vuln_mask"] != _PY_VULN_ALL or env[pn_s]["char_mask"] != _PY_CHAR_ALL):
                            s_normal_pmasks[pidx_s] = (env[pn_s]["vuln_mask"], env[pn_s]["char_mask"])

                summaries[fid] = {
                    "param_to_ret": s_p2r,
                    "param_to_ret_guards": s_p2r_guards,
                    "param_to_ret_vuln": s_p2r_vuln,
                    "param_to_ret_char": s_p2r_char,
                    "ret_url_host_locked": bool(s_ret_url_locked_list) and all(s_ret_url_locked_list),
                    "ret_intent_locked": bool(s_ret_intent_locked_list) and all(s_ret_intent_locked_list),
                    "ret_intent_uri_grant": s_ret_uri_grant,
                    "ret_closures": s_ret_closures,
                    "source_to_ret": s_s2r,
                    "ret_concrete_types": s_ret_types,
                    "param_guards": s_pguards,
                    "normal_exit_param_guards": s_normal_pguards,
                    "normal_exit_param_masks": s_normal_pmasks,
                    "param_to_field": s_p2f,
                    "param_to_offset": s_p2off,
                    "out_param_from_param": s_out_p2p,
                    "out_param_from_source": s_out_src,
                    "param_to_sinks": s_p2sinks,
                    "field_to_sinks": s_f2sinks,
                    "captured_to_sinks": s_cap2sinks,
                    "captured_to_ret": s_cap2ret,
                    "callback_effects": s_cb_effects,
                    "ret_intent_target_cls": s_ret_intent_target_cls,
                    "ret_intent_extra_slots": s_ret_intent_extra_slots,
                    "intent_key_to_sinks": s_ik2sinks,
                    "param_to_ipc_dispatches": s_p2ipc,
                }
                if sweep == 1 and verified_fn_guards:
                    verified_guards_out.append(
                        {
                            "rel_path": f["rel_path"],
                            "symbol": f["symbol"],
                            "method_name": f["method_name"],
                            "start_line": f["start_line"],
                            "guards": sorted(verified_fn_guards),
                        }
                    )
                if sweep == 1 and any_sink and not any_tainted_sink:
                    if overwritten_const:
                        disproofs.append(
                            {
                                "rel_path": f["rel_path"],
                                "symbol": f["symbol"],
                                "method_name": f["method_name"],
                                "start_line": f["start_line"],
                                "overwritten_vars": sorted(overwritten_const),
                                "disproof_kind": "const_overwrite",
                            }
                        )
                    elif saw_infeasible_sink:
                        disproofs.append(
                            {
                                "rel_path": f["rel_path"],
                                "symbol": f["symbol"],
                                "method_name": f["method_name"],
                                "start_line": f["start_line"],
                                "overwritten_vars": ["<infeasible_branch_predicate>"],
                                "disproof_kind": "infeasible_path",
                            }
                        )

    # Pass 3a: Cross-Component Android Intent Extra-Key & Data-URI BoundaryContract Solver
    funcs_by_short_cls_py: dict[str, list[int]] = {}
    for fn_m in funcs:
        if fn_m["lang"] == "java" and fn_m["class_name"] and not fn_m.get("is_closure"):
            funcs_by_short_cls_py.setdefault(fn_m["class_name"].split("$", 1)[0], []).append(fn_m["id"])

    ipc_extra_pairs_matched_py = 0
    seen_bc_keys_py: set[tuple[str, str, str, str]] = set()
    for disp in all_ipc_dispatches_py:
        efn = funcs[disp["entry_fid"]]
        if efn["class_name"].split("$", 1)[0] in unexp_short and efn["class_name"].split("$", 1)[0] not in exp_short:
            continue
        for tfid_i in funcs_by_short_cls_py.get(disp["target_cls"], ()):
            tfn = funcs[tfid_i]
            for ik_s in summaries[tfid_i]["intent_key_to_sinks"]:
                if ik_s["extra_key"] != disp["extra_key"]:
                    continue
                ipc_extra_pairs_matched_py += 1
                comb_g_i = set(disp["guards"]) | set(ik_s["guards"])
                req_g_i = {
                    "path_file_io": "path",
                    "web_view_load": "host",
                    "intent_redirect": "host",
                    "command_exec": "escape",
                    "sql_raw": "escape",
                }.get(ik_s["sink_kind"], "upper")
                blocked_p = _py_is_sink_blocked_by_profile_or_lock(
                    disp["vuln_mask"],
                    disp["char_mask"],
                    disp["url_host_locked"],
                    False,
                    False,
                    ik_s["sink_kind"],
                    ik_s.get("sink_api", ""),
                )
                guarded_p = bool(comb_g_i & _py_req_guards_set(ik_s["sink_kind"]))
                st_str = "discharged_by_profile" if blocked_p else ("guarded_by_contract" if guarded_p else "violated")
                bck = (efn["symbol"], tfn["symbol"], disp["extra_key"], st_str)
                if bck not in seen_bc_keys_py:
                    seen_bc_keys_py.add(bck)
                    boundary_contracts_py.append(
                        {
                            "contract_kind": "android_intent_ipc",
                            "source_symbol": efn["symbol"],
                            "target_symbol": tfn["symbol"],
                            "channel_keys": [disp["extra_key"]],
                            "taint_profile": _py_describe_taint_profile(disp["vuln_mask"], disp["char_mask"], disp["url_host_locked"]),
                            "guards_applied": sorted(comb_g_i),
                            "status": st_str,
                        }
                    )
                if not blocked_p and not guarded_p:
                    sfn_i = funcs[ik_s["sink_fid"]]
                    ep_i = sfn_i.get("enclosing_parent")
                    findings.append(
                        {
                            "violation_kind": "ir_ssa_cross_component_ipc_taint_to_sink",
                            "sink_kind": ik_s["sink_kind"],
                            "sink_signal": ik_s["sink_sig"],
                            "entry_symbol": efn["symbol"],
                            "entry_class": efn["class_name"],
                            "entry_method": efn["method_name"],
                            "entry_rel_path": efn["rel_path"],
                            "entry_start_line": efn["start_line"],
                            "entry_end_line": efn["end_line"],
                            "entry_language": efn["lang"],
                            "sink_symbol": ep_i[0] if ep_i else sfn_i["symbol"],
                            "sink_class": sfn_i["class_name"],
                            "sink_method": ep_i[1] if ep_i else sfn_i["method_name"],
                            "sink_rel_path": sfn_i["rel_path"],
                            "sink_start_line": ep_i[2] if ep_i else sfn_i["start_line"],
                            "sink_end_line": ep_i[3] if ep_i else sfn_i["end_line"],
                            "sink_line": ik_s["sink_line"],
                            "sink_language": sfn_i["lang"],
                            "hop_count": disp["hops"] + ik_s["hops"] + 1,
                            "crosses_jni": False,
                            "via_field_or_offset": f"intent_extra:{disp['extra_key']}",
                            "guard_note": "cross_component_ipc_extra_contract_violation",
                            "witness_chain": [
                                {"symbol": efn["symbol"], "rel_path": efn["rel_path"], "line": disp["source_line"], "role": "entry_source", "detail": f"reads untrusted `{disp['source_label']}`"},
                                *disp["steps"],
                                {"symbol": tfn["symbol"], "rel_path": tfn["rel_path"], "line": tfn["start_line"], "role": "ipc_boundary_receive", "detail": f"receives Intent extra `{disp['extra_key']}` in `{tfn['symbol']}`"},
                                *ik_s["steps"],
                            ],
                        }
                    )

    # Pass 3b: Record JNI BoundaryContractRecords (`jni_java_to_native` & `jni_native_to_java_upcall`)
    jni_upcalls_linked_py = 0
    for jl in jni_links:
        is_up = jl["binding_kind"] == "jni_upcall"
        if is_up:
            jni_upcalls_linked_py += 1
        j_short = jl["java_class"].rsplit(".", 1)[-1]
        src_s = jl["native_func"] if is_up else f"{j_short}.{jl['java_method']}"
        dst_s = f"{j_short}.{jl['java_method']}" if is_up else jl["native_func"]
        prof_s = "jni_ref_bridge"
        st_j = "linked"
        g_j: list[str] = []
        if not is_up and jl["native_func"] in c_by_name:
            cfid_j = c_by_name[jl["native_func"]]
            if cfid_j in jni_numeric_c_params_py:
                prof_s = "numeric_jint_constrained"
            if summaries[cfid_j]["param_to_sinks"]:
                st_j = "active_sink_summary"
            for gm_s in summaries[cfid_j]["normal_exit_param_guards"].values():
                for gn_s in gm_s:
                    if gn_s not in g_j:
                        g_j.append(gn_s)
        if len(boundary_contracts_py) < 128:
            boundary_contracts_py.append(
                {
                    "contract_kind": "jni_native_to_java_upcall" if is_up else "jni_java_to_native",
                    "source_symbol": src_s,
                    "target_symbol": dst_s,
                    "channel_keys": [jl["binding_kind"]],
                    "taint_profile": prof_s,
                    "guards_applied": sorted(g_j),
                    "status": st_j,
                }
            )

    # Pass 3c: Shannon EIG External Library Summary Ranker
    ext_agg_py: dict[str, list[Any]] = {}
    for obs in all_ext_obs_py:
        ent = ext_agg_py.setdefault(
            obs["ext_symbol"],
            [obs["owner_type"], obs["method_name"], obs["arity"], 0, 0, 0, set()],
        )
        if obs["sink_kind"]:
            ent[4] += 1
            ent[6].add(obs["sink_kind"])
        else:
            ent[3] += 1
            if obs["in_branch_guard"]:
                ent[5] += 1

    external_eig_py: list[dict[str, Any]] = []
    for ext_sym, (own_t, meth_n, ar_v, c_cnt, s_cnt, g_cnt, dsinks) in ext_agg_py.items():
        ml = meth_n.lower()
        if ml.startswith(("sanitize", "escape", "clean", "encode", "quote")):
            inf_role = "candidate_sanitizer_guard"
            priors = [0.25, 0.65, 0.10]
            p_prior = 0.48
            sugg = {"role": "sanitizer", "guards": ["escape", "path"], "clear_chars": ["shell_meta", "sql_quote", "html_js", "path_sep"]}
        elif ml.startswith(("isvalid", "validate", "verify", "check")) or g_cnt > 0:
            inf_role = "candidate_validator_predicate"
            priors = [0.20, 0.70, 0.10]
            p_prior = 0.45
            sugg = {"role": "validator", "guards": ["path", "host", "escape"]}
        elif ml.startswith(("toint", "parseint", "parselong")) or "hash" in ml:
            inf_role = "numeric_coercion"
            priors = [0.15, 0.60, 0.25]
            p_prior = 0.35
            sugg = {"role": "numeric_coercion"}
        else:
            inf_role = "taint_passthrough"
            priors = [0.72, 0.13, 0.15]
            p_prior = 0.56
            sugg = {"role": "passthrough"}
        h_before = _py_bin_entropy_bits(p_prior)
        h_after = (
            priors[0] * _py_bin_entropy_bits(min(p_prior + 0.36, 0.96))
            + priors[1] * _py_bin_entropy_bits(max(p_prior * 0.12, 0.03))
            + priors[2] * _py_bin_entropy_bits(0.02)
        )
        single_mi = max(h_before - h_after, 0.05)
        imp_mult = 1.45 if dsinks else 0.85
        p_weight = max(math.log1p(max(c_cnt, 1)) + 1.6 * s_cnt + 0.9 * g_cnt, 0.6)
        eig_bits = round(single_mi * imp_mult * p_weight, 4)
        external_eig_py.append(
            {
                "rank": 0,
                "external_symbol": ext_sym,
                "owner_type": own_t,
                "method_name": meth_n,
                "arity": ar_v,
                "eig_bits": eig_bits,
                "call_sites_count": max(c_cnt, 1),
                "affected_sink_paths": s_cnt,
                "downstream_sinks": sorted(dsinks),
                "inferred_role": inf_role,
                "prior_probs": priors,
                "suggested_contract": sugg,
            }
        )
    external_eig_py.sort(key=lambda r: (-r["eig_bits"], r["external_symbol"]))
    ext_eig_total = len(external_eig_py)
    external_eig_py = external_eig_py[:32]
    for i_e, rec_e in enumerate(external_eig_py, start=1):
        rec_e["rank"] = i_e

    dedup_findings: list[dict[str, Any]] = []
    seen_k: set[tuple[str, str, str]] = set()
    for fnd in findings:
        k = (fnd["entry_symbol"], fnd["sink_symbol"], fnd["violation_kind"])
        if k not in seen_k:
            seen_k.add(k)
            dedup_findings.append(fnd)

    return {
        "stats": {
            "functions_lowered": len(funcs),
            "scc_count": len(sccs),
            "jni_bridges_linked": len(jni_links),
            "max_chain_hops": max((x["hop_count"] for x in dedup_findings), default=0),
            "findings_count": len(dedup_findings),
            "ssa_const_disproofs_count": len(disproofs),
            "verified_guard_functions_count": len(verified_guards_out),
            "polymorphic_types_indexed": len(trans_subtypes_py),
            "cha_rta_call_edges": cha_rta_edges_py,
            "closures_lowered": closures_lowered_py,
            "callback_summaries_inferred": sum(1 for s in summaries if s["callback_effects"]),
            "boundary_contracts_verified": len(boundary_contracts_py),
            "ipc_extra_pairs_matched": ipc_extra_pairs_matched_py,
            "jni_upcalls_linked": jni_upcalls_linked_py,
            "external_eig_candidates_count": ext_eig_total,
        },
        "findings": dedup_findings,
        "ssa_const_disproofs": disproofs,
        "verified_guards": verified_guards_out,
        "jni_links": jni_links,
        "boundary_contracts": boundary_contracts_py,
        "external_eig_summaries": external_eig_py,
    }


# ============================================================================
# Public Pipeline Integration (`run_ir_ssa_multihop_analysis`)
# ============================================================================


def _read_lines_slice(root: Path, rel_path: str, start_line: int, end_line: int) -> str:
    fp = root / rel_path
    try:
        lines = fp.read_text(encoding="utf-8", errors="ignore").splitlines()
        s = max(0, start_line - 1)
        e = min(len(lines), max(start_line, end_line))
        return "\n".join(lines[s:e])
    except OSError:
        return ""


def _ensure_surface_node(
    root: Path,
    nodes: list[SurfaceNode],
    by_file_and_line: dict[tuple[str, int], SurfaceNode],
    by_file_and_method: dict[tuple[str, str], SurfaceNode],
    *,
    rel_path: str,
    symbol: str,
    class_name: str,
    method_name: str,
    start_line: int,
    end_line: int,
    language: str,
    signal: str,
) -> SurfaceNode:
    existing = by_file_and_line.get((rel_path, start_line)) or by_file_and_method.get((rel_path, method_name))
    if existing is not None:
        if signal and signal not in existing.signals:
            existing.signals.append(signal)
        return existing

    snippet = _read_lines_slice(root, rel_path, start_line, end_line)
    raw_id = f"{language}:{rel_path}:{start_line}:{symbol}"
    nid = hashlib.sha1(raw_id.encode("utf-8")).hexdigest()[:12]
    mod_name = str(Path(rel_path).parent).replace("\\", "/").lstrip(".")
    node = SurfaceNode(
        node_id=nid,
        language=language,
        file_path=rel_path,
        module_name="" if mod_name == "." else mod_name,
        class_name=class_name,
        method_name=method_name,
        start_line=start_line,
        end_line=max(start_line, end_line),
        line_count=max(1, end_line - start_line + 1),
        signals=[signal] if signal else ["exported_entry_lifecycle"],
        has_guard_check=False,
        priority_score=48.0,
        context={"materialized_by_ir_ssa": True},
        snippet=snippet or f"// {symbol} ({rel_path}:{start_line})",
    )
    nodes.append(node)
    by_file_and_line[(rel_path, start_line)] = node
    by_file_and_method[(rel_path, method_name)] = node
    return node


def run_ir_ssa_multihop_analysis(
    source_root: Path,
    rel_files: list[str],
    nodes: list[SurfaceNode],
    *,
    app_package: str = "",
    exported_classes: set[str] | None = None,
    unexported_classes: set[str] | None = None,
    max_hops: int = 12,
    external_summaries: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Run multi-core Rust (or pure-Python fallback) IR/SSA + Tarjan SCC summary engine.

    Enriches `nodes` in-place (materializing any untagged multi-hop entry or IDA `sub_XXXX`
    sink nodes, tagging K3 `ir_ssa_*` explicit violations, and attaching SSA constant-overwrite
    and path-infeasibility disproofs) and returns `(extra_edges, chain_bundles, meta)` in a dict.
    """
    cand_rels = [
        r for r in rel_files if Path(r).suffix.lower() in {".java", ".kt", ".c", ".cc", ".cpp", ".cxx"}
    ]
    if not cand_rels:
        return {
            "edges": [],
            "bundles": [],
            "stats": {"functions_lowered": 0},
            "jni_links": [],
            "boundary_contracts": [],
            "external_eig_summaries": [],
            "pierced_unexported_classes": [],
        }

    root = source_root.resolve() if source_root.is_dir() else source_root.parent.resolve()
    exp_list = sorted(exported_classes or ())
    unexp_list = sorted(unexported_classes or ())

    res = rust_analyze_ir_ssa(
        root,
        cand_rels,
        app_package=app_package,
        exported_classes=exp_list,
        unexported_classes=unexp_list,
        max_hops=max_hops,
        external_summaries=external_summaries,
    )
    backend = "rust_ir_ssa"
    if res is None:
        res = _python_analyze_ir_ssa(
            root,
            cand_rels,
            exp_list,
            unexp_list,
            max_hops=max_hops,
            external_summaries=external_summaries,
        )
        backend = "python_ir_ssa_fallback"

    by_file_and_line: dict[tuple[str, int], SurfaceNode] = {}
    by_file_and_method: dict[tuple[str, str], SurfaceNode] = {}
    for n in nodes:
        by_file_and_line[(n.file_path, n.start_line)] = n
        by_file_and_method.setdefault((n.file_path, n.method_name), n)

    # 0. Attach IR/SSA interprocedurally verified function guards (`void` throwing validators, sanitizer returns, boolean predicates)
    for vg in res.get("verified_guards") or ():
        rel_vg = str(vg["rel_path"])
        sline_vg = int(vg["start_line"])
        mname_vg = str(vg["method_name"])
        target_vg = by_file_and_line.get((rel_vg, sline_vg)) or by_file_and_method.get((rel_vg, mname_vg))
        if target_vg is not None:
            glist = [str(g) for g in (vg.get("guards") or ()) if g]
            if glist:
                cur_vg = target_vg.context.setdefault("ir_ssa_verified_guards", [])
                for g in glist:
                    if g not in cur_vg:
                        cur_vg.append(g)
                target_vg.has_guard_check = True

    # 1. Apply SSA disproofs (constant overwrite OR mutually-exclusive / dead-predicate infeasible path)
    for disp in res.get("ssa_const_disproofs") or ():
        rel = str(disp["rel_path"])
        sline = int(disp["start_line"])
        mname = str(disp["method_name"])
        target = by_file_and_line.get((rel, sline)) or by_file_and_method.get((rel, mname))
        if target is not None:
            dkind = str(disp.get("disproof_kind") or "const_overwrite")
            if dkind == "infeasible_path":
                target.context["ir_ssa_infeasible_path"] = True
            else:
                target.context["ir_ssa_const_overwritten"] = list(disp.get("overwritten_vars") or [])

    # 2. Materialize & enrich multi-hop findings, directed call-graph edges, and witness chain bundles
    extra_edges: list[tuple[str, str]] = []
    seen_edges: set[tuple[str, str]] = set()
    chain_bundles: list[dict[str, Any]] = []
    pierced_unexported_classes: set[str] = set()

    for idx_f, fnd in enumerate(res.get("findings") or (), start=1):
        vkind = str(fnd["violation_kind"])
        ssig = str(fnd["sink_signal"])
        hops = int(fnd["hop_count"])
        crosses_jni = bool(fnd["crosses_jni"])

        entry_node = _ensure_surface_node(
            root,
            nodes,
            by_file_and_line,
            by_file_and_method,
            rel_path=str(fnd["entry_rel_path"]),
            symbol=str(fnd["entry_symbol"]),
            class_name=str(fnd["entry_class"]),
            method_name=str(fnd["entry_method"]),
            start_line=int(fnd["entry_start_line"]),
            end_line=int(fnd["entry_end_line"]),
            language=str(fnd["entry_language"]),
            signal="jni_bridge" if crosses_jni else ssig,
        )
        sink_node = _ensure_surface_node(
            root,
            nodes,
            by_file_and_line,
            by_file_and_method,
            rel_path=str(fnd["sink_rel_path"]),
            symbol=str(fnd["sink_symbol"]),
            class_name=str(fnd["sink_class"]),
            method_name=str(fnd["sink_method"]),
            start_line=int(fnd["sink_start_line"]),
            end_line=int(fnd["sink_end_line"]),
            language=str(fnd["sink_language"]),
            signal=ssig,
        )

        # Clear any constant-overwrite or infeasible-path disproof if an active unguarded SSA violation fires
        for nd in (entry_node, sink_node):
            nd.context.pop("ir_ssa_const_overwritten", None)
            nd.context.pop("ir_ssa_infeasible_path", None)

        if ssig and ssig not in entry_node.signals:
            entry_node.signals.append(ssig)
        if ssig and ssig not in sink_node.signals:
            sink_node.signals.append(ssig)
        e_viols = entry_node.context.setdefault("ir_ssa_explicit_violations", [])
        if vkind not in e_viols:
            e_viols.append(vkind)
        s_viols = sink_node.context.setdefault("ir_ssa_explicit_violations", [])
        if vkind not in s_viols:
            s_viols.append(vkind)

        if crosses_jni:
            if "jni_bridge" not in entry_node.signals:
                entry_node.signals.append("jni_bridge")
            if "jni_bridge" not in sink_node.signals:
                sink_node.signals.append("jni_bridge")

        wchain = list(fnd.get("witness_chain") or [])
        if vkind == "ir_ssa_cross_component_ipc_taint_to_sink":
            sink_node.context.pop("manifest_explicitly_unexported", None)
            if sink_node.class_name:
                pierced_unexported_classes.add(sink_node.class_name.split("$", 1)[0])
            for st_w in wchain:
                if st_w.get("role") == "ipc_boundary_receive":
                    r_rel = str(st_w.get("rel_path") or "")
                    r_sym = str(st_w.get("symbol") or "")
                    r_m = r_sym.rsplit(".", 1)[-1] if "." in r_sym else r_sym
                    r_nd = by_file_and_line.get((r_rel, int(st_w.get("line") or 0))) or by_file_and_method.get((r_rel, r_m))
                    if r_nd is not None:
                        r_nd.context.pop("manifest_explicitly_unexported", None)
                        if ssig and ssig not in r_nd.signals:
                            r_nd.signals.append(ssig)
                        r_viols = r_nd.context.setdefault("ir_ssa_explicit_violations", [])
                        if vkind not in r_viols:
                            r_viols.append(vkind)
                        if r_nd.class_name:
                            pierced_unexported_classes.add(r_nd.class_name.split("$", 1)[0])
                        if r_nd.node_id != entry_node.node_id:
                            ek_r = (entry_node.node_id, r_nd.node_id)
                            if ek_r not in seen_edges:
                                seen_edges.add(ek_r)
                                extra_edges.append(ek_r)
        chain_rec = {
            "violation_kind": vkind,
            "sink_kind": fnd["sink_kind"],
            "hop_count": hops,
            "crosses_jni": crosses_jni,
            "via_field_or_offset": fnd.get("via_field_or_offset"),
            "guard_note": fnd.get("guard_note", ""),
            "entry_symbol": entry_node.symbol,
            "sink_symbol": sink_node.symbol,
            "steps": wchain,
        }
        entry_node.context.setdefault("ir_ssa_chains", []).append(chain_rec)
        if sink_node.node_id != entry_node.node_id:
            sink_node.context.setdefault("ir_ssa_chains", []).append(chain_rec)
            ek = (entry_node.node_id, sink_node.node_id)
            if ek not in seen_edges:
                seen_edges.add(ek)
                extra_edges.append(ek)

        chain_bundles.append(
            {
                "chain_id": f"SSA-{idx_f:03d}",
                "engine": backend,
                "violation_kind": vkind,
                "hop_count": hops,
                "crosses_jni": crosses_jni,
                "via_field_or_offset": fnd.get("via_field_or_offset"),
                "guard_note": fnd.get("guard_note", ""),
                "entry_node_id": entry_node.node_id,
                "entry_symbol": entry_node.symbol,
                "entry_file": entry_node.file_path,
                "sink_node_id": sink_node.node_id,
                "sink_symbol": sink_node.symbol,
                "sink_file": sink_node.file_path,
                "sink_line": int(fnd["sink_line"]),
                "path_symbols": [str(st["symbol"]) for st in wchain],
                "steps": wchain,
            }
        )

    stats = dict(res.get("stats") or {})
    stats["backend"] = backend
    return {
        "edges": extra_edges,
        "bundles": chain_bundles,
        "stats": stats,
        "jni_links": list(res.get("jni_links") or []),
        "boundary_contracts": list(res.get("boundary_contracts") or []),
        "external_eig_summaries": list(res.get("external_eig_summaries") or []),
        "pierced_unexported_classes": sorted(pierced_unexported_classes),
    }
