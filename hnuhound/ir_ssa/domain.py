"""Pure-Python IR/SSA v3 abstract domain lattices, 233-slot JNI vtable offsets, Tarjan SCC, and closure extractor."""

from __future__ import annotations

import math
import re
from typing import Any

from .lexer_utils import _find_brace_py, _py_find_matching_paren, _py_split_top_args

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
    r"(?m)^[ \t]*(?:@[A-Za-z_][\w.]*(?:\([^)\n]{0,120}\))?\s+)*(?:(?:public|protected|private|static|final|synchronized)\s+)*native\s+[\w$.<>\[\]]+\s+([A-Za-z_$][\w$]*)\s*\(([^;{}]{0,420})\)\s*(?:throws\s+[\w$.\s,]+)?\s*;|"
    r"^[ \t]*(?:@[A-Za-z_][\w.]*(?:\([^)\n]{0,120}\))?\s+)*(?:(?:public|protected|private|internal|override)\s+)*external\s+fun\s+([A-Za-z_$][\w$]*)\s*\(([^;{}]{0,420})\)"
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
    "deserialization": _PY_VULN_CMD,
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
    "deserialization": ("deserialization", "deserialization"),
    "format_string": ("format_string", "unsafe_mem_copy"),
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



# Android Intent & PendingIntent Bitfield Lattice (`_PY_IFLAG_*`)
_PY_IFLAG_NONE = 0
_PY_IFLAG_GRANT_READ_URI = 1 << 0
_PY_IFLAG_GRANT_WRITE_URI = 1 << 1
_PY_IFLAG_GRANT_PERSISTABLE_URI = 1 << 2
_PY_IFLAG_GRANT_PREFIX_URI = 1 << 3
_PY_IFLAG_PI_IMMUTABLE = 1 << 4
_PY_IFLAG_PI_MUTABLE = 1 << 5
_PY_IFLAG_PI_UPDATE_CURRENT = 1 << 6
_PY_IFLAG_PI_ONE_SHOT = 1 << 7
_PY_IFLAG_GRANT_ANY_URI = (
    _PY_IFLAG_GRANT_READ_URI
    | _PY_IFLAG_GRANT_WRITE_URI
    | _PY_IFLAG_GRANT_PERSISTABLE_URI
    | _PY_IFLAG_GRANT_PREFIX_URI
)


def _py_is_sdk_cond(cond: str) -> bool:
    return any(k in cond for k in ("SDK_INT", "Build.VERSION", "VERSION_CODES", "BuildCompat.isAtLeast"))


def _py_parse_flag_atom(raw: str, in_intent_ctx: bool = False) -> int | None:
    t = raw.strip()
    if not t:
        return None
    tail = t.rsplit(".", 1)[-1].strip()
    table = {
        "FLAG_IMMUTABLE": _PY_IFLAG_PI_IMMUTABLE,
        "FLAG_MUTABLE": _PY_IFLAG_PI_MUTABLE,
        "FLAG_UPDATE_CURRENT": _PY_IFLAG_PI_UPDATE_CURRENT,
        "FLAG_ONE_SHOT": _PY_IFLAG_PI_ONE_SHOT,
        "FLAG_GRANT_READ_URI_PERMISSION": _PY_IFLAG_GRANT_READ_URI,
        "FLAG_GRANT_WRITE_URI_PERMISSION": _PY_IFLAG_GRANT_WRITE_URI,
        "FLAG_GRANT_PERSISTABLE_URI_PERMISSION": _PY_IFLAG_GRANT_PERSISTABLE_URI,
        "FLAG_GRANT_PREFIX_URI_PERMISSION": _PY_IFLAG_GRANT_PREFIX_URI,
    }
    if tail in table:
        return table[tail]
    if tail.startswith("FLAG_") and re.match(r"^[A-Z0-9_]+$", tail):
        return 0
    ts = re.sub(r"[uUlL]+$", "", t)
    try:
        n = int(ts, 0)
    except ValueError:
        return None
    if n < 0:
        return None
    if n == 0:
        return 0
    m = 0
    if n & 0x04000000:
        m |= _PY_IFLAG_PI_IMMUTABLE
    if n & 0x02000000:
        m |= _PY_IFLAG_PI_MUTABLE
    if n & 0x08000000:
        m |= _PY_IFLAG_PI_UPDATE_CURRENT
    if n & 0x40000000:
        m |= _PY_IFLAG_PI_ONE_SHOT
    if in_intent_ctx:
        if n & 0x01:
            m |= _PY_IFLAG_GRANT_READ_URI
        if n & 0x02:
            m |= _PY_IFLAG_GRANT_WRITE_URI
        if n & 0x40:
            m |= _PY_IFLAG_GRANT_PERSISTABLE_URI
        if n & 0x80:
            m |= _PY_IFLAG_GRANT_PREFIX_URI
    return m if (m != 0 or in_intent_ctx) else None


def _py_flag_exact(bits: int) -> dict[str, Any]:
    return {"must": bits, "may": bits, "sdk_imm": False, "cleared": 0}


def _py_flag_or(a: dict[str, Any], b: dict[str, Any]) -> dict[str, Any]:
    may = a["may"] | b["may"]
    return {
        "must": a["must"] | b["must"],
        "may": may,
        "sdk_imm": (a["sdk_imm"] or b["sdk_imm"]) and ((may & _PY_IFLAG_PI_MUTABLE) == 0),
        "cleared": (a["cleared"] & ~b["may"]) | (b["cleared"] & ~a["may"]),
    }


def _py_flag_clear(a: dict[str, Any], rem: dict[str, Any]) -> dict[str, Any]:
    return {
        "must": a["must"] & ~rem["may"],
        "may": a["may"] & ~rem["must"],
        "sdk_imm": a["sdk_imm"] and ((rem["may"] & _PY_IFLAG_PI_IMMUTABLE) == 0),
        "cleared": a["cleared"] | rem["must"],
    }


def _py_flag_set_overwrite(nf: dict[str, Any]) -> dict[str, Any]:
    return {
        "must": nf["must"],
        "may": nf["may"],
        "sdk_imm": nf["sdk_imm"],
        "cleared": _PY_IFLAG_GRANT_ANY_URI & ~nf["may"],
    }


def _py_flag_join(items: list[dict[str, Any]], is_sdk_branch: bool) -> dict[str, Any]:
    if not items:
        return _py_flag_exact(0)
    must = items[0]["must"]
    may = 0
    cleared = items[0]["cleared"]
    any_sdk = False
    for it in items:
        must &= it["must"]
        may |= it["may"]
        cleared &= it["cleared"]
        any_sdk = any_sdk or bool(it["sdk_imm"])
    sdk_imm = ((may & _PY_IFLAG_PI_MUTABLE) == 0) and ((may & _PY_IFLAG_PI_IMMUTABLE) != 0) and (is_sdk_branch or any_sdk)
    return {"must": must, "may": may, "sdk_imm": sdk_imm, "cleared": cleared}


def _py_flag_is_immutable(ff: dict[str, Any]) -> bool:
    return ((ff["may"] & _PY_IFLAG_PI_MUTABLE) == 0) and (
        bool(ff["must"] & _PY_IFLAG_PI_IMMUTABLE) or bool(ff["sdk_imm"])
    )
