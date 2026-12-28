"""v2.7.0 Multi-Hop Fault-Tolerant Micro-IR / CFG-SSA & Jadx-to-IDA JNI Flow Integration.

Bridges `rust_core::ir_ssa` (`hnuhound_analyze_ir_ssa_json`) into Hnuhound's `SurfaceNode`
graph, Kleene K3 formal verdicts, and `chains.json` witness bundles, with a self-contained
pure-Python micro-SSA + Tarjan SCC fallback when `HNUHOUND_DISABLE_RUST=1`.
"""

from __future__ import annotations

import hashlib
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
    r"\(\s*\*\s*(?:\([^()]{0,140}\([^()]{0,140}\)\s*\([^()]{0,180}\)\s*\)|\(\s*(?:_QWORD|_DWORD|long|int|void)\s*\*\s*\*\s*\))?\s*\(\s*\*\s*(?:\(\s*(_QWORD|_DWORD|long|int|uint64_t|uint32_t)\s*\*\s*\))?\s*([A-Za-z_]\w*)\s*\+\s*(0x[0-9A-Fa-f]+|\d+)[uUlL]{0,3}\s*\)\s*\)\s*\(([^;\n]{0,240})\)"
)
_PY_CONST_RE = re.compile(
    r'^\s*(?:"(?:\\.|[^"\\+$])*"|\'(?:\\.|[^\'\\])*\'|-?(?:0x[0-9A-Fa-f]+|\d+(?:\.\d+)?)[uUlLfF]*|true|false|null|nullptr|NULL)\s*$'
)
_PY_SRC_API_RE = re.compile(
    r"\b(getIntent|getData|getDataString|getStringExtra|getIntExtra|getLongExtra|getByteArrayExtra|getStringArrayExtra|getParcelableExtra|getSerializableExtra|getQueryParameter|parseUri|ReadString|ReadBuffer|ReadRawData|copy_from_user|recv|getenv)\s*\("
)
_PY_FIXED_ARR_RE = re.compile(
    r"\b(?:char|unsigned\s+char|uint8_t|int8_t|_BYTE|wchar_t|short|int|_DWORD)\s+([A-Za-z_]\w*)\s*\[\s*(?:0x[0-9A-Fa-f]+|\d+)\s*\]"
)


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


def _python_analyze_ir_ssa(
    source_root: Path,
    rel_files: list[str],
    exported_classes: list[str],
    unexported_classes: list[str],
    max_hops: int = 12,
) -> dict[str, Any]:
    """Self-contained pure-Python micro-SSA + Tarjan SCC multi-hop analyzer for `HNUHOUND_DISABLE_RUST=1`."""
    root = source_root.resolve() if source_root.is_dir() else source_root.parent.resolve()
    funcs: list[dict[str, Any]] = []
    native_decls: list[tuple[str, str, str, str]] = []
    reg_natives: list[tuple[str, str, str, str, int]] = []
    has_java = False

    java_hdr_re = re.compile(
        r"(?m)^[ \t]*(?:@[A-Za-z_][\w.]*(?:\([^)\n]{0,120}\))?\s+)*(?:(?:public|protected|private|internal|open|override|static|final|synchronized|suspend)\s+)*(?:fun\s+([A-Za-z_$][\w$]*)\s*\(([^;{}]{0,360})\)[^{;]{0,80}\{|(?:[\w$.<>\[\]]+\s+)?([A-Za-z_$][\w$]*)\s*\(([^;{}]{0,360})\)[^{;]{0,80}\{)"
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
            cm = re.search(r"\b(?:class|object|interface)\s+([A-Za-z_$][\w$]*)\b", clean)
            outer_cls = cm.group(1) if cm else stem
            fqcn = f"{pkg}.{outer_cls}" if pkg else outer_cls
            for nm in _PY_NATIVE_DECL_RE.finditer(clean):
                mname = nm.group(1) or nm.group(3)
                if mname:
                    native_decls.append((fqcn, outer_cls, mname, rel))

            # Collect inner classes too (`class d { ... }`)
            cls_spans: list[tuple[int, int, str]] = []
            for icm in re.finditer(r"\b(?:class|object)\s+([A-Za-z_$][\w$]*)[^{;]{0,200}\{", clean):
                cb = _find_brace_py(clean, icm.end() - 1)
                if cb != -1:
                    cls_spans.append((icm.end() - 1, cb, icm.group(1)))

            for mm in java_hdr_re.finditer(clean):
                mname = mm.group(1) or mm.group(3) or ""
                praw = mm.group(2) if mm.group(1) else (mm.group(4) or "")
                if not mname or mname in {"if", "for", "while", "switch", "catch", "when", "synchronized"} or "$r8$lambda$" in mname:
                    continue
                ob = mm.end() - 1
                cb = _find_brace_py(clean, ob)
                if cb == -1:
                    continue
                enc_cls = outer_cls
                best_l = 10**9
                for cs, ce, cn in cls_spans:
                    if cs < mm.start() < ce and (ce - cs) < best_l:
                        best_l = ce - cs
                        enc_cls = cn
                if mname == enc_cls:
                    mname = "<init>"
                pnames: list[str] = []
                for seg in [x.strip() for x in praw.split(",") if x.strip()]:
                    b_eq = seg.split("=")[0].strip()
                    if ":" in b_eq and ext == "kt":
                        pnames.append(b_eq.split(":")[0].split()[-1])
                    else:
                        toks = b_eq.replace("[]", " ").replace("...", " ").split()
                        if toks:
                            pnames.append(toks[-1])
                anns = re.findall(r"@([A-Za-z_]\w*)", raw[max(0, mm.start() - 120) : mm.end()])
                sline = clean.count("\n", 0, mm.start()) + 1
                eline = clean.count("\n", 0, cb) + 1
                funcs.append(
                    {
                        "id": len(funcs),
                        "lang": "java",
                        "rel_path": rel,
                        "class_name": enc_cls,
                        "method_name": mname,
                        "symbol": f"{enc_cls}.{mname}",
                        "start_line": sline,
                        "end_line": eline,
                        "params": pnames,
                        "annotations": anns,
                        "body": clean[ob + 1 : cb],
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
                        "is_jni_export": fname.startswith("Java_"),
                    }
                )

    if not funcs:
        return {"stats": {"functions_lowered": 0}, "findings": [], "ssa_const_disproofs": [], "jni_links": []}

    by_cls_m: dict[tuple[str, str], list[int]] = {}
    by_name: dict[str, list[int]] = {}
    c_by_name: dict[str, int] = {}
    for f in funcs:
        by_cls_m.setdefault((f["class_name"], f["method_name"]), []).append(f["id"])
        by_name.setdefault(f["method_name"], []).append(f["id"])
        if f["lang"] != "java":
            c_by_name[f["method_name"]] = f["id"]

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

    exp_short = {c.rsplit(".", 1)[-1] for c in exported_classes}
    unexp_short = {c.rsplit(".", 1)[-1] for c in unexported_classes}

    def resolve_callees_py(fid: int, recv_hint: str, cname: str, is_ctor: bool) -> list[tuple[int, bool]]:
        caller = funcs[fid]
        if is_ctor:
            return [(i, False) for i in by_cls_m.get((recv_hint, "<init>"), ())]
        eff_cls = caller["class_name"] if recv_hint in {"", "this"} else recv_hint
        if caller["lang"] == "java" and (eff_cls, cname) in jni_map:
            return [(jni_map[(eff_cls, cname)], True)]
        if (eff_cls, cname) in by_cls_m:
            return [(i, False) for i in by_cls_m[(eff_cls, cname)]]
        if (caller["class_name"], cname) in by_cls_m:
            return [(i, False) for i in by_cls_m[(caller["class_name"], cname)]]
        cands = [i for i in by_name.get(cname, ()) if (funcs[i]["lang"] == "java") == (caller["lang"] == "java")]
        if 0 < len(cands) <= 3 and (len(cname) >= 3 or caller["lang"] != "java"):
            return [(i, False) for i in cands]
        return []

    # Build adjacency & Tarjan SCC
    adj: list[list[int]] = [[] for _ in funcs]
    call_tok_re = re.compile(r"\b(?:new\s+([A-Za-z_$][\w$]*)|(?:([A-Za-z_$][\w$]*)\s*(?:\.|->)\s*)?([A-Za-z_$][\w$]*))\s*\(")
    for f in funcs:
        seen_c: set[int] = set()
        for cm in call_tok_re.finditer(f["body"]):
            if cm.group(1):
                targets = resolve_callees_py(f["id"], cm.group(1), "<init>", True)
            else:
                targets = resolve_callees_py(f["id"], cm.group(2) or "", cm.group(3) or "", False)
            for tid, _ in targets:
                if tid != f["id"] and tid not in seen_c:
                    seen_c.add(tid)
                    adj[f["id"]].append(tid)

    sccs = _tarjan_scc_py(len(funcs), adj)
    summaries: list[dict[str, Any]] = [
        {"param_to_ret": set(), "source_to_ret": [], "param_guards": {}, "param_to_field": [], "param_to_offset": [], "param_to_sinks": [], "field_to_sinks": []}
        for _ in funcs
    ]
    tainted_fields: dict[tuple[str, str], tuple[str, int]] = {}
    findings: list[dict[str, Any]] = []
    disproofs: list[dict[str, Any]] = []

    sink_map = {
        "exec": ("command_exec", "command_exec"),
        "system": ("command_exec", "command_exec"),
        "popen": ("command_exec", "command_exec"),
        "dlopen": ("dlopen_load", "command_process"),
        "loadUrl": ("web_view_load", "webview_config"),
        "loadData": ("web_view_load", "webview_config"),
        "loadDataWithBaseURL": ("web_view_load", "webview_config"),
        "evaluateJavascript": ("web_view_load", "webview_config"),
        "rawQuery": ("sql_raw", "sql_provider"),
        "execSQL": ("sql_raw", "sql_provider"),
        "sqlite3_exec": ("sql_raw", "sql_provider"),
        "startActivity": ("intent_redirect", "intent_redirection"),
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
                # Lightweight line-by-line SSA state: var -> {"origins": set, "guards": set, "const": bool, "fixed_buf": bool, "alloc_by": set, "partial_phi": bool}
                env: dict[str, dict[str, Any]] = {}
                local_types: dict[str, str] = {}
                ever_tainted: set[str] = set()
                overwritten_const: set[str] = set()
                any_sink = False
                any_tainted_sink = False

                if f.get("is_serializable") and f["method_name"] in {"finalize", "readObject"}:
                    for fm_s in re.finditer(r"\bprivate\s+(?:long|int|String)\s+([A-Za-z_$][\w$]*)\s*;", clean):
                        fn_s = fm_s.group(1)
                        env[fn_s] = {"origins": {("src", f"serializable_field:{fn_s}", f["start_line"])}, "guards": set(), "const": False, "fixed_buf": False, "alloc_by": set(), "partial_phi": False}
                for idx_p, pn in enumerate(f["params"]):
                    origs = {("param", idx_p)}
                    if (f["lang"] != "java" and is_entry and idx_p >= 2) or (
                        f["lang"] == "java" and set(f["annotations"]) & {"JavascriptInterface", "RequestMapping", "GetMapping", "PostMapping"}
                    ):
                        origs.add(("src", f"param:{pn}", f["start_line"]))
                    env[pn] = {"origins": origs, "guards": set(), "const": False, "fixed_buf": False, "alloc_by": set(), "partial_phi": False}

                s_p2r: set[int] = set()
                s_s2r: list[tuple[str, int]] = []
                s_pguards: dict[int, set[str]] = {}
                s_p2f: list[tuple[int, str, str, int]] = []
                s_p2off: list[tuple[int, int, str, int]] = []
                s_p2sinks: list[dict[str, Any]] = []
                s_f2sinks: list[dict[str, Any]] = []
                local_offsets: dict[tuple[str, str], set[Any]] = {}

                lines = f["body"].splitlines()
                block_kinds: list[str] = []
                in_partial_if = False
                partial_if_vars: set[str] = set()

                for l_off, raw_ln in enumerate(lines):
                    ln = f["start_line"] + l_off + 1
                    st = raw_ln.strip()
                    if not st:
                        continue
                    pre_depth = sum(1 for k in block_kinds if k == "cond")
                    closes_b = st.count("}")
                    for _ in range(closes_b):
                        if block_kinds:
                            block_kinds.pop()
                    opens_b = st.count("{")
                    if opens_b > 0:
                        bkind = "try" if (st.startswith("try") or "catch" in st or "finally" in st) else "cond"
                        for _ in range(opens_b):
                            block_kinds.append(bkind)
                    post_cond_depth = sum(1 for k in block_kinds if k == "cond")
                    if post_cond_depth == 0 and in_partial_if:
                        for pv in partial_if_vars:
                            if pv in env:
                                env[pv] = {**env[pv], "guards": set(), "partial_phi": True}
                        in_partial_if = False
                        partial_if_vars.clear()
                    if st == "}":
                        continue

                    m_arr = _PY_FIXED_ARR_RE.search(st)
                    if m_arr:
                        env[m_arr.group(1)] = {"origins": set(), "guards": set(), "const": False, "fixed_buf": True, "alloc_by": set(), "partial_phi": False}
                        continue

                    # Early-return vs partial-branch guard detection
                    if st.startswith("if ") or st.startswith("if("):
                        has_exit = "return" in st or (l_off + 1 < len(lines) and "return" in lines[l_off + 1])
                        gkind = None
                        if re.search(r"\b(?:isWikimediaAuthority|isTrustedHost|isAllowedHost|verifyHost|equals)\b|\.endsWith\s*\(\s*\"\.", st):
                            gkind = "host"
                        elif re.search(r"\b(?:getCanonicalPath|realpath|PathToRealPath)\b", st):
                            gkind = "path"
                        elif re.search(r"\(\s*unsigned[^)]*\)\s*[A-Za-z_]\w*\s*(?:<=|<|>|>=)|[A-Za-z_]\w*\s*(?:<=|<|>|>=)\s*(?:0x[0-9A-Fa-f]+|[1-9]\d*|sizeof)", st):
                            gkind = "upper"
                        elif re.search(r"\b[A-Za-z_]\w*\s*(?:<|>=)\s*0\b", st):
                            gkind = "lower"
                        else:
                            for cm_g in re.finditer(r"(?:([A-Za-z_$][\w$]*)\.)?([A-Za-z_$][\w$]*)\s*\(\s*([A-Za-z_$][\w$]*)\s*\)", st):
                                r_g = local_types.get(cm_g.group(1) or "", cm_g.group(1) or "")
                                for cf_g, _ in resolve_callees_py(fid, r_g, cm_g.group(2), False):
                                    if 0 in summaries[cf_g]["param_guards"]:
                                        gkind = next(iter(summaries[cf_g]["param_guards"][0]))
                        if gkind:
                            for tok in re.findall(r"\b([A-Za-z_]\w*)\b", st):
                                if tok in env:
                                    if has_exit and pre_depth == 0:
                                        env[tok] = {**env[tok], "guards": set(env[tok]["guards"]) | {gkind}}
                                    elif gkind != "lower":
                                        in_partial_if = True
                                        partial_if_vars.add(tok)
                        continue

                    # IDA pointer-offset store `*(_QWORD *)(a1 + 24) = v6`
                    m_poff = re.match(r"^\*\s*\(\s*(?:const\s+|unsigned\s+)*(?:_QWORD|_DWORD|__int64|long|int|char|void)(?:\s*\*)+(?:\s*)\)\s*\(\s*([A-Za-z_]\w*)\s*\+\s*(\d+)[uUlL]*\s*\)\s*=\s*(.+?);?$", st)
                    if m_poff:
                        bvar, boff, rhs_s = m_poff.group(1), f"off_{m_poff.group(2)}", m_poff.group(3)
                        origs_r = set()
                        for t in re.findall(r"\b([A-Za-z_]\w*)\b", rhs_s):
                            if t in env:
                                origs_r |= env[t]["origins"]
                        local_offsets.setdefault((bvar, boff), set()).update(origs_r)
                        if bvar in env:
                            for bo in env[bvar]["origins"]:
                                if bo[0] == "param":
                                    for ro in origs_r:
                                        if ro[0] == "param":
                                            s_p2off.append((ro[1], bo[1], boff, ln))
                        continue

                    # Class field store `this.f = rhs;`
                    m_fstore = re.match(r"^(?:this|[A-Za-z_$][\w$]*\.this)\.([A-Za-z_$][\w$]*)\s*=\s*(.+?);?$", st)
                    if m_fstore:
                        fld_n, rhs_s = m_fstore.group(1), m_fstore.group(2)
                        for t in re.findall(r"\b([A-Za-z_$][\w$]*)\b", rhs_s):
                            if t in env:
                                for ro in env[t]["origins"]:
                                    if ro[0] == "param":
                                        s_p2f.append((ro[1], f["class_name"], fld_n, ln))
                                    elif ro[0] == "src":
                                        tainted_fields[(f["class_name"], fld_n)] = (f"{ro[1]} -> {f['class_name']}.{fld_n}", ln)
                        continue

                    # Return statement
                    if st.startswith("return "):
                        rexpr = st[7:].rstrip(";").strip()
                        if re.search(r"\b(?:getCanonicalPath|realpath)\b", rexpr):
                            for t in re.findall(r"\b([A-Za-z_$][\w$]*)\b", rexpr):
                                if t in env:
                                    for ro in env[t]["origins"]:
                                        if ro[0] == "param":
                                            s_pguards.setdefault(ro[1], set()).add("path")
                        if re.search(r"\.(?:equals|equalsIgnoreCase)\s*\(\s*\"(?:https?://)?[A-Za-z0-9.-]+\.[A-Za-z]{2,}[^\"]*\"", rexpr) or re.search(r"(?:<=|<)\s*(?:0x[0-9A-Fa-f]+|[1-9]\d*)", rexpr):
                            gk = "host" if "equals" in rexpr else "upper"
                            for t in re.findall(r"\b([A-Za-z_$][\w$]*)\b", rexpr):
                                if t in env:
                                    for ro in env[t]["origins"]:
                                        if ro[0] == "param":
                                            s_pguards.setdefault(ro[1], set()).add(gk)
                        if _PY_SRC_API_RE.search(rexpr):
                            s_s2r.append((_PY_SRC_API_RE.search(rexpr).group(1), ln))
                        for t in re.findall(r"\b([A-Za-z_$][\w$]*)\b", rexpr):
                            if t in env:
                                for ro in env[t]["origins"]:
                                    if ro[0] == "param":
                                        s_p2r.add(ro[1])
                                    elif ro[0] == "src":
                                        s_s2r.append((ro[1], ro[2]))

                    # Assignment `lhs = rhs`
                    if "=" in st and not st.startswith(("if", "while", "for")):
                        parts_eq = st.rstrip(";").split("=", 1)
                        if len(parts_eq) == 2 and not parts_eq[0].endswith(("!", "<", ">", "=")) and not parts_eq[1].startswith("="):
                            lhs_s, rhs_s = parts_eq[0].strip(), parts_eq[1].strip()
                            lhs_toks = lhs_s.replace("*", " ").split()
                            vname = lhs_toks[-1] if lhs_toks else ""
                            if len(lhs_toks) >= 2 and lhs_toks[0] not in {"val", "var", "const", "final"}:
                                local_types[vname] = lhs_toks[-2]
                            m_new = re.search(r"\bnew\s+([A-Za-z_$][\w$]*)\s*\(", rhs_s)
                            if m_new:
                                local_types[vname] = m_new.group(1)

                            if _PY_CONST_RE.match(rhs_s):
                                if vname in ever_tainted:
                                    overwritten_const.add(vname)
                                env[vname] = {"origins": set(), "guards": set(), "const": True, "fixed_buf": False, "alloc_by": set(), "partial_phi": False}
                                continue

                            new_origs: set[Any] = set()
                            new_guards: set[str] = set()
                            alloc_by: set[Any] = set()
                            p_phi = False

                            # IDA JNI vtable call on RHS
                            mv = _PY_JNI_VTABLE_RE.search(rhs_s)
                            if mv:
                                off_i = int(mv.group(3), 0)
                                japi = _py_lookup_jni_offset(off_i, mv.group(1) in {"_DWORD", "int"}, mv.group(1) in {"_QWORD", "long"} or "LL" in rhs_s)
                                vargs = [a.strip() for a in mv.group(4).split(",")]
                                if japi and len(vargs) >= 2 and vargs[1] in env:
                                    new_origs |= env[vargs[1]]["origins"]
                                    new_guards |= env[vargs[1]]["guards"]

                            if _PY_SRC_API_RE.search(rhs_s) or "intent.data" in rhs_s:
                                lbl = _PY_SRC_API_RE.search(rhs_s).group(1) if _PY_SRC_API_RE.search(rhs_s) else "intent.data"
                                new_origs.add(("src", lbl, ln))

                            # Pointer offset load `*(_QWORD *)(a1 + 24)`
                            m_pload = re.search(r"\*\s*\(\s*(?:const\s+|unsigned\s+)*(?:_QWORD|_DWORD|__int64|long|int|char|void)(?:\s*\*)+(?:\s*)\)\s*\(\s*([A-Za-z_]\w*)\s*\+\s*(\d+)[uUlL]*\s*\)", rhs_s)
                            if m_pload:
                                b_n, b_o = m_pload.group(1), f"off_{m_pload.group(2)}"
                                new_origs |= local_offsets.get((b_n, b_o), set())
                                if b_n in env:
                                    for bo in env[b_n]["origins"]:
                                        if bo[0] == "param":
                                            new_origs.add(("offset", bo[1], b_o))

                            # Class field load `this.f`
                            for fm_l in re.finditer(r"(?:this\.)?([A-Za-z_$][\w$]*)", rhs_s):
                                fn_cand = fm_l.group(1)
                                if (f["class_name"], fn_cand) in tainted_fields:
                                    sl, swl = tainted_fields[(f["class_name"], fn_cand)]
                                    new_origs.add(("src", sl, swl))

                            if re.search(r"\b(?:malloc|calloc|alloca)\s*\(", rhs_s):
                                for t in re.findall(r"\b([A-Za-z_]\w*)\b", rhs_s):
                                    if t in env:
                                        alloc_by |= env[t]["origins"]
                            else:
                                for t in re.findall(r"\b([A-Za-z_$][\w$]*)\b", rhs_s):
                                    if t in env and not env[t]["const"]:
                                        new_origs |= env[t]["origins"]
                                        new_guards |= env[t]["guards"]
                                        p_phi |= env[t]["partial_phi"]

                            # Interprocedural return summary on RHS call
                            for cm_r in call_tok_re.finditer(rhs_s):
                                is_c = bool(cm_r.group(1))
                                cname_r = "<init>" if is_c else (cm_r.group(3) or "")
                                recv_r = cm_r.group(1) if is_c else (local_types.get(cm_r.group(2) or "", cm_r.group(2) or ""))
                                lp_i = rhs_s.find("(", cm_r.start())
                                rp_i = rhs_s.rfind(")")
                                cargs = [a.strip() for a in rhs_s[lp_i + 1 : rp_i].split(",")] if (lp_i != -1 and rp_i > lp_i) else []
                                for cf_r, is_j in resolve_callees_py(fid, recv_r, cname_r, is_c):
                                    sh = 2 if is_j else 0
                                    for p_i in summaries[cf_r]["param_to_ret"]:
                                        if p_i >= sh and (p_i - sh) < len(cargs):
                                            ca = cargs[p_i - sh]
                                            if ca in env:
                                                new_origs |= env[ca]["origins"]
                                    for sl, swl in summaries[cf_r]["source_to_ret"]:
                                        new_origs.add(("src", sl, swl))
                                    for p_i, fcls, ffld, fln in summaries[cf_r]["param_to_field"]:
                                        if p_i >= sh and (p_i - sh) < len(cargs):
                                            for ca_t in re.findall(r"\b([A-Za-z_$][\w$]*)\b", cargs[p_i - sh]):
                                                if ca_t in env:
                                                    for ro in env[ca_t]["origins"]:
                                                        if ro[0] == "src":
                                                            tainted_fields[(fcls, ffld)] = (f"{ro[1]} -> {fcls}.{ffld}", fln)

                            if re.search(r"\b(?:getCanonicalPath|realpath)\b", rhs_s):
                                new_guards.add("path")
                            if re.search(r"\b(?:escapeshellarg|quote)\b", rhs_s):
                                new_guards.add("escape")
                            if new_origs:
                                ever_tainted.add(vname)
                            env[vname] = {"origins": new_origs, "guards": new_guards, "const": False, "fixed_buf": False, "alloc_by": alloc_by, "partial_phi": p_phi}

                    # Mutator `sb.append(x)`
                    m_app = re.search(r"\b([A-Za-z_$][\w$]*)\.(?:append|putExtra|setData)\s*\((.+)\)", st)
                    if m_app and m_app.group(1) in env:
                        rv_n = m_app.group(1)
                        for t in re.findall(r"\b([A-Za-z_$][\w$]*)\b", m_app.group(2)):
                            if t in env and t != rv_n:
                                env[rv_n]["origins"] |= env[t]["origins"]
                                if env[rv_n]["origins"]:
                                    ever_tainted.add(rv_n)

                    # Check direct & multi-hop calls on this line
                    for cm_c in call_tok_re.finditer(st):
                        is_c = bool(cm_c.group(1))
                        cname_c = cm_c.group(1) if is_c else (cm_c.group(3) or "")
                        lp_i = st.find("(", cm_c.start())
                        rp_i = st.rfind(")")
                        cargs = [a.strip() for a in st[lp_i + 1 : rp_i].split(",") if a.strip()] if (lp_i != -1 and rp_i > lp_i) else []

                        if cname_c in sink_map:
                            any_sink = True
                            skind, ssig = sink_map[cname_c]
                            t_idx = 2 if skind == "mem_copy_length" else (1 if cname_c in {"strcpy", "sqlite3_exec", "loadDataWithBaseURL"} else (2 if cname_c == "sprintf" else 0))
                            if t_idx < len(cargs):
                                targ_expr = cargs[t_idx]
                                if skind == "mem_copy_length" and cargs[0] in env and env[cargs[0]]["alloc_by"]:
                                    continue
                                t_origs: set[Any] = set()
                                t_guards: set[str] = set()
                                p_phi = False
                                for t in re.findall(r"\b([A-Za-z_$][\w$]*)\b", targ_expr):
                                    if t in env and not env[t]["const"]:
                                        t_origs |= env[t]["origins"]
                                        t_guards |= env[t]["guards"]
                                        p_phi |= env[t]["partial_phi"]
                                req_g = {"mem_copy_length": "upper", "mem_copy_unbounded_src": "upper", "path_file_io": "path", "web_view_load": "host", "command_exec": "escape", "dlopen_load": "path", "sql_raw": "escape"}.get(skind, "auth")
                                if t_origs:
                                    any_tainted_sink = True
                                if t_origs and req_g not in t_guards:
                                    for o in t_origs:
                                        if o[0] == "param":
                                            s_p2sinks.append({"param_idx": o[1], "sink_kind": skind, "sink_sig": ssig, "hops": 0, "sink_fid": fid, "sink_line": ln, "crosses_jni": False, "partial_phi": p_phi, "steps": [{"symbol": f["symbol"], "rel_path": f["rel_path"], "line": ln, "role": "sink", "detail": f"sink `{cname_c}`"}]})
                                        elif o[0] == "offset":
                                            s_f2sinks.append({"base_param": o[1], "field": o[2], "sink_kind": skind, "sink_sig": ssig, "hops": 0, "sink_fid": fid, "sink_line": ln, "steps": [{"symbol": f["symbol"], "rel_path": f["rel_path"], "line": ln, "role": "sink", "detail": f"sink `{cname_c}`"}]})
                                        elif o[0] == "src" and sweep == 1:
                                            via_f = o[1].split(" -> ")[1] if " -> " in o[1] else None
                                            is_jni_e = f["lang"] != "java" and (f["is_jni_export"] or fid in jni_reg_c)
                                            gnote = "partial_phi_branch_guard_bypass" if p_phi else ("signedness_only_lower_bound_without_upper_cap" if "lower" in t_guards else "unguarded_ssa_taint_path")
                                            if via_f or p_phi or "lower" in t_guards or is_jni_e or skind.startswith("mem_copy"):
                                                vkind = "ir_ssa_jni_native_taint_to_sink" if is_jni_e else ("ir_ssa_ida_unbounded_memcpy" if skind.startswith("mem_copy") else ("ir_ssa_field_lifecycle_taint_to_sink" if via_f else "ir_ssa_multihop_taint_to_sink"))
                                                findings.append({
                                                    "violation_kind": vkind, "sink_kind": skind, "sink_signal": ssig,
                                                    "entry_symbol": f["symbol"], "entry_class": f["class_name"], "entry_method": f["method_name"],
                                                    "entry_rel_path": f["rel_path"], "entry_start_line": f["start_line"], "entry_end_line": f["end_line"], "entry_language": f["lang"],
                                                    "sink_symbol": f["symbol"], "sink_class": f["class_name"], "sink_method": f["method_name"],
                                                    "sink_rel_path": f["rel_path"], "sink_start_line": f["start_line"], "sink_end_line": f["end_line"], "sink_line": ln, "sink_language": f["lang"],
                                                    "hop_count": 0, "crosses_jni": is_jni_e, "via_field_or_offset": via_f, "guard_note": gnote,
                                                    "witness_chain": [{"symbol": f["symbol"], "rel_path": f["rel_path"], "line": o[2], "role": "entry_source", "detail": o[1]}, {"symbol": f["symbol"], "rel_path": f["rel_path"], "line": ln, "role": "sink", "detail": cname_c}],
                                                })

                        recv_c = cm_c.group(1) if is_c else local_types.get(cm_c.group(2) or "", cm_c.group(2) or "")
                        for cf_c, is_j in resolve_callees_py(fid, recv_c, "<init>" if is_c else cname_c, is_c):
                            sh = 2 if is_j else 0
                            for src_p, base_p, boff, _oln in summaries[cf_c]["param_to_offset"]:
                                if src_p >= sh and base_p >= sh and (src_p - sh) < len(cargs) and (base_p - sh) < len(cargs):
                                    b_toks = re.findall(r"\b([A-Za-z_]\w*)\b", cargs[base_p - sh])
                                    b_arg = b_toks[-1] if b_toks else cargs[base_p - sh]
                                    for t in re.findall(r"\b([A-Za-z_]\w*)\b", cargs[src_p - sh]):
                                        if t in env:
                                            local_offsets.setdefault((b_arg, boff), set()).update(env[t]["origins"])
                            for fs in summaries[cf_c]["field_to_sinks"]:
                                bp = fs["base_param"]
                                if bp >= sh and (bp - sh) < len(cargs):
                                    b_arg_raw = cargs[bp - sh]
                                    b_toks = re.findall(r"\b([A-Za-z_]\w*)\b", b_arg_raw)
                                    b_arg = b_toks[-1] if b_toks else b_arg_raw
                                    for o in local_offsets.get((b_arg, fs["field"]), set()):
                                        if o[0] == "param":
                                            step_fs = {"symbol": funcs[cf_c]["symbol"], "rel_path": f["rel_path"], "line": ln, "role": "struct_offset_hop", "detail": f"passes `{fs['field']}` into `{funcs[cf_c]['symbol']}`"}
                                            s_p2sinks.append({"param_idx": o[1], "sink_kind": fs["sink_kind"], "sink_sig": fs["sink_sig"], "hops": fs["hops"] + 1, "sink_fid": fs["sink_fid"], "sink_line": fs["sink_line"], "crosses_jni": is_j, "partial_phi": False, "steps": [step_fs, *fs["steps"]]})
                                        elif o[0] == "src" and sweep == 1:
                                            if True:
                                                sfn = funcs[fs["sink_fid"]]
                                                findings.append({
                                                    "violation_kind": "ir_ssa_jni_native_taint_to_sink" if is_j else ("ir_ssa_ida_unbounded_memcpy" if fs["sink_kind"].startswith("mem_copy") else "ir_ssa_field_lifecycle_taint_to_sink"),
                                                    "sink_kind": fs["sink_kind"], "sink_signal": fs["sink_sig"],
                                                    "entry_symbol": f["symbol"], "entry_class": f["class_name"], "entry_method": f["method_name"],
                                                    "entry_rel_path": f["rel_path"], "entry_start_line": f["start_line"], "entry_end_line": f["end_line"], "entry_language": f["lang"],
                                                    "sink_symbol": sfn["symbol"], "sink_class": sfn["class_name"], "sink_method": sfn["method_name"],
                                                    "sink_rel_path": sfn["rel_path"], "sink_start_line": sfn["start_line"], "sink_end_line": sfn["end_line"], "sink_line": fs["sink_line"], "sink_language": sfn["lang"],
                                                    "hop_count": fs["hops"] + 1, "crosses_jni": is_j, "via_field_or_offset": fs["field"], "guard_note": "unguarded_struct_offset_flow",
                                                    "witness_chain": [{"symbol": f["symbol"], "rel_path": f["rel_path"], "line": o[2], "role": "entry_source", "detail": o[1]}, *fs["steps"]],
                                                })
                            for ps in summaries[cf_c]["param_to_sinks"]:
                                if ps["param_idx"] < sh or ps["hops"] + 1 >= max_hops or (ps["param_idx"] - sh) >= len(cargs):
                                    continue
                                arg_e = cargs[ps["param_idx"] - sh]
                                a_origs: set[Any] = set()
                                a_guards: set[str] = set()
                                p_phi = ps["partial_phi"]
                                for t in re.findall(r"\b([A-Za-z_$][\w$]*)\b", arg_e):
                                    if t in env and not env[t]["const"]:
                                        a_origs |= env[t]["origins"]
                                        a_guards |= env[t]["guards"]
                                        p_phi |= env[t]["partial_phi"]
                                    if (f["class_name"], t) in tainted_fields:
                                        sl_tf, swl_tf = tainted_fields[(f["class_name"], t)]
                                        a_origs.add(("src", sl_tf, swl_tf))
                                req_g = {"mem_copy_length": "upper", "mem_copy_unbounded_src": "upper", "path_file_io": "path", "web_view_load": "host", "command_exec": "escape", "dlopen_load": "path", "sql_raw": "escape"}.get(ps["sink_kind"], "auth")
                                if req_g in a_guards:
                                    continue
                                step = {"symbol": funcs[cf_c]["symbol"], "rel_path": f["rel_path"], "line": ln, "role": "jni_bridge_call" if is_j else "call_hop", "detail": f"calls `{funcs[cf_c]['symbol']}`"}
                                for o in a_origs:
                                    if o[0] == "param":
                                        s_p2sinks.append({"param_idx": o[1], "sink_kind": ps["sink_kind"], "sink_sig": ps["sink_sig"], "hops": ps["hops"] + 1, "sink_fid": ps["sink_fid"], "sink_line": ps["sink_line"], "crosses_jni": is_j or ps["crosses_jni"], "partial_phi": p_phi, "steps": [step, *ps["steps"]]})
                                    elif o[0] == "offset":
                                        s_f2sinks.append({"base_param": o[1], "field": o[2], "sink_kind": ps["sink_kind"], "sink_sig": ps["sink_sig"], "hops": ps["hops"] + 1, "sink_fid": ps["sink_fid"], "sink_line": ps["sink_line"], "steps": [step, *ps["steps"]]})
                                    elif o[0] == "src" and sweep == 1:
                                        sfn = funcs[ps["sink_fid"]]
                                        cj = is_j or ps["crosses_jni"]
                                        via_f = o[1].split(" -> ")[1] if " -> " in o[1] else None
                                        vkind = "ir_ssa_jni_native_taint_to_sink" if cj else ("ir_ssa_ida_unbounded_memcpy" if ps["sink_kind"].startswith("mem_copy") else ("ir_ssa_field_lifecycle_taint_to_sink" if via_f else "ir_ssa_multihop_taint_to_sink"))
                                        findings.append({
                                            "violation_kind": vkind, "sink_kind": ps["sink_kind"], "sink_signal": ps["sink_sig"],
                                            "entry_symbol": f["symbol"], "entry_class": f["class_name"], "entry_method": f["method_name"],
                                            "entry_rel_path": f["rel_path"], "entry_start_line": f["start_line"], "entry_end_line": f["end_line"], "entry_language": f["lang"],
                                            "sink_symbol": sfn["symbol"], "sink_class": sfn["class_name"], "sink_method": sfn["method_name"],
                                            "sink_rel_path": sfn["rel_path"], "sink_start_line": sfn["start_line"], "sink_end_line": sfn["end_line"], "sink_line": ps["sink_line"], "sink_language": sfn["lang"],
                                            "hop_count": ps["hops"] + 1, "crosses_jni": cj, "via_field_or_offset": via_f,
                                            "guard_note": "partial_phi_branch_guard_bypass" if p_phi else "unguarded_ssa_taint_path",
                                            "witness_chain": [{"symbol": f["symbol"], "rel_path": f["rel_path"], "line": o[2], "role": "entry_source", "detail": o[1]}, step, *ps["steps"]],
                                        })

                summaries[fid] = {
                    "param_to_ret": s_p2r,
                    "source_to_ret": s_s2r,
                    "param_guards": s_pguards,
                    "param_to_field": s_p2f,
                    "param_to_offset": s_p2off,
                    "param_to_sinks": s_p2sinks,
                    "field_to_sinks": s_f2sinks,
                }
                if sweep == 1 and any_sink and not any_tainted_sink and overwritten_const:
                    disproofs.append(
                        {
                            "rel_path": f["rel_path"],
                            "symbol": f["symbol"],
                            "method_name": f["method_name"],
                            "start_line": f["start_line"],
                            "overwritten_vars": sorted(overwritten_const),
                        }
                    )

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
        },
        "findings": dedup_findings,
        "ssa_const_disproofs": disproofs,
        "jni_links": jni_links,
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
) -> dict[str, Any]:
    """Run multi-core Rust (or pure-Python fallback) IR/SSA + Tarjan SCC summary engine.

    Enriches `nodes` in-place (materializing any untagged multi-hop entry or IDA `sub_XXXX`
    sink nodes, tagging K3 `ir_ssa_*` explicit violations, and attaching SSA constant-overwrite
    disproofs) and returns `(extra_edges, chain_bundles, meta)` in a dict.
    """
    cand_rels = [
        r for r in rel_files if Path(r).suffix.lower() in {".java", ".kt", ".c", ".cc", ".cpp", ".cxx"}
    ]
    if not cand_rels:
        return {"edges": [], "bundles": [], "stats": {"functions_lowered": 0}, "jni_links": []}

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
    )
    backend = "rust_ir_ssa"
    if res is None:
        res = _python_analyze_ir_ssa(root, cand_rels, exp_list, unexp_list, max_hops=max_hops)
        backend = "python_ir_ssa_fallback"

    by_file_and_line: dict[tuple[str, int], SurfaceNode] = {}
    by_file_and_method: dict[tuple[str, str], SurfaceNode] = {}
    for n in nodes:
        by_file_and_line[(n.file_path, n.start_line)] = n
        by_file_and_method.setdefault((n.file_path, n.method_name), n)

    # 1. Apply SSA constant-overwrite disproofs (variable reused and overwritten with literal before sink)
    for disp in res.get("ssa_const_disproofs") or ():
        rel = str(disp["rel_path"])
        sline = int(disp["start_line"])
        mname = str(disp["method_name"])
        target = by_file_and_line.get((rel, sline)) or by_file_and_method.get((rel, mname))
        if target is not None:
            target.context["ir_ssa_const_overwritten"] = list(disp.get("overwritten_vars") or [])

    # 2. Materialize & enrich multi-hop findings, directed call-graph edges, and witness chain bundles
    extra_edges: list[tuple[str, str]] = []
    seen_edges: set[tuple[str, str]] = set()
    chain_bundles: list[dict[str, Any]] = []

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

        # Clear any constant-overwrite disproof if this node actually has an active unguarded SSA violation
        entry_node.context.pop("ir_ssa_const_overwritten", None)
        sink_node.context.pop("ir_ssa_const_overwritten", None)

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
    }
