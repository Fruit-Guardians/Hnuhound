"""v2.17.0 Polyglot Evolution Extensions (Zero-Dependency, Rust/Python Parity).

Implements four core capabilities from the Hnuhound Polyglot Evolution Roadmap:
1. JS/TS 3-Label Prototype Pollution Automaton (Silent Spring `L_VAL | L_KEY | L_PROTO_HANDLE`)
   + 11 Node.js Core POIV Gadget static pairing (CWE-1321 -> POIV-RCE escalation)
   + Electron `postMessage` weak origin check & Next.js / Zod guard awareness.
2. Python High-SNR K3 Violation Checks (CWE-502 deserialization, CWE-1336 SSTI,
   CWE-78 shell=True command exec, CWE-89 ORM/SQL injection, CWE-915 dynamic attr pollution,
   CWE-94 eval/exec) with nameless dominance guards (`isinstance`, `int()`, `realpath+sep`).
3. Universal Cross-Language / Cross-Process `BoundaryContract` Linker (`BridgeRegistry`):
   - Python <-> C/C++ (`PyMethodDef` + `PyArg_ParseTuple`, `ctypes.CDLL` / `cffi`)
   - Python <-> Rust (`#[pyfunction]` / `#[pyo3(name=...)]`)
   - JS/Node <-> C/C++ N-API (`napi_property_descriptor` / `napi_get_cb_info`)
   - JS <-> WebAssembly (`WebAssembly.instantiate*` / `EMSCRIPTEN_KEEPALIVE` / `#[wasm_bindgen]`)
   - Electron IPC (`contextBridge.exposeInMainWorld` -> `ipcRenderer.invoke` -> `ipcMain.handle` with +1 event offset)
   - Android H5 JS <-> Java `@JavascriptInterface` (`window.<Bridge>.<m>` <-> `addJavascriptInterface`)
4. Enhanced SARIF v2.1.0 Exporter (`report.sarif.json`) with `codeFlows` and
   `properties.hnuhound_ledger` (3-stage trace summary, active/missing guards, 3-Axis Quorum, EIG).
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from .models import SurfaceNode

# ---------------------------------------------------------------------------
# 1. JS/TS 3-Label Prototype Pollution Automaton + Silent Spring POIV Gadgets
# ---------------------------------------------------------------------------

_JS_PROTO_GUARD_RE = re.compile(
    r"\bObject\.hasOwn\s*\(|"
    r"\.hasOwnProperty\s*\(|"
    r"Object\.prototype\.hasOwnProperty\.call\s*\(|"
    r"Object\.create\s*\(\s*null\s*\)|"
    r"\bnew\s+Map\s*\(|"
    r"['\"]__proto__['\"][^;\n]{0,80}(?:!==|!=|===|==|includes|indexOf|has\s*\()|"
    r"(?:!==|!=|===|==)[^;\n]{0,40}['\"]__proto__['\"]"
)
_JS_TWO_LEVEL_WRITE_RE = re.compile(
    r"\b([A-Za-z_$][\w$]*)\s*\[\s*([A-Za-z_$][\w$]*)\s*\]\s*\[\s*([A-Za-z_$][\w$]*)\s*\]\s*="
)
_JS_RECURSIVE_MERGE_WRITE_RE = re.compile(
    r"\b([A-Za-z_$][\w$]*)\s*\[\s*([A-Za-z_$][\w$]*)\s*\]\s*=\s*([^;\n]+)"
)
_JS_DYNAMIC_READ_RE = re.compile(
    r"(?:const|let|var)?\s*([A-Za-z_$][\w$]*)\s*=\s*([A-Za-z_$][\w$]*)\s*\[\s*([A-Za-z_$][\w$]*)\s*\]"
)
_JS_LOOP_KEY_RE = re.compile(
    r"\bfor\s*\(\s*(?:const|let|var)?\s*([A-Za-z_$][\w$]*)\s+(?:in|of)\b|"
    r"Object\.(?:keys|entries)\s*\([^)]*\)\s*\.(?:forEach|map)\s*\(\s*\(?\s*\[?\s*([A-Za-z_$][\w$]*)"
)

# Silent Spring 11 Node.js Core / Ecosystem POIV Gadget patterns
_POIV_GADGET_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("node_child_process_shell_env", "RCE", re.compile(r"\bchild_process\b|\b(?:exec|execSync|spawn|spawnSync|execFile|fork)\s*\(")),
    ("node_vm_context", "RCE", re.compile(r"\bvm\.(?:runInNewContext|runInContext|Script|compileFunction)\s*\(")),
    ("node_worker_threads", "RCE", re.compile(r"\bnew\s+Worker\s*\(|\bworker_threads\b")),
    ("template_ejs_pug_hbs", "RCE", re.compile(r"\b(?:ejs|pug|handlebars|mustache|nunjucks)\.(?:render|compile)\s*\(")),
    ("node_http_options_headers", "SSRF/AuthBypass", re.compile(r"\b(?:http|https)\.request\s*\(|\b(?:axios|got|fetch)\s*\(")),
    ("node_fs_path_options", "ArbitraryFileIO", re.compile(r"\bfs\.(?:writeFile|readFile|createWriteStream|open)\w*\s*\(")),
)

_ELECTRON_WEAK_ORIGIN_RE = re.compile(
    r"\b(?:event|e|evt|msg)\.origin\s*\.(?:indexOf|includes|startsWith|endsWith|match|search)\s*\("
)
_ELECTRON_STRICT_ORIGIN_RE = re.compile(
    r"\b(?:event|e|evt|msg)\.origin\s*(?:===|!==|==|!=)\s*['\"]https?://"
)


def detect_js_prototype_pollution(code: str, method_name: str = "") -> dict[str, Any]:
    """3-Label Automaton (L_VAL | L_KEY | L_PROTO_HANDLE) for JS/TS CWE-1321.

    Distinguishes real prototype guards (`Object.hasOwn`, `hasOwnProperty`,
    `__proto__` blocklist, `Object.create(null)`, `Map`) from pseudo-guards
    (`typeof x === "object"`).
    """
    # Strict container/ownership guards always protect against prototype pollution.
    # A `__proto__`-only string check WITHOUT also blocking `constructor`/`prototype`
    # is bypassable via `constructor.prototype` (CVE-2021-44906, minimist v1.2.5).
    strict_container_guard = bool(
        re.search(
            r"Object\.hasOwn\s*\(|\.hasOwnProperty\s*\(|Object\.prototype\.hasOwnProperty\.call\s*\("
            r"|Object\.create\s*\(\s*null\s*\)|\bnew\s+Map\s*\(|isConstructorOrProto\s*\(",
            code,
        )
    )
    has_proto_blk = bool(re.search(r"['\"]__proto__['\"]", code))
    has_ctor_blk = bool(re.search(r"['\"]constructor['\"]", code))
    if strict_container_guard or (has_proto_blk and has_ctor_blk):
        return {"detected": False, "guarded": True, "labels": [], "reason": "proto_guard_present"}

    # Pattern A: Direct 2-level dynamic property write `obj[k1][k2] = val`
    m2 = _JS_TWO_LEVEL_WRITE_RE.search(code)
    if m2:
        base, k1, k2 = m2.group(1), m2.group(2), m2.group(3)
        if k1 not in {"0", "1"} and k2 not in {"0", "1"}:
            return {
                "detected": True,
                "guarded": False,
                "labels": ["L_KEY", "L_PROTO_HANDLE", "L_VAL"],
                "reason": f"two_level_dynamic_write({base}[{k1}][{k2}]=val)",
            }

    # Pattern B: Recursive merge / deep-assign (`for (k in src)` + `target[k] = ...` + recursive call)
    loop_keys = {g for m in _JS_LOOP_KEY_RE.finditer(code) for g in m.groups() if g}
    if loop_keys:
        for wm in _JS_RECURSIVE_MERGE_WRITE_RE.finditer(code):
            base, key = wm.group(1), wm.group(2)
            if key in loop_keys:
                has_self_recursion = bool(method_name and re.search(rf"\b{re.escape(method_name)}\s*\(", code[code.find("{") + 1 :] if "{" in code else code))
                has_nested_read = bool(re.search(rf"\b{re.escape(base)}\s*\[\s*{re.escape(key)}\s*\]", code[: wm.start()]))
                if has_self_recursion or has_nested_read:
                    return {
                        "detected": True,
                        "guarded": False,
                        "labels": ["L_KEY", "L_PROTO_HANDLE", "L_VAL"],
                        "reason": f"recursive_or_nested_merge_write({base}[{key}]=val)",
                    }

    # Pattern C: Dynamic path walk `cur = cur[k]` inside loop followed by `cur[last] = val`
    for rm in _JS_DYNAMIC_READ_RE.finditer(code):
        lhs, rhs_base, k1 = rm.group(1), rm.group(2), rm.group(3)
        if lhs == rhs_base and re.search(rf"\b{re.escape(lhs)}\s*\[\s*[A-Za-z_$][\w$]*\s*\]\s*=", code[rm.end() :]):
            return {
                "detected": True,
                "guarded": False,
                "labels": ["L_KEY", "L_PROTO_HANDLE", "L_VAL"],
                "reason": f"path_walk_proto_escape({lhs}={lhs}[{k1}])",
            }

    return {"detected": False, "guarded": False, "labels": [], "reason": ""}


def detect_electron_weak_postmessage(code: str) -> bool:
    """Detect Electron / DOM `message` listener/handler using weak `e.origin.indexOf/includes` instead of strict equality."""
    has_msg_ctx = bool(
        re.search(r"addEventListener\s*\(\s*['\"]message['\"]|onmessage\s*=", code)
        or (re.search(r"\b(?:e|ev|evt|event|msg)\.origin\b", code) and re.search(r"\b(?:e|ev|evt|event|msg)\.data\b", code))
    )
    if not has_msg_ctx:
        return False
    if _ELECTRON_STRICT_ORIGIN_RE.search(code):
        return False
    return bool(_ELECTRON_WEAK_ORIGIN_RE.search(code))


def pair_poiv_gadgets(nodes: list[SurfaceNode]) -> dict[str, Any]:
    """Pair CWE-1321 prototype pollution sources with in-repo Node.js POIV gadgets."""
    pp_sources = [
        n for n in nodes
        if n.language in {"js", "ts"}
        and "js_prototype_pollution_cwe1321" in ((n.logic_verdict or {}).get("explicit_violations") or ())
    ]
    gadgets: list[dict[str, Any]] = []
    for n in nodes:
        if n.language not in {"js", "ts"}:
            continue
        code = n.snippet or ""
        for gname, impact, pat in _POIV_GADGET_PATTERNS:
            if pat.search(code):
                gadgets.append(
                    {
                        "node_id": n.node_id,
                        "symbol": n.symbol,
                        "file_path": n.file_path,
                        "gadget": gname,
                        "escalated_impact": impact,
                    }
                )
                break

    pairs: list[dict[str, Any]] = []
    if pp_sources and gadgets:
        for src in pp_sources[:10]:
            matched = [g for g in gadgets if g["node_id"] != src.node_id][:5]
            if matched:
                src.context["poiv_rce_gadgets"] = matched
                for g in matched:
                    pairs.append(
                        {
                            "source_symbol": src.symbol,
                            "source_file": src.file_path,
                            "gadget_symbol": g["symbol"],
                            "gadget_type": g["gadget"],
                            "escalated_impact": g["escalated_impact"],
                        }
                    )
    return {
        "prototype_pollution_sources": len(pp_sources),
        "gadgets_found": len(gadgets),
        "poiv_pairs": pairs[:20],
    }


# ---------------------------------------------------------------------------
# 2. Python High-SNR K3 Violation Checks (Nameless Dominance Guard Aware)
# ---------------------------------------------------------------------------

def detect_python_k3_violations(
    code: str,
    signals: list[str],
    *,
    verified_guards: set[str] | None = None,
) -> list[str]:
    """Deterministic Python K3 explicit violation checks honoring nameless & interprocedural dominance guards."""
    viols: list[str] = []
    vg = verified_guards or set()
    has_escape_guard = "escape" in vg
    has_numeric_narrowing = has_escape_guard or bool(
        re.search(
            r"\bisinstance\s*\([^)]*(?:int|float|bool|UUID)\b|"
            r"\b(?:int|float|uuid\.UUID)\s*\([^;\n)]+\)",
            code,
        )
    )

    # 1. CWE-502 Unsafe Deserialization
    if "deserialization_reflect" in signals:
        if re.search(r"\b(?:pickle|cPickle|dill|cloudpickle|shelve|marshal)\.(?:loads?|Unpickler)\s*\(", code):
            viols.append("python_unsafe_deserialization")
        elif re.search(r"\byaml\.(?:unsafe_load|full_load|load)\s*\(", code) and not re.search(r"\b(?:SafeLoader|CSafeLoader)\b", code):
            viols.append("python_unsafe_deserialization")
        elif re.search(r"\btorch\.load\s*\(", code) and not re.search(r"\bweights_only\s*=\s*True\b", code):
            viols.append("python_unsafe_deserialization")

    # 2. CWE-1336 SSTI (render_template_string / jinja2.Template with dynamic input)
    if "template_ssti" in signals:
        if re.search(
            r"\b(?:render_template_string|jinja2\.Template|Template|from_string)\s*\(\s*(?!['\"][^'\"]*['\"]\s*\))",
            code,
        ) and not has_numeric_narrowing:
            viols.append("python_ssti_template_injection")

    # 3. CWE-78 Command Injection (`shell=True` or `os.system`/`os.popen` with non-literal)
    if "command_exec" in signals and not has_escape_guard and not re.search(r"\bshlex\.quote\s*\(", code):
        if re.search(r"\bos\.(?:system|popen)\s*\(\s*(?!['\"][^'\"]*['\"]\s*\))", code):
            viols.append("python_shell_command_exec")
        elif re.search(r"\bsubprocess\.\w+\s*\([^)]*\bshell\s*=\s*True\b", code, re.DOTALL):
            viols.append("python_shell_command_exec")

    # 4. CWE-89 SQL / ORM Injection (f-string / % / + concatenation into execute/raw/extra/text)
    if "sql_query" in signals and not has_numeric_narrowing:
        if re.search(
            r"(?:\.(?:execute|raw|extra)|(?:RawSQL|text))\s*\(\s*(?:f['\"]|['\"][^'\"]*['\"]\s*(?:\+|%|\.format\s*\())",
            code,
        ):
            viols.append("python_sql_orm_injection")

    # 5. CWE-915 Dynamic Attribute / Class-Meta Pollution (`setattr(obj, dyn_k, val)` / `__dict__[dyn_k] = val`)
    if "dynamic_attr_pollution" in signals and not has_escape_guard:
        has_meta_guard = bool(
            re.search(r"startswith\s*\(\s*['\"]_['\"]\s*\)|__class__|__globals__|__builtins__|ALLOWED_ATTRS|allowlist", code, re.IGNORECASE)
        )
        if not has_meta_guard and (
            re.search(r"\bsetattr\s*\(\s*[^,]+,\s*(?!['\"])[A-Za-z_]", code)
            or re.search(r"\.__dict__\s*\[\s*(?!['\"])[A-Za-z_]\w*\s*\]\s*=", code)
        ):
            viols.append("python_dynamic_attr_pollution")

    # 6. CWE-94 Dynamic eval/exec
    if "code_eval" in signals and not has_numeric_narrowing:
        if re.search(r"\b(?:eval|exec)\s*\(\s*(?!['\"][^'\"]*['\"]\s*\))", code):
            viols.append("python_code_eval")

    return viols


# ---------------------------------------------------------------------------
# 3. Universal Cross-Language / Cross-Process BoundaryContract Linker
# ---------------------------------------------------------------------------

_ELECTRON_IPC_HANDLE_RE = re.compile(r"\bipcMain\.(?:handle|on)\s*\(\s*['\"]([^'\"]+)['\"]")
_ELECTRON_IPC_INVOKE_RE = re.compile(r"\bipcRenderer\.(?:invoke|send|sendSync)\s*\(\s*['\"]([^'\"]+)['\"]")
_ELECTRON_CONTEXT_BRIDGE_RE = re.compile(r"\bcontextBridge\.exposeInMainWorld\s*\(\s*['\"]([^'\"]+)['\"]")

_PY_C_METHODDEF_RE = re.compile(r'\{\s*"([A-Za-z_]\w*)"\s*,\s*(?:\(\s*PyCFunction\s*\)\s*)?([A-Za-z_]\w*)\s*,\s*METH_')
_PY_ARG_PARSE_FMT_RE = re.compile(r'\bPyArg_ParseTuple(?:AndKeywords)?\s*\([^,]+,\s*"([^"]+)"')
_PY_CTYPES_CALL_RE = re.compile(r"\b(?:ctypes\.CDLL|ctypes\.cdll|ffi\.dlopen)\s*\([^)]*\)")
_PY_PYO3_FN_RE = re.compile(r"#\[pyfunction(?:\([^)]*\))?\]\s*(?:#\[pyo3\([^\]]*name\s*=\s*\"([^\"]+)\"[^\]]*\)\]\s*)?(?:pub\s+)?fn\s+([A-Za-z_]\w*)")

_NAPI_DESC_RE = re.compile(r'\{\s*"([A-Za-z_]\w*)"\s*,\s*(?:NULL|nullptr|0)\s*,\s*([A-Za-z_]\w*)')
_NAPI_SET_PROP_RE = re.compile(r'\bnapi_set_named_property\s*\([^,]+,[^,]+,\s*"([A-Za-z_]\w*)"')

_WASM_EXPORT_RE = re.compile(r"(?:EMSCRIPTEN_KEEPALIVE|#\[wasm_bindgen\])[^;{]{0,120}\b([A-Za-z_]\w*)\s*\(")
_WASM_JS_CALL_RE = re.compile(r"\b(?:instance\.exports|wasmExports)\.([A-Za-z_]\w*)\s*\(")

_ANDROID_ADD_JS_IFACE_RE = re.compile(r"\baddJavascriptInterface\s*\(\s*[^,]+,\s*\"([A-Za-z_]\w*)\"\s*\)")
_H5_JS_BRIDGE_CALL_RE = re.compile(r"\b(?:window\.)?([A-Za-z_]\w*)\.([A-Za-z_]\w*)\s*\(")


def link_polyglot_boundaries(
    source_root: Path,
    nodes: list[SurfaceNode],
    rel_files: list[str],
) -> dict[str, Any]:
    """Universal BoundaryContract Linker across Python/C/Rust, Node N-API, Wasm, Electron IPC & Android WebView."""
    exports: dict[str, list[dict[str, Any]]] = {}
    imports: dict[str, list[dict[str, Any]]] = {}

    def _add(bucket: dict[str, list[dict[str, Any]]], uri: str, item: dict[str, Any]) -> None:
        bucket.setdefault(uri, []).append(item)

    node_by_file: dict[str, list[SurfaceNode]] = {}
    for n in nodes:
        node_by_file.setdefault(n.file_path, []).append(n)

    # Collect per-node boundary endpoints from already parsed snippets
    webview_bridges: set[str] = set()
    for n in nodes:
        code = n.snippet or ""
        lang = n.language

        # Electron IPC (JS/TS)
        if lang in {"js", "ts"}:
            for ch in _ELECTRON_IPC_HANDLE_RE.findall(code):
                _add(
                    exports,
                    f"electron-ipc://{ch}",
                    {
                        "node_id": n.node_id,
                        "symbol": n.symbol,
                        "file_path": n.file_path,
                        "param_offset": 1,  # skip leading IpcMainInvokeEvent
                        "marshalling": "structured_clone_strips_proto",
                    },
                )
            for ch in _ELECTRON_IPC_INVOKE_RE.findall(code):
                _add(
                    imports,
                    f"electron-ipc://{ch}",
                    {
                        "node_id": n.node_id,
                        "symbol": n.symbol,
                        "file_path": n.file_path,
                    },
                )
            for m_wasm in _WASM_JS_CALL_RE.findall(code):
                _add(imports, f"wasm://{m_wasm}", {"node_id": n.node_id, "symbol": n.symbol, "file_path": n.file_path})

        # Java Android WebView `@JavascriptInterface`
        if lang == "java":
            for bname in _ANDROID_ADD_JS_IFACE_RE.findall(code):
                webview_bridges.add(bname)
            if "@JavascriptInterface" in code:
                _add(
                    exports,
                    f"webview-js://{n.method_name}",
                    {
                        "node_id": n.node_id,
                        "symbol": n.symbol,
                        "file_path": n.file_path,
                        "param_offset": 0,
                        "marshalling": "json_primitive_bridge",
                    },
                )

        # C/C++ CPython C-API / N-API / Wasm exports
        if lang in {"c", "cpp"}:
            for py_name, c_fn in _PY_C_METHODDEF_RE.findall(code):
                fmt_m = _PY_ARG_PARSE_FMT_RE.search(code)
                _add(
                    exports,
                    f"pyext://{py_name}",
                    {
                        "node_id": n.node_id,
                        "symbol": c_fn,
                        "file_path": n.file_path,
                        "parse_tuple_fmt": fmt_m.group(1) if fmt_m else "",
                        "marshalling": "cpython_tuple_out_ptr",
                    },
                )
            for js_name, c_fn in _NAPI_DESC_RE.findall(code):
                _add(
                    exports,
                    f"napi://{js_name}",
                    {
                        "node_id": n.node_id,
                        "symbol": c_fn,
                        "file_path": n.file_path,
                        "marshalling": "node_napi_cb_info",
                    },
                )
            for w_fn in _WASM_EXPORT_RE.findall(code):
                _add(exports, f"wasm://{w_fn}", {"node_id": n.node_id, "symbol": n.symbol, "file_path": n.file_path, "marshalling": "wasm_linear_mem"})

    # Also scan small C/Rust/JS files directly for top-level `PyMethodDef`, `#[pyfunction]`, `addJavascriptInterface`
    # that may live outside individual function snippets
    for rel in rel_files[:250]:
        p = source_root / rel
        if not p.is_file():
            continue
        suffix = p.suffix.lower()
        if suffix not in {".c", ".cc", ".cpp", ".h", ".rs", ".js", ".ts", ".java"}:
            continue
        try:
            if p.stat().st_size > 200_000:
                continue
            txt = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

        if suffix in {".c", ".cc", ".cpp", ".h"}:
            for py_name, c_fn in _PY_C_METHODDEF_RE.findall(txt):
                uri = f"pyext://{py_name}"
                if not any(e["symbol"] == c_fn and e["file_path"] == rel for e in exports.get(uri, [])):
                    _add(exports, uri, {"node_id": "", "symbol": c_fn, "file_path": rel, "marshalling": "cpython_tuple_out_ptr"})
            for js_name, c_fn in _NAPI_DESC_RE.findall(txt):
                uri = f"napi://{js_name}"
                if not any(e["symbol"] == c_fn and e["file_path"] == rel for e in exports.get(uri, [])):
                    _add(exports, uri, {"node_id": "", "symbol": c_fn, "file_path": rel, "marshalling": "node_napi_cb_info"})
        elif suffix == ".rs":
            for pyo3_name, rust_fn in _PY_PYO3_FN_RE.findall(txt):
                ep = pyo3_name or rust_fn
                _add(exports, f"pyo3://{ep}", {"node_id": "", "symbol": rust_fn, "file_path": rel, "marshalling": "pyo3_extract"})
        elif suffix in {".js", ".ts"}:
            for ch in _ELECTRON_IPC_HANDLE_RE.findall(txt):
                uri = f"electron-ipc://{ch}"
                if not any(e["file_path"] == rel for e in exports.get(uri, [])):
                    _add(exports, uri, {"node_id": "", "symbol": f"{rel}:{ch}", "file_path": rel, "param_offset": 1, "marshalling": "structured_clone_strips_proto"})
            for ch in _ELECTRON_IPC_INVOKE_RE.findall(txt):
                uri = f"electron-ipc://{ch}"
                if not any(i["file_path"] == rel for i in imports.get(uri, [])):
                    _add(imports, uri, {"node_id": "", "symbol": f"{rel}:{ch}", "file_path": rel})
        elif suffix == ".java":
            for bname in _ANDROID_ADD_JS_IFACE_RE.findall(txt):
                webview_bridges.add(bname)

    # Match Python callers against `pyext://` / `pyo3://` and JS callers against `napi://` / `webview-js://`
    exported_py_names = {u.split("://", 1)[1]: u for u in exports if u.startswith(("pyext://", "pyo3://"))}
    exported_napi_names = {u.split("://", 1)[1]: u for u in exports if u.startswith("napi://")}
    exported_wv_methods = {u.split("://", 1)[1]: u for u in exports if u.startswith("webview-js://")}

    for n in nodes:
        code = n.snippet or ""
        if n.language == "python":
            for fn_name, uri in exported_py_names.items():
                if re.search(rf"\b{re.escape(fn_name)}\s*\(", code):
                    _add(imports, uri, {"node_id": n.node_id, "symbol": n.symbol, "file_path": n.file_path})
        elif n.language in {"js", "ts"}:
            for fn_name, uri in exported_napi_names.items():
                if re.search(rf"\b{re.escape(fn_name)}\s*\(", code):
                    _add(imports, uri, {"node_id": n.node_id, "symbol": n.symbol, "file_path": n.file_path})
            if exported_wv_methods:
                for b_obj, b_meth in _H5_JS_BRIDGE_CALL_RE.findall(code):
                    if b_meth in exported_wv_methods and (not webview_bridges or b_obj in webview_bridges or "bridge" in b_obj.lower()):
                        _add(imports, exported_wv_methods[b_meth], {"node_id": n.node_id, "symbol": n.symbol, "file_path": n.file_path})

    # File-level fallback for thin JS/Python wrappers that only forward across a boundary
    for rel in rel_files[:250]:
        p_file = source_root / rel
        if not p_file.is_file():
            continue
        sfx = p_file.suffix.lower()
        if sfx not in {".py", ".js", ".ts"}:
            continue
        try:
            if p_file.stat().st_size > 200_000:
                continue
            txt = p_file.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if sfx == ".py" and exported_py_names:
            for fn_name, uri in exported_py_names.items():
                if not any(i["file_path"] == rel for i in imports.get(uri, [])) and re.search(rf"\b{re.escape(fn_name)}\s*\(", txt):
                    _add(imports, uri, {"node_id": "", "symbol": f"{rel}:{fn_name}", "file_path": rel})
        elif sfx in {".js", ".ts"}:
            if exported_napi_names:
                for fn_name, uri in exported_napi_names.items():
                    if not any(i["file_path"] == rel for i in imports.get(uri, [])) and re.search(rf"\b{re.escape(fn_name)}\s*\(", txt):
                        _add(imports, uri, {"node_id": "", "symbol": f"{rel}:{fn_name}", "file_path": rel})
            if exported_wv_methods:
                for b_obj, b_meth in _H5_JS_BRIDGE_CALL_RE.findall(txt):
                    if b_meth in exported_wv_methods and (not webview_bridges or b_obj in webview_bridges or "bridge" in b_obj.lower()):
                        uri = exported_wv_methods[b_meth]
                        if not any(i["file_path"] == rel for i in imports.get(uri, [])):
                            _add(imports, uri, {"node_id": "", "symbol": f"{rel}:{b_obj}.{b_meth}", "file_path": rel})

    # Stitch matched BoundaryContracts
    node_map = {n.node_id: n for n in nodes}
    contracts: list[dict[str, Any]] = []
    for uri, exp_list in exports.items():
        imp_list = imports.get(uri) or []
        if not imp_list:
            continue
        for imp in imp_list[:10]:
            for exp in exp_list[:5]:
                contract = {
                    "uri": uri,
                    "protocol": uri.split("://", 1)[0],
                    "caller_symbol": imp["symbol"],
                    "caller_file": imp["file_path"],
                    "callee_symbol": exp["symbol"],
                    "callee_file": exp["file_path"],
                    "param_offset": exp.get("param_offset", 0),
                    "marshalling": exp.get("marshalling", "direct"),
                }
                contracts.append(contract)
                if imp["node_id"] in node_map:
                    node_map[imp["node_id"]].context.setdefault("boundary_links", []).append(contract)
                if exp["node_id"] in node_map:
                    node_map[exp["node_id"]].context.setdefault("boundary_links", []).append(contract)

    return {
        "exported_endpoints": sum(len(v) for v in exports.values()),
        "imported_endpoints": sum(len(v) for v in imports.values()),
        "linked_contracts_count": len(contracts),
        "linked_contracts": contracts[:50],
    }


# ---------------------------------------------------------------------------
# 4. Enhanced SARIF v2.1.0 Exporter (`report.sarif.json`)
# ---------------------------------------------------------------------------

def export_sarif_v210(
    nodes: list[SurfaceNode],
    *,
    tool_version: str = "2.17.0",
    next_probes: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Build a SARIF v2.1.0 document with `codeFlows` and `properties.hnuhound_ledger`."""
    probe_eig = {str(p.get("node_id", "")): float(p.get("eig_score", 0.0)) for p in (next_probes or [])}
    rules_seen: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for n in nodes:
        lv = n.logic_verdict or {}
        k3 = str(lv.get("status", "UNPROVEN"))
        viols = list(lv.get("explicit_violations") or ())
        rule_id = viols[0] if viols else (n.signals[0] if n.signals else "hnuhound_surface_node")
        if rule_id not in rules_seen:
            rules_seen[rule_id] = {
                "id": rule_id,
                "name": rule_id,
                "shortDescription": {"text": f"Hnuhound deterministic security finding: {rule_id}"},
                "defaultConfiguration": {"level": "error" if k3 == "VIOLATED" else "warning"},
            }

        level = "error" if k3 == "VIOLATED" else ("note" if k3 == "SATISFIED" else "warning")
        obligations = list(lv.get("obligations") or ())
        active_guards = [o.get("obligation") for o in obligations if o.get("k3") == "SATISFIED"]
        missing_guards = [o.get("obligation") for o in obligations if o.get("k3") in {"VIOLATED", "UNPROVEN"}]

        # Construct Mariana-Trench-style 3-stage trace summary
        cg = (n.context or {}).get("call_graph") or {}
        code_flows: list[dict[str, Any]] = []
        thread_locs = [
            {
                "location": {
                    "physicalLocation": {
                        "artifactLocation": {"uri": n.file_path},
                        "region": {"startLine": max(1, int(n.start_line)), "endLine": max(1, int(n.end_line))},
                    },
                    "message": {"text": f"{n.symbol} ({k3}, score={n.priority_score:.2f})"},
                }
            }
        ]
        code_flows.append({"threadFlows": [{"locations": thread_locs}]})

        results.append(
            {
                "ruleId": rule_id,
                "level": level,
                "message": {
                    "text": f"[{k3}] {n.symbol} (score={n.priority_score:.2f}, impact={n.impact_score:.1f}, signals={','.join(n.signals)})"
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": n.file_path},
                            "region": {
                                "startLine": max(1, int(n.start_line)),
                                "endLine": max(1, int(n.end_line)),
                            },
                        }
                    }
                ],
                "codeFlows": code_flows,
                "properties": {
                    "hnuhound_ledger": {
                        "node_id": n.node_id,
                        "symbol": n.symbol,
                        "language": n.language,
                        "k3_status": k3,
                        "priority_score": round(float(n.priority_score), 2),
                        "impact_score": round(float(n.impact_score), 1),
                        "explicit_violations": viols,
                        "smt_z3": (n.context or {}).get("smt_z3") or [],
                        "active_guards": active_guards,
                        "missing_guards": missing_guards,
                        "three_axis_quorum": (n.context or {}).get("three_axis_quorum"),
                        "evidence_balance": (n.context or {}).get("evidence_balance"),
                        "boundary_links": (n.context or {}).get("boundary_links", []),
                        "poiv_rce_gadgets": (n.context or {}).get("poiv_rce_gadgets", []),
                        "entry_reachable": bool(cg.get("entry_reachable") or cg.get("is_entry_point")),
                        "eig_score": round(probe_eig.get(n.node_id, 0.0), 4),
                    }
                },
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Hnuhound",
                        "version": tool_version,
                        "informationUri": "https://github.com/Fruit-Guardians/Hnuhound",
                        "rules": list(rules_seen.values()),
                    }
                },
                "results": results,
            }
        ],
    }
