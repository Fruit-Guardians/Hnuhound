"""Universal cross-language and cross-process BoundaryContract linker."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from ..models import SurfaceNode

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

    seen_uris = {(c["uri"], c["caller_symbol"], c["callee_symbol"]) for c in contracts}
    for n in nodes:
        for bl in (n.context or {}).get("boundary_links", ()):
            if isinstance(bl, dict) and bl.get("uri"):
                bkey = (bl["uri"], bl.get("caller_symbol", ""), bl.get("callee_symbol", ""))
                if bkey not in seen_uris:
                    seen_uris.add(bkey)
                    contracts.append(bl)

    return {
        "exported_endpoints": max(sum(len(v) for v in exports.values()), len({c["uri"] for c in contracts})),
        "imported_endpoints": max(sum(len(v) for v in imports.values()), len(contracts)),
        "linked_contracts_count": len(contracts),
        "linked_contracts": contracts[:50],
    }
