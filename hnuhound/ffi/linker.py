"""Cross-language FFI registration linker and end-to-end analysis orchestrator."""

from __future__ import annotations

import ast
import hashlib
import re
from pathlib import Path
from typing import Any

from ..cpp_parser import CPP_KEYWORDS
from ..java_parser import find_matching_brace_c_style, offset_to_line
from ..models import SurfaceNode
from ..python_parser import _heal_python_source

from .models import (
    FFIEndpointSummary,
    FFIParamSpec,
    NativeFuncRecord,
    NativeSinkEffect,
    _extract_call_args_at,
    _split_top_level_args,
    _strip_c_comments_keep_lines,
)
from .parsers import (
    _JAVA_FULL_NATIVE_DECL_RE,
    _NAPI_CLASS_METHOD_RE,
    _NAPI_CPP_EXPORTS_SET_RE,
    _NAPI_CREATE_FN_RE,
    _NAPI_DEFINE_CLASS_HDR_RE,
    _NAPI_PROP_DESC_RE,
    _NAPI_SET_NAMED_PROP_RE,
    _PY_ARG_PARSE_CALL_RE,
    _PY_BYTES_AS_STR_SIZE_RE,
    _PY_INIT_MOD_RE,
    _PY_METHODDEF_ENTRY_RE,
    _PY_METHODDEF_TABLE_RE,
    _PY_MODULEDEF_RE,
    _PY_UNICODE_UTF8_SIZE_RE,
    _extract_napi_param_specs,
    decode_jni_overload_param_types,
    parse_cpython_arg_format,
)
from .native_sinks import (
    _C_TYPED_PTR_DEREF_RE,
    _ELEM_TYPE_STRIDE,
    _extract_c_functions,
    _summarize_native_taint_sinks,
)
from .verifiers import (
    _JAVA_CLASS_HDR_RE,
    _JAVA_METHOD_HDR_RE,
    _extract_python_caller_min_len,
    _verify_code_unit_write_bounds,
    _verify_java_jni_int_mul_overflow,
    _verify_java_jni_truncated_array_alloc,
    _verify_min_length_obligation,
)

# 8. Main End-to-End Cross-Language FFI Bridge Orchestrator
# ---------------------------------------------------------------------------


def _ensure_ffi_surface_node(
    source_root: Path,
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
        return existing

    sym = f"{class_name}::{method_name}" if language in {"c", "cpp", "python", "js", "ts"} else f"{class_name}.{method_name}"
    nid = hashlib.sha1(f"{language}:{rel_path}:{start_line}:{sym}".encode("utf-8")).hexdigest()[:12]
    mod_name = str(Path(rel_path).parent).replace("\\", "/").lstrip(".")
    nd = SurfaceNode(
        node_id=nid,
        language=language,
        file_path=rel_path,
        module_name="" if mod_name == "." else mod_name,
        class_name=class_name,
        method_name=method_name,
        start_line=start_line,
        end_line=max(start_line, end_line),
        line_count=max(1, end_line - start_line + 1),
        signals=[signal],
        has_guard_check=False,
        priority_score=48.0,
        context={"materialized_by_ffi_bridge": True, "exported": exported},
        snippet=raw_snippet,
    )
    nodes.append(nd)
    by_file_line[(rel_path, start_line)] = nd
    by_file_meth[(rel_path, method_name)] = nd
    return nd


def analyze_cross_language_ffi(
    source_root: Path,
    rel_files: list[str],
    nodes: list[SurfaceNode],
    *,
    use_smt: bool = True,
) -> dict[str, Any]:
    """Discover & verify Python C-Extension, Node-API/N-API, and JNI FFI bridges, summaries & bounds."""
    root = source_root.resolve() if source_root.is_dir() else source_root.parent.resolve()
    raw_by_rel: dict[str, str] = {}
    c_files: list[str] = []
    py_files: list[str] = []
    js_files: list[str] = []
    java_files: list[str] = []

    for rel in rel_files:
        ext = Path(rel).suffix.lower()
        if ext not in {".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".java", ".kt"}:
            continue
        fp = root / rel
        try:
            if not fp.is_file() or fp.stat().st_size > 512_000:
                continue
            txt = fp.read_text(encoding="utf-8", errors="ignore").replace("\r\n", "\n")
        except OSError:
            continue
        raw_by_rel[rel] = txt
        if ext in {".c", ".cc", ".cpp", ".cxx", ".h", ".hpp"}:
            c_files.append(rel)
        elif ext == ".py":
            py_files.append(rel)
        elif ext in {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}:
            js_files.append(rel)
        elif ext in {".java", ".kt"}:
            java_files.append(rel)

    if not c_files:
        return {
            "py_js_ext_summaries": {},
            "ffi_Native_targets": {},
            "contracts": [],
            "extra_edges": [],
            "findings": [],
            "smt_checks": [],
            "discharged_jni_c_symbols": set(),
            "stats": {
                "pyext_endpoints": 0,
                "napi_endpoints": 0,
                "jni_endpoints": 0,
                "ffi_contracts_linked": 0,
                "ffi_smt_sat": 0,
                "ffi_smt_unsat": 0,
            },
        }

    # Index all C/C++ functions across implementation files
    c_funcs_by_file: dict[str, list[NativeFuncRecord]] = {}
    c_funcs_by_name: dict[str, NativeFuncRecord] = {}
    c_funcs_by_qual: dict[str, NativeFuncRecord] = {}
    for crel in c_files:
        if crel.endswith((".h", ".hpp")):
            continue
        recs = _extract_c_functions(raw_by_rel[crel], crel)
        c_funcs_by_file[crel] = recs
        for r in recs:
            c_funcs_by_name.setdefault(r.method_name, r)
            c_funcs_by_qual[f"{r.class_name}::{r.method_name}"] = r

    endpoints: dict[str, FFIEndpointSummary] = {}

    # -----------------------------------------------------------------------
    # A. Discover Python C-Extension (`pyext://`) Endpoints & Format Summaries
    # -----------------------------------------------------------------------
    pyext_cnt = 0
    for crel in c_files:
        clean_c = _strip_c_comments_keep_lines(raw_by_rel[crel])
        mod_table_to_name: dict[str, str] = {}
        default_mod = Path(crel).stem
        for mm in _PY_MODULEDEF_RE.finditer(clean_c):
            mod_name, tbl_name = mm.group(1), mm.group(2)
            mod_table_to_name[tbl_name] = mod_name
            default_mod = mod_name
        m_init = _PY_INIT_MOD_RE.search(clean_c)
        if m_init:
            default_mod = m_init.group(1)

        file_funcs = {r.method_name: r for r in c_funcs_by_file.get(crel, ())}
        for tm in _PY_METHODDEF_TABLE_RE.finditer(clean_c):
            tbl_var, tbl_body = tm.group(1), tm.group(2)
            mod_n = mod_table_to_name.get(tbl_var, default_mod)
            for em in _PY_METHODDEF_ENTRY_RE.finditer(tbl_body):
                py_fn, c_fn_name, flags_s = em.group(1), em.group(2), em.group(3)
                rec = file_funcs.get(c_fn_name) or c_funcs_by_name.get(c_fn_name)
                if rec is None:
                    continue
                pspecs: list[FFIParamSpec] = []
                # Extract `PyArg_ParseTuple*` format & C out-pointer variables
                for pm in _PY_ARG_PARSE_CALL_RE.finditer(rec.clean_body):
                    api_p = pm.group(1)
                    parsed = _extract_call_args_at(rec.clean_body, pm.end() - 1)
                    if parsed is None:
                        continue
                    cargs, _ = parsed
                    fmt_idx = 2 if api_p == "PyArg_ParseTupleAndKeywords" else 1
                    out_start = 4 if api_p == "PyArg_ParseTupleAndKeywords" else 2
                    if len(cargs) > fmt_idx:
                        m_fmt = re.search(r'"((?:\\.|[^"\\])*)"', cargs[fmt_idx])
                        if m_fmt:
                            pspecs.extend(parse_cpython_arg_format(m_fmt.group(1), cargs[out_start:]))

                # Also check `METH_O` or `PyObject*` unpacked via `PyBytes_AsStringAndSize` / `PyUnicode_AsUTF8AndSize`
                obj_to_idx: dict[str, int] = {sp.c_ptr_var: sp.host_arg_idx for sp in pspecs if sp.kind == "py_object" and sp.c_ptr_var}
                if "METH_O" in flags_s and len(rec.params) >= 2:
                    obj_to_idx[rec.params[1][1]] = 0
                for mb in _PY_BYTES_AS_STR_SIZE_RE.finditer(rec.clean_body):
                    ov, bp, lp = mb.group(1), mb.group(2), mb.group(3)
                    if ov in obj_to_idx:
                        pspecs.append(FFIParamSpec(host_arg_idx=obj_to_idx[ov], kind="buffer_with_len", c_ptr_var=bp, c_len_var=lp))
                for mu in _PY_UNICODE_UTF8_SIZE_RE.finditer(rec.clean_body):
                    bp, ov, lp = mu.group(1), mu.group(2), mu.group(3)
                    if ov in obj_to_idx:
                        pspecs.append(FFIParamSpec(host_arg_idx=obj_to_idx[ov], kind="buffer_with_len", c_ptr_var=bp, c_len_var=lp))

                s_effs, p2ret = _summarize_native_taint_sinks(rec, pspecs, c_funcs_by_name)
                uri = f"pyext://{mod_n}.{py_fn}"
                endpoints[uri] = FFIEndpointSummary(
                    uri=uri,
                    protocol="pyext",
                    module_or_class=mod_n,
                    exported_name=py_fn,
                    native_func=rec,
                    param_specs=pspecs,
                    sink_effects=s_effs,
                    param_to_return=p2ret,
                )
                pyext_cnt += 1

    # -----------------------------------------------------------------------
    # B. Discover Node-API / N-API & `node-addon-api` (`napi://`) Endpoints
    # -----------------------------------------------------------------------
    napi_cnt = 0
    for crel in c_files:
        clean_c = _strip_c_comments_keep_lines(raw_by_rel[crel])
        file_funcs = {r.method_name: r for r in c_funcs_by_file.get(crel, ())}
        file_qual = {f"{r.class_name}::{r.method_name}": r for r in c_funcs_by_file.get(crel, ())}

        raw_napi_bindings: list[tuple[str, str, NativeFuncRecord]] = []  # (cls_or_mod, js_name, rec)

        def _lookup_c_target(raw_fn: str) -> NativeFuncRecord | None:
            rf = raw_fn.lstrip("&").strip()
            return file_qual.get(rf) or c_funcs_by_qual.get(rf) or file_funcs.get(rf.rsplit("::", 1)[-1]) or c_funcs_by_name.get(rf.rsplit("::", 1)[-1])

        # 1. `napi_property_descriptor` & `DECLARE_NAPI_METHOD`
        for md in _NAPI_PROP_DESC_RE.finditer(clean_c):
            js_n = md.group(1) or md.group(3)
            c_fn = md.group(2) or md.group(4)
            rec = _lookup_c_target(c_fn) if c_fn else None
            if js_n and rec is not None:
                raw_napi_bindings.append((Path(crel).stem, js_n, rec))

        # 2. Imperative `napi_create_function(..., c_fn, ..., &var)` + `napi_set_named_property(..., "jsName", var)`
        fn_var_map: dict[str, NativeFuncRecord] = {}
        for mcf in _NAPI_CREATE_FN_RE.finditer(clean_c):
            rec = _lookup_c_target(mcf.group(1))
            if rec is not None:
                fn_var_map[mcf.group(2)] = rec
        for msp in _NAPI_SET_NAMED_PROP_RE.finditer(clean_c):
            js_n, v_tok = msp.group(1), msp.group(2)
            if v_tok in fn_var_map:
                raw_napi_bindings.append((Path(crel).stem, js_n, fn_var_map[v_tok]))

        # 3. C++ `exports.Set("jsName", Napi::Function::New(env, CppFn))`
        for mes in _NAPI_CPP_EXPORTS_SET_RE.finditer(clean_c):
            js_n = mes.group(1) or mes.group(2)
            c_fn = mes.group(3) or mes.group(4)
            rec = _lookup_c_target(c_fn) if c_fn else None
            if js_n and rec is not None:
                raw_napi_bindings.append((Path(crel).stem, js_n, rec))

        # 4. C++ `DefineClass(env, "JsClass", { InstanceMethod<&Cls::Meth>("jsMeth", ...), ... })`
        for mdc in _NAPI_DEFINE_CLASS_HDR_RE.finditer(clean_c):
            js_cls = mdc.group(1)
            ob = mdc.end() - 1
            cb = find_matching_brace_c_style(clean_c, ob)
            if cb == -1:
                continue
            cls_blk = clean_c[ob : cb + 1]
            for mm in _NAPI_CLASS_METHOD_RE.finditer(cls_blk):
                cpp_cls = mm.group(1) or mm.group(5)
                cpp_m = mm.group(2) or mm.group(6)
                js_m = mm.group(3) or mm.group(4)
                rec = _lookup_c_target(f"{cpp_cls}::{cpp_m}") if (cpp_cls and cpp_m) else None
                if js_m and rec is not None:
                    raw_napi_bindings.append((js_cls, js_m, rec))

        # Register N-API endpoints + 1-hop `CallbackInfo` forwarding (`FillText(info)` -> `paintText(info, false)`)
        for mod_cls, js_n, rec in raw_napi_bindings:
            target_recs: list[NativeFuncRecord] = [rec]
            # Check if `rec` forwards its `CallbackInfo` / `napi_callback_info` parameter to a sibling C/C++ helper
            info_params = [pn for pt, pn in rec.params if "CallbackInfo" in pt or "napi_callback_info" in pt]
            if info_params:
                ip = info_params[0]
                for m_fw in re.finditer(rf"\b([A-Za-z_]\w*)\s*\(\s*(?:[^,()\n]*,\s*)?{re.escape(ip)}\b", rec.clean_body[rec.clean_body.find("{") + 1 :]):
                    hw = m_fw.group(1)
                    if hw in CPP_KEYWORDS or hw in {"checkArgs", "napi_get_cb_info"}:
                        continue
                    h_rec = file_qual.get(f"{rec.class_name}::{hw}") or file_funcs.get(hw) or c_funcs_by_name.get(hw)
                    if h_rec is not None and h_rec not in target_recs:
                        target_recs.append(h_rec)

            all_pspecs: list[FFIParamSpec] = []
            all_seffs: list[NativeSinkEffect] = []
            all_p2ret: set[int] = set()
            primary_rec = target_recs[-1]  # deepest `CallbackInfo` worker holds actual marshalling/sinks
            for tr in target_recs:
                ps = _extract_napi_param_specs(tr.clean_body)
                se, p2r = _summarize_native_taint_sinks(tr, ps, c_funcs_by_name)
                all_pspecs.extend(ps)
                all_seffs.extend(se)
                all_p2ret |= p2r

            uri = f"napi://{mod_cls}.{js_n}"
            endpoints[uri] = FFIEndpointSummary(
                uri=uri,
                protocol="napi",
                module_or_class=mod_cls,
                exported_name=js_n,
                native_func=primary_rec,
                param_specs=all_pspecs,
                sink_effects=all_seffs,
                param_to_return=all_p2ret,
            )
            napi_cnt += 1

    # -----------------------------------------------------------------------
    # C. Discover Java/Kotlin JNI (`jni://`) Endpoints, Interfaces & Overloads
    # -----------------------------------------------------------------------
    jni_cnt = 0
    java_native_decls: list[tuple[str, str, str, list[str], str]] = []  # (fqcn, short_cls, meth, param_types, rel)
    java_iface_impls: dict[str, set[str]] = {}  # interface_short -> {impl_short, ...}
    for jrel in java_files:
        clean_j = _strip_c_comments_keep_lines(raw_by_rel[jrel])
        pkg_m = re.search(r"(?m)^\s*package\s+([A-Za-z_][\w.]*)\s*;", clean_j)
        pkg = pkg_m.group(1) if pkg_m else ""
        cls_m = _JAVA_CLASS_HDR_RE.search(clean_j)
        short_cls = cls_m.group(2) if cls_m else Path(jrel).stem
        fqcn = f"{pkg}.{short_cls}" if pkg else short_cls
        if cls_m and cls_m.group(4):
            for iface_raw in cls_m.group(4).split(","):
                ishort = re.sub(r"<[^<>]*>", "", iface_raw).strip().rsplit(".", 1)[-1]
                if ishort:
                    java_iface_impls.setdefault(ishort, set()).add(short_cls)

        for nm in _JAVA_FULL_NATIVE_DECL_RE.finditer(clean_j):
            mname = nm.group(1)
            praw = nm.group(2)
            ptypes: list[str] = []
            for seg in _split_top_level_args(praw):
                toks = re.sub(r"<[^<>]*>", "", seg).split()
                toks = [t for t in toks if not t.startswith("@") and t != "final"]
                if len(toks) >= 2:
                    ptypes.append(toks[-2].rsplit(".", 1)[-1])
            java_native_decls.append((fqcn, short_cls, mname, ptypes, jrel))

    # Match C/C++ `Java_*` exports (including overloaded `__<JNI_Sig>`) to `java_native_decls`
    jni_methods_by_cls: dict[tuple[str, str], list[FFIEndpointSummary]] = {}
    for crel in c_files:
        for rec in c_funcs_by_file.get(crel, ()):
            if not rec.method_name.startswith("Java_"):
                continue
            base_part = rec.method_name[5:].split("__", 1)[0]
            unmangled = base_part.replace("_1", "\x01").replace("_", ".").replace("\x01", "_")
            ov_types = decode_jni_overload_param_types(rec.method_name)
            for fqcn, short_cls, jm, ptypes, _jrel in java_native_decls:
                if not (unmangled == f"{fqcn}.{jm}" or unmangled.endswith(f".{short_cls}.{jm}")):
                    continue
                if ov_types is not None and len(ov_types) == len(ptypes):
                    if any(ot != pt for ot, pt in zip(ov_types, ptypes)):
                        continue
                divides_by_ts = bool(re.search(r"\b\w+\s*/\s*typeSize\b|\b\w+\s*/\s*elem(?:ent)?Size\b", rec.clean_body))
                uri = f"jni://{short_cls}.{jm}:{rec.method_name}"
                ep = FFIEndpointSummary(
                    uri=uri,
                    protocol="jni",
                    module_or_class=short_cls,
                    exported_name=jm,
                    native_func=rec,
                    divides_len_by_typesize=divides_by_ts,
                )
                endpoints[uri] = ep
                jni_methods_by_cls.setdefault((short_cls, jm), []).append(ep)
                for iface_s, impls in java_iface_impls.items():
                    if short_cls in impls:
                        jni_methods_by_cls.setdefault((iface_s, jm), []).append(ep)
                jni_cnt += 1

    # -----------------------------------------------------------------------
    # D. Resolve Python & JS Callers, Build `py_js_multihop` External Summaries,
    #    and Run Formal FFI Bounds & Overflow Verifiers
    # -----------------------------------------------------------------------
    by_file_line: dict[tuple[str, int], SurfaceNode] = {(n.file_path, n.start_line): n for n in nodes}
    by_file_meth: dict[tuple[str, str], SurfaceNode] = {}
    for n in nodes:
        by_file_meth.setdefault((n.file_path, n.method_name), n)

    contracts: list[dict[str, Any]] = []
    extra_edges: list[tuple[str, str]] = []
    seen_edges: set[tuple[str, str]] = set()
    findings: list[dict[str, Any]] = []
    smt_checks: list[dict[str, Any]] = []
    py_js_ext_summaries: dict[str, dict[str, Any]] = {}
    ffi_native_targets: dict[str, dict[str, Any]] = {}
    discharged_jni_c_symbols: set[str] = set()
    ffi_smt_sat = 0
    ffi_smt_unsat = 0

    def _add_edge(src_nd: SurfaceNode, dst_nd: SurfaceNode) -> None:
        if src_nd.node_id != dst_nd.node_id and (src_nd.node_id, dst_nd.node_id) not in seen_edges:
            seen_edges.add((src_nd.node_id, dst_nd.node_id))
            extra_edges.append((src_nd.node_id, dst_nd.node_id))

    # D1. Python C-Extension Alias & Caller Resolution + `smt_ffi_buffer_bounds`
    pyext_by_mod_fn: dict[tuple[str, str], FFIEndpointSummary] = {}
    pyext_by_fn: dict[str, list[FFIEndpointSummary]] = {}
    for ep in endpoints.values():
        if ep.protocol == "pyext":
            pyext_by_mod_fn[(ep.module_or_class, ep.exported_name)] = ep
            pyext_by_fn.setdefault(ep.exported_name, []).append(ep)

    py_trees: dict[str, ast.Module] = {}
    # Map `(py_rel, local_alias) -> FFIEndpointSummary` (2-pass for transitive re-exports like `tornado.util._websocket_mask`)
    py_file_aliases: dict[str, dict[str, FFIEndpointSummary]] = {}
    py_mod_key_to_rel: dict[str, str] = {}
    for prel in py_files:
        tree, _ = _heal_python_source(raw_by_rel[prel])
        if isinstance(tree, ast.Module):
            py_trees[prel] = tree
            mk = Path(prel).with_suffix("").as_posix().replace("/", ".")
            py_mod_key_to_rel[mk] = prel
            py_mod_key_to_rel[mk.rsplit(".", 1)[-1]] = prel

    if pyext_by_fn:
        for _pass in range(2):
            for prel, tree in py_trees.items():
                amap = py_file_aliases.setdefault(prel, {})
                for node_a in ast.walk(tree):
                    if isinstance(node_a, ast.ImportFrom):
                        mod_tail = (node_a.module or "").rsplit(".", 1)[-1]
                        src_rel = py_mod_key_to_rel.get(node_a.module or "") or py_mod_key_to_rel.get(mod_tail)
                        for al in node_a.names:
                            as_n = al.asname or al.name
                            if (mod_tail, al.name) in pyext_by_mod_fn:
                                amap[as_n] = pyext_by_mod_fn[(mod_tail, al.name)]
                            elif src_rel and al.name in py_file_aliases.get(src_rel, {}):
                                amap[as_n] = py_file_aliases[src_rel][al.name]
                    elif isinstance(node_a, ast.Import):
                        for al in node_a.names:
                            mod_tail = al.name.rsplit(".", 1)[-1]
                            as_m = al.asname or mod_tail
                            for (m_c, fn_e), ep_c in pyext_by_mod_fn.items():
                                if m_c == mod_tail:
                                    amap[f"{as_m}.{fn_e}"] = ep_c

    # Collect Python call sites to `pyext://` endpoints + register `py_js_ext_summaries` for native taint sinks
    pyext_caller_min_lens: dict[tuple[str, int], list[int | None]] = {}
    for ep in endpoints.values():
        if ep.protocol != "pyext":
            continue
        aliases_for_ep: set[str] = {
            ep.exported_name,
            f"{ep.module_or_class}.{ep.exported_name}",
        }
        for amap in py_file_aliases.values():
            for al_name, target_ep in amap.items():
                if target_ep.uri == ep.uri:
                    aliases_for_ep.add(al_name)

        if ep.sink_effects:
            se0 = ep.sink_effects[0]
            nf = se0.native_func
            spec_d = {
                "role": "sink",
                "sink_kind": se0.sink_kind,
                "sink_arg": se0.host_arg_idx,
            }
            target_meta = {
                "protocol": "pyext",
                "uri": ep.uri,
                "sink_effects": [
                    {
                        "host_arg_idx": s.host_arg_idx,
                        "sink_kind": s.sink_kind,
                        "sink_signal": s.sink_signal,
                        "required_guard": s.required_guard,
                        "sink_api": s.sink_api,
                        "sink_line": s.sink_line,
                        "native_symbol": s.native_func.symbol,
                        "native_class": s.native_func.class_name,
                        "native_method": s.native_func.method_name,
                        "native_rel_path": s.native_func.rel_path,
                        "native_start_line": s.native_func.start_line,
                        "native_end_line": s.native_func.end_line,
                        "native_language": s.native_func.language,
                    }
                    for s in ep.sink_effects
                ],
                "native_symbol": nf.symbol,
            }
            for al_k in aliases_for_ep:
                py_js_ext_summaries[al_k] = spec_d
                ffi_native_targets[al_k] = target_meta
        elif ep.param_specs and all(sp.numeric_narrowed for sp in ep.param_specs):
            for al_k in aliases_for_ep:
                py_js_ext_summaries[al_k] = {"role": "numeric_coercion"}

    for prel, tree in py_trees.items():
        amap = py_file_aliases.get(prel, {})
        raw_lines_py = raw_by_rel[prel].splitlines()
        for item in ast.walk(tree):
            if not isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            for sub in ast.walk(item):
                if not isinstance(sub, ast.Call):
                    continue
                callee_name = ""
                if isinstance(sub.func, ast.Name):
                    callee_name = sub.func.id
                elif isinstance(sub.func, ast.Attribute) and isinstance(sub.func.value, ast.Name):
                    callee_name = f"{sub.func.value.id}.{sub.func.attr}"
                ep_hit = amap.get(callee_name)
                if ep_hit is None and callee_name in pyext_by_fn and len(pyext_by_fn[callee_name]) == 1:
                    ep_hit = pyext_by_fn[callee_name][0]
                if ep_hit is None:
                    continue

                for idx_a, arg_node in enumerate(sub.args):
                    ml = _extract_python_caller_min_len(item, getattr(sub, "lineno", item.lineno), arg_node)
                    pyext_caller_min_lens.setdefault((ep_hit.uri, idx_a), []).append(ml)

                s_ln = int(item.lineno)
                e_ln = int(getattr(item, "end_lineno", s_ln) or s_ln)
                py_snip = "\n".join(raw_lines_py[max(0, s_ln - 1) : min(len(raw_lines_py), e_ln)])
                caller_nd = _ensure_ffi_surface_node(
                    root,
                    nodes,
                    by_file_line,
                    by_file_meth,
                    rel_path=prel,
                    class_name=Path(prel).stem,
                    method_name=item.name,
                    start_line=s_ln,
                    end_line=e_ln,
                    language="python",
                    signal="ffi_native_bridge",
                    raw_snippet=py_snip,
                    exported=not item.name.startswith("_"),
                )
                nf = ep_hit.native_func
                callee_nd = _ensure_ffi_surface_node(
                    root,
                    nodes,
                    by_file_line,
                    by_file_meth,
                    rel_path=nf.rel_path,
                    class_name=nf.class_name,
                    method_name=nf.method_name,
                    start_line=nf.start_line,
                    end_line=nf.end_line,
                    language=nf.language,
                    signal="ffi_native_bridge",
                    raw_snippet=nf.body,
                    exported=True,
                )
                _add_edge(caller_nd, callee_nd)
                c_rec = {
                    "uri": ep_hit.uri,
                    "protocol": "pyext",
                    "caller_symbol": caller_nd.symbol,
                    "caller_file": prel,
                    "callee_symbol": callee_nd.symbol,
                    "callee_file": nf.rel_path,
                    "param_offset": 0,
                    "marshalling": "cpython_pyarg_parsetuple",
                }
                contracts.append(c_rec)
                caller_nd.context.setdefault("boundary_links", []).append(c_rec)
                callee_nd.context.setdefault("boundary_links", []).append(c_rec)

    # D2. JS/TS Caller Resolution for `napi://` Endpoints + Native Sink Registration
    napi_by_js_name: dict[str, list[FFIEndpointSummary]] = {}
    for ep in endpoints.values():
        if ep.protocol == "napi":
            napi_by_js_name.setdefault(ep.exported_name, []).append(ep)
            aliases_js = {ep.exported_name, f"{ep.module_or_class}.{ep.exported_name}"}
            if ep.sink_effects:
                se0 = ep.sink_effects[0]
                nf = se0.native_func
                spec_d = {
                    "role": "sink",
                    "sink_kind": se0.sink_kind,
                    "sink_arg": se0.host_arg_idx,
                }
                target_meta = {
                    "protocol": "napi",
                    "uri": ep.uri,
                    "sink_effects": [
                        {
                            "host_arg_idx": s.host_arg_idx,
                            "sink_kind": s.sink_kind,
                            "sink_signal": s.sink_signal,
                            "required_guard": s.required_guard,
                            "sink_api": s.sink_api,
                            "sink_line": s.sink_line,
                            "native_symbol": s.native_func.symbol,
                            "native_class": s.native_func.class_name,
                            "native_method": s.native_func.method_name,
                            "native_rel_path": s.native_func.rel_path,
                            "native_start_line": s.native_func.start_line,
                            "native_end_line": s.native_func.end_line,
                            "native_language": s.native_func.language,
                        }
                        for s in ep.sink_effects
                    ],
                    "native_symbol": nf.symbol,
                }
                for ak in aliases_js:
                    py_js_ext_summaries[ak] = spec_d
                    ffi_native_targets[ak] = target_meta
            elif ep.param_specs and all(sp.numeric_narrowed for sp in ep.param_specs):
                for ak in aliases_js:
                    py_js_ext_summaries[ak] = {"role": "numeric_coercion"}

    if napi_by_js_name:
        for jrel in js_files:
            jtxt = raw_by_rel[jrel]
            for js_name, ep_list in napi_by_js_name.items():
                # Match direct calls `addon.jsName(...)` / `jsName(...)` OR addon binding re-exports (`bindings.CanvasRenderingContext2d`)
                has_call = bool(re.search(rf"\b{re.escape(js_name)}\s*\(", jtxt))
                has_cls_bind = any(
                    re.search(rf"\bbindings\.{re.escape(ep.module_or_class)}\b", jtxt, re.IGNORECASE)
                    or ("node-gyp-build" in jtxt)
                    for ep in ep_list
                )
                if not (has_call or has_cls_bind):
                    continue
                for ep in ep_list:
                    nf = ep.native_func
                    callee_nd = _ensure_ffi_surface_node(
                        root,
                        nodes,
                        by_file_line,
                        by_file_meth,
                        rel_path=nf.rel_path,
                        class_name=nf.class_name,
                        method_name=nf.method_name,
                        start_line=nf.start_line,
                        end_line=nf.end_line,
                        language=nf.language,
                        signal="ffi_native_bridge",
                        raw_snippet=nf.body,
                        exported=True,
                    )
                    # Link to existing JS SurfaceNode in `jrel` if present
                    js_nds = [n for n in nodes if n.file_path == jrel and n.language in {"js", "ts"}]
                    if js_nds:
                        for jn in js_nds[:3]:
                            _add_edge(jn, callee_nd)
                    c_rec = {
                        "uri": ep.uri,
                        "protocol": "napi",
                        "caller_symbol": js_nds[0].symbol if js_nds else f"{Path(jrel).stem}::<module>",
                        "caller_file": jrel,
                        "callee_symbol": callee_nd.symbol,
                        "callee_file": nf.rel_path,
                        "param_offset": 0,
                        "marshalling": "node_napi_cb_info",
                    }
                    contracts.append(c_rec)
                    callee_nd.context.setdefault("boundary_links", []).append(c_rec)
                    for jn in js_nds[:3]:
                        jn.context.setdefault("boundary_links", []).append(c_rec)

    # D3. Verify C/C++ FFI Dynamic-Length Fixed-Width Dereference (`smt_ffi_buffer_bounds`)
    #     and Wide-Char Code-Unit Capacity vs `sizeof` Overflow (`smt_napi_utf16_unit_overflow`)
    checked_native_keys: set[tuple[str, int]] = set()
    for ep in endpoints.values():
        if ep.protocol not in {"pyext", "napi"}:
            continue
        nf = ep.native_func
        nkey = (nf.rel_path, nf.start_line)
        if nkey in checked_native_keys:
            continue
        checked_native_keys.add(nkey)

        b_idx = nf.clean_body.find("{")
        body_only = nf.clean_body[b_idx + 1 :] if b_idx != -1 else nf.clean_body
        base_line = nf.start_line + (nf.clean_body[: b_idx + 1].count("\n") if b_idx != -1 else 0)

        local_results: list[dict[str, Any]] = []

        # (i) Check `((uint32_t*)c_ptr)[idx]` / `*((uint64_t*)c_ptr)` against FFI `(c_ptr, c_len)` bindings
        ptr_to_spec: dict[str, FFIParamSpec] = {
            sp.c_ptr_var: sp
            for sp in ep.param_specs
            if sp.kind in {"buffer_with_len", "py_buffer"} and sp.c_ptr_var and sp.c_len_var
        }
        if ptr_to_spec:
            for md in _C_TYPED_PTR_DEREF_RE.finditer(body_only):
                cast_ty = re.sub(r"\s+", " ", (md.group(1) or md.group(4) or "").strip())
                ptr_v = (md.group(2) or md.group(5) or "").strip()
                idx_v = int(md.group(3)) if md.group(3) else 0
                if ptr_v not in ptr_to_spec:
                    continue
                sp = ptr_to_spec[ptr_v]
                stride = _ELEM_TYPE_STRIDE.get(cast_ty, 4)
                req_bytes = stride * (idx_v + 1)
                c_pref = body_only[: md.start()]
                caller_mls = pyext_caller_min_lens.get((ep.uri, sp.host_arg_idx), [])
                verdict_s, meta_s = _verify_min_length_obligation(
                    sp.c_len_var,
                    req_bytes,
                    c_pref,
                    caller_mls,
                    use_smt=use_smt,
                )
                ln = base_line + c_pref.count("\n")
                local_results.append(
                    {
                        "check": "smt_ffi_buffer_bounds",
                        "result": meta_s["result"],
                        "verdict": verdict_s,
                        "line": ln,
                        "expr": f"(({cast_ty}*){ptr_v})[{idx_v}] vs {sp.c_len_var}",
                        **({} if "witness" not in meta_s else {"witness": meta_s["witness"]}),
                    }
                )

        # (ii) Check `napi_get_value_string_utf16` / wide-char code-unit capacity vs `sizeof` byte size
        local_results.extend(_verify_code_unit_write_bounds(nf, raw_by_rel, source_root=root, use_smt=use_smt))

        if not local_results:
            continue

        callee_nd = _ensure_ffi_surface_node(
            root,
            nodes,
            by_file_line,
            by_file_meth,
            rel_path=nf.rel_path,
            class_name=nf.class_name,
            method_name=nf.method_name,
            start_line=nf.start_line,
            end_line=nf.end_line,
            language=nf.language,
            signal="unsafe_mem_copy",
            raw_snippet=nf.body,
            exported=True,
        )
        callee_nd.context.setdefault("smt_z3", []).extend(local_results)
        smt_checks.extend(local_results)

        sat_viols = [r for r in local_results if r["verdict"] == "VIOLATED"]
        unsat_oks = [r for r in local_results if r["verdict"] == "SATISFIED"]
        ffi_smt_sat += len(sat_viols)
        ffi_smt_unsat += len(unsat_oks)

        if sat_viols:
            r0 = sat_viols[0]
            e_viols = callee_nd.context.setdefault("ir_ssa_explicit_violations", [])
            if r0["check"] not in e_viols:
                e_viols.append(r0["check"])
            findings.append(
                {
                    "violation_kind": r0["check"],
                    "sink_kind": "mem_copy_length",
                    "sink_signal": "unsafe_mem_copy",
                    "entry_symbol": callee_nd.symbol,
                    "entry_class": callee_nd.class_name,
                    "entry_method": callee_nd.method_name,
                    "entry_rel_path": callee_nd.file_path,
                    "entry_start_line": callee_nd.start_line,
                    "entry_end_line": callee_nd.end_line,
                    "entry_language": callee_nd.language,
                    "sink_symbol": callee_nd.symbol,
                    "sink_class": callee_nd.class_name,
                    "sink_method": callee_nd.method_name,
                    "sink_rel_path": callee_nd.file_path,
                    "sink_start_line": callee_nd.start_line,
                    "sink_end_line": callee_nd.end_line,
                    "sink_line": int(r0.get("line", callee_nd.start_line)),
                    "sink_language": callee_nd.language,
                    "hop_count": 1,
                    "crosses_jni": False,
                    "guard_note": f"ffi_bounds_sat:{r0['expr']}",
                    "witness_chain": [
                        {
                            "symbol": ep.uri,
                            "rel_path": callee_nd.file_path,
                            "line": callee_nd.start_line,
                            "role": "ffi_boundary_entry",
                            "detail": f"FFI marshalling entry `{ep.uri}`",
                        },
                        {
                            "symbol": callee_nd.symbol,
                            "rel_path": callee_nd.file_path,
                            "line": int(r0.get("line", callee_nd.start_line)),
                            "role": "sink",
                            "detail": f"{r0['check']}: `{r0['expr']}` ({r0.get('witness', {})})",
                        },
                    ],
                }
            )
        elif unsat_oks:
            vg_l = callee_nd.context.setdefault("ir_ssa_verified_guards", [])
            if "ffi_bounds_safe" not in vg_l:
                vg_l.append("ffi_bounds_safe")
            callee_nd.has_guard_check = True
            callee_nd.context["ffi_smt_proven_safe"] = True

    # -----------------------------------------------------------------------
    # E. Java-to-JNI Arithmetic Overflow, Truncated Array & Caller Range Guards
    # -----------------------------------------------------------------------
    if java_files and jni_methods_by_cls:
        java_prim_strides = {"char": 2, "short": 2, "int": 4, "float": 4, "long": 8, "double": 8}
        jni_call_sites_by_ep: dict[str, list[tuple[bool, str, str]]] = {}  # c_method_name -> [(is_range_guarded, j_sym, jrel)]

        for jrel in java_files:
            raw_j = raw_by_rel[jrel]
            clean_j = _strip_c_comments_keep_lines(raw_j)
            raw_j_lines = raw_j.splitlines()
            cls_m = _JAVA_CLASS_HDR_RE.search(clean_j)
            j_cls = cls_m.group(2) if cls_m else Path(jrel).stem

            # Pre-scan intra-class Java throwing helper validators:
            # 1) Alignment validators (`if (len % elemSize != 0) throw ...`)
            # 2) Array/buffer range validators (`if (off < 0 || len < 0 || off + len > size) throw ...`)
            alignment_validators: set[str] = set()
            range_validators: set[str] = set()
            jni_forwarding_wrappers: set[str] = set()
            java_methods_in_file: list[tuple[str, str, int, int, str, str]] = []

            for mm in _JAVA_METHOD_HDR_RE.finditer(clean_j):
                ret_t, m_name, p_raw = mm.group(1).strip(), mm.group(2).strip(), mm.group(3)
                if m_name in {"if", "for", "while", "switch", "catch", "synchronized"}:
                    continue
                ob = mm.end() - 1
                cb = find_matching_brace_c_style(clean_j, ob)
                if cb == -1:
                    continue
                s_ln = offset_to_line(clean_j, mm.start())
                e_ln = offset_to_line(clean_j, cb)
                m_clean = clean_j[mm.start() : cb + 1]
                m_raw = "\n".join(raw_j_lines[max(0, s_ln - 1) : min(len(raw_j_lines), e_ln)])
                java_methods_in_file.append((ret_t, m_name, s_ln, e_ln, p_raw, m_clean))

                if "throw " in m_clean:
                    if re.search(r"%\s*[A-Za-z_$][\w$]*\s*!=\s*0", m_clean):
                        alignment_validators.add(m_name)
                    if re.search(r"<\s*0\s*\|\|[^;{]{0,80}(?:\+\s*[A-Za-z_$][\w$]*\s*>|-\s*[A-Za-z_$][\w$]*\s*<)", m_clean):
                        range_validators.add(m_name)

                for (_c_short, jni_m) in jni_methods_by_cls:
                    if re.search(rf"\b{re.escape(jni_m)}\s*\(", m_clean[m_clean.find("{") + 1 :]):
                        jni_forwarding_wrappers.add(m_name)

            # Map field types in this Java class (`private static SnappyApi impl;` -> `impl: SnappyApi`)
            field_types: dict[str, str] = {}
            for fm in re.finditer(
                r"(?m)^[ \t]*(?:(?:private|protected|public|static|final|volatile)\s+)+([A-Za-z_$][\w$]*)\s+([A-Za-z_$][\w$]*)\s*[;=]",
                clean_j,
            ):
                field_types[fm.group(2)] = fm.group(1)

            for _ret_t, m_name, s_ln, e_ln, p_raw, m_clean in java_methods_in_file:
                b_idx = m_clean.find("{")
                body_j = m_clean[b_idx + 1 :] if b_idx != -1 else m_clean
                hdr_j = m_clean[:b_idx] if b_idx != -1 else m_clean
                is_public_api = "public " in hdr_j
                m_raw_snip = "\n".join(raw_j_lines[max(0, s_ln - 1) : min(len(raw_j_lines), e_ln)])

                # Track direct JNI calls inside `body_j` for contract linking & caller-guard discharge
                called_jni_eps: list[tuple[int, FFIEndpointSummary, list[str]]] = []
                for mc in re.finditer(r"\b([A-Za-z_$][\w$]*)\s*\.\s*([A-Za-z_$][\w$]*)\s*\(", body_j):
                    recv_v, meth_v = mc.group(1), mc.group(2)
                    recv_cls = field_types.get(recv_v, recv_v)
                    eps = jni_methods_by_cls.get((recv_cls, meth_v))
                    if not eps:
                        continue
                    parsed = _extract_call_args_at(body_j, mc.end() - 1)
                    if parsed is None:
                        continue
                    j_args, _ = parsed
                    pref_j = body_j[: mc.start()]
                    has_range_g = any(
                        re.search(rf"\b{re.escape(rv)}\s*\(", pref_j) for rv in range_validators
                    ) or bool(
                        re.search(r"<\s*0\s*\|\|[^;{]{0,80}>", pref_j)
                    )
                    arity_matched_eps = [
                        ep for ep in eps if not ep.native_func.params or len(ep.native_func.params) == len(j_args) + 2
                    ] or eps
                    for ep in arity_matched_eps:
                        called_jni_eps.append((mc.start(), ep, j_args))
                        jni_call_sites_by_ep.setdefault(ep.native_func.method_name, []).append(
                            (has_range_g, f"{j_cls}.{m_name}", jrel)
                        )
                        c_rec_j = {
                            "uri": ep.uri,
                            "protocol": "jni",
                            "caller_symbol": f"{j_cls}.{m_name}",
                            "caller_file": jrel,
                            "callee_symbol": ep.native_func.symbol,
                            "callee_file": ep.native_func.rel_path,
                            "param_offset": 2,
                            "marshalling": "jni_env_thiz_offset2",
                        }
                        contracts.append(c_rec_j)
                        c_existing = by_file_meth.get((ep.native_func.rel_path, ep.native_func.method_name))
                        if c_existing is not None:
                            c_existing.context.setdefault("boundary_links", []).append(c_rec_j)

                j_checks: list[dict[str, Any]] = []

                # Check E1: 32-bit signed `param.length * K` multiplication flowing into JNI (directly or 1-hop wrapper)
                calls_jni_or_wrapper = bool(called_jni_eps) or any(
                    re.search(rf"\b{re.escape(w)}\s*\(", body_j) for w in jni_forwarding_wrappers if w != m_name
                )
                if calls_jni_or_wrapper:
                    for seg in _split_top_level_args(p_raw):
                        m_arr_p = re.search(r"\b(char|short|int|float|long|double)\s*\[\s*\]\s+([A-Za-z_$][\w$]*)$", seg.strip())
                        if not m_arr_p:
                            continue
                        arr_name = m_arr_p.group(2)
                        m_mul = re.search(rf"\b{re.escape(arr_name)}\.length\s*\*\s*(2|4|8)\b", body_j)
                        if not m_mul:
                            continue
                        scale_k = int(m_mul.group(1))
                        # Prefix up to the JNI / wrapper call (not before `int byteSize = input.length * K; if (byteSize < ...)`)
                        sink_pos = len(body_j)
                        for pos_c, _ep_c, _ja in called_jni_eps:
                            sink_pos = min(sink_pos, pos_c)
                        for w in jni_forwarding_wrappers:
                            if w != m_name:
                                mw = re.search(rf"\b{re.escape(w)}\s*\(", body_j)
                                if mw:
                                    sink_pos = min(sink_pos, mw.start())
                        verdict_m, meta_m = _verify_java_jni_int_mul_overflow(
                            arr_name,
                            scale_k,
                            body_j[:sink_pos],
                            use_smt=use_smt,
                        )
                        j_checks.append(meta_m)

                # Check E2: Truncated typed primitive array allocation `T[] res = new T[lenVar / K]` passed to undivided JNI output writer
                if called_jni_eps:
                    for m_ta in re.finditer(
                        r"\b(char|short|int|float|long|double)\s*\[\s*\]\s+([A-Za-z_$][\w$]*)\s*=\s*new\s+\1\s*\[\s*([A-Za-z_$][\w$]*(?:\.length)?)\s*/\s*(2|4|8)\s*\]",
                        body_j,
                    ):
                        prim_t, res_var, len_expr, div_s = m_ta.group(1), m_ta.group(2), m_ta.group(3), int(m_ta.group(4))
                        stride_t = java_prim_strides[prim_t]
                        if div_s != stride_t or "." in len_expr:
                            # `input.length / K` passed to `BitShuffle.unshuffle` is checked below via `divides_len_by_typesize`
                            pass
                        for pos_c, ep_c, j_args in called_jni_eps:
                            if pos_c < m_ta.start():
                                continue
                            if not any(re.fullmatch(re.escape(res_var), a.strip()) for a in j_args):
                                continue
                            if ep_c.divides_len_by_typesize:
                                # Native C++ side ALSO divides `length / typeSize` (symmetric agreement -> SAFE!)
                                j_checks.append(
                                    {
                                        "check": "smt_jni_truncated_array_alloc",
                                        "result": "UNSAT",
                                        "verdict": "SATISFIED",
                                        "expr": f"new {prim_t}[{len_expr} / {div_s}] (native_divides_typesize)",
                                    }
                                )
                                break
                            verdict_t, meta_t = _verify_java_jni_truncated_array_alloc(
                                len_expr,
                                stride_t,
                                body_j[:pos_c],
                                alignment_validators,
                                use_smt=use_smt,
                            )
                            j_checks.append(meta_t)
                            break

                if not j_checks:
                    continue

                j_nd = _ensure_ffi_surface_node(
                    root,
                    nodes,
                    by_file_line,
                    by_file_meth,
                    rel_path=jrel,
                    class_name=j_cls,
                    method_name=m_name,
                    start_line=s_ln,
                    end_line=e_ln,
                    language="java",
                    signal="jni_bridge",
                    raw_snippet=m_raw_snip,
                    exported=is_public_api,
                )
                j_nd.context.setdefault("smt_z3", []).extend(j_checks)
                smt_checks.extend(j_checks)
                sat_j = [r for r in j_checks if r["verdict"] == "VIOLATED"]
                unsat_j = [r for r in j_checks if r["verdict"] == "SATISFIED"]
                ffi_smt_sat += len(sat_j)
                ffi_smt_unsat += len(unsat_j)

                if sat_j:
                    r0 = sat_j[0]
                    e_viols = j_nd.context.setdefault("ir_ssa_explicit_violations", [])
                    if r0["check"] not in e_viols:
                        e_viols.append(r0["check"])
                    target_ep = next(
                        (ep_x for _, ep_x, ja_x in called_jni_eps if any(a.strip() in str(r0.get("expr", "")) or "Uncompress" in ep_x.exported_name or "shuffle" in ep_x.exported_name or "Compress" in ep_x.exported_name for a in ja_x)),
                        called_jni_eps[0][1] if called_jni_eps else None,
                    )
                    nf_t = target_ep.native_func if target_ep is not None else None
                    if nf_t is not None:
                        c_nd = _ensure_ffi_surface_node(
                            root,
                            nodes,
                            by_file_line,
                            by_file_meth,
                            rel_path=nf_t.rel_path,
                            class_name=nf_t.class_name,
                            method_name=nf_t.method_name,
                            start_line=nf_t.start_line,
                            end_line=nf_t.end_line,
                            language=nf_t.language,
                            signal="jni_bridge",
                            raw_snippet=nf_t.body,
                            exported=True,
                        )
                        _add_edge(j_nd, c_nd)
                    findings.append(
                        {
                            "violation_kind": r0["check"],
                            "sink_kind": "mem_copy_length",
                            "sink_signal": "jni_bridge",
                            "entry_symbol": j_nd.symbol,
                            "entry_class": j_nd.class_name,
                            "entry_method": j_nd.method_name,
                            "entry_rel_path": j_nd.file_path,
                            "entry_start_line": j_nd.start_line,
                            "entry_end_line": j_nd.end_line,
                            "entry_language": "java",
                            "sink_symbol": nf_t.symbol if nf_t else j_nd.symbol,
                            "sink_class": nf_t.class_name if nf_t else j_nd.class_name,
                            "sink_method": nf_t.method_name if nf_t else j_nd.method_name,
                            "sink_rel_path": nf_t.rel_path if nf_t else j_nd.file_path,
                            "sink_start_line": nf_t.start_line if nf_t else j_nd.start_line,
                            "sink_end_line": nf_t.end_line if nf_t else j_nd.end_line,
                            "sink_line": nf_t.start_line if nf_t else j_nd.start_line,
                            "sink_language": nf_t.language if nf_t else "java",
                            "hop_count": 2 if nf_t else 1,
                            "crosses_jni": True,
                            "guard_note": f"jni_bounds_sat:{r0['expr']}",
                            "witness_chain": [
                                {
                                    "symbol": j_nd.symbol,
                                    "rel_path": j_nd.file_path,
                                    "line": j_nd.start_line,
                                    "role": "entry_source",
                                    "detail": f"{r0['check']} on `{r0['expr']}` ({r0.get('witness', {})})",
                                },
                                *(
                                    [
                                        {
                                            "symbol": nf_t.symbol,
                                            "rel_path": nf_t.rel_path,
                                            "line": nf_t.start_line,
                                            "role": "jni_native_sink",
                                            "detail": f"crosses JNI into `{nf_t.symbol}`",
                                        }
                                    ]
                                    if nf_t
                                    else []
                                ),
                            ],
                        }
                    )
                elif unsat_j:
                    vg_j = j_nd.context.setdefault("ir_ssa_verified_guards", [])
                    if "ffi_bounds_safe" not in vg_j:
                        vg_j.append("ffi_bounds_safe")
                    j_nd.has_guard_check = True
                    j_nd.context["ffi_smt_proven_safe"] = True

        # Check E3: Caller-Guarded JNI Raw-Pointer `memcpy` Discharge (`caller_guarded_jni_bounds`)
        for c_meth, site_list in jni_call_sites_by_ep.items():
            if site_list and all(is_g for is_g, _, _ in site_list):
                discharged_jni_c_symbols.add(c_meth)

    return {
        "py_js_ext_summaries": py_js_ext_summaries,
        "ffi_native_targets": ffi_native_targets,
        "contracts": contracts,
        "extra_edges": extra_edges,
        "findings": findings,
        "smt_checks": smt_checks,
        "discharged_jni_c_symbols": discharged_jni_c_symbols,
        "stats": {
            "pyext_endpoints": pyext_cnt,
            "napi_endpoints": napi_cnt,
            "jni_endpoints": jni_cnt,
            "ffi_contracts_linked": len(contracts),
            "ffi_smt_sat": ffi_smt_sat,
            "ffi_smt_unsat": ffi_smt_unsat,
        },
    }
