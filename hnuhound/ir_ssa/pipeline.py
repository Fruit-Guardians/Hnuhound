"""Bridges Rust / pure-Python IR/SSA output into Hnuhound SurfaceNodes, K3 verdicts, and witness chains."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

from ..ffi_bridge import analyze_cross_language_ffi
from ..rpc_ipc_bridge import analyze_cross_process_rpc_ipc
from ..models import SurfaceNode
from ..rust_bridge import rust_analyze_ir_ssa
from .comparator_kernel import verify_solver_result
from .py_js_multihop import analyze_py_js_ir_ssa
from .solver import _python_analyze_ir_ssa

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
    auto_eig_second_pass: bool = True,
) -> dict[str, Any]:
    """Run multi-core Rust (or pure-Python fallback) IR/SSA + Tarjan SCC summary engine.

    Enriches `nodes` in-place (materializing any untagged multi-hop entry or IDA `sub_XXXX`
    sink nodes, tagging K3 `ir_ssa_*` explicit violations, and attaching SSA constant-overwrite
    and path-infeasibility disproofs) and returns `(extra_edges, chain_bundles, meta)` in a dict.
    """
    cand_rels = [
        r for r in rel_files if Path(r).suffix.lower() in {".java", ".kt", ".c", ".cc", ".cpp", ".cxx"}
    ]
    py_js_rels = [
        r for r in rel_files if Path(r).suffix.lower() in {".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}
    ]
    if not cand_rels and not py_js_rels:
        return {
            "edges": [],
            "bundles": [],
            "stats": {"functions_lowered": 0},
            "jni_links": [],
            "boundary_contracts": [],
            "external_eig_summaries": [],
            "auto_verified_summaries": {},
            "comparator_kernel": {"enabled": False, "reason": "no_candidate_files"},
            "pierced_unexported_classes": [],
        }

    root = source_root.resolve() if source_root.is_dir() else source_root.parent.resolve()
    exp_list = sorted(exported_classes or ())
    unexp_list = sorted(unexported_classes or ())

    ffi_res = analyze_cross_language_ffi(root, rel_files, nodes)
    rpc_res = analyze_cross_process_rpc_ipc(root, rel_files, nodes)
    eff_ext_summaries: dict[str, dict[str, Any]] = dict(ffi_res.get("py_js_ext_summaries") or {})
    eff_ext_summaries.update(rpc_res.get("py_js_ext_summaries") or {})
    if external_summaries:
        eff_ext_summaries.update(external_summaries)

    if cand_rels:
        res = rust_analyze_ir_ssa(
            root,
            cand_rels,
            app_package=app_package,
            exported_classes=exp_list,
            unexported_classes=unexp_list,
            max_hops=max_hops,
            external_summaries=external_summaries,
            auto_eig_second_pass=auto_eig_second_pass,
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
                auto_eig_second_pass=auto_eig_second_pass,
            )
            backend = "python_ir_ssa_fallback"
    else:
        res = {
            "findings": [],
            "verified_guards": [],
            "ssa_const_disproofs": [],
            "jni_links": [],
            "boundary_contracts": [],
            "external_eig_summaries": [],
            "auto_verified_summaries": {},
            "stats": {"functions_lowered": 0},
        }
        backend = "py_js_ir_ssa"

    # Filter out same-symbol overload-collision chains (e.g. Java `IOUtils.toByteArray` bouncing
    # cyclically across incompatible overloads with identical short symbol name)
    raw_fnds = res.get("findings") or []
    if raw_fnds:
        filtered_fnds = []
        for _fnd in raw_fnds:
            _chain = _fnd.get("witness_chain") or []
            _hop_locs = [
                (s.get("symbol"), s.get("rel_path"), s.get("line"))
                for s in _chain
                if isinstance(s, dict) and s.get("role") == "call_hop"
            ]
            _same_sym_chain = bool(_fnd.get("entry_symbol")) and _fnd.get("entry_symbol") == _fnd.get("sink_symbol")
            _has_hop_cycle = _same_sym_chain and len(_hop_locs) != len(set(_hop_locs))
            _all_same_sym_overload = (
                int(_fnd.get("hop_count") or 0) >= 3
                and bool(_fnd.get("entry_symbol"))
                and _fnd.get("entry_symbol") == _fnd.get("sink_symbol")
                and len(_chain) >= 4
                and all(
                    isinstance(s, dict)
                    and s.get("symbol") == _fnd.get("entry_symbol")
                    and s.get("rel_path") == _fnd.get("entry_rel_path")
                    for s in _chain
                )
            )
            if _has_hop_cycle or _all_same_sym_overload:
                continue
            filtered_fnds.append(_fnd)
        res["findings"] = filtered_fnds

    # Discharge intra-C JNI `memcpy` findings whose Java callers ALL enforce verified range guards
    discharged_jni_syms: set[str] = set(ffi_res.get("discharged_jni_c_symbols") or ())
    if discharged_jni_syms:
        kept_fnds = []
        for f_j in (res.get("findings") or ()):
            if (
                f_j.get("violation_kind") == "ir_ssa_jni_native_taint_to_sink"
                and (f_j.get("sink_method") in discharged_jni_syms or f_j.get("entry_method") in discharged_jni_syms)
            ):
                continue
            kept_fnds.append(f_j)
        res["findings"] = kept_fnds
        for n_d in nodes:
            if n_d.method_name in discharged_jni_syms:
                vg_d = n_d.context.setdefault("ir_ssa_verified_guards", [])
                if "caller_guarded_jni_bounds" not in vg_d:
                    vg_d.append("caller_guarded_jni_bounds")
                n_d.has_guard_check = True
                n_d.context["ffi_smt_proven_safe"] = True

    if py_js_rels:
        pj_res = analyze_py_js_ir_ssa(
            root,
            py_js_rels,
            max_hops=max_hops,
            external_summaries=eff_ext_summaries,
            auto_eig_second_pass=auto_eig_second_pass,
            ffi_native_targets=ffi_res.get("ffi_native_targets"),
            rpc_registered_entries=rpc_res.get("rpc_registered_entries"),
            gated_serde_classes=rpc_res.get("strictly_internal_serde_classes"),
        )
        res["findings"] = list(res.get("findings") or []) + list(pj_res.get("findings") or [])
        res["verified_guards"] = list(res.get("verified_guards") or []) + list(pj_res.get("verified_guards") or [])
        res["ssa_const_disproofs"] = list(res.get("ssa_const_disproofs") or []) + list(pj_res.get("ssa_const_disproofs") or [])
        res["external_eig_summaries"] = list(res.get("external_eig_summaries") or []) + list(pj_res.get("external_eig_summaries") or [])
        merged_auto = dict(res.get("auto_verified_summaries") or {})
        merged_auto.update(pj_res.get("auto_verified_summaries") or {})
        res["auto_verified_summaries"] = merged_auto
        st_merged = dict(res.get("stats") or {})
        pj_stats = pj_res.get("stats") or {}
        st_merged.update(pj_stats)
        st_merged["functions_lowered"] = int(st_merged.get("functions_lowered", 0)) + int(pj_stats.get("py_js_functions_lowered", 0))
        res["stats"] = st_merged

    if ffi_res.get("findings"):
        res["findings"] = list(res.get("findings") or []) + list(ffi_res["findings"])
    if rpc_res.get("findings"):
        res["findings"] = list(res.get("findings") or []) + list(rpc_res["findings"])
    if rpc_res.get("verified_guards"):
        res["verified_guards"] = list(res.get("verified_guards") or []) + list(rpc_res["verified_guards"])
    if rpc_res.get("contracts"):
        res["boundary_contracts"] = list(res.get("boundary_contracts") or []) + [
            {
                "contract_kind": f"rpc_ipc_{c['protocol']}",
                "source_symbol": c["caller_symbol"],
                "target_symbol": c["callee_symbol"],
                "channel_keys": [c["uri"]],
                "taint_profile": c["marshalling"],
                "guards_applied": [],
                "status": "linked",
            }
            for c in rpc_res["contracts"]
        ]
    if rpc_res.get("stats"):
        st_r = dict(res.get("stats") or {})
        st_r.update(rpc_res["stats"])
        res["stats"] = st_r
    internal_serdes: set[str] = set(rpc_res.get("strictly_internal_serde_classes") or ())
    if internal_serdes:
        res["findings"] = [
            f_s for f_s in (res.get("findings") or ())
            if f_s.get("sink_class") not in internal_serdes and f_s.get("entry_class") not in internal_serdes
        ]
        for n_s in nodes:
            if n_s.class_name in internal_serdes:
                vg_s = n_s.context.setdefault("ir_ssa_verified_guards", [])
                if "latent_boundary" not in vg_s:
                    vg_s.append("latent_boundary")
                n_s.context["exported"] = False
                n_s.context["entry_scope"] = "INTERNAL_LATENT"
    if ffi_res.get("contracts"):
        res["boundary_contracts"] = list(res.get("boundary_contracts") or []) + [
            {
                "contract_kind": f"ffi_{c['protocol']}",
                "source_symbol": c["caller_symbol"],
                "target_symbol": c["callee_symbol"],
                "channel_keys": [c["uri"]],
                "taint_profile": c["marshalling"],
                "guards_applied": [],
                "status": "linked",
            }
            for c in ffi_res["contracts"]
        ]
    if ffi_res.get("stats"):
        st_f = dict(res.get("stats") or {})
        st_f.update(ffi_res["stats"])
        res["stats"] = st_f

    # Trusted Comparator Kernel boundary: independently verify solver findings & auto summaries
    user_ext_syms = set(eff_ext_summaries.keys())
    res, comparator_audit = verify_solver_result(res, user_supplied_symbols=user_ext_syms)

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
                if any(g not in {"latent_boundary", "opt_violated"} for g in glist):
                    target_vg.has_guard_check = True
                if "latent_boundary" in glist and not target_vg.context.get("is_web_entry") and not target_vg.context.get("route"):
                    target_vg.context["exported"] = False
                    target_vg.context["entry_scope"] = "INTERNAL_LATENT"
                if vg.get("py_js"):
                    target_vg.context["py_js_ssa_verified"] = True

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
    extra_edges: list[tuple[str, str]] = list(ffi_res.get("extra_edges") or []) + list(rpc_res.get("extra_edges") or [])
    seen_edges: set[tuple[str, str]] = set(extra_edges)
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

        if entry_node.language in {"python", "js", "ts"} and entry_node.context.get("materialized_by_ir_ssa"):
            entry_node.context["exported"] = True
            entry_node.context["is_web_entry"] = True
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
            "comparator_provenance": fnd.get("comparator_provenance", "deterministic_ssa"),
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
        "auto_verified_summaries": dict(res.get("auto_verified_summaries") or {}),
        "comparator_kernel": comparator_audit,
        "pierced_unexported_classes": sorted(pierced_unexported_classes),
    }
