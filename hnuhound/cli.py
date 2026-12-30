"""Standalone CLI for multi-language (Java/Android, C/C++, JS/TS, PHP) static code preprocessing."""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Any

from .cpp_parser import parse_cpp_file
from .derived_sinks import promote_unsanitized_sink_wrapper_callers
from .smt_z3 import promote_custom_alloc_wrapper_callers
from .cybernetics import load_belief_state, load_runtime_observations, save_belief_state
from .data_pipeline import load_exclude_patterns
from .fs_walk import index_sources
from .java_parser import parse_java_file
from .smali_parser import parse_smali_batch
from .js_parser import is_js_bundle_file, parse_js_file
from .manifest_parser import ManifestInfo, parse_android_manifest
from .chain_explain import (
    build_scored_vulnerability_chains,
    format_scored_chains_terminal,
    render_scored_chains_markdown,
)
from .models import SurfaceNode
from .php_parser import parse_php_file
from .polyglot_v217 import export_sarif_v210
from .go_parser import parse_go_file
from .score_trace import build_score_trace_jsonl_records
from .python_parser import parse_python_file
from .ranking import rank_and_enrich_nodes
from .security_audit_v216 import (
    generate_default_threat_model,
    load_threat_model,
    triage_sarif_findings,
    verify_patch_counterfactual,
)
from .rust_bridge import rust_ast_extract_files, rust_prefilter_c_style, rust_prefilter_python_files


def _merge_manifest_with_host(plugin_mf: ManifestInfo, host_mf: ManifestInfo) -> ManifestInfo:
    """Merge a plugin ManifestInfo with an explicit host ManifestInfo fallback."""
    if not host_mf.class_index:
        return plugin_mf
    if not plugin_mf.class_index:
        return host_mf
    merged_idx = dict(host_mf.class_index)
    merged_idx.update(plugin_mf.class_index)
    return ManifestInfo(
        package_name=plugin_mf.package_name or host_mf.package_name,
        target_sdk_version=plugin_mf.target_sdk_version if plugin_mf.target_sdk_version is not None else host_mf.target_sdk_version,
        min_sdk_version=plugin_mf.min_sdk_version if plugin_mf.min_sdk_version is not None else host_mf.min_sdk_version,
        debuggable=bool(plugin_mf.debuggable or host_mf.debuggable),
        allow_backup=plugin_mf.allow_backup if plugin_mf.allow_backup is not None else host_mf.allow_backup,
        uses_cleartext_traffic=plugin_mf.uses_cleartext_traffic if plugin_mf.uses_cleartext_traffic is not None else host_mf.uses_cleartext_traffic,
        network_security_config=plugin_mf.network_security_config or host_mf.network_security_config,
        components=list(plugin_mf.components) + [c for c in host_mf.components if c.class_name not in plugin_mf.class_index],
        class_index=merged_idx,
    )


def _resolve_manifest_for_file(
    fpath: Path,
    default_manifest: ManifestInfo,
    module_manifest_cache: list[tuple[Path, ManifestInfo]],
    *,
    merge_host_fallback: bool = False,
) -> ManifestInfo:
    """Return the nearest enclosing module ManifestInfo for `fpath`, or `default_manifest`."""
    if not module_manifest_cache:
        return default_manifest
    resolved = fpath.resolve()
    for mod_root, mf_info in module_manifest_cache:
        try:
            resolved.relative_to(mod_root)
            return _merge_manifest_with_host(mf_info, default_manifest) if merge_host_fallback else mf_info
        except ValueError:
            continue
    return default_manifest


def run_preprocess(
    source_root: Path | list[Path],
    *,
    languages: str = "all",
    manifest_path: Path | None = None,
    include_packages: list[str] | None = None,
    app_package_only: bool = False,
    exclude_packages: list[str] | None = None,
    use_default_excludes: bool = True,
    include_tests: bool = False,
    include_headers: bool = True,
    include_minified: bool = False,
    include_bundles: bool = False,
    max_files: int | None = None,
    top_k: int = 200,
    compress_snippets: bool = True,
    max_snippet_lines: int = 100,
    max_chains: int = 50,
    use_submodular_selection: bool = True,
    use_git_churn: bool = True,
    mine_git_features: bool = False,
    feedback: dict[str, list[str]] | None = None,
    exclude_nodes: list[str] | None = None,
    exclude_file: Path | None = None,
    exclude_feedback: bool = False,
    runtime_traces: list[Path] | None = None,
    state_path: Path | None = None,
    cegar_rounds: int = 3,
    cegar_max_probes: int = 60,
    use_metadata: bool = True,
    build_paired_dataset: bool = False,
    sort_by: str = "score",
    reachable_only: bool = False,
    external_summaries: dict[str, dict[str, Any]] | None = None,
    auto_eig_second_pass: bool = True,
    threat_model: dict[str, Any] | None = None,
    sarif_payload: dict[str, Any] | None = None,
    baseline_nodes: list[dict[str, Any]] | None = None,
    use_smt: bool = True,
    legacy_v2_math: bool = False,
) -> dict[str, Any]:
    """Run the six-pillar zero-token Java + C/C++ + JS/TS + PHP preprocessing pipeline.

    `source_root` accepts a single Path OR a list of Paths (multi-root / multi-plugin mode).
    """
    t0 = time.perf_counter()
    roots = [source_root] if isinstance(source_root, Path) else list(source_root)
    primary_root = roots[0]

    eff_include_packages = list(include_packages or ())
    if app_package_only and not eff_include_packages and manifest_path is not None:
        pre_mf = parse_android_manifest(manifest_path)
        if pre_mf.package_name:
            eff_include_packages = [pre_mf.package_name]

    indices = [
        index_sources(
            r,
            languages=languages,
            include_packages=eff_include_packages or None,
            exclude_packages=exclude_packages,
            use_default_excludes=use_default_excludes,
            include_tests=include_tests,
            include_headers=include_headers,
            include_minified=include_minified,
            include_bundles=include_bundles,
            max_files=max_files,
            explicit_manifest=manifest_path,
        )
        for r in roots
    ]
    repo_index = indices[0]
    manifest: ManifestInfo = parse_android_manifest(repo_index.manifest_path)
    if app_package_only and not eff_include_packages and manifest.package_name:
        eff_include_packages = [manifest.package_name]
        indices = [
            index_sources(
                r,
                languages=languages,
                include_packages=eff_include_packages,
                exclude_packages=exclude_packages,
                use_default_excludes=use_default_excludes,
                include_tests=include_tests,
                include_headers=include_headers,
                include_minified=include_minified,
                include_bundles=include_bundles,
                max_files=max_files,
                explicit_manifest=manifest_path,
            )
            for r in roots
        ]
        repo_index = indices[0]

    rel_files: list[str] = []
    all_nodes: list[SurfaceNode] = []
    indexed_file_entries: list[tuple[Path, str]] = []
    total_java = 0
    total_kt = 0
    total_smali = 0
    total_c = 0
    total_cpp = 0
    total_h = 0
    total_js = 0
    total_php = 0
    total_py = 0
    total_go = 0
    total_skipped_tp = 0
    total_skipped_min = 0
    all_module_manifests_count = 0
    primary_module_package = ""
    non_exported_classes: set[str] = set()

    def _collect_unexported(mfi: ManifestInfo) -> None:
        for comp in mfi.components:
            if not comp.exported and comp.class_name:
                non_exported_classes.add(comp.class_name)
                non_exported_classes.add(comp.class_name.rsplit(".", 1)[-1])

    _collect_unexported(manifest)

    # For multi-root scans (--sources dirA dirB), compute a shared common ancestor root so
    # repo-wide cross-file modules (symbol_table, rust_core, CEGAR, disproof) resolve every file cleanly.
    if len(indices) > 1:
        try:
            common_root = Path(os.path.commonpath([str(i.source_root.resolve()) for i in indices]))
        except ValueError:
            common_root = repo_index.source_root.resolve()
    else:
        common_root = repo_index.source_root.resolve()

    for root_idx, idx in enumerate(indices):
        total_java += len(idx.java_files)
        total_kt += len(idx.kotlin_files)
        total_smali += len(idx.smali_files)
        total_c += len(idx.c_files)
        total_cpp += len(idx.cpp_files)
        total_h += len(idx.header_files)
        total_js += len(idx.js_ts_files)
        total_php += len(idx.php_files)
        total_py += len(idx.python_files)
        total_go += len(idx.go_files)
        total_skipped_tp += idx.skipped_third_party_dirs
        total_skipped_min += idx.skipped_minified_files
        all_module_manifests_count += len(idx.module_manifests)

        root_manifest = manifest if root_idx == 0 else parse_android_manifest(idx.manifest_path)
        # Sort module manifests deepest-first so nested submodules take precedence
        mod_mf_cache: list[tuple[Path, ManifestInfo]] = [
            (mod_root.resolve(), parse_android_manifest(mf_p))
            for mod_root, mf_p in sorted(
                idx.module_manifests.items(),
                key=lambda kv: -len(kv[0].parts),
            )
        ]
        _collect_unexported(root_manifest)
        for _mr, _mfi in mod_mf_cache:
            _collect_unexported(_mfi)
            if not primary_module_package and _mfi.package_name:
                primary_module_package = _mfi.package_name

        base_resolved = idx.source_root.resolve()
        if len(indices) > 1:
            try:
                rel_base = base_resolved.relative_to(common_root).as_posix()
                prefix = f"{rel_base}/" if rel_base and rel_base != "." else ""
            except ValueError:
                prefix = ""
        else:
            prefix = ""

        def _rel_local(p: Path, base: Path = base_resolved) -> str:
            try:
                return p.relative_to(base).as_posix()
            except ValueError:
                try:
                    return p.resolve().relative_to(base).as_posix()
                except ValueError:
                    return p.as_posix()

        def _rel_global(p: Path, croot: Path = common_root, pref: str = prefix) -> str:
            if len(indices) == 1:
                return _rel_local(p)
            try:
                return p.resolve().relative_to(croot).as_posix()
            except ValueError:
                return p.resolve().as_posix()

        # Optional 32-core Rust + Tree-sitter AST extractor (falls back cleanly to brace-map / pure Python)
        java_kt_files = [*idx.java_files, *idx.kotlin_files]
        java_local_list = [_rel_local(fp) for fp in java_kt_files]
        java_global_list = [_rel_global(fp) for fp in java_kt_files]
        java_force_keep: list[str] = []
        if root_manifest.exported_components or mod_mf_cache:
            exp_stems = {
                c.class_name.rsplit(".", 1)[-1]
                for c in root_manifest.exported_components
                if c.class_name
            }
            for _mr, mfi in mod_mf_cache:
                for c in mfi.exported_components:
                    if c.class_name:
                        exp_stems.add(c.class_name.rsplit(".", 1)[-1])
            if exp_stems:
                java_force_keep = [
                    rl for fp, rl in zip(java_kt_files, java_local_list) if fp.stem in exp_stems
                ]
        java_ast_res = (
            rust_ast_extract_files(
                idx.source_root,
                java_local_list,
                "java",
                force_keep_files=java_force_keep,
            )
            if java_kt_files
            else None
        )
        java_bmaps = (
            None
            if java_ast_res is not None
            else (
                rust_prefilter_c_style(
                    idx.source_root,
                    java_local_list,
                    "java",
                    force_keep_files=java_force_keep,
                )
                if java_kt_files
                else None
            )
        )
        for fpath, r_local, r_global in zip(java_kt_files, java_local_list, java_global_list):
            rel_files.append(r_global)
            indexed_file_entries.append((fpath, r_global))
            if java_ast_res is not None:
                ast_m = java_ast_res["ast_spans"].get(r_local)
                bmap = java_ast_res["brace_maps"].get(r_local)
                if ast_m is None and bmap is None:
                    continue
            else:
                if java_bmaps is not None and r_local not in java_bmaps:
                    continue
                ast_m = None
                bmap = java_bmaps.get(r_local) if java_bmaps is not None else None
            eff_mf = _resolve_manifest_for_file(
                fpath,
                root_manifest,
                mod_mf_cache,
                merge_host_fallback=(manifest_path is not None),
            )
            parsed = parse_java_file(
                fpath,
                idx.source_root,
                manifest=eff_mf,
                rel_path=r_global,
                brace_map=bmap,
                ast_methods=ast_m,
            )
            all_nodes.extend(parsed)

        if idx.smali_files:
            smali_local_list = [_rel_local(fp) for fp in idx.smali_files]
            smali_global_list = [_rel_global(fp) for fp in idx.smali_files]
            for fp, r_global in zip(idx.smali_files, smali_global_list):
                rel_files.append(r_global)
                indexed_file_entries.append((fp, r_global))
            all_nodes.extend(
                parse_smali_batch(
                    idx.source_root,
                    smali_local_list,
                    smali_global_list,
                    manifest=root_manifest,
                )
            )

        cpp_local_list = [_rel_local(fp) for fp in idx.all_c_cpp_files]
        cpp_global_list = [_rel_global(fp) for fp in idx.all_c_cpp_files]
        cpp_ast_res = (
            rust_ast_extract_files(idx.source_root, cpp_local_list, "cpp")
            if idx.all_c_cpp_files
            else None
        )
        cpp_bmaps = (
            None
            if cpp_ast_res is not None
            else (
                rust_prefilter_c_style(idx.source_root, cpp_local_list, "cpp")
                if idx.all_c_cpp_files
                else None
            )
        )
        for fpath, r_local, r_global in zip(idx.all_c_cpp_files, cpp_local_list, cpp_global_list):
            rel_files.append(r_global)
            indexed_file_entries.append((fpath, r_global))
            if cpp_ast_res is not None:
                ast_m = cpp_ast_res["ast_spans"].get(r_local)
                bmap = cpp_ast_res["brace_maps"].get(r_local)
                if ast_m is None and bmap is None:
                    continue
            else:
                if cpp_bmaps is not None and r_local not in cpp_bmaps:
                    continue
                ast_m = None
                bmap = cpp_bmaps.get(r_local) if cpp_bmaps is not None else None
            parsed = parse_cpp_file(
                fpath,
                idx.source_root,
                rel_path=r_global,
                brace_map=bmap,
                ast_methods=ast_m,
            )
            all_nodes.extend(parsed)

        js_local_list = [_rel_local(fp) for fp in idx.js_ts_files]
        js_global_list = [_rel_global(fp) for fp in idx.js_ts_files]
        # Only send normal source JS/TS files to Rust tree-sitter; large/minified RN bundles use dedicated bundle analyzer
        js_ast_candidates = [
            rl for fp, rl in zip(idx.js_ts_files, js_local_list) if not is_js_bundle_file(fp)
        ]
        js_ast_res = (
            rust_ast_extract_files(idx.source_root, js_ast_candidates, "js")
            if js_ast_candidates
            else None
        )
        for fpath, r_local, r_global in zip(idx.js_ts_files, js_local_list, js_global_list):
            rel_files.append(r_global)
            indexed_file_entries.append((fpath, r_global))
            ast_m = js_ast_res["ast_spans"].get(r_local) if js_ast_res is not None else None
            parsed = parse_js_file(
                fpath,
                idx.source_root,
                rel_path=r_global,
                ast_methods=ast_m,
            )
            all_nodes.extend(parsed)

        php_local_list = [_rel_local(fp) for fp in idx.php_files]
        php_global_list = [_rel_global(fp) for fp in idx.php_files]
        php_ast_res = (
            rust_ast_extract_files(idx.source_root, php_local_list, "php")
            if idx.php_files
            else None
        )
        for fpath, r_local, r_global in zip(idx.php_files, php_local_list, php_global_list):
            rel_files.append(r_global)
            indexed_file_entries.append((fpath, r_global))
            ast_m = php_ast_res["ast_spans"].get(r_local) if php_ast_res is not None else None
            parsed = parse_php_file(
                fpath,
                idx.source_root,
                rel_path=r_global,
                ast_methods=ast_m,
            )
            all_nodes.extend(parsed)

        py_local_list = [fp.relative_to(idx.source_root).as_posix() for fp in idx.python_files]
        py_global_list = [_rel_global(fp) for fp in idx.python_files]
        py_prefilter = rust_prefilter_python_files(idx.source_root, py_local_list) if py_local_list else None
        for fpath, r_local, r_global in zip(idx.python_files, py_local_list, py_global_list):
            rel_files.append(r_global)
            indexed_file_entries.append((fpath, r_global))
            if py_prefilter is not None:
                sig_mask = py_prefilter.get(r_local)
                if not sig_mask:
                    continue
            else:
                sig_mask = None
            parsed = parse_python_file(
                fpath,
                idx.source_root,
                rel_path=r_global,
                active_signal_mask=sig_mask,
            )
            all_nodes.extend(parsed)

        for fpath in idx.go_files:
            r_global = _rel_global(fpath)
            rel_files.append(r_global)
            indexed_file_entries.append((fpath, r_global))
            parsed = parse_go_file(fpath, idx.source_root, rel_path=r_global)
            all_nodes.extend(parsed)


    promote_unsanitized_sink_wrapper_callers(all_nodes, indexed_file_entries, source_root=common_root)
    promote_custom_alloc_wrapper_callers(all_nodes, indexed_file_entries, source_root=common_root)
    total_before_selection = len(all_nodes)
    exclude_patterns = load_exclude_patterns(exclude_file=exclude_file, inline_patterns=exclude_nodes)
    runtime_obs = load_runtime_observations(runtime_traces)
    prior_state = load_belief_state(state_path)
    ranked_nodes, shards, theory_meta = rank_and_enrich_nodes(
        common_root,
        all_nodes,
        rel_files,
        top_k=top_k,
        compress_snippets=compress_snippets,
        max_snippet_lines=max_snippet_lines,
        max_chains=max_chains,
        use_submodular_selection=use_submodular_selection,
        use_git_churn=use_git_churn,
        mine_git_features=mine_git_features,
        feedback=feedback,
        exclude_patterns=exclude_patterns,
        exclude_feedback=exclude_feedback,
        runtime_observations=runtime_obs,
        prior_belief_state=prior_state,
        cegar_rounds=cegar_rounds,
        cegar_max_probes=cegar_max_probes,
        use_metadata=use_metadata,
        build_paired_dataset=build_paired_dataset,
        sort_by=sort_by,
        manifest_package=manifest.package_name or primary_module_package or "",
        plugin_mode=(all_module_manifests_count > 0 or len(indices) > 1),
        non_exported_classes=non_exported_classes,
        reachable_only=reachable_only,
        external_summaries=external_summaries,
        auto_eig_second_pass=auto_eig_second_pass,
        threat_model=threat_model,
        use_smt=use_smt,
        legacy_v2_math=legacy_v2_math,
    )
    total_before_selection = max(total_before_selection, len(all_nodes))
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    signal_counts: Counter[str] = Counter()
    lang_counts: Counter[str] = Counter()
    for n in all_nodes:
        lang_counts[n.language] += 1
        for s in n.signals:
            signal_counts[s] += 1

    input_mode = (
        "multi_root"
        if len(indices) > 1
        else ("single_file" if repo_index.is_single_file else "directory")
    )
    src_display = (
        ", ".join(str(r.resolve()) for r in roots)
        if len(indices) > 1
        else str(repo_index.single_file_path if repo_index.is_single_file else repo_index.source_root)
    )

    manifest_missing_warning = bool(
        (total_java + total_kt) > 0
        and repo_index.manifest_path is None
        and all_module_manifests_count == 0
    )

    chain_bundles = theory_meta.get("call_chain_bundles", [])
    cg_edges_preview: list[tuple[str, str]] = []
    for b in chain_bundles:
        tgt_id = str((b.get("target") or {}).get("node_id") or "")
        if not tgt_id:
            continue
        for up in b.get("upstream_callers") or ():
            uid = str(up.get("node_id") or "")
            if uid:
                cg_edges_preview.append((uid, tgt_id))
        for dn in b.get("downstream_callees") or ():
            did = str(dn.get("node_id") or "")
            if did:
                cg_edges_preview.append((tgt_id, did))

    scored_chains = build_scored_vulnerability_chains(
        ranked_nodes,
        all_nodes,
        cg_edges_preview,
        source_roots=[common_root, *roots],
        max_chains=max(1, max_chains),
    )
    sc_by_nid: dict[str, list[dict[str, Any]]] = {}
    for sc in scored_chains:
        sc_by_nid.setdefault(str(sc.get("node_id") or ""), []).append(sc)
    for b in chain_bundles:
        tgt_id = str((b.get("target") or {}).get("node_id") or "")
        if tgt_id in sc_by_nid:
            b["scored_chains"] = sc_by_nid[tgt_id]

    return {
        "stats": {
            "source_root": src_display,
            "input_mode": input_mode,
            "languages_mode": languages,
            "manifest_path": str(repo_index.manifest_path) if repo_index.manifest_path else None,
            "manifest_scope": repo_index.manifest_scope,
            "manifest_missing_warning": manifest_missing_warning,
            "module_manifests_discovered": all_module_manifests_count,
            "java_files_scanned": total_java,
            "kotlin_files_found": total_kt,
        "smali_files_scanned": total_smali,
            "c_files_scanned": total_c,
            "cpp_files_scanned": total_cpp,
            "header_files_scanned": total_h,
            "js_ts_files_scanned": total_js,
            "php_files_scanned": total_php,
            "python_files_scanned": total_py,
            "go_files_scanned": total_go,
            "skipped_third_party_dirs": total_skipped_tp,
            "skipped_minified_files": total_skipped_min,
            "shards_count": len(shards),
            "total_nodes": total_before_selection,
            "exported_nodes": len(ranked_nodes),
            "nodes_by_language": dict(lang_counts.most_common()),
            "elapsed_ms": elapsed_ms,
            "signal_counts": dict(signal_counts.most_common()),
        },
        "theory": {
            k: v
            for k, v in theory_meta.items()
            if k not in {"call_chain_bundles", "root_cause_clusters", "paired_samples", "fp_diagnosis_full", "api_surface_full", "next_probes", "cybernetic_state"}
        },
        "chains": chain_bundles,
        "scored_chains": scored_chains,
        "clusters": theory_meta.get("root_cause_clusters", []),
        "paired_samples": theory_meta.get("paired_samples", []),
        "fp_diagnosis_full": theory_meta.get("fp_diagnosis_full", {}),
        "api_surface": theory_meta.get("api_surface_full", {}),
        "next_probes": theory_meta.get("next_probes", []),
        "cybernetic_state": theory_meta.get("cybernetic_state", {}),
        "manifest": manifest.to_dict(),
        "shards": [
            sh.to_dict()
            for sh in sorted(
                shards.values(),
                key=lambda x: (-x.stackelberg.get("defense_coverage", 0.0), -x.node_count, x.shard_id),
            )
        ],
        "nodes": ranked_nodes,
        "sarif_triage": triage_sarif_findings(sarif_payload, ranked_nodes) if sarif_payload is not None else None,
        "patch_verification": verify_patch_counterfactual(baseline_nodes, ranked_nodes) if baseline_nodes is not None else None,
    }


def render_markdown_report(
    result: dict[str, Any],
    *,
    max_preview_nodes: int = 40,
    collapse_clusters: bool = True,
) -> str:
    """Render a compact Markdown index of shards, theory diagnostics, and top nodes."""
    st = result["stats"]
    th = result.get("theory", {})
    mf = result["manifest"]
    shards = result["shards"]
    nodes: list[SurfaceNode] = result["nodes"]

    lines: list[str] = [
        "# Hnuhound Static Preprocessing Report",
        "",
        "## Overview",
        f"- **Source target**: `{st['source_root']}` (mode: `{st.get('input_mode', 'directory')}`)",
        f"- **Languages mode**: `{st['languages_mode']}`",
        (
            f"- **Files scanned**: Java `{st['java_files_scanned']}` | "
            f"C `{st['c_files_scanned']}` | C++ `{st['cpp_files_scanned']}` | "
            f"Headers `{st['header_files_scanned']}` | JS/TS `{st['js_ts_files_scanned']}` | "
            f"PHP `{st['php_files_scanned']}` | Python `{st.get('python_files_scanned', 0)}` | Go `{st.get('go_files_scanned', 0)}` "
            f"(skipped third-party dirs: `{st['skipped_third_party_dirs']}`, "
            f"minified JS: `{st['skipped_minified_files']}`)"
        ),
        (
            f"- **Manifest**: `{st['manifest_path'] or 'None'}` "
            f"(scope: `{st.get('manifest_scope', 'none')}`, "
            f"per-module manifests discovered: `{st.get('module_manifests_discovered', 0)}`)"
        ),
        f"- **Shards**: `{st['shards_count']}` (2D structural-entropy coupled pairs: `{th.get('coupled_shard_pairs', 0)}`)",
        f"- **Call graph & Git churn**: `{th.get('call_graph', {})}` | git-churn enriched nodes: `{th.get('git_churn_nodes_enriched', 0)}` | constant-caller attenuated: `{th.get('constant_caller_attenuated_nodes', 0)}`",
        f"- **Total tagged functions/methods**: `{st['total_nodes']}` (vendored duplicates merged: `{th.get('vendored_duplicates_collapsed', 0)}`, exported top-K: `{st['exported_nodes']}`, selection: `{th.get('selection_algorithm', 'celf')}`, display sort: `{th.get('sort_by', 'score')}`)",
        f"- **Nodes by language**: `{st['nodes_by_language']}`",
        f"- **Kleene K3 / Dual K4 logic distribution**: K3=`{th.get('logic_k3_distribution', {})}` | K4=`{th.get('logic_k4_distribution', {})}` | non-zero Causal ACE nodes: `{th.get('causal_nonzero_ace_nodes', 0)}`",
        f"- **RoleCast & Empirical Bayes**: rolecast=`{th.get('rolecast', {})}` | prior=`{th.get('empirical_bayes_guard_prior', {})}` | parser=`{th.get('parser_backend', 'regex_brace_zero_dep')}`",
        f"- **Geometry & Topology (Forman-Ricci / H1)**: `{th.get('geometry_topology', {})}`",
        f"- **Tensor CP-ALS (3rd-order)**: enabled=`{(th.get('tensor_cp_als') or {}).get('enabled')}`, shape=`{(th.get('tensor_cp_als') or {}).get('shape')}`, rel_err=`{(th.get('tensor_cp_als') or {}).get('relative_error')}`, anomalous_cells=`{(th.get('tensor_cp_als') or {}).get('anomalous_cells_count', 0)}`",
        f"- **IRIS Mined Private Guards**: `{len(th.get('iris_mined_guards') or {})}` discovered (top: `{list((th.get('iris_mined_guards') or {}).keys())[:6]}`)",
        (
            f"- **Disproof Engine**: caller_guarded=`{((th.get('disproof_engine') or {}).get('caller_guard_propagation') or {}).get('caller_guarded_nodes', 0)}` | "
            f"infeasibility=`{((th.get('disproof_engine') or {}).get('infeasibility_disproofs') or {}).get('by_mechanism', {})}` | "
            f"coverage=`{((th.get('disproof_engine') or {}).get('evidence_balance') or {}).get('disproof_coverage_ratio', 0.0):.1%}`"
        ),
        (
            f"- **Internal Fixed-Point Refinement**: iters=`{(th.get('internal_fixed_point') or {}).get('iterations', 0)}` "
            f"(converged=`{(th.get('internal_fixed_point') or {}).get('converged', True)}`) | "
            f"refined=`{(th.get('internal_fixed_point') or {}).get('nodes_refined', 0)}` "
            f"(+`{(th.get('internal_fixed_point') or {}).get('nodes_promoted', 0)}` / -`{(th.get('internal_fixed_point') or {}).get('nodes_attenuated', 0)}`) | "
            f"spec_guards=`{(th.get('internal_fixed_point') or {}).get('spec_guard_refined', 0)}` | "
            f"stale_withdrawn=`{(th.get('internal_fixed_point') or {}).get('stale_risk_withdrawn', 0)}`"
        ),
        (
            f"- **AST Symbol & Type Resolution**: engine=`{(th.get('symbol_table') or {}).get('engine', 'structural-fallback')}` | "
            f"classes=`{(th.get('symbol_table') or {}).get('classes_indexed', 0)}` | "
            f"bases_with_subclasses=`{(th.get('symbol_table') or {}).get('interfaces_or_bases_with_subclasses', 0)}` | "
            f"fields=`{(th.get('symbol_table') or {}).get('typed_fields_indexed', 0)}` | "
            f"methods=`{(th.get('symbol_table') or {}).get('methods_indexed', 0)}` | "
            f"typed_edges=`{(th.get('call_graph') or {}).get('typed_edges_resolved', 0)}` "
            f"(iface_dispatches=`{(th.get('call_graph') or {}).get('interface_dispatches_resolved', 0)}`)"
        ),
        (
            f"- **Cross-Method Android Flows**: indirect_js_wrappers=`{((th.get('android_flows') or {}).get('indirect_js_bridges') or {}).get('wrappers_found', 0)}` "
            f"(registrations=`{((th.get('android_flows') or {}).get('indirect_js_bridges') or {}).get('indirect_registrations', 0)}`, "
            f"empty_bridges=`{((th.get('android_flows') or {}).get('indirect_js_bridges') or {}).get('empty_bridge_nodes', 0)}`) | "
            f"shared_prefs_keys=`{((th.get('android_flows') or {}).get('shared_preferences_flows') or {}).get('shared_keys_linked', 0)}` "
            f"(flows=`{((th.get('android_flows') or {}).get('shared_preferences_flows') or {}).get('flows_linked', 0)}`)"
        ),
        (
            f"- **Business API & Dynamic-Testing Surface**: endpoints=`{(th.get('api_surface') or {}).get('total_endpoints', 0)}` "
            f"(by_cat=`{(th.get('api_surface') or {}).get('by_category', {})}`) | "
            f"rn_native_bridges=`{(th.get('api_surface') or {}).get('rn_native_bridges_count', 0)}` | "
            f"signing_sites=`{(th.get('api_surface') or {}).get('signing_sites_count', 0)}`"
        ),
        (
            f"- **Mini-CEGAR & Security Metadata**: cegar_rounds=`{(th.get('mini_cegar') or {}).get('rounds_executed', 0)}` "
            f"(probed=`{(th.get('mini_cegar') or {}).get('total_probed', 0)}`, new_obs=`{(th.get('mini_cegar') or {}).get('total_new_observations', 0)}`, "
            f"channels=`{(th.get('mini_cegar') or {}).get('by_channel', {})}`) | "
            f"metadata=`idl:{(th.get('security_metadata') or {}).get('idl_methods_found', 0)}, "
            f"sa:{(th.get('security_metadata') or {}).get('sa_profiles_found', 0)}, "
            f"cfg:{(th.get('security_metadata') or {}).get('service_cfgs_found', 0)}, "
            f"obs:{(th.get('security_metadata') or {}).get('metadata_observations_emitted', 0)}`"
        ),
        (
            f"- **Root-Cause Clustering**: `{(th.get('root_cause_clustering') or {}).get('total_nodes', 0)}` nodes -> "
            f"`{(th.get('root_cause_clustering') or {}).get('clusters_count', 0)}` clusters "
            f"(collapsed `{(th.get('root_cause_clustering') or {}).get('redundant_nodes_collapsed', 0)}`, "
            f"compression `{(th.get('root_cause_clustering') or {}).get('compression_ratio', 1.0)}x`)"
        ),
        f"- **Elapsed**: `{st['elapsed_ms']} ms`",
        "",
    ]

    if st.get("manifest_missing_warning"):
        lines.insert(
            -1,
            "> [!WARNING] 未检测到 `AndroidManifest.xml`：组件导出状态与不可达过滤未生效，Top-K 可能包含不可从外部触达的内部组件；建议传入 `--manifest <path>`（并可配合 `--reachable-only`）进行门禁过滤。",
        )
        lines.insert(-1, "")
    elif st.get("module_manifests_discovered", 0) > 0 and st.get("manifest_scope") == "multi_module_in_root":
        lines.insert(
            -1,
            f"> [!TIP] 已自动发现 `{st['module_manifests_discovered']}` 个模块/插件 Manifest，但未传入主 APK 宿主 Manifest；如需合并宿主导出入口与跨模块可达性，建议追加 `--manifest <host_AndroidManifest.xml>`。",
        )
        lines.insert(-1, "")

    fb = th.get("feedback_rerank") or {}
    if fb.get("enabled"):
        lines.insert(
            -2,
            f"- **Interactive Feedback Re-Rank**: TP=`{fb.get('confirmed_tp_matched', [])}` | "
            f"FP=`{fb.get('confirmed_fp_matched', [])}` | variants promoted=`{fb.get('variants_promoted', 0)}` | "
            f"nodes suppressed=`{fb.get('nodes_suppressed', 0)}`",
        )
    ex = th.get("excluded_findings") or {}
    if ex.get("enabled"):
        sample_ex = ex.get("excluded_findings") or []
        lines.insert(
            -2,
            f"- **Excluded Audited Findings**: `{ex.get('excluded_count', 0)}` hidden "
            f"(rules: `{ex.get('patterns_count', 0)}`, sample: `{sample_ex[:5]}`)",
        )
    cyb = th.get("cybernetics") or {}
    if cyb.get("enabled"):
        lines.insert(
            -2,
            f"- **Cybernetic Runtime Controller**: obs=`{cyb.get('observations_ingested', 0)}` | "
            f"updated=`{cyb.get('nodes_directly_updated', 0)}` (+diffused `{cyb.get('nodes_diffused', 0)}`) | "
            f"promoted=`{cyb.get('nodes_promoted', 0)}` / attenuated=`{cyb.get('nodes_attenuated', 0)}` | "
            f"events=`{cyb.get('event_type_counts', {})}` | avg_σ=`{cyb.get('avg_epistemic_sigma', 0.0)}`",
        )

    if mf.get("package_name") or mf.get("exported_components_count"):
        lines.extend(
            [
                "## Android Manifest Summary",
                f"- **Package**: `{mf.get('package_name') or 'unknown'}`",
                f"- **debuggable**: `{mf.get('debuggable')}` | **allowBackup**: `{mf.get('allow_backup')}` | **usesCleartextTraffic**: `{mf.get('uses_cleartext_traffic')}`",
                f"- **Exported components**: `{mf.get('exported_components_count', 0)}` / `{mf.get('total_components', 0)}`",
                "",
            ]
        )

    if shards:
        lines.append("## Shard Hotspots (Radon-Nikodym Density & Stackelberg Equilibrium)")
        lines.append("| Shard | Files | Nodes | dν/dμ | Stackelberg x* | Rec. Slots | Coupled Shards |")
        lines.append("| --- | ---: | ---: | ---: | ---: | ---: | --- |")
        for sh in shards[:20]:
            stk = sh.get("stackelberg") or {}
            coupled = ", ".join(c["partner_shard"] for c in sh.get("coupled_shards", [])) or "-"
            lines.append(
                f"| `{sh['shard_id']}` | {sh['file_count']} | {sh['node_count']} | "
                f"{sh.get('radon_nikodym_density', 1.0):.2f} | "
                f"{stk.get('defense_coverage', 0.0):.3f} | {stk.get('recommended_slots', 0)} | {coupled} |"
            )
        lines.append("")

    gm = th.get("git_counterfactual_mining") or {}
    if gm.get("enabled"):
        lines.append("## Counterfactual Git Fix-Diff Mined Features (VCCFinder / Empirical LLR)")
        lines.append(
            f"- **Code hunks analyzed**: `{gm.get('code_hunks_analyzed', 0)}` | "
            f"**Fail-open polarity flips**: `{gm.get('fail_open_polarity_flips', 0)}`"
        )
        lines.append("| Missing Invariant Feature | Added in Fix | Removed in Fix | Asymmetry | Empirical LLR | Info Gain |")
        lines.append("| --- | ---: | ---: | ---: | ---: | ---: |")
        for feat in gm.get("top_counterfactual_features", [])[:10]:
            lines.append(
                f"| `{feat['feature']}` | {feat['added_in_fix_hunks']} | {feat['removed_in_fix_hunks']} | "
                f"{feat['counterfactual_asymmetry']:.2f}x | {feat['empirical_llr']:+.2f} | {feat['info_gain']:.4f} |"
            )
        lines.append("")

    ltr = th.get("pairwise_ltr") or {}
    pds = th.get("paired_dataset") or {}
    if pds.get("enabled"):
        lines.append("## PrimeVul-Style Clean Paired Dataset & Chronological Pairwise LTR")
        lines.append(
            f"- **Commits scanned**: `{pds.get('commits_scanned', 0)}` | "
            f"**Skipped noisy large commits**: `{pds.get('skipped_noisy_large_commits', 0)}` | "
            f"**Skipped duplicates**: `{pds.get('skipped_duplicate_pairs', 0)}` | "
            f"**Clean pairs**: `{pds.get('clean_pairs_extracted', 0)}`"
        )
        if ltr.get("enabled"):
            hb = ltr.get("heuristic_baseline_test") or {}
            lt = ltr.get("ltr_chronological_test") or {}
            lines.append(
                f"- **Chronological Split**: train=`{ltr.get('train_pairs', 0)}` (older) / test=`{ltr.get('test_pairs', 0)}` (newer, zero leakage)"
            )
            lines.append(
                f"- **Heuristic Baseline (Test)**: win_rate=`{hb.get('win_rate', 0.0):.3f}` | "
                f"non_tie_win_rate=`{hb.get('non_tie_win_rate', 0.0):.3f}` (W={hb.get('wins', 0)} / T={hb.get('ties', 0)} / L={hb.get('losses', 0)})"
            )
            lines.append(
                f"- **Learned Pairwise LTR (Test)**: win_rate=`{lt.get('win_rate', 0.0):.3f}` | "
                f"non_tie_win_rate=`{lt.get('non_tie_win_rate', 0.0):.3f}` (W={lt.get('wins', 0)} / T={lt.get('ties', 0)} / L={lt.get('losses', 0)})"
            )
            top_w = list((ltr.get("learned_weights") or {}).items())[:8]
            if top_w:
                lines.append(
                    "- **Top Learned Weights w***: " + ", ".join(f"`{k}`={v:+.3f}" for k, v in top_w)
                )
        lines.append("")

    ai_inf = ((th.get("geometry_topology") or {}).get("classical_ai_inference") or {})
    bp_info = ai_inf.get("merlin_belief_propagation") or {}
    ch_info = ai_inf.get("chucky_missing_check") or {}
    san_details = bp_info.get("sanitizer_details") or []
    ch_findings = ch_info.get("findings") or []
    if san_details or ch_findings:
        lines.append("## Classical AI Inference: Merlin Sanitizer Candidates & Chucky Anomalies")
        lines.append(
            f"- **Merlin BP**: expanded_helpers=`{bp_info.get('expanded_helper_candidates', 0)}` | "
            f"inferred_sanitizers=`{bp_info.get('inferred_sanitizers', 0)}` | "
            f"attenuated_unproven_nodes=`{bp_info.get('nodes_attenuated_by_inferred_sanitizer', 0)}` | "
            f"inferred_sink_wrappers=`{bp_info.get('inferred_sink_wrappers', 0)}`"
        )
        if san_details:
            lines.append("")
            lines.append("| Candidate Sanitizer | Location | Posterior | Callers | Inferred Guards | Suggested EIG Role |")
            lines.append("| --- | --- | ---: | ---: | --- | --- |")
            for item in san_details[:12]:
                loc = f"{item.get('file_path', '')}:{item.get('start_line', 0)}" if item.get("file_path") else "-"
                guards_s = ", ".join(item.get("inferred_guards") or []) or "-"
                role_s = (item.get("suggested_contract") or {}).get("role", "validator")
                lines.append(
                    f"| `{item.get('symbol', '')}` | `{loc}` | {float(item.get('posterior_prob', 0.0)):.3f} | "
                    f"{int(item.get('supporting_callers', 0))} | `{guards_s}` | `{role_s}` |"
                )
            lines.append("")
            lines.append(
                "> Candidate guard contracts are exported to `merlin_guard_candidates.json` and `summary.json` (`ir_ssa.external_eig_summaries`, `verification_status=merlin_candidate_unapplied`). "
                "After manual review, reuse via `--external-summaries merlin_guard_candidates.json`."
            )
        if ch_findings:
            lines.append("")
            lines.append(
                f"- **Chucky Missing-Check Anomalies**: families=`{ch_info.get('families_analyzed', 0)}` | "
                f"anomalies=`{ch_info.get('anomalies_found', 0)}`"
            )
            lines.append("| Symbol | File | Sink Family | Missing Checks | Support | Distance |")
            lines.append("| --- | --- | --- | --- | :---: | ---: |")
            for cf in ch_findings[:12]:
                mchk = ", ".join(cf.get("missing_checks") or [])
                lines.append(
                    f"| `{cf.get('symbol', '')}` | `{cf.get('file_path', '')}` | `{cf.get('sink_family', '')}` | "
                    f"`{mchk}` | `{cf.get('support', '')}` | {float(cf.get('max_distance', 0.0)):.2f} |"
                )
        lines.append("")

    clusters = result.get("clusters") or []
    if clusters:
        lines.append("## Top Root-Cause Clusters (Structural Shingle Deduplication)")
        lines.append("| Cluster | Size | Rep Score | K3 | Representative Symbol | File:Lines | Shared Signals |")
        lines.append("| --- | ---: | ---: | :---: | --- | --- | --- |")
        for cl in clusters[:15]:
            rep = cl["representative"]
            sigs = ", ".join(cl.get("shared_signals", [])[:3]) or "-"
            lines.append(
                f"| `{cl['cluster_id']}` | {cl['cluster_size']} | {rep['score']:.1f} | "
                f"`{cl.get('k3_status', 'UNPROVEN')}` | `{rep['symbol']}` | "
                f"`{rep['file_path']}:{rep['lines']}` | `{sigs}` |"
            )
        lines.append("")

    fpd = th.get("fp_diagnosis") or {}
    de = th.get("disproof_engine") or {}
    if fpd or de:
        top_a = fpd.get("top_k_precision_audit") or {}
        eb = de.get("evidence_balance") or {}
        cg_dp = de.get("caller_guard_propagation") or {}
        lines.append("## Disproof & False-Positive Analysis")
        lines.append(
            f"- **Active Disproofs (Repo-wide)**: `{eb.get('nodes_with_active_disproofs', 0)}` nodes "
            f"(`{eb.get('disproof_coverage_ratio', 0.0):.1%}` coverage) | "
            f"caller-guarded=`{cg_dp.get('caller_guarded_nodes', 0)}` (`{cg_dp.get('by_guard_category', {})}`) | "
            f"tags=`{eb.get('disproof_tag_counts', {})}`"
        )
        lines.append(
            f"- **Top-{top_a.get('audited_top_k', 0)} Precision Health**: "
            f"VIOLATED ratio=`{top_a.get('violated_ratio', 0.0):.1%}` | "
            f"entry-reachable ratio=`{top_a.get('entry_reachable_ratio', 0.0):.1%}` | "
            f"residual FP-risk indicators=`{top_a.get('residual_fp_risk_indicators', {})}`"
        )
        if fpd.get("supervised_fp_count", 0) > 0:
            lines.append(
                f"- **Supervised FP Attribution ({fpd['supervised_fp_count']} labeled FPs)**: "
                f"root_causes=`{fpd.get('fp_root_causes', {})}` | top_fp_signals=`{fpd.get('top_fp_signals', {})}`"
            )
            recs = fpd.get("recommendations") or []
            if recs:
                lines.append("| FP Root Cause | Affected FPs | Recommended Disproof Action |")
                lines.append("| --- | ---: | --- |")
                for rec in recs:
                    lines.append(f"| `{rec['root_cause']}` | {rec['affected_fps']} | {rec['action']} |")
        lines.append("")

    api_surf = result.get("api_surface") or {}
    if (
        api_surf.get("total_endpoints", 0) > 0
        or api_surf.get("rn_native_bridges_count", 0) > 0
        or api_surf.get("signing_sites_count", 0) > 0
    ):
        lines.append("## Business API & Dynamic-Testing Surface (IDOR / State Machine / Signing / Device Sharing)")
        lines.append(
            "> Static reconnaissance map of client-to-server endpoints, RN `NativeModules` bridges, and signing points. "
            "Server-side ACL / state-machine enforcement must be verified dynamically (dual-account / replay / race)."
        )
        lines.append(
            f"- **Endpoints discovered**: `{api_surf.get('total_endpoints', 0)}` "
            f"(categories: `{api_surf.get('by_category', {})}`) | "
            f"**RN NativeModules**: `{api_surf.get('rn_native_bridges_count', 0)}` | "
            f"**Signing/Auth points**: `{api_surf.get('signing_sites_count', 0)}`"
        )
        eps = api_surf.get("endpoints") or []
        if eps:
            lines.append("| Method | Endpoint | Categories | IDOR / Trust Params | Source |")
            lines.append("| :---: | --- | --- | --- | --- |")
            for ep in eps[:25]:
                cats_s = ", ".join(ep.get("categories") or [])
                p_list = (ep.get("idor_id_params") or []) + [
                    f"!{tp}" for tp in (ep.get("client_trust_params") or [])
                ]
                p_s = ", ".join(p_list[:6]) or "-"
                lines.append(
                    f"| `{ep['http_method']}` | `{ep['endpoint']}` | `{cats_s}` | `{p_s}` | `{ep['file_path']}:{ep['line']}` |"
                )
        rnb = api_surf.get("rn_native_bridges") or []
        if rnb:
            lines.append("")
            lines.append(
                "- **RN NativeModules Bridges (sample)**: "
                + ", ".join(f"`{b['bridge']}`" for b in rnb[:15])
            )
        ssites = api_surf.get("signing_and_auth_sites") or []
        if ssites:
            lines.append("")
            lines.append("| Signing / Secret Site | Kind | Risk Flags | Location |")
            lines.append("| --- | --- | --- | --- |")
            for ss in ssites[:12]:
                fl_s = ", ".join(ss.get("flags") or []) or "-"
                lines.append(
                    f"| `{ss['symbol']}` | `{ss['kind']}` | `{fl_s}` | `{ss['file_path']}:{ss['line']}` |"
                )
        lines.append("")

    probes = result.get("next_probes") or []
    if probes:
        lines.append("## Cybernetic Active Probes (Next Highest-EIG Dynamic Targets)")
        lines.append("| Probe# | EIG | Score(P) | Impact | σ | K3 | Symbol | File:Lines | Recommended Probe |")
        lines.append("| ---: | ---: | ---: | ---: | ---: | :---: | --- | --- | --- |")
        for pr in probes[:10]:
            lines.append(
                f"| {pr['probe_rank']} | {pr['eig_score']:.3f} | {pr['score']:.1f} | {pr['impact_score']:.1f} | "
                f"{pr['uncertainty_sigma']:.2f} | `{pr['k3_status']}` | `{pr['symbol']}` | "
                f"`{pr['file_path']}:{pr['lines']}` | `{pr['recommended_probe']}` |"
            )
        lines.append("")

    top_files = th.get("top_files") or []
    if top_files:
        lines.append("## Top Risky Files (Concave Weighted File Ranking)")
        lines.append("| # | File | File Score | P(file) | Max Node | Violated | Nodes | Top Symbol |")
        lines.append("| ---: | --- | ---: | ---: | ---: | ---: | ---: | --- |")
        for idx, fr in enumerate(top_files[:20], start=1):
            lines.append(
                f"| {idx} | `{fr['file_path']}` | {fr['concave_weighted_score']:.1f} | "
                f"{fr['file_noisy_or_prob']:.2f} | {fr['max_node_score']:.1f} | "
                f"{fr['violated_count']} | {fr['node_count']} | `{fr['top_symbol']}` |"
            )
        lines.append("")

    if st["signal_counts"]:
        lines.append("## Signal Distribution")
        lines.append("| Signal | Count |")
        lines.append("| --- | ---: |")
        for sig, cnt in st["signal_counts"].items():
            lines.append(f"| `{sig}` | {cnt} |")
        lines.append("")

    cluster_size_map: dict[str, int] = {
        cl["cluster_id"]: int(cl.get("cluster_size", 1))
        for cl in (result.get("clusters") or [])
    }
    display_nodes: list[SurfaceNode] = []
    if collapse_clusters:
        seen_cids: set[str] = set()
        for n in nodes:
            cid = str(n.context.get("cluster_id") or "")
            is_viol = n.logic_verdict.get("status") == "VIOLATED"
            if cid and not is_viol and cid in seen_cids:
                continue
            if cid:
                seen_cids.add(cid)
            display_nodes.append(n)
            if len(display_nodes) >= max_preview_nodes:
                break
    else:
        display_nodes = nodes[:max_preview_nodes]

    md_chains = render_scored_chains_markdown(result.get("scored_chains") or [], max_display=15)
    if md_chains:
        lines.append(md_chains)

    collapse_note = ", 1 row per root-cause cluster" if collapse_clusters else ", all cluster members expanded"
    lines.append(f"## Top Ranked Nodes (sorted by `{th.get('sort_by', 'score')}`{collapse_note}, showing up to {max_preview_nodes})")
    lines.append("> `Score(P)` = posterior vulnerability likelihood (0-100) | `Impact` = potential CWE/CVSS severity (0-100) | `Risk` = expected risk $P^{0.6} \\cdot \\text{Impact}^{0.4}$ (0-100)")
    lines.append("")
    lines.append("| # | CELF# | Lang | Score(P) | Impact | Risk | K3 Logic | ACE | V(G) | File:Lines | Symbol | Top Shapley Driver |")
    lines.append("| ---: | ---: | :---: | ---: | ---: | ---: | :---: | ---: | ---: | --- | --- | --- |")
    for idx, n in enumerate(display_nodes, start=1):
        k3 = n.logic_verdict.get("status", "UNPROVEN")
        ace = n.causal_analysis.get("ace", 0.0)
        vg = n.cs_metrics.get("cyclomatic_complexity", 1)
        celf_r = n.context.get("celf_rank", idx)
        dup_cnt = int(n.context.get("duplicate_count", 1))
        cid = str(n.context.get("cluster_id") or "")
        cl_sz = cluster_size_map.get(cid, 1)
        badges: list[str] = []
        if dup_cnt > 1:
            badges.append(f"dup x{dup_cnt}")
        if collapse_clusters and cl_sz > 1:
            badges.append(f"{cid} x{cl_sz}")
        sym_disp = f"`{n.symbol}` ({', '.join(badges)})" if badges else f"`{n.symbol}`"
        cyb_n = n.context.get("cybernetics") or {}
        d_sc = float(cyb_n.get("score_delta", 0.0))
        score_disp = f"{n.priority_score:.1f} ({d_sc:+.1f})" if abs(d_sc) >= 0.5 else f"{n.priority_score:.1f}"
        top_driver = "-"
        if n.shapley_attribution:
            k_best, v_best = max(n.shapley_attribution.items(), key=lambda kv: kv[1])
            top_driver = f"`{k_best}` ({v_best:.2f})"
        lines.append(
            f"| {idx} | {celf_r} | `{n.language}` | {score_disp} | {n.impact_score:.1f} | {n.risk_score:.1f} | "
            f"`{k3}` | {ace:+.2f} | {vg} | `{n.file_path}:{n.start_line}-{n.end_line}` | {sym_disp} | {top_driver} |"
        )
    lines.append("")
    exp_meta = th.get("exploitability_profiles") or {}
    exp_profs = exp_meta.get("profiles") or []
    if exp_profs:
        lines.append("## Exploitability Profiles (Tier-A Actionable)")
        lines.append("")
        lines.append("| Symbol | Tier | Score | Sink Class | Auth Barrier | Repro Skeleton |")
        lines.append("| :--- | :--- | ---: | :--- | :--- | :--- |")
        for ep in exp_profs[:15]:
            sym = str(ep.get("symbol", "")).replace("|", "/")
            tier = str(ep.get("evidence_tier", ""))
            sc = f"{float(ep.get('priority_score', 0.0)):.2f}"
            scls = str(ep.get("sink_class", "")).replace("|", "/")
            auth = str(ep.get("auth_barrier", ""))
            repro = str(ep.get("repro_skeleton", "")).replace("|", "/")[:110]
            lines.append(f"| `{sym}` | `{tier}` | {sc} | {scls} | `{auth}` | `{repro}` |")
        lines.append("")
    return "\n".join(lines)


def write_outputs(
    result: dict[str, Any],
    out_dir: Path,
    *,
    include_snippets: bool = True,
    write_fp_diagnosis: bool = False,
    state_path: Path | None = None,
    collapse_clusters: bool = True,
    save_eig_summaries_path: Path | None = None,
) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    summary_payload = {
        "stats": result["stats"],
        "theory": result["theory"],
        "manifest": result["manifest"],
        "shards": result["shards"],
    }
    (out_dir / "summary.json").write_text(
        json.dumps(summary_payload, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    nodes_payload = [n.to_dict(include_snippet=include_snippets) for n in result["nodes"]]
    (out_dir / "nodes.json").write_text(
        json.dumps(nodes_payload, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    (out_dir / "chains.json").write_text(
        json.dumps(result.get("chains", []), ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    (out_dir / "clusters.json").write_text(
        json.dumps(result.get("clusters", []), ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    (out_dir / "next_probes.json").write_text(
        json.dumps(result.get("next_probes", []), ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    auto_eig_map = ((result.get("theory") or {}).get("ir_ssa") or {}).get("auto_verified_summaries") or {}
    if auto_eig_map:
        (out_dir / "eig_summaries.json").write_text(
            json.dumps(auto_eig_map, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
    merlin_cand_map = ((result.get("theory") or {}).get("ir_ssa") or {}).get("merlin_candidate_summaries") or {}
    if merlin_cand_map:
        (out_dir / "merlin_guard_candidates.json").write_text(
            json.dumps(merlin_cand_map, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
    if save_eig_summaries_path is not None:
        save_eig_summaries_path.parent.mkdir(parents=True, exist_ok=True)
        save_eig_summaries_path.write_text(
            json.dumps(auto_eig_map, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
    cyb_state = result.get("cybernetic_state") or {}
    if state_path is not None:
        save_belief_state(state_path, cyb_state)
    elif (result.get("theory") or {}).get("cybernetics", {}).get("enabled"):
        save_belief_state(out_dir / "cybernetic_state.json", cyb_state)
    paired = result.get("paired_samples") or []
    if paired:
        (out_dir / "paired_dataset.jsonl").write_text(
            "\n".join(json.dumps(p, ensure_ascii=False) for p in paired) + "\n",
            encoding="utf-8",
        )
    gm = (result.get("theory") or {}).get("git_counterfactual_mining") or {}
    if gm.get("enabled"):
        (out_dir / "learned_priors.json").write_text(
            json.dumps(gm, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
    fpd_full = result.get("fp_diagnosis_full") or {}
    if write_fp_diagnosis or fpd_full.get("supervised_fp_count", 0) > 0:
        (out_dir / "fp_diagnosis.json").write_text(
            json.dumps(fpd_full, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
    api_surf = result.get("api_surface") or {}
    if (
        api_surf.get("total_endpoints", 0) > 0
        or api_surf.get("rn_native_bridges_count", 0) > 0
        or api_surf.get("signing_sites_count", 0) > 0
    ):
        (out_dir / "api_surface.json").write_text(
            json.dumps(api_surf, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
    (out_dir / "report.md").write_text(
        render_markdown_report(result, collapse_clusters=collapse_clusters),
        encoding="utf-8",
    )
    trace_records = build_score_trace_jsonl_records(result.get("nodes") or [])
    if trace_records:
        (out_dir / "score_trace.jsonl").write_text(
            "\n".join(json.dumps(rec, ensure_ascii=False) for rec in trace_records) + "\n",
            encoding="utf-8",
        )


def _split_csv(val: str | None) -> list[str]:
    if not val:
        return []
    return [x.strip() for x in val.split(",") if x.strip()]


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="hnuhound",
        description="Hnuhound: Six-pillar mathematically grounded Java/Android, C/C++, Python, JS/TS & PHP static preprocessor.",
    )
    p.add_argument(
        "--sources",
        required=True,
        nargs="+",
        type=Path,
        help="Path(s) to one or more source directories OR a single source file",
    )
    p.add_argument(
        "--languages",
        default="all",
        help="Languages to preprocess: 'all' or comma-separated subset of java,cpp,python,js,php (e.g. python,js)",
    )
    p.add_argument("--manifest", type=Path, default=None, help="Optional path to AndroidManifest.xml")
    p.add_argument(
        "--include-packages",
        default="",
        help="Comma-separated package/directory prefixes to include (e.g. com.example.app,src/routes)",
    )
    p.add_argument(
        "--app-package-only",
        action="store_true",
        help="Automatically restrict Java scan to the main application package declared in AndroidManifest.xml",
    )
    p.add_argument(
        "--reachable-only",
        action="store_true",
        help="Filter Top-K to keep only exported/entry-reachable/indirect-bridge/tainted-prefs-flow nodes and drop dead-gated/empty-bridge/unexported-unreachable items",
    )
    p.add_argument(
        "--exclude-packages",
        default="",
        help="Comma-separated extra package/directory prefixes to exclude",
    )
    p.add_argument(
        "--no-default-excludes",
        action="store_true",
        help="Disable built-in third-party SDK package exclusions",
    )
    p.add_argument("--include-tests", action="store_true", help="Include test/mock directories")
    p.add_argument("--no-headers", action="store_true", help="Skip C/C++ header files (.h/.hpp)")
    p.add_argument("--include-minified", action="store_true", help="Include minified/bundled JS files (*.min.js, *.bundle.js)")
    p.add_argument("--include-bundles", action="store_true", help="Include React Native / Webpack JS bundles (*.bundle.js, *.bundle, *.jsbundle) even alongside unminified JS")
    p.add_argument("--max-files", type=int, default=None, help="Optional cap on scanned files")
    p.add_argument("--top-k", type=int, default=200, help="Max ranked nodes to export (0 = all)")
    p.add_argument(
        "--no-submodular",
        action="store_true",
        help="Use plain score sorting instead of CELF monotone submodular top-K selection",
    )
    p.add_argument(
        "--no-git-churn",
        action="store_true",
        help="Disable optional Nagappan-Ball Git churn & bugfix-density prior",
    )
    p.add_argument(
        "--mine-git-features",
        action="store_true",
        help="Run counterfactual Git fix-diff mining to discover repo defect patterns & calibrate empirical LLRs",
    )
    p.add_argument(
        "--build-paired-dataset",
        action="store_true",
        help="Extract PrimeVul-style clean paired (Pre-Fix, Post-Fix) dataset and run chronological Pairwise LTR",
    )
    p.add_argument(
        "--feedback",
        type=Path,
        default=None,
        help="Optional JSON file with analyst labels {'tp': [...], 'fp': [...]} for Z-Ranking & Variant Hunting",
    )
    p.add_argument(
        "--exclude-nodes",
        default="",
        help="Comma-separated already-audited findings to hide (node_id, symbol, method, file_path, file:line, cluster_id, or glob)",
    )
    p.add_argument(
        "--exclude-file",
        type=Path,
        default=None,
        help="Optional baseline ignore file (.txt one-per-line, .json list/dict, or a previous nodes.json) of already-audited findings",
    )
    p.add_argument(
        "--exclude-feedback",
        action="store_true",
        help="When --feedback is set, hide confirmed TP/FP nodes from the new report after promoting variants and suppressing FP families",
    )
    p.add_argument(
        "--diagnose-fp",
        action="store_true",
        help="Always export fp_diagnosis.json with Top-K FP-risk audit and supervised FP root-cause attribution",
    )
    p.add_argument(
        "--runtime-trace",
        nargs="+",
        type=Path,
        default=None,
        help="One or more runtime telemetry files (.jsonl/.json events, LCOV .info coverage, or crash/ASan stacktraces) for Kalman dynamic re-scoring",
    )
    p.add_argument(
        "--state",
        type=Path,
        default=None,
        help="Persistent cybernetic belief state JSON file (loaded before run and updated after run across multiple audit rounds)",
    )
    p.add_argument(
        "--cegar-rounds",
        type=int,
        default=3,
        help="Number of demand-driven Mini-CEGAR inter-procedural refinement rounds on highest-EIG probes (default: 3, 0 = disable)",
    )
    p.add_argument(
        "--cegar-probes",
        type=int,
        default=60,
        help="Max UNPROVEN nodes deeply inspected per Mini-CEGAR round (default: 60)",
    )
    p.add_argument(
        "--deep",
        action="store_true",
        help="Precision & information-first preset: raises budgets to >=6 CEGAR rounds x 80 probes, >=80 enriched chains, >=140 snippet lines, >=300 top-K",
    )
    p.add_argument(
        "--max-chains",
        type=int,
        default=50,
        help="Max enriched call-chain context bundles exported to chains.json (default: 50)",
    )
    p.add_argument(
        "--no-metadata",
        action="store_true",
        help="Disable non-code security metadata injection (.idl, sa_profile, .cfg, file_paths.xml, middleware)",
    )
    p.add_argument(
        "--sort-by",
        choices=("score", "risk", "impact", "celf"),
        default="score",
        help="Display ordering of exported top-K nodes: 'score' (likelihood, default), 'risk' (expected risk P^0.6 * Impact^0.4), 'impact' (potential severity), or 'celf'",
    )
    p.add_argument(
        "--expand-clusters",
        action="store_true",
        help="Show all duplicate root-cause cluster members in report.md Top Ranked Nodes instead of folding to 1 row per cluster",
    )
    p.add_argument("--no-compress", action="store_true", help="Disable IB-style snippet compression")
    p.add_argument("--no-snippets", action="store_true", help="Omit code snippets from nodes.json")
    p.add_argument("--max-snippet-lines", type=int, default=100, help="Max lines per compressed snippet (default: 100)")
    p.add_argument(
        "--external-summaries",
        type=Path,
        default=None,
        help="Optional JSON file mapping third-party external library symbols to FuncSummary contracts (role/guards/clear_chars/sink_kind)",
    )
    p.add_argument(
        "--threat-model",
        type=Path,
        default=None,
        help="Optional editable JSON threat model (project_class, high_value_paths, excluded_paths, signal_llr_overrides)",
    )
    p.add_argument(
        "--init-threat-model",
        type=Path,
        default=None,
        help="Write an auto-inferred starter threat model JSON to this path for manual customization",
    )
    p.add_argument(
        "--triage-sarif",
        type=Path,
        default=None,
        help="Deterministically triage an external SARIF 2.1.0 report against Hnuhound IR/SSA + K3 evidence",
    )
    p.add_argument(
        "--export-sarif",
        action="store_true",
        help="Export findings with K3/3-Axis Quorum/BoundaryContract ledger as SARIF v2.1.0 (report.sarif.json)",
    )
    p.add_argument(
        "--legacy-v2-math",
        action="store_true",
        default=False,
        help="Re-enable legacy v2 geometry/tensor/sheaf/rolecast LLR layers.",
    )
    p.add_argument(
        "--no-smt",
        action="store_true",
        help="Disable optional Z3 SMT refinement even when z3-solver (`pip install hnuhound[smt]`) is installed",
    )
    p.add_argument(
        "--verify-patch-against",
        type=Path,
        default=None,
        help="Compare current post-patch scan against a baseline nodes.json for deterministic regression/fix verification",
    )
    p.add_argument(
        "--no-auto-eig",
        action="store_true",
        help="Disable automatic Shannon EIG verification & Round-2 closed-loop external summary re-solving",
    )
    p.add_argument(
        "--save-eig-summaries",
        type=Path,
        default=None,
        help="Optional output JSON file path to persist auto-verified Shannon EIG external library summaries",
    )
    p.add_argument(
        "--no-print-chains",
        action="store_true",
        help="Suppress terminal printing of top vulnerability chains and per-step scores",
    )
    p.add_argument(
        "--print-chains-top",
        type=int,
        default=8,
        help="Max top vulnerability chains with per-step scores printed to stdout (default: 8, 0 = none)",
    )
    p.add_argument("--out-dir", type=Path, default=Path("./preprocess_out"), help="Output directory")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    source_paths: list[Path] = list(args.sources)
    for sp in source_paths:
        if not sp.exists():
            print(f"[ERROR] Source path not found: {sp}", file=sys.stderr)
            return 2

    feedback_payload: dict[str, list[str]] | None = None
    if args.feedback is not None:
        if not args.feedback.is_file():
            print(f"[ERROR] Feedback file not found: {args.feedback}", file=sys.stderr)
            return 2
        try:
            feedback_payload = json.loads(args.feedback.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            print(f"[ERROR] Failed to parse feedback JSON: {exc}", file=sys.stderr)
            return 2

    if args.exclude_file is not None and not args.exclude_file.is_file():
        print(f"[ERROR] Exclude file not found: {args.exclude_file}", file=sys.stderr)
        return 2

    if args.runtime_trace:
        for tp in args.runtime_trace:
            if not tp.is_file():
                print(f"[ERROR] Runtime trace file not found: {tp}", file=sys.stderr)
                return 2

    eff_top_k = args.top_k
    eff_cegar_rounds = max(0, args.cegar_rounds)
    eff_cegar_probes = max(0, args.cegar_probes)
    eff_max_chains = max(1, args.max_chains)
    eff_max_snippet_lines = max(20, args.max_snippet_lines)
    if args.deep:
        if eff_top_k > 0:
            eff_top_k = max(eff_top_k, 300)
        eff_cegar_rounds = max(eff_cegar_rounds, 6)
        eff_cegar_probes = max(eff_cegar_probes, 80)
        eff_max_chains = max(eff_max_chains, 80)
        eff_max_snippet_lines = max(eff_max_snippet_lines, 140)

    ext_summaries_payload: dict[str, dict[str, Any]] | None = None
    if args.external_summaries is not None:
        if not args.external_summaries.is_file():
            print(f"[ERROR] External summaries file not found: {args.external_summaries}", file=sys.stderr)
            return 2
        try:
            ext_summaries_payload = json.loads(args.external_summaries.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            print(f"[ERROR] Failed to parse external summaries JSON: {exc}", file=sys.stderr)
            return 2

    res = run_preprocess(
        source_paths[0] if len(source_paths) == 1 else source_paths,
        languages=args.languages,
        manifest_path=args.manifest,
        include_packages=_split_csv(args.include_packages),
        app_package_only=args.app_package_only,
        exclude_packages=_split_csv(args.exclude_packages),
        use_default_excludes=not args.no_default_excludes,
        include_tests=args.include_tests,
        include_headers=not args.no_headers,
        include_minified=args.include_minified,
        include_bundles=args.include_bundles,
        max_files=args.max_files,
        top_k=eff_top_k,
        compress_snippets=not args.no_compress,
        max_snippet_lines=eff_max_snippet_lines,
        max_chains=eff_max_chains,
        use_submodular_selection=not args.no_submodular,
        use_git_churn=not args.no_git_churn,
        mine_git_features=args.mine_git_features,
        feedback=feedback_payload,
        exclude_nodes=_split_csv(args.exclude_nodes),
        exclude_file=args.exclude_file,
        exclude_feedback=args.exclude_feedback,
        runtime_traces=args.runtime_trace,
        state_path=args.state,
        cegar_rounds=eff_cegar_rounds,
        cegar_max_probes=eff_cegar_probes,
        use_metadata=not args.no_metadata,
        build_paired_dataset=args.build_paired_dataset,
        sort_by=args.sort_by,
        reachable_only=args.reachable_only,
        external_summaries=ext_summaries_payload,
        auto_eig_second_pass=not args.no_auto_eig,
        threat_model=load_threat_model(args.threat_model) if args.threat_model and args.threat_model.is_file() else None,
        sarif_payload=json.loads(args.triage_sarif.read_text(encoding='utf-8')) if args.triage_sarif and args.triage_sarif.is_file() else None,
        baseline_nodes=json.loads(args.verify_patch_against.read_text(encoding='utf-8')) if args.verify_patch_against and args.verify_patch_against.is_file() else None,
        use_smt=not getattr(args, 'no_smt', False),
        legacy_v2_math=bool(getattr(args, 'legacy_v2_math', False)),
    )
    if args.init_threat_model is not None:
        tm_init = generate_default_threat_model(res['nodes'], project_name=source_paths[0].name)
        args.init_threat_model.parent.mkdir(parents=True, exist_ok=True)
        args.init_threat_model.write_text(json.dumps(tm_init, indent=2, ensure_ascii=False), encoding='utf-8')
    if res.get('sarif_triage') is not None:
        args.out_dir.mkdir(parents=True, exist_ok=True)
        (args.out_dir / 'sarif_triage.json').write_text(json.dumps(res['sarif_triage'], indent=2, ensure_ascii=False), encoding='utf-8')
    if res.get('patch_verification') is not None:
        args.out_dir.mkdir(parents=True, exist_ok=True)
        (args.out_dir / 'patch_verification.json').write_text(json.dumps(res['patch_verification'], indent=2, ensure_ascii=False), encoding='utf-8')
    if getattr(args, 'export_sarif', False):
        args.out_dir.mkdir(parents=True, exist_ok=True)
        sarif_doc = export_sarif_v210(
            res['nodes'],
            next_probes=res.get('next_probes') or (res.get('theory') or {}).get('next_probes'),
            baseline_nodes=json.loads(args.verify_patch_against.read_text(encoding='utf-8')) if args.verify_patch_against and args.verify_patch_against.is_file() else None,
            patch_verification=res.get('patch_verification'),
            boundary_linker=(res.get('theory') or {}).get('boundary_linker'),
        )
        (args.out_dir / 'report.sarif.json').write_text(json.dumps(sarif_doc, indent=2, ensure_ascii=False), encoding='utf-8')
    write_outputs(
        res,
        args.out_dir,
        include_snippets=not args.no_snippets,
        write_fp_diagnosis=args.diagnose_fp,
        state_path=args.state,
        collapse_clusters=not args.expand_clusters,
        save_eig_summaries_path=args.save_eig_summaries,
    )

    st = res["stats"]
    th = res["theory"]
    print(
        f"[OK] Scanned Java={st['java_files_scanned']}, C={st['c_files_scanned']}, "
        f"C++={st['cpp_files_scanned']}, Headers={st['header_files_scanned']}, "
        f"JS/TS={st['js_ts_files_scanned']}, PHP={st['php_files_scanned']}, Python={st.get('python_files_scanned', 0)}, Go={st.get('go_files_scanned', 0)} "
        f"in {st['elapsed_ms']} ms -> {st['total_nodes']} nodes ({st['exported_nodes']} exported, "
        f"K3={th['logic_k3_distribution']}) across {st['shards_count']} shards."
    )
    written_files = ["summary.json", "nodes.json", "chains.json", "clusters.json", "next_probes.json", "report.md"]
    api_s = res.get("api_surface") or {}
    if api_s.get("total_endpoints", 0) > 0 or api_s.get("rn_native_bridges_count", 0) > 0 or api_s.get("signing_sites_count", 0) > 0:
        written_files.append("api_surface.json")
    if res.get("paired_samples"):
        written_files.append("paired_dataset.jsonl")
    if (th.get("git_counterfactual_mining") or {}).get("enabled"):
        written_files.append("learned_priors.json")
    if args.diagnose_fp or (res.get("fp_diagnosis_full") or {}).get("supervised_fp_count", 0) > 0:
        written_files.append("fp_diagnosis.json")
    if (th.get("cybernetics") or {}).get("enabled") and args.state is None:
        written_files.append("cybernetic_state.json")
    if getattr(args, "export_sarif", False):
        written_files.append("report.sarif.json")
    print(f"[OK] Wrote {', '.join(written_files)} to {args.out_dir.resolve()}")
    if not getattr(args, "no_print_chains", False) and getattr(args, "print_chains_top", 8) > 0:
        chain_txt = format_scored_chains_terminal(
            res.get("scored_chains") or [],
            max_display=args.print_chains_top,
            k4_distribution=th.get("logic_k4_distribution"),
        )
        if chain_txt:
            print(chain_txt)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
