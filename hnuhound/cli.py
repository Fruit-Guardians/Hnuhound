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
from .cybernetics import load_belief_state, load_runtime_observations
from .data_pipeline import load_exclude_patterns
from .fs_walk import index_sources
from .java_parser import parse_java_file
from .smali_parser import parse_smali_batch
from .js_parser import is_js_bundle_file, parse_js_file
from .manifest_parser import ManifestInfo, parse_android_manifest
from .chain_explain import build_scored_vulnerability_chains
from .authz_matrix import analyze_authz_consistency_matrix
from .models import SurfaceNode
from .php_parser import parse_php_file
from .go_parser import parse_go_file
from .reporting import (
    export_sarif_v210,
    format_scored_chains_terminal,
    render_exploitability_markdown,
    render_markdown_report,
    render_score_attribution_markdown,
    render_scored_chains_markdown,
    write_outputs,
    write_sarif_report,
    write_score_trace_artifact,
)
from .python_parser import parse_python_file
from .feedback_store import (
    has_any_feedback,
    load_feedback_store,
    merge_feedback_updates,
    normalize_feedback,
    save_feedback_store,
)
from .ranking import rank_and_enrich_nodes
from .score_trace import explain_score_trace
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
    feedback: dict[str, Any] | None = None,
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
    disabled_stages: set[str] | frozenset[str] | None = None,
    al_merlin_clamping: bool = True,
    al_online_calibration: bool = True,
    al_cluster_voi: bool = True,
    al_posthoc_rerank: bool = True,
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
    authz_matrix_summary, promoted_authz_nodes = analyze_authz_consistency_matrix(
        common_root,
        rel_files,
        existing_nodes=all_nodes,
        promote_to_nodes=True,
    )
    all_nodes.extend(promoted_authz_nodes)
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
        disabled_stages=disabled_stages,
        al_merlin_clamping=al_merlin_clamping,
        al_online_calibration=al_online_calibration,
        al_cluster_voi=al_cluster_voi,
        al_posthoc_rerank=al_posthoc_rerank,
    )
    theory_meta["authz_matrix"] = {
        k: v for k, v in authz_matrix_summary.items() if k != "endpoints_preview"
    }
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
            "authz_endpoints_total": int(authz_matrix_summary.get("total_endpoints", 0)),
            "authz_anomalies_count": int(authz_matrix_summary.get("anomaly_count", 0)),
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
        "authz_matrix": authz_matrix_summary,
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
        required=False,
        default=None,
        nargs="+",
        type=Path,
        help="Path(s) to one or more source directories OR a single source file (optional when using --explain-from)",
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
        help="Optional JSON file with analyst labels {'tp': [...], 'fp': [...], 'custom_sanitizers': [...]} for Active Learning & Z-Ranking",
    )
    p.add_argument(
        "--feedback-store",
        type=Path,
        default=None,
        help="Persistent project-level Active Learning feedback store JSON (loaded, updated via --mark-*, and saved with calibrated channel weights)",
    )
    p.add_argument(
        "--mark-tp",
        nargs="+",
        default=None,
        help="Mark one or more node_ids/symbols as confirmed True Positives (persisted when --feedback-store is set)",
    )
    p.add_argument(
        "--mark-fp",
        nargs="+",
        default=None,
        help="Mark one or more node_ids/symbols as confirmed False Positives (persisted when --feedback-store is set)",
    )
    p.add_argument(
        "--mark-sanitizer",
        nargs="+",
        default=None,
        help="Mark one or more project-specific helper functions as confirmed Sanitizers (clamped in Merlin factor graph)",
    )
    p.add_argument(
        "--mark-source",
        nargs="+",
        default=None,
        help="Mark one or more functions as confirmed untrusted Sources (clamped in Merlin factor graph)",
    )
    p.add_argument(
        "--mark-sink",
        nargs="+",
        default=None,
        help="Mark one or more functions as confirmed dangerous Sinks (clamped in Merlin factor graph)",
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
        "--disable-stage",
        default="",
        help="Comma-separated v3 pipeline stages to disable for ablation (e.g. sibling_guard,merlin_chucky,smt_z3).",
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
    p.add_argument(
        "--explain-node",
        default=None,
        help="Print detailed per-scorer +/- score attribution, input evidence, and source lines for matching functions (symbol, node_id, file_path, or file:line)",
    )
    p.add_argument(
        "--explain-top",
        type=int,
        default=0,
        help="Print detailed per-scorer +/- score attribution for the top-N ranked functions to stdout (default: 0)",
    )
    p.add_argument(
        "--explain-from",
        type=Path,
        default=None,
        help="Offline mode: load an existing scan output dir, score_trace.jsonl, or nodes.json and explain scores without re-scanning",
    )
    p.add_argument("--out-dir", type=Path, default=Path("./preprocess_out"), help="Output directory")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)

    if args.explain_from is not None and not args.sources:
        if not args.explain_from.exists():
            print(f"[ERROR] Score trace path not found: {args.explain_from}", file=sys.stderr)
            return 2
        explain_k = args.explain_top if args.explain_top > 0 else (5 if not args.explain_node else 10)
        try:
            print(explain_score_trace(args.explain_from, query=args.explain_node, top_k=explain_k))
        except (OSError, ValueError) as exc:
            print(f"[ERROR] Failed to read score trace: {exc}", file=sys.stderr)
            return 2
        return 0

    if not args.sources:
        print("[ERROR] --sources is required unless --explain-from is provided.", file=sys.stderr)
        return 2

    source_paths: list[Path] = list(args.sources)
    for sp in source_paths:
        if not sp.exists():
            print(f"[ERROR] Source path not found: {sp}", file=sys.stderr)
            return 2

    feedback_payload: dict[str, Any] | None = None
    if args.feedback_store is not None:
        try:
            feedback_payload = load_feedback_store(args.feedback_store)
        except (OSError, ValueError) as exc:
            print(f"[ERROR] Failed to parse feedback store JSON: {exc}", file=sys.stderr)
            return 2
    if args.feedback is not None:
        if not args.feedback.is_file():
            print(f"[ERROR] Feedback file not found: {args.feedback}", file=sys.stderr)
            return 2
        try:
            loaded_fb = normalize_feedback(json.loads(args.feedback.read_text(encoding="utf-8")))
            if feedback_payload is None:
                feedback_payload = loaded_fb
            else:
                feedback_payload = merge_feedback_updates(
                    feedback_payload,
                    tp=loaded_fb["tp"],
                    fp=loaded_fb["fp"],
                    custom_sanitizers=loaded_fb["custom_sanitizers"],
                    custom_sources=loaded_fb["custom_sources"],
                    custom_sinks=loaded_fb["custom_sinks"],
                )
        except (OSError, ValueError) as exc:
            print(f"[ERROR] Failed to parse feedback JSON: {exc}", file=sys.stderr)
            return 2
    if any([args.mark_tp, args.mark_fp, args.mark_sanitizer, args.mark_source, args.mark_sink]):
        feedback_payload = merge_feedback_updates(
            feedback_payload,
            tp=args.mark_tp,
            fp=args.mark_fp,
            custom_sanitizers=args.mark_sanitizer,
            custom_sources=args.mark_source,
            custom_sinks=args.mark_sink,
        )
    if feedback_payload is not None and not has_any_feedback(feedback_payload):
        feedback_payload = None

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
        disabled_stages=frozenset(_split_csv(getattr(args, 'disable_stage', ''))),
    )
    if args.feedback_store is not None:
        store_to_save = normalize_feedback(feedback_payload)
        al_meta = (res.get("theory") or {}).get("active_learning") or {}
        learned_cw = al_meta.get("learned_channel_weights") or {}
        if isinstance(learned_cw, dict) and learned_cw:
            store_to_save["channel_weights"] = dict(learned_cw)
        save_feedback_store(args.feedback_store, store_to_save)
    if args.init_threat_model is not None:
        tm_init = generate_default_threat_model(res['nodes'], project_name=source_paths[0].name)
        args.init_threat_model.parent.mkdir(parents=True, exist_ok=True)
        args.init_threat_model.write_text(json.dumps(tm_init, indent=2, ensure_ascii=False), encoding='utf-8')
    baseline_payload = (
        json.loads(args.verify_patch_against.read_text(encoding="utf-8"))
        if args.verify_patch_against and args.verify_patch_against.is_file()
        else None
    )
    written_files = write_outputs(
        res,
        args.out_dir,
        include_snippets=not args.no_snippets,
        write_fp_diagnosis=args.diagnose_fp,
        state_path=args.state,
        collapse_clusters=not args.expand_clusters,
        save_eig_summaries_path=args.save_eig_summaries,
        export_sarif=bool(getattr(args, "export_sarif", False)),
        baseline_nodes=baseline_payload,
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
    print(f"[OK] Wrote {', '.join(written_files)} to {args.out_dir.resolve()}")
    if not getattr(args, "no_print_chains", False) and getattr(args, "print_chains_top", 8) > 0:
        chain_txt = format_scored_chains_terminal(
            res.get("scored_chains") or [],
            max_display=args.print_chains_top,
            k4_distribution=th.get("logic_k4_distribution"),
        )
        if chain_txt:
            print(chain_txt)
    if getattr(args, "explain_node", None) or getattr(args, "explain_top", 0) > 0:
        explain_k = args.explain_top if args.explain_top > 0 else 10
        print()
        print(
            explain_score_trace(
                res.get("nodes") or [],
                query=getattr(args, "explain_node", None),
                top_k=explain_k,
            )
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
