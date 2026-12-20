"""Standalone CLI for Java/Android static code preprocessing."""

from __future__ import annotations

import argparse
import json
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Any

from .fs_walk import index_java_sources
from .java_parser import JavaSurfaceNode, parse_java_file
from .manifest_parser import ManifestInfo, parse_android_manifest
from .ranking import PackageShard, rank_and_enrich_nodes


def run_preprocess(
    source_root: Path,
    *,
    manifest_path: Path | None = None,
    include_packages: list[str] | None = None,
    exclude_packages: list[str] | None = None,
    use_default_excludes: bool = True,
    include_tests: bool = False,
    max_files: int | None = None,
    top_k: int = 200,
    compress_snippets: bool = True,
    max_snippet_lines: int = 80,
) -> dict[str, Any]:
    """Run the full zero-token Java preprocessing pipeline and return structured results."""
    t0 = time.perf_counter()
    repo_index = index_java_sources(
        source_root,
        include_packages=include_packages,
        exclude_packages=exclude_packages,
        use_default_excludes=use_default_excludes,
        include_tests=include_tests,
        max_files=max_files,
        explicit_manifest=manifest_path,
    )
    manifest: ManifestInfo = parse_android_manifest(repo_index.manifest_path)

    rel_files: list[str] = []
    all_nodes: list[JavaSurfaceNode] = []
    for fpath in repo_index.java_files:
        try:
            rel_files.append(fpath.resolve().relative_to(repo_index.source_root).as_posix())
        except ValueError:
            rel_files.append(fpath.as_posix())
        all_nodes.extend(
            parse_java_file(fpath, repo_index.source_root, manifest=manifest)
        )

    ranked_nodes, shards = rank_and_enrich_nodes(
        all_nodes,
        rel_files,
        compress_snippets=compress_snippets,
        max_snippet_lines=max_snippet_lines,
    )
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    signal_counts: Counter[str] = Counter()
    for n in ranked_nodes:
        for s in n.signals:
            signal_counts[s] += 1

    top_nodes = ranked_nodes[:top_k] if top_k > 0 else ranked_nodes
    return {
        "stats": {
            "source_root": str(repo_index.source_root),
            "manifest_path": str(repo_index.manifest_path) if repo_index.manifest_path else None,
            "java_files_scanned": len(repo_index.java_files),
            "kotlin_files_found": len(repo_index.kotlin_files),
            "skipped_third_party_dirs": repo_index.skipped_third_party_dirs,
            "shards_count": len(shards),
            "total_nodes": len(ranked_nodes),
            "exported_nodes": len(top_nodes),
            "elapsed_ms": elapsed_ms,
            "signal_counts": dict(signal_counts.most_common()),
        },
        "manifest": manifest.to_dict(),
        "shards": [
            {
                "shard_id": sh.shard_id,
                "file_count": len(sh.files),
                "node_count": sh.node_count,
            }
            for sh in sorted(shards.values(), key=lambda x: (-x.node_count, x.shard_id))
        ],
        "nodes": top_nodes,
    }


def render_markdown_report(result: dict[str, Any], *, max_preview_nodes: int = 40) -> str:
    """Render a compact Markdown index of shards, manifest entries, and top nodes."""
    st = result["stats"]
    mf = result["manifest"]
    nodes: list[JavaSurfaceNode] = result["nodes"]

    lines: list[str] = [
        "# Java Static Preprocessing Report",
        "",
        "## Overview",
        f"- **Source root**: `{st['source_root']}`",
        f"- **Manifest**: `{st['manifest_path'] or 'None'}`",
        f"- **Java files scanned**: `{st['java_files_scanned']}` (skipped third-party dirs: `{st['skipped_third_party_dirs']}`)",
        f"- **Shards**: `{st['shards_count']}`",
        f"- **Total tagged methods**: `{st['total_nodes']}` (exported top-K: `{st['exported_nodes']}`)",
        f"- **Elapsed**: `{st['elapsed_ms']} ms`",
        "",
    ]

    if mf.get("package_name") or mf.get("exported_components_count"):
        lines.extend(
            [
                "## Manifest Summary",
                f"- **Package**: `{mf.get('package_name') or 'unknown'}`",
                f"- **debuggable**: `{mf.get('debuggable')}` | **allowBackup**: `{mf.get('allow_backup')}` | **usesCleartextTraffic**: `{mf.get('uses_cleartext_traffic')}`",
                f"- **Exported components**: `{mf.get('exported_components_count', 0)}` / `{mf.get('total_components', 0)}`",
                "",
            ]
        )

    if st["signal_counts"]:
        lines.append("## Signal Distribution")
        lines.append("| Signal | Count |")
        lines.append("| --- | ---: |")
        for sig, cnt in st["signal_counts"].items():
            lines.append(f"| `{sig}` | {cnt} |")
        lines.append("")

    lines.append(f"## Top Ranked Method Nodes (showing up to {max_preview_nodes})")
    lines.append("| # | Score | File:Lines | Symbol | Signals | Guard |")
    lines.append("| ---: | ---: | --- | --- | --- | :---: |")
    for idx, n in enumerate(nodes[:max_preview_nodes], start=1):
        sigs = ", ".join(f"`{s}`" for s in n.signals)
        guard = "Y" if n.has_guard_check else "N"
        lines.append(
            f"| {idx} | {n.priority_score:.1f} | `{n.file_path}:{n.start_line}-{n.end_line}` | `{n.symbol}` | {sigs} | {guard} |"
        )
    lines.append("")
    return "\n".join(lines)


def write_outputs(result: dict[str, Any], out_dir: Path, *, include_snippets: bool = True) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    summary_payload = {
        "stats": result["stats"],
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
    (out_dir / "report.md").write_text(
        render_markdown_report(result),
        encoding="utf-8",
    )


def _split_csv(val: str | None) -> list[str]:
    if not val:
        return []
    return [x.strip() for x in val.split(",") if x.strip()]


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="java_preprocessor",
        description="Standalone Java/Android zero-token static code preprocessor (extracted from ArkHound).",
    )
    p.add_argument("--sources", required=True, type=Path, help="Path to Java source root directory")
    p.add_argument("--manifest", type=Path, default=None, help="Optional path to AndroidManifest.xml")
    p.add_argument(
        "--include-packages",
        default="",
        help="Comma-separated package prefixes to include (e.g. com.example.app,com.example.core)",
    )
    p.add_argument(
        "--exclude-packages",
        default="",
        help="Comma-separated extra package prefixes to exclude",
    )
    p.add_argument(
        "--no-default-excludes",
        action="store_true",
        help="Disable built-in third-party SDK package exclusions",
    )
    p.add_argument("--include-tests", action="store_true", help="Include test/mock directories")
    p.add_argument("--max-files", type=int, default=None, help="Optional cap on scanned files")
    p.add_argument("--top-k", type=int, default=200, help="Max ranked nodes to write (0 = all)")
    p.add_argument("--no-compress", action="store_true", help="Disable IB-style snippet compression")
    p.add_argument("--no-snippets", action="store_true", help="Omit code snippets from nodes.json")
    p.add_argument("--max-snippet-lines", type=int, default=80, help="Max lines per compressed snippet")
    p.add_argument("--out-dir", type=Path, default=Path("./preprocess_out"), help="Output directory")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    if not args.sources.exists():
        print(f"[ERROR] Source directory not found: {args.sources}", file=sys.stderr)
        return 2

    res = run_preprocess(
        args.sources,
        manifest_path=args.manifest,
        include_packages=_split_csv(args.include_packages),
        exclude_packages=_split_csv(args.exclude_packages),
        use_default_excludes=not args.no_default_excludes,
        include_tests=args.include_tests,
        max_files=args.max_files,
        top_k=args.top_k,
        compress_snippets=not args.no_compress,
        max_snippet_lines=args.max_snippet_lines,
    )
    write_outputs(res, args.out_dir, include_snippets=not args.no_snippets)

    st = res["stats"]
    print(
        f"[OK] Scanned {st['java_files_scanned']} Java files in {st['elapsed_ms']} ms "
        f"(skipped {st['skipped_third_party_dirs']} third-party dirs) -> "
        f"{st['total_nodes']} nodes ({st['exported_nodes']} exported) across {st['shards_count']} shards."
    )
    print(f"[OK] Wrote summary.json, nodes.json, and report.md to {args.out_dir.resolve()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
