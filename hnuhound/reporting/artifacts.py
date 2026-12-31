"""JSON, JSONL, Markdown, and SARIF artifact writers for Hnuhound v3.0."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from ..cybernetics import save_belief_state
from ..score_trace import build_score_trace_jsonl_records
from .markdown_report import render_markdown_report
from .sarif_report import write_sarif_report


def write_score_trace_artifact(out_dir: Path, nodes: list[Any]) -> Path | None:
    """Write per-node JSONL score traceability log to ``out_dir/score_trace.jsonl``."""
    records = build_score_trace_jsonl_records(nodes)
    if not records:
        return None
    target = out_dir / "score_trace.jsonl"
    target.write_text(
        "\n".join(json.dumps(rec, ensure_ascii=False) for rec in records) + "\n",
        encoding="utf-8",
    )
    return target


def write_outputs(
    result: dict[str, Any],
    out_dir: Path,
    *,
    include_snippets: bool = True,
    write_fp_diagnosis: bool = False,
    state_path: Path | None = None,
    collapse_clusters: bool = True,
    save_eig_summaries_path: Path | None = None,
    export_sarif: bool = False,
    baseline_nodes: list[dict[str, Any]] | None = None,
) -> list[str]:
    """Write all structured JSON, JSONL, Markdown, and optional SARIF artifacts to ``out_dir``.

    Returns the list of primary artifact filenames written inside ``out_dir``.
    """
    out_dir.mkdir(parents=True, exist_ok=True)
    written_files: list[str] = []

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
    written_files.append("summary.json")

    nodes_payload = [n.to_dict(include_snippet=include_snippets) for n in result["nodes"]]
    (out_dir / "nodes.json").write_text(
        json.dumps(nodes_payload, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    written_files.append("nodes.json")

    (out_dir / "chains.json").write_text(
        json.dumps(result.get("chains", []), ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    written_files.append("chains.json")

    (out_dir / "clusters.json").write_text(
        json.dumps(result.get("clusters", []), ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    written_files.append("clusters.json")

    (out_dir / "next_probes.json").write_text(
        json.dumps(result.get("next_probes", []), ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    written_files.append("next_probes.json")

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
        written_files.append("cybernetic_state.json")

    paired = result.get("paired_samples") or []
    if paired:
        (out_dir / "paired_dataset.jsonl").write_text(
            "\n".join(json.dumps(p, ensure_ascii=False) for p in paired) + "\n",
            encoding="utf-8",
        )
        written_files.append("paired_dataset.jsonl")

    gm = (result.get("theory") or {}).get("git_counterfactual_mining") or {}
    if gm.get("enabled"):
        (out_dir / "learned_priors.json").write_text(
            json.dumps(gm, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        written_files.append("learned_priors.json")

    fpd_full = result.get("fp_diagnosis_full") or {}
    if write_fp_diagnosis or fpd_full.get("supervised_fp_count", 0) > 0:
        (out_dir / "fp_diagnosis.json").write_text(
            json.dumps(fpd_full, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        written_files.append("fp_diagnosis.json")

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
        written_files.append("api_surface.json")

    authz_mat = result.get("authz_matrix") or {}
    if authz_mat.get("total_endpoints", 0) > 0 or authz_mat.get("anomaly_count", 0) > 0:
        (out_dir / "authz_matrix.json").write_text(
            json.dumps(authz_mat, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        written_files.append("authz_matrix.json")

    if result.get("sarif_triage") is not None:
        (out_dir / "sarif_triage.json").write_text(
            json.dumps(result["sarif_triage"], indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        written_files.append("sarif_triage.json")

    if result.get("patch_verification") is not None:
        (out_dir / "patch_verification.json").write_text(
            json.dumps(result["patch_verification"], indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        written_files.append("patch_verification.json")

    (out_dir / "report.md").write_text(
        render_markdown_report(result, collapse_clusters=collapse_clusters),
        encoding="utf-8",
    )
    written_files.append("report.md")

    if write_score_trace_artifact(out_dir, result.get("nodes") or []) is not None:
        written_files.append("score_trace.jsonl")

    if export_sarif:
        write_sarif_report(result, out_dir, baseline_nodes=baseline_nodes)
        written_files.append("report.sarif.json")

    return written_files


__all__ = [
    "write_outputs",
    "write_score_trace_artifact",
]
