"""Hnuhound v3.0 Reporting & Artifact Writers Subpackage."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from ..score_trace import build_score_trace_jsonl_records


def render_exploitability_markdown(theory_meta: dict[str, Any], *, max_rows: int = 15) -> list[str]:
    """Render the Tier-A Actionable Exploitability Profiles Markdown table."""
    exp_meta = theory_meta.get("exploitability_profiles") or {}
    exp_profs = exp_meta.get("profiles") or []
    if not exp_profs:
        return []
    lines = [
        "## Exploitability Profiles (Tier-A Actionable)",
        "",
        "| Symbol | Tier | Score | Sink Class | Auth Barrier | Repro Skeleton |",
        "| :--- | :--- | ---: | :--- | :--- | :--- |",
    ]
    for ep in exp_profs[:max_rows]:
        sym = str(ep.get("symbol", "")).replace("|", "/")
        tier = str(ep.get("evidence_tier", ""))
        sc = f"{float(ep.get('priority_score', 0.0)):.2f}"
        scls = str(ep.get("sink_class", "")).replace("|", "/")
        auth = str(ep.get("auth_barrier", ""))
        repro = str(ep.get("repro_skeleton", "")).replace("|", "/")[:110]
        lines.append(f"| `{sym}` | `{tier}` | {sc} | {scls} | `{auth}` | `{repro}` |")
    lines.append("")
    return lines


def render_score_attribution_markdown(theory_meta: dict[str, Any], *, max_rows: int = 8) -> list[str]:
    """Render a compact repo-wide Score Attribution & Stage Profile table for TP/FP diagnostics."""
    attr = theory_meta.get("score_attribution") or {}
    pos_mass = attr.get("total_positive_score_mass") or {}
    neg_mass = attr.get("total_negative_score_mass") or {}
    pos_cnt = attr.get("top_positive_driver_counts") or {}
    neg_cnt = attr.get("top_negative_driver_counts") or {}
    if not pos_mass and not neg_mass:
        return []

    lines = [
        "## Score Attribution & Traceability Summary",
        "",
        "| Scorer Function | Top+ Node Count | Total Positive Delta | Top- Node Count | Total Negative Delta |",
        "| :--- | ---: | ---: | ---: | ---: |",
    ]
    all_scorers = list(dict.fromkeys([*pos_mass.keys(), *neg_mass.keys()]))[:max_rows]
    for sc in all_scorers:
        lines.append(
            f"| `{sc}` | {int(pos_cnt.get(sc, 0))} | +{float(pos_mass.get(sc, 0.0)):.1f} "
            f"| {int(neg_cnt.get(sc, 0))} | {float(neg_mass.get(sc, 0.0)):.1f} |"
        )
    lines.append("")

    prof = (theory_meta.get("pipeline_profile") or {}).get("stages_ms") or {}
    if prof:
        stage_str = ", ".join(f"`{k}`={v:.1f}ms" for k, v in prof.items())
        lines.append(f"- **Stage Latency Profile**: {stage_str}")
        lines.append("")
    return lines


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


__all__ = [
    "render_exploitability_markdown",
    "render_score_attribution_markdown",
    "write_score_trace_artifact",
]
