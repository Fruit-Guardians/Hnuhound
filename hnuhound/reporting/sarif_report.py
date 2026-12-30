"""SARIF v2.1.0 report generation & triage helpers for Hnuhound v3.0."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from ..polyglot_v217 import export_sarif_v210
from ..security_audit_v216 import triage_sarif_findings


def write_sarif_report(
    result: dict[str, Any],
    out_dir: Path,
    *,
    baseline_nodes: list[dict[str, Any]] | None = None,
    filename: str = "report.sarif.json",
) -> Path:
    """Export and write a SARIF v2.1.0 report to ``out_dir / filename``."""
    out_dir.mkdir(parents=True, exist_ok=True)
    sarif_doc = export_sarif_v210(
        result.get("nodes") or [],
        next_probes=result.get("next_probes") or (result.get("theory") or {}).get("next_probes"),
        baseline_nodes=baseline_nodes,
        patch_verification=result.get("patch_verification"),
        boundary_linker=(result.get("theory") or {}).get("boundary_linker"),
    )
    target = out_dir / filename
    target.write_text(json.dumps(sarif_doc, indent=2, ensure_ascii=False), encoding="utf-8")
    return target


__all__ = [
    "export_sarif_v210",
    "triage_sarif_findings",
    "write_sarif_report",
]
