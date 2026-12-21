"""Shared data models for multi-language static preprocessing."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(slots=True)
class SurfaceNode:
    """Single preprocessed function/method/script node across Java, C/C++, JS/TS, or PHP."""

    node_id: str
    language: str  # "java" | "c" | "cpp" | "js" | "ts" | "php"
    file_path: str  # Repo-relative POSIX path
    module_name: str  # Package / namespace / relative dir
    class_name: str  # Class name or file stem
    method_name: str
    start_line: int
    end_line: int
    line_count: int
    signals: list[str] = field(default_factory=list)
    has_guard_check: bool = False
    priority_score: float = 0.0
    impact_score: float = 0.0
    risk_score: float = 0.0
    prior_probability: float = 0.0
    posterior_probability: float = 0.0
    surprisal_bits: float = 0.0
    guard_inconsistency_bits: float = 0.0
    structural_entropy: float = 0.0
    shard_id: str = "."
    context: dict[str, Any] = field(default_factory=dict)
    causal_analysis: dict[str, Any] = field(default_factory=dict)
    logic_verdict: dict[str, Any] = field(default_factory=dict)
    shapley_attribution: dict[str, float] = field(default_factory=dict)
    cs_metrics: dict[str, Any] = field(default_factory=dict)
    snippet: str = ""

    @property
    def symbol(self) -> str:
        if self.language in {"java", "js", "ts"}:
            return f"{self.class_name}.{self.method_name}" if self.class_name else self.method_name
        if self.language == "php":
            if self.class_name and self.method_name != "<top-level>":
                return f"{self.class_name}::{self.method_name}"
            return self.method_name
        if self.class_name and "::" not in self.method_name:
            return f"{self.class_name}::{self.method_name}"
        return self.method_name

    def to_dict(self, *, include_snippet: bool = True) -> dict[str, Any]:
        out: dict[str, Any] = {
            "node_id": self.node_id,
            "language": self.language,
            "file_path": self.file_path,
            "module_name": self.module_name,
            "class_name": self.class_name,
            "method_name": self.method_name,
            "symbol": self.symbol,
            "start_line": self.start_line,
            "end_line": self.end_line,
            "line_count": self.line_count,
            "signals": self.signals,
            "has_guard_check": self.has_guard_check,
            "priority_score": self.priority_score,
            "impact_score": self.impact_score,
            "risk_score": self.risk_score,
            "prior_probability": self.prior_probability,
            "posterior_probability": self.posterior_probability,
            "surprisal_bits": self.surprisal_bits,
            "guard_inconsistency_bits": self.guard_inconsistency_bits,
            "structural_entropy": self.structural_entropy,
            "shard_id": self.shard_id,
            "context": self.context,
            "causal_analysis": self.causal_analysis,
            "logic_verdict": self.logic_verdict,
            "shapley_attribution": self.shapley_attribution,
            "cs_metrics": self.cs_metrics,
        }
        if include_snippet:
            out["snippet"] = self.snippet
        return out
