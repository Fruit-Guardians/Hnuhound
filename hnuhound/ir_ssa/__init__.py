"""Modular Micro-IR / CFG-SSA v3 analysis subpackage (Rust FFI bridge + pure-Python fallback)."""

from __future__ import annotations

from .pipeline import _ensure_surface_node, _read_lines_slice, run_ir_ssa_multihop_analysis
from .solver import _python_analyze_ir_ssa

__all__ = [
    "run_ir_ssa_multihop_analysis",
    "_python_analyze_ir_ssa",
    "_ensure_surface_node",
    "_read_lines_slice",
]
