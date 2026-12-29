"""Backward-compatible facade for `hnuhound.ir_ssa` (preserves all public & test imports)."""

from __future__ import annotations

from .ir_ssa.contracts_eig import finalize_py_contracts_and_eig
from .ir_ssa.domain import *
from .ir_ssa.lexer_utils import *
from .ir_ssa.lowering_index import build_py_ir_index
from .ir_ssa.pipeline import _ensure_surface_node, _read_lines_slice, run_ir_ssa_multihop_analysis
from .ir_ssa.solver import _python_analyze_ir_ssa
from .rust_bridge import rust_analyze_ir_ssa

__all__ = [
    "run_ir_ssa_multihop_analysis",
    "_python_analyze_ir_ssa",
    "rust_analyze_ir_ssa",
    "build_py_ir_index",
    "finalize_py_contracts_and_eig",
]
