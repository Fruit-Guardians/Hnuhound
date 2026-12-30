"""Backward-compatible facade for the modular IR-SSA core solver (`hnuhound.ir_ssa.core`)."""

from __future__ import annotations

from .core import (
    FunctionEvalState,
    SINK_MAP,
    SolverSharedState,
    analyze_ir_ssa as _python_analyze_ir_ssa,
    eval_flag_expr,
    finalize_function_summary,
    init_empty_summary,
    init_function_state,
    join_logical_lines,
    new_vstate,
    step_call_dispatch,
    step_control_flow,
    step_stores_and_assignments,
)

__all__ = [
    "FunctionEvalState",
    "SINK_MAP",
    "SolverSharedState",
    "_python_analyze_ir_ssa",
    "eval_flag_expr",
    "finalize_function_summary",
    "init_empty_summary",
    "init_function_state",
    "join_logical_lines",
    "new_vstate",
    "step_call_dispatch",
    "step_control_flow",
    "step_stores_and_assignments",
]
