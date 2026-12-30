"""Modular IR-SSA core solver package (state, control-flow, assignments, call dispatch, summary builder)."""

from __future__ import annotations

from .assignments import step_stores_and_assignments
from .call_dispatch import step_call_dispatch
from .control_flow import step_control_flow
from .engine import analyze_ir_ssa
from .state import (
    SINK_MAP,
    FunctionEvalState,
    SolverSharedState,
    eval_flag_expr,
    init_empty_summary,
    init_function_state,
    join_logical_lines,
    new_vstate,
)
from .summary_builder import finalize_function_summary

__all__ = [
    "FunctionEvalState",
    "SINK_MAP",
    "SolverSharedState",
    "analyze_ir_ssa",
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
