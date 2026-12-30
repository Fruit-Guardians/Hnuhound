"""Modular Z3 SMT verification package (`hnuhound.smt`).

Decomposed from the legacy `hnuhound/smt_z3.py` monolith into focused modules:
- `syntax`: Z3 availability checks, C/C++ lexical regexes, and expression cleaners.
- `interproc`: Allocator wrapper, validator summary, and caller-bound context builders.
- `constraints`: Z3 AST expression parsing, dominating guards, and caller disjunctions.
- `verifiers`: Bounded QF_BV / QF_LIA verification passes.
- `refiner`: Top-level candidate node SMT refinement orchestrator.
"""

from __future__ import annotations

from .interproc import (
    AllocWrapperSummary,
    CallerSiteBound,
    InterprocZ3Context,
    ValidatorSummary,
    build_interproc_z3_context,
    promote_custom_alloc_wrapper_callers,
)
from .refiner import refine_nodes_with_z3
from .syntax import get_z3_version, is_z3_available
from .verifiers import (
    verify_buffer_bounds_z3,
    verify_bv_alloc_overflow_z3,
    verify_path_feasibility_z3,
    verify_signed_int_accum_overflow_z3,
)

__all__ = [
    "AllocWrapperSummary",
    "CallerSiteBound",
    "InterprocZ3Context",
    "ValidatorSummary",
    "build_interproc_z3_context",
    "get_z3_version",
    "is_z3_available",
    "promote_custom_alloc_wrapper_callers",
    "refine_nodes_with_z3",
    "verify_buffer_bounds_z3",
    "verify_bv_alloc_overflow_z3",
    "verify_path_feasibility_z3",
    "verify_signed_int_accum_overflow_z3",
]
