"""Backward-compatible facade for the modular `hnuhound.smt` Z3 package.

The Z3 SMT solver implementation has been decomposed into `hnuhound/smt/`:
- `hnuhound/smt/syntax.py`
- `hnuhound/smt/interproc.py`
- `hnuhound/smt/constraints.py`
- `hnuhound/smt/verifiers.py`
- `hnuhound/smt/refiner.py`
"""

from __future__ import annotations

from .smt import (
    AllocWrapperSummary,
    CallerSiteBound,
    InterprocZ3Context,
    ValidatorSummary,
    build_interproc_z3_context,
    get_z3_version,
    is_z3_available,
    promote_custom_alloc_wrapper_callers,
    refine_nodes_with_z3,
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
