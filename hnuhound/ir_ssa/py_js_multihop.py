"""Backward-compatible facade for modularized Python & JS/TS Multi-Hop IR/SSA engine.

In v3.0, the monolithic 6,530-line `py_js_multihop.py` was decomposed into:
- `hnuhound.ir_ssa.py_js.ir_models`      — Micro-IR data structures, sink/guard tables & CWE-88 helpers
- `hnuhound.ir_ssa.py_js.python_lowerer` — Python AST -> Micro-IR lowerer
- `hnuhound.ir_ssa.py_js.js_lowerer`     — JS/TS -> Micro-IR lowerer
- `hnuhound.ir_ssa.py_js.solver_engine`  — Call resolver, Tarjan SCC summary solver & disproofs
"""

from .py_js import *  # noqa: F401,F403

__all__ = [k for k in list(globals()) if not k.startswith("__")]
