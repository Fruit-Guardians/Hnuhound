"""Backward-compatible facade for the modular `hnuhound.rpc_ipc` package.

The cross-process RPC/IPC analysis implementation has been decomposed into `hnuhound/rpc_ipc/`:
- `hnuhound/rpc_ipc/helpers.py`
- `hnuhound/rpc_ipc/electron_js.py`
- `hnuhound/rpc_ipc/python_rpc.py`
- `hnuhound/rpc_ipc/analyzer.py`
"""

from __future__ import annotations

from .rpc_ipc import analyze_cross_process_rpc_ipc

__all__ = ["analyze_cross_process_rpc_ipc"]
