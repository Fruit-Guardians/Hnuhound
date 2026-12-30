"""Modular Cross-Process RPC, IPC & Serialization Contract Package (`hnuhound.rpc_ipc`).

Decomposed from the legacy `hnuhound/rpc_ipc_bridge.py` monolith into four focused modules:
- `helpers`: Lexical JS helpers and SurfaceNode materializer.
- `electron_js`: Electron IPC handler, JS function, and verified path-validator extractors.
- `python_rpc`: Python unsafe deserialization tables and serializer strategy records.
- `analyzer`: Cross-process RPC/IPC analysis orchestrator (`analyze_cross_process_rpc_ipc`).
"""

from __future__ import annotations

from .analyzer import analyze_cross_process_rpc_ipc

__all__ = ["analyze_cross_process_rpc_ipc"]
