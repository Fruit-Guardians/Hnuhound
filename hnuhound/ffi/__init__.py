"""Modular Cross-Language FFI Analysis Package (`hnuhound.ffi`).

Decomposed from the legacy `hnuhound/ffi_bridge.py` monolith into focused modules:
- `models`: Core FFI dataclasses, Z3 gating, and C/C++ lexical argument helpers.
- `parsers`: CPython, Node-API / node-addon-api, and Java/Kotlin JNI signature parsers.
- `native_sinks`: C/C++ native function extraction and taint-to-sink summary synthesis.
- `verifiers`: Formal Z3 / algebraic buffer-bounds, UTF-16 unit, and JNI overflow verifiers.
- `linker`: Cross-language FFI registration linker and end-to-end orchestrator.
"""

from __future__ import annotations

from .linker import analyze_cross_language_ffi
from .models import (
    FFIEndpointSummary,
    FFIParamSpec,
    NativeFuncRecord,
    NativeSinkEffect,
)
from .parsers import decode_jni_overload_param_types, parse_cpython_arg_format

__all__ = [
    "FFIEndpointSummary",
    "FFIParamSpec",
    "NativeFuncRecord",
    "NativeSinkEffect",
    "analyze_cross_language_ffi",
    "decode_jni_overload_param_types",
    "parse_cpython_arg_format",
]
