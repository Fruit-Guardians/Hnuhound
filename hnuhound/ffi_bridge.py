"""Backward-compatible facade for the modular `hnuhound.ffi` package.

The cross-language FFI analysis implementation has been decomposed into `hnuhound/ffi/`:
- `hnuhound/ffi/models.py`
- `hnuhound/ffi/parsers.py`
- `hnuhound/ffi/native_sinks.py`
- `hnuhound/ffi/verifiers.py`
- `hnuhound/ffi/linker.py`
"""

from __future__ import annotations

from .ffi import (
    FFIEndpointSummary,
    FFIParamSpec,
    NativeFuncRecord,
    NativeSinkEffect,
    analyze_cross_language_ffi,
    decode_jni_overload_param_types,
    parse_cpython_arg_format,
)

__all__ = [
    "FFIEndpointSummary",
    "FFIParamSpec",
    "NativeFuncRecord",
    "NativeSinkEffect",
    "analyze_cross_language_ffi",
    "decode_jni_overload_param_types",
    "parse_cpython_arg_format",
]
