"""Cross-Language FFI Symbol Summaries, Taint Propagation & Z3/Algebraic Bounds Bridging.

Implements Step 3 of the Hnuhound Polyglot Static Analysis Architecture Evolution:
1. Unified FFI Registration & Caller/Import Linker across three native FFI runtimes:
   - Python C-Extension (`pyext://`): `PyMethodDef`, `PyModuleDef` / `PyInit_<mod>`,
     `PyArg_ParseTuple` / `PyArg_ParseTupleAndKeywords` format descriptors (`s#`, `y*`, `i`, ...),
     `PyBytes_AsStringAndSize`, `ctypes.CDLL` / `cffi`, and Python `from ... import ... as alias`
     + transitive re-export resolution.
   - Node-API / N-API & `node-addon-api` (`napi://`): `napi_property_descriptor`,
     `DECLARE_NAPI_METHOD`, imperative `napi_create_function` + `napi_set_named_property`,
     C++ `exports.Set(..., Napi::Function::New(...))`, `Napi::ObjectWrap::DefineClass`
     (`InstanceMethod` / `StaticMethod`), intra-C++ `Napi::CallbackInfo` helper forwarding,
     and `napi_get_cb_info` / `napi_get_value_string_utf16` / `napi_get_buffer_info` / `info[i]`.
   - Java/Kotlin JNI (`jni://`): multi-line / `@Override` / `throws` `native` & `external fun`
     declarations, overloaded `Java_<pkg>_<Cls>_<meth>__<JNI_Sig>` descriptor matching,
     `RegisterNatives`, and Java interface implementation dispatch (`SnappyApi` -> `SnappyNative`).
2. Bidirectional FFI Native Summaries & Formal Bounds Verification (Z3 SMT + Zero-Dep Parity):
   - Injects C/C++ native parameter-to-sink & return-taint summaries (with numeric-narrowing
     disproof for integer format specifiers) into Python & JS/TS multi-hop IR/SSA.
   - Verifies cross-boundary buffer/integer obligations via Z3 BitVector/LIA (with an exact
     algebraic fallback when `z3-solver` is disabled):
       * `smt_ffi_buffer_bounds`: dynamic-length FFI buffer (`s#`, `y*`, `napi_get_buffer_info`)
         dereferenced at fixed multi-byte width (`((uint32_t*)mask)[0]`) or copied into fixed
         buffer without dominating C (`if (len != 4) return`, `while (len >= 8)`) or host-caller
         length preconditions (`if len(mask) != 4: raise`).
       * `smt_napi_utf16_unit_overflow`: multi-byte element buffer (`char16_t buf[N]` in source
         or companion `.h`/`.hpp` header) passed to code-unit-counted API
         (`napi_get_value_string_utf16`, `wcsncpy`, `swprintf`, `wmemcpy`) with byte `sizeof(buf)`
         capacity (`unit_cap * elem_stride > byte_capacity`).
       * `smt_jni_arg_int_overflow`: Java 32-bit signed `int` array-length scaling `arr.length * K`
         passed to JNI (`jint` -> `(size_t)`) without dominating overflow guard.
       * `smt_jni_truncated_array_alloc`: Java integer-division truncated primitive array
         allocation `new T[byteLen / K]` passed to an undivided C++ JNI byte writer without
         dominating `byteLen % K == 0` alignment guard.
       * `caller_guarded_jni_bounds`: discharges intra-C JNI `memcpy` findings when all Java
         callers dominate the JNI invocation with verified `(offset, length, size)` range guards.
"""

from __future__ import annotations

import ast
import hashlib
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .cpp_parser import CPP_FUNC_DEF_RE, CPP_KEYWORDS
from .java_parser import find_matching_brace_c_style, offset_to_line
from .models import SurfaceNode
from .python_parser import _heal_python_source

try:
    import z3 as _z3  # type: ignore[import-not-found]
except Exception:  # pragma: no cover
    _z3 = None


def _z3_enabled(use_smt: bool = True) -> bool:
    if not use_smt or _z3 is None:
        return False
    if os.environ.get("HNUHOUND_NO_Z3", "").strip().lower() in {"1", "true", "yes"}:
        return False
    if os.environ.get("HNUHOUND_DISABLE_Z3", "").strip().lower() in {"1", "true", "yes"}:
        return False
    return True


# ---------------------------------------------------------------------------
# Comment Stripping & Lexical Helpers
# ---------------------------------------------------------------------------

_C_COMMENT_STR_RE = re.compile(
    r'//[^\n]*|/\*[\s\S]*?\*/|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'',
    re.MULTILINE,
)


def _strip_c_comments_keep_lines(text: str) -> str:
    def _repl(m: re.Match[str]) -> str:
        s = m.group(0)
        if s.startswith("//") or s.startswith("/*"):
            return "\n" * s.count("\n")
        return s

    return _C_COMMENT_STR_RE.sub(_repl, text)


def _split_top_level_args(arg_str: str) -> list[str]:
    parts: list[str] = []
    cur: list[str] = []
    depth = 0
    in_q = ""
    esc = False
    for ch in arg_str:
        if in_q:
            cur.append(ch)
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == in_q:
                in_q = ""
            continue
        if ch in ('"', "'"):
            in_q = ch
            cur.append(ch)
        elif ch in "([{<":
            # Avoid treating `<` comparison as generic bracket unless paired nicely; limit to `([{`
            if ch in "([{":
                depth += 1
            cur.append(ch)
        elif ch in ")]}":
            depth = max(0, depth - 1)
            cur.append(ch)
        elif ch == "," and depth == 0:
            parts.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    tail = "".join(cur).strip()
    if tail:
        parts.append(tail)
    return parts


def _extract_call_args_at(text: str, open_paren_idx: int) -> tuple[list[str], int] | None:
    if open_paren_idx < 0 or open_paren_idx >= len(text) or text[open_paren_idx] != "(":
        return None
    depth = 0
    in_q = ""
    esc = False
    for i in range(open_paren_idx, min(len(text), open_paren_idx + 4000)):
        ch = text[i]
        if in_q:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == in_q:
                in_q = ""
            continue
        if ch in ('"', "'"):
            in_q = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                inner = text[open_paren_idx + 1 : i]
                return _split_top_level_args(inner), i
    return None


def _clean_c_out_var(raw_arg: str) -> str:
    """Extract target C identifier from `&mask`, `(void **)&source`, `&pybuf`, etc."""
    s = re.sub(r"^\s*(?:\([^()]+\)\s*)+", "", raw_arg.strip())
    s = s.lstrip("&* \t")
    m = re.match(r"^([A-Za-z_]\w*)$", s)
    return m.group(1) if m else ""


# ---------------------------------------------------------------------------
# Data Structures
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class FFIParamSpec:
    host_arg_idx: int
    kind: str  # "buffer_with_len" | "py_buffer" | "cstring" | "utf16_buf" | "numeric" | "py_object"
    c_ptr_var: str = ""
    c_len_var: str = ""
    numeric_narrowed: bool = False
    unsigned: bool = False
    unit_stride: int = 1
    cap_expr: str = ""


@dataclass(slots=True)
class NativeFuncRecord:
    symbol: str
    class_name: str
    method_name: str
    rel_path: str
    language: str
    start_line: int
    end_line: int
    params: list[tuple[str, str]]
    body: str
    clean_body: str


@dataclass(slots=True)
class NativeSinkEffect:
    host_arg_idx: int
    sink_kind: str
    sink_signal: str
    required_guard: str
    sink_api: str
    sink_line: int
    native_func: NativeFuncRecord


@dataclass(slots=True)
class FFIEndpointSummary:
    uri: str
    protocol: str  # "pyext" | "napi" | "jni"
    module_or_class: str
    exported_name: str
    native_func: NativeFuncRecord
    param_specs: list[FFIParamSpec] = field(default_factory=list)
    sink_effects: list[NativeSinkEffect] = field(default_factory=list)
    param_to_return: set[int] = field(default_factory=set)
    divides_len_by_typesize: bool = False


# ---------------------------------------------------------------------------
# 1. CPython `PyArg_ParseTuple` Format Descriptor Parser
# ---------------------------------------------------------------------------

_PY_MODULEDEF_RE = re.compile(
    r"\bstruct\s+PyModuleDef\s+[A-Za-z_]\w*\s*=\s*\{\s*PyModuleDef_HEAD_INIT\s*,\s*\"([A-Za-z_]\w*)\""
    r"(?:\s*,\s*[^,{}]+){2}\s*,\s*([A-Za-z_]\w*)",
    re.DOTALL,
)
_PY_INIT_MOD_RE = re.compile(r"\bPyInit_([A-Za-z_]\w*)\s*\(")
_PY_METHODDEF_TABLE_RE = re.compile(
    r"\bPyMethodDef\s+([A-Za-z_]\w*)\s*\[\s*\]\s*=\s*\{([\s\S]*?)\}\s*;"
)
_PY_METHODDEF_ENTRY_RE = re.compile(
    r'\{\s*"([A-Za-z_]\w*)"\s*,\s*(?:\(\s*[A-Za-z_][\w\s*()]*\)\s*)*&?([A-Za-z_]\w*)\s*,\s*([A-Z0-9_|\s]+)\s*,'
)
_PY_ARG_PARSE_CALL_RE = re.compile(
    r"\b(PyArg_ParseTupleAndKeywords|PyArg_ParseTuple)\s*\("
)
_PY_BYTES_AS_STR_SIZE_RE = re.compile(
    r"\bPyBytes_AsStringAndSize\s*\(\s*([A-Za-z_]\w*)\s*,\s*&\s*([A-Za-z_]\w*)\s*,\s*&\s*([A-Za-z_]\w*)\s*\)"
)
_PY_UNICODE_UTF8_SIZE_RE = re.compile(
    r"\b([A-Za-z_]\w*)\s*=\s*PyUnicode_AsUTF8AndSize\s*\(\s*([A-Za-z_]\w*)\s*,\s*&\s*([A-Za-z_]\w*)\s*\)"
)


def parse_cpython_arg_format(fmt: str, c_out_args: list[str]) -> list[FFIParamSpec]:
    """Parse a CPython `PyArg_ParseTuple*` format string and align it with C output pointer args."""
    core_fmt = fmt
    for stop_ch in (":", ";"):
        if stop_ch in core_fmt:
            core_fmt = core_fmt.split(stop_ch, 1)[0]

    specs: list[FFIParamSpec] = []
    i = 0
    n = len(core_fmt)
    c_idx = 0
    py_idx = 0
    tuple_depth = 0

    def _next_c_var() -> str:
        nonlocal c_idx
        if c_idx >= len(c_out_args):
            return ""
        raw = c_out_args[c_idx]
        c_idx += 1
        return _clean_c_out_var(raw)

    while i < n:
        ch = core_fmt[i]
        if ch in " \t\r\n|$":
            i += 1
            continue
        if ch == "(":
            tuple_depth += 1
            i += 1
            continue
        if ch == ")":
            if tuple_depth > 0:
                tuple_depth -= 1
                if tuple_depth == 0:
                    py_idx += 1
            i += 1
            continue

        cur_py = py_idx
        # 3-char units: `es#`, `et#`
        if i + 2 < n and core_fmt[i : i + 3] in {"es#", "et#"}:
            _ = _next_c_var()  # encoding
            ptr_v = _next_c_var()
            len_v = _next_c_var()
            specs.append(FFIParamSpec(host_arg_idx=cur_py, kind="buffer_with_len", c_ptr_var=ptr_v, c_len_var=len_v))
            i += 3
        # 2-char units: `es`, `et`
        elif i + 1 < n and core_fmt[i : i + 2] in {"es", "et"}:
            _ = _next_c_var()  # encoding
            ptr_v = _next_c_var()
            specs.append(FFIParamSpec(host_arg_idx=cur_py, kind="cstring", c_ptr_var=ptr_v))
            i += 2
        # 2-char pointer+length units: `s#`, `z#`, `y#`, `u#`, `Z#`, `w#`
        elif i + 1 < n and core_fmt[i + 1] == "#" and ch in "szyuZw":
            ptr_v = _next_c_var()
            len_v = _next_c_var()
            stride = 2 if ch in {"u", "Z"} else 1
            specs.append(
                FFIParamSpec(
                    host_arg_idx=cur_py,
                    kind="buffer_with_len",
                    c_ptr_var=ptr_v,
                    c_len_var=len_v,
                    unit_stride=stride,
                )
            )
            i += 2
        # 2-char Py_buffer units: `s*`, `z*`, `y*`, `w*`
        elif i + 1 < n and core_fmt[i + 1] == "*" and ch in "szyw":
            pbuf_v = _next_c_var()
            specs.append(
                FFIParamSpec(
                    host_arg_idx=cur_py,
                    kind="py_buffer",
                    c_ptr_var=f"{pbuf_v}.buf" if pbuf_v else "",
                    c_len_var=f"{pbuf_v}.len" if pbuf_v else "",
                )
            )
            i += 2
        # 2-char object+type/converter units: `O!`, `O&`
        elif i + 1 < n and core_fmt[i : i + 2] in {"O!", "O&"}:
            _ = _next_c_var()  # type or converter fn
            obj_v = _next_c_var()
            specs.append(FFIParamSpec(host_arg_idx=cur_py, kind="py_object", c_ptr_var=obj_v))
            i += 2
        # 1-char string units
        elif ch in "szyuZU":
            ptr_v = _next_c_var()
            specs.append(FFIParamSpec(host_arg_idx=cur_py, kind="cstring", c_ptr_var=ptr_v))
            i += 1
        # 1-char numeric / boolean units
        elif ch in "bBhHiIlkLKnfdDp":
            num_v = _next_c_var()
            specs.append(
                FFIParamSpec(
                    host_arg_idx=cur_py,
                    kind="numeric",
                    c_ptr_var=num_v,
                    numeric_narrowed=True,
                    unsigned=(ch in "BHIkK"),
                )
            )
            i += 1
        elif ch in "cC":
            ch_v = _next_c_var()
            specs.append(FFIParamSpec(host_arg_idx=cur_py, kind="numeric", c_ptr_var=ch_v, numeric_narrowed=True))
            i += 1
        elif ch in "OSY":
            obj_v = _next_c_var()
            specs.append(FFIParamSpec(host_arg_idx=cur_py, kind="py_object", c_ptr_var=obj_v))
            i += 1
        else:
            i += 1
            continue

        if tuple_depth == 0:
            py_idx += 1

    return specs


# ---------------------------------------------------------------------------
# 2. Node-API / N-API & `node-addon-api` Registration and Marshalling Parser
# ---------------------------------------------------------------------------

_NAPI_PROP_DESC_RE = re.compile(
    r'\{\s*"([A-Za-z_$][\w$]*)"\s*,\s*(?:NULL|nullptr|0)\s*,\s*&?([A-Za-z_][\w:]*)'
    r'|\bDECLARE_NAPI_METHOD\s*\(\s*"([A-Za-z_$][\w$]*)"\s*,\s*&?([A-Za-z_][\w:]*)\s*\)'
)
_NAPI_CREATE_FN_RE = re.compile(
    r"\bnapi_create_function\s*\(\s*[^,]+,\s*[^,]+,\s*[^,]+,\s*&?([A-Za-z_][\w:]*)\s*,\s*[^,]+,\s*&\s*([A-Za-z_]\w*)\s*\)"
)
_NAPI_SET_NAMED_PROP_RE = re.compile(
    r'\bnapi_set_named_property\s*\(\s*[^,]+,\s*[^,]+,\s*"([A-Za-z_$][\w$]*)"\s*,\s*([A-Za-z_]\w*)\s*\)'
)
_NAPI_CPP_EXPORTS_SET_RE = re.compile(
    r'\bexports\s*(?:\.\s*Set\s*\(\s*(?:Napi::String::New\s*\(\s*[^,]+,\s*)?"([A-Za-z_$][\w$]*)"\s*\)?\s*,'
    r'|\[\s*"([A-Za-z_$][\w$]*)"\s*\]\s*=)\s*'
    r'Napi::Function::New(?:\s*<\s*&?([A-Za-z_][\w:]*)\s*>)?\s*\(\s*[^,)]+(?:\s*,\s*&?([A-Za-z_][\w:]*))?'
)
_NAPI_DEFINE_CLASS_HDR_RE = re.compile(
    r'\bDefineClass\s*\(\s*[^,]+,\s*"([A-Za-z_$][\w$]*)"\s*,\s*\{'
)
_NAPI_CLASS_METHOD_RE = re.compile(
    r'\b(?:InstanceMethod|StaticMethod)\s*(?:<\s*&?([A-Za-z_]\w*)::([A-Za-z_]\w*)\s*>\s*\(\s*"([A-Za-z_$][\w$]*)"'
    r'|\(\s*"([A-Za-z_$][\w$]*)"\s*,\s*&\s*([A-Za-z_]\w*)::([A-Za-z_]\w*))'
)


def _extract_napi_param_specs(clean_body: str) -> list[FFIParamSpec]:
    specs: list[FFIParamSpec] = []
    # Track C N-API `napi_get_cb_info(env, info, &argc, argv, ...)`
    argv_names: set[str] = {"argv", "args"}
    for m_cb in re.finditer(
        r"\bnapi_get_cb_info\s*\(\s*[^,]+,\s*[^,]+,\s*[^,]+,\s*([A-Za-z_]\w*)",
        clean_body,
    ):
        argv_names.add(m_cb.group(1))

    argv_pat = "|".join(re.escape(a) for a in sorted(argv_names))

    # Map intermediate local `Napi::String str; info[0].ToString().UnwrapTo(&str)` or `napi_value s = argv[i]`
    val_var_to_idx: dict[str, int] = {}
    for m_unw in re.finditer(
        r"\binfo\s*\[\s*(\d+)\s*\][^\n;]{0,80}?UnwrapTo\s*\(\s*&\s*([A-Za-z_]\w*)\s*\)",
        clean_body,
    ):
        val_var_to_idx[m_unw.group(2)] = int(m_unw.group(1))
    for m_va in re.finditer(
        rf"\b([A-Za-z_]\w*)\s*=\s*(?:(?:{argv_pat}|info)\s*\[\s*(\d+)\s*\])",
        clean_body,
    ):
        val_var_to_idx[m_va.group(1)] = int(m_va.group(2))

    def _resolve_arg_idx(expr: str) -> int | None:
        e = expr.strip()
        m_arr = re.search(rf"\b(?:{argv_pat}|info)\s*\[\s*(\d+)\s*\]", e)
        if m_arr:
            return int(m_arr.group(1))
        m_id = re.match(r"^([A-Za-z_]\w*)", e)
        if m_id and m_id.group(1) in val_var_to_idx:
            return val_var_to_idx[m_id.group(1)]
        return None

    # 1. `napi_get_value_string_utf8 / latin1 / utf16(env, val, buf, bufsize, &result)`
    for m_s in re.finditer(
        r"\b(napi_get_value_string_(?:utf8|latin1|utf16))\s*\(",
        clean_body,
    ):
        api_name = m_s.group(1)
        parsed = _extract_call_args_at(clean_body, m_s.end() - 1)
        if parsed is None:
            continue
        cargs, _ = parsed
        if len(cargs) < 5:
            continue
        aidx = _resolve_arg_idx(cargs[1])
        if aidx is None:
            aidx = 0
        buf_v = _clean_c_out_var(cargs[2]) or cargs[2].strip()
        cap_e = cargs[3].strip()
        len_v = _clean_c_out_var(cargs[4])
        is_u16 = api_name.endswith("utf16")
        specs.append(
            FFIParamSpec(
                host_arg_idx=aidx,
                kind="utf16_buf" if is_u16 else "cstring",
                c_ptr_var=buf_v,
                c_len_var=len_v,
                unit_stride=2 if is_u16 else 1,
                cap_expr=cap_e,
            )
        )

    # 2. `napi_get_buffer_info(env, val, (void**)&ptr, &len)` & `napi_get_typedarray_info`
    for m_b in re.finditer(r"\bnapi_get_buffer_info\s*\(", clean_body):
        parsed = _extract_call_args_at(clean_body, m_b.end() - 1)
        if parsed is None:
            continue
        cargs, _ = parsed
        if len(cargs) < 4:
            continue
        aidx = _resolve_arg_idx(cargs[1])
        if aidx is None:
            continue
        ptr_v = _clean_c_out_var(cargs[2])
        len_raw = cargs[3].strip()
        len_v = "" if len_raw in {"NULL", "nullptr", "0"} else _clean_c_out_var(len_raw)
        specs.append(
            FFIParamSpec(
                host_arg_idx=aidx,
                kind="buffer_with_len",
                c_ptr_var=ptr_v,
                c_len_var=len_v,
            )
        )

    # 3. `napi_get_value_int32 / uint32 / int64 / double(env, val, &num)`
    for m_n in re.finditer(
        r"\bnapi_get_value_(int32|uint32|int64|double|bool)\s*\(",
        clean_body,
    ):
        ntype = m_n.group(1)
        parsed = _extract_call_args_at(clean_body, m_n.end() - 1)
        if parsed is None:
            continue
        cargs, _ = parsed
        if len(cargs) < 3:
            continue
        aidx = _resolve_arg_idx(cargs[1])
        if aidx is None:
            continue
        num_v = _clean_c_out_var(cargs[2])
        specs.append(
            FFIParamSpec(
                host_arg_idx=aidx,
                kind="numeric",
                c_ptr_var=num_v,
                numeric_narrowed=True,
                unsigned=(ntype == "uint32"),
            )
        )

    # 4. C++ `node-addon-api`: `std::string s = info[i].As<Napi::String>().Utf8Value()` / `ToString().Utf8Value()`
    for m_cs in re.finditer(
        r"\b([A-Za-z_]\w*)\s*=\s*info\s*\[\s*(\d+)\s*\]\s*\.(?:As\s*<\s*Napi::String\s*>\s*\(\s*\)|ToString\s*\(\s*\))\s*\.\s*(?:Utf8Value|Utf16Value)\s*\(",
        clean_body,
    ):
        specs.append(
            FFIParamSpec(
                host_arg_idx=int(m_cs.group(2)),
                kind="cstring",
                c_ptr_var=m_cs.group(1),
            )
        )

    # 5. C++ `node-addon-api`: `info[i].As<Napi::Number>().Int32Value() / Uint32Value() / Int64Value()`
    for m_cn in re.finditer(
        r"\b([A-Za-z_]\w*)\s*=\s*info\s*\[\s*(\d+)\s*\]\s*\.(?:As\s*<\s*Napi::Number\s*>\s*\(\s*\)|ToNumber\s*\(\s*\))\s*\.\s*(Int32Value|Uint32Value|Int64Value|DoubleValue|FloatValue)\s*\(",
        clean_body,
    ):
        specs.append(
            FFIParamSpec(
                host_arg_idx=int(m_cn.group(2)),
                kind="numeric",
                c_ptr_var=m_cn.group(1),
                numeric_narrowed=True,
                unsigned=(m_cn.group(3) == "Uint32Value"),
            )
        )

    # 6. C++ `node-addon-api`: `auto buf = info[i].As<Napi::Buffer<...>>()`
    for m_cbuf in re.finditer(
        r"\b([A-Za-z_]\w*)\s*=\s*info\s*\[\s*(\d+)\s*\]\s*\.As\s*<\s*Napi::(?:Buffer|TypedArrayOf)\s*<[^>]+>\s*>\s*\(",
        clean_body,
    ):
        bvar = m_cbuf.group(1)
        aidx = int(m_cbuf.group(2))
        ptr_alias = bvar
        len_alias = ""
        m_pa = re.search(rf"\b([A-Za-z_]\w*)\s*=\s*[^;\n]*\b{re.escape(bvar)}\.Data\s*\(\s*\)", clean_body)
        if m_pa:
            ptr_alias = m_pa.group(1)
        m_la = re.search(rf"\b([A-Za-z_]\w*)\s*=\s*[^;\n]*\b{re.escape(bvar)}\.(?:Length|ByteLength)\s*\(\s*\)", clean_body)
        if m_la:
            len_alias = m_la.group(1)
        specs.append(
            FFIParamSpec(
                host_arg_idx=aidx,
                kind="buffer_with_len",
                c_ptr_var=ptr_alias,
                c_len_var=len_alias,
            )
        )

    return specs


# ---------------------------------------------------------------------------
# 3. Java JNI Overload Unmangling & Interface Implementation Helper
# ---------------------------------------------------------------------------

_JAVA_FULL_NATIVE_DECL_RE = re.compile(
    r"(?m)^[ \t]*(?:@[A-Za-z_][\w.]*(?:\([^)\n]{0,120}\))?\s+)*"
    r"(?:(?:public|protected|private|static|final|synchronized)\s+)*"
    r"native\s+[\w$.<>\[\]]+\s+([A-Za-z_$][\w$]*)\s*\(([^;{}]{0,420})\)\s*"
    r"(?:throws\s+[\w$.\s,]+)?\s*;"
)


def decode_jni_overload_param_types(c_name: str) -> list[str] | None:
    """Decode JNI `__<MangledParamSig>` suffix into simplified Java type names."""
    if not c_name.startswith("Java_") or "__" not in c_name[5:]:
        return None
    sig = c_name.split("__", 1)[1]
    out: list[str] = []
    i = 0
    n = len(sig)
    arr_dim = 0
    prim_map = {
        "Z": "boolean",
        "B": "byte",
        "C": "char",
        "S": "short",
        "I": "int",
        "J": "long",
        "F": "float",
        "D": "double",
        "V": "void",
    }
    while i < n:
        if sig.startswith("_3", i):
            arr_dim += 1
            i += 2
            continue
        ch = sig[i]
        if ch in prim_map:
            base = prim_map[ch]
            out.append(base + ("[]" * arr_dim))
            arr_dim = 0
            i += 1
            continue
        if ch == "L":
            end_i = sig.find("_2", i + 1)
            if end_i == -1:
                raw_cls = sig[i + 1 :]
                i = n
            else:
                raw_cls = sig[i + 1 : end_i]
                i = end_i + 2
            cls_norm = raw_cls.replace("_1", "\x01").replace("_", ".").replace("\x01", "_")
            short_cls = cls_norm.rsplit(".", 1)[-1]
            out.append(short_cls + ("[]" * arr_dim))
            arr_dim = 0
            continue
        i += 1
    return out


# ---------------------------------------------------------------------------
# 4. C/C++ Native Body Extractor, Taint-to-Sink Summarizer & Bounds Verifier
# ---------------------------------------------------------------------------

_C_CMD_SINK_RE = re.compile(r"\b(system|popen|execv|execve|execvp|execl|execlp)\s*\(")
_C_PATH_SINK_RE = re.compile(r"\b(fopen|open|openat|unlink|chmod|chown|rename|dlopen)\s*\(")
_C_SQL_SINK_RE = re.compile(r"\b(sqlite3_exec|sqlite3_prepare(?:_v2|_v3)?|mysql_query)\s*\(")
_C_UNBOUNDED_COPY_RE = re.compile(r"\b(strcpy|strcat|sprintf|vsprintf)\s*\(")
_C_PATH_GUARD_RE = re.compile(r"\b(?:realpath|PathToRealPath|CanonicalizePath)\s*\(|strstr\s*\([^)]*\"\.\.\"")
_C_TYPED_ARRAY_DECL_RE = re.compile(
    r"\b(?:constexpr\s+|static\s+|const\s+)*"
    r"(char16_t|uint16_t|int16_t|wchar_t|char32_t|uint32_t|int32_t|uint64_t|int64_t|char|uint8_t|int8_t|unsigned\s+char)\s+"
    r"([A-Za-z_]\w*)\s*\[\s*([A-Za-z_]\w*|0x[0-9a-fA-F]+|\d+)\s*\]\s*;"
)
_C_CONST_INT_DECL_RE = re.compile(
    r"\b(?:constexpr|const|static)\s+(?:static\s+|constexpr\s+|const\s+)*"
    r"(?:size_t|int|unsigned(?:\s+int)?|uint32_t|uint64_t|int32_t|int64_t)\s+"
    r"([A-Za-z_]\w*)\s*=\s*(0x[0-9a-fA-F]+|\d+)\s*;"
    r"|^[ \t]*#[ \t]*define[ \t]+([A-Za-z_]\w*)[ \t]+\(?\s*(0x[0-9a-fA-F]+|\d+)\s*\)?[ \t]*$",
    re.MULTILINE,
)
_C_TYPED_PTR_DEREF_RE = re.compile(
    r"\(\s*\(\s*(?:const\s+)?(uint64_t|int64_t|uint32_t|int32_t|uint16_t|int16_t|unsigned\s+int|unsigned\s+long(?:\s+long)?)\s*\*\s*\)\s*([A-Za-z_]\w*)\s*\)\s*\[\s*(\d+)\s*\]"
    r"|\*\s*\(\s*\(\s*(?:const\s+)?(uint64_t|int64_t|uint32_t|int32_t|uint16_t|int16_t)\s*\*\s*\)\s*([A-Za-z_]\w*)\s*\)"
)
_C_CODE_UNIT_WRITE_API_RE = re.compile(
    r"\b(napi_get_value_string_utf16|wcsncpy|wmemcpy|swprintf)\s*\("
)

_ELEM_TYPE_STRIDE: dict[str, int] = {
    "char": 1,
    "unsigned char": 1,
    "uint8_t": 1,
    "int8_t": 1,
    "char16_t": 2,
    "uint16_t": 2,
    "int16_t": 2,
    "wchar_t": 2,
    "char32_t": 4,
    "uint32_t": 4,
    "int32_t": 4,
    "unsigned int": 4,
    "uint64_t": 8,
    "int64_t": 8,
    "unsigned long": 8,
    "unsigned long long": 8,
}


_MULTILINE_C_FUNC_RE = re.compile(
    r"(?m)^[ \t]*(?:(?:static|inline|virtual|constexpr|extern|explicit|friend|JNIEXPORT|PyMODINIT_FUNC|__inline__|__forceinline|__noreturn|__hidden)\s+|"
    r"(?:__attribute__\s*\(\([^)]*\)\)|__declspec\s*\([^)]*\))\s+)*"
    r"(?:[A-Z_][A-Z0-9_]{2,}\s+)?[\w:<>&*,][ \t\w:<>&*,]{0,96}?(?:\s+|\*\s*)"
    r"(?:(?:JNICALL|__fastcall|__cdecl|__stdcall|__thiscall|__usercall)\s+)?"
    r"((?:[A-Za-z_]\w*(?:<[^<>;{}\r\n]{1,80}>)?::)*~?[A-Za-z_]\w*)\s*"
    r"\(([^;{}]{0,600})\)\s*(?:const\s*)?(?:override\s*)?(?:final\s*)?"
    r"(?:noexcept(?:\([^)]*\))?\s*)?\{"
)


def _extract_c_functions(raw_text: str, rel_path: str) -> list[NativeFuncRecord]:
    clean = _strip_c_comments_keep_lines(raw_text)
    lang = "c" if Path(rel_path).suffix.lower() == ".c" else "cpp"
    stem = Path(rel_path).stem
    out: list[NativeFuncRecord] = []
    seen_spans: set[tuple[int, int]] = set()
    for pat_c in (CPP_FUNC_DEF_RE, _MULTILINE_C_FUNC_RE):
      for m in pat_c.finditer(clean):
        raw_sym = m.group(1).strip()
        bare = raw_sym.rsplit("::", 1)[-1].lstrip("~")
        if bare in CPP_KEYWORDS:
            continue
        ob = m.end() - 1
        cb = find_matching_brace_c_style(clean, ob)
        if cb == -1:
            continue
        sline = offset_to_line(clean, m.start())
        eline = offset_to_line(clean, cb)
        if (sline, eline) in seen_spans:
            continue
        seen_spans.add((sline, eline))
        if "::" in raw_sym:
            cls_n, meth_n = raw_sym.rsplit("::", 1)
        else:
            cls_n, meth_n = stem, raw_sym
        params: list[tuple[str, str]] = []
        for seg in _split_top_level_args(m.group(2)):
            seg_c = seg.split("=", 1)[0].strip()
            if not seg_c or seg_c == "void":
                continue
            toks = seg_c.replace("*", " * ").replace("&", " & ").split()
            if len(toks) >= 2 and re.match(r"^[A-Za-z_]\w*$", toks[-1]):
                params.append((" ".join(toks[:-1]), toks[-1]))
        out.append(
            NativeFuncRecord(
                symbol=f"{cls_n}::{meth_n}" if cls_n else meth_n,
                class_name=cls_n,
                method_name=meth_n,
                rel_path=rel_path,
                language=lang,
                start_line=sline,
                end_line=eline,
                params=params,
                body=raw_text[m.start() : cb + 1],
                clean_body=clean[m.start() : cb + 1],
            )
        )
    return out


def _summarize_native_taint_sinks(
    fn: NativeFuncRecord,
    param_specs: list[FFIParamSpec],
    c_funcs_by_name: dict[str, NativeFuncRecord],
) -> tuple[list[NativeSinkEffect], set[int]]:
    """Trace non-narrowed FFI pointer/string parameters to C/C++ command/path/SQL/copy sinks (up to 2 C hops)."""
    effects: list[NativeSinkEffect] = []
    param_to_ret: set[int] = set()

    var_to_host: dict[str, int] = {}
    for sp in param_specs:
        if sp.numeric_narrowed:
            continue
        if sp.c_ptr_var:
            base_v = sp.c_ptr_var.split(".", 1)[0]
            var_to_host[sp.c_ptr_var] = sp.host_arg_idx
            var_to_host[base_v] = sp.host_arg_idx

    if not var_to_host:
        return effects, param_to_ret

    # Propagate simple 1-step local C aliases (`const char *cmd = raw_str;` / `p = buf.c_str()`)
    for m_al in re.finditer(r"\b([A-Za-z_]\w*)\s*=\s*([^;\n]{1,120});", fn.clean_body):
        lhs = m_al.group(1)
        rhs = m_al.group(2)
        if lhs in CPP_KEYWORDS:
            continue
        for tv, hidx in list(var_to_host.items()):
            if re.search(rf"\b{re.escape(tv)}\b", rhs):
                var_to_host.setdefault(lhs, hidx)

    has_path_guard = bool(_C_PATH_GUARD_RE.search(fn.clean_body))

    def _scan_body_for_sinks(rec: NativeFuncRecord, vmap: dict[str, int]) -> None:
        b_idx = rec.clean_body.find("{")
        body_only = rec.clean_body[b_idx + 1 :] if b_idx != -1 else rec.clean_body
        base_line = rec.start_line + (rec.clean_body[: b_idx + 1].count("\n") if b_idx != -1 else 0)

        def _check_pat(pat: re.Pattern[str], skind: str, ssig: str, rguard: str, arg_pos: int = 0) -> None:
            if rguard == "path" and has_path_guard:
                return
            for ms in pat.finditer(body_only):
                api = ms.group(1)
                parsed = _extract_call_args_at(body_only, ms.end() - 1)
                if parsed is None:
                    continue
                cargs, _ = parsed
                if arg_pos >= len(cargs):
                    continue
                target_arg = cargs[arg_pos]
                for tv, hidx in vmap.items():
                    if re.search(rf"\b{re.escape(tv)}\b", target_arg):
                        ln = base_line + body_only[: ms.start()].count("\n")
                        effects.append(
                            NativeSinkEffect(
                                host_arg_idx=hidx,
                                sink_kind=skind,
                                sink_signal=ssig,
                                required_guard=rguard,
                                sink_api=api,
                                sink_line=ln,
                                native_func=rec,
                            )
                        )

        _check_pat(_C_CMD_SINK_RE, "command_exec", "command_process", "escape", 0)
        _check_pat(_C_PATH_SINK_RE, "path_file_io", "file_path_toctou", "path", 0)
        _check_pat(_C_SQL_SINK_RE, "sql_raw", "sql_query", "escape", 0)

        # Unbounded string copy into fixed local buffer `char dst[N]; strcpy(dst, tainted)`
        fixed_bufs: dict[str, int] = {}
        for mb in _C_TYPED_ARRAY_DECL_RE.finditer(body_only):
            if _ELEM_TYPE_STRIDE.get(re.sub(r"\s+", " ", mb.group(1)), 1) == 1 and mb.group(3).isdigit():
                fixed_bufs[mb.group(2)] = int(mb.group(3))
        if fixed_bufs:
            for mc in _C_UNBOUNDED_COPY_RE.finditer(body_only):
                api = mc.group(1)
                parsed = _extract_call_args_at(body_only, mc.end() - 1)
                if parsed is None:
                    continue
                cargs, _ = parsed
                if len(cargs) < 2:
                    continue
                dst_v = cargs[0].strip()
                cap_n = fixed_bufs.get(dst_v)
                if cap_n is None:
                    continue
                src_expr = ",".join(cargs[1:])
                for tv, hidx in vmap.items():
                    if re.search(rf"\b{re.escape(tv)}\b", src_expr):
                        # Check if strlen / len is bounded against cap_n
                        if re.search(rf"\b(?:strlen\s*\(\s*{re.escape(tv)}\s*\)|\w*len\w*)\s*(?:<|<=|>|>=)\s*{cap_n}\b", body_only[: mc.start()]):
                            continue
                        ln = base_line + body_only[: mc.start()].count("\n")
                        effects.append(
                            NativeSinkEffect(
                                host_arg_idx=hidx,
                                sink_kind="mem_copy_unbounded_src",
                                sink_signal="unsafe_mem_copy",
                                required_guard="escape",
                                sink_api=api,
                                sink_line=ln,
                                native_func=rec,
                            )
                        )

    _scan_body_for_sinks(fn, var_to_host)

    # 1-hop intra-C/C++ helper call propagation (`run_helper(cmd)` -> `system(p)`)
    b_idx0 = fn.clean_body.find("{")
    body0 = fn.clean_body[b_idx0 + 1 :] if b_idx0 != -1 else fn.clean_body
    for m_call in re.finditer(r"\b([A-Za-z_]\w*)\s*\(", body0):
        cname = m_call.group(1)
        if cname in CPP_KEYWORDS or cname == fn.method_name or cname not in c_funcs_by_name:
            continue
        callee = c_funcs_by_name[cname]
        parsed = _extract_call_args_at(body0, m_call.end() - 1)
        if parsed is None:
            continue
        cargs, _ = parsed
        sub_vmap: dict[str, int] = {}
        for idx_a, ca in enumerate(cargs):
            if idx_a >= len(callee.params):
                break
            _, formal_p = callee.params[idx_a]
            for tv, hidx in var_to_host.items():
                if re.search(rf"\b{re.escape(tv)}\b", ca):
                    sub_vmap[formal_p] = hidx
        if sub_vmap:
            _scan_body_for_sinks(callee, sub_vmap)

    for m_ret in re.finditer(r"\breturn\s+([^;\n]+);", body0):
        rexpr = m_ret.group(1)
        for tv, hidx in var_to_host.items():
            if re.search(rf"\b{re.escape(tv)}\b", rexpr):
                param_to_ret.add(hidx)

    return effects, param_to_ret


# ---------------------------------------------------------------------------
# 5. Formal Z3 / Algebraic FFI Bounds & Overflow Verifiers
# ---------------------------------------------------------------------------


def _extract_open_enclosing_conditions(prefix_code: str) -> list[str]:
    """Return conditions of `if (COND) {` and `while (COND) {` blocks still open at the end of `prefix_code`."""
    pos_to_cond: dict[int, str] = {}
    for m in re.finditer(r"\b(?:if|while)\s*\(", prefix_code):
        parsed = _extract_call_args_at(prefix_code, m.end() - 1)
        if parsed is None:
            continue
        _, close_p = parsed
        cond_s = prefix_code[m.end() : close_p].strip()
        rest = prefix_code[close_p + 1 :]
        m_b = re.match(r"^\s*\{", rest)
        if m_b:
            brace_idx = close_p + 1 + m_b.end() - 1
            pos_to_cond[brace_idx] = cond_s

    stack: list[str | None] = []
    for idx, ch in enumerate(prefix_code):
        if ch == "{":
            stack.append(pos_to_cond.get(idx))
        elif ch == "}":
            if stack:
                stack.pop()
    return [c for c in stack if c]


def _extract_early_exit_conditions(prefix_code: str) -> list[str]:
    out: list[str] = []
    pat = re.compile(
        r"\bif\s*\(\s*((?:[^()\n]|\((?:[^()\n]|\([^()\n]*\))*\)){1,200})\s*\)\s*"
        r"(?:\{[^{}]{0,280}?(?:return\b|goto\b|throw\b|abort\s*\(|exit\s*\()|[^{};\n]{0,120}?(?:return\b|goto\b|throw\b))",
        re.MULTILINE | re.DOTALL,
    )
    for m in pat.finditer(prefix_code):
        out.append(m.group(1).strip())
    return out


def _verify_min_length_obligation(
    len_var: str,
    req_bytes: int,
    c_prefix: str,
    caller_min_lens: list[int | None],
    *,
    use_smt: bool = True,
) -> tuple[str, dict[str, Any]]:
    """Prove or refute `0 <= len_var < req_bytes` under C guards + host caller length bounds."""
    early_exits = _extract_early_exit_conditions(c_prefix)
    open_conds = _extract_open_enclosing_conditions(c_prefix)

    # Extract linear comparisons on `len_var` (`len_var OP K`)
    cmp_re = re.compile(rf"^\s*{re.escape(len_var)}\s*(==|!=|<|<=|>|>=)\s*(\d+)\s*$")

    # If every known host caller enforces `len >= req_bytes` (or passes a constant >= req_bytes), add caller precondition
    all_callers_bounded = bool(caller_min_lens) and all(
        (ml is not None and ml >= req_bytes) for ml in caller_min_lens
    )
    caller_guaranteed_min = min((ml for ml in caller_min_lens if ml is not None), default=0) if all_callers_bounded else 0

    if _z3_enabled(use_smt):
        lv = _z3.Int(len_var)
        s = _z3.Solver()
        s.set("timeout", 120)
        s.add(lv >= 0)
        if all_callers_bounded and caller_guaranteed_min > 0:
            s.add(lv >= caller_guaranteed_min)

        for ec in early_exits:
            for part in ([p.strip() for p in ec.split("||")] if ("||" in ec and "&&" not in ec) else [ec]):
                p_clean = part.strip("() \t")
                mc = cmp_re.match(p_clean)
                if mc:
                    op, kval = mc.group(1), int(mc.group(2))
                    if op == "!=":
                        s.add(lv == kval)
                    elif op == "==":
                        s.add(lv != kval)
                    elif op == "<":
                        s.add(lv >= kval)
                    elif op == "<=":
                        s.add(lv > kval)
                    elif op == ">":
                        s.add(lv <= kval)
                    elif op == ">=":
                        s.add(lv < kval)

        for oc in open_conds:
            if "||" not in oc:
                for part in [p.strip("() \t") for p in oc.split("&&")]:
                    mc = cmp_re.match(part)
                    if mc:
                        op, kval = mc.group(1), int(mc.group(2))
                        if op == "==":
                            s.add(lv == kval)
                        elif op == "!=":
                            s.add(lv != kval)
                        elif op == ">=":
                            s.add(lv >= kval)
                        elif op == ">":
                            s.add(lv > kval)
                        elif op == "<=":
                            s.add(lv <= kval)
                        elif op == "<":
                            s.add(lv < kval)

        s.add(lv < req_bytes)
        res = s.check()
        if res == _z3.sat:
            w = int(s.model().eval(lv, model_completion=True).as_long())
            return "VIOLATED", {"result": "SAT", "witness": {len_var: w, "required_bytes": req_bytes}}
        if res == _z3.unsat:
            return "SATISFIED", {"result": "UNSAT", "required_bytes": req_bytes}

    # Exact deterministic Zero-Dep interval/equality solver for `0 <= len_var`
    lo = max(0, caller_guaranteed_min if all_callers_bounded else 0)
    hi = 10**12
    forbidden: set[int] = set()
    for ec in early_exits:
        for part in ([p.strip() for p in ec.split("||")] if ("||" in ec and "&&" not in ec) else [ec]):
            mc = cmp_re.match(part.strip("() \t"))
            if not mc:
                continue
            op, kval = mc.group(1), int(mc.group(2))
            if op == "!=":
                lo = max(lo, kval)
                hi = min(hi, kval)
            elif op == "==":
                forbidden.add(kval)
            elif op == "<":
                lo = max(lo, kval)
            elif op == "<=":
                lo = max(lo, kval + 1)
            elif op == ">":
                hi = min(hi, kval)
            elif op == ">=":
                hi = min(hi, kval - 1)
    for oc in open_conds:
        if "||" not in oc:
            for part in [p.strip("() \t") for p in oc.split("&&")]:
                mc = cmp_re.match(part)
                if not mc:
                    continue
                op, kval = mc.group(1), int(mc.group(2))
                if op == "==":
                    lo = max(lo, kval)
                    hi = min(hi, kval)
                elif op == "!=":
                    forbidden.add(kval)
                elif op == ">=":
                    lo = max(lo, kval)
                elif op == ">":
                    lo = max(lo, kval + 1)
                elif op == "<=":
                    hi = min(hi, kval)
                elif op == "<":
                    hi = min(hi, kval - 1)

    witness_val: int | None = None
    for cand in range(lo, min(hi + 1, req_bytes)):
        if cand not in forbidden:
            witness_val = cand
            break
    if witness_val is not None:
        return "VIOLATED", {"result": "SAT", "witness": {len_var: witness_val, "required_bytes": req_bytes}}
    return "SATISFIED", {"result": "UNSAT", "required_bytes": req_bytes}


def _collect_typed_buffers_and_consts(
    fn: NativeFuncRecord,
    raw_files_by_rel: dict[str, str],
    source_root: Path | None = None,
) -> tuple[dict[str, tuple[int, int]], dict[str, int]]:
    """Return `(buffers[name] -> (elem_cap, elem_stride), int_consts[name] -> val)` from local & companion headers."""
    search_texts: list[str] = []
    rel_p = Path(fn.rel_path)
    # Companion headers (`foo.h`, `foo.hpp`, same stem in `include/` or same dir)
    cand_rels = [
        rel_p.with_suffix(".h").as_posix(),
        rel_p.with_suffix(".hpp").as_posix(),
        (Path("include") / (rel_p.stem + ".h")).as_posix(),
        (Path("include") / (rel_p.stem + ".hpp")).as_posix(),
        fn.rel_path,
    ]
    for r_other in raw_files_by_rel:
        if r_other.endswith((".h", ".hpp")) and Path(r_other).stem == rel_p.stem and r_other not in cand_rels:
            cand_rels.insert(0, r_other)

    for cr in cand_rels:
        if cr in raw_files_by_rel:
            search_texts.append(_strip_c_comments_keep_lines(raw_files_by_rel[cr]))
        elif source_root is not None:
            hp = source_root / cr
            if hp.is_file():
                try:
                    if hp.stat().st_size <= 512_000:
                        htxt = hp.read_text(encoding="utf-8", errors="ignore").replace("\r\n", "\n")
                        raw_files_by_rel[cr] = htxt
                        search_texts.append(_strip_c_comments_keep_lines(htxt))
                except OSError:
                    pass
    search_texts.append(fn.clean_body)

    int_consts: dict[str, int] = {}
    for txt in search_texts:
        for mc in _C_CONST_INT_DECL_RE.finditer(txt):
            cname = mc.group(1) or mc.group(3)
            cval = mc.group(2) or mc.group(4)
            if cname and cval:
                try:
                    int_consts[cname] = int(cval, 0)
                except ValueError:
                    pass

    buffers: dict[str, tuple[int, int]] = {}
    for txt in search_texts:
        for mb in _C_TYPED_ARRAY_DECL_RE.finditer(txt):
             raw_ty = re.sub(r"\s+", " ", mb.group(1).strip())
             bname = mb.group(2)
             cap_tok = mb.group(3).strip()
             stride = _ELEM_TYPE_STRIDE.get(raw_ty, 1)
             elem_cap: int | None = None
             if cap_tok in int_consts:
                 elem_cap = int_consts[cap_tok]
             else:
                 try:
                     elem_cap = int(cap_tok, 0)
                 except ValueError:
                     elem_cap = None
             if elem_cap is not None and elem_cap > 0:
                 buffers[bname] = (elem_cap, stride)

    return buffers, int_consts


def _eval_cap_expr_units(
    cap_expr: str,
    buffers: dict[str, tuple[int, int]],
    int_consts: dict[str, int],
) -> int | None:
    """Evaluate a C capacity expression (`sizeof(buf)`, `sizeof(buf)/sizeof(char16_t)`, `textBufferLength`, literal)."""
    expr = cap_expr.strip()

    def _repl_sizeof(m: re.Match[str]) -> str:
        inner = re.sub(r"\s+", " ", m.group(1).strip())
        if inner in buffers:
            ec, st = buffers[inner]
            return str(ec * st)
        if inner in _ELEM_TYPE_STRIDE:
            return str(_ELEM_TYPE_STRIDE[inner])
        if inner.startswith("*") and inner[1:].strip() in buffers:
            _, st = buffers[inner[1:].strip()]
            return str(st)
        if inner.endswith("[0]"):
            b0 = inner[:-3].strip()
            if b0 in buffers:
                return str(buffers[b0][1])
        return m.group(0)

    expr = re.sub(r"\bsizeof\s*\(\s*([^()]+)\s*\)", _repl_sizeof, expr)
    for k, v in int_consts.items():
        expr = re.sub(rf"\b{re.escape(k)}\b", str(v), expr)
    if not re.fullmatch(r"[\d\s+\-*/()]+", expr):
        return None
    try:
        # Replace `/` with integer division `//`
        py_expr = re.sub(r"/(?!/)", "//", expr)
        val = int(eval(compile(py_expr, "<cap>", "eval"), {"__builtins__": {}}, {}))
        return val if val >= 0 else None
    except Exception:
        return None


def _verify_code_unit_write_bounds(
    fn: NativeFuncRecord,
    raw_files_by_rel: dict[str, str],
    *,
    source_root: Path | None = None,
    use_smt: bool = True,
) -> list[dict[str, Any]]:
    """Verify code-unit-counted buffer write APIs (`napi_get_value_string_utf16`, `wcsncpy`, `wmemcpy`, `swprintf`)."""
    buffers, int_consts = _collect_typed_buffers_and_consts(fn, raw_files_by_rel, source_root=source_root)
    if not buffers:
        return []

    results: list[dict[str, Any]] = []
    b_idx = fn.clean_body.find("{")
    body_only = fn.clean_body[b_idx + 1 :] if b_idx != -1 else fn.clean_body
    base_line = fn.start_line + (fn.clean_body[: b_idx + 1].count("\n") if b_idx != -1 else 0)

    for m in _C_CODE_UNIT_WRITE_API_RE.finditer(body_only):
        api = m.group(1)
        parsed = _extract_call_args_at(body_only, m.end() - 1)
        if parsed is None:
            continue
        cargs, _ = parsed
        if api == "napi_get_value_string_utf16" and len(cargs) >= 4:
            dst_raw, cap_raw = cargs[2].strip(), cargs[3].strip()
            api_unit_stride = 2
        elif api in {"wcsncpy", "wmemcpy"} and len(cargs) >= 3:
            dst_raw, cap_raw = cargs[0].strip(), cargs[2].strip()
            api_unit_stride = 2
        elif api == "swprintf" and len(cargs) >= 3:
            dst_raw, cap_raw = cargs[0].strip(), cargs[1].strip()
            api_unit_stride = 2
        else:
            continue

        dst_name = dst_raw.split("->", 1)[-1].split(".", 1)[-1].strip()
        if dst_name not in buffers:
            continue
        elem_cap, elem_stride = buffers[dst_name]
        byte_capacity = elem_cap * elem_stride
        eff_unit_stride = max(api_unit_stride, elem_stride)
        unit_cap_val = _eval_cap_expr_units(cap_raw, buffers, int_consts)
        if unit_cap_val is None:
            continue

        ln = base_line + body_only[: m.start()].count("\n")
        max_write_bytes = unit_cap_val * eff_unit_stride

        is_sat = False
        if _z3_enabled(use_smt):
            s = _z3.Solver()
            s.set("timeout", 100)
            uc = _z3.Int("unit_cap")
            s.add(uc == unit_cap_val)
            s.add(uc * eff_unit_stride > byte_capacity)
            is_sat = s.check() == _z3.sat
        else:
            is_sat = max_write_bytes > byte_capacity

        if is_sat:
            results.append(
                {
                    "check": "smt_napi_utf16_unit_overflow",
                    "result": "SAT",
                    "verdict": "VIOLATED",
                    "line": ln,
                    "expr": f"{api}(..., {dst_name}, {cap_raw})",
                    "witness": {
                        "unit_cap": unit_cap_val,
                        "unit_stride_bytes": eff_unit_stride,
                        "max_write_bytes": max_write_bytes,
                        "buffer_byte_capacity": byte_capacity,
                    },
                }
            )
        else:
            results.append(
                {
                    "check": "smt_napi_utf16_unit_overflow",
                    "result": "UNSAT",
                    "verdict": "SATISFIED",
                    "line": ln,
                    "expr": f"{api}(..., {dst_name}, {cap_raw})",
                }
            )
    return results


# ---------------------------------------------------------------------------
# 6. Python & JS Caller Length Precondition Extractors
# ---------------------------------------------------------------------------


def _extract_python_caller_min_len(func_ast: ast.AST, call_lineno: int, arg_expr: ast.AST) -> int | None:
    """Return guaranteed minimum byte length of `arg_expr` at `call_lineno` inside `func_ast`, or None."""
    if isinstance(arg_expr, ast.Constant) and isinstance(arg_expr.value, (bytes, str)):
        return len(arg_expr.value)
    if (
        isinstance(arg_expr, ast.Call)
        and isinstance(arg_expr.func, ast.Attribute)
        and arg_expr.func.attr == "urandom"
        and arg_expr.args
        and isinstance(arg_expr.args[0], ast.Constant)
        and isinstance(arg_expr.args[0].value, int)
    ):
        return int(arg_expr.args[0].value)

    if not isinstance(arg_expr, ast.Name):
        return None
    vname = arg_expr.id
    stmts = getattr(func_ast, "body", [])
    for st in stmts:
        if getattr(st, "lineno", 0) >= call_lineno:
            break
        # Assign `mask = os.urandom(4)` or constant literal
        if isinstance(st, ast.Assign):
            for tgt in st.targets:
                if isinstance(tgt, ast.Name) and tgt.id == vname:
                    sub_len = _extract_python_caller_min_len(func_ast, st.lineno, st.value)
                    if sub_len is not None:
                        return sub_len
        # Dominating early-raise guard `if len(mask) != 4: raise ...` or `if len(mask) < 4: raise ...`
        if isinstance(st, ast.If) and any(isinstance(b, (ast.Raise, ast.Return)) for b in st.body):
            tst = st.test
            if (
                isinstance(tst, ast.Compare)
                and len(tst.ops) == 1
                and len(tst.comparators) == 1
                and isinstance(tst.left, ast.Call)
                and isinstance(tst.left.func, ast.Name)
                and tst.left.func.id == "len"
                and len(tst.left.args) == 1
                and isinstance(tst.left.args[0], ast.Name)
                and tst.left.args[0].id == vname
                and isinstance(tst.comparators[0], ast.Constant)
                and isinstance(tst.comparators[0].value, int)
            ):
                k = int(tst.comparators[0].value)
                op = tst.ops[0]
                if isinstance(op, (ast.NotEq, ast.Lt)):
                    return k
                if isinstance(op, ast.LtE):
                    return k + 1
    return None


# ---------------------------------------------------------------------------
# 7. Java-to-JNI Arithmetic Overflow, Truncated Array & Caller-Guard Analyzers
# ---------------------------------------------------------------------------

_JAVA_METHOD_HDR_RE = re.compile(
    r"(?m)^[ \t]*(?:@[A-Za-z_][\w.]*(?:\([^)\n]{0,120}\))?\s+)*"
    r"(?:(?:public|protected|private|static|final|synchronized)\s+)+"
    r"(?!native\b)(?:<[^>{;\n]+>\s+)?"
    r"([\w$.<>\[\]]+)\s+([A-Za-z_$][\w$]*)\s*\(([^;{}]{0,420})\)\s*"
    r"(?:throws\s+[\w$.\s,]+)?\s*\{"
)
_JAVA_CLASS_HDR_RE = re.compile(
    r"\b(class|interface)\s+([A-Za-z_$][\w$]*)(?:\s+extends\s+([A-Za-z_$][\w$.]*))?(?:\s+implements\s+([^{\n]+))?"
)


def _verify_java_jni_int_mul_overflow(
    param_arr: str,
    scale_k: int,
    prefix_code: str,
    *,
    use_smt: bool = True,
) -> tuple[str, dict[str, Any]]:
    """Verify whether 32-bit signed `param_arr.length * scale_k` can wrap negative (`< 0`) before JNI."""
    # Detect dominating Java early-throw guards in `prefix_code`
    alias_vars: set[str] = set()
    for ma in re.finditer(
        rf"\b(?:int|final\s+int)\s+([A-Za-z_$][\w$]*)\s*=\s*{re.escape(param_arr)}\.length\s*\*\s*{scale_k}\b",
        prefix_code,
    ):
        alias_vars.add(ma.group(1))

    has_less_than_len_guard = False
    has_less_than_zero_guard = False
    max_cap_bound: int | None = None

    for ec in _extract_early_exit_conditions(prefix_code):
        # `input.length * K < input.length` or `byteSize < input.length`
        if re.search(
            rf"(?:{re.escape(param_arr)}\.length\s*\*\s*{scale_k}"
            + (rf"|{'|'.join(re.escape(v) for v in alias_vars)}" if alias_vars else "")
            + rf")\s*<\s*{re.escape(param_arr)}\.length\b",
            ec,
        ):
            has_less_than_len_guard = True
        if re.search(
            rf"(?:{re.escape(param_arr)}\.length\s*\*\s*{scale_k}"
            + (rf"|{'|'.join(re.escape(v) for v in alias_vars)}" if alias_vars else "")
            + r")\s*<\s*0\b",
            ec,
        ):
            has_less_than_zero_guard = True
        m_cap = re.search(
            rf"\b{re.escape(param_arr)}\.length\s*>\s*(?:Integer\.MAX_VALUE\s*/\s*(\d+)|(\d+))",
            ec,
        )
        if m_cap:
            if m_cap.group(1):
                max_cap_bound = 0x7FFFFFFF // max(1, int(m_cap.group(1)))
            elif m_cap.group(2):
                max_cap_bound = int(m_cap.group(2))
        if re.search(
            rf"\(\s*long\s*\)\s*{re.escape(param_arr)}\.length\s*\*\s*{scale_k}\s*>\s*Integer\.MAX_VALUE",
            ec,
        ):
            max_cap_bound = 0x7FFFFFFF // scale_k

    if _z3_enabled(use_smt):
        n = _z3.BitVec("array_len", 32)
        s = _z3.Solver()
        s.set("timeout", 120)
        s.add(n >= 0)
        prod32 = n * _z3.BitVecVal(scale_k, 32)
        if has_less_than_len_guard:
            s.add(_z3.Not(prod32 < n))
        if has_less_than_zero_guard:
            s.add(_z3.Not(prod32 < 0))
        if max_cap_bound is not None:
            s.add(n <= _z3.BitVecVal(max_cap_bound, 32))
        s.add(prod32 < 0)
        res = s.check()
        if res == _z3.sat:
            w = int(s.model().eval(n, model_completion=True).as_signed_long())
            return "VIOLATED", {
                "check": "smt_jni_arg_int_overflow",
                "result": "SAT",
                "verdict": "VIOLATED",
                "expr": f"{param_arr}.length * {scale_k}",
                "witness": {"array_len": w, "scale": scale_k},
            }
        return "SATISFIED", {
            "check": "smt_jni_arg_int_overflow",
            "result": "UNSAT",
            "verdict": "SATISFIED",
            "expr": f"{param_arr}.length * {scale_k}",
        }

    # Exact Zero-Dep algebraic parity:
    # Since `n >= 0`, `prod32 >= n` (or `prod32 >= 0` or `n <= INT_MAX // scale_k`) makes `prod32 < 0` unsatisfiable!
    if has_less_than_len_guard or has_less_than_zero_guard or (max_cap_bound is not None and max_cap_bound <= 0x7FFFFFFF // scale_k):
        return "SATISFIED", {
            "check": "smt_jni_arg_int_overflow",
            "result": "UNSAT",
            "verdict": "SATISFIED",
            "expr": f"{param_arr}.length * {scale_k}",
        }
    witness_n = (0x7FFFFFFF // scale_k) + 1
    return "VIOLATED", {
        "check": "smt_jni_arg_int_overflow",
        "result": "SAT",
        "verdict": "VIOLATED",
        "expr": f"{param_arr}.length * {scale_k}",
        "witness": {"array_len": witness_n, "scale": scale_k},
    }


def _verify_java_jni_truncated_array_alloc(
    len_var: str,
    elem_stride: int,
    prefix_code: str,
    alignment_validators: set[str],
    *,
    use_smt: bool = True,
) -> tuple[str, dict[str, Any]]:
    """Verify whether `new T[len_var / elem_stride]` under-allocates `(len_var / K) * K < len_var` before JNI."""
    has_mod_guard = False
    for ec in _extract_early_exit_conditions(prefix_code):
        if re.search(rf"\b{re.escape(len_var)}\s*%\s*{elem_stride}\s*!=\s*0\b", ec):
            has_mod_guard = True
    for av in alignment_validators:
        if re.search(rf"\b{re.escape(av)}\s*\(\s*{re.escape(len_var)}\s*,\s*{elem_stride}\s*\)", prefix_code):
            has_mod_guard = True

    if _z3_enabled(use_smt):
        ul = _z3.Int(len_var)
        s = _z3.Solver()
        s.set("timeout", 120)
        s.add(ul > 0)
        if has_mod_guard:
            s.add(ul % elem_stride == 0)
        alloc_bytes = (ul / elem_stride) * elem_stride
        s.add(alloc_bytes < ul)
        res = s.check()
        if res == _z3.sat:
            w = int(s.model().eval(ul, model_completion=True).as_long())
            return "VIOLATED", {
                "check": "smt_jni_truncated_array_alloc",
                "result": "SAT",
                "verdict": "VIOLATED",
                "expr": f"new[{len_var} / {elem_stride}]",
                "witness": {len_var: w, "elem_stride": elem_stride, "allocated_bytes": (w // elem_stride) * elem_stride},
            }
        return "SATISFIED", {
            "check": "smt_jni_truncated_array_alloc",
            "result": "UNSAT",
            "verdict": "SATISFIED",
            "expr": f"new[{len_var} / {elem_stride}]",
        }

    if has_mod_guard:
        return "SATISFIED", {
            "check": "smt_jni_truncated_array_alloc",
            "result": "UNSAT",
            "verdict": "SATISFIED",
            "expr": f"new[{len_var} / {elem_stride}]",
        }
    return "VIOLATED", {
        "check": "smt_jni_truncated_array_alloc",
        "result": "SAT",
        "verdict": "VIOLATED",
        "expr": f"new[{len_var} / {elem_stride}]",
        "witness": {len_var: 1, "elem_stride": elem_stride, "allocated_bytes": 0},
    }


# ---------------------------------------------------------------------------
# 8. Main End-to-End Cross-Language FFI Bridge Orchestrator
# ---------------------------------------------------------------------------


def _ensure_ffi_surface_node(
    source_root: Path,
    nodes: list[SurfaceNode],
    by_file_line: dict[tuple[str, int], SurfaceNode],
    by_file_meth: dict[tuple[str, str], SurfaceNode],
    *,
    rel_path: str,
    class_name: str,
    method_name: str,
    start_line: int,
    end_line: int,
    language: str,
    signal: str,
    raw_snippet: str,
    exported: bool = True,
) -> SurfaceNode:
    existing = by_file_line.get((rel_path, start_line)) or by_file_meth.get((rel_path, method_name))
    if existing is not None:
        if signal and signal not in existing.signals:
            existing.signals.append(signal)
        return existing

    sym = f"{class_name}::{method_name}" if language in {"c", "cpp", "python", "js", "ts"} else f"{class_name}.{method_name}"
    nid = hashlib.sha1(f"{language}:{rel_path}:{start_line}:{sym}".encode("utf-8")).hexdigest()[:12]
    mod_name = str(Path(rel_path).parent).replace("\\", "/").lstrip(".")
    nd = SurfaceNode(
        node_id=nid,
        language=language,
        file_path=rel_path,
        module_name="" if mod_name == "." else mod_name,
        class_name=class_name,
        method_name=method_name,
        start_line=start_line,
        end_line=max(start_line, end_line),
        line_count=max(1, end_line - start_line + 1),
        signals=[signal],
        has_guard_check=False,
        priority_score=48.0,
        context={"materialized_by_ffi_bridge": True, "exported": exported},
        snippet=raw_snippet,
    )
    nodes.append(nd)
    by_file_line[(rel_path, start_line)] = nd
    by_file_meth[(rel_path, method_name)] = nd
    return nd


def analyze_cross_language_ffi(
    source_root: Path,
    rel_files: list[str],
    nodes: list[SurfaceNode],
    *,
    use_smt: bool = True,
) -> dict[str, Any]:
    """Discover & verify Python C-Extension, Node-API/N-API, and JNI FFI bridges, summaries & bounds."""
    root = source_root.resolve() if source_root.is_dir() else source_root.parent.resolve()
    raw_by_rel: dict[str, str] = {}
    c_files: list[str] = []
    py_files: list[str] = []
    js_files: list[str] = []
    java_files: list[str] = []

    for rel in rel_files:
        ext = Path(rel).suffix.lower()
        if ext not in {".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".java", ".kt"}:
            continue
        fp = root / rel
        try:
            if not fp.is_file() or fp.stat().st_size > 512_000:
                continue
            txt = fp.read_text(encoding="utf-8", errors="ignore").replace("\r\n", "\n")
        except OSError:
            continue
        raw_by_rel[rel] = txt
        if ext in {".c", ".cc", ".cpp", ".cxx", ".h", ".hpp"}:
            c_files.append(rel)
        elif ext == ".py":
            py_files.append(rel)
        elif ext in {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}:
            js_files.append(rel)
        elif ext in {".java", ".kt"}:
            java_files.append(rel)

    if not c_files:
        return {
            "py_js_ext_summaries": {},
            "ffi_Native_targets": {},
            "contracts": [],
            "extra_edges": [],
            "findings": [],
            "smt_checks": [],
            "discharged_jni_c_symbols": set(),
            "stats": {
                "pyext_endpoints": 0,
                "napi_endpoints": 0,
                "jni_endpoints": 0,
                "ffi_contracts_linked": 0,
                "ffi_smt_sat": 0,
                "ffi_smt_unsat": 0,
            },
        }

    # Index all C/C++ functions across implementation files
    c_funcs_by_file: dict[str, list[NativeFuncRecord]] = {}
    c_funcs_by_name: dict[str, NativeFuncRecord] = {}
    c_funcs_by_qual: dict[str, NativeFuncRecord] = {}
    for crel in c_files:
        if crel.endswith((".h", ".hpp")):
            continue
        recs = _extract_c_functions(raw_by_rel[crel], crel)
        c_funcs_by_file[crel] = recs
        for r in recs:
            c_funcs_by_name.setdefault(r.method_name, r)
            c_funcs_by_qual[f"{r.class_name}::{r.method_name}"] = r

    endpoints: dict[str, FFIEndpointSummary] = {}

    # -----------------------------------------------------------------------
    # A. Discover Python C-Extension (`pyext://`) Endpoints & Format Summaries
    # -----------------------------------------------------------------------
    pyext_cnt = 0
    for crel in c_files:
        clean_c = _strip_c_comments_keep_lines(raw_by_rel[crel])
        mod_table_to_name: dict[str, str] = {}
        default_mod = Path(crel).stem
        for mm in _PY_MODULEDEF_RE.finditer(clean_c):
            mod_name, tbl_name = mm.group(1), mm.group(2)
            mod_table_to_name[tbl_name] = mod_name
            default_mod = mod_name
        m_init = _PY_INIT_MOD_RE.search(clean_c)
        if m_init:
            default_mod = m_init.group(1)

        file_funcs = {r.method_name: r for r in c_funcs_by_file.get(crel, ())}
        for tm in _PY_METHODDEF_TABLE_RE.finditer(clean_c):
            tbl_var, tbl_body = tm.group(1), tm.group(2)
            mod_n = mod_table_to_name.get(tbl_var, default_mod)
            for em in _PY_METHODDEF_ENTRY_RE.finditer(tbl_body):
                py_fn, c_fn_name, flags_s = em.group(1), em.group(2), em.group(3)
                rec = file_funcs.get(c_fn_name) or c_funcs_by_name.get(c_fn_name)
                if rec is None:
                    continue
                pspecs: list[FFIParamSpec] = []
                # Extract `PyArg_ParseTuple*` format & C out-pointer variables
                for pm in _PY_ARG_PARSE_CALL_RE.finditer(rec.clean_body):
                    api_p = pm.group(1)
                    parsed = _extract_call_args_at(rec.clean_body, pm.end() - 1)
                    if parsed is None:
                        continue
                    cargs, _ = parsed
                    fmt_idx = 2 if api_p == "PyArg_ParseTupleAndKeywords" else 1
                    out_start = 4 if api_p == "PyArg_ParseTupleAndKeywords" else 2
                    if len(cargs) > fmt_idx:
                        m_fmt = re.search(r'"((?:\\.|[^"\\])*)"', cargs[fmt_idx])
                        if m_fmt:
                            pspecs.extend(parse_cpython_arg_format(m_fmt.group(1), cargs[out_start:]))

                # Also check `METH_O` or `PyObject*` unpacked via `PyBytes_AsStringAndSize` / `PyUnicode_AsUTF8AndSize`
                obj_to_idx: dict[str, int] = {sp.c_ptr_var: sp.host_arg_idx for sp in pspecs if sp.kind == "py_object" and sp.c_ptr_var}
                if "METH_O" in flags_s and len(rec.params) >= 2:
                    obj_to_idx[rec.params[1][1]] = 0
                for mb in _PY_BYTES_AS_STR_SIZE_RE.finditer(rec.clean_body):
                    ov, bp, lp = mb.group(1), mb.group(2), mb.group(3)
                    if ov in obj_to_idx:
                        pspecs.append(FFIParamSpec(host_arg_idx=obj_to_idx[ov], kind="buffer_with_len", c_ptr_var=bp, c_len_var=lp))
                for mu in _PY_UNICODE_UTF8_SIZE_RE.finditer(rec.clean_body):
                    bp, ov, lp = mu.group(1), mu.group(2), mu.group(3)
                    if ov in obj_to_idx:
                        pspecs.append(FFIParamSpec(host_arg_idx=obj_to_idx[ov], kind="buffer_with_len", c_ptr_var=bp, c_len_var=lp))

                s_effs, p2ret = _summarize_native_taint_sinks(rec, pspecs, c_funcs_by_name)
                uri = f"pyext://{mod_n}.{py_fn}"
                endpoints[uri] = FFIEndpointSummary(
                    uri=uri,
                    protocol="pyext",
                    module_or_class=mod_n,
                    exported_name=py_fn,
                    native_func=rec,
                    param_specs=pspecs,
                    sink_effects=s_effs,
                    param_to_return=p2ret,
                )
                pyext_cnt += 1

    # -----------------------------------------------------------------------
    # B. Discover Node-API / N-API & `node-addon-api` (`napi://`) Endpoints
    # -----------------------------------------------------------------------
    napi_cnt = 0
    for crel in c_files:
        clean_c = _strip_c_comments_keep_lines(raw_by_rel[crel])
        file_funcs = {r.method_name: r for r in c_funcs_by_file.get(crel, ())}
        file_qual = {f"{r.class_name}::{r.method_name}": r for r in c_funcs_by_file.get(crel, ())}

        raw_napi_bindings: list[tuple[str, str, NativeFuncRecord]] = []  # (cls_or_mod, js_name, rec)

        def _lookup_c_target(raw_fn: str) -> NativeFuncRecord | None:
            rf = raw_fn.lstrip("&").strip()
            return file_qual.get(rf) or c_funcs_by_qual.get(rf) or file_funcs.get(rf.rsplit("::", 1)[-1]) or c_funcs_by_name.get(rf.rsplit("::", 1)[-1])

        # 1. `napi_property_descriptor` & `DECLARE_NAPI_METHOD`
        for md in _NAPI_PROP_DESC_RE.finditer(clean_c):
            js_n = md.group(1) or md.group(3)
            c_fn = md.group(2) or md.group(4)
            rec = _lookup_c_target(c_fn) if c_fn else None
            if js_n and rec is not None:
                raw_napi_bindings.append((Path(crel).stem, js_n, rec))

        # 2. Imperative `napi_create_function(..., c_fn, ..., &var)` + `napi_set_named_property(..., "jsName", var)`
        fn_var_map: dict[str, NativeFuncRecord] = {}
        for mcf in _NAPI_CREATE_FN_RE.finditer(clean_c):
            rec = _lookup_c_target(mcf.group(1))
            if rec is not None:
                fn_var_map[mcf.group(2)] = rec
        for msp in _NAPI_SET_NAMED_PROP_RE.finditer(clean_c):
            js_n, v_tok = msp.group(1), msp.group(2)
            if v_tok in fn_var_map:
                raw_napi_bindings.append((Path(crel).stem, js_n, fn_var_map[v_tok]))

        # 3. C++ `exports.Set("jsName", Napi::Function::New(env, CppFn))`
        for mes in _NAPI_CPP_EXPORTS_SET_RE.finditer(clean_c):
            js_n = mes.group(1) or mes.group(2)
            c_fn = mes.group(3) or mes.group(4)
            rec = _lookup_c_target(c_fn) if c_fn else None
            if js_n and rec is not None:
                raw_napi_bindings.append((Path(crel).stem, js_n, rec))

        # 4. C++ `DefineClass(env, "JsClass", { InstanceMethod<&Cls::Meth>("jsMeth", ...), ... })`
        for mdc in _NAPI_DEFINE_CLASS_HDR_RE.finditer(clean_c):
            js_cls = mdc.group(1)
            ob = mdc.end() - 1
            cb = find_matching_brace_c_style(clean_c, ob)
            if cb == -1:
                continue
            cls_blk = clean_c[ob : cb + 1]
            for mm in _NAPI_CLASS_METHOD_RE.finditer(cls_blk):
                cpp_cls = mm.group(1) or mm.group(5)
                cpp_m = mm.group(2) or mm.group(6)
                js_m = mm.group(3) or mm.group(4)
                rec = _lookup_c_target(f"{cpp_cls}::{cpp_m}") if (cpp_cls and cpp_m) else None
                if js_m and rec is not None:
                    raw_napi_bindings.append((js_cls, js_m, rec))

        # Register N-API endpoints + 1-hop `CallbackInfo` forwarding (`FillText(info)` -> `paintText(info, false)`)
        for mod_cls, js_n, rec in raw_napi_bindings:
            target_recs: list[NativeFuncRecord] = [rec]
            # Check if `rec` forwards its `CallbackInfo` / `napi_callback_info` parameter to a sibling C/C++ helper
            info_params = [pn for pt, pn in rec.params if "CallbackInfo" in pt or "napi_callback_info" in pt]
            if info_params:
                ip = info_params[0]
                for m_fw in re.finditer(rf"\b([A-Za-z_]\w*)\s*\(\s*(?:[^,()\n]*,\s*)?{re.escape(ip)}\b", rec.clean_body[rec.clean_body.find("{") + 1 :]):
                    hw = m_fw.group(1)
                    if hw in CPP_KEYWORDS or hw in {"checkArgs", "napi_get_cb_info"}:
                        continue
                    h_rec = file_qual.get(f"{rec.class_name}::{hw}") or file_funcs.get(hw) or c_funcs_by_name.get(hw)
                    if h_rec is not None and h_rec not in target_recs:
                        target_recs.append(h_rec)

            all_pspecs: list[FFIParamSpec] = []
            all_seffs: list[NativeSinkEffect] = []
            all_p2ret: set[int] = set()
            primary_rec = target_recs[-1]  # deepest `CallbackInfo` worker holds actual marshalling/sinks
            for tr in target_recs:
                ps = _extract_napi_param_specs(tr.clean_body)
                se, p2r = _summarize_native_taint_sinks(tr, ps, c_funcs_by_name)
                all_pspecs.extend(ps)
                all_seffs.extend(se)
                all_p2ret |= p2r

            uri = f"napi://{mod_cls}.{js_n}"
            endpoints[uri] = FFIEndpointSummary(
                uri=uri,
                protocol="napi",
                module_or_class=mod_cls,
                exported_name=js_n,
                native_func=primary_rec,
                param_specs=all_pspecs,
                sink_effects=all_seffs,
                param_to_return=all_p2ret,
            )
            napi_cnt += 1

    # -----------------------------------------------------------------------
    # C. Discover Java/Kotlin JNI (`jni://`) Endpoints, Interfaces & Overloads
    # -----------------------------------------------------------------------
    jni_cnt = 0
    java_native_decls: list[tuple[str, str, str, list[str], str]] = []  # (fqcn, short_cls, meth, param_types, rel)
    java_iface_impls: dict[str, set[str]] = {}  # interface_short -> {impl_short, ...}
    for jrel in java_files:
        clean_j = _strip_c_comments_keep_lines(raw_by_rel[jrel])
        pkg_m = re.search(r"(?m)^\s*package\s+([A-Za-z_][\w.]*)\s*;", clean_j)
        pkg = pkg_m.group(1) if pkg_m else ""
        cls_m = _JAVA_CLASS_HDR_RE.search(clean_j)
        short_cls = cls_m.group(2) if cls_m else Path(jrel).stem
        fqcn = f"{pkg}.{short_cls}" if pkg else short_cls
        if cls_m and cls_m.group(4):
            for iface_raw in cls_m.group(4).split(","):
                ishort = re.sub(r"<[^<>]*>", "", iface_raw).strip().rsplit(".", 1)[-1]
                if ishort:
                    java_iface_impls.setdefault(ishort, set()).add(short_cls)

        for nm in _JAVA_FULL_NATIVE_DECL_RE.finditer(clean_j):
            mname = nm.group(1)
            praw = nm.group(2)
            ptypes: list[str] = []
            for seg in _split_top_level_args(praw):
                toks = re.sub(r"<[^<>]*>", "", seg).split()
                toks = [t for t in toks if not t.startswith("@") and t != "final"]
                if len(toks) >= 2:
                    ptypes.append(toks[-2].rsplit(".", 1)[-1])
            java_native_decls.append((fqcn, short_cls, mname, ptypes, jrel))

    # Match C/C++ `Java_*` exports (including overloaded `__<JNI_Sig>`) to `java_native_decls`
    jni_methods_by_cls: dict[tuple[str, str], list[FFIEndpointSummary]] = {}
    for crel in c_files:
        for rec in c_funcs_by_file.get(crel, ()):
            if not rec.method_name.startswith("Java_"):
                continue
            base_part = rec.method_name[5:].split("__", 1)[0]
            unmangled = base_part.replace("_1", "\x01").replace("_", ".").replace("\x01", "_")
            ov_types = decode_jni_overload_param_types(rec.method_name)
            for fqcn, short_cls, jm, ptypes, _jrel in java_native_decls:
                if not (unmangled == f"{fqcn}.{jm}" or unmangled.endswith(f".{short_cls}.{jm}")):
                    continue
                if ov_types is not None and len(ov_types) == len(ptypes):
                    if any(ot != pt for ot, pt in zip(ov_types, ptypes)):
                        continue
                divides_by_ts = bool(re.search(r"\b\w+\s*/\s*typeSize\b|\b\w+\s*/\s*elem(?:ent)?Size\b", rec.clean_body))
                uri = f"jni://{short_cls}.{jm}:{rec.method_name}"
                ep = FFIEndpointSummary(
                    uri=uri,
                    protocol="jni",
                    module_or_class=short_cls,
                    exported_name=jm,
                    native_func=rec,
                    divides_len_by_typesize=divides_by_ts,
                )
                endpoints[uri] = ep
                jni_methods_by_cls.setdefault((short_cls, jm), []).append(ep)
                for iface_s, impls in java_iface_impls.items():
                    if short_cls in impls:
                        jni_methods_by_cls.setdefault((iface_s, jm), []).append(ep)
                jni_cnt += 1

    # -----------------------------------------------------------------------
    # D. Resolve Python & JS Callers, Build `py_js_multihop` External Summaries,
    #    and Run Formal FFI Bounds & Overflow Verifiers
    # -----------------------------------------------------------------------
    by_file_line: dict[tuple[str, int], SurfaceNode] = {(n.file_path, n.start_line): n for n in nodes}
    by_file_meth: dict[tuple[str, str], SurfaceNode] = {}
    for n in nodes:
        by_file_meth.setdefault((n.file_path, n.method_name), n)

    contracts: list[dict[str, Any]] = []
    extra_edges: list[tuple[str, str]] = []
    seen_edges: set[tuple[str, str]] = set()
    findings: list[dict[str, Any]] = []
    smt_checks: list[dict[str, Any]] = []
    py_js_ext_summaries: dict[str, dict[str, Any]] = {}
    ffi_native_targets: dict[str, dict[str, Any]] = {}
    discharged_jni_c_symbols: set[str] = set()
    ffi_smt_sat = 0
    ffi_smt_unsat = 0

    def _add_edge(src_nd: SurfaceNode, dst_nd: SurfaceNode) -> None:
        if src_nd.node_id != dst_nd.node_id and (src_nd.node_id, dst_nd.node_id) not in seen_edges:
            seen_edges.add((src_nd.node_id, dst_nd.node_id))
            extra_edges.append((src_nd.node_id, dst_nd.node_id))

    # D1. Python C-Extension Alias & Caller Resolution + `smt_ffi_buffer_bounds`
    pyext_by_mod_fn: dict[tuple[str, str], FFIEndpointSummary] = {}
    pyext_by_fn: dict[str, list[FFIEndpointSummary]] = {}
    for ep in endpoints.values():
        if ep.protocol == "pyext":
            pyext_by_mod_fn[(ep.module_or_class, ep.exported_name)] = ep
            pyext_by_fn.setdefault(ep.exported_name, []).append(ep)

    py_trees: dict[str, ast.Module] = {}
    # Map `(py_rel, local_alias) -> FFIEndpointSummary` (2-pass for transitive re-exports like `tornado.util._websocket_mask`)
    py_file_aliases: dict[str, dict[str, FFIEndpointSummary]] = {}
    py_mod_key_to_rel: dict[str, str] = {}
    for prel in py_files:
        tree, _ = _heal_python_source(raw_by_rel[prel])
        if isinstance(tree, ast.Module):
            py_trees[prel] = tree
            mk = Path(prel).with_suffix("").as_posix().replace("/", ".")
            py_mod_key_to_rel[mk] = prel
            py_mod_key_to_rel[mk.rsplit(".", 1)[-1]] = prel

    if pyext_by_fn:
        for _pass in range(2):
            for prel, tree in py_trees.items():
                amap = py_file_aliases.setdefault(prel, {})
                for node_a in ast.walk(tree):
                    if isinstance(node_a, ast.ImportFrom):
                        mod_tail = (node_a.module or "").rsplit(".", 1)[-1]
                        src_rel = py_mod_key_to_rel.get(node_a.module or "") or py_mod_key_to_rel.get(mod_tail)
                        for al in node_a.names:
                            as_n = al.asname or al.name
                            if (mod_tail, al.name) in pyext_by_mod_fn:
                                amap[as_n] = pyext_by_mod_fn[(mod_tail, al.name)]
                            elif src_rel and al.name in py_file_aliases.get(src_rel, {}):
                                amap[as_n] = py_file_aliases[src_rel][al.name]
                    elif isinstance(node_a, ast.Import):
                        for al in node_a.names:
                            mod_tail = al.name.rsplit(".", 1)[-1]
                            as_m = al.asname or mod_tail
                            for (m_c, fn_e), ep_c in pyext_by_mod_fn.items():
                                if m_c == mod_tail:
                                    amap[f"{as_m}.{fn_e}"] = ep_c

    # Collect Python call sites to `pyext://` endpoints + register `py_js_ext_summaries` for native taint sinks
    pyext_caller_min_lens: dict[tuple[str, int], list[int | None]] = {}
    for ep in endpoints.values():
        if ep.protocol != "pyext":
            continue
        aliases_for_ep: set[str] = {
            ep.exported_name,
            f"{ep.module_or_class}.{ep.exported_name}",
        }
        for amap in py_file_aliases.values():
            for al_name, target_ep in amap.items():
                if target_ep.uri == ep.uri:
                    aliases_for_ep.add(al_name)

        if ep.sink_effects:
            se0 = ep.sink_effects[0]
            nf = se0.native_func
            spec_d = {
                "role": "sink",
                "sink_kind": se0.sink_kind,
                "sink_arg": se0.host_arg_idx,
            }
            target_meta = {
                "protocol": "pyext",
                "uri": ep.uri,
                "sink_effects": [
                    {
                        "host_arg_idx": s.host_arg_idx,
                        "sink_kind": s.sink_kind,
                        "sink_signal": s.sink_signal,
                        "required_guard": s.required_guard,
                        "sink_api": s.sink_api,
                        "sink_line": s.sink_line,
                        "native_symbol": s.native_func.symbol,
                        "native_class": s.native_func.class_name,
                        "native_method": s.native_func.method_name,
                        "native_rel_path": s.native_func.rel_path,
                        "native_start_line": s.native_func.start_line,
                        "native_end_line": s.native_func.end_line,
                        "native_language": s.native_func.language,
                    }
                    for s in ep.sink_effects
                ],
                "native_symbol": nf.symbol,
            }
            for al_k in aliases_for_ep:
                py_js_ext_summaries[al_k] = spec_d
                ffi_native_targets[al_k] = target_meta
        elif ep.param_specs and all(sp.numeric_narrowed for sp in ep.param_specs):
            for al_k in aliases_for_ep:
                py_js_ext_summaries[al_k] = {"role": "numeric_coercion"}

    for prel, tree in py_trees.items():
        amap = py_file_aliases.get(prel, {})
        raw_lines_py = raw_by_rel[prel].splitlines()
        for item in ast.walk(tree):
            if not isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            for sub in ast.walk(item):
                if not isinstance(sub, ast.Call):
                    continue
                callee_name = ""
                if isinstance(sub.func, ast.Name):
                    callee_name = sub.func.id
                elif isinstance(sub.func, ast.Attribute) and isinstance(sub.func.value, ast.Name):
                    callee_name = f"{sub.func.value.id}.{sub.func.attr}"
                ep_hit = amap.get(callee_name)
                if ep_hit is None and callee_name in pyext_by_fn and len(pyext_by_fn[callee_name]) == 1:
                    ep_hit = pyext_by_fn[callee_name][0]
                if ep_hit is None:
                    continue

                for idx_a, arg_node in enumerate(sub.args):
                    ml = _extract_python_caller_min_len(item, getattr(sub, "lineno", item.lineno), arg_node)
                    pyext_caller_min_lens.setdefault((ep_hit.uri, idx_a), []).append(ml)

                s_ln = int(item.lineno)
                e_ln = int(getattr(item, "end_lineno", s_ln) or s_ln)
                py_snip = "\n".join(raw_lines_py[max(0, s_ln - 1) : min(len(raw_lines_py), e_ln)])
                caller_nd = _ensure_ffi_surface_node(
                    root,
                    nodes,
                    by_file_line,
                    by_file_meth,
                    rel_path=prel,
                    class_name=Path(prel).stem,
                    method_name=item.name,
                    start_line=s_ln,
                    end_line=e_ln,
                    language="python",
                    signal="ffi_native_bridge",
                    raw_snippet=py_snip,
                    exported=not item.name.startswith("_"),
                )
                nf = ep_hit.native_func
                callee_nd = _ensure_ffi_surface_node(
                    root,
                    nodes,
                    by_file_line,
                    by_file_meth,
                    rel_path=nf.rel_path,
                    class_name=nf.class_name,
                    method_name=nf.method_name,
                    start_line=nf.start_line,
                    end_line=nf.end_line,
                    language=nf.language,
                    signal="ffi_native_bridge",
                    raw_snippet=nf.body,
                    exported=True,
                )
                _add_edge(caller_nd, callee_nd)
                c_rec = {
                    "uri": ep_hit.uri,
                    "protocol": "pyext",
                    "caller_symbol": caller_nd.symbol,
                    "caller_file": prel,
                    "callee_symbol": callee_nd.symbol,
                    "callee_file": nf.rel_path,
                    "param_offset": 0,
                    "marshalling": "cpython_pyarg_parsetuple",
                }
                contracts.append(c_rec)
                caller_nd.context.setdefault("boundary_links", []).append(c_rec)
                callee_nd.context.setdefault("boundary_links", []).append(c_rec)

    # D2. JS/TS Caller Resolution for `napi://` Endpoints + Native Sink Registration
    napi_by_js_name: dict[str, list[FFIEndpointSummary]] = {}
    for ep in endpoints.values():
        if ep.protocol == "napi":
            napi_by_js_name.setdefault(ep.exported_name, []).append(ep)
            aliases_js = {ep.exported_name, f"{ep.module_or_class}.{ep.exported_name}"}
            if ep.sink_effects:
                se0 = ep.sink_effects[0]
                nf = se0.native_func
                spec_d = {
                    "role": "sink",
                    "sink_kind": se0.sink_kind,
                    "sink_arg": se0.host_arg_idx,
                }
                target_meta = {
                    "protocol": "napi",
                    "uri": ep.uri,
                    "sink_effects": [
                        {
                            "host_arg_idx": s.host_arg_idx,
                            "sink_kind": s.sink_kind,
                            "sink_signal": s.sink_signal,
                            "required_guard": s.required_guard,
                            "sink_api": s.sink_api,
                            "sink_line": s.sink_line,
                            "native_symbol": s.native_func.symbol,
                            "native_class": s.native_func.class_name,
                            "native_method": s.native_func.method_name,
                            "native_rel_path": s.native_func.rel_path,
                            "native_start_line": s.native_func.start_line,
                            "native_end_line": s.native_func.end_line,
                            "native_language": s.native_func.language,
                        }
                        for s in ep.sink_effects
                    ],
                    "native_symbol": nf.symbol,
                }
                for ak in aliases_js:
                    py_js_ext_summaries[ak] = spec_d
                    ffi_native_targets[ak] = target_meta
            elif ep.param_specs and all(sp.numeric_narrowed for sp in ep.param_specs):
                for ak in aliases_js:
                    py_js_ext_summaries[ak] = {"role": "numeric_coercion"}

    if napi_by_js_name:
        for jrel in js_files:
            jtxt = raw_by_rel[jrel]
            for js_name, ep_list in napi_by_js_name.items():
                # Match direct calls `addon.jsName(...)` / `jsName(...)` OR addon binding re-exports (`bindings.CanvasRenderingContext2d`)
                has_call = bool(re.search(rf"\b{re.escape(js_name)}\s*\(", jtxt))
                has_cls_bind = any(
                    re.search(rf"\bbindings\.{re.escape(ep.module_or_class)}\b", jtxt, re.IGNORECASE)
                    or ("node-gyp-build" in jtxt)
                    for ep in ep_list
                )
                if not (has_call or has_cls_bind):
                    continue
                for ep in ep_list:
                    nf = ep.native_func
                    callee_nd = _ensure_ffi_surface_node(
                        root,
                        nodes,
                        by_file_line,
                        by_file_meth,
                        rel_path=nf.rel_path,
                        class_name=nf.class_name,
                        method_name=nf.method_name,
                        start_line=nf.start_line,
                        end_line=nf.end_line,
                        language=nf.language,
                        signal="ffi_native_bridge",
                        raw_snippet=nf.body,
                        exported=True,
                    )
                    # Link to existing JS SurfaceNode in `jrel` if present
                    js_nds = [n for n in nodes if n.file_path == jrel and n.language in {"js", "ts"}]
                    if js_nds:
                        for jn in js_nds[:3]:
                            _add_edge(jn, callee_nd)
                    c_rec = {
                        "uri": ep.uri,
                        "protocol": "napi",
                        "caller_symbol": js_nds[0].symbol if js_nds else f"{Path(jrel).stem}::<module>",
                        "caller_file": jrel,
                        "callee_symbol": callee_nd.symbol,
                        "callee_file": nf.rel_path,
                        "param_offset": 0,
                        "marshalling": "node_napi_cb_info",
                    }
                    contracts.append(c_rec)
                    callee_nd.context.setdefault("boundary_links", []).append(c_rec)
                    for jn in js_nds[:3]:
                        jn.context.setdefault("boundary_links", []).append(c_rec)

    # D3. Verify C/C++ FFI Dynamic-Length Fixed-Width Dereference (`smt_ffi_buffer_bounds`)
    #     and Wide-Char Code-Unit Capacity vs `sizeof` Overflow (`smt_napi_utf16_unit_overflow`)
    checked_native_keys: set[tuple[str, int]] = set()
    for ep in endpoints.values():
        if ep.protocol not in {"pyext", "napi"}:
            continue
        nf = ep.native_func
        nkey = (nf.rel_path, nf.start_line)
        if nkey in checked_native_keys:
            continue
        checked_native_keys.add(nkey)

        b_idx = nf.clean_body.find("{")
        body_only = nf.clean_body[b_idx + 1 :] if b_idx != -1 else nf.clean_body
        base_line = nf.start_line + (nf.clean_body[: b_idx + 1].count("\n") if b_idx != -1 else 0)

        local_results: list[dict[str, Any]] = []

        # (i) Check `((uint32_t*)c_ptr)[idx]` / `*((uint64_t*)c_ptr)` against FFI `(c_ptr, c_len)` bindings
        ptr_to_spec: dict[str, FFIParamSpec] = {
            sp.c_ptr_var: sp
            for sp in ep.param_specs
            if sp.kind in {"buffer_with_len", "py_buffer"} and sp.c_ptr_var and sp.c_len_var
        }
        if ptr_to_spec:
            for md in _C_TYPED_PTR_DEREF_RE.finditer(body_only):
                cast_ty = re.sub(r"\s+", " ", (md.group(1) or md.group(4) or "").strip())
                ptr_v = (md.group(2) or md.group(5) or "").strip()
                idx_v = int(md.group(3)) if md.group(3) else 0
                if ptr_v not in ptr_to_spec:
                    continue
                sp = ptr_to_spec[ptr_v]
                stride = _ELEM_TYPE_STRIDE.get(cast_ty, 4)
                req_bytes = stride * (idx_v + 1)
                c_pref = body_only[: md.start()]
                caller_mls = pyext_caller_min_lens.get((ep.uri, sp.host_arg_idx), [])
                verdict_s, meta_s = _verify_min_length_obligation(
                    sp.c_len_var,
                    req_bytes,
                    c_pref,
                    caller_mls,
                    use_smt=use_smt,
                )
                ln = base_line + c_pref.count("\n")
                local_results.append(
                    {
                        "check": "smt_ffi_buffer_bounds",
                        "result": meta_s["result"],
                        "verdict": verdict_s,
                        "line": ln,
                        "expr": f"(({cast_ty}*){ptr_v})[{idx_v}] vs {sp.c_len_var}",
                        **({} if "witness" not in meta_s else {"witness": meta_s["witness"]}),
                    }
                )

        # (ii) Check `napi_get_value_string_utf16` / wide-char code-unit capacity vs `sizeof` byte size
        local_results.extend(_verify_code_unit_write_bounds(nf, raw_by_rel, source_root=root, use_smt=use_smt))

        if not local_results:
            continue

        callee_nd = _ensure_ffi_surface_node(
            root,
            nodes,
            by_file_line,
            by_file_meth,
            rel_path=nf.rel_path,
            class_name=nf.class_name,
            method_name=nf.method_name,
            start_line=nf.start_line,
            end_line=nf.end_line,
            language=nf.language,
            signal="unsafe_mem_copy",
            raw_snippet=nf.body,
            exported=True,
        )
        callee_nd.context.setdefault("smt_z3", []).extend(local_results)
        smt_checks.extend(local_results)

        sat_viols = [r for r in local_results if r["verdict"] == "VIOLATED"]
        unsat_oks = [r for r in local_results if r["verdict"] == "SATISFIED"]
        ffi_smt_sat += len(sat_viols)
        ffi_smt_unsat += len(unsat_oks)

        if sat_viols:
            r0 = sat_viols[0]
            e_viols = callee_nd.context.setdefault("ir_ssa_explicit_violations", [])
            if r0["check"] not in e_viols:
                e_viols.append(r0["check"])
            findings.append(
                {
                    "violation_kind": r0["check"],
                    "sink_kind": "mem_copy_length",
                    "sink_signal": "unsafe_mem_copy",
                    "entry_symbol": callee_nd.symbol,
                    "entry_class": callee_nd.class_name,
                    "entry_method": callee_nd.method_name,
                    "entry_rel_path": callee_nd.file_path,
                    "entry_start_line": callee_nd.start_line,
                    "entry_end_line": callee_nd.end_line,
                    "entry_language": callee_nd.language,
                    "sink_symbol": callee_nd.symbol,
                    "sink_class": callee_nd.class_name,
                    "sink_method": callee_nd.method_name,
                    "sink_rel_path": callee_nd.file_path,
                    "sink_start_line": callee_nd.start_line,
                    "sink_end_line": callee_nd.end_line,
                    "sink_line": int(r0.get("line", callee_nd.start_line)),
                    "sink_language": callee_nd.language,
                    "hop_count": 1,
                    "crosses_jni": False,
                    "guard_note": f"ffi_bounds_sat:{r0['expr']}",
                    "witness_chain": [
                        {
                            "symbol": ep.uri,
                            "rel_path": callee_nd.file_path,
                            "line": callee_nd.start_line,
                            "role": "ffi_boundary_entry",
                            "detail": f"FFI marshalling entry `{ep.uri}`",
                        },
                        {
                            "symbol": callee_nd.symbol,
                            "rel_path": callee_nd.file_path,
                            "line": int(r0.get("line", callee_nd.start_line)),
                            "role": "sink",
                            "detail": f"{r0['check']}: `{r0['expr']}` ({r0.get('witness', {})})",
                        },
                    ],
                }
            )
        elif unsat_oks:
            vg_l = callee_nd.context.setdefault("ir_ssa_verified_guards", [])
            if "ffi_bounds_safe" not in vg_l:
                vg_l.append("ffi_bounds_safe")
            callee_nd.has_guard_check = True
            callee_nd.context["ffi_smt_proven_safe"] = True

    # -----------------------------------------------------------------------
    # E. Java-to-JNI Arithmetic Overflow, Truncated Array & Caller Range Guards
    # -----------------------------------------------------------------------
    if java_files and jni_methods_by_cls:
        java_prim_strides = {"char": 2, "short": 2, "int": 4, "float": 4, "long": 8, "double": 8}
        jni_call_sites_by_ep: dict[str, list[tuple[bool, str, str]]] = {}  # c_method_name -> [(is_range_guarded, j_sym, jrel)]

        for jrel in java_files:
            raw_j = raw_by_rel[jrel]
            clean_j = _strip_c_comments_keep_lines(raw_j)
            raw_j_lines = raw_j.splitlines()
            cls_m = _JAVA_CLASS_HDR_RE.search(clean_j)
            j_cls = cls_m.group(2) if cls_m else Path(jrel).stem

            # Pre-scan intra-class Java throwing helper validators:
            # 1) Alignment validators (`if (len % elemSize != 0) throw ...`)
            # 2) Array/buffer range validators (`if (off < 0 || len < 0 || off + len > size) throw ...`)
            alignment_validators: set[str] = set()
            range_validators: set[str] = set()
            jni_forwarding_wrappers: set[str] = set()
            java_methods_in_file: list[tuple[str, str, int, int, str, str]] = []

            for mm in _JAVA_METHOD_HDR_RE.finditer(clean_j):
                ret_t, m_name, p_raw = mm.group(1).strip(), mm.group(2).strip(), mm.group(3)
                if m_name in {"if", "for", "while", "switch", "catch", "synchronized"}:
                    continue
                ob = mm.end() - 1
                cb = find_matching_brace_c_style(clean_j, ob)
                if cb == -1:
                    continue
                s_ln = offset_to_line(clean_j, mm.start())
                e_ln = offset_to_line(clean_j, cb)
                m_clean = clean_j[mm.start() : cb + 1]
                m_raw = "\n".join(raw_j_lines[max(0, s_ln - 1) : min(len(raw_j_lines), e_ln)])
                java_methods_in_file.append((ret_t, m_name, s_ln, e_ln, p_raw, m_clean))

                if "throw " in m_clean:
                    if re.search(r"%\s*[A-Za-z_$][\w$]*\s*!=\s*0", m_clean):
                        alignment_validators.add(m_name)
                    if re.search(r"<\s*0\s*\|\|[^;{]{0,80}(?:\+\s*[A-Za-z_$][\w$]*\s*>|-\s*[A-Za-z_$][\w$]*\s*<)", m_clean):
                        range_validators.add(m_name)

                for (_c_short, jni_m) in jni_methods_by_cls:
                    if re.search(rf"\b{re.escape(jni_m)}\s*\(", m_clean[m_clean.find("{") + 1 :]):
                        jni_forwarding_wrappers.add(m_name)

            # Map field types in this Java class (`private static SnappyApi impl;` -> `impl: SnappyApi`)
            field_types: dict[str, str] = {}
            for fm in re.finditer(
                r"(?m)^[ \t]*(?:(?:private|protected|public|static|final|volatile)\s+)+([A-Za-z_$][\w$]*)\s+([A-Za-z_$][\w$]*)\s*[;=]",
                clean_j,
            ):
                field_types[fm.group(2)] = fm.group(1)

            for _ret_t, m_name, s_ln, e_ln, p_raw, m_clean in java_methods_in_file:
                b_idx = m_clean.find("{")
                body_j = m_clean[b_idx + 1 :] if b_idx != -1 else m_clean
                hdr_j = m_clean[:b_idx] if b_idx != -1 else m_clean
                is_public_api = "public " in hdr_j
                m_raw_snip = "\n".join(raw_j_lines[max(0, s_ln - 1) : min(len(raw_j_lines), e_ln)])

                # Track direct JNI calls inside `body_j` for contract linking & caller-guard discharge
                called_jni_eps: list[tuple[int, FFIEndpointSummary, list[str]]] = []
                for mc in re.finditer(r"\b([A-Za-z_$][\w$]*)\s*\.\s*([A-Za-z_$][\w$]*)\s*\(", body_j):
                    recv_v, meth_v = mc.group(1), mc.group(2)
                    recv_cls = field_types.get(recv_v, recv_v)
                    eps = jni_methods_by_cls.get((recv_cls, meth_v))
                    if not eps:
                        continue
                    parsed = _extract_call_args_at(body_j, mc.end() - 1)
                    if parsed is None:
                        continue
                    j_args, _ = parsed
                    pref_j = body_j[: mc.start()]
                    has_range_g = any(
                        re.search(rf"\b{re.escape(rv)}\s*\(", pref_j) for rv in range_validators
                    ) or bool(
                        re.search(r"<\s*0\s*\|\|[^;{]{0,80}>", pref_j)
                    )
                    arity_matched_eps = [
                        ep for ep in eps if not ep.native_func.params or len(ep.native_func.params) == len(j_args) + 2
                    ] or eps
                    for ep in arity_matched_eps:
                        called_jni_eps.append((mc.start(), ep, j_args))
                        jni_call_sites_by_ep.setdefault(ep.native_func.method_name, []).append(
                            (has_range_g, f"{j_cls}.{m_name}", jrel)
                        )
                        c_rec_j = {
                            "uri": ep.uri,
                            "protocol": "jni",
                            "caller_symbol": f"{j_cls}.{m_name}",
                            "caller_file": jrel,
                            "callee_symbol": ep.native_func.symbol,
                            "callee_file": ep.native_func.rel_path,
                            "param_offset": 2,
                            "marshalling": "jni_env_thiz_offset2",
                        }
                        contracts.append(c_rec_j)
                        c_existing = by_file_meth.get((ep.native_func.rel_path, ep.native_func.method_name))
                        if c_existing is not None:
                            c_existing.context.setdefault("boundary_links", []).append(c_rec_j)

                j_checks: list[dict[str, Any]] = []

                # Check E1: 32-bit signed `param.length * K` multiplication flowing into JNI (directly or 1-hop wrapper)
                calls_jni_or_wrapper = bool(called_jni_eps) or any(
                    re.search(rf"\b{re.escape(w)}\s*\(", body_j) for w in jni_forwarding_wrappers if w != m_name
                )
                if calls_jni_or_wrapper:
                    for seg in _split_top_level_args(p_raw):
                        m_arr_p = re.search(r"\b(char|short|int|float|long|double)\s*\[\s*\]\s+([A-Za-z_$][\w$]*)$", seg.strip())
                        if not m_arr_p:
                            continue
                        arr_name = m_arr_p.group(2)
                        m_mul = re.search(rf"\b{re.escape(arr_name)}\.length\s*\*\s*(2|4|8)\b", body_j)
                        if not m_mul:
                            continue
                        scale_k = int(m_mul.group(1))
                        # Prefix up to the JNI / wrapper call (not before `int byteSize = input.length * K; if (byteSize < ...)`)
                        sink_pos = len(body_j)
                        for pos_c, _ep_c, _ja in called_jni_eps:
                            sink_pos = min(sink_pos, pos_c)
                        for w in jni_forwarding_wrappers:
                            if w != m_name:
                                mw = re.search(rf"\b{re.escape(w)}\s*\(", body_j)
                                if mw:
                                    sink_pos = min(sink_pos, mw.start())
                        verdict_m, meta_m = _verify_java_jni_int_mul_overflow(
                            arr_name,
                            scale_k,
                            body_j[:sink_pos],
                            use_smt=use_smt,
                        )
                        j_checks.append(meta_m)

                # Check E2: Truncated typed primitive array allocation `T[] res = new T[lenVar / K]` passed to undivided JNI output writer
                if called_jni_eps:
                    for m_ta in re.finditer(
                        r"\b(char|short|int|float|long|double)\s*\[\s*\]\s+([A-Za-z_$][\w$]*)\s*=\s*new\s+\1\s*\[\s*([A-Za-z_$][\w$]*(?:\.length)?)\s*/\s*(2|4|8)\s*\]",
                        body_j,
                    ):
                        prim_t, res_var, len_expr, div_s = m_ta.group(1), m_ta.group(2), m_ta.group(3), int(m_ta.group(4))
                        stride_t = java_prim_strides[prim_t]
                        if div_s != stride_t or "." in len_expr:
                            # `input.length / K` passed to `BitShuffle.unshuffle` is checked below via `divides_len_by_typesize`
                            pass
                        for pos_c, ep_c, j_args in called_jni_eps:
                            if pos_c < m_ta.start():
                                continue
                            if not any(re.fullmatch(re.escape(res_var), a.strip()) for a in j_args):
                                continue
                            if ep_c.divides_len_by_typesize:
                                # Native C++ side ALSO divides `length / typeSize` (symmetric agreement -> SAFE!)
                                j_checks.append(
                                    {
                                        "check": "smt_jni_truncated_array_alloc",
                                        "result": "UNSAT",
                                        "verdict": "SATISFIED",
                                        "expr": f"new {prim_t}[{len_expr} / {div_s}] (native_divides_typesize)",
                                    }
                                )
                                break
                            verdict_t, meta_t = _verify_java_jni_truncated_array_alloc(
                                len_expr,
                                stride_t,
                                body_j[:pos_c],
                                alignment_validators,
                                use_smt=use_smt,
                            )
                            j_checks.append(meta_t)
                            break

                if not j_checks:
                    continue

                j_nd = _ensure_ffi_surface_node(
                    root,
                    nodes,
                    by_file_line,
                    by_file_meth,
                    rel_path=jrel,
                    class_name=j_cls,
                    method_name=m_name,
                    start_line=s_ln,
                    end_line=e_ln,
                    language="java",
                    signal="jni_bridge",
                    raw_snippet=m_raw_snip,
                    exported=is_public_api,
                )
                j_nd.context.setdefault("smt_z3", []).extend(j_checks)
                smt_checks.extend(j_checks)
                sat_j = [r for r in j_checks if r["verdict"] == "VIOLATED"]
                unsat_j = [r for r in j_checks if r["verdict"] == "SATISFIED"]
                ffi_smt_sat += len(sat_j)
                ffi_smt_unsat += len(unsat_j)

                if sat_j:
                    r0 = sat_j[0]
                    e_viols = j_nd.context.setdefault("ir_ssa_explicit_violations", [])
                    if r0["check"] not in e_viols:
                        e_viols.append(r0["check"])
                    target_ep = next(
                        (ep_x for _, ep_x, ja_x in called_jni_eps if any(a.strip() in str(r0.get("expr", "")) or "Uncompress" in ep_x.exported_name or "shuffle" in ep_x.exported_name or "Compress" in ep_x.exported_name for a in ja_x)),
                        called_jni_eps[0][1] if called_jni_eps else None,
                    )
                    nf_t = target_ep.native_func if target_ep is not None else None
                    if nf_t is not None:
                        c_nd = _ensure_ffi_surface_node(
                            root,
                            nodes,
                            by_file_line,
                            by_file_meth,
                            rel_path=nf_t.rel_path,
                            class_name=nf_t.class_name,
                            method_name=nf_t.method_name,
                            start_line=nf_t.start_line,
                            end_line=nf_t.end_line,
                            language=nf_t.language,
                            signal="jni_bridge",
                            raw_snippet=nf_t.body,
                            exported=True,
                        )
                        _add_edge(j_nd, c_nd)
                    findings.append(
                        {
                            "violation_kind": r0["check"],
                            "sink_kind": "mem_copy_length",
                            "sink_signal": "jni_bridge",
                            "entry_symbol": j_nd.symbol,
                            "entry_class": j_nd.class_name,
                            "entry_method": j_nd.method_name,
                            "entry_rel_path": j_nd.file_path,
                            "entry_start_line": j_nd.start_line,
                            "entry_end_line": j_nd.end_line,
                            "entry_language": "java",
                            "sink_symbol": nf_t.symbol if nf_t else j_nd.symbol,
                            "sink_class": nf_t.class_name if nf_t else j_nd.class_name,
                            "sink_method": nf_t.method_name if nf_t else j_nd.method_name,
                            "sink_rel_path": nf_t.rel_path if nf_t else j_nd.file_path,
                            "sink_start_line": nf_t.start_line if nf_t else j_nd.start_line,
                            "sink_end_line": nf_t.end_line if nf_t else j_nd.end_line,
                            "sink_line": nf_t.start_line if nf_t else j_nd.start_line,
                            "sink_language": nf_t.language if nf_t else "java",
                            "hop_count": 2 if nf_t else 1,
                            "crosses_jni": True,
                            "guard_note": f"jni_bounds_sat:{r0['expr']}",
                            "witness_chain": [
                                {
                                    "symbol": j_nd.symbol,
                                    "rel_path": j_nd.file_path,
                                    "line": j_nd.start_line,
                                    "role": "entry_source",
                                    "detail": f"{r0['check']} on `{r0['expr']}` ({r0.get('witness', {})})",
                                },
                                *(
                                    [
                                        {
                                            "symbol": nf_t.symbol,
                                            "rel_path": nf_t.rel_path,
                                            "line": nf_t.start_line,
                                            "role": "jni_native_sink",
                                            "detail": f"crosses JNI into `{nf_t.symbol}`",
                                        }
                                    ]
                                    if nf_t
                                    else []
                                ),
                            ],
                        }
                    )
                elif unsat_j:
                    vg_j = j_nd.context.setdefault("ir_ssa_verified_guards", [])
                    if "ffi_bounds_safe" not in vg_j:
                        vg_j.append("ffi_bounds_safe")
                    j_nd.has_guard_check = True
                    j_nd.context["ffi_smt_proven_safe"] = True

        # Check E3: Caller-Guarded JNI Raw-Pointer `memcpy` Discharge (`caller_guarded_jni_bounds`)
        for c_meth, site_list in jni_call_sites_by_ep.items():
            if site_list and all(is_g for is_g, _, _ in site_list):
                discharged_jni_c_symbols.add(c_meth)

    return {
        "py_js_ext_summaries": py_js_ext_summaries,
        "ffi_native_targets": ffi_native_targets,
        "contracts": contracts,
        "extra_edges": extra_edges,
        "findings": findings,
        "smt_checks": smt_checks,
        "discharged_jni_c_symbols": discharged_jni_c_symbols,
        "stats": {
            "pyext_endpoints": pyext_cnt,
            "napi_endpoints": napi_cnt,
            "jni_endpoints": jni_cnt,
            "ffi_contracts_linked": len(contracts),
            "ffi_smt_sat": ffi_smt_sat,
            "ffi_smt_unsat": ffi_smt_unsat,
        },
    }
