"""CPython, Node-API / node-addon-api, and Java/Kotlin JNI signature & binding parsers."""

from __future__ import annotations

import re

from .models import FFIParamSpec, _clean_c_out_var, _extract_call_args_at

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
