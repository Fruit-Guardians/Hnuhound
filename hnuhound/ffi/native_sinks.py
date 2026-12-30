"""C/C++ native function extraction and taint-to-sink summary synthesis."""

from __future__ import annotations

import re
from pathlib import Path

from ..cpp_parser import CPP_FUNC_DEF_RE, CPP_KEYWORDS
from ..java_parser import find_matching_brace_c_style, offset_to_line

from .models import (
    FFIParamSpec,
    NativeFuncRecord,
    NativeSinkEffect,
    _extract_call_args_at,
    _split_top_level_args,
    _strip_c_comments_keep_lines,
)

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
