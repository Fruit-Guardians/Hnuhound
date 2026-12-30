"""Deterministic C/C++ function chunker and static risk-signal tagger.

Extracted and generalized from ArkHound's `native_sink_parser.py` to support
standalone C/C++ and JNI native code preprocessing without external dependencies.
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any

from .java_parser import find_matching_brace_c_style, mask_ast_noise_spans, offset_to_line
from .models import SurfaceNode

NAMESPACE_RE = re.compile(r"^\s*namespace\s+([A-Za-z_][\w:]*)\s*\{", re.MULTILINE)

# Matches K&R and Allman multi-line C/C++ function/method definitions (including template qualifiers).
CPP_FUNC_DEF_RE = re.compile(
    r"^[ \t]*(?:(?:static|inline|virtual|constexpr|extern|explicit|friend|JNIEXPORT|__inline__|__forceinline|__noreturn|__hidden)[ \t]+|"
    r"(?:__attribute__\s*\(\([^)]*\)\)|__declspec\s*\([^)]*\))[ \t]+)*"
    r"(?:[A-Z_][A-Z0-9_]{2,}\s*\([^()\r\n]{1,64}\)[ \t]*|"
    r"(?:[A-Z_][A-Z0-9_]{2,}[ \t]+)?[\w:<>&*,][ \t\w:<>&*,]{0,120}?(?:[ \t]+|\*[ \t]*))"
    r"(?:(?:JNICALL|__fastcall|__cdecl|__stdcall|__thiscall|__usercall|__userpurge|[A-Z_][A-Z0-9_]{2,})[ \t]+)?"
    r"((?:[A-Za-z_]\w*(?:<[^<>;{}\r\n]{1,80}>)?::)*~?[A-Za-z_]\w*)[ \t]*(?:@<[A-Za-z0-9_:]+>[ \t]*)?(?:\r?\n[ \t]*)?"
    r"\(([^;{}]{0,600})\)[ \t]*(?:const[ \t]*)?(?:override[ \t]*)?(?:final[ \t]*)?"
    r"(?:noexcept(?:\([^)]*\))?[ \t]*)?(?:\r?\n[ \t]*)?\{",
    re.MULTILINE,
)

CPP_KEYWORDS: frozenset[str] = frozenset(
    {
        "if",
        "for",
        "while",
        "switch",
        "catch",
        "else",
        "return",
        "sizeof",
        "decltype",
        "alignof",
        "namespace",
        "class",
        "struct",
        "union",
        "enum",
        "extern",
        "do",
        "try",
        "typedef",
    }
)

# Static risk-signal rules for C/C++: (signal_name, base_weight, regex)
CPP_SIGNAL_RULES: tuple[tuple[str, float, re.Pattern[str]], ...] = (
    (
        "unsafe_mem_copy",
        22.0,
        re.compile(
            r"\b(?:memcpy|memmove|qmemcpy|__memcpy_chk|_memcpy_chk|strcpy|__strcpy_chk|strncpy|strcat|strncat|sprintf|__sprintf_chk|vsprintf|gets|sscanf|scanf)\s*\("
        ),
    ),
    (
        "alloc_lifecycle",
        18.0,
        re.compile(
            r"\b(?:malloc|calloc|realloc|free|alloca|valloc)\s*\(|"
            r"\bnew\s*\(\s*(?:std::)?nothrow\s*\)|\bdelete(?:\s*\[\s*\])?\s+[A-Za-z_]"
        ),
    ),
    (
        "ipc_deserialization",
        22.0,
        re.compile(
            r"\b(?:OnRemoteRequest|OnRemoteMessageRequest|MessageParcel|HdfSbufRead\w*|"
            r"ReadBuffer|ReadRawData|ReadUnpadBuffer|ReadUint32|ReadInt32|ReadString|"
            r"ReadFileDescriptor|ReadParcelable|readInplace|readCString|Unmarshalling)\s*\("
        ),
    ),
    (
        "kernel_driver_io",
        22.0,
        re.compile(
            r"\b(?:copy_from_user|copy_to_user|__copy_from_user|ioctl|"
            r"kmalloc|kzalloc|vmalloc|kvmalloc|OsalMemAlloc|OsalMemCalloc|mmap)\s*\("
        ),
    ),
    (
        "jni_bridge",
        20.0,
        re.compile(
            r"\b(?:JNIEXPORT|JNICALL|JNI_OnLoad|Java_[A-Za-z0-9_]+|GetStringUTFChars|GetStringUTFRegion|GetStringChars|"
            r"GetByteArrayElements|GetByteArrayRegion|GetDirectBufferAddress|GetPrimitiveArrayCritical|RegisterNatives)\b|\(\*\s*\(\s*_(?:QWORD|DWORD)\s*\*\s*\)\s*[A-Za-z_]\w*\s*\+\s*\d+"
        ),
    ),
    (
        "ffi_native_bridge",
        18.0,
        re.compile(
            r"\b(?:PyArg_ParseTuple(?:AndKeywords)?|PyMethodDef|PyModuleDef|PyBytes_AsStringAndSize|PyUnicode_AsUTF8(?:AndSize)?|"
            r"napi_get_cb_info|napi_get_value_string_(?:utf8|latin1|utf16)|napi_get_buffer_info|napi_get_typedarray_info|"
            r"napi_create_function|napi_set_named_property|Napi::CallbackInfo|Napi::ObjectWrap|DefineClass)\b"
        ),
    ),
    (
        "command_process",
        24.0,
        re.compile(r"\b(?:system|popen|execv|execve|execvp|execl|execlp|dlopen)\s*\("),
    ),
    (
        "concurrency_sync",
        15.0,
        re.compile(
            r"\b(?:std::mutex|pthread_mutex_lock|pthread_mutex_unlock|"
            r"lock_guard|unique_lock|shared_lock|std::thread|std::async|\.lock\s*\(\s*\)|\.unlock\s*\(\s*\))"
        ),
    ),
    (
        "file_path_toctou",
        15.0,
        re.compile(
            r"\b(?:access|stat|lstat|fstat|fopen|open|openat|unlink|chmod|chown|rename|realpath)\s*\("
        ),
    ),
    (
        "json_unchecked_access",
        16.0,
        re.compile(
            r"\bcJSON_GetObjectItem\s*\(|"
            r"(?:\.at\s*\(\s*\"[^\"\n]{1,64}\"\s*\)|\.get\s*<\s*(?:std::)?(?:string|int\w*|uint\w*|bool)\s*>\s*\(\s*\))"
        ),
    ),
    (
        "stream_archive_decode",
        20.0,
        re.compile(
            r"\b(?:inflate|inflateInit\w*|unzReadCurrentFile|ZipEntry|UnzipWithInflated|"
            r"avcodec_\w+|png_read_\w+|jpeg_read_\w+|avifDecoder\w*|Decompress\w*)\s*\("
        ),
    ),
    (
        "integer_arith_alloc",
        20.0,
        re.compile(
            r"(?:\b(?:malloc|calloc|realloc|alloca|memcpy|memmove|new\s+[A-Za-z_]\w*\s*\[)\s*"
            r"\(?[^;\n]{0,80}(?:\*|<<|\+)|\bresize\s*\([^;\n]{0,80}(?:\*|<<))"
        ),
    ),
    (
        "access_control_gate",
        15.0,
        re.compile(
            r"\b(?:VerifyPermission|VerifyCallingPermission\w*|VerifySystemApp|IsSystemApp|"
            r"VerifyCallingBundleSdkVersion|CheckCallingPermission|CheckPermission|"
            r"VerifyAccessToken|CheckAccessToken)\s*\("
        ),
    ),
    (
        "unchecked_container_access",
        16.0,
        re.compile(
            r"(?:\.(?:front|back)\s*\(\s*\)|"
            r"\b(?:auto|const\s+auto)\s+\w+\s*=\s*[\w.>-]+\.find\s*\([^)]+\))"
        ),
    ),
    (
        "raw_pointer_cast",
        12.0,
        re.compile(r"\b(?:reinterpret_cast|const_cast)\s*<"),
    ),
)

# Defensive checks used to detect sibling guard inconsistencies
CPP_GUARD_CHECK_RE = re.compile(
    r"(?:==\s*(?:nullptr|NULL|0)\b|!=\s*(?:nullptr|NULL|0)\b|"
    r"\b(?:VerifyPermission|CheckPermission|CheckCallingPermission|GetCallingUid|"
    r"GetCallingTokenId|IsSystemApp|lock_guard|unique_lock|shared_lock|"
    r"CHECK_AND_RETURN|CHECK_NULL|ASSERT|if\s*\(\s*!|if\s*\([^;\n]{1,60}(?:<=?|>=?)\s*0\b))"
)


def _detect_cpp_language(file_path: Path) -> str:
    ext = file_path.suffix.lower()
    if ext == ".c":
        return "c"
    return "cpp"


def _split_qualified_symbol(raw_symbol: str, fallback_class: str) -> tuple[str, str]:
    if "::" in raw_symbol:
        cls, meth = raw_symbol.rsplit("::", 1)
        return cls, meth
    return fallback_class, raw_symbol


def parse_cpp_file(
    file_path: Path,
    source_root: Path,
    *,
    min_func_lines: int = 2,
    max_file_bytes: int = 512_000,
    rel_path: str | None = None,
    brace_map: dict[int, int] | None = None,
    ast_methods: list[dict[str, Any]] | None = None,
) -> list[SurfaceNode]:
    """Parse a single C/C++/header file and extract function-level `SurfaceNode` items.

    When `ast_methods` from the Rust `tree-sitter` engine is provided, exact AST function
    spans and comment/raw-string masks are used directly instead of regex + brace-stack.
    """
    try:
        size = file_path.stat().st_size
        if size == 0 or size > max_file_bytes:
            return []
        text = file_path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return []

    if rel_path is None:
        try:
            rel_path = file_path.relative_to(source_root).as_posix()
        except ValueError:
            try:
                rel_path = file_path.resolve().relative_to(source_root.resolve()).as_posix()
            except ValueError:
                rel_path = file_path.as_posix()

    lang = _detect_cpp_language(file_path)
    ns_m = NAMESPACE_RE.search(text)
    module_name = ns_m.group(1) if ns_m else str(Path(rel_path).parent).replace("\\", "/")
    if module_name == ".":
        module_name = ""

    is_header = file_path.suffix.lower() in {".h", ".hpp", ".hh", ".hxx"}
    stem_low = file_path.stem.lower()
    is_client_proxy = (
        "/client/" in f"/{rel_path.lower()}/"
        or stem_low.endswith("_proxy")
        or stem_low.endswith("proxy")
    )

    nodes: list[SurfaceNode] = []
    seen_spans: set[tuple[int, int]] = set()

    # Build unified function candidates: (cls_name, meth_name, raw_sym, start_line, end_line, body, match_body)
    candidates: list[tuple[str, str, str, int, int, str, str]] = []
    if ast_methods is not None:
        for am in ast_methods:
            meth_name = str(am.get("method_name") or "").strip()
            bare_name = meth_name.lstrip("~")
            if not meth_name or bare_name in CPP_KEYWORDS:
                continue
            sc = int(am["start_char"])
            ec = int(am["end_char"])
            start_line = int(am["start_line"])
            end_line = int(am["end_line"])
            if end_line - start_line + 1 < min_func_lines or ec <= sc:
                continue
            body = text[sc:ec]
            # Heal unexpanded C export/visibility macro modifiers before function names (e.g. `voidpf ZLIB_INTERNAL zcalloc(...)`)
            if re.fullmatch(r"[A-Z_][A-Z0-9_]{2,}", bare_name):
                b_idx = body.find("{")
                hdr_s = body[:b_idx] if b_idx != -1 else body[:240]
                m_real = re.search(rf"\b{re.escape(bare_name)}\s+\**\s*([A-Za-z_]\w*)\s*\(", hdr_s)
                if m_real and m_real.group(1) not in CPP_KEYWORDS:
                    meth_name = m_real.group(1)
                    bare_name = meth_name
            explicit_cls = str(am.get("class_name") or "").strip()
            raw_sym = f"{explicit_cls}::{meth_name}" if explicit_cls else meth_name
            cls_name = explicit_cls or file_path.stem
            match_body = mask_ast_noise_spans(body, am.get("mask_spans"))
            candidates.append((cls_name, meth_name, raw_sym, start_line, end_line, body, match_body))
    else:
        for m in CPP_FUNC_DEF_RE.finditer(text):
            raw_sym = m.group(1).strip()
            bare_name = raw_sym.rsplit("::", 1)[-1].lstrip("~")
            if bare_name in CPP_KEYWORDS:
                continue

            open_brace = m.end() - 1
            if brace_map is not None:
                close_brace = brace_map.get(open_brace, -1)
                if close_brace == -1:
                    close_brace = find_matching_brace_c_style(text, open_brace)
            else:
                close_brace = find_matching_brace_c_style(text, open_brace)
            if close_brace == -1:
                continue

            start_line = offset_to_line(text, m.start())
            end_line = offset_to_line(text, close_brace)
            if end_line - start_line + 1 < min_func_lines:
                continue
            cls_name, meth_name = _split_qualified_symbol(raw_sym, file_path.stem)
            body = text[m.start() : close_brace + 1]
            candidates.append((cls_name, meth_name, raw_sym, start_line, end_line, body, body))

    for cls_name, meth_name, raw_sym, start_line, end_line, body, match_body in candidates:
        line_count = end_line - start_line + 1
        span = (start_line, end_line)
        if span in seen_spans:
            continue
        seen_spans.add(span)

        signals: list[str] = []
        base_score = 0.0
        for sig_name, weight, pat in CPP_SIGNAL_RULES:
            if pat.search(match_body):
                signals.append(sig_name)
                base_score += weight

        # Also capture quantifier-all verification methods (`Verify*ForAll`, `CheckAll*`) for logic inspection
        if not signals and re.search(r"(?:Verify|Check|Has|Require|Validate)\w*(?:ForAll|AllPermissions|AllRoles|All)\b", raw_sym, re.I):
            signals.append("access_control_gate")
            base_score += 15.0

        if not signals:
            continue

        has_guard = bool(CPP_GUARD_CHECK_RE.search(match_body))
        combo_bonus = min(15.0, max(0, len(signals) - 1) * 5.0)
        is_node_proxy = is_client_proxy or cls_name.endswith("Proxy")
        # Mild downweight for client-side proxy wrappers (ArkHound server-first prior)
        proxy_penalty = -6.0 if is_node_proxy else 0.0
        priority = round(max(1.0, base_score + combo_bonus + proxy_penalty), 2)

        raw_id = f"{lang}:{rel_path}:{start_line}:{raw_sym}"
        node_id = hashlib.sha1(raw_id.encode("utf-8")).hexdigest()[:12]

        nodes.append(
            SurfaceNode(
                node_id=node_id,
                language=lang,
                file_path=rel_path,
                module_name=module_name,
                class_name=cls_name,
                method_name=meth_name,
                start_line=start_line,
                end_line=end_line,
                line_count=line_count,
                signals=signals,
                has_guard_check=has_guard,
                priority_score=priority,
                context={
                    "is_header": is_header,
                    "is_client_proxy": is_node_proxy,
                },
                snippet=body,
            )
        )

    return nodes
