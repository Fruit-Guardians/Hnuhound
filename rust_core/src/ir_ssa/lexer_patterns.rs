//! Official 233-slot JNI vtable table, compiled regex pool, comment stripper, and zero-allocation tokenizers.

use regex::Regex;
use std::sync::OnceLock;
use tree_sitter::Node;

use super::domain::*;
use super::file_lowering::{clean_java_type_ref, parse_params_with_types};

// ============================================================================
// 1. Official 233-Slot Oracle / Android NDK `JNINativeInterface` Function Table
// ============================================================================

pub(super) const JNI_FUNCTION_TABLE: [&str; 233] = [
    "reserved0", "reserved1", "reserved2", "reserved3",
    "GetVersion", "DefineClass", "FindClass", "FromReflectedMethod",
    "FromReflectedField", "ToReflectedMethod", "GetSuperclass", "IsAssignableFrom",
    "ToReflectedField", "Throw", "ThrowNew", "ExceptionOccurred",
    "ExceptionDescribe", "ExceptionClear", "FatalError", "PushLocalFrame",
    "PopLocalFrame", "NewGlobalRef", "DeleteGlobalRef", "DeleteLocalRef",
    "IsSameObject", "NewLocalRef", "EnsureLocalCapacity", "AllocObject",
    "NewObject", "NewObjectV", "NewObjectA", "GetObjectClass",
    "IsInstanceOf", "GetMethodID", "CallObjectMethod", "CallObjectMethodV",
    "CallObjectMethodA", "CallBooleanMethod", "CallBooleanMethodV", "CallBooleanMethodA",
    "CallByteMethod", "CallByteMethodV", "CallByteMethodA", "CallCharMethod",
    "CallCharMethodV", "CallCharMethodA", "CallShortMethod", "CallShortMethodV",
    "CallShortMethodA", "CallIntMethod", "CallIntMethodV", "CallIntMethodA",
    "CallLongMethod", "CallLongMethodV", "CallLongMethodA", "CallFloatMethod",
    "CallFloatMethodV", "CallFloatMethodA", "CallDoubleMethod", "CallDoubleMethodV",
    "CallDoubleMethodA", "CallVoidMethod", "CallVoidMethodV", "CallVoidMethodA",
    "CallNonvirtualObjectMethod", "CallNonvirtualObjectMethodV", "CallNonvirtualObjectMethodA",
    "CallNonvirtualBooleanMethod", "CallNonvirtualBooleanMethodV", "CallNonvirtualBooleanMethodA",
    "CallNonvirtualByteMethod", "CallNonvirtualByteMethodV", "CallNonvirtualByteMethodA",
    "CallNonvirtualCharMethod", "CallNonvirtualCharMethodV", "CallNonvirtualCharMethodA",
    "CallNonvirtualShortMethod", "CallNonvirtualShortMethodV", "CallNonvirtualShortMethodA",
    "CallNonvirtualIntMethod", "CallNonvirtualIntMethodV", "CallNonvirtualIntMethodA",
    "CallNonvirtualLongMethod", "CallNonvirtualLongMethodV", "CallNonvirtualLongMethodA",
    "CallNonvirtualFloatMethod", "CallNonvirtualFloatMethodV", "CallNonvirtualFloatMethodA",
    "CallNonvirtualDoubleMethod", "CallNonvirtualDoubleMethodV", "CallNonvirtualDoubleMethodA",
    "CallNonvirtualVoidMethod", "CallNonvirtualVoidMethodV", "CallNonvirtualVoidMethodA",
    "GetFieldID", "GetObjectField", "GetBooleanField", "GetByteField",
    "GetCharField", "GetShortField", "GetIntField", "GetLongField",
    "GetFloatField", "GetDoubleField", "SetObjectField", "SetBooleanField",
    "SetByteField", "SetCharField", "SetShortField", "SetIntField",
    "SetLongField", "SetFloatField", "SetDoubleField", "GetStaticMethodID",
    "CallStaticObjectMethod", "CallStaticObjectMethodV", "CallStaticObjectMethodA",
    "CallStaticBooleanMethod", "CallStaticBooleanMethodV", "CallStaticBooleanMethodA",
    "CallStaticByteMethod", "CallStaticByteMethodV", "CallStaticByteMethodA",
    "CallStaticCharMethod", "CallStaticCharMethodV", "CallStaticCharMethodA",
    "CallStaticShortMethod", "CallStaticShortMethodV", "CallStaticShortMethodA",
    "CallStaticIntMethod", "CallStaticIntMethodV", "CallStaticIntMethodA",
    "CallStaticLongMethod", "CallStaticLongMethodV", "CallStaticLongMethodA",
    "CallStaticFloatMethod", "CallStaticFloatMethodV", "CallStaticFloatMethodA",
    "CallStaticDoubleMethod", "CallStaticDoubleMethodV", "CallStaticDoubleMethodA",
    "CallStaticVoidMethod", "CallStaticVoidMethodV", "CallStaticVoidMethodA",
    "GetStaticFieldID", "GetStaticObjectField", "GetStaticBooleanField", "GetStaticByteField",
    "GetStaticCharField", "GetStaticShortField", "GetStaticIntField", "GetStaticLongField",
    "GetStaticFloatField", "GetStaticDoubleField", "SetStaticObjectField", "SetStaticBooleanField",
    "SetStaticByteField", "SetStaticCharField", "SetStaticShortField", "SetStaticIntField",
    "SetStaticLongField", "SetStaticFloatField", "SetStaticDoubleField", "NewString",
    "GetStringLength", "GetStringChars", "ReleaseStringChars", "NewStringUTF",
    "GetStringUTFLength", "GetStringUTFChars", "ReleaseStringUTFChars", "GetArrayLength",
    "NewObjectArray", "GetObjectArrayElement", "SetObjectArrayElement", "NewBooleanArray",
    "NewByteArray", "NewCharArray", "NewShortArray", "NewIntArray",
    "NewLongArray", "NewFloatArray", "NewDoubleArray", "GetBooleanArrayElements",
    "GetByteArrayElements", "GetCharArrayElements", "GetShortArrayElements", "GetIntArrayElements",
    "GetLongArrayElements", "GetFloatArrayElements", "GetDoubleArrayElements",
    "ReleaseBooleanArrayElements", "ReleaseByteArrayElements", "ReleaseCharArrayElements",
    "ReleaseShortArrayElements", "ReleaseIntArrayElements", "ReleaseLongArrayElements",
    "ReleaseFloatArrayElements", "ReleaseDoubleArrayElements", "GetBooleanArrayRegion",
    "GetByteArrayRegion", "GetCharArrayRegion", "GetShortArrayRegion", "GetIntArrayRegion",
    "GetLongArrayRegion", "GetFloatArrayRegion", "GetDoubleArrayRegion", "SetBooleanArrayRegion",
    "SetByteArrayRegion", "SetCharArrayRegion", "SetShortArrayRegion", "SetIntArrayRegion",
    "SetLongArrayRegion", "SetFloatArrayRegion", "SetDoubleArrayRegion", "RegisterNatives",
    "UnregisterNatives", "MonitorEnter", "MonitorExit", "GetJavaVM",
    "GetStringRegion", "GetStringUTFRegion", "GetPrimitiveArrayCritical",
    "ReleasePrimitiveArrayCritical", "GetStringCritical", "ReleaseStringCritical",
    "NewWeakGlobalRef", "DeleteWeakGlobalRef", "ExceptionCheck", "NewDirectByteBuffer",
    "GetDirectBufferAddress", "GetDirectBufferCapacity", "GetObjectRefType",
];

pub(super) fn lookup_jni_vtable_slot(byte_offset: usize, force_32bit: bool, force_64bit: bool) -> Option<&'static str> {
    if force_32bit {
        if byte_offset % 4 == 0 {
            let idx = byte_offset / 4;
            if (4..JNI_FUNCTION_TABLE.len()).contains(&idx) {
                return Some(JNI_FUNCTION_TABLE[idx]);
            }
        }
        return None;
    }
    if force_64bit || byte_offset >= JNI_FUNCTION_TABLE.len() * 4 {
        if byte_offset % 8 == 0 {
            let idx = byte_offset / 8;
            if (4..JNI_FUNCTION_TABLE.len()).contains(&idx) {
                return Some(JNI_FUNCTION_TABLE[idx]);
            }
        }
        return None;
    }
    // Ambiguous small offset without explicit _QWORD/_DWORD: prefer 8-byte (ARM64) if it lands on a common slot
    if byte_offset % 8 == 0 {
        let idx8 = byte_offset / 8;
        if (4..JNI_FUNCTION_TABLE.len()).contains(&idx8) {
            return Some(JNI_FUNCTION_TABLE[idx8]);
        }
    }
    if byte_offset % 4 == 0 {
        let idx4 = byte_offset / 4;
        if (4..JNI_FUNCTION_TABLE.len()).contains(&idx4) {
            return Some(JNI_FUNCTION_TABLE[idx4]);
        }
    }
    None
}


// ============================================================================
// 5. Regex Helpers for Decompiler Idioms (IDA JNI Vtable, Offsets, Guards)
// ============================================================================

pub(super) struct IrPatterns {
    pub(super) pkg_decl: Regex,
    pub(super) import_decl: Regex,
    pub(super) java_native_decl: Regex,
    pub(super) kt_fun_decl: Regex,
    pub(super) kt_class_decl: Regex,
    pub(super) jni_vtable_call: Regex,
    pub(super) fixed_array_decl: Regex,
    pub(super) register_natives_entry: Regex,
    pub(super) find_class_lit: Regex,
    pub(super) untrusted_source_call: Regex,
    pub(super) guard_host_call: Regex,
    pub(super) guard_path_call: Regex,
    pub(super) guard_escape_call: Regex,
    pub(super) guard_auth_call: Regex,
    pub(super) upper_bound_cmp: Regex,
    pub(super) lower_bound_cmp: Regex,
    pub(super) const_literal_only: Regex,
    pub(super) ident_tok: Regex,
}

pub(super) fn ir_patterns() -> &'static IrPatterns {
    static P: OnceLock<IrPatterns> = OnceLock::new();
    P.get_or_init(|| IrPatterns {
        pkg_decl: Regex::new(r"(?m)^\s*package\s+([A-Za-z_][\w.]*)(?:\s*;|\s*$)").unwrap(),
        import_decl: Regex::new(r"(?m)^\s*import\s+(?:static\s+)?([A-Za-z_][\w.]*\.[A-Za-z_$][\w$]*)\s*;?").unwrap(),
        java_native_decl: Regex::new(
            r"(?m)^[ \t]*(?:@[A-Za-z_][\w.]*(?:\([^)\n]{0,120}\))?\s+)*(?:(?:public|protected|private|static|final|synchronized)\s+)*native\s+[\w$.<>\[\]]+\s+([A-Za-z_$][\w$]*)\s*\(([^;{}]{0,420})\)\s*(?:throws\s+[\w$.\s,]+)?\s*;|^[ \t]*(?:@[A-Za-z_][\w.]*(?:\([^)\n]{0,120}\))?\s+)*(?:(?:public|protected|private|internal|override)\s+)*external\s+fun\s+([A-Za-z_$][\w$]*)\s*\(([^;{}]{0,420})\)",
        )
        .unwrap(),
        kt_fun_decl: Regex::new(
            r"(?m)^[ \t]*(?:@[A-Za-z_]\w*(?:\([^)\n]*\))?\s*)*(?:(?:public|protected|private|internal|override|open|final|suspend|inline|operator|infix)\s+)*fun\s+(?:<[^>\n]+>\s*)?(?:[A-Za-z_$][\w$.<>?]*\.)?([A-Za-z_$][\w$]*)\s*\(([^;{}]{0,360})\)\s*(?::\s*[A-Za-z_$][\w$.<>?,\s]{0,80}?)?\s*(?:\{|=\s*([^\n{]+))",
        )
        .unwrap(),
        kt_class_decl: Regex::new(r"\b(?:class|object|interface)\s+([A-Za-z_$][\w$]*)\b").unwrap(),
        // Matches IDA Hex-Rays JNIEnv vtable dereference:
        // `(*(__int64 (__fastcall **)(...))(*(_QWORD *)a1 + 1352LL))(a1, a3, 0LL)` or `(*(_DWORD *)(*a1 + 676))(...)`
        jni_vtable_call: Regex::new(
            r#"\(\s*\*\s*(?:\([^()]{0,140}\([^()]{0,140}\)\s*\([^()]{0,180}\)\s*\)|\(\s*(?:_QWORD|_DWORD|long|int|void)\s*\*\s*\*\s*\))?\s*\(\s*\*\s*(?:\(\s*(_QWORD|_DWORD|long|int|uint64_t|uint32_t)\s*\*\s*\))?\s*([A-Za-z_]\w*)\s*\+\s*(0x[0-9A-Fa-f]+|\d+)(?:[uUlL]{0,3})\s*\)\s*\)\s*\(((?:"(?:\\.|[^"\\])*"|[^;\n"]){0,320})\)"#,
        )
        .unwrap(),
        fixed_array_decl: Regex::new(
            r"\b(char|unsigned\s+char|uint8_t|int8_t|_BYTE|wchar_t|short|_WORD|int|uint32_t|int32_t|_DWORD|long|__int64|_QWORD)\s+([A-Za-z_]\w*)\s*\[\s*(0x[0-9A-Fa-f]+|\d+)\s*\]",
        )
        .unwrap(),
        register_natives_entry: Regex::new(
            r#"\{\s*(?:\([^{},]{1,32}\)\s*)?"([A-Za-z_$][\w$]*)"\s*,\s*(?:\([^{},]{1,32}\)\s*)?"\([^"]*\)[A-Za-z\[\]/;$]*"\s*,\s*(?:\([^{},]{1,48}\)\s*)*&?([A-Za-z_]\w*)(?:\s*\+\s*1)?\s*\}"#,
        )
        .unwrap(),
        find_class_lit: Regex::new(r#"(?:FindClass|\+\s*(?:48|24)(?:LL|L|U)?\s*\)\s*\))[^;\n]{0,80}"([A-Za-z0-9_/$]+)""#).unwrap(),
        untrusted_source_call: Regex::new(
            r"\b(?:getData|getDataString|getStringExtra|getIntExtra|getLongExtra|getByteArrayExtra|getStringArrayExtra|getParcelableExtra|getSerializableExtra|getCharSequenceExtra|getQueryParameter|getQueryParameters|parseUri|getParameter|getHeader|getInputStream|getNextEntry|ReadString|ReadCString|ReadBuffer|ReadRawData|ReadUnpadBuffer|ReadUint32|ReadInt32|ReadInt64|ReadUint64|copy_from_user|__copy_from_user|HdfSbufRead\w*|recv|recvfrom|getenv)\s*\(",
        )
        .unwrap(),
        guard_host_call: Regex::new(
            r#"\b(?:isWikimediaAuthority|isTrustedHost|isAllowedHost|verifyHost|validateHost|isValidHost)\s*\(|\.(?:equals|equalsIgnoreCase)\s*\(\s*"(?:https?://)?[A-Za-z0-9.-]+\.[A-Za-z]{2,}[^"]*"|\b(?:host|authority)\s*(?:==|!=)\s*"(?:https?://)?[A-Za-z0-9.-]+\.[A-Za-z]{2,}[^"]*"|\.endsWith\s*\(\s*"\.[A-Za-z0-9.-]+"|\.endsWith\s*\(\s*"\.\$\{"#,
        )
        .unwrap(),
        guard_path_call: Regex::new(
            r"\b(?:getCanonicalPath|getCanonicalFile|toRealPath|realpath|PathToRealPath|CanonicalizePath|WebViewAssetLoader|isSafePath|verifyPath)\b",
        )
        .unwrap(),
        guard_escape_call: Regex::new(
            r"\b(?:escapeshellarg|escapeshellcmd|JSONObject\.quote|escapeEcmaScript|SQLiteTokenizer|verifyWhere|sanitize\w*|shellEscape\w*)\s*\(",
        )
        .unwrap(),
        guard_auth_call: Regex::new(
            r"\b(?:checkCallingPermission|enforceCallingPermission|VerifyPermission|VerifyCallingPermission\w*|CheckPermission|IsSystemApp|VerifySystemApp|setObjectInputFilter|ObjectInputFilter|FLAG_IMMUTABLE)\b",
        )
        .unwrap(),
        // Matches upper-bound comparisons like `len <= 128`, `len < sizeof(buf)`, `a4 > 0x80`, `(unsigned int)v5 <= 0x7F`
        upper_bound_cmp: Regex::new(
            r"(?:\(\s*unsigned(?:\s+int|\s+long|\s+__int64)?\s*\)\s*([A-Za-z_]\w*)\s*(?:<=|<|>|>=)\s*(?:0x[0-9A-Fa-f]+|\d+|sizeof\s*\([^)]+\)|[A-Z_][A-Z0-9_]{2,}))|(?:\b([A-Za-z_]\w*)\s*(?:<=|<|>|>=)\s*(?:0x[0-9A-Fa-f]+|[1-9]\d*|sizeof\s*\([^)]+\)|[A-Z_][A-Z0-9_]{2,}|[A-Za-z_]\w*\.(?:length|size)\b))",
        )
        .unwrap(),
        // Matches signed lower-bound-only check `v5 < 0`, `v5 >= 0`, `a4 <= 0`
        lower_bound_cmp: Regex::new(r"\b([A-Za-z_]\w*)\s*(?:<|>=|<=|>)\s*0\b").unwrap(),
        const_literal_only: Regex::new(
            r#"^\s*(?:"(?:\\.|[^"\\+$])*"|'(?:\\.|[^'\\])*'|-?(?:0x[0-9A-Fa-f]+|\d+(?:\.\d+)?)[uUlLfF]*|true|false|null|nullptr|NULL)\s*$"#,
        )
        .unwrap(),
        ident_tok: Regex::new(r"\b([A-Za-z_$][\w$]*)\b").unwrap(),
    })
}

pub(super) fn parse_int_any(s: &str) -> Option<usize> {
    let t = s.trim().trim_end_matches(|c: char| matches!(c, 'u' | 'U' | 'l' | 'L'));
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        usize::from_str_radix(hex, 16).ok()
    } else {
        t.parse::<usize>().ok()
    }
}

pub(super) fn ntext<'a>(src: &'a str, node: Node) -> &'a str {
    let s = node.start_byte().min(src.len());
    let e = node.end_byte().min(src.len());
    if s <= e && src.is_char_boundary(s) && src.is_char_boundary(e) {
        &src[s..e]
    } else {
        ""
    }
}

pub(super) fn byte_to_line_1based(src: &str, pos: usize) -> usize {
    let p = pos.min(src.len());
    src.as_bytes()[..p].iter().filter(|&&b| b == b'\n').count() + 1
}


pub(super) fn strip_inline_code_comments(s: &str) -> String {
    let bytes = s.as_bytes();
    let n = bytes.len();
    let mut out = String::with_capacity(n);
    let mut i = 0usize;
    let mut in_q: u8 = 0;
    while i < n {
        let b = bytes[i];
        if in_q != 0 {
            if b == b'\\' && i + 1 < n {
                let ch_len = s[i..].chars().next().map(char::len_utf8).unwrap_or(1);
                out.push_str(&s[i..i + ch_len]);
                i += ch_len;
                if i < n {
                    let ch2_len = s[i..].chars().next().map(char::len_utf8).unwrap_or(1);
                    out.push_str(&s[i..i + ch2_len]);
                    i += ch2_len;
                }
                continue;
            }
            if b == in_q {
                in_q = 0;
            }
            let ch_len = s[i..].chars().next().map(char::len_utf8).unwrap_or(1);
            out.push_str(&s[i..i + ch_len]);
            i += ch_len;
            continue;
        }
        if b == b'/' && i + 1 < n && bytes[i + 1] == b'/' {
            i += 2;
            while i < n && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < n && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < n && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                if bytes[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            i = (i + 2).min(n);
            out.push(' ');
            continue;
        }
        if b == b'"' || b == b'\'' {
            in_q = b;
        }
        let ch_len = s[i..].chars().next().map(char::len_utf8).unwrap_or(1);
        out.push_str(&s[i..i + ch_len]);
        i += ch_len;
    }
    out
}


pub(super) fn ida_type_stride(ty: &str) -> usize {
    let t = ty.trim();
    if t.contains('*') || matches!(t, "_QWORD" | "long" | "uint64_t" | "int64_t") {
        8
    } else if matches!(t, "_DWORD" | "int" | "uint32_t" | "int32_t") {
        4
    } else if matches!(t, "_WORD" | "short") {
        2
    } else {
        1
    }
}

pub(super) fn is_jni_data_or_bridge_api(name: &str) -> bool {
    matches!(
        name,
        "GetStringUTFChars"
            | "GetStringChars"
            | "GetStringCritical"
            | "GetStringUTFLength"
            | "GetStringLength"
            | "GetArrayLength"
            | "GetByteArrayElements"
            | "GetIntArrayElements"
            | "GetCharArrayElements"
            | "GetPrimitiveArrayCritical"
            | "GetDirectBufferAddress"
            | "GetStringUTFRegion"
            | "GetStringRegion"
            | "GetByteArrayRegion"
            | "NewStringUTF"
            | "FindClass"
            | "GetMethodID"
            | "GetStaticMethodID"
            | "CallVoidMethod"
            | "CallObjectMethod"
            | "CallBooleanMethod"
            | "CallIntMethod"
            | "CallLongMethod"
            | "CallStaticVoidMethod"
            | "CallStaticObjectMethod"
            | "CallStaticBooleanMethod"
            | "CallStaticIntMethod"
            | "CallStaticLongMethod"
    )
}

// ============================================================================
// 7. Lightweight Expression / Parameter Tokenizers (Zero-Allocation Slices)
// ============================================================================

pub(super) fn matching_outer_parens(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() < 2 || bytes[0] != b'(' || bytes[bytes.len() - 1] != b')' {
        return false;
    }
    let mut depth = 0i32;
    let mut in_q = 0u8;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if in_q != 0 {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == in_q {
                in_q = 0;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' | b'\'' => in_q = b,
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 && i + 1 < bytes.len() {
                    return false;
                }
            }
            _ => {}
        }
        i += 1;
    }
    depth == 0
}

pub(super) fn strip_leading_c_cast(s: &str) -> Option<&str> {
    if !s.starts_with('(') {
        return None;
    }
    let rp = s.find(')')?;
    if rp > 48 || rp + 1 >= s.len() {
        return None;
    }
    let inside = s[1..rp].trim();
    let after = s[rp + 1..].trim();
    if after.is_empty() || after.starts_with('(') && inside.contains('*') && inside.contains('(') {
        // Function-pointer cast `(*(__int64 (**)(...))(...))(args)` — do NOT strip!
        return None;
    }
    if after.starts_with('.') || after.starts_with("->") || after.starts_with('+') || after.starts_with('-') || after.starts_with(')') {
        return None;
    }
    let looks_like_type = inside.ends_with('*')
        || matches!(
            inside,
            "int" | "long" | "char" | "short" | "unsigned int" | "unsigned long" | "size_t"
                | "__int64" | "__int32" | "__int16" | "__int8" | "uint64_t" | "uint32_t" | "int64_t" | "int32_t"
                | "_QWORD" | "_DWORD" | "_WORD" | "_BYTE" | "Intent" | "String" | "CharSequence"
        )
        || inside.starts_with("const ")
        || inside.starts_with("unsigned ")
        || inside.starts_with("signed ")
        || (inside.chars().next().map(|c| c.is_ascii_uppercase()).unwrap_or(false)
            && inside.chars().all(|c| c.is_alphanumeric() || matches!(c, '_' | '$' | '.' | '?' | '<' | '>' | ' ')));
    if looks_like_type {
        Some(after)
    } else {
        None
    }
}

pub(super) fn split_top_level_args(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut in_q = '\0';
    let mut esc = false;
    let mut cur = String::new();
    for ch in s.chars() {
        if in_q != '\0' {
            cur.push(ch);
            if esc {
                esc = false;
            } else if ch == '\\' {
                esc = true;
            } else if ch == in_q {
                in_q = '\0';
            }
            continue;
        }
        match ch {
            '"' | '\'' => {
                in_q = ch;
                cur.push(ch);
            }
            '(' | '[' | '{' => {
                depth += 1;
                cur.push(ch);
            }
            ')' | ']' | '}' => {
                depth = (depth - 1).max(0);
                cur.push(ch);
            }
            ',' if depth == 0 => {
                let t = cur.trim();
                if !t.is_empty() {
                    out.push(t.to_string());
                }
                cur.clear();
            }
            _ => cur.push(ch),
        }
    }
    let t = cur.trim();
    if !t.is_empty() {
        out.push(t.to_string());
    }
    out
}

pub(super) fn split_top_level_assignment(stmt: &str) -> Option<(&str, bool, &str)> {
    let bytes = stmt.as_bytes();
    let mut depth = 0i32;
    let mut in_q = 0u8;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if in_q != 0 {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == in_q {
                in_q = 0;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' | b'\'' => in_q = b,
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth = (depth - 1).max(0),
            b'=' if depth == 0 => {
                let prev = if i > 0 { bytes[i - 1] } else { 0 };
                let next = if i + 1 < bytes.len() { bytes[i + 1] } else { 0 };
                if next == b'=' || matches!(prev, b'=' | b'!' | b'<' | b'>') {
                    i += 2;
                    continue;
                }
                if prev == b'+' && i >= 2 {
                    return Some((&stmt[..i - 1], true, &stmt[i + 1..]));
                }
                return Some((&stmt[..i], false, &stmt[i + 1..]));
            }
            _ => {}
        }
        i += 1;
    }
    None
}

pub(super) fn split_top_level_binary_plus(expr: &str) -> Vec<&str> {
    let bytes = expr.as_bytes();
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut in_q = 0u8;
    let mut last = 0usize;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if in_q != 0 {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == in_q {
                in_q = 0;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' | b'\'' => in_q = b,
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth = (depth - 1).max(0),
            b'+' if depth == 0 => {
                let prev = if i > 0 { bytes[i - 1] } else { 0 };
                let next = if i + 1 < bytes.len() { bytes[i + 1] } else { 0 };
                if prev != b'+' && next != b'+' && next != b'=' {
                    let seg = expr[last..i].trim();
                    if !seg.is_empty() {
                        out.push(seg);
                    }
                    last = i + 1;
                }
            }
            _ => {}
        }
        i += 1;
    }
    if !out.is_empty() {
        let tail = expr[last..].trim();
        if !tail.is_empty() {
            out.push(tail);
        }
    }
    out
}

pub(super) fn parse_lhs_var_decl(lhs: &str) -> Option<(Option<String>, String)> {
    let t = lhs.trim();
    if t.is_empty() || t.contains('(') || t.contains('[') {
        return None;
    }
    // Kotlin `val x: Type` or `var x`
    if let Some(rest) = t.strip_prefix("val ").or_else(|| t.strip_prefix("var ")) {
        let (vname, ty_opt) = match rest.split_once(':') {
            Some((vn, ty)) => (vn.trim(), Some(ty.trim().rsplit('.').next().unwrap_or("").to_string())),
            None => (rest.trim(), None),
        };
        if is_valid_ident(vname) {
            return Some((ty_opt, vname.to_string()));
        }
        return None;
    }
    if is_valid_ident(t) {
        return Some((None, t.to_string()));
    }
    // C/Java `const char *v6` or `StringBuilder sb` or `final Intent next`
    let cleaned = t.replace('*', " ").replace('&', " ");
    let mut parts: Vec<&str> = cleaned
        .split_whitespace()
        .filter(|w| !matches!(*w, "final" | "const" | "volatile" | "register" | "unsigned" | "signed" | "struct"))
        .collect();
    let vname = parts.pop()?;
    if !is_valid_ident(vname) {
        return None;
    }
    let ty = parts
        .last()
        .map(|s| s.split('<').next().unwrap_or(s).rsplit('.').next().unwrap_or(s).to_string());
    Some((ty, vname.to_string()))
}

pub(super) fn is_valid_ident(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_alphabetic() || first == '_' || first == '$')
        && chars.all(|c| c.is_alphanumeric() || c == '_' || c == '$')
}

pub(super) fn find_trailing_brace_open(expr: &str) -> Option<usize> {
    let bytes = expr.as_bytes();
    if bytes.last().copied() != Some(b'}') {
        return None;
    }
    let mut depth = 0i32;
    let mut in_q = 0u8;
    let mut i = bytes.len();
    while i > 0 {
        i -= 1;
        let b = bytes[i];
        if in_q != 0 {
            if b == in_q && (i == 0 || bytes[i - 1] != b'\\') {
                in_q = 0;
            }
            continue;
        }
        match b {
            b'"' | b'\'' => in_q = b,
            b'}' => depth += 1,
            b'{' => {
                depth -= 1;
                if depth == 0 {
                    return if i > 0 { Some(i) } else { None };
                }
            }
            _ => {}
        }
    }
    None
}

pub(super) fn parse_lambda_param_list(lhs: &str) -> Option<Vec<(String, String)>> {
    let t = lhs.trim();
    if t == "()" {
        return Some(Vec::new());
    }
    if is_valid_ident(t) && !matches!(t, "case" | "default" | "return" | "throw" | "new") {
        return Some(vec![(t.to_string(), String::new())]);
    }
    if t.starts_with('(') && t.ends_with(')') && matching_outer_parens(t) {
        let inner = t[1..t.len() - 1].trim();
        if inner.is_empty() {
            return Some(Vec::new());
        }
        let segs = split_top_level_args(inner);
        let mut out = Vec::with_capacity(segs.len());
        for seg in segs {
            let s = seg.trim();
            if s.is_empty() || s.contains('(') || s.contains('=') {
                return None;
            }
            if is_valid_ident(s) {
                out.push((s.to_string(), String::new()));
            } else {
                let (ns, ts) = parse_params_with_types(s, s.contains(':'));
                if ns.len() == 1 {
                    out.push((ns[0].clone(), ts.into_iter().next().unwrap_or_default()));
                } else {
                    return None;
                }
            }
        }
        return Some(out);
    }
    None
}

pub(super) fn parse_top_level_java_or_kt_lambda(expr: &str) -> Option<(Vec<(String, String)>, &str)> {
    let t = expr.trim();
    if t.len() < 4 {
        return None;
    }
    if t.starts_with('{') && t.ends_with('}') && find_matching_brace(t, 0) == Some(t.len() - 1) {
        let inner = t[1..t.len() - 1].trim();
        if inner.is_empty() {
            return Some((Vec::new(), ""));
        }
        let p = ir_patterns();
        let segs_check = split_top_level_args(inner);
        if !inner.contains(';') && !inner.contains("->") && segs_check.iter().all(|x| p.const_literal_only.is_match(x)) {
            return None;
        }
        let bytes = inner.as_bytes();
        let mut d = 0i32;
        let mut in_q = 0u8;
        let mut arrow_at = None;
        let mut i = 0;
        while i + 1 < bytes.len() {
            let b = bytes[i];
            if in_q != 0 {
                if b == b'\\' {
                    i += 2;
                    continue;
                }
                if b == in_q {
                    in_q = 0;
                }
                i += 1;
                continue;
            }
            match b {
                b'"' | b'\'' => in_q = b,
                b'(' | b'[' | b'{' => d += 1,
                b')' | b']' | b'}' => d = (d - 1).max(0),
                b';' | b'\n' if d == 0 => break,
                b'-' if d == 0 && bytes[i + 1] == b'>' => {
                    arrow_at = Some(i);
                    break;
                }
                _ => {}
            }
            i += 1;
        }
        if let Some(ai) = arrow_at {
            let raw_ps = inner[..ai].trim();
            let body_s = inner[ai + 2..].trim();
            let mut params = Vec::new();
            for seg in split_top_level_args(raw_ps) {
                let st = seg.trim();
                if st.is_empty() || st == "_" {
                    params.push(("_".to_string(), String::new()));
                } else if let Some((pn, pt)) = st.split_once(':') {
                    if is_valid_ident(pn.trim()) {
                        params.push((pn.trim().to_string(), clean_java_type_ref(pt)));
                    } else {
                        return None;
                    }
                } else if is_valid_ident(st) {
                    params.push((st.to_string(), String::new()));
                } else {
                    return None;
                }
            }
            return Some((params, body_s));
        }
        let has_it = p.ident_tok.captures_iter(inner).any(|c| &c[1] == "it");
        let params = if has_it {
            vec![("it".to_string(), String::new())]
        } else {
            Vec::new()
        };
        return Some((params, inner));
    }

    if !t.contains("->") {
        return None;
    }
    let bytes = t.as_bytes();
    let mut d = 0i32;
    let mut in_q = 0u8;
    let mut i = 0;
    while i + 1 < bytes.len() {
        let b = bytes[i];
        if in_q != 0 {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == in_q {
                in_q = 0;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' | b'\'' => in_q = b,
            b'(' | b'[' | b'{' => d += 1,
            b')' | b']' | b'}' => d = (d - 1).max(0),
            b'-' if d == 0 && bytes[i + 1] == b'>' => {
                let lhs = t[..i].trim();
                let rhs = t[i + 2..].trim();
                if !rhs.is_empty() {
                    if let Some(ps) = parse_lambda_param_list(lhs) {
                        return Some((ps, rhs));
                    }
                }
                return None;
            }
            _ => {}
        }
        i += 1;
    }
    None
}

pub(super) fn parse_top_level_call(expr: &str) -> Option<(Option<String>, String, &str)> {
    let t = expr.trim();
    if !t.ends_with(')') {
        return None;
    }
    let bytes = t.as_bytes();
    // Find the matching `(` for the trailing `)`
    let mut depth = 0i32;
    let mut in_q = 0u8;
    let mut open_lp = None;
    for (idx, &b) in bytes.iter().enumerate() {
        if in_q != 0 {
            if b == in_q && (idx == 0 || bytes[idx - 1] != b'\\') {
                in_q = 0;
            }
            continue;
        }
        match b {
            b'"' | b'\'' => in_q = b,
            b'(' => {
                if depth == 0 {
                    open_lp = Some(idx);
                }
                depth += 1;
            }
            b')' => {
                depth -= 1;
                if depth == 0 && idx + 1 < bytes.len() {
                    // Closed before end of expression (e.g. `(*env)->GetStringUTFChars(...)` or `a().b()`)
                    open_lp = None;
                }
            }
            _ => {}
        }
    }
    let lp = open_lp?;
    let head = t[..lp].trim();
    let args_slice = &t[lp + 1..t.len() - 1];
    let is_deref_arrow_call = head
        .rsplit_once("->")
        .map(|(_, m)| is_valid_ident(m.trim()))
        .unwrap_or(false);
    if head.is_empty()
        || (head.starts_with('(')
            && !is_deref_arrow_call
            && (!head.contains('.') || head.contains("->") || head.contains('*')))
    {
        return None;
    }
    if let Some((recv, meth)) = head.rsplit_once("->") {
        let m = meth.trim();
        if is_valid_ident(m) {
            return Some((Some(recv.trim().to_string()), m.to_string(), args_slice));
        }
    }
    if let Some((recv, meth)) = head.rsplit_once('.') {
        let m = meth.trim();
        let r = recv.trim().trim_end_matches('?');
        if is_valid_ident(m) {
            return Some((Some(r.to_string()), m.to_string(), args_slice));
        }
    }
    if let Some((recv, meth)) = head.rsplit_once("::") {
        let m = meth.trim();
        if is_valid_ident(m) {
            return Some((Some(recv.trim().to_string()), m.to_string(), args_slice));
        }
    }
    if is_valid_ident(head) && !matches!(head, "if" | "while" | "for" | "switch" | "return" | "sizeof") {
        return Some((None, head.to_string(), args_slice));
    }
    None
}

pub(super) fn normalize_const_atom_lit(raw: &str) -> String {
    let t = raw.trim().trim_matches('"').trim_matches('\'');
    if let Some(n) = parse_int_any(t) {
        return n.to_string();
    }
    t.to_string()
}

pub(super) fn extract_string_lit(raw: &str) -> Option<String> {
    let t = raw.trim();
    if t.len() >= 2 && t.starts_with('"') && t.ends_with('"') && !t[1..t.len() - 1].contains('"') {
        Some(t[1..t.len() - 1].to_string())
    } else {
        None
    }
}

pub(super) fn extract_switch_case_literal(arm_txt: &str) -> Option<String> {
    let rest = arm_txt.strip_prefix("case ")?.trim();
    let end_idx = rest.find(|c| matches!(c, ':' | '-'))?;
    let lit = rest[..end_idx].trim();
    if lit.is_empty() || lit.contains(',') {
        return None;
    }
    Some(normalize_const_atom_lit(lit))
}

pub(super) fn parse_indexed_slot(s: &str) -> Option<(&str, String)> {
    let t = s.trim();
    if !t.ends_with(']') {
        return None;
    }
    let lb = t.find('[')?;
    let base = t[..lb].trim();
    if !is_valid_ident(base) {
        return None;
    }
    let inner = t[lb + 1..t.len() - 1].trim();
    if inner.is_empty() || inner.contains('[') {
        return None;
    }
    if let Some(n) = parse_int_any(inner) {
        return Some((base, n.to_string()));
    }
    if let Some(sl) = extract_string_lit(inner) {
        return Some((base, sl));
    }
    None
}

pub(super) fn parse_ida_deref_offset(s: &str) -> Option<(&str, usize)> {
    let rest = s.trim().strip_prefix('*')?.trim();
    if !rest.starts_with('(') {
        return None;
    }
    let mut depth = 0i32;
    let mut first_rp = None;
    for (i, b) in rest.bytes().enumerate() {
        match b {
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    first_rp = Some(i);
                    break;
                }
            }
            _ => {}
        }
    }
    let rp = first_rp?;
    let inside_first = rest[1..rp].trim();
    let after_first = rest[rp + 1..].trim();

    if !after_first.is_empty() {
        let mut inner = after_first;
        if inner.starts_with('(') && inner.ends_with(')') && matching_outer_parens(inner) {
            inner = inner[1..inner.len() - 1].trim();
        }
        let parts = split_top_level_binary_plus(inner);
        if parts.len() == 2 {
            if let Some(off_n) = parse_int_any(parts[1]) {
                let mut base_s = parts[0].trim();
                let mut mult = 1usize;
                if let Some(after_c) = strip_leading_c_cast(base_s) {
                    if let Some(lp_c) = base_s.find(')') {
                        let cast_ty = base_s[1..lp_c].trim().trim_end_matches('*').trim();
                        mult = ida_type_stride(cast_ty);
                    }
                    base_s = after_c.trim();
                }
                return Some((base_s, off_n * mult));
            }
        } else if is_valid_ident(inner) && inside_first.contains('*') {
            return Some((inner, 0));
        }
    } else if matching_outer_parens(rest) {
        let parts = split_top_level_binary_plus(inside_first);
        if parts.len() == 2 {
            if let Some(off_n) = parse_int_any(parts[1]) {
                let mut base_s = parts[0].trim();
                let mut mult = 1usize;
                if let Some(after_c) = strip_leading_c_cast(base_s) {
                    if let Some(lp_c) = base_s.find(')') {
                        let cast_ty = base_s[1..lp_c].trim().trim_end_matches('*').trim();
                        mult = ida_type_stride(cast_ty);
                    }
                    base_s = after_c.trim();
                }
                return Some((base_s, off_n * mult));
            }
        }
    }
    None
}

pub(super) fn split_top_level_ternary(expr: &str) -> Option<(&str, &str, &str)> {
    let bytes = expr.as_bytes();
    let mut depth = 0i32;
    let mut in_q = 0u8;
    let mut q_pos = None;
    let mut nested_q = 0i32;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if in_q != 0 {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == in_q {
                in_q = 0;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' | b'\'' => in_q = b,
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth = (depth - 1).max(0),
            b'?' if depth == 0 => {
                if i + 1 < bytes.len() && bytes[i + 1] == b'.' {
                    i += 2;
                    continue;
                }
                if q_pos.is_none() {
                    q_pos = Some(i);
                } else {
                    nested_q += 1;
                }
            }
            b':' if depth == 0 && q_pos.is_some() => {
                if i + 1 < bytes.len() && bytes[i + 1] == b':' {
                    i += 2;
                    continue;
                }
                if nested_q > 0 {
                    nested_q -= 1;
                } else {
                    let qp = q_pos.unwrap();
                    return Some((expr[..qp].trim(), expr[qp + 1..i].trim(), expr[i + 1..].trim()));
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

pub(super) fn parse_indirect_c_call(expr: &str) -> Option<(String, &str)> {
    let t = expr.trim();
    if !t.starts_with('(') || !t.ends_with(')') {
        return None;
    }
    let bytes = t.as_bytes();
    let mut depth = 0i32;
    let mut in_q = 0u8;
    let mut first_close = None;
    for (i, &b) in bytes.iter().enumerate() {
        if in_q != 0 {
            if b == in_q && (i == 0 || bytes[i - 1] != b'\\') {
                in_q = 0;
            }
            continue;
        }
        match b {
            b'"' | b'\'' => in_q = b,
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    first_close = Some(i);
                    break;
                }
            }
            _ => {}
        }
    }
    let fc = first_close?;
    if fc + 2 > t.len() {
        return None;
    }
    let after = t[fc + 1..].trim();
    if !after.starts_with('(') || !after.ends_with(')') || !matching_outer_parens(after) {
        return None;
    }
    let callee_inner = t[1..fc].trim();
    if let Some(stripped) = callee_inner.strip_prefix('*') {
        let st = stripped.trim();
        if is_valid_ident(st) {
            return Some((st.to_string(), &after[1..after.len() - 1]));
        }
        // Normalize IDA function-pointer cast `*(__int64 (__fastcall **)(const char *))(ops + 16)` -> `*(_QWORD *)(ops + 16)`
        if st.starts_with('(') {
            let mut d = 0i32;
            for (k, ch) in st.bytes().enumerate() {
                if ch == b'(' {
                    d += 1;
                } else if ch == b')' {
                    d -= 1;
                    if d == 0 {
                        let tail = st[k + 1..].trim();
                        if !tail.is_empty() {
                            return Some((format!("*(_QWORD *){tail}"), &after[1..after.len() - 1]));
                        }
                        break;
                    }
                }
            }
        }
    }
    Some((callee_inner.to_string(), &after[1..after.len() - 1]))
}


pub(super) fn find_matching_brace(text: &str, open_idx: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut depth = 0i32;
    let mut in_q = 0u8;
    let mut i = open_idx;
    while i < bytes.len() {
        let b = bytes[i];
        if in_q != 0 {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == in_q {
                in_q = 0;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' | b'\'' => in_q = b,
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}


pub(super) fn is_sdk_version_condition(cond: &str) -> bool {
    cond.contains("SDK_INT")
        || cond.contains("Build.VERSION")
        || cond.contains("VERSION_CODES")
        || cond.contains("BuildCompat.isAtLeast")
}

pub(super) fn parse_single_flag_atom(raw: &str, in_intent_flag_ctx: bool) -> Option<IntentFlagMask> {
    let t = raw.trim();
    if t.is_empty() {
        return None;
    }
    if t.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$' || c == '.') {
        let tail = t.rsplit('.').next().unwrap_or(t).trim();
        match tail {
            "FLAG_IMMUTABLE" => return Some(IFLAG_PI_IMMUTABLE),
        "FLAG_MUTABLE" => return Some(IFLAG_PI_MUTABLE),
        "FLAG_UPDATE_CURRENT" => return Some(IFLAG_PI_UPDATE_CURRENT),
        "FLAG_ONE_SHOT" => return Some(IFLAG_PI_ONE_SHOT),
        "FLAG_GRANT_READ_URI_PERMISSION" => return Some(IFLAG_GRANT_READ_URI),
        "FLAG_GRANT_WRITE_URI_PERMISSION" => return Some(IFLAG_GRANT_WRITE_URI),
        "FLAG_GRANT_PERSISTABLE_URI_PERMISSION" => return Some(IFLAG_GRANT_PERSISTABLE_URI),
        "FLAG_GRANT_PREFIX_URI_PERMISSION" => return Some(IFLAG_GRANT_PREFIX_URI),
            _ if tail.starts_with("FLAG_") && tail.chars().all(|c| c.is_ascii_uppercase() || c == '_' || c.is_ascii_digit()) => {
                return Some(IFLAG_NONE);
            }
            _ => {}
        }
    }
    if let Some(n) = parse_int_any(t) {
        if n == 0 {
            return Some(IFLAG_NONE);
        }
        let mut mask = IFLAG_NONE;
        if (n & 0x0400_0000) != 0 {
            mask |= IFLAG_PI_IMMUTABLE;
        }
        if (n & 0x0200_0000) != 0 {
            mask |= IFLAG_PI_MUTABLE;
        }
        if (n & 0x0800_0000) != 0 {
            mask |= IFLAG_PI_UPDATE_CURRENT;
        }
        if (n & 0x4000_0000) != 0 {
            mask |= IFLAG_PI_ONE_SHOT;
        }
        if in_intent_flag_ctx {
            if (n & 0x01) != 0 {
                mask |= IFLAG_GRANT_READ_URI;
            }
            if (n & 0x02) != 0 {
                mask |= IFLAG_GRANT_WRITE_URI;
            }
            if (n & 0x40) != 0 {
                mask |= IFLAG_GRANT_PERSISTABLE_URI;
            }
            if (n & 0x80) != 0 {
                mask |= IFLAG_GRANT_PREFIX_URI;
            }
        }
        if mask != IFLAG_NONE || in_intent_flag_ctx {
            return Some(mask);
        }
    }
    None
}

pub(super) fn split_top_level_bitwise_op(expr: &str) -> Option<(&str, FlagBitOp, &str)> {
    let bytes = expr.as_bytes();
    let n = bytes.len();
    let mut depth = 0i32;
    let mut in_q = 0u8;
    let mut i = 0usize;
    let mut found_or: Option<(usize, usize)> = None;
    let mut found_and: Option<(usize, usize)> = None;

    while i < n {
        let b = bytes[i];
        if in_q != 0 {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == in_q {
                in_q = 0;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' | b'\'' => in_q = b,
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth = (depth - 1).max(0),
            b'|' if depth == 0 => {
                let prev_pipe = i > 0 && bytes[i - 1] == b'|';
                let next_pipe = i + 1 < n && bytes[i + 1] == b'|';
                let next_eq = i + 1 < n && bytes[i + 1] == b'=';
                if !prev_pipe && !next_pipe && !next_eq {
                    found_or = Some((i, i + 1));
                }
            }
            b'&' if depth == 0 => {
                let prev_amp = i > 0 && bytes[i - 1] == b'&';
                let next_amp = i + 1 < n && bytes[i + 1] == b'&';
                let next_eq = i + 1 < n && bytes[i + 1] == b'=';
                if !prev_amp && !next_amp && !next_eq && i > 0 {
                    found_and = Some((i, i + 1));
                }
            }
            b' ' | b'\t' if depth == 0 => {
                if expr[i..].starts_with(" or ") || expr[i..].starts_with("\tor ") {
                    found_or = Some((i, i + 4));
                    i += 4;
                    continue;
                }
                if expr[i..].starts_with(" and ") || expr[i..].starts_with("\tand ") {
                    found_and = Some((i, i + 5));
                    i += 5;
                    continue;
                }
            }
            _ => {}
        }
        i += 1;
    }

    if let Some((s_idx, e_idx)) = found_or {
        let lhs = expr[..s_idx].trim();
        let rhs = expr[e_idx..].trim();
        if !lhs.is_empty() && !rhs.is_empty() {
            return Some((lhs, FlagBitOp::Or, rhs));
        }
    }
    if let Some((s_idx, e_idx)) = found_and {
        let lhs = expr[..s_idx].trim();
        let rhs_raw = expr[e_idx..].trim();
        if !lhs.is_empty() && !rhs_raw.is_empty() {
            if let Some(stripped_not) = rhs_raw.strip_prefix('~') {
                return Some((lhs, FlagBitOp::AndNot, stripped_not.trim()));
            }
            if let Some(stripped_inv) = rhs_raw.strip_suffix(".inv()") {
                return Some((lhs, FlagBitOp::AndNot, stripped_inv.trim()));
            }
            return Some((lhs, FlagBitOp::And, rhs_raw));
        }
    }
    None
}
