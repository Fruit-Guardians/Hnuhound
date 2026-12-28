//! v2.7.0 Fault-Tolerant Micro-IR, Intra-Procedural CFG/SSA & Tarjan SCC Multi-Hop Taint Engine
//! (`hnuhound_analyze_ir_ssa_json`).
//!
//! Designed specifically for real-world post-unpacking Android & native binary security auditing:
//! - Jadx-decompiled R8/ProGuard-obfuscated Java & Kotlin (including reused registers `r0`/`str`,
//!   1-char obfuscated multi-hop helpers `F -> G -> H`, cross-lifecycle fields `this.f1445b`,
//!   and anonymous/inner callback constructor captures `new d(tainted)`).
//! - IDA Pro / Hex-Rays decompiled C/C++ pseudocode from `.so` libraries (`__int64 __fastcall`,
//!   `sub_XXXX` multi-hop chains, `*(_QWORD *)(a1 + 24)` struct-offset fields, signedness-only
//!   lower-bound checks `if ((int)len < 0) return;` into fixed stack buffers, dynamic `malloc(len)`
//!   allocation-size matching, and full 233-slot `JNINativeInterface` raw vtable byte-offset
//!   resolution `(*(_QWORD *)a1 + 1352LL)` / `(*(_DWORD *)a1 + 676)`).
//! - Cross-language Jadx Java `native` <-> IDA C JNI stitching via both static `Java_pkg_Cls_method`
//!   name mangling (`_1` escapes) and dynamic `JNI_OnLoad` -> `RegisterNatives` function tables.

use crate::ast_engine::{normalize_newlines, parse_tree, AstLang};
use crate::{from_c_str, strip_comments_preserve_lines, to_c_string_ptr};
use rayon::prelude::*;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::os::raw::c_char;
use std::path::Path;
use std::sync::OnceLock;
use tree_sitter::Node;

fn default_max_bytes() -> usize {
    512_000
}

fn default_max_hops() -> usize {
    12
}

// ============================================================================
// 1. Official 233-Slot Oracle / Android NDK `JNINativeInterface` Function Table
// ============================================================================

const JNI_FUNCTION_TABLE: [&str; 233] = [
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

fn lookup_jni_vtable_slot(byte_offset: usize, force_32bit: bool, force_64bit: bool) -> Option<&'static str> {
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
// 2. Guard Bitmask Lattice & Sink Taxonomy
// ============================================================================

pub type GuardMask = u32;

const GUARD_NONE: GuardMask = 0;
const GUARD_HOST_DOMAIN: GuardMask = 1 << 0;
const GUARD_PATH_CANONICAL: GuardMask = 1 << 1;
const GUARD_SHELL_SQL_ESCAPE: GuardMask = 1 << 2;
const GUARD_LOWER_BOUND: GuardMask = 1 << 3;
const GUARD_UPPER_BOUND: GuardMask = 1 << 4;
const GUARD_CALLER_AUTH: GuardMask = 1 << 5;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SinkKind {
    CommandExec,
    WebViewLoad,
    SqlRaw,
    PathFileIo,
    IntentRedirect,
    Deserialization,
    MemCopyLength,
    MemCopyUnboundedSrc,
    FormatString,
    DlopenLoad,
    ArbitraryFree,
}

impl SinkKind {
    fn required_guards(self) -> GuardMask {
        match self {
            SinkKind::CommandExec | SinkKind::DlopenLoad => GUARD_SHELL_SQL_ESCAPE | GUARD_PATH_CANONICAL,
            SinkKind::WebViewLoad => GUARD_HOST_DOMAIN | GUARD_SHELL_SQL_ESCAPE,
            SinkKind::SqlRaw | SinkKind::FormatString => GUARD_SHELL_SQL_ESCAPE,
            SinkKind::PathFileIo => GUARD_PATH_CANONICAL,
            SinkKind::IntentRedirect | SinkKind::Deserialization | SinkKind::ArbitraryFree => GUARD_CALLER_AUTH | GUARD_HOST_DOMAIN,
            SinkKind::MemCopyLength | SinkKind::MemCopyUnboundedSrc => GUARD_UPPER_BOUND,
        }
    }

    fn signal_name(self) -> &'static str {
        match self {
            SinkKind::CommandExec => "command_exec",
            SinkKind::WebViewLoad => "webview_config",
            SinkKind::SqlRaw => "sql_provider",
            SinkKind::PathFileIo => "path_file_zip",
            SinkKind::IntentRedirect => "intent_redirection",
            SinkKind::Deserialization => "deserialization_reflect",
            SinkKind::MemCopyLength | SinkKind::MemCopyUnboundedSrc | SinkKind::FormatString => "unsafe_mem_copy",
            SinkKind::DlopenLoad => "command_process",
            SinkKind::ArbitraryFree => "alloc_lifecycle",
        }
    }
}

// ============================================================================
// 3. FFI Request / Response Schema
// ============================================================================

#[derive(Deserialize)]
struct IrSsaReq {
    source_root: String,
    rel_files: Vec<String>,
    #[serde(default)]
    app_package: String,
    #[serde(default)]
    exported_classes: Vec<String>,
    #[serde(default)]
    unexported_classes: Vec<String>,
    #[serde(default = "default_max_bytes")]
    max_file_bytes: usize,
    #[serde(default = "default_max_hops")]
    max_hops: usize,
}

#[derive(Serialize, Clone, Debug)]
pub struct IrWitnessStep {
    pub symbol: String,
    pub rel_path: String,
    pub line: usize,
    pub role: String,
    pub detail: String,
}

#[derive(Serialize, Clone, Debug)]
pub struct IrSsaFinding {
    pub violation_kind: String,
    pub sink_kind: SinkKind,
    pub sink_signal: String,
    pub entry_symbol: String,
    pub entry_class: String,
    pub entry_method: String,
    pub entry_rel_path: String,
    pub entry_start_line: usize,
    pub entry_end_line: usize,
    pub entry_language: String,
    pub sink_symbol: String,
    pub sink_class: String,
    pub sink_method: String,
    pub sink_rel_path: String,
    pub sink_start_line: usize,
    pub sink_end_line: usize,
    pub sink_line: usize,
    pub sink_language: String,
    pub hop_count: usize,
    pub crosses_jni: bool,
    pub via_field_or_offset: Option<String>,
    pub guard_note: String,
    pub witness_chain: Vec<IrWitnessStep>,
}

#[derive(Serialize, Clone, Debug)]
pub struct SsaConstDisproof {
    pub rel_path: String,
    pub symbol: String,
    pub method_name: String,
    pub start_line: usize,
    pub overwritten_vars: Vec<String>,
}

#[derive(Serialize, Clone, Debug)]
pub struct JniLinkRecord {
    pub java_class: String,
    pub java_method: String,
    pub java_rel_path: String,
    pub native_func: String,
    pub native_rel_path: String,
    pub native_line: usize,
    pub binding_kind: String, // "static_mangled" | "register_natives"
}

#[derive(Serialize, Default, Clone, Debug)]
pub struct IrSsaStats {
    pub functions_lowered: usize,
    pub basic_blocks: usize,
    pub ssa_values: usize,
    pub phi_nodes: usize,
    pub scc_count: usize,
    pub jni_bridges_linked: usize,
    pub max_chain_hops: usize,
    pub findings_count: usize,
    pub ssa_const_disproofs_count: usize,
}

#[derive(Serialize)]
struct IrSsaResp {
    stats: IrSsaStats,
    findings: Vec<IrSsaFinding>,
    ssa_const_disproofs: Vec<SsaConstDisproof>,
    jni_links: Vec<JniLinkRecord>,
}

// ============================================================================
// 4. Micro-IR & Intra-Procedural SSA Data Structures
// ============================================================================

type ValueId = usize;
type BlockId = usize;

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum Origin {
    Param(usize),
    DirectSource(String, usize), // (source_api_label, line)
    ClassField(String, String),  // (class_name, field_name)
    ArgOffset(usize, String),    // (base_param_idx, field_or_byte_offset)
}

#[derive(Clone, Debug)]
struct PhiNode {
    dst: ValueId,
    _var_name: String,
    incoming: Vec<(BlockId, ValueId)>,
}

#[derive(Clone, Debug)]
enum IrInst {
    Const {
        dst: ValueId,
    },
    Param {
        dst: ValueId,
        idx: usize,
    },
    FixedBuffer {
        dst: ValueId,
    },
    DirectSource {
        dst: ValueId,
        label: String,
        line: usize,
    },
    Copy {
        dst: ValueId,
        srcs: Vec<ValueId>,
        add_guard: GuardMask,
    },
    RefineGuard {
        dst: ValueId,
        src: ValueId,
        add_guard: GuardMask,
    },
    AllocDynamic {
        dst: ValueId,
        size_val: ValueId,
    },
    LoadField {
        dst: ValueId,
        base: Option<ValueId>, // None => `this`
        owner_hint: String,
        field: String,
    },
    StoreField {
        base: Option<ValueId>, // None => `this`
        owner_hint: String,
        field: String,
        val: ValueId,
        line: usize,
    },
    Call {
        dst: Option<ValueId>,
        receiver: Option<ValueId>,
        receiver_type_hint: String,
        callee_name: String,
        args: Vec<ValueId>,
        line: usize,
        is_constructor: bool,
    },
    DirectSink {
        kind: SinkKind,
        tainted_val: ValueId,
        dst_buf: Option<ValueId>,
        line: usize,
        sink_api: String,
    },
}

#[derive(Clone, Debug)]
enum Terminator {
    None,
    Jump(BlockId),
    Branch {
        true_bb: BlockId,
        false_bb: BlockId,
    },
    Return(Option<ValueId>, usize),
}

#[derive(Clone, Debug)]
struct BasicBlock {
    id: BlockId,
    preds: Vec<BlockId>,
    phis: Vec<PhiNode>,
    insts: Vec<IrInst>,
    term: Terminator,
}

impl BasicBlock {
    fn new(id: BlockId) -> Self {
        Self {
            id,
            preds: Vec::new(),
            phis: Vec::new(),
            insts: Vec::new(),
            term: Terminator::None,
        }
    }
}

#[derive(Clone, Debug)]
struct LoweredFunction {
    func_id: usize,
    lang: String, // "java" | "c" | "cpp"
    rel_path: String,
    package_name: String,
    fqcn: String,
    class_name: String,
    imports: HashMap<String, String>,
    method_name: String,
    symbol: String,
    start_line: usize,
    end_line: usize,
    params: Vec<String>,
    annotations: Vec<String>,
    is_jni_export: bool,
    is_serializable_cls: bool,
    blocks: Vec<BasicBlock>,
    num_ssa_values: usize,
    num_phis: usize,
    reassigned_from_nonconst_to_const: Vec<String>,
    returned_guard_checks: Vec<(ValueId, GuardMask)>,
}

// ============================================================================
// 5. Regex Helpers for Decompiler Idioms (IDA JNI Vtable, Offsets, Guards)
// ============================================================================

struct IrPatterns {
    pkg_decl: Regex,
    import_decl: Regex,
    java_native_decl: Regex,
    kt_fun_decl: Regex,
    kt_class_decl: Regex,
    jni_vtable_call: Regex,
    ida_ptr_offset_lhs: Regex,
    ida_ptr_offset_expr: Regex,
    fixed_array_decl: Regex,
    register_natives_entry: Regex,
    find_class_lit: Regex,
    untrusted_source_call: Regex,
    guard_host_call: Regex,
    guard_path_call: Regex,
    guard_escape_call: Regex,
    guard_auth_call: Regex,
    upper_bound_cmp: Regex,
    lower_bound_cmp: Regex,
    const_literal_only: Regex,
    ident_tok: Regex,
}

fn ir_patterns() -> &'static IrPatterns {
    static P: OnceLock<IrPatterns> = OnceLock::new();
    P.get_or_init(|| IrPatterns {
        pkg_decl: Regex::new(r"(?m)^\s*package\s+([A-Za-z_][\w.]*)(?:\s*;|\s*$)").unwrap(),
        import_decl: Regex::new(r"(?m)^\s*import\s+([A-Za-z_][\w.]*\.[A-Za-z_$][\w$]*)\s*;?").unwrap(),
        java_native_decl: Regex::new(
            r"(?m)^[ \t]*(?:(?:public|protected|private|static|final|synchronized)\s+)*native\s+[\w$.<>\[\]]+\s+([A-Za-z_$][\w$]*)\s*\(([^;{}]{0,360})\)\s*;|^[ \t]*(?:(?:public|protected|private|internal|override)\s+)*external\s+fun\s+([A-Za-z_$][\w$]*)\s*\(([^;{}]{0,360})\)",
        )
        .unwrap(),
        kt_fun_decl: Regex::new(
            r"(?m)^[ \t]*(?:@[A-Za-z_][\w.]*(?:\([^)\n]{0,120}\))?\s+)*(?:(?:public|protected|private|internal|open|override|final|suspend|inline)\s+)*fun\s+(?:<[^<>;{}\r\n]{1,80}>\s+)?([A-Za-z_$][\w$]*)\s*\(([^;{}]{0,360})\)[^{;]{0,80}\{",
        )
        .unwrap(),
        kt_class_decl: Regex::new(r"\b(?:class|object|interface)\s+([A-Za-z_$][\w$]*)\b").unwrap(),
        // Matches IDA Hex-Rays JNIEnv vtable dereference:
        // `(*(__int64 (__fastcall **)(...))(*(_QWORD *)a1 + 1352LL))(a1, a3, 0LL)` or `(*(_DWORD *)(*a1 + 676))(...)`
        jni_vtable_call: Regex::new(
            r"\(\s*\*\s*(?:\([^()]{0,140}\([^()]{0,140}\)\s*\([^()]{0,180}\)\s*\)|\(\s*(?:_QWORD|_DWORD|long|int|void)\s*\*\s*\*\s*\))?\s*\(\s*\*\s*(?:\(\s*(_QWORD|_DWORD|long|int|uint64_t|uint32_t)\s*\*\s*\))?\s*([A-Za-z_]\w*)\s*\+\s*(0x[0-9A-Fa-f]+|\d+)(?:[uUlL]{0,3})\s*\)\s*\)\s*\(([^;\n]{0,240})\)",
        )
        .unwrap(),
        // Matches `*(_QWORD *)(a1 + 24) = rhs`, `*(const char **)(a1 + 24) = rhs`, or `*((_QWORD *)a1 + 3) = rhs`
        ida_ptr_offset_lhs: Regex::new(
            r"^\s*\*\s*\(\s*\(\s*((?:(?:const|unsigned|signed)\s+)*(?:_QWORD|_DWORD|_WORD|_BYTE|__int64|__int32|__int16|__int8|long|int|short|char|void)(?:\s*\*)*)\s*\*\s*\)\s*([A-Za-z_]\w*)\s*\+\s*(0x[0-9A-Fa-f]+|\d+)[uUlL]*\s*\)\s*=\s*(.+)$|^\s*\*\s*\(\s*(?:(?:const|unsigned|signed)\s+)*(?:_QWORD|_DWORD|_WORD|_BYTE|__int64|__int32|__int16|__int8|long|int|short|char|void)(?:\s*\*)+\s*\)\s*\(\s*([A-Za-z_]\w*)\s*\+\s*(0x[0-9A-Fa-f]+|\d+)[uUlL]*\s*\)\s*=\s*(.+)$",
        )
        .unwrap(),
        ida_ptr_offset_expr: Regex::new(
            r"\*\s*\(\s*(?:(?:const|unsigned|signed)\s+)*(?:_QWORD|_DWORD|_WORD|_BYTE|__int64|__int32|__int16|__int8|long|int|short|char|void)(?:\s*\*)+\s*\)\s*\(\s*([A-Za-z_]\w*)\s*\+\s*(0x[0-9A-Fa-f]+|\d+)[uUlL]*\s*\)|\*\s*\(\s*\(\s*((?:(?:const|unsigned|signed)\s+)*(?:_QWORD|_DWORD|_WORD|_BYTE|__int64|__int32|__int16|__int8|long|int|short|char|void)(?:\s*\*)*)\s*\*\s*\)\s*([A-Za-z_]\w*)\s*\+\s*(0x[0-9A-Fa-f]+|\d+)[uUlL]*\s*\)",
        )
        .unwrap(),
        fixed_array_decl: Regex::new(
            r"\b(?:char|unsigned\s+char|uint8_t|int8_t|_BYTE|wchar_t|short|int|_DWORD)\s+([A-Za-z_]\w*)\s*\[\s*(0x[0-9A-Fa-f]+|\d+)\s*\]",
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

fn parse_int_any(s: &str) -> Option<usize> {
    let t = s.trim().trim_end_matches(|c: char| matches!(c, 'u' | 'U' | 'l' | 'L'));
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        usize::from_str_radix(hex, 16).ok()
    } else {
        t.parse::<usize>().ok()
    }
}

fn ntext<'a>(src: &'a str, node: Node) -> &'a str {
    let s = node.start_byte().min(src.len());
    let e = node.end_byte().min(src.len());
    if s <= e && src.is_char_boundary(s) && src.is_char_boundary(e) {
        &src[s..e]
    } else {
        ""
    }
}

fn byte_to_line_1based(src: &str, pos: usize) -> usize {
    let p = pos.min(src.len());
    src.as_bytes()[..p].iter().filter(|&&b| b == b'\n').count() + 1
}

// ============================================================================
// 6. Intra-Procedural CFG + SSA Builder
// ============================================================================

struct SsaBuilder<'a> {
    src: &'a str,
    class_name: &'a str,
    blocks: Vec<BasicBlock>,
    next_val: ValueId,
    num_phis: usize,
    local_var_types: HashMap<String, String>,
    ever_held_nonconst: HashSet<String>,
    reassigned_to_const: BTreeSet<String>,
    returned_guard_checks: Vec<(ValueId, GuardMask)>,
    // Maps SSA ValueId -> true if definitely a constant literal
    is_const_val: Vec<bool>,
}

impl<'a> SsaBuilder<'a> {
    fn new(src: &'a str, class_name: &'a str) -> Self {
        Self {
            src,
            class_name,
            blocks: vec![BasicBlock::new(0)],
            next_val: 0,
            num_phis: 0,
            local_var_types: HashMap::new(),
            ever_held_nonconst: HashSet::new(),
            reassigned_to_const: BTreeSet::new(),
            returned_guard_checks: Vec::new(),
            is_const_val: Vec::new(),
        }
    }

    fn alloc_val(&mut self, is_const: bool) -> ValueId {
        let id = self.next_val;
        self.next_val += 1;
        self.is_const_val.push(is_const);
        id
    }

    fn new_block(&mut self) -> BlockId {
        let id = self.blocks.len();
        self.blocks.push(BasicBlock::new(id));
        id
    }

    fn add_edge(&mut self, from: BlockId, to: BlockId) {
        if !self.blocks[to].preds.contains(&from) {
            self.blocks[to].preds.push(from);
        }
    }

    fn bind_var(&mut self, env: &mut HashMap<String, ValueId>, var: &str, vid: ValueId) {
        if var.is_empty() || matches!(var, "this" | "self" | "true" | "false" | "null" | "nullptr" | "NULL") {
            return;
        }
        if self.is_const_val[vid] {
            if self.ever_held_nonconst.contains(var) {
                self.reassigned_to_const.insert(var.to_string());
            }
        } else {
            self.ever_held_nonconst.insert(var.to_string());
        }
        env.insert(var.to_string(), vid);
    }

    fn join_envs(
        &mut self,
        join_bb: BlockId,
        pred_a: BlockId,
        env_a: &HashMap<String, ValueId>,
        pred_b: BlockId,
        env_b: &HashMap<String, ValueId>,
    ) -> HashMap<String, ValueId> {
        let mut out = env_a.clone();
        let mut keys: BTreeSet<&String> = env_a.keys().collect();
        keys.extend(env_b.keys());
        for k in keys {
            match (env_a.get(k), env_b.get(k)) {
                (Some(&va), Some(&vb)) if va == vb => {
                    out.insert(k.clone(), va);
                }
                (Some(&va), Some(&vb)) => {
                    let both_const = self.is_const_val[va] && self.is_const_val[vb];
                    let phi_v = self.alloc_val(both_const);
                    self.num_phis += 1;
                    self.blocks[join_bb].phis.push(PhiNode {
                        dst: phi_v,
                        _var_name: k.clone(),
                        incoming: vec![(pred_a, va), (pred_b, vb)],
                    });
                    out.insert(k.clone(), phi_v);
                }
                (Some(&va), None) => {
                    out.insert(k.clone(), va);
                }
                (None, Some(&vb)) => {
                    out.insert(k.clone(), vb);
                }
                (None, None) => {}
            }
        }
        out
    }

    /// Inspect a condition expression text to extract `(variable_name, satisfied_guard_when_true, satisfied_guard_when_false)`.
    fn extract_cond_guards(&self, cond_txt: &str, env: &HashMap<String, ValueId>) -> Vec<(String, GuardMask, GuardMask)> {
        let p = ir_patterns();
        let mut res = Vec::new();
        let mut trimmed = cond_txt.trim();
        while trimmed.starts_with('(') && trimmed.ends_with(')') && matching_outer_parens(trimmed) {
            trimmed = trimmed[1..trimmed.len() - 1].trim();
        }
        let is_negated = trimmed.starts_with('!') || trimmed.contains("== false") || trimmed.contains("== 0") || trimmed.contains("!= true");

        let mut mask: GuardMask = GUARD_NONE;
        if p.guard_host_call.is_match(trimmed) {
            mask |= GUARD_HOST_DOMAIN;
        }
        if p.guard_path_call.is_match(trimmed) {
            mask |= GUARD_PATH_CANONICAL;
        }
        if p.guard_escape_call.is_match(trimmed) {
            mask |= GUARD_SHELL_SQL_ESCAPE;
        }
        if p.guard_auth_call.is_match(trimmed) {
            mask |= GUARD_CALLER_AUTH;
        }

        if mask != GUARD_NONE {
            for cap in p.ident_tok.captures_iter(trimmed) {
                let id = &cap[1];
                if env.contains_key(id) {
                    let (on_t, on_f) = if is_negated || trimmed.contains("!=") {
                        (GUARD_NONE, mask)
                    } else {
                        (mask, GUARD_NONE)
                    };
                    // Note: `host != "trusted.com"` -> true branch exits, false branch is guarded;
                    // `host == "trusted.com"` -> true branch is guarded.
                    let (eff_t, eff_f) = if trimmed.contains("!=") && !trimmed.starts_with('!') {
                        (GUARD_NONE, mask)
                    } else if is_negated {
                        (GUARD_NONE, mask)
                    } else {
                        (on_t, on_f)
                    };
                    res.push((id.to_string(), eff_t, eff_f));
                }
            }
        }

        // Numeric bound checks (critical for IDA Hex-Rays C `if (a4 > 128) return;` vs `if ((int)a4 < 0) return;`)
        for cap in p.upper_bound_cmp.captures_iter(trimmed) {
            if let Some(mvar) = cap.get(1).or_else(|| cap.get(2)) {
                let vname = mvar.as_str();
                if env.contains_key(vname) {
                    let whole = cap.get(0).unwrap().as_str();
                    let is_unsigned_cast = cap.get(1).is_some();
                    let g = if is_unsigned_cast {
                        GUARD_UPPER_BOUND | GUARD_LOWER_BOUND
                    } else {
                        GUARD_UPPER_BOUND
                    };
                    // `x <= MAX` or `x < MAX` -> true branch has upper bound; `x > MAX` or `x >= MAX` -> false branch has upper bound
                    if whole.contains("<=") || (whole.contains('<') && !whole.contains("<<")) {
                        res.push((vname.to_string(), g, GUARD_NONE));
                    } else if whole.contains(">=") || (whole.contains('>') && !whole.contains(">>") && !whole.contains("->")) {
                        res.push((vname.to_string(), GUARD_NONE, g));
                    }
                }
            }
        }
        for cap in p.lower_bound_cmp.captures_iter(trimmed) {
            let vname = &cap[1];
            if env.contains_key(vname) {
                let whole = cap.get(0).unwrap().as_str();
                if whole.contains(">=") || (whole.contains('>') && !whole.contains("->")) {
                    res.push((vname.to_string(), GUARD_LOWER_BOUND, GUARD_NONE));
                } else if whole.contains('<') {
                    res.push((vname.to_string(), GUARD_NONE, GUARD_LOWER_BOUND));
                }
            }
        }
        res
    }

    /// Lower a statement sequence (either from Tree-sitter AST or line-based Kotlin/Jadx-fallback statements).
    fn lower_ast_block(
        &mut self,
        node: Node,
        mut cur_bb: BlockId,
        mut env: HashMap<String, ValueId>,
    ) -> Option<(BlockId, HashMap<String, ValueId>)> {
        let mut cursor = node.walk();
        for ch in node.named_children(&mut cursor) {
            match self.lower_ast_stmt(ch, cur_bb, env) {
                Some((next_bb, next_env)) => {
                    cur_bb = next_bb;
                    env = next_env;
                }
                None => return None, // Path terminated (`return` / `throw`)
            }
        }
        Some((cur_bb, env))
    }

    fn lower_ast_stmt(
        &mut self,
        stmt: Node,
        cur_bb: BlockId,
        mut env: HashMap<String, ValueId>,
    ) -> Option<(BlockId, HashMap<String, ValueId>)> {
        let kind = stmt.kind();
        match kind {
            "comment" | "line_comment" | "block_comment" => Some((cur_bb, env)),
            "block" | "compound_statement" | "try_statement" => {
                if kind == "try_statement" {
                    if let Some(body) = stmt.child_by_field_name("body") {
                        return self.lower_ast_block(body, cur_bb, env);
                    }
                }
                self.lower_ast_block(stmt, cur_bb, env)
            }
            "return_statement" | "throw_statement" => {
                let line = byte_to_line_1based(self.src, stmt.start_byte());
                let raw = ntext(self.src, stmt);
                let inner = raw
                    .trim()
                    .trim_start_matches("return")
                    .trim_start_matches("throw")
                    .trim_end_matches(';')
                    .trim();
                let ret_v = if inner.is_empty() {
                    None
                } else {
                    let v = self.lower_expr_text(inner, cur_bb, &mut env, line);
                    // Record if return expression itself tests a security guard on a parameter/variable
                    for (gvar, gt, gf) in self.extract_cond_guards(inner, &env) {
                        let gm = gt | gf;
                        if gm != GUARD_NONE {
                            if let Some(&gv) = env.get(&gvar) {
                                self.returned_guard_checks.push((gv, gm));
                            }
                        }
                    }
                    Some(v)
                };
                self.blocks[cur_bb].term = Terminator::Return(ret_v, line);
                None
            }
            "if_statement" => {
                let cond_node = stmt.child_by_field_name("condition");
                let cond_txt = cond_node.map(|n| ntext(self.src, n)).unwrap_or("");
                let line = byte_to_line_1based(self.src, stmt.start_byte());
                // Evaluate any calls inside condition in `cur_bb` (e.g. `if (!validate(x))`!)
                let cond_call_guard_var = self.find_single_arg_call_in_cond(cond_txt, cur_bb, &mut env, line);
                let cond_guards = self.extract_cond_guards(cond_txt, &env);

                let then_bb = self.new_block();
                let else_bb = self.new_block();
                self.blocks[cur_bb].term = Terminator::Branch {
                    true_bb: then_bb,
                    false_bb: else_bb,
                };
                self.add_edge(cur_bb, then_bb);
                self.add_edge(cur_bb, else_bb);

                let mut then_env = env.clone();
                let mut else_env = env.clone();
                for (vname, gt, gf) in cond_guards {
                    if gt != GUARD_NONE {
                        if let Some(&old_v) = then_env.get(&vname) {
                            let rv = self.alloc_val(self.is_const_val[old_v]);
                            self.blocks[then_bb].insts.push(IrInst::RefineGuard {
                                dst: rv,
                                src: old_v,
                                add_guard: gt,
                            });
                            then_env.insert(vname.clone(), rv);
                        }
                    }
                    if gf != GUARD_NONE {
                        if let Some(&old_v) = else_env.get(&vname) {
                            let rv = self.alloc_val(self.is_const_val[old_v]);
                            self.blocks[else_bb].insts.push(IrInst::RefineGuard {
                                dst: rv,
                                src: old_v,
                                add_guard: gf,
                            });
                            else_env.insert(vname.clone(), rv);
                        }
                    }
                }
                // Also support interprocedural custom validator calls in `if (!customCheck(x)) return;` / `if (!v.a(x)) return;`
                if let Some((recv_hint, callee_name, arg_var, is_neg)) = cond_call_guard_var {
                    let target_bb = if is_neg { else_bb } else { then_bb };
                    let target_env = if is_neg { &mut else_env } else { &mut then_env };
                    if let Some(&old_v) = target_env.get(&arg_var) {
                        let rv = self.alloc_val(self.is_const_val[old_v]);
                        self.blocks[target_bb].insts.push(IrInst::Call {
                            dst: Some(rv),
                            receiver: None,
                            receiver_type_hint: format!("__GUARD_REFINE__:{recv_hint}::{callee_name}"),
                            callee_name,
                            args: vec![old_v],
                            line,
                            is_constructor: false,
                        });
                        target_env.insert(arg_var, rv);
                    }
                }

                let cons = stmt.child_by_field_name("consequence");
                let alt = stmt.child_by_field_name("alternative");

                let then_out = match cons {
                    Some(c) => {
                        // Also treat Android `finish();` right before end of if-block or `exit(...)` as early exit
                        let c_txt = ntext(self.src, c);
                        let r = self.lower_ast_stmt(c, then_bb, then_env);
                        if r.is_some() && (c_txt.contains("abort(") || c_txt.contains("exit(")) {
                            None
                        } else {
                            r
                        }
                    }
                    None => Some((then_bb, then_env)),
                };

                let else_out = match alt {
                    Some(a) => {
                        // In tree-sitter-c/java, `alternative` may wrap `else_clause` or the inner statement
                        if a.kind() == "else_clause" {
                            let mut cur = a.walk();
                            let inner = a.named_children(&mut cur).next();
                            match inner {
                                Some(in_n) => self.lower_ast_stmt(in_n, else_bb, else_env),
                                None => Some((else_bb, else_env)),
                            }
                        } else {
                            self.lower_ast_stmt(a, else_bb, else_env)
                        }
                    }
                    None => Some((else_bb, else_env)),
                };

                match (then_out, else_out) {
                    (None, None) => None,
                    (Some((tb, tenv)), None) => {
                        let cont_bb = self.new_block();
                        self.blocks[tb].term = Terminator::Jump(cont_bb);
                        self.add_edge(tb, cont_bb);
                        Some((cont_bb, tenv))
                    }
                    (None, Some((eb, eenv))) => {
                        let cont_bb = self.new_block();
                        self.blocks[eb].term = Terminator::Jump(cont_bb);
                        self.add_edge(eb, cont_bb);
                        Some((cont_bb, eenv))
                    }
                    (Some((tb, tenv)), Some((eb, eenv))) => {
                        let join_bb = self.new_block();
                        self.blocks[tb].term = Terminator::Jump(join_bb);
                        self.blocks[eb].term = Terminator::Jump(join_bb);
                        self.add_edge(tb, join_bb);
                        self.add_edge(eb, join_bb);
                        let merged = self.join_envs(join_bb, tb, &tenv, eb, &eenv);
                        Some((join_bb, merged))
                    }
                }
            }
            "while_statement" | "for_statement" | "enhanced_for_statement" | "do_statement" => {
                // Lower loop body linearly in a dedicated block connected via SSA join so loop mutations aren't lost
                let body_bb = self.new_block();
                self.blocks[cur_bb].term = Terminator::Jump(body_bb);
                self.add_edge(cur_bb, body_bb);
                let pre_env = env.clone();
                let body_node = stmt.child_by_field_name("body");
                let post = match body_node {
                    Some(bn) => self.lower_ast_stmt(bn, body_bb, env),
                    None => Some((body_bb, env)),
                };
                let join_bb = self.new_block();
                self.add_edge(cur_bb, join_bb);
                if let Some((lb, lenv)) = post {
                    self.blocks[lb].term = Terminator::Jump(join_bb);
                    self.add_edge(lb, join_bb);
                    let merged = self.join_envs(join_bb, cur_bb, &pre_env, lb, &lenv);
                    Some((join_bb, merged))
                } else {
                    Some((join_bb, pre_env))
                }
            }
            _ => {
                let line = byte_to_line_1based(self.src, stmt.start_byte());
                let txt = ntext(self.src, stmt).trim();
                if !txt.is_empty() {
                    self.lower_linear_statement_text(txt, cur_bb, &mut env, line);
                }
                Some((cur_bb, env))
            }
        }
    }

    fn find_single_arg_call_in_cond(
        &mut self,
        cond_txt: &str,
        cur_bb: BlockId,
        env: &mut HashMap<String, ValueId>,
        line: usize,
    ) -> Option<(String, String, String, bool)> {
        let mut t = cond_txt.trim();
        while t.starts_with('(') && t.ends_with(')') && matching_outer_parens(t) {
            t = t[1..t.len() - 1].trim();
        }
        let is_neg = t.starts_with('!') || t.ends_with("== 0") || t.ends_with("== false");
        let core = t
            .trim_start_matches('!')
            .trim_end_matches("== 0")
            .trim_end_matches("== false")
            .trim_end_matches("!= 0")
            .trim_end_matches("== true")
            .trim();
        let lp = core.find('(')?;
        let rp = core.rfind(')')?;
        if rp <= lp {
            return None;
        }
        let head = core[..lp].trim();
        let (raw_recv, callee) = if let Some((r, m)) = head.rsplit_once("::") {
            (r.trim(), m.trim())
        } else if let Some((r, m)) = head.rsplit_once('.') {
            (r.trim(), m.trim())
        } else {
            ("", head)
        };
        if callee.is_empty() || matches!(callee, "if" | "while" | "sizeof") {
            return None;
        }
        let recv_hint = if raw_recv.is_empty() || raw_recv == "this" {
            String::new()
        } else {
            self.local_var_types
                .get(raw_recv)
                .cloned()
                .unwrap_or_else(|| raw_recv.to_string())
        };
        let args = split_top_level_args(&core[lp + 1..rp]);
        for a in &args {
            let at = a.trim();
            if env.contains_key(at) {
                let _ = self.lower_expr_text(core, cur_bb, env, line);
                return Some((recv_hint, callee.to_string(), at.to_string(), is_neg));
            }
        }
        None
    }

    /// Lower a single linear statement (`Type x = rhs;`, `x = rhs;`, `*(_QWORD *)(a1 + 24) = rhs;`, `this.f = rhs;`, `sb.append(x);`, or bare call).
    fn lower_linear_statement_text(
        &mut self,
        raw_stmt: &str,
        bb: BlockId,
        env: &mut HashMap<String, ValueId>,
        line: usize,
    ) {
        let p = ir_patterns();
        let stmt = raw_stmt.trim().trim_end_matches(';').trim();
        if stmt.is_empty() {
            return;
        }

        // 1. Fixed-size C/IDA stack array declaration (`char dest[128]`, `char dest[128] = {0}`, `_BYTE v9[64]`)
        if let Some(fc) = p.fixed_array_decl.captures(stmt) {
            let arr_name = fc[1].to_string();
            let vid = self.alloc_val(false);
            self.blocks[bb].insts.push(IrInst::FixedBuffer {
                dst: vid,
            });
            self.bind_var(env, &arr_name, vid);
            return;
        }

        // 2. IDA pointer-offset store: `*(_QWORD *)(a1 + 24) = rhs` or `*((_QWORD *)a1 + 3) = rhs`
        if let Some(ic) = p.ida_ptr_offset_lhs.captures(stmt) {
            if let (Some(ty_m), Some(base_m), Some(idx_m), Some(rhs_m)) =
                (ic.get(1), ic.get(2), ic.get(3), ic.get(4))
            {
                let stride = ida_type_stride(ty_m.as_str());
                let idx = parse_int_any(idx_m.as_str()).unwrap_or(0);
                let byte_off = idx * stride;
                let base_v = env.get(base_m.as_str()).copied();
                let val_v = self.lower_expr_text(rhs_m.as_str(), bb, env, line);
                self.blocks[bb].insts.push(IrInst::StoreField {
                    base: base_v,
                    owner_hint: base_m.as_str().to_string(),
                    field: format!("off_{byte_off}"),
                    val: val_v,
                    line,
                });
                return;
            } else if let (Some(base_m), Some(off_m), Some(rhs_m)) = (ic.get(5), ic.get(6), ic.get(7)) {
                let byte_off = parse_int_any(off_m.as_str()).unwrap_or(0);
                let base_v = env.get(base_m.as_str()).copied();
                let val_v = self.lower_expr_text(rhs_m.as_str(), bb, env, line);
                self.blocks[bb].insts.push(IrInst::StoreField {
                    base: base_v,
                    owner_hint: base_m.as_str().to_string(),
                    field: format!("off_{byte_off}"),
                    val: val_v,
                    line,
                });
                return;
            }
        }

        // 3. Top-level assignment (`lhs = rhs`, `lhs += rhs`, `Type lhs = rhs`, `val lhs = rhs`)
        if let Some((lhs_raw, op_plus, rhs_raw)) = split_top_level_assignment(stmt) {
            let lhs = lhs_raw.trim();
            let rhs = rhs_raw.trim();

            // Field / struct member store (`this.f1445b = rhs`, `obj.field = rhs`, `ptr->field = rhs`)
            if !lhs.contains(' ') && !lhs.contains('\t') && (lhs.contains('.') || lhs.contains("->")) {
                let sep = if lhs.contains("->") { "->" } else { "." };
                if let Some((base_s, fld_s)) = lhs.rsplit_once(sep) {
                    let base_trim = base_s.trim();
                    let fld_trim = fld_s.trim();
                    let val_v = self.lower_expr_text(rhs, bb, env, line);
                    let (base_v, owner_hint) = if base_trim == "this" || base_trim.ends_with(".this") {
                        (None, self.class_name.to_string())
                    } else {
                        let oh = self
                            .local_var_types
                            .get(base_trim)
                            .cloned()
                            .unwrap_or_else(|| base_trim.to_string());
                        (env.get(base_trim).copied(), oh)
                    };
                    self.blocks[bb].insts.push(IrInst::StoreField {
                        base: base_v,
                        owner_hint,
                        field: fld_trim.to_string(),
                        val: val_v,
                        line,
                    });
                    return;
                }
            }

            // Local variable declaration or reassignment
            if let Some((opt_type, var_name)) = parse_lhs_var_decl(lhs) {
                if let Some(ty) = opt_type {
                    if !ty.is_empty() {
                        self.local_var_types.insert(var_name.clone(), ty);
                    }
                }
                let rhs_v = self.lower_expr_text(rhs, bb, env, line);
                let final_v = if op_plus {
                    if let Some(&prev_v) = env.get(&var_name) {
                        let cv = self.alloc_val(self.is_const_val[prev_v] && self.is_const_val[rhs_v]);
                        self.blocks[bb].insts.push(IrInst::Copy {
                            dst: cv,
                            srcs: vec![prev_v, rhs_v],
                            add_guard: GUARD_NONE,
                        });
                        cv
                    } else {
                        rhs_v
                    }
                } else {
                    rhs_v
                };
                // Infer local variable class type from `new Foo(...)`
                if let Some(rest) = rhs.strip_prefix("new ") {
                    let cname = rest
                        .split(|c: char| !c.is_alphanumeric() && c != '_' && c != '$' && c != '.')
                        .next()
                        .unwrap_or("")
                        .rsplit('.')
                        .next()
                        .unwrap_or("");
                    if !cname.is_empty() {
                        self.local_var_types.insert(var_name.clone(), cname.to_string());
                    }
                }
                self.bind_var(env, &var_name, final_v);
                return;
            }
        }

        // 4. Mutation method call on an object (e.g. `sb.append(x)`, `intent.putExtra(k, x)`, `intent.setData(x)`)
        //    or standalone sink / helper call!
        let _ = self.lower_expr_text(stmt, bb, env, line);
    }

    /// Lower an expression into an SSA `ValueId`, emitting `IrInst`s into `bb`.
    fn lower_expr_text(
        &mut self,
        raw_expr: &str,
        bb: BlockId,
        env: &mut HashMap<String, ValueId>,
        line: usize,
    ) -> ValueId {
        let p = ir_patterns();
        let mut expr = raw_expr.trim();
        // Strip outer parentheses & simple C-style casts `(const char *)x`, `(Intent) x`
        loop {
            if expr.starts_with('(') && expr.ends_with(')') && matching_outer_parens(expr) {
                expr = expr[1..expr.len() - 1].trim();
                continue;
            }
            if let Some(after_cast) = strip_leading_c_cast(expr) {
                expr = after_cast.trim();
                continue;
            }
            break;
        }

        if expr.is_empty() || p.const_literal_only.is_match(expr) {
            let v = self.alloc_val(true);
            self.blocks[bb].insts.push(IrInst::Const { dst: v });
            return v;
        }

        // Direct variable lookup in current SSA environment
        if let Some(&existing) = env.get(expr) {
            return existing;
        }

        // 1. IDA Hex-Rays raw JNIEnv vtable call:
        //    `(*(__int64 (__fastcall **)(...))(*(_QWORD *)a1 + 1352LL))(a1, a3, 0LL)`
        if let Some(vc) = p.jni_vtable_call.captures(expr) {
            let ptr_ty = vc.get(1).map(|m| m.as_str()).unwrap_or("");
            let off_raw = &vc[3];
            let args_raw = &vc[4];
            if let Some(off) = parse_int_any(off_raw) {
                let f32 = matches!(ptr_ty, "_DWORD" | "int" | "uint32_t");
                let f64 = matches!(ptr_ty, "_QWORD" | "long" | "uint64_t") || off_raw.contains("LL");
                if let Some(jni_api) = lookup_jni_vtable_slot(off, f32, f64) {
                    let arg_strs = split_top_level_args(args_raw);
                    let arg_vids: Vec<ValueId> = arg_strs
                        .iter()
                        .map(|a| self.lower_expr_text(a, bb, env, line))
                        .collect();
                    return self.handle_jni_api_call(jni_api, &arg_strs, &arg_vids, true, bb, env, line);
                }
            }
        }

        // 2. IDA pointer-offset load: `*(_QWORD *)(a1 + 24)` or `*((_QWORD *)a1 + 3)`
        if let Some(oc) = p.ida_ptr_offset_expr.captures(expr) {
            if oc.get(0).unwrap().as_str().len() >= expr.len().saturating_sub(4) {
                let (base_name, byte_off) = if let (Some(bm), Some(om)) = (oc.get(1), oc.get(2)) {
                    (bm.as_str(), parse_int_any(om.as_str()).unwrap_or(0))
                } else if let (Some(tm), Some(bm), Some(im)) = (oc.get(3), oc.get(4), oc.get(5)) {
                    (
                        bm.as_str(),
                        parse_int_any(im.as_str()).unwrap_or(0) * ida_type_stride(tm.as_str()),
                    )
                } else {
                    ("", 0)
                };
                if !base_name.is_empty() {
                    let dst = self.alloc_val(false);
                    self.blocks[bb].insts.push(IrInst::LoadField {
                        dst,
                        base: env.get(base_name).copied(),
                        owner_hint: base_name.to_string(),
                        field: format!("off_{byte_off}"),
                    });
                    return dst;
                }
            }
        }

        // 3. Object creation `new Cls(arg0, arg1)` (Jadx anonymous/inner callback capture, `new File(dir, name)`, `new FileInputStream(p)`, `new ProcessBuilder(cmd)`)
        if let Some(rest) = expr.strip_prefix("new ") {
            if let Some(lp) = rest.find('(') {
                if let Some(rp) = rest.rfind(')') {
                    if rp >= lp {
                        let raw_cls = rest[..lp].trim();
                        let short_cls = raw_cls
                            .split('<')
                            .next()
                            .unwrap_or(raw_cls)
                            .trim()
                            .rsplit('.')
                            .next()
                            .unwrap_or("")
                            .trim();
                        let arg_strs = split_top_level_args(&rest[lp + 1..rp]);
                        let arg_vids: Vec<ValueId> = arg_strs
                            .iter()
                            .map(|a| self.lower_expr_text(a, bb, env, line))
                            .collect();
                        if matches!(short_cls, "FileInputStream" | "FileOutputStream" | "FileReader" | "FileWriter" | "RandomAccessFile") {
                            if let Some(&v0) = arg_vids.first() {
                                self.blocks[bb].insts.push(IrInst::DirectSink {
                                    kind: SinkKind::PathFileIo,
                                    tainted_val: v0,
                                    dst_buf: None,
                                    line,
                                    sink_api: format!("new {short_cls}"),
                                });
                            }
                        } else if short_cls == "ProcessBuilder" {
                            for &av in &arg_vids {
                                self.blocks[bb].insts.push(IrInst::DirectSink {
                                    kind: SinkKind::CommandExec,
                                    tainted_val: av,
                                    dst_buf: None,
                                    line,
                                    sink_api: "new ProcessBuilder".to_string(),
                                });
                            }
                        } else if short_cls == "File" && !arg_vids.is_empty() {
                            let dst = self.alloc_val(arg_vids.iter().all(|&v| self.is_const_val[v]));
                            self.blocks[bb].insts.push(IrInst::Copy {
                                dst,
                                srcs: arg_vids,
                                add_guard: GUARD_NONE,
                            });
                            return dst;
                        }
                        let dst = self.alloc_val(false);
                        self.blocks[bb].insts.push(IrInst::Call {
                            dst: Some(dst),
                            receiver: None,
                            receiver_type_hint: short_cls.to_string(),
                            callee_name: "<init>".to_string(),
                            args: arg_vids.clone(),
                            line,
                            is_constructor: true,
                        });
                        if !arg_vids.is_empty() && matches!(short_cls, "Intent" | "StringBuilder" | "ObjectInputStream") {
                            let cp = self.alloc_val(arg_vids.iter().all(|&v| self.is_const_val[v]));
                            self.blocks[bb].insts.push(IrInst::Copy {
                                dst: cp,
                                srcs: arg_vids,
                                add_guard: GUARD_NONE,
                            });
                            return cp;
                        }
                        return dst;
                    }
                }
            }
        }

        // 4. Top-level string/arithmetic concatenation `a + b` (or ternary `c ? a : b`)
        let plus_parts = split_top_level_binary_plus(expr);
        if plus_parts.len() >= 2 {
            let mut srcs = Vec::new();
            let mut all_c = true;
            for part in plus_parts {
                let pv = self.lower_expr_text(part, bb, env, line);
                if !self.is_const_val[pv] {
                    all_c = false;
                }
                srcs.push(pv);
            }
            let dst = self.alloc_val(all_c);
            self.blocks[bb].insts.push(IrInst::Copy {
                dst,
                srcs,
                add_guard: GUARD_NONE,
            });
            return dst;
        }

        // 5. Function / Method Invocation `recv.method(args)` / `(*env)->GetStringUTFChars(...)` / `sub_14A0(a1, a2)`
        if let Some((recv_opt, callee_name, args_slice)) = parse_top_level_call(expr) {
            let arg_strs = split_top_level_args(args_slice);
            let arg_vids: Vec<ValueId> = arg_strs
                .iter()
                .map(|a| self.lower_expr_text(a, bb, env, line))
                .collect();

            // 5a. Symbolic JNI API calls (`(*env)->GetStringUTFChars(env, jstr, 0)` or `env->GetStringUTFChars(jstr, 0)`)
            if is_jni_data_or_bridge_api(&callee_name) {
                let has_env_arg0 = recv_opt
                    .as_deref()
                    .map(|r| {
                        let clean_r = r.trim_matches(|c| matches!(c, '(' | ')' | '*')).trim();
                        arg_strs.first().map(|a0| a0.trim() == clean_r).unwrap_or(false)
                    })
                    .unwrap_or(false);
                return self.handle_jni_api_call(&callee_name, &arg_strs, &arg_vids, has_env_arg0, bb, env, line);
            }

            // 5b. Untrusted external source read (`getIntent().getStringExtra(...)`, `uri.getQueryParameter(...)`, `ReadString(...)`, `getenv(...)`)
            if p.untrusted_source_call.is_match(&format!("{callee_name}(")) {
                let dst = self.alloc_val(false);
                self.blocks[bb].insts.push(IrInst::DirectSource {
                    dst,
                    label: callee_name.clone(),
                    line,
                });
                return dst;
            }
            if callee_name == "getIntent" {
                let dst = self.alloc_val(false);
                self.blocks[bb].insts.push(IrInst::DirectSource {
                    dst,
                    label: "getIntent".to_string(),
                    line,
                });
                return dst;
            }

            // 5c. Dynamic memory allocations (`malloc(n)`, `calloc(cnt, sz)`, `realloc(p, n)`)
            if matches!(callee_name.as_str(), "malloc" | "alloca" | "valloc" | "kmalloc" | "kzalloc" | "vmalloc") {
                if let Some(&sz_v) = arg_vids.first() {
                    let dst = self.alloc_val(false);
                    self.blocks[bb].insts.push(IrInst::AllocDynamic {
                        dst,
                        size_val: sz_v,
                    });
                    return dst;
                }
            } else if callee_name == "calloc" && arg_vids.len() >= 2 {
                let sz_v = self.alloc_val(self.is_const_val[arg_vids[0]] && self.is_const_val[arg_vids[1]]);
                self.blocks[bb].insts.push(IrInst::Copy {
                    dst: sz_v,
                    srcs: vec![arg_vids[0], arg_vids[1]],
                    add_guard: GUARD_NONE,
                });
                let dst = self.alloc_val(false);
                self.blocks[bb].insts.push(IrInst::AllocDynamic {
                    dst,
                    size_val: sz_v,
                });
                return dst;
            }

            // 5d. Known Security Sinks (Java, Kotlin & C/C++/IDA)
            let recv_vid = recv_opt.as_deref().map(|r| self.lower_expr_text(r, bb, env, line));
            self.emit_direct_sink_if_applicable(&callee_name, recv_vid, &arg_vids, bb, line);

            // 5e. Sanitizing transform functions (`getCanonicalPath`, `realpath`, `escapeshellarg`, `JSONObject.quote`)
            if matches!(callee_name.as_str(), "getCanonicalPath" | "getCanonicalFile" | "toRealPath" | "realpath" | "CanonicalizePath") {
                let mut srcs = arg_vids.clone();
                if let Some(rv) = recv_vid {
                    srcs.push(rv);
                }
                let dst = self.alloc_val(false);
                self.blocks[bb].insts.push(IrInst::Copy {
                    dst,
                    srcs,
                    add_guard: GUARD_PATH_CANONICAL,
                });
                return dst;
            }
            if matches!(callee_name.as_str(), "escapeshellarg" | "escapeshellcmd" | "quote" | "escapeEcmaScript") {
                let dst = self.alloc_val(false);
                self.blocks[bb].insts.push(IrInst::Copy {
                    dst,
                    srcs: arg_vids,
                    add_guard: GUARD_SHELL_SQL_ESCAPE,
                });
                return dst;
            }

            // 5f. Fluent / mutating data carriers (`sb.append(x)`, `uri.toString()`, `Base64.decode(x)`, `Uri.parse(x)`, `intent.putExtra(k, x)`, `intent.setData(x)`, `str.substring(...)`, `LODWORD(x)`)
            if matches!(
                callee_name.as_str(),
                "append" | "putExtra" | "setData" | "replace" | "substring" | "trim"
                    | "toString" | "parse" | "toUri" | "decode" | "encodeToString"
                    | "fromJson" | "optString" | "getAsString" | "valueOf"
                    | "LODWORD" | "HIDWORD" | "LOWORD" | "LOBYTE" | "COERCE_UNSIGNED_INT64"
            ) {
                let mut srcs = arg_vids.clone();
                if let Some(rv) = recv_vid {
                    srcs.push(rv);
                }
                let all_c = !srcs.is_empty() && srcs.iter().all(|&v| self.is_const_val[v]);
                let dst = self.alloc_val(all_c);
                self.blocks[bb].insts.push(IrInst::Copy {
                    dst,
                    srcs,
                    add_guard: GUARD_NONE,
                });
                // Mutate receiver variable in SSA env (`sb.append(x)` updates `sb` to `sb_next`!)
                if matches!(callee_name.as_str(), "append" | "putExtra" | "setData") {
                    if let Some(rname) = recv_opt.as_deref() {
                        let rt = rname.trim();
                        if env.contains_key(rt) {
                            self.bind_var(env, rt, dst);
                        }
                    }
                }
                return dst;
            }
            // C/IDA buffer copy mutators (`snprintf(dst, sizeof(dst), "%s", src)` vs `strcpy(dst, src)`)
            if matches!(callee_name.as_str(), "strcpy" | "__strcpy_chk" | "strcat" | "strncpy" | "memcpy" | "memmove" | "qmemcpy" | "__memcpy_chk" | "_memcpy_chk" | "sprintf" | "__sprintf_chk" | "snprintf")
                && arg_vids.len() >= 2
            {
                if let Some(dst_var) = arg_strs.first().map(|s| s.trim()) {
                    if env.contains_key(dst_var) {
                        let add_g = if callee_name == "snprintf" && arg_vids.len() >= 3 && self.is_const_val[arg_vids[1]] {
                            GUARD_UPPER_BOUND
                        } else {
                            GUARD_NONE
                        };
                        let srcs: Vec<ValueId> = arg_vids[1..].to_vec();
                        let new_dst = self.alloc_val(false);
                        self.blocks[bb].insts.push(IrInst::Copy {
                            dst: new_dst,
                            srcs,
                            add_guard: add_g,
                        });
                        self.bind_var(env, dst_var, new_dst);
                    }
                }
            }

            // 5g. General Interprocedural Call (resolved via Tarjan SCC Function Summary!)
            let recv_type_hint = recv_opt
                .as_deref()
                .map(|r| {
                    let rt = r.trim();
                    if rt == "this" || rt.ends_with(".this") {
                        self.class_name.to_string()
                    } else {
                        self.local_var_types
                            .get(rt)
                            .cloned()
                            .unwrap_or_else(|| rt.rsplit('.').next().unwrap_or(rt).to_string())
                    }
                })
                .unwrap_or_else(|| self.class_name.to_string());
            let dst = self.alloc_val(false);
            self.blocks[bb].insts.push(IrInst::Call {
                dst: Some(dst),
                receiver: recv_vid,
                receiver_type_hint: recv_type_hint,
                callee_name,
                args: arg_vids,
                line,
                is_constructor: false,
            });
            return dst;
        }

        // 6. Field / member access (`this.f1445b`, `obj.field`, `ptr->field`, Kotlin `intent.data`)
        if !expr.contains('(') && (expr.contains('.') || expr.contains("->")) {
            let sep = if expr.contains("->") { "->" } else { "." };
            if let Some((base_s, fld_s)) = expr.rsplit_once(sep) {
                let b_trim = base_s.trim().trim_end_matches('?');
                let f_trim = fld_s.trim();
                if matches!(b_trim, "intent" | "getIntent()") && matches!(f_trim, "data" | "dataString" | "extras") {
                    let dst = self.alloc_val(false);
                    self.blocks[bb].insts.push(IrInst::DirectSource {
                        dst,
                        label: format!("intent.{f_trim}"),
                        line,
                    });
                    return dst;
                }
                let dst = self.alloc_val(false);
                let (base_v, owner_hint) = if b_trim == "this" || b_trim.ends_with(".this") {
                    (None, self.class_name.to_string())
                } else {
                    let oh = self
                        .local_var_types
                        .get(b_trim)
                        .cloned()
                        .unwrap_or_else(|| b_trim.to_string());
                    (env.get(b_trim).copied(), oh)
                };
                self.blocks[bb].insts.push(IrInst::LoadField {
                    dst,
                    base: base_v,
                    owner_hint,
                    field: f_trim.to_string(),
                });
                return dst;
            }
        }

        // Bare member field reference (e.g. `freePtr(ptr)` reading `this.ptr` when `ptr` is not in local `env`)
        if is_valid_ident(expr) && !env.contains_key(expr) && !self.class_name.is_empty() {
            let dst = self.alloc_val(false);
            self.blocks[bb].insts.push(IrInst::LoadField {
                dst,
                base: None,
                owner_hint: self.class_name.to_string(),
                field: expr.to_string(),
            });
            return dst;
        }

        // Fallback: aggregate referenced SSA variables in complex expression (e.g. `buf[i]`, `(a & 0xFF)`, Kotlin string template `"${x}"`)
        let mut ref_vids = Vec::new();
        for cap in p.ident_tok.captures_iter(expr) {
            if let Some(&v) = env.get(&cap[1]) {
                if !ref_vids.contains(&v) {
                    ref_vids.push(v);
                }
            }
        }
        if !ref_vids.is_empty() {
            let all_c = ref_vids.iter().all(|&v| self.is_const_val[v]);
            let dst = self.alloc_val(all_c);
            self.blocks[bb].insts.push(IrInst::Copy {
                dst,
                srcs: ref_vids,
                add_guard: GUARD_NONE,
            });
            return dst;
        }

        let dst = self.alloc_val(false);
        self.blocks[bb].insts.push(IrInst::Copy {
            dst,
            srcs: Vec::new(),
            add_guard: GUARD_NONE,
        });
        dst
    }

    fn handle_jni_api_call(
        &mut self,
        jni_api: &str,
        arg_strs: &[String],
        arg_vids: &[ValueId],
        has_env_arg0: bool,
        bb: BlockId,
        env: &mut HashMap<String, ValueId>,
        line: usize,
    ) -> ValueId {
        let base_idx = if has_env_arg0 { 1 } else { 0 };
        match jni_api {
            // `GetStringUTFChars(env, jstr, isCopy)` / `GetByteArrayElements(env, jarr, isCopy)` / `GetDirectBufferAddress(env, jbuf)`
            "GetStringUTFChars"
            | "GetStringChars"
            | "GetStringCritical"
            | "GetByteArrayElements"
            | "GetIntArrayElements"
            | "GetCharArrayElements"
            | "GetPrimitiveArrayCritical"
            | "GetDirectBufferAddress"
            | "NewStringUTF" => {
                if let Some(&src_v) = arg_vids.get(base_idx) {
                    let dst = self.alloc_val(self.is_const_val[src_v]);
                    self.blocks[bb].insts.push(IrInst::Copy {
                        dst,
                        srcs: vec![src_v],
                        add_guard: GUARD_NONE,
                    });
                    return dst;
                }
            }
            // `GetStringUTFLength` / `GetArrayLength` -> propagates taint to length scalar!
            "GetStringUTFLength" | "GetStringLength" | "GetArrayLength" => {
                if let Some(&src_v) = arg_vids.get(base_idx) {
                    let dst = self.alloc_val(self.is_const_val[src_v]);
                    self.blocks[bb].insts.push(IrInst::Copy {
                        dst,
                        srcs: vec![src_v],
                        add_guard: GUARD_NONE,
                    });
                    return dst;
                }
            }
            // `GetStringUTFRegion(env, jstr, start, len, out_buf)` / `GetByteArrayRegion(env, jarr, start, len, out_buf)`
            "GetStringUTFRegion" | "GetStringRegion" | "GetByteArrayRegion" => {
                let src_opt = arg_vids.get(base_idx).copied();
                let len_opt = arg_vids.get(base_idx + 2).copied();
                let buf_idx = base_idx + 3;
                if let (Some(src_v), Some(buf_name)) = (src_opt, arg_strs.get(buf_idx)) {
                    let btrim = buf_name.trim();
                    let old_buf_v = env.get(btrim).copied();
                    // Check if tainted length flows into fixed output buffer!
                    if let Some(lv) = len_opt {
                        if !self.is_const_val[lv] {
                            self.blocks[bb].insts.push(IrInst::DirectSink {
                                kind: SinkKind::MemCopyLength,
                                tainted_val: lv,
                                dst_buf: old_buf_v,
                                line,
                                sink_api: jni_api.to_string(),
                            });
                        }
                    }
                    let new_buf = self.alloc_val(self.is_const_val[src_v]);
                    self.blocks[bb].insts.push(IrInst::Copy {
                        dst: new_buf,
                        srcs: vec![src_v],
                        add_guard: GUARD_NONE,
                    });
                    self.bind_var(env, btrim, new_buf);
                    return new_buf;
                }
            }
            _ => {}
        }
        let dst = self.alloc_val(false);
        self.blocks[bb].insts.push(IrInst::Copy {
            dst,
            srcs: arg_vids.iter().skip(base_idx).copied().collect(),
            add_guard: GUARD_NONE,
        });
        dst
    }

    fn emit_direct_sink_if_applicable(
        &mut self,
        callee: &str,
        recv_vid: Option<ValueId>,
        args: &[ValueId],
        bb: BlockId,
        line: usize,
    ) {
        match callee {
            "exec" | "system" | "popen" | "execve" | "execv" | "execvp" | "execl" | "execlp" => {
                if let Some(&v0) = args.first() {
                    self.blocks[bb].insts.push(IrInst::DirectSink {
                        kind: SinkKind::CommandExec,
                        tainted_val: v0,
                        dst_buf: None,
                        line,
                        sink_api: callee.to_string(),
                    });
                }
            }
            "free" => {
                if let Some(&v0) = args.first() {
                    self.blocks[bb].insts.push(IrInst::DirectSink {
                        kind: SinkKind::ArbitraryFree,
                        tainted_val: v0,
                        dst_buf: Some(v0),
                        line,
                        sink_api: "free".to_string(),
                    });
                }
            }
            "dlopen" | "System.load" => {
                if let Some(&v0) = args.first() {
                    self.blocks[bb].insts.push(IrInst::DirectSink {
                        kind: SinkKind::DlopenLoad,
                        tainted_val: v0,
                        dst_buf: None,
                        line,
                        sink_api: callee.to_string(),
                    });
                }
            }
            "loadUrl" | "loadData" | "loadDataWithBaseURL" | "evaluateJavascript" | "postUrl" => {
                let target_v = if callee == "loadDataWithBaseURL" && args.len() >= 2 {
                    args[1]
                } else if let Some(&v0) = args.first() {
                    v0
                } else {
                    return;
                };
                self.blocks[bb].insts.push(IrInst::DirectSink {
                    kind: SinkKind::WebViewLoad,
                    tainted_val: target_v,
                    dst_buf: None,
                    line,
                    sink_api: callee.to_string(),
                });
            }
            "rawQuery" | "execSQL" | "sqlite3_exec" => {
                let q_idx = if callee == "sqlite3_exec" { 1 } else { 0 };
                if let Some(&qv) = args.get(q_idx) {
                    self.blocks[bb].insts.push(IrInst::DirectSink {
                        kind: SinkKind::SqlRaw,
                        tainted_val: qv,
                        dst_buf: None,
                        line,
                        sink_api: callee.to_string(),
                    });
                }
            }
            "startActivity" | "startActivityForResult" | "startService" | "sendBroadcast" => {
                if let Some(&iv) = args.first() {
                    self.blocks[bb].insts.push(IrInst::DirectSink {
                        kind: SinkKind::IntentRedirect,
                        tainted_val: iv,
                        dst_buf: None,
                        line,
                        sink_api: callee.to_string(),
                    });
                }
            }
            "readObject" => {
                if let Some(rv) = recv_vid {
                    self.blocks[bb].insts.push(IrInst::DirectSink {
                        kind: SinkKind::Deserialization,
                        tainted_val: rv,
                        dst_buf: None,
                        line,
                        sink_api: "readObject".to_string(),
                    });
                }
            }
            "fopen" | "open" | "openat" | "unlink" | "chmod" => {
                let p_idx = if callee == "openat" { 1 } else { 0 };
                if let Some(&pv) = args.get(p_idx) {
                    self.blocks[bb].insts.push(IrInst::DirectSink {
                        kind: SinkKind::PathFileIo,
                        tainted_val: pv,
                        dst_buf: None,
                        line,
                        sink_api: callee.to_string(),
                    });
                }
            }
            "memcpy" | "memmove" | "qmemcpy" | "__memcpy_chk" | "_memcpy_chk" | "strncpy" => {
                if args.len() >= 3 {
                    self.blocks[bb].insts.push(IrInst::DirectSink {
                        kind: SinkKind::MemCopyLength,
                        tainted_val: args[2],
                        dst_buf: Some(args[0]),
                        line,
                        sink_api: callee.to_string(),
                    });
                }
            }
            "strcpy" | "__strcpy_chk" | "strcat" | "gets" => {
                let src_idx = if callee == "gets" { 0 } else { 1 };
                if let Some(&sv) = args.get(src_idx) {
                    self.blocks[bb].insts.push(IrInst::DirectSink {
                        kind: SinkKind::MemCopyUnboundedSrc,
                        tainted_val: sv,
                        dst_buf: args.first().copied(),
                        line,
                        sink_api: callee.to_string(),
                    });
                }
            }
            "sprintf" | "__sprintf_chk" | "vsprintf" => {
                // `sprintf(dst, fmt, arg...)`: either format-string (fmt tainted) or unbounded `%s` copy into `dst`!
                let fmt_idx = if callee == "__sprintf_chk" { 3 } else { 1 };
                if let Some(&fv) = args.get(fmt_idx) {
                    if !self.is_const_val[fv] {
                        self.blocks[bb].insts.push(IrInst::DirectSink {
                            kind: SinkKind::FormatString,
                            tainted_val: fv,
                            dst_buf: args.first().copied(),
                            line,
                            sink_api: callee.to_string(),
                        });
                    } else {
                        for &av in args.iter().skip(fmt_idx + 1) {
                            self.blocks[bb].insts.push(IrInst::DirectSink {
                                kind: SinkKind::MemCopyUnboundedSrc,
                                tainted_val: av,
                                dst_buf: args.first().copied(),
                                line,
                                sink_api: callee.to_string(),
                            });
                        }
                    }
                }
            }
            "printf" | "syslog" | "__android_log_print" => {
                let fmt_idx = match callee {
                    "printf" => 0,
                    "syslog" => 1,
                    _ => 2,
                };
                if let Some(&fv) = args.get(fmt_idx) {
                    if !self.is_const_val[fv] {
                        self.blocks[bb].insts.push(IrInst::DirectSink {
                            kind: SinkKind::FormatString,
                            tainted_val: fv,
                            dst_buf: None,
                            line,
                            sink_api: callee.to_string(),
                        });
                    }
                }
            }
            _ => {}
        }
    }
}

fn ida_type_stride(ty: &str) -> usize {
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

fn is_jni_data_or_bridge_api(name: &str) -> bool {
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
    )
}

// ============================================================================
// 7. Lightweight Expression / Parameter Tokenizers (Zero-Allocation Slices)
// ============================================================================

fn matching_outer_parens(s: &str) -> bool {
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

fn strip_leading_c_cast(s: &str) -> Option<&str> {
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

fn split_top_level_args(s: &str) -> Vec<String> {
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

fn split_top_level_assignment(stmt: &str) -> Option<(&str, bool, &str)> {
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

fn split_top_level_binary_plus(expr: &str) -> Vec<&str> {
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

fn parse_lhs_var_decl(lhs: &str) -> Option<(Option<String>, String)> {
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

fn is_valid_ident(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_alphabetic() || first == '_' || first == '$')
        && chars.all(|c| c.is_alphanumeric() || c == '_' || c == '$')
}

fn parse_top_level_call(expr: &str) -> Option<(Option<String>, String, &str)> {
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
    if head.is_empty() || head.starts_with('(') {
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

// ============================================================================
// 8. Per-File AST / Fallback Function Lowering (`Java`, `Kotlin`, `C/C++/IDA`)
// ============================================================================

#[derive(Default)]
struct PerFileIrExtract {
    functions: Vec<LoweredFunction>,
    native_decls: Vec<(String, String, String, String)>, // (fqcn, short_cls, method_name, rel_path)
    reg_natives: Vec<(String, String, String, String, usize)>, // (jni_class_slash, java_method, c_func, rel_path, line)
}

fn parse_params_with_types(raw_params: &str, is_kt: bool) -> (Vec<String>, Vec<String>) {
    let mut names = Vec::new();
    let mut types = Vec::new();
    for seg in split_top_level_args(raw_params) {
        let before_eq = seg.split('=').next().unwrap_or("").trim();
        if before_eq.is_empty() || before_eq == "void" {
            continue;
        }
        if is_kt {
            if let Some((lhs, rhs)) = before_eq.split_once(':') {
                let pname = lhs.split_whitespace().last().unwrap_or("").trim();
                let ptype = rhs.trim().trim_end_matches('?').split('<').next().unwrap_or("").trim();
                if is_valid_ident(pname) {
                    names.push(pname.to_string());
                    types.push(ptype.to_string());
                }
            }
            continue;
        }
        let no_arr = before_eq.replace("[]", " ").replace("...", " ").replace('*', " ").replace('&', " ");
        let mut toks: Vec<&str> = no_arr
            .split_whitespace()
            .filter(|w| !matches!(*w, "final" | "const" | "unsigned" | "signed" | "struct" | "restrict"))
            .collect();
        if let Some(pname) = toks.pop() {
            if is_valid_ident(pname) {
                let ptype = toks
                    .last()
                    .map(|s| s.split('<').next().unwrap_or(s).rsplit('.').next().unwrap_or(s).to_string())
                    .unwrap_or_default();
                names.push(pname.to_string());
                types.push(ptype);
            }
        }
    }
    (names, types)
}

fn extract_file_ir(rel_path: &str, raw_text: &str) -> PerFileIrExtract {
    let p = ir_patterns();
    let norm = normalize_newlines(raw_text);
    let mut out = PerFileIrExtract::default();

    let ext = Path::new(rel_path)
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let pkg = p
        .pkg_decl
        .captures(&norm)
        .map(|c| c[1].to_string())
        .unwrap_or_default();
    let file_stem = Path::new(rel_path)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_string();

    // 1. Collect Java/Kotlin `native` / `external fun` declarations
    if matches!(ext.as_str(), "java" | "kt") && (norm.contains("native ") || norm.contains("external ")) {
        let clean = strip_comments_preserve_lines(&norm);
        let default_cls = p
            .kt_class_decl
            .captures(&clean)
            .map(|c| c[1].to_string())
            .unwrap_or_else(|| file_stem.clone());
        let fqcn = if pkg.is_empty() {
            default_cls.clone()
        } else {
            format!("{pkg}.{default_cls}")
        };
        for nc in p.java_native_decl.captures_iter(&clean) {
            if let Some(m) = nc.get(1).or_else(|| nc.get(3)) {
                out.native_decls.push((
                    fqcn.clone(),
                    default_cls.clone(),
                    m.as_str().to_string(),
                    rel_path.to_string(),
                ));
            }
        }
    }

    // 2. Collect `RegisterNatives` dynamic method tables in C/C++/IDA files
    if matches!(ext.as_str(), "c" | "cc" | "cpp" | "cxx")
        && (norm.contains("RegisterNatives") || norm.contains("JNI_OnLoad") || norm.contains("1720") || norm.contains("860"))
    {
        let clean = strip_comments_preserve_lines(&norm);
        let jni_cls = p
            .find_class_lit
            .captures(&clean)
            .map(|c| c[1].replace('/', "."))
            .unwrap_or_default();
        for rc in p.register_natives_entry.captures_iter(&clean) {
            let m0 = rc.get(0).unwrap();
            let jmeth = rc[1].to_string();
            let cfunc = rc[2].to_string();
            let line = byte_to_line_1based(&clean, m0.start());
            out.reg_natives
                .push((jni_cls.clone(), jmeth, cfunc, rel_path.to_string(), line));
        }
        // Also match IDA stack-initialized JNINativeMethod triples (`v5[0] = "foo"; v5[1] = "(...)..."; v5[2] = sub_14A0;`)
        static STACK_RN_RE: OnceLock<Regex> = OnceLock::new();
        let srn = STACK_RN_RE.get_or_init(|| {
            Regex::new(r#"=\s*(?:\([^;=
]{1,32}\)\s*)?"([A-Za-z_$][\w$]*)"\s*;\s*[^;
]{1,64}=\s*(?:\([^;=
]{1,32}\)\s*)?"\([^"]*\)[A-Za-z\[\]/;$]*"\s*;\s*[^;
]{1,64}=\s*(?:\([^;=
]{1,48}\)\s*)*&?([A-Za-z_]\w*)(?:\s*\+\s*1)?\s*;"#).unwrap()
        });
        for sc in srn.captures_iter(&clean) {
            let m0 = sc.get(0).unwrap();
            let line = byte_to_line_1based(&clean, m0.start());
            out.reg_natives.push((jni_cls.clone(), sc[1].to_string(), sc[2].to_string(), rel_path.to_string(), line));
        }
    }

    // 3. Tree-sitter AST CFG/SSA Lowering for `.java`, `.c`, `.cc`, `.cpp`, `.cxx`
    if matches!(ext.as_str(), "java" | "c" | "cc" | "cpp" | "cxx") {
        let ast_lang = if ext == "java" {
            AstLang::Java
        } else if ext == "c" {
            AstLang::C
        } else {
            AstLang::Cpp
        };
        if let Some(tree) = parse_tree(&norm, ast_lang) {
            let root = tree.root_node();
            // Detect Jadx `--fallback` semicolon-free pseudocode (where Tree-sitter Java produces mostly ERROR nodes)
            let is_jadx_fallback = ext == "java"
                && norm.contains("Code decompiled incorrectly")
                && root.has_error();
            if !is_jadx_fallback {
                let lang_str = if ext == "java" {
                    "java"
                } else if ext == "c" {
                    "c"
                } else {
                    "cpp"
                };
                let mut imports = HashMap::new();
                if ext == "java" {
                    for ic in p.import_decl.captures_iter(&norm) {
                        let imp = ic[1].to_string();
                        if let Some(short) = imp.rsplit('.').next() {
                            imports.insert(short.to_string(), imp);
                        }
                    }
                }
                collect_ast_functions_recursive(
                    root,
                    &norm,
                    lang_str,
                    rel_path,
                    &pkg,
                    "",
                    &file_stem,
                    &imports,
                    &mut out.functions,
                );
                return out;
            }
        }
    }

    // 4. Structured Brace/Line CFG+SSA Fallback for Kotlin (`.kt`) and Jadx `--fallback` register pseudocode
    if matches!(ext.as_str(), "kt" | "java") {
        let mut imports = HashMap::new();
        for ic in p.import_decl.captures_iter(&norm) {
            let imp = ic[1].to_string();
            if let Some(short) = imp.rsplit('.').next() {
                imports.insert(short.to_string(), imp);
            }
        }
        lower_kotlin_or_fallback_file(&norm, rel_path, &pkg, &file_stem, ext == "kt", &imports, &mut out.functions);
    }

    out
}

fn collect_ast_functions_recursive(
    node: Node,
    src: &str,
    lang: &str,
    rel_path: &str,
    pkg: &str,
    cls_chain: &str,
    fallback_cls: &str,
    imports: &HashMap<String, String>,
    out: &mut Vec<LoweredFunction>,
) {
    let kind = node.kind();
    if matches!(kind, "class_declaration" | "interface_declaration" | "enum_declaration" | "struct_specifier") {
        let cname = node
            .child_by_field_name("name")
            .map(|n| ntext(src, n).trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| fallback_cls.to_string());
        let next_chain = if cls_chain.is_empty() {
            cname.clone()
        } else {
            format!("{cls_chain}${cname}")
        };
        let mut cursor = node.walk();
        for ch in node.named_children(&mut cursor) {
            collect_ast_functions_recursive(ch, src, lang, rel_path, pkg, &next_chain, &cname, imports, out);
        }
        return;
    }

    let active_cls = if cls_chain.is_empty() { fallback_cls } else { cls_chain };
    if matches!(kind, "method_declaration" | "constructor_declaration" | "function_definition") {
        if let Some(lf) = lower_single_ast_function(node, src, lang, rel_path, pkg, active_cls, imports) {
            out.push(lf);
        }
        if let Some(body) = node.child_by_field_name("body") {
            let mut cursor = body.walk();
            for ch in body.named_children(&mut cursor) {
                collect_ast_functions_recursive(ch, src, lang, rel_path, pkg, active_cls, fallback_cls, imports, out);
            }
        }
        return;
    }

    let mut cursor = node.walk();
    for ch in node.named_children(&mut cursor) {
        collect_ast_functions_recursive(ch, src, lang, rel_path, pkg, cls_chain, fallback_cls, imports, out);
    }
}

fn extract_c_declarator_name_and_params<'a>(src: &'a str, decl: Node<'a>) -> Option<(String, String)> {
    let mut cur = decl;
    loop {
        match cur.kind() {
            "function_declarator" => {
                let inner_d = cur.child_by_field_name("declarator")?;
                let raw_name = ntext(src, inner_d).trim();
                let fname = raw_name
                    .trim_start_matches('*')
                    .trim()
                    .rsplit("::")
                    .next()
                    .unwrap_or(raw_name)
                    .trim()
                    .to_string();
                let params_txt = cur
                    .child_by_field_name("parameters")
                    .map(|p| {
                        let t = ntext(src, p).trim();
                        t.strip_prefix('(')
                            .and_then(|s| s.strip_suffix(')'))
                            .unwrap_or(t)
                            .to_string()
                    })
                    .unwrap_or_default();
                return Some((fname, params_txt));
            }
            "pointer_declarator" | "reference_declarator" | "parenthesized_declarator" => {
                cur = cur.child_by_field_name("declarator").or_else(|| cur.named_child(0))?;
            }
            _ => return None,
        }
    }
}

fn lower_single_ast_function(
    node: Node,
    src: &str,
    lang: &str,
    rel_path: &str,
    pkg: &str,
    current_cls: &str,
    imports: &HashMap<String, String>,
) -> Option<LoweredFunction> {
    let kind = node.kind();
    let (method_name, params_raw, annotations) = if kind == "function_definition" {
        let decl = node.child_by_field_name("declarator")?;
        let (fname, ptxt) = extract_c_declarator_name_and_params(src, decl)?;
        (fname, ptxt, Vec::new())
    } else {
        let mname = if kind == "constructor_declaration" {
            "<init>".to_string()
        } else {
            node.child_by_field_name("name")
                .map(|n| ntext(src, n).trim().to_string())?
        };
        if mname.contains("$r8$lambda$") {
            return None;
        }
        let ptxt = node
            .child_by_field_name("parameters")
            .map(|p| {
                let t = ntext(src, p).trim();
                t.strip_prefix('(')
                    .and_then(|s| s.strip_suffix(')'))
                    .unwrap_or(t)
                    .to_string()
            })
            .unwrap_or_default();
        let mut anns = Vec::new();
        let hdr_end = node
            .child_by_field_name("body")
            .map(|b| b.start_byte())
            .unwrap_or_else(|| node.end_byte());
        let hdr_txt = &src[node.start_byte()..hdr_end.min(src.len())];
        for am in Regex::new(r"@([A-Za-z_]\w*)").unwrap().captures_iter(hdr_txt) {
            anns.push(am[1].to_string());
        }
        (mname, ptxt, anns)
    };

    let body_node = node.child_by_field_name("body")?;
    let start_line = byte_to_line_1based(src, node.start_byte());
    let end_line = byte_to_line_1based(src, node.end_byte());
    let (params, param_types) = parse_params_with_types(&params_raw, false);

    let fqcn = if lang == "java" {
        if pkg.is_empty() {
            current_cls.to_string()
        } else {
            format!("{pkg}.{current_cls}")
        }
    } else {
        current_cls.to_string()
    };
    let mut builder = SsaBuilder::new(src, &fqcn);
    let mut env = HashMap::new();
    for (idx, (pname, pty)) in params.iter().zip(param_types.iter()).enumerate() {
        let vid = builder.alloc_val(false);
        builder.blocks[0].insts.push(IrInst::Param {
            dst: vid,
            idx,
        });
        if !pty.is_empty() {
            builder.local_var_types.insert(pname.clone(), pty.clone());
        }
        env.insert(pname.clone(), vid);
    }
    let _ = builder.lower_ast_block(body_node, 0, env);
    let symbol = if lang == "java" {
        format!("{current_cls}.{method_name}")
    } else if current_cls.is_empty() {
        method_name.clone()
    } else {
        format!("{current_cls}::{method_name}")
    };
    let is_jni_export = method_name.starts_with("Java_");

    Some(LoweredFunction {
        func_id: 0,
        lang: lang.to_string(),
        rel_path: rel_path.to_string(),
        package_name: pkg.to_string(),
        fqcn: fqcn.clone(),
        class_name: current_cls.to_string(),
        imports: imports.clone(),
        method_name,
        symbol,
        start_line,
        end_line,
        params,
        annotations,
        is_jni_export,
        is_serializable_cls: src.contains("implements Serializable") || src.contains("implements Externalizable"),
        blocks: builder.blocks,
        num_ssa_values: builder.next_val,
        num_phis: builder.num_phis,
        reassigned_from_nonconst_to_const: builder.reassigned_to_const.into_iter().collect(),
        returned_guard_checks: builder.returned_guard_checks,
    })
}

fn lower_kotlin_or_fallback_file(
    src: &str,
    rel_path: &str,
    pkg: &str,
    file_stem: &str,
    is_kt: bool,
    imports: &HashMap<String, String>,
    out: &mut Vec<LoweredFunction>,
) {
    let p = ir_patterns();
    let clean = strip_comments_preserve_lines(src);
    let cls_name = p
        .kt_class_decl
        .captures(&clean)
        .map(|c| c[1].to_string())
        .unwrap_or_else(|| file_stem.to_string());

    let hdr_re = if is_kt {
        &p.kt_fun_decl
    } else {
        static FB_RE: OnceLock<Regex> = OnceLock::new();
        FB_RE.get_or_init(|| {
            Regex::new(
                r"(?m)^[ \t]*(?:(?:public|protected|private|static|final|synchronized)\s+)*[\w$.<>\[\]]+\s+([A-Za-z_$][\w$]*)\s*\(([^;{}]{0,360})\)[^{;]{0,80}\{",
            )
            .unwrap()
        })
    };

    for cap in hdr_re.captures_iter(&clean) {
        let m0 = cap.get(0).unwrap();
        let mname = cap[1].to_string();
        if matches!(mname.as_str(), "if" | "for" | "while" | "when" | "switch" | "catch") || mname.contains("$r8$lambda$") {
            continue;
        }
        let params_raw = cap.get(2).map(|m| m.as_str()).unwrap_or("");
        let ob = m0.end() - 1;
        let Some(cb) = find_matching_brace(&clean, ob) else {
            continue;
        };
        let start_line = byte_to_line_1based(&clean, m0.start());
        let end_line = byte_to_line_1based(&clean, cb);
        let (params, param_types) = parse_params_with_types(params_raw, is_kt);

        let mut anns = Vec::new();
        for am in Regex::new(r"@([A-Za-z_]\w*)").unwrap().captures_iter(m0.as_str()) {
            anns.push(am[1].to_string());
        }

        let fqcn = if pkg.is_empty() { cls_name.clone() } else { format!("{pkg}.{cls_name}") };
        let mut builder = SsaBuilder::new(&clean, &fqcn);
        let mut env = HashMap::new();
        for (idx, (pname, pty)) in params.iter().zip(param_types.iter()).enumerate() {
            let vid = builder.alloc_val(false);
            builder.blocks[0].insts.push(IrInst::Param {
                dst: vid,
                idx,
            });
            if !pty.is_empty() {
                builder.local_var_types.insert(pname.clone(), pty.clone());
            }
            env.insert(pname.clone(), vid);
        }

        let body_lines = &clean[ob + 1..cb];
        let mut cur_bb = 0usize;
        for (off_idx, raw_ln) in body_lines.lines().enumerate() {
            let ln_no = start_line + off_idx + 1;
            let trimmed = raw_ln.trim();
            if trimmed.is_empty() || trimmed == "{" || trimmed == "}" {
                continue;
            }
            // Early-return Kotlin / fallback guard: `if (!guard(x)) return` or `val uri = intent.data ?: return`
            if trimmed.starts_with("if ") || trimmed.starts_with("if(") {
                if trimmed.contains("return") || trimmed.contains("throw ") {
                    if let (Some(lp), Some(rp)) = (trimmed.find('('), trimmed.rfind(')')) {
                        if rp > lp {
                            let cond_s = &trimmed[lp + 1..rp];
                            for (vname, _gt, gf) in builder.extract_cond_guards(cond_s, &env) {
                                if gf != GUARD_NONE {
                                    if let Some(&old_v) = env.get(&vname) {
                                        let next_bb = builder.new_block();
                                        builder.blocks[cur_bb].term = Terminator::Jump(next_bb);
                                        builder.add_edge(cur_bb, next_bb);
                                        cur_bb = next_bb;
                                        let rv = builder.alloc_val(builder.is_const_val[old_v]);
                                        builder.blocks[cur_bb].insts.push(IrInst::RefineGuard {
                                            dst: rv,
                                            src: old_v,
                                            add_guard: gf,
                                        });
                                        env.insert(vname, rv);
                                    }
                                }
                            }
                        }
                    }
                    continue;
                }
            }
            if let Some(ret_rest) = trimmed.strip_prefix("return ") {
                let expr_s = ret_rest.trim_end_matches(';').trim();
                let rv = builder.lower_expr_text(expr_s, cur_bb, &mut env, ln_no);
                for (gvar, gt, gf) in builder.extract_cond_guards(expr_s, &env) {
                    let gm = gt | gf;
                    if gm != GUARD_NONE {
                        if let Some(&gv) = env.get(&gvar) {
                            builder.returned_guard_checks.push((gv, gm));
                        }
                    }
                }
                builder.blocks[cur_bb].term = Terminator::Return(Some(rv), ln_no);
                continue;
            }
            let clean_stmt = trimmed.split("?: return").next().unwrap_or(trimmed).trim();
            builder.lower_linear_statement_text(clean_stmt, cur_bb, &mut env, ln_no);
        }

        out.push(LoweredFunction {
            func_id: 0,
            lang: "java".to_string(),
            rel_path: rel_path.to_string(),
            package_name: pkg.to_string(),
            fqcn: fqcn.clone(),
            class_name: cls_name.clone(),
            imports: imports.clone(),
            method_name: mname.clone(),
            symbol: format!("{cls_name}.{mname}"),
            start_line,
            end_line,
            params,
            annotations: anns,
            is_jni_export: false,
            is_serializable_cls: src.contains(": Serializable") || src.contains("implements Serializable"),
            blocks: builder.blocks,
            num_ssa_values: builder.next_val,
            num_phis: builder.num_phis,
            reassigned_from_nonconst_to_const: builder.reassigned_to_const.into_iter().collect(),
            returned_guard_checks: builder.returned_guard_checks,
        });
    }
}

fn find_matching_brace(text: &str, open_idx: usize) -> Option<usize> {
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

// ============================================================================
// 9. Tarjan SCC + Bottom-Up Interprocedural Function Summary Solver
// ============================================================================

#[derive(Clone, Debug)]
struct ParamSinkPath {
    param_idx: usize,
    sink_kind: SinkKind,
    guards: GuardMask,
    hops: usize,
    has_partial_phi_guard: bool,
    sink_func_id: usize,
    sink_line: usize,
    crosses_jni: bool,
    steps: Vec<IrWitnessStep>,
}

#[derive(Clone, Debug)]
struct FieldSinkPath {
    owner_class: String,
    field: String,
    is_arg_offset: Option<usize>, // Some(param_idx) for IDA `*(param + off)`
    sink_kind: SinkKind,
    guards: GuardMask,
    hops: usize,
    sink_func_id: usize,
    sink_line: usize,
    steps: Vec<IrWitnessStep>,
}

#[derive(Clone, Default, Debug)]
struct FuncSummary {
    param_to_ret: Vec<(usize, GuardMask)>,
    source_to_ret: Vec<(String, usize, GuardMask)>,
    param_guards: Vec<(usize, GuardMask)>,
    param_to_class_field: Vec<(usize, String, String, GuardMask, usize)>, // (param_idx, cls, field, guard, line)
    param_to_arg_offset: Vec<(usize, usize, String, GuardMask, usize)>,   // (src_param, base_param, off_field, guard, line)
    param_to_sinks: Vec<ParamSinkPath>,
    field_to_sinks: Vec<FieldSinkPath>,
}

#[derive(Clone, Default, Debug)]
struct SsaValFact {
    origins: BTreeSet<Origin>,
    guards: GuardMask,
    is_const: bool,
    is_fixed_buffer: bool,
    alloc_sized_by: BTreeSet<Origin>,
    has_partial_phi_guard: bool,
}

fn unmangle_jni_export(c_name: &str) -> Option<String> {
    let rest = c_name.strip_prefix("Java_")?;
    let before_overload = rest.split("__").next().unwrap_or(rest);
    // Replace `_1` placeholder before `_` -> `.`
    let sentinel = "\x01";
    let step1 = before_overload.replace("_1", sentinel);
    let step2 = step1.replace('_', ".");
    Some(step2.replace(sentinel, "_"))
}

fn tarjan_scc(num_nodes: usize, adj: &[Vec<usize>]) -> Vec<Vec<usize>> {
    struct State {
        index: usize,
        indices: Vec<Option<usize>>,
        lowlink: Vec<usize>,
        on_stack: Vec<bool>,
        stack: Vec<usize>,
        sccs: Vec<Vec<usize>>,
    }
    fn strongconnect(v: usize, adj: &[Vec<usize>], st: &mut State) {
        st.indices[v] = Some(st.index);
        st.lowlink[v] = st.index;
        st.index += 1;
        st.stack.push(v);
        st.on_stack[v] = true;

        for &w in &adj[v] {
            if st.indices[w].is_none() {
                strongconnect(w, adj, st);
                st.lowlink[v] = st.lowlink[v].min(st.lowlink[w]);
            } else if st.on_stack[w] {
                st.lowlink[v] = st.lowlink[v].min(st.indices[w].unwrap());
            }
        }

        if Some(st.lowlink[v]) == st.indices[v] {
            let mut comp = Vec::new();
            while let Some(w) = st.stack.pop() {
                st.on_stack[w] = false;
                comp.push(w);
                if w == v {
                    break;
                }
            }
            st.sccs.push(comp);
        }
    }

    let mut st = State {
        index: 0,
        indices: vec![None; num_nodes],
        lowlink: vec![0; num_nodes],
        on_stack: vec![false; num_nodes],
        stack: Vec::new(),
        sccs: Vec::new(),
    };
    for v in 0..num_nodes {
        if st.indices[v].is_none() {
            strongconnect(v, adj, &mut st);
        }
    }
    // Note: Tarjan naturally outputs SCCs in reverse topological order (leaf callees first, callers last)!
    st.sccs
}

fn is_minified_third_party_pkg(pkg: &str, app_pkg: &str) -> bool {
    if pkg.is_empty() || app_pkg.is_empty() || !app_pkg.contains('.') {
        return false;
    }
    if pkg == app_pkg || pkg.starts_with(&format!("{app_pkg}.")) {
        return false;
    }
    pkg.split('.').all(|seg| seg.len() <= 2)
}

struct GlobalIrIndex {
    funcs: Vec<LoweredFunction>,
    app_package: String,
    by_fqcn_and_name: HashMap<(String, String), Vec<usize>>,
    by_cls_and_name: HashMap<(String, String), Vec<usize>>,
    by_bare_name: HashMap<String, Vec<usize>>,
    // Maps `(java_short_cls, java_method)` -> `(c_func_id, binding_kind)`
    jni_map: HashMap<(String, String), (usize, String)>,
    jni_registered_c_funcs: HashSet<usize>,
    has_any_java_files: bool,
    exported_short_classes: HashSet<String>,
    unexported_short_classes: HashSet<String>,
}

impl GlobalIrIndex {
    fn resolve_java_target_fqcns(&self, caller: &LoweredFunction, hint: &str) -> Vec<String> {
        let mut cands = Vec::new();
        if hint.is_empty() || hint == "this" || hint == caller.class_name || hint == caller.fqcn {
            cands.push(caller.fqcn.clone());
            return cands;
        }
        if hint.contains('.') {
            cands.push(hint.to_string());
            return cands;
        }
        // 1. Nested inner class inside caller (`CSPBypassActivity` -> `new d(...)` => `pkg.CSPBypassActivity$d`)
        let outer_fqcn = caller.fqcn.split('$').next().unwrap_or(&caller.fqcn);
        cands.push(format!("{outer_fqcn}${hint}"));
        if caller.fqcn != outer_fqcn {
            cands.push(format!("{}${hint}", caller.fqcn));
        }
        // 2. Explicit import in caller's file (`import b.a.a.m;`)
        if let Some(imp_fqcn) = caller.imports.get(hint) {
            cands.push(imp_fqcn.clone());
        }
        // 3. Same-package sibling class (`pkg.Helper`)
        if !caller.package_name.is_empty() {
            cands.push(format!("{}.{hint}", caller.package_name));
        } else {
            cands.push(hint.to_string());
        }
        cands
    }

    fn resolve_callees(&self, caller_fid: usize, recv_hint: &str, callee_name: &str, is_ctor: bool) -> Vec<(usize, bool)> {
        let caller = &self.funcs[caller_fid];
        if caller.lang != "java" {
            if let Some(ids) = self.by_bare_name.get(callee_name) {
                let c_ids: Vec<(usize, bool)> = ids
                    .iter()
                    .copied()
                    .filter(|&id| self.funcs[id].lang != "java")
                    .take(3)
                    .map(|id| (id, false))
                    .collect();
                if !c_ids.is_empty() {
                    return c_ids;
                }
            }
            return Vec::new();
        }

        let target_m = if is_ctor { "<init>" } else { callee_name };
        let short_hint = recv_hint.rsplit('.').next().unwrap_or(recv_hint);
        let eff_short = if short_hint.is_empty() || short_hint == "this" {
            caller.class_name.rsplit('$').next().unwrap_or(&caller.class_name)
        } else {
            short_hint
        };

        // 1. Check JNI cross-language bridge (`Java native` -> `C Java_*` or `RegisterNatives sub_XXXX`)
        if !is_ctor {
            if let Some(&(cfid, _)) = self.jni_map.get(&(eff_short.to_string(), target_m.to_string())) {
                return vec![(cfid, true)];
            }
        }

        // 2. FQCN-exact resolution (inner class -> explicit import -> same package -> same class)
        for fq_cand in self.resolve_java_target_fqcns(caller, recv_hint) {
            if let Some(ids) = self.by_fqcn_and_name.get(&(fq_cand, target_m.to_string())) {
                return ids.iter().map(|&id| (id, false)).collect();
            }
        }

        // 3. Same-class fallback for unqualified intra-class calls (`F(...)`, `K(...)`)
        if !is_ctor {
            if let Some(ids) = self.by_fqcn_and_name.get(&(caller.fqcn.clone(), target_m.to_string())) {
                return ids.iter().map(|&id| (id, false)).collect();
            }
        }

        // 4. Unambiguous non-minified short class name across packages (`len >= 4`, never 1-2 char R8 `a`/`b`/`c`/`d`!)
        if eff_short.len() >= 4 {
            if let Some(ids) = self.by_cls_and_name.get(&(eff_short.to_string(), target_m.to_string())) {
                if ids.len() <= 2 {
                    return ids.iter().map(|&id| (id, false)).collect();
                }
            }
        }
        Vec::new()
    }

    fn is_external_entry_function(&self, fid: usize) -> bool {
        let f = &self.funcs[fid];
        if f.lang == "java" && is_minified_third_party_pkg(&f.package_name, &self.app_package) {
            return false;
        }
        if f.annotations.iter().any(|a| {
            matches!(
                a.as_str(),
                "JavascriptInterface"
                    | "RequestMapping"
                    | "GetMapping"
                    | "PostMapping"
                    | "PutMapping"
                    | "DeleteMapping"
                    | "PatchMapping"
            )
        }) {
            return true;
        }
        if f.lang != "java" {
            // In standalone IDA `.so` C audits (or exported Java owners), `Java_*` and `RegisterNatives` functions are external JNI entry points
            if f.is_jni_export || self.jni_registered_c_funcs.contains(&fid) {
                return !self.has_any_java_files || self.exported_short_classes.is_empty();
            }
            if matches!(f.method_name.as_str(), "OnRemoteRequest" | "OnRemoteMessageRequest") {
                return true;
            }
            return false;
        }
        let is_lifecycle = matches!(
            f.method_name.as_str(),
            "onCreate"
                | "onNewIntent"
                | "onResume"
                | "onStart"
                | "onStartCommand"
                | "onReceive"
                | "onHandleIntent"
                | "handleIntent"
                | "query"
                | "openFile"
                | "call"
                | "insert"
                | "update"
                | "delete"
        );
        if is_lifecycle {
            if self.exported_short_classes.contains(&f.class_name) {
                return true;
            }
            if !self.unexported_short_classes.contains(&f.class_name) && self.exported_short_classes.is_empty() {
                return true;
            }
        }
        false
    }
}

fn compute_cfg_rpo(blocks: &[BasicBlock]) -> Vec<BlockId> {
    fn dfs(u: BlockId, blocks: &[BasicBlock], vis: &mut [bool], post: &mut Vec<BlockId>) {
        if u >= blocks.len() || vis[u] {
            return;
        }
        vis[u] = true;
        match blocks[u].term {
            Terminator::Jump(target) => dfs(target, blocks, vis, post),
            Terminator::Branch { true_bb, false_bb } => {
                dfs(false_bb, blocks, vis, post);
                dfs(true_bb, blocks, vis, post);
            }
            Terminator::Return(_, _) | Terminator::None => {}
        }
        post.push(u);
    }
    let mut vis = vec![false; blocks.len()];
    let mut post = Vec::with_capacity(blocks.len());
    dfs(0, blocks, &mut vis, &mut post);
    post.reverse();
    for b in &blocks[..] {
        if !vis[b.id] {
            post.push(b.id);
        }
    }
    post
}

fn evaluate_function_ssa(
    fid: usize,
    idx: &GlobalIrIndex,
    summaries: &[FuncSummary],
    global_tainted_fields: &HashMap<(String, String), (String, usize, usize, GuardMask)>, // (cls, fld) -> (src_label, writer_fid, line, guard)
    max_hops: usize,
) -> (
    FuncSummary,
    Vec<(String, String, String, usize, usize, GuardMask)>, // new tainted class fields: (cls, fld, label, writer_fid, line, guard)
    Vec<IrSsaFinding>,
    Option<SsaConstDisproof>,
) {
    let f = &idx.funcs[fid];
    let mut facts: Vec<SsaValFact> = vec![SsaValFact::default(); f.num_ssa_values];
    let is_ext_entry = idx.is_external_entry_function(fid);
    let mut local_arg_offset_taint: HashMap<(ValueId, String), BTreeSet<Origin>> = HashMap::new();
    let mut new_tainted_fields = Vec::new();
    let mut findings = Vec::new();
    let mut any_sink_saw_taint = false;
    let mut any_sink_present = false;

    let rpo_order = compute_cfg_rpo(&f.blocks);
    // 2-pass RPO SSA evaluation over CFG blocks to resolve loop-header Phi back-edges cleanly
    for pass in 0..2 {
        let emit_side_effects = pass == 1;
        for &bb_id in &rpo_order {
            let bb = &f.blocks[bb_id];
            for phi in &bb.phis {
                let mut merged = SsaValFact {
                    is_const: true,
                    ..Default::default()
                };
                let mut first_tainted_guard: Option<GuardMask> = None;
                let mut saw_guarded_branch = false;
                let mut saw_unguarded_tainted_branch = false;
                for &(_pbb, iv) in &phi.incoming {
                    let inf = &facts[iv];
                    if !inf.is_const {
                        merged.is_const = false;
                    }
                    if !inf.origins.is_empty() {
                        merged.origins.extend(inf.origins.iter().cloned());
                        merged.alloc_sized_by.extend(inf.alloc_sized_by.iter().cloned());
                        if inf.guards != GUARD_NONE {
                            saw_guarded_branch = true;
                        } else {
                            saw_unguarded_tainted_branch = true;
                        }
                        first_tainted_guard = Some(match first_tainted_guard {
                            Some(g) => g & inf.guards, // Intersection over incoming paths!
                            None => inf.guards,
                        });
                    }
                }
                merged.guards = first_tainted_guard.unwrap_or(GUARD_NONE);
                merged.has_partial_phi_guard = saw_guarded_branch && saw_unguarded_tainted_branch;
                facts[phi.dst] = merged;
            }

            for inst in &bb.insts {
                match inst {
                    IrInst::Const { dst } => {
                        facts[*dst] = SsaValFact {
                            is_const: true,
                            ..Default::default()
                        };
                    }
                    IrInst::Param { dst, idx: pidx, .. } => {
                        let mut origs = BTreeSet::new();
                        origs.insert(Origin::Param(*pidx));
                        // If standalone JNI entry (`Java_*` / `RegisterNatives` without Java callers) or `@JavascriptInterface` / HTTP route,
                        // formal parameters (for JNI: index >= 2 skipping JNIEnv* and jobject) are also external untrusted sources!
                        let is_tainted_entry_param = if f.lang != "java" && (f.is_jni_export || idx.jni_registered_c_funcs.contains(&fid)) {
                            is_ext_entry && *pidx >= 2
                        } else if f.annotations.iter().any(|a| {
                            matches!(
                                a.as_str(),
                                "JavascriptInterface" | "RequestMapping" | "GetMapping" | "PostMapping" | "PutMapping" | "DeleteMapping"
                            )
                        }) {
                            true
                        } else if is_ext_entry && matches!(f.method_name.as_str(), "query" | "openFile" | "call" | "onNewIntent" | "handleIntent" | "onReceive") {
                            true
                        } else {
                            false
                        };
                        if is_tainted_entry_param {
                            origs.insert(Origin::DirectSource(format!("param:{}", f.params.get(*pidx).cloned().unwrap_or_default()), f.start_line));
                        }
                        facts[*dst] = SsaValFact {
                            origins: origs,
                            ..Default::default()
                        };
                    }
                    IrInst::FixedBuffer { dst, .. } => {
                        facts[*dst] = SsaValFact {
                            is_fixed_buffer: true,
                            ..Default::default()
                        };
                    }
                    IrInst::DirectSource { dst, label, line } => {
                        let mut origs = BTreeSet::new();
                        origs.insert(Origin::DirectSource(label.clone(), *line));
                        facts[*dst] = SsaValFact {
                            origins: origs,
                            ..Default::default()
                        };
                    }
                    IrInst::Copy { dst, srcs, add_guard } => {
                        let mut out_f = SsaValFact {
                            is_const: !srcs.is_empty() && srcs.iter().all(|&s| facts[s].is_const),
                            ..Default::default()
                        };
                        let mut g_acc: Option<GuardMask> = None;
                        for &sv in srcs {
                            let sf = &facts[sv];
                            if !sf.origins.is_empty() {
                                out_f.origins.extend(sf.origins.iter().cloned());
                                out_f.has_partial_phi_guard |= sf.has_partial_phi_guard;
                                g_acc = Some(match g_acc {
                                    Some(g) => g & sf.guards,
                                    None => sf.guards,
                                });
                            }
                            out_f.alloc_sized_by.extend(sf.alloc_sized_by.iter().cloned());
                        }
                        out_f.guards = g_acc.unwrap_or(GUARD_NONE) | *add_guard;
                        facts[*dst] = out_f;
                    }
                    IrInst::RefineGuard { dst, src, add_guard } => {
                        let mut out_f = facts[*src].clone();
                        out_f.guards |= *add_guard;
                        facts[*dst] = out_f;
                    }
                    IrInst::AllocDynamic { dst, size_val } => {
                        let sf = &facts[*size_val];
                        facts[*dst] = SsaValFact {
                            alloc_sized_by: sf.origins.clone(),
                            ..Default::default()
                        };
                    }
                    IrInst::LoadField { dst, base, owner_hint, field } => {
                        let mut origs = BTreeSet::new();
                        let mut g = GUARD_NONE;
                        if let Some(bv) = base {
                            if let Some(off_origs) = local_arg_offset_taint.get(&(*bv, field.clone())) {
                                origs.extend(off_origs.iter().cloned());
                            }
                            for o in &facts[*bv].origins {
                                if let Origin::Param(pidx) = o {
                                    origs.insert(Origin::ArgOffset(*pidx, field.clone()));
                                }
                            }
                        }
                        let eff_cls = if base.is_none() || owner_hint.is_empty() || *owner_hint == f.class_name || *owner_hint == f.fqcn {
                            f.fqcn.clone()
                        } else {
                            idx.resolve_java_target_fqcns(f, owner_hint).into_iter().next().unwrap_or_else(|| owner_hint.clone())
                        };
                        if !eff_cls.is_empty() {
                            origs.insert(Origin::ClassField(eff_cls.clone(), field.clone()));
                            if f.is_serializable_cls && matches!(f.method_name.as_str(), "finalize" | "readObject" | "readResolve") {
                                origs.insert(Origin::DirectSource(format!("serializable_field:{field}"), f.start_line));
                            }
                            if let Some((src_lbl, _wfid, wline, wg)) = global_tainted_fields.get(&(eff_cls, field.clone())) {
                                origs.insert(Origin::DirectSource(src_lbl.clone(), *wline));
                                g |= *wg;
                            }
                        }
                        facts[*dst] = SsaValFact {
                            origins: origs,
                            guards: g,
                            ..Default::default()
                        };
                    }
                    IrInst::StoreField { base, owner_hint, field, val, line } => {
                        let vf = &facts[*val];
                        if let Some(bv) = base {
                            if !vf.origins.is_empty() {
                                local_arg_offset_taint
                                    .entry((*bv, field.clone()))
                                    .or_default()
                                    .extend(vf.origins.iter().cloned());
                            }
                        }
                        if emit_side_effects && !vf.origins.is_empty() {
                            let eff_cls = if base.is_none() || owner_hint.is_empty() || *owner_hint == f.class_name || *owner_hint == f.fqcn {
                                f.fqcn.clone()
                            } else {
                                idx.resolve_java_target_fqcns(f, owner_hint).into_iter().next().unwrap_or_else(|| owner_hint.clone())
                            };
                            for o in &vf.origins {
                                if let Origin::DirectSource(lbl, _) = o {
                                    if !eff_cls.is_empty() {
                                        new_tainted_fields.push((
                                            eff_cls.clone(),
                                            field.clone(),
                                            format!("{lbl} -> {eff_cls}.{field}"),
                                            fid,
                                            *line,
                                            vf.guards,
                                        ));
                                    }
                                }
                            }
                        }
                    }
                    IrInst::Call {
                        dst,
                        receiver,
                        receiver_type_hint,
                        callee_name,
                        args,
                        line,
                        is_constructor,
                    } => {
                        // Interprocedural guard refinement marker (`if (!customCheck(x)) return;` / `if (!v.a(x)) return;`)
                        if let Some(real_spec) = receiver_type_hint.strip_prefix("__GUARD_REFINE__:") {
                            let (g_recv, g_callee) = real_spec.split_once("::").unwrap_or(("", real_spec));
                            if let (Some(d), Some(&av)) = (dst, args.first()) {
                                let mut out_f = facts[av].clone();
                                for (cfid, _) in idx.resolve_callees(fid, g_recv, g_callee, false) {
                                    for &(gp_idx, gm) in &summaries[cfid].param_guards {
                                        if gp_idx == 0 {
                                            out_f.guards |= gm;
                                        }
                                    }
                                }
                                facts[*d] = out_f;
                            }
                            continue;
                        }

                        let callees = idx.resolve_callees(fid, receiver_type_hint, callee_name, *is_constructor);
                        let mut ret_fact = SsaValFact::default();

                        for (cfid, is_jni_hop) in callees {
                            let csum = &summaries[cfid];
                            let arg_shift = if is_jni_hop { 2usize } else { 0usize };

                            // 1. Compose `param_to_ret` & `source_to_ret`
                            for &(p_idx, cg) in &csum.param_to_ret {
                                if p_idx >= arg_shift {
                                    if let Some(&caller_arg_v) = args.get(p_idx - arg_shift) {
                                        let af = &facts[caller_arg_v];
                                        ret_fact.origins.extend(af.origins.iter().cloned());
                                        ret_fact.guards |= af.guards | cg;
                                    }
                                }
                            }
                            for (slbl, sline, sg) in &csum.source_to_ret {
                                ret_fact.origins.insert(Origin::DirectSource(slbl.clone(), *sline));
                                ret_fact.guards |= *sg;
                            }

                            // 2. Compose `param_to_class_field` (e.g. `new Callback(tainted)` constructor capture!)
                            if emit_side_effects {
                                for (p_idx, fcls, ffld, fg, fline) in &csum.param_to_class_field {
                                    if *p_idx >= arg_shift {
                                        if let Some(&caller_arg_v) = args.get(*p_idx - arg_shift) {
                                            let af = &facts[caller_arg_v];
                                            for o in &af.origins {
                                                if let Origin::DirectSource(lbl, _) = o {
                                                    new_tainted_fields.push((
                                                        fcls.clone(),
                                                        ffld.clone(),
                                                        format!("{lbl} -> {fcls}.{ffld}"),
                                                        fid,
                                                        *fline,
                                                        af.guards | *fg,
                                                    ));
                                                }
                                            }
                                        }
                                    }
                                }
                            }

                            // 3. Compose `param_to_arg_offset` (e.g. IDA `sub_fill(ctx, tainted)` storing into `*(ctx + 24)`)
                            for (src_p, base_p, off_fld, _og, _oline) in &csum.param_to_arg_offset {
                                if *src_p >= arg_shift && *base_p >= arg_shift {
                                    if let (Some(&sv), Some(&bv)) = (args.get(*src_p - arg_shift), args.get(*base_p - arg_shift)) {
                                        let sf = &facts[sv];
                                        if !sf.origins.is_empty() {
                                            local_arg_offset_taint
                                                .entry((bv, off_fld.clone()))
                                                .or_default()
                                                .extend(sf.origins.iter().cloned());
                                        }
                                    }
                                }
                            }

                            // 4. Compose `field_to_sinks` for class fields (`helper()` reading `this.f1445b`) & IDA struct-offset args (`sub_consume(ctx)` reading `*(ctx + 24)`)
                            if emit_side_effects {
                                for fsink in &csum.field_to_sinks {
                                    if fsink.is_arg_offset.is_none() && !fsink.owner_class.is_empty() {
                                        if let Some((slbl, _wfid, sline, wg)) = global_tainted_fields.get(&(fsink.owner_class.clone(), fsink.field.clone())) {
                                            let tot_g = *wg | fsink.guards;
                                            if (tot_g & fsink.sink_kind.required_guards()) == 0 && fsink.hops < max_hops {
                                                let sink_fn = &idx.funcs[fsink.sink_func_id];
                                                let mut chain = vec![IrWitnessStep {
                                                    symbol: f.symbol.clone(),
                                                    rel_path: f.rel_path.clone(),
                                                    line: *sline,
                                                    role: "entry_source".to_string(),
                                                    detail: format!("tainted field `{}` ({slbl})", fsink.field),
                                                }];
                                                chain.push(IrWitnessStep {
                                                    symbol: idx.funcs[cfid].symbol.clone(),
                                                    rel_path: f.rel_path.clone(),
                                                    line: *line,
                                                    role: "field_reader_hop".to_string(),
                                                    detail: format!("calls `{}` reading `{}.{}`", idx.funcs[cfid].symbol, fsink.owner_class, fsink.field),
                                                });
                                                chain.extend(fsink.steps.clone());
                                                findings.push(build_finding(
                                                    f,
                                                    sink_fn,
                                                    fsink.sink_kind,
                                                    fsink.sink_line,
                                                    fsink.hops + 1,
                                                    is_jni_hop,
                                                    Some(format!("{}.{}", fsink.owner_class, fsink.field)),
                                                    "unguarded_class_field_flow".to_string(),
                                                    chain,
                                                ));
                                            }
                                        }
                                    }
                                    if let Some(bp) = fsink.is_arg_offset {
                                        if bp >= arg_shift {
                                            if let Some(&bv) = args.get(bp - arg_shift) {
                                                if let Some(tainted_origs) = local_arg_offset_taint.get(&(bv, fsink.field.clone())) {
                                                    for o in tainted_origs {
                                                        if let Origin::DirectSource(slbl, sline) = o {
                                                            let tot_g = fsink.guards;
                                                            if (tot_g & fsink.sink_kind.required_guards()) == 0 && fsink.hops < max_hops {
                                                                let sink_fn = &idx.funcs[fsink.sink_func_id];
                                                                let mut chain = vec![IrWitnessStep {
                                                                    symbol: f.symbol.clone(),
                                                                    rel_path: f.rel_path.clone(),
                                                                    line: *sline,
                                                                    role: "entry_source".to_string(),
                                                                    detail: format!("source `{slbl}` stored into struct slot `{}`", fsink.field),
                                                                }];
                                                                chain.push(IrWitnessStep {
                                                                    symbol: idx.funcs[cfid].symbol.clone(),
                                                                    rel_path: f.rel_path.clone(),
                                                                    line: *line,
                                                                    role: "struct_offset_hop".to_string(),
                                                                    detail: format!("passes `{}` via `{}`", fsink.field, idx.funcs[cfid].symbol),
                                                                });
                                                                chain.extend(fsink.steps.clone());
                                                                findings.push(build_finding(
                                                                    f,
                                                                    sink_fn,
                                                                    fsink.sink_kind,
                                                                    fsink.sink_line,
                                                                    fsink.hops + 1,
                                                                    is_jni_hop,
                                                                    Some(fsink.field.clone()),
                                                                    "unguarded_struct_offset_flow".to_string(),
                                                                    chain,
                                                                ));
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }

                            // 5. Compose `param_to_sinks` -> Concrete End-to-End Multi-Hop Findings!
                            if emit_side_effects {
                                for psink in &csum.param_to_sinks {
                                    if psink.param_idx < arg_shift || psink.hops >= max_hops {
                                        continue;
                                    }
                                    let caller_idx = psink.param_idx - arg_shift;
                                    let Some(&arg_v) = args.get(caller_idx) else {
                                        continue;
                                    };
                                    let af = &facts[arg_v];
                                    if af.is_const || af.origins.is_empty() {
                                        continue;
                                    }
                                    any_sink_present = true;
                                    any_sink_saw_taint = true;
                                    let total_guards = af.guards | psink.guards;
                                    let req_g = psink.sink_kind.required_guards();
                                    if (total_guards & req_g) != 0 {
                                        continue;
                                    }
                                    for o in &af.origins {
                                        if let Origin::DirectSource(slbl, sline) = o {
                                            let crosses_jni = is_jni_hop || psink.crosses_jni;
                                            let via_fld = if slbl.contains(" -> ") {
                                                Some(slbl.split(" -> ").nth(1).unwrap_or("").to_string())
                                            } else {
                                                None
                                            };
                                            let gnote = describe_guard_gap(
                                                total_guards,
                                                af.has_partial_phi_guard || psink.has_partial_phi_guard,
                                                psink.sink_kind,
                                            );
                                            let sink_fn = &idx.funcs[psink.sink_func_id];
                                            let mut chain = vec![IrWitnessStep {
                                                symbol: f.symbol.clone(),
                                                rel_path: f.rel_path.clone(),
                                                line: *sline,
                                                role: "entry_source".to_string(),
                                                detail: format!("reads untrusted `{slbl}`"),
                                            }];
                                            chain.push(IrWitnessStep {
                                                symbol: idx.funcs[cfid].symbol.clone(),
                                                rel_path: f.rel_path.clone(),
                                                line: *line,
                                                role: if is_jni_hop { "jni_bridge_call" } else { "call_hop" }.to_string(),
                                                detail: format!(
                                                    "calls `{}` passing tainted arg #{}",
                                                    idx.funcs[cfid].symbol, caller_idx
                                                ),
                                            });
                                            chain.extend(psink.steps.clone());
                                            findings.push(build_finding(
                                                f,
                                                sink_fn,
                                                psink.sink_kind,
                                                psink.sink_line,
                                                psink.hops + 1,
                                                crosses_jni,
                                                via_fld,
                                                gnote,
                                                chain,
                                            ));
                                        }
                                    }
                                }
                            }
                        }

                        if let Some(d) = dst {
                            if let Some(rv) = receiver {
                                // Preserve receiver taint when calling unknown getter/wrapper on tainted object (e.g. `uri.getPath()`, `intent.getExtras()`)
                                if ret_fact.origins.is_empty()
                                    && matches!(
                                        callee_name.as_str(),
                                        "getPath" | "getHost" | "getAuthority" | "getLastPathSegment" | "getExtras" | "getText" | "c_str" | "data"
                                    )
                                {
                                    ret_fact.origins.extend(facts[*rv].origins.iter().cloned());
                                    ret_fact.guards |= facts[*rv].guards;
                                }
                            }
                            facts[*d] = ret_fact;
                        }
                    }
                    IrInst::DirectSink {
                        kind,
                        tainted_val,
                        dst_buf,
                        line,
                        sink_api,
                    } => {
                        if !emit_side_effects {
                            continue;
                        }
                        any_sink_present = true;
                        let tf = &facts[*tainted_val];
                        if tf.is_const || tf.origins.is_empty() {
                            continue;
                        }
                        if *kind == SinkKind::ArbitraryFree {
                            if let Some(bv) = dst_buf {
                                if !facts[*bv].alloc_sized_by.is_empty() {
                                    continue;
                                }
                            }
                        }
                        // Dynamic buffer allocation match check (`buf = malloc(len + 1); memcpy(buf, src, len);`)
                        if *kind == SinkKind::MemCopyLength {
                            if let Some(bv) = dst_buf {
                                let bf = &facts[*bv];
                                if !bf.is_fixed_buffer && !bf.alloc_sized_by.is_empty() && !bf.alloc_sized_by.is_disjoint(&tf.origins) {
                                    continue;
                                }
                            }
                        }
                        any_sink_saw_taint = true;
                        if (tf.guards & kind.required_guards()) != 0 {
                            continue;
                        }

                        // Emit direct finding when intra-procedural SSA uncovered a cross-field flow, JNI entry flow,
                        // partial Phi-branch guard bypass, or signedness-only IDA C bound bypass!
                        for o in &tf.origins {
                            if let Origin::DirectSource(slbl, sline) = o {
                                let via_fld = if slbl.contains(" -> ") {
                                    Some(slbl.split(" -> ").nth(1).unwrap_or("").to_string())
                                } else {
                                    None
                                };
                                let is_signedness_bypass = matches!(kind, SinkKind::MemCopyLength | SinkKind::MemCopyUnboundedSrc)
                                    && (tf.guards & GUARD_LOWER_BOUND) != 0;
                                let is_jni_c_entry = f.lang != "java" && (f.is_jni_export || idx.jni_registered_c_funcs.contains(&fid));
                                if via_fld.is_some()
                                    || tf.has_partial_phi_guard
                                    || is_signedness_bypass
                                    || is_jni_c_entry
                                    || matches!(kind, SinkKind::MemCopyLength | SinkKind::MemCopyUnboundedSrc | SinkKind::FormatString)
                                {
                                    let gnote = describe_guard_gap(tf.guards, tf.has_partial_phi_guard, *kind);
                                    let chain = vec![
                                        IrWitnessStep {
                                            symbol: f.symbol.clone(),
                                            rel_path: f.rel_path.clone(),
                                            line: *sline,
                                            role: "entry_source".to_string(),
                                            detail: format!("tainted source `{slbl}`"),
                                        },
                                        IrWitnessStep {
                                            symbol: f.symbol.clone(),
                                            rel_path: f.rel_path.clone(),
                                            line: *line,
                                            role: "sink".to_string(),
                                            detail: format!("reaches `{sink_api}` ({gnote})"),
                                        },
                                    ];
                                    findings.push(build_finding(
                                        f,
                                        f,
                                        *kind,
                                        *line,
                                        0,
                                        is_jni_c_entry,
                                        via_fld,
                                        gnote,
                                        chain,
                                    ));
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // Build modular `FuncSummary` from converged SSA `facts`!
    let mut sum = FuncSummary::default();

    // 1. Return summaries (`param_to_ret` & `source_to_ret`)
    for bb in &f.blocks {
        if let Terminator::Return(Some(rv), _rline) = bb.term {
            let rf = &facts[rv];
            for o in &rf.origins {
                match o {
                    Origin::Param(pidx) => {
                        if !sum.param_to_ret.iter().any(|&(p, _)| p == *pidx) {
                            sum.param_to_ret.push((*pidx, rf.guards));
                        }
                    }
                    Origin::DirectSource(lbl, sline) => {
                        if !sum.source_to_ret.iter().any(|(l, _, _)| l == lbl) && sum.source_to_ret.len() < 4 {
                            sum.source_to_ret.push((lbl.clone(), *sline, rf.guards));
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    // 2. Derived sanitizer summaries (`param_guards` from `returned_guard_checks`)
    for &(gv, gm) in &f.returned_guard_checks {
        for o in &facts[gv].origins {
            if let Origin::Param(pidx) = o {
                if !sum.param_guards.iter().any(|&(p, m)| p == *pidx && m == gm) {
                    sum.param_guards.push((*pidx, gm));
                }
            }
        }
    }

    // 3. Field/struct-offset writer summaries & Param/Field -> Sink summaries
    for bb in &f.blocks {
        for inst in &bb.insts {
            match inst {
                IrInst::StoreField { base, owner_hint, field, val, line } => {
                    let vf = &facts[*val];
                    for o in &vf.origins {
                        if let Origin::Param(pidx) = o {
                            if let Some(bv) = base {
                                for bo in &facts[*bv].origins {
                                    if let Origin::Param(base_p) = bo {
                                        sum.param_to_arg_offset.push((*pidx, *base_p, field.clone(), vf.guards, *line));
                                    }
                                }
                            } else if !f.fqcn.is_empty() {
                                let eff_cls = if owner_hint.is_empty() || *owner_hint == f.class_name || *owner_hint == f.fqcn {
                                    f.fqcn.clone()
                                } else {
                                    idx.resolve_java_target_fqcns(f, owner_hint).into_iter().next().unwrap_or_else(|| owner_hint.clone())
                                };
                                sum.param_to_class_field.push((*pidx, eff_cls, field.clone(), vf.guards, *line));
                            }
                        }
                    }
                }
                IrInst::DirectSink {
                    kind,
                    tainted_val,
                    dst_buf,
                    line,
                    sink_api,
                } => {
                    let tf = &facts[*tainted_val];
                    if tf.is_const || (tf.guards & kind.required_guards()) != 0 {
                        continue;
                    }
                    if *kind == SinkKind::MemCopyLength {
                        if let Some(bv) = dst_buf {
                            let bf = &facts[*bv];
                            if !bf.is_fixed_buffer && !bf.alloc_sized_by.is_empty() && !bf.alloc_sized_by.is_disjoint(&tf.origins) {
                                continue;
                            }
                        }
                    }
                    let step = IrWitnessStep {
                        symbol: f.symbol.clone(),
                        rel_path: f.rel_path.clone(),
                        line: *line,
                        role: "sink".to_string(),
                        detail: format!("sink `{sink_api}`"),
                    };
                    for o in &tf.origins {
                        match o {
                            Origin::Param(pidx) => {
                                if !sum.param_to_sinks.iter().any(|x| x.param_idx == *pidx && x.sink_kind == *kind) {
                                    sum.param_to_sinks.push(ParamSinkPath {
                                        param_idx: *pidx,
                                        sink_kind: *kind,
                                        guards: tf.guards,
                                        hops: 0,
                                        has_partial_phi_guard: tf.has_partial_phi_guard,
                                        sink_func_id: fid,
                                        sink_line: *line,
                                        crosses_jni: false,
                                        steps: vec![step.clone()],
                                    });
                                }
                            }
                            Origin::ClassField(cls, fld) => {
                                if sum.field_to_sinks.len() < 8 {
                                    sum.field_to_sinks.push(FieldSinkPath {
                                        owner_class: cls.clone(),
                                        field: fld.clone(),
                                        is_arg_offset: None,
                                        sink_kind: *kind,
                                        guards: tf.guards,
                                        hops: 0,
                                        sink_func_id: fid,
                                        sink_line: *line,
                                        steps: vec![step.clone()],
                                    });
                                }
                            }
                            Origin::ArgOffset(base_p, off_fld) => {
                                if sum.field_to_sinks.len() < 8 {
                                    sum.field_to_sinks.push(FieldSinkPath {
                                        owner_class: String::new(),
                                        field: off_fld.clone(),
                                        is_arg_offset: Some(*base_p),
                                        sink_kind: *kind,
                                        guards: tf.guards,
                                        hops: 0,
                                        sink_func_id: fid,
                                        sink_line: *line,
                                        steps: vec![step.clone()],
                                    });
                                }
                            }
                            _ => {}
                        }
                    }
                }
                IrInst::Call {
                    receiver_type_hint,
                    callee_name,
                    args,
                    line,
                    is_constructor,
                    ..
                } => {
                    if receiver_type_hint.starts_with("__GUARD_REFINE__:") {
                        continue;
                    }
                    for (cfid, is_jni_hop) in idx.resolve_callees(fid, receiver_type_hint, callee_name, *is_constructor) {
                        let csum = &summaries[cfid];
                        let arg_shift = if is_jni_hop { 2usize } else { 0usize };
                        for fsink in &csum.field_to_sinks {
                            if let Some(bp) = fsink.is_arg_offset {
                                if bp >= arg_shift && fsink.hops + 1 < max_hops {
                                    if let Some(&bv) = args.get(bp - arg_shift) {
                                        if let Some(tainted_origs) = local_arg_offset_taint.get(&(bv, fsink.field.clone())) {
                                            if (fsink.guards & fsink.sink_kind.required_guards()) == 0 {
                                                let hop_step = IrWitnessStep {
                                                    symbol: idx.funcs[cfid].symbol.clone(),
                                                    rel_path: f.rel_path.clone(),
                                                    line: *line,
                                                    role: "struct_offset_hop".to_string(),
                                                    detail: format!("passes `{}` into `{}`", fsink.field, idx.funcs[cfid].symbol),
                                                };
                                                let mut next_steps = vec![hop_step];
                                                next_steps.extend(fsink.steps.clone());
                                                for o in tainted_origs {
                                                    if let Origin::Param(pidx) = o {
                                                        if !sum.param_to_sinks.iter().any(|x| x.param_idx == *pidx && x.sink_kind == fsink.sink_kind)
                                                            && sum.param_to_sinks.len() < 12
                                                        {
                                                            sum.param_to_sinks.push(ParamSinkPath {
                                                                param_idx: *pidx,
                                                                sink_kind: fsink.sink_kind,
                                                                guards: fsink.guards,
                                                                hops: fsink.hops + 1,
                                                                has_partial_phi_guard: false,
                                                                sink_func_id: fsink.sink_func_id,
                                                                sink_line: fsink.sink_line,
                                                                crosses_jni: is_jni_hop,
                                                                steps: next_steps.clone(),
                                                            });
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        for psink in &csum.param_to_sinks {
                            if psink.param_idx < arg_shift || psink.hops + 1 >= max_hops {
                                continue;
                            }
                            let caller_arg_idx = psink.param_idx - arg_shift;
                            let Some(&av) = args.get(caller_arg_idx) else {
                                continue;
                            };
                            let af = &facts[av];
                            let comb_g = af.guards | psink.guards;
                            if af.is_const || (comb_g & psink.sink_kind.required_guards()) != 0 {
                                continue;
                            }
                            let hop_step = IrWitnessStep {
                                symbol: idx.funcs[cfid].symbol.clone(),
                                rel_path: f.rel_path.clone(),
                                line: *line,
                                role: if is_jni_hop { "jni_bridge_call" } else { "call_hop" }.to_string(),
                                detail: format!("forwards to `{}`", idx.funcs[cfid].symbol),
                            };
                            let mut next_steps = vec![hop_step];
                            next_steps.extend(psink.steps.clone());

                            for o in &af.origins {
                                match o {
                                    Origin::Param(pidx) => {
                                        if !sum.param_to_sinks.iter().any(|x| x.param_idx == *pidx && x.sink_kind == psink.sink_kind)
                                            && sum.param_to_sinks.len() < 12
                                        {
                                            sum.param_to_sinks.push(ParamSinkPath {
                                                param_idx: *pidx,
                                                sink_kind: psink.sink_kind,
                                                guards: comb_g,
                                                hops: psink.hops + 1,
                                                has_partial_phi_guard: af.has_partial_phi_guard || psink.has_partial_phi_guard,
                                                sink_func_id: psink.sink_func_id,
                                                sink_line: psink.sink_line,
                                                crosses_jni: is_jni_hop || psink.crosses_jni,
                                                steps: next_steps.clone(),
                                            });
                                        }
                                    }
                                    Origin::ClassField(cls, fld) => {
                                        if sum.field_to_sinks.len() < 8 {
                                            sum.field_to_sinks.push(FieldSinkPath {
                                                owner_class: cls.clone(),
                                                field: fld.clone(),
                                                is_arg_offset: None,
                                                sink_kind: psink.sink_kind,
                                                guards: comb_g,
                                                hops: psink.hops + 1,
                                                sink_func_id: psink.sink_func_id,
                                                sink_line: psink.sink_line,
                                                steps: next_steps.clone(),
                                            });
                                        }
                                    }
                                    Origin::ArgOffset(base_p, off_fld) => {
                                        if sum.field_to_sinks.len() < 8 {
                                            sum.field_to_sinks.push(FieldSinkPath {
                                                owner_class: String::new(),
                                                field: off_fld.clone(),
                                                is_arg_offset: Some(*base_p),
                                                sink_kind: psink.sink_kind,
                                                guards: comb_g,
                                                hops: psink.hops + 1,
                                                sink_func_id: psink.sink_func_id,
                                                sink_line: psink.sink_line,
                                                steps: next_steps.clone(),
                                            });
                                        }
                                    }
                                    _ => {}
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }

    let disproof = if any_sink_present && !any_sink_saw_taint && !f.reassigned_from_nonconst_to_const.is_empty() {
        Some(SsaConstDisproof {
            rel_path: f.rel_path.clone(),
            symbol: f.symbol.clone(),
            method_name: f.method_name.clone(),
            start_line: f.start_line,
            overwritten_vars: f.reassigned_from_nonconst_to_const.clone(),
        })
    } else {
        None
    };

    (sum, new_tainted_fields, findings, disproof)
}

fn describe_guard_gap(guards: GuardMask, partial_phi: bool, sink_kind: SinkKind) -> String {
    if partial_phi {
        return "partial_phi_branch_guard_bypass".to_string();
    }
    if matches!(sink_kind, SinkKind::MemCopyLength | SinkKind::MemCopyUnboundedSrc) && (guards & GUARD_LOWER_BOUND) != 0 {
        return "signedness_only_lower_bound_without_upper_cap".to_string();
    }
    "unguarded_ssa_taint_path".to_string()
}

fn build_finding(
    entry_fn: &LoweredFunction,
    sink_fn: &LoweredFunction,
    sink_kind: SinkKind,
    sink_line: usize,
    hop_count: usize,
    crosses_jni: bool,
    via_field_or_offset: Option<String>,
    guard_note: String,
    witness_chain: Vec<IrWitnessStep>,
) -> IrSsaFinding {
    let violation_kind = if crosses_jni {
        "ir_ssa_jni_native_taint_to_sink"
    } else if matches!(sink_kind, SinkKind::MemCopyLength | SinkKind::MemCopyUnboundedSrc | SinkKind::FormatString) {
        "ir_ssa_ida_unbounded_memcpy"
    } else if via_field_or_offset.is_some() {
        "ir_ssa_field_lifecycle_taint_to_sink"
    } else {
        "ir_ssa_multihop_taint_to_sink"
    }
    .to_string();

    IrSsaFinding {
        violation_kind,
        sink_kind,
        sink_signal: sink_kind.signal_name().to_string(),
        entry_symbol: entry_fn.symbol.clone(),
        entry_class: entry_fn.class_name.clone(),
        entry_method: entry_fn.method_name.clone(),
        entry_rel_path: entry_fn.rel_path.clone(),
        entry_start_line: entry_fn.start_line,
        entry_end_line: entry_fn.end_line,
        entry_language: entry_fn.lang.clone(),
        sink_symbol: sink_fn.symbol.clone(),
        sink_class: sink_fn.class_name.clone(),
        sink_method: sink_fn.method_name.clone(),
        sink_rel_path: sink_fn.rel_path.clone(),
        sink_start_line: sink_fn.start_line,
        sink_end_line: sink_fn.end_line,
        sink_line,
        sink_language: sink_fn.lang.clone(),
        hop_count,
        crosses_jni,
        via_field_or_offset,
        guard_note,
        witness_chain,
    }
}

// ============================================================================
// 10. Public FFI Entry Point: `hnuhound_analyze_ir_ssa_json`
// ============================================================================

#[no_mangle]
pub extern "C" fn hnuhound_analyze_ir_ssa_json(req_ptr: *const c_char) -> *mut c_char {
    let req_str = match unsafe { from_c_str(req_ptr) } {
        Ok(s) => s,
        Err(e) => return to_c_string_ptr(format!("{{\"error\":\"{e}\"}}")),
    };
    let req: IrSsaReq = match serde_json::from_str(req_str) {
        Ok(r) => r,
        Err(e) => return to_c_string_ptr(format!("{{\"error\":\"json_parse:{e}\"}}")),
    };

    let root = Path::new(&req.source_root);
    let max_bytes = req.max_file_bytes;
    let max_hops = req.max_hops.clamp(2, 16);

    // Parallel multi-core AST -> CFG + SSA lowering across all Java/Kotlin/C/C++/IDA files
    let per_files: Vec<PerFileIrExtract> = req
        .rel_files
        .par_iter()
        .filter(|r| {
            let ext = Path::new(r.as_str())
                .extension()
                .and_then(|s| s.to_str())
                .unwrap_or("");
            matches!(ext, "java" | "kt" | "c" | "cc" | "cpp" | "cxx")
        })
        .filter_map(|rel| {
            let fp = root.join(rel);
            let meta = fs::metadata(&fp).ok()?;
            if !meta.is_file() || meta.len() == 0 || meta.len() as usize > max_bytes {
                return None;
            }
            let raw = fs::read(&fp).ok()?;
            let text_cow = String::from_utf8_lossy(&raw);
            Some(extract_file_ir(rel, &text_cow))
        })
        .collect();

    let mut funcs = Vec::new();
    let mut native_decls = Vec::new();
    let mut reg_natives = Vec::new();
    let mut has_any_java = false;

    for pf in per_files {
        for mut lf in pf.functions {
            if lf.lang == "java" {
                has_any_java = true;
            }
            lf.func_id = funcs.len();
            funcs.push(lf);
        }
        if !pf.native_decls.is_empty() {
            has_any_java = true;
            native_decls.extend(pf.native_decls);
        }
        reg_natives.extend(pf.reg_natives);
    }

    if funcs.is_empty() {
        let empty = IrSsaResp {
            stats: IrSsaStats::default(),
            findings: Vec::new(),
            ssa_const_disproofs: Vec::new(),
            jni_links: Vec::new(),
        };
        return to_c_string_ptr(serde_json::to_string(&empty).unwrap());
    }

    let mut by_fqcn_and_name: HashMap<(String, String), Vec<usize>> = HashMap::new();
    let mut by_cls_and_name: HashMap<(String, String), Vec<usize>> = HashMap::new();
    let mut by_bare_name: HashMap<String, Vec<usize>> = HashMap::new();
    let mut c_funcs_by_name: HashMap<String, usize> = HashMap::new();

    for f in &funcs {
        if !f.fqcn.is_empty() {
            by_fqcn_and_name
                .entry((f.fqcn.clone(), f.method_name.clone()))
                .or_default()
                .push(f.func_id);
        }
        if !f.class_name.is_empty() {
            by_cls_and_name
                .entry((f.class_name.clone(), f.method_name.clone()))
                .or_default()
                .push(f.func_id);
        }
        by_bare_name
            .entry(f.method_name.clone())
            .or_default()
            .push(f.func_id);
        if f.lang != "java" {
            c_funcs_by_name.insert(f.method_name.clone(), f.func_id);
        }
    }

    // Link Java `native` declarations <-> IDA C `Java_*` exports & `RegisterNatives` function tables!
    let mut jni_map: HashMap<(String, String), (usize, String)> = HashMap::new();
    let mut jni_registered_c_funcs: HashSet<usize> = HashSet::new();
    let mut jni_links: Vec<JniLinkRecord> = Vec::new();

    // (a) Static `Java_<mangled_pkg>_<mangled_cls>_<mangled_method>` matching
    let mut unmangled_exports: Vec<(String, usize)> = Vec::new();
    for f in &funcs {
        if f.is_jni_export {
            if let Some(um) = unmangle_jni_export(&f.method_name) {
                unmangled_exports.push((um, f.func_id));
            }
        }
    }
    for (fqcn, short_cls, jmeth, jrel) in &native_decls {
        let target_full = format!("{fqcn}.{jmeth}");
        let target_suffix = format!(".{short_cls}.{jmeth}");
        for (um, cfid) in &unmangled_exports {
            if um == &target_full || um.ends_with(&target_suffix) {
                jni_map.insert((short_cls.clone(), jmeth.clone()), (*cfid, "static_mangled".to_string()));
                jni_links.push(JniLinkRecord {
                    java_class: fqcn.clone(),
                    java_method: jmeth.clone(),
                    java_rel_path: jrel.clone(),
                    native_func: funcs[*cfid].method_name.clone(),
                    native_rel_path: funcs[*cfid].rel_path.clone(),
                    native_line: funcs[*cfid].start_line,
                    binding_kind: "static_mangled".to_string(),
                });
                break;
            }
        }
    }

    // (b) Dynamic `JNI_OnLoad` / `RegisterNatives` table matching
    for (jni_cls_fq, jmeth, cfunc_name, _rrel, _rline) in &reg_natives {
        let Some(&cfid) = c_funcs_by_name.get(cfunc_name) else {
            continue;
        };
        jni_registered_c_funcs.insert(cfid);
        let hint_short = jni_cls_fq.rsplit('.').next().unwrap_or("");
        let mut matched_decl = false;
        for (fqcn, short_cls, nmeth, jrel) in &native_decls {
            if nmeth == jmeth && (hint_short.is_empty() || short_cls == hint_short || fqcn == jni_cls_fq) {
                jni_map.insert((short_cls.clone(), jmeth.clone()), (cfid, "register_natives".to_string()));
                jni_links.push(JniLinkRecord {
                    java_class: fqcn.clone(),
                    java_method: jmeth.clone(),
                    java_rel_path: jrel.clone(),
                    native_func: funcs[cfid].method_name.clone(),
                    native_rel_path: funcs[cfid].rel_path.clone(),
                    native_line: funcs[cfid].start_line,
                    binding_kind: "register_natives".to_string(),
                });
                matched_decl = true;
            }
        }
        if !matched_decl && !hint_short.is_empty() {
            jni_map.insert((hint_short.to_string(), jmeth.clone()), (cfid, "register_natives".to_string()));
            jni_links.push(JniLinkRecord {
                java_class: jni_cls_fq.clone(),
                java_method: jmeth.clone(),
                java_rel_path: String::new(),
                native_func: funcs[cfid].method_name.clone(),
                native_rel_path: funcs[cfid].rel_path.clone(),
                native_line: funcs[cfid].start_line,
                binding_kind: "register_natives".to_string(),
            });
        }
    }

    let exported_short_classes: HashSet<String> = req
        .exported_classes
        .iter()
        .map(|s| s.rsplit('.').next().unwrap_or(s).to_string())
        .collect();
    let unexported_short_classes: HashSet<String> = req
        .unexported_classes
        .iter()
        .map(|s| s.rsplit('.').next().unwrap_or(s).to_string())
        .collect();

    let total_bbs: usize = funcs.iter().map(|f| f.blocks.len()).sum();
    let total_ssa: usize = funcs.iter().map(|f| f.num_ssa_values).sum();
    let total_phis: usize = funcs.iter().map(|f| f.num_phis).sum();

    let gidx = GlobalIrIndex {
        funcs,
        app_package: req.app_package.clone(),
        by_fqcn_and_name,
        by_cls_and_name,
        by_bare_name,
        jni_map,
        jni_registered_c_funcs,
        has_any_java_files: has_any_java,
        exported_short_classes,
        unexported_short_classes,
    };

    // Build global call adjacency for Tarjan SCC condensation
    let n_funcs = gidx.funcs.len();
    let mut adj: Vec<Vec<usize>> = vec![Vec::new(); n_funcs];
    for fid in 0..n_funcs {
        let mut seen_c = HashSet::new();
        for bb in &gidx.funcs[fid].blocks {
            for inst in &bb.insts {
                if let IrInst::Call {
                    receiver_type_hint,
                    callee_name,
                    is_constructor,
                    ..
                } = inst
                {
                    let (eff_hint, eff_callee) = if let Some(spec) = receiver_type_hint.strip_prefix("__GUARD_REFINE__:") {
                        spec.split_once("::").unwrap_or(("", spec))
                    } else {
                        (receiver_type_hint.as_str(), callee_name.as_str())
                    };
                    for (cfid, _) in gidx.resolve_callees(fid, eff_hint, eff_callee, *is_constructor) {
                        if cfid != fid && seen_c.insert(cfid) {
                            adj[fid].push(cfid);
                        }
                    }
                }
            }
        }
    }

    // Tarjan SCC outputs components in reverse-topological order (callees before callers!)
    let sccs = tarjan_scc(n_funcs, &adj);
    let mut summaries: Vec<FuncSummary> = vec![FuncSummary::default(); n_funcs];
    let mut global_tainted_fields: HashMap<(String, String), (String, usize, usize, GuardMask)> = HashMap::new();

    // Pass 1: Bottom-up SCC fixed-point summary computation (discovers multi-hop `param_to_sinks`, `param_to_ret`, `param_guards`, and `tainted_fields`)
    for comp in &sccs {
        let iters = if comp.len() > 1 { 3 } else { 1 };
        for _ in 0..iters {
            for &fid in comp {
                let (sum, tflds, _fnds, _disp) =
                    evaluate_function_ssa(fid, &gidx, &summaries, &global_tainted_fields, max_hops);
                summaries[fid] = sum;
                for (cls, fld, lbl, wfid, wline, wg) in tflds {
                    global_tainted_fields.entry((cls, fld)).or_insert((lbl, wfid, wline, wg));
                }
            }
        }
    }

    // Pass 2: Second bottom-up sweep so cross-lifecycle/callback `global_tainted_fields` written in later methods
    // (e.g. `onCreate` or `submitFlag -> new d(tainted)`) flow into reader methods (`onResume` or `d.b -> helper -> sink`)!
    let mut all_findings: Vec<IrSsaFinding> = Vec::new();
    let mut all_disproofs: Vec<SsaConstDisproof> = Vec::new();
    let mut seen_finding_keys: HashSet<(String, String, String)> = HashSet::new();

    for comp in &sccs {
        for &fid in comp {
            let is_min_sdk = gidx.funcs[fid].lang == "java" && is_minified_third_party_pkg(&gidx.funcs[fid].package_name, &gidx.app_package);
            let (sum, _tflds, fnds, disp) =
                evaluate_function_ssa(fid, &gidx, &summaries, &global_tainted_fields, max_hops);
            summaries[fid] = sum;
            if let Some(d) = disp {
                all_disproofs.push(d);
            }
            if is_min_sdk {
                continue;
            }
            for fnd in fnds {
                // Skip redundant 0-hop Java findings already handled by single-method K3 rules unless via field/Phi-bypass
                if fnd.hop_count == 0
                    && fnd.entry_language == "java"
                    && !fnd.crosses_jni
                    && fnd.via_field_or_offset.is_none()
                    && fnd.guard_note == "unguarded_ssa_taint_path"
                {
                    continue;
                }
                let key = (
                    fnd.entry_symbol.clone(),
                    fnd.sink_symbol.clone(),
                    fnd.violation_kind.clone(),
                );
                if seen_finding_keys.insert(key) {
                    all_findings.push(fnd);
                }
            }
        }
    }

    let max_chain_hops = all_findings.iter().map(|f| f.hop_count).max().unwrap_or(0);
    let stats = IrSsaStats {
        functions_lowered: n_funcs,
        basic_blocks: total_bbs,
        ssa_values: total_ssa,
        phi_nodes: total_phis,
        scc_count: sccs.len(),
        jni_bridges_linked: jni_links.len(),
        max_chain_hops,
        findings_count: all_findings.len(),
        ssa_const_disproofs_count: all_disproofs.len(),
    };

    let resp = IrSsaResp {
        stats,
        findings: all_findings,
        ssa_const_disproofs: all_disproofs,
        jni_links,
    };
    to_c_string_ptr(serde_json::to_string(&resp).unwrap_or_else(|e| format!("{{\"error\":\"{e}\"}}")))
}
