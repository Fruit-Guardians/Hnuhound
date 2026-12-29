//! v2.12.0 Unified Cross-Component & Cross-JNI BoundaryContract + Third-Party External Library EIG Summary Inference Engine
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
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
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

    fn vuln_bit(self) -> u32 {
        1u32 << (self as u32)
    }

    fn required_char_danger(self) -> u32 {
        match self {
            SinkKind::CommandExec | SinkKind::DlopenLoad => CHAR_DANGER_SHELL_META | CHAR_DANGER_PATH_SEP,
            SinkKind::SqlRaw => CHAR_DANGER_SQL_QUOTE,
            SinkKind::PathFileIo => CHAR_DANGER_PATH_SEP,
            SinkKind::WebViewLoad => CHAR_DANGER_URL_SCHEME_HOST | CHAR_DANGER_HTML_JS,
            _ => 0,
        }
    }

    fn primary_guard_bit(self) -> GuardMask {
        match self {
            SinkKind::CommandExec | SinkKind::SqlRaw | SinkKind::FormatString => GUARD_SHELL_SQL_ESCAPE,
            SinkKind::PathFileIo | SinkKind::DlopenLoad => GUARD_PATH_CANONICAL,
            SinkKind::WebViewLoad | SinkKind::IntentRedirect => GUARD_HOST_DOMAIN,
            SinkKind::Deserialization | SinkKind::ArbitraryFree => GUARD_CALLER_AUTH,
            SinkKind::MemCopyLength | SinkKind::MemCopyUnboundedSrc => GUARD_UPPER_BOUND,
        }
    }
}

pub type VulnClassMask = u32;
pub type CharDangerMask = u32;

const VULN_MASK_ALL: VulnClassMask = (1u32 << 11) - 1;
const VULN_MASK_NUMERIC_ONLY: VulnClassMask = 1u32 << (SinkKind::MemCopyLength as u32);

const CHAR_DANGER_NONE: CharDangerMask = 0;
const CHAR_DANGER_PATH_SEP: CharDangerMask = 1 << 0;
const CHAR_DANGER_SHELL_META: CharDangerMask = 1 << 1;
const CHAR_DANGER_SQL_QUOTE: CharDangerMask = 1 << 2;
const CHAR_DANGER_URL_SCHEME_HOST: CharDangerMask = 1 << 3;
const CHAR_DANGER_HTML_JS: CharDangerMask = 1 << 4;
const CHAR_DANGER_ALL: CharDangerMask = 0x1F;

#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
struct IntentExtraSlotFact {
    origins: BTreeSet<Origin>,
    guards: GuardMask,
    vuln_mask: VulnClassMask,
    char_mask: CharDangerMask,
    url_host_locked: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct StrAbstractVal {
    prefix: String,
    url_host_locked: bool,
    intent_component_locked: bool,
    intent_has_uri_grant: bool,
    intent_target_cls: String,
    intent_extra_slots: BTreeMap<String, IntentExtraSlotFact>,
}

fn extract_explicit_class_target(raw_arg: &str) -> Option<String> {
    let t = raw_arg.trim();
    let core = if let Some(c) = t.strip_suffix(".class") {
        c.trim()
    } else if let Some(c) = t.strip_suffix("::class.java") {
        c.trim()
    } else if let Some(c) = t.strip_suffix("::class") {
        c.trim()
    } else {
        return None;
    };
    let short = core.rsplit('.').next().unwrap_or(core).rsplit('$').next().unwrap_or(core).trim();
    if !short.is_empty() && short.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$') {
        Some(short.to_string())
    } else {
        None
    }
}

fn is_locked_http_url_prefix(s: &str) -> bool {
    let rest = if let Some(r) = s.strip_prefix("https://") {
        r
    } else if let Some(r) = s.strip_prefix("http://") {
        r
    } else {
        return false;
    };
    let Some(slash_idx) = rest.find('/') else {
        return false;
    };
    let host_port = &rest[..slash_idx];
    let host = host_port.split(':').next().unwrap_or("");
    if host.len() < 3 || host.starts_with('.') || host.ends_with('.') {
        return false;
    }
    (host.contains('.') || host == "localhost")
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
}

fn longest_common_prefix(a: &str, b: &str) -> String {
    let mut out = String::new();
    for (ca, cb) in a.chars().zip(b.chars()) {
        if ca == cb && out.len() < 48 {
            out.push(ca);
        } else {
            break;
        }
    }
    out
}

fn is_numeric_source_api(label: &str) -> bool {
    matches!(
        label,
        "getIntExtra"
            | "getLongExtra"
            | "getShortExtra"
            | "getByteExtra"
            | "getBooleanExtra"
            | "getFloatExtra"
            | "getDoubleExtra"
            | "ReadUint32"
            | "ReadInt32"
            | "ReadInt64"
            | "ReadUint64"
    )
}

fn is_url_navigation_sink_api(sink_api: &str) -> bool {
    matches!(
        sink_api,
        "loadUrl" | "postUrl" | "openConnection" | "openStream"
    )
}

// ============================================================================
// 3. FFI Request / Response Schema
// ============================================================================

#[derive(Deserialize, Clone, Debug, Default)]
pub struct ExternalSummarySpec {
    #[serde(default)]
    pub role: String, // "passthrough" | "sanitizer" | "validator" | "numeric_coercion" | "sink" | "kill"
    #[serde(default)]
    pub guards: Vec<String>,
    #[serde(default)]
    pub clear_chars: Vec<String>,
    #[serde(default)]
    pub sink_kind: String,
    #[serde(default)]
    pub sink_arg: usize,
}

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
    #[serde(default)]
    external_summaries: HashMap<String, ExternalSummarySpec>,
}

#[derive(Serialize, Clone, Debug)]
pub struct BoundaryContractRecord {
    pub contract_kind: String, // "android_intent_ipc" | "jni_java_to_native" | "jni_native_to_java_upcall" | "external_library_summary"
    pub source_symbol: String,
    pub target_symbol: String,
    pub channel_keys: Vec<String>,
    pub taint_profile: String,
    pub guards_applied: Vec<String>,
    pub status: String, // "violated" | "guarded_by_contract" | "discharged_by_profile" | "linked"
}

#[derive(Serialize, Clone, Debug)]
pub struct ExternalEigSummaryRecord {
    pub rank: usize,
    pub external_symbol: String,
    pub owner_type: String,
    pub method_name: String,
    pub arity: usize,
    pub eig_bits: f64,
    pub call_sites_count: usize,
    pub affected_sink_paths: usize,
    pub downstream_sinks: Vec<String>,
    pub inferred_role: String,
    pub prior_probs: [f64; 3],
    pub suggested_contract: serde_json::Value,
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
    pub disproof_kind: String, // "const_overwrite" | "infeasible_path"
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

#[derive(Serialize, Clone, Debug)]
pub struct VerifiedFunctionGuards {
    pub rel_path: String,
    pub symbol: String,
    pub method_name: String,
    pub start_line: usize,
    pub guards: Vec<String>,
}

fn guard_mask_to_names(m: GuardMask) -> Vec<String> {
    let mut out = Vec::new();
    if (m & GUARD_HOST_DOMAIN) != 0 {
        out.push("host".to_string());
    }
    if (m & GUARD_PATH_CANONICAL) != 0 {
        out.push("path".to_string());
    }
    if (m & GUARD_SHELL_SQL_ESCAPE) != 0 {
        out.push("escape".to_string());
    }
    if (m & GUARD_LOWER_BOUND) != 0 {
        out.push("lower".to_string());
    }
    if (m & GUARD_UPPER_BOUND) != 0 {
        out.push("upper".to_string());
    }
    if (m & GUARD_CALLER_AUTH) != 0 {
        out.push("auth".to_string());
    }
    out
}

fn guard_names_to_mask(names: &[String]) -> GuardMask {
    let mut m = GUARD_NONE;
    for n in names {
        match n.as_str() {
            "host" => m |= GUARD_HOST_DOMAIN,
            "path" => m |= GUARD_PATH_CANONICAL,
            "escape" => m |= GUARD_SHELL_SQL_ESCAPE,
            "lower" => m |= GUARD_LOWER_BOUND,
            "upper" => m |= GUARD_UPPER_BOUND,
            "auth" => m |= GUARD_CALLER_AUTH,
            _ => {}
        }
    }
    m
}

fn char_names_to_mask(names: &[String]) -> CharDangerMask {
    let mut m = CHAR_DANGER_NONE;
    for n in names {
        match n.as_str() {
            "path_sep" => m |= CHAR_DANGER_PATH_SEP,
            "shell_meta" => m |= CHAR_DANGER_SHELL_META,
            "sql_quote" => m |= CHAR_DANGER_SQL_QUOTE,
            "url_scheme_host" => m |= CHAR_DANGER_URL_SCHEME_HOST,
            "html_js" => m |= CHAR_DANGER_HTML_JS,
            "all" => m |= CHAR_DANGER_ALL,
            _ => {}
        }
    }
    m
}

fn parse_sink_kind_name(s: &str) -> Option<SinkKind> {
    match s {
        "command_exec" => Some(SinkKind::CommandExec),
        "web_view_load" => Some(SinkKind::WebViewLoad),
        "sql_raw" => Some(SinkKind::SqlRaw),
        "path_file_io" => Some(SinkKind::PathFileIo),
        "intent_redirect" => Some(SinkKind::IntentRedirect),
        "deserialization" => Some(SinkKind::Deserialization),
        "mem_copy_length" => Some(SinkKind::MemCopyLength),
        "mem_copy_unbounded_src" => Some(SinkKind::MemCopyUnboundedSrc),
        "dlopen_load" => Some(SinkKind::DlopenLoad),
        "arbitrary_free" => Some(SinkKind::ArbitraryFree),
        _ => None,
    }
}

fn describe_taint_profile(vm: VulnClassMask, cm: CharDangerMask, host_locked: bool) -> String {
    if host_locked {
        "url_host_locked".to_string()
    } else if vm == 0 {
        "discharged_zero_vuln".to_string()
    } else if (vm & !VULN_MASK_NUMERIC_ONLY) == 0 {
        "numeric_only".to_string()
    } else if cm == CHAR_DANGER_NONE {
        "alnum_char_safe".to_string()
    } else if (cm & CHAR_DANGER_HTML_JS) == 0 {
        "html_escaped".to_string()
    } else if (cm & CHAR_DANGER_SQL_QUOTE) == 0 {
        "sql_escaped".to_string()
    } else if (cm & CHAR_DANGER_PATH_SEP) == 0 {
        "basename_only".to_string()
    } else {
        "full_untrusted_string".to_string()
    }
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
    pub verified_guard_functions_count: usize,
    pub polymorphic_types_indexed: usize,
    pub cha_rta_call_edges: usize,
    pub closures_lowered: usize,
    pub callback_summaries_inferred: usize,
    pub boundary_contracts_verified: usize,
    pub ipc_extra_pairs_matched: usize,
    pub jni_upcalls_linked: usize,
    pub external_eig_candidates_count: usize,
}

#[derive(Serialize)]
struct IrSsaResp {
    stats: IrSsaStats,
    findings: Vec<IrSsaFinding>,
    ssa_const_disproofs: Vec<SsaConstDisproof>,
    verified_guards: Vec<VerifiedFunctionGuards>,
    jni_links: Vec<JniLinkRecord>,
    boundary_contracts: Vec<BoundaryContractRecord>,
    external_eig_summaries: Vec<ExternalEigSummaryRecord>,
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
    IntentExtra(String),         // exact Intent extra key or "__DATA_URI__"
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct PathAtom {
    var: String,
    is_eq: bool, // true => `var == lit`, false => `var != lit`
    lit: String,
}

fn is_atom_set_sat(atoms: &[PathAtom]) -> bool {
    for i in 0..atoms.len() {
        for j in (i + 1)..atoms.len() {
            if atoms[i].var == atoms[j].var {
                if atoms[i].is_eq && atoms[j].is_eq && atoms[i].lit != atoms[j].lit {
                    return false;
                }
                if atoms[i].is_eq != atoms[j].is_eq && atoms[i].lit == atoms[j].lit {
                    return false;
                }
            }
        }
    }
    true
}

fn are_atoms_compatible(taint_atoms: &BTreeSet<PathAtom>, block_atoms: &[PathAtom]) -> bool {
    if !is_atom_set_sat(block_atoms) {
        return false;
    }
    if taint_atoms.is_empty() {
        return true;
    }
    let mut combined: Vec<PathAtom> = block_atoms.to_vec();
    combined.extend(taint_atoms.iter().cloned());
    is_atom_set_sat(&combined)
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
    ConstStr {
        dst: ValueId,
        lit: String,
    },
    FuncRef {
        dst: ValueId,
        fn_name: String,
    },
    MakeClosure {
        dst: ValueId,
        target_hint: String,
        fn_name: String,
        captured: Vec<(String, ValueId)>,
    },
    MaskTaint {
        dst: ValueId,
        src: ValueId,
        keep_vuln_mask: VulnClassMask,
        clear_char_mask: CharDangerMask,
    },
    IntentInit {
        dst: ValueId,
        srcs: Vec<ValueId>,
        component_locked: bool,
        target_cls: String,
        data_uri_val: Option<ValueId>,
    },
    IntentMutate {
        dst: ValueId,
        base: ValueId,
        extra_key: Option<String>,
        extra_val: Option<ValueId>,
        set_locked: Option<bool>,
        set_target_cls: Option<String>,
        add_uri_grant: bool,
    },
    IntentExtraSource {
        dst: ValueId,
        raw_key: String,
        label: String,
        line: usize,
    },
    Param {
        dst: ValueId,
        idx: usize,
    },
    FixedBuffer {
        dst: ValueId,
        cap_bytes: Option<u64>,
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
        clamp_lo: Option<i128>,
        clamp_hi: Option<i128>,
    },
    AllocDynamic {
        dst: ValueId,
        size_val: ValueId,
        mul_scale: u64,
        add_offset: i64,
        wraps_32bit: bool,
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
    StoreOutParam {
        param_idx: usize,
        val: ValueId,
        line: usize,
    },
    Call {
        dst: Option<ValueId>,
        receiver: Option<ValueId>,
        receiver_type_hint: String,
        callee_name: String,
        indirect_callee: Option<ValueId>,
        args: Vec<ValueId>,
        out_writes: Vec<(usize, ValueId, Option<ValueId>)>, // (arg_idx, new_out_vid, prev_vid)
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
    Throw,
}

#[derive(Clone, Debug)]
struct BasicBlock {
    id: BlockId,
    preds: Vec<BlockId>,
    path_atoms: Vec<PathAtom>,
    phis: Vec<PhiNode>,
    insts: Vec<IrInst>,
    term: Terminator,
}

impl BasicBlock {
    fn new(id: BlockId) -> Self {
        Self {
            id,
            preds: Vec::new(),
            path_atoms: Vec::new(),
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
    normal_exit_param_vids: Vec<(Option<bool>, Vec<(usize, ValueId)>)>,
    positive_return_vals: Vec<ValueId>,
    has_throw_exit: bool,
    declared_return_type: String,
    is_disabled_noop_stub: bool,
    enclosing_parent: Option<(String, String, usize, usize)>,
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
    is_java: bool,
    blocks: Vec<BasicBlock>,
    next_val: ValueId,
    num_phis: usize,
    local_var_types: HashMap<String, String>,
    class_fields: HashMap<String, String>,
    fn_seed: usize,
    pkg_name: String,
    short_cls_name: String,
    file_rel_path: String,
    file_imports: HashMap<String, String>,
    enclosing_parent_info: Option<(String, String, usize, usize)>,
    spawned_closures: Vec<LoweredFunction>,
    param_idx_map: HashMap<String, usize>,
    ptr_targets: HashMap<String, BTreeSet<String>>,
    fixed_buf_caps: HashMap<String, u64>,
    local_constructed_vars: HashSet<String>,
    known_const_lits: HashMap<String, String>,
    alloc_formula_by_val: HashMap<ValueId, (ValueId, u64, i64, bool)>,
    ever_held_nonconst: HashSet<String>,
    reassigned_to_const: BTreeSet<String>,
    returned_guard_checks: Vec<(ValueId, GuardMask)>,
    derived_from_vars: HashMap<String, BTreeSet<String>>,
    canonical_path_vars: HashSet<String>,
    checked_non_abs_vars: HashSet<String>,
    normal_exit_param_vids: Vec<(Option<bool>, Vec<(usize, ValueId)>)>,
    positive_return_vals: Vec<ValueId>,
    has_throw_exit: bool,
    jni_class_by_val: HashMap<ValueId, String>,
    jni_mid_by_val: HashMap<ValueId, (String, String)>,
    // Maps SSA ValueId -> true if definitely a constant literal
    is_const_val: Vec<bool>,
}

fn strip_inline_code_comments(s: &str) -> String {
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

impl<'a> SsaBuilder<'a> {
    fn new(src: &'a str, class_name: &'a str, is_java: bool) -> Self {
        static FILE_CONST_RE: OnceLock<Regex> = OnceLock::new();
        let fcre = FILE_CONST_RE.get_or_init(|| {
            Regex::new(
                r#"(?m)^[ 	]*(?:(?:private|protected|public|internal|static|final|const|constexpr)\s+)*(?:final|const|constexpr)\s+(?:static\s+)?(?:boolean|bool|int|long|uint32_t|String|char\s*\*|val)\s+([A-Za-z_$][\w$]*)\s*=\s*(true|false|-?(?:0x[0-9A-Fa-f]+|\d+)|"[A-Za-z0-9_./:-]*")\s*;?"#,
            )
            .unwrap()
        });
        let mut init_consts = HashMap::new();
        for cap in fcre.captures_iter(src) {
            init_consts.insert(cap[1].to_string(), normalize_const_atom_lit(&cap[2]));
        }
        Self {
            src,
            class_name,
            is_java,
            blocks: vec![BasicBlock::new(0)],
            next_val: 0,
            num_phis: 0,
            local_var_types: HashMap::new(),
            class_fields: HashMap::new(),
            fn_seed: 0,
            pkg_name: String::new(),
            short_cls_name: String::new(),
            file_rel_path: String::new(),
            file_imports: HashMap::new(),
            enclosing_parent_info: None,
            spawned_closures: Vec::new(),
            param_idx_map: HashMap::new(),
            ptr_targets: HashMap::new(),
            fixed_buf_caps: HashMap::new(),
            local_constructed_vars: HashSet::new(),
            known_const_lits: init_consts,
            alloc_formula_by_val: HashMap::new(),
            ever_held_nonconst: HashSet::new(),
            reassigned_to_const: BTreeSet::new(),
            returned_guard_checks: Vec::new(),
            derived_from_vars: HashMap::new(),
            canonical_path_vars: HashSet::new(),
            checked_non_abs_vars: HashSet::new(),
            normal_exit_param_vids: Vec::new(),
            positive_return_vals: Vec::new(),
            has_throw_exit: false,
            jni_class_by_val: HashMap::new(),
            jni_mid_by_val: HashMap::new(),
            is_const_val: Vec::new(),
        }
    }

    fn infer_receiver_type_hint(&self, raw_recv: &str, depth: usize) -> String {
        if depth > 4 {
            return String::new();
        }
        let mut rt = raw_recv.trim().trim_end_matches('?');
        while rt.starts_with('(') && rt.ends_with(')') && matching_outer_parens(rt) {
            rt = rt[1..rt.len() - 1].trim();
        }
        if self.is_java && rt.starts_with('(') {
            if let Some(rp) = rt.find(')') {
                let cast_ty = clean_java_type_ref(&rt[1..rp]);
                let after = rt[rp + 1..].trim();
                if !cast_ty.is_empty() && !after.is_empty() && !cast_ty.contains('(') {
                    return cast_ty;
                }
            }
        }
        if rt.is_empty() || rt == "this" || rt.ends_with(".this") {
            return self.class_name.to_string();
        }
        if rt == "super" || rt.ends_with(".super") {
            return format!("__SUPER_OF__({})", self.class_name);
        }
        if let Some(ty) = self.local_var_types.get(rt) {
            return ty.clone();
        }
        if let Some(fty) = self.class_fields.get(rt) {
            return fty.clone();
        }
        if let Some(fld) = rt.strip_prefix("this.") {
            let ftrim = fld.trim();
            if is_valid_ident(ftrim) {
                if let Some(fty) = self.class_fields.get(ftrim) {
                    return fty.clone();
                }
                return format!("__FLD_OF__({}.{ftrim})", self.class_name);
            }
        }
        if let Some(rest) = rt.strip_prefix("new ") {
            let c = rest
                .split(|ch: char| !ch.is_alphanumeric() && ch != '_' && ch != '$' && ch != '.')
                .next()
                .unwrap_or("");
            if !c.is_empty() {
                return c.to_string();
            }
        }
        if rt.ends_with(')') {
            if let Some((sub_recv, sub_meth, _)) = parse_top_level_call(rt) {
                let base_h = match sub_recv {
                    Some(sr) => self.infer_receiver_type_hint(&sr, depth + 1),
                    None => self.class_name.to_string(),
                };
                if !base_h.is_empty() {
                    return format!("__RET_OF__({base_h}.{sub_meth})");
                }
            }
        }
        if !rt.contains('(') && rt.contains('.') {
            if let Some((base_s, fld_s)) = rt.rsplit_once('.') {
                let b_trim = base_s.trim().trim_end_matches('?');
                let f_trim = fld_s.trim();
                if f_trim == "INSTANCE" && !b_trim.is_empty() {
                    return b_trim.to_string();
                }
                if b_trim == "this"
                    || b_trim.ends_with(".this")
                    || self.local_var_types.contains_key(b_trim)
                    || self.class_fields.contains_key(b_trim)
                    || b_trim.ends_with(')')
                {
                    let base_h = self.infer_receiver_type_hint(b_trim, depth + 1);
                    if !base_h.is_empty() {
                        return format!("__FLD_OF__({base_h}.{f_trim})");
                    }
                }
                if f_trim.chars().next().map(|c| c.is_ascii_uppercase()).unwrap_or(false) {
                    return rt.to_string();
                }
                let base_h = self.infer_receiver_type_hint(b_trim, depth + 1);
                if !base_h.is_empty() {
                    return format!("__FLD_OF__({base_h}.{f_trim})");
                }
            }
        }
        if self.is_java
            && is_valid_ident(rt)
            && rt.chars().next().map(|c| c.is_ascii_lowercase() || c == '_').unwrap_or(false)
            && !self.class_name.is_empty()
        {
            return format!("__FLD_OF__({}.{rt})", self.class_name);
        }
        rt.rsplit('.').next().unwrap_or(rt).to_string()
    }

    fn spawn_lambda_closure(
        &mut self,
        lam_params: Vec<(String, String)>,
        lam_body_raw: &str,
        bb: BlockId,
        env: &HashMap<String, ValueId>,
        line: usize,
    ) -> ValueId {
        let p = ir_patterns();
        let lam_idx = self.spawned_closures.len();
        let lam_name = format!("__lambda_{}_{}", self.fn_seed, lam_idx);
        let param_names_set: HashSet<String> = lam_params.iter().map(|(n, _)| n.clone()).collect();

        let mut captured = Vec::new();
        let mut seen_cap = HashSet::new();
        for cap in p.ident_tok.captures_iter(lam_body_raw) {
            let id = &cap[1];
            if !param_names_set.contains(id) {
                if let Some(&vid) = env.get(id) {
                    if seen_cap.insert(id.to_string()) {
                        captured.push((id.to_string(), vid));
                    }
                }
            }
        }

        let cls_short = if self.short_cls_name.is_empty() {
            self.class_name.rsplit('.').next().unwrap_or(self.class_name).to_string()
        } else {
            self.short_cls_name.clone()
        };
        let fqcn = self.class_name.to_string();
        let parent_info = self.enclosing_parent_info.clone();

        let body_trim = lam_body_raw.trim();
        let wrapped_src = if body_trim.starts_with('{') && body_trim.ends_with('}') {
            format!("class __HnuLambdaWrap {{ void __m() {body_trim} }}")
        } else {
            String::new()
        };
        let child_src: &str = if !wrapped_src.is_empty() { &wrapped_src } else { self.src };

        let mut child_b = SsaBuilder::new(child_src, &fqcn, true);
        child_b.class_fields = self.class_fields.clone();
        child_b.fn_seed = self.fn_seed.wrapping_mul(31).wrapping_add(lam_idx + 17);
        child_b.pkg_name = self.pkg_name.clone();
        child_b.short_cls_name = cls_short.clone();
        child_b.file_rel_path = self.file_rel_path.clone();
        child_b.file_imports = self.file_imports.clone();
        child_b.enclosing_parent_info = parent_info.clone();

        let mut child_env = HashMap::new();
        let mut pnames_only = Vec::with_capacity(lam_params.len());
        for (idx, (pname, pty)) in lam_params.into_iter().enumerate() {
            let vid = child_b.alloc_val(false);
            child_b.blocks[0].insts.push(IrInst::Param { dst: vid, idx });
            child_b.param_idx_map.insert(pname.clone(), idx);
            if !pty.is_empty() {
                child_b.local_var_types.insert(pname.clone(), pty);
            }
            child_env.insert(pname.clone(), vid);
            pnames_only.push(pname);
        }

        if !wrapped_src.is_empty() {
            let mut lowered_via_ast = false;
            if let Some(tree) = parse_tree(&wrapped_src, AstLang::Java) {
                let root = tree.root_node();
                if !root.has_error() {
                    let mut c1 = root.walk();
                    for n1 in root.named_children(&mut c1) {
                        if n1.kind() == "class_declaration" {
                            if let Some(cb_n) = n1.child_by_field_name("body") {
                                let mut c2 = cb_n.walk();
                                for n2 in cb_n.named_children(&mut c2) {
                                    if n2.kind() == "method_declaration" {
                                        if let Some(mb_n) = n2.child_by_field_name("body") {
                                            let child_env_snap = child_env.clone();
                                            if let Some((exit_bb, exit_env)) = child_b.lower_ast_block(mb_n, 0, child_env_snap) {
                                                if is_atom_set_sat(&child_b.blocks[exit_bb].path_atoms)
                                                    && !matches!(child_b.blocks[exit_bb].term, Terminator::Return(_, _) | Terminator::Throw)
                                                {
                                                    child_b.normal_exit_param_vids.push((None, child_b.snapshot_param_env(&exit_env)));
                                                }
                                            }
                                            lowered_via_ast = true;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if !lowered_via_ast {
                let inner_lines = &body_trim[1..body_trim.len() - 1];
                for raw_stmt in inner_lines.split(|c| c == ';' || c == '\n') {
                    let st = raw_stmt.trim();
                    if st.is_empty() {
                        continue;
                    }
                    if st.starts_with("throw ") {
                        child_b.has_throw_exit = true;
                        child_b.blocks[0].term = Terminator::Throw;
                        break;
                    } else if let Some(ret_e) = st.strip_prefix("return ") {
                        let rv = child_b.lower_expr_text(ret_e.trim(), 0, &mut child_env, line);
                        if !ret_e.trim().starts_with('!') {
                            child_b.positive_return_vals.push(rv);
                        }
                        child_b.blocks[0].term = Terminator::Return(Some(rv), line);
                    } else {
                        child_b.lower_linear_statement_text(st, 0, &mut child_env, line);
                    }
                }
            }
        } else {
            let rv = child_b.lower_expr_text(body_trim, 0, &mut child_env, line);
            if !body_trim.starts_with('!') {
                child_b.positive_return_vals.push(rv);
            }
            for (gvar, gt, gf) in child_b.extract_cond_guards(body_trim, &child_env) {
                let gm = gt | gf;
                if gm != GUARD_NONE && !body_trim.starts_with('!') {
                    if let Some(&gv) = child_env.get(&gvar) {
                        child_b.returned_guard_checks.push((gv, gm));
                    }
                }
            }
            let bool_tag = match body_trim {
                "true" => Some(true),
                "false" => Some(false),
                _ => None,
            };
            child_b.normal_exit_param_vids.push((bool_tag, child_b.snapshot_param_env(&child_env)));
            child_b.blocks[0].term = Terminator::Return(Some(rv), line);
        }

        let nested_closures = std::mem::take(&mut child_b.spawned_closures);
        let child_blocks = child_b.blocks;
        let child_next_val = child_b.next_val;
        let child_num_phis = child_b.num_phis;
        let child_ret_g = child_b.returned_guard_checks;
        let child_norm_ex = child_b.normal_exit_param_vids;
        let child_pos_ret = child_b.positive_return_vals;
        let child_throw = child_b.has_throw_exit;

        let lf = LoweredFunction {
            func_id: 0,
            lang: "java".to_string(),
            rel_path: self.file_rel_path.clone(),
            package_name: self.pkg_name.clone(),
            fqcn: fqcn.clone(),
            class_name: cls_short.clone(),
            imports: self.file_imports.clone(),
            method_name: lam_name.clone(),
            symbol: format!("{cls_short}.{lam_name}"),
            start_line: line,
            end_line: line,
            params: pnames_only,
            annotations: Vec::new(),
            is_jni_export: false,
            is_serializable_cls: false,
            blocks: child_blocks,
            num_ssa_values: child_next_val,
            num_phis: child_num_phis,
            reassigned_from_nonconst_to_const: Vec::new(),
            returned_guard_checks: child_ret_g,
            normal_exit_param_vids: child_norm_ex,
            positive_return_vals: child_pos_ret,
            has_throw_exit: child_throw,
            declared_return_type: String::new(),
            is_disabled_noop_stub: false,
            enclosing_parent: parent_info,
        };
        self.spawned_closures.push(lf);
        self.spawned_closures.extend(nested_closures);

        let dst = self.alloc_val(false);
        self.blocks[bb].insts.push(IrInst::MakeClosure {
            dst,
            target_hint: fqcn,
            fn_name: lam_name,
            captured,
        });
        dst
    }

    fn snapshot_param_env(&self, env: &HashMap<String, ValueId>) -> Vec<(usize, ValueId)> {
        let mut out = Vec::with_capacity(self.param_idx_map.len());
        for (pname, &pidx) in &self.param_idx_map {
            if let Some(&vid) = env.get(pname) {
                out.push((pidx, vid));
            }
        }
        out.sort_by_key(|&(pidx, _)| pidx);
        out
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
        } else if let Some(sw_pos) = trimmed.find(".startsWith(") {
            let prefix = &trimmed[..sw_pos];
            for cap in p.ident_tok.captures_iter(prefix) {
                if self.canonical_path_vars.contains(&cap[1]) {
                    mask |= GUARD_PATH_CANONICAL;
                    break;
                }
            }
        }
        if p.guard_escape_call.is_match(trimmed) {
            mask |= GUARD_SHELL_SQL_ESCAPE;
        }
        if p.guard_auth_call.is_match(trimmed) {
            mask |= GUARD_CALLER_AUTH;
        }
        if trimmed.contains(".matches(") || trimmed.contains("Pattern.matches(") {
            static ALLOWLIST_REGEX_RE: OnceLock<Regex> = OnceLock::new();
            let al_re = ALLOWLIST_REGEX_RE.get_or_init(|| {
                Regex::new(r#""\^?(?:\[[A-Za-z0-9_\\d-]+\]|\\d)\+?\*?\$?""#).unwrap()
            });
            if al_re.is_match(trimmed) {
                mask |= GUARD_PATH_CANONICAL | GUARD_SHELL_SQL_ESCAPE | GUARD_HOST_DOMAIN;
            }
        }

        if mask != GUARD_NONE {
            let (on_t, on_f) = if is_negated || trimmed.contains("!=") {
                (GUARD_NONE, mask)
            } else {
                (mask, GUARD_NONE)
            };
            let (eff_t, eff_f) = if trimmed.contains("!=") && !trimmed.starts_with('!') {
                (GUARD_NONE, mask)
            } else if is_negated {
                (GUARD_NONE, mask)
            } else {
                (on_t, on_f)
            };
            let mut target_vars: BTreeSet<String> = BTreeSet::new();
            for cap in p.ident_tok.captures_iter(trimmed) {
                let id = &cap[1];
                if env.contains_key(id) {
                    target_vars.insert(id.to_string());
                }
                if let Some(deps) = self.derived_from_vars.get(id) {
                    for dv in deps {
                        if env.contains_key(dv) {
                            target_vars.insert(dv.clone());
                        }
                    }
                }
            }
            for tv in target_vars {
                res.push((tv, eff_t, eff_f));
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

    fn extract_numeric_bounds(
        &self,
        cond_txt: &str,
        env: &HashMap<String, ValueId>,
    ) -> Vec<(String, Option<i128>, Option<i128>, Option<i128>, Option<i128>)> {
        let mut t = cond_txt.trim();
        while t.starts_with('(') && t.ends_with(')') && matching_outer_parens(t) {
            t = t[1..t.len() - 1].trim();
        }
        if t.contains("&&") && !t.contains("||") && !t.starts_with('!') {
            let mut out = Vec::new();
            for part in t.split("&&") {
                for (v, tlo, thi, _flo, _fhi) in self.extract_single_numeric_bound(part, env) {
                    out.push((v, tlo, thi, None, None));
                }
            }
            return out;
        }
        if t.contains("||") && !t.contains("&&") && !t.starts_with('!') {
            let mut out = Vec::new();
            for part in t.split("||") {
                for (v, _tlo, _thi, flo, fhi) in self.extract_single_numeric_bound(part, env) {
                    out.push((v, None, None, flo, fhi));
                }
            }
            return out;
        }
        self.extract_single_numeric_bound(t, env)
    }

    fn extract_single_numeric_bound(
        &self,
        atom_txt: &str,
        env: &HashMap<String, ValueId>,
    ) -> Vec<(String, Option<i128>, Option<i128>, Option<i128>, Option<i128>)> {
        static NUM_CMP_RE: OnceLock<Regex> = OnceLock::new();
        let re = NUM_CMP_RE.get_or_init(|| {
            Regex::new(
                r"^(?:(!)\s*\(\s*)?(?:\(\s*(unsigned(?:\s+int|\s+long|\s+__int64)?|uint32_t|uint64_t|size_t)\s*\)\s*)?([A-Za-z_]\w*)\s*(<=|<|>=|>)\s*(-?(?:0x[0-9A-Fa-f]+|\d+)[uUlL]*|sizeof\s*\(\s*([A-Za-z_]\w*)\s*\))\s*\)?$",
            )
            .unwrap()
        });
        let mut s = atom_txt.trim();
        while s.starts_with('(') && s.ends_with(')') && matching_outer_parens(s) {
            s = s[1..s.len() - 1].trim();
        }
        let Some(cap) = re.captures(s) else {
            return Vec::new();
        };
        let is_neg = cap.get(1).is_some();
        let is_uns = cap.get(2).is_some();
        let vname = &cap[3];
        if !env.contains_key(vname) {
            return Vec::new();
        }
        let op = &cap[4];
        let rhs_val: i128 = if let Some(sz_var) = cap.get(6) {
            match self.fixed_buf_caps.get(sz_var.as_str()) {
                Some(&cap_b) => cap_b as i128,
                None => return Vec::new(),
            }
        } else {
            let raw_n = cap[5].trim().trim_end_matches(|c: char| matches!(c, 'u' | 'U' | 'l' | 'L'));
            if let Some(neg_hex) = raw_n.strip_prefix("-0x").or_else(|| raw_n.strip_prefix("-0X")) {
                match i128::from_str_radix(neg_hex, 16) {
                    Ok(v) => -v,
                    Err(_) => return Vec::new(),
                }
            } else if let Some(hex) = raw_n.strip_prefix("0x").or_else(|| raw_n.strip_prefix("0X")) {
                match i128::from_str_radix(hex, 16) {
                    Ok(v) => v,
                    Err(_) => return Vec::new(),
                }
            } else {
                match raw_n.parse::<i128>() {
                    Ok(v) => v,
                    Err(_) => return Vec::new(),
                }
            }
        };

        let uns_lo = if is_uns { Some(0i128) } else { None };
        let (mut t_lo, mut t_hi, mut f_lo, mut f_hi) = match op {
            "<=" => (uns_lo, Some(rhs_val), Some(rhs_val + 1), None),
            "<" => (uns_lo, Some(rhs_val - 1), Some(rhs_val), None),
            ">=" => (Some(rhs_val), None, uns_lo, Some(rhs_val - 1)),
            ">" => (Some(rhs_val + 1), None, uns_lo, Some(rhs_val)),
            _ => return Vec::new(),
        };
        if is_neg {
            std::mem::swap(&mut t_lo, &mut f_lo);
            std::mem::swap(&mut t_hi, &mut f_hi);
        }
        vec![(vname.to_string(), t_lo, t_hi, f_lo, f_hi)]
    }

    fn extract_branch_atom(&self, cond_txt: &str) -> Option<PathAtom> {
        static EQ_RE: OnceLock<Regex> = OnceLock::new();
        static STR_EQ_RE: OnceLock<Regex> = OnceLock::new();
        let eq_re = EQ_RE.get_or_init(|| {
            Regex::new(
                r#"^([A-Za-z_$][\w$]*)\s*(==|!=)\s*(-?(?:0x[0-9A-Fa-f]+|\d+)|true|false|"[A-Za-z0-9_./:-]+"|'[A-Za-z0-9_]')$"#,
            )
            .unwrap()
        });
        let str_eq = STR_EQ_RE.get_or_init(|| {
            Regex::new(r#"^(!?)\s*([A-Za-z_$][\w$]*)\.equals\s*\(\s*"([A-Za-z0-9_./:-]+)"\s*\)$"#).unwrap()
        });
        let mut t = cond_txt.trim();
        while t.starts_with('(') && t.ends_with(')') && matching_outer_parens(t) {
            t = t[1..t.len() - 1].trim();
        }
        if t.contains("&&") || t.contains("||") {
            return None;
        }
        if let Some(c) = eq_re.captures(t) {
            let v = c[1].to_string();
            let is_eq = &c[2] == "==";
            let lit = normalize_const_atom_lit(&c[3]);
            return Some(PathAtom { var: v, is_eq, lit });
        }
        if let Some(c) = str_eq.captures(t) {
            let neg = &c[1] == "!";
            return Some(PathAtom {
                var: c[2].to_string(),
                is_eq: !neg,
                lit: c[3].to_string(),
            });
        }
        let (neg, ident) = if let Some(rest) = t.strip_prefix('!') {
            (true, rest.trim())
        } else {
            (false, t)
        };
        if is_valid_ident(ident) && !matches!(ident, "true" | "false" | "null" | "NULL") {
            return Some(PathAtom {
                var: ident.to_string(),
                is_eq: !neg,
                lit: "true".to_string(),
            });
        }
        None
    }

    fn parse_alloc_size_formula(
        &self,
        raw_expr: &str,
        force_32bit_wrap: bool,
        env: &HashMap<String, ValueId>,
    ) -> Option<(ValueId, u64, i64, bool)> {
        static MUL_RE: OnceLock<Regex> = OnceLock::new();
        static SHL_RE: OnceLock<Regex> = OnceLock::new();
        static ADD_RE: OnceLock<Regex> = OnceLock::new();
        static MUL_SIZEOF_RE: OnceLock<Regex> = OnceLock::new();

        let mul_re = MUL_RE.get_or_init(|| {
            Regex::new(r"^(?:(0x[0-9A-Fa-f]+|\d+)[uUlL]*\s*\*\s*([A-Za-z_]\w*)|([A-Za-z_]\w*)\s*\*\s*(0x[0-9A-Fa-f]+|\d+)[uUlL]*)$").unwrap()
        });
        let mul_sz_re = MUL_SIZEOF_RE.get_or_init(|| {
            Regex::new(r"^(?:sizeof\s*\(([^)]+)\)\s*\*\s*([A-Za-z_]\w*)|([A-Za-z_]\w*)\s*\*\s*sizeof\s*\(([^)]+)\))$").unwrap()
        });
        let shl_re = SHL_RE.get_or_init(|| {
            Regex::new(r"^([A-Za-z_]\w*)\s*<<\s*(\d+)$").unwrap()
        });
        let add_re = ADD_RE.get_or_init(|| {
            Regex::new(r"^([A-Za-z_]\w*)\s*\+\s*(0x[0-9A-Fa-f]+|\d+)[uUlL]*$").unwrap()
        });

        let mut s = raw_expr.trim();
        let mut explicit_32_cast = force_32bit_wrap;
        loop {
            if s.starts_with('(') && s.ends_with(')') && matching_outer_parens(s) {
                s = s[1..s.len() - 1].trim();
                continue;
            }
            if let Some(rest) = s.strip_prefix("LODWORD(").and_then(|r| r.strip_suffix(')')) {
                explicit_32_cast = true;
                s = rest.trim();
                continue;
            }
            if s.starts_with("(unsigned int)") || s.starts_with("(uint32_t)") || s.starts_with("(int)") || s.starts_with("(_DWORD)") {
                explicit_32_cast = true;
            }
            if let Some(after) = strip_leading_c_cast(s) {
                s = after.trim();
                continue;
            }
            break;
        }

        static MUL_ADD_RE: OnceLock<Regex> = OnceLock::new();
        let mul_add_re = MUL_ADD_RE.get_or_init(|| {
            Regex::new(r"^([A-Za-z_]\w*)\s*\*\s*(0x[0-9A-Fa-f]+|\d+)[uUlL]*\s*\+\s*(0x[0-9A-Fa-f]+|\d+)[uUlL]*$").unwrap()
        });
        if let Some(ca) = mul_add_re.captures(s) {
            let &vid = env.get(&ca[1])?;
            let k = parse_int_any(&ca[2])? as u64;
            let off = parse_int_any(&ca[3])? as i64;
            if k >= 2 {
                return Some((vid, k, off, true));
            }
        }
        if let Some(c) = mul_re.captures(s) {
            let (vname, k_str) = if let (Some(km), Some(vm)) = (c.get(1), c.get(2)) {
                (vm.as_str(), km.as_str())
            } else {
                (&c[3], &c[4])
            };
            let &vid = env.get(vname)?;
            let k = parse_int_any(k_str)? as u64;
            if k >= 2 {
                return Some((vid, k, 0, true));
            }
        }
        if let Some(c) = mul_sz_re.captures(s) {
            let (ty_s, vname) = if let (Some(tm), Some(vm)) = (c.get(1), c.get(2)) {
                (tm.as_str(), vm.as_str())
            } else {
                (&c[4], &c[3])
            };
            let &vid = env.get(vname)?;
            let k = ida_type_stride(ty_s).max(4) as u64;
            return Some((vid, k, 0, true));
        }
        if let Some(c) = shl_re.captures(s) {
            let &vid = env.get(&c[1])?;
            let sh = c[2].parse::<u32>().ok()?;
            if (1..=16).contains(&sh) {
                return Some((vid, 1u64 << sh, 0, true));
            }
        }
        if let Some(c) = add_re.captures(s) {
            let vname = &c[1];
            let &vid = env.get(vname)?;
            let k = parse_int_any(&c[2])? as i64;
            let var_is_u32 = self
                .local_var_types
                .get(vname)
                .map(|t| matches!(t.as_str(), "uint32_t" | "_DWORD"))
                .unwrap_or(false);
            if k > 0 && (explicit_32_cast || var_is_u32) {
                return Some((vid, 1, k, true));
            }
        }
        None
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
            "block" | "compound_statement" | "try_statement" | "try_with_resources_statement" | "synchronized_statement" => {
                if kind == "try_with_resources_statement" {
                    if let Some(res_n) = stmt.child_by_field_name("resources") {
                        let line = byte_to_line_1based(self.src, res_n.start_byte());
                        let mut rcur = res_n.walk();
                        for rch in res_n.named_children(&mut rcur) {
                            let rtxt_s = ntext(self.src, rch).trim();
                            if !rtxt_s.is_empty() {
                                self.lower_linear_statement_text(rtxt_s, cur_bb, &mut env, line);
                            }
                        }
                    }
                }
                if matches!(kind, "try_statement" | "try_with_resources_statement" | "synchronized_statement") {
                    if let Some(body) = stmt.child_by_field_name("body") {
                        return self.lower_ast_block(body, cur_bb, env);
                    }
                }
                self.lower_ast_block(stmt, cur_bb, env)
            }
            "throw_statement" => {
                let line = byte_to_line_1based(self.src, stmt.start_byte());
                let raw = ntext(self.src, stmt);
                let inner = raw.trim().trim_start_matches("throw").trim_end_matches(';').trim();
                if !inner.is_empty() {
                    let _ = self.lower_expr_text(inner, cur_bb, &mut env, line);
                }
                self.has_throw_exit = true;
                self.blocks[cur_bb].term = Terminator::Throw;
                None
            }
            "return_statement" => {
                let line = byte_to_line_1based(self.src, stmt.start_byte());
                let raw = ntext(self.src, stmt);
                let inner = raw.trim().trim_start_matches("return").trim_end_matches(';').trim();
                let ret_v = if inner.is_empty() {
                    None
                } else {
                    let v = self.lower_expr_text(inner, cur_bb, &mut env, line);
                    if !inner.starts_with('!') {
                        self.positive_return_vals.push(v);
                    }
                    if !self.canonical_path_vars.is_empty()
                        && !inner.starts_with('!')
                        && inner.contains(".exists(")
                        && inner.contains(".isFile(")
                    {
                        for cvar in &self.canonical_path_vars {
                            if let Some(deps) = self.derived_from_vars.get(cvar) {
                                for dv in deps {
                                    if let Some(&gvid) = env.get(dv) {
                                        self.returned_guard_checks.push((gvid, GUARD_PATH_CANONICAL));
                                    }
                                }
                            }
                        }
                    }
                    // Record if return expression itself tests a security guard on a parameter/variable
                    for (gvar, gt, gf) in self.extract_cond_guards(inner, &env) {
                        let gm = gt | gf;
                        if gm != GUARD_NONE && !inner.starts_with('!') {
                            if let Some(&gv) = env.get(&gvar) {
                                self.returned_guard_checks.push((gv, gm));
                            }
                        }
                    }
                    Some(v)
                };
                if is_atom_set_sat(&self.blocks[cur_bb].path_atoms) {
                    let bool_tag = match inner {
                        "true" => Some(true),
                        "false" => Some(false),
                        _ => None,
                    };
                    self.normal_exit_param_vids.push((bool_tag, self.snapshot_param_env(&env)));
                }
                self.blocks[cur_bb].term = Terminator::Return(ret_v, line);
                None
            }
            "break_statement" | "continue_statement" => Some((cur_bb, env)),
            "if_statement" => {
                let cond_node = stmt.child_by_field_name("condition");
                let cond_txt = cond_node.map(|n| ntext(self.src, n)).unwrap_or("");
                let line = byte_to_line_1based(self.src, stmt.start_byte());
                let cons_check = stmt.child_by_field_name("consequence");
                let alt_check = stmt.child_by_field_name("alternative");
                if cond_txt.contains(".isAbsolute(") {
                    let mut ct = cond_txt.trim();
                    while ct.starts_with('(') && ct.ends_with(')') && matching_outer_parens(ct) {
                        ct = ct[1..ct.len() - 1].trim();
                    }
                    let neg_abs = ct.contains("!isAbsolute(") || ct.starts_with('!');
                    let branch_exits = if neg_abs {
                        alt_check
                            .map(|a| {
                                let t = ntext(self.src, a);
                                t.contains("return") || t.contains("throw")
                            })
                            .unwrap_or(false)
                    } else {
                        cons_check
                            .map(|c| {
                                let t = ntext(self.src, c);
                                t.contains("return") || t.contains("throw")
                            })
                            .unwrap_or(false)
                    };
                    if branch_exits {
                        let p_id = ir_patterns();
                        let mut non_abs = Vec::new();
                        for cap in p_id.ident_tok.captures_iter(ct) {
                            let id = &cap[1];
                            if env.contains_key(id) {
                                non_abs.push(id.to_string());
                            }
                            if let Some(deps) = self.derived_from_vars.get(id) {
                                for dv in deps {
                                    non_abs.push(dv.clone());
                                }
                            }
                        }
                        for nv in non_abs {
                            self.checked_non_abs_vars.insert(nv);
                        }
                    }
                }
                let cond_call_guard_vars = self.find_call_arg_vars_in_cond(cond_txt, cur_bb, &mut env, line);
                let cond_guards = self.extract_cond_guards(cond_txt, &env);
                let num_bounds = self.extract_numeric_bounds(cond_txt, &env);
                let branch_atom = self.extract_branch_atom(cond_txt);

                let parent_atoms = self.blocks[cur_bb].path_atoms.clone();
                let then_bb = self.new_block();
                let else_bb = self.new_block();
                self.blocks[then_bb].path_atoms = parent_atoms.clone();
                self.blocks[else_bb].path_atoms = parent_atoms.clone();
                if let Some(pa) = branch_atom {
                    if let Some(cval) = self.known_const_lits.get(&pa.var) {
                        let known_pa = PathAtom {
                            var: pa.var.clone(),
                            is_eq: true,
                            lit: cval.clone(),
                        };
                        self.blocks[then_bb].path_atoms.push(known_pa.clone());
                        self.blocks[else_bb].path_atoms.push(known_pa);
                    }
                    self.blocks[then_bb].path_atoms.push(pa.clone());
                    self.blocks[else_bb].path_atoms.push(PathAtom {
                        var: pa.var,
                        is_eq: !pa.is_eq,
                        lit: pa.lit,
                    });
                }

                self.blocks[cur_bb].term = Terminator::Branch {
                    true_bb: then_bb,
                    false_bb: else_bb,
                };
                self.add_edge(cur_bb, then_bb);
                self.add_edge(cur_bb, else_bb);

                let mut then_env = env.clone();
                let mut else_env = env.clone();
                let pre_const_lits = self.known_const_lits.clone();

                for (vname, gt, gf) in cond_guards {
                    if gt != GUARD_NONE {
                        if let Some(&old_v) = then_env.get(&vname) {
                            let rv = self.alloc_val(self.is_const_val[old_v]);
                            self.blocks[then_bb].insts.push(IrInst::RefineGuard {
                                dst: rv,
                                src: old_v,
                                add_guard: gt,
                                clamp_lo: None,
                                clamp_hi: None,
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
                                clamp_lo: None,
                                clamp_hi: None,
                            });
                            else_env.insert(vname.clone(), rv);
                        }
                    }
                }
                for (vname, t_lo, t_hi, f_lo, f_hi) in num_bounds {
                    if t_lo.is_some() || t_hi.is_some() {
                        if let Some(&old_v) = then_env.get(&vname) {
                            let add_g = (if t_lo.map(|x| x >= 0).unwrap_or(false) { GUARD_LOWER_BOUND } else { GUARD_NONE })
                                | (if t_hi.is_some() { GUARD_UPPER_BOUND } else { GUARD_NONE });
                            let rv = self.alloc_val(self.is_const_val[old_v]);
                            self.blocks[then_bb].insts.push(IrInst::RefineGuard {
                                dst: rv,
                                src: old_v,
                                add_guard: add_g,
                                clamp_lo: t_lo,
                                clamp_hi: t_hi,
                            });
                            then_env.insert(vname.clone(), rv);
                        }
                    }
                    if f_lo.is_some() || f_hi.is_some() {
                        if let Some(&old_v) = else_env.get(&vname) {
                            let add_g = (if f_lo.map(|x| x >= 0).unwrap_or(false) { GUARD_LOWER_BOUND } else { GUARD_NONE })
                                | (if f_hi.is_some() { GUARD_UPPER_BOUND } else { GUARD_NONE });
                            let rv = self.alloc_val(self.is_const_val[old_v]);
                            self.blocks[else_bb].insts.push(IrInst::RefineGuard {
                                dst: rv,
                                src: old_v,
                                add_guard: add_g,
                                clamp_lo: f_lo,
                                clamp_hi: f_hi,
                            });
                            else_env.insert(vname.clone(), rv);
                        }
                    }
                }
                if let Some((recv_vid, recv_hint, callee_name, arg_pairs, is_neg)) = cond_call_guard_vars {
                    let target_bb = if is_neg { else_bb } else { then_bb };
                    let target_env = if is_neg { &mut else_env } else { &mut then_env };
                    for (arg_idx, arg_var) in arg_pairs {
                        if let Some(&old_v) = target_env.get(&arg_var) {
                            let rv = self.alloc_val(self.is_const_val[old_v]);
                            self.blocks[target_bb].insts.push(IrInst::Call {
                                dst: Some(rv),
                                receiver: recv_vid,
                                receiver_type_hint: format!("__GUARD_REFINE__:{recv_hint}::{callee_name}::{arg_idx}"),
                                callee_name: callee_name.clone(),
                                indirect_callee: None,
                                args: vec![old_v],
                                out_writes: Vec::new(),
                                line,
                                is_constructor: false,
                            });
                            target_env.insert(arg_var, rv);
                        }
                    }
                }

                let cons = stmt.child_by_field_name("consequence");
                let alt = stmt.child_by_field_name("alternative");

                let then_out = match cons {
                    Some(c) => {
                        let c_txt = ntext(self.src, c);
                        let r = self.lower_ast_stmt(c, then_bb, then_env);
                        if let Some((tb_end, _)) = r {
                            if c_txt.contains("abort(") || c_txt.contains("exit(") {
                                self.has_throw_exit = true;
                                self.blocks[tb_end].term = Terminator::Throw;
                                None
                            } else {
                                r
                            }
                        } else {
                            None
                        }
                    }
                    None => Some((then_bb, then_env)),
                };
                let then_const_lits = self.known_const_lits.clone();
                self.known_const_lits = pre_const_lits;

                let else_out = match alt {
                    Some(a) => {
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
                let else_const_lits = self.known_const_lits.clone();

                match (then_out, else_out) {
                    (None, None) => None,
                    (Some((tb, tenv)), None) => {
                        self.known_const_lits = then_const_lits;
                        let cont_bb = self.new_block();
                        self.blocks[cont_bb].path_atoms = self.blocks[tb].path_atoms.clone();
                        self.blocks[tb].term = Terminator::Jump(cont_bb);
                        self.add_edge(tb, cont_bb);
                        Some((cont_bb, tenv))
                    }
                    (None, Some((eb, eenv))) => {
                        self.known_const_lits = else_const_lits;
                        let cont_bb = self.new_block();
                        self.blocks[cont_bb].path_atoms = self.blocks[eb].path_atoms.clone();
                        self.blocks[eb].term = Terminator::Jump(cont_bb);
                        self.add_edge(eb, cont_bb);
                        Some((cont_bb, eenv))
                    }
                    (Some((tb, tenv)), Some((eb, eenv))) => {
                        let mut merged_consts = HashMap::new();
                        for (k, va) in &then_const_lits {
                            if else_const_lits.get(k) == Some(va) {
                                merged_consts.insert(k.clone(), va.clone());
                            }
                        }
                        self.known_const_lits = merged_consts;
                        let join_bb = self.new_block();
                        self.blocks[join_bb].path_atoms = parent_atoms;
                        self.blocks[tb].term = Terminator::Jump(join_bb);
                        self.blocks[eb].term = Terminator::Jump(join_bb);
                        self.add_edge(tb, join_bb);
                        self.add_edge(eb, join_bb);
                        let merged = self.join_envs(join_bb, tb, &tenv, eb, &eenv);
                        Some((join_bb, merged))
                    }
                }
            }
            "switch_statement" | "switch_expression" => {
                let cond_n = stmt.child_by_field_name("condition").or_else(|| stmt.child_by_field_name("value"));
                let mut sel_txt = cond_n.map(|n| ntext(self.src, n).trim()).unwrap_or("");
                while sel_txt.starts_with('(') && sel_txt.ends_with(')') && matching_outer_parens(sel_txt) {
                    sel_txt = sel_txt[1..sel_txt.len() - 1].trim();
                }
                let sel_var = if is_valid_ident(sel_txt) { sel_txt.to_string() } else { String::new() };
                let Some(body_n) = stmt.child_by_field_name("body") else {
                    return Some((cur_bb, env));
                };
                let parent_atoms = self.blocks[cur_bb].path_atoms.clone();
                let pre_const_lits = self.known_const_lits.clone();
                let mut live_exits: Vec<(BlockId, HashMap<String, ValueId>)> = Vec::new();
                let mut seen_case_lits: Vec<String> = Vec::new();
                let mut has_default = false;

                let mut cur = body_n.walk();
                for arm in body_n.named_children(&mut cur) {
                    let ak = arm.kind();
                    if !matches!(ak, "switch_block_statement_group" | "switch_rule" | "case_statement") {
                        continue;
                    }
                    let arm_txt = ntext(self.src, arm).trim();
                    let is_def = arm_txt.starts_with("default");
                    if is_def {
                        has_default = true;
                    }
                    let case_lit_opt = extract_switch_case_literal(arm_txt);
                    if let Some(ref cl) = case_lit_opt {
                        seen_case_lits.push(cl.clone());
                    }

                    let arm_bb = self.new_block();
                    self.add_edge(cur_bb, arm_bb);
                    let mut arm_atoms = parent_atoms.clone();
                    if !sel_var.is_empty() {
                        if let Some(cval) = pre_const_lits.get(&sel_var) {
                            arm_atoms.push(PathAtom {
                                var: sel_var.clone(),
                                is_eq: true,
                                lit: cval.clone(),
                            });
                        }
                        if let Some(cl) = case_lit_opt {
                            arm_atoms.push(PathAtom {
                                var: sel_var.clone(),
                                is_eq: true,
                                lit: cl,
                            });
                        } else if is_def {
                            for prev_l in &seen_case_lits {
                                arm_atoms.push(PathAtom {
                                    var: sel_var.clone(),
                                    is_eq: false,
                                    lit: prev_l.clone(),
                                });
                            }
                        }
                    }
                    self.blocks[arm_bb].path_atoms = arm_atoms;
                    self.known_const_lits = pre_const_lits.clone();

                    let mut cur_arm_bb = arm_bb;
                    let mut cur_arm_env = env.clone();
                    let mut terminated = false;
                    let mut acur = arm.walk();
                    for sub in arm.named_children(&mut acur) {
                        let sk = sub.kind();
                        if matches!(sk, "switch_label" | "identifier" | "number_literal" | "decimal_integer_literal" | "string_literal" | "char_literal") && sub.start_byte() < arm.start_byte() + 40 {
                            continue;
                        }
                        if sk == "break_statement" {
                            break;
                        }
                        match self.lower_ast_stmt(sub, cur_arm_bb, std::mem::take(&mut cur_arm_env)) {
                            Some((nb, nenv)) => {
                                cur_arm_bb = nb;
                                cur_arm_env = nenv;
                            }
                            None => {
                                terminated = true;
                                break;
                            }
                        }
                    }
                    if !terminated {
                        live_exits.push((cur_arm_bb, cur_arm_env));
                    }
                }
                self.known_const_lits = pre_const_lits;
                if !has_default {
                    let fall_bb = self.new_block();
                    self.blocks[fall_bb].path_atoms = parent_atoms.clone();
                    self.add_edge(cur_bb, fall_bb);
                    live_exits.push((fall_bb, env));
                }
                if live_exits.is_empty() {
                    return None;
                }
                if live_exits.len() == 1 {
                    let (only_bb, only_env) = live_exits.pop().unwrap();
                    self.blocks[cur_bb].term = Terminator::Jump(only_bb);
                    return Some((only_bb, only_env));
                }
                let mut acc_bb = live_exits[0].0;
                let mut acc_env = live_exits[0].1.clone();
                for (nxt_bb, nxt_env) in live_exits.into_iter().skip(1) {
                    let jbb = self.new_block();
                    self.blocks[jbb].path_atoms = parent_atoms.clone();
                    self.blocks[acc_bb].term = Terminator::Jump(jbb);
                    self.blocks[nxt_bb].term = Terminator::Jump(jbb);
                    self.add_edge(acc_bb, jbb);
                    self.add_edge(nxt_bb, jbb);
                    acc_env = self.join_envs(jbb, acc_bb, &acc_env, nxt_bb, &nxt_env);
                    acc_bb = jbb;
                }
                self.blocks[cur_bb].term = Terminator::Jump(acc_bb);
                Some((acc_bb, acc_env))
            }
            "while_statement" | "for_statement" | "enhanced_for_statement" | "do_statement" => {
                // Lower loop body linearly in a dedicated block connected via SSA join so loop mutations aren't lost
                let body_bb = self.new_block();
                self.blocks[cur_bb].term = Terminator::Jump(body_bb);
                self.add_edge(cur_bb, body_bb);
                let pre_env = env.clone();
                let loop_line = byte_to_line_1based(self.src, stmt.start_byte());
                if let Some(cond_n) = stmt.child_by_field_name("condition") {
                    let c_raw = ntext(self.src, cond_n);
                    static WHILE_ASSIGN_RE: OnceLock<Regex> = OnceLock::new();
                    let ware = WHILE_ASSIGN_RE.get_or_init(|| {
                        Regex::new(r"\(\s*([A-Za-z_$][\w$]*)\s*=\s*([^=][^;\n]*?)\)\s*!=")
                            .unwrap()
                    });
                    if let Some(wc) = ware.captures(c_raw) {
                        let assign_s = format!("{} = {}", &wc[1], wc[2].trim());
                        self.lower_linear_statement_text(&assign_s, body_bb, &mut env, loop_line);
                    }
                } else if kind == "enhanced_for_statement" {
                    if let (Some(vn), Some(val_n)) = (stmt.child_by_field_name("name"), stmt.child_by_field_name("value")) {
                        let assign_s = format!("{} = {}", ntext(self.src, vn).trim(), ntext(self.src, val_n).trim());
                        self.lower_linear_statement_text(&assign_s, body_bb, &mut env, loop_line);
                    }
                }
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

    fn find_call_arg_vars_in_cond(
        &mut self,
        cond_txt: &str,
        cur_bb: BlockId,
        env: &mut HashMap<String, ValueId>,
        line: usize,
    ) -> Option<(Option<ValueId>, String, String, Vec<(usize, String)>, bool)> {
        let mut t = cond_txt.trim();
        while t.starts_with('(') && t.ends_with(')') && matching_outer_parens(t) {
            t = t[1..t.len() - 1].trim();
        }
        let is_neg = t.starts_with('!') || t.ends_with("== 0") || t.ends_with("== false");
        let mut core = t
            .trim_start_matches('!')
            .trim_end_matches("== 0")
            .trim_end_matches("== false")
            .trim_end_matches("!= 0")
            .trim_end_matches("== true")
            .trim();
        while core.starts_with('(') && core.ends_with(')') && matching_outer_parens(core) {
            core = core[1..core.len() - 1].trim();
        }
        if t.contains("||") {
            for disj in t.split("||") {
                let dt = disj.trim();
                if dt.starts_with('!') || dt.ends_with("== false") || dt.ends_with("== 0") {
                    if let Some(found) = self.find_call_arg_vars_in_cond(dt, cur_bb, env, line) {
                        return Some(found);
                    }
                }
            }
        }
        let (recv_opt, callee, args_slice) = parse_top_level_call(core)?;
        if callee.is_empty() || matches!(callee.as_str(), "if" | "while" | "sizeof") {
            return None;
        }
        let recv_hint = match recv_opt.as_deref() {
            Some(raw_recv) => {
                let h = self.infer_receiver_type_hint(raw_recv, 0);
                if h == self.class_name { String::new() } else { h }
            }
            None => String::new(),
        };
        let args = split_top_level_args(args_slice);
        let mut matched_args = Vec::new();
        for (idx_a, a) in args.iter().enumerate() {
            let at = a.trim();
            if env.contains_key(at) {
                matched_args.push((idx_a, at.to_string()));
            } else {
                let root_v = at.split(['.', '?', '(']).next().unwrap_or("").trim();
                if !root_v.is_empty() && env.contains_key(root_v) {
                    matched_args.push((idx_a, root_v.to_string()));
                }
            }
        }
        if !matched_args.is_empty() {
            let recv_vid = recv_opt
                .as_deref()
                .map(|r| self.lower_expr_text(r, cur_bb, env, line));
            let _ = self.lower_expr_text(core, cur_bb, env, line);
            return Some((recv_vid, recv_hint, callee, matched_args, is_neg));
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
            if !stmt[..fc.get(0).unwrap().start()].contains('(') {
                let elem_ty = &fc[1];
                let arr_name = fc[2].to_string();
                let count = parse_int_any(&fc[3]).unwrap_or(0) as u64;
                let cap = count.saturating_mul(ida_type_stride(elem_ty) as u64);
                let cap_opt = if cap > 0 { Some(cap) } else { None };
                if let Some(c) = cap_opt {
                    self.fixed_buf_caps.insert(arr_name.clone(), c);
                }
                let vid = self.alloc_val(false);
                self.blocks[bb].insts.push(IrInst::FixedBuffer {
                    dst: vid,
                    cap_bytes: cap_opt,
                });
                self.bind_var(env, &arr_name, vid);
                return;
            }
        }

        // 1b. C++ RAII dynamic buffer constructor (`std::vector<char> buff(length, 0)`, `std::string s(len, '\0')`)
        if !self.is_java && (stmt.contains("vector<") || stmt.contains("string ")) && !stmt.contains('=') {
            static CPP_VEC_DECL_RE: OnceLock<Regex> = OnceLock::new();
            let vdre = CPP_VEC_DECL_RE.get_or_init(|| {
                Regex::new(
                    r"^(?:const\s+)?(?:std::)?(?:vector\s*<[^>;]+>|basic_string\s*<[^>;]+>|string)\s+([A-Za-z_]\w*)\s*\(\s*([^,);
]+)",
                )
                .unwrap()
            });
            if let Some(vc) = vdre.captures(stmt) {
                let vname = vc[1].to_string();
                let sz_v = self.lower_expr_text(&vc[2], bb, env, line);
                let dst = self.alloc_val(false);
                self.blocks[bb].insts.push(IrInst::AllocDynamic {
                    dst,
                    size_val: sz_v,
                    mul_scale: 1,
                    add_offset: 0,
                    wraps_32bit: false,
                });
                self.bind_var(env, &vname, dst);
                return;
            }
        }

        // 2. Top-level assignment (`lhs = rhs`, `lhs += rhs`, `*(_QWORD *)(a1 + 24) = rhs`, `*p = rhs`, `arr[0] = rhs`, `Type lhs = rhs`)
        if let Some((lhs_raw, op_plus, rhs_raw)) = split_top_level_assignment(stmt) {
            let lhs = lhs_raw.trim();
            let rhs = rhs_raw.trim();

            if lhs.starts_with('*') {
                if let Some((inner_base, byte_off)) = parse_ida_deref_offset(lhs) {
                    let base_v = self.lower_expr_text(inner_base, bb, env, line);
                    let val_v = self.lower_expr_text(rhs, bb, env, line);
                    self.blocks[bb].insts.push(IrInst::StoreField {
                        base: Some(base_v),
                        owner_hint: inner_base.trim().to_string(),
                        field: format!("off_{byte_off}"),
                        val: val_v,
                        line,
                    });
                    return;
                }
                let mut deref_target = lhs[1..].trim();
                while deref_target.starts_with('(') && deref_target.ends_with(')') && matching_outer_parens(deref_target) {
                    deref_target = deref_target[1..deref_target.len() - 1].trim();
                }
                if is_valid_ident(deref_target) {
                    let val_v = self.lower_expr_text(rhs, bb, env, line);
                    if let Some(targets) = self.ptr_targets.get(deref_target).cloned() {
                        if targets.len() == 1 {
                            let t_var = targets.into_iter().next().unwrap();
                            if self.is_const_val[val_v] {
                                self.known_const_lits.insert(t_var.clone(), normalize_const_atom_lit(rhs));
                            } else {
                                self.known_const_lits.remove(&t_var);
                            }
                            self.bind_var(env, &t_var, val_v);
                            return;
                        } else if !targets.is_empty() {
                            for t_var in targets {
                                if let Some(&prev_v) = env.get(&t_var) {
                                    let mv = self.alloc_val(self.is_const_val[prev_v] && self.is_const_val[val_v]);
                                    self.blocks[bb].insts.push(IrInst::Copy {
                                        dst: mv,
                                        srcs: vec![prev_v, val_v],
                                        add_guard: GUARD_NONE,
                                    });
                                    self.known_const_lits.remove(&t_var);
                                    self.bind_var(env, &t_var, mv);
                                } else {
                                    self.bind_var(env, &t_var, val_v);
                                }
                            }
                            return;
                        }
                    }
                    if let Some(&pidx) = self.param_idx_map.get(deref_target) {
                        self.blocks[bb].insts.push(IrInst::StoreOutParam {
                            param_idx: pidx,
                            val: val_v,
                            line,
                        });
                        return;
                    }
                }
            }

            if let Some((arr_base, idx_key)) = parse_indexed_slot(lhs) {
                if env.contains_key(arr_base) {
                    let base_v = env.get(arr_base).copied();
                    let val_v = self.lower_expr_text(rhs, bb, env, line);
                    self.blocks[bb].insts.push(IrInst::StoreField {
                        base: base_v,
                        owner_hint: arr_base.to_string(),
                        field: format!("idx:{idx_key}"),
                        val: val_v,
                        line,
                    });
                    return;
                }
            }

            if !lhs.contains(' ') && !lhs.contains('\t') && !lhs.contains('(') && (lhs.contains('.') || lhs.contains("->")) {
                let sep = if lhs.rfind("->").unwrap_or(0) > lhs.rfind('.').unwrap_or(0) { "->" } else { "." };
                if let Some((base_s, fld_s)) = lhs.rsplit_once(sep) {
                    let base_trim = base_s.trim();
                    let fld_trim = fld_s.trim();
                    let val_v = self.lower_expr_text(rhs, bb, env, line);
                    let (base_v, owner_hint) = if base_trim == "this" || base_trim.ends_with(".this") {
                        (None, self.class_name.to_string())
                    } else if env.contains_key(base_trim) {
                        let oh = self
                            .local_var_types
                            .get(base_trim)
                            .cloned()
                            .unwrap_or_else(|| base_trim.to_string());
                        (env.get(base_trim).copied(), oh)
                    } else {
                        let bv = self.lower_expr_text(base_trim, bb, env, line);
                        (Some(bv), base_trim.to_string())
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

            if let Some((opt_type, var_name)) = parse_lhs_var_decl(lhs) {
                let had_decl_type = opt_type.is_some();
                let is_32bit_decl = opt_type
                    .as_deref()
                    .map(|ty| matches!(ty, "int" | "uint32_t" | "int32_t" | "_DWORD"))
                    .unwrap_or(false)
                    || lhs.contains("unsigned int")
                    || lhs.contains("uint32_t");
                if let Some(ty) = opt_type {
                    if matches!(ty.as_str(), "var" | "val") && self.is_java {
                        let inf_ty = self.infer_receiver_type_hint(rhs, 0);
                        if !inf_ty.is_empty() {
                            self.local_var_types.insert(var_name.clone(), inf_ty);
                        }
                    } else if !ty.is_empty() {
                        self.local_var_types.insert(var_name.clone(), ty);
                    }
                }
                let mut clean_rhs = rhs;
                while let Some(ac) = strip_leading_c_cast(clean_rhs) {
                    clean_rhs = ac.trim();
                }
                if let Some(addr_var) = clean_rhs.strip_prefix('&').map(str::trim) {
                    if is_valid_ident(addr_var) {
                        let mut ts = BTreeSet::new();
                        ts.insert(addr_var.to_string());
                        self.ptr_targets.insert(var_name.clone(), ts);
                    }
                } else if is_valid_ident(clean_rhs) {
                    if let Some(existing_pts) = self.ptr_targets.get(clean_rhs).cloned() {
                        self.ptr_targets.insert(var_name.clone(), existing_pts);
                    } else {
                        self.ptr_targets.remove(&var_name);
                    }
                } else {
                    self.ptr_targets.remove(&var_name);
                }

                let mut deps: BTreeSet<String> = BTreeSet::new();
                for cap in p.ident_tok.captures_iter(rhs) {
                    let id = &cap[1];
                    if env.contains_key(id) && id != var_name {
                        deps.insert(id.to_string());
                    }
                    if let Some(sub_deps) = self.derived_from_vars.get(id) {
                        for sd in sub_deps {
                            if sd != &var_name {
                                deps.insert(sd.clone());
                            }
                        }
                    }
                }
                if !deps.is_empty() {
                    self.derived_from_vars.insert(var_name.clone(), deps.clone());
                } else {
                    self.derived_from_vars.remove(&var_name);
                }
                let is_canon_path = p.guard_path_call.is_match(rhs)
                    || (rhs.contains(".toAbsolutePath(") && rhs.contains(".normalize("))
                    || (rhs.contains(".normalize(")
                        && deps.iter().any(|d| {
                            self.canonical_path_vars.contains(d) || self.checked_non_abs_vars.contains(d)
                        }));
                if is_canon_path {
                    self.canonical_path_vars.insert(var_name.clone());
                } else {
                    self.canonical_path_vars.remove(&var_name);
                }

                let rhs_v = self.lower_expr_text(rhs, bb, env, line);
                if let Some((base_v, scale, add_off, wraps32)) = self.parse_alloc_size_formula(rhs, is_32bit_decl, env) {
                    self.alloc_formula_by_val.insert(rhs_v, (base_v, scale, add_off, wraps32));
                }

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
                if p.const_literal_only.is_match(rhs) && !op_plus {
                    self.known_const_lits.insert(var_name.clone(), normalize_const_atom_lit(rhs));
                } else {
                    self.known_const_lits.remove(&var_name);
                }
                let was_local_var = self.local_var_types.contains_key(&var_name);
                let is_bare_class_field = self.is_java
                    && !had_decl_type
                    && !self.param_idx_map.contains_key(&var_name)
                    && !was_local_var
                    && self.class_fields.contains_key(&var_name);
                if let Some(rest) = rhs.strip_prefix("new ") {
                    let cname = rest
                        .split(|c: char| !c.is_alphanumeric() && c != '_' && c != '$' && c != '.')
                        .next()
                        .unwrap_or("")
                        .rsplit('.')
                        .next()
                        .unwrap_or("");
                    if !cname.is_empty() {
                        if !is_bare_class_field {
                            self.local_var_types.insert(var_name.clone(), cname.to_string());
                        }
                        self.local_constructed_vars.insert(var_name.clone());
                    }
                }
                if is_bare_class_field {
                    self.blocks[bb].insts.push(IrInst::StoreField {
                        base: None,
                        owner_hint: self.class_name.to_string(),
                        field: var_name.clone(),
                        val: final_v,
                        line,
                    });
                }
                // In C/IDA 64-bit pseudocode, pointers and JNI `jstring`/`jobject` handles are routinely
                // stored in `long long` / `__int64` / `_QWORD` registers (and `T *p` has `*` in `lhs`).
                let is_c_ptr_or_64bit_reg = !self.is_java
                    && (lhs.contains('*')
                        || lhs.contains("long")
                        || lhs.contains("__int64")
                        || lhs.contains("_QWORD")
                        || lhs.contains("ptr"));
                let is_prim_num_ty = !is_c_ptr_or_64bit_reg
                    && self
                        .local_var_types
                        .get(&var_name)
                        .map(|ty| {
                            matches!(
                                ty.as_str(),
                                "int" | "long" | "short" | "byte" | "boolean" | "float" | "double" | "Int" | "Long" | "Short" | "Byte" | "Boolean" | "Float" | "Double" | "uint32_t" | "int32_t" | "_DWORD"
                            )
                        })
                        .unwrap_or(false);
                let bound_v = if is_prim_num_ty && !self.is_const_val[final_v] {
                    let mv = self.alloc_val(false);
                    self.blocks[bb].insts.push(IrInst::MaskTaint {
                        dst: mv,
                        src: final_v,
                        keep_vuln_mask: VULN_MASK_NUMERIC_ONLY,
                        clear_char_mask: CHAR_DANGER_ALL,
                    });
                    mv
                } else {
                    final_v
                };
                if let Some(&f_al) = self.alloc_formula_by_val.get(&final_v) {
                    self.alloc_formula_by_val.insert(bound_v, f_al);
                }
                self.bind_var(env, &var_name, bound_v);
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
        let stripped_comment_buf;
        let mut expr = if raw_expr.contains("//") || raw_expr.contains("/*") {
            stripped_comment_buf = strip_inline_code_comments(raw_expr);
            stripped_comment_buf.trim()
        } else {
            raw_expr.trim()
        };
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
            if let Some(cpp_c) = expr
                .strip_prefix("reinterpret_cast<")
                .or_else(|| expr.strip_prefix("static_cast<"))
                .or_else(|| expr.strip_prefix("const_cast<"))
            {
                if let Some(gt) = cpp_c.find(">(") {
                    if cpp_c.ends_with(')') && matching_outer_parens(&cpp_c[gt + 1..]) {
                        expr = cpp_c[gt + 2..cpp_c.len() - 1].trim();
                        continue;
                    }
                }
            }
            break;
        }

        if expr.is_empty() || p.const_literal_only.is_match(expr) {
            let v = self.alloc_val(true);
            if let Some(slit) = extract_string_lit(expr) {
                self.blocks[bb].insts.push(IrInst::ConstStr { dst: v, lit: slit });
            } else {
                self.blocks[bb].insts.push(IrInst::Const { dst: v });
            }
            return v;
        }

        // Direct variable lookup in current SSA environment
        if let Some(&existing) = env.get(expr) {
            return existing;
        }

        // 0. Java 8+ / Kotlin Lambda (`x -> body`, `(a, b) -> { ... }`, `{ x -> body }`) & Method Reference (`this::fn`, `Cls::fn`, `obj::fn`)
        if self.is_java {
            if let Some((lam_params, lam_body)) = parse_top_level_java_or_kt_lambda(expr) {
                return self.spawn_lambda_closure(lam_params, lam_body, bb, env, line);
            }
            if !expr.contains('(') && !expr.contains(' ') && expr.contains("::") {
                if let Some((lhs_ref, meth_ref)) = expr.rsplit_once("::") {
                    let mr = meth_ref.trim();
                    let lr = lhs_ref.trim();
                    if !lr.is_empty() && is_valid_ident(mr) && mr != "class" {
                        if mr == "new" {
                            let th = self.infer_receiver_type_hint(lr, 0);
                            let dst = self.alloc_val(false);
                            self.blocks[bb].insts.push(IrInst::MakeClosure {
                                dst,
                                target_hint: th,
                                fn_name: "<init>".to_string(),
                                captured: Vec::new(),
                            });
                            return dst;
                        }
                        let mut cap_recv = Vec::new();
                        if let Some(&rv) = env.get(lr) {
                            cap_recv.push((lr.to_string(), rv));
                        }
                        let th = self.infer_receiver_type_hint(lr, 0);
                        let dst = self.alloc_val(false);
                        self.blocks[bb].insts.push(IrInst::MakeClosure {
                            dst,
                            target_hint: th,
                            fn_name: mr.to_string(),
                            captured: cap_recv,
                        });
                        return dst;
                    }
                }
            }
            // Kotlin trailing lambda `executor.execute { sink(cmd) }` or `items.forEach { sink(it) }`
            if expr.ends_with('}') && !expr.starts_with('{') && !expr.starts_with("new ") {
                if let Some(open_b) = find_trailing_brace_open(expr) {
                    let head_part = expr[..open_b].trim();
                    let brace_part = &expr[open_b..];
                    if head_part.ends_with(')') {
                        if let Some((r_opt, c_nm, a_sl)) = parse_top_level_call(head_part) {
                            let combined = if a_sl.trim().is_empty() {
                                match r_opt {
                                    Some(r) => format!("{r}.{c_nm}({brace_part})"),
                                    None => format!("{c_nm}({brace_part})"),
                                }
                            } else {
                                match r_opt {
                                    Some(r) => format!("{r}.{c_nm}({a_sl}, {brace_part})"),
                                    None => format!("{c_nm}({a_sl}, {brace_part})"),
                                }
                            };
                            return self.lower_expr_text(&combined, bb, env, line);
                        }
                    } else {
                        let tail_id = head_part.rsplit('.').next().unwrap_or(head_part).trim();
                        if is_valid_ident(tail_id)
                            && !matches!(
                                tail_id,
                                "if" | "else" | "try" | "catch" | "finally" | "while" | "for" | "do" | "switch" | "when"
                            )
                        {
                            let rewritten = format!("{head_part}({brace_part})");
                            return self.lower_expr_text(&rewritten, bb, env, line);
                        }
                    }
                }
            }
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

        // 1b. Non-JNI indirect function-pointer / struct-vtable call in C/IDA:
        //     `(*fp)(a1)` or `(*(__int64 (__fastcall **)(const char *))(ops + 16))(a1)`
        if !self.is_java {
            if let Some((callee_expr, args_raw)) = parse_indirect_c_call(expr) {
                let ic_vid = self.lower_expr_text(&callee_expr, bb, env, line);
                let arg_strs = split_top_level_args(args_raw);
                let mut arg_vids = Vec::with_capacity(arg_strs.len());
                let mut out_writes = Vec::new();
                for (i, a) in arg_strs.iter().enumerate() {
                    let at = a.trim();
                    if let Some(ov_name) = at.strip_prefix('&').map(str::trim).filter(|s| is_valid_ident(s)) {
                        let prev_v = env.get(ov_name).copied();
                        let av = prev_v.unwrap_or_else(|| {
                            let z = self.alloc_val(true);
                            self.blocks[bb].insts.push(IrInst::Const { dst: z });
                            z
                        });
                        arg_vids.push(av);
                        let new_out = self.alloc_val(false);
                        out_writes.push((i, new_out, prev_v));
                    } else {
                        arg_vids.push(self.lower_expr_text(at, bb, env, line));
                    }
                }
                let dst = self.alloc_val(false);
                self.blocks[bb].insts.push(IrInst::Call {
                    dst: Some(dst),
                    receiver: None,
                    receiver_type_hint: String::new(),
                    callee_name: "<indirect>".to_string(),
                    indirect_callee: Some(ic_vid),
                    args: arg_vids,
                    out_writes: out_writes.clone(),
                    line,
                    is_constructor: false,
                });
                for (i, new_out, _) in out_writes {
                    if let Some(ov_name) = arg_strs[i].trim().strip_prefix('&').map(str::trim) {
                        self.known_const_lits.remove(ov_name);
                        self.bind_var(env, ov_name, new_out);
                    }
                }
                return dst;
            }
        }

        // 2. Recursive IDA pointer-offset load (`*(_QWORD *)(a1 + 24)` or nested `*(_QWORD *)(*(_QWORD *)(a1 + 24) + 16)`)
        //    and SVF local pointer dereference load (`*p`)
        if expr.starts_with('*') {
            if let Some((inner_base, byte_off)) = parse_ida_deref_offset(expr) {
                let base_v = self.lower_expr_text(inner_base, bb, env, line);
                let dst = self.alloc_val(false);
                self.blocks[bb].insts.push(IrInst::LoadField {
                    dst,
                    base: Some(base_v),
                    owner_hint: inner_base.trim().to_string(),
                    field: format!("off_{byte_off}"),
                });
                return dst;
            }
            let mut deref_t = expr[1..].trim();
            while deref_t.starts_with('(') && deref_t.ends_with(')') && matching_outer_parens(deref_t) {
                deref_t = deref_t[1..deref_t.len() - 1].trim();
            }
            if is_valid_ident(deref_t) {
                if let Some(targets) = self.ptr_targets.get(deref_t).cloned() {
                    let srcs: Vec<ValueId> = targets.iter().filter_map(|t| env.get(t).copied()).collect();
                    if srcs.len() == 1 {
                        return srcs[0];
                    } else if !srcs.is_empty() {
                        let all_c = srcs.iter().all(|&v| self.is_const_val[v]);
                        let dst = self.alloc_val(all_c);
                        self.blocks[bb].insts.push(IrInst::Copy {
                            dst,
                            srcs,
                            add_guard: GUARD_NONE,
                        });
                        return dst;
                    }
                }
            }
        }

        // 2b. Ternary expression `cond ? then_e : else_e`
        if let Some((c_part, t_part, f_part)) = split_top_level_ternary(expr) {
            let cond_guards = self.extract_cond_guards(c_part, env);
            let mut tv = self.lower_expr_text(t_part, bb, env, line);
            let mut fv = self.lower_expr_text(f_part, bb, env, line);
            for (vname, gt, gf) in cond_guards {
                if gt != GUARD_NONE && t_part.trim() == vname {
                    let rv = self.alloc_val(self.is_const_val[tv]);
                    self.blocks[bb].insts.push(IrInst::RefineGuard {
                        dst: rv,
                        src: tv,
                        add_guard: gt,
                        clamp_lo: None,
                        clamp_hi: None,
                    });
                    tv = rv;
                }
                if gf != GUARD_NONE && f_part.trim() == vname {
                    let rv = self.alloc_val(self.is_const_val[fv]);
                    self.blocks[bb].insts.push(IrInst::RefineGuard {
                        dst: rv,
                        src: fv,
                        add_guard: gf,
                        clamp_lo: None,
                        clamp_hi: None,
                    });
                    fv = rv;
                }
            }
            let dst = self.alloc_val(self.is_const_val[tv] && self.is_const_val[fv]);
            self.blocks[bb].insts.push(IrInst::Copy {
                dst,
                srcs: vec![tv, fv],
                add_guard: GUARD_NONE,
            });
            return dst;
        }

        // 3. Object & Fixed-Array creation `new Cls(arg0, arg1)` or `new byte[64]` / `new String[4]`
        if let Some(rest) = expr.strip_prefix("new ") {
            if !rest.contains('(') && rest.contains('[') && rest.ends_with(']') {
                if let Some((ty_part, sz_part)) = rest.split_once('[') {
                    let sz_inner = sz_part.trim_end_matches(']').trim();
                    let cap_opt = parse_int_any(sz_inner).map(|n| (n * ida_type_stride(ty_part.trim())) as u64);
                    let dst = self.alloc_val(false);
                    self.blocks[bb].insts.push(IrInst::FixedBuffer {
                        dst,
                        cap_bytes: cap_opt,
                    });
                    return dst;
                }
            }
            if let Some(lp) = rest.find('(') {
                let mut match_rp: Option<usize> = None;
                let mut d_p = 0i32;
                let mut in_q = 0u8;
                let rbytes = rest.as_bytes();
                let mut idx_b = lp;
                while idx_b < rbytes.len() {
                    let ch_b = rbytes[idx_b];
                    if in_q != 0 {
                        if ch_b == b'\\' {
                            idx_b += 2;
                            continue;
                        }
                        if ch_b == in_q {
                            in_q = 0;
                        }
                    } else {
                        match ch_b {
                            b'"' | b'\'' => in_q = ch_b,
                            b'(' => d_p += 1,
                            b')' => {
                                d_p -= 1;
                                if d_p == 0 {
                                    match_rp = Some(idx_b);
                                    break;
                                }
                            }
                            _ => {}
                        }
                    }
                    idx_b += 1;
                }
                if let Some(rp) = match_rp {
                    let after_ctor = rest[rp + 1..].trim();
                    let is_thread_start = rest[..lp].trim().ends_with("Thread") && (after_ctor.is_empty() || after_ctor == ".start()");
                    if rp >= lp && (after_ctor.is_empty() || is_thread_start) {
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
                            let is_shell_cmd = arg_strs
                                .first()
                                .and_then(|s| extract_string_lit(s))
                                .map(|lit| {
                                    let b = lit
                                        .rsplit('/')
                                        .next()
                                        .unwrap_or(&lit)
                                        .rsplit('\\')
                                        .next()
                                        .unwrap_or(&lit)
                                        .to_ascii_lowercase();
                                    matches!(
                                        b.as_str(),
                                        "sh" | "bash" | "zsh" | "dash" | "ksh" | "ash" | "cmd" | "cmd.exe" | "powershell" | "powershell.exe" | "pwsh" | "su"
                                    )
                                })
                                .unwrap_or(false);
                            if arg_vids.len() >= 2 && !is_shell_cmd {
                                self.blocks[bb].insts.push(IrInst::DirectSink {
                                    kind: SinkKind::CommandExec,
                                    tainted_val: arg_vids[0],
                                    dst_buf: None,
                                    line,
                                    sink_api: "new ProcessBuilder".to_string(),
                                });
                            } else {
                                for &av in &arg_vids {
                                    self.blocks[bb].insts.push(IrInst::DirectSink {
                                        kind: SinkKind::CommandExec,
                                        tainted_val: av,
                                        dst_buf: None,
                                        line,
                                        sink_api: "new ProcessBuilder".to_string(),
                                    });
                                }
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
                            indirect_callee: None,
                            args: arg_vids.clone(),
                            out_writes: Vec::new(),
                            line,
                            is_constructor: true,
                        });
                        if short_cls == "Thread" && !arg_vids.is_empty() {
                            let td = self.alloc_val(false);
                            self.blocks[bb].insts.push(IrInst::Call {
                                dst: Some(td),
                                receiver: None,
                                receiver_type_hint: "Thread".to_string(),
                                callee_name: "execute".to_string(),
                                indirect_callee: None,
                                args: arg_vids,
                                out_writes: Vec::new(),
                                line,
                                is_constructor: false,
                            });
                            return td;
                        }
                        if short_cls == "Intent" {
                            let target_cls = arg_strs
                                .iter()
                                .find_map(|a| extract_explicit_class_target(a))
                                .unwrap_or_default();
                            let comp_locked = !target_cls.is_empty();
                            let data_uri_val = if !comp_locked && arg_vids.len() == 2 && !self.is_const_val[arg_vids[1]] {
                                Some(arg_vids[1])
                            } else {
                                None
                            };
                            let cp = self.alloc_val(!arg_vids.is_empty() && arg_vids.iter().all(|&v| self.is_const_val[v]));
                            self.blocks[bb].insts.push(IrInst::IntentInit {
                                dst: cp,
                                srcs: arg_vids,
                                component_locked: comp_locked,
                                target_cls,
                                data_uri_val,
                            });
                            return cp;
                        }
                        if !arg_vids.is_empty() && matches!(short_cls, "StringBuilder" | "ObjectInputStream") {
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

        // 4. Top-level string/arithmetic concatenation `a + b`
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

        // 5. Function / Method Invocation
        if let Some((recv_opt, callee_name, args_slice)) = parse_top_level_call(expr) {
            let arg_strs = split_top_level_args(args_slice);
            let mut arg_vids = Vec::with_capacity(arg_strs.len());
            let mut out_writes: Vec<(usize, ValueId, Option<ValueId>)> = Vec::new();
            for (i, a) in arg_strs.iter().enumerate() {
                let at = a.trim();
                if !self.is_java {
                    if let Some(ov_name) = at.strip_prefix('&').map(str::trim).filter(|s| is_valid_ident(s)) {
                        let prev_v = env.get(ov_name).copied();
                        let av = prev_v.unwrap_or_else(|| {
                            let z = self.alloc_val(true);
                            self.blocks[bb].insts.push(IrInst::Const { dst: z });
                            z
                        });
                        arg_vids.push(av);
                        let new_out = self.alloc_val(false);
                        out_writes.push((i, new_out, prev_v));
                        continue;
                    }
                }
                arg_vids.push(self.lower_expr_text(at, bb, env, line));
            }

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

            let recv_is_local_carrier = recv_opt
                .as_deref()
                .map(|r| self.local_constructed_vars.contains(r.trim()))
                .unwrap_or(false);
            if matches!(callee_name.as_str(), "get" | "getOrDefault" | "getString" | "optString")
                || (recv_is_local_carrier && matches!(callee_name.as_str(), "getStringExtra" | "getIntExtra" | "getLongExtra"))
            {
                if let (Some(r_str), Some(k_lit)) = (recv_opt.as_deref(), arg_strs.first().and_then(|s| extract_string_lit(s))) {
                    let rv = self.lower_expr_text(r_str, bb, env, line);
                    let dst = self.alloc_val(false);
                    self.blocks[bb].insts.push(IrInst::LoadField {
                        dst,
                        base: Some(rv),
                        owner_hint: r_str.trim().to_string(),
                        field: format!("key:{k_lit}"),
                    });
                    return dst;
                }
            }

            if matches!(
                callee_name.as_str(),
                "getStringExtra"
                    | "getIntExtra"
                    | "getLongExtra"
                    | "getShortExtra"
                    | "getByteExtra"
                    | "getBooleanExtra"
                    | "getFloatExtra"
                    | "getDoubleExtra"
                    | "getCharSequenceExtra"
                    | "getParcelableExtra"
                    | "getSerializableExtra"
                    | "getByteArrayExtra"
                    | "getStringArrayExtra"
            ) && !recv_is_local_carrier
            {
                let raw_k = arg_strs.first().map(|s| s.trim().to_string()).unwrap_or_default();
                let dst = self.alloc_val(false);
                self.blocks[bb].insts.push(IrInst::IntentExtraSource {
                    dst,
                    raw_key: raw_k,
                    label: callee_name.clone(),
                    line,
                });
                return dst;
            }
            if matches!(callee_name.as_str(), "getData" | "getDataString") && self.is_java {
                let dst = self.alloc_val(false);
                self.blocks[bb].insts.push(IrInst::IntentExtraSource {
                    dst,
                    raw_key: "__DATA_URI__".to_string(),
                    label: callee_name.clone(),
                    line,
                });
                return dst;
            }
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

            if matches!(callee_name.as_str(), "malloc" | "alloca" | "valloc" | "kmalloc" | "kzalloc" | "vmalloc") {
                if let Some(&sz_v) = arg_vids.first() {
                    let (base_sz_v, mul_scale, add_offset, wraps_32bit) = if let Some(arg0_s) = arg_strs.first() {
                        if let Some(f) = self.parse_alloc_size_formula(arg0_s, false, env) {
                            f
                        } else if let Some(&f2) = self.alloc_formula_by_val.get(&sz_v) {
                            f2
                        } else {
                            (sz_v, 1, 0, false)
                        }
                    } else {
                        (sz_v, 1, 0, false)
                    };
                    let dst = self.alloc_val(false);
                    self.blocks[bb].insts.push(IrInst::AllocDynamic {
                        dst,
                        size_val: base_sz_v,
                        mul_scale,
                        add_offset,
                        wraps_32bit,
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
                    mul_scale: 1,
                    add_offset: 0,
                    wraps_32bit: false,
                });
                return dst;
            }

            let recv_vid = recv_opt.as_deref().map(|r| self.lower_expr_text(r, bb, env, line));
            self.emit_direct_sink_if_applicable(&callee_name, recv_vid, &arg_vids, bb, line);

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
            // Third-party root shell library sink (`com.topjohnwu.superuser.Shell.su(cmd)` / `Shell.sh(cmd)` / `Shell.cmd(cmd)`)
            if self.is_java
                && matches!(callee_name.as_str(), "su" | "sh" | "cmd")
                && recv_opt
                    .as_deref()
                    .map(|r| r.trim() == "Shell" || r.trim().ends_with(".Shell"))
                    .unwrap_or(false)
            {
                if let Some(&v0) = arg_vids.first() {
                    self.blocks[bb].insts.push(IrInst::DirectSink {
                        kind: SinkKind::CommandExec,
                        tainted_val: v0,
                        dst_buf: None,
                        line,
                        sink_api: format!("Shell.{callee_name}"),
                    });
                }
                return self.alloc_val(false);
            }
            if self.is_java && recv_opt.is_none() && callee_name == "Intent" {
                let target_cls = arg_strs
                    .iter()
                    .find_map(|a| extract_explicit_class_target(a))
                    .unwrap_or_default();
                let comp_locked = !target_cls.is_empty();
                let data_uri_val = if !comp_locked && arg_vids.len() == 2 && !self.is_const_val[arg_vids[1]] {
                    Some(arg_vids[1])
                } else {
                    None
                };
                let dst = self.alloc_val(!arg_vids.is_empty() && arg_vids.iter().all(|&v| self.is_const_val[v]));
                self.blocks[bb].insts.push(IrInst::IntentInit {
                    dst,
                    srcs: arg_vids,
                    component_locked: comp_locked,
                    target_cls,
                    data_uri_val,
                });
                return dst;
            }

            let is_strict_num_coerce = matches!(
                callee_name.as_str(),
                "parseInt" | "parseLong" | "parseShort" | "parseByte" | "parseDouble" | "parseFloat"
            ) && recv_opt
                .as_deref()
                .map(|r| matches!(r.trim(), "Integer" | "Long" | "Short" | "Byte" | "Double" | "Float"))
                .unwrap_or(false)
                || (callee_name == "fromString" && recv_opt.as_deref().map(|r| r.trim().ends_with("UUID")).unwrap_or(false))
                || (matches!(callee_name.as_str(), "toInt" | "toLong") && self.is_java && arg_vids.is_empty() && recv_vid.is_some());
            if is_strict_num_coerce {
                let target_src_opt = arg_vids.first().copied().or(recv_vid);
                let target_var_opt = if !arg_strs.is_empty() {
                    Some(arg_strs[0].trim())
                } else {
                    recv_opt.as_deref().map(str::trim)
                };
                if let Some(sv) = target_src_opt {
                    self.has_throw_exit = true;
                    let keep_vm = if callee_name == "fromString" { 0 } else { VULN_MASK_NUMERIC_ONLY };
                    let dst = self.alloc_val(self.is_const_val[sv]);
                    self.blocks[bb].insts.push(IrInst::MaskTaint {
                        dst,
                        src: sv,
                        keep_vuln_mask: keep_vm,
                        clear_char_mask: CHAR_DANGER_ALL,
                    });
                    if let Some(vname) = target_var_opt {
                        if let Some(&orig_v) = env.get(vname) {
                            let dom_v = self.alloc_val(self.is_const_val[orig_v]);
                            self.blocks[bb].insts.push(IrInst::MaskTaint {
                                dst: dom_v,
                                src: orig_v,
                                keep_vuln_mask: keep_vm,
                                clear_char_mask: CHAR_DANGER_ALL,
                            });
                            env.insert(vname.to_string(), dom_v);
                        }
                    }
                    return dst;
                }
            }

            if matches!(callee_name.as_str(), "atoi" | "atol" | "atoll" | "strtol" | "strtoul" | "strtoll" | "parseBoolean") {
                if let Some(&sv) = arg_vids.first() {
                    let dst = self.alloc_val(self.is_const_val[sv]);
                    self.blocks[bb].insts.push(IrInst::MaskTaint {
                        dst,
                        src: sv,
                        keep_vuln_mask: VULN_MASK_NUMERIC_ONLY,
                        clear_char_mask: CHAR_DANGER_ALL,
                    });
                    return dst;
                }
            }

            if (callee_name == "encode"
                && recv_opt
                    .as_deref()
                    .map(|r| matches!(r.trim(), "URLEncoder" | "Uri" | "android.net.Uri" | "java.net.URLEncoder"))
                    .unwrap_or(false))
                || callee_name == "encodeURIComponent"
            {
                if let Some(&sv) = arg_vids.first() {
                    let dst = self.alloc_val(self.is_const_val[sv]);
                    self.blocks[bb].insts.push(IrInst::MaskTaint {
                        dst,
                        src: sv,
                        keep_vuln_mask: VULN_MASK_ALL & !SinkKind::PathFileIo.vuln_bit() & !SinkKind::WebViewLoad.vuln_bit(),
                        clear_char_mask: CHAR_DANGER_PATH_SEP | CHAR_DANGER_URL_SCHEME_HOST | CHAR_DANGER_HTML_JS | CHAR_DANGER_SHELL_META | CHAR_DANGER_SQL_QUOTE,
                    });
                    return dst;
                }
            }
            if matches!(callee_name.as_str(), "md5Hex" | "sha1Hex" | "sha256Hex" | "sha512Hex" | "encodeHexString" | "nameUUIDFromBytes") {
                if let Some(&sv) = arg_vids.first() {
                    let dst = self.alloc_val(self.is_const_val[sv]);
                    self.blocks[bb].insts.push(IrInst::MaskTaint {
                        dst,
                        src: sv,
                        keep_vuln_mask: 0,
                        clear_char_mask: CHAR_DANGER_ALL,
                    });
                    return dst;
                }
            }
            if matches!(callee_name.as_str(), "escapeHtml" | "escapeHtml4" | "escapeHtml3" | "htmlEncode")
                || (callee_name == "clean" && recv_opt.as_deref().map(|r| r.trim().ends_with("Jsoup")).unwrap_or(false))
            {
                if let Some(&sv) = arg_vids.first() {
                    let dst = self.alloc_val(self.is_const_val[sv]);
                    self.blocks[bb].insts.push(IrInst::MaskTaint {
                        dst,
                        src: sv,
                        keep_vuln_mask: VULN_MASK_ALL,
                        clear_char_mask: CHAR_DANGER_HTML_JS,
                    });
                    return dst;
                }
            }
            if matches!(callee_name.as_str(), "sqlEscapeString" | "escapeSql") {
                if let Some(&sv) = arg_vids.first() {
                    let dst = self.alloc_val(self.is_const_val[sv]);
                    self.blocks[bb].insts.push(IrInst::MaskTaint {
                        dst,
                        src: sv,
                        keep_vuln_mask: VULN_MASK_ALL & !SinkKind::SqlRaw.vuln_bit(),
                        clear_char_mask: CHAR_DANGER_SQL_QUOTE,
                    });
                    return dst;
                }
            }
            if callee_name == "getName"
                && recv_opt.as_deref().map(|r| r.trim().ends_with("FilenameUtils")).unwrap_or(false)
            {
                if let Some(&sv) = arg_vids.first() {
                    let dst = self.alloc_val(self.is_const_val[sv]);
                    self.blocks[bb].insts.push(IrInst::MaskTaint {
                        dst,
                        src: sv,
                        keep_vuln_mask: VULN_MASK_ALL & !SinkKind::PathFileIo.vuln_bit(),
                        clear_char_mask: CHAR_DANGER_PATH_SEP,
                    });
                    return dst;
                }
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

            if self.is_java
                && recv_vid.is_some()
                && matches!(
                    callee_name.as_str(),
                    "setClass" | "setClassName" | "setComponent" | "setPackage" | "addFlags" | "setFlags" | "setType"
                )
            {
                let r_v = recv_vid.unwrap();
                let set_locked = match callee_name.as_str() {
                    "setClass" => Some(arg_strs.get(1).map(|s| s.trim().ends_with(".class") || s.trim().ends_with("::class.java")).unwrap_or(false)),
                    "setClassName" => Some(arg_vids.iter().all(|&v| self.is_const_val[v])),
                    "setComponent" | "setPackage" => Some(arg_vids.iter().all(|&v| self.is_const_val[v])),
                    _ => None,
                };
                let add_uri_grant = matches!(callee_name.as_str(), "addFlags" | "setFlags")
                    && (arg_strs.iter().any(|s| s.contains("FLAG_GRANT_"))
                        || arg_vids.iter().any(|&v| !self.is_const_val[v]));
                let set_target_cls = match callee_name.as_str() {
                    "setClass" => arg_strs.get(1).and_then(|s| extract_explicit_class_target(s)),
                    "setClassName" if arg_vids.iter().all(|&v| self.is_const_val[v]) => arg_strs
                        .get(1)
                        .and_then(|s| extract_string_lit(s))
                        .map(|lit| lit.rsplit('.').next().unwrap_or(&lit).to_string()),
                    "setClassName" | "setComponent" => Some(String::new()),
                    _ => None,
                };
                let all_args_const = arg_vids.iter().all(|&v| self.is_const_val[v]);
                let comp_taint_v = if set_locked == Some(false) {
                    arg_vids.iter().copied().find(|&v| !self.is_const_val[v])
                } else {
                    None
                };
                let dst = self.alloc_val(self.is_const_val[r_v] && all_args_const);
                self.blocks[bb].insts.push(IrInst::IntentMutate {
                    dst,
                    base: r_v,
                    extra_key: None,
                    extra_val: comp_taint_v,
                    set_locked,
                    set_target_cls,
                    add_uri_grant,
                });
                if let Some(r_str) = recv_opt.as_deref() {
                    let rt = r_str.trim();
                    if env.contains_key(rt) {
                        self.bind_var(env, rt, dst);
                    }
                }
                return dst;
            }

            if matches!(callee_name.as_str(), "put" | "putString" | "putCharSequence" | "putInt" | "putLong" | "putExtra")
                && arg_vids.len() >= 2
            {
                if let (Some(r_v), Some(r_str)) = (recv_vid, recv_opt.as_deref()) {
                    if let Some(k_lit) = arg_strs.first().and_then(|s| extract_string_lit(s)) {
                        self.blocks[bb].insts.push(IrInst::StoreField {
                            base: Some(r_v),
                            owner_hint: r_str.trim().to_string(),
                            field: format!("key:{k_lit}"),
                            val: arg_vids[1],
                            line,
                        });
                    }
                    let r_ty = self.local_var_types.get(r_str.trim()).map(|s| s.as_str()).unwrap_or("");
                    if callee_name == "putExtra" || r_ty == "Intent" {
                        let raw_ek = arg_strs.first().map(|s| s.trim().to_string());
                        let dst = self.alloc_val(self.is_const_val[r_v] && self.is_const_val[arg_vids[1]]);
                        self.blocks[bb].insts.push(IrInst::IntentMutate {
                            dst,
                            base: r_v,
                            extra_key: raw_ek,
                            extra_val: Some(arg_vids[1]),
                            set_locked: None,
                            set_target_cls: None,
                            add_uri_grant: false,
                        });
                        if env.contains_key(r_str.trim()) {
                            self.bind_var(env, r_str.trim(), dst);
                        }
                        return dst;
                    }
                    return r_v;
                }
            }

            if self.is_java && matches!(callee_name.as_str(), "setData" | "setDataAndType") && recv_vid.is_some() && !arg_vids.is_empty() {
                let r_v = recv_vid.unwrap();
                let dst = self.alloc_val(self.is_const_val[r_v] && self.is_const_val[arg_vids[0]]);
                self.blocks[bb].insts.push(IrInst::IntentMutate {
                    dst,
                    base: r_v,
                    extra_key: Some("__DATA_URI__".to_string()),
                    extra_val: Some(arg_vids[0]),
                    set_locked: None,
                    set_target_cls: None,
                    add_uri_grant: false,
                });
                if let Some(rname) = recv_opt.as_deref() {
                    let rt = rname.trim();
                    if env.contains_key(rt) {
                        self.bind_var(env, rt, dst);
                    }
                }
                return dst;
            }
            if matches!(
                callee_name.as_str(),
                "append" | "putExtra" | "setData" | "replace" | "substring" | "trim"
                    | "toString" | "parse" | "toUri" | "decode" | "encodeToString"
                    | "fromJson" | "optString" | "getAsString" | "valueOf"
                    | "resolve" | "resolveSibling" | "toAbsolutePath" | "normalize"
                    | "toPath" | "toFile" | "getAbsolutePath" | "getAbsoluteFile"
                    | "getParentFile" | "getName"
                    | "LODWORD" | "HIDWORD" | "LOWORD" | "LOBYTE" | "COERCE_UNSIGNED_INT64"
            ) {
                let mut srcs = arg_vids.clone();
                if callee_name != "valueOf" {
                    if let Some(rv) = recv_vid {
                        srcs.push(rv);
                    }
                }
                let all_c = !srcs.is_empty() && srcs.iter().all(|&v| self.is_const_val[v]);
                let dst = self.alloc_val(all_c);
                self.blocks[bb].insts.push(IrInst::Copy {
                    dst,
                    srcs,
                    add_guard: GUARD_NONE,
                });
                if callee_name == "LODWORD" {
                    if let Some(a0) = arg_strs.first() {
                        if let Some(f) = self.parse_alloc_size_formula(a0, true, env) {
                            self.alloc_formula_by_val.insert(dst, f);
                        }
                    }
                }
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

            let mut indirect_callee = None;
            if !self.is_java {
                if recv_opt.is_none() {
                    if let Some(&fp_v) = env.get(&callee_name) {
                        indirect_callee = Some(fp_v);
                    }
                } else if let Some(rv) = recv_vid {
                    let fp_v = self.alloc_val(false);
                    self.blocks[bb].insts.push(IrInst::LoadField {
                        dst: fp_v,
                        base: Some(rv),
                        owner_hint: recv_opt.as_deref().unwrap_or("").trim().to_string(),
                        field: callee_name.clone(),
                    });
                    indirect_callee = Some(fp_v);
                }
            }
            let recv_type_hint = recv_opt
                .as_deref()
                .map(|r| {
                    if self.is_java {
                        self.infer_receiver_type_hint(r, 0)
                    } else {
                        let rt = r.trim();
                        if rt == "this" || rt.ends_with(".this") {
                            self.class_name.to_string()
                        } else {
                            self.local_var_types
                                .get(rt)
                                .cloned()
                                .unwrap_or_else(|| rt.rsplit('.').next().unwrap_or(rt).to_string())
                        }
                    }
                })
                .unwrap_or_else(|| self.class_name.to_string());
            let dst = self.alloc_val(false);
            self.blocks[bb].insts.push(IrInst::Call {
                dst: Some(dst),
                receiver: recv_vid,
                receiver_type_hint: recv_type_hint,
                callee_name,
                indirect_callee,
                args: arg_vids,
                out_writes: out_writes.clone(),
                line,
                is_constructor: false,
            });
            for (i, new_out, _) in out_writes {
                if let Some(ov_name) = arg_strs[i].trim().strip_prefix('&').map(str::trim) {
                    self.known_const_lits.remove(ov_name);
                    self.bind_var(env, ov_name, new_out);
                }
            }
            return dst;
        }

        // 5h. Array / indexed slot read (`arr[0]`)
        if let Some((arr_base, idx_key)) = parse_indexed_slot(expr) {
            if let Some(&bv) = env.get(arr_base) {
                let dst = self.alloc_val(false);
                self.blocks[bb].insts.push(IrInst::LoadField {
                    dst,
                    base: Some(bv),
                    owner_hint: arr_base.to_string(),
                    field: format!("idx:{idx_key}"),
                });
                return dst;
            }
        }

        // 6. Field / member access (`this.f1445b`, `obj.field`, `a.b.c`, `ptr->field`, Kotlin `intent.data`)
        if !expr.contains('(') && (expr.contains('.') || expr.contains("->")) {
            let sep = if expr.rfind("->").unwrap_or(0) > expr.rfind('.').unwrap_or(0) { "->" } else { "." };
            if let Some((base_s, fld_s)) = expr.rsplit_once(sep) {
                let b_trim = base_s.trim().trim_end_matches('?');
                let f_trim = fld_s.trim();
                if matches!(b_trim, "intent" | "getIntent()") && matches!(f_trim, "data" | "dataString" | "extras") {
                    let dst = self.alloc_val(false);
                    self.blocks[bb].insts.push(IrInst::IntentExtraSource {
                        dst,
                        raw_key: "__DATA_URI__".to_string(),
                        label: format!("intent.{f_trim}"),
                        line,
                    });
                    return dst;
                }
                let dst = self.alloc_val(false);
                let (base_v, owner_hint) = if b_trim == "this" || b_trim.ends_with(".this") {
                    (None, self.class_name.to_string())
                } else if env.contains_key(b_trim) {
                    let oh = self
                        .local_var_types
                        .get(b_trim)
                        .cloned()
                        .unwrap_or_else(|| b_trim.to_string());
                    (env.get(b_trim).copied(), oh)
                } else {
                    let bv = self.lower_expr_text(b_trim, bb, env, line);
                    (Some(bv), b_trim.to_string())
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

        if is_valid_ident(expr) && !env.contains_key(expr) {
            if self.is_java && !self.class_name.is_empty() {
                let dst = self.alloc_val(false);
                self.blocks[bb].insts.push(IrInst::LoadField {
                    dst,
                    base: None,
                    owner_hint: self.class_name.to_string(),
                    field: expr.to_string(),
                });
                return dst;
            } else if !self.is_java {
                let dst = self.alloc_val(false);
                self.blocks[bb].insts.push(IrInst::FuncRef {
                    dst,
                    fn_name: expr.to_string(),
                });
                return dst;
            }
        }

        // Kotlin interpolated string template `"cp -r \"${RootHelper.getCommandLineString(source)}\""`: lower inner `${...}` calls!
        if self.is_java && expr.starts_with('"') && expr.contains("${") {
            let mut interp_vids = Vec::new();
            let mut scan_s = expr;
            while let Some(ds_pos) = scan_s.find("${") {
                if let Some(close_b) = find_matching_brace(&scan_s[ds_pos + 1..], 0) {
                    let inner_e = &scan_s[ds_pos + 2..ds_pos + 1 + close_b];
                    let iv = self.lower_expr_text(inner_e, bb, env, line);
                    if !interp_vids.contains(&iv) {
                        interp_vids.push(iv);
                    }
                    scan_s = &scan_s[ds_pos + 2 + close_b..];
                } else {
                    break;
                }
            }
            if !interp_vids.is_empty() {
                let all_c = interp_vids.iter().all(|&v| self.is_const_val[v]);
                let dst = self.alloc_val(all_c);
                self.blocks[bb].insts.push(IrInst::Copy {
                    dst,
                    srcs: interp_vids,
                    add_guard: GUARD_NONE,
                });
                return dst;
            }
        }

        // Fallback: aggregate referenced SSA variables in complex expression (e.g. `buf[i]`, `(a & 0xFF)`, Kotlin string template `"$x"`)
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
                    let old_buf_v = env.get(btrim).copied().or_else(|| arg_vids.get(buf_idx).copied());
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
            // Reverse C/C++ -> Java JNI Upcall class/method resolution & invocation!
            "FindClass" => {
                let dst = self.alloc_val(true);
                self.blocks[bb].insts.push(IrInst::Const { dst });
                if let Some(cls_lit) = arg_strs.get(base_idx).and_then(|s| extract_string_lit(s)) {
                    self.jni_class_by_val.insert(dst, cls_lit.replace('/', "."));
                }
                return dst;
            }
            "GetMethodID" | "GetStaticMethodID" => {
                let dst = self.alloc_val(true);
                self.blocks[bb].insts.push(IrInst::Const { dst });
                let cls_fq = arg_vids
                    .get(base_idx)
                    .and_then(|cv| self.jni_class_by_val.get(cv).cloned())
                    .unwrap_or_default();
                if let Some(m_lit) = arg_strs.get(base_idx + 1).and_then(|s| extract_string_lit(s)) {
                    self.jni_mid_by_val.insert(dst, (cls_fq, m_lit));
                }
                return dst;
            }
            "CallVoidMethod"
            | "CallObjectMethod"
            | "CallBooleanMethod"
            | "CallIntMethod"
            | "CallLongMethod"
            | "CallStaticVoidMethod"
            | "CallStaticObjectMethod"
            | "CallStaticBooleanMethod"
            | "CallStaticIntMethod"
            | "CallStaticLongMethod" => {
                if let Some(&mid_v) = arg_vids.get(base_idx + 1) {
                    if let Some((jcls, jmeth)) = self.jni_mid_by_val.get(&mid_v).cloned() {
                        let up_args: Vec<ValueId> = arg_vids.iter().skip(base_idx + 2).copied().collect();
                        let dst = self.alloc_val(false);
                        self.blocks[bb].insts.push(IrInst::Call {
                            dst: Some(dst),
                            receiver: None,
                            receiver_type_hint: format!("__JNI_UPCALL__:{jcls}"),
                            callee_name: jmeth,
                            indirect_callee: None,
                            args: up_args,
                            out_writes: Vec::new(),
                            line,
                            is_constructor: false,
                        });
                        return dst;
                    }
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
            "startActivity" | "startActivityForResult" | "startService" | "startForegroundService" | "sendBroadcast" => {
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

fn find_trailing_brace_open(expr: &str) -> Option<usize> {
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

fn parse_lambda_param_list(lhs: &str) -> Option<Vec<(String, String)>> {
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

fn parse_top_level_java_or_kt_lambda(expr: &str) -> Option<(Vec<(String, String)>, &str)> {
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

fn normalize_const_atom_lit(raw: &str) -> String {
    let t = raw.trim().trim_matches('"').trim_matches('\'');
    if let Some(n) = parse_int_any(t) {
        return n.to_string();
    }
    t.to_string()
}

fn extract_string_lit(raw: &str) -> Option<String> {
    let t = raw.trim();
    if t.len() >= 2 && t.starts_with('"') && t.ends_with('"') && !t[1..t.len() - 1].contains('"') {
        Some(t[1..t.len() - 1].to_string())
    } else {
        None
    }
}

fn extract_switch_case_literal(arm_txt: &str) -> Option<String> {
    let rest = arm_txt.strip_prefix("case ")?.trim();
    let end_idx = rest.find(|c| matches!(c, ':' | '-'))?;
    let lit = rest[..end_idx].trim();
    if lit.is_empty() || lit.contains(',') {
        return None;
    }
    Some(normalize_const_atom_lit(lit))
}

fn parse_indexed_slot(s: &str) -> Option<(&str, String)> {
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

fn parse_ida_deref_offset(s: &str) -> Option<(&str, usize)> {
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

fn split_top_level_ternary(expr: &str) -> Option<(&str, &str, &str)> {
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

fn parse_indirect_c_call(expr: &str) -> Option<(String, &str)> {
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

// ============================================================================
// 8. Per-File AST / Fallback Function Lowering (`Java`, `Kotlin`, `C/C++/IDA`)
// ============================================================================

#[derive(Clone, Debug, Default)]
struct JavaTypeDecl {
    fqcn: String,
    short_name: String,
    package_name: String,
    is_interface_or_abstract: bool,
    raw_supertypes: Vec<String>,
    imports: HashMap<String, String>,
    fields: HashMap<String, (String, Vec<String>)>, // field_name -> (declared_type, concrete_init_types)
}

#[derive(Default)]
struct PerFileIrExtract {
    functions: Vec<LoweredFunction>,
    type_decls: Vec<JavaTypeDecl>,
    rta_raw_instantiations: Vec<(String, HashMap<String, String>, String)>, // (raw_type, imports, pkg)
    native_decls: Vec<(String, String, String, String)>, // (fqcn, short_cls, method_name, rel_path)
    native_param_types: Vec<(String, String, Vec<String>)>, // (short_cls, method_name, param_types)
    string_consts: Vec<(String, String, String)>, // (short_cls, const_name, literal_val)
    reg_natives: Vec<(String, String, String, String, usize)>, // (jni_class_slash, java_method, c_func, rel_path, line)
}

fn clean_java_type_ref(raw: &str) -> String {
    let mut base = String::with_capacity(raw.len());
    let mut angle_depth = 0i32;
    for ch in raw.chars() {
        match ch {
            '<' => angle_depth += 1,
            '>' => angle_depth = (angle_depth - 1).max(0),
            _ if angle_depth == 0 => base.push(ch),
            _ => {}
        }
    }
    let cleaned = base
        .replace("[]", " ")
        .replace("...", " ")
        .replace('?', " ");
    cleaned
        .split_whitespace()
        .filter(|tok| {
            !tok.starts_with('@')
                && !matches!(
                    *tok,
                    "extends"
                        | "implements"
                        | "public"
                        | "private"
                        | "protected"
                        | "static"
                        | "final"
                        | "abstract"
                        | "volatile"
                        | "transient"
                        | "sealed"
                        | "non-sealed"
                        | "open"
                        | "internal"
                        | "val"
                        | "var"
                )
        })
        .last()
        .unwrap_or("")
        .trim_matches(|c: char| !c.is_alphanumeric() && c != '_' && c != '$' && c != '.')
        .to_string()
}

fn extract_init_concrete_types(init_txt: &str) -> Vec<String> {
    static INIT_NEW_RE: OnceLock<Regex> = OnceLock::new();
    static INIT_INST_RE: OnceLock<Regex> = OnceLock::new();
    let new_re = INIT_NEW_RE.get_or_init(|| Regex::new(r"\bnew\s+([A-Za-z_$][\w$.]*)").unwrap());
    let inst_re = INIT_INST_RE.get_or_init(|| Regex::new(r"\b([A-Za-z_$][\w$.]*)\.INSTANCE\b").unwrap());
    let mut out = Vec::new();
    for cap in new_re.captures_iter(init_txt) {
        let ty = clean_java_type_ref(&cap[1]);
        if !ty.is_empty() && !out.contains(&ty) {
            out.push(ty);
        }
    }
    for cap in inst_re.captures_iter(init_txt) {
        let ty = clean_java_type_ref(&cap[1]);
        if !ty.is_empty() && !out.contains(&ty) {
            out.push(ty);
        }
    }
    out
}

fn compute_is_disabled_noop_stub(short_cls: &str, blocks: &[BasicBlock], has_throw_exit: bool) -> bool {
    let leaf = short_cls.rsplit('$').next().unwrap_or(short_cls);
    let is_stub_cls = leaf.starts_with("Disabled")
        || leaf.starts_with("NoOp")
        || leaf.starts_with("Noop")
        || leaf.starts_with("Mock")
        || leaf.starts_with("Fake")
        || leaf.starts_with("Dummy");
    if !is_stub_cls || has_throw_exit {
        return false;
    }
    for bb in blocks {
        for inst in &bb.insts {
            if matches!(
                inst,
                IrInst::Call { .. } | IrInst::DirectSink { .. } | IrInst::DirectSource { .. }
            ) {
                return false;
            }
        }
    }
    true
}

fn collect_supertypes_from_ast_node(node: Node, src: &str, out: &mut Vec<String>) {
    let mut cur = node.walk();
    for ch in node.named_children(&mut cur) {
        match ch.kind() {
            "superclass" | "super_interfaces" | "extends_interfaces" | "type_list" => {
                collect_supertypes_from_ast_node(ch, src, out);
            }
            "type_identifier" | "scoped_type_identifier" | "generic_type" => {
                let t = clean_java_type_ref(ntext(src, ch));
                if !t.is_empty() && !out.contains(&t) {
                    out.push(t);
                }
            }
            _ => {}
        }
    }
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

    // 1. Collect Java/Kotlin global string constants (`static final String` / `const val`) & `native` declarations
    if matches!(ext.as_str(), "java" | "kt") && (norm.contains("String") || norm.contains("const ")) {
        let clean_c = strip_comments_preserve_lines(&norm);
        let default_cls_c = p
            .kt_class_decl
            .captures(&clean_c)
            .map(|c| c[1].to_string())
            .unwrap_or_else(|| file_stem.clone());
        static STR_CONST_POOL_RE: OnceLock<Regex> = OnceLock::new();
        let sc_re = STR_CONST_POOL_RE.get_or_init(|| {
            Regex::new(
                r#"(?m)(?:(?:public|protected|private|internal|static|final|const)\s+)+(?:String|val)\s+([A-Za-z_$][\w$]*)(?:\s*:\s*String)?\s*=\s*"([^"\n]{1,120})""#,
            )
            .unwrap()
        });
        for sc in sc_re.captures_iter(&clean_c) {
            out.string_consts.push((
                default_cls_c.clone(),
                sc[1].to_string(),
                sc[2].to_string(),
            ));
        }
    }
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
                let praw = nc.get(2).or_else(|| nc.get(4)).map(|x| x.as_str()).unwrap_or("");
                let mut p_tys = Vec::new();
                for seg in split_top_level_args(praw) {
                    let st = seg.trim();
                    if st.is_empty() {
                        continue;
                    }
                    let ty = if ext == "kt" && st.contains(':') {
                        clean_java_type_ref(st.split(':').nth(1).unwrap_or(""))
                    } else {
                        let toks: Vec<&str> = st.split_whitespace().collect();
                        if toks.len() >= 2 {
                            clean_java_type_ref(toks[toks.len() - 2])
                        } else {
                            String::new()
                        }
                    };
                    p_tys.push(ty);
                }
                out.native_param_types.push((default_cls.clone(), m.as_str().to_string(), p_tys));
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
                let empty_fields = HashMap::new();
                collect_ast_functions_recursive(
                    root,
                    &norm,
                    lang_str,
                    rel_path,
                    &pkg,
                    "",
                    &file_stem,
                    &imports,
                    &empty_fields,
                    &mut out.functions,
                    &mut out.type_decls,
                    &mut out.rta_raw_instantiations,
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
        lower_kotlin_or_fallback_file(
            &norm,
            rel_path,
            &pkg,
            &file_stem,
            ext == "kt",
            &imports,
            &mut out.functions,
            &mut out.type_decls,
            &mut out.rta_raw_instantiations,
        );
    }

    out
}

fn extract_java_class_body_fields(
    body_node: Node,
    src: &str,
) -> HashMap<String, (String, Vec<String>)> {
    let mut fields = HashMap::new();
    let mut bcur = body_node.walk();
    for ch in body_node.named_children(&mut bcur) {
        if ch.kind() == "field_declaration" {
            let fty = ch
                .child_by_field_name("type")
                .map(|tn| clean_java_type_ref(ntext(src, tn)))
                .unwrap_or_default();
            if fty.is_empty() {
                continue;
            }
            let mut fcur = ch.walk();
            for fch in ch.named_children(&mut fcur) {
                if fch.kind() == "variable_declarator" {
                    let fname = fch
                        .child_by_field_name("name")
                        .map(|nn| ntext(src, nn).trim().to_string())
                        .unwrap_or_default();
                    if !fname.is_empty() {
                        let inits = fch
                            .child_by_field_name("value")
                            .map(|vn| extract_init_concrete_types(ntext(src, vn)))
                            .unwrap_or_default();
                        fields.insert(fname, (fty.clone(), inits));
                    }
                }
            }
        }
    }
    fields
}

#[allow(clippy::too_many_arguments)]
fn collect_ast_functions_recursive(
    node: Node,
    src: &str,
    lang: &str,
    rel_path: &str,
    pkg: &str,
    cls_chain: &str,
    fallback_cls: &str,
    imports: &HashMap<String, String>,
    enclosing_fields: &HashMap<String, String>,
    out: &mut Vec<LoweredFunction>,
    type_decls: &mut Vec<JavaTypeDecl>,
    rta_insts: &mut Vec<(String, HashMap<String, String>, String)>,
) {
    let kind = node.kind();
    if matches!(
        kind,
        "class_declaration" | "interface_declaration" | "enum_declaration" | "record_declaration" | "struct_specifier"
    ) {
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
        let mut merged_fields = enclosing_fields.clone();
        if lang == "java" {
            let fqcn = if pkg.is_empty() {
                next_chain.clone()
            } else {
                format!("{pkg}.{next_chain}")
            };
            let body_opt = node.child_by_field_name("body");
            let hdr_end = body_opt.map(|b| b.start_byte()).unwrap_or_else(|| node.end_byte());
            let hdr_txt = &src[node.start_byte()..hdr_end.min(src.len())];
            let is_iface_or_abs = kind == "interface_declaration"
                || hdr_txt.split_whitespace().any(|w| w == "abstract" || w == "interface");
            let mut supertypes = Vec::new();
            collect_supertypes_from_ast_node(node, src, &mut supertypes);
            let decl_fields = body_opt
                .map(|b| extract_java_class_body_fields(b, src))
                .unwrap_or_default();
            for (fn_k, (fty_v, inits_v)) in &decl_fields {
                merged_fields.insert(fn_k.clone(), fty_v.clone());
                for it in inits_v {
                    rta_insts.push((it.clone(), imports.clone(), pkg.to_string()));
                }
                if fn_k == "INSTANCE" {
                    rta_insts.push((fqcn.clone(), imports.clone(), pkg.to_string()));
                }
            }
            if kind == "enum_declaration" {
                rta_insts.push((fqcn.clone(), imports.clone(), pkg.to_string()));
            }
            type_decls.push(JavaTypeDecl {
                fqcn,
                short_name: next_chain.clone(),
                package_name: pkg.to_string(),
                is_interface_or_abstract: is_iface_or_abs,
                raw_supertypes: supertypes,
                imports: imports.clone(),
                fields: decl_fields,
            });
        }
        let mut cursor = node.walk();
        for ch in node.named_children(&mut cursor) {
            collect_ast_functions_recursive(
                ch,
                src,
                lang,
                rel_path,
                pkg,
                &next_chain,
                &cname,
                imports,
                &merged_fields,
                out,
                type_decls,
                rta_insts,
            );
        }
        return;
    }

    if lang == "java" && kind == "object_creation_expression" {
        let raw_ty = node
            .child_by_field_name("type")
            .map(|tn| clean_java_type_ref(ntext(src, tn)))
            .unwrap_or_default();
        if !raw_ty.is_empty() {
            rta_insts.push((raw_ty.clone(), imports.clone(), pkg.to_string()));
        }
        let mut anon_body: Option<Node> = None;
        let mut acur = node.walk();
        for ch in node.named_children(&mut acur) {
            if ch.kind() == "class_body" {
                anon_body = Some(ch);
            } else {
                collect_ast_functions_recursive(
                    ch,
                    src,
                    lang,
                    rel_path,
                    pkg,
                    cls_chain,
                    fallback_cls,
                    imports,
                    enclosing_fields,
                    out,
                    type_decls,
                    rta_insts,
                );
            }
        }
        if let Some(ab) = anon_body {
            let active_cls = if cls_chain.is_empty() { fallback_cls } else { cls_chain };
            let anon_short = format!("{active_cls}$Anon{}", node.start_byte());
            let anon_fqcn = if pkg.is_empty() {
                anon_short.clone()
            } else {
                format!("{pkg}.{anon_short}")
            };
            let mut merged_fields = enclosing_fields.clone();
            let decl_fields = extract_java_class_body_fields(ab, src);
            for (fn_k, (fty_v, inits_v)) in &decl_fields {
                merged_fields.insert(fn_k.clone(), fty_v.clone());
                for it in inits_v {
                    rta_insts.push((it.clone(), imports.clone(), pkg.to_string()));
                }
            }
            rta_insts.push((anon_fqcn.clone(), imports.clone(), pkg.to_string()));
            type_decls.push(JavaTypeDecl {
                fqcn: anon_fqcn,
                short_name: anon_short.clone(),
                package_name: pkg.to_string(),
                is_interface_or_abstract: false,
                raw_supertypes: if raw_ty.is_empty() { Vec::new() } else { vec![raw_ty] },
                imports: imports.clone(),
                fields: decl_fields,
            });
            let mut bcur = ab.walk();
            for bch in ab.named_children(&mut bcur) {
                collect_ast_functions_recursive(
                    bch,
                    src,
                    lang,
                    rel_path,
                    pkg,
                    &anon_short,
                    &anon_short,
                    imports,
                    &merged_fields,
                    out,
                    type_decls,
                    rta_insts,
                );
            }
        }
        return;
    }

    let active_cls = if cls_chain.is_empty() { fallback_cls } else { cls_chain };
    if matches!(kind, "method_declaration" | "constructor_declaration" | "function_definition") {
        if let Some((lf, spawned)) = lower_single_ast_function(
            node,
            src,
            lang,
            rel_path,
            pkg,
            active_cls,
            imports,
            enclosing_fields,
        ) {
            out.push(lf);
            out.extend(spawned);
        }
        if let Some(body) = node.child_by_field_name("body") {
            let mut cursor = body.walk();
            for ch in body.named_children(&mut cursor) {
                collect_ast_functions_recursive(
                    ch,
                    src,
                    lang,
                    rel_path,
                    pkg,
                    active_cls,
                    fallback_cls,
                    imports,
                    enclosing_fields,
                    out,
                    type_decls,
                    rta_insts,
                );
            }
        }
        return;
    }

    let mut cursor = node.walk();
    for ch in node.named_children(&mut cursor) {
        collect_ast_functions_recursive(
            ch,
            src,
            lang,
            rel_path,
            pkg,
            cls_chain,
            fallback_cls,
            imports,
            enclosing_fields,
            out,
            type_decls,
            rta_insts,
        );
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

#[allow(clippy::too_many_arguments)]
fn lower_single_ast_function(
    node: Node,
    src: &str,
    lang: &str,
    rel_path: &str,
    pkg: &str,
    current_cls: &str,
    imports: &HashMap<String, String>,
    enclosing_fields: &HashMap<String, String>,
) -> Option<(LoweredFunction, Vec<LoweredFunction>)> {
    let kind = node.kind();
    let mut declared_return_type = String::new();
    let (method_name, params_raw, annotations) = if kind == "function_definition" {
        let decl = node.child_by_field_name("declarator")?;
        let (fname, ptxt) = extract_c_declarator_name_and_params(src, decl)?;
        (fname, ptxt, Vec::new())
    } else {
        if kind == "method_declaration" {
            if let Some(tn) = node.child_by_field_name("type") {
                let rt = clean_java_type_ref(ntext(src, tn));
                if !matches!(rt.as_str(), "" | "void" | "boolean" | "int" | "long" | "short" | "byte" | "float" | "double" | "char") {
                    declared_return_type = rt;
                }
            }
        }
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
    let sym_for_parent = if lang == "java" {
        format!("{current_cls}.{method_name}")
    } else if current_cls.is_empty() {
        method_name.clone()
    } else {
        format!("{current_cls}::{method_name}")
    };
    let mut builder = SsaBuilder::new(src, &fqcn, lang == "java");
    builder.class_fields = enclosing_fields.clone();
    builder.fn_seed = node.start_byte() + 1;
    builder.pkg_name = pkg.to_string();
    builder.short_cls_name = current_cls.to_string();
    builder.file_rel_path = rel_path.to_string();
    builder.file_imports = imports.clone();
    builder.enclosing_parent_info = Some((sym_for_parent, method_name.clone(), start_line, end_line));
    let mut env = HashMap::new();
    for (idx, (pname, pty)) in params.iter().zip(param_types.iter()).enumerate() {
        let vid = builder.alloc_val(false);
        builder.blocks[0].insts.push(IrInst::Param {
            dst: vid,
            idx,
        });
        builder.param_idx_map.insert(pname.clone(), idx);
        if !pty.is_empty() {
            builder.local_var_types.insert(pname.clone(), pty.clone());
        }
        env.insert(pname.clone(), vid);
    }
    if let Some((exit_bb, exit_env)) = builder.lower_ast_block(body_node, 0, env) {
        if is_atom_set_sat(&builder.blocks[exit_bb].path_atoms)
            && !matches!(builder.blocks[exit_bb].term, Terminator::Return(_, _) | Terminator::Throw)
        {
            builder.normal_exit_param_vids.push((None, builder.snapshot_param_env(&exit_env)));
        }
    }
    let symbol = if lang == "java" {
        format!("{current_cls}.{method_name}")
    } else if current_cls.is_empty() {
        method_name.clone()
    } else {
        format!("{current_cls}::{method_name}")
    };
    let is_jni_export = method_name.starts_with("Java_");
    let is_noop_stub = lang == "java"
        && compute_is_disabled_noop_stub(current_cls, &builder.blocks, builder.has_throw_exit);

    let spawned = std::mem::take(&mut builder.spawned_closures);
    Some((
        LoweredFunction {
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
            normal_exit_param_vids: builder.normal_exit_param_vids,
            positive_return_vals: builder.positive_return_vals,
            has_throw_exit: builder.has_throw_exit,
            declared_return_type,
            is_disabled_noop_stub: is_noop_stub,
            enclosing_parent: None,
        },
        spawned,
    ))
}

#[allow(clippy::too_many_arguments)]
fn lower_kotlin_or_fallback_file(
    src: &str,
    rel_path: &str,
    pkg: &str,
    file_stem: &str,
    is_kt: bool,
    imports: &HashMap<String, String>,
    out: &mut Vec<LoweredFunction>,
    type_decls: &mut Vec<JavaTypeDecl>,
    rta_insts: &mut Vec<(String, HashMap<String, String>, String)>,
) {
    let p = ir_patterns();
    let clean = strip_comments_preserve_lines(src);
    let cls_name = p
        .kt_class_decl
        .captures(&clean)
        .map(|c| c[1].to_string())
        .unwrap_or_else(|| file_stem.to_string());

    static KT_TYPE_HDR_RE: OnceLock<Regex> = OnceLock::new();
    static KT_PROP_RE: OnceLock<Regex> = OnceLock::new();
    static KT_NEW_RE: OnceLock<Regex> = OnceLock::new();
    let kt_hdr_re = KT_TYPE_HDR_RE.get_or_init(|| {
        Regex::new(
            r"(?m)^[ \t]*(?:(?:public|protected|private|internal|abstract|open|sealed|data|final)\s+)*(class|interface|object)\s+([A-Za-z_$][\w$]*)(?:\s*<[^<>{}\n]+>)?(?:\s*\(([^){}\n]*)\))?(?:\s*(?::|extends|implements)\s*([^{\n;]+))?",
        )
        .unwrap()
    });
    let kt_prop_re = KT_PROP_RE.get_or_init(|| {
        Regex::new(
            r"(?m)^[ \t]*(?:(?:private|protected|public|internal|override|lateinit|final|static)\s+)*(?:val|var)\s+([A-Za-z_$][\w$]*)\s*:\s*([A-Za-z_$][\w$.<>?]*)(?:\s*=\s*([^\n;]+))?",
        )
        .unwrap()
    });
    let kt_new_re = KT_NEW_RE.get_or_init(|| {
        Regex::new(r"\bnew\s+([A-Za-z_$][\w$.]*)\s*\(|\b([A-Z][A-Za-z0-9_$]*)\s*\(").unwrap()
    });

    let mut file_fields: HashMap<String, String> = HashMap::new();
    let mut rich_fields: HashMap<String, (String, Vec<String>)> = HashMap::new();
    for pc in kt_prop_re.captures_iter(&clean) {
        let fn_k = pc[1].to_string();
        let fty_v = clean_java_type_ref(&pc[2]);
        let inits = pc.get(3).map(|m| extract_init_concrete_types(m.as_str())).unwrap_or_default();
        if !fty_v.is_empty() {
            file_fields.insert(fn_k.clone(), fty_v.clone());
            rich_fields.insert(fn_k, (fty_v, inits));
        }
    }
    for kc in kt_hdr_re.captures_iter(&clean) {
        let kw = &kc[1];
        let cname = kc[2].to_string();
        let hdr_all = kc.get(0).unwrap().as_str();
        let is_abs = kw == "interface" || hdr_all.contains("abstract ");
        let fq = if pkg.is_empty() { cname.clone() } else { format!("{pkg}.{cname}") };
        if kw == "object" {
            rta_insts.push((fq.clone(), imports.clone(), pkg.to_string()));
        }
        if let Some(ctor_ps) = kc.get(3) {
            for seg in split_top_level_args(ctor_ps.as_str()) {
                if (seg.contains("val ") || seg.contains("var ")) && seg.contains(':') {
                    if let Some((lhs_p, rhs_p)) = seg.split_once(':') {
                        let pn = lhs_p.split_whitespace().last().unwrap_or("").trim();
                        let pt = clean_java_type_ref(rhs_p.split('=').next().unwrap_or(rhs_p));
                        if is_valid_ident(pn) && !pt.is_empty() {
                            file_fields.insert(pn.to_string(), pt.clone());
                            rich_fields.insert(pn.to_string(), (pt, Vec::new()));
                        }
                    }
                }
            }
        }
        let mut supers = Vec::new();
        if let Some(sup_m) = kc.get(4) {
            for sseg in split_top_level_args(&sup_m.as_str().replace(" implements ", ",").replace(" extends ", ",")) {
                let s_before_call = sseg.split('(').next().unwrap_or(&sseg);
                let sty = clean_java_type_ref(s_before_call);
                if !sty.is_empty() && !supers.contains(&sty) {
                    supers.push(sty);
                }
            }
        }
        type_decls.push(JavaTypeDecl {
            fqcn: fq,
            short_name: cname,
            package_name: pkg.to_string(),
            is_interface_or_abstract: is_abs,
            raw_supertypes: supers,
            imports: imports.clone(),
            fields: rich_fields.clone(),
        });
    }
    for nc in kt_new_re.captures_iter(&clean) {
        if let Some(m) = nc.get(1).or_else(|| nc.get(2)) {
            let ty = clean_java_type_ref(m.as_str());
            if !ty.is_empty() && !matches!(ty.as_str(), "Intent" | "File" | "String" | "StringBuilder") {
                rta_insts.push((ty, imports.clone(), pkg.to_string()));
            }
        }
    }

    let hdr_re = if is_kt {
        &p.kt_fun_decl
    } else {
        static FB_RE: OnceLock<Regex> = OnceLock::new();
        FB_RE.get_or_init(|| {
            Regex::new(
                r"(?m)^[ 	]*(?:(?:public|protected|private|static|final|synchronized)\s+)*[\w$.<>\[\]]+\s+([A-Za-z_$][\w$]*)\s*\(([^;{}]{0,360})\)[^{;]{0,80}\{",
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
        let single_expr_opt = if is_kt { cap.get(3).map(|m| m.as_str().trim()) } else { None };
        let start_line = byte_to_line_1based(&clean, m0.start());
        let (synth_body, end_line) = if let Some(sexpr) = single_expr_opt {
            (format!("return {sexpr}"), byte_to_line_1based(&clean, m0.end()))
        } else {
            let ob = m0.end() - 1;
            let Some(cb) = find_matching_brace(&clean, ob) else {
                continue;
            };
            (clean[ob + 1..cb].to_string(), byte_to_line_1based(&clean, cb))
        };
        let (params, param_types) = parse_params_with_types(params_raw, is_kt);

        let mut anns = Vec::new();
        for am in Regex::new(r"@([A-Za-z_]\w*)").unwrap().captures_iter(m0.as_str()) {
            anns.push(am[1].to_string());
        }

        let mut decl_ret_ty = String::new();
        if is_kt {
            let hdr_prefix = if single_expr_opt.is_some() {
                m0.as_str().split('=').next().unwrap_or(m0.as_str())
            } else {
                m0.as_str().trim_end_matches('{')
            };
            if let Some(after_params) = hdr_prefix.rsplit_once(')').map(|(_, r)| r) {
                if let Some((_, rty_raw)) = after_params.split_once(':') {
                    let rt = clean_java_type_ref(rty_raw);
                    if !matches!(rt.as_str(), "" | "Unit" | "Boolean" | "Int" | "Long") {
                        decl_ret_ty = rt;
                    }
                }
            }
        }
        let fqcn = if pkg.is_empty() { cls_name.clone() } else { format!("{pkg}.{cls_name}") };
        let mut builder = SsaBuilder::new(&clean, &fqcn, true);
        builder.class_fields = file_fields.clone();
        builder.fn_seed = m0.start() + 1;
        builder.pkg_name = pkg.to_string();
        builder.short_cls_name = cls_name.clone();
        builder.file_rel_path = rel_path.to_string();
        builder.file_imports = imports.clone();
        builder.enclosing_parent_info = Some((format!("{cls_name}.{mname}"), mname.clone(), start_line, end_line));
        let mut env = HashMap::new();
        for (idx, (pname, pty)) in params.iter().zip(param_types.iter()).enumerate() {
            let vid = builder.alloc_val(false);
            builder.blocks[0].insts.push(IrInst::Param {
                dst: vid,
                idx,
            });
            builder.param_idx_map.insert(pname.clone(), idx);
            if !pty.is_empty() {
                builder.local_var_types.insert(pname.clone(), pty.clone());
            }
            env.insert(pname.clone(), vid);
        }

        let raw_vec: Vec<&str> = synth_body.lines().collect();
        let mut logical_stmts: Vec<(usize, String)> = Vec::with_capacity(raw_vec.len());
        let mut idx_l = 0usize;
        while idx_l < raw_vec.len() {
            let start_off = idx_l;
            let first_t = raw_vec[idx_l].trim();
            if first_t.is_empty() {
                idx_l += 1;
                continue;
            }
            let is_ctrl_hdr = first_t.starts_with("if ")
                || first_t.starts_with("if(")
                || first_t.starts_with("while ")
                || first_t.starts_with("while(")
                || first_t.starts_with("for ")
                || first_t.starts_with("for(")
                || first_t.starts_with("when ")
                || first_t.starts_with("when(");
            let mut acc = first_t.to_string();
            let count_p = |s: &str| -> i32 {
                let mut d = 0i32;
                let mut q = 0u8;
                let bs = s.as_bytes();
                let mut k = 0;
                while k < bs.len() {
                    let b = bs[k];
                    if q != 0 {
                        if b == b'\\' {
                            k += 2;
                            continue;
                        }
                        if b == q {
                            q = 0;
                        }
                    } else {
                        match b {
                            b'"' | b'\'' => q = b,
                            b'(' => d += 1,
                            b')' => d -= 1,
                            _ => {}
                        }
                    }
                    k += 1;
                }
                d
            };
            if !is_ctrl_hdr {
                let mut pdepth = count_p(&acc);
                let mut joined_cnt = 0usize;
                while pdepth > 0 && idx_l + 1 < raw_vec.len() && joined_cnt < 12 {
                    let nxt = raw_vec[idx_l + 1].trim();
                    if nxt == "{" || nxt == "}" {
                        break;
                    }
                    idx_l += 1;
                    joined_cnt += 1;
                    if !nxt.is_empty() {
                        acc.push(' ');
                        acc.push_str(nxt);
                        pdepth = count_p(&acc);
                    }
                }
            }
            logical_stmts.push((start_off, acc));
            idx_l += 1;
        }
        let body_lines = synth_body.as_str();
        let mut cur_bb = 0usize;
        for (off_idx, joined_ln) in logical_stmts {
            let ln_no = if single_expr_opt.is_some() { start_line } else { start_line + off_idx + 1 };
            let trimmed = joined_ln.trim();
            if trimmed.is_empty() || trimmed == "{" || trimmed == "}" {
                continue;
            }
            // Early-return Kotlin / fallback guard: `if (!guard(x)) return` or multi-line `if (!guard(x)) { finish(); return }`
            if trimmed.starts_with("if ") || trimmed.starts_with("if(") {
                let next_lines_throw = body_lines
                    .lines()
                    .skip(off_idx)
                    .take(5)
                    .any(|l| l.contains("throw "));
                let next_lines_return = body_lines
                    .lines()
                    .skip(off_idx)
                    .take(5)
                    .any(|l| {
                        let lt = l.trim();
                        lt == "return" || lt.starts_with("return ") || lt.starts_with("return;") || lt.starts_with("return@")
                    });
                let next_lines_exit = trimmed.contains("return")
                    || trimmed.contains("throw ")
                    || next_lines_throw
                    || next_lines_return;
                if next_lines_throw {
                    builder.has_throw_exit = true;
                }
                if next_lines_exit {
                    if let (Some(lp), Some(rp)) = (trimmed.find('('), trimmed.rfind(')')) {
                        if rp > lp {
                            let cond_s = &trimmed[lp + 1..rp];
                            if cond_s.contains(".isAbsolute(") {
                                for cap_id in p.ident_tok.captures_iter(cond_s) {
                                    let id_s = &cap_id[1];
                                    if env.contains_key(id_s) {
                                        builder.checked_non_abs_vars.insert(id_s.to_string());
                                    }
                                    if let Some(ds) = builder.derived_from_vars.get(id_s).cloned() {
                                        for d_v in ds {
                                            builder.checked_non_abs_vars.insert(d_v);
                                        }
                                    }
                                }
                            }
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
                                            clamp_lo: None,
                                            clamp_hi: None,
                                        });
                                        env.insert(vname, rv);
                                    }
                                }
                            }
                            if let Some((r_vid, r_hint, c_name, arg_pairs, is_neg_c)) =
                                builder.find_call_arg_vars_in_cond(cond_s, cur_bb, &mut env, ln_no)
                            {
                                if is_neg_c {
                                    for (arg_idx, arg_var) in arg_pairs {
                                        if let Some(&old_v) = env.get(&arg_var) {
                                            let next_bb = builder.new_block();
                                            builder.blocks[cur_bb].term = Terminator::Jump(next_bb);
                                            builder.add_edge(cur_bb, next_bb);
                                            cur_bb = next_bb;
                                            let rv = builder.alloc_val(builder.is_const_val[old_v]);
                                            builder.blocks[cur_bb].insts.push(IrInst::Call {
                                                dst: Some(rv),
                                                receiver: r_vid,
                                                receiver_type_hint: format!("__GUARD_REFINE__:{r_hint}::{c_name}::{arg_idx}"),
                                                callee_name: c_name.clone(),
                                                indirect_callee: None,
                                                args: vec![old_v],
                                                out_writes: Vec::new(),
                                                line: ln_no,
                                                is_constructor: false,
                                            });
                                            env.insert(arg_var, rv);
                                        }
                                    }
                                }
                            }
                        }
                    }
                    if trimmed.contains("return") || trimmed.contains("throw ") {
                        continue;
                    }
                }
            }
            if trimmed.starts_with("throw ") {
                builder.has_throw_exit = true;
                continue;
            }
            if let Some(ret_rest) = trimmed.strip_prefix("return ") {
                let expr_s = ret_rest.trim_end_matches(';').trim();
                let rv = builder.lower_expr_text(expr_s, cur_bb, &mut env, ln_no);
                if !expr_s.starts_with('!') {
                    builder.positive_return_vals.push(rv);
                }
                if !builder.canonical_path_vars.is_empty()
                    && !expr_s.starts_with('!')
                    && expr_s.contains(".exists(")
                    && expr_s.contains(".isFile(")
                {
                    for cvar in &builder.canonical_path_vars {
                        if let Some(deps) = builder.derived_from_vars.get(cvar) {
                            for dv in deps {
                                if let Some(&gvid) = env.get(dv) {
                                    builder.returned_guard_checks.push((gvid, GUARD_PATH_CANONICAL));
                                }
                            }
                        }
                    }
                }
                for (gvar, gt, gf) in builder.extract_cond_guards(expr_s, &env) {
                    let gm = gt | gf;
                    if gm != GUARD_NONE && !expr_s.starts_with('!') {
                        if let Some(&gv) = env.get(&gvar) {
                            builder.returned_guard_checks.push((gv, gm));
                        }
                    }
                }
                let bool_tag = match expr_s {
                    "true" => Some(true),
                    "false" => Some(false),
                    _ => None,
                };
                builder.normal_exit_param_vids.push((bool_tag, builder.snapshot_param_env(&env)));
                builder.blocks[cur_bb].term = Terminator::Return(Some(rv), ln_no);
                continue;
            }
            let clean_stmt = trimmed.split("?: return").next().unwrap_or(trimmed).trim();
            builder.lower_linear_statement_text(clean_stmt, cur_bb, &mut env, ln_no);
        }
        if !matches!(builder.blocks[cur_bb].term, Terminator::Return(_, _) | Terminator::Throw) {
            builder.normal_exit_param_vids.push((None, builder.snapshot_param_env(&env)));
        }

        let is_noop_stub_kt = compute_is_disabled_noop_stub(&cls_name, &builder.blocks, builder.has_throw_exit);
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
            normal_exit_param_vids: builder.normal_exit_param_vids,
            positive_return_vals: builder.positive_return_vals,
            has_throw_exit: builder.has_throw_exit,
            declared_return_type: decl_ret_ty,
            is_disabled_noop_stub: is_noop_stub_kt,
            enclosing_parent: None,
        });
        out.extend(builder.spawned_closures);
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

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct ClosureBinding {
    func_id: usize,
    captured_facts: Vec<(String, BTreeSet<Origin>, GuardMask, VulnClassMask, CharDangerMask)>,
}

#[derive(Clone, Debug)]
struct CallbackArgSpec {
    origins: BTreeSet<Origin>,
    guards: GuardMask,
    vuln_mask: VulnClassMask,
    char_mask: CharDangerMask,
    str_val: StrAbstractVal,
}

#[derive(Clone, Debug)]
struct CallbackEffect {
    cb_param_idx: usize,
    arg_specs: Vec<CallbackArgSpec>,
    ret_flows_to_ret: bool,
}

#[derive(Clone, Debug)]
struct ParamSinkPath {
    param_idx: usize,
    sink_kind: SinkKind,
    sink_api: String,
    guards: GuardMask,
    dst_fixed_cap: Option<u64>,
    alloc_overflow_scale: Option<(u64, i64)>, // Some((mul_scale, add_offset)) when 32-bit alloc wraparound applies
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
    is_arg_offset: Option<usize>, // Some(param_idx) for IDA `*(param + off)` or key/index carrier
    sink_kind: SinkKind,
    guards: GuardMask,
    hops: usize,
    sink_func_id: usize,
    sink_line: usize,
    steps: Vec<IrWitnessStep>,
}

#[derive(Clone, Debug)]
struct IntentKeySinkPath {
    extra_key: String,
    sink_kind: SinkKind,
    sink_api: String,
    guards: GuardMask,
    hops: usize,
    sink_func_id: usize,
    sink_line: usize,
    steps: Vec<IrWitnessStep>,
}

#[derive(Clone, Debug)]
struct ParamIpcDispatch {
    param_idx: usize,
    target_cls: String,
    extra_key: String,
    guards: GuardMask,
    vuln_mask: VulnClassMask,
    char_mask: CharDangerMask,
    url_host_locked: bool,
    hops: usize,
    steps: Vec<IrWitnessStep>,
}

#[derive(Clone, Debug)]
struct ConcreteIpcDispatch {
    entry_func_id: usize,
    target_cls: String,
    extra_key: String,
    source_label: String,
    source_line: usize,
    guards: GuardMask,
    vuln_mask: VulnClassMask,
    char_mask: CharDangerMask,
    url_host_locked: bool,
    hops: usize,
    steps: Vec<IrWitnessStep>,
}

#[derive(Clone, Debug)]
struct ExternalCallObs {
    ext_symbol: String,
    owner_type: String,
    method_name: String,
    arity: usize,
    sink_kind: Option<SinkKind>,
    in_branch_guard: bool,
}

#[derive(Clone, Default, Debug)]
struct FuncSummary {
    param_to_ret: Vec<(usize, GuardMask, VulnClassMask, CharDangerMask, StrAbstractVal)>,
    ret_intent_target_cls: String,
    captured_to_ret: Vec<(String, GuardMask, VulnClassMask, CharDangerMask)>,
    source_to_ret: Vec<(String, usize, GuardMask, VulnClassMask, CharDangerMask)>,
    ret_concrete_types: BTreeSet<String>,
    ret_closures: Vec<usize>,
    param_guards: Vec<(usize, GuardMask)>,
    normal_exit_param_guards: Vec<(usize, GuardMask)>,
    normal_exit_param_vuln_masks: Vec<(usize, VulnClassMask, CharDangerMask)>,
    callback_effects: Vec<CallbackEffect>,
    out_param_from_param: Vec<(usize, usize, GuardMask)>,
    out_param_from_source: Vec<(usize, String, usize, GuardMask)>,
    param_to_class_field: Vec<(usize, String, String, GuardMask, usize)>,
    param_to_arg_offset: Vec<(usize, usize, String, GuardMask, usize)>,
    param_to_sinks: Vec<ParamSinkPath>,
    field_to_sinks: Vec<FieldSinkPath>,
    intent_key_to_sinks: Vec<IntentKeySinkPath>,
    param_to_ipc_dispatches: Vec<ParamIpcDispatch>,
}

#[derive(Clone, Debug)]
struct SsaValFact {
    origins: BTreeSet<Origin>,
    guards: GuardMask,
    vuln_class_mask: VulnClassMask,
    char_danger_mask: CharDangerMask,
    str_val: StrAbstractVal,
    is_const: bool,
    is_fixed_buffer: bool,
    fixed_buf_cap: Option<u64>,
    lo: i128,
    hi: i128,
    has_upper_clamp: bool,
    alloc_sized_by: BTreeSet<Origin>,
    alloc_mul_scale: u64,
    alloc_add_offset: i64,
    alloc_wraps_32bit: bool,
    taint_atoms: BTreeSet<PathAtom>,
    concrete_types: BTreeSet<String>,
    fn_targets: BTreeSet<usize>,
    closures: Vec<ClosureBinding>,
    bool_guard_on_origins: Vec<(BTreeSet<Origin>, GuardMask)>,
    shadow_ext_calls: BTreeSet<(String, String, String, usize)>, // (ext_sym, owner, method, arity)
    has_partial_phi_guard: bool,
}

impl Default for SsaValFact {
    fn default() -> Self {
        Self {
            origins: BTreeSet::new(),
            guards: GUARD_NONE,
            vuln_class_mask: VULN_MASK_ALL,
            char_danger_mask: CHAR_DANGER_ALL,
            str_val: StrAbstractVal::default(),
            is_const: false,
            is_fixed_buffer: false,
            fixed_buf_cap: None,
            lo: i64::MIN as i128,
            hi: i64::MAX as i128,
            has_upper_clamp: false,
            alloc_sized_by: BTreeSet::new(),
            alloc_mul_scale: 1,
            alloc_add_offset: 0,
            alloc_wraps_32bit: false,
            taint_atoms: BTreeSet::new(),
            concrete_types: BTreeSet::new(),
            fn_targets: BTreeSet::new(),
            closures: Vec::new(),
            bool_guard_on_origins: Vec::new(),
            shadow_ext_calls: BTreeSet::new(),
            has_partial_phi_guard: false,
        }
    }
}

fn is_sink_blocked_by_profile_or_lock(
    tf: &SsaValFact,
    kind: SinkKind,
    sink_api: &str,
) -> bool {
    if (tf.vuln_class_mask & kind.vuln_bit()) == 0 {
        return true;
    }
    let req_chars = if kind == SinkKind::WebViewLoad {
        if matches!(sink_api, "loadData" | "loadDataWithBaseURL") {
            CHAR_DANGER_HTML_JS
        } else if sink_api == "evaluateJavascript" {
            0
        } else {
            CHAR_DANGER_URL_SCHEME_HOST
        }
    } else {
        kind.required_char_danger()
    };
    if req_chars != 0 && (tf.char_danger_mask & req_chars) == 0 {
        return true;
    }
    if kind == SinkKind::IntentRedirect
        && tf.str_val.intent_component_locked
        && !tf.str_val.intent_has_uri_grant
    {
        return true;
    }
    if kind == SinkKind::WebViewLoad
        && tf.str_val.url_host_locked
        && is_url_navigation_sink_api(sink_api)
    {
        return true;
    }
    false
}

fn can_alloc_wrap_32bit(tf: &SsaValFact, mul_scale: u64, add_offset: i64) -> bool {
    if mul_scale >= 2 {
        let max_safe = (u32::MAX as i128) / (mul_scale as i128);
        !tf.has_upper_clamp || tf.hi > max_safe || tf.lo < 0
    } else if add_offset > 0 {
        let max_safe = (u32::MAX as i128) - (add_offset as i128);
        !tf.has_upper_clamp || tf.hi > max_safe || tf.lo < 0
    } else {
        false
    }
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

fn is_generic_jdk_polymorphic_noise(short_type: &str, method_name: &str) -> bool {
    if matches!(
        method_name,
        "toString" | "hashCode" | "equals" | "compareTo" | "compare" | "clone" | "close" | "iterator"
    ) {
        return true;
    }
    let leaf = short_type.rsplit('$').next().unwrap_or(short_type);
    matches!(
        leaf,
        "Object"
            | "Runnable"
            | "Callable"
            | "Comparator"
            | "Comparable"
            | "Iterable"
            | "Iterator"
            | "Collection"
            | "List"
            | "Set"
            | "Map"
            | "Entry"
            | "Stream"
            | "Consumer"
            | "BiConsumer"
            | "Function"
            | "BiFunction"
            | "Predicate"
            | "BiPredicate"
            | "Supplier"
            | "Closeable"
            | "AutoCloseable"
            | "Serializable"
            | "Externalizable"
            | "Cloneable"
            | "CharSequence"
            | "Appendable"
            | "OnClickListener"
            | "OnLongClickListener"
            | "Parcelable"
            | "Creator"
    )
}

fn resolve_type_in_context(
    raw_ty: &str,
    pkg: &str,
    outer_fqcn: &str,
    imports: &HashMap<String, String>,
    known_fqcns: &HashSet<String>,
    fqcns_by_short: &HashMap<String, Vec<String>>,
) -> String {
    let clean = clean_java_type_ref(raw_ty);
    if clean.is_empty() {
        return String::new();
    }
    if clean.contains('.') {
        if known_fqcns.contains(&clean) {
            return clean;
        }
        if let Some((outer_p, inner_p)) = clean.split_once('.') {
            if let Some(imp_outer) = imports.get(outer_p) {
                let dollar_cand = format!("{imp_outer}${}", inner_p.replace('.', "$"));
                if known_fqcns.contains(&dollar_cand) {
                    return dollar_cand;
                }
            }
        }
        return clean;
    }
    if !outer_fqcn.is_empty() {
        let root_outer = outer_fqcn.split('$').next().unwrap_or(outer_fqcn);
        let c1 = format!("{outer_fqcn}${clean}");
        if known_fqcns.contains(&c1) {
            return c1;
        }
        let c2 = format!("{root_outer}${clean}");
        if known_fqcns.contains(&c2) {
            return c2;
        }
    }
    if let Some(imp) = imports.get(&clean) {
        return imp.clone();
    }
    if !pkg.is_empty() {
        let same_pkg = format!("{pkg}.{clean}");
        if known_fqcns.contains(&same_pkg) {
            return same_pkg;
        }
    }
    // Wildcard import support for non-minified project types (`len >= 4`, never 1-2 char R8 `a`/`b`/`c`!)
    if clean.len() >= 4 {
        if let Some(list) = fqcns_by_short.get(&clean) {
            if list.len() == 1 {
                return list[0].clone();
            }
        }
    }
    if !pkg.is_empty() {
        format!("{pkg}.{clean}")
    } else {
        clean
    }
}

struct GlobalIrIndex {
    funcs: Vec<LoweredFunction>,
    app_package: String,
    by_fqcn_and_name: HashMap<(String, String), Vec<usize>>,
    by_cls_and_name: HashMap<(String, String), Vec<usize>>,
    by_bare_name: HashMap<String, Vec<usize>>,
    // CHA + RTA + XTA Class Hierarchy & Field/Return-Type Graph (`v2.10.0`)
    known_type_fqcns: HashSet<String>,
    type_fqcns_by_short: HashMap<String, Vec<String>>,
    direct_parents: HashMap<String, Vec<String>>,
    transitive_subtypes: HashMap<String, Vec<String>>,
    abstract_or_interface_fqcns: HashSet<String>,
    class_field_types: HashMap<(String, String), String>,
    xta_field_concrete_types: HashMap<(String, String), Vec<String>>,
    rta_instantiated_fqcns: HashSet<String>,
    // Maps `(java_short_cls, java_method)` -> `(c_func_id, binding_kind)`
    jni_map: HashMap<(String, String), (usize, String)>,
    jni_numeric_c_params: HashMap<usize, HashSet<usize>>,
    jni_registered_c_funcs: HashSet<usize>,
    string_consts: HashMap<String, String>,
    external_summaries: HashMap<String, ExternalSummarySpec>,
    has_any_java_files: bool,
    exported_short_classes: HashSet<String>,
    unexported_short_classes: HashSet<String>,
}

impl GlobalIrIndex {
    fn resolve_extra_key(&self, caller_cls: &str, raw_key: &str) -> String {
        let rk = raw_key.trim();
        if rk == "__DATA_URI__" {
            return rk.to_string();
        }
        if let Some(lit) = extract_string_lit(rk) {
            return lit;
        }
        if let Some(v) = self.string_consts.get(rk) {
            return v.clone();
        }
        let short_r = rk.rsplit('.').next().unwrap_or(rk);
        if let Some(v) = self.string_consts.get(&format!("{caller_cls}.{short_r}")) {
            return v.clone();
        }
        if let Some(v) = self.string_consts.get(short_r) {
            return v.clone();
        }
        rk.to_string()
    }

    fn lookup_external_summary(&self, caller: &LoweredFunction, recv_hint: &str, callee_name: &str) -> Option<(String, ExternalSummarySpec)> {
        if self.external_summaries.is_empty() {
            return None;
        }
        let clean_r = recv_hint.trim_start_matches("__").trim();
        let fq_r = caller
            .imports
            .get(clean_r)
            .cloned()
            .unwrap_or_else(|| clean_r.to_string());
        let short_r = fq_r.rsplit('.').next().unwrap_or(&fq_r);
        for cand in [
            format!("{fq_r}.{callee_name}"),
            format!("{short_r}.{callee_name}"),
            callee_name.to_string(),
        ] {
            if let Some(spec) = self.external_summaries.get(&cand) {
                return Some((cand, spec.clone()));
            }
        }
        None
    }

    fn resolve_java_target_fqcns(&self, caller: &LoweredFunction, hint: &str) -> Vec<String> {
        self.unwrap_symbolic_type_fqcns(caller, hint, 0)
    }

    fn lookup_field_type_on_hierarchy(&self, owner_fqcn: &str, field_name: &str) -> Option<String> {
        let mut q = VecDeque::new();
        let mut seen = HashSet::new();
        q.push_back(owner_fqcn.to_string());
        seen.insert(owner_fqcn.to_string());
        while let Some(cur) = q.pop_front() {
            if let Some(fty) = self.class_field_types.get(&(cur.clone(), field_name.to_string())) {
                return Some(fty.clone());
            }
            if let Some(parents) = self.direct_parents.get(&cur) {
                for p in parents {
                    if seen.insert(p.clone()) && seen.len() <= 16 {
                        q.push_back(p.clone());
                    }
                }
            }
        }
        None
    }

    fn find_method_fids_for_fqcn(&self, fqcn: &str, method_name: &str, caller_fid: Option<usize>) -> Vec<usize> {
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        if let Some(ids) = self.by_fqcn_and_name.get(&(fqcn.to_string(), method_name.to_string())) {
            for &id in ids {
                if Some(id) != caller_fid && seen.insert(id) {
                    out.push(id);
                }
            }
        }
        // Upward superclass/interface default-method lookup if not directly declared on `fqcn`
        if out.is_empty() && method_name != "<init>" {
            let mut q = VecDeque::new();
            let mut visited_t = HashSet::new();
            if let Some(ps) = self.direct_parents.get(fqcn) {
                for p in ps {
                    if visited_t.insert(p.clone()) {
                        q.push_back(p.clone());
                    }
                }
            }
            while let Some(anc) = q.pop_front() {
                if let Some(ids) = self.by_fqcn_and_name.get(&(anc.clone(), method_name.to_string())) {
                    for &id in ids {
                        if Some(id) != caller_fid && seen.insert(id) {
                            out.push(id);
                        }
                    }
                    if !out.is_empty() {
                        break;
                    }
                }
                if let Some(ps) = self.direct_parents.get(&anc) {
                    for p in ps {
                        if visited_t.len() < 16 && visited_t.insert(p.clone()) {
                            q.push_back(p.clone());
                        }
                    }
                }
            }
        }
        // Downward CHA + RTA virtual dispatch across transitive subtypes!
        let short_ty = fqcn.rsplit('.').next().unwrap_or(fqcn);
        let should_try_subtypes = method_name != "<init>"
            && !is_generic_jdk_polymorphic_noise(short_ty, method_name)
            && (out.is_empty()
                || self.abstract_or_interface_fqcns.contains(fqcn)
                || self.transitive_subtypes.contains_key(fqcn));
        if should_try_subtypes {
            if let Some(subs) = self.transitive_subtypes.get(fqcn) {
                let mut rta_live_fids = Vec::new();
                let mut all_concrete_fids = Vec::new();
                for sub_fq in subs {
                    if let Some(ids) = self.by_fqcn_and_name.get(&(sub_fq.clone(), method_name.to_string())) {
                        let is_rta = self.rta_instantiated_fqcns.contains(sub_fq);
                        let is_abs = self.abstract_or_interface_fqcns.contains(sub_fq);
                        for &id in ids {
                            if Some(id) == caller_fid {
                                continue;
                            }
                            if is_rta && !rta_live_fids.contains(&id) {
                                rta_live_fids.push(id);
                            }
                            if !is_abs && !all_concrete_fids.contains(&id) {
                                all_concrete_fids.push(id);
                            }
                        }
                    }
                }
                let chosen = if !rta_live_fids.is_empty() {
                    rta_live_fids
                } else {
                    all_concrete_fids
                };
                // Megamorphic cutoff (`<= 8` concrete targets) prevents AST-visitor explosion
                if !chosen.is_empty() && chosen.len() <= 8 {
                    if self.abstract_or_interface_fqcns.contains(fqcn) {
                        out.clear();
                        seen.clear();
                    }
                    for id in chosen {
                        if seen.insert(id) {
                            out.push(id);
                        }
                    }
                }
            }
        }
        out
    }

    fn unwrap_symbolic_type_fqcns(&self, caller: &LoweredFunction, hint: &str, depth: usize) -> Vec<String> {
        if depth > 5 {
            return Vec::new();
        }
        if hint.is_empty() || hint == "this" || hint == caller.class_name || hint == caller.fqcn {
            return vec![caller.fqcn.clone()];
        }
        if let Some(inner) = hint.strip_prefix("__SUPER_OF__(").and_then(|s| s.strip_suffix(')')) {
            let mut out = Vec::new();
            for bfq in self.unwrap_symbolic_type_fqcns(caller, inner, depth + 1) {
                if let Some(ps) = self.direct_parents.get(&bfq) {
                    for p in ps {
                        if !out.contains(p) {
                            out.push(p.clone());
                        }
                    }
                }
            }
            return out;
        }
        if let Some(inner) = hint.strip_prefix("__FLD_OF__(").and_then(|s| s.strip_suffix(')')) {
            if let Some((base_h, fld_n)) = inner.rsplit_once('.') {
                let mut out = Vec::new();
                for bfq in self.unwrap_symbolic_type_fqcns(caller, base_h, depth + 1) {
                    if let Some(fty) = self.lookup_field_type_on_hierarchy(&bfq, fld_n) {
                        if !out.contains(&fty) {
                            out.push(fty);
                        }
                    }
                }
                if out.is_empty() && (base_h == caller.fqcn || base_h == caller.class_name) {
                    return self.unwrap_symbolic_type_fqcns(caller, fld_n, depth + 1);
                }
                return out;
            }
            return Vec::new();
        }
        if let Some(inner) = hint.strip_prefix("__RET_OF__(").and_then(|s| s.strip_suffix(')')) {
            if let Some((base_h, meth_n)) = inner.rsplit_once('.') {
                let mut out = Vec::new();
                for bfq in self.unwrap_symbolic_type_fqcns(caller, base_h, depth + 1) {
                    for mfid in self.find_method_fids_for_fqcn(&bfq, meth_n, None) {
                        let mf = &self.funcs[mfid];
                        if !mf.declared_return_type.is_empty() {
                            let resolved_ret = resolve_type_in_context(
                                &mf.declared_return_type,
                                &mf.package_name,
                                &mf.fqcn,
                                &mf.imports,
                                &self.known_type_fqcns,
                                &self.type_fqcns_by_short,
                            );
                            if !resolved_ret.is_empty() && !out.contains(&resolved_ret) {
                                out.push(resolved_ret);
                            }
                        }
                    }
                }
                return out;
            }
            return Vec::new();
        }

        let mut cands = Vec::new();
        if hint.contains('.') {
            cands.push(hint.to_string());
            if let Some((outer_p, inner_p)) = hint.split_once('.') {
                if let Some(imp_outer) = caller.imports.get(outer_p) {
                    let dc = format!("{imp_outer}${}", inner_p.replace('.', "$"));
                    if !cands.contains(&dc) {
                        cands.push(dc);
                    }
                }
            }
            return cands;
        }
        let outer_fqcn = caller.fqcn.split('$').next().unwrap_or(&caller.fqcn);
        cands.push(format!("{outer_fqcn}${hint}"));
        if caller.fqcn != outer_fqcn {
            cands.push(format!("{}${hint}", caller.fqcn));
        }
        if let Some(imp_fqcn) = caller.imports.get(hint) {
            if !cands.contains(imp_fqcn) {
                cands.push(imp_fqcn.clone());
            }
        }
        if !caller.package_name.is_empty() {
            let sp = format!("{}.{hint}", caller.package_name);
            if !cands.contains(&sp) {
                cands.push(sp);
            }
        } else if !cands.contains(&hint.to_string()) {
            cands.push(hint.to_string());
        }
        if hint.len() >= 4 {
            if let Some(list) = self.type_fqcns_by_short.get(hint) {
                if list.len() == 1 && !cands.contains(&list[0]) {
                    cands.push(list[0].clone());
                }
            }
        }
        cands
    }

    fn resolve_callees(&self, caller_fid: usize, recv_hint: &str, callee_name: &str, is_ctor: bool) -> Vec<(usize, bool)> {
        let caller = &self.funcs[caller_fid];
        if caller.lang != "java" {
            if let Some(j_cls) = recv_hint.strip_prefix("__JNI_UPCALL__:") {
                let short_j = j_cls.rsplit('.').next().unwrap_or(j_cls);
                if let Some(ids) = self.by_fqcn_and_name.get(&(j_cls.to_string(), callee_name.to_string())) {
                    return ids.iter().map(|&id| (id, false)).collect();
                }
                if let Some(ids) = self.by_cls_and_name.get(&(short_j.to_string(), callee_name.to_string())) {
                    return ids.iter().map(|&id| (id, false)).collect();
                }
            }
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
        let is_symbolic = recv_hint.starts_with("__");
        let short_hint = if is_symbolic {
            ""
        } else {
            recv_hint.rsplit('.').next().unwrap_or(recv_hint)
        };
        let eff_short = if !is_symbolic && (short_hint.is_empty() || short_hint == "this") {
            caller.class_name.rsplit('$').next().unwrap_or(&caller.class_name)
        } else {
            short_hint
        };

        // 1. Check JNI cross-language bridge (`Java native` -> `C Java_*` or `RegisterNatives sub_XXXX`)
        if !is_ctor && !eff_short.is_empty() {
            if let Some(&(cfid, _)) = self.jni_map.get(&(eff_short.to_string(), target_m.to_string())) {
                return vec![(cfid, true)];
            }
        }

        // 2. FQCN + Superclass + CHA/RTA Polymorphic Subtype Resolution!
        let mut out_pairs = Vec::new();
        for fq_cand in self.unwrap_symbolic_type_fqcns(caller, recv_hint, 0) {
            if is_ctor {
                if let Some(ids) = self.by_fqcn_and_name.get(&(fq_cand, "<init>".to_string())) {
                    return ids.iter().map(|&id| (id, false)).collect();
                }
                continue;
            }
            for id in self.find_method_fids_for_fqcn(&fq_cand, target_m, Some(caller_fid)) {
                if !out_pairs.contains(&(id, false)) {
                    out_pairs.push((id, false));
                }
            }
            if !out_pairs.is_empty() {
                return out_pairs;
            }
        }

        // 3. Same-class (and superclass / abstract template-method subtype) fallback for unqualified intra-class calls
        if !is_ctor && (recv_hint.is_empty() || recv_hint == "this" || recv_hint == caller.fqcn || recv_hint == caller.class_name) {
            let self_ids = self.find_method_fids_for_fqcn(&caller.fqcn, target_m, Some(caller_fid));
            if !self_ids.is_empty() {
                return self_ids.into_iter().map(|id| (id, false)).collect();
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
            Terminator::Return(_, _) | Terminator::Throw | Terminator::None => {}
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

fn compose_access_path(
    bv: ValueId,
    field: &str,
    val_access_path: &[Option<(ValueId, String)>],
) -> (ValueId, String) {
    if let Some((root_v, ref prefix)) = val_access_path[bv] {
        let depth = prefix.split('.').count();
        if depth < 3 {
            return (root_v, format!("{prefix}.{field}"));
        }
    }
    (bv, field.to_string())
}

fn evaluate_function_ssa(
    fid: usize,
    idx: &GlobalIrIndex,
    summaries: &[FuncSummary],
    global_tainted_fields: &HashMap<(String, String), (String, usize, usize, GuardMask)>,
    global_intent_key_fields: &HashMap<(String, String), (String, GuardMask)>,
    max_hops: usize,
) -> (
    FuncSummary,
    Vec<(String, String, String, usize, usize, GuardMask)>,
    Vec<(String, String, String, GuardMask)>,
    Vec<IrSsaFinding>,
    Option<SsaConstDisproof>,
    GuardMask,
    Vec<ConcreteIpcDispatch>,
    Vec<ExternalCallObs>,
    Vec<BoundaryContractRecord>,
) {
    let f = &idx.funcs[fid];
    let mut facts: Vec<SsaValFact> = vec![SsaValFact::default(); f.num_ssa_values];
    let mut val_access_path: Vec<Option<(ValueId, String)>> = vec![None; f.num_ssa_values];
    let is_ext_entry = idx.is_external_entry_function(fid);
    let is_explicitly_unexported_java = f.lang == "java"
        && !is_ext_entry
        && idx.unexported_short_classes.contains(f.class_name.split('$').next().unwrap_or(&f.class_name));
    let mut local_arg_offset_taint: HashMap<(ValueId, String), BTreeSet<Origin>> = HashMap::new();
    let mut local_arg_offset_fn_targets: HashMap<(ValueId, String), BTreeSet<usize>> = HashMap::new();
    let mut new_tainted_fields = Vec::new();
    let mut new_intent_key_fields = Vec::new();
    let mut findings = Vec::new();
    let mut ipc_dispatches = Vec::new();
    let mut ext_call_obs = Vec::new();
    let mut ext_contracts_fired = Vec::new();
    let mut any_sink_saw_taint = false;
    let mut any_sink_saw_unguarded_taint = false;
    let mut any_sink_present = false;
    let mut saw_infeasible_pruned_sink = false;
    let mut verified_fn_guards: GuardMask = GUARD_NONE;
    let mut pending_selective_guards: GuardMask = GUARD_NONE;
    let mut called_throwing_validator = false;

    let rpo_order = compute_cfg_rpo(&f.blocks);
    for pass in 0..2 {
        let emit_side_effects = pass == 1;
        for &bb_id in &rpo_order {
            let bb = &f.blocks[bb_id];
            let bb_is_feasible = is_atom_set_sat(&bb.path_atoms);

            for phi in &bb.phis {
                let mut merged = SsaValFact {
                    is_const: true,
                    lo: i128::MAX,
                    hi: i128::MIN,
                    ..Default::default()
                };
                let mut first_tainted_guard: Option<GuardMask> = None;
                let mut first_tainted_atoms: Option<BTreeSet<PathAtom>> = None;
                let mut saw_guarded_branch = false;
                let mut saw_unguarded_tainted_branch = false;
                let mut all_tainted_have_upper = true;
                let mut any_tainted_in = false;
                let mut vuln_union: VulnClassMask = 0;
                let mut char_union: CharDangerMask = 0;
                let mut phi_prefix: Option<String> = None;
                let mut all_host_locked = true;
                let mut all_intent_locked = true;
                let mut any_uri_grant = false;
                let mut any_live_in = false;

                for &(pbb, iv) in &phi.incoming {
                    if !is_atom_set_sat(&f.blocks[pbb].path_atoms) {
                        continue;
                    }
                    any_live_in = true;
                    let inf = &facts[iv];
                    if !inf.is_const {
                        merged.is_const = false;
                    }
                    phi_prefix = Some(match phi_prefix {
                        Some(prev_p) => longest_common_prefix(&prev_p, &inf.str_val.prefix),
                        None => inf.str_val.prefix.clone(),
                    });
                    all_host_locked &= inf.str_val.url_host_locked;
                    all_intent_locked &= inf.str_val.intent_component_locked;
                    any_uri_grant |= inf.str_val.intent_has_uri_grant;
                    merged.concrete_types.extend(inf.concrete_types.iter().cloned());
                    merged.fn_targets.extend(inf.fn_targets.iter().copied());
                    for cb in &inf.closures {
                        if !merged.closures.contains(cb) {
                            merged.closures.push(cb.clone());
                        }
                    }
                    if inf.fixed_buf_cap.is_some() {
                        merged.is_fixed_buffer = true;
                        merged.fixed_buf_cap = inf.fixed_buf_cap;
                    }
                    if !inf.origins.is_empty() {
                        any_tainted_in = true;
                        vuln_union |= inf.vuln_class_mask;
                        char_union |= inf.char_danger_mask;
                        merged.origins.extend(inf.origins.iter().cloned());
                        merged.alloc_sized_by.extend(inf.alloc_sized_by.iter().cloned());
                        merged.lo = merged.lo.min(inf.lo);
                        merged.hi = merged.hi.max(inf.hi);
                        if !inf.has_upper_clamp {
                            all_tainted_have_upper = false;
                        }
                        if inf.guards != GUARD_NONE {
                            saw_guarded_branch = true;
                        } else {
                            saw_unguarded_tainted_branch = true;
                        }
                        first_tainted_guard = Some(match first_tainted_guard {
                            Some(g) => g & inf.guards,
                            None => inf.guards,
                        });
                        let mut edge_atoms = inf.taint_atoms.clone();
                        edge_atoms.extend(f.blocks[pbb].path_atoms.iter().cloned());
                        first_tainted_atoms = Some(match first_tainted_atoms {
                            Some(prev_a) => prev_a.intersection(&edge_atoms).cloned().collect(),
                            None => edge_atoms,
                        });
                    }
                }
                if !any_tainted_in {
                    merged.lo = i64::MIN as i128;
                    merged.hi = i64::MAX as i128;
                } else {
                    merged.has_upper_clamp = all_tainted_have_upper;
                }
                if any_tainted_in {
                    merged.vuln_class_mask = vuln_union;
                    merged.char_danger_mask = char_union;
                }
                let mut merged_target_cls = String::new();
                let mut merged_slots: BTreeMap<String, IntentExtraSlotFact> = BTreeMap::new();
                for &(pbb, iv) in &phi.incoming {
                    if !is_atom_set_sat(&f.blocks[pbb].path_atoms) {
                        continue;
                    }
                    merged.shadow_ext_calls.extend(facts[iv].shadow_ext_calls.iter().cloned());
                    if merged_target_cls.is_empty() && !facts[iv].str_val.intent_target_cls.is_empty() {
                        merged_target_cls = facts[iv].str_val.intent_target_cls.clone();
                    }
                    for (sk, sv_f) in &facts[iv].str_val.intent_extra_slots {
                        let ent = merged_slots.entry(sk.clone()).or_default();
                        ent.origins.extend(sv_f.origins.iter().cloned());
                        ent.guards |= sv_f.guards;
                        ent.vuln_mask |= sv_f.vuln_mask;
                        ent.char_mask |= sv_f.char_mask;
                        ent.url_host_locked &= sv_f.url_host_locked;
                    }
                }
                if any_live_in {
                    merged.str_val = StrAbstractVal {
                        prefix: phi_prefix.unwrap_or_default(),
                        url_host_locked: all_host_locked,
                        intent_component_locked: all_intent_locked,
                        intent_has_uri_grant: any_uri_grant,
                        intent_target_cls: if all_intent_locked { merged_target_cls } else { String::new() },
                        intent_extra_slots: merged_slots,
                    };
                }
                merged.guards = first_tainted_guard.unwrap_or(GUARD_NONE);
                merged.taint_atoms = first_tainted_atoms.unwrap_or_default();
                merged.has_partial_phi_guard = saw_guarded_branch && saw_unguarded_tainted_branch;
                facts[phi.dst] = merged;
            }

            for inst in &bb.insts {
                match inst {
                    IrInst::Const { dst } => {
                        facts[*dst] = SsaValFact {
                            is_const: true,
                            vuln_class_mask: 0,
                            char_danger_mask: CHAR_DANGER_NONE,
                            ..Default::default()
                        };
                    }
                    IrInst::ConstStr { dst, lit } => {
                        let pfx: String = lit.chars().take(48).collect();
                        let host_locked = is_locked_http_url_prefix(lit);
                        facts[*dst] = SsaValFact {
                            is_const: true,
                            vuln_class_mask: 0,
                            char_danger_mask: CHAR_DANGER_NONE,
                            str_val: StrAbstractVal {
                                prefix: pfx,
                                url_host_locked: host_locked,
                                intent_component_locked: false,
                                intent_has_uri_grant: false,
                                ..Default::default()
                            },
                            ..Default::default()
                        };
                    }
                    IrInst::MakeClosure {
                        dst,
                        target_hint,
                        fn_name,
                        captured,
                    } => {
                        let mut cbs = Vec::new();
                        let mut cap_facts = Vec::new();
                        for (cname, cvid) in captured {
                            let cf = &facts[*cvid];
                            if !cf.origins.is_empty() && !cf.is_const {
                                cap_facts.push((
                                    cname.clone(),
                                    cf.origins.clone(),
                                    cf.guards,
                                    cf.vuln_class_mask,
                                    cf.char_danger_mask,
                                ));
                            }
                        }
                        let is_ctor_ref = fn_name == "<init>";
                        for (cfid, _) in idx.resolve_callees(fid, target_hint, fn_name, is_ctor_ref) {
                            let b = ClosureBinding {
                                func_id: cfid,
                                captured_facts: cap_facts.clone(),
                            };
                            if !cbs.contains(&b) {
                                cbs.push(b);
                            }
                        }
                        facts[*dst] = SsaValFact {
                            closures: cbs,
                            ..Default::default()
                        };
                    }
                    IrInst::MaskTaint {
                        dst,
                        src,
                        keep_vuln_mask,
                        clear_char_mask,
                    } => {
                        let mut out_f = facts[*src].clone();
                        out_f.vuln_class_mask &= *keep_vuln_mask;
                        out_f.char_danger_mask &= !*clear_char_mask;
                        facts[*dst] = out_f;
                    }
                    IrInst::IntentInit {
                        dst,
                        srcs,
                        component_locked,
                        target_cls,
                        data_uri_val,
                    } => {
                        let mut slots = BTreeMap::new();
                        if let Some(du_v) = data_uri_val {
                            let df = &facts[*du_v];
                            if !df.is_const && !df.origins.is_empty() {
                                slots.insert(
                                    "__DATA_URI__".to_string(),
                                    IntentExtraSlotFact {
                                        origins: df.origins.clone(),
                                        guards: df.guards,
                                        vuln_mask: df.vuln_class_mask,
                                        char_mask: df.char_danger_mask,
                                        url_host_locked: df.str_val.url_host_locked,
                                    },
                                );
                            }
                        }
                        let mut out_f = SsaValFact {
                            is_const: !srcs.is_empty() && srcs.iter().all(|&s| facts[s].is_const),
                            vuln_class_mask: 0,
                            char_danger_mask: CHAR_DANGER_NONE,
                            str_val: StrAbstractVal {
                                prefix: String::new(),
                                url_host_locked: false,
                                intent_component_locked: *component_locked,
                                intent_has_uri_grant: false,
                                intent_target_cls: target_cls.clone(),
                                intent_extra_slots: slots,
                            },
                            ..Default::default()
                        };
                        let mut g_acc: Option<GuardMask> = None;
                        for &sv in srcs {
                            let sf = &facts[sv];
                            if !sf.origins.is_empty() && !sf.is_const {
                                out_f.origins.extend(sf.origins.iter().cloned());
                                out_f.vuln_class_mask |= sf.vuln_class_mask;
                                out_f.char_danger_mask |= sf.char_danger_mask;
                                out_f.taint_atoms.extend(sf.taint_atoms.iter().cloned());
                                g_acc = Some(match g_acc {
                                    Some(g) => g & sf.guards,
                                    None => sf.guards,
                                });
                            }
                        }
                        out_f.guards = g_acc.unwrap_or(GUARD_NONE);
                        facts[*dst] = out_f;
                    }
                    IrInst::IntentMutate {
                        dst,
                        base,
                        extra_key,
                        extra_val,
                        set_locked,
                        set_target_cls,
                        add_uri_grant,
                    } => {
                        let mut out_f = facts[*base].clone();
                        if let Some(lock_v) = set_locked {
                            out_f.str_val.intent_component_locked = *lock_v;
                        }
                        if let Some(tcls_new) = set_target_cls {
                            out_f.str_val.intent_target_cls = tcls_new.clone();
                        }
                        if *add_uri_grant {
                            out_f.str_val.intent_has_uri_grant = true;
                        }
                        if let Some(ev) = extra_val {
                            let ef = &facts[*ev];
                            if !ef.is_const {
                                out_f.is_const = false;
                            }
                            if let Some(raw_ek) = extra_key {
                                let res_ek = idx.resolve_extra_key(&f.class_name, raw_ek);
                                if !res_ek.is_empty() {
                                    if ef.is_const || ef.origins.is_empty() {
                                        out_f.str_val.intent_extra_slots.remove(&res_ek);
                                    } else {
                                        out_f.str_val.intent_extra_slots.insert(
                                            res_ek,
                                            IntentExtraSlotFact {
                                                origins: ef.origins.clone(),
                                                guards: ef.guards,
                                                vuln_mask: ef.vuln_class_mask,
                                                char_mask: ef.char_danger_mask,
                                                url_host_locked: ef.str_val.url_host_locked,
                                            },
                                        );
                                    }
                                }
                            }
                            if (!out_f.str_val.intent_component_locked || out_f.str_val.intent_has_uri_grant)
                                && !ef.origins.is_empty()
                            {
                                out_f.origins.extend(ef.origins.iter().cloned());
                                out_f.vuln_class_mask |= ef.vuln_class_mask;
                                out_f.char_danger_mask |= ef.char_danger_mask;
                                out_f.taint_atoms.extend(ef.taint_atoms.iter().cloned());
                            }
                        }
                        facts[*dst] = out_f;
                    }
                    IrInst::IntentExtraSource {
                        dst,
                        raw_key,
                        label,
                        line,
                    } => {
                        let mut origs = BTreeSet::new();
                        let mut t_atoms = BTreeSet::new();
                        if bb_is_feasible {
                            let res_k = idx.resolve_extra_key(&f.class_name, raw_key);
                            if !res_k.is_empty() {
                                origs.insert(Origin::IntentExtra(res_k));
                            }
                            let root_short_cls = f.class_name.split('$').next().unwrap_or(&f.class_name);
                            let allow_direct_intent_src = is_ext_entry
                                || idx.exported_short_classes.contains(root_short_cls)
                                || (idx.exported_short_classes.is_empty() && !is_explicitly_unexported_java);
                            if allow_direct_intent_src {
                                origs.insert(Origin::DirectSource(label.clone(), *line));
                            }
                            t_atoms.extend(bb.path_atoms.iter().cloned());
                        }
                        let is_num = is_numeric_source_api(label);
                        facts[*dst] = SsaValFact {
                            origins: origs,
                            taint_atoms: t_atoms,
                            vuln_class_mask: if is_num { VULN_MASK_NUMERIC_ONLY } else { VULN_MASK_ALL },
                            char_danger_mask: if is_num { CHAR_DANGER_NONE } else { CHAR_DANGER_ALL },
                            ..Default::default()
                        };
                    }
                    IrInst::FuncRef { dst, fn_name } => {
                        let mut targets = BTreeSet::new();
                        if let Some(ids) = idx.by_bare_name.get(fn_name) {
                            for &cid in ids {
                                if idx.funcs[cid].lang != "java" {
                                    targets.insert(cid);
                                }
                            }
                        }
                        facts[*dst] = SsaValFact {
                            fn_targets: targets,
                            ..Default::default()
                        };
                    }
                    IrInst::Param { dst, idx: pidx } => {
                        let mut origs = BTreeSet::new();
                        origs.insert(Origin::Param(*pidx));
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
                        let is_jni_num_p = idx
                            .jni_numeric_c_params
                            .get(&fid)
                            .map(|s| s.contains(pidx))
                            .unwrap_or(false);
                        facts[*dst] = SsaValFact {
                            origins: origs,
                            vuln_class_mask: if is_jni_num_p { VULN_MASK_NUMERIC_ONLY } else { VULN_MASK_ALL },
                            char_danger_mask: if is_jni_num_p { CHAR_DANGER_NONE } else { CHAR_DANGER_ALL },
                            ..Default::default()
                        };
                    }
                    IrInst::FixedBuffer { dst, cap_bytes } => {
                        facts[*dst] = SsaValFact {
                            is_fixed_buffer: true,
                            fixed_buf_cap: *cap_bytes,
                            ..Default::default()
                        };
                    }
                    IrInst::DirectSource { dst, label, line } => {
                        let mut origs = BTreeSet::new();
                        let mut t_atoms = BTreeSet::new();
                        if bb_is_feasible {
                            origs.insert(Origin::DirectSource(label.clone(), *line));
                            t_atoms.extend(bb.path_atoms.iter().cloned());
                        }
                        let is_num = is_numeric_source_api(label);
                        facts[*dst] = SsaValFact {
                            origins: origs,
                            taint_atoms: t_atoms,
                            vuln_class_mask: if is_num { VULN_MASK_NUMERIC_ONLY } else { VULN_MASK_ALL },
                            char_danger_mask: if is_num { CHAR_DANGER_NONE } else { CHAR_DANGER_ALL },
                            ..Default::default()
                        };
                    }
                    IrInst::Copy { dst, srcs, add_guard } => {
                        let mut out_f = SsaValFact {
                            is_const: !srcs.is_empty() && srcs.iter().all(|&s| facts[s].is_const),
                            vuln_class_mask: 0,
                            char_danger_mask: CHAR_DANGER_NONE,
                            ..Default::default()
                        };
                        if let Some(&first_sv) = srcs.first() {
                            let f0 = &facts[first_sv];
                            if f0.str_val.url_host_locked {
                                out_f.str_val.prefix = f0.str_val.prefix.clone();
                                out_f.str_val.url_host_locked = true;
                            } else if srcs.len() == 1 {
                                out_f.str_val = f0.str_val.clone();
                            }
                        }
                        let mut g_acc: Option<GuardMask> = None;
                        let mut atoms_acc: Option<BTreeSet<PathAtom>> = None;
                        for &sv in srcs {
                            let sf = &facts[sv];
                            out_f.shadow_ext_calls.extend(sf.shadow_ext_calls.iter().cloned());
                            out_f.concrete_types.extend(sf.concrete_types.iter().cloned());
                            out_f.fn_targets.extend(sf.fn_targets.iter().copied());
                            for cb in &sf.closures {
                                if !out_f.closures.contains(cb) {
                                    out_f.closures.push(cb.clone());
                                }
                            }
                            if sf.fixed_buf_cap.is_some() {
                                out_f.is_fixed_buffer = true;
                                out_f.fixed_buf_cap = sf.fixed_buf_cap;
                            }
                            if !sf.origins.is_empty() {
                                out_f.origins.extend(sf.origins.iter().cloned());
                                out_f.vuln_class_mask |= sf.vuln_class_mask;
                                out_f.char_danger_mask |= sf.char_danger_mask;
                                out_f.has_partial_phi_guard |= sf.has_partial_phi_guard;
                                if sf.has_upper_clamp {
                                    out_f.has_upper_clamp = true;
                                    out_f.hi = sf.hi;
                                    out_f.lo = sf.lo;
                                }
                                g_acc = Some(match g_acc {
                                    Some(g) => g & sf.guards,
                                    None => sf.guards,
                                });
                                atoms_acc = Some(match atoms_acc {
                                    Some(pa) => pa.intersection(&sf.taint_atoms).cloned().collect(),
                                    None => sf.taint_atoms.clone(),
                                });
                            }
                            out_f.alloc_sized_by.extend(sf.alloc_sized_by.iter().cloned());
                            if sf.alloc_wraps_32bit {
                                out_f.alloc_wraps_32bit = true;
                                out_f.alloc_mul_scale = sf.alloc_mul_scale;
                                out_f.alloc_add_offset = sf.alloc_add_offset;
                            }
                        }
                        if srcs.len() == 1 && val_access_path[srcs[0]].is_some() {
                            val_access_path[*dst] = val_access_path[srcs[0]].clone();
                        }
                        let mut eff_g = g_acc.unwrap_or(GUARD_NONE) | *add_guard;
                        if srcs.len() == 2 && (eff_g & GUARD_PATH_CANONICAL) == 0 {
                            let f0 = &facts[srcs[0]];
                            let f1 = &facts[srcs[1]];
                            let f0_param_only = !f0.origins.is_empty() && f0.origins.iter().all(|o| matches!(o, Origin::Param(_)));
                            let f1_param_only = !f1.origins.is_empty() && f1.origins.iter().all(|o| matches!(o, Origin::Param(_)));
                            if ((f0.guards & GUARD_PATH_CANONICAL) != 0 && f1_param_only)
                                || ((f1.guards & GUARD_PATH_CANONICAL) != 0 && f0_param_only)
                            {
                                eff_g |= GUARD_PATH_CANONICAL;
                            }
                        }
                        if out_f.origins.is_empty() && !out_f.is_const {
                            out_f.vuln_class_mask = VULN_MASK_ALL;
                            out_f.char_danger_mask = CHAR_DANGER_ALL;
                        }
                        out_f.guards = eff_g;
                        out_f.taint_atoms = atoms_acc.unwrap_or_default();
                        facts[*dst] = out_f;
                    }
                    IrInst::RefineGuard {
                        dst,
                        src,
                        add_guard,
                        clamp_lo,
                        clamp_hi,
                    } => {
                        let mut out_f = facts[*src].clone();
                        out_f.guards |= *add_guard;
                        if let Some(clo) = clamp_lo {
                            out_f.lo = out_f.lo.max(*clo);
                        }
                        if let Some(chi) = clamp_hi {
                            out_f.hi = if out_f.has_upper_clamp {
                                out_f.hi.min(*chi)
                            } else {
                                *chi
                            };
                            out_f.has_upper_clamp = true;
                        }
                        facts[*dst] = out_f;
                    }
                    IrInst::AllocDynamic {
                        dst,
                        size_val,
                        mul_scale,
                        add_offset,
                        wraps_32bit,
                    } => {
                        let sf = &facts[*size_val];
                        facts[*dst] = SsaValFact {
                            alloc_sized_by: sf.origins.clone(),
                            alloc_mul_scale: *mul_scale,
                            alloc_add_offset: *add_offset,
                            alloc_wraps_32bit: *wraps_32bit,
                            ..Default::default()
                        };
                    }
                    IrInst::LoadField { dst, base, owner_hint, field } => {
                        let mut origs = BTreeSet::new();
                        let mut g = GUARD_NONE;
                        let mut fn_targs = BTreeSet::new();
                        let mut load_ctypes = BTreeSet::new();
                        let is_local_slot = base.is_some()
                            && (field.starts_with("key:") || field.starts_with("idx:") || field.starts_with("off_"));

                        if let Some(bv) = base {
                            let (root_v, chained_fld) = compose_access_path(*bv, field, &val_access_path);
                            val_access_path[*dst] = Some((root_v, chained_fld.clone()));
                            if let Some(off_origs) = local_arg_offset_taint.get(&(root_v, chained_fld.clone())) {
                                origs.extend(off_origs.iter().cloned());
                            } else if let Some(off_origs) = local_arg_offset_taint.get(&(*bv, field.clone())) {
                                origs.extend(off_origs.iter().cloned());
                            }
                            if let Some(fts) = local_arg_offset_fn_targets.get(&(root_v, chained_fld.clone())) {
                                fn_targs.extend(fts.iter().copied());
                            } else if let Some(fts) = local_arg_offset_fn_targets.get(&(*bv, field.clone())) {
                                fn_targs.extend(fts.iter().copied());
                            }
                            for o in &facts[root_v].origins {
                                if let Origin::Param(pidx) = o {
                                    origs.insert(Origin::ArgOffset(*pidx, chained_fld.clone()));
                                }
                            }
                        }

                        if !is_local_slot {
                            let eff_cls = if base.is_none() || owner_hint.is_empty() || *owner_hint == f.class_name || *owner_hint == f.fqcn {
                                f.fqcn.clone()
                            } else {
                                idx.resolve_java_target_fqcns(f, owner_hint).into_iter().next().unwrap_or_else(|| owner_hint.clone())
                            };
                            if !eff_cls.is_empty() {
                                origs.insert(Origin::ClassField(eff_cls.clone(), field.clone()));
                                if let Some(xta_tys) = idx.xta_field_concrete_types.get(&(eff_cls.clone(), field.clone())) {
                                    load_ctypes.extend(xta_tys.iter().cloned());
                                }
                                if f.is_serializable_cls && matches!(f.method_name.as_str(), "finalize" | "readObject" | "readResolve") {
                                    origs.insert(Origin::DirectSource(format!("serializable_field:{field}"), f.start_line));
                                }
                                if let Some((ik_name, ik_g)) = global_intent_key_fields.get(&(eff_cls.clone(), field.clone())) {
                                    origs.insert(Origin::IntentExtra(ik_name.clone()));
                                    g |= *ik_g;
                                }
                                let f_root_fq = f.fqcn.split('$').next().unwrap_or(&f.fqcn);
                                let same_comp_writer = |wfid_chk: usize| -> bool {
                                    let w_fq = &idx.funcs[wfid_chk].fqcn;
                                    let w_root = w_fq.split('$').next().unwrap_or(w_fq);
                                    w_root == f_root_fq
                                        || idx.transitive_subtypes.get(w_root).map(|s| s.iter().any(|x| x == f_root_fq)).unwrap_or(false)
                                        || idx.transitive_subtypes.get(f_root_fq).map(|s| s.iter().any(|x| x == w_root)).unwrap_or(false)
                                };
                                if f.enclosing_parent.is_none() {
                                    if let Some((src_lbl, wfid, wline, wg)) = global_tainted_fields.get(&(eff_cls.clone(), field.clone())) {
                                        if same_comp_writer(*wfid) {
                                            origs.insert(Origin::DirectSource(src_lbl.clone(), *wline));
                                            g |= *wg;
                                        }
                                    } else if let Some(parents) = idx.direct_parents.get(&eff_cls) {
                                        for p_fq in parents {
                                            if let Some((src_lbl, wfid, wline, wg)) = global_tainted_fields.get(&(p_fq.clone(), field.clone())) {
                                                if same_comp_writer(*wfid) {
                                                    origs.insert(Origin::DirectSource(src_lbl.clone(), *wline));
                                                    g |= *wg;
                                                    break;
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        facts[*dst] = SsaValFact {
                            origins: origs,
                            guards: g,
                            concrete_types: load_ctypes,
                            fn_targets: fn_targs,
                            ..Default::default()
                        };
                    }
                    IrInst::StoreField { base, owner_hint, field, val, line } => {
                        let vf = &facts[*val];
                        let is_local_slot = base.is_some()
                            && (field.starts_with("key:") || field.starts_with("idx:") || field.starts_with("off_"));
                        if let Some(bv) = base {
                            let (root_v, chained_fld) = compose_access_path(*bv, field, &val_access_path);
                            if vf.is_const && vf.origins.is_empty() {
                                local_arg_offset_taint.remove(&(root_v, chained_fld.clone()));
                            } else if !vf.origins.is_empty() && bb_is_feasible {
                                local_arg_offset_taint
                                    .entry((root_v, chained_fld.clone()))
                                    .or_default()
                                    .extend(vf.origins.iter().cloned());
                            }
                            if !vf.fn_targets.is_empty() {
                                local_arg_offset_fn_targets
                                    .entry((root_v, chained_fld))
                                    .or_default()
                                    .extend(vf.fn_targets.iter().copied());
                            }
                        }
                        if emit_side_effects && !vf.origins.is_empty() && !is_local_slot && bb_is_feasible {
                            let eff_cls = if base.is_none() || owner_hint.is_empty() || *owner_hint == f.class_name || *owner_hint == f.fqcn {
                                f.fqcn.clone()
                            } else {
                                idx.resolve_java_target_fqcns(f, owner_hint).into_iter().next().unwrap_or_else(|| owner_hint.clone())
                            };
                            for o in &vf.origins {
                                if let Origin::IntentExtra(ik) = o {
                                    if !eff_cls.is_empty() {
                                        new_intent_key_fields.push((eff_cls.clone(), field.clone(), ik.clone(), vf.guards));
                                    }
                                }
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
                    IrInst::StoreOutParam { .. } => {}
                    IrInst::Call {
                        dst,
                        receiver,
                        receiver_type_hint,
                        callee_name,
                        indirect_callee,
                        args,
                        out_writes,
                        line,
                        is_constructor,
                    } => {
                        if let Some(real_spec) = receiver_type_hint.strip_prefix("__GUARD_REFINE__:") {
                            let mut rparts = real_spec.rsplitn(3, "::");
                            let target_arg_idx = rparts.next().and_then(|s| s.parse::<usize>().ok()).unwrap_or(0);
                            let g_callee = rparts.next().unwrap_or(callee_name.as_str());
                            let g_recv = rparts.next().unwrap_or("");
                            if let (Some(d), Some(&av)) = (dst, args.first()) {
                                let mut out_f = facts[av].clone();
                                let mut cands: Vec<(usize, bool)> = Vec::new();
                                if f.lang == "java" {
                                    if let Some(rv) = receiver {
                                        for ct in &facts[*rv].concrete_types {
                                            for pair in idx.resolve_callees(fid, ct, g_callee, false) {
                                                if !cands.contains(&pair) {
                                                    cands.push(pair);
                                                }
                                            }
                                        }
                                    }
                                }
                                if cands.is_empty() {
                                    cands = idx.resolve_callees(fid, g_recv, g_callee, false);
                                }
                                let has_real = cands.iter().any(|&(cfid, _)| !idx.funcs[cfid].is_disabled_noop_stub);
                                let mut must_gm: Option<GuardMask> = None;
                                for &(cfid, _) in &cands {
                                    if has_real && idx.funcs[cfid].is_disabled_noop_stub {
                                        continue;
                                    }
                                    let mut cg_here = GUARD_NONE;
                                    for &(gp_idx, gm) in &summaries[cfid].param_guards {
                                        if gp_idx == target_arg_idx {
                                            cg_here |= gm;
                                        }
                                    }
                                    for &(gp_idx, gm) in &summaries[cfid].normal_exit_param_guards {
                                        if gp_idx == target_arg_idx {
                                            cg_here |= gm;
                                        }
                                    }
                                    must_gm = Some(match must_gm {
                                        Some(prev) => prev & cg_here,
                                        None => cg_here,
                                    });
                                }
                                let eff_gm = must_gm.unwrap_or(GUARD_NONE);
                                if eff_gm != GUARD_NONE {
                                    out_f.guards |= eff_gm;
                                    if bb_is_feasible && !any_sink_saw_unguarded_taint && !out_f.is_const {
                                        verified_fn_guards |= eff_gm;
                                    }
                                }
                                facts[*d] = out_f;
                            }
                            continue;
                        }

                        let mut callees: Vec<(usize, bool)> = Vec::new();
                        let mut invoked_closure_bindings: Vec<(ClosureBinding, Vec<SsaValFact>, bool)> = Vec::new();

                        if !*is_constructor && f.lang == "java" {
                            if let Some(rv) = receiver {
                                if !facts[*rv].closures.is_empty() {
                                    let call_arg_facts: Vec<SsaValFact> = args.iter().map(|&av| facts[av].clone()).collect();
                                    for cb in &facts[*rv].closures {
                                        invoked_closure_bindings.push((cb.clone(), call_arg_facts.clone(), true));
                                    }
                                }
                                if !facts[*rv].concrete_types.is_empty() {
                                    for ct in &facts[*rv].concrete_types {
                                        for pair in idx.resolve_callees(fid, ct, callee_name, false) {
                                            if !callees.contains(&pair) {
                                                callees.push(pair);
                                            }
                                        }
                                    }
                                }
                            }
                            let is_zero_arg_exec = matches!(
                                callee_name.as_str(),
                                "execute" | "submit" | "post" | "postDelayed" | "postAtFrontOfQueue" | "runOnUiThread" | "runAsync" | "supplyAsync" | "fromCallable" | "defer"
                            );
                            let is_elem_hof = matches!(
                                callee_name.as_str(),
                                "forEach" | "map" | "flatMap" | "filter" | "ifPresent" | "onSuccess" | "subscribe" | "doOnNext" | "doOnSuccess" | "let" | "also"
                            );
                            if is_zero_arg_exec || is_elem_hof {
                                let synth_args: Vec<SsaValFact> = if is_elem_hof {
                                    receiver.map(|rv| vec![facts[rv].clone()]).unwrap_or_default()
                                } else {
                                    Vec::new()
                                };
                                let flows_ret = matches!(callee_name.as_str(), "map" | "flatMap" | "supplyAsync" | "submit" | "fromCallable" | "defer" | "let" | "also" | "doOnNext" | "doOnSuccess");
                                for &av in args {
                                    for cb in &facts[av].closures {
                                        invoked_closure_bindings.push((cb.clone(), synth_args.clone(), flows_ret));
                                    }
                                }
                            }
                        }
                        if callees.is_empty() {
                            callees = idx.resolve_callees(fid, receiver_type_hint, callee_name, *is_constructor);
                        }
                        if let Some(ic_v) = indirect_callee {
                            for &tfid in &facts[*ic_v].fn_targets {
                                if !callees.contains(&(tfid, false)) {
                                    callees.push((tfid, false));
                                }
                            }
                        }

                        let mut ret_fact = SsaValFact::default();
                        if *is_constructor && !receiver_type_hint.is_empty() {
                            ret_fact.concrete_types.insert(receiver_type_hint.clone());
                            let short_ctor = receiver_type_hint.rsplit('.').next().unwrap_or(receiver_type_hint);
                            if matches!(short_ctor, "Thread" | "HandlerThread") {
                                for &av in args {
                                    for cb in &facts[av].closures {
                                        if !ret_fact.closures.contains(cb) {
                                            ret_fact.closures.push(cb.clone());
                                        }
                                    }
                                }
                            }
                        }
                        let mut out_accum: Vec<(SsaValFact, bool)> = vec![(SsaValFact::default(), false); out_writes.len()];
                        let has_real_callee = callees.iter().any(|&(cfid, _)| !idx.funcs[cfid].is_disabled_noop_stub);
                        let active_guard_callees: Vec<(usize, bool)> = callees
                            .iter()
                            .copied()
                            .filter(|&(cfid, _)| !has_real_callee || !idx.funcs[cfid].is_disabled_noop_stub)
                            .collect();

                        let mut post_call_param_guards: Option<HashMap<usize, GuardMask>> = None;
                        let mut must_bool_param_guards: Option<HashMap<usize, GuardMask>> = None;
                        let mut must_ret_callee_guard: Option<GuardMask> = None;

                        for &(cfid_chk, is_jni_chk) in &active_guard_callees {
                            let csum_chk = &summaries[cfid_chk];
                            let ashift = if is_jni_chk { 2usize } else { 0usize };
                            let mut cur_map: HashMap<usize, GuardMask> = HashMap::new();
                            for &(p_idx, gm) in &csum_chk.normal_exit_param_guards {
                                if p_idx >= ashift && gm != GUARD_NONE {
                                    *cur_map.entry(p_idx - ashift).or_insert(GUARD_NONE) |= gm;
                                }
                            }
                            post_call_param_guards = Some(match post_call_param_guards {
                                None => cur_map,
                                Some(prev) => prev
                                    .into_iter()
                                    .filter_map(|(k, v)| cur_map.get(&k).map(|&cv| (k, v & cv)))
                                    .filter(|&(_, m)| m != GUARD_NONE)
                                    .collect(),
                            });

                            let mut cur_bool_map: HashMap<usize, GuardMask> = HashMap::new();
                            for &(gp_idx, gm) in &csum_chk.param_guards {
                                if gp_idx >= ashift && gm != GUARD_NONE {
                                    *cur_bool_map.entry(gp_idx - ashift).or_insert(GUARD_NONE) |= gm;
                                }
                            }
                            must_bool_param_guards = Some(match must_bool_param_guards {
                                None => cur_bool_map,
                                Some(prev) => prev
                                    .into_iter()
                                    .filter_map(|(k, v)| cur_bool_map.get(&k).map(|&cv| (k, v & cv)))
                                    .filter(|&(_, m)| m != GUARD_NONE)
                                    .collect(),
                            });

                            let mut callee_ret_cg = GUARD_NONE;
                            for (p_idx, cg, _, _, _) in &csum_chk.param_to_ret {
                                if *p_idx >= ashift {
                                    if let Some(&caller_arg_v) = args.get(*p_idx - ashift) {
                                        callee_ret_cg |= facts[caller_arg_v].guards | *cg;
                                    }
                                }
                            }
                            must_ret_callee_guard = Some(match must_ret_callee_guard {
                                None => callee_ret_cg,
                                Some(prev) => prev & callee_ret_cg,
                            });
                        }

                        if !active_guard_callees.is_empty() {
                            let mut must_vmask_map: Option<HashMap<usize, (VulnClassMask, CharDangerMask)>> = None;
                            for &(cfid_chk, is_jni_chk) in &active_guard_callees {
                                let ashift = if is_jni_chk { 2usize } else { 0usize };
                                let mut cur_vm: HashMap<usize, (VulnClassMask, CharDangerMask)> = HashMap::new();
                                for &(p_idx, vm, cm) in &summaries[cfid_chk].normal_exit_param_vuln_masks {
                                    if p_idx >= ashift {
                                        cur_vm.insert(p_idx - ashift, (vm, cm));
                                    }
                                }
                                must_vmask_map = Some(match must_vmask_map {
                                    None => cur_vm,
                                    Some(prev) => prev
                                        .into_iter()
                                        .filter_map(|(k, (v1, c1))| cur_vm.get(&k).map(|&(v2, c2)| (k, (v1 | v2, c1 & c2))))
                                        .collect(),
                                });
                            }
                            if let Some(vmap) = must_vmask_map {
                                if !vmap.is_empty() {
                                    called_throwing_validator = true;
                                }
                                for (caller_arg_idx, (vm, cm)) in vmap {
                                    if let Some(&caller_arg_v) = args.get(caller_arg_idx) {
                                        if !facts[caller_arg_v].is_const {
                                            facts[caller_arg_v].vuln_class_mask &= vm;
                                            facts[caller_arg_v].char_danger_mask &= !cm;
                                        }
                                    }
                                }
                            }
                        }

                        if let Some(must_map) = post_call_param_guards {
                            if !must_map.is_empty() {
                                called_throwing_validator = true;
                            }
                            for (caller_arg_idx, gm) in must_map {
                                if let Some(&caller_arg_v) = args.get(caller_arg_idx) {
                                    if !facts[caller_arg_v].is_const {
                                        facts[caller_arg_v].guards |= gm;
                                        if bb_is_feasible && bb.path_atoms.is_empty() {
                                            if !any_sink_saw_unguarded_taint {
                                                verified_fn_guards |= gm;
                                            }
                                            let val_origs = facts[caller_arg_v].origins.clone();
                                            if !val_origs.is_empty() {
                                                for prev_vid in 0..caller_arg_v {
                                                    if !facts[prev_vid].is_const && facts[prev_vid].origins == val_origs {
                                                        facts[prev_vid].guards |= gm;
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }

                        if let Some(must_bmap) = must_bool_param_guards {
                            for (caller_arg_idx, gm) in must_bmap {
                                if let Some(&caller_arg_v) = args.get(caller_arg_idx) {
                                    let af = &facts[caller_arg_v];
                                    if !af.origins.is_empty() {
                                        ret_fact.bool_guard_on_origins.push((af.origins.clone(), gm));
                                    }
                                }
                            }
                        }
                        if let Some(must_rcg) = must_ret_callee_guard {
                            if must_rcg != GUARD_NONE {
                                ret_fact.guards |= must_rcg;
                                let any_nonconst_arg = args.iter().any(|&av| !facts[av].is_const);
                                if any_nonconst_arg && bb_is_feasible && bb.path_atoms.is_empty() && !any_sink_saw_unguarded_taint {
                                    verified_fn_guards |= must_rcg;
                                }
                            }
                        }

                        let mut ret_vuln_union: VulnClassMask = 0;
                        let mut ret_char_union: CharDangerMask = 0;
                        let mut saw_any_ret_flow = false;
                        let mut all_ret_host_locked = true;
                        let mut all_ret_intent_locked = true;
                        let mut any_ret_uri_grant = false;

                        for &(cfid_cb, is_jni_cb) in &callees {
                            let ashift_cb = if is_jni_cb { 2usize } else { 0usize };
                            for cb_eff in &summaries[cfid_cb].callback_effects {
                                if cb_eff.cb_param_idx >= ashift_cb {
                                    if let Some(&cb_arg_v) = args.get(cb_eff.cb_param_idx - ashift_cb) {
                                        let mut synth_facts = Vec::with_capacity(cb_eff.arg_specs.len());
                                        for spec in &cb_eff.arg_specs {
                                            let mut sf = SsaValFact {
                                                guards: spec.guards,
                                                vuln_class_mask: 0,
                                                char_danger_mask: CHAR_DANGER_NONE,
                                                str_val: spec.str_val.clone(),
                                                ..Default::default()
                                            };
                                            for o in &spec.origins {
                                                match o {
                                                    Origin::Param(src_p) if *src_p >= ashift_cb => {
                                                        if let Some(&outer_v) = args.get(*src_p - ashift_cb) {
                                                            let of = &facts[outer_v];
                                                            sf.origins.extend(of.origins.iter().cloned());
                                                            sf.guards |= of.guards;
                                                            sf.vuln_class_mask |= of.vuln_class_mask & spec.vuln_mask;
                                                            sf.char_danger_mask |= of.char_danger_mask & spec.char_mask;
                                                            sf.taint_atoms.extend(of.taint_atoms.iter().cloned());
                                                            if of.str_val.url_host_locked {
                                                                sf.str_val.url_host_locked = true;
                                                            }
                                                            if of.str_val.intent_component_locked {
                                                                sf.str_val.intent_component_locked = true;
                                                            }
                                                            sf.str_val.intent_has_uri_grant |= of.str_val.intent_has_uri_grant;
                                                        }
                                                    }
                                                    Origin::DirectSource(lbl, sln) => {
                                                        sf.origins.insert(Origin::DirectSource(lbl.clone(), *sln));
                                                        sf.vuln_class_mask |= spec.vuln_mask;
                                                        sf.char_danger_mask |= spec.char_mask;
                                                    }
                                                    _ => {}
                                                }
                                            }
                                            synth_facts.push(sf);
                                        }
                                        for cb_bind in &facts[cb_arg_v].closures {
                                            invoked_closure_bindings.push((cb_bind.clone(), synth_facts.clone(), cb_eff.ret_flows_to_ret));
                                        }
                                        for &fn_fid in &facts[cb_arg_v].fn_targets {
                                            invoked_closure_bindings.push((
                                                ClosureBinding {
                                                    func_id: fn_fid,
                                                    captured_facts: Vec::new(),
                                                },
                                                synth_facts.clone(),
                                                cb_eff.ret_flows_to_ret,
                                            ));
                                        }
                                    }
                                }
                            }
                        }

                        for (cb_bind, cb_args, flows_to_ret) in &invoked_closure_bindings {
                            let cb_fid = cb_bind.func_id;
                            let cb_sum = &summaries[cb_fid];
                            if *flows_to_ret {
                                for (p_idx, cg, vm, cm, sv) in &cb_sum.param_to_ret {
                                    if let Some(af) = cb_args.get(*p_idx) {
                                        if !af.origins.is_empty() {
                                            saw_any_ret_flow = true;
                                            ret_fact.origins.extend(af.origins.iter().cloned());
                                            ret_fact.guards |= af.guards | *cg;
                                            ret_vuln_union |= af.vuln_class_mask & *vm;
                                            ret_char_union |= af.char_danger_mask & *cm;
                                            all_ret_host_locked &= af.str_val.url_host_locked || sv.url_host_locked;
                                            all_ret_intent_locked &= af.str_val.intent_component_locked || sv.intent_component_locked;
                                            any_ret_uri_grant |= af.str_val.intent_has_uri_grant || sv.intent_has_uri_grant;
                                            if *cg != GUARD_NONE && bb_is_feasible && bb.path_atoms.is_empty() && !any_sink_saw_unguarded_taint {
                                                verified_fn_guards |= *cg;
                                            }
                                        }
                                    }
                                }
                                for (cap_name, cg, vm, cm) in &cb_sum.captured_to_ret {
                                    for (bname, borigs, bg, bvm, bcm) in &cb_bind.captured_facts {
                                        if bname == cap_name && !borigs.is_empty() {
                                            saw_any_ret_flow = true;
                                            ret_fact.origins.extend(borigs.iter().cloned());
                                            ret_fact.guards |= *bg | *cg;
                                            ret_vuln_union |= *bvm & *vm;
                                            ret_char_union |= *bcm & *cm;
                                            all_ret_host_locked = false;
                                            all_ret_intent_locked = false;
                                        }
                                    }
                                }
                            }
                            if emit_side_effects && bb_is_feasible {
                                for psink in &cb_sum.param_to_sinks {
                                    if psink.hops >= max_hops {
                                        continue;
                                    }
                                    if let Some(af) = cb_args.get(psink.param_idx) {
                                        if af.is_const || af.origins.is_empty() || !are_atoms_compatible(&af.taint_atoms, &bb.path_atoms) {
                                            continue;
                                        }
                                        any_sink_present = true;
                                        any_sink_saw_taint = true;
                                        if is_sink_blocked_by_profile_or_lock(af, psink.sink_kind, &psink.sink_api) {
                                            if psink.sink_kind != SinkKind::IntentRedirect { pending_selective_guards |= psink.sink_kind.primary_guard_bit(); }
                                            continue;
                                        }
                                        let tot_g = af.guards | psink.guards;
                                        if (tot_g & psink.sink_kind.required_guards()) != 0 {
                                            continue;
                                        }
                                        any_sink_saw_unguarded_taint = true;
                                        for o in &af.origins {
                                            if let Origin::DirectSource(slbl, sline) = o {
                                                let sink_fn = &idx.funcs[psink.sink_func_id];
                                                let mut chain = vec![
                                                    IrWitnessStep {
                                                        symbol: f.symbol.clone(),
                                                        rel_path: f.rel_path.clone(),
                                                        line: *sline,
                                                        role: "entry_source".to_string(),
                                                        detail: format!("reads untrusted `{slbl}`"),
                                                    },
                                                    IrWitnessStep {
                                                        symbol: idx.funcs[cb_fid].symbol.clone(),
                                                        rel_path: f.rel_path.clone(),
                                                        line: *line,
                                                        role: "closure_call_hop".to_string(),
                                                        detail: format!("invokes closure `{}` via `{callee_name}`", idx.funcs[cb_fid].symbol),
                                                    },
                                                ];
                                                chain.extend(psink.steps.clone());
                                                findings.push(build_finding(
                                                    f,
                                                    sink_fn,
                                                    psink.sink_kind,
                                                    psink.sink_line,
                                                    psink.hops + 1,
                                                    psink.crosses_jni,
                                                    None,
                                                    "unguarded_closure_callback_taint_path".to_string(),
                                                    None,
                                                    chain,
                                                ));
                                            }
                                        }
                                    }
                                }
                                for fsink in &cb_sum.field_to_sinks {
                                    if fsink.is_arg_offset.is_some() || fsink.hops >= max_hops {
                                        continue;
                                    }
                                    for (bname, borigs, bg, bvm, bcm) in &cb_bind.captured_facts {
                                        if bname == &fsink.field {
                                            any_sink_present = true;
                                            any_sink_saw_taint = true;
                                            let probe_f = SsaValFact {
                                                vuln_class_mask: *bvm,
                                                char_danger_mask: *bcm,
                                                ..Default::default()
                                            };
                                            if is_sink_blocked_by_profile_or_lock(&probe_f, fsink.sink_kind, "") {
                                                if fsink.sink_kind != SinkKind::IntentRedirect { pending_selective_guards |= fsink.sink_kind.primary_guard_bit(); }
                                                continue;
                                            }
                                            let tot_g = *bg | fsink.guards;
                                            if (tot_g & fsink.sink_kind.required_guards()) != 0 {
                                                continue;
                                            }
                                            any_sink_saw_unguarded_taint = true;
                                            for o in borigs {
                                                if let Origin::DirectSource(slbl, sline) = o {
                                                    let sink_fn = &idx.funcs[fsink.sink_func_id];
                                                    let mut chain = vec![
                                                        IrWitnessStep {
                                                            symbol: f.symbol.clone(),
                                                            rel_path: f.rel_path.clone(),
                                                            line: *sline,
                                                            role: "entry_source".to_string(),
                                                            detail: format!("captures tainted `{bname}` ({slbl})"),
                                                        },
                                                        IrWitnessStep {
                                                            symbol: idx.funcs[cb_fid].symbol.clone(),
                                                            rel_path: f.rel_path.clone(),
                                                            line: *line,
                                                            role: "closure_capture_hop".to_string(),
                                                            detail: format!("dispatches captured `{bname}` into closure `{}`", idx.funcs[cb_fid].symbol),
                                                        },
                                                    ];
                                                    chain.extend(fsink.steps.clone());
                                                    findings.push(build_finding(
                                                        f,
                                                        sink_fn,
                                                        fsink.sink_kind,
                                                        fsink.sink_line,
                                                        fsink.hops + 1,
                                                        false,
                                                        None,
                                                        "unguarded_closure_upvalue_taint_path".to_string(),
                                                        None,
                                                        chain,
                                                    ));
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }

                        for (cfid, is_jni_hop) in callees {
                            let csum = &summaries[cfid];
                            let arg_shift = if is_jni_hop { 2usize } else { 0usize };

                            ret_fact.concrete_types.extend(csum.ret_concrete_types.iter().cloned());
                            for &rc_fid in &csum.ret_closures {
                                let b = ClosureBinding {
                                    func_id: rc_fid,
                                    captured_facts: Vec::new(),
                                };
                                if !ret_fact.closures.contains(&b) {
                                    ret_fact.closures.push(b);
                                }
                            }
                            if !csum.ret_intent_target_cls.is_empty() {
                                ret_fact.str_val.intent_target_cls = csum.ret_intent_target_cls.clone();
                                ret_fact.str_val.intent_component_locked = true;
                            }
                            for (p_idx, _cg, vm, cm, sv) in &csum.param_to_ret {
                                if *p_idx >= arg_shift {
                                    if let Some(&caller_arg_v) = args.get(*p_idx - arg_shift) {
                                        let af = &facts[caller_arg_v];
                                        ret_fact.shadow_ext_calls.extend(af.shadow_ext_calls.iter().cloned());
                                        if !sv.intent_target_cls.is_empty() {
                                            ret_fact.str_val.intent_target_cls = sv.intent_target_cls.clone();
                                        }
                                        for (sk, slot_t) in &sv.intent_extra_slots {
                                            if slot_t.origins.contains(&Origin::Param(*p_idx)) && !af.is_const && !af.origins.is_empty() {
                                                ret_fact.str_val.intent_extra_slots.insert(
                                                    sk.clone(),
                                                    IntentExtraSlotFact {
                                                        origins: af.origins.clone(),
                                                        guards: af.guards | slot_t.guards,
                                                        vuln_mask: af.vuln_class_mask & slot_t.vuln_mask,
                                                        char_mask: af.char_danger_mask & slot_t.char_mask,
                                                        url_host_locked: af.str_val.url_host_locked || slot_t.url_host_locked,
                                                    },
                                                );
                                            }
                                        }
                                        if !af.origins.is_empty() {
                                            saw_any_ret_flow = true;
                                            ret_vuln_union |= af.vuln_class_mask & *vm;
                                            ret_char_union |= af.char_danger_mask & *cm;
                                            all_ret_host_locked &= af.str_val.url_host_locked || sv.url_host_locked;
                                            all_ret_intent_locked &= af.str_val.intent_component_locked || sv.intent_component_locked;
                                            any_ret_uri_grant |= af.str_val.intent_has_uri_grant || sv.intent_has_uri_grant;
                                        }
                                        ret_fact.origins.extend(af.origins.iter().cloned());
                                        ret_fact.taint_atoms.extend(af.taint_atoms.iter().cloned());
                                    }
                                }
                            }
                            if emit_side_effects && bb_is_feasible {
                                for pidisp in &csum.param_to_ipc_dispatches {
                                    if pidisp.param_idx >= arg_shift && pidisp.hops + 1 < max_hops {
                                        if let Some(&caller_arg_v) = args.get(pidisp.param_idx - arg_shift) {
                                            let af = &facts[caller_arg_v];
                                            if !af.is_const && !af.origins.is_empty() {
                                                let hop_st = IrWitnessStep {
                                                    symbol: idx.funcs[cfid].symbol.clone(),
                                                    rel_path: f.rel_path.clone(),
                                                    line: *line,
                                                    role: "call_hop".to_string(),
                                                    detail: format!("calls `{}` -> IPC `{}`", idx.funcs[cfid].symbol, pidisp.target_cls),
                                                };
                                                let mut dsteps = vec![hop_st];
                                                dsteps.extend(pidisp.steps.clone());
                                                for o in &af.origins {
                                                    if let Origin::DirectSource(slbl, sline) = o {
                                                        ipc_dispatches.push(ConcreteIpcDispatch {
                                                            entry_func_id: fid,
                                                            target_cls: pidisp.target_cls.clone(),
                                                            extra_key: pidisp.extra_key.clone(),
                                                            source_label: slbl.clone(),
                                                            source_line: *sline,
                                                            guards: af.guards | pidisp.guards,
                                                            vuln_mask: af.vuln_class_mask & pidisp.vuln_mask,
                                                            char_mask: af.char_danger_mask & pidisp.char_mask,
                                                            url_host_locked: af.str_val.url_host_locked || pidisp.url_host_locked,
                                                            hops: pidisp.hops + 1,
                                                            steps: dsteps.clone(),
                                                        });
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            for (slbl, sline, sg, svm, scm) in &csum.source_to_ret {
                                saw_any_ret_flow = true;
                                ret_fact.origins.insert(Origin::DirectSource(slbl.clone(), *sline));
                                ret_fact.guards |= *sg;
                                ret_vuln_union |= *svm;
                                ret_char_union |= *scm;
                                all_ret_host_locked = false;
                                all_ret_intent_locked = false;
                            }

                            // 1b. Compose SVF Output-Pointer Summaries (`extract_pkt(pkt, &cmd_ptr)`)
                            for (ow_slot, &(caller_out_idx, _out_v, _prev_v)) in out_writes.iter().enumerate() {
                                let callee_pidx = caller_out_idx + arg_shift;
                                for &(dst_p, ref slbl, sline, sg) in &csum.out_param_from_source {
                                    if dst_p == callee_pidx {
                                        out_accum[ow_slot].0.origins.insert(Origin::DirectSource(slbl.clone(), sline));
                                        out_accum[ow_slot].0.guards |= sg;
                                        out_accum[ow_slot].1 = true;
                                    }
                                }
                                for &(src_p, dst_p, og) in &csum.out_param_from_param {
                                    if dst_p == callee_pidx && src_p >= arg_shift {
                                        if let Some(&src_av) = args.get(src_p - arg_shift) {
                                            let sf = &facts[src_av];
                                            out_accum[ow_slot].0.origins.extend(sf.origins.iter().cloned());
                                            out_accum[ow_slot].0.guards |= sf.guards | og;
                                            out_accum[ow_slot].1 = true;
                                        }
                                    }
                                }
                            }

                            // 2. Compose `param_to_class_field`
                            if emit_side_effects && bb_is_feasible {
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

                            // 3. Compose `param_to_arg_offset` (including nested k=3 & key/index carriers)
                            for (src_p, base_p, off_fld, _og, _oline) in &csum.param_to_arg_offset {
                                if *src_p >= arg_shift && *base_p >= arg_shift {
                                    if let (Some(&sv), Some(&bv)) = (args.get(*src_p - arg_shift), args.get(*base_p - arg_shift)) {
                                        let sf = &facts[sv];
                                        if !sf.origins.is_empty() && bb_is_feasible {
                                            local_arg_offset_taint
                                                .entry((bv, off_fld.clone()))
                                                .or_default()
                                                .extend(sf.origins.iter().cloned());
                                        }
                                    }
                                }
                            }

                            // 4. Compose `field_to_sinks` (class fields + struct offsets + key/index containers)
                            if emit_side_effects && bb_is_feasible {
                                for fsink in &csum.field_to_sinks {
                                    if fsink.is_arg_offset.is_none() && !fsink.owner_class.is_empty() {
                                        if let Some((slbl, wfid, sline, wg)) = global_tainted_fields.get(&(fsink.owner_class.clone(), fsink.field.clone())) {
                                            let f_root_fq = f.fqcn.split('$').next().unwrap_or(&f.fqcn);
                                            let w_fq = &idx.funcs[*wfid].fqcn;
                                            let w_root_fq = w_fq.split('$').next().unwrap_or(w_fq);
                                            let same_comp = w_root_fq == f_root_fq
                                                || idx.transitive_subtypes.get(w_root_fq).map(|s| s.iter().any(|x| x == f_root_fq)).unwrap_or(false)
                                                || idx.transitive_subtypes.get(f_root_fq).map(|s| s.iter().any(|x| x == w_root_fq)).unwrap_or(false);
                                            if !same_comp {
                                                continue;
                                            }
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
                                                    None,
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
                                                                    detail: format!("source `{slbl}` stored into slot `{}`", fsink.field),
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
                                                                    None,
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

                            // 5. Compose `param_to_sinks` (with Path-Predicate Feasibility + Symbolic Interval Capacity/Overflow!)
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
                                    if !are_atoms_compatible(&af.taint_atoms, &bb.path_atoms) {
                                        saw_infeasible_pruned_sink = true;
                                        continue;
                                    }

                                    let mut override_vkind: Option<&'static str> = None;
                                    let mut override_gnote: Option<String> = None;

                                    if let Some((m_scale, a_off)) = psink.alloc_overflow_scale {
                                        if can_alloc_wrap_32bit(af, m_scale, a_off) {
                                            override_vkind = Some("ir_ssa_integer_overflow_alloc");
                                            override_gnote = Some(format!("alloc_size_integer_overflow_wraparound_scale_{m_scale}_add_{a_off}"));
                                        } else {
                                            continue;
                                        }
                                    }

                                    let total_guards = af.guards | psink.guards;
                                    let req_g = psink.sink_kind.required_guards();
                                    let cap_exceeded = if psink.sink_kind == SinkKind::MemCopyLength {
                                        if let Some(cap) = psink.dst_fixed_cap {
                                            if af.has_upper_clamp && af.hi > (cap as i128) {
                                                override_gnote = Some(format!("upper_bound_{}_exceeds_fixed_buffer_{cap}", af.hi));
                                                true
                                            } else {
                                                false
                                            }
                                        } else {
                                            false
                                        }
                                    } else {
                                        false
                                    };

                                    any_sink_saw_taint = true;
                                    if override_vkind.is_none()
                                        && !cap_exceeded
                                        && is_sink_blocked_by_profile_or_lock(af, psink.sink_kind, &psink.sink_api)
                                    {
                                        if psink.sink_kind != SinkKind::IntentRedirect { pending_selective_guards |= psink.sink_kind.primary_guard_bit(); }
                                        continue;
                                    }
                                    if override_vkind.is_none() && !cap_exceeded && (total_guards & req_g) != 0 {
                                        continue;
                                    }
                                    any_sink_saw_unguarded_taint = true;
                                    for o in &af.origins {
                                        if let Origin::DirectSource(slbl, sline) = o {
                                            let crosses_jni = is_jni_hop || psink.crosses_jni || (f.lang != idx.funcs[cfid].lang);
                                            let via_fld = if slbl.contains(" -> ") {
                                                Some(slbl.split(" -> ").nth(1).unwrap_or("").to_string())
                                            } else {
                                                None
                                            };
                                            let gnote = override_gnote.clone().unwrap_or_else(|| {
                                                describe_guard_gap(
                                                    total_guards,
                                                    af.has_partial_phi_guard || psink.has_partial_phi_guard,
                                                    psink.sink_kind,
                                                )
                                            });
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
                                                override_vkind,
                                                chain,
                                            ));
                                        }
                                    }
                                }
                            }
                        }

                        for (ow_slot, &(_arg_i, out_v, prev_opt)) in out_writes.iter().enumerate() {
                            if out_accum[ow_slot].1 {
                                facts[out_v] = out_accum[ow_slot].0.clone();
                            } else if let Some(pv) = prev_opt {
                                facts[out_v] = facts[pv].clone();
                            }
                        }

                        if saw_any_ret_flow {
                            ret_fact.vuln_class_mask = ret_vuln_union;
                            ret_fact.char_danger_mask = ret_char_union;
                            ret_fact.str_val.url_host_locked = all_ret_host_locked;
                            ret_fact.str_val.intent_component_locked = all_ret_intent_locked;
                            ret_fact.str_val.intent_has_uri_grant = any_ret_uri_grant;
                        }
                        let had_no_resolved_callee = active_guard_callees.is_empty() && invoked_closure_bindings.is_empty();
                        if had_no_resolved_callee && !*is_constructor {
                            if let Some((matched_ext_key, ext_spec)) = idx.lookup_external_summary(f, receiver_type_hint, callee_name) {
                                let g_ext = guard_names_to_mask(&ext_spec.guards);
                                let c_ext = char_names_to_mask(&ext_spec.clear_chars);
                                match ext_spec.role.as_str() {
                                    "sink" => {
                                        if let Some(sk) = parse_sink_kind_name(&ext_spec.sink_kind) {
                                            if let Some(&sav) = args.get(ext_spec.sink_arg) {
                                                let sf = &facts[sav];
                                                if emit_side_effects && bb_is_feasible && !sf.is_const && !sf.origins.is_empty()
                                                    && !is_sink_blocked_by_profile_or_lock(sf, sk, &matched_ext_key)
                                                    && (sf.guards & sk.required_guards()) == 0
                                                {
                                                    ext_contracts_fired.push(BoundaryContractRecord {
                                                        contract_kind: "external_library_summary".to_string(),
                                                        source_symbol: f.symbol.clone(),
                                                        target_symbol: matched_ext_key.clone(),
                                                        channel_keys: vec![format!("arg{}", ext_spec.sink_arg)],
                                                        taint_profile: describe_taint_profile(sf.vuln_class_mask, sf.char_danger_mask, sf.str_val.url_host_locked),
                                                        guards_applied: Vec::new(),
                                                        status: "violated".to_string(),
                                                    });
                                                    for o in &sf.origins {
                                                        if let Origin::DirectSource(slbl, sline) = o {
                                                            let chain = vec![
                                                                IrWitnessStep {
                                                                    symbol: f.symbol.clone(),
                                                                    rel_path: f.rel_path.clone(),
                                                                    line: *sline,
                                                                    role: "entry_source".to_string(),
                                                                    detail: format!("tainted source `{slbl}`"),
                                                                },
                                                                IrWitnessStep {
                                                                    symbol: matched_ext_key.clone(),
                                                                    rel_path: f.rel_path.clone(),
                                                                    line: *line,
                                                                    role: "external_library_sink".to_string(),
                                                                    detail: format!("external summary sink `{matched_ext_key}`"),
                                                                },
                                                            ];
                                                            findings.push(build_finding(f, f, sk, *line, 1, false, None, "external_summary_sink".to_string(), None, chain));
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    "validator" => {
                                        if g_ext != GUARD_NONE && bb_is_feasible {
                                            if !any_sink_saw_unguarded_taint && bb.path_atoms.is_empty() {
                                                verified_fn_guards |= g_ext;
                                            }
                                            for &av in args {
                                                if !facts[av].is_const {
                                                    facts[av].guards |= g_ext;
                                                    let vo = facts[av].origins.clone();
                                                    if !vo.is_empty() && bb.path_atoms.is_empty() {
                                                        for pvid in 0..av {
                                                            if !facts[pvid].is_const && facts[pvid].origins == vo {
                                                                facts[pvid].guards |= g_ext;
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                            if emit_side_effects {
                                                ext_contracts_fired.push(BoundaryContractRecord {
                                                    contract_kind: "external_library_summary".to_string(),
                                                    source_symbol: f.symbol.clone(),
                                                    target_symbol: matched_ext_key.clone(),
                                                    channel_keys: vec!["arg0".to_string()],
                                                    taint_profile: "validated".to_string(),
                                                    guards_applied: guard_mask_to_names(g_ext),
                                                    status: "guarded_by_contract".to_string(),
                                                });
                                            }
                                        }
                                    }
                                    "sanitizer" | "passthrough" | "numeric_coercion" => {
                                        let is_num_c = ext_spec.role == "numeric_coercion";
                                        let mut comb_vm = 0;
                                        let mut comb_cm = 0;
                                        for &av in args.iter().chain(receiver.iter()) {
                                            let af = &facts[av];
                                            if !af.is_const && !af.origins.is_empty() {
                                                for ao in &af.origins {
                                                    match ao {
                                                        Origin::DirectSource(slbl, sline) if !slbl.contains(" -> ") => {
                                                            ret_fact.origins.insert(Origin::DirectSource(
                                                                format!("{slbl} -> ext:{matched_ext_key}"),
                                                                *sline,
                                                            ));
                                                        }
                                                        other => {
                                                            ret_fact.origins.insert(other.clone());
                                                        }
                                                    }
                                                }
                                                ret_fact.guards |= af.guards | g_ext;
                                                comb_vm |= if is_num_c { af.vuln_class_mask & VULN_MASK_NUMERIC_ONLY } else { af.vuln_class_mask };
                                                comb_cm |= if is_num_c { 0 } else { af.char_danger_mask & !c_ext };
                                            }
                                        }
                                        ret_fact.vuln_class_mask = comb_vm;
                                        ret_fact.char_danger_mask = comb_cm;
                                        if g_ext != GUARD_NONE && bb_is_feasible && bb.path_atoms.is_empty() && !any_sink_saw_unguarded_taint {
                                            verified_fn_guards |= g_ext;
                                        }
                                        if emit_side_effects && !ret_fact.origins.is_empty() {
                                            ext_contracts_fired.push(BoundaryContractRecord {
                                                contract_kind: "external_library_summary".to_string(),
                                                source_symbol: f.symbol.clone(),
                                                target_symbol: matched_ext_key.clone(),
                                                channel_keys: vec!["ret".to_string()],
                                                taint_profile: describe_taint_profile(comb_vm, comb_cm, false),
                                                guards_applied: guard_mask_to_names(g_ext),
                                                status: if g_ext != GUARD_NONE || c_ext != 0 || is_num_c { "guarded_by_contract".to_string() } else { "linked".to_string() },
                                            });
                                        }
                                    }
                                    "kill" => {
                                        ret_fact = SsaValFact { is_const: true, vuln_class_mask: 0, char_danger_mask: 0, ..Default::default() };
                                    }
                                    _ => {}
                                }
                            } else {
                                // Track shadow provenance of unresolved third-party external library calls touching tainted args!
                                let raw_oh = receiver_type_hint.trim();
                                let clean_oh = raw_oh.trim_start_matches("__").trim();
                                let ext_fq = f.imports.get(clean_oh).cloned().unwrap_or_else(|| clean_oh.to_string());
                                let short_oh = ext_fq.rsplit('.').next().unwrap_or(&ext_fq);
                                let is_third_party_owner = !raw_oh.starts_with("__")
                                    && !ext_fq.is_empty()
                                    && !ext_fq.starts_with("java.")
                                    && !ext_fq.starts_with("javax.")
                                    && !ext_fq.starts_with("kotlin.")
                                    && !ext_fq.starts_with("android.")
                                    && !ext_fq.starts_with("org.slf4j")
                                    && !matches!(
                                        short_oh,
                                        "" | "this" | "String" | "StringBuilder" | "Object" | "Integer" | "Long" | "Boolean" | "Double" | "Float" | "Math" | "System" | "Runtime" | "ProcessBuilder" | "Thread" | "File" | "Files" | "Paths" | "URI" | "URL" | "Collections" | "Arrays" | "Objects" | "Optional" | "Stream" | "Intent" | "Uri" | "Bundle" | "Log" | "LOG" | "logger" | "Toast" | "Shell" | "DigestUtils" | "Hex" | "Jsoup" | "DatabaseUtils" | "StringEscapeUtils" | "FilenameUtils"
                                    )
                                    && !matches!(
                                        callee_name.as_str(),
                                        "equals" | "hashCode" | "toString" | "length" | "isEmpty" | "size" | "get" | "put" | "add" | "append" | "println" | "info" | "warn" | "debug" | "error"
                                    );
                                if is_third_party_owner {
                                    let any_tainted_in_call = args
                                        .iter()
                                        .chain(receiver.iter())
                                        .any(|&v| !facts[v].is_const && !facts[v].origins.is_empty());
                                    if any_tainted_in_call {
                                        let ext_sym = format!("{ext_fq}.{callee_name}");
                                        ret_fact.shadow_ext_calls.insert((
                                            ext_sym.clone(),
                                            ext_fq.clone(),
                                            callee_name.clone(),
                                            args.len(),
                                        ));
                                        if emit_side_effects {
                                            ext_call_obs.push(ExternalCallObs {
                                                ext_symbol: ext_sym,
                                                owner_type: ext_fq,
                                                method_name: callee_name.clone(),
                                                arity: args.len(),
                                                sink_kind: None,
                                                in_branch_guard: dst.is_none(),
                                            });
                                        }
                                    }
                                }
                            }
                        }
                        if let Some(d) = dst {
                            let is_jdk_wrapper_ctor = *is_constructor
                                && had_no_resolved_callee
                                && matches!(
                                    receiver_type_hint.rsplit('.').next().unwrap_or(receiver_type_hint),
                                    "File" | "StringBuilder" | "StringBuffer" | "String" | "URI" | "URL"
                                );
                            if ret_fact.origins.is_empty()
                                && (is_jdk_wrapper_ctor
                                    || matches!(
                                        callee_name.as_str(),
                                        "of" | "ofNullable" | "asList" | "singletonList" | "singleton" | "unmodifiableList" | "just" | "completedFuture" | "valueOf" | "fromJson" | "readValue" | "format"
                                    ))
                            {
                                for &av in args {
                                    if !facts[av].is_const && !facts[av].origins.is_empty() {
                                        ret_fact.origins.extend(facts[av].origins.iter().cloned());
                                        ret_fact.guards |= facts[av].guards;
                                        ret_fact.vuln_class_mask |= facts[av].vuln_class_mask;
                                        ret_fact.char_danger_mask |= facts[av].char_danger_mask;
                                        ret_fact.taint_atoms.extend(facts[av].taint_atoms.iter().cloned());
                                    }
                                }
                            }
                            if let Some(rv) = receiver {
                                if ret_fact.origins.is_empty()
                                    && matches!(
                                        callee_name.as_str(),
                                        "getPath" | "getAbsolutePath" | "getHost" | "getAuthority" | "getLastPathSegment" | "getExtras" | "getText" | "c_str" | "data" | "stream" | "parallelStream" | "iterator" | "orElse" | "toString" | "trim" | "strip" | "replace" | "replaceAll" | "replaceFirst" | "substring" | "toLowerCase" | "toUpperCase" | "concat" | "subscribeOn" | "observeOn"
                                    )
                                {
                                    ret_fact.origins.extend(facts[*rv].origins.iter().cloned());
                                    ret_fact.guards |= facts[*rv].guards;
                                    ret_fact.vuln_class_mask = facts[*rv].vuln_class_mask;
                                    ret_fact.char_danger_mask = facts[*rv].char_danger_mask;
                                    ret_fact.taint_atoms.extend(facts[*rv].taint_atoms.iter().cloned());
                                }
                                if matches!(callee_name.as_str(), "data" | "c_str") && !facts[*rv].alloc_sized_by.is_empty() {
                                    ret_fact.alloc_sized_by.extend(facts[*rv].alloc_sized_by.iter().cloned());
                                    ret_fact.alloc_wraps_32bit |= facts[*rv].alloc_wraps_32bit;
                                    ret_fact.alloc_mul_scale = facts[*rv].alloc_mul_scale;
                                    ret_fact.alloc_add_offset = facts[*rv].alloc_add_offset;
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
                        if emit_side_effects
                            && bb_is_feasible
                            && *kind == SinkKind::IntentRedirect
                            && !tf.str_val.intent_target_cls.is_empty()
                            && !tf.str_val.intent_extra_slots.is_empty()
                        {
                            let tcls = &tf.str_val.intent_target_cls;
                            for (ekey, slot_f) in &tf.str_val.intent_extra_slots {
                                for o in &slot_f.origins {
                                    if let Origin::DirectSource(slbl, sline) = o {
                                        let step_send = IrWitnessStep {
                                            symbol: f.symbol.clone(),
                                            rel_path: f.rel_path.clone(),
                                            line: *line,
                                            role: "ipc_intent_send".to_string(),
                                            detail: format!("dispatches `{sink_api}` -> `{tcls}` [extra `{ekey}`]"),
                                        };
                                        ipc_dispatches.push(ConcreteIpcDispatch {
                                            entry_func_id: fid,
                                            target_cls: tcls.clone(),
                                            extra_key: ekey.clone(),
                                            source_label: slbl.clone(),
                                            source_line: *sline,
                                            guards: slot_f.guards,
                                            vuln_mask: slot_f.vuln_mask,
                                            char_mask: slot_f.char_mask,
                                            url_host_locked: slot_f.url_host_locked,
                                            hops: 1,
                                            steps: vec![step_send],
                                        });
                                    }
                                }
                            }
                        }
                        if emit_side_effects && bb_is_feasible && !tf.shadow_ext_calls.is_empty() {
                            for (esym, eown, emeth, ear) in &tf.shadow_ext_calls {
                                ext_call_obs.push(ExternalCallObs {
                                    ext_symbol: esym.clone(),
                                    owner_type: eown.clone(),
                                    method_name: emeth.clone(),
                                    arity: *ear,
                                    sink_kind: Some(*kind),
                                    in_branch_guard: false,
                                });
                            }
                        }
                        if tf.is_const || tf.origins.is_empty() {
                            continue;
                        }
                        if !are_atoms_compatible(&tf.taint_atoms, &bb.path_atoms) {
                            saw_infeasible_pruned_sink = true;
                            continue;
                        }
                        if *kind == SinkKind::ArbitraryFree {
                            if let Some(bv) = dst_buf {
                                if !facts[*bv].alloc_sized_by.is_empty() {
                                    continue;
                                }
                            }
                        }

                        let mut override_vkind: Option<&'static str> = None;
                        let mut override_gnote: Option<String> = None;

                        if *kind == SinkKind::MemCopyLength {
                            if let Some(bv) = dst_buf {
                                let bf = &facts[*bv];
                                if !bf.is_fixed_buffer && !bf.alloc_sized_by.is_empty() && !bf.alloc_sized_by.is_disjoint(&tf.origins) {
                                    if bf.alloc_wraps_32bit && can_alloc_wrap_32bit(tf, bf.alloc_mul_scale, bf.alloc_add_offset) {
                                        override_vkind = Some("ir_ssa_integer_overflow_alloc");
                                        override_gnote = Some(format!(
                                            "alloc_size_integer_overflow_wraparound_scale_{}_add_{}",
                                            bf.alloc_mul_scale, bf.alloc_add_offset
                                        ));
                                    } else {
                                        continue;
                                    }
                                }
                                if let Some(cap) = bf.fixed_buf_cap {
                                    if tf.has_upper_clamp && tf.hi > (cap as i128) {
                                        override_gnote = Some(format!("upper_bound_{}_exceeds_fixed_buffer_{cap}", tf.hi));
                                    }
                                }
                            }
                        }
                        any_sink_saw_taint = true;
                        if override_vkind.is_none()
                            && override_gnote.is_none()
                            && is_sink_blocked_by_profile_or_lock(tf, *kind, sink_api)
                        {
                            if *kind != SinkKind::IntentRedirect { pending_selective_guards |= kind.primary_guard_bit(); }
                            continue;
                        }
                        if override_vkind.is_none() && override_gnote.is_none() && (tf.guards & kind.required_guards()) != 0 {
                            continue;
                        }
                        any_sink_saw_unguarded_taint = true;

                        for o in &tf.origins {
                            if let Origin::DirectSource(slbl, sline) = o {
                                let via_fld = if slbl.contains(" -> ") {
                                    Some(slbl.split(" -> ").nth(1).unwrap_or("").to_string())
                                } else {
                                    val_access_path[*tainted_val].as_ref().map(|(_, ap)| ap.clone())
                                };
                                let is_signedness_bypass = matches!(kind, SinkKind::MemCopyLength | SinkKind::MemCopyUnboundedSrc)
                                    && (tf.guards & GUARD_LOWER_BOUND) != 0;
                                let is_jni_c_entry = f.lang != "java" && (f.is_jni_export || idx.jni_registered_c_funcs.contains(&fid));
                                let in_switch_or_pred = !bb.path_atoms.is_empty();
                                if via_fld.is_some()
                                    || override_vkind.is_some()
                                    || override_gnote.is_some()
                                    || tf.has_partial_phi_guard
                                    || in_switch_or_pred
                                    || is_signedness_bypass
                                    || is_jni_c_entry
                                    || matches!(kind, SinkKind::MemCopyLength | SinkKind::MemCopyUnboundedSrc | SinkKind::FormatString)
                                {
                                    let gnote = override_gnote.clone().unwrap_or_else(|| {
                                        describe_guard_gap(tf.guards, tf.has_partial_phi_guard, *kind)
                                    });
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
                                        override_vkind,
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
    if !any_sink_saw_unguarded_taint && pending_selective_guards != GUARD_NONE {
        verified_fn_guards |= pending_selective_guards;
    }

    let mut sum = FuncSummary::default();
    let mut returned_vids: HashSet<ValueId> = HashSet::new();

    for bb in &f.blocks {
        if !is_atom_set_sat(&bb.path_atoms) {
            continue;
        }
        if let Terminator::Return(Some(rv), _rline) = bb.term {
            returned_vids.insert(rv);
            let rf = &facts[rv];
            if !rf.str_val.intent_target_cls.is_empty() {
                sum.ret_intent_target_cls = rf.str_val.intent_target_cls.clone();
            }
            for slot_f in rf.str_val.intent_extra_slots.values() {
                for o in &slot_f.origins {
                    if let Origin::Param(pidx) = o {
                        if !sum.param_to_ret.iter().any(|(p, _, _, _, _)| *p == *pidx) {
                            sum.param_to_ret.push((
                                *pidx,
                                slot_f.guards,
                                slot_f.vuln_mask,
                                slot_f.char_mask,
                                rf.str_val.clone(),
                            ));
                        }
                    }
                }
            }
            sum.ret_concrete_types.extend(rf.concrete_types.iter().cloned());
            for cb in &rf.closures {
                if !sum.ret_closures.contains(&cb.func_id) {
                    sum.ret_closures.push(cb.func_id);
                }
            }
            for o in &rf.origins {
                match o {
                    Origin::Param(pidx) => {
                        if !sum.param_to_ret.iter().any(|(p, _, _, _, _)| *p == *pidx) {
                            sum.param_to_ret.push((
                                *pidx,
                                rf.guards,
                                rf.vuln_class_mask,
                                rf.char_danger_mask,
                                rf.str_val.clone(),
                            ));
                        }
                    }
                    Origin::ClassField(_, fld) => {
                        if !sum.captured_to_ret.iter().any(|(fn_s, _, _, _)| fn_s == fld) {
                            sum.captured_to_ret.push((
                                fld.clone(),
                                rf.guards,
                                rf.vuln_class_mask,
                                rf.char_danger_mask,
                            ));
                        }
                    }
                    Origin::DirectSource(lbl, sline) => {
                        if !sum.source_to_ret.iter().any(|(l, _, _, _, _)| l == lbl) && sum.source_to_ret.len() < 4 {
                            sum.source_to_ret.push((
                                lbl.clone(),
                                *sline,
                                rf.guards,
                                rf.vuln_class_mask,
                                rf.char_danger_mask,
                            ));
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    for &(gv, gm) in &f.returned_guard_checks {
        for o in &facts[gv].origins {
            if let Origin::Param(pidx) = o {
                if !sum.param_guards.iter().any(|&(p, m)| p == *pidx && m == gm) {
                    sum.param_guards.push((*pidx, gm));
                }
            }
        }
    }

    for &prv in &f.positive_return_vals {
        for (origs, gm) in &facts[prv].bool_guard_on_origins {
            for o in origs {
                if let Origin::Param(pidx) = o {
                    if !sum.param_guards.iter().any(|&(p, m)| p == *pidx && (m & *gm) == *gm) {
                        sum.param_guards.push((*pidx, *gm));
                    }
                }
            }
        }
    }

    // Boolean `return true` vs `return false` predicate guard summary inference
    let has_false_exit = f.normal_exit_param_vids.iter().any(|(t, _)| *t == Some(false));
    let true_exits: Vec<&Vec<(usize, ValueId)>> = f
        .normal_exit_param_vids
        .iter()
        .filter_map(|(t, snap)| if *t == Some(true) { Some(snap) } else { None })
        .collect();
    if has_false_exit && !true_exits.is_empty() {
        for pidx in 0..f.params.len() {
            let mut inter_g: Option<GuardMask> = None;
            for snap in &true_exits {
                let g_here = snap
                    .iter()
                    .find(|&&(p, _)| p == pidx)
                    .map(|&(_, vid)| facts[vid].guards)
                    .unwrap_or(GUARD_NONE);
                inter_g = Some(match inter_g {
                    Some(prev) => prev & g_here,
                    None => g_here,
                });
            }
            if let Some(gm) = inter_g {
                if gm != GUARD_NONE && !sum.param_guards.iter().any(|&(p, m)| p == pidx && (m & gm) == gm) {
                    sum.param_guards.push((pidx, gm));
                }
            }
        }
    }

    // Exception-throwing (`void` / sanitizer-return) normal-exit postcondition guard summary inference
    if (f.has_throw_exit || called_throwing_validator) && !has_false_exit {
        let non_bool_exits: Vec<&Vec<(usize, ValueId)>> = f
            .normal_exit_param_vids
            .iter()
            .filter_map(|(t, snap)| if t.is_none() { Some(snap) } else { None })
            .collect();
        if !non_bool_exits.is_empty() {
            for pidx in 0..f.params.len() {
                let mut inter_g: Option<GuardMask> = None;
                for snap in &non_bool_exits {
                    let g_here = snap
                        .iter()
                        .find(|&&(p, _)| p == pidx)
                        .map(|&(_, vid)| facts[vid].guards)
                        .unwrap_or(GUARD_NONE);
                    inter_g = Some(match inter_g {
                        Some(prev) => prev & g_here,
                        None => g_here,
                    });
                }
                let mut final_g = inter_g.unwrap_or(GUARD_NONE);
                if non_bool_exits.len() == 1 {
                    for (rp, rg, _, _, _) in &sum.param_to_ret {
                        if *rp == pidx {
                            final_g |= *rg;
                        }
                    }
                }
                if final_g != GUARD_NONE {
                    sum.normal_exit_param_guards.push((pidx, final_g));
                }
                let mut union_vm: VulnClassMask = 0;
                let mut inter_clear_cm: Option<CharDangerMask> = None;
                for snap in &non_bool_exits {
                    if let Some(&(_, vid)) = snap.iter().find(|&&(p, _)| p == pidx) {
                        union_vm |= facts[vid].vuln_class_mask;
                        let cleared = CHAR_DANGER_ALL & !facts[vid].char_danger_mask;
                        inter_clear_cm = Some(match inter_clear_cm {
                            Some(prev) => prev & cleared,
                            None => cleared,
                        });
                    } else {
                        union_vm = VULN_MASK_ALL;
                        inter_clear_cm = Some(CHAR_DANGER_NONE);
                    }
                }
                let eff_clear = inter_clear_cm.unwrap_or(CHAR_DANGER_NONE);
                if union_vm != VULN_MASK_ALL || eff_clear != CHAR_DANGER_NONE {
                    sum.normal_exit_param_vuln_masks.push((pidx, union_vm, eff_clear));
                }
            }
        }
    }

    for bb in &f.blocks {
        if !is_atom_set_sat(&bb.path_atoms) {
            continue;
        }
        for inst in &bb.insts {
            match inst {
                IrInst::StoreOutParam { param_idx, val, line: store_ln } => {
                    let vf = &facts[*val];
                    for o in &vf.origins {
                        match o {
                            Origin::Param(src_p) => {
                                if !sum.out_param_from_param.iter().any(|&(sp, dp, _)| sp == *src_p && dp == *param_idx) {
                                    sum.out_param_from_param.push((*src_p, *param_idx, vf.guards));
                                }
                            }
                            Origin::DirectSource(lbl, sline) => {
                                if !sum.out_param_from_source.iter().any(|&(dp, ref l, _, _)| dp == *param_idx && l == lbl) {
                                    let eff_ln = if *sline > 0 { *sline } else { *store_ln };
                                    sum.out_param_from_source.push((*param_idx, lbl.clone(), eff_ln, vf.guards));
                                }
                            }
                            _ => {}
                        }
                    }
                }
                IrInst::StoreField { base, owner_hint, field, val, line } => {
                    let vf = &facts[*val];
                    let is_local_slot = base.is_some()
                        && (field.starts_with("key:") || field.starts_with("idx:") || field.starts_with("off_"));
                    for o in &vf.origins {
                        if let Origin::Param(pidx) = o {
                            if let Some(bv) = base {
                                let (root_v, chained_fld) = compose_access_path(*bv, field, &val_access_path);
                                for bo in &facts[root_v].origins {
                                    if let Origin::Param(base_p) = bo {
                                        sum.param_to_arg_offset.push((*pidx, *base_p, chained_fld.clone(), vf.guards, *line));
                                    }
                                }
                            } else if !f.fqcn.is_empty() && !is_local_slot {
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
                    if *kind == SinkKind::IntentRedirect
                        && !tf.str_val.intent_target_cls.is_empty()
                        && !tf.str_val.intent_extra_slots.is_empty()
                    {
                        let tcls = &tf.str_val.intent_target_cls;
                        for (ekey, slot_f) in &tf.str_val.intent_extra_slots {
                            for o in &slot_f.origins {
                                if let Origin::Param(pidx) = o {
                                    if sum.param_to_ipc_dispatches.len() < 12 {
                                        sum.param_to_ipc_dispatches.push(ParamIpcDispatch {
                                            param_idx: *pidx,
                                            target_cls: tcls.clone(),
                                            extra_key: ekey.clone(),
                                            guards: slot_f.guards,
                                            vuln_mask: slot_f.vuln_mask,
                                            char_mask: slot_f.char_mask,
                                            url_host_locked: slot_f.url_host_locked,
                                            hops: 1,
                                            steps: vec![IrWitnessStep {
                                                symbol: f.symbol.clone(),
                                                rel_path: f.rel_path.clone(),
                                                line: *line,
                                                role: "ipc_intent_send".to_string(),
                                                detail: format!("dispatches `{sink_api}` -> `{tcls}` [extra `{ekey}`]"),
                                            }],
                                        });
                                    }
                                }
                            }
                        }
                    }
                    if tf.is_const || !are_atoms_compatible(&tf.taint_atoms, &bb.path_atoms) {
                        continue;
                    }
                    for o_ik in &tf.origins {
                        if let Origin::IntentExtra(ek) = o_ik {
                            if !sum.intent_key_to_sinks.iter().any(|x| x.extra_key == *ek && x.sink_kind == *kind)
                                && sum.intent_key_to_sinks.len() < 12
                            {
                                sum.intent_key_to_sinks.push(IntentKeySinkPath {
                                    extra_key: ek.clone(),
                                    sink_kind: *kind,
                                    sink_api: sink_api.clone(),
                                    guards: tf.guards,
                                    hops: 0,
                                    sink_func_id: fid,
                                    sink_line: *line,
                                    steps: vec![IrWitnessStep {
                                        symbol: f.symbol.clone(),
                                        rel_path: f.rel_path.clone(),
                                        line: *line,
                                        role: "sink".to_string(),
                                        detail: format!("reaches `{sink_api}`"),
                                    }],
                                });
                            }
                        }
                    }
                    let mut dst_cap: Option<u64> = None;
                    let mut alloc_ovf: Option<(u64, i64)> = None;
                    if *kind == SinkKind::MemCopyLength {
                        if let Some(bv) = dst_buf {
                            let bf = &facts[*bv];
                            dst_cap = bf.fixed_buf_cap;
                            if !bf.is_fixed_buffer && !bf.alloc_sized_by.is_empty() && !bf.alloc_sized_by.is_disjoint(&tf.origins) {
                                if bf.alloc_wraps_32bit && can_alloc_wrap_32bit(tf, bf.alloc_mul_scale, bf.alloc_add_offset) {
                                    alloc_ovf = Some((bf.alloc_mul_scale, bf.alloc_add_offset));
                                } else {
                                    continue;
                                }
                            }
                        }
                    }
                    let cap_exceeded = dst_cap.map(|c| tf.has_upper_clamp && tf.hi > c as i128).unwrap_or(false);
                    if alloc_ovf.is_none() && !cap_exceeded && is_sink_blocked_by_profile_or_lock(tf, *kind, sink_api) {
                        continue;
                    }
                    if alloc_ovf.is_none() && !cap_exceeded && (tf.guards & kind.required_guards()) != 0 {
                        continue;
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
                                        sink_api: sink_api.clone(),
                                        guards: tf.guards,
                                        dst_fixed_cap: dst_cap,
                                        alloc_overflow_scale: alloc_ovf,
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
                            Origin::IntentExtra(ek) => {
                                if !sum.intent_key_to_sinks.iter().any(|x| x.extra_key == *ek && x.sink_kind == *kind)
                                    && sum.intent_key_to_sinks.len() < 12
                                {
                                    sum.intent_key_to_sinks.push(IntentKeySinkPath {
                                        extra_key: ek.clone(),
                                        sink_kind: *kind,
                                        sink_api: sink_api.clone(),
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
                    dst,
                    receiver,
                    receiver_type_hint,
                    callee_name,
                    indirect_callee,
                    args,
                    line,
                    is_constructor,
                    ..
                } => {
                    if receiver_type_hint.starts_with("__GUARD_REFINE__:") {
                        continue;
                    }
                    let mut callees: Vec<(usize, bool)> = Vec::new();
                    if !*is_constructor && f.lang == "java" {
                        if let Some(rv) = receiver {
                            if !facts[*rv].concrete_types.is_empty() {
                                for ct in &facts[*rv].concrete_types {
                                    for pair in idx.resolve_callees(fid, ct, callee_name, false) {
                                        if !callees.contains(&pair) {
                                            callees.push(pair);
                                        }
                                    }
                                }
                            }
                        }
                    }
                    if callees.is_empty() {
                        callees = idx.resolve_callees(fid, receiver_type_hint, callee_name, *is_constructor);
                    }
                    if let Some(ic_v) = indirect_callee {
                        for &tfid in &facts[*ic_v].fn_targets {
                            if !callees.contains(&(tfid, false)) {
                                callees.push((tfid, false));
                            }
                        }
                    }

                    if !*is_constructor && callees.is_empty() && sum.callback_effects.len() < 4 {
                        let cb_carrier_opt = if f.lang == "java" { *receiver } else { *indirect_callee };
                        if let Some(cb_v) = cb_carrier_opt {
                            if facts[cb_v].closures.is_empty() && !matches!(callee_name.as_str(), "toString" | "hashCode" | "equals" | "getClass") {
                                for o in &facts[cb_v].origins {
                                    if let Origin::Param(cb_pidx) = o {
                                        let arg_specs: Vec<CallbackArgSpec> = args
                                            .iter()
                                            .map(|&av| {
                                                let af = &facts[av];
                                                CallbackArgSpec {
                                                    origins: af.origins.clone(),
                                                    guards: af.guards,
                                                    vuln_mask: af.vuln_class_mask,
                                                    char_mask: af.char_danger_mask,
                                                    str_val: af.str_val.clone(),
                                                }
                                            })
                                            .collect();
                                        let ret_flows = dst.map(|d| returned_vids.contains(&d)).unwrap_or(false);
                                        sum.callback_effects.push(CallbackEffect {
                                            cb_param_idx: *cb_pidx,
                                            arg_specs,
                                            ret_flows_to_ret: ret_flows,
                                        });
                                    }
                                }
                            }
                        }
                    }

                    if !*is_constructor && f.lang == "java" {
                        let mut sum_closures: Vec<(ClosureBinding, Vec<ValueId>)> = Vec::new();
                        if let Some(rv) = receiver {
                            for cb in &facts[*rv].closures {
                                sum_closures.push((cb.clone(), args.clone()));
                            }
                        }
                        if matches!(
                            callee_name.as_str(),
                            "execute" | "submit" | "post" | "postDelayed" | "runOnUiThread" | "runAsync" | "supplyAsync" | "forEach" | "map" | "flatMap" | "filter" | "ifPresent"
                        ) {
                            let elem_args: Vec<ValueId> = if matches!(callee_name.as_str(), "forEach" | "map" | "flatMap" | "filter" | "ifPresent") {
                                receiver.map(|rv| vec![rv]).unwrap_or_default()
                            } else {
                                Vec::new()
                            };
                            for &av in args {
                                for cb in &facts[av].closures {
                                    sum_closures.push((cb.clone(), elem_args.clone()));
                                }
                            }
                        }
                        for (cb_b, cb_avids) in sum_closures {
                            let cb_sum = &summaries[cb_b.func_id];
                            for psink in &cb_sum.param_to_sinks {
                                if psink.hops + 1 < max_hops {
                                    if let Some(&av) = cb_avids.get(psink.param_idx) {
                                        let af = &facts[av];
                                        if !af.is_const
                                            && !is_sink_blocked_by_profile_or_lock(af, psink.sink_kind, &psink.sink_api)
                                            && ((af.guards | psink.guards) & psink.sink_kind.required_guards()) == 0
                                        {
                                            let mut ns = vec![IrWitnessStep {
                                                symbol: idx.funcs[cb_b.func_id].symbol.clone(),
                                                rel_path: f.rel_path.clone(),
                                                line: *line,
                                                role: "closure_call_hop".to_string(),
                                                detail: format!("invokes closure `{}`", idx.funcs[cb_b.func_id].symbol),
                                            }];
                                            ns.extend(psink.steps.clone());
                                            for o in &af.origins {
                                                if let Origin::IntentExtra(ek) = o {
                                                    if !sum.intent_key_to_sinks.iter().any(|x| x.extra_key == *ek && x.sink_kind == psink.sink_kind)
                                                        && sum.intent_key_to_sinks.len() < 12
                                                    {
                                                        sum.intent_key_to_sinks.push(IntentKeySinkPath {
                                                            extra_key: ek.clone(),
                                                            sink_kind: psink.sink_kind,
                                                            sink_api: psink.sink_api.clone(),
                                                            guards: af.guards | psink.guards,
                                                            hops: psink.hops + 1,
                                                            sink_func_id: psink.sink_func_id,
                                                            sink_line: psink.sink_line,
                                                            steps: ns.clone(),
                                                        });
                                                    }
                                                }
                                                if let Origin::Param(pidx) = o {
                                                    if !sum.param_to_sinks.iter().any(|x| x.param_idx == *pidx && x.sink_kind == psink.sink_kind)
                                                        && sum.param_to_sinks.len() < 12
                                                    {
                                                        sum.param_to_sinks.push(ParamSinkPath {
                                                            param_idx: *pidx,
                                                            sink_kind: psink.sink_kind,
                                                            sink_api: psink.sink_api.clone(),
                                                            guards: af.guards | psink.guards,
                                                            dst_fixed_cap: None,
                                                            alloc_overflow_scale: None,
                                                            hops: psink.hops + 1,
                                                            has_partial_phi_guard: af.has_partial_phi_guard,
                                                            sink_func_id: psink.sink_func_id,
                                                            sink_line: psink.sink_line,
                                                            crosses_jni: psink.crosses_jni,
                                                            steps: ns.clone(),
                                                        });
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            for ik_cb in &cb_sum.intent_key_to_sinks {
                                if ik_cb.hops + 1 < max_hops
                                    && !sum.intent_key_to_sinks.iter().any(|x| x.extra_key == ik_cb.extra_key && x.sink_kind == ik_cb.sink_kind)
                                    && sum.intent_key_to_sinks.len() < 12
                                {
                                    let mut nst = vec![IrWitnessStep {
                                        symbol: idx.funcs[cb_b.func_id].symbol.clone(),
                                        rel_path: f.rel_path.clone(),
                                        line: *line,
                                        role: "closure_call_hop".to_string(),
                                        detail: format!("spawns closure `{}`", idx.funcs[cb_b.func_id].symbol),
                                    }];
                                    nst.extend(ik_cb.steps.clone());
                                    sum.intent_key_to_sinks.push(IntentKeySinkPath {
                                        extra_key: ik_cb.extra_key.clone(),
                                        sink_kind: ik_cb.sink_kind,
                                        sink_api: ik_cb.sink_api.clone(),
                                        guards: ik_cb.guards,
                                        hops: ik_cb.hops + 1,
                                        sink_func_id: ik_cb.sink_func_id,
                                        sink_line: ik_cb.sink_line,
                                        steps: nst,
                                    });
                                }
                            }
                            for fsink in &cb_sum.field_to_sinks {
                                if fsink.is_arg_offset.is_none() && fsink.hops + 1 < max_hops {
                                    let mut matched_local_cap = false;
                                    for (bname, borigs, bg, bvm, bcm) in &cb_b.captured_facts {
                                        if bname == &fsink.field {
                                            matched_local_cap = true;
                                        }
                                        if bname == &fsink.field {
                                            let probe = SsaValFact {
                                                vuln_class_mask: *bvm,
                                                char_danger_mask: *bcm,
                                                ..Default::default()
                                            };
                                            if !is_sink_blocked_by_profile_or_lock(&probe, fsink.sink_kind, "")
                                                && ((*bg | fsink.guards) & fsink.sink_kind.required_guards()) == 0
                                            {
                                                let mut ns = vec![IrWitnessStep {
                                                    symbol: idx.funcs[cb_b.func_id].symbol.clone(),
                                                    rel_path: f.rel_path.clone(),
                                                    line: *line,
                                                    role: "closure_capture_hop".to_string(),
                                                    detail: format!("captures `{bname}` into closure `{}`", idx.funcs[cb_b.func_id].symbol),
                                                }];
                                                ns.extend(fsink.steps.clone());
                                                for o in borigs {
                                                    if let Origin::IntentExtra(ek) = o {
                                                        if !sum.intent_key_to_sinks.iter().any(|x| x.extra_key == *ek && x.sink_kind == fsink.sink_kind)
                                                            && sum.intent_key_to_sinks.len() < 12
                                                        {
                                                            sum.intent_key_to_sinks.push(IntentKeySinkPath {
                                                                extra_key: ek.clone(),
                                                                sink_kind: fsink.sink_kind,
                                                                sink_api: String::new(),
                                                                guards: *bg | fsink.guards,
                                                                hops: fsink.hops + 1,
                                                                sink_func_id: fsink.sink_func_id,
                                                                sink_line: fsink.sink_line,
                                                                steps: ns.clone(),
                                                            });
                                                        }
                                                    }
                                                    if let Origin::Param(pidx) = o {
                                                        if !sum.param_to_sinks.iter().any(|x| x.param_idx == *pidx && x.sink_kind == fsink.sink_kind)
                                                            && sum.param_to_sinks.len() < 12
                                                        {
                                                            sum.param_to_sinks.push(ParamSinkPath {
                                                                param_idx: *pidx,
                                                                sink_kind: fsink.sink_kind,
                                                                sink_api: String::new(),
                                                                guards: *bg | fsink.guards,
                                                                dst_fixed_cap: None,
                                                                alloc_overflow_scale: None,
                                                                hops: fsink.hops + 1,
                                                                has_partial_phi_guard: false,
                                                                sink_func_id: fsink.sink_func_id,
                                                                sink_line: fsink.sink_line,
                                                                crosses_jni: false,
                                                                steps: ns.clone(),
                                                            });
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    if !matched_local_cap && !fsink.owner_class.is_empty() && sum.field_to_sinks.len() < 8 {
                                        if !sum.field_to_sinks.iter().any(|x| x.is_arg_offset.is_none() && x.owner_class == fsink.owner_class && x.field == fsink.field && x.sink_kind == fsink.sink_kind) {
                                            let mut ns = vec![IrWitnessStep {
                                                symbol: idx.funcs[cb_b.func_id].symbol.clone(),
                                                rel_path: f.rel_path.clone(),
                                                line: *line,
                                                role: "closure_call_hop".to_string(),
                                                detail: format!("spawns closure `{}` reading `{}.{}`", idx.funcs[cb_b.func_id].symbol, fsink.owner_class, fsink.field),
                                            }];
                                            ns.extend(fsink.steps.clone());
                                            sum.field_to_sinks.push(FieldSinkPath {
                                                owner_class: fsink.owner_class.clone(),
                                                field: fsink.field.clone(),
                                                is_arg_offset: None,
                                                sink_kind: fsink.sink_kind,
                                                guards: fsink.guards,
                                                hops: fsink.hops + 1,
                                                sink_func_id: fsink.sink_func_id,
                                                sink_line: fsink.sink_line,
                                                steps: ns,
                                            });
                                        }
                                    }
                                }
                            }
                        }
                    }

                    for (cfid, is_jni_hop) in callees {
                        let csum = &summaries[cfid];
                        let arg_shift = if is_jni_hop { 2usize } else { 0usize };
                        for fsink in &csum.field_to_sinks {
                            if fsink.is_arg_offset.is_none() && !fsink.owner_class.is_empty() && fsink.hops + 1 < max_hops {
                                if let Some((_, _, ik_name, ik_g)) = new_intent_key_fields
                                    .iter()
                                    .rev()
                                    .find(|(c, fld, _, _)| c == &fsink.owner_class && fld == &fsink.field)
                                    .cloned()
                                    .or_else(|| {
                                        global_intent_key_fields
                                            .get(&(fsink.owner_class.clone(), fsink.field.clone()))
                                            .map(|(k, g)| (fsink.owner_class.clone(), fsink.field.clone(), k.clone(), *g))
                                    })
                                {
                                    if !sum.intent_key_to_sinks.iter().any(|x| x.extra_key == ik_name && x.sink_kind == fsink.sink_kind)
                                        && sum.intent_key_to_sinks.len() < 12
                                    {
                                        let mut ik_steps = vec![IrWitnessStep {
                                            symbol: idx.funcs[cfid].symbol.clone(),
                                            rel_path: f.rel_path.clone(),
                                            line: *line,
                                            role: "field_reader_hop".to_string(),
                                            detail: format!("calls `{}` reading `{}.{}`", idx.funcs[cfid].symbol, fsink.owner_class, fsink.field),
                                        }];
                                        ik_steps.extend(fsink.steps.clone());
                                        sum.intent_key_to_sinks.push(IntentKeySinkPath {
                                            extra_key: ik_name,
                                            sink_kind: fsink.sink_kind,
                                            sink_api: String::new(),
                                            guards: fsink.guards | ik_g,
                                            hops: fsink.hops + 1,
                                            sink_func_id: fsink.sink_func_id,
                                            sink_line: fsink.sink_line,
                                            steps: ik_steps,
                                        });
                                    }
                                }
                            }
                            if fsink.is_arg_offset.is_none() && !fsink.owner_class.is_empty() && fsink.hops + 1 < max_hops && sum.field_to_sinks.len() < 8 {
                                if !sum.field_to_sinks.iter().any(|x| x.is_arg_offset.is_none() && x.owner_class == fsink.owner_class && x.field == fsink.field && x.sink_kind == fsink.sink_kind) {
                                    let mut ns = vec![IrWitnessStep {
                                        symbol: idx.funcs[cfid].symbol.clone(),
                                        rel_path: f.rel_path.clone(),
                                        line: *line,
                                        role: "call_hop".to_string(),
                                        detail: format!("calls `{}` reading `{}.{}`", idx.funcs[cfid].symbol, fsink.owner_class, fsink.field),
                                    }];
                                    ns.extend(fsink.steps.clone());
                                    sum.field_to_sinks.push(FieldSinkPath {
                                        owner_class: fsink.owner_class.clone(),
                                        field: fsink.field.clone(),
                                        is_arg_offset: None,
                                        sink_kind: fsink.sink_kind,
                                        guards: fsink.guards,
                                        hops: fsink.hops + 1,
                                        sink_func_id: fsink.sink_func_id,
                                        sink_line: fsink.sink_line,
                                        steps: ns,
                                    });
                                }
                            }
                            if let Some(bp) = fsink.is_arg_offset {
                                if bp >= arg_shift && fsink.hops + 1 < max_hops {
                                    if let Some(&bv) = args.get(bp - arg_shift) {
                                        let hop_step = IrWitnessStep {
                                            symbol: idx.funcs[cfid].symbol.clone(),
                                            rel_path: f.rel_path.clone(),
                                            line: *line,
                                            role: "struct_offset_hop".to_string(),
                                            detail: format!("passes `{}` into `{}`", fsink.field, idx.funcs[cfid].symbol),
                                        };
                                        let mut next_steps = vec![hop_step];
                                        next_steps.extend(fsink.steps.clone());

                                        if let Some(tainted_origs) = local_arg_offset_taint.get(&(bv, fsink.field.clone())) {
                                            if (fsink.guards & fsink.sink_kind.required_guards()) == 0 {
                                                for o in tainted_origs {
                                                    if let Origin::Param(pidx) = o {
                                                        if !sum.param_to_sinks.iter().any(|x| x.param_idx == *pidx && x.sink_kind == fsink.sink_kind)
                                                            && sum.param_to_sinks.len() < 12
                                                        {
                                                            sum.param_to_sinks.push(ParamSinkPath {
                                                                param_idx: *pidx,
                                                                sink_kind: fsink.sink_kind,
                                                                sink_api: String::new(),
                                                                guards: fsink.guards,
                                                                dst_fixed_cap: None,
                                                                alloc_overflow_scale: None,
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
                                        // Also forward `field_to_sinks` upward if `bv` itself is a formal container/struct parameter (`Map m` / `ctx`)!
                                        if (fsink.guards & fsink.sink_kind.required_guards()) == 0 && sum.field_to_sinks.len() < 8 {
                                            for bo in &facts[bv].origins {
                                                if let Origin::Param(caller_base_p) = bo {
                                                    sum.field_to_sinks.push(FieldSinkPath {
                                                        owner_class: String::new(),
                                                        field: fsink.field.clone(),
                                                        is_arg_offset: Some(*caller_base_p),
                                                        sink_kind: fsink.sink_kind,
                                                        guards: fsink.guards,
                                                        hops: fsink.hops + 1,
                                                        sink_func_id: fsink.sink_func_id,
                                                        sink_line: fsink.sink_line,
                                                        steps: next_steps.clone(),
                                                    });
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
                            if af.is_const || !are_atoms_compatible(&af.taint_atoms, &bb.path_atoms) {
                                continue;
                            }
                            let comb_g = af.guards | psink.guards;
                            let cap_ex = psink
                                .dst_fixed_cap
                                .map(|c| af.has_upper_clamp && af.hi > c as i128)
                                .unwrap_or(false);
                            let ovf_ok = psink
                                .alloc_overflow_scale
                                .map(|(ms, ao)| can_alloc_wrap_32bit(af, ms, ao))
                                .unwrap_or(false);
                            if psink.alloc_overflow_scale.is_some() && !ovf_ok {
                                continue;
                            }
                            if psink.alloc_overflow_scale.is_none()
                                && !cap_ex
                                && is_sink_blocked_by_profile_or_lock(af, psink.sink_kind, &psink.sink_api)
                            {
                                continue;
                            }
                            if psink.alloc_overflow_scale.is_none() && !cap_ex && (comb_g & psink.sink_kind.required_guards()) != 0 {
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
                                                sink_api: psink.sink_api.clone(),
                                                guards: comb_g,
                                                dst_fixed_cap: psink.dst_fixed_cap,
                                                alloc_overflow_scale: psink.alloc_overflow_scale,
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
                                    Origin::IntentExtra(ek) => {
                                        if !sum.intent_key_to_sinks.iter().any(|x| x.extra_key == *ek && x.sink_kind == psink.sink_kind)
                                            && sum.intent_key_to_sinks.len() < 12
                                        {
                                            sum.intent_key_to_sinks.push(IntentKeySinkPath {
                                                extra_key: ek.clone(),
                                                sink_kind: psink.sink_kind,
                                                sink_api: psink.sink_api.clone(),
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
                        if idx.funcs[cfid].class_name == f.class_name {
                            for ik_c in &csum.intent_key_to_sinks {
                                if ik_c.hops + 1 < max_hops
                                    && !sum.intent_key_to_sinks.iter().any(|x| x.extra_key == ik_c.extra_key && x.sink_kind == ik_c.sink_kind)
                                    && sum.intent_key_to_sinks.len() < 12
                                {
                                    let mut nst = vec![IrWitnessStep {
                                        symbol: idx.funcs[cfid].symbol.clone(),
                                        rel_path: f.rel_path.clone(),
                                        line: *line,
                                        role: "call_hop".to_string(),
                                        detail: format!("calls `{}`", idx.funcs[cfid].symbol),
                                    }];
                                    nst.extend(ik_c.steps.clone());
                                    sum.intent_key_to_sinks.push(IntentKeySinkPath {
                                        extra_key: ik_c.extra_key.clone(),
                                        sink_kind: ik_c.sink_kind,
                                        sink_api: ik_c.sink_api.clone(),
                                        guards: ik_c.guards,
                                        hops: ik_c.hops + 1,
                                        sink_func_id: ik_c.sink_func_id,
                                        sink_line: ik_c.sink_line,
                                        steps: nst,
                                    });
                                }
                            }
                        }
                        for pidisp in &csum.param_to_ipc_dispatches {
                            if pidisp.param_idx >= arg_shift && pidisp.hops + 1 < max_hops {
                                if let Some(&av) = args.get(pidisp.param_idx - arg_shift) {
                                    let af = &facts[av];
                                    if !af.is_const {
                                        let mut nst = vec![IrWitnessStep {
                                            symbol: idx.funcs[cfid].symbol.clone(),
                                            rel_path: f.rel_path.clone(),
                                            line: *line,
                                            role: "call_hop".to_string(),
                                            detail: format!("forwards to `{}` -> IPC `{}`", idx.funcs[cfid].symbol, pidisp.target_cls),
                                        }];
                                        nst.extend(pidisp.steps.clone());
                                        for o in &af.origins {
                                            if let Origin::Param(pidx) = o {
                                                if sum.param_to_ipc_dispatches.len() < 12 {
                                                    sum.param_to_ipc_dispatches.push(ParamIpcDispatch {
                                                        param_idx: *pidx,
                                                        target_cls: pidisp.target_cls.clone(),
                                                        extra_key: pidisp.extra_key.clone(),
                                                        guards: af.guards | pidisp.guards,
                                                        vuln_mask: af.vuln_class_mask & pidisp.vuln_mask,
                                                        char_mask: af.char_danger_mask & pidisp.char_mask,
                                                        url_host_locked: af.str_val.url_host_locked || pidisp.url_host_locked,
                                                        hops: pidisp.hops + 1,
                                                            steps: nst.clone(),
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
            disproof_kind: "const_overwrite".to_string(),
        })
    } else if any_sink_present && !any_sink_saw_taint && saw_infeasible_pruned_sink && findings.is_empty() {
        Some(SsaConstDisproof {
            rel_path: f.rel_path.clone(),
            symbol: f.symbol.clone(),
            method_name: f.method_name.clone(),
            start_line: f.start_line,
            overwritten_vars: vec!["<infeasible_branch_predicate>".to_string()],
            disproof_kind: "infeasible_path".to_string(),
        })
    } else {
        None
    };

    (sum, new_tainted_fields, new_intent_key_fields, findings, disproof, verified_fn_guards, ipc_dispatches, ext_call_obs, ext_contracts_fired)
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
    override_vkind: Option<&'static str>,
    witness_chain: Vec<IrWitnessStep>,
) -> IrSsaFinding {
    let violation_kind = if let Some(ov) = override_vkind {
        ov
    } else if crosses_jni {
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
        sink_symbol: sink_fn.enclosing_parent.as_ref().map(|p| p.0.clone()).unwrap_or_else(|| sink_fn.symbol.clone()),
        sink_class: sink_fn.class_name.clone(),
        sink_method: sink_fn.enclosing_parent.as_ref().map(|p| p.1.clone()).unwrap_or_else(|| sink_fn.method_name.clone()),
        sink_rel_path: sink_fn.rel_path.clone(),
        sink_start_line: sink_fn.enclosing_parent.as_ref().map(|p| p.2).unwrap_or(sink_fn.start_line),
        sink_end_line: sink_fn.enclosing_parent.as_ref().map(|p| p.3).unwrap_or(sink_fn.end_line),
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
    let mut all_type_decls: Vec<JavaTypeDecl> = Vec::new();
    let mut raw_rta_insts: Vec<(String, HashMap<String, String>, String)> = Vec::new();
    let mut native_decls = Vec::new();
    let mut native_param_types_all = Vec::new();
    let mut string_consts: HashMap<String, String> = HashMap::new();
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
        all_type_decls.extend(pf.type_decls);
        raw_rta_insts.extend(pf.rta_raw_instantiations);
        for (ccls, cname, clit) in pf.string_consts {
            string_consts.insert(format!("{ccls}.{cname}"), clit.clone());
            string_consts.entry(cname).or_insert(clit);
        }
        native_param_types_all.extend(pf.native_param_types);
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
            verified_guards: Vec::new(),
            jni_links: Vec::new(),
            boundary_contracts: Vec::new(),
            external_eig_summaries: Vec::new(),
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

    // Build global Java/Kotlin CHA + RTA + XTA Field/Return-Type Tables (`v2.10.0`)
    let mut known_type_fqcns: HashSet<String> = HashSet::new();
    let mut type_fqcns_by_short: HashMap<String, Vec<String>> = HashMap::new();
    for td in &all_type_decls {
        if !td.fqcn.is_empty() {
            known_type_fqcns.insert(td.fqcn.clone());
            let leaf_short = td.short_name.rsplit('$').next().unwrap_or(&td.short_name).to_string();
            let entry = type_fqcns_by_short.entry(leaf_short).or_default();
            if !entry.contains(&td.fqcn) {
                entry.push(td.fqcn.clone());
            }
            if td.short_name.contains('$') {
                let entry2 = type_fqcns_by_short.entry(td.short_name.clone()).or_default();
                if !entry2.contains(&td.fqcn) {
                    entry2.push(td.fqcn.clone());
                }
            }
        }
    }
    for f in &funcs {
        if f.lang == "java" && !f.fqcn.is_empty() {
            known_type_fqcns.insert(f.fqcn.clone());
            let leaf_short = f.class_name.rsplit('$').next().unwrap_or(&f.class_name).to_string();
            let entry = type_fqcns_by_short.entry(leaf_short).or_default();
            if !entry.contains(&f.fqcn) {
                entry.push(f.fqcn.clone());
            }
        }
    }

    let mut direct_parents: HashMap<String, Vec<String>> = HashMap::new();
    let mut direct_children: HashMap<String, Vec<String>> = HashMap::new();
    let mut abstract_or_interface_fqcns: HashSet<String> = HashSet::new();
    let mut class_field_types: HashMap<(String, String), String> = HashMap::new();
    let mut raw_field_inits: HashMap<(String, String), Vec<String>> = HashMap::new();

    for td in &all_type_decls {
        if td.is_interface_or_abstract {
            abstract_or_interface_fqcns.insert(td.fqcn.clone());
        }
        for sup_raw in &td.raw_supertypes {
            let sup_fq = resolve_type_in_context(
                sup_raw,
                &td.package_name,
                &td.fqcn,
                &td.imports,
                &known_type_fqcns,
                &type_fqcns_by_short,
            );
            if !sup_fq.is_empty() && sup_fq != td.fqcn {
                let p_list = direct_parents.entry(td.fqcn.clone()).or_default();
                if !p_list.contains(&sup_fq) {
                    p_list.push(sup_fq.clone());
                }
                let c_list = direct_children.entry(sup_fq).or_default();
                if !c_list.contains(&td.fqcn) {
                    c_list.push(td.fqcn.clone());
                }
            }
        }
        for (fld_n, (fty_raw, inits_raw)) in &td.fields {
            let res_fty = resolve_type_in_context(
                fty_raw,
                &td.package_name,
                &td.fqcn,
                &td.imports,
                &known_type_fqcns,
                &type_fqcns_by_short,
            );
            if !res_fty.is_empty() {
                class_field_types.insert((td.fqcn.clone(), fld_n.clone()), res_fty);
            }
            for init_raw in inits_raw {
                let res_init = resolve_type_in_context(
                    init_raw,
                    &td.package_name,
                    &td.fqcn,
                    &td.imports,
                    &known_type_fqcns,
                    &type_fqcns_by_short,
                );
                if !res_init.is_empty() {
                    let e = raw_field_inits.entry((td.fqcn.clone(), fld_n.clone())).or_default();
                    if !e.contains(&res_init) {
                        e.push(res_init);
                    }
                }
            }
        }
    }

    // Compute transitive subtypes for every supertype in `direct_children`
    let mut transitive_subtypes: HashMap<String, Vec<String>> = HashMap::new();
    for base_fq in direct_children.keys() {
        let mut subs = Vec::new();
        let mut seen_s = HashSet::new();
        let mut q = VecDeque::new();
        seen_s.insert(base_fq.clone());
        if let Some(ch_list) = direct_children.get(base_fq) {
            for ch in ch_list {
                if seen_s.insert(ch.clone()) {
                    q.push_back(ch.clone());
                }
            }
        }
        while let Some(cur) = q.pop_front() {
            subs.push(cur.clone());
            if subs.len() >= 64 {
                break;
            }
            if let Some(ch_list) = direct_children.get(&cur) {
                for ch in ch_list {
                    if seen_s.insert(ch.clone()) {
                        q.push_back(ch.clone());
                    }
                }
            }
        }
        if !subs.is_empty() {
            transitive_subtypes.insert(base_fq.clone(), subs);
        }
    }

    // Resolve RTA instantiated classes (`new Cls(...)`, anonymous classes, enums, Kotlin `object`, `.INSTANCE`)
    let mut rta_instantiated_fqcns: HashSet<String> = HashSet::new();
    for (raw_ty, imps, pkg_s) in &raw_rta_insts {
        let resolved = resolve_type_in_context(
            raw_ty,
            pkg_s,
            "",
            imps,
            &known_type_fqcns,
            &type_fqcns_by_short,
        );
        if !resolved.is_empty() {
            rta_instantiated_fqcns.insert(resolved);
        }
    }
    // Also inspect lowered IR constructor calls + XTA `StoreField` concrete vs non-concrete writes!
    let mut field_assigned_non_concrete: HashSet<(String, String)> = HashSet::new();
    for f in &funcs {
        if f.lang != "java" {
            continue;
        }
        let mut val_new_types: HashMap<ValueId, Vec<String>> = HashMap::new();
        let mut val_is_const: HashSet<ValueId> = HashSet::new();
        for bb in &f.blocks {
            for inst in &bb.insts {
                match inst {
                    IrInst::Const { dst } => {
                        val_is_const.insert(*dst);
                    }
                    IrInst::Call {
                        dst,
                        receiver_type_hint,
                        is_constructor: true,
                        ..
                    } => {
                        let c_fq = resolve_type_in_context(
                            receiver_type_hint,
                            &f.package_name,
                            &f.fqcn,
                            &f.imports,
                            &known_type_fqcns,
                            &type_fqcns_by_short,
                        );
                        if !c_fq.is_empty() {
                            rta_instantiated_fqcns.insert(c_fq.clone());
                            if let Some(d) = dst {
                                val_new_types.insert(*d, vec![c_fq]);
                            }
                        }
                    }
                    IrInst::LoadField {
                        dst,
                        owner_hint,
                        field,
                        ..
                    } if field == "INSTANCE" && !owner_hint.is_empty() => {
                        let c_fq = resolve_type_in_context(
                            owner_hint,
                            &f.package_name,
                            &f.fqcn,
                            &f.imports,
                            &known_type_fqcns,
                            &type_fqcns_by_short,
                        );
                        if !c_fq.is_empty() {
                            rta_instantiated_fqcns.insert(c_fq.clone());
                            val_new_types.insert(*dst, vec![c_fq]);
                        }
                    }
                    IrInst::Copy { dst, srcs, .. } => {
                        if !srcs.is_empty() && srcs.iter().all(|s| val_is_const.contains(s)) {
                            val_is_const.insert(*dst);
                        }
                        let mut acc = Vec::new();
                        let mut all_known = !srcs.is_empty();
                        for s in srcs {
                            if let Some(ts) = val_new_types.get(s) {
                                for t in ts {
                                    if !acc.contains(t) {
                                        acc.push(t.clone());
                                    }
                                }
                            } else if !val_is_const.contains(s) {
                                all_known = false;
                            }
                        }
                        if all_known && !acc.is_empty() {
                            val_new_types.insert(*dst, acc);
                        }
                    }
                    IrInst::StoreField {
                        base,
                        owner_hint,
                        field,
                        val,
                        ..
                    } => {
                        let is_slot = base.is_some()
                            && (field.starts_with("key:") || field.starts_with("idx:") || field.starts_with("off_"));
                        if !is_slot {
                            let target_fq = if base.is_none() || owner_hint.is_empty() || *owner_hint == f.class_name || *owner_hint == f.fqcn {
                                f.fqcn.clone()
                            } else {
                                resolve_type_in_context(
                                    owner_hint,
                                    &f.package_name,
                                    &f.fqcn,
                                    &f.imports,
                                    &known_type_fqcns,
                                    &type_fqcns_by_short,
                                )
                            };
                            if !target_fq.is_empty() {
                                if let Some(ts) = val_new_types.get(val) {
                                    let e = raw_field_inits.entry((target_fq, field.clone())).or_default();
                                    for t in ts {
                                        if !e.contains(t) {
                                            e.push(t.clone());
                                        }
                                    }
                                } else if !val_is_const.contains(val) {
                                    field_assigned_non_concrete.insert((target_fq, field.clone()));
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    let mut xta_field_concrete_types: HashMap<(String, String), Vec<String>> = HashMap::new();
    for (k, v) in raw_field_inits {
        if !field_assigned_non_concrete.contains(&k) && !v.is_empty() && v.len() <= 6 {
            xta_field_concrete_types.insert(k, v);
        }
    }

    let polymorphic_types_indexed = transitive_subtypes.len();

    // Build `jni_numeric_c_params`: constrain primitive numeric Java `native` parameters across JNI boundary (`c_param_idx = java_param_idx + 2`)
    let mut jni_numeric_c_params: HashMap<usize, HashSet<usize>> = HashMap::new();
    for (scls, mname, ptys) in &native_param_types_all {
        if let Some(&(cfid, _)) = jni_map.get(&(scls.clone(), mname.clone())) {
            for (j_idx, pty) in ptys.iter().enumerate() {
                if matches!(
                    pty.as_str(),
                    "int" | "long" | "short" | "byte" | "boolean" | "float" | "double" | "Int" | "Long" | "Short" | "Byte" | "Boolean" | "Float" | "Double"
                ) {
                    jni_numeric_c_params.entry(cfid).or_default().insert(j_idx + 2);
                }
            }
        }
    }

    let gidx = GlobalIrIndex {
        funcs,
        app_package: req.app_package.clone(),
        by_fqcn_and_name,
        by_cls_and_name,
        by_bare_name,
        known_type_fqcns,
        type_fqcns_by_short,
        direct_parents,
        transitive_subtypes,
        abstract_or_interface_fqcns,
        class_field_types,
        xta_field_concrete_types,
        rta_instantiated_fqcns,
        jni_map,
        jni_numeric_c_params,
        jni_registered_c_funcs,
        string_consts,
        external_summaries: req.external_summaries.clone(),
        has_any_java_files: has_any_java,
        exported_short_classes,
        unexported_short_classes,
    };

    // Build global call adjacency for Tarjan SCC condensation
    let n_funcs = gidx.funcs.len();
    let mut adj: Vec<Vec<usize>> = vec![Vec::new(); n_funcs];
    let mut cha_rta_call_edges: usize = 0;
    for fid in 0..n_funcs {
        let mut seen_c = HashSet::new();
        let mut local_concrete_cls: Vec<String> = Vec::new();
        let mut called_methods: Vec<String> = Vec::new();
        for (_, xta_vec) in &gidx.xta_field_concrete_types {
            for xt in xta_vec {
                if xt.starts_with(&gidx.funcs[fid].package_name) && !local_concrete_cls.contains(xt) && local_concrete_cls.len() < 12 {
                    local_concrete_cls.push(xt.clone());
                }
            }
        }
        for bb in &gidx.funcs[fid].blocks {
            for inst in &bb.insts {
                match inst {
                    IrInst::FuncRef { fn_name, .. } => {
                        if let Some(ids) = gidx.by_bare_name.get(fn_name) {
                            for &cfid in ids {
                                if gidx.funcs[cfid].lang != "java" && cfid != fid && seen_c.insert(cfid) {
                                    adj[fid].push(cfid);
                                }
                            }
                        }
                    }
                    IrInst::MakeClosure {
                        target_hint,
                        fn_name,
                        ..
                    } => {
                        let is_ctor_ref = fn_name == "<init>";
                        for (cfid, _) in gidx.resolve_callees(fid, target_hint, fn_name, is_ctor_ref) {
                            if cfid != fid && seen_c.insert(cfid) {
                                adj[fid].push(cfid);
                            }
                        }
                    }
                    IrInst::Call {
                        receiver_type_hint,
                        callee_name,
                        is_constructor,
                        ..
                    } => {
                        if *is_constructor && !receiver_type_hint.is_empty() {
                            local_concrete_cls.push(receiver_type_hint.clone());
                        } else {
                            called_methods.push(callee_name.clone());
                        }
                        let (eff_hint, eff_callee) = if let Some(spec) = receiver_type_hint.strip_prefix("__GUARD_REFINE__:") {
                            let mut rp = spec.rsplitn(3, "::");
                            let _arg_i = rp.next();
                            let cal = rp.next().unwrap_or(callee_name.as_str());
                            let rcv = rp.next().unwrap_or("");
                            (rcv, cal)
                        } else {
                            (receiver_type_hint.as_str(), callee_name.as_str())
                        };
                        let resolved = gidx.resolve_callees(fid, eff_hint, eff_callee, *is_constructor);
                        if eff_hint.starts_with("__JNI_UPCALL__:") {
                            for &(jfid, _) in &resolved {
                                let jf = &gidx.funcs[jfid];
                                let cf = &gidx.funcs[fid];
                                if !jni_links.iter().any(|l| l.native_func == cf.method_name && l.java_method == jf.method_name && l.binding_kind == "jni_upcall") {
                                    jni_links.push(JniLinkRecord {
                                        java_class: jf.fqcn.clone(),
                                        java_method: jf.method_name.clone(),
                                        java_rel_path: jf.rel_path.clone(),
                                        native_func: cf.method_name.clone(),
                                        native_rel_path: cf.rel_path.clone(),
                                        native_line: cf.start_line,
                                        binding_kind: "jni_upcall".to_string(),
                                    });
                                }
                            }
                        }
                        let is_poly_site = !*is_constructor
                            && (eff_hint.starts_with("__")
                                || gidx
                                    .unwrap_symbolic_type_fqcns(&gidx.funcs[fid], eff_hint, 0)
                                    .iter()
                                    .any(|fq| gidx.transitive_subtypes.contains_key(fq)));
                        for (cfid, _) in resolved {
                            if cfid != fid && seen_c.insert(cfid) {
                                if is_poly_site {
                                    cha_rta_call_edges += 1;
                                }
                                adj[fid].push(cfid);
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        for ct in &local_concrete_cls {
            for cm in &called_methods {
                for (cfid, _) in gidx.resolve_callees(fid, ct, cm, false) {
                    if cfid != fid && seen_c.insert(cfid) {
                        adj[fid].push(cfid);
                    }
                }
            }
        }
    }

    // Tarjan SCC outputs components in reverse-topological order (callees before callers!)
    let sccs = tarjan_scc(n_funcs, &adj);
    let mut summaries: Vec<FuncSummary> = vec![FuncSummary::default(); n_funcs];
    let mut global_tainted_fields: HashMap<(String, String), (String, usize, usize, GuardMask)> = HashMap::new();
    let mut global_intent_key_fields: HashMap<(String, String), (String, GuardMask)> = HashMap::new();

    // Pass 1: Bottom-up SCC fixed-point summary computation
    for comp in &sccs {
        let iters = if comp.len() > 1 { 3 } else { 1 };
        for _ in 0..iters {
            for &fid in comp {
                let (sum, tflds, ikflds, _fnds, _disp, _vg, _ipcs, _eobs, _econtracts) =
                    evaluate_function_ssa(fid, &gidx, &summaries, &global_tainted_fields, &global_intent_key_fields, max_hops);
                summaries[fid] = sum;
                for (cls, fld, lbl, wfid, wline, wg) in tflds {
                    global_tainted_fields.insert((cls, fld), (lbl, wfid, wline, wg));
                }
                for (cls, fld, ik, ig) in ikflds {
                    global_intent_key_fields.entry((cls, fld)).or_insert((ik, ig));
                }
            }
        }
    }

    // Pass 2: Second bottom-up sweep with cross-lifecycle/class-field & Intent-key field propagation
    let mut all_findings: Vec<IrSsaFinding> = Vec::new();
    let mut all_disproofs: Vec<SsaConstDisproof> = Vec::new();
    let mut all_verified_guards: Vec<VerifiedFunctionGuards> = Vec::new();
    let mut all_ipc_dispatches: Vec<ConcreteIpcDispatch> = Vec::new();
    let mut all_ext_obs: Vec<ExternalCallObs> = Vec::new();
    let mut boundary_contracts: Vec<BoundaryContractRecord> = Vec::new();
    let mut seen_finding_keys: HashSet<(String, String, String)> = HashSet::new();

    for comp in &sccs {
        for &fid in comp {
            let is_min_sdk = gidx.funcs[fid].lang == "java" && is_minified_third_party_pkg(&gidx.funcs[fid].package_name, &gidx.app_package);
            let (sum, _tflds, _ikflds, fnds, disp, v_gmask, ipcs, eobs, econtracts) =
                evaluate_function_ssa(fid, &gidx, &summaries, &global_tainted_fields, &global_intent_key_fields, max_hops);
            summaries[fid] = sum;
            if let Some(d) = disp {
                all_disproofs.push(d);
            }
            if v_gmask != GUARD_NONE && gidx.funcs[fid].enclosing_parent.is_none() {
                let gnames = guard_mask_to_names(v_gmask);
                if !gnames.is_empty() {
                    let fn_meta = &gidx.funcs[fid];
                    all_verified_guards.push(VerifiedFunctionGuards {
                        rel_path: fn_meta.rel_path.clone(),
                        symbol: fn_meta.symbol.clone(),
                        method_name: fn_meta.method_name.clone(),
                        start_line: fn_meta.start_line,
                        guards: gnames,
                    });
                }
            }
            if is_min_sdk {
                continue;
            }
            all_ipc_dispatches.extend(ipcs);
            all_ext_obs.extend(eobs);
            boundary_contracts.extend(econtracts);
            for fnd in fnds {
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

    // Pass 3a: Cross-Component Android Intent Extra-Key & Data-URI `BoundaryContract` Pairing Solver!
    let mut funcs_by_short_cls: HashMap<String, Vec<usize>> = HashMap::new();
    for fn_m in &gidx.funcs {
        if fn_m.lang == "java" && !fn_m.class_name.is_empty() {
            let root_short = fn_m.class_name.split('$').next().unwrap_or(&fn_m.class_name).to_string();
            funcs_by_short_cls.entry(root_short).or_default().push(fn_m.func_id);
        }
    }
    let mut ipc_extra_pairs_matched: usize = 0;
    let mut seen_contract_keys: HashSet<(String, String, String, String)> = HashSet::new();

    for disp in &all_ipc_dispatches {
        let entry_fn = &gidx.funcs[disp.entry_func_id];
        // Only pair dispatches originating from non-unexported entries
        if gidx.unexported_short_classes.contains(entry_fn.class_name.split('$').next().unwrap_or(&entry_fn.class_name))
            && !gidx.is_external_entry_function(disp.entry_func_id)
        {
            continue;
        }
        let Some(target_fids) = funcs_by_short_cls.get(&disp.target_cls) else {
            continue;
        };
        for &tfid in target_fids {
            let tfn = &gidx.funcs[tfid];
            if tfn.enclosing_parent.is_some() {
                continue;
            }
            for ik_sink in &summaries[tfid].intent_key_to_sinks {
                if ik_sink.extra_key != disp.extra_key {
                    continue;
                }
                ipc_extra_pairs_matched += 1;
                let probe_fact = SsaValFact {
                    vuln_class_mask: disp.vuln_mask,
                    char_danger_mask: disp.char_mask,
                    str_val: StrAbstractVal {
                        url_host_locked: disp.url_host_locked,
                        ..Default::default()
                    },
                    ..Default::default()
                };
                let comb_g = disp.guards | ik_sink.guards;
                let blocked_by_prof = is_sink_blocked_by_profile_or_lock(&probe_fact, ik_sink.sink_kind, &ik_sink.sink_api);
                let guarded = (comb_g & ik_sink.sink_kind.required_guards()) != 0;
                let status_str = if blocked_by_prof {
                    "discharged_by_profile"
                } else if guarded {
                    "guarded_by_contract"
                } else {
                    "violated"
                };
                let c_key = (
                    entry_fn.symbol.clone(),
                    tfn.symbol.clone(),
                    disp.extra_key.clone(),
                    status_str.to_string(),
                );
                if seen_contract_keys.insert(c_key) {
                    boundary_contracts.push(BoundaryContractRecord {
                        contract_kind: "android_intent_ipc".to_string(),
                        source_symbol: entry_fn.symbol.clone(),
                        target_symbol: tfn.symbol.clone(),
                        channel_keys: vec![disp.extra_key.clone()],
                        taint_profile: describe_taint_profile(disp.vuln_mask, disp.char_mask, disp.url_host_locked),
                        guards_applied: guard_mask_to_names(comb_g),
                        status: status_str.to_string(),
                    });
                }
                if !blocked_by_prof && !guarded {
                    let sink_fn = &gidx.funcs[ik_sink.sink_func_id];
                    let vkind = "ir_ssa_cross_component_ipc_taint_to_sink".to_string();
                    let f_key = (entry_fn.symbol.clone(), sink_fn.symbol.clone(), vkind.clone());
                    if seen_finding_keys.insert(f_key) {
                        let mut chain = vec![IrWitnessStep {
                            symbol: entry_fn.symbol.clone(),
                            rel_path: entry_fn.rel_path.clone(),
                            line: disp.source_line,
                            role: "entry_source".to_string(),
                            detail: format!("reads untrusted `{}`", disp.source_label),
                        }];
                        chain.extend(disp.steps.clone());
                        chain.push(IrWitnessStep {
                            symbol: tfn.symbol.clone(),
                            rel_path: tfn.rel_path.clone(),
                            line: tfn.start_line,
                            role: "ipc_boundary_receive".to_string(),
                            detail: format!("receives Intent extra `{}` in `{}`", disp.extra_key, tfn.symbol),
                        });
                        chain.extend(ik_sink.steps.clone());
                        all_findings.push(build_finding(
                            entry_fn,
                            sink_fn,
                            ik_sink.sink_kind,
                            ik_sink.sink_line,
                            disp.hops + ik_sink.hops + 1,
                            false,
                            Some(format!("intent_extra:{}", disp.extra_key)),
                            "cross_component_ipc_extra_contract_violation".to_string(),
                            Some("ir_ssa_cross_component_ipc_taint_to_sink"),
                            chain,
                        ));
                    }
                }
            }
        }
    }

    // Pass 3b: Record JNI `BoundaryContractRecord`s (`jni_java_to_native` & `jni_native_to_java_upcall`)
    let mut jni_upcalls_linked: usize = 0;
    for jl in &jni_links {
        let is_upcall = jl.binding_kind == "jni_upcall";
        if is_upcall {
            jni_upcalls_linked += 1;
        }
        let kind_s = if is_upcall {
            "jni_native_to_java_upcall"
        } else {
            "jni_java_to_native"
        };
        let src_sym = if is_upcall {
            jl.native_func.clone()
        } else {
            format!("{}.{}", jl.java_class.rsplit('.').next().unwrap_or(&jl.java_class), jl.java_method)
        };
        let dst_sym = if is_upcall {
            format!("{}.{}", jl.java_class.rsplit('.').next().unwrap_or(&jl.java_class), jl.java_method)
        } else {
            jl.native_func.clone()
        };
        let mut prof_tag = "jni_ref_bridge".to_string();
        let mut status_s = "linked".to_string();
        let mut g_names = Vec::new();
        if !is_upcall {
            if let Some(&cfid) = c_funcs_by_name.get(&jl.native_func) {
                if gidx.jni_numeric_c_params.contains_key(&cfid) {
                    prof_tag = "numeric_jint_constrained".to_string();
                }
                let csum = &summaries[cfid];
                if !csum.param_to_sinks.is_empty() {
                    status_s = "active_sink_summary".to_string();
                }
                for &(_, gm) in &csum.normal_exit_param_guards {
                    for gn in guard_mask_to_names(gm) {
                        if !g_names.contains(&gn) {
                            g_names.push(gn);
                        }
                    }
                }
            }
        }
        if boundary_contracts.len() < 128 {
            boundary_contracts.push(BoundaryContractRecord {
                contract_kind: kind_s.to_string(),
                source_symbol: src_sym,
                target_symbol: dst_sym,
                channel_keys: vec![jl.binding_kind.clone()],
                taint_profile: prof_tag,
                guards_applied: g_names,
                status: status_s,
            });
        }
    }

    // Pass 3c: Shannon EIG (Expected Information Gain) Third-Party External Library Summary Ranker!
    fn bin_entropy_bits(p: f64) -> f64 {
        let pc = p.clamp(1e-6, 1.0 - 1e-6);
        -pc * pc.log2() - (1.0 - pc) * (1.0 - pc).log2()
    }
    let mut ext_agg: HashMap<String, (String, String, usize, usize, usize, usize, BTreeSet<String>)> = HashMap::new();
    for obs in &all_ext_obs {
        let ent = ext_agg.entry(obs.ext_symbol.clone()).or_insert_with(|| {
            (obs.owner_type.clone(), obs.method_name.clone(), obs.arity, 0, 0, 0, BTreeSet::new())
        });
        if let Some(sk) = obs.sink_kind {
            ent.4 += 1;
            ent.6.insert(sk.signal_name().to_string());
        } else {
            ent.3 += 1;
            if obs.in_branch_guard {
                ent.5 += 1;
            }
        }
    }
    let mut external_eig_summaries: Vec<ExternalEigSummaryRecord> = Vec::new();
    for (ext_sym, (owner_t, meth_n, arity_v, call_cnt, sink_cnt, guard_cnt, dsinks)) in ext_agg {
        let ml = meth_n.to_ascii_lowercase();
        let (inferred_role, priors, p_prior, suggested) = if ml.starts_with("sanitize")
            || ml.starts_with("escape")
            || ml.starts_with("clean")
            || ml.starts_with("encode")
            || ml.starts_with("quote")
        {
            (
                "candidate_sanitizer_guard",
                [0.25, 0.65, 0.10],
                0.48,
                serde_json::json!({"role": "sanitizer", "guards": ["escape", "path"], "clear_chars": ["shell_meta", "sql_quote", "html_js", "path_sep"]}),
            )
        } else if ml.starts_with("isvalid")
            || ml.starts_with("validate")
            || ml.starts_with("verify")
            || ml.starts_with("check")
            || guard_cnt > 0
        {
            (
                "candidate_validator_predicate",
                [0.20, 0.70, 0.10],
                0.45,
                serde_json::json!({"role": "validator", "guards": ["path", "host", "escape"]}),
            )
        } else if ml.starts_with("toint") || ml.starts_with("parseint") || ml.starts_with("parselong") || ml.contains("hash") {
            (
                "numeric_coercion",
                [0.15, 0.60, 0.25],
                0.35,
                serde_json::json!({"role": "numeric_coercion"}),
            )
        } else {
            (
                "taint_passthrough",
                [0.72, 0.13, 0.15],
                0.56,
                serde_json::json!({"role": "passthrough"}),
            )
        };
        // Compute binary Shannon entropy reduction E[H(B) - H(B | M)] across affected call & sink paths
        let h_before = bin_entropy_bits(p_prior);
        let p_if_pass = (p_prior + 0.36_f64).min(0.96);
        let p_if_guard = (p_prior * 0.12_f64).max(0.03);
        let p_if_kill = 0.02_f64;
        let h_after = priors[0] * bin_entropy_bits(p_if_pass)
            + priors[1] * bin_entropy_bits(p_if_guard)
            + priors[2] * bin_entropy_bits(p_if_kill);
        let single_mi_bits = (h_before - h_after).max(0.05);
        let impact_mult = if !dsinks.is_empty() { 1.45 } else { 0.85 };
        let path_weight = ((call_cnt.max(1) as f64).ln_1p() + 1.6 * (sink_cnt as f64) + 0.9 * (guard_cnt as f64)).max(0.6);
        let eig_bits = ((single_mi_bits * impact_mult * path_weight) * 10000.0).round() / 10000.0;

        external_eig_summaries.push(ExternalEigSummaryRecord {
            rank: 0,
            external_symbol: ext_sym,
            owner_type: owner_t,
            method_name: meth_n,
            arity: arity_v,
            eig_bits,
            call_sites_count: call_cnt.max(1),
            affected_sink_paths: sink_cnt,
            downstream_sinks: dsinks.into_iter().collect(),
            inferred_role: inferred_role.to_string(),
            prior_probs: priors,
            suggested_contract: suggested,
        });
    }
    external_eig_summaries.sort_by(|a, b| {
        b.eig_bits
            .partial_cmp(&a.eig_bits)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.external_symbol.cmp(&b.external_symbol))
    });
    let external_eig_candidates_count = external_eig_summaries.len();
    external_eig_summaries.truncate(32);
    for (idx_e, rec) in external_eig_summaries.iter_mut().enumerate() {
        rec.rank = idx_e + 1;
    }

    let closures_lowered = gidx
        .funcs
        .iter()
        .map(|fn_m| {
            fn_m.blocks
                .iter()
                .flat_map(|b| b.insts.iter())
                .filter(|ins| matches!(ins, IrInst::MakeClosure { .. } | IrInst::FuncRef { .. }))
                .count()
        })
        .sum();
    let callback_summaries_inferred = summaries
        .iter()
        .filter(|s| !s.callback_effects.is_empty())
        .count();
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
        verified_guard_functions_count: all_verified_guards.len(),
        polymorphic_types_indexed,
        cha_rta_call_edges,
        closures_lowered,
        callback_summaries_inferred,
        boundary_contracts_verified: boundary_contracts.len(),
        ipc_extra_pairs_matched,
        jni_upcalls_linked,
        external_eig_candidates_count,
    };

    let resp = IrSsaResp {
        stats,
        findings: all_findings,
        ssa_const_disproofs: all_disproofs,
        verified_guards: all_verified_guards,
        jni_links,
        boundary_contracts,
        external_eig_summaries,
    };
    to_c_string_ptr(serde_json::to_string(&resp).unwrap_or_else(|e| format!("{{\"error\":\"{e}\"}}")))
}
