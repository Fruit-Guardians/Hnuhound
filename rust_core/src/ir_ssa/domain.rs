//! Core Micro-IR / CFG-SSA v3 abstract domains, instructions, function summaries, and FFI schemas.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};

pub(super) fn default_max_bytes() -> usize {
    512_000
}

pub(super) fn default_max_hops() -> usize {
    12
}


// ============================================================================
// 2. Guard Bitmask Lattice & Sink Taxonomy
// ============================================================================

pub type GuardMask = u32;

pub(super) const GUARD_NONE: GuardMask = 0;
pub(super) const GUARD_HOST_DOMAIN: GuardMask = 1 << 0;
pub(super) const GUARD_PATH_CANONICAL: GuardMask = 1 << 1;
pub(super) const GUARD_SHELL_SQL_ESCAPE: GuardMask = 1 << 2;
pub(super) const GUARD_LOWER_BOUND: GuardMask = 1 << 3;
pub(super) const GUARD_UPPER_BOUND: GuardMask = 1 << 4;
pub(super) const GUARD_CALLER_AUTH: GuardMask = 1 << 5;
pub(super) const GUARD_PI_IMMUTABLE: GuardMask = 1 << 6;
pub(super) const GUARD_URI_GRANT_CLEARED: GuardMask = 1 << 7;
pub(super) const GUARD_URI_GRANT_BENIGN_PICKER: GuardMask = 1 << 8;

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
    pub(super) fn required_guards(self) -> GuardMask {
        match self {
            SinkKind::CommandExec | SinkKind::DlopenLoad => GUARD_SHELL_SQL_ESCAPE | GUARD_PATH_CANONICAL,
            SinkKind::WebViewLoad => GUARD_HOST_DOMAIN | GUARD_SHELL_SQL_ESCAPE,
            SinkKind::SqlRaw | SinkKind::FormatString => GUARD_SHELL_SQL_ESCAPE,
            SinkKind::PathFileIo => GUARD_PATH_CANONICAL,
            SinkKind::IntentRedirect | SinkKind::Deserialization | SinkKind::ArbitraryFree => GUARD_CALLER_AUTH | GUARD_HOST_DOMAIN,
            SinkKind::MemCopyLength | SinkKind::MemCopyUnboundedSrc => GUARD_UPPER_BOUND,
        }
    }

    pub(super) fn signal_name(self) -> &'static str {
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

    pub(super) fn vuln_bit(self) -> u32 {
        1u32 << (self as u32)
    }

    pub(super) fn required_char_danger(self) -> u32 {
        match self {
            SinkKind::CommandExec | SinkKind::DlopenLoad => CHAR_DANGER_SHELL_META | CHAR_DANGER_PATH_SEP,
            SinkKind::SqlRaw => CHAR_DANGER_SQL_QUOTE,
            SinkKind::PathFileIo => CHAR_DANGER_PATH_SEP,
            SinkKind::WebViewLoad => CHAR_DANGER_URL_SCHEME_HOST | CHAR_DANGER_HTML_JS,
            _ => 0,
        }
    }

    pub(super) fn primary_guard_bit(self) -> GuardMask {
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

pub(super) const VULN_MASK_ALL: VulnClassMask = (1u32 << 11) - 1;
pub(super) const VULN_MASK_NUMERIC_ONLY: VulnClassMask = 1u32 << (SinkKind::MemCopyLength as u32);

pub(super) const CHAR_DANGER_NONE: CharDangerMask = 0;
pub(super) const CHAR_DANGER_PATH_SEP: CharDangerMask = 1 << 0;
pub(super) const CHAR_DANGER_SHELL_META: CharDangerMask = 1 << 1;
pub(super) const CHAR_DANGER_SQL_QUOTE: CharDangerMask = 1 << 2;
pub(super) const CHAR_DANGER_URL_SCHEME_HOST: CharDangerMask = 1 << 3;
pub(super) const CHAR_DANGER_HTML_JS: CharDangerMask = 1 << 4;
pub(super) const CHAR_DANGER_ALL: CharDangerMask = 0x1F;

// Android `Intent` & `PendingIntent` Semantic Bitfield Lattice (`IntentFlagMask`)
pub(super) type IntentFlagMask = u32;
pub(super) const IFLAG_NONE: IntentFlagMask = 0;
pub(super) const IFLAG_GRANT_READ_URI: IntentFlagMask = 1 << 0;
pub(super) const IFLAG_GRANT_WRITE_URI: IntentFlagMask = 1 << 1;
pub(super) const IFLAG_GRANT_PERSISTABLE_URI: IntentFlagMask = 1 << 2;
pub(super) const IFLAG_GRANT_PREFIX_URI: IntentFlagMask = 1 << 3;
pub(super) const IFLAG_PI_IMMUTABLE: IntentFlagMask = 1 << 4;
pub(super) const IFLAG_PI_MUTABLE: IntentFlagMask = 1 << 5;
pub(super) const IFLAG_PI_UPDATE_CURRENT: IntentFlagMask = 1 << 6;
pub(super) const IFLAG_PI_ONE_SHOT: IntentFlagMask = 1 << 7;
pub(super) const IFLAG_GRANT_ANY_URI: IntentFlagMask =
    IFLAG_GRANT_READ_URI | IFLAG_GRANT_WRITE_URI | IFLAG_GRANT_PERSISTABLE_URI | IFLAG_GRANT_PREFIX_URI;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum FlagBitOp {
    Or,
    And,
    AndNot,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum IntentFlagMutOp {
    SetFlags,
    AddFlags,
    RemoveFlags,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct IntentFlagFact {
    pub(super) must_bits: IntentFlagMask,
    pub(super) may_bits: IntentFlagMask,
    pub(super) sdk_gated_immutable: bool,
    pub(super) cleared_bits: IntentFlagMask,
}

impl IntentFlagFact {
    pub(super) fn exact(bits: IntentFlagMask) -> Self {
        Self {
            must_bits: bits,
            may_bits: bits,
            sdk_gated_immutable: false,
            cleared_bits: 0,
        }
    }

    pub(super) fn bit_or(self, other: Self) -> Self {
        let must = self.must_bits | other.must_bits;
        let may = self.may_bits | other.may_bits;
        Self {
            must_bits: must,
            may_bits: may,
            sdk_gated_immutable: (self.sdk_gated_immutable || other.sdk_gated_immutable)
                && (may & IFLAG_PI_MUTABLE) == 0,
            cleared_bits: (self.cleared_bits & !other.may_bits) | (other.cleared_bits & !self.may_bits),
        }
    }

    pub(super) fn bit_and(self, other: Self) -> Self {
        let must = self.must_bits & other.must_bits;
        let may = self.may_bits & other.may_bits;
        Self {
            must_bits: must,
            may_bits: may,
            sdk_gated_immutable: false,
            cleared_bits: self.cleared_bits | (IFLAG_GRANT_ANY_URI & !other.may_bits),
        }
    }

    pub(super) fn bit_clear(self, rem: Self) -> Self {
        let must = self.must_bits & !rem.may_bits;
        let may = self.may_bits & !rem.must_bits;
        Self {
            must_bits: must,
            may_bits: may,
            sdk_gated_immutable: self.sdk_gated_immutable && (rem.may_bits & IFLAG_PI_IMMUTABLE) == 0,
            cleared_bits: self.cleared_bits | rem.must_bits,
        }
    }

    pub(super) fn set_overwrite(new_f: Self) -> Self {
        Self {
            must_bits: new_f.must_bits,
            may_bits: new_f.may_bits,
            sdk_gated_immutable: new_f.sdk_gated_immutable,
            cleared_bits: IFLAG_GRANT_ANY_URI & !new_f.may_bits,
        }
    }

    pub(super) fn phi_join(items: &[Self], is_sdk_branch: bool) -> Self {
        if items.is_empty() {
            return Self::default();
        }
        let mut must = items[0].must_bits;
        let mut may = 0u32;
        let mut cleared = items[0].cleared_bits;
        let mut any_sdk_imm = false;
        for it in items {
            must &= it.must_bits;
            may |= it.may_bits;
            cleared &= it.cleared_bits;
            any_sdk_imm |= it.sdk_gated_immutable;
        }
        let sdk_imm = (may & IFLAG_PI_MUTABLE) == 0
            && (may & IFLAG_PI_IMMUTABLE) != 0
            && (is_sdk_branch || any_sdk_imm);
        Self {
            must_bits: must,
            may_bits: may,
            sdk_gated_immutable: sdk_imm,
            cleared_bits: cleared,
        }
    }

    pub(super) fn is_effectively_immutable(self) -> bool {
        (self.may_bits & IFLAG_PI_MUTABLE) == 0
            && ((self.must_bits & IFLAG_PI_IMMUTABLE) != 0 || self.sdk_gated_immutable)
    }

    pub(super) fn has_any_uri_grant(self) -> bool {
        (self.may_bits & IFLAG_GRANT_ANY_URI) != 0
    }

    pub(super) fn cleared_read_uri_grant(self) -> bool {
        (self.cleared_bits & IFLAG_GRANT_READ_URI) != 0 && (self.may_bits & IFLAG_GRANT_READ_URI) == 0
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct IntentExtraSlotFact {
    pub(super) origins: BTreeSet<Origin>,
    pub(super) guards: GuardMask,
    pub(super) vuln_mask: VulnClassMask,
    pub(super) char_mask: CharDangerMask,
    pub(super) url_host_locked: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct StrAbstractVal {
    pub(super) prefix: String,
    pub(super) url_host_locked: bool,
    pub(super) intent_component_locked: bool,
    pub(super) intent_is_implicit: bool,
    pub(super) is_incoming_intent: bool,
    pub(super) intent_has_uri_grant: bool,
    pub(super) intent_target_cls: String,
    pub(super) intent_extra_slots: BTreeMap<String, IntentExtraSlotFact>,
}

pub(super) fn extract_explicit_class_target(raw_arg: &str) -> Option<String> {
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

pub(super) fn is_locked_http_url_prefix(s: &str) -> bool {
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

pub(super) fn longest_common_prefix(a: &str, b: &str) -> String {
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

pub(super) fn is_numeric_source_api(label: &str) -> bool {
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

pub(super) fn is_url_navigation_sink_api(sink_api: &str) -> bool {
    matches!(
        sink_api,
        "loadUrl" | "postUrl" | "openConnection" | "openStream"
    )
}

// ============================================================================
// 3. FFI Request / Response Schema
// ============================================================================

fn default_true_flag() -> bool {
    true
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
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
pub(super) struct IrSsaReq {
    pub(super) source_root: String,
    pub(super) rel_files: Vec<String>,
    #[serde(default)]
    pub(super) app_package: String,
    #[serde(default)]
    pub(super) exported_classes: Vec<String>,
    #[serde(default)]
    pub(super) unexported_classes: Vec<String>,
    #[serde(default = "default_max_bytes")]
    pub(super) max_file_bytes: usize,
    #[serde(default = "default_max_hops")]
    pub(super) max_hops: usize,
    #[serde(default)]
    pub(super) external_summaries: HashMap<String, ExternalSummarySpec>,
    #[serde(default = "default_true_flag")]
    pub(super) auto_eig_second_pass: bool,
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
    pub verification_status: String,
    pub auto_applied: bool,
    pub round2_contracts_fired: usize,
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

pub(super) fn guard_mask_to_names(m: GuardMask) -> Vec<String> {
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
    if (m & GUARD_PI_IMMUTABLE) != 0 {
        out.push("pending_intent_immutable".to_string());
    }
    if (m & GUARD_URI_GRANT_CLEARED) != 0 {
        out.push("uri_grant_cleared".to_string());
    }
    if (m & GUARD_URI_GRANT_BENIGN_PICKER) != 0 {
        out.push("intent_grant_benign_picker".to_string());
    }
    out
}

pub(super) fn guard_names_to_mask(names: &[String]) -> GuardMask {
    let mut m = GUARD_NONE;
    for n in names {
        match n.as_str() {
            "host" => m |= GUARD_HOST_DOMAIN,
            "path" => m |= GUARD_PATH_CANONICAL,
            "escape" => m |= GUARD_SHELL_SQL_ESCAPE,
            "lower" => m |= GUARD_LOWER_BOUND,
            "upper" => m |= GUARD_UPPER_BOUND,
            "auth" => m |= GUARD_CALLER_AUTH,
            "pending_intent_immutable" => m |= GUARD_PI_IMMUTABLE,
            "uri_grant_cleared" => m |= GUARD_URI_GRANT_CLEARED,
            "intent_grant_benign_picker" => m |= GUARD_URI_GRANT_BENIGN_PICKER,
            _ => {}
        }
    }
    m
}

pub(super) fn char_names_to_mask(names: &[String]) -> CharDangerMask {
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

pub(super) fn parse_sink_kind_name(s: &str) -> Option<SinkKind> {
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

pub(super) fn describe_taint_profile(vm: VulnClassMask, cm: CharDangerMask, host_locked: bool) -> String {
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
    pub eig_auto_verified_count: usize,
    pub eig_second_pass_executed: bool,
    pub eig_round2_new_findings: usize,
    pub eig_round2_new_verified_guards: usize,
    pub eig_round2_contracts_activated: usize,
}

#[derive(Serialize)]
pub(super) struct IrSsaResp {
    pub(super) stats: IrSsaStats,
    pub(super) findings: Vec<IrSsaFinding>,
    pub(super) ssa_const_disproofs: Vec<SsaConstDisproof>,
    pub(super) verified_guards: Vec<VerifiedFunctionGuards>,
    pub(super) jni_links: Vec<JniLinkRecord>,
    pub(super) boundary_contracts: Vec<BoundaryContractRecord>,
    pub(super) external_eig_summaries: Vec<ExternalEigSummaryRecord>,
    pub(super) auto_verified_summaries: BTreeMap<String, ExternalSummarySpec>,
}

// ============================================================================
// 4. Micro-IR & Intra-Procedural SSA Data Structures
// ============================================================================

pub(super) type ValueId = usize;
pub(super) type BlockId = usize;

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(super) enum Origin {
    Param(usize),
    DirectSource(String, usize), // (source_api_label, line)
    ClassField(String, String),  // (class_name, field_name)
    ArgOffset(usize, String),    // (base_param_idx, field_or_byte_offset)
    IntentExtra(String),         // exact Intent extra key or "__DATA_URI__"
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(super) struct PathAtom {
    pub(super) var: String,
    pub(super) is_eq: bool, // true => `var == lit`, false => `var != lit`
    pub(super) lit: String,
}

pub(super) fn is_atom_set_sat(atoms: &[PathAtom]) -> bool {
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

pub(super) fn are_atoms_compatible(taint_atoms: &BTreeSet<PathAtom>, block_atoms: &[PathAtom]) -> bool {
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
pub(super) struct PhiNode {
    pub(super) dst: ValueId,
    pub(super) _var_name: String,
    pub(super) incoming: Vec<(BlockId, ValueId)>,
    pub(super) is_sdk_branch: bool,
}

#[derive(Clone, Debug)]
pub(super) enum IrInst {
    Const {
        dst: ValueId,
    },
    ConstFlag {
        dst: ValueId,
        bits: IntentFlagMask,
    },
    FlagBitOp {
        dst: ValueId,
        lhs: ValueId,
        rhs: ValueId,
        op: FlagBitOp,
    },
    FlagSdkJoin {
        dst: ValueId,
        tv: ValueId,
        fv: ValueId,
    },
    IncomingIntent {
        dst: ValueId,
    },
    PendingIntentCheck {
        dst: ValueId,
        intent_val: ValueId,
        flags_val: ValueId,
        compat_mutable: Option<bool>,
        api_name: String,
        line: usize,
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
        flag_mut: Option<(IntentFlagMutOp, ValueId)>,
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
pub(super) enum Terminator {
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
pub(super) struct BasicBlock {
    pub(super) id: BlockId,
    pub(super) preds: Vec<BlockId>,
    pub(super) path_atoms: Vec<PathAtom>,
    pub(super) phis: Vec<PhiNode>,
    pub(super) insts: Vec<IrInst>,
    pub(super) term: Terminator,
}

impl BasicBlock {
    pub(super) fn new(id: BlockId) -> Self {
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
pub(super) struct LoweredFunction {
    pub(super) func_id: usize,
    pub(super) lang: String, // "java" | "c" | "cpp"
    pub(super) rel_path: String,
    pub(super) package_name: String,
    pub(super) fqcn: String,
    pub(super) class_name: String,
    pub(super) imports: HashMap<String, String>,
    pub(super) method_name: String,
    pub(super) symbol: String,
    pub(super) start_line: usize,
    pub(super) end_line: usize,
    pub(super) params: Vec<String>,
    pub(super) annotations: Vec<String>,
    pub(super) is_jni_export: bool,
    pub(super) is_serializable_cls: bool,
    pub(super) blocks: Vec<BasicBlock>,
    pub(super) num_ssa_values: usize,
    pub(super) num_phis: usize,
    pub(super) reassigned_from_nonconst_to_const: Vec<String>,
    pub(super) returned_guard_checks: Vec<(ValueId, GuardMask)>,
    pub(super) normal_exit_param_vids: Vec<(Option<bool>, Vec<(usize, ValueId)>)>,
    pub(super) positive_return_vals: Vec<ValueId>,
    pub(super) has_throw_exit: bool,
    pub(super) has_sdk_version_branch: bool,
    pub(super) declared_return_type: String,
    pub(super) is_disabled_noop_stub: bool,
    pub(super) enclosing_parent: Option<(String, String, usize, usize)>,
}


// ============================================================================
// 9. Tarjan SCC + Bottom-Up Interprocedural Function Summary Solver
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct ClosureBinding {
    pub(super) func_id: usize,
    pub(super) captured_facts: Vec<(String, BTreeSet<Origin>, GuardMask, VulnClassMask, CharDangerMask)>,
}

#[derive(Clone, Debug)]
pub(super) struct CallbackArgSpec {
    pub(super) origins: BTreeSet<Origin>,
    pub(super) guards: GuardMask,
    pub(super) vuln_mask: VulnClassMask,
    pub(super) char_mask: CharDangerMask,
    pub(super) str_val: StrAbstractVal,
}

#[derive(Clone, Debug)]
pub(super) struct CallbackEffect {
    pub(super) cb_param_idx: usize,
    pub(super) arg_specs: Vec<CallbackArgSpec>,
    pub(super) ret_flows_to_ret: bool,
}

#[derive(Clone, Debug)]
pub(super) struct ParamSinkPath {
    pub(super) param_idx: usize,
    pub(super) sink_kind: SinkKind,
    pub(super) sink_api: String,
    pub(super) guards: GuardMask,
    pub(super) dst_fixed_cap: Option<u64>,
    pub(super) alloc_overflow_scale: Option<(u64, i64)>, // Some((mul_scale, add_offset)) when 32-bit alloc wraparound applies
    pub(super) hops: usize,
    pub(super) has_partial_phi_guard: bool,
    pub(super) sink_func_id: usize,
    pub(super) sink_line: usize,
    pub(super) crosses_jni: bool,
    pub(super) steps: Vec<IrWitnessStep>,
}

#[derive(Clone, Debug)]
pub(super) struct FieldSinkPath {
    pub(super) owner_class: String,
    pub(super) field: String,
    pub(super) is_arg_offset: Option<usize>, // Some(param_idx) for IDA `*(param + off)` or key/index carrier
    pub(super) sink_kind: SinkKind,
    pub(super) guards: GuardMask,
    pub(super) hops: usize,
    pub(super) sink_func_id: usize,
    pub(super) sink_line: usize,
    pub(super) steps: Vec<IrWitnessStep>,
}

#[derive(Clone, Debug)]
pub(super) struct IntentKeySinkPath {
    pub(super) extra_key: String,
    pub(super) sink_kind: SinkKind,
    pub(super) sink_api: String,
    pub(super) guards: GuardMask,
    pub(super) hops: usize,
    pub(super) sink_func_id: usize,
    pub(super) sink_line: usize,
    pub(super) steps: Vec<IrWitnessStep>,
}

#[derive(Clone, Debug)]
pub(super) struct ParamIpcDispatch {
    pub(super) param_idx: usize,
    pub(super) target_cls: String,
    pub(super) extra_key: String,
    pub(super) guards: GuardMask,
    pub(super) vuln_mask: VulnClassMask,
    pub(super) char_mask: CharDangerMask,
    pub(super) url_host_locked: bool,
    pub(super) hops: usize,
    pub(super) steps: Vec<IrWitnessStep>,
}

#[derive(Clone, Debug)]
pub(super) struct ConcreteIpcDispatch {
    pub(super) entry_func_id: usize,
    pub(super) target_cls: String,
    pub(super) extra_key: String,
    pub(super) source_label: String,
    pub(super) source_line: usize,
    pub(super) guards: GuardMask,
    pub(super) vuln_mask: VulnClassMask,
    pub(super) char_mask: CharDangerMask,
    pub(super) url_host_locked: bool,
    pub(super) hops: usize,
    pub(super) steps: Vec<IrWitnessStep>,
}

#[derive(Clone, Debug)]
pub(super) struct ExternalCallObs {
    pub(super) ext_symbol: String,
    pub(super) owner_type: String,
    pub(super) method_name: String,
    pub(super) arity: usize,
    pub(super) sink_kind: Option<SinkKind>,
    pub(super) in_branch_guard: bool,
    pub(super) tainted_arg_present: bool,
}

#[derive(Clone, Default, Debug)]
pub(super) struct FuncSummary {
    pub(super) param_to_ret: Vec<(usize, GuardMask, VulnClassMask, CharDangerMask, StrAbstractVal)>,
    pub(super) ret_intent_target_cls: String,
    pub(super) captured_to_ret: Vec<(String, GuardMask, VulnClassMask, CharDangerMask)>,
    pub(super) source_to_ret: Vec<(String, usize, GuardMask, VulnClassMask, CharDangerMask)>,
    pub(super) ret_concrete_types: BTreeSet<String>,
    pub(super) ret_closures: Vec<usize>,
    pub(super) param_guards: Vec<(usize, GuardMask)>,
    pub(super) normal_exit_param_guards: Vec<(usize, GuardMask)>,
    pub(super) normal_exit_param_vuln_masks: Vec<(usize, VulnClassMask, CharDangerMask)>,
    pub(super) callback_effects: Vec<CallbackEffect>,
    pub(super) out_param_from_param: Vec<(usize, usize, GuardMask)>,
    pub(super) out_param_from_source: Vec<(usize, String, usize, GuardMask)>,
    pub(super) param_to_class_field: Vec<(usize, String, String, GuardMask, usize)>,
    pub(super) param_to_arg_offset: Vec<(usize, usize, String, GuardMask, usize)>,
    pub(super) param_to_sinks: Vec<ParamSinkPath>,
    pub(super) field_to_sinks: Vec<FieldSinkPath>,
    pub(super) intent_key_to_sinks: Vec<IntentKeySinkPath>,
    pub(super) param_to_ipc_dispatches: Vec<ParamIpcDispatch>,
    pub(super) has_ret_flag_summary: bool,
    pub(super) ret_flag_fact: IntentFlagFact,
    pub(super) ret_flag_or_params: Vec<usize>,
    pub(super) ret_intent_is_implicit: bool,
    pub(super) normal_exit_param_flag_facts: Vec<(usize, IntentFlagFact)>,
}

#[derive(Clone, Debug)]
pub(super) struct SsaValFact {
    pub(super) origins: BTreeSet<Origin>,
    pub(super) guards: GuardMask,
    pub(super) vuln_class_mask: VulnClassMask,
    pub(super) char_danger_mask: CharDangerMask,
    pub(super) str_val: StrAbstractVal,
    pub(super) is_const: bool,
    pub(super) is_fixed_buffer: bool,
    pub(super) fixed_buf_cap: Option<u64>,
    pub(super) lo: i128,
    pub(super) hi: i128,
    pub(super) has_upper_clamp: bool,
    pub(super) alloc_sized_by: BTreeSet<Origin>,
    pub(super) alloc_mul_scale: u64,
    pub(super) alloc_add_offset: i64,
    pub(super) alloc_wraps_32bit: bool,
    pub(super) taint_atoms: BTreeSet<PathAtom>,
    pub(super) concrete_types: BTreeSet<String>,
    pub(super) fn_targets: BTreeSet<usize>,
    pub(super) closures: Vec<ClosureBinding>,
    pub(super) bool_guard_on_origins: Vec<(BTreeSet<Origin>, GuardMask)>,
    pub(super) shadow_ext_calls: BTreeSet<(String, String, String, usize)>, // (ext_sym, owner, method, arity)
    pub(super) has_partial_phi_guard: bool,
    pub(super) flag_fact: IntentFlagFact,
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
            flag_fact: IntentFlagFact::default(),
        }
    }
}

pub(super) fn is_sink_blocked_by_profile_or_lock(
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

pub(super) fn can_alloc_wrap_32bit(tf: &SsaValFact, mul_scale: u64, add_offset: i64) -> bool {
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

