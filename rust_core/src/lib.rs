//! Hnuhound native Rust parallel acceleration kernel (`cdylib`, loaded via Python `ctypes`).
//!
//! Offloads the heaviest multi-file CPU-bound workloads across all CPU cores using `rayon`:
//! 1. `hnuhound_index_repo_json`: Parallel repo-wide AST/structural symbol table, inheritance graph,
//!    typed member fields, all method signatures, glue call adjacency, custom validator bodies,
//!    and reverse typed call-site index.
//! 2. `hnuhound_extract_typed_calls_json`: Parallel typed call extraction for SurfaceNodes.
//! 3. `hnuhound_scan_callsites_json`: Parallel cross-file CEGAR call-site & constant-caller scanner.
//! 4. `hnuhound_cluster_skeletons_json`: Parallel code skeleton normalization, 64-bit structural
//!    hashing, and 3-gram shingle Jaccard clustering.

mod accel_v217;
mod accel_v250;
mod android_apk_accel;
mod ast_engine;
mod ir_ssa;

pub use accel_v217::{
    hnuhound_batch_causality_json, hnuhound_batch_k3_prescreen_json, hnuhound_cp_als_3d_json,
    hnuhound_effective_ranks_batch_json, hnuhound_prefilter_python_files_json,
};
pub use accel_v250::{
    hnuhound_batch_metrics_json, hnuhound_compress_slices_json,
    hnuhound_scan_derived_sinks_json, hnuhound_trace_taint_chains_json,
};
pub use android_apk_accel::{
    hnuhound_analyze_android_flows_json, hnuhound_scan_smali_files_json,
};
pub use ir_ssa::hnuhound_analyze_ir_ssa_json;

use ast_engine::{
    extract_file_method_spans, extract_snippet_typed_info_ast, index_file_ast, normalize_newlines,
    scan_file_callsites_ast, AstCallSite, AstLang, AstMethodSpanOut,
};
use rayon::prelude::*;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::{CStr, CString};
use std::fs;
use std::os::raw::c_char;
use std::path::Path;
use std::sync::OnceLock;

// ============================================================================
// FFI Helpers
// ============================================================================

pub(crate) fn to_c_string_ptr(s: String) -> *mut c_char {
    match CString::new(s) {
        Ok(cs) => cs.into_raw(),
        Err(_) => CString::new("{\"error\":\"nul_byte_in_output\"}")
            .unwrap()
            .into_raw(),
    }
}

pub(crate) unsafe fn from_c_str<'a>(ptr: *const c_char) -> Result<&'a str, String> {
    if ptr.is_null() {
        return Err("null_pointer".to_string());
    }
    CStr::from_ptr(ptr)
        .to_str()
        .map_err(|e| format!("utf8_error: {e}"))
}

#[no_mangle]
pub extern "C" fn hnuhound_free_str(ptr: *mut c_char) {
    if !ptr.is_null() {
        unsafe {
            let _ = CString::from_raw(ptr);
        }
    }
}

#[no_mangle]
pub extern "C" fn hnuhound_version() -> *mut c_char {
    to_c_string_ptr(format!(
        "{{\"name\":\"hnuhound_core\",\"version\":\"2.14.0\",\"available\":true,\"ast\":\"tree-sitter\",\"languages\":[\"java\",\"c\",\"cpp\",\"js\",\"ts\",\"php\"],\"smali\":true,\"ir_ssa\":true,\"path_symbolic\":true,\"threads\":{}}}",
        rayon::current_num_threads()
    ))
}

// ============================================================================
// Compiled Regex Singletons & Constants
// ============================================================================

struct Patterns {
    class_header: Regex,
    cpp_java_field: Regex,
    ts_field: Regex,
    func_def: Regex,
    local_typed_decl: Regex,
    local_new_assign: Regex,
    local_ts_decl: Regex,
    local_call_assign: Regex,
    qualified_call: Regex,
    call_invoc: Regex,
    validator_def: Regex,
    validator_evidence: Regex,
    const_arg_tok: Regex,
    def_prefix: Regex,
    qual_before: Regex,
    skel_str: Regex,
    skel_num: Regex,
    skel_ident: Regex,
}

fn patterns() -> &'static Patterns {
    static P: OnceLock<Patterns> = OnceLock::new();
    P.get_or_init(|| Patterns {
        class_header: Regex::new(
            r"(?m)^[ \t]*(?:(?:public|private|protected|abstract|final|export|default|static|readonly)\s+)*(?:class|struct|interface|trait)\s+([A-Za-z_]\w*)(?:\s*<[^>{;]{1,80}>)?(?:\s*(?::|extends|implements)\s*([^{\n;]{1,240}))?\s*\{"
        ).unwrap(),
        cpp_java_field: Regex::new(
            r"(?m)^[ \t]*(?:(?:private|protected|public|static|final|const|mutable|readonly|volatile)\s+)*((?:[A-Za-z_]\w*::)*[A-Za-z_]\w*(?:\s*<[^;{}()=\n]{1,60}>)?\s*[*&\[\]]*)\s+\$?([A-Za-z_]\w*)\s*(?:=|;|\{)"
        ).unwrap(),
        ts_field: Regex::new(
            r"(?m)^[ \t]*(?:(?:private|protected|public|readonly|static)\s+)+([A-Za-z_]\w*)\s*\??\s*:\s*([A-Za-z_]\w*(?:<[^;=\n]{1,40}>)?)"
        ).unwrap(),
        func_def: Regex::new(
            r"(?m)^[ \t]*(?:(?:public|protected|private|static|inline|virtual|final|synchronized|async|export|override|constexpr|explicit|function)\s+)*(?:((?:const\s+)?(?:[A-Za-z_]\w*::)*[A-Za-z_]\w*(?:\s*<[^;{}()\n]{1,50}>)?\s*[*&\[\]]*)\s+)?(?:([A-Za-z_]\w*)::)?([A-Za-z_]\w*)\s*\(([^;{}]{0,360})\)(?:\s*:\s*([A-Za-z_]\w*(?:<[^;{\n]{1,40}>)?))?[^{;]{0,60}\{"
        ).unwrap(),
        local_typed_decl: Regex::new(
            r"(?:^|[;\n\{])[ \t]*(?:(?:const|final|static|auto|var|let)\s+)*((?:[A-Za-z_]\w*::)*[A-Za-z_]\w*(?:\s*<[^;{}()=\n]{1,50}>)?\s*[*&]*)\s+([A-Za-z_]\w*)\s*(?:=|;|\()"
        ).unwrap(),
        local_new_assign: Regex::new(
            r"\$?([A-Za-z_]\w*)\s*=\s*(?:new\s+|std::make_shared<|std::make_unique<|sptr<|DelayedSingleton<)((?:[A-Za-z_]\w*::)*[A-Za-z_]\w*)"
        ).unwrap(),
        local_ts_decl: Regex::new(
            r"\b(?:const|let|var)\s+([A-Za-z_]\w*)\s*:\s*([A-Za-z_]\w*)"
        ).unwrap(),
        local_call_assign: Regex::new(
            r"(?:^|[;\n\{])[ \t]*(?:(?:const|auto|var|let|final)\s+)*\$?([A-Za-z_]\w*)\s*=\s*(?:[A-Za-z_]\w*(?:::|->|\.))?([A-Za-z_]\w{3,})\s*\("
        ).unwrap(),
        qualified_call: Regex::new(
            r"(?:(\$?[A-Za-z_]\w*(?:\(\))?)\s*(->|\.|::)\s*)?\b([A-Za-z_]\w*)\s*\(([^)\n]{0,220})\)"
        ).unwrap(),
        call_invoc: Regex::new(r"\b([A-Za-z_]\w{3,})\s*\(").unwrap(),
        validator_def: Regex::new(
            r"(?m)^[ \t]*(?:(?:public|protected|private|static|inline|virtual|const)\s+)*(?:[\w:<>&*,$.\[\]]+[ \t]+)?(?:[A-Za-z_]\w*::)?((?:Check|Verify|Validate|Safe|Canonical|IsValid|Sanitize|Filter|Ensure|Guard)[A-Za-z0-9_]{2,})[ \t]*\([^;{}]{0,260}\)[^{;]{0,60}\{"
        ).unwrap(),
        validator_evidence: Regex::new(
            r"(?:\breturn\s+(?:false|ERR_[A-Z0-9_]+|MSERR_[A-Z0-9_]+|-1|nullptr|NULL)\b|\b(?:PathToRealPath|realpath|getCanonicalPath|VerifyPermission|VerifyCallingPermission\w*|CheckPermission|IsSystemApp|MAX_[A-Z0-9_]+|INT_MAX|UINT32_MAX|SIZE_MAX|SafeMul|CheckOverflow)\b)"
        ).unwrap(),
        const_arg_tok: Regex::new(
            r#"^\s*(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|-?\d+(?:\.\d+)?[uUlLfF]?|0x[0-9a-fA-F]+[uUlL]?|true|false|null|nullptr|NULL|this|(?:[A-Za-z_]\w*\.)*[A-Z][A-Z0-9_]{2,})\s*$"#
        ).unwrap(),
        def_prefix: Regex::new(
            r"(?:public|protected|private|static|final|inline|virtual|synchronized|void|bool|boolean|int|int32_t|uint32_t|long|size_t|String|Cursor|List|Map|Object|ErrCode)\s+$"
        ).unwrap(),
        qual_before: Regex::new(r"([A-Za-z_]\w*)\s*::\s*$").unwrap(),
        skel_str: Regex::new(r#""(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'"#).unwrap(),
        skel_num: Regex::new(r"\b(?:0x[0-9a-fA-F]+|\d+(?:\.\d+)?)\b").unwrap(),
        skel_ident: Regex::new(r"\b[A-Za-z_]\w*\b").unwrap(),
    })
}

pub(crate) fn is_primitive_type(t: &str) -> bool {
    matches!(
        t,
        "void" | "bool" | "boolean" | "int" | "int8_t" | "int16_t" | "int32_t" | "int64_t"
            | "uint8_t" | "uint16_t" | "uint32_t" | "uint64_t" | "size_t" | "ssize_t" | "long"
            | "short" | "char" | "byte" | "float" | "double" | "auto" | "var" | "let" | "const"
            | "string" | "String" | "number" | "any" | "unknown" | "array" | "mixed" | "object"
            | "Object" | "ErrCode" | "status_t" | "return" | "else" | "if" | "for" | "while"
            | "switch" | "case" | "new" | "delete" | "throw" | "sizeof" | "typedef" | "using"
            | "static" | "public" | "private" | "protected" | "virtual" | "inline" | "final"
            | "override" | "constexpr" | "extern" | "template" | "typename" | "namespace"
    )
}

pub(crate) fn is_non_call_keyword(name: &str) -> bool {
    matches!(
        name,
        "if" | "for" | "while" | "switch" | "catch" | "return" | "sizeof" | "typeof" | "new"
            | "delete" | "throw" | "static_cast" | "reinterpret_cast" | "const_cast"
            | "dynamic_cast" | "HILOG_INFO" | "HILOG_ERROR" | "HILOG_WARN" | "HILOG_DEBUG"
            | "APP_LOGI" | "APP_LOGE" | "APP_LOGW" | "APP_LOGD" | "LOGI" | "LOGE" | "LOGW"
            | "LOGD" | "MEDIA_LOGI" | "MEDIA_LOGE" | "MEDIA_LOGW" | "MEDIA_LOGD"
            | "CHECK_AND_RETURN_RET_LOG"
    )
}

pub(crate) fn is_call_ignore(name: &str) -> bool {
    is_non_call_keyword(name)
        || matches!(
            name,
            "std" | "get" | "set" | "add" | "put" | "run" | "log" | "str" | "len" | "size"
                | "empty" | "clear" | "close" | "open" | "read" | "write" | "begin" | "end"
                | "find" | "push_back" | "emplace_back" | "toString" | "equals" | "valueOf"
                | "format" | "print" | "println" | "printf" | "snprintf"
        )
}

fn ext_to_lang(path: &str) -> &'static str {
    let ext = Path::new(path)
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    match ext.as_str() {
        "java" | "kt" => "java",
        "c" => "c",
        "cc" | "cpp" | "cxx" | "h" | "hpp" | "hh" => "cpp",
        "js" | "mjs" | "cjs" | "jsx" => "js",
        "ts" | "tsx" | "ets" => "ts",
        "php" => "php",
        _ => "",
    }
}

pub(crate) fn unwrap_type_name(raw_type: &str) -> String {
    let mut t = raw_type.trim();
    if t.is_empty() {
        return String::new();
    }
    for q in [
        "const ", "volatile ", "static ", "final ", "private ", "protected ", "public ",
        "readonly ", "struct ", "class ",
    ] {
        if let Some(rest) = t.strip_prefix(q) {
            t = rest.trim();
        }
    }
    let owned: String;
    if let (Some(lt), Some(gt)) = (t.find('<'), t.rfind('>')) {
        if lt < gt {
            let outer = t[..lt].rsplit("::").next().unwrap_or("").trim();
            if matches!(
                outer,
                "sptr" | "wptr" | "shared_ptr" | "unique_ptr" | "weak_ptr" | "RefPtr"
                    | "Optional" | "WeakReference" | "SoftReference" | "AtomicReference"
                    | "List" | "ArrayList" | "Set" | "Vector" | "vector" | "list" | "set" | "deque"
            ) {
                owned = t[lt + 1..gt].split(',').next().unwrap_or("").trim().to_string();
                t = &owned;
            } else {
                owned = t[..lt].trim().to_string();
                t = &owned;
            }
        }
    }
    let cleaned = t
        .replace('*', "")
        .replace('&', "")
        .replace("[]", "")
        .replace('?', "");
    let last_ns = cleaned.trim().rsplit("::").next().unwrap_or("");
    last_ns.rsplit('.').next().unwrap_or("").trim().to_string()
}

/// Strip `//` and `/* */` comments preserving exact newline positions (single O(n) pass).
pub(crate) fn strip_comments_preserve_lines(text: &str) -> String {
    let bytes = text.as_bytes();
    let n = bytes.len();
    let mut out = Vec::with_capacity(n);
    let mut i = 0;
    let mut in_str: u8 = 0;
    while i < n {
        let b = bytes[i];
        if in_str != 0 {
            out.push(b);
            if b == b'\\' && i + 1 < n {
                out.push(bytes[i + 1]);
                i += 2;
                continue;
            }
            if b == in_str {
                in_str = 0;
            }
            i += 1;
            continue;
        }
        if b == b'"' || b == b'\'' || b == b'`' {
            in_str = b;
            out.push(b);
            i += 1;
            continue;
        }
        if b == b'/' && i + 1 < n {
            let nxt = bytes[i + 1];
            if nxt == b'/' {
                i += 2;
                while i < n && bytes[i] != b'\n' {
                    i += 1;
                }
                continue;
            } else if nxt == b'*' {
                i += 2;
                while i < n {
                    if bytes[i] == b'\n' {
                        out.push(b'\n');
                    }
                    if bytes[i] == b'*' && i + 1 < n && bytes[i + 1] == b'/' {
                        i += 2;
                        break;
                    }
                    i += 1;
                }
                continue;
            }
        }
        out.push(b);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| text.to_string())
}

fn find_matching_brace(text: &str, open_idx: usize, max_scan: usize) -> usize {
    let bytes = text.as_bytes();
    let limit = bytes.len().min(open_idx + max_scan);
    let mut depth: i32 = 0;
    let mut in_q: u8 = 0;
    let mut i = open_idx;
    while i < limit {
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
        if b == b'"' || b == b'\'' || b == b'`' {
            in_q = b;
        } else if b == b'{' {
            depth += 1;
        } else if b == b'}' {
            depth -= 1;
            if depth == 0 {
                return i;
            }
        }
        i += 1;
    }
    // Snap to a valid UTF-8 char boundary
    let mut end = limit;
    while end > open_idx && !text.is_char_boundary(end) {
        end -= 1;
    }
    end
}

fn split_top_args(arg_str: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut in_q: char = '\0';
    let mut depth: i32 = 0;
    for ch in arg_str.chars() {
        if in_q != '\0' {
            cur.push(ch);
            if ch == in_q {
                in_q = '\0';
            }
            continue;
        }
        match ch {
            '"' | '\'' => {
                in_q = ch;
                cur.push(ch);
            }
            '(' | '[' | '<' => {
                depth += 1;
                cur.push(ch);
            }
            ')' | ']' | '>' => {
                depth = (depth - 1).max(0);
                cur.push(ch);
            }
            ',' if depth == 0 => {
                let s = cur.trim().to_string();
                if !s.is_empty() {
                    parts.push(s);
                }
                cur.clear();
            }
            _ => cur.push(ch),
        }
    }
    let tail = cur.trim().to_string();
    if !tail.is_empty() {
        parts.push(tail);
    }
    parts
}

fn parse_params(param_str: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let s = param_str.trim();
    if s.is_empty() || s == "void" {
        return out;
    }
    for raw_p in split_top_args(s) {
        let p = raw_p.split('=').next().unwrap_or("").trim();
        if p.is_empty() {
            continue;
        }
        if p.contains(':') && !p.contains("::") {
            let mut it = p.splitn(2, ':');
            let pname = it.next().unwrap_or("").trim().trim_end_matches('?').trim_start_matches('.');
            let ptype = unwrap_type_name(it.next().unwrap_or(""));
            if !pname.is_empty() {
                out.push((ptype, pname.to_string()));
            }
            continue;
        }
        let norm = p.replace('*', " * ").replace('&', " & ");
        let toks: Vec<&str> = norm.split_whitespace().collect();
        if toks.is_empty() {
            continue;
        }
        let pname = toks[toks.len() - 1].trim_start_matches(|c| c == '$' || c == '*' || c == '&');
        if !pname.is_empty()
            && pname.as_bytes()[0].is_ascii_alphabetic()
            && pname.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            let ptype = unwrap_type_name(&toks[..toks.len() - 1].join(" "));
            out.push((ptype, pname.to_string()));
        }
    }
    out
}

fn parse_parent_types(clause: &str, self_name: &str) -> Vec<String> {
    let mut parents = Vec::new();
    if clause.is_empty() {
        return parents;
    }
    let replaced = clause
        .replace("public", ",")
        .replace("private", ",")
        .replace("protected", ",")
        .replace("virtual", ",")
        .replace("extends", ",")
        .replace("implements", ",");
    for part in replaced.split(',') {
        let cand = unwrap_type_name(part);
        if !cand.is_empty()
            && cand != self_name
            && !is_primitive_type(&cand)
            && !parents.contains(&cand)
        {
            parents.push(cand);
        }
    }
    parents
}

// ============================================================================
// 1. PARALLEL REPO SYMBOL TABLE + GLUE GRAPH + VALIDATORS + REVERSE CALLSITES
// ============================================================================

#[derive(Deserialize)]
struct IndexRepoReq {
    source_root: String,
    rel_files: Vec<String>,
    #[serde(default = "default_max_bytes")]
    max_file_bytes: usize,
    #[serde(default = "default_true")]
    build_reverse_callsites: bool,
}

fn default_max_bytes() -> usize {
    512_000
}
fn default_true() -> bool {
    true
}

#[derive(Serialize, Clone)]
pub(crate) struct MethodOut {
    pub(crate) symbol: String,
    pub(crate) class_name: String,
    pub(crate) method_name: String,
    pub(crate) file_path: String,
    pub(crate) start_line: usize,
    pub(crate) end_line: usize,
    pub(crate) return_type: String,
    pub(crate) params: Vec<(String, String)>,
}

#[derive(Serialize, Clone)]
struct ReverseCallSiteOut {
    caller_symbol: String,
    caller_class: String,
    file_path: String,
    line: usize,
    receiver: String,
    op: String,
    resolved_types: Vec<String>,
    method_name: String,
    arg_str: String,
    args: Vec<String>,
    prefix: String,
}

#[derive(Serialize)]
struct IndexRepoResp {
    files_indexed: usize,
    tree_sitter_files: usize,
    class_parents: HashMap<String, Vec<String>>,
    class_fields: HashMap<String, HashMap<String, String>>,
    methods: Vec<MethodOut>,
    method_return_types: HashMap<String, String>,
    glue_callees: HashMap<String, Vec<String>>,
    validator_names: Vec<String>,
    reverse_callsites: HashMap<String, Vec<ReverseCallSiteOut>>,
}

struct MethodWorkItem {
    meta: MethodOut,
    body: String,
    ast_local_vars: Option<HashMap<String, String>>,
    ast_factory_assigns: Vec<(String, String)>,
    ast_calls: Option<Vec<AstCallSite>>,
}

struct PerFileParsed {
    used_tree_sitter: bool,
    class_parents: Vec<(String, Vec<String>)>,
    class_fields: Vec<(String, HashMap<String, String>)>,
    methods: Vec<MethodWorkItem>,
    glue_edges: Vec<(String, Vec<String>)>,
    validators: Vec<String>,
}

pub(crate) fn build_line_offsets(s: &str) -> Vec<usize> {
    let mut offs = vec![0usize];
    for (idx, b) in s.bytes().enumerate() {
        if b == b'\n' {
            offs.push(idx + 1);
        }
    }
    offs
}

pub(crate) fn byte_to_line(offs: &[usize], byte_idx: usize) -> usize {
    match offs.binary_search(&byte_idx) {
        Ok(i) => i + 1,
        Err(i) => i,
    }
}

fn infer_local_var_types_fast(
    code: &str,
    enclosing_class: &str,
    params: &[(String, String)],
    method_return_types: &HashMap<String, String>,
) -> HashMap<String, String> {
    let pats = patterns();
    let mut vtypes = HashMap::new();
    if !enclosing_class.is_empty() {
        vtypes.insert("this".to_string(), enclosing_class.to_string());
        vtypes.insert("self".to_string(), enclosing_class.to_string());
    }
    for (pt, pn) in params {
        if !pt.is_empty() && !is_primitive_type(pt) {
            vtypes.insert(pn.clone(), pt.clone());
        }
    }
    for cap in pats.local_typed_decl.captures_iter(code) {
        let t = unwrap_type_name(&cap[1]);
        let vn = &cap[2];
        if !t.is_empty() && !is_primitive_type(&t) && !is_primitive_type(vn) {
            vtypes.insert(vn.to_string(), t);
        }
    }
    for cap in pats.local_new_assign.captures_iter(code) {
        let t = unwrap_type_name(&cap[2]);
        if !t.is_empty() && !is_primitive_type(&t) {
            vtypes.insert(cap[1].to_string(), t);
        }
    }
    for cap in pats.local_ts_decl.captures_iter(code) {
        let t = unwrap_type_name(&cap[2]);
        if !t.is_empty() && !is_primitive_type(&t) {
            vtypes.insert(cap[1].to_string(), t);
        }
    }
    for cap in pats.local_call_assign.captures_iter(code) {
        let vn = &cap[1];
        if !vtypes.contains_key(vn) {
            if let Some(rt) = method_return_types.get(&cap[2]) {
                if !rt.is_empty() && !is_primitive_type(rt) {
                    vtypes.insert(vn.to_string(), rt.clone());
                }
            }
        }
    }
    vtypes
}

struct TypeResolver<'a> {
    class_parents: &'a HashMap<String, Vec<String>>,
    class_subclasses: &'a HashMap<String, HashSet<String>>,
    class_fields: &'a HashMap<String, HashMap<String, String>>,
    method_return_types: &'a HashMap<String, String>,
    known_classes: &'a HashSet<String>,
    lower_class_map: &'a HashMap<String, String>,
}

impl<'a> TypeResolver<'a> {
    fn get_ancestors(&self, cls: &str) -> HashSet<String> {
        let mut vis = HashSet::new();
        if cls.is_empty() {
            return vis;
        }
        vis.insert(cls.to_string());
        let mut q = VecDeque::new();
        q.push_back(cls.to_string());
        while let Some(cur) = q.pop_front() {
            if let Some(ps) = self.class_parents.get(&cur) {
                for p in ps {
                    if vis.insert(p.clone()) {
                        q.push_back(p.clone());
                    }
                }
            }
        }
        vis
    }

    fn resolve_concrete(&self, tname: &str) -> Vec<String> {
        if tname.is_empty() {
            return Vec::new();
        }
        let mut vis = HashSet::new();
        vis.insert(tname.to_string());
        let mut q = VecDeque::new();
        q.push_back(tname.to_string());
        while let Some(cur) = q.pop_front() {
            if let Some(subs) = self.class_subclasses.get(&cur) {
                for s in subs {
                    if vis.insert(s.clone()) {
                        q.push_back(s.clone());
                    }
                }
            }
        }
        let non_proxies: Vec<String> = vis
            .iter()
            .filter(|s| !s.ends_with("Proxy"))
            .cloned()
            .collect();
        let mut res = if !non_proxies.is_empty() {
            non_proxies
        } else {
            vis.into_iter().collect()
        };
        res.sort();
        res
    }

    fn lookup_field_type(&self, cls: &str, field: &str) -> Option<String> {
        if cls.is_empty() || field.is_empty() {
            return None;
        }
        for anc in self.get_ancestors(cls) {
            if let Some(fmap) = self.class_fields.get(&anc) {
                if let Some(ft) = fmap.get(field) {
                    return Some(ft.clone());
                }
            }
        }
        None
    }

    fn resolve_receiver(
        &self,
        receiver: &str,
        op: &str,
        enclosing_class: &str,
        local_vars: &HashMap<String, String>,
    ) -> Vec<String> {
        let recv = receiver.trim().trim_start_matches('$');
        if recv.is_empty() {
            if !enclosing_class.is_empty() {
                let mut set = self.get_ancestors(enclosing_class);
                for c in self.resolve_concrete(enclosing_class) {
                    set.insert(c);
                }
                let mut v: Vec<String> = set.into_iter().collect();
                v.sort();
                return v;
            }
            return Vec::new();
        }
        if op == "::"
            || (recv.as_bytes()[0].is_ascii_uppercase() && self.known_classes.contains(recv))
        {
            let base = unwrap_type_name(recv);
            if self.class_subclasses.contains_key(&base)
                || self.class_parents.contains_key(&base)
                || self.known_classes.contains(&base)
            {
                return self.resolve_concrete(&base);
            }
            return if base.is_empty() { vec![] } else { vec![base] };
        }
        if matches!(recv, "this" | "self" | "super") && !enclosing_class.is_empty() {
            let mut set = self.get_ancestors(enclosing_class);
            for c in self.resolve_concrete(enclosing_class) {
                set.insert(c);
            }
            let mut v: Vec<String> = set.into_iter().collect();
            v.sort();
            return v;
        }
        if let Some(fn_name) = recv.strip_suffix("()") {
            if let Some(rt) = self.method_return_types.get(fn_name) {
                if !rt.is_empty() && !is_primitive_type(rt) {
                    return self.resolve_concrete(rt);
                }
            }
            return Vec::new();
        }
        let mut vtype = local_vars.get(recv).cloned();
        if vtype.is_none() && !enclosing_class.is_empty() {
            vtype = self.lookup_field_type(enclosing_class, recv);
        }
        if vtype.is_none() {
            let stem = recv.trim_end_matches('_').trim_start_matches("m_");
            if stem.len() >= 4 {
                if let Some(cls) = self.lower_class_map.get(&stem.to_ascii_lowercase()) {
                    vtype = Some(cls.clone());
                }
            }
        }
        if let Some(vt) = vtype {
            if !vt.is_empty() && !is_primitive_type(&vt) {
                return self.resolve_concrete(&vt);
            }
        }
        Vec::new()
    }
}

#[no_mangle]
pub extern "C" fn hnuhound_index_repo_json(req_ptr: *const c_char) -> *mut c_char {
    let req_str = match unsafe { from_c_str(req_ptr) } {
        Ok(s) => s,
        Err(e) => return to_c_string_ptr(format!("{{\"error\":\"{e}\"}}")),
    };
    let req: IndexRepoReq = match serde_json::from_str(req_str) {
        Ok(r) => r,
        Err(e) => return to_c_string_ptr(format!("{{\"error\":\"json_parse:{e}\"}}")),
    };

    let pats = patterns();
    let root = Path::new(&req.source_root);
    let max_bytes = req.max_file_bytes;

    // Stage 1: 32-core parallel per-file parsing
    let per_file: Vec<PerFileParsed> = req
        .rel_files
        .par_iter()
        .filter_map(|rel| {
            let lang = ext_to_lang(rel);
            if lang.is_empty() {
                return None;
            }
            let fpath = root.join(rel);
            let meta = fs::metadata(&fpath).ok()?;
            if !meta.is_file() || meta.len() as usize > max_bytes {
                return None;
            }
            let raw_bytes = fs::read(&fpath).ok()?;
            let raw_text = String::from_utf8_lossy(&raw_bytes);
            let norm_text = normalize_newlines(&raw_text);

            // Fast & exact path: true tree-sitter AST indexing (Java, C, C++, JS, TS, PHP)
            if let Some(ast_lang) = AstLang::from_path(rel, &norm_text) {
                if let Some(indexed) = index_file_ast(&norm_text, rel, ast_lang) {
                    let methods = indexed
                        .methods
                        .into_iter()
                        .map(|m| MethodWorkItem {
                            meta: m.meta,
                            body: m.body,
                            ast_local_vars: Some(m.local_vars),
                            ast_factory_assigns: m.factory_assigns,
                            ast_calls: Some(m.calls),
                        })
                        .collect();
                    return Some(PerFileParsed {
                        used_tree_sitter: true,
                        class_parents: indexed.class_parents,
                        class_fields: indexed.class_fields,
                        methods,
                        glue_edges: indexed.glue_edges,
                        validators: indexed.validators,
                    });
                }
            }

            // Fallback path (e.g. Kotlin .kt or grammar-less extensions)
            let clean_text = strip_comments_preserve_lines(&norm_text);
            let line_offs = build_line_offsets(&clean_text);

            let mut pf = PerFileParsed {
                used_tree_sitter: false,
                class_parents: Vec::new(),
                class_fields: Vec::new(),
                methods: Vec::new(),
                glue_edges: Vec::new(),
                validators: Vec::new(),
            };

            // Validators (CEGAR Channel C)
            for vm in pats.validator_def.captures_iter(&norm_text) {
                let vname = vm[1].to_string();
                let start = vm.get(0).unwrap().start();
                let mut end = norm_text.len().min(start + 900);
                while end > start && !norm_text.is_char_boundary(end) {
                    end -= 1;
                }
                if pats.validator_evidence.is_match(&norm_text[start..end]) {
                    pf.validators.push(vname);
                }
            }

            // Classes, inheritance, and typed fields
            let mut class_spans: Vec<(usize, usize, String)> = Vec::new();
            for cm in pats.class_header.captures_iter(&clean_text) {
                let cname = cm[1].to_string();
                if is_primitive_type(&cname) {
                    continue;
                }
                let m0 = cm.get(0).unwrap();
                let open_brace = m0.end() - 1;
                let close_brace = find_matching_brace(&clean_text, open_brace, 20_000);
                let s_line = byte_to_line(&line_offs, m0.start());
                let e_line = byte_to_line(&line_offs, close_brace);
                class_spans.push((s_line, e_line, cname.clone()));

                if let Some(pclause) = cm.get(2) {
                    let parents = parse_parent_types(pclause.as_str(), &cname);
                    if !parents.is_empty() {
                        pf.class_parents.push((cname.clone(), parents));
                    }
                }
                let cls_body = &clean_text[open_brace + 1..close_brace];
                let mut fdict: HashMap<String, String> = HashMap::new();
                for fm in pats.cpp_java_field.captures_iter(cls_body) {
                    let ftype = unwrap_type_name(&fm[1]);
                    let fname = &fm[2];
                    if !ftype.is_empty() && !is_primitive_type(&ftype) && !is_primitive_type(fname)
                    {
                        fdict.insert(fname.to_string(), ftype);
                    }
                }
                if lang == "ts" || lang == "js" {
                    for fm in pats.ts_field.captures_iter(cls_body) {
                        let fname = &fm[1];
                        let ftype = unwrap_type_name(&fm[2]);
                        if !ftype.is_empty() && !is_primitive_type(&ftype) {
                            fdict.insert(fname.to_string(), ftype);
                        }
                    }
                }
                if !fdict.is_empty() {
                    pf.class_fields.push((cname, fdict));
                }
            }

            // Methods & glue call adjacency
            let file_stem = Path::new(rel)
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_string();
            for fm in pats.func_def.captures_iter(&clean_text) {
                let mname = fm[3].to_string();
                if is_non_call_keyword(&mname) || is_primitive_type(&mname) {
                    continue;
                }
                let m0 = fm.get(0).unwrap();
                let open_brace = m0.end() - 1;
                let close_brace = find_matching_brace(&clean_text, open_brace, 8_000);
                let s_line = byte_to_line(&line_offs, m0.start());
                let e_line = byte_to_line(&line_offs, close_brace);

                let mut enclosing_cls = fm
                    .get(2)
                    .map(|m| m.as_str().to_string())
                    .unwrap_or_default();
                if enclosing_cls.is_empty() {
                    for (cs, ce, cn) in &class_spans {
                        if *cs <= s_line && s_line <= *ce {
                            enclosing_cls = cn.clone();
                        }
                    }
                }
                if enclosing_cls.is_empty() {
                    enclosing_cls = file_stem.clone();
                }

                let ret_raw = fm
                    .get(1)
                    .or_else(|| fm.get(5))
                    .map(|m| m.as_str())
                    .unwrap_or("");
                let mut ret_type = unwrap_type_name(ret_raw);
                if is_primitive_type(&ret_type) {
                    ret_type.clear();
                }
                let params = parse_params(fm.get(4).map(|m| m.as_str()).unwrap_or(""));
                let mut body_end = (close_brace + 1).min(m0.start() + 6_000).min(clean_text.len());
                while body_end > m0.start() && !clean_text.is_char_boundary(body_end) {
                    body_end -= 1;
                }
                let body = clean_text[m0.start()..body_end].to_string();

                // Glue callees for 4-hop reachability
                if !is_call_ignore(&mname) && mname.len() >= 4 {
                    let mut called: HashSet<String> = HashSet::new();
                    for cm in pats.call_invoc.captures_iter(&body) {
                        let c = &cm[1];
                        if c != mname && !is_call_ignore(c) {
                            called.insert(c.to_string());
                        }
                    }
                    if !called.is_empty() {
                        pf.glue_edges.push((mname.clone(), called.into_iter().collect()));
                    }
                }

                let sym = if !enclosing_cls.is_empty() {
                    format!("{enclosing_cls}::{mname}")
                } else {
                    mname.clone()
                };
                pf.methods.push(MethodWorkItem {
                    meta: MethodOut {
                        symbol: sym,
                        class_name: enclosing_cls,
                        method_name: mname,
                        file_path: rel.clone(),
                        start_line: s_line,
                        end_line: e_line,
                        return_type: ret_type,
                        params,
                    },
                    body,
                    ast_local_vars: None,
                    ast_factory_assigns: Vec::new(),
                    ast_calls: None,
                });
            }
            Some(pf)
        })
        .collect();

    // Stage 2: Merge symbol tables
    let files_indexed = per_file.len();
    let mut tree_sitter_files = 0usize;
    let mut class_parents: HashMap<String, Vec<String>> = HashMap::new();
    let mut class_subclasses: HashMap<String, HashSet<String>> = HashMap::new();
    let mut class_fields: HashMap<String, HashMap<String, String>> = HashMap::new();
    let mut method_return_types: HashMap<String, String> = HashMap::new();
    let mut glue_sets: HashMap<String, HashSet<String>> = HashMap::new();
    let mut validator_set: HashSet<String> = HashSet::new();
    let mut all_methods_with_bodies: Vec<MethodWorkItem> = Vec::new();
    let mut known_classes: HashSet<String> = HashSet::new();
    let mut known_methods: HashSet<String> = HashSet::new();

    for pf in per_file {
        if pf.used_tree_sitter {
            tree_sitter_files += 1;
        }
        for (c, ps) in pf.class_parents {
            known_classes.insert(c.clone());
            let entry = class_parents.entry(c.clone()).or_default();
            for p in ps {
                if !entry.contains(&p) {
                    entry.push(p.clone());
                }
                class_subclasses.entry(p).or_default().insert(c.clone());
            }
        }
        for (c, fdict) in pf.class_fields {
            known_classes.insert(c.clone());
            class_fields.entry(c).or_default().extend(fdict);
        }
        for (fn_name, callees) in pf.glue_edges {
            glue_sets.entry(fn_name).or_default().extend(callees);
        }
        for v in pf.validators {
            validator_set.insert(v);
        }
        for item in pf.methods {
            if !item.meta.class_name.is_empty() {
                known_classes.insert(item.meta.class_name.clone());
            }
            known_methods.insert(item.meta.method_name.clone());
            if !item.meta.return_type.is_empty()
                && !method_return_types.contains_key(&item.meta.method_name)
            {
                method_return_types
                    .insert(item.meta.method_name.clone(), item.meta.return_type.clone());
            }
            all_methods_with_bodies.push(item);
        }
    }

    let mut known_class_methods: HashSet<(String, String)> = HashSet::new();
    for item in &all_methods_with_bodies {
        if !item.meta.class_name.is_empty() {
            known_class_methods.insert((item.meta.class_name.clone(), item.meta.method_name.clone()));
        }
    }

    let lower_class_map: HashMap<String, String> = known_classes
        .iter()
        .map(|c| (c.to_ascii_lowercase(), c.clone()))
        .collect();

    // Stage 3: 32-core parallel reverse typed call-site index (true AST calls when available!)
    let mut reverse_callsites: HashMap<String, Vec<ReverseCallSiteOut>> = HashMap::new();
    if req.build_reverse_callsites {
        let resolver = TypeResolver {
            class_parents: &class_parents,
            class_subclasses: &class_subclasses,
            class_fields: &class_fields,
            method_return_types: &method_return_types,
            known_classes: &known_classes,
            lower_class_map: &lower_class_map,
        };
        let per_meth_sites: Vec<Vec<(String, ReverseCallSiteOut)>> = all_methods_with_bodies
            .par_iter()
            .filter(|item| !item.meta.class_name.ends_with("Proxy") && !item.body.is_empty())
            .map(|item| {
                let m = &item.meta;
                let lines: Vec<&str> = item.body.lines().collect();
                let mut local_out = Vec::new();

                if let (Some(ref base_lvars), Some(ref ast_calls)) =
                    (&item.ast_local_vars, &item.ast_calls)
                {
                    let mut local_vars = base_lvars.clone();
                    for (vn, fn_name) in &item.ast_factory_assigns {
                        if !local_vars.contains_key(vn) {
                            if let Some(rt) = method_return_types.get(fn_name) {
                                if !rt.is_empty() && !is_primitive_type(rt) {
                                    local_vars.insert(vn.clone(), rt.clone());
                                }
                            }
                        }
                    }
                    for call in ast_calls {
                        let mname = call.method_name.as_str();
                        if is_call_ignore(mname)
                            || is_primitive_type(mname)
                            || !known_methods.contains(mname)
                        {
                            continue;
                        }
                        let recv = call.receiver.as_str();
                        if mname == m.method_name
                            && (recv.is_empty() || recv == "this" || recv == "self")
                        {
                            continue;
                        }
                        let rtypes =
                            resolver.resolve_receiver(recv, &call.op, &m.class_name, &local_vars);
                        if mname.len() < 4 && (rtypes.is_empty() || (recv.is_empty() && !rtypes.iter().any(|rt| known_class_methods.contains(&(rt.clone(), mname.to_string()))))) {
                            continue;
                        }
                        let rel_idx = call.line.saturating_sub(m.start_line);
                        let win_end = rel_idx.min(lines.len());
                        let win_start = win_end.saturating_sub(14);
                        let mut prefix = lines[win_start..win_end].join("\n");
                        if rel_idx < lines.len() {
                            prefix.push('\n');
                            prefix.push_str(lines[rel_idx]);
                        }
                        local_out.push((
                            mname.to_string(),
                            ReverseCallSiteOut {
                                caller_symbol: m.symbol.clone(),
                                caller_class: m.class_name.clone(),
                                file_path: m.file_path.clone(),
                                line: call.line,
                                receiver: call.receiver.clone(),
                                op: call.op.clone(),
                                resolved_types: rtypes,
                                method_name: mname.to_string(),
                                arg_str: call.arg_str.clone(),
                                args: call.args.clone(),
                                prefix,
                            },
                        ));
                    }
                    return local_out;
                }

                // Regex fallback (Kotlin .kt etc.)
                let local_vars = infer_local_var_types_fast(
                    &item.body,
                    &m.class_name,
                    &m.params,
                    &method_return_types,
                );
                for (idx, line) in lines.iter().enumerate() {
                    for cm in pats.qualified_call.captures_iter(line) {
                        let mname = &cm[3];
                        if is_call_ignore(mname)
                            || is_primitive_type(mname)
                            || !known_methods.contains(mname)
                        {
                            continue;
                        }
                        let recv = cm.get(1).map(|x| x.as_str()).unwrap_or("");
                        if mname == m.method_name
                            && (recv.is_empty() || recv == "this" || recv == "self")
                        {
                            continue;
                        }
                        let op = cm.get(2).map(|x| x.as_str()).unwrap_or("");
                        let rtypes = resolver.resolve_receiver(recv, op, &m.class_name, &local_vars);
                        if mname.len() < 4 && (rtypes.is_empty() || (recv.is_empty() && !rtypes.iter().any(|rt| known_class_methods.contains(&(rt.clone(), mname.to_string()))))) {
                            continue;
                        }
                        let win_start = idx.saturating_sub(14);
                        let mut prefix = lines[win_start..idx].join("\n");
                        prefix.push('\n');
                        prefix.push_str(&line[..cm.get(0).unwrap().start()]);
                        let arg_str = cm[4].to_string();
                        let args = split_top_args(&arg_str);
                        local_out.push((
                            mname.to_string(),
                            ReverseCallSiteOut {
                                caller_symbol: m.symbol.clone(),
                                caller_class: m.class_name.clone(),
                                file_path: m.file_path.clone(),
                                line: m.start_line + idx,
                                receiver: recv.to_string(),
                                op: op.to_string(),
                                resolved_types: rtypes,
                                method_name: mname.to_string(),
                                arg_str,
                                args,
                                prefix,
                            },
                        ));
                    }
                }
                local_out
            })
            .collect();

        for batch in per_meth_sites {
            for (k, site) in batch {
                let bucket = reverse_callsites.entry(k).or_default();
                if bucket.len() < 24 {
                    bucket.push(site);
                }
            }
        }
    }

    let methods: Vec<MethodOut> = all_methods_with_bodies
        .into_iter()
        .map(|item| item.meta)
        .collect();
    let glue_callees: HashMap<String, Vec<String>> = glue_sets
        .into_iter()
        .map(|(k, v)| (k, v.into_iter().collect()))
        .collect();
    let mut validator_names: Vec<String> = validator_set.into_iter().collect();
    validator_names.sort();

    let resp = IndexRepoResp {
        files_indexed,
        tree_sitter_files,
        class_parents,
        class_fields,
        methods,
        method_return_types,
        glue_callees,
        validator_names,
        reverse_callsites,
    };
    to_c_string_ptr(serde_json::to_string(&resp).unwrap_or_else(|e| format!("{{\"error\":\"{e}\"}}")))
}

// ============================================================================
// 2. PARALLEL TYPED CALL EXTRACTION FOR SURFACE NODES
// ============================================================================

#[derive(Deserialize)]
struct NodeSnippetIn {
    node_id: String,
    class_name: String,
    snippet: String,
    #[serde(default)]
    language: String,
}

#[derive(Deserialize)]
struct ExtractTypedCallsReq {
    nodes: Vec<NodeSnippetIn>,
    class_parents: HashMap<String, Vec<String>>,
    class_fields: HashMap<String, HashMap<String, String>>,
    method_return_types: HashMap<String, String>,
    known_classes: Vec<String>,
}

#[no_mangle]
pub extern "C" fn hnuhound_extract_typed_calls_json(req_ptr: *const c_char) -> *mut c_char {
    let req_str = match unsafe { from_c_str(req_ptr) } {
        Ok(s) => s,
        Err(e) => return to_c_string_ptr(format!("{{\"error\":\"{e}\"}}")),
    };
    let req: ExtractTypedCallsReq = match serde_json::from_str(req_str) {
        Ok(r) => r,
        Err(e) => return to_c_string_ptr(format!("{{\"error\":\"json_parse:{e}\"}}")),
    };

    let pats = patterns();
    let mut class_subclasses: HashMap<String, HashSet<String>> = HashMap::new();
    for (c, ps) in &req.class_parents {
        for p in ps {
            class_subclasses.entry(p.clone()).or_default().insert(c.clone());
        }
    }
    let known_classes: HashSet<String> = req.known_classes.into_iter().collect();
    let lower_class_map: HashMap<String, String> = known_classes
        .iter()
        .map(|c| (c.to_ascii_lowercase(), c.clone()))
        .collect();
    let resolver = TypeResolver {
        class_parents: &req.class_parents,
        class_subclasses: &class_subclasses,
        class_fields: &req.class_fields,
        method_return_types: &req.method_return_types,
        known_classes: &known_classes,
        lower_class_map: &lower_class_map,
    };

    let param_re = Regex::new(r"\(([^()]{1,300})\)").unwrap();
    let results: HashMap<String, HashMap<String, Vec<String>>> = req
        .nodes
        .par_iter()
        .map(|n| {
            let mut m_map: HashMap<String, HashSet<String>> = HashMap::new();
            // Prefer true tree-sitter AST typed call extraction when language grammar is available
            if !n.language.is_empty() {
                if let Some((local_vars, calls)) = extract_snippet_typed_info_ast(
                    &n.snippet,
                    &n.language,
                    &n.class_name,
                    &req.method_return_types,
                ) {
                    for call in calls {
                        let mname = call.method_name.as_str();
                        if is_call_ignore(mname) || is_primitive_type(mname) {
                            continue;
                        }
                        let rtypes = resolver.resolve_receiver(
                            &call.receiver,
                            &call.op,
                            &n.class_name,
                            &local_vars,
                        );
                        if mname.len() < 4 && rtypes.is_empty() {
                            continue;
                        }
                        if !rtypes.is_empty() {
                            m_map.entry(mname.to_string()).or_default().extend(rtypes);
                        } else {
                            m_map.entry(mname.to_string()).or_default();
                        }
                    }
                    let flat: HashMap<String, Vec<String>> = m_map
                        .into_iter()
                        .map(|(k, v)| (k, v.into_iter().collect()))
                        .collect();
                    return (n.node_id.clone(), flat);
                }
            }

            // Fallback regex path (when language omitted or Kotlin)
            let mut first_brace = n.snippet.find('{').unwrap_or_else(|| n.snippet.len().min(260));
            while first_brace > 0 && !n.snippet.is_char_boundary(first_brace) {
                first_brace -= 1;
            }
            let header = &n.snippet[..first_brace];
            let params = param_re
                .captures(header)
                .map(|c| parse_params(&c[1]))
                .unwrap_or_default();
            let local_vars = infer_local_var_types_fast(
                &n.snippet,
                &n.class_name,
                &params,
                &req.method_return_types,
            );
            for cm in pats.qualified_call.captures_iter(&n.snippet) {
                let mname = &cm[3];
                if is_call_ignore(mname) || is_primitive_type(mname) {
                    continue;
                }
                let recv = cm.get(1).map(|x| x.as_str()).unwrap_or("");
                let op = cm.get(2).map(|x| x.as_str()).unwrap_or("");
                let rtypes = resolver.resolve_receiver(recv, op, &n.class_name, &local_vars);
                if mname.len() < 4 && rtypes.is_empty() {
                    continue;
                }
                if !rtypes.is_empty() {
                    m_map.entry(mname.to_string()).or_default().extend(rtypes);
                }
            }
            let flat: HashMap<String, Vec<String>> = m_map
                .into_iter()
                .map(|(k, v)| (k, v.into_iter().collect()))
                .collect();
            (n.node_id.clone(), flat)
        })
        .collect();

    to_c_string_ptr(serde_json::to_string(&results).unwrap_or_else(|e| format!("{{\"error\":\"{e}\"}}")))
}

// ============================================================================
// 3. PARALLEL CROSS-FILE CALL-SITE & CONSTANT-CALLER SCANNER
// ============================================================================

#[derive(Deserialize)]
struct ScanCallsitesReq {
    source_root: String,
    rel_files: Vec<String>,
    cegar_methods: Vec<String>,
    const_methods: Vec<String>,
}

#[derive(Serialize)]
struct CegarSiteOut {
    file_path: String,
    line: usize,
    call_expr: String,
    arg_str: String,
    prefix: String,
    scope_qual: String,
}

#[derive(Serialize, Default)]
struct ConstStatOut {
    const_calls: usize,
    non_const_calls: usize,
    samples: Vec<String>,
}

#[derive(Serialize)]
struct ScanCallsitesResp {
    cegar_callsites: HashMap<String, Vec<CegarSiteOut>>,
    const_stats: HashMap<String, ConstStatOut>,
}

fn is_const_arg_list(arg_str: &str, tok_re: &Regex) -> bool {
    let s = arg_str.trim();
    if s.is_empty() {
        return true;
    }
    split_top_args(s).iter().all(|p| tok_re.is_match(p))
}

#[no_mangle]
pub extern "C" fn hnuhound_scan_callsites_json(req_ptr: *const c_char) -> *mut c_char {
    let req_str = match unsafe { from_c_str(req_ptr) } {
        Ok(s) => s,
        Err(e) => return to_c_string_ptr(format!("{{\"error\":\"{e}\"}}")),
    };
    let req: ScanCallsitesReq = match serde_json::from_str(req_str) {
        Ok(r) => r,
        Err(e) => return to_c_string_ptr(format!("{{\"error\":\"json_parse:{e}\"}}")),
    };

    let pats = patterns();
    let root = Path::new(&req.source_root);
    let cegar_set: HashSet<String> = req.cegar_methods.iter().cloned().collect();
    let const_set: HashSet<String> = req.const_methods.iter().cloned().collect();
    let cegar_re = if !req.cegar_methods.is_empty() {
        let joined: Vec<String> = req.cegar_methods.iter().map(|m| regex::escape(m)).collect();
        Regex::new(&format!(r"\b({})\s*\(([^)\n]{{0,220}})\)", joined.join("|"))).ok()
    } else {
        None
    };
    let const_re = if !req.const_methods.is_empty() {
        let joined: Vec<String> = req.const_methods.iter().map(|m| regex::escape(m)).collect();
        Regex::new(&format!(r"\b({})\s*\(([^)\n]{{0,220}})\)", joined.join("|"))).ok()
    } else {
        None
    };

    let per_file: Vec<(Vec<(String, CegarSiteOut)>, HashMap<String, ConstStatOut>)> = req
        .rel_files
        .par_iter()
        .filter_map(|rel| {
            let fpath = root.join(rel);
            let meta = fs::metadata(&fpath).ok()?;
            if !meta.is_file() || meta.len() > 512_000 {
                return None;
            }
            let raw = fs::read(&fpath).ok()?;
            let text = String::from_utf8_lossy(&raw);

            let has_cegar = cegar_re.as_ref().map(|r| r.is_match(&text)).unwrap_or(false);
            let has_const = const_re.as_ref().map(|r| r.is_match(&text)).unwrap_or(false);
            if !has_cegar && !has_const {
                return Some((Vec::new(), HashMap::new()));
            }

            // True tree-sitter AST call-site scan (ignores comments, string literals & declarations!)
            let norm = normalize_newlines(&text);
            if let Some(ast_lang) = AstLang::from_path(rel, &norm) {
                if let Some(ast_hits) = scan_file_callsites_ast(&norm, ast_lang, &cegar_set, &const_set) {
                    let mut sites = Vec::new();
                    let mut cstats: HashMap<String, ConstStatOut> = HashMap::new();
                    for (call, prefix, scope_qual) in ast_hits {
                        if has_cegar && cegar_set.contains(&call.method_name) {
                            sites.push((
                                call.method_name.clone(),
                                CegarSiteOut {
                                    file_path: rel.clone(),
                                    line: call.line,
                                    call_expr: call.call_expr.clone(),
                                    arg_str: call.arg_str.clone(),
                                    prefix,
                                    scope_qual,
                                },
                            ));
                        }
                        if has_const && const_set.contains(&call.method_name) {
                            let st = cstats.entry(call.method_name.clone()).or_default();
                            if call.all_args_const {
                                st.const_calls += 1;
                                if st.samples.len() < 3 {
                                    st.samples
                                        .push(call.arg_str.trim().chars().take(80).collect());
                                }
                            } else {
                                st.non_const_calls += 1;
                            }
                        }
                    }
                    return Some((sites, cstats));
                }
            }

            let mut sites = Vec::new();
            if has_cegar {
                if let Some(ref cre) = cegar_re {
                    let lines: Vec<&str> = norm.lines().collect();
                    for (idx, line) in lines.iter().enumerate() {
                        for cm in cre.captures_iter(line) {
                            let m0 = cm.get(0).unwrap();
                            let after = line[m0.end()..].trim_start();
                            if after.starts_with('{')
                                || after.starts_with("throws ")
                                || after.starts_with("const {")
                            {
                                continue;
                            }
                            let before = &line[..m0.start()];
                            if pats.def_prefix.is_match(before) {
                                continue;
                            }
                            let win_start = idx.saturating_sub(15);
                            let mut prefix = lines[win_start..idx].join("\n");
                            prefix.push('\n');
                            prefix.push_str(before);
                            if let Some(lb) = prefix.rfind("\n}") {
                                prefix = prefix[lb + 2..].to_string();
                            }
                            let scope_qual = pats
                                .qual_before
                                .captures(before)
                                .map(|c| c[1].to_string())
                                .unwrap_or_default();
                            let call_expr: String = m0.as_str().chars().take(140).collect();
                            sites.push((
                                cm[1].to_string(),
                                CegarSiteOut {
                                    file_path: rel.clone(),
                                    line: idx + 1,
                                    call_expr,
                                    arg_str: cm[2].to_string(),
                                    prefix,
                                    scope_qual,
                                },
                            ));
                        }
                    }
                }
            }

            let mut cstats: HashMap<String, ConstStatOut> = HashMap::new();
            if has_const {
                if let Some(ref k_re) = const_re {
                    for cm in k_re.captures_iter(&norm) {
                        let m0 = cm.get(0).unwrap();
                        let mut a_end = (m0.end() + 40).min(norm.len());
                        while a_end > m0.end() && !norm.is_char_boundary(a_end) {
                            a_end -= 1;
                        }
                        let after_chunk = norm[m0.end()..a_end].trim_start();
                        if after_chunk.starts_with('{') || after_chunk.starts_with("throws ") {
                            continue;
                        }
                        let mut b_start = m0.start().saturating_sub(60);
                        while b_start < m0.start() && !norm.is_char_boundary(b_start) {
                            b_start += 1;
                        }
                        if pats.def_prefix.is_match(&norm[b_start..m0.start()]) {
                            continue;
                        }
                        let st = cstats.entry(cm[1].to_string()).or_default();
                        let args = &cm[2];
                        if is_const_arg_list(args, &pats.const_arg_tok) {
                            st.const_calls += 1;
                            if st.samples.len() < 3 {
                                st.samples.push(args.trim().chars().take(80).collect());
                            }
                        } else {
                            st.non_const_calls += 1;
                        }
                    }
                }
            }
            Some((sites, cstats))
        })
        .collect();

    let mut cegar_callsites: HashMap<String, Vec<CegarSiteOut>> = HashMap::new();
    let mut const_stats: HashMap<String, ConstStatOut> = HashMap::new();
    for (sites, cstats) in per_file {
        for (k, s) in sites {
            let bucket = cegar_callsites.entry(k).or_default();
            if bucket.len() < 12 {
                bucket.push(s);
            }
        }
        for (k, st) in cstats {
            let entry = const_stats.entry(k).or_default();
            entry.const_calls += st.const_calls;
            entry.non_const_calls += st.non_const_calls;
            for smp in st.samples {
                if entry.samples.len() < 3 {
                    entry.samples.push(smp);
                }
            }
        }
    }

    let resp = ScanCallsitesResp {
        cegar_callsites,
        const_stats,
    };
    to_c_string_ptr(serde_json::to_string(&resp).unwrap_or_else(|e| format!("{{\"error\":\"{e}\"}}")))
}

// ============================================================================
// 4. PARALLEL SKELETON NORMALIZATION, HASHING & 3-GRAM SHINGLE CLUSTERING
// ============================================================================

#[derive(Deserialize)]
struct ClusterNodeIn {
    node_id: String,
    language: String,
    #[serde(default)]
    method_name: String,
    priority_score: f64,
    signals: Vec<String>,
    snippet: String,
}

#[derive(Deserialize)]
struct ClusterReq {
    nodes: Vec<ClusterNodeIn>,
    #[serde(default = "default_jacc")]
    jaccard_threshold: f64,
}

fn default_jacc() -> f64 {
    0.58
}

#[derive(Serialize)]
struct ClusterMemberOut {
    node_id: String,
    similarity: f64,
}

#[derive(Serialize)]
struct ClusterOut {
    cluster_id: String,
    representative_id: String,
    members: Vec<ClusterMemberOut>,
}

fn is_preserve_tok(t: &str) -> bool {
    matches!(
        t,
        "if" | "else" | "for" | "while" | "switch" | "case" | "return" | "throw" | "try" | "catch"
            | "new" | "delete" | "class" | "struct" | "public" | "private" | "protected" | "static"
            | "const" | "virtual" | "null" | "nullptr" | "NULL" | "true" | "false" | "sizeof"
            | "open" | "fopen" | "memcpy" | "memmove" | "strcpy" | "strncpy" | "sprintf" | "malloc"
            | "calloc" | "realloc" | "free" | "system" | "popen" | "exec" | "eval" | "ioctl"
            | "inflate" | "unzReadCurrentFile" | "WriteUnzippedData" | "ReadString" | "ReadBuffer"
            | "ReadRawData" | "ReadUint32" | "ReadInt32" | "ReadParcelable" | "Unmarshalling"
            | "getIntent" | "getQueryParameter" | "loadUrl" | "addJavascriptInterface" | "rawQuery"
            | "execSQL" | "VerifyPermission" | "VerifyCallingPermission" | "CheckPermission"
            | "PathToRealPath" | "realpath" | "getCanonicalPath" | "OnRemoteRequest"
    )
}

fn fnv1a_64(s: &str) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in s.bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

fn normalize_and_shingle(snippet: &str) -> (u64, HashSet<u64>) {
    let pats = patterns();
    let stripped = strip_comments_preserve_lines(snippet);
    // Strip leading line numbers (`  123: `)
    let no_lnum: String = stripped
        .lines()
        .map(|l| {
            let trimmed = l.trim_start();
            if let Some(colon) = trimmed.find(':') {
                if colon > 0 && colon <= 6 && trimmed[..colon].bytes().all(|b| b.is_ascii_digit()) {
                    return &trimmed[colon + 1..];
                }
            }
            l
        })
        .collect::<Vec<_>>()
        .join("\n");
    let s1 = pats.skel_str.replace_all(&no_lnum, " STR ");
    let s2 = pats.skel_num.replace_all(&s1, " NUM ");
    let mut toks: Vec<String> = Vec::new();
    for m in pats.skel_ident.find_iter(&s2) {
        let w = m.as_str();
        if is_preserve_tok(w) {
            toks.push(w.to_string());
        } else {
            toks.push("ID".to_string());
        }
    }
    let skel = toks.join(" ");
    let shash = fnv1a_64(&skel);
    let mut shingles = HashSet::new();
    if toks.len() >= 3 {
        for w in toks.windows(3) {
            let tri = format!("{}|{}|{}", w[0], w[1], w[2]);
            shingles.insert(fnv1a_64(&tri));
        }
    } else {
        shingles.insert(shash);
    }
    (shash, shingles)
}

#[no_mangle]
pub extern "C" fn hnuhound_cluster_skeletons_json(req_ptr: *const c_char) -> *mut c_char {
    let req_str = match unsafe { from_c_str(req_ptr) } {
        Ok(s) => s,
        Err(e) => return to_c_string_ptr(format!("{{\"error\":\"{e}\"}}")),
    };
    let req: ClusterReq = match serde_json::from_str(req_str) {
        Ok(r) => r,
        Err(e) => return to_c_string_ptr(format!("{{\"error\":\"json_parse:{e}\"}}")),
    };

    // Parallel skeleton + shingle hashing (bucket by language + full sorted unique signal set, matching Python)
    let mut items: Vec<(usize, u64, HashSet<u64>, String)> = req
        .nodes
        .par_iter()
        .enumerate()
        .map(|(idx, n)| {
            let (shash, shingles) = normalize_and_shingle(&n.snippet);
            let mut sigs = n.signals.clone();
            sigs.sort();
            sigs.dedup();
            let bucket = format!("{}|{}", n.language, sigs.join(","));
            (idx, shash, shingles, bucket)
        })
        .collect();

    // Sort highest score first so highest-priority node becomes cluster representative
    items.sort_by(|a, b| {
        req.nodes[b.0]
            .priority_score
            .partial_cmp(&req.nodes[a.0].priority_score)
            .unwrap_or(std::cmp::Ordering::Equal)
    });

    // Greedy clustering inside (language, full_signal_tuple) buckets with stub-template parity
    let mut clusters: Vec<(String, u64, HashSet<u64>, String, String, Vec<ClusterMemberOut>)> = Vec::new();
    let mut bucket_to_cidxs: HashMap<String, Vec<usize>> = HashMap::new();
    let thr = req.jaccard_threshold;

    for (idx, shash, shingles, bucket) in items {
        let nid = req.nodes[idx].node_id.clone();
        let mname = req.nodes[idx].method_name.clone();
        let n_len = shingles.len();
        let mut best_ci: Option<usize> = None;
        let mut best_sim: f64 = 0.0;
        if let Some(cidxs) = bucket_to_cidxs.get(&bucket) {
            for &ci in cidxs.iter().take(40) {
                let (_, rep_hash, ref rep_shingles, _, ref rep_mname, _) = clusters[ci];
                if shash == rep_hash {
                    best_ci = Some(ci);
                    best_sim = 1.0;
                    break;
                }
                let r_len = rep_shingles.len();
                let max_len = n_len.max(r_len);
                let min_len = n_len.min(r_len);
                if max_len == 0 {
                    continue;
                }
                let len_ratio = (min_len as f64) / (max_len as f64);
                let is_common_stub = !mname.is_empty()
                    && mname == *rep_mname
                    && matches!(
                        mname.as_str(),
                        "OnRemoteRequest" | "Unmarshalling" | "ReadFromParcel" | "OnReceive" | "onCreate"
                    );
                if is_common_stub && len_ratio >= 0.45 {
                    let inter = shingles.intersection(rep_shingles).count() as f64;
                    let union = (n_len + r_len) as f64 - inter;
                    let sim = if union > 0.0 { inter / union } else { 0.0 };
                    if sim >= 0.45 {
                        best_ci = Some(ci);
                        best_sim = sim.max(0.90);
                        break;
                    }
                }
                if len_ratio < thr {
                    continue;
                }
                let inter = shingles.intersection(rep_shingles).count() as f64;
                if inter == 0.0 {
                    continue;
                }
                let union = (n_len + r_len) as f64 - inter;
                let sim = if union > 0.0 { inter / union } else { 0.0 };
                if sim >= thr && sim > best_sim {
                    best_sim = sim;
                    best_ci = Some(ci);
                }
            }
        }
        if let Some(ci) = best_ci {
            clusters[ci].5.push(ClusterMemberOut {
                node_id: nid,
                similarity: (best_sim * 1000.0).round() / 1000.0,
            });
        } else {
            let ci = clusters.len();
            let cid = format!("C{:03}", ci + 1);
            bucket_to_cidxs.entry(bucket).or_default().push(ci);
            clusters.push((
                cid,
                shash,
                shingles,
                nid.clone(),
                mname,
                vec![ClusterMemberOut {
                    node_id: nid,
                    similarity: 1.0,
                }],
            ));
        }
    }

    let out: Vec<ClusterOut> = clusters
        .into_iter()
        .map(|(cluster_id, _, _, representative_id, _, members)| ClusterOut {
            cluster_id,
            representative_id,
            members,
        })
        .collect();
    to_c_string_ptr(serde_json::to_string(&out).unwrap_or_else(|e| format!("{{\"error\":\"{e}\"}}")))
}

// ============================================================================
// 5. PARALLEL C/C++/JAVA FILE PREFILTER + O(N) BRACE-PAIR MAP (CHAR INDICES)
// ============================================================================

#[derive(Deserialize)]
struct PrefilterReq {
    source_root: String,
    rel_files: Vec<String>,
    language: String, // "java" | "cpp"
    #[serde(default)]
    force_keep_files: Vec<String>,
    #[serde(default = "default_max_bytes")]
    max_file_bytes: usize,
}

#[derive(Serialize)]
struct PrefilterResp {
    scanned_files: usize,
    skipped_clean_files: usize,
    kept_brace_maps: HashMap<String, Vec<(usize, usize)>>,
}

fn prefilter_signal_re(language: &str) -> &'static Regex {
    if language == "java" {
        static JAVA_ANY_SIG: OnceLock<Regex> = OnceLock::new();
        JAVA_ANY_SIG.get_or_init(|| {
            Regex::new(
                r"(?x)
                \b(?:
                    getIntent|getData|getDataString|getStringExtra|getParcelableExtra|getSerializableExtra|
                    getBundleExtra|getByteArrayExtra|getExtras|getQueryParameter|getQueryParameters|
                    Intent\.parseUri|Uri\.parse|FLAG_GRANT_READ_URI_PERMISSION|FLAG_GRANT_WRITE_URI_PERMISSION|
                    startActivity|startActivityForResult|startService|startForegroundService|setResult|
                    setJavaScriptEnabled|setAllowFileAccess|setAllowUniversalAccessFromFileURLs|
                    setAllowFileAccessFromFileURLs|setMixedContentMode|onReceivedSslError|
                    loadUrl|loadDataWithBaseURL|evaluateJavascript|shouldOverrideUrlLoading|shouldInterceptRequest|
                    addJavascriptInterface|JavascriptInterface|
                    getCanonicalPath|ZipInputStream|ZipFile|ZipEntry|getNextEntry|FileProvider|
                    openFile|openAssetFile|openFileOutput|ParcelFileDescriptor|Paths\.get|Path\.of|Files\.|FileUtils\.|
                    createTempFile|FileOutputStream|FileInputStream|FileWriter|RandomAccessFile|
                    rawQuery|execSQL|executeQuery|createStatement|createNativeQuery|jdbcTemplate|
                    ObjectInputStream|readObject|Class\.forName|DexClassLoader|PathClassLoader|InMemoryDexClassLoader|
                    Fragment\.instantiate|getFragmentFactory|
                    Runtime\.getRuntime|ProcessBuilder|SpelExpressionParser|parseExpression|Ognl|
                    ScriptEngineManager|InitialContext|lookup|JSON\.parseObject|Yaml|XMLDecoder|XStream|
                    enableDefaultTyping|activateDefaultTyping|
                    DocumentBuilderFactory|SAXParserFactory|XMLInputFactory|TransformerFactory|SchemaFactory|SAXBuilder|SAXReader|
                    openConnection|HttpURLConnection|RestTemplate|WebClient|getForObject|postForObject|exchange|
                    TrustManager|X509TrustManager|checkServerTrusted|HostnameVerifier|
                    ALLOW_ALL_HOSTNAME_VERIFIER|handler\.proceed|Cipher\.getInstance|
                    registerReceiver|sendBroadcast|sendOrderedBroadcast|PendingIntent|
                    onReceive|onHandleIntent|onBind|onTransact|readStrongBinder|readFileDescriptor|enforceInterface|
                    RequestMapping|GetMapping|PostMapping|PutMapping|DeleteMapping|PatchMapping|doGet|doPost|doPut|doDelete|
                    checkCallingPermission|checkCallingOrSelfPermission|enforceCallingPermission|
                    enforceCallingOrSelfPermission|checkUidPermission|hasPermission|isAdmin|checkRole|
                    hasRole|authorize|isOwner|checkOwner|verifyOwner|checkAuth|verifyToken|checkSign|verifySign|
                    PreAuthorize|RolesAllowed|Secured|
                    MODE_WORLD_READABLE|MODE_WORLD_WRITEABLE|getExternalStorageDirectory|
                    SQLiteQueryBuilder|appendWhere|ChannelExec|executeShellCommand|execShellCommand\w*|
                    fromResource|fromResources|SCHEME_FILE|DISPLAY_NAME|getFileNameFromContentProvider|
                    isEntryPathValid\w*|isValidEntry\w*|WebResourceResponse|callbackScript|retrieveExternalAuthentication|native
                )\b|(?:new\s+)?File\s*\(|\.resolve\s*\(|\.exec\s*\(|\.endsWith\s*\(|Access-Control-Allow-Origin|startsWith\s*\(\s*\x22\.\.|/data/data|\bshell[,:]|\b(?:query|delete|update)\s*\(|\bRequest\.Builder\b|@Path\b
                "
            ).unwrap()
        })
    } else {
        static CPP_ANY_SIG: OnceLock<Regex> = OnceLock::new();
        CPP_ANY_SIG.get_or_init(|| {
            Regex::new(
                r"(?x)
                \b(?:
                    OnRemoteRequest|OnRemoteMessageRequest|MessageParcel|HdfSbufRead|
                    ReadString|ReadInt32|ReadUint32|ReadInt64|ReadUint64|ReadBuffer|ReadUnpadBuffer|
                    ReadRawData|ReadParcelable|ReadFileDescriptor|ReadCString|readInplace|readCString|
                    Unmarshalling|SendRequest|IPCSkeleton|
                    memcpy|memmove|qmemcpy|__memcpy_chk|_memcpy_chk|strcpy|__strcpy_chk|strncpy|strcat|strncat|sprintf|__sprintf_chk|vsprintf|snprintf|gets|sscanf|scanf|
                    malloc|calloc|realloc|alloca|valloc|free|nothrow|delete|
                    open|openat|fopen|fdopen|freopen|mkdir|unlink|rmdir|rename|chmod|chown|
                    access|stat|lstat|fstat|symlink|readlink|realpath|PathToRealPath|chdir|
                    system|popen|execve|execl|execlp|execv|execvp|dlopen|dlsym|
                    ioctl|copy_from_user|copy_to_user|__copy_from_user|mmap|mprotect|
                    kmalloc|kzalloc|vmalloc|kvmalloc|OsalMemAlloc|OsalMemCalloc|
                    inflate|inflateInit\w*|unzReadCurrentFile|unzOpenCurrentFile|ZipFile|ZipEntry|Unzip\w*|
                    avcodec_\w*|png_read_\w*|jpeg_read_\w*|avifDecoder\w*|Decompress\w*|
                    JNIEXPORT|JNICALL|JNI_OnLoad|Java_\w*|PyArg_ParseTuple\w*|PyMethodDef|PyModuleDef|PyBytes_AsStringAndSize|PyUnicode_AsUTF8\w*|napi_get_cb_info|napi_get_buffer_info|napi_get_typedarray_info|napi_set_named_property|napi_get_value_\w*|napi_create_\w*|CallbackInfo|ObjectWrap|DefineClass|InstanceMethod|GetStringUTFChars|GetStringUTFRegion|GetStringChars|
                    GetByteArrayElements|GetByteArrayRegion|GetDirectBufferAddress|GetPrimitiveArrayCritical|RegisterNatives|JNIEnv|__fastcall|__usercall|
                    VerifyPermission|VerifyCallingPermission|VerifySystemApp|VerifyCallingBundleSdkVersion|
                    CheckCallingPermission|CheckPermission|VerifyAccessToken|CheckAccessToken|IsSystemApp|
                    mutex|lock_guard|unique_lock|shared_lock|pthread_mutex|std::thread|std::async|atomic|
                    cJSON_GetObjectItem|sqlite3_exec|sqlite3_prepare|resize|
                    reinterpret_cast|const_cast
                )\b|(?:Verify|Check|Has|Require|Validate)\w*(?:ForAll|AllPermissions|AllRoles|All)\b|\.(?:lock|unlock|at|front|back|find)\s*\(|\.get\s*<
                "
            ).unwrap()
        })
    }
}

/// Build all matching `{` -> `}` brace pairs using Unicode scalar (`char`) indices in one O(n) pass.
pub(crate) fn compute_char_brace_pairs(text: &str) -> Vec<(usize, usize)> {
    let mut stack: Vec<usize> = Vec::with_capacity(64);
    let mut pairs: Vec<(usize, usize)> = Vec::with_capacity(128);
    let mut chars = text.chars().enumerate().peekable();
    let mut in_line_comment = false;
    let mut in_block_comment = false;
    let mut in_str = false;
    let mut in_char = false;

    while let Some((idx, ch)) = chars.next() {
        if in_line_comment {
            if ch == '\n' {
                in_line_comment = false;
            }
            continue;
        }
        if in_block_comment {
            if ch == '*' && chars.peek().map(|&(_, c)| c) == Some('/') {
                let _ = chars.next();
                in_block_comment = false;
            }
            continue;
        }
        if in_str {
            if ch == '\\' {
                let _ = chars.next();
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        if in_char {
            if ch == '\\' {
                let _ = chars.next();
            } else if ch == '\'' {
                in_char = false;
            }
            continue;
        }
        if ch == '/' {
            if let Some(&(_, nxt)) = chars.peek() {
                if nxt == '/' {
                    let _ = chars.next();
                    in_line_comment = true;
                    continue;
                } else if nxt == '*' {
                    let _ = chars.next();
                    in_block_comment = true;
                    continue;
                }
            }
        }
        match ch {
            '"' => in_str = true,
            '\'' => in_char = true,
            '{' => stack.push(idx),
            '}' => {
                if let Some(open_idx) = stack.pop() {
                    pairs.push((open_idx, idx));
                }
            }
            _ => {}
        }
    }
    pairs
}

#[no_mangle]
pub extern "C" fn hnuhound_prefilter_c_style_json(req_ptr: *const c_char) -> *mut c_char {
    let req_str = match unsafe { from_c_str(req_ptr) } {
        Ok(s) => s,
        Err(e) => return to_c_string_ptr(format!("{{\"error\":\"{e}\"}}")),
    };
    let req: PrefilterReq = match serde_json::from_str(req_str) {
        Ok(r) => r,
        Err(e) => return to_c_string_ptr(format!("{{\"error\":\"json_parse:{e}\"}}")),
    };

    let root = Path::new(&req.source_root);
    let sig_re = prefilter_signal_re(&req.language);
    let force_set: HashSet<String> = req.force_keep_files.into_iter().collect();
    let max_bytes = req.max_file_bytes;
    let scanned_files = req.rel_files.len();

    let kept_list: Vec<(String, Vec<(usize, usize)>)> = req
        .rel_files
        .par_iter()
        .filter_map(|rel| {
            let fpath = root.join(rel);
            let meta = fs::metadata(&fpath).ok()?;
            if !meta.is_file() || meta.len() == 0 || meta.len() as usize > max_bytes {
                return None;
            }
            let raw = fs::read(&fpath).ok()?;
            let text = String::from_utf8_lossy(&raw);
            if !force_set.contains(rel) && !sig_re.is_match(&text) {
                return None;
            }
            // Match Python's universal-newline read_text() char indices exactly on Windows CRLF files
            let pairs = if text.contains('\r') {
                let norm = text.replace("\r\n", "\n").replace('\r', "\n");
                compute_char_brace_pairs(&norm)
            } else {
                compute_char_brace_pairs(&text)
            };
            Some((rel.clone(), pairs))
        })
        .collect();

    let skipped_clean_files = scanned_files.saturating_sub(kept_list.len());
    let kept_brace_maps: HashMap<String, Vec<(usize, usize)>> = kept_list.into_iter().collect();
    let resp = PrefilterResp {
        scanned_files,
        skipped_clean_files,
        kept_brace_maps,
    };
    to_c_string_ptr(serde_json::to_string(&resp).unwrap_or_else(|e| format!("{{\"error\":\"{e}\"}}")))
}

// ============================================================================
// 6. 32-CORE TREE-SITTER AST FILE EXTRACTION (EXACT FUNCTION/METHOD/ROUTE SPANS)
// ============================================================================

#[derive(Deserialize)]
struct AstExtractFilesReq {
    source_root: String,
    rel_files: Vec<String>,
    language: String, // "java" | "cpp" | "js" | "php"
    #[serde(default)]
    force_keep_files: Vec<String>,
    #[serde(default = "default_max_bytes")]
    max_file_bytes: usize,
}

#[derive(Serialize)]
struct AstExtractFilesResp {
    scanned_files: usize,
    skipped_clean_files: usize,
    ast_parsed_files: usize,
    kept_ast_spans: HashMap<String, Vec<AstMethodSpanOut>>,
    kept_brace_maps: HashMap<String, Vec<(usize, usize)>>,
}

#[no_mangle]
pub extern "C" fn hnuhound_ast_extract_files_json(req_ptr: *const c_char) -> *mut c_char {
    let req_str = match unsafe { from_c_str(req_ptr) } {
        Ok(s) => s,
        Err(e) => return to_c_string_ptr(format!("{{\"error\":\"{e}\"}}")),
    };
    let req: AstExtractFilesReq = match serde_json::from_str(req_str) {
        Ok(r) => r,
        Err(e) => return to_c_string_ptr(format!("{{\"error\":\"json_parse:{e}\"}}")),
    };

    let root = Path::new(&req.source_root);
    let use_prefilter = matches!(req.language.as_str(), "java" | "cpp");
    let sig_re = if use_prefilter {
        Some(prefilter_signal_re(&req.language))
    } else {
        None
    };
    let force_set: HashSet<String> = req.force_keep_files.into_iter().collect();
    let max_bytes = req.max_file_bytes;
    let scanned_files = req.rel_files.len();

    enum FileExtractRes {
        Ast(String, Vec<AstMethodSpanOut>),
        BraceMap(String, Vec<(usize, usize)>),
    }

    let kept_items: Vec<FileExtractRes> = req
        .rel_files
        .par_iter()
        .filter_map(|rel| {
            let fpath = root.join(rel);
            let meta = fs::metadata(&fpath).ok()?;
            if !meta.is_file() || meta.len() == 0 || meta.len() as usize > max_bytes {
                return None;
            }
            let raw = fs::read(&fpath).ok()?;
            let text = String::from_utf8_lossy(&raw);
            if let Some(re) = sig_re {
                if !force_set.contains(rel) && !re.is_match(&text) {
                    return None;
                }
            }
            let norm = normalize_newlines(&text);
            let is_jadx_fallback = matches!(req.language.as_str(), "java")
                && norm.contains(".<init>(")
                && (norm.contains("r0 = this") || norm.contains("r1 = this") || norm.contains("r2 = this"));
            if !is_jadx_fallback {
                if let Some(ast_lang) = AstLang::from_path(rel, &norm) {
                    if let Some(spans) = extract_file_method_spans(&norm, rel, ast_lang) {
                        if !spans.is_empty() || !norm.contains('{') {
                            return Some(FileExtractRes::Ast(rel.clone(), spans));
                        }
                    }
                }
            }
            // Fallback for Kotlin (.kt) or unrecognized extension: exact O(N) char brace map
            let pairs = compute_char_brace_pairs(&norm);
            Some(FileExtractRes::BraceMap(rel.clone(), pairs))
        })
        .collect();

    let kept_total = kept_items.len();
    let mut kept_ast_spans: HashMap<String, Vec<AstMethodSpanOut>> = HashMap::new();
    let mut kept_brace_maps: HashMap<String, Vec<(usize, usize)>> = HashMap::new();
    for item in kept_items {
        match item {
            FileExtractRes::Ast(rel, spans) => {
                kept_ast_spans.insert(rel, spans);
            }
            FileExtractRes::BraceMap(rel, pairs) => {
                kept_brace_maps.insert(rel, pairs);
            }
        }
    }

    let resp = AstExtractFilesResp {
        scanned_files,
        skipped_clean_files: scanned_files.saturating_sub(kept_total),
        ast_parsed_files: kept_ast_spans.len(),
        kept_ast_spans,
        kept_brace_maps,
    };
    to_c_string_ptr(serde_json::to_string(&resp).unwrap_or_else(|e| format!("{{\"error\":\"{e}\"}}")))
}
