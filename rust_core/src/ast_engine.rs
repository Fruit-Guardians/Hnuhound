//! True `tree-sitter` AST Engine for Hnuhound v2.0.0.
//!
//! Statically embeds official `tree-sitter` grammars for:
//! - Java (`tree-sitter-java`)
//! - C (`tree-sitter-c`)
//! - C++ (`tree-sitter-cpp`)
//! - JavaScript / JSX (`tree-sitter-javascript`)
//! - TypeScript / TSX / ArkTS (`tree-sitter-typescript`)
//! - PHP (`tree-sitter-php`)
//!
//! Runs lock-free across all Rayon worker threads via `thread_local!` parser caches.

use regex::Regex;
use serde::Serialize;
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::OnceLock;
use tree_sitter::{Language, Node, Parser, Tree};

use crate::{
    build_line_offsets, byte_to_line, is_call_ignore, is_non_call_keyword, is_primitive_type,
    unwrap_type_name, MethodOut,
};

// ============================================================================
// Language Enum & Thread-Local Parser Pool
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AstLang {
    Java,
    C,
    Cpp,
    Js,
    Ts,
    Tsx,
    Php,
    PhpOnly,
}

impl AstLang {
    pub fn from_path(path: &str, text_hint: &str) -> Option<Self> {
        let ext = Path::new(path)
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        match ext.as_str() {
            "java" => Some(AstLang::Java),
            "c" => Some(AstLang::C),
            "cc" | "cpp" | "cxx" | "h" | "hpp" | "hh" | "hxx" => Some(AstLang::Cpp),
            "js" | "mjs" | "cjs" | "jsx" => Some(AstLang::Js),
            "ts" | "ets" => Some(AstLang::Ts),
            "tsx" => Some(AstLang::Tsx),
            "php" => {
                if text_hint.contains("<?") {
                    Some(AstLang::Php)
                } else {
                    Some(AstLang::PhpOnly)
                }
            }
            _ => None,
        }
    }

    pub fn from_lang_tag(lang: &str, text_hint: &str) -> Option<Self> {
        match lang {
            "java" => Some(AstLang::Java),
            "c" => Some(AstLang::C),
            "cpp" => Some(AstLang::Cpp),
            "js" => Some(AstLang::Js),
            "ts" => Some(AstLang::Ts),
            "tsx" => Some(AstLang::Tsx),
            "php" => {
                if text_hint.contains("<?") {
                    Some(AstLang::Php)
                } else {
                    Some(AstLang::PhpOnly)
                }
            }
            _ => None,
        }
    }

    fn ts_language(self) -> Language {
        match self {
            AstLang::Java => tree_sitter_java::LANGUAGE.into(),
            AstLang::C => tree_sitter_c::LANGUAGE.into(),
            AstLang::Cpp => tree_sitter_cpp::LANGUAGE.into(),
            AstLang::Js => tree_sitter_javascript::LANGUAGE.into(),
            AstLang::Ts => tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
            AstLang::Tsx => tree_sitter_typescript::LANGUAGE_TSX.into(),
            AstLang::Php => tree_sitter_php::LANGUAGE_PHP.into(),
            AstLang::PhpOnly => tree_sitter_php::LANGUAGE_PHP_ONLY.into(),
        }
    }
}

struct ParserBank {
    java: Parser,
    c: Parser,
    cpp: Parser,
    js: Parser,
    ts: Parser,
    tsx: Parser,
    php: Parser,
    php_only: Parser,
}

impl ParserBank {
    fn new() -> Self {
        let mk = |l: AstLang| {
            let mut p = Parser::new();
            let _ = p.set_language(&l.ts_language());
            p
        };
        Self {
            java: mk(AstLang::Java),
            c: mk(AstLang::C),
            cpp: mk(AstLang::Cpp),
            js: mk(AstLang::Js),
            ts: mk(AstLang::Ts),
            tsx: mk(AstLang::Tsx),
            php: mk(AstLang::Php),
            php_only: mk(AstLang::PhpOnly),
        }
    }

    fn get_mut(&mut self, lang: AstLang) -> &mut Parser {
        match lang {
            AstLang::Java => &mut self.java,
            AstLang::C => &mut self.c,
            AstLang::Cpp => &mut self.cpp,
            AstLang::Js => &mut self.js,
            AstLang::Ts => &mut self.ts,
            AstLang::Tsx => &mut self.tsx,
            AstLang::Php => &mut self.php,
            AstLang::PhpOnly => &mut self.php_only,
        }
    }
}

thread_local! {
    static PARSERS: RefCell<ParserBank> = RefCell::new(ParserBank::new());
}

pub fn mask_c_return_macros_preserving_len(src: &str) -> Option<String> {
    static RE_MACRO: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    static RE_IDA_CC: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    static RE_IDA_INT: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();

    let re_macro = RE_MACRO.get_or_init(|| {
        regex::Regex::new(r"(?m)^([ 	]*)([A-Z_][A-Z0-9_]{2,}[ 	]*\()([^()
]{1,64})(\)[ 	]+[A-Za-z_~]\w*[ 	]*\()").unwrap()
    });
    let re_ida_cc = RE_IDA_CC.get_or_init(|| {
        regex::Regex::new(r"\b(?:__fastcall|__cdecl|__stdcall|__thiscall|__usercall|__userpurge|__noreturn|__hidden|BYREF)\b|@<[A-Za-z0-9_:]+>").unwrap()
    });
    let re_ida_int = RE_IDA_INT.get_or_init(|| {
        regex::Regex::new(r"\b(__int64|__int32|__int16|__int8)\b").unwrap()
    });

    let has_macro = re_macro.is_match(src);
    let has_cc = re_ida_cc.is_match(src);
    let has_int = re_ida_int.is_match(src);
    if !has_macro && !has_cc && !has_int {
        return None;
    }
    let mut bytes = src.as_bytes().to_vec();
    if has_macro {
        for cap in re_macro.captures_iter(src) {
            if let (Some(m_open), Some(m_tail)) = (cap.get(2), cap.get(4)) {
                for b in &mut bytes[m_open.start()..m_open.end()] {
                    if *b != b'\n' {
                        *b = b' ';
                    }
                }
                if bytes[m_tail.start()] == b')' {
                    bytes[m_tail.start()] = b' ';
                }
            }
        }
    }
    if has_cc {
        for m in re_ida_cc.find_iter(src) {
            for b in &mut bytes[m.start()..m.end()] {
                if *b != b'\n' {
                    *b = b' ';
                }
            }
        }
    }
    if has_int {
        for m in re_ida_int.find_iter(src) {
            let repl: &[u8] = match m.as_str() {
                "__int64" => b"long   ",
                "__int32" => b"int    ",
                "__int16" => b"short  ",
                "__int8" => b"char  ",
                _ => continue,
            };
            bytes[m.start()..m.end()].copy_from_slice(repl);
        }
    }
    String::from_utf8(bytes).ok()
}

pub fn parse_tree(src: &str, lang: AstLang) -> Option<Tree> {
    PARSERS.with(|cell| {
        let mut bank = cell.borrow_mut();
        if matches!(lang, AstLang::C | AstLang::Cpp) {
            if let Some(masked) = mask_c_return_macros_preserving_len(src) {
                return bank.get_mut(lang).parse(&masked, None);
            }
        }
        bank.get_mut(lang).parse(src, None)
    })
}

// ============================================================================
// Newline Normalization & Exact UTF-8 Byte <-> Python Char Index Mapping
// ============================================================================

/// Match Python's `read_text()` universal-newline translation (`\r\n` / `\r` -> `\n`).
pub fn normalize_newlines(raw: &str) -> String {
    if raw.contains('\r') {
        raw.replace("\r\n", "\n").replace('\r', "\n")
    } else {
        raw.to_string()
    }
}

pub struct ByteToCharMap {
    is_ascii: bool,
    table: Vec<u32>,
}

impl ByteToCharMap {
    pub fn new(text: &str) -> Self {
        if text.is_ascii() {
            return Self {
                is_ascii: true,
                table: Vec::new(),
            };
        }
        let mut table = vec![0u32; text.len() + 1];
        let mut ci: u32 = 0;
        let mut last_b = 0usize;
        let tlen = table.len();
        for (bi, ch) in text.char_indices() {
            for slot in &mut table[last_b..=bi] {
                *slot = ci;
            }
            ci += 1;
            last_b = bi + ch.len_utf8();
            for slot in &mut table[bi + 1..last_b.min(tlen)] {
                *slot = ci;
            }
        }
        if last_b < table.len() {
            for slot in &mut table[last_b..] {
                *slot = ci;
            }
        }
        Self {
            is_ascii: false,
            table,
        }
    }

    #[inline]
    pub fn byte_to_char(&self, b: usize) -> usize {
        if self.is_ascii {
            b
        } else {
            self.table[b.min(self.table.len() - 1)] as usize
        }
    }
}

// ============================================================================
// Shared AST Output Structs
// ============================================================================

#[derive(Serialize, Clone, Debug)]
pub struct AstMethodSpanOut {
    pub class_name: String,
    pub method_name: String,
    pub start_char: usize,
    pub end_char: usize,
    pub start_line: usize,
    pub end_line: usize,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub annotations: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http_method: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub route: Option<String>,
    /// Relative `(start_char, end_char)` spans inside the method that are comments or C++ raw strings,
    /// so Python signal matchers can mask them while preserving verbatim code in `snippet`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub mask_spans: Vec<(usize, usize)>,
}

#[derive(Clone, Debug)]
pub struct AstCallSite {
    pub receiver: String,
    pub op: String,
    pub method_name: String,
    pub args: Vec<String>,
    pub arg_str: String,
    pub all_args_const: bool,
    pub line: usize,
    pub start_byte: usize,
    pub call_expr: String,
}

pub struct AstMethodIndexed {
    pub meta: MethodOut,
    pub local_vars: HashMap<String, String>,
    pub factory_assigns: Vec<(String, String)>,
    pub calls: Vec<AstCallSite>,
    pub body: String,
}

pub struct AstIndexedFile {
    pub class_parents: Vec<(String, Vec<String>)>,
    pub class_fields: Vec<(String, HashMap<String, String>)>,
    pub methods: Vec<AstMethodIndexed>,
    pub glue_edges: Vec<(String, Vec<String>)>,
    pub validators: Vec<String>,
}

// ============================================================================
// Low-Level AST Text & Helper Utilities
// ============================================================================

#[inline]
fn ntext<'a>(src: &'a str, node: Node) -> &'a str {
    let s = node.start_byte().min(src.len());
    let e = node.end_byte().min(src.len());
    if s <= e && src.is_char_boundary(s) && src.is_char_boundary(e) {
        &src[s..e]
    } else {
        ""
    }
}

fn strip_quotes(s: &str) -> String {
    let t = s.trim();
    if t.len() >= 2 {
        let b = t.as_bytes();
        if (b[0] == b'"' && b[b.len() - 1] == b'"')
            || (b[0] == b'\'' && b[b.len() - 1] == b'\'')
            || (b[0] == b'`' && b[b.len() - 1] == b'`')
        {
            return t[1..t.len() - 1].to_string();
        }
    }
    t.to_string()
}

fn is_comment_or_raw_string(kind: &str) -> bool {
    matches!(
        kind,
        "comment" | "line_comment" | "block_comment" | "raw_string_literal"
    )
}

fn collect_mask_spans(
    node: Node,
    base_char: usize,
    mapper: &ByteToCharMap,
    out: &mut Vec<(usize, usize)>,
) {
    let mut stack = vec![node];
    while let Some(cur) = stack.pop() {
        if is_comment_or_raw_string(cur.kind()) {
            let sc = mapper.byte_to_char(cur.start_byte()).saturating_sub(base_char);
            let ec = mapper.byte_to_char(cur.end_byte()).saturating_sub(base_char);
            if ec > sc {
                out.push((sc, ec));
            }
            continue;
        }
        let mut cursor = cur.walk();
        for ch in cur.children(&mut cursor) {
            stack.push(ch);
        }
    }
    out.sort_unstable();
}

fn validator_name_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(
            r"^(?:Check|Verify|Validate|Safe|Canonical|IsValid|Sanitize|Filter|Ensure|Guard)[A-Za-z0-9_]{2,}$",
        )
        .unwrap()
    })
}

fn validator_evidence_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(
            r"(?:\breturn\s+(?:false|ERR_[A-Z0-9_]+|MSERR_[A-Z0-9_]+|-1|nullptr|NULL)\b|\b(?:PathToRealPath|realpath|getCanonicalPath|VerifyPermission|VerifyCallingPermission\w*|CheckPermission|IsSystemApp|MAX_[A-Z0-9_]+|INT_MAX|UINT32_MAX|SIZE_MAX|SafeMul|CheckOverflow)\b)",
        )
        .unwrap()
    })
}

fn spring_route_ann_name(name: &str) -> bool {
    matches!(
        name,
        "RequestMapping"
            | "GetMapping"
            | "PostMapping"
            | "PutMapping"
            | "DeleteMapping"
            | "PatchMapping"
            | "Path"
    )
}

fn is_all_caps_const(s: &str) -> bool {
    let t = s.trim();
    if t.len() < 3 {
        return false;
    }
    let last = t.rsplit('.').next().unwrap_or(t);
    let last = last.rsplit("::").next().unwrap_or(last);
    last.len() >= 3
        && last.as_bytes()[0].is_ascii_uppercase()
        && last
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

/// True AST constant-argument predicate: returns true iff an argument AST node is a compile-time constant.
pub fn is_ast_const_expr(node: Node, src: &str) -> bool {
    match node.kind() {
        "string_literal"
        | "char_literal"
        | "character_literal"
        | "number_literal"
        | "decimal_integer_literal"
        | "hex_integer_literal"
        | "octal_integer_literal"
        | "binary_integer_literal"
        | "decimal_floating_point_literal"
        | "hex_floating_point_literal"
        | "true"
        | "false"
        | "null_literal"
        | "null"
        | "nullptr"
        | "this"
        | "string"
        | "string_content"
        | "integer"
        | "float"
        | "boolean"
        | "number"
        | "undefined"
        | "raw_string_literal" => true,
        "template_string" | "encapsed_string" => {
            // Constant only if no interpolation expressions inside
            let mut cur = node.walk();
            let res = !node.children(&mut cur).any(|c| {
                matches!(
                    c.kind(),
                    "template_substitution"
                        | "variable_name"
                        | "member_access_expression"
                        | "subscript_expression"
                )
            });
            res
        }
        "unary_expression" | "parenthesized_expression" => {
            let mut cur = node.walk();
            let mut any_child = false;
            for c in node.named_children(&mut cur) {
                any_child = true;
                if !is_ast_const_expr(c, src) {
                    return false;
                }
            }
            any_child
        }
        "binary_expression" => {
            let mut cur = node.walk();
            let mut count = 0;
            for c in node.named_children(&mut cur) {
                count += 1;
                if !is_ast_const_expr(c, src) {
                    return false;
                }
            }
            count > 0
        }
        "identifier" | "field_access" | "scoped_identifier" | "member_expression"
        | "class_constant_access_expression" | "name" => {
            let t = ntext(src, node).trim();
            matches!(t, "NULL" | "nullptr" | "null" | "true" | "false" | "this")
                || is_all_caps_const(t)
        }
        "argument" => {
            let mut cur = node.walk();
            let res = node
                .named_children(&mut cur)
                .next()
                .map(|c| is_ast_const_expr(c, src))
                .unwrap_or(false);
            res
        }
        _ => false,
    }
}

// ============================================================================
// C / C++ Declarator & Parameter Extractors
// ============================================================================

/// Unwrap C/C++ declarators to find `(explicit_class_qualifier, function_name, params_node)`.
fn extract_cpp_fn_declarator<'a>(
    node: Node<'a>,
    src: &str,
) -> (Option<String>, String, Option<Node<'a>>) {
    let mut cur = node;
    for _ in 0..12 {
        match cur.kind() {
            "function_declarator" => {
                let params = cur.child_by_field_name("parameters");
                if let Some(inner) = cur.child_by_field_name("declarator") {
                    let (cls, name) = extract_cpp_symbol_from_node(inner, src);
                    return (cls, name, params);
                }
                return (None, String::new(), params);
            }
            "pointer_declarator"
            | "reference_declarator"
            | "parenthesized_declarator"
            | "attributed_declarator"
            | "init_declarator" => {
                if let Some(d) = cur.child_by_field_name("declarator") {
                    cur = d;
                    continue;
                }
                let mut w = cur.walk();
                if let Some(fd) = cur
                    .named_children(&mut w)
                    .find(|c| c.kind().ends_with("declarator"))
                {
                    cur = fd;
                    continue;
                }
                break;
            }
            _ => break,
        }
    }
    (None, String::new(), None)
}

fn extract_cpp_symbol_from_node(node: Node, src: &str) -> (Option<String>, String) {
    match node.kind() {
        "qualified_identifier" => {
            let raw = ntext(src, node).trim();
            if let Some((lhs, rhs)) = raw.rsplit_once("::") {
                let cls = lhs.trim();
                let meth = rhs.trim();
                // Strip template args from method if present (`Foo<int>` -> `Foo`)
                let clean_meth = meth.split('<').next().unwrap_or(meth).trim().to_string();
                let clean_cls = strip_template_args(cls);
                return (
                    if clean_cls.is_empty() {
                        None
                    } else {
                        Some(clean_cls)
                    },
                    clean_meth,
                );
            }
            (None, raw.to_string())
        }
        "template_function" => {
            if let Some(n) = node.child_by_field_name("name") {
                return extract_cpp_symbol_from_node(n, src);
            }
            let raw = ntext(src, node);
            (None, raw.split('<').next().unwrap_or(raw).trim().to_string())
        }
        "destructor_name" | "identifier" | "field_identifier" | "operator_name" => {
            (None, ntext(src, node).trim().to_string())
        }
        "parenthesized_declarator" | "pointer_declarator" | "reference_declarator" => {
            if let Some(d) = node.child_by_field_name("declarator") {
                return extract_cpp_symbol_from_node(d, src);
            }
            (None, String::new())
        }
        _ => {
            let raw = ntext(src, node).trim();
            if let Some((lhs, rhs)) = raw.rsplit_once("::") {
                (Some(strip_template_args(lhs)), rhs.trim().to_string())
            } else {
                (None, raw.to_string())
            }
        }
    }
}

fn strip_template_args(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut depth = 0i32;
    for ch in s.chars() {
        match ch {
            '<' => depth += 1,
            '>' => depth = (depth - 1).max(0),
            _ if depth == 0 => out.push(ch),
            _ => {}
        }
    }
    out.trim().to_string()
}

fn short_class_name(cls: &str) -> String {
    let stripped = strip_template_args(cls);
    stripped
        .rsplit("::")
        .next()
        .unwrap_or(&stripped)
        .trim()
        .to_string()
}

fn extract_cpp_var_name_from_declarator(node: Node, src: &str) -> String {
    let mut cur = node;
    for _ in 0..10 {
        match cur.kind() {
            "identifier" | "field_identifier" => return ntext(src, cur).trim().to_string(),
            "function_declarator" => return String::new(), // prototype, not a variable/field
            "init_declarator"
            | "pointer_declarator"
            | "reference_declarator"
            | "array_declarator"
            | "parenthesized_declarator"
            | "optional_parameter_declaration" => {
                if let Some(d) = cur.child_by_field_name("declarator") {
                    cur = d;
                    continue;
                }
                let mut w = cur.walk();
                if let Some(ch) = cur
                    .named_children(&mut w)
                    .find(|c| matches!(c.kind(), "identifier" | "field_identifier") || c.kind().ends_with("declarator"))
                {
                    cur = ch;
                    continue;
                }
                break;
            }
            _ => break,
        }
    }
    String::new()
}

/// Extract `(unwrapped_type, param_name)` list directly from AST parameter-list node.
fn extract_ast_params(params_node: Option<Node>, src: &str, lang: AstLang) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let Some(pnode) = params_node else {
        return out;
    };
    let mut cur = pnode.walk();
    for ch in pnode.named_children(&mut cur) {
        match lang {
            AstLang::Java => {
                if matches!(ch.kind(), "formal_parameter" | "spread_parameter") {
                    let t = ch
                        .child_by_field_name("type")
                        .map(|n| unwrap_type_name(ntext(src, n)))
                        .unwrap_or_default();
                    let name = ch
                        .child_by_field_name("name")
                        .map(|n| ntext(src, n).trim().to_string())
                        .or_else(|| {
                            let mut w = ch.walk();
                            let res = ch
                                .named_children(&mut w)
                                .find(|c| c.kind() == "variable_declarator")
                                .and_then(|vd| vd.child_by_field_name("name"))
                                .map(|n| ntext(src, n).trim().to_string());
                            res
                        })
                        .unwrap_or_default();
                    if !name.is_empty() {
                        out.push((t, name));
                    }
                }
            }
            AstLang::C | AstLang::Cpp => {
                if matches!(
                    ch.kind(),
                    "parameter_declaration" | "optional_parameter_declaration"
                ) {
                    let t = ch
                        .child_by_field_name("type")
                        .map(|n| unwrap_type_name(ntext(src, n)))
                        .unwrap_or_default();
                    let name = ch
                        .child_by_field_name("declarator")
                        .map(|n| extract_cpp_var_name_from_declarator(n, src))
                        .unwrap_or_default();
                    if !name.is_empty() {
                        out.push((t, name));
                    }
                }
            }
            AstLang::Js | AstLang::Ts | AstLang::Tsx => match ch.kind() {
                "identifier" => {
                    let name = ntext(src, ch).trim().to_string();
                    if !name.is_empty() {
                        out.push((String::new(), name));
                    }
                }
                "required_parameter" | "optional_parameter" => {
                    let name = ch
                        .child_by_field_name("pattern")
                        .map(|n| ntext(src, n).trim().trim_start_matches('.').to_string())
                        .unwrap_or_default();
                    let t = ch
                        .child_by_field_name("type")
                        .map(|n| unwrap_type_name(ntext(src, n).trim_start_matches(':')))
                        .unwrap_or_default();
                    if !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'$') {
                        out.push((t, name));
                    }
                }
                "assignment_pattern" => {
                    if let Some(lhs) = ch.child_by_field_name("left") {
                        let name = ntext(src, lhs).trim().to_string();
                        if !name.is_empty() {
                            out.push((String::new(), name));
                        }
                    }
                }
                _ => {}
            },
            AstLang::Php | AstLang::PhpOnly => {
                if matches!(
                    ch.kind(),
                    "simple_parameter" | "property_promotion_parameter" | "variadic_parameter"
                ) {
                    let t = ch
                        .child_by_field_name("type")
                        .map(|n| unwrap_type_name(ntext(src, n)))
                        .unwrap_or_default();
                    let name = ch
                        .child_by_field_name("name")
                        .map(|n| ntext(src, n).trim().trim_start_matches('$').to_string())
                        .unwrap_or_default();
                    if !name.is_empty() {
                        out.push((t, name));
                    }
                }
            }
        }
    }
    out
}

// ============================================================================
// True AST Call Expression Extractor (All 6 Languages)
// ============================================================================

fn extract_receiver_stem(node: Node, src: &str) -> String {
    match node.kind() {
        "identifier" | "this" | "super" | "type_identifier" | "variable_name" | "name" => {
            ntext(src, node).trim().trim_start_matches('$').to_string()
        }
        "field_access" => {
            // Java `this.mMgr` -> `mMgr`
            node.child_by_field_name("field")
                .map(|n| ntext(src, n).trim().to_string())
                .unwrap_or_else(|| ntext(src, node).trim().to_string())
        }
        "field_expression" => {
            // C++ `this->storageMgr_` -> `storageMgr_`
            node.child_by_field_name("field")
                .map(|n| ntext(src, n).trim().to_string())
                .unwrap_or_else(|| ntext(src, node).trim().to_string())
        }
        "member_expression" => {
            // JS/TS `this.service` -> `service`
            node.child_by_field_name("property")
                .map(|n| ntext(src, n).trim().to_string())
                .unwrap_or_else(|| ntext(src, node).trim().to_string())
        }
        "member_access_expression" => {
            // PHP `$this->db` -> `db`
            node.child_by_field_name("name")
                .map(|n| ntext(src, n).trim().to_string())
                .unwrap_or_else(|| ntext(src, node).trim().to_string())
        }
        "method_invocation" => {
            // Java `getDataMgr()` -> `getDataMgr()`
            if let Some(n) = node.child_by_field_name("name") {
                format!("{}()", ntext(src, n).trim())
            } else {
                String::new()
            }
        }
        "call_expression" => {
            // C++ / JS `GetDataMgr()` -> `GetDataMgr()`
            if let Some(f) = node.child_by_field_name("function") {
                let raw = match f.kind() {
                    "field_expression" => f
                        .child_by_field_name("field")
                        .map(|n| ntext(src, n).trim())
                        .unwrap_or(""),
                    "member_expression" => f
                        .child_by_field_name("property")
                        .map(|n| ntext(src, n).trim())
                        .unwrap_or(""),
                    "qualified_identifier" => f
                        .child_by_field_name("name")
                        .map(|n| ntext(src, n).trim())
                        .unwrap_or(""),
                    _ => ntext(src, f).trim(),
                };
                if !raw.is_empty() {
                    return format!("{raw}()");
                }
            }
            String::new()
        }
        "member_call_expression" | "function_call_expression" => {
            let key = if node.kind() == "member_call_expression" {
                "name"
            } else {
                "function"
            };
            if let Some(n) = node.child_by_field_name(key) {
                format!("{}()", ntext(src, n).trim())
            } else {
                String::new()
            }
        }
        "qualified_identifier" | "scoped_identifier" | "qualified_name" => {
            short_class_name(ntext(src, node))
        }
        "parenthesized_expression" => {
            let mut w = node.walk();
            if let Some(inner) = node.named_children(&mut w).next() {
                // Handle `(*env)->GetStringUTFChars(...)`
                if inner.kind() == "pointer_expression" {
                    if let Some(arg) = inner.child_by_field_name("argument") {
                        return extract_receiver_stem(arg, src);
                    }
                }
                return extract_receiver_stem(inner, src);
            }
            String::new()
        }
        _ => {
            let raw = ntext(src, node).trim();
            if raw.len() <= 48 && !raw.contains('\n') {
                raw.trim_start_matches('$').to_string()
            } else {
                String::new()
            }
        }
    }
}

fn extract_args_from_list(args_node: Option<Node>, src: &str) -> (Vec<String>, String, bool) {
    let Some(anode) = args_node else {
        return (Vec::new(), String::new(), true);
    };
    let raw_full = ntext(src, anode).trim();
    let inner_str = raw_full
        .strip_prefix('(')
        .and_then(|s| s.strip_suffix(')'))
        .unwrap_or(raw_full)
        .trim();
    let arg_str: String = inner_str.chars().take(220).collect();

    let mut args = Vec::new();
    let mut all_const = true;
    let mut cur = anode.walk();
    for ch in anode.named_children(&mut cur) {
        if is_comment_or_raw_string(ch.kind()) && ch.kind() != "raw_string_literal" {
            continue;
        }
        let atxt = ntext(src, ch).trim();
        if atxt.is_empty() {
            continue;
        }
        args.push(atxt.to_string());
        if !is_ast_const_expr(ch, src) {
            all_const = false;
        }
    }
    (args, arg_str, all_const)
}

fn parse_single_call_node(
    node: Node,
    src: &str,
    lang: AstLang,
    line_offs: &[usize],
) -> Option<AstCallSite> {
    let (receiver, op, method_name, args_node) = match lang {
        AstLang::Java => {
            if node.kind() != "method_invocation" {
                return None;
            }
            let mname = node
                .child_by_field_name("name")
                .map(|n| ntext(src, n).trim().to_string())?;
            let (recv, op) = if let Some(obj) = node.child_by_field_name("object") {
                (extract_receiver_stem(obj, src), ".".to_string())
            } else {
                (String::new(), String::new())
            };
            (recv, op, mname, node.child_by_field_name("arguments"))
        }
        AstLang::C | AstLang::Cpp => {
            if node.kind() != "call_expression" {
                return None;
            }
            let fnode = node.child_by_field_name("function")?;
            let (recv, op, mname) = match fnode.kind() {
                "identifier" => (String::new(), String::new(), ntext(src, fnode).trim().to_string()),
                "field_expression" => {
                    let arg_n = fnode.child_by_field_name("argument");
                    let fld_n = fnode.child_by_field_name("field")?;
                    let recv = arg_n
                        .map(|n| extract_receiver_stem(n, src))
                        .unwrap_or_default();
                    let full_f = ntext(src, fnode);
                    let op = if full_f.contains("->") { "->" } else { "." }.to_string();
                    let m = ntext(src, fld_n).trim().to_string();
                    (recv, op, m)
                }
                "qualified_identifier" => {
                    let (cls, meth) = extract_cpp_symbol_from_node(fnode, src);
                    let recv = cls.map(|c| short_class_name(&c)).unwrap_or_default();
                    let op = if recv.is_empty() { "" } else { "::" }.to_string();
                    (recv, op, meth)
                }
                "template_function" => {
                    let (cls, meth) = extract_cpp_symbol_from_node(fnode, src);
                    let recv = cls.map(|c| short_class_name(&c)).unwrap_or_default();
                    let op = if recv.is_empty() { "" } else { "::" }.to_string();
                    (recv, op, meth)
                }
                _ => return None,
            };
            (recv, op, mname, node.child_by_field_name("arguments"))
        }
        AstLang::Js | AstLang::Ts | AstLang::Tsx => {
            if node.kind() != "call_expression" {
                return None;
            }
            let fnode = node.child_by_field_name("function")?;
            let (recv, op, mname) = match fnode.kind() {
                "identifier" => (String::new(), String::new(), ntext(src, fnode).trim().to_string()),
                "member_expression" => {
                    let obj = fnode.child_by_field_name("object");
                    let prop = fnode.child_by_field_name("property")?;
                    let recv = obj
                        .map(|n| extract_receiver_stem(n, src))
                        .unwrap_or_default();
                    (recv, ".".to_string(), ntext(src, prop).trim().to_string())
                }
                _ => return None,
            };
            (recv, op, mname, node.child_by_field_name("arguments"))
        }
        AstLang::Php | AstLang::PhpOnly => match node.kind() {
            "function_call_expression" => {
                let fnode = node.child_by_field_name("function")?;
                let raw = ntext(src, fnode).trim();
                let mname = raw.rsplit('\\').next().unwrap_or(raw).to_string();
                (String::new(), String::new(), mname, node.child_by_field_name("arguments"))
            }
            "member_call_expression" | "nullsafe_member_call_expression" => {
                let obj = node.child_by_field_name("object");
                let name_n = node.child_by_field_name("name")?;
                let recv = obj
                    .map(|n| extract_receiver_stem(n, src))
                    .unwrap_or_default();
                (
                    recv,
                    "->".to_string(),
                    ntext(src, name_n).trim().to_string(),
                    node.child_by_field_name("arguments"),
                )
            }
            "scoped_call_expression" => {
                let scope = node.child_by_field_name("scope");
                let name_n = node.child_by_field_name("name")?;
                let recv = scope
                    .map(|n| ntext(src, n).trim().rsplit('\\').next().unwrap_or("").to_string())
                    .unwrap_or_default();
                (
                    recv,
                    "::".to_string(),
                    ntext(src, name_n).trim().to_string(),
                    node.child_by_field_name("arguments"),
                )
            }
            _ => return None,
        },
    };

    if method_name.is_empty() || is_non_call_keyword(&method_name) {
        return None;
    }

    let (args, arg_str, all_args_const) = extract_args_from_list(args_node, src);
    let start_byte = node.start_byte();
    let line = byte_to_line(line_offs, start_byte);
    let call_expr: String = ntext(src, node).chars().take(140).collect();

    Some(AstCallSite {
        receiver,
        op,
        method_name,
        args,
        arg_str,
        all_args_const,
        line,
        start_byte,
        call_expr,
    })
}

pub fn extract_ast_calls(
    root: Node,
    src: &str,
    lang: AstLang,
    line_offs: &[usize],
) -> Vec<AstCallSite> {
    let mut out = Vec::new();
    let mut stack = vec![root];
    while let Some(cur) = stack.pop() {
        if let Some(call) = parse_single_call_node(cur, src, lang, line_offs) {
            out.push(call);
        }
        let mut w = cur.walk();
        let children: Vec<Node> = cur.children(&mut w).collect();
        for ch in children.into_iter().rev() {
            stack.push(ch);
        }
    }
    out
}

// ============================================================================
// True AST Local Variable Type Inference (All 6 Languages)
// ============================================================================

fn extract_instantiated_type(rhs: Node, src: &str, lang: AstLang) -> Option<String> {
    match rhs.kind() {
        "object_creation_expression" => {
            // Java & PHP `new Foo()`
            let tn = rhs.child_by_field_name("type").or_else(|| {
                let mut w = rhs.walk();
                let found = rhs.named_children(&mut w).find(|c| {
                    matches!(
                        c.kind(),
                        "name" | "qualified_name" | "type_identifier" | "generic_type"
                    )
                });
                found
            })?;
            let t = unwrap_type_name(ntext(src, tn));
            if !t.is_empty() && !is_primitive_type(&t) {
                Some(t)
            } else {
                None
            }
        }
        "new_expression" => {
            // C++ & JS/TS `new Foo()`
            let tn = rhs
                .child_by_field_name("type")
                .or_else(|| rhs.child_by_field_name("constructor"))?;
            let t = unwrap_type_name(ntext(src, tn));
            if !t.is_empty() && !is_primitive_type(&t) {
                Some(t)
            } else {
                None
            }
        }
        "call_expression" if matches!(lang, AstLang::Cpp | AstLang::C) => {
            // Handle `std::make_shared<Foo>(...)`, `std::make_unique<Foo>(...)`, `DelayedSingleton<Foo>::GetInstance()`
            let raw = ntext(src, rhs);
            for pat in [
                "make_shared<",
                "make_unique<",
                "sptr<",
                "DelayedSingleton<",
                "iface_cast<",
            ] {
                if let Some(idx) = raw.find(pat) {
                    let after = &raw[idx + pat.len()..];
                    if let Some(gt) = after.find('>') {
                        let t = unwrap_type_name(&after[..gt]);
                        if !t.is_empty() && !is_primitive_type(&t) {
                            return Some(t);
                        }
                    }
                }
            }
            None
        }
        _ => None,
    }
}

fn extract_rhs_callee_name(rhs: Node, src: &str, lang: AstLang) -> Option<String> {
    let dummy_offs = [0usize];
    parse_single_call_node(rhs, src, lang, &dummy_offs).map(|c| c.method_name)
}

pub fn extract_ast_local_vars(
    root: Node,
    src: &str,
    lang: AstLang,
    enclosing_class: &str,
    params: &[(String, String)],
    method_return_types: &HashMap<String, String>,
    factory_assigns_out: Option<&mut Vec<(String, String)>>,
) -> HashMap<String, String> {
    let mut vtypes = HashMap::new();
    let mut factory_assigns_buf: Vec<(String, String)> = Vec::new();
    if !enclosing_class.is_empty() {
        vtypes.insert("this".to_string(), enclosing_class.to_string());
        vtypes.insert("self".to_string(), enclosing_class.to_string());
    }
    for (pt, pn) in params {
        if !pt.is_empty() && !is_primitive_type(pt) {
            vtypes.insert(pn.clone(), pt.clone());
        }
    }

    let mut stack = vec![root];
    while let Some(cur) = stack.pop() {
        match lang {
            AstLang::Java => match cur.kind() {
                "local_variable_declaration" => {
                    let decl_t = cur
                        .child_by_field_name("type")
                        .map(|n| unwrap_type_name(ntext(src, n)))
                        .unwrap_or_default();
                    let mut w = cur.walk();
                    for ch in cur.named_children(&mut w) {
                        if ch.kind() == "variable_declarator" {
                            let vn = ch
                                .child_by_field_name("name")
                                .map(|n| ntext(src, n).trim().to_string())
                                .unwrap_or_default();
                            if vn.is_empty() || is_primitive_type(&vn) {
                                continue;
                            }
                            if !decl_t.is_empty() && !is_primitive_type(&decl_t) {
                                vtypes.insert(vn, decl_t.clone());
                            } else if let Some(val) = ch.child_by_field_name("value") {
                                if let Some(nt) = extract_instantiated_type(val, src, lang) {
                                    vtypes.insert(vn, nt);
                                } else if let Some(fn_name) = extract_rhs_callee_name(val, src, lang) {
                                    if let Some(rt) = method_return_types.get(&fn_name) {
                                        if !rt.is_empty() && !is_primitive_type(rt) {
                                            vtypes.insert(vn, rt.clone());
                                        }
                                    } else {
                                        factory_assigns_buf.push((vn, fn_name));
                                    }
                                }
                            }
                        }
                    }
                }
                "assignment_expression" => {
                    if let (Some(lhs), Some(rhs)) = (
                        cur.child_by_field_name("left"),
                        cur.child_by_field_name("right"),
                    ) {
                        let vn = ntext(src, lhs).trim();
                        if !vn.is_empty() && vn.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
                            if let Some(nt) = extract_instantiated_type(rhs, src, lang) {
                                vtypes.insert(vn.to_string(), nt);
                            } else if !vtypes.contains_key(vn) {
                                if let Some(fn_name) = extract_rhs_callee_name(rhs, src, lang) {
                                    if let Some(rt) = method_return_types.get(&fn_name) {
                                        if !rt.is_empty() && !is_primitive_type(rt) {
                                            vtypes.insert(vn.to_string(), rt.clone());
                                        }
                                    } else {
                                        factory_assigns_buf.push((vn.to_string(), fn_name));
                                    }
                                }
                            }
                        }
                    }
                }
                _ => {}
            },
            AstLang::C | AstLang::Cpp => match cur.kind() {
                "declaration" => {
                    let decl_t = cur
                        .child_by_field_name("type")
                        .map(|n| unwrap_type_name(ntext(src, n)))
                        .unwrap_or_default();
                    let mut w = cur.walk();
                    for ch in cur.named_children(&mut w) {
                        if ch.kind() == "init_declarator" {
                            let vn = ch
                                .child_by_field_name("declarator")
                                .map(|n| extract_cpp_var_name_from_declarator(n, src))
                                .unwrap_or_default();
                            if vn.is_empty() || is_primitive_type(&vn) {
                                continue;
                            }
                            if !decl_t.is_empty() && !is_primitive_type(&decl_t) {
                                vtypes.insert(vn, decl_t.clone());
                            } else if let Some(val) = ch.child_by_field_name("value") {
                                if let Some(nt) = extract_instantiated_type(val, src, lang) {
                                    vtypes.insert(vn, nt);
                                } else if let Some(fn_name) = extract_rhs_callee_name(val, src, lang) {
                                    if let Some(rt) = method_return_types.get(&fn_name) {
                                        if !rt.is_empty() && !is_primitive_type(rt) {
                                            vtypes.insert(vn, rt.clone());
                                        }
                                    } else {
                                        factory_assigns_buf.push((vn, fn_name));
                                    }
                                }
                            }
                        } else if matches!(
                            ch.kind(),
                            "identifier" | "pointer_declarator" | "reference_declarator" | "array_declarator"
                        ) {
                            let vn = extract_cpp_var_name_from_declarator(ch, src);
                            if !vn.is_empty() && !decl_t.is_empty() && !is_primitive_type(&decl_t) {
                                vtypes.insert(vn, decl_t.clone());
                            }
                        }
                    }
                }
                "assignment_expression" => {
                    if let (Some(lhs), Some(rhs)) = (
                        cur.child_by_field_name("left"),
                        cur.child_by_field_name("right"),
                    ) {
                        let vn = ntext(src, lhs).trim();
                        if !vn.is_empty() && vn.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
                            if let Some(nt) = extract_instantiated_type(rhs, src, lang) {
                                vtypes.insert(vn.to_string(), nt);
                            } else if !vtypes.contains_key(vn) {
                                if let Some(fn_name) = extract_rhs_callee_name(rhs, src, lang) {
                                    if let Some(rt) = method_return_types.get(&fn_name) {
                                        if !rt.is_empty() && !is_primitive_type(rt) {
                                            vtypes.insert(vn.to_string(), rt.clone());
                                        }
                                    } else {
                                        factory_assigns_buf.push((vn.to_string(), fn_name));
                                    }
                                }
                            }
                        }
                    }
                }
                _ => {}
            },
            AstLang::Js | AstLang::Ts | AstLang::Tsx => {
                if cur.kind() == "variable_declarator" {
                    let vn = cur
                        .child_by_field_name("name")
                        .map(|n| ntext(src, n).trim().to_string())
                        .unwrap_or_default();
                    if !vn.is_empty() && vn.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'$') {
                        let ann_t = cur
                            .child_by_field_name("type")
                            .map(|n| unwrap_type_name(ntext(src, n).trim_start_matches(':')))
                            .unwrap_or_default();
                        if !ann_t.is_empty() && !is_primitive_type(&ann_t) {
                            vtypes.insert(vn, ann_t);
                        } else if let Some(val) = cur.child_by_field_name("value") {
                            if let Some(nt) = extract_instantiated_type(val, src, lang) {
                                vtypes.insert(vn, nt);
                            } else if let Some(fn_name) = extract_rhs_callee_name(val, src, lang) {
                                if let Some(rt) = method_return_types.get(&fn_name) {
                                    if !rt.is_empty() && !is_primitive_type(rt) {
                                        vtypes.insert(vn, rt.clone());
                                    }
                                } else {
                                    factory_assigns_buf.push((vn, fn_name));
                                }
                            }
                        }
                    }
                }
            }
            AstLang::Php | AstLang::PhpOnly => {
                if cur.kind() == "assignment_expression" {
                    if let (Some(lhs), Some(rhs)) = (
                        cur.child_by_field_name("left"),
                        cur.child_by_field_name("right"),
                    ) {
                        let vn = ntext(src, lhs).trim().trim_start_matches('$');
                        if !vn.is_empty() && vn.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
                            if let Some(nt) = extract_instantiated_type(rhs, src, lang) {
                                vtypes.insert(vn.to_string(), nt);
                            } else if !vtypes.contains_key(vn) {
                                if let Some(fn_name) = extract_rhs_callee_name(rhs, src, lang) {
                                    if let Some(rt) = method_return_types.get(&fn_name) {
                                        if !rt.is_empty() && !is_primitive_type(rt) {
                                            vtypes.insert(vn.to_string(), rt.clone());
                                        }
                                    } else {
                                        factory_assigns_buf.push((vn.to_string(), fn_name));
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        let mut w = cur.walk();
        for ch in cur.children(&mut w) {
            stack.push(ch);
        }
    }
    if let Some(out_v) = factory_assigns_out {
        out_v.extend(factory_assigns_buf);
    }
    vtypes
}

// ============================================================================
// CAPABILITY A: Exact AST Function/Method/Route Span Extraction (for Python Parsers)
// ============================================================================

pub fn extract_file_method_spans(
    norm_src: &str,
    rel_path: &str,
    lang: AstLang,
) -> Option<Vec<AstMethodSpanOut>> {
    let tree = parse_tree(norm_src, lang)?;
    let mapper = ByteToCharMap::new(norm_src);
    let file_stem = Path::new(rel_path)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_string();

    let mut out = Vec::new();
    match lang {
        AstLang::Java => {
            let mut cls_stack: Vec<String> = Vec::new();
            walk_java_spans(
                tree.root_node(),
                norm_src,
                &mapper,
                &file_stem,
                &mut cls_stack,
                false,
                &mut out,
            );
        }
        AstLang::C | AstLang::Cpp => {
            let mut cls_stack: Vec<String> = Vec::new();
            walk_cpp_spans(
                tree.root_node(),
                norm_src,
                &mapper,
                &mut cls_stack,
                None,
                &mut out,
            );
        }
        AstLang::Js | AstLang::Ts | AstLang::Tsx => {
            let mut cls_stack: Vec<String> = Vec::new();
            let mut covered_ranges: Vec<(usize, usize)> = Vec::new();
            walk_js_spans(
                tree.root_node(),
                norm_src,
                &mapper,
                &file_stem,
                &mut cls_stack,
                &mut covered_ranges,
                &mut out,
            );
        }
        AstLang::Php | AstLang::PhpOnly => {
            let mut cls_stack: Vec<String> = Vec::new();
            walk_php_spans(
                tree.root_node(),
                norm_src,
                &mapper,
                &file_stem,
                &mut cls_stack,
                &mut out,
            );
        }
    }
    out.sort_by_key(|m| (m.start_char, m.end_char));
    Some(out)
}

fn extract_java_modifiers_annotations(node: Node, src: &str) -> (Vec<String>, Option<String>) {
    let mut anns = Vec::new();
    let mut route: Option<String> = None;
    let mut w = node.walk();
    for ch in node.children(&mut w) {
        if ch.kind() == "modifiers" {
            let mut mw = ch.walk();
            for mch in ch.children(&mut mw) {
                if matches!(mch.kind(), "marker_annotation" | "annotation") {
                    if let Some(n) = mch.child_by_field_name("name") {
                        let raw_n = ntext(src, n).trim();
                        let short_n = raw_n.rsplit('.').next().unwrap_or(raw_n).to_string();
                        if !short_n.is_empty() {
                            if spring_route_ann_name(&short_n) && route.is_none() {
                                route = Some(ntext(src, mch).trim().chars().take(120).collect());
                            }
                            anns.push(short_n);
                        }
                    }
                }
            }
        }
    }
    (anns, route)
}

fn walk_java_spans(
    node: Node,
    src: &str,
    mapper: &ByteToCharMap,
    file_stem: &str,
    cls_stack: &mut Vec<String>,
    in_method: bool,
    out: &mut Vec<AstMethodSpanOut>,
) {
    match node.kind() {
        "class_declaration"
        | "interface_declaration"
        | "enum_declaration"
        | "record_declaration" => {
            let cname = node
                .child_by_field_name("name")
                .map(|n| ntext(src, n).trim().to_string())
                .unwrap_or_default();
            let pushed = !cname.is_empty();
            if pushed {
                cls_stack.push(cname);
            }
            let mut w = node.walk();
            for ch in node.children(&mut w) {
                walk_java_spans(ch, src, mapper, file_stem, cls_stack, false, out);
            }
            if pushed {
                cls_stack.pop();
            }
            return;
        }
        "object_creation_expression" => {
            // Check if this instantiates an anonymous class (`new WebViewClient() { ... }`)
            let mut w = node.walk();
            let has_body = node.children(&mut w).any(|c| c.kind() == "class_body");
            if has_body {
                let anon_cls = node
                    .child_by_field_name("type")
                    .map(|n| unwrap_type_name(ntext(src, n)))
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "Anonymous".to_string());
                cls_stack.push(anon_cls);
                let mut w2 = node.walk();
                for ch in node.children(&mut w2) {
                    walk_java_spans(ch, src, mapper, file_stem, cls_stack, false, out);
                }
                cls_stack.pop();
                return;
            }
        }
        "method_declaration" | "constructor_declaration" => {
            // Only emit concrete methods with a body
            if node.child_by_field_name("body").is_some() {
                if let Some(name_n) = node.child_by_field_name("name") {
                    let mname = ntext(src, name_n).trim().to_string();
                    if !mname.is_empty() {
                        let start_char = mapper.byte_to_char(node.start_byte());
                        let end_char = mapper.byte_to_char(node.end_byte());
                        let start_line = node.start_position().row + 1;
                        let end_line = node.end_position().row + 1;
                        let (annotations, route) = extract_java_modifiers_annotations(node, src);
                        let mut mask_spans = Vec::new();
                        collect_mask_spans(node, start_char, mapper, &mut mask_spans);
                        let cls_name = if cls_stack.is_empty() {
                            file_stem.to_string()
                        } else {
                            cls_stack.join("$")
                        };
                        out.push(AstMethodSpanOut {
                            class_name: cls_name,
                            method_name: mname,
                            start_char,
                            end_char,
                            start_line,
                            end_line,
                            annotations,
                            http_method: None,
                            route,
                            mask_spans,
                        });
                    }
                }
            }
            // Still recurse into children so anonymous classes / local classes inside the method are visited!
            let mut w = node.walk();
            for ch in node.children(&mut w) {
                walk_java_spans(ch, src, mapper, file_stem, cls_stack, true, out);
            }
            return;
        }
        "static_initializer" if !in_method => {
            let start_char = mapper.byte_to_char(node.start_byte());
            let end_char = mapper.byte_to_char(node.end_byte());
            let mut mask_spans = Vec::new();
            collect_mask_spans(node, start_char, mapper, &mut mask_spans);
            let cls_name = if cls_stack.is_empty() {
                file_stem.to_string()
            } else {
                cls_stack.join("$")
            };
            out.push(AstMethodSpanOut {
                class_name: cls_name,
                method_name: "<clinit>".to_string(),
                start_char,
                end_char,
                start_line: node.start_position().row + 1,
                end_line: node.end_position().row + 1,
                annotations: Vec::new(),
                http_method: None,
                route: None,
                mask_spans,
            });
            return;
        }
        "field_declaration" if !in_method => {
            // Capture class-field lambda definitions (e.g., `Consumer<String> fn = u -> { loadUrl(u); };`)
            let mut w = node.walk();
            for ch in node.named_children(&mut w) {
                if ch.kind() == "variable_declarator" {
                    if let Some(val) = ch.child_by_field_name("value") {
                        if val.kind() == "lambda_expression" {
                            let fname = ch
                                .child_by_field_name("name")
                                .map(|n| ntext(src, n).trim().to_string())
                                .unwrap_or_else(|| format!("lambda_L{}", val.start_position().row + 1));
                            let start_char = mapper.byte_to_char(node.start_byte());
                            let end_char = mapper.byte_to_char(node.end_byte());
                            let mut mask_spans = Vec::new();
                            collect_mask_spans(node, start_char, mapper, &mut mask_spans);
                            let cls_name = if cls_stack.is_empty() {
                                file_stem.to_string()
                            } else {
                                cls_stack.join("$")
                            };
                            out.push(AstMethodSpanOut {
                                class_name: cls_name,
                                method_name: format!("{fname}$lambda"),
                                start_char,
                                end_char,
                                start_line: node.start_position().row + 1,
                                end_line: node.end_position().row + 1,
                                annotations: Vec::new(),
                                http_method: None,
                                route: None,
                                mask_spans,
                            });
                        }
                    }
                }
            }
        }
        _ => {}
    }

    let mut w = node.walk();
    for ch in node.children(&mut w) {
        walk_java_spans(ch, src, mapper, file_stem, cls_stack, in_method, out);
    }
}

/// Recover macro-prefixed C/C++ functions (e.g. `JNIEXPORT jint JNICALL Java_foo(...) { ... }`)
/// if `tree-sitter-c`/`cpp` placed the macro tokens in an `ERROR` node.
fn try_recover_cpp_error_func(
    err_node: Node,
    src: &str,
    mapper: &ByteToCharMap,
    cls_stack: &[String],
) -> Option<AstMethodSpanOut> {
    let mut w = err_node.walk();
    let children: Vec<Node> = err_node.children(&mut w).collect();
    // Pattern 1: ERROR contains a `function_declarator` followed by `compound_statement`
    let body_idx = children.iter().rposition(|c| c.kind() == "compound_statement")?;
    let body_node = children[body_idx];
    let (explicit_cls, meth_name) = if let Some(fd) = children[..body_idx]
        .iter()
        .rev()
        .find(|c| c.kind() == "function_declarator")
    {
        let (c, m, _) = extract_cpp_fn_declarator(*fd, src);
        (c, m)
    } else if let Some(pidx) = children[..body_idx]
        .iter()
        .rposition(|c| c.kind() == "parameter_list")
    {
        let name_n = children[..pidx].iter().rev().find(|c| {
            matches!(
                c.kind(),
                "identifier" | "qualified_identifier" | "field_identifier" | "destructor_name"
            )
        })?;
        extract_cpp_symbol_from_node(*name_n, src)
    } else {
        return None;
    };

    if meth_name.is_empty() || is_non_call_keyword(&meth_name) {
        return None;
    }
    let start_char = mapper.byte_to_char(err_node.start_byte());
    let end_char = mapper.byte_to_char(body_node.end_byte());
    let mut mask_spans = Vec::new();
    collect_mask_spans(err_node, start_char, mapper, &mut mask_spans);
    let class_name = explicit_cls.unwrap_or_else(|| cls_stack.join("::"));
    Some(AstMethodSpanOut {
        class_name,
        method_name: meth_name,
        start_char,
        end_char,
        start_line: err_node.start_position().row + 1,
        end_line: body_node.end_position().row + 1,
        annotations: Vec::new(),
        http_method: None,
        route: None,
        mask_spans,
    })
}

fn walk_cpp_spans(
    node: Node,
    src: &str,
    mapper: &ByteToCharMap,
    cls_stack: &mut Vec<String>,
    template_start: Option<(usize, usize)>, // (start_byte, start_line)
    out: &mut Vec<AstMethodSpanOut>,
) {
    match node.kind() {
        "template_declaration" => {
            let tstart = Some((node.start_byte(), node.start_position().row + 1));
            let mut w = node.walk();
            for ch in node.children(&mut w) {
                walk_cpp_spans(ch, src, mapper, cls_stack, tstart, out);
            }
            return;
        }
        "class_specifier" | "struct_specifier" => {
            // Only push class scope if it has a body (`field_declaration_list`)
            let has_body = node.child_by_field_name("body").is_some();
            let cname = if has_body {
                node.child_by_field_name("name")
                    .map(|n| short_class_name(ntext(src, n)))
                    .filter(|s| !s.is_empty())
            } else {
                None
            };
            if let Some(ref c) = cname {
                cls_stack.push(c.clone());
            }
            let mut w = node.walk();
            for ch in node.children(&mut w) {
                walk_cpp_spans(ch, src, mapper, cls_stack, None, out);
            }
            if cname.is_some() {
                cls_stack.pop();
            }
            return;
        }
        "function_definition" => {
            if let Some(decl) = node.child_by_field_name("declarator") {
                let (explicit_cls, meth_name, _) = extract_cpp_fn_declarator(decl, src);
                if !meth_name.is_empty() && !is_non_call_keyword(&meth_name) {
                    let (start_byte, start_line) = template_start
                        .unwrap_or((node.start_byte(), node.start_position().row + 1));
                    let start_char = mapper.byte_to_char(start_byte);
                    let end_char = mapper.byte_to_char(node.end_byte());
                    let end_line = node.end_position().row + 1;
                    let mut mask_spans = Vec::new();
                    collect_mask_spans(node, start_char, mapper, &mut mask_spans);
                    let class_name = explicit_cls.unwrap_or_else(|| cls_stack.join("::"));
                    out.push(AstMethodSpanOut {
                        class_name,
                        method_name: meth_name,
                        start_char,
                        end_char,
                        start_line,
                        end_line,
                        annotations: Vec::new(),
                        http_method: None,
                        route: None,
                        mask_spans,
                    });
                }
            }
            return;
        }
        "ERROR" => {
            if let Some(rec) = try_recover_cpp_error_func(node, src, mapper, cls_stack) {
                out.push(rec);
                return;
            }
            // Also check for `ERROR` immediately followed by `compound_statement` at parent level
        }
        _ => {}
    }

    let mut w = node.walk();
    let children: Vec<Node> = node.children(&mut w).collect();
    let mut i = 0;
    while i < children.len() {
        let ch = children[i];
        // Handle C/JNI macro pattern where tree-sitter puts `JNIEXPORT jint JNICALL Foo(...)` in ERROR
        // and the `{ ... }` body as the next sibling `compound_statement`!
        if ch.kind() == "ERROR"
            && i + 1 < children.len()
            && children[i + 1].kind() == "compound_statement"
        {
            let body_node = children[i + 1];
            let mut ew = ch.walk();
            let e_children: Vec<Node> = ch.children(&mut ew).collect();
            let recovered = if let Some(fd) = e_children
                .iter()
                .rev()
                .find(|c| c.kind() == "function_declarator")
            {
                let (c, m, _) = extract_cpp_fn_declarator(*fd, src);
                Some((c, m))
            } else if let Some(pidx) = e_children.iter().rposition(|c| c.kind() == "parameter_list")
            {
                e_children[..pidx]
                    .iter()
                    .rev()
                    .find(|c| {
                        matches!(
                            c.kind(),
                            "identifier" | "qualified_identifier" | "field_identifier"
                        )
                    })
                    .map(|n| extract_cpp_symbol_from_node(*n, src))
            } else {
                None
            };
            if let Some((explicit_cls, meth_name)) = recovered {
                if !meth_name.is_empty() && !is_non_call_keyword(&meth_name) {
                    let start_char = mapper.byte_to_char(ch.start_byte());
                    let end_char = mapper.byte_to_char(body_node.end_byte());
                    let mut mask_spans = Vec::new();
                    collect_mask_spans(body_node, start_char, mapper, &mut mask_spans);
                    let class_name = explicit_cls.unwrap_or_else(|| cls_stack.join("::"));
                    out.push(AstMethodSpanOut {
                        class_name,
                        method_name: meth_name,
                        start_char,
                        end_char,
                        start_line: ch.start_position().row + 1,
                        end_line: body_node.end_position().row + 1,
                        annotations: Vec::new(),
                        http_method: None,
                        route: None,
                        mask_spans,
                    });
                    i += 2;
                    continue;
                }
            }
        }
        walk_cpp_spans(ch, src, mapper, cls_stack, None, out);
        i += 1;
    }
}

fn try_extract_js_route(call_node: Node, src: &str) -> Option<(String, String)> {
    let fnode = call_node.child_by_field_name("function")?;
    if fnode.kind() != "member_expression" {
        return None;
    }
    let prop = fnode.child_by_field_name("property")?;
    let verb = ntext(src, prop).trim().to_ascii_lowercase();
    if !matches!(
        verb.as_str(),
        "get" | "post" | "put" | "delete" | "patch" | "all" | "use"
    ) {
        return None;
    }
    let args = call_node.child_by_field_name("arguments")?;
    let mut w = args.walk();
    let named: Vec<Node> = args.named_children(&mut w).collect();
    if named.len() < 2 {
        return None;
    }
    if !matches!(named[0].kind(), "string" | "template_string") {
        return None;
    }
    let has_handler = named[1..]
        .iter()
        .any(|n| matches!(n.kind(), "arrow_function" | "function_expression"));
    if !has_handler {
        return None;
    }
    let route_path = strip_quotes(ntext(src, named[0]));
    if route_path.is_empty() || route_path.contains('\n') || route_path.len() > 120 {
        return None;
    }
    Some((verb.to_ascii_uppercase(), route_path))
}

fn walk_js_spans(
    node: Node,
    src: &str,
    mapper: &ByteToCharMap,
    file_stem: &str,
    cls_stack: &mut Vec<String>,
    covered_ranges: &mut Vec<(usize, usize)>,
    out: &mut Vec<AstMethodSpanOut>,
) {
    let cls_name = || -> String {
        if cls_stack.is_empty() {
            file_stem.to_string()
        } else {
            cls_stack.join("$")
        }
    };

    match node.kind() {
        "class_declaration" | "class" => {
            let cname = node
                .child_by_field_name("name")
                .map(|n| ntext(src, n).trim().to_string())
                .filter(|s| !s.is_empty());
            if let Some(ref c) = cname {
                cls_stack.push(c.clone());
            }
            let mut w = node.walk();
            for ch in node.children(&mut w) {
                walk_js_spans(ch, src, mapper, file_stem, cls_stack, covered_ranges, out);
            }
            if cname.is_some() {
                cls_stack.pop();
            }
            return;
        }
        "call_expression" => {
            if let Some((verb, route_path)) = try_extract_js_route(node, src) {
                let start_char = mapper.byte_to_char(node.start_byte());
                let end_char = mapper.byte_to_char(node.end_byte());
                let mut mask_spans = Vec::new();
                collect_mask_spans(node, start_char, mapper, &mut mask_spans);
                covered_ranges.push((node.start_byte(), node.end_byte()));
                out.push(AstMethodSpanOut {
                    class_name: cls_name(),
                    method_name: format!("route_{verb}_{route_path}"),
                    start_char,
                    end_char,
                    start_line: node.start_position().row + 1,
                    end_line: node.end_position().row + 1,
                    annotations: Vec::new(),
                    http_method: Some(verb),
                    route: Some(route_path),
                    mask_spans,
                });
                return;
            }
        }
        "function_declaration" | "generator_function_declaration" => {
            if let Some(name_n) = node.child_by_field_name("name") {
                let name = ntext(src, name_n).trim().to_string();
                if !name.is_empty() {
                    let start_char = mapper.byte_to_char(node.start_byte());
                    let end_char = mapper.byte_to_char(node.end_byte());
                    let mut mask_spans = Vec::new();
                    collect_mask_spans(node, start_char, mapper, &mut mask_spans);
                    out.push(AstMethodSpanOut {
                        class_name: cls_name(),
                        method_name: name,
                        start_char,
                        end_char,
                        start_line: node.start_position().row + 1,
                        end_line: node.end_position().row + 1,
                        annotations: Vec::new(),
                        http_method: None,
                        route: None,
                        mask_spans,
                    });
                    return;
                }
            }
        }
        "method_definition" => {
            if let Some(name_n) = node.child_by_field_name("name") {
                let name = ntext(src, name_n).trim().to_string();
                if !name.is_empty() && name != "constructor" {
                    let start_char = mapper.byte_to_char(node.start_byte());
                    let end_char = mapper.byte_to_char(node.end_byte());
                    let mut mask_spans = Vec::new();
                    collect_mask_spans(node, start_char, mapper, &mut mask_spans);
                    out.push(AstMethodSpanOut {
                        class_name: cls_name(),
                        method_name: name,
                        start_char,
                        end_char,
                        start_line: node.start_position().row + 1,
                        end_line: node.end_position().row + 1,
                        annotations: Vec::new(),
                        http_method: None,
                        route: None,
                        mask_spans,
                    });
                    return;
                }
            }
        }
        "variable_declarator" => {
            if let (Some(name_n), Some(val_n)) = (
                node.child_by_field_name("name"),
                node.child_by_field_name("value"),
            ) {
                if matches!(val_n.kind(), "arrow_function" | "function_expression") {
                    let name = ntext(src, name_n).trim().to_string();
                    if !name.is_empty() {
                        let start_char = mapper.byte_to_char(node.start_byte());
                        let end_char = mapper.byte_to_char(node.end_byte());
                        let mut mask_spans = Vec::new();
                        collect_mask_spans(node, start_char, mapper, &mut mask_spans);
                        out.push(AstMethodSpanOut {
                            class_name: cls_name(),
                            method_name: name,
                            start_char,
                            end_char,
                            start_line: node.start_position().row + 1,
                            end_line: node.end_position().row + 1,
                            annotations: Vec::new(),
                            http_method: None,
                            route: None,
                            mask_spans,
                        });
                        return;
                    }
                }
            }
        }
        "assignment_expression" => {
            if let (Some(lhs), Some(rhs)) = (
                node.child_by_field_name("left"),
                node.child_by_field_name("right"),
            ) {
                if matches!(rhs.kind(), "arrow_function" | "function_expression") {
                    let name = if lhs.kind() == "member_expression" {
                        lhs.child_by_field_name("property")
                            .map(|n| ntext(src, n).trim().to_string())
                            .unwrap_or_default()
                    } else {
                        ntext(src, lhs).trim().to_string()
                    };
                    if !name.is_empty() {
                        let start_char = mapper.byte_to_char(node.start_byte());
                        let end_char = mapper.byte_to_char(node.end_byte());
                        let mut mask_spans = Vec::new();
                        collect_mask_spans(node, start_char, mapper, &mut mask_spans);
                        out.push(AstMethodSpanOut {
                            class_name: cls_name(),
                            method_name: name,
                            start_char,
                            end_char,
                            start_line: node.start_position().row + 1,
                            end_line: node.end_position().row + 1,
                            annotations: Vec::new(),
                            http_method: None,
                            route: None,
                            mask_spans,
                        });
                        return;
                    }
                }
            }
        }
        _ => {}
    }

    let mut w = node.walk();
    for ch in node.children(&mut w) {
        walk_js_spans(ch, src, mapper, file_stem, cls_stack, covered_ranges, out);
    }
}

fn walk_php_spans(
    node: Node,
    src: &str,
    mapper: &ByteToCharMap,
    file_stem: &str,
    cls_stack: &mut Vec<String>,
    out: &mut Vec<AstMethodSpanOut>,
) {
    match node.kind() {
        "class_declaration" | "trait_declaration" | "interface_declaration" => {
            let cname = node
                .child_by_field_name("name")
                .map(|n| ntext(src, n).trim().to_string())
                .filter(|s| !s.is_empty());
            if let Some(ref c) = cname {
                cls_stack.push(c.clone());
            }
            let mut w = node.walk();
            for ch in node.children(&mut w) {
                walk_php_spans(ch, src, mapper, file_stem, cls_stack, out);
            }
            if cname.is_some() {
                cls_stack.pop();
            }
            return;
        }
        "function_definition" | "method_declaration" => {
            if node.child_by_field_name("body").is_some() {
                if let Some(name_n) = node.child_by_field_name("name") {
                    let name = ntext(src, name_n).trim().to_string();
                    if !name.is_empty() {
                        let start_char = mapper.byte_to_char(node.start_byte());
                        let end_char = mapper.byte_to_char(node.end_byte());
                        let mut mask_spans = Vec::new();
                        collect_mask_spans(node, start_char, mapper, &mut mask_spans);
                        let cls_name = if cls_stack.is_empty() {
                            file_stem.to_string()
                        } else {
                            cls_stack.join("$")
                        };
                        out.push(AstMethodSpanOut {
                            class_name: cls_name,
                            method_name: name,
                            start_char,
                            end_char,
                            start_line: node.start_position().row + 1,
                            end_line: node.end_position().row + 1,
                            annotations: Vec::new(),
                            http_method: None,
                            route: None,
                            mask_spans,
                        });
                    }
                }
            }
            return;
        }
        _ => {}
    }
    let mut w = node.walk();
    for ch in node.children(&mut w) {
        walk_php_spans(ch, src, mapper, file_stem, cls_stack, out);
    }
}

// ============================================================================
// CAPABILITY B: Full AST Repo Indexing (Classes, Inheritance, Fields, Methods, Calls, Validators)
// ============================================================================

fn extract_class_parents_and_fields(
    cls_node: Node,
    src: &str,
    lang: AstLang,
    cname: &str,
) -> (Vec<String>, HashMap<String, String>) {
    let mut parents: Vec<String> = Vec::new();
    let mut fields: HashMap<String, String> = HashMap::new();
    let mut push_parent = |raw: &str| {
        let p = unwrap_type_name(raw);
        if !p.is_empty() && p != cname && !is_primitive_type(&p) && !parents.contains(&p) {
            parents.push(p);
        }
    };

    let mut w = cls_node.walk();
    for ch in cls_node.children(&mut w) {
        let k = ch.kind();
        // 1. Inheritance clauses across all 6 languages
        if matches!(
            k,
            "superclass"
                | "super_interfaces"
                | "extends_interfaces"
                | "base_class_clause"
                | "class_heritage"
                | "extends_clause"
                | "implements_clause"
                | "base_clause"
                | "class_interface_clause"
        ) {
            let mut stack = vec![ch];
            while let Some(sub) = stack.pop() {
                match sub.kind() {
                    "type_identifier"
                    | "generic_type"
                    | "scoped_type_identifier"
                    | "qualified_identifier"
                    | "template_type"
                    | "identifier"
                    | "name"
                    | "qualified_name" => {
                        let raw_t = ntext(src, sub);
                        push_parent(raw_t);
                        // Unwrap OpenHarmony / Android Binder CRTP templates:
                        // `IRemoteStub<IFoo>`, `IRemoteProxy<IFoo>`, `BnInterface<IFoo>`, `BpInterface<IFoo>`
                        if let (Some(lt), Some(gt)) = (raw_t.find('<'), raw_t.rfind('>')) {
                            if lt < gt {
                                let outer = short_class_name(&raw_t[..lt]);
                                if matches!(
                                    outer.as_str(),
                                    "IRemoteStub"
                                        | "IRemoteProxy"
                                        | "BnInterface"
                                        | "BpInterface"
                                        | "BrokerDelegator"
                                ) {
                                    push_parent(&raw_t[lt + 1..gt]);
                                }
                            }
                        }
                        continue; // don't descend into other template arguments as parent types
                    }
                    _ => {
                        let mut sw = sub.walk();
                        for sc in sub.children(&mut sw) {
                            stack.push(sc);
                        }
                    }
                }
            }
        }
        // 2. Member field declarations inside class body
        if matches!(
            k,
            "class_body"
                | "interface_body"
                | "enum_body"
                | "field_declaration_list"
                | "declaration_list"
                | "object_type"
        ) {
            let mut bw = ch.walk();
            for mem in ch.children(&mut bw) {
                match (lang, mem.kind()) {
                    (AstLang::Java, "field_declaration") => {
                        let ft = mem
                            .child_by_field_name("type")
                            .map(|n| unwrap_type_name(ntext(src, n)))
                            .unwrap_or_default();
                        if !ft.is_empty() && !is_primitive_type(&ft) {
                            let mut fw = mem.walk();
                            for fch in mem.named_children(&mut fw) {
                                if fch.kind() == "variable_declarator" {
                                    if let Some(vn) = fch.child_by_field_name("name") {
                                        let fnm = ntext(src, vn).trim();
                                        if !fnm.is_empty() && !is_primitive_type(fnm) {
                                            fields.insert(fnm.to_string(), ft.clone());
                                        }
                                    }
                                }
                            }
                        }
                    }
                    (AstLang::C | AstLang::Cpp, "field_declaration") => {
                        let ft = mem
                            .child_by_field_name("type")
                            .map(|n| unwrap_type_name(ntext(src, n)))
                            .unwrap_or_default();
                        if !ft.is_empty() && !is_primitive_type(&ft) {
                            let mut fw = mem.walk();
                            for fch in mem.named_children(&mut fw) {
                                if matches!(
                                    fch.kind(),
                                    "field_identifier"
                                        | "identifier"
                                        | "pointer_declarator"
                                        | "reference_declarator"
                                        | "array_declarator"
                                        | "init_declarator"
                                ) {
                                    let fnm = extract_cpp_var_name_from_declarator(fch, src);
                                    if !fnm.is_empty() && !is_primitive_type(&fnm) {
                                        fields.insert(fnm, ft.clone());
                                    }
                                }
                            }
                        }
                    }
                    (
                        AstLang::Js | AstLang::Ts | AstLang::Tsx,
                        "public_field_definition" | "field_definition" | "property_signature",
                    ) => {
                        let fnm = mem
                            .child_by_field_name("name")
                            .map(|n| ntext(src, n).trim().to_string())
                            .unwrap_or_default();
                        let ft = mem
                            .child_by_field_name("type")
                            .map(|n| unwrap_type_name(ntext(src, n).trim_start_matches(':')))
                            .unwrap_or_default();
                        if !fnm.is_empty() && !ft.is_empty() && !is_primitive_type(&ft) {
                            fields.insert(fnm, ft);
                        }
                    }
                    (AstLang::Php | AstLang::PhpOnly, "property_declaration") => {
                        let ft = mem
                            .child_by_field_name("type")
                            .map(|n| unwrap_type_name(ntext(src, n)))
                            .unwrap_or_default();
                        if !ft.is_empty() && !is_primitive_type(&ft) {
                            let mut fw = mem.walk();
                            for fch in mem.named_children(&mut fw) {
                                if fch.kind() == "property_element" {
                                    let mut pw = fch.walk();
                                    let vn_opt = fch
                                        .named_children(&mut pw)
                                        .find(|c| c.kind() == "variable_name");
                                    if let Some(vn) = vn_opt {
                                        let fnm = ntext(src, vn).trim().trim_start_matches('$');
                                        if !fnm.is_empty() && !is_primitive_type(fnm) {
                                            fields.insert(fnm.to_string(), ft.clone());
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
    }
    (parents, fields)
}

pub fn index_file_ast(
    norm_src: &str,
    rel_path: &str,
    lang: AstLang,
) -> Option<AstIndexedFile> {
    let tree = parse_tree(norm_src, lang)?;
    let line_offs = build_line_offsets(norm_src);
    let file_stem = Path::new(rel_path)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_string();

    let mut out = AstIndexedFile {
        class_parents: Vec::new(),
        class_fields: Vec::new(),
        methods: Vec::new(),
        glue_edges: Vec::new(),
        validators: Vec::new(),
    };
    let mut cls_stack: Vec<String> = Vec::new();
    let empty_ret: HashMap<String, String> = HashMap::new();

    walk_index_node(
        tree.root_node(),
        norm_src,
        rel_path,
        &file_stem,
        lang,
        &line_offs,
        &mut cls_stack,
        &empty_ret,
        &mut out,
    );
    Some(out)
}

#[allow(clippy::too_many_arguments)]
fn walk_index_node(
    node: Node,
    src: &str,
    rel_path: &str,
    file_stem: &str,
    lang: AstLang,
    line_offs: &[usize],
    cls_stack: &mut Vec<String>,
    empty_ret: &HashMap<String, String>,
    out: &mut AstIndexedFile,
) {
    let k = node.kind();

    // 1. Class / Struct / Interface / Trait declarations
    let is_cls_decl = match lang {
        AstLang::Java => matches!(
            k,
            "class_declaration" | "interface_declaration" | "enum_declaration" | "record_declaration"
        ),
        AstLang::C | AstLang::Cpp => {
            matches!(k, "class_specifier" | "struct_specifier")
                && node.child_by_field_name("body").is_some()
        }
        AstLang::Js | AstLang::Ts | AstLang::Tsx => {
            matches!(k, "class_declaration" | "interface_declaration")
        }
        AstLang::Php | AstLang::PhpOnly => {
            matches!(k, "class_declaration" | "interface_declaration" | "trait_declaration")
        }
    };

    if is_cls_decl {
        let cname = node
            .child_by_field_name("name")
            .map(|n| short_class_name(ntext(src, n)))
            .filter(|s| !s.is_empty() && !is_primitive_type(s));
        if let Some(ref c) = cname {
            let (parents, fields) = extract_class_parents_and_fields(node, src, lang, c);
            if !parents.is_empty() {
                out.class_parents.push((c.clone(), parents));
            }
            if !fields.is_empty() {
                out.class_fields.push((c.clone(), fields));
            }
            cls_stack.push(c.clone());
        }
        let mut w = node.walk();
        for ch in node.children(&mut w) {
            walk_index_node(ch, src, rel_path, file_stem, lang, line_offs, cls_stack, empty_ret, out);
        }
        if cname.is_some() {
            cls_stack.pop();
        }
        return;
    }

    // 2. Method / Function definitions
    let fn_extracted: Option<(String, String, String, Vec<(String, String)>, Node)> = match lang {
        AstLang::Java if matches!(k, "method_declaration" | "constructor_declaration") => {
            if node.child_by_field_name("body").is_some() {
                let mname = node
                    .child_by_field_name("name")
                    .map(|n| ntext(src, n).trim().to_string())
                    .unwrap_or_default();
                let mut rtype = node
                    .child_by_field_name("type")
                    .map(|n| unwrap_type_name(ntext(src, n)))
                    .unwrap_or_default();
                if is_primitive_type(&rtype) {
                    rtype.clear();
                }
                let params = extract_ast_params(node.child_by_field_name("parameters"), src, lang);
                let cls = cls_stack.last().cloned().unwrap_or_else(|| file_stem.to_string());
                Some((cls, mname, rtype, params, node))
            } else {
                None
            }
        }
        AstLang::C | AstLang::Cpp if k == "function_definition" => {
            if let Some(decl) = node.child_by_field_name("declarator") {
                let (explicit_cls, mname, pnode) = extract_cpp_fn_declarator(decl, src);
                let mut rtype = node
                    .child_by_field_name("type")
                    .map(|n| unwrap_type_name(ntext(src, n)))
                    .unwrap_or_default();
                if is_primitive_type(&rtype) {
                    rtype.clear();
                }
                let params = extract_ast_params(pnode, src, lang);
                let cls = explicit_cls
                    .map(|c| short_class_name(&c))
                    .filter(|s| !s.is_empty())
                    .or_else(|| cls_stack.last().cloned())
                    .unwrap_or_else(|| file_stem.to_string());
                Some((cls, mname, rtype, params, node))
            } else {
                None
            }
        }
        AstLang::Js | AstLang::Ts | AstLang::Tsx
            if matches!(k, "function_declaration" | "generator_function_declaration" | "method_definition") =>
        {
            let mname = node
                .child_by_field_name("name")
                .map(|n| ntext(src, n).trim().to_string())
                .unwrap_or_default();
            let mut rtype = node
                .child_by_field_name("return_type")
                .map(|n| unwrap_type_name(ntext(src, n).trim_start_matches(':')))
                .unwrap_or_default();
            if is_primitive_type(&rtype) {
                rtype.clear();
            }
            let params = extract_ast_params(node.child_by_field_name("parameters"), src, lang);
            let cls = cls_stack.last().cloned().unwrap_or_else(|| file_stem.to_string());
            Some((cls, mname, rtype, params, node))
        }
        AstLang::Js | AstLang::Ts | AstLang::Tsx if k == "variable_declarator" => {
            if let (Some(nn), Some(vn)) = (
                node.child_by_field_name("name"),
                node.child_by_field_name("value"),
            ) {
                if matches!(vn.kind(), "arrow_function" | "function_expression") {
                    let mname = ntext(src, nn).trim().to_string();
                    let mut rtype = vn
                        .child_by_field_name("return_type")
                        .map(|n| unwrap_type_name(ntext(src, n).trim_start_matches(':')))
                        .unwrap_or_default();
                    if is_primitive_type(&rtype) {
                        rtype.clear();
                    }
                    let params =
                        extract_ast_params(vn.child_by_field_name("parameters"), src, lang);
                    let cls = cls_stack.last().cloned().unwrap_or_else(|| file_stem.to_string());
                    Some((cls, mname, rtype, params, vn))
                } else {
                    None
                }
            } else {
                None
            }
        }
        AstLang::Php | AstLang::PhpOnly
            if matches!(k, "function_definition" | "method_declaration") =>
        {
            if node.child_by_field_name("body").is_some() {
                let mname = node
                    .child_by_field_name("name")
                    .map(|n| ntext(src, n).trim().to_string())
                    .unwrap_or_default();
                let mut rtype = node
                    .child_by_field_name("return_type")
                    .map(|n| unwrap_type_name(ntext(src, n).trim_start_matches(':')))
                    .unwrap_or_default();
                if is_primitive_type(&rtype) {
                    rtype.clear();
                }
                let params = extract_ast_params(node.child_by_field_name("parameters"), src, lang);
                let cls = cls_stack.last().cloned().unwrap_or_else(|| file_stem.to_string());
                Some((cls, mname, rtype, params, node))
            } else {
                None
            }
        }
        _ => None,
    };

    if let Some((enclosing_cls, mname, ret_type, params, fn_node)) = fn_extracted {
        if !mname.is_empty() && !is_non_call_keyword(&mname) && !is_primitive_type(&mname) {
            let s_line = fn_node.start_position().row + 1;
            let e_line = fn_node.end_position().row + 1;
            let raw_body = ntext(src, fn_node);
            let mut body_end = raw_body.len().min(6_000);
            while body_end > 0 && !raw_body.is_char_boundary(body_end) {
                body_end -= 1;
            }
            let body = raw_body[..body_end].to_string();

            // Validator discovery (CEGAR Channel C)
            if validator_name_re().is_match(&mname) {
                let mut ve_end = raw_body.len().min(900);
                while ve_end > 0 && !raw_body.is_char_boundary(ve_end) {
                    ve_end -= 1;
                }
                if validator_evidence_re().is_match(&raw_body[..ve_end]) {
                    out.validators.push(mname.clone());
                }
            }

            // True AST call extraction inside this method body
            let calls = extract_ast_calls(fn_node, src, lang, line_offs);
            if !is_call_ignore(&mname) && mname.len() >= 4 {
                let mut called: HashSet<String> = HashSet::new();
                for c in &calls {
                    if c.method_name != mname
                        && c.method_name.len() >= 4
                        && !is_call_ignore(&c.method_name)
                    {
                        called.insert(c.method_name.clone());
                    }
                }
                if !called.is_empty() {
                    out.glue_edges
                        .push((mname.clone(), called.into_iter().collect()));
                }
            }

            // Base local variables from AST (params + typed decls + `new` exprs; factory return types resolved in Stage 3)
            let mut factory_assigns: Vec<(String, String)> = Vec::new();
            let local_vars = extract_ast_local_vars(
                fn_node,
                src,
                lang,
                &enclosing_cls,
                &params,
                empty_ret,
                Some(&mut factory_assigns),
            );

            let sym = if !enclosing_cls.is_empty() {
                format!("{enclosing_cls}::{mname}")
            } else {
                mname.clone()
            };
            out.methods.push(AstMethodIndexed {
                meta: MethodOut {
                    symbol: sym,
                    class_name: enclosing_cls,
                    method_name: mname,
                    file_path: rel_path.to_string(),
                    start_line: s_line,
                    end_line: e_line,
                    return_type: ret_type,
                    params,
                },
                local_vars,
                factory_assigns,
                calls,
                body,
            });
        }
        // In Java/JS, recurse inside method bodies only for nested/anonymous classes
        if matches!(lang, AstLang::Java) {
            let mut w = node.walk();
            for ch in node.children(&mut w) {
                walk_index_node(ch, src, rel_path, file_stem, lang, line_offs, cls_stack, empty_ret, out);
            }
        }
        return;
    }

    let mut w = node.walk();
    for ch in node.children(&mut w) {
        walk_index_node(ch, src, rel_path, file_stem, lang, line_offs, cls_stack, empty_ret, out);
    }
}

// ============================================================================
// CAPABILITY C: AST Parsing for Standalone Method Snippets (Typed Calls)
// ============================================================================

/// Parse a standalone method/function snippet (wrapping Java/PHP/JS class methods if needed)
/// and extract exact AST `(local_vars, calls)`.
pub fn extract_snippet_typed_info_ast(
    snippet: &str,
    lang_tag: &str,
    enclosing_class: &str,
    method_return_types: &HashMap<String, String>,
) -> Option<(HashMap<String, String>, Vec<AstCallSite>)> {
    let lang = AstLang::from_lang_tag(lang_tag, snippet)?;
    let (wrapped, parse_lang): (String, AstLang) = match lang {
        AstLang::Java => (format!("class _H {{\n{snippet}\n}}"), AstLang::Java),
        AstLang::Php | AstLang::PhpOnly => {
            if snippet.contains("<?") {
                (snippet.to_string(), AstLang::Php)
            } else if snippet.trim_start().starts_with("function ") {
                (snippet.to_string(), AstLang::PhpOnly)
            } else {
                (format!("class _H {{\n{snippet}\n}}"), AstLang::PhpOnly)
            }
        }
        AstLang::Js | AstLang::Ts | AstLang::Tsx => {
            // Try direct parse first; if error (e.g. standalone class method `async handle(req) {}`), wrap in class
            if let Some(t) = parse_tree(snippet, lang) {
                if !t.root_node().has_error() {
                    let line_offs = build_line_offsets(snippet);
                    let params = find_first_method_params(t.root_node(), snippet, lang);
                    let lvars = extract_ast_local_vars(
                        t.root_node(),
                        snippet,
                        lang,
                        enclosing_class,
                        &params,
                        method_return_types,
                        None,
                    );
                    let calls = extract_ast_calls(t.root_node(), snippet, lang, &line_offs);
                    return Some((lvars, calls));
                }
            }
            (format!("class _H {{\n{snippet}\n}}"), lang)
        }
        AstLang::C | AstLang::Cpp => (snippet.to_string(), lang),
    };

    let tree = parse_tree(&wrapped, parse_lang)?;
    let line_offs = build_line_offsets(&wrapped);
    let params = find_first_method_params(tree.root_node(), &wrapped, parse_lang);
    let lvars = extract_ast_local_vars(
        tree.root_node(),
        &wrapped,
        parse_lang,
        enclosing_class,
        &params,
        method_return_types,
        None,
    );
    let calls = extract_ast_calls(tree.root_node(), &wrapped, parse_lang, &line_offs);
    Some((lvars, calls))
}

fn find_first_method_params(root: Node, src: &str, lang: AstLang) -> Vec<(String, String)> {
    let mut stack = vec![root];
    while let Some(cur) = stack.pop() {
        match cur.kind() {
            "method_declaration"
            | "constructor_declaration"
            | "function_declaration"
            | "method_definition"
            | "arrow_function"
            | "function_expression" => {
                if let Some(p) = cur.child_by_field_name("parameters") {
                    return extract_ast_params(Some(p), src, lang);
                }
            }
            "function_definition" => {
                if matches!(lang, AstLang::C | AstLang::Cpp) {
                    if let Some(decl) = cur.child_by_field_name("declarator") {
                        let (_, _, pnode) = extract_cpp_fn_declarator(decl, src);
                        return extract_ast_params(pnode, src, lang);
                    }
                } else if let Some(p) = cur.child_by_field_name("parameters") {
                    return extract_ast_params(Some(p), src, lang);
                }
            }
            _ => {}
        }
        let mut w = cur.walk();
        let chs: Vec<Node> = cur.children(&mut w).collect();
        for ch in chs.into_iter().rev() {
            stack.push(ch);
        }
    }
    Vec::new()
}

// ============================================================================
// CAPABILITY D: True AST Call-Site Scanner (CEGAR + Constant-Caller Disproof)
// ============================================================================

pub fn scan_file_callsites_ast(
    norm_src: &str,
    lang: AstLang,
    cegar_set: &HashSet<String>,
    const_set: &HashSet<String>,
) -> Option<Vec<(AstCallSite, String, String)>> {
    let tree = parse_tree(norm_src, lang)?;
    let line_offs = build_line_offsets(norm_src);
    let lines: Vec<&str> = norm_src.lines().collect();
    let calls = extract_ast_calls(tree.root_node(), norm_src, lang, &line_offs);

    let mut matched = Vec::new();
    for call in calls {
        if !cegar_set.contains(&call.method_name) && !const_set.contains(&call.method_name) {
            continue;
        }
        let idx = call.line.saturating_sub(1);
        let prefix = if cegar_set.contains(&call.method_name) && idx < lines.len() {
            let win_start = idx.saturating_sub(15);
            let line_start_byte = line_offs.get(idx).copied().unwrap_or(0);
            let col_byte = call.start_byte.saturating_sub(line_start_byte);
            let before = if col_byte <= lines[idx].len() && lines[idx].is_char_boundary(col_byte) {
                &lines[idx][..col_byte]
            } else {
                ""
            };
            let mut pref = lines[win_start..idx].join("\n");
            pref.push('\n');
            pref.push_str(before);
            if let Some(lb) = pref.rfind("\n}") {
                pref = pref[lb + 2..].to_string();
            }
            pref
        } else {
            String::new()
        };
        let scope_qual = if call.op == "::" {
            call.receiver.clone()
        } else {
            String::new()
        };
        matched.push((call, prefix, scope_qual));
    }
    Some(matched)
}

// ============================================================================
// Unit Tests for True Tree-Sitter AST Engine
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cpp_raw_string_and_comment_not_parsed_as_func() {
        let code = r#"
/*
void FakeCommentedFunc(const char *p) {
    system(p);
}
*/
const char *kDoc = R"(
void FakeRawStringFunc(const char *p) {
    system(p);
}
)";

template <typename T>
std::map<std::string, std::vector<T>>
BundleMgr::ExtractArchive(const std::string &path) {
    // system("commented_call");
    open(path.c_str(), 0);
    return {};
}
"#;
        let spans = extract_file_method_spans(code, "bundle_mgr.cpp", AstLang::Cpp).unwrap();
        assert_eq!(spans.len(), 1, "Only real function should be extracted: {:?}", spans);
        assert_eq!(spans[0].class_name, "BundleMgr");
        assert_eq!(spans[0].method_name, "ExtractArchive");
        assert!(!spans[0].mask_spans.is_empty(), "Comment inside method should be masked");
    }

    #[test]
    fn test_c_jni_macro_recovery() {
        let code = r#"#include <jni.h>
JNIEXPORT jint JNICALL Java_com_demo_app_NativeLib_runCmd(JNIEnv *env, jobject thiz, jstring cmd) {
    const char *raw = (*env)->GetStringUTFChars(env, cmd, 0);
    return system(raw);
}
"#;
        let spans = extract_file_method_spans(code, "jni_bridge.c", AstLang::C).unwrap();
        assert_eq!(spans.len(), 1, "JNI function should be extracted: {:?}", spans);
        assert_eq!(spans[0].method_name, "Java_com_demo_app_NativeLib_runCmd");
    }

    #[test]
    fn test_java_inner_anonymous_and_annotations() {
        let code = r#"package com.demo.app;
public class MainActivity {
    @SuppressWarnings({"unchecked", "rawtypes"})
    @GetMapping("/open")
    public void onCreate(Bundle b) {
        wv.setWebViewClient(new android.webkit.WebViewClient() {
            @Override
            public void onReceivedSslError(WebView v, SslErrorHandler h, SslError e) {
                h.proceed();
            }
        });
    }
    private final Runnable task = () -> {
        Runtime.getRuntime().exec("id");
    };
}
"#;
        let spans = extract_file_method_spans(code, "MainActivity.java", AstLang::Java).unwrap();
        let names: Vec<(String, String)> = spans
            .iter()
            .map(|s| (s.class_name.clone(), s.method_name.clone()))
            .collect();
        assert!(
            names.contains(&("MainActivity".to_string(), "onCreate".to_string())),
            "Missing onCreate: {:?}",
            names
        );
        assert!(
            names.contains(&(
                "MainActivity$WebViewClient".to_string(),
                "onReceivedSslError".to_string()
            )),
            "Missing anonymous WebViewClient method: {:?}",
            names
        );
        assert!(
            names.contains(&("MainActivity".to_string(), "task$lambda".to_string())),
            "Missing field lambda: {:?}",
            names
        );
        let oc = spans.iter().find(|s| s.method_name == "onCreate").unwrap();
        assert!(oc.annotations.contains(&"GetMapping".to_string()));
        assert!(oc.route.is_some());
    }

    #[test]
    fn test_ast_callsites_ignore_comments_strings_and_declarations() {
        let code = r#"
public class Demo {
    public void targetMethod(String x) {
        // targetMethod(userInput);
        String msg = "targetMethod(untrusted)";
    }
    public void caller(String userUrl) {
        targetMethod("https://const.example.com");
        targetMethod(userUrl);
    }
}
"#;
        let mut cegar = HashSet::new();
        cegar.insert("targetMethod".to_string());
        let mut kset = HashSet::new();
        kset.insert("targetMethod".to_string());

        let hits = scan_file_callsites_ast(code, AstLang::Java, &cegar, &kset).unwrap();
        assert_eq!(hits.len(), 2, "Expected exactly 2 real calls, got {:?}", hits.len());
        assert!(hits[0].0.all_args_const, "First call with string literal must be const");
        assert!(!hits[1].0.all_args_const, "Second call with var must be non-const");
    }

    #[test]
    fn test_js_express_and_php_ast() {
        let js = r#"
router.post("/preview", async (req, res) => {
    const content = fs.readFileSync(req.body.file, "utf8");
    res.send(content);
});
const runDiag = (cmd) => { return execSync(cmd); };
"#;
        let jspans = extract_file_method_spans(js, "preview.js", AstLang::Js).unwrap();
        let jnames: Vec<&str> = jspans.iter().map(|s| s.method_name.as_str()).collect();
        assert!(jnames.contains(&"route_POST_/preview"), "{:?}", jnames);
        assert!(jnames.contains(&"runDiag"), "{:?}", jnames);

        let php = r#"<?php
class ReportController extends BaseController {
    private DbClient $db;
    public function loadProfile($rawData) {
        return $this->db->query($rawData);
    }
}
"#;
        let pspans = extract_file_method_spans(php, "ReportController.php", AstLang::Php).unwrap();
        assert_eq!(pspans.len(), 1);
        assert_eq!(pspans[0].class_name, "ReportController");
        assert_eq!(pspans[0].method_name, "loadProfile");

        let idx = index_file_ast(php, "ReportController.php", AstLang::Php).unwrap();
        assert_eq!(idx.class_parents[0], ("ReportController".to_string(), vec!["BaseController".to_string()]));
        assert_eq!(idx.class_fields[0].1.get("db").map(String::as_str), Some("DbClient"));
        assert_eq!(idx.methods[0].calls[0].method_name, "query");
        assert_eq!(idx.methods[0].calls[0].receiver, "db");
    }

    #[test]
    fn test_cpp_crtp_ipc_inheritance_and_snippet_typed_calls() {
        let hdr = r#"
class IStorageMgr {
public:
    virtual int32_t ExtractArchive(const std::string &path) = 0;
};
class StorageMgrHost : public IRemoteStub<IStorageMgr> {
private:
    sptr<IStorageMgr> storageMgr_;
};
"#;
        let idx = index_file_ast(hdr, "storage.h", AstLang::Cpp).unwrap();
        let host_parents = idx
            .class_parents
            .iter()
            .find(|(c, _)| c == "StorageMgrHost")
            .map(|(_, ps)| ps.clone())
            .unwrap_or_default();
        assert!(host_parents.contains(&"IStorageMgr".to_string()), "{:?}", host_parents);
        let flds = idx
            .class_fields
            .iter()
            .find(|(c, _)| c == "StorageMgrHost")
            .map(|(_, fm)| fm.clone())
            .unwrap_or_default();
        assert_eq!(flds.get("storageMgr_").map(String::as_str), Some("IStorageMgr"));

        let java_snip = r#"
public void handle(Intent it) {
    Helper h = new Helper();
    // h.commentedCall();
    h.realTarget(it.getDataString());
}
"#;
        let empty = HashMap::new();
        let (lvars, calls) =
            extract_snippet_typed_info_ast(java_snip, "java", "MainActivity", &empty).unwrap();
        assert_eq!(lvars.get("h").map(String::as_str), Some("Helper"));
        let cnames: Vec<&str> = calls.iter().map(|c| c.method_name.as_str()).collect();
        assert!(cnames.contains(&"realTarget"), "{:?}", cnames);
        assert!(!cnames.contains(&"commentedCall"), "{:?}", cnames);
    }
}
