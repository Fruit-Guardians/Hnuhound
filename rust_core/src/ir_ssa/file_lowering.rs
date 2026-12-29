//! Per-file AST and Kotlin/decompiler fallback lowering into Micro-IR / CFG-SSA functions.

use crate::ast_engine::{normalize_newlines, parse_tree, AstLang};
use crate::strip_comments_preserve_lines;
use regex::Regex;
use std::collections::HashMap;
use std::path::Path;
use std::sync::OnceLock;
use tree_sitter::Node;

use super::domain::*;
use super::lexer_patterns::*;
use super::ssa_builder_cfg::SsaBuilder;

// ============================================================================
// 8. Per-File AST / Fallback Function Lowering (`Java`, `Kotlin`, `C/C++/IDA`)
// ============================================================================

#[derive(Clone, Debug, Default)]
pub(super) struct JavaTypeDecl {
    pub(super) fqcn: String,
    pub(super) short_name: String,
    pub(super) package_name: String,
    pub(super) is_interface_or_abstract: bool,
    pub(super) raw_supertypes: Vec<String>,
    pub(super) imports: HashMap<String, String>,
    pub(super) fields: HashMap<String, (String, Vec<String>)>, // field_name -> (declared_type, concrete_init_types)
}

#[derive(Default)]
pub(super) struct PerFileIrExtract {
    pub(super) functions: Vec<LoweredFunction>,
    pub(super) type_decls: Vec<JavaTypeDecl>,
    pub(super) rta_raw_instantiations: Vec<(String, HashMap<String, String>, String)>, // (raw_type, imports, pkg)
    pub(super) native_decls: Vec<(String, String, String, String)>, // (fqcn, short_cls, method_name, rel_path)
    pub(super) native_param_types: Vec<(String, String, Vec<String>)>, // (short_cls, method_name, param_types)
    pub(super) string_consts: Vec<(String, String, String)>, // (short_cls, const_name, literal_val)
    pub(super) reg_natives: Vec<(String, String, String, String, usize)>, // (jni_class_slash, java_method, c_func, rel_path, line)
}

pub(super) fn clean_java_type_ref(raw: &str) -> String {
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

pub(super) fn extract_init_concrete_types(init_txt: &str) -> Vec<String> {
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

pub(super) fn compute_is_disabled_noop_stub(short_cls: &str, blocks: &[BasicBlock], has_throw_exit: bool) -> bool {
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

pub(super) fn collect_supertypes_from_ast_node(node: Node, src: &str, out: &mut Vec<String>) {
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

pub(super) fn parse_params_with_types(raw_params: &str, is_kt: bool) -> (Vec<String>, Vec<String>) {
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

pub(super) fn extract_file_ir(rel_path: &str, raw_text: &str) -> PerFileIrExtract {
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

pub(super) fn extract_java_class_body_fields(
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
pub(super) fn collect_ast_functions_recursive(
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

pub(super) fn extract_c_declarator_name_and_params<'a>(src: &'a str, decl: Node<'a>) -> Option<(String, String)> {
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
pub(super) fn lower_single_ast_function(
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
            has_sdk_version_branch: builder.has_sdk_version_branch,
            declared_return_type,
            is_disabled_noop_stub: is_noop_stub,
            enclosing_parent: None,
        },
        spawned,
    ))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn lower_kotlin_or_fallback_file(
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
                let needs_cont = |cur_s: &str, next_s: &str, pd: i32| -> bool {
                    if pd > 0 {
                        return true;
                    }
                    let ct = cur_s.trim_end();
                    let trailing_assign = ct.ends_with('=')
                        && !ct.ends_with("==")
                        && !ct.ends_with("!=")
                        && !ct.ends_with("<=")
                        && !ct.ends_with(">=");
                    trailing_assign
                        || ct.ends_with('|')
                        || ct.ends_with(" or")
                        || ct.ends_with('+')
                        || next_s.starts_with('.')
                };
                let mut pdepth = count_p(&acc);
                let mut joined_cnt = 0usize;
                while idx_l + 1 < raw_vec.len() && joined_cnt < 16 {
                    let nxt = raw_vec[idx_l + 1].trim();
                    if nxt == "{" || nxt == "}" || !needs_cont(&acc, nxt, pdepth) {
                        break;
                    }
                    idx_l += 1;
                    joined_cnt += 1;
                    if !nxt.is_empty() {
                        if nxt.starts_with('.') {
                            acc.push_str(nxt);
                        } else {
                            acc.push(' ');
                            acc.push_str(nxt);
                        }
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
                if is_sdk_version_condition(trimmed) {
                    builder.has_sdk_version_branch = true;
                }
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
                let after_ret_bb = builder.new_block();
                builder.add_edge(0, after_ret_bb);
                cur_bb = after_ret_bb;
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
            has_sdk_version_branch: builder.has_sdk_version_branch,
            declared_return_type: decl_ret_ty,
            is_disabled_noop_stub: is_noop_stub_kt,
            enclosing_parent: None,
        });
        out.extend(builder.spawned_closures);
    }
}

