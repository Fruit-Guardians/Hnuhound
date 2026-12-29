//! Intra-procedural CFG + SSA construction, Phi join, guard/bound extraction, AST block lowering & closure spawning.

use crate::ast_engine::{parse_tree, AstLang};
use regex::Regex;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::OnceLock;
use tree_sitter::Node;

use super::domain::*;
use super::file_lowering::clean_java_type_ref;
use super::lexer_patterns::*;

// ============================================================================
// 6. Intra-Procedural CFG + SSA Builder
// ============================================================================

pub(super) struct SsaBuilder<'a> {
    pub(super) src: &'a str,
    pub(super) class_name: &'a str,
    pub(super) is_java: bool,
    pub(super) blocks: Vec<BasicBlock>,
    pub(super) next_val: ValueId,
    pub(super) num_phis: usize,
    pub(super) local_var_types: HashMap<String, String>,
    pub(super) class_fields: HashMap<String, String>,
    pub(super) fn_seed: usize,
    pub(super) pkg_name: String,
    pub(super) short_cls_name: String,
    pub(super) file_rel_path: String,
    pub(super) file_imports: HashMap<String, String>,
    pub(super) enclosing_parent_info: Option<(String, String, usize, usize)>,
    pub(super) spawned_closures: Vec<LoweredFunction>,
    pub(super) param_idx_map: HashMap<String, usize>,
    pub(super) ptr_targets: HashMap<String, BTreeSet<String>>,
    pub(super) fixed_buf_caps: HashMap<String, u64>,
    pub(super) local_constructed_vars: HashSet<String>,
    pub(super) known_const_lits: HashMap<String, String>,
    pub(super) alloc_formula_by_val: HashMap<ValueId, (ValueId, u64, i64, bool)>,
    pub(super) ever_held_nonconst: HashSet<String>,
    pub(super) reassigned_to_const: BTreeSet<String>,
    pub(super) returned_guard_checks: Vec<(ValueId, GuardMask)>,
    pub(super) derived_from_vars: HashMap<String, BTreeSet<String>>,
    pub(super) canonical_path_vars: HashSet<String>,
    pub(super) checked_non_abs_vars: HashSet<String>,
    pub(super) normal_exit_param_vids: Vec<(Option<bool>, Vec<(usize, ValueId)>)>,
    pub(super) positive_return_vals: Vec<ValueId>,
    pub(super) has_throw_exit: bool,
    pub(super) has_sdk_version_branch: bool,
    pub(super) jni_class_by_val: HashMap<ValueId, String>,
    pub(super) jni_mid_by_val: HashMap<ValueId, (String, String)>,
    // Maps SSA ValueId -> true if definitely a constant literal
    pub(super) is_const_val: Vec<bool>,
}


impl<'a> SsaBuilder<'a> {
    pub(super) fn new(src: &'a str, class_name: &'a str, is_java: bool) -> Self {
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
            has_sdk_version_branch: false,
            jni_class_by_val: HashMap::new(),
            jni_mid_by_val: HashMap::new(),
            is_const_val: Vec::new(),
        }
    }

    pub(super) fn infer_receiver_type_hint(&self, raw_recv: &str, depth: usize) -> String {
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

    pub(super) fn spawn_lambda_closure(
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
        let child_sdk_br = child_b.has_sdk_version_branch;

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
            has_sdk_version_branch: child_sdk_br,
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

    pub(super) fn snapshot_param_env(&self, env: &HashMap<String, ValueId>) -> Vec<(usize, ValueId)> {
        let mut out = Vec::with_capacity(self.param_idx_map.len());
        for (pname, &pidx) in &self.param_idx_map {
            if let Some(&vid) = env.get(pname) {
                out.push((pidx, vid));
            }
        }
        out.sort_by_key(|&(pidx, _)| pidx);
        out
    }

    pub(super) fn alloc_val(&mut self, is_const: bool) -> ValueId {
        let id = self.next_val;
        self.next_val += 1;
        self.is_const_val.push(is_const);
        id
    }

    pub(super) fn new_block(&mut self) -> BlockId {
        let id = self.blocks.len();
        self.blocks.push(BasicBlock::new(id));
        id
    }

    pub(super) fn add_edge(&mut self, from: BlockId, to: BlockId) {
        if !self.blocks[to].preds.contains(&from) {
            self.blocks[to].preds.push(from);
        }
    }

    pub(super) fn bind_var(&mut self, env: &mut HashMap<String, ValueId>, var: &str, vid: ValueId) {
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

    pub(super) fn join_envs(
        &mut self,
        join_bb: BlockId,
        pred_a: BlockId,
        env_a: &HashMap<String, ValueId>,
        pred_b: BlockId,
        env_b: &HashMap<String, ValueId>,
    ) -> HashMap<String, ValueId> {
        self.join_envs_ext(join_bb, pred_a, env_a, pred_b, env_b, false)
    }

    pub(super) fn join_envs_ext(
        &mut self,
        join_bb: BlockId,
        pred_a: BlockId,
        env_a: &HashMap<String, ValueId>,
        pred_b: BlockId,
        env_b: &HashMap<String, ValueId>,
        is_sdk_branch: bool,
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
                        is_sdk_branch,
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
    pub(super) fn extract_cond_guards(&self, cond_txt: &str, env: &HashMap<String, ValueId>) -> Vec<(String, GuardMask, GuardMask)> {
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

    pub(super) fn extract_numeric_bounds(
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

    pub(super) fn extract_single_numeric_bound(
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

    pub(super) fn extract_branch_atom(&self, cond_txt: &str) -> Option<PathAtom> {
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

    pub(super) fn parse_alloc_size_formula(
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
    pub(super) fn lower_ast_block(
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

    pub(super) fn lower_ast_stmt(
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
                let is_sdk_if = is_sdk_version_condition(cond_txt);
                if is_sdk_if {
                    self.has_sdk_version_branch = true;
                }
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
                        let merged = self.join_envs_ext(join_bb, tb, &tenv, eb, &eenv, is_sdk_if);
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

    pub(super) fn find_call_arg_vars_in_cond(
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

}
