//! Linear statement, Java/Kotlin/C/C++/IDA expression, JNI vtable/NDK bridge, and direct-sink SSA lowering.

use regex::Regex;
use std::collections::{BTreeSet, HashMap};
use std::sync::OnceLock;

use super::domain::*;
use super::lexer_patterns::*;
use super::ssa_builder_cfg::SsaBuilder;

impl<'a> SsaBuilder<'a> {
    /// Lower a single linear statement (`Type x = rhs;`, `x = rhs;`, `*(_QWORD *)(a1 + 24) = rhs;`, `this.f = rhs;`, `sb.append(x);`, or bare call).
    pub(super) fn lower_linear_statement_text(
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
    pub(super) fn lower_expr_text(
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
            } else if let Some(fbits) = parse_single_flag_atom(expr, false) {
                self.blocks[bb].insts.push(IrInst::ConstFlag { dst: v, bits: fbits });
            } else {
                self.blocks[bb].insts.push(IrInst::Const { dst: v });
            }
            return v;
        }

        if self.is_java {
            if let Some(fbits) = parse_single_flag_atom(expr, false) {
                if !env.contains_key(expr) {
                    let v = self.alloc_val(true);
                    self.blocks[bb].insts.push(IrInst::ConstFlag { dst: v, bits: fbits });
                    return v;
                }
            }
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
            let is_sdk_t = is_sdk_version_condition(c_part);
            if is_sdk_t {
                self.has_sdk_version_branch = true;
            }
            let dst = self.alloc_val(self.is_const_val[tv] && self.is_const_val[fv]);
            if is_sdk_t {
                self.blocks[bb].insts.push(IrInst::FlagSdkJoin { dst, tv, fv });
            } else {
                self.blocks[bb].insts.push(IrInst::Copy {
                    dst,
                    srcs: vec![tv, fv],
                    add_guard: GUARD_NONE,
                });
            }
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

        // 3b. Top-level bitwise flag operations (`a | b`, Kotlin `a or b`, `a & ~b`, `a & b`)
        if let Some((b_lhs, b_op, b_rhs)) = split_top_level_bitwise_op(expr) {
            let lv = self.lower_expr_text(b_lhs, bb, env, line);
            let rv = self.lower_expr_text(b_rhs, bb, env, line);
            let dst = self.alloc_val(self.is_const_val[lv] && self.is_const_val[rv]);
            self.blocks[bb].insts.push(IrInst::FlagBitOp {
                dst,
                lhs: lv,
                rhs: rv,
                op: b_op,
            });
            return dst;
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

            // Kotlin constructor `Intent(...)` (without `new` keyword)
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

            // Incoming Activity `getIntent()` handle
            if self.is_java && callee_name == "getIntent" && arg_vids.is_empty() {
                let dst = self.alloc_val(false);
                self.blocks[bb].insts.push(IrInst::IncomingIntent { dst });
                return dst;
            }

            // `PendingIntent.getActivity/getBroadcast/getService/getForegroundService` & `PendingIntentCompat.*`
            if self.is_java
                && matches!(
                    callee_name.as_str(),
                    "getActivity" | "getActivities" | "getBroadcast" | "getService" | "getForegroundService"
                )
                && recv_opt
                    .as_deref()
                    .map(|r| {
                        let rs = r.trim().rsplit('.').next().unwrap_or(r.trim());
                        rs == "PendingIntent" || rs == "PendingIntentCompat"
                    })
                    .unwrap_or(false)
                && arg_vids.len() >= 4
            {
                let is_compat = recv_opt
                    .as_deref()
                    .map(|r| r.trim().ends_with("PendingIntentCompat"))
                    .unwrap_or(false);
                let compat_mutable = if is_compat && arg_strs.len() >= 5 {
                    let mut_arg = arg_strs.last().map(|s| s.trim()).unwrap_or("");
                    if mut_arg == "false" {
                        Some(false)
                    } else if mut_arg == "true" {
                        Some(true)
                    } else {
                        None
                    }
                } else {
                    None
                };
                let dst = self.alloc_val(false);
                self.blocks[bb].insts.push(IrInst::PendingIntentCheck {
                    dst,
                    intent_val: arg_vids[2],
                    flags_val: arg_vids[3],
                    compat_mutable,
                    api_name: format!(
                        "{}.{}",
                        recv_opt.as_deref().unwrap_or("PendingIntent").trim().rsplit('.').next().unwrap_or("PendingIntent"),
                        callee_name
                    ),
                    line,
                });
                return dst;
            }

            if self.is_java
                && recv_vid.is_some()
                && matches!(
                    callee_name.as_str(),
                    "setClass" | "setClassName" | "setComponent" | "setPackage" | "addFlags" | "setFlags" | "removeFlags" | "setType" | "setClipData"
                )
            {
                let r_v = recv_vid.unwrap();
                let set_locked = match callee_name.as_str() {
                    "setClass" => Some(arg_strs.get(1).map(|s| s.trim().ends_with(".class") || s.trim().ends_with("::class.java")).unwrap_or(false)),
                    "setClassName" => Some(arg_vids.iter().all(|&v| self.is_const_val[v])),
                    "setComponent" => Some(arg_vids.iter().all(|&v| self.is_const_val[v])),
                    "setPackage" => Some(
                        arg_vids.iter().all(|&v| self.is_const_val[v])
                            || arg_strs.first().map(|s| s.contains("getPackageName") || s.trim() == "packageName").unwrap_or(false),
                    ),
                    _ => None,
                };
                let flag_mut = if matches!(callee_name.as_str(), "addFlags" | "setFlags" | "removeFlags") && !arg_vids.is_empty() {
                    let mut f_vid = arg_vids[0];
                    if let Some(raw_f_str) = arg_strs.first() {
                        if let Some(ctx_bits) = parse_single_flag_atom(raw_f_str, true) {
                            if ctx_bits != IFLAG_NONE {
                                let cv = self.alloc_val(true);
                                self.blocks[bb].insts.push(IrInst::ConstFlag { dst: cv, bits: ctx_bits });
                                f_vid = cv;
                            }
                        }
                    }
                    let mop = match callee_name.as_str() {
                        "setFlags" => IntentFlagMutOp::SetFlags,
                        "addFlags" => IntentFlagMutOp::AddFlags,
                        _ => IntentFlagMutOp::RemoveFlags,
                    };
                    Some((mop, f_vid))
                } else {
                    None
                };
                let add_uri_grant = matches!(callee_name.as_str(), "addFlags" | "setFlags")
                    && arg_strs.iter().any(|s| s.contains("FLAG_GRANT_"));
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
                let comp_taint_v = if callee_name == "setClipData" {
                    arg_vids.first().copied()
                } else if set_locked == Some(false) {
                    arg_vids.iter().copied().find(|&v| !self.is_const_val[v])
                } else {
                    None
                };
                let extra_key_opt = if callee_name == "setClipData" {
                    Some("__DATA_URI__".to_string())
                } else {
                    None
                };
                let dst = self.alloc_val(self.is_const_val[r_v] && all_args_const);
                self.blocks[bb].insts.push(IrInst::IntentMutate {
                    dst,
                    base: r_v,
                    extra_key: extra_key_opt,
                    extra_val: comp_taint_v,
                    set_locked,
                    set_target_cls,
                    add_uri_grant,
                    flag_mut,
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
                            flag_mut: None,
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
                    flag_mut: None,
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
                "append" | "add" | "addAll" | "putExtra" | "setData" | "replace" | "substring" | "trim"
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
                if matches!(callee_name.as_str(), "append" | "add" | "addAll" | "putExtra" | "setData") {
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

    pub(super) fn handle_jni_api_call(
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

    pub(super) fn emit_direct_sink_if_applicable(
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
            "setResult" => {
                if args.len() >= 2 {
                    self.blocks[bb].insts.push(IrInst::DirectSink {
                        kind: SinkKind::IntentRedirect,
                        tainted_val: args[1],
                        dst_buf: None,
                        line,
                        sink_api: "setResult".to_string(),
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
