//! Global IR symbol index, Java/Kotlin CHA/RTA/XTA polymorphic type hierarchy, bidirectional JNI linking, and Tarjan SCC.

use std::collections::{HashMap, HashSet, VecDeque};

use super::domain::*;
use super::file_lowering::{clean_java_type_ref, JavaTypeDecl, PerFileIrExtract};
use super::lexer_patterns::extract_string_lit;

pub(super) fn unmangle_jni_export(c_name: &str) -> Option<String> {
    let rest = c_name.strip_prefix("Java_")?;
    let before_overload = rest.split("__").next().unwrap_or(rest);
    // Replace `_1` placeholder before `_` -> `.`
    let sentinel = "\x01";
    let step1 = before_overload.replace("_1", sentinel);
    let step2 = step1.replace('_', ".");
    Some(step2.replace(sentinel, "_"))
}

pub(super) fn tarjan_scc(num_nodes: usize, adj: &[Vec<usize>]) -> Vec<Vec<usize>> {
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

pub(super) fn is_minified_third_party_pkg(pkg: &str, app_pkg: &str) -> bool {
    if pkg.is_empty() || app_pkg.is_empty() || !app_pkg.contains('.') {
        return false;
    }
    if pkg == app_pkg || pkg.starts_with(&format!("{app_pkg}.")) {
        return false;
    }
    pkg.split('.').all(|seg| seg.len() <= 2)
}

pub(super) fn is_generic_jdk_polymorphic_noise(short_type: &str, method_name: &str) -> bool {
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

pub(super) fn resolve_type_in_context(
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

pub(super) struct GlobalIrIndex {
    pub(super) funcs: Vec<LoweredFunction>,
    pub(super) app_package: String,
    pub(super) by_fqcn_and_name: HashMap<(String, String), Vec<usize>>,
    pub(super) by_cls_and_name: HashMap<(String, String), Vec<usize>>,
    pub(super) by_bare_name: HashMap<String, Vec<usize>>,
    // CHA + RTA + XTA Class Hierarchy & Field/Return-Type Graph (`v2.10.0`)
    pub(super) known_type_fqcns: HashSet<String>,
    pub(super) type_fqcns_by_short: HashMap<String, Vec<String>>,
    pub(super) direct_parents: HashMap<String, Vec<String>>,
    pub(super) transitive_subtypes: HashMap<String, Vec<String>>,
    pub(super) abstract_or_interface_fqcns: HashSet<String>,
    pub(super) class_field_types: HashMap<(String, String), String>,
    pub(super) xta_field_concrete_types: HashMap<(String, String), Vec<String>>,
    pub(super) rta_instantiated_fqcns: HashSet<String>,
    // Maps `(java_short_cls, java_method)` -> `(c_func_id, binding_kind)`
    pub(super) jni_map: HashMap<(String, String), (usize, String)>,
    pub(super) jni_numeric_c_params: HashMap<usize, HashSet<usize>>,
    pub(super) jni_registered_c_funcs: HashSet<usize>,
    pub(super) string_consts: HashMap<String, String>,
    pub(super) external_summaries: HashMap<String, ExternalSummarySpec>,
    pub(super) has_any_java_files: bool,
    pub(super) exported_short_classes: HashSet<String>,
    pub(super) unexported_short_classes: HashSet<String>,
}

impl GlobalIrIndex {
    pub(super) fn resolve_extra_key(&self, caller_cls: &str, raw_key: &str) -> String {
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

    pub(super) fn lookup_external_summary(&self, caller: &LoweredFunction, recv_hint: &str, callee_name: &str) -> Option<(String, ExternalSummarySpec)> {
        if self.external_summaries.is_empty() {
            return None;
        }
        let clean_r = recv_hint.trim_start_matches("__").trim();
        let fq_r = caller
            .imports
            .get(clean_r)
            .cloned()
            .unwrap_or_else(|| clean_r.to_string());
        let dot_short = fq_r.rsplit('.').next().unwrap_or(&fq_r);
        let short_r = dot_short.rsplit("::").next().unwrap_or(dot_short);
        for cand in [
            format!("{fq_r}.{callee_name}"),
            format!("{dot_short}.{callee_name}"),
            format!("{short_r}.{callee_name}"),
            callee_name.to_string(),
        ] {
            if let Some(spec) = self.external_summaries.get(&cand) {
                return Some((cand, spec.clone()));
            }
        }
        None
    }

    pub(super) fn resolve_java_target_fqcns(&self, caller: &LoweredFunction, hint: &str) -> Vec<String> {
        self.unwrap_symbolic_type_fqcns(caller, hint, 0)
    }

    pub(super) fn lookup_field_type_on_hierarchy(&self, owner_fqcn: &str, field_name: &str) -> Option<String> {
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

    pub(super) fn find_method_fids_for_fqcn(&self, fqcn: &str, method_name: &str, caller_fid: Option<usize>) -> Vec<usize> {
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

    pub(super) fn unwrap_symbolic_type_fqcns(&self, caller: &LoweredFunction, hint: &str, depth: usize) -> Vec<String> {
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

    pub(super) fn resolve_callees(&self, caller_fid: usize, recv_hint: &str, callee_name: &str, is_ctor: bool) -> Vec<(usize, bool)> {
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

        // 3. Same-class (and superclass / abstract template-method subtype) fallback for unqualified intra-class calls,
        //    plus Java `import static pkg.Cls.method;` and Kotlin `import pkg.Cls.method` static helper resolution!
        if !is_ctor && (recv_hint.is_empty() || recv_hint == "this" || recv_hint == caller.fqcn || recv_hint == caller.class_name) {
            let self_ids = self.find_method_fids_for_fqcn(&caller.fqcn, target_m, Some(caller_fid));
            if !self_ids.is_empty() {
                return self_ids.into_iter().map(|id| (id, false)).collect();
            }
            if let Some(imp_fq) = caller.imports.get(target_m) {
                if let Some((owner_fq, _)) = imp_fq.rsplit_once('.') {
                    let static_ids = self.find_method_fids_for_fqcn(owner_fq, target_m, Some(caller_fid));
                    if !static_ids.is_empty() {
                        return static_ids.into_iter().map(|id| (id, false)).collect();
                    }
                    let short_owner = owner_fq.rsplit('.').next().unwrap_or(owner_fq);
                    if short_owner.len() >= 4 {
                        if let Some(ids) = self.by_cls_and_name.get(&(short_owner.to_string(), target_m.to_string())) {
                            if ids.len() <= 2 {
                                return ids.iter().filter(|&&id| id != caller_fid).map(|&id| (id, false)).collect();
                            }
                        }
                    }
                }
            }
            if target_m.len() >= 8 && !is_generic_jdk_polymorphic_noise("", target_m) {
                if let Some(ids) = self.by_bare_name.get(target_m) {
                    if ids.len() == 1 && ids[0] != caller_fid && self.funcs[ids[0]].lang == "java" {
                        return vec![(ids[0], false)];
                    }
                }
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

    pub(super) fn is_external_entry_function(&self, fid: usize) -> bool {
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


pub(super) struct ProjectIrGraph {
    pub(super) gidx: GlobalIrIndex,
    pub(super) sccs: Vec<Vec<usize>>,
    pub(super) jni_links: Vec<JniLinkRecord>,
    pub(super) c_funcs_by_name: HashMap<String, usize>,
    pub(super) n_funcs: usize,
    pub(super) total_bbs: usize,
    pub(super) total_ssa: usize,
    pub(super) total_phis: usize,
    pub(super) polymorphic_types_indexed: usize,
    pub(super) cha_rta_call_edges: usize,
}

pub(super) fn build_project_ir_graph(
    req: &IrSsaReq,
    per_files: Vec<PerFileIrExtract>,
) -> Option<ProjectIrGraph> {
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
        return None;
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
                if !jni_links.iter().any(|l| l.java_class == *fqcn && l.java_method == *jmeth && l.native_func == funcs[*cfid].method_name) {
                    jni_links.push(JniLinkRecord {
                        java_class: fqcn.clone(),
                        java_method: jmeth.clone(),
                        java_rel_path: jrel.clone(),
                        native_func: funcs[*cfid].method_name.clone(),
                        native_rel_path: funcs[*cfid].rel_path.clone(),
                        native_line: funcs[*cfid].start_line,
                        binding_kind: "static_mangled".to_string(),
                    });
                }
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

    Some(ProjectIrGraph {
        gidx,
        sccs,
        jni_links,
        c_funcs_by_name,
        n_funcs,
        total_bbs,
        total_ssa,
        total_phis,
        polymorphic_types_indexed,
        cha_rta_call_edges,
    })
}
