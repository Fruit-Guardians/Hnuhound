"""Per-file Java/Kotlin/C/C++ lowering, CHA/RTA/XTA polymorphic hierarchy, bidirectional JNI linking, and call-graph SCCs."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from .domain import (
    _PY_CONST_RE,
    _PY_FIND_CLASS_RE,
    _PY_JNI_VTABLE_RE,
    _PY_NATIVE_DECL_RE,
    _PY_PKG_RE,
    _PY_REG_NATIVES_RE,
    _PY_STACK_RN_RE,
    _py_extract_closures_from_java_body,
    _py_lookup_jni_offset,
    _tarjan_scc_py,
    _unmangle_jni_c_name,
)
from .lexer_utils import (
    _PY_IMPORT_RE,
    _PY_JDK_NOISE_METHODS,
    _PY_JDK_NOISE_TYPES,
    _find_brace_py,
    _py_clean_java_type,
    _py_is_disabled_noop_stub,
    _py_matching_outer_parens,
    _py_norm_lit,
    _py_parse_top_call,
    _py_split_top_args,
    _strip_comments_keep_strings_py,
)


def build_py_ir_index(
    source_root: Path,
    rel_files: list[str],
    exported_classes: list[str],
    unexported_classes: list[str],
    external_summaries: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    root = source_root.resolve() if source_root.is_dir() else source_root.parent.resolve()
    ext_summaries_map: dict[str, dict[str, Any]] = dict(external_summaries or {})
    funcs: list[dict[str, Any]] = []
    type_decls_py: list[dict[str, Any]] = []
    rta_raw_insts_py: list[tuple[str, dict[str, str], str]] = []
    native_decls: list[tuple[str, str, str, str]] = []
    native_param_types_py: list[tuple[str, str, list[str]]] = []
    string_consts_py: dict[str, str] = {}
    reg_natives: list[tuple[str, str, str, str, int]] = []
    has_java = False

    java_hdr_re = re.compile(
        r"(?m)^[ \t]*(?:@[A-Za-z_][\w.]*(?:\([^)\n]{0,120}\))?\s+)*(?:(?:public|protected|private|internal|open|override|static|final|synchronized|suspend)\s+)*(?:fun\s+([A-Za-z_$][\w$]*)\s*\(([^;{}]{0,360})\)\s*(?::\s*[A-Za-z_$][\w$.<>?,\s]{0,80}?)?\s*(?:\{|=\s*([^\n{]+))|(?:[\w$.<>\[\]]+\s+)?([A-Za-z_$][\w$]*)\s*\(([^;{}]{0,360})\)[^{;=]{0,80}\{)"
    )
    c_hdr_re = re.compile(
        r"(?m)^[ \t]*(?:(?:static|inline|extern|JNIEXPORT|__noreturn|__hidden)\s+)*[\w\s*]+?(?:\s+|\*\s*)(?:(?:JNICALL|__fastcall|__cdecl|__stdcall|__usercall)\s+)?([A-Za-z_]\w*)\s*\(([^;{}]{0,480})\)\s*\{"
    )

    for rel in rel_files:
        ext = Path(rel).suffix.lower().lstrip(".")
        if ext not in {"java", "kt", "c", "cc", "cpp", "cxx"}:
            continue
        fp = root / rel
        try:
            if not fp.is_file() or fp.stat().st_size > 512_000:
                continue
            raw = fp.read_text(encoding="utf-8", errors="ignore").replace("\r\n", "\n")
        except OSError:
            continue
        clean = _strip_comments_keep_strings_py(raw)
        pkg_m = _PY_PKG_RE.search(clean)
        pkg = pkg_m.group(1) if pkg_m else ""
        stem = Path(rel).stem

        if ext in {"java", "kt"}:
            has_java = True
            file_imports: dict[str, str] = {}
            for im_m in _PY_IMPORT_RE.finditer(clean):
                imp_fq = im_m.group(1)
                file_imports[imp_fq.rsplit(".", 1)[-1]] = imp_fq

            cm = re.search(r"\b(?:class|object|interface|enum)\s+([A-Za-z_$][\w$]*)\b", clean)
            outer_cls = cm.group(1) if cm else stem
            fqcn = f"{pkg}.{outer_cls}" if pkg else outer_cls
            # Collect global static final String / Kotlin const val constants for IPC Extra-key resolution
            for scm in re.finditer(
                r'(?:\bstatic\s+final\s+String|\bfinal\s+static\s+String|\bconst\s+val)\s+([A-Za-z_$][\w$]*)(?:\s*:\s*String)?\s*=\s*"((?:\\.|[^"\\])*)"',
                clean,
            ):
                cname_s, clit_s = scm.group(1), scm.group(2)
                string_consts_py[f"{outer_cls}.{cname_s}"] = clit_s
                string_consts_py.setdefault(cname_s, clit_s)

            for nm in _PY_NATIVE_DECL_RE.finditer(clean):
                mname = nm.group(1) or nm.group(3)
                praw_n = nm.group(2) if nm.group(1) else (nm.group(4) or "")
                if mname:
                    native_decls.append((fqcn, outer_cls, mname, rel))
                    ptys_n: list[str] = []
                    for seg_n in [x.strip() for x in _py_split_top_args(praw_n) if x.strip()]:
                        b_eq_n = seg_n.split("=")[0].strip()
                        if ":" in b_eq_n and ext == "kt":
                            ptys_n.append(_py_clean_java_type(b_eq_n.split(":", 1)[1]))
                        else:
                            toks_n = re.sub(r"<[^<>]*>", " ", b_eq_n).split()
                            toks_n = [w for w in toks_n if not w.startswith("@") and w != "final"]
                            ptys_n.append(toks_n[-2] if len(toks_n) >= 2 else "")
                    native_param_types_py.append((outer_cls, mname, ptys_n))

            cls_spans: list[tuple[int, int, str, dict[str, str]]] = []
            type_hdr_py = re.compile(
                r"(?m)^[ \t]*(?:@[A-Za-z_][\w.]*(?:\([^)\n]{0,120}\))?\s+)*(?:(?:public|protected|private|internal|abstract|open|sealed|data|static|final)\s+)*(class|interface|object|enum)\s+([A-Za-z_$][\w$]*)(?:\s*<[^<>{}\n]+>)?(?:\s*\(([^){}\n]*)\))?([^{;]*)\{"
            )
            field_decl_py = re.compile(
                r"(?m)^[ \t]*(?:(?:private|protected|public|static|final|volatile|transient)\s+)+([A-Za-z_$][\w$.<>\[\]]*)\s+([A-Za-z_$][\w$]*)(?:\s*=\s*([^;]+))?\s*;"
            )
            kt_prop_py = re.compile(
                r"(?m)^[ \t]*(?:(?:private|protected|public|internal|override|lateinit|final)\s+)*(?:val|var)\s+([A-Za-z_$][\w$]*)\s*:\s*([A-Za-z_$][\w$.<>?]*)(?:\s*=\s*([^\n;]+))?"
            )

            for icm in type_hdr_py.finditer(clean):
                kw_t, cn_t, ctor_ps_t, sup_tail_t = icm.group(1), icm.group(2), (icm.group(3) or ""), (icm.group(4) or "")
                ob_t = icm.end() - 1
                cb_t = _find_brace_py(clean, ob_t)
                if cb_t == -1:
                    continue
                # Check if nested inside an already seen class span
                parent_cn = ""
                best_pl = 10**9
                parent_flds: dict[str, str] = {}
                for pcs, pce, pcn, pflds in cls_spans:
                    if pcs < ob_t < pce and (pce - pcs) < best_pl:
                        best_pl = pce - pcs
                        parent_cn = pcn
                        parent_flds = dict(pflds)
                full_short = f"{parent_cn}${cn_t}" if parent_cn else cn_t
                t_fqcn = f"{pkg}.{full_short}" if pkg else full_short
                hdr_prefix = icm.group(0)
                is_abs_t = (kw_t == "interface") or bool(re.search(r"\babstract\b", hdr_prefix))
                if kw_t in {"object", "enum"}:
                    rta_raw_insts_py.append((t_fqcn, file_imports, pkg))

                supers_t: list[str] = []
                if sup_tail_t.strip():
                    norm_sup = re.sub(r"\b(?:extends|implements)\b", ",", sup_tail_t)
                    for s_item in _py_split_top_args(norm_sup):
                        s_base = _py_clean_java_type(s_item.split("(", 1)[0])
                        if s_base and s_base not in supers_t:
                            supers_t.append(s_base)

                cbody_t = clean[ob_t + 1 : cb_t]
                decl_fields_t: dict[str, tuple[str, list[str]]] = {}
                local_cls_flds = dict(parent_flds)
                if ext == "kt":
                    for seg_c in _py_split_top_args(ctor_ps_t):
                        if ("val " in seg_c or "var " in seg_c) and ":" in seg_c:
                            lp_s, rp_s = seg_c.split(":", 1)
                            fn_c = lp_s.split()[-1].strip()
                            ft_c = _py_clean_java_type(rp_s.split("=", 1)[0])
                            if fn_c and ft_c:
                                local_cls_flds[fn_c] = ft_c
                                decl_fields_t[fn_c] = (ft_c, [])
                    for kpm in kt_prop_py.finditer(cbody_t):
                        fn_c, ft_c = kpm.group(1), _py_clean_java_type(kpm.group(2))
                        init_c = kpm.group(3) or ""
                        inits_l = [_py_clean_java_type(x) for x in re.findall(r"\bnew\s+([A-Za-z_$][\w$.]*)|\b([A-Za-z_$][\w$.]*)\.INSTANCE\b", init_c) for x in x if x]
                        if fn_c and ft_c:
                            local_cls_flds[fn_c] = ft_c
                            decl_fields_t[fn_c] = (ft_c, [x for x in inits_l if x])
                else:
                    for fdm in field_decl_py.finditer(cbody_t):
                        ft_c = _py_clean_java_type(fdm.group(1))
                        fn_c = fdm.group(2)
                        init_c = fdm.group(3) or ""
                        if not ft_c or ft_c in {"return", "throw", "new"}:
                            continue
                        inits_l: list[str] = []
                        for m_ni in re.finditer(r"\bnew\s+([A-Za-z_$][\w$.]*)\s*\(|\b([A-Za-z_$][\w$.]*)\.INSTANCE\b", init_c):
                            it_s = _py_clean_java_type(m_ni.group(1) or m_ni.group(2) or "")
                            if it_s and it_s not in inits_l:
                                inits_l.append(it_s)
                                rta_raw_insts_py.append((it_s, file_imports, pkg))
                        if fn_c == "INSTANCE":
                            rta_raw_insts_py.append((t_fqcn, file_imports, pkg))
                        local_cls_flds[fn_c] = ft_c
                        decl_fields_t[fn_c] = (ft_c, inits_l)

                cls_spans.append((ob_t, cb_t, full_short, local_cls_flds))
                type_decls_py.append(
                    {
                        "fqcn": t_fqcn,
                        "short_name": full_short,
                        "package_name": pkg,
                        "is_abs": is_abs_t,
                        "supertypes": supers_t,
                        "imports": file_imports,
                        "fields": decl_fields_t,
                    }
                )

            # Detect anonymous inner classes `new Type(...) { ... }` and RTA instantiations `new Type(...)`
            for m_new_all in re.finditer(r"\bnew\s+([A-Za-z_$][\w$.<>]*)\s*\(", clean):
                raw_nt = _py_clean_java_type(m_new_all.group(1))
                if not raw_nt:
                    continue
                rta_raw_insts_py.append((raw_nt, file_imports, pkg))
                # Find matching `)` of constructor args
                lp_n = m_new_all.end() - 1
                dp_n = 0
                rp_n = -1
                for idx_n in range(lp_n, min(len(clean), lp_n + 400)):
                    if clean[idx_n] == "(":
                        dp_n += 1
                    elif clean[idx_n] == ")":
                        dp_n -= 1
                        if dp_n == 0:
                            rp_n = idx_n
                            break
                if rp_n != -1:
                    after_rp = clean[rp_n + 1 : min(len(clean), rp_n + 40)].lstrip()
                    if after_rp.startswith("{"):
                        ob_anon = clean.find("{", rp_n + 1)
                        cb_anon = _find_brace_py(clean, ob_anon)
                        if ob_anon != -1 and cb_anon != -1:
                            parent_cn = outer_cls
                            best_pl = 10**9
                            parent_flds = {}
                            for pcs, pce, pcn, pflds in cls_spans:
                                if pcs < ob_anon < pce and (pce - pcs) < best_pl:
                                    best_pl = pce - pcs
                                    parent_cn = pcn
                                    parent_flds = dict(pflds)
                            anon_short = f"{parent_cn}$Anon{m_new_all.start()}"
                            anon_fq = f"{pkg}.{anon_short}" if pkg else anon_short
                            cls_spans.append((ob_anon, cb_anon, anon_short, parent_flds))
                            rta_raw_insts_py.append((anon_fq, file_imports, pkg))
                            type_decls_py.append(
                                {
                                    "fqcn": anon_fq,
                                    "short_name": anon_short,
                                    "package_name": pkg,
                                    "is_abs": False,
                                    "supertypes": [raw_nt],
                                    "imports": file_imports,
                                    "fields": {},
                                }
                            )

            for mm in java_hdr_re.finditer(clean):
                mname = mm.group(1) or mm.group(4) or ""
                praw = mm.group(2) if mm.group(1) else (mm.group(5) or "")
                kt_single_expr = (mm.group(3) or "").strip() if mm.group(1) else ""
                if not mname or mname in {"if", "for", "while", "switch", "catch", "when", "synchronized", "new"} or "$r8$lambda$" in mname:
                    continue
                if kt_single_expr:
                    ob = -1
                    cb = mm.end()
                else:
                    ob = mm.end() - 1
                    cb = _find_brace_py(clean, ob)
                    if cb == -1:
                        continue
                enc_cls = outer_cls
                enc_flds: dict[str, str] = {}
                best_l = 10**9
                for cs, ce, cn, cflds in cls_spans:
                    if cs < mm.start() < ce and (ce - cs) < best_l:
                        best_l = ce - cs
                        enc_cls = cn
                        enc_flds = cflds
                enc_leaf = enc_cls.rsplit("$", 1)[-1]
                if mname in {enc_cls, enc_leaf}:
                    mname = "<init>"
                hdr_txt_m = mm.group(0)
                decl_ret_m = ""
                if mname != "<init>":
                    if mm.group(1):
                        after_p = hdr_txt_m.rsplit(")", 1)[-1].rstrip("{").strip()
                        if ":" in after_p:
                            rt_c = _py_clean_java_type(after_p.split(":", 1)[1])
                            if rt_c not in {"", "Unit", "Boolean", "Int", "Long"}:
                                decl_ret_m = rt_c
                    else:
                        before_m = hdr_txt_m[: hdr_txt_m.find(mname)].strip()
                        rt_c = _py_clean_java_type(before_m)
                        if rt_c not in {"", "void", "boolean", "int", "long", "short", "byte", "float", "double", "char"}:
                            decl_ret_m = rt_c

                pnames: list[str] = []
                ptypes: dict[str, str] = {}
                praw_nog = re.sub(r'<[^<>]*>', ' ', re.sub(r'<[^<>]*>', ' ', praw))
                for seg in [x.strip() for x in _py_split_top_args(praw_nog) if x.strip()]:
                    b_eq = seg.split("=")[0].strip()
                    if ":" in b_eq and ext == "kt":
                        pn_i = b_eq.split(":")[0].split()[-1]
                        pt_i = _py_clean_java_type(b_eq.split(":", 1)[1])
                        pnames.append(pn_i)
                        if pt_i:
                            ptypes[pn_i] = pt_i
                    else:
                        toks = re.sub(r"<[^<>]*>", " ", b_eq).replace("[]", " ").replace("...", " ").split()
                        toks = [w for w in toks if not w.startswith("@") and w != "final"]
                        if toks:
                            pn_i = toks[-1]
                            pnames.append(pn_i)
                            if len(toks) >= 2:
                                ptypes[pn_i] = _py_clean_java_type(toks[-2])
                anns = re.findall(r"@([A-Za-z_]\w*)", raw[max(0, mm.start() - 120) : mm.end()])
                sline = clean.count("\n", 0, mm.start()) + 1
                eline = clean.count("\n", 0, cb) + 1
                if kt_single_expr:
                    f_body = f"return {kt_single_expr};"
                else:
                    f_body_chars = list(clean[ob + 1 : cb])
                    for cs_i, ce_i, cn_i, _ in cls_spans:
                        if ob < cs_i and ce_i <= cb and cn_i != enc_cls:
                            rel_s = cs_i - (ob + 1)
                            rel_e = ce_i - (ob + 1)
                            for k_idx in range(rel_s + 1, min(len(f_body_chars), rel_e)):
                                if f_body_chars[k_idx] != "\n":
                                    f_body_chars[k_idx] = " "
                    f_body = "".join(f_body_chars)
                f_fqcn = f"{pkg}.{enc_cls}" if pkg else enc_cls
                funcs.append(
                    {
                        "id": len(funcs),
                        "lang": "java",
                        "rel_path": rel,
                        "package_name": pkg,
                        "fqcn": f_fqcn,
                        "imports": file_imports,
                        "class_fields": enc_flds,
                        "param_types": ptypes,
                        "declared_return_type": decl_ret_m,
                        "is_disabled_noop_stub": _py_is_disabled_noop_stub(enc_cls, f_body),
                        "class_name": enc_cls,
                        "method_name": mname,
                        "symbol": f"{enc_cls}.{mname}",
                        "start_line": sline,
                        "end_line": eline,
                        "params": pnames,
                        "annotations": anns,
                        "body": f_body,
                        "file_clean": clean,
                        "is_jni_export": False,
                        "is_serializable": ("implements Serializable" in clean or ": Serializable" in clean),
                    }
                )
        else:
            fcm = _PY_FIND_CLASS_RE.search(clean)
            jni_cls = fcm.group(1).replace("/", ".") if fcm else ""
            for rm in _PY_REG_NATIVES_RE.finditer(clean):
                reg_natives.append((jni_cls, rm.group(1), rm.group(2), rel, clean.count("\n", 0, rm.start()) + 1))
            for sm in _PY_STACK_RN_RE.finditer(clean):
                reg_natives.append((jni_cls, sm.group(1), sm.group(2), rel, clean.count("\n", 0, sm.start()) + 1))
            for cm in c_hdr_re.finditer(clean):
                fname = cm.group(1)
                if fname in {"if", "for", "while", "switch", "return", "sizeof"}:
                    continue
                ob = cm.end() - 1
                cb = _find_brace_py(clean, ob)
                if cb == -1:
                    continue
                pnames = []
                for seg in [x.strip() for x in cm.group(2).split(",") if x.strip() and x.strip() != "void"]:
                    toks = seg.replace("*", " ").replace("&", " ").split()
                    if toks:
                        pnames.append(toks[-1].split("[")[0])
                sline = clean.count("\n", 0, cm.start()) + 1
                eline = clean.count("\n", 0, cb) + 1
                funcs.append(
                    {
                        "id": len(funcs),
                        "lang": "c" if ext == "c" else "cpp",
                        "rel_path": rel,
                        "class_name": stem,
                        "method_name": fname,
                        "symbol": f"{stem}::{fname}" if stem else fname,
                        "start_line": sline,
                        "end_line": eline,
                        "params": pnames,
                        "annotations": [],
                        "body": clean[ob + 1 : cb],
                        "file_clean": clean,
                        "is_jni_export": fname.startswith("Java_"),
                    }
                )

    if not funcs:
        return {
            "stats": {"functions_lowered": 0},
            "findings": [],
            "ssa_const_disproofs": [],
            "verified_guards": [],
            "jni_links": [],
            "boundary_contracts": [],
            "external_eig_summaries": [],
        }

    closures_lowered_py = 0
    base_func_count = len(funcs)
    for idx_bf in range(base_func_count):
        if funcs[idx_bf]["lang"] == "java":
            closures_lowered_py += _py_extract_closures_from_java_body(funcs[idx_bf], funcs)

    by_fqcn_m: dict[tuple[str, str], list[int]] = {}
    by_cls_m: dict[tuple[str, str], list[int]] = {}
    by_name: dict[str, list[int]] = {}
    c_by_name: dict[str, int] = {}
    known_fqcns_py: set[str] = set()
    fqcns_by_short_py: dict[str, list[str]] = {}

    for td in type_decls_py:
        tfq = td["fqcn"]
        known_fqcns_py.add(tfq)
        leaf_s = td["short_name"].rsplit("$", 1)[-1]
        if tfq not in fqcns_by_short_py.setdefault(leaf_s, []):
            fqcns_by_short_py[leaf_s].append(tfq)
        if "$" in td["short_name"] and tfq not in fqcns_by_short_py.setdefault(td["short_name"], []):
            fqcns_by_short_py[td["short_name"]].append(tfq)

    for f in funcs:
        if f["lang"] == "java" and f.get("fqcn"):
            by_fqcn_m.setdefault((f["fqcn"], f["method_name"]), []).append(f["id"])
            known_fqcns_py.add(f["fqcn"])
            leaf_s = f["class_name"].rsplit("$", 1)[-1]
            if f["fqcn"] not in fqcns_by_short_py.setdefault(leaf_s, []):
                fqcns_by_short_py[leaf_s].append(f["fqcn"])
        by_cls_m.setdefault((f["class_name"], f["method_name"]), []).append(f["id"])
        by_name.setdefault(f["method_name"], []).append(f["id"])
        if f["lang"] != "java":
            c_by_name[f["method_name"]] = f["id"]

    def _resolve_ty_ctx_py(raw_t: str, pkg_s: str, outer_fq: str, imps: dict[str, str]) -> str:
        cl = _py_clean_java_type(raw_t)
        if not cl:
            return ""
        if "." in cl:
            if cl in known_fqcns_py:
                return cl
            op, ip = cl.split(".", 1)
            if op in imps:
                dc = f"{imps[op]}${ip.replace('.', '$')}"
                if dc in known_fqcns_py:
                    return dc
            return cl
        if outer_fq:
            ro = outer_fq.split("$", 1)[0]
            for cand_in in (f"{outer_fq}${cl}", f"{ro}${cl}"):
                if cand_in in known_fqcns_py:
                    return cand_in
        if cl in imps:
            return imps[cl]
        if pkg_s and f"{pkg_s}.{cl}" in known_fqcns_py:
            return f"{pkg_s}.{cl}"
        if len(cl) >= 4 and len(fqcns_by_short_py.get(cl, ())) == 1:
            return fqcns_by_short_py[cl][0]
        return f"{pkg_s}.{cl}" if pkg_s else cl

    direct_parents_py: dict[str, list[str]] = {}
    direct_children_py: dict[str, list[str]] = {}
    abs_fqcns_py: set[str] = set()
    class_field_types_py: dict[tuple[str, str], str] = {}
    raw_field_inits_py: dict[tuple[str, str], list[str]] = {}
    field_non_concrete_py: set[tuple[str, str]] = set()

    for td in type_decls_py:
        tfq = td["fqcn"]
        if td["is_abs"]:
            abs_fqcns_py.add(tfq)
        for sup_r in td["supertypes"]:
            sfq = _resolve_ty_ctx_py(sup_r, td["package_name"], tfq, td["imports"])
            if sfq and sfq != tfq:
                if sfq not in direct_parents_py.setdefault(tfq, []):
                    direct_parents_py[tfq].append(sfq)
                if tfq not in direct_children_py.setdefault(sfq, []):
                    direct_children_py[sfq].append(tfq)
        for fn_k, (ft_r, inits_r) in td["fields"].items():
            rf_t = _resolve_ty_ctx_py(ft_r, td["package_name"], tfq, td["imports"])
            if rf_t:
                class_field_types_py[(tfq, fn_k)] = rf_t
            for ir in inits_r:
                ri = _resolve_ty_ctx_py(ir, td["package_name"], tfq, td["imports"])
                if ri and ri not in raw_field_inits_py.setdefault((tfq, fn_k), []):
                    raw_field_inits_py[(tfq, fn_k)].append(ri)

    # Scan constructor/method field assignments `this.f = ...` for XTA field concrete types vs parameter DI
    for f in funcs:
        if f["lang"] != "java":
            continue
        tfq = f["fqcn"]
        for m_fs in re.finditer(r"(?:this|[A-Za-z_$][\w$]*\.this)\.([A-Za-z_$][\w$]*)\s*=\s*([^;]+);", f["body"]):
            fn_k, rhs_f = m_fs.group(1), m_fs.group(2).strip()
            if _PY_CONST_RE.match(rhs_f):
                continue
            inits_f = [
                _resolve_ty_ctx_py(m_i.group(1) or m_i.group(2) or "", f["package_name"], tfq, f["imports"])
                for m_i in re.finditer(r"new\s+([A-Za-z_$][\w$.]*)\s*\(|([A-Za-z_$][\w$.]*)\.INSTANCE", rhs_f)
            ]
            inits_f = [x for x in inits_f if x]
            if inits_f and ("?" in rhs_f or rhs_f.startswith("new ") or rhs_f.endswith(".INSTANCE")):
                for ri in inits_f:
                    if ri not in raw_field_inits_py.setdefault((tfq, fn_k), []):
                        raw_field_inits_py[(tfq, fn_k)].append(ri)
            else:
                field_non_concrete_py.add((tfq, fn_k))

    xta_field_types_py: dict[tuple[str, str], list[str]] = {
        k: v for k, v in raw_field_inits_py.items() if k not in field_non_concrete_py and 0 < len(v) <= 6
    }

    trans_subtypes_py: dict[str, list[str]] = {}
    for bfq in direct_children_py:
        subs_l: list[str] = []
        seen_s = {bfq}
        q_s = list(direct_children_py.get(bfq, ()))
        for x in q_s:
            seen_s.add(x)
        while q_s and len(subs_l) < 64:
            cur_s = q_s.pop(0)
            subs_l.append(cur_s)
            for ch_s in direct_children_py.get(cur_s, ()):
                if ch_s not in seen_s:
                    seen_s.add(ch_s)
                    q_s.append(ch_s)
        if subs_l:
            trans_subtypes_py[bfq] = subs_l

    rta_inst_fqcns_py: set[str] = set()
    for r_ty, r_imps, r_pkg in rta_raw_insts_py:
        res_r = _resolve_ty_ctx_py(r_ty, r_pkg, "", r_imps)
        if res_r:
            rta_inst_fqcns_py.add(res_r)

    jni_map: dict[tuple[str, str], int] = {}
    jni_reg_c: set[int] = set()
    jni_links: list[dict[str, Any]] = []
    for f in funcs:
        if f["is_jni_export"]:
            um = _unmangle_jni_c_name(f["method_name"])
            if um:
                for fqcn, scls, jm, jrel in native_decls:
                    if um == f"{fqcn}.{jm}" or um.endswith(f".{scls}.{jm}"):
                        jni_map[(scls, jm)] = f["id"]
                        jni_links.append(
                            {
                                "java_class": fqcn,
                                "java_method": jm,
                                "java_rel_path": jrel,
                                "native_func": f["method_name"],
                                "native_rel_path": f["rel_path"],
                                "native_line": f["start_line"],
                                "binding_kind": "static_mangled",
                            }
                        )
    for jcls_fq, jm, cfn, _rrel, _rln in reg_natives:
        if cfn not in c_by_name:
            continue
        cfid = c_by_name[cfn]
        jni_reg_c.add(cfid)
        scls_hint = jcls_fq.rsplit(".", 1)[-1] if jcls_fq else ""
        matched = False
        for fqcn, scls, nm, jrel in native_decls:
            if nm == jm and (not scls_hint or scls == scls_hint):
                jni_map[(scls, jm)] = cfid
                jni_links.append(
                    {
                        "java_class": fqcn,
                        "java_method": jm,
                        "java_rel_path": jrel,
                        "native_func": cfn,
                        "native_rel_path": funcs[cfid]["rel_path"],
                        "native_line": funcs[cfid]["start_line"],
                        "binding_kind": "register_natives",
                    }
                )
                matched = True
        if not matched and scls_hint:
            jni_map[(scls_hint, jm)] = cfid

    jni_numeric_c_params_py: dict[int, set[int]] = {}
    for scls_n, mname_n, ptys_n in native_param_types_py:
        cfid_n = jni_map.get((scls_n, mname_n))
        if cfid_n is not None:
            for j_idx_n, pty_n in enumerate(ptys_n):
                if pty_n in {"int", "long", "short", "byte", "boolean", "float", "double", "Int", "Long", "Short", "Byte", "Boolean", "Float", "Double"}:
                    jni_numeric_c_params_py.setdefault(cfid_n, set()).add(j_idx_n + 2)

    # Scan C/C++ bodies for JNI Upcalls (`FindClass` + `GetMethodID`/`GetStaticMethodID` + `Call*Method` or IDA raw vtable slots)
    jni_upcalls_by_cfid: dict[int, list[tuple[int, str, str, list[str], str]]] = {}
    for f in funcs:
        if f["lang"] == "java":
            continue
        cls_vars_c: dict[str, str] = {}
        mid_vars_c: dict[str, tuple[str, str]] = {}
        default_fcls = ""
        fcm_b = _PY_FIND_CLASS_RE.search(f["file_clean"])
        if fcm_b:
            default_fcls = fcm_b.group(1).replace("/", ".").replace("$", ".")
        for l_idx_u, raw_u in enumerate(f["body"].splitlines()):
            ln_u = f["start_line"] + l_idx_u + 1
            st_u = raw_u.strip()
            if not st_u:
                continue
            # Detect FindClass assignment `cls = (*env)->FindClass(env, "com/acme/Bridge")` or IDA vtable +48/+24
            m_fc_u = re.search(r'([A-Za-z_]\w*)\s*=\s*[^;]*(?:FindClass|\+\s*(?:48|24)[uUlL]*\s*\)\s*\))\s*\([^;"]*"([A-Za-z0-9_/$]+)"', st_u)
            if m_fc_u:
                cls_vars_c[m_fc_u.group(1)] = m_fc_u.group(2).replace("/", ".").replace("$", ".")
                continue
            # Detect GetMethodID / GetStaticMethodID (named or IDA vtable slot 33 -> +264/+132, slot 113 -> +904/+452)
            m_gm_u = re.search(
                r'([A-Za-z_]\w*)\s*=\s*[^;]*(?:Get(?:Static)?MethodID|\+\s*(?:264|132|904|452)[uUlL]*\s*\)\s*\))\s*\((.+)\)\s*;?$',
                st_u,
            )
            if m_gm_u:
                mvar_u = m_gm_u.group(1)
                gargs_u = _py_split_top_args(m_gm_u.group(2))
                has_env0 = len(gargs_u) >= 4
                b_i = 1 if has_env0 else 0
                if len(gargs_u) >= b_i + 2:
                    c_arg_u = re.sub(r"^\([^)]+\)\s*", "", gargs_u[b_i].strip())
                    m_lit_u = _py_norm_lit(gargs_u[b_i + 1])
                    jcls_u = cls_vars_c.get(c_arg_u, default_fcls)
                    if m_lit_u:
                        mid_vars_c[mvar_u] = (jcls_u, m_lit_u)
                continue
            # Detect Call*Method / CallStatic*Method (named or IDA vtable slots 34,37,49,61,114,117,129,141 -> +272,+296,+392,+488,+912,+936,+1032,+1128 / 32-bit half)
            japi_u = ""
            cargs_raw_u = ""
            lhs_dest_u = ""
            if "=" in st_u and not st_u.startswith(("if", "while")):
                p_lhs_u, p_rhs_u = st_u.split("=", 1)
                if not p_lhs_u.endswith(("!", "<", ">", "=")) and not p_rhs_u.startswith("="):
                    lhs_toks_u = p_lhs_u.replace("*", " ").split()
                    if lhs_toks_u:
                        lhs_dest_u = lhs_toks_u[-1]
            m_named_cu = re.search(r"\b(Call(?:Static)?(?:Object|Boolean|Byte|Char|Short|Int|Long|Float|Double|Void)Method)\s*\((.+)\)\s*;?$", st_u)
            if m_named_cu:
                japi_u = m_named_cu.group(1)
                cargs_raw_u = m_named_cu.group(2)
            else:
                mv_u = _PY_JNI_VTABLE_RE.search(st_u)
                if mv_u:
                    off_u = int(mv_u.group(3), 0)
                    j_cand = _py_lookup_jni_offset(
                        off_u,
                        mv_u.group(1) in {"_DWORD", "int"},
                        mv_u.group(1) in {"_QWORD", "long"} or "LL" in st_u,
                    )
                    if j_cand and j_cand.startswith("Call"):
                        japi_u = j_cand
                        cargs_raw_u = mv_u.group(4)
            if japi_u and cargs_raw_u:
                u_args = _py_split_top_args(cargs_raw_u)
                # Try both `(*env)->Call*(env, obj, mid, ...)` (mid at idx 2) and `env->Call*(obj, mid, ...)` (mid at idx 1)
                mid_idx_u = 2 if (len(u_args) >= 3 and re.sub(r"^\([^)]+\)\s*", "", u_args[2].strip()) in mid_vars_c) else (
                    1 if (len(u_args) >= 2 and re.sub(r"^\([^)]+\)\s*", "", u_args[1].strip()) in mid_vars_c) else -1
                )
                if mid_idx_u != -1:
                    mid_tok_u = re.sub(r"^\([^)]+\)\s*", "", u_args[mid_idx_u].strip())
                    uc_cls, uc_meth = mid_vars_c[mid_tok_u]
                    j_call_args = u_args[mid_idx_u + 1 :]
                    jni_upcalls_by_cfid.setdefault(f["id"], []).append((ln_u, uc_cls, uc_meth, j_call_args, lhs_dest_u))

    def _resolve_extra_key_py(caller_cls: str, raw_k: str, local_kc: dict[str, str] | None = None) -> str:
        rk = raw_k.strip()
        if rk == "__DATA_URI__":
            return rk
        if len(rk) >= 2 and rk[0] == '"' and rk[-1] == '"':
            return rk[1:-1]
        if local_kc and rk in local_kc:
            return local_kc[rk]
        if rk in string_consts_py:
            return string_consts_py[rk]
        short_rk = rk.rsplit(".", 1)[-1]
        if f"{caller_cls}.{short_rk}" in string_consts_py:
            return string_consts_py[f"{caller_cls}.{short_rk}"]
        if short_rk in string_consts_py:
            return string_consts_py[short_rk]
        return rk

    def _lookup_ext_summary_py(caller: dict[str, Any], recv_hint: str, cname: str) -> tuple[str, dict[str, Any]] | None:
        if not ext_summaries_map:
            return None
        clean_r = recv_hint.lstrip("_").strip()
        imps = caller.get("imports") or {}
        fq_r = imps.get(clean_r, clean_r)
        dot_short_r = fq_r.rsplit(".", 1)[-1] if fq_r else ""
        short_r = dot_short_r.rsplit("::", 1)[-1] if dot_short_r else ""
        for cand in (f"{fq_r}.{cname}", f"{dot_short_r}.{cname}", f"{short_r}.{cname}", cname):
            if cand in ext_summaries_map:
                return (cand, ext_summaries_map[cand])
        return None

    exp_short = {c.rsplit(".", 1)[-1] for c in exported_classes}
    unexp_short = {c.rsplit(".", 1)[-1] for c in unexported_classes}

    def _lookup_field_hierarchy_py(owner_fq: str, fld_n: str) -> str | None:
        q_f = [owner_fq]
        seen_f = {owner_fq}
        while q_f:
            cur_f = q_f.pop(0)
            if (cur_f, fld_n) in class_field_types_py:
                return class_field_types_py[(cur_f, fld_n)]
            for pf in direct_parents_py.get(cur_f, ()):
                if pf not in seen_f and len(seen_f) < 16:
                    seen_f.add(pf)
                    q_f.append(pf)
        return None

    def _find_method_fids_fqcn_py(fq: str, mname: str, caller_fid: int | None) -> list[int]:
        out_ids: list[int] = []
        for i in by_fqcn_m.get((fq, mname), ()):
            if i != caller_fid and i not in out_ids:
                out_ids.append(i)
        if not out_ids and mname != "<init>":
            q_a = list(direct_parents_py.get(fq, ()))
            seen_a = set(q_a)
            while q_a:
                anc = q_a.pop(0)
                a_ids = [i for i in by_fqcn_m.get((anc, mname), ()) if i != caller_fid]
                if a_ids:
                    out_ids.extend(a_ids)
                    break
                for pa in direct_parents_py.get(anc, ()):
                    if pa not in seen_a and len(seen_a) < 16:
                        seen_a.add(pa)
                        q_a.append(pa)
        short_t = fq.rsplit(".", 1)[-1].rsplit("$", 1)[-1]
        if (
            mname != "<init>"
            and short_t not in _PY_JDK_NOISE_TYPES
            and mname not in _PY_JDK_NOISE_METHODS
            and (not out_ids or fq in abs_fqcns_py or fq in trans_subtypes_py)
        ):
            subs = trans_subtypes_py.get(fq, ())
            if subs:
                rta_ids: list[int] = []
                conc_ids: list[int] = []
                for sfq in subs:
                    s_ids = by_fqcn_m.get((sfq, mname), ())
                    if not s_ids:
                        continue
                    is_rta = sfq in rta_inst_fqcns_py
                    is_abs = sfq in abs_fqcns_py
                    for sid in s_ids:
                        if sid == caller_fid:
                            continue
                        if is_rta and sid not in rta_ids:
                            rta_ids.append(sid)
                        if not is_abs and sid not in conc_ids:
                            conc_ids.append(sid)
                chosen = rta_ids if rta_ids else conc_ids
                if 0 < len(chosen) <= 8:
                    if fq in abs_fqcns_py:
                        out_ids = []
                    for cid in chosen:
                        if cid not in out_ids:
                            out_ids.append(cid)
        return out_ids

    def _infer_recv_hint_py(caller: dict[str, Any], raw_recv: str, local_types: dict[str, str], depth: int = 0) -> str:
        if depth > 4:
            return ""
        rt = raw_recv.strip().rstrip("?")
        while _py_matching_outer_parens(rt):
            rt = rt[1:-1].strip()
        if rt.startswith("(") and ")" in rt:
            rp_i = rt.find(")")
            ct = _py_clean_java_type(rt[1:rp_i])
            if ct and rt[rp_i + 1 :].strip() and "(" not in ct:
                return ct
        if rt in {"", "this"} or rt.endswith(".this"):
            return caller["fqcn"]
        if rt == "super" or rt.endswith(".super"):
            return f"__SUPER_OF__({caller['fqcn']})"
        if rt in local_types:
            return local_types[rt]
        cflds = caller.get("class_fields") or {}
        if rt in cflds:
            xta_l = xta_field_types_py.get((caller["fqcn"], rt))
            if xta_l and len(xta_l) == 1:
                return xta_l[0]
            return cflds[rt]
        if rt.startswith("this."):
            fn_s = rt[5:].strip()
            xta_l = xta_field_types_py.get((caller["fqcn"], fn_s))
            if xta_l and len(xta_l) == 1:
                return xta_l[0]
            if fn_s in cflds:
                return cflds[fn_s]
            return f"__FLD_OF__({caller['fqcn']}.{fn_s})"
        if rt.startswith("new "):
            m_nw = re.match(r"^new\s+([A-Za-z_$][\w$.]*)", rt)
            if m_nw:
                return m_nw.group(1)
        if rt.endswith(")"):
            pc = _py_parse_top_call(rt)
            if pc is not None:
                sub_r, sub_m, _ = pc
                bh = _infer_recv_hint_py(caller, sub_r, local_types, depth + 1) if sub_r else caller["fqcn"]
                if bh:
                    return f"__RET_OF__({bh}.{sub_m})"
        if "(" not in rt and "." in rt:
            bs, fs = rt.rsplit(".", 1)
            bs_t, fs_t = bs.strip().rstrip("?"), fs.strip()
            if fs_t == "INSTANCE" and bs_t:
                return bs_t
            if bs_t in {"this"} or bs_t.endswith(".this") or bs_t in local_types or bs_t in cflds or bs_t.endswith(")"):
                bh = _infer_recv_hint_py(caller, bs_t, local_types, depth + 1)
                return f"__FLD_OF__({bh}.{fs_t})" if bh else ""
            if fs_t[:1].isupper():
                return rt
            bh = _infer_recv_hint_py(caller, bs_t, local_types, depth + 1)
            if bh:
                return f"__FLD_OF__({bh}.{fs_t})"
        if re.fullmatch(r"[a-z_][\w$]*", rt) and caller.get("fqcn"):
            return f"__FLD_OF__({caller['fqcn']}.{rt})"
        return rt

    def _unwrap_hint_fqcns_py(caller: dict[str, Any], hint: str, depth: int = 0) -> list[str]:
        if depth > 5:
            return []
        if hint in {"", "this", caller["class_name"], caller.get("fqcn", "")}:
            return [caller["fqcn"]] if caller.get("fqcn") else []
        if hint.startswith("__SUPER_OF__(") and hint.endswith(")"):
            out_s: list[str] = []
            for bfq in _unwrap_hint_fqcns_py(caller, hint[13:-1], depth + 1):
                for p_fq in direct_parents_py.get(bfq, ()):
                    if p_fq not in out_s:
                        out_s.append(p_fq)
            return out_s
        if hint.startswith("__FLD_OF__(") and hint.endswith(")"):
            inner_f = hint[11:-1]
            if "." in inner_f:
                bh, fn_s = inner_f.rsplit(".", 1)
                out_f: list[str] = []
                for bfq in _unwrap_hint_fqcns_py(caller, bh, depth + 1):
                    xta_l = xta_field_types_py.get((bfq, fn_s))
                    if xta_l:
                        for xt in xta_l:
                            if xt not in out_f:
                                out_f.append(xt)
                        continue
                    ft = _lookup_field_hierarchy_py(bfq, fn_s)
                    if ft and ft not in out_f:
                        out_f.append(ft)
                if not out_f and bh in {caller.get("fqcn", ""), caller["class_name"]}:
                    return _unwrap_hint_fqcns_py(caller, fn_s, depth + 1)
                return out_f
            return []
        if hint.startswith("__RET_OF__(") and hint.endswith(")"):
            inner_r = hint[11:-1]
            if "." in inner_r:
                bh, mn_s = inner_r.rsplit(".", 1)
                out_r: list[str] = []
                for bfq in _unwrap_hint_fqcns_py(caller, bh, depth + 1):
                    for mfid in _find_method_fids_fqcn_py(bfq, mn_s, None):
                        mf = funcs[mfid]
                        drt = mf.get("declared_return_type", "")
                        if drt:
                            rrt = _resolve_ty_ctx_py(drt, mf.get("package_name", ""), mf.get("fqcn", ""), mf.get("imports") or {})
                            if rrt and rrt not in out_r:
                                out_r.append(rrt)
                return out_r
            return []
        res_direct = _resolve_ty_ctx_py(hint, caller.get("package_name", ""), caller.get("fqcn", ""), caller.get("imports") or {})
        return [res_direct] if res_direct else []

    def resolve_callees_py(fid: int, recv_hint: str, cname: str, is_ctor: bool) -> list[tuple[int, bool]]:
        caller = funcs[fid]
        if caller["lang"] != "java":
            if recv_hint.startswith("__JNI_UPCALL__:"):
                j_cls_u = recv_hint[len("__JNI_UPCALL__:") :]
                short_ju = j_cls_u.rsplit(".", 1)[-1]
                if (j_cls_u, cname) in by_fqcn_m:
                    return [(i, False) for i in by_fqcn_m[(j_cls_u, cname)]]
                if (short_ju, cname) in by_cls_m:
                    return [(i, False) for i in by_cls_m[(short_ju, cname)]]
                return [(i, False) for i in by_name.get(cname, ()) if funcs[i]["lang"] == "java"]
            if cname in c_by_name:
                return [(c_by_name[cname], False)]
            return []
        target_m = "<init>" if is_ctor else cname
        is_sym = recv_hint.startswith("__")
        eff_cls = caller["class_name"] if (not is_sym and recv_hint in {"", "this"}) else ("" if is_sym else recv_hint.rsplit(".", 1)[-1])
        if not is_ctor and eff_cls and (eff_cls, cname) in jni_map:
            return [(jni_map[(eff_cls, cname)], True)]

        out_p: list[tuple[int, bool]] = []
        for fq_cand in _unwrap_hint_fqcns_py(caller, recv_hint, 0):
            if is_ctor:
                c_ids = by_fqcn_m.get((fq_cand, "<init>"), ())
                if c_ids:
                    return [(i, False) for i in c_ids]
                continue
            for mid in _find_method_fids_fqcn_py(fq_cand, target_m, fid):
                if (mid, False) not in out_p:
                    out_p.append((mid, False))
            if out_p:
                return out_p

        if not is_ctor and recv_hint in {"", "this", caller["class_name"], caller.get("fqcn", "")} and caller.get("fqcn"):
            for mid in _find_method_fids_fqcn_py(caller["fqcn"], target_m, fid):
                if (mid, False) not in out_p:
                    out_p.append((mid, False))
            if out_p:
                return out_p
            imp_m = (caller.get("imports") or {}).get(target_m, "")
            if "." in imp_m:
                own_fq = imp_m.rsplit(".", 1)[0]
                for mid in _find_method_fids_fqcn_py(own_fq, target_m, fid):
                    if (mid, False) not in out_p:
                        out_p.append((mid, False))
                if out_p:
                    return out_p
                short_own = own_fq.rsplit(".", 1)[-1]
                if len(short_own) >= 4 and (short_own, target_m) in by_cls_m and len(by_cls_m[(short_own, target_m)]) <= 2:
                    return [(i, False) for i in by_cls_m[(short_own, target_m)] if i != fid]
            if len(target_m) >= 8 and target_m not in _PY_JDK_NOISE_METHODS:
                b_ids = [i for i in by_name.get(target_m, ()) if i != fid and funcs[i]["lang"] == "java"]
                if len(b_ids) == 1:
                    return [(b_ids[0], False)]

        if eff_cls and len(eff_cls) >= 4 and (eff_cls, target_m) in by_cls_m and len(by_cls_m[(eff_cls, target_m)]) <= 2:
            return [(i, False) for i in by_cls_m[(eff_cls, target_m)] if i != fid]
        return []

    # Build adjacency (including 0-CFA constructors + C function references) & Tarjan SCC
    adj: list[list[int]] = [[] for _ in funcs]
    call_tok_re = re.compile(r"\b(?:new\s+([A-Za-z_$][\w$]*)|(?:([A-Za-z_$][\w$]*(?:::[A-Za-z_$][\w$]*)*)\s*(?:\.|->|::)\s*)?([A-Za-z_$][\w$]*))\s*\(")
    cha_rta_edges_py = 0
    for f in funcs:
        seen_c: set[int] = set()
        local_new_cls: set[str] = set()
        called_mnames: set[str] = set()
        pre_ltypes: dict[str, str] = dict(f.get("param_types") or {})
        if f["lang"] == "java":
            for m_ld in re.finditer(r"(?m)^[ \t]*(?:final\s+)?([A-Za-z_$][\w$.<>]*)\s+([A-Za-z_$][\w$]*)\s*=", f["body"]):
                lt_c = _py_clean_java_type(m_ld.group(1))
                if lt_c and lt_c not in {"return", "throw", "if", "while", "var", "val"}:
                    pre_ltypes[m_ld.group(2)] = lt_c
        for cm in call_tok_re.finditer(f["body"]):
            if cm.group(1):
                local_new_cls.add(cm.group(1))
                targets = resolve_callees_py(f["id"], cm.group(1), "<init>", True)
            else:
                m_nm = cm.group(3) or ""
                called_mnames.add(m_nm)
                r_raw = cm.group(2) or ""
                # Check if preceded by chained call `...).m_nm(`
                pos_s = cm.start()
                if not r_raw and pos_s > 1 and f["body"][pos_s - 1] == ".":
                    line_s = f["body"].rfind("\n", 0, pos_s) + 1
                    pref_s = f["body"][line_s : pos_s - 1].strip()
                    for p_tok in ("if (", "if(", "!", "return "):
                        if pref_s.startswith(p_tok):
                            pref_s = pref_s[len(p_tok) :].strip()
                    r_raw = pref_s
                r_hint = _infer_recv_hint_py(f, r_raw, pre_ltypes) if f["lang"] == "java" else r_raw
                targets = resolve_callees_py(f["id"], r_hint, m_nm, False)
                is_poly = f["lang"] == "java" and (
                    r_hint.startswith("__")
                    or any(fq in trans_subtypes_py for fq in _unwrap_hint_fqcns_py(f, r_hint, 0))
                )
                for tid, _ in targets:
                    if tid != f["id"] and tid not in seen_c:
                        seen_c.add(tid)
                        if is_poly:
                            cha_rta_edges_py += 1
                        adj[f["id"]].append(tid)
                continue
            for tid, _ in targets:
                if tid != f["id"] and tid not in seen_c:
                    seen_c.add(tid)
                    adj[f["id"]].append(tid)
        if f["lang"] == "java":
            for m_cl in re.finditer(r"__mk_closure__\((\d+)\)", f["body"]):
                cid_l = int(m_cl.group(1))
                if 0 <= cid_l < len(funcs) and cid_l != f["id"] and cid_l not in seen_c:
                    seen_c.add(cid_l)
                    adj[f["id"]].append(cid_l)
            for m_mr in re.finditer(r'__mk_mref__\("([^"]+)",\s*"([^"]+)"\)', f["body"]):
                mr_lhs, mr_fn = m_mr.group(1), m_mr.group(2)
                is_ctor_mr = mr_fn == "<init>"
                mr_hint = mr_lhs if is_ctor_mr else _infer_recv_hint_py(f, mr_lhs, pre_ltypes)
                for tid, _ in resolve_callees_py(f["id"], mr_hint, mr_fn, is_ctor_mr):
                    if tid != f["id"] and tid not in seen_c:
                        seen_c.add(tid)
                        adj[f["id"]].append(tid)
            for ct in local_new_cls:
                for mn in called_mnames:
                    for tid, _ in resolve_callees_py(f["id"], ct, mn, False):
                        if tid != f["id"] and tid not in seen_c:
                            seen_c.add(tid)
                            adj[f["id"]].append(tid)
        else:
            for tok in re.findall(r"\b([A-Za-z_]\w*)\b", f["body"]):
                if tok in c_by_name and c_by_name[tok] != f["id"] and c_by_name[tok] not in seen_c:
                    seen_c.add(c_by_name[tok])
                    adj[f["id"]].append(c_by_name[tok])
            for ln_u, uc_cls, uc_meth, _uargs, _ulhs in jni_upcalls_by_cfid.get(f["id"], ()):
                for jfid_u, _ in resolve_callees_py(f["id"], f"__JNI_UPCALL__:{uc_cls}", uc_meth, False):
                    if jfid_u not in seen_c:
                        seen_c.add(jfid_u)
                        adj[f["id"]].append(jfid_u)
                    jf_u = funcs[jfid_u]
                    if not any(
                        l["native_func"] == f["method_name"] and l["java_method"] == jf_u["method_name"] and l["binding_kind"] == "jni_upcall"
                        for l in jni_links
                    ):
                        jni_links.append(
                            {
                                "java_class": jf_u.get("fqcn") or jf_u["class_name"],
                                "java_method": jf_u["method_name"],
                                "java_rel_path": jf_u["rel_path"],
                                "native_func": f["method_name"],
                                "native_rel_path": f["rel_path"],
                                "native_line": ln_u,
                                "binding_kind": "jni_upcall",
                            }
                        )

    sccs = _tarjan_scc_py(len(funcs), adj)

    return {
        "funcs": funcs,
        "sccs": sccs,
        "has_java": has_java,
        "closures_lowered_py": closures_lowered_py,
        "cha_rta_edges_py": cha_rta_edges_py,
        "trans_subtypes_py": trans_subtypes_py,
        "direct_parents_py": direct_parents_py,
        "xta_field_types_py": xta_field_types_py,
        "c_by_name": c_by_name,
        "jni_reg_c": jni_reg_c,
        "jni_links": jni_links,
        "jni_numeric_c_params_py": jni_numeric_c_params_py,
        "jni_upcalls_by_cfid": jni_upcalls_by_cfid,
        "exp_short": exp_short,
        "unexp_short": unexp_short,
        "call_tok_re": call_tok_re,
        "_resolve_extra_key_py": _resolve_extra_key_py,
        "_lookup_ext_summary_py": _lookup_ext_summary_py,
        "ext_summaries_map": ext_summaries_map,
        "known_fqcns_py": known_fqcns_py,
        "_infer_recv_hint_py": _infer_recv_hint_py,
        "resolve_callees_py": resolve_callees_py,
    }
