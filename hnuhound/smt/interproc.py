"""Interprocedural C/C++ allocator wrapper, validator summary, and caller-bound extraction."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..cpp_parser import CPP_KEYWORDS
from ..java_parser import find_matching_brace_c_style, offset_to_line
from ..models import SurfaceNode

from .syntax import (
    _C_EARLY_EXIT_IF_RE,
    _C_MEMCPY_OFF_RE,
    _C_SIGNED_DECL_RE,
    _C_UNSIGNED_DECL_RE,
    _HEADER_PROTO_RE,
    _IDENT_RE,
    _INTERNAL_LINKAGE_HDR_RE,
    _MACRO_ALLOC_DEF_RE,
    _MACRO_CONST_VALS,
    _STD_ALLOC_NAMES,
    _clean_code_for_smt,
    _expand_with_aliases,
    _extract_call_at,
    _extract_top_level_aliases,
    _is_pure_arith_expr,
    _normalize_sizeof,
    _parse_int_lit,
    _split_call_args,
    _strip_outer_parens,
    _substitute_params,
)

# ---------------------------------------------------------------------------
# Interprocedural Summaries (Custom Alloc Wrappers, Validators, Caller Sites)
# ---------------------------------------------------------------------------

@dataclass(slots=True)
class AllocWrapperSummary:
    name: str
    kind: str  # "function" | "macro"
    params: list[str]
    unsigned_params: set[str]
    signed_params: set[str]
    alloc_expr: str
    guard_prefix: str = ""


@dataclass(slots=True)
class ValidatorSummary:
    name: str
    params: list[str]
    unsigned_params: set[str]
    success_mode: str  # "truthy" | "zero" | "no_throw"
    # Each item is either ("cmp", atom_str, negate_bool) or ("not_and", [atom_strs], True)
    postconditions: list[tuple[str, Any, bool]] = field(default_factory=list)


@dataclass(slots=True)
class CallerSiteBound:
    caller_name: str
    caller_file: str
    args: list[str]
    caller_prefix: str
    caller_unsigned: set[str]
    caller_signed: set[str]


@dataclass(slots=True)
class InterprocZ3Context:
    alloc_wrappers: dict[str, AllocWrapperSummary] = field(default_factory=dict)
    validators: dict[str, ValidatorSummary] = field(default_factory=dict)
    caller_sites: dict[str, list[CallerSiteBound]] = field(default_factory=dict)
    address_taken_funcs: set[str] = field(default_factory=set)
    header_declared_funcs: set[str] = field(default_factory=set)
    has_main_entry: bool = False
    entry_node_ids: set[str] = field(default_factory=set)
    macro_consts: dict[str, int] = field(default_factory=dict)


@dataclass(slots=True)
class _ParsedFuncRecord:
    name: str
    file_path: str
    start_line: int
    end_line: int
    params: list[str]
    unsigned_vars: set[str]
    signed_vars: set[str]
    is_internal: bool
    is_void_return: bool
    header: str
    body: str
    full_code: str


def _parse_c_func_signature_and_body(code: str, fallback_name: str = "", file_path: str = "", start_line: int = 1, end_line: int = 1) -> _ParsedFuncRecord | None:
    cleaned = _clean_code_for_smt(code)
    brace = cleaned.find("{")
    if brace == -1:
        return None
    header = cleaned[:brace]
    close_b = cleaned.rfind("}")
    body = cleaned[brace + 1 : close_b if close_b > brace else len(cleaned)]

    lp = header.find("(")
    rp = header.rfind(")")
    if lp == -1 or rp == -1 or rp < lp:
        return None

    # Extract function name immediately before `(`
    pre_paren = header[:lp].strip()
    m_fn = re.search(r"([A-Za-z_]\w*)\s*$", pre_paren)
    fn_name = m_fn.group(1) if m_fn else fallback_name
    if not fn_name or fn_name in CPP_KEYWORDS:
        return None

    ret_prefix = pre_paren[: m_fn.start()].strip() if m_fn else pre_paren
    is_internal = bool(_INTERNAL_LINKAGE_HDR_RE.search(ret_prefix))
    is_void_return = bool(re.search(r"\bvoid\b", ret_prefix) and "*" not in ret_prefix and "voidp" not in ret_prefix)

    raw_param_str = header[lp + 1 : rp].strip()
    kr_decls = header[rp + 1 :].strip()

    params: list[str] = []
    unsigned_vars = set(_C_UNSIGNED_DECL_RE.findall(cleaned))
    signed_vars = set(_C_SIGNED_DECL_RE.findall(cleaned)) - unsigned_vars

    if raw_param_str and raw_param_str != "void":
        for part in _split_call_args(raw_param_str):
            p_clean = part.split("=", 1)[0].strip()
            # Strip array brackets `char buf[16]` -> `char buf`
            p_clean = re.sub(r"\[[^\]]*\]", "", p_clean).strip()
            ids = _IDENT_RE.findall(p_clean)
            if not ids:
                continue
            pname = ids[-1]
            if pname == "void" and len(ids) == 1:
                continue
            params.append(pname)
            if re.search(
                r"\b(?:unsigned|size_t|uint(?:8|16|32|64)_t|uInt|uLong|uLongf|DWORD|ULONG|UINT|WORD|BYTE|gsize|guint|apr_size_t|XML_Size)\b",
                p_clean,
            ):
                unsigned_vars.add(pname)
            elif re.search(r"\b(?:int|long|short|ssize_t|int(?:8|16|32|64)_t|gint|XML_Index)\b", p_clean):
                signed_vars.add(pname)

    # K&R C parameter type declarations between `)` and `{`
    if kr_decls:
        unsigned_vars.update(_C_UNSIGNED_DECL_RE.findall(kr_decls))
        signed_vars.update(set(_C_SIGNED_DECL_RE.findall(kr_decls)) - unsigned_vars)

    return _ParsedFuncRecord(
        name=fn_name,
        file_path=file_path,
        start_line=start_line,
        end_line=end_line,
        params=params,
        unsigned_vars=unsigned_vars,
        signed_vars=signed_vars,
        is_internal=is_internal,
        is_void_return=is_void_return,
        header=header,
        body=body,
        full_code=cleaned,
    )


_FAST_FUNC_HEAD_RE = re.compile(
    r"^[ \t]*(?:[A-Za-z_~][\w:<>&*, \t]{0,160}?)"
    r"([A-Za-z_]\w*)[ \t]*\(([^;{}]{0,420})\)"
    r"(?:[ \t]*(?:const|override|final|noexcept)[ \t]*)*"
    r"(?:\r?\n(?:[ \t]+[A-Za-z_][\w \t,*]*;[ \t]*\r?\n){1,6})?"
    r"[ \t]*\r?\n?[ \t]*\{",
    re.MULTILINE,
)


def _extract_functions_from_c_text(text: str, rel_path: str) -> list[_ParsedFuncRecord]:
    if "{" not in text or "(" not in text:
        return []
    cleaned = _clean_code_for_smt(text)
    out: list[_ParsedFuncRecord] = []
    seen_spans: set[tuple[int, int]] = set()
    next_min_pos = 0

    for m in _FAST_FUNC_HEAD_RE.finditer(cleaned):
        if m.start() < next_min_pos:
            continue
        fn_cand = m.group(1).strip()
        if not fn_cand or fn_cand in CPP_KEYWORDS:
            continue
        # Reject struct/array initializer `= {`
        head_prefix = cleaned[m.start() : m.end() - 1]
        if "=" in head_prefix.split("(")[0]:
            continue
        open_b = m.end() - 1
        if open_b < 0 or open_b >= len(cleaned) or cleaned[open_b] != "{":
            continue
        close_b = find_matching_brace_c_style(cleaned, open_b)
        if close_b == -1:
            continue
        next_min_pos = close_b + 1
        s_ln = offset_to_line(cleaned, m.start())
        e_ln = offset_to_line(cleaned, close_b)
        if (s_ln, e_ln) in seen_spans:
            continue
        seen_spans.add((s_ln, e_ln))
        rec = _parse_c_func_signature_and_body(
            cleaned[m.start() : close_b + 1],
            fallback_name=fn_cand,
            file_path=rel_path,
            start_line=s_ln,
            end_line=e_ln,
        )
        if rec is not None:
            out.append(rec)
    return out


_BASE_ONE_ARG_ALLOC_RE = re.compile(
    r"(?:\b(?:malloc|kmalloc|kzalloc|vmalloc|kvmalloc|safemalloc|av_malloc|OPENSSL_malloc|cJSON_malloc|g_malloc|xmalloc|alloca|valloc)"
    r"|(?:->|\.)\s*(?:allocate|malloc_fcn|alloc_fn))\s*\("
)
_BASE_TWO_ARG_REALLOC_RE = re.compile(
    r"(?:\b(?:realloc|krealloc|saferealloc|g_realloc|xrealloc|MALLOC|REALLOC)"
    r"|(?:->|\.)\s*(?:reallocate|realloc_fcn|realloc_fn))\s*\("
)
_BASE_CALLOC_HEAD_RE = re.compile(
    r"\b(?:calloc|kcalloc|g_malloc0_n|g_malloc_n)\s*\("
)
_BASE_NEW_ARR_RE = re.compile(
    r"\bnew\s+(?:unsigned\s+)?(?:char|uint8_t|int8_t|byte)\s*\[\s*([^;\]]+?)\s*\]"
)


def _extract_base_alloc_sites(
    code: str,
    known_wrappers: dict[str, AllocWrapperSummary] | None = None,
) -> list[tuple[int, str, str | None, str]]:
    """Find allocation sites in `code`: returns `(match_start, alloc_expr, wrapper_name, wrapper_guard_prefix)`."""
    sites: list[tuple[int, str, str | None, str]] = []
    for m1 in _BASE_ONE_ARG_ALLOC_RE.finditer(code):
        pc = _extract_call_at(code, m1.end() - 1)
        if pc and len(pc[0]) >= 1 and pc[0][0]:
            sites.append((m1.start(), pc[0][0].strip(), None, ""))
    for m2 in _BASE_TWO_ARG_REALLOC_RE.finditer(code):
        pc = _extract_call_at(code, m2.end() - 1)
        if pc and len(pc[0]) >= 2:
            sz_arg = pc[0][-1].strip() if len(pc[0]) == 3 else pc[0][1].strip()
            if sz_arg:
                sites.append((m2.start(), sz_arg, None, ""))
    for mc in _BASE_CALLOC_HEAD_RE.finditer(code):
        pc = _extract_call_at(code, mc.end() - 1)
        if pc and len(pc[0]) >= 2 and pc[0][0] and pc[0][1]:
            sites.append((mc.start(), f"({pc[0][0].strip()}) * ({pc[0][1].strip()})", None, ""))
    for mn in _BASE_NEW_ARR_RE.finditer(code):
        if mn.group(1).strip():
            sites.append((mn.start(), mn.group(1).strip(), None, ""))

    if known_wrappers:
        w_names = sorted(known_wrappers.keys(), key=len, reverse=True)
        if w_names:
            w_pat = re.compile(r"\b(" + "|".join(re.escape(w) for w in w_names) + r")\s*\(")
            for wm in w_pat.finditer(code):
                wname = wm.group(1)
                wsum = known_wrappers[wname]
                parsed_call = _extract_call_at(code, wm.end() - 1)
                if parsed_call is None:
                    continue
                args, _ = parsed_call
                if len(args) != len(wsum.params):
                    continue
                aliases = _extract_top_level_aliases(code[: wm.start()])
                resolved_args = [_expand_with_aliases(a, aliases) for a in args]
                pmap = dict(zip(wsum.params, resolved_args))
                inst_expr = _substitute_params(wsum.alloc_expr, pmap)
                inst_guards = _substitute_params(wsum.guard_prefix, pmap) if wsum.guard_prefix else ""
                sites.append((wm.start(), inst_expr, wname, inst_guards))

    sites.sort(key=lambda x: x[0])
    return sites


def _discover_alloc_wrappers(
    funcs: list[_ParsedFuncRecord],
    raw_texts: list[str],
) -> dict[str, AllocWrapperSummary]:
    """Discover custom function & `#define` macro allocation wrappers (2-hop transitive closure)."""
    wrappers: dict[str, AllocWrapperSummary] = {}

    # 1. Macro allocator wrappers: `#define MY_ALLOC(ctx, n, sz) ...`
    for txt in raw_texts:
        for mm in _MACRO_ALLOC_DEF_RE.finditer(txt):
            mname = mm.group(1).strip()
            if mname in _STD_ALLOC_NAMES or mname in {"FREE", "ZFREE", "SAFE_FREE"}:
                continue
            params = [p.strip() for p in mm.group(2).split(",") if p.strip() and re.fullmatch(r"[A-Za-z_]\w*", p.strip())]
            if not params:
                continue
            rhs = mm.group(3).replace("\\\n", " ").replace("\\\r\n", " ").strip()
            alloc_expr = ""
            sub_sites = _extract_base_alloc_sites(rhs)
            if sub_sites:
                alloc_expr = sub_sites[0][1]
            elif re.search(r"->\s*zalloc\b", rhs) and len(params) >= 3:
                # zlib-style `(*((strm)->zalloc))((strm)->opaque, (items), (size))`
                alloc_expr = f"({params[-2]}) * ({params[-1]})"
            if alloc_expr:
                used_ids = set(_IDENT_RE.findall(_normalize_sizeof(alloc_expr)))
                if (used_ids & set(params)) and _is_pure_arith_expr(alloc_expr):
                    wrappers[mname] = AllocWrapperSummary(
                        name=mname,
                        kind="macro",
                        params=params,
                        unsigned_params=set(),
                        signed_params=set(),
                        alloc_expr=alloc_expr,
                        guard_prefix="",
                    )

    # 2. Function allocation wrappers (2 passes for wrapper-calling-wrapper)
    for _pass in range(2):
        added = False
        for fn in funcs:
            if (
                fn.name in wrappers
                or fn.name in _STD_ALLOC_NAMES
                or fn.name == "main"
                or fn.is_void_return
                or not fn.params
            ):
                continue
            # Must look like an allocator wrapper: returns allocated pointer (not a large unrelated business function)
            if fn.end_line - fn.start_line > 65:
                continue
            sites = _extract_base_alloc_sites(fn.body, known_wrappers=wrappers)
            if not sites:
                continue
            pos, raw_expr, _, sub_guard = sites[0]
            prefix = fn.body[:pos]
            aliases = _extract_top_level_aliases(prefix)
            resolved_expr = _expand_with_aliases(raw_expr, aliases)
            if not _is_pure_arith_expr(resolved_expr):
                continue
            expr_ids = set(_IDENT_RE.findall(_normalize_sizeof(resolved_expr)))
            param_set = set(fn.params)
            # Every symbolic variable in the wrapper's alloc expression must be one of its formal parameters (or macro const)
            non_const_ids = {x for x in expr_ids if x not in _MACRO_CONST_VALS}
            if not non_const_ids or not non_const_ids.issubset(param_set):
                continue
            # Ensure the function returns a pointer/result (not freeing and returning an int status without returning buffer)
            if "return" not in fn.body:
                continue
            combined_guard_prefix = (sub_guard + "\n" + prefix).strip() if sub_guard else prefix
            wrappers[fn.name] = AllocWrapperSummary(
                name=fn.name,
                kind="function",
                params=list(fn.params),
                unsigned_params=set(fn.unsigned_vars & param_set),
                signed_params=set(fn.signed_vars & param_set),
                alloc_expr=resolved_expr,
                guard_prefix=combined_guard_prefix,
            )
            added = True
        if not added:
            break

    return wrappers


_SIMPLE_CMP_CHECK_RE = re.compile(r"^\s*(.+?)\s*(<=|>=|==|!=|<|>)\s*(.+?)\s*$")


def _is_valid_param_cmp_atom(atom: str, allowed_params: set[str]) -> bool:
    m = _SIMPLE_CMP_CHECK_RE.match(atom)
    if not m:
        return False
    lhs, rhs = m.group(1), m.group(3)
    if not (_is_pure_arith_expr(lhs) and _is_pure_arith_expr(rhs)):
        return False
    ids = {
        x
        for x in _IDENT_RE.findall(_normalize_sizeof(lhs + " " + rhs))
        if x not in _MACRO_CONST_VALS
    }
    return bool(ids) and ids.issubset(allowed_params)


def _discover_validator_summaries(funcs: list[_ParsedFuncRecord]) -> dict[str, ValidatorSummary]:
    """Summarize cross-function length/bounds validator postconditions over formal parameters."""
    summaries: dict[str, ValidatorSummary] = {}

    for fn in funcs:
        if not fn.params or len(fn.params) > 6 or fn.end_line - fn.start_line > 60:
            continue
        if fn.name in _STD_ALLOC_NAMES or fn.name == "main":
            continue

        param_set = set(fn.params)
        aliases = _extract_top_level_aliases(fn.body)

        # Case 1: Single direct boolean return `return a >= 0 && a <= max_a && a + b <= cap;`
        ret_matches = list(re.finditer(r"\breturn\s+([^;]+?)\s*;", fn.body))
        if len(ret_matches) == 1 and not fn.is_void_return and "if" not in fn.body[: ret_matches[0].start()]:
            ret_expr = _expand_with_aliases(ret_matches[0].group(1).strip(), aliases)
            # Strip outer parens if balanced
            ret_expr = _strip_outer_parens(ret_expr)
            if "||" not in ret_expr:
                conjuncts = [c.strip() for c in ret_expr.split("&&") if c.strip()]
                post: list[tuple[str, Any, bool]] = []
                ok_all = True
                for cj in conjuncts:
                    cj_clean = _strip_outer_parens(cj)
                    if _is_valid_param_cmp_atom(cj_clean, param_set):
                        post.append(("cmp", cj_clean, False))
                    else:
                        ok_all = False
                        break
                if ok_all and post:
                    summaries[fn.name] = ValidatorSummary(
                        name=fn.name,
                        params=list(fn.params),
                        unsigned_params=set(fn.unsigned_vars & param_set),
                        success_mode="truthy",
                        postconditions=post,
                    )
                    continue

        # Case 2: Early-exit guard validator (`if (bad) return false / -1 / abort(); ... return true / 0;`)
        success_mode: str | None = None
        if fn.is_void_return:
            if re.search(r"\b(?:abort|exit|__assert_fail|throw)\b", fn.body):
                success_mode = "no_throw"
        elif ret_matches:
            final_ret = ret_matches[-1].group(1).strip()
            early_rets = [rm.group(1).strip() for rm in ret_matches[:-1]]
            if not early_rets:
                continue
            if final_ret in {"true", "TRUE", "1"} and all(
                er in {"false", "FALSE", "0", "NULL", "nullptr"} for er in early_rets
            ):
                success_mode = "truthy"
            elif final_ret in {"0", "OK", "ERR_OK", "Z_OK"} and all(
                (er.startswith("-") or er.startswith("ERR_") or (er.isdigit() and int(er) != 0))
                for er in early_rets
            ):
                success_mode = "zero"

        if success_mode is None:
            continue

        post_guards: list[tuple[str, Any, bool]] = []
        for em in _C_EARLY_EXIT_IF_RE.finditer(fn.body):
            cond_raw = _expand_with_aliases(em.group(1).strip(), aliases)
            if "||" in cond_raw and "&&" not in cond_raw:
                for part in [p.strip() for p in cond_raw.split("||") if p.strip()]:
                    p_clean = _strip_outer_parens(part)
                    if _is_valid_param_cmp_atom(p_clean, param_set):
                        post_guards.append(("cmp", p_clean, True))
            elif "&&" in cond_raw and "||" not in cond_raw:
                parts = []
                for part in [p.strip() for p in cond_raw.split("&&") if p.strip()]:
                    p_clean = _strip_outer_parens(part)
                    if _is_valid_param_cmp_atom(p_clean, param_set):
                        parts.append(p_clean)
                    else:
                        parts = []
                        break
                if parts:
                    post_guards.append(("not_and", parts, True))
            else:
                c_clean = _strip_outer_parens(cond_raw)
                if _is_valid_param_cmp_atom(c_clean, param_set):
                    post_guards.append(("cmp", c_clean, True))

        if post_guards:
            summaries[fn.name] = ValidatorSummary(
                name=fn.name,
                params=list(fn.params),
                unsigned_params=set(fn.unsigned_vars & param_set),
                success_mode=success_mode,
                postconditions=post_guards,
            )

    return summaries


def build_interproc_z3_context(
    nodes: list[SurfaceNode],
    *,
    source_root: Path | None = None,
    rel_files: list[str] | None = None,
    entry_node_ids: set[str] | None = None,
    max_scan_files: int = 220,
) -> InterprocZ3Context:
    """Build interprocedural summaries (custom allocators, bounds validators, caller sites) for Z3."""
    ctx = InterprocZ3Context(entry_node_ids=set(entry_node_ids or ()))
    funcs: list[_ParsedFuncRecord] = []
    seen_func_keys: set[tuple[str, str, int]] = set()
    raw_texts: list[str] = []

    # 1. Scan C/C++/header files from source_root if available (captures helper validators & macros not in SurfaceNodes)
    if source_root is not None and source_root.is_dir():
        cand_rels: list[str] = []
        if rel_files:
            cand_rels = [
                r for r in rel_files
                if Path(r).suffix.lower() in {".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".hh"}
            ]
        else:
            cand_rels = sorted(
                {
                    n.file_path
                    for n in nodes
                    if Path(n.file_path).suffix.lower() in {".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".hh"}
                }
            )
        # Prioritize headers and files containing candidate nodes
        node_files = {n.file_path for n in nodes}
        cand_rels.sort(key=lambda r: (0 if r in node_files else (1 if r.endswith((".h", ".hpp")) else 2), r))

        for rel in cand_rels[:max_scan_files]:
            fp = source_root / rel
            try:
                if not fp.is_file() or fp.stat().st_size > 300_000:
                    continue
                txt = fp.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            cleaned_txt = _clean_code_for_smt(txt)
            raw_texts.append(cleaned_txt)
            if rel.lower().endswith((".h", ".hpp", ".hh", ".hxx")):
                for pm in _HEADER_PROTO_RE.finditer(cleaned_txt):
                    fn_p = pm.group(1)
                    if fn_p not in CPP_KEYWORDS:
                        ctx.header_declared_funcs.add(fn_p)
            for rec in _extract_functions_from_c_text(txt, rel):
                key = (rec.file_path, rec.name, rec.start_line)
                if key not in seen_func_keys:
                    seen_func_keys.add(key)
                    funcs.append(rec)

    # 2. Always also parse every C/C++/Java SurfaceNode snippet (handles standalone unit tests with no source_root)
    for n in nodes:
        if n.language not in {"c", "cpp", "java", "kotlin"} or not n.snippet:
            continue
        cleaned_snip = _clean_code_for_smt(n.snippet)
        raw_texts.append(cleaned_snip)
        rec = _parse_c_func_signature_and_body(
            n.snippet,
            fallback_name=n.method_name,
            file_path=n.file_path,
            start_line=n.start_line,
            end_line=n.end_line,
        )
        if rec is not None:
            key = (rec.file_path, rec.name, rec.start_line)
            if key not in seen_func_keys:
                seen_func_keys.add(key)
                funcs.append(rec)

    if any(f.name == "main" for f in funcs):
        ctx.has_main_entry = True

    # 2b. Harvest simple integer `#define MACRO_CONST (0x400)` definitions
    for txt in raw_texts:
        for mc_m in re.finditer(r"^[ \t]*#[ \t]*define[ \t]+([A-Z][A-Z0-9_]{2,})[ \t]+\(?\s*(0x[0-9a-fA-F]+|\d+)[uUlL]*\s*\)?[ \t]*$", txt, re.MULTILINE):
            val_m = _parse_int_lit(mc_m.group(2))
            if val_m is not None:
                ctx.macro_consts.setdefault(mc_m.group(1), val_m)

    # 3. Discover custom allocation wrappers & cross-function bounds validators
    ctx.alloc_wrappers = _discover_alloc_wrappers(funcs, raw_texts)
    ctx.validators = _discover_validator_summaries(funcs)

    # 4. Collect address-taken function names & direct intra-repo call sites for candidate callees
    known_func_names = {f.name for f in funcs if f.name not in CPP_KEYWORDS and f.name != "main"}
    for n in nodes:
        if n.method_name and n.method_name not in CPP_KEYWORDS and n.method_name != "main":
            known_func_names.add(n.method_name)

    if known_func_names:
        # Detect function-pointer escapes (`= fn;`, `= &fn`, `, fn)`, `, &fn,`) where `fn` is NOT followed by `(`
        for txt in raw_texts:
            for m_fp in re.finditer(r"(?:=|,|\()\s*&?([A-Za-z_]\w*)\b(?!\s*\()", txt):
                cand_fn = m_fp.group(1)
                if cand_fn in known_func_names:
                    ctx.address_taken_funcs.add(cand_fn)

        # Index call sites inside all discovered functions
        call_pat = re.compile(
            r"\b(" + "|".join(re.escape(fn) for fn in sorted(known_func_names, key=len, reverse=True)) + r")\s*\("
        )
        for caller in funcs:
            for cm in call_pat.finditer(caller.body):
                callee_name = cm.group(1)
                if callee_name == caller.name:
                    continue  # Skip self-recursion for base precondition
                parsed_call = _extract_call_at(caller.body, cm.end() - 1)
                if parsed_call is None:
                    continue
                args, _ = parsed_call
                caller_prefix = caller.body[: cm.start()]
                aliases = _extract_top_level_aliases(caller_prefix)
                resolved_args = [_expand_with_aliases(a, aliases) for a in args]
                ctx.caller_sites.setdefault(callee_name, []).append(
                    CallerSiteBound(
                        caller_name=caller.name,
                        caller_file=caller.file_path,
                        args=resolved_args,
                        caller_prefix=caller_prefix,
                        caller_unsigned=set(caller.unsigned_vars),
                        caller_signed=set(caller.signed_vars),
                    )
                )

    return ctx


def promote_custom_alloc_wrapper_callers(
    nodes: list[SurfaceNode],
    indexed_file_entries: list[tuple[Path, str]],
    *,
    source_root: Path,
) -> int:
    """Materialize or enrich C/C++ caller SurfaceNodes invoking custom allocation wrappers with arithmetic sizes."""
    c_entries = [
        (fp, rel)
        for fp, rel in indexed_file_entries
        if fp.suffix.lower() in {".c", ".cc", ".cpp", ".cxx", ".h", ".hpp"}
    ]
    if not c_entries:
        return 0

    funcs: list[_ParsedFuncRecord] = []
    raw_texts: list[str] = []
    full_texts_by_rel: dict[str, str] = {}
    for fp, rel in c_entries[:220]:
        try:
            if not fp.is_file() or fp.stat().st_size > 300_000:
                continue
            txt = fp.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        full_texts_by_rel[rel] = txt
        raw_texts.append(_clean_code_for_smt(txt))
        funcs.extend(_extract_functions_from_c_text(txt, rel))

    wrappers = _discover_alloc_wrappers(funcs, raw_texts)
    if not wrappers:
        return 0

    existing_by_key: dict[tuple[str, str], SurfaceNode] = {
        (n.file_path, n.method_name): n for n in nodes
    }
    w_pat = re.compile(
        r"\b(" + "|".join(re.escape(w) for w in sorted(wrappers.keys(), key=len, reverse=True)) + r")\s*\("
    )

    promoted = 0
    for fn in funcs:
        hit_wrapper: str | None = None
        for wm in w_pat.finditer(fn.body):
            wname = wm.group(1)
            if wname == fn.name:
                continue
            wsum = wrappers[wname]
            parsed_call = _extract_call_at(fn.body, wm.end() - 1)
            if parsed_call is None:
                continue
            args, _ = parsed_call
            if len(args) != len(wsum.params):
                continue
            aliases = _extract_top_level_aliases(fn.body[: wm.start()])
            resolved_args = [_expand_with_aliases(a, aliases) for a in args]
            inst_expr = _substitute_params(wsum.alloc_expr, dict(zip(wsum.params, resolved_args)))
            if re.search(r"[*+]", inst_expr) and _is_pure_arith_expr(inst_expr):
                hit_wrapper = wname
                break
            # Also promote if this wrapper allocates a buffer used in memcpy in the same function
            if _C_MEMCPY_OFF_RE.search(fn.body[wm.start() :]):
                hit_wrapper = wname
                break

        if hit_wrapper is None:
            continue

        existing = existing_by_key.get((fn.file_path, fn.name))
        if existing is not None:
            if "alloc_lifecycle" not in existing.signals:
                existing.signals.append("alloc_lifecycle")
            if "integer_arith_alloc" not in existing.signals:
                existing.signals.append("integer_arith_alloc")
            existing.context["custom_alloc_wrapper_callee"] = hit_wrapper
            continue

        raw_file = full_texts_by_rel.get(fn.file_path, "")
        raw_lines = raw_file.splitlines()
        raw_snip = (
            "\n".join(raw_lines[max(0, fn.start_line - 1) : min(len(raw_lines), fn.end_line)])
            if raw_lines
            else fn.full_code
        )
        lang = "cpp" if Path(fn.file_path).suffix.lower() in {".cc", ".cpp", ".cxx", ".hpp"} else "c"
        cls_name = Path(fn.file_path).stem
        mod_name = str(Path(fn.file_path).parent).replace("\\", "/")
        if mod_name == ".":
            mod_name = ""
        nid = hashlib.sha1(f"{lang}:{fn.file_path}:{fn.start_line}:{fn.name}".encode("utf-8")).hexdigest()[:12]
        new_node = SurfaceNode(
            node_id=nid,
            language=lang,
            file_path=fn.file_path,
            module_name=mod_name,
            class_name=cls_name,
            method_name=fn.name,
            start_line=fn.start_line,
            end_line=fn.end_line,
            line_count=max(1, fn.end_line - fn.start_line + 1),
            signals=["alloc_lifecycle", "integer_arith_alloc"],
            has_guard_check=bool("if" in fn.body),
            priority_score=28.0,
            context={"custom_alloc_wrapper_callee": hit_wrapper},
            snippet=raw_snip,
        )
        nodes.append(new_node)
        existing_by_key[(fn.file_path, fn.name)] = new_node
        promoted += 1

    return promoted
