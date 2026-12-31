"""Python AST-grounded high-SNR K3 violation detectors (deserialization, SSTI, CWE-78/88/89/94/915)."""

from __future__ import annotations

import ast
from ..ir_ssa.py_js.ir_models import (
    _CWE88_DANGEROUS_INLINE_FLAG_RE,
    _CWE88_DANGEROUS_SINK_FLAGS,
    _CWE88_SENSITIVE_BINS as _CWE88_SENSITIVE_BINS_SET,
    _infer_nameless_cwe88_option_validator_guards,
    _is_cwe88_safe_value_flag,
    _normalize_cwe88_binary_name,
)
from ..ir_ssa.py_js.python_lowerer import (
    _py_expr_has_host_colon_template,
    _py_inline_sanitizer_guards,
)
import re
import textwrap

from ..python_parser import _heal_python_source, has_real_python_eval_call

# ---------------------------------------------------------------------------
# 2. Python High-SNR K3 Violation Checks (AST Constant & Sandbox Aware)
# ---------------------------------------------------------------------------

_PY_LINENO_GUTTER_RE = re.compile(r"^[ \t]*\d+:\s?")


def _strip_py_lineno_gutter(code: str) -> str:
    stripped_lines = [_PY_LINENO_GUTTER_RE.sub("", ln) for ln in code.splitlines()]
    return textwrap.dedent("\n".join(stripped_lines))


def _py_ast_dotted(node: ast.AST | None) -> str:
    if node is None:
        return ""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        lhs = _py_ast_dotted(node.value)
        return f"{lhs}.{node.attr}" if lhs else node.attr
    if isinstance(node, ast.Call):
        return _py_ast_dotted(node.func)
    return ""


_PY_STDLIB_CONST_ATTRS: frozenset[str] = frozenset(
    {"os.devnull", "os.path.devnull", "posixpath.devnull", "ntpath.devnull", "os.sep", "os.altsep", "os.extsep"}
)


def _py_ast_is_literal_const(node: ast.AST | None) -> bool:
    if node is None:
        return True
    if isinstance(node, ast.Constant):
        return True
    if isinstance(node, ast.Attribute) and _py_ast_dotted(node) in _PY_STDLIB_CONST_ATTRS:
        return True
    if isinstance(node, ast.IfExp):
        return _py_ast_is_literal_const(node.body) and _py_ast_is_literal_const(node.orelse)
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return all(_py_ast_is_literal_const(e) for e in node.elts)
    if isinstance(node, ast.Dict):
        return all(_py_ast_is_literal_const(k) and _py_ast_is_literal_const(v) for k, v in zip(node.keys, node.values))
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.UAdd, ast.USub)):
        return _py_ast_is_literal_const(node.operand)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return _py_ast_is_literal_const(node.left) and _py_ast_is_literal_const(node.right)
    return False


def _py_ast_is_const_in_env(
    node: ast.AST | None,
    const_vars: set[str],
    const_self_fields: set[str],
) -> bool:
    if _py_ast_is_literal_const(node):
        return True
    if isinstance(node, ast.Name):
        return node.id in const_vars
    if isinstance(node, ast.IfExp):
        return _py_ast_is_const_in_env(node.body, const_vars, const_self_fields) and _py_ast_is_const_in_env(
            node.orelse, const_vars, const_self_fields
        )
    if isinstance(node, ast.Attribute):
        dn = _py_ast_dotted(node)
        if dn in _PY_STDLIB_CONST_ATTRS or dn in const_vars or dn in const_self_fields:
            return True
        if isinstance(node.value, ast.Name) and node.value.id in {"self", "cls"}:
            return f"self.{node.attr}" in const_self_fields
    if isinstance(node, ast.Subscript):
        base_dn = _py_ast_dotted(node.value)
        if base_dn and isinstance(node.slice, ast.Constant) and isinstance(node.slice.value, (str, int)):
            norm_base = f"self.{base_dn.split('.', 1)[1]}" if base_dn.startswith(("self.", "cls.")) else base_dn
            slot_k = f"{norm_base}.{node.slice.value}"
            if slot_k in const_vars or slot_k in const_self_fields or norm_base in const_vars:
                return True
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in {"get", "pop"}:
        base_dn = _py_ast_dotted(node.func.value)
        if base_dn and node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, (str, int)):
            norm_base = f"self.{base_dn.split('.', 1)[1]}" if base_dn.startswith(("self.", "cls.")) else base_dn
            slot_k = f"{norm_base}.{node.args[0].value}"
            default_ok = len(node.args) < 2 or _py_ast_is_const_in_env(node.args[1], const_vars, const_self_fields)
            if default_ok and (slot_k in const_vars or slot_k in const_self_fields or norm_base in const_vars):
                return True
    if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
        return all(_py_ast_is_const_in_env(e, const_vars, const_self_fields) for e in node.elts)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return _py_ast_is_const_in_env(node.left, const_vars, const_self_fields) and _py_ast_is_const_in_env(
            node.right, const_vars, const_self_fields
        )
    return False


def _is_sandboxed_jinja_env_call(node: ast.AST | None) -> bool:
    if not isinstance(node, ast.Call):
        return False
    callee = _py_ast_dotted(node.func).rsplit(".", 1)[-1]
    return callee in {"ImmutableSandboxedEnvironment", "SandboxedEnvironment"}


def _is_template_env_receiver(
    recv_node: ast.AST,
    unsandboxed_env_vars: set[str],
    sandboxed_env_vars: set[str],
) -> bool:
    """Distinguish Jinja2/Django template Environment/Engine `.from_string(...)` from unrelated `ClassName.from_string(...)`."""
    recv_dn = _py_ast_dotted(recv_node)
    if isinstance(recv_node, ast.Call):
        callee_bare = _py_ast_dotted(recv_node.func).rsplit(".", 1)[-1]
        return (
            callee_bare.endswith("Environment")
            or callee_bare in {"Engine", "get_default"}
            or "jinja" in recv_dn.lower()
        )
    if recv_dn in unsandboxed_env_vars or recv_dn in sandboxed_env_vars:
        return True
    tail = recv_dn.rsplit(".", 1)[-1]
    if tail and tail[0].isupper():
        return tail.endswith(("Environment", "Engine"))
    return any(tok in recv_dn.lower() for tok in ("env", "jinja", "template", "tmpl", "engine"))


def _collect_py_ast_const_and_sandbox_env(
    tree: ast.Module,
    verified_guards: set[str],
) -> tuple[set[str], set[str], set[str], set[str]]:
    """Return `(const_vars, const_self_fields, sandboxed_env_vars, unsandboxed_env_vars)`."""
    const_vars: set[str] = {
        g.split(":", 1)[1] for g in verified_guards if g.startswith("param_const:")
    }
    const_self_fields: set[str] = {
        g.split(":", 1)[1] for g in verified_guards if g.startswith("field_const:")
    }
    sandboxed_env_vars: set[str] = set()
    unsandboxed_env_vars: set[str] = set()
    tainted_reassigned: set[str] = set()

    # Walk top-level or function-body statements to collect constant bindings, tuple-loop constants & sandboxed envs
    roots: list[ast.AST] = []
    for st in tree.body:
        if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef)):
            roots.extend(st.body)
        else:
            roots.append(st)

    def _blk_exits(stmts_b: list[ast.AST]) -> bool:
        return bool(stmts_b) and isinstance(stmts_b[-1], (ast.Return, ast.Raise, ast.Continue, ast.Break))

    def _eval_const_block(stmts_b: list[ast.AST], cur_consts: set[str], cur_defined: set[str]) -> tuple[set[str], set[str]]:
        c_env = set(cur_consts)
        d_env = set(cur_defined)

        def _assign_dict_slots(base_name: str, dict_val: ast.AST | None) -> None:
            for existing in [x for x in c_env if x.startswith(base_name + ".")]:
                c_env.discard(existing)
            if isinstance(dict_val, ast.Dict):
                for dk, dv in zip(dict_val.keys, dict_val.values):
                    if dk is None and isinstance(dv, ast.Name):
                        src_d = dv.id
                        for sk in [x for x in list(c_env) if x.startswith(src_d + ".")]:
                            sub_k = sk[len(src_d) + 1 :]
                            c_env.add(f"{base_name}.{sub_k}")
                            d_env.add(f"{base_name}.{sub_k}")
                    elif isinstance(dk, ast.Constant) and isinstance(dk.value, (str, int)):
                        slot = f"{base_name}.{dk.value}"
                        d_env.add(slot)
                        if _py_ast_is_const_in_env(dv, c_env, const_self_fields):
                            c_env.add(slot)
                        else:
                            c_env.discard(slot)
            elif isinstance(dict_val, ast.Call) and _py_ast_dotted(dict_val.func) == "dict" and not dict_val.args:
                for kw in dict_val.keywords:
                    if kw.arg:
                        slot = f"{base_name}.{kw.arg}"
                        d_env.add(slot)
                        if _py_ast_is_const_in_env(kw.value, c_env, const_self_fields):
                            c_env.add(slot)
                        else:
                            c_env.discard(slot)

        for node in stmts_b:
            if isinstance(node, (ast.Assign, ast.AnnAssign)):
                val = node.value
                targets = node.targets if isinstance(node, ast.Assign) else ([node.target] if node.target else [])
                for tgt in targets:
                    if isinstance(tgt, ast.Name):
                        vname = tgt.id
                        d_env.add(vname)
                        if val is not None and _is_sandboxed_jinja_env_call(val):
                            sandboxed_env_vars.add(vname)
                        elif isinstance(val, ast.Call) and _py_ast_dotted(val.func).rsplit(".", 1)[-1] == "Environment":
                            unsandboxed_env_vars.add(vname)
                        _assign_dict_slots(vname, val)
                        if isinstance(val, ast.Name):
                            for sk in [x for x in list(c_env) if x.startswith(val.id + ".")]:
                                sub_k = sk[len(val.id) + 1 :]
                                c_env.add(f"{vname}.{sub_k}")
                                d_env.add(f"{vname}.{sub_k}")
                        if val is not None and _py_ast_is_const_in_env(val, c_env, const_self_fields):
                            c_env.add(vname)
                        else:
                            c_env.discard(vname)
                    elif isinstance(tgt, ast.Subscript):
                        b_dn = _py_ast_dotted(tgt.value)
                        if b_dn:
                            nb = f"self.{b_dn.split('.', 1)[1]}" if b_dn.startswith(("self.", "cls.")) else b_dn
                            if isinstance(tgt.slice, ast.Constant) and isinstance(tgt.slice.value, (str, int)):
                                slot = f"{nb}.{tgt.slice.value}"
                                d_env.add(slot)
                                if val is not None and _py_ast_is_const_in_env(val, c_env, const_self_fields):
                                    c_env.add(slot)
                                    if not (val is not None and _py_ast_is_const_in_env(val, c_env, const_self_fields)):
                                        c_env.discard(nb)
                                else:
                                    c_env.discard(slot)
                                    c_env.discard(nb)
                            else:
                                c_env.discard(nb)
                                for sk in [x for x in list(c_env) if x.startswith(nb + ".")]:
                                    c_env.discard(sk)
                    elif isinstance(tgt, ast.Attribute):
                        dn_t = _py_ast_dotted(tgt)
                        if isinstance(tgt.value, ast.Name) and tgt.value.id in {"self", "cls"}:
                            fkey = f"self.{tgt.attr}"
                            if val is not None and _is_sandboxed_jinja_env_call(val):
                                sandboxed_env_vars.add(fkey)
                            elif isinstance(val, ast.Call) and _py_ast_dotted(val.func).rsplit(".", 1)[-1] == "Environment":
                                unsandboxed_env_vars.add(fkey)
                            if val is not None and not _py_ast_is_const_in_env(val, c_env, const_self_fields):
                                const_self_fields.discard(fkey)
                        elif dn_t:
                            d_env.add(dn_t)
                            if val is not None and _py_ast_is_const_in_env(val, c_env, const_self_fields):
                                c_env.add(dn_t)
                            else:
                                c_env.discard(dn_t)
            elif isinstance(node, ast.AugAssign):
                if isinstance(node.target, ast.Name):
                    vname = node.target.id
                    d_env.add(vname)
                    if not (vname in c_env and _py_ast_is_const_in_env(node.value, c_env, const_self_fields)):
                        c_env.discard(vname)
            elif isinstance(node, ast.Expr) and isinstance(node.value, ast.Call) and isinstance(node.value.func, ast.Attribute):
                b_dn = _py_ast_dotted(node.value.func.value)
                m_attr = node.value.func.attr
                if b_dn and m_attr == "update":
                    if node.value.args and isinstance(node.value.args[0], ast.Dict):
                        for dk, dv in zip(node.value.args[0].keys, node.value.args[0].values):
                            if isinstance(dk, ast.Constant) and isinstance(dk.value, (str, int)):
                                slot = f"{b_dn}.{dk.value}"
                                d_env.add(slot)
                                if _py_ast_is_const_in_env(dv, c_env, const_self_fields):
                                    c_env.add(slot)
                                else:
                                    c_env.discard(slot)
                                    c_env.discard(b_dn)
                            else:
                                c_env.discard(b_dn)
                                for sk in [x for x in list(c_env) if x.startswith(b_dn + ".")]:
                                    c_env.discard(sk)
                    elif node.value.args:
                        c_env.discard(b_dn)
                        for sk in [x for x in list(c_env) if x.startswith(b_dn + ".")]:
                            c_env.discard(sk)
                    for kw in node.value.keywords:
                        if kw.arg:
                            slot = f"{b_dn}.{kw.arg}"
                            d_env.add(slot)
                            if _py_ast_is_const_in_env(kw.value, c_env, const_self_fields):
                                c_env.add(slot)
                            else:
                                c_env.discard(slot)
                                c_env.discard(b_dn)
            elif isinstance(node, ast.If):
                t_ex = _blk_exits(node.body)
                e_ex = bool(node.orelse) and _blk_exits(node.orelse)
                c_then, d_then = _eval_const_block(node.body, c_env, d_env)
                c_else, d_else = _eval_const_block(node.orelse, c_env, d_env) if node.orelse else (set(c_env), set(d_env))
                live_pairs: list[tuple[set[str], set[str]]] = []
                if not t_ex:
                    live_pairs.append((c_then, d_then))
                if not e_ex:
                    live_pairs.append((c_else, d_else))
                if len(live_pairs) == 1:
                    c_env, d_env = live_pairs[0]
                elif len(live_pairs) == 2:
                    (c1, d1), (c2, d2) = live_pairs
                    d_union = d1 | d2
                    joined_c: set[str] = set()
                    for v in d_union:
                        v_ok_1 = (v in c1) or (v not in d1)
                        v_ok_2 = (v in c2) or (v not in d2)
                        if v_ok_1 and v_ok_2 and ((v in c1) or (v in c2)):
                            joined_c.add(v)
                    c_env, d_env = joined_c, d_union
            elif isinstance(node, (ast.For, ast.AsyncFor)):
                it = node.iter
                tgt = node.target
                if isinstance(tgt, ast.Name):
                    d_env.add(tgt.id)
                    if _py_ast_is_const_in_env(it, c_env, const_self_fields):
                        c_env.add(tgt.id)
                    else:
                        c_env.discard(tgt.id)
                elif (
                    isinstance(tgt, (ast.Tuple, ast.List))
                    and isinstance(it, (ast.Tuple, ast.List, ast.Set))
                    and it.elts
                    and all(isinstance(row, (ast.Tuple, ast.List)) for row in it.elts)
                ):
                    for slot_idx, slot_tgt in enumerate(tgt.elts):
                        if isinstance(slot_tgt, ast.Name):
                            d_env.add(slot_tgt.id)
                            if all(
                                slot_idx < len(row.elts) and _py_ast_is_const_in_env(row.elts[slot_idx], c_env, const_self_fields)
                                for row in it.elts
                            ):
                                c_env.add(slot_tgt.id)
                            else:
                                c_env.discard(slot_tgt.id)
                c_body, d_body = _eval_const_block(node.body, c_env, d_env)
                # Loop body runs >=0 times: keep only constants invariant across entry & loop body
                c_env = {v for v in (c_env | c_body) if ((v in c_env or v not in d_env) and (v in c_body or v not in d_body))}
                d_env |= d_body
            elif isinstance(node, (ast.While, ast.With, ast.AsyncWith)):
                c_body, d_body = _eval_const_block(node.body, c_env, d_env)
                if isinstance(node, ast.While):
                    c_env = {v for v in (c_env | c_body) if ((v in c_env or v not in d_env) and (v in c_body or v not in d_body))}
                    d_env |= d_body
                else:
                    c_env, d_env = c_body, d_body
            elif isinstance(node, ast.Try):
                c_try, d_try = _eval_const_block(node.body, c_env, d_env)
                live_t: list[tuple[set[str], set[str]]] = []
                if not _blk_exits(node.body):
                    live_t.append((c_try, d_try))
                for h in node.handlers:
                    c_h, d_h = _eval_const_block(h.body, c_env, d_env)
                    if not _blk_exits(h.body):
                        live_t.append((c_h, d_h))
                if live_t:
                    d_u = set().union(*(d for _, d in live_t))
                    c_u = {
                        v for v in d_u
                        if any(v in c for c, _ in live_t) and all((v in c or v not in d) for c, d in live_t)
                    }
                    c_env, d_env = c_u, d_u
                if node.finalbody:
                    c_env, d_env = _eval_const_block(node.finalbody, c_env, d_env)
        return c_env, d_env

    init_defined: set[str] = set(const_vars)
    for st in tree.body:
        if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for a_obj in [*st.args.posonlyargs, *st.args.args, *st.args.kwonlyargs]:
                init_defined.add(a_obj.arg)
    const_vars, _ = _eval_const_block(roots, const_vars, init_defined)

    return const_vars, const_self_fields, sandboxed_env_vars, unsandboxed_env_vars


def _sql_expr_has_non_const_interpolation(
    expr: ast.AST | None,
    const_vars: set[str],
    const_self_fields: set[str],
) -> bool:
    """True iff `expr` constructs a SQL query via f-string / `%` / `+` / `.format` with at least one non-constant term."""
    if expr is None or _py_ast_is_const_in_env(expr, const_vars, const_self_fields):
        return False

    for sub in ast.walk(expr):
        if isinstance(sub, ast.JoinedStr):
            for part in sub.values:
                if isinstance(part, ast.FormattedValue) and not _py_ast_is_const_in_env(
                    part.value, const_vars, const_self_fields
                ):
                    return True
        elif isinstance(sub, ast.BinOp) and isinstance(sub.op, ast.Add):
            if not (
                _py_ast_is_const_in_env(sub.left, const_vars, const_self_fields)
                and _py_ast_is_const_in_env(sub.right, const_vars, const_self_fields)
            ):
                return True
        elif isinstance(sub, ast.BinOp) and isinstance(sub.op, ast.Mod):
            rhs = sub.right
            if isinstance(rhs, (ast.Tuple, ast.List)):
                if any(not _py_ast_is_const_in_env(e, const_vars, const_self_fields) for e in rhs.elts):
                    return True
            elif not _py_ast_is_const_in_env(rhs, const_vars, const_self_fields):
                return True
        elif isinstance(sub, ast.Call) and isinstance(sub.func, ast.Attribute) and sub.func.attr == "format":
            fmt_terms = [*sub.args, *(kw.value for kw in sub.keywords if kw.value is not None)]
            if any(not _py_ast_is_const_in_env(t, const_vars, const_self_fields) for t in fmt_terms):
                return True
    return False


def _detect_python_cwe88_ast(
    tree: ast.Module | None,
    code: str,
    const_vars: set[str],
    const_self_fields: set[str],
) -> bool:
    """Intra-procedural AST fallback for Python CWE-88 non-shell argument/option injection across CLI binaries."""
    if tree is None:
        return False
    inferred_opt = _infer_nameless_cwe88_option_validator_guards(code)
    has_no_dash = "opt_nodash" in inferred_opt or bool(
        re.search(r"startswith\s*\(\s*['\"]-['\"]\s*\)|\^\[[A-Za-z0-9_.@:/]+|os\.path\.(?:abspath|realpath)\s*\(", code)
    )
    has_http_proto = bool(
        re.search(r"startswith\s*\(\s*\(?\s*['\"]https?://|\.scheme\s+in\b[^:\n]*(?:http|https)|https\?://", code)
    )
    has_git_proto = has_http_proto or bool(re.search(r"check_unsafe_protocols|::", code))
    has_scp_proto = bool(re.search(r"['\"]:['\"]\s+(?:not\s+)?in\b|os\.path\.(?:abspath|realpath)\s*\(", code))
    has_git_opt = ("opt_flags:git" in inferred_opt) or bool(re.search(r"check_unsafe_options|--upload-pack", code))

    fn_has_kwarg = any(
        isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.args.kwarg is not None
        for n in ast.walk(tree)
    )

    local_str_consts: dict[str, str] = {}
    local_built_lists: set[str] = set()
    for st_n in ast.walk(tree):
        if isinstance(st_n, ast.Assign) and len(st_n.targets) == 1 and isinstance(st_n.targets[0], ast.Name):
            tn = st_n.targets[0].id
            if isinstance(st_n.value, ast.Constant) and isinstance(st_n.value.value, str):
                local_str_consts[tn] = st_n.value.value
            elif isinstance(st_n.value, ast.List) and any(
                isinstance(e, ast.Constant) and isinstance(e.value, str) and e.value.startswith("-")
                for e in st_n.value.elts
            ):
                local_built_lists.add(tn)

    def _has_bin_opt_guard(b: str) -> bool:
        if b == "git":
            return has_git_opt
        return (f"opt_flags:{b}" in inferred_opt) or ("opt_flags:ssh" in inferred_opt and b == "scp")

    for sub in ast.walk(tree):
        if not isinstance(sub, ast.Call):
            continue
        fn_dn = _py_ast_dotted(sub.func)
        bare = fn_dn.rsplit(".", 1)[-1]
        kw_map = {kw.arg: kw.value for kw in sub.keywords if kw.arg}

        is_subproc = (
            fn_dn.startswith("subprocess.") and bare in {"Popen", "run", "call", "check_call", "check_output"}
        ) or (
            fn_dn.startswith("os.") and bare in {"execv", "execve", "execvp", "execvpe", "spawnv", "spawnve", "spawnvp", "spawnvpe"}
        )
        is_async_exec = bare == "create_subprocess_exec" and fn_dn in {"asyncio.create_subprocess_exec", "create_subprocess_exec"}

        # Case A: Non-shell `subprocess.*`, `os.execv*`, or `asyncio.create_subprocess_exec`
        if is_subproc or is_async_exec:
            sh = kw_map.get("shell")
            if isinstance(sh, ast.Constant) and sh.value is True:
                continue
            raw_elts: list[ast.AST] = []
            has_appended_bag = False
            if is_async_exec:
                for an in sub.args:
                    if isinstance(an, ast.Starred) and isinstance(an.value, (ast.Tuple, ast.List)):
                        raw_elts.extend(an.value.elts)
                    else:
                        raw_elts.append(an)
            else:
                a0 = sub.args[0] if sub.args else kw_map.get("args")
                while isinstance(a0, ast.BinOp) and isinstance(a0.op, ast.Add):
                    if isinstance(a0.right, (ast.List, ast.Tuple)):
                        raw_elts = list(a0.right.elts) + raw_elts
                    elif not _py_ast_is_const_in_env(a0.right, const_vars, const_self_fields):
                        has_appended_bag = True
                    a0 = a0.left
                if not isinstance(a0, (ast.List, ast.Tuple)) or not a0.elts:
                    continue
                raw_elts = list(a0.elts) + raw_elts

            if not raw_elts:
                continue
            e0 = raw_elts[0]
            if isinstance(e0, ast.Constant) and isinstance(e0.value, str):
                bin_base = _normalize_cwe88_binary_name(f'"{e0.value}"', local_str_consts)
            elif isinstance(e0, ast.Name):
                bin_base = _normalize_cwe88_binary_name(e0.id, local_str_consts)
            else:
                bin_base = ""
            if bin_base not in _CWE88_SENSITIVE_BINS_SET:
                continue

            elts = raw_elts[1:]
            lit_toks = [
                (e.value if (isinstance(e, ast.Constant) and isinstance(e.value, str)) else (local_str_consts.get(e.id) if isinstance(e, ast.Name) else None))
                for e in elts
            ]
            if bin_base == "ssh" and "-G" in lit_toks:
                continue
            subcmd = lit_toks[0] if (lit_toks and lit_toks[0] is not None and not lit_toks[0].startswith("-")) else ""
            if bin_base == "git" and subcmd and subcmd not in {"clone", "fetch", "pull", "push", "ls-remote", "archive", "remote"}:
                continue

            seen_delim = False
            consume_safe = False
            consume_danger = False
            has_curl_proto_lock = False
            dyn_nodes: list[ast.AST] = []

            for idx_e, elt in enumerate(elts):
                lv = lit_toks[idx_e]
                if lv == "--":
                    seen_delim = True
                    consume_safe = False
                    consume_danger = False
                    continue
                if idx_e == 0 and subcmd:
                    continue
                if not seen_delim and lv is not None:
                    if bin_base == "curl" and (lv == "--proto" or lv.startswith("--proto=")):
                        has_curl_proto_lock = True
                    if consume_safe or consume_danger:
                        consume_safe = False
                        consume_danger = False
                        continue
                    if lv in _CWE88_DANGEROUS_SINK_FLAGS.get(bin_base, ()):
                        consume_danger = True
                        continue
                    if _is_cwe88_safe_value_flag(bin_base, lv):
                        consume_safe = True
                        continue
                    continue
                if bin_base == "find" and lv is not None:
                    if consume_safe or consume_danger:
                        consume_safe = False
                        consume_danger = False
                        continue
                    if lv in _CWE88_DANGEROUS_SINK_FLAGS["find"]:
                        consume_danger = True
                        continue
                    if _is_cwe88_safe_value_flag("find", lv):
                        consume_safe = True
                        continue
                    continue

                if isinstance(elt, ast.Starred):
                    consume_safe = False
                    consume_danger = False
                    if isinstance(elt.value, ast.Name) and (elt.value.id in const_vars or elt.value.id in local_built_lists):
                        continue
                    if (not seen_delim or bin_base == "find") and not (_has_bin_opt_guard(bin_base) or has_no_dash):
                        return True
                    dyn_nodes.append(elt.value)
                    continue

                is_c = _py_ast_is_const_in_env(elt, const_vars, const_self_fields)
                if is_c:
                    consume_safe = False
                    consume_danger = False
                    continue
                if consume_danger:
                    consume_danger = False
                    if not _has_bin_opt_guard(bin_base):
                        return True
                    continue
                if consume_safe:
                    prev_lv = lit_toks[idx_e - 1] if idx_e >= 1 else ""
                    consume_safe = False
                    if (
                        bin_base == "tar"
                        and prev_lv
                        and (prev_lv in {"-f", "--file"} or re.fullmatch(r"-[A-Za-z0-9]*f", prev_lv))
                        and "--force-local" not in lit_toks
                        and "--" not in lit_toks
                    ):
                        ig_f, _ = _py_inline_sanitizer_guards(elt)
                        if "opt_nodash" not in ig_f and not (has_no_dash or _has_bin_opt_guard("tar")):
                            return True
                    continue
                elt_src = ast.unparse(elt) if hasattr(ast, "unparse") else ""
                d_pat = _CWE88_DANGEROUS_INLINE_FLAG_RE.get(bin_base)
                if not seen_delim and d_pat is not None and d_pat.search(elt_src):
                    if not _has_bin_opt_guard(bin_base):
                        return True
                    continue
                ig_e, _ = _py_inline_sanitizer_guards(elt)
                if "opt_nodash" in ig_e:
                    continue
                dyn_nodes.append(elt)
                if not seen_delim or bin_base == "find":
                    if bin_base == "curl" and has_http_proto:
                        pass
                    elif not (has_no_dash or _has_bin_opt_guard(bin_base)):
                        return True

            if has_appended_bag and (not seen_delim or bin_base == "find") and not (_has_bin_opt_guard(bin_base) or has_no_dash):
                return True
            if bin_base == "git" and subcmd in {"clone", "fetch", "pull", "push", "ls-remote"} and dyn_nodes and not has_git_proto:
                return True
            if bin_base == "curl" and not has_curl_proto_lock and dyn_nodes and not has_http_proto:
                return True
            if bin_base == "scp" and len(dyn_nodes) >= 2:
                if any(_py_expr_has_host_colon_template(n) for n in dyn_nodes) and not has_scp_proto:
                    return True

        # Case B: `<git_obj>.<subcmd>(*args, **kwargs)` CLI proxy
        if isinstance(sub.func, ast.Attribute) and bare in {"clone", "fetch", "pull", "push", "ls_remote", "archive", "remote"}:
            recv_dn = _py_ast_dotted(sub.func.value)
            if not (recv_dn == "git" or recv_dn.endswith(".git")):
                continue
            if bare == "remote":
                if not sub.args:
                    continue
                a0 = sub.args[0]
                is_url_sub = (
                    (isinstance(a0, ast.Constant) and a0.value in {"add", "set-url"})
                    or (isinstance(a0, ast.Name) and re.search(rf"\b{re.escape(a0.id)}\s*=\s*['\"](?:add|set-url)['\"]", code))
                )
                if not is_url_sub:
                    continue
            seen_delim = False
            for arg_n in sub.args:
                if isinstance(arg_n, ast.Constant) and arg_n.value == "--":
                    seen_delim = True
                    continue
                is_c = not isinstance(arg_n, ast.Starred) and _py_ast_is_const_in_env(arg_n, const_vars, const_self_fields)
                if isinstance(arg_n, ast.Name) and arg_n.id in {"self", "cls"}:
                    continue
                if not is_c and not seen_delim and not has_git_opt:
                    return True
            if not seen_delim:
                return True
            if bare in {"clone", "fetch", "pull", "push", "ls_remote", "remote"} and not has_git_proto:
                return True
            if bare in {"clone", "fetch", "pull", "push"} and fn_has_kwarg:
                forwards_kwargs = any(kw.arg is None for kw in sub.keywords)
                if forwards_kwargs and not re.search(r"check_unsafe_options\s*\([^)]*kwargs", code):
                    return True
    return False


def detect_python_k3_violations(
    code: str,
    signals: list[str],
    *,
    verified_guards: set[str] | None = None,
) -> list[str]:
    """Deterministic Python K3 explicit violation checks honoring AST constants, SandboxedEnvironment & dominance guards."""
    viols: list[str] = []
    vg = verified_guards or set()
    if "infeasible_path" in vg:
        return viols
    has_escape_guard = "escape" in vg
    has_numeric_narrowing = has_escape_guard or bool(
        re.search(
            r"\bisinstance\s*\([^)]*(?:int|float|bool|UUID)\b|"
            r"\b(?:int|float|uuid\.UUID)\s*\([^;\n)]+\)",
            code,
        )
    )

    clean_src = _strip_py_lineno_gutter(code)
    tree, _ = _heal_python_source(clean_src)
    const_vars: set[str] = set()
    const_self_fields: set[str] = set()
    sandboxed_env_vars: set[str] = set()
    unsandboxed_env_vars: set[str] = set()
    if tree is not None:
        const_vars, const_self_fields, sandboxed_env_vars, unsandboxed_env_vars = _collect_py_ast_const_and_sandbox_env(tree, vg)

    # 1. CWE-502 Unsafe Deserialization
    if "deserialization_reflect" in signals and not ("zmq_rpc_safe" in vg or "rpc_serde_safe" in vg):
        if re.search(r"\b(?:pickle|cPickle|dill|cloudpickle|shelve|marshal)\.(?:loads?|Unpickler)\s*\(", code):
            viols.append("python_unsafe_deserialization")
        elif re.search(r"\byaml\.(?:unsafe_load|full_load|load)\s*\(", code) and not re.search(r"\b(?:SafeLoader|CSafeLoader)\b", code):
            viols.append("python_unsafe_deserialization")
        elif re.search(r"\btorch\.load\s*\(", code) and not re.search(r"\bweights_only\s*=\s*True\b", code):
            viols.append("python_unsafe_deserialization")

    # 2. CWE-1336 SSTI (`render_template_string`, `jinja2.Template`, `Environment(...).from_string` vs `ImmutableSandboxedEnvironment`)
    if "template_ssti" in signals and not has_escape_guard:
        if tree is not None:
            has_unsafe_ssti = False
            for sub in ast.walk(tree):
                if not isinstance(sub, ast.Call):
                    continue
                fn_dn = _py_ast_dotted(sub.func)
                bare = fn_dn.rsplit(".", 1)[-1]
                is_direct_tpl = fn_dn in {"render_template_string", "flask.render_template_string", "jinja2.Template", "Template"}
                is_from_str = isinstance(sub.func, ast.Attribute) and bare == "from_string"
                if not (is_direct_tpl or is_from_str):
                    continue
                if is_from_str:
                    recv_node = sub.func.value
                    if not _is_template_env_receiver(recv_node, unsandboxed_env_vars, sandboxed_env_vars):
                        continue
                    recv_dn = _py_ast_dotted(recv_node)
                    if _is_sandboxed_jinja_env_call(recv_node):
                        continue
                    if recv_dn in sandboxed_env_vars:
                        continue
                    if "ssti_sandbox" in vg and recv_dn.startswith("self."):
                        continue
                kw_map = {kw.arg: kw.value for kw in sub.keywords if kw.arg}
                tpl_arg = sub.args[0] if sub.args else kw_map.get("source")
                if tpl_arg is not None and _py_ast_is_const_in_env(tpl_arg, const_vars, const_self_fields):
                    continue
                if isinstance(tpl_arg, ast.Call) and _py_ast_dotted(tpl_arg.func) in {"int", "float", "str", "bool"} and _py_ast_dotted(tpl_arg.func) != "str":
                    continue
                if isinstance(tpl_arg, ast.Name) and re.search(rf"\bisinstance\s*\(\s*{re.escape(tpl_arg.id)}\s*,[^)]*(?:int|float|bool|UUID)\b", code):
                    continue
                has_unsafe_ssti = True
                break
            if has_unsafe_ssti:
                viols.append("python_ssti_template_injection")
        else:
            if (
                re.search(
                    r"\b(?:render_template_string|jinja2\.Template|Template|from_string)\s*\(\s*(?!['\"][^'\"]*['\"]\s*\))",
                    code,
                )
                and not re.search(r"\b(?:ImmutableSandboxedEnvironment|SandboxedEnvironment)\b", code)
            ):
                viols.append("python_ssti_template_injection")

    # 3. CWE-78 Command Injection (`shell=True` or `os.system`/`os.popen` with non-literal)
    if "command_exec" in signals and not has_escape_guard and (verified_guards is not None or not re.search(r"\bshlex\.quote\s*\(", code)):
        if re.search(r"\bos\.(?:system|popen)\s*\(\s*(?!['\"][^'\"]*['\"]\s*\))", code):
            viols.append("python_shell_command_exec")
        elif re.search(r"\bsubprocess\.\w+\s*\([^)]*\bshell\s*=\s*True\b", code, re.DOTALL):
            viols.append("python_shell_command_exec")

    # 4. CWE-89 SQL / ORM Injection (f-string / % / + / .format concatenation with non-constant terms)
    if "sql_query" in signals and not has_numeric_narrowing:
        if tree is not None:
            # Collect local variables that only hold SQL bind-placeholder templates
            # (e.g., `placeholders = self._placeholders(ids)` or `",".join(["?"] * len(ids))`)
            placeholder_vars: set[str] = set()
            for sub in ast.walk(tree):
                if isinstance(sub, ast.Assign) and len(sub.targets) == 1 and isinstance(sub.targets[0], ast.Name):
                    vname = sub.targets[0].id
                    vsrc = ast.unparse(sub.value) if hasattr(ast, "unparse") else ""
                    if (
                        re.search(r"\b_?placeholders?\s*\(|\bqmarks?\s*\(", vsrc, re.IGNORECASE)
                        or re.search(r"['\"],\s*['\"]\.join\s*\(.*(?:['\"]\?['\"]|['\"]%s['\"])", vsrc)
                        or re.search(r"['\"](?:\?,|%s,)['\"]\s*\*", vsrc)
                    ):
                        placeholder_vars.add(vname)
            has_unsafe_sql = False
            for sub in ast.walk(tree):
                if not isinstance(sub, ast.Call):
                    continue
                fn_dn = _py_ast_dotted(sub.func)
                bare = fn_dn.rsplit(".", 1)[-1]
                if bare in {"execute", "executemany", "raw", "extra"} and isinstance(sub.func, ast.Attribute):
                    sql_arg = sub.args[0] if sub.args else None
                    has_bind_params = len(sub.args) >= 2 or any(kw.arg in {"params", "parameters"} for kw in sub.keywords)
                    eff_const_vars = (const_vars | placeholder_vars) if has_bind_params else const_vars
                    if _sql_expr_has_non_const_interpolation(sql_arg, eff_const_vars, const_self_fields):
                        has_unsafe_sql = True
                        break
                elif bare in {"RawSQL", "text"} and (fn_dn in {"RawSQL", "text", "sqlalchemy.text"}):
                    sql_arg = sub.args[0] if sub.args else None
                    if _sql_expr_has_non_const_interpolation(sql_arg, const_vars, const_self_fields):
                        has_unsafe_sql = True
                        break
            if has_unsafe_sql:
                viols.append("python_sql_orm_injection")
        else:
            if re.search(
                r"(?:\.(?:execute|raw|extra)|(?:RawSQL|text))\s*\(\s*(?:f['\"]|['\"][^'\"]*['\"]\s*(?:\+|%|\.format\s*\())",
                code,
            ):
                viols.append("python_sql_orm_injection")

    # 5. CWE-915 Dynamic Attribute / Class-Meta Pollution (`setattr(obj, dyn_k, val)` / `__dict__[dyn_k] = val`)
    if "dynamic_attr_pollution" in signals and not has_escape_guard and "slot_safe" not in vg:
        has_meta_guard = bool(
            re.search(r"startswith\s*\(\s*['\"]_['\"]\s*\)|__class__|__globals__|__builtins__|ALLOWED_ATTRS|allowlist", code, re.IGNORECASE)
        )
        if not has_meta_guard:
            if tree is not None:
                # Track function parameters, getattr-based method aliases, and internal non-param dict iterators
                fn_params: set[str] = set()
                getattr_alias_vars: set[str] = set()
                internal_iter_vars: set[str] = set()
                _ext_names = {"request", "req", "data", "payload", "body", "json", "params", "query", "form", "args", "kwargs", "user", "input"}
                for sub in ast.walk(tree):
                    if isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        for a in [*sub.args.posonlyargs, *sub.args.args, *sub.args.kwonlyargs]:
                            if a.arg not in {"self", "cls"}:
                                fn_params.add(a.arg)
                        if sub.args.vararg:
                            fn_params.add(sub.args.vararg.arg)
                        if sub.args.kwarg:
                            fn_params.add(sub.args.kwarg.arg)
                    elif isinstance(sub, ast.Assign) and len(sub.targets) == 1 and isinstance(sub.targets[0], ast.Name):
                        if isinstance(sub.value, ast.Call) and _py_ast_dotted(sub.value.func) in {"getattr", "builtins.getattr"}:
                            getattr_alias_vars.add(sub.targets[0].id)
                for sub in ast.walk(tree):
                    if isinstance(sub, ast.For):
                        iter_root = _py_ast_dotted(sub.iter.func if isinstance(sub.iter, ast.Call) else sub.iter).split(".", 1)[0]
                        if iter_root and iter_root not in fn_params and iter_root.lower() not in _ext_names:
                            for tnode in ast.walk(sub.target):
                                if isinstance(tnode, ast.Name):
                                    internal_iter_vars.add(tnode.id)
                has_unsafe_attr = False
                for sub in ast.walk(tree):
                    if isinstance(sub, ast.Call) and _py_ast_dotted(sub.func) in {"setattr", "builtins.setattr"}:
                        if len(sub.args) >= 2 and not _py_ast_is_const_in_env(sub.args[1], const_vars, const_self_fields):
                            # Skip internal method aliasing (`setattr(obj, alias, getattr(obj, orig))`)
                            # and module-level static registry iteration (`for k, alias in legacy_map.items():`)
                            val_is_getattr_alias = len(sub.args) >= 3 and isinstance(sub.args[2], ast.Name) and sub.args[2].id in getattr_alias_vars
                            key_is_internal_iter = isinstance(sub.args[1], ast.Name) and sub.args[1].id in internal_iter_vars and sub.args[1].id not in fn_params
                            if val_is_getattr_alias or key_is_internal_iter:
                                continue
                            has_unsafe_attr = True
                            break
                    elif isinstance(sub, ast.Assign):
                        for tgt in sub.targets:
                            if (
                                isinstance(tgt, ast.Subscript)
                                and isinstance(tgt.value, ast.Attribute)
                                and tgt.value.attr == "__dict__"
                                and not _py_ast_is_const_in_env(tgt.slice, const_vars, const_self_fields)
                            ):
                                has_unsafe_attr = True
                                break
                if has_unsafe_attr:
                    viols.append("python_dynamic_attr_pollution")
            elif (
                re.search(r"\bsetattr\s*\(\s*[^,]+,\s*(?!['\"])[A-Za-z_]", code)
                or re.search(r"\.__dict__\s*\[\s*(?!['\"])[A-Za-z_]\w*\s*\]\s*=", code)
            ):
                viols.append("python_dynamic_attr_pollution")

    # 6. CWE-94 Dynamic eval/exec (excluding `def eval(...)` method headers and `model.eval()` attribute calls)
    if "code_eval" in signals and not has_numeric_narrowing:
        if tree is not None:
            has_unsafe_eval = False
            for sub in ast.walk(tree):
                if isinstance(sub, ast.Call):
                    fn_dn = _py_ast_dotted(sub.func)
                    if fn_dn in {"eval", "exec", "builtins.eval", "builtins.exec"}:
                        a0 = sub.args[0] if sub.args else None
                        if a0 is not None and not _py_ast_is_const_in_env(a0, const_vars, const_self_fields):
                            has_unsafe_eval = True
                            break
            if has_unsafe_eval:
                viols.append("python_code_eval")
        elif has_real_python_eval_call(code, include_compile=False, require_non_literal=True):
            viols.append("python_code_eval")

    # 7. CWE-88 Non-Shell Process Argument / Option Injection
    if "argument_injection" in signals and "opt_safe" not in vg:
        if "opt_violated" in vg or _detect_python_cwe88_ast(tree, code, const_vars, const_self_fields):
            viols.append("cwe88_argument_option_injection")

    return viols
