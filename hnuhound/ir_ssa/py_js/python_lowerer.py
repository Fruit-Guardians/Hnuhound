"""Python AST -> Micro-IR Lowerer (extracted from py_js_multihop.py in v3.0)."""

from __future__ import annotations

import ast
import re
from pathlib import Path
from typing import Any

from .ir_models import *  # noqa: F401,F403

# ---------------------------------------------------------------------------
# 1. Python AST -> Micro-IR Lowerer
# ---------------------------------------------------------------------------

_PY_WEB_DEC_NAMES: frozenset[str] = frozenset(
    {"route", "get", "post", "put", "delete", "patch", "api_view", "websocket", "tool", "action"}
)
_PY_AUTH_DEC_RE = re.compile(
    r"(?:login_required|permission_required|user_passes_test|requires_auth|admin_required|jwt_required)",
    re.IGNORECASE,
)
_PY_TAINT_ATTR_CHAINS: frozenset[str] = frozenset(
    {
        "request.args", "request.form", "request.json", "request.data", "request.values",
        "request.cookies", "request.headers", "request.files", "request.GET", "request.POST",
        "request.query_params", "request.path_params", "req.query", "req.body", "req.params",
        "sys.argv",
    }
)


def _py_module_key_from_rel(rel_path: str) -> str:
    p = rel_path.replace("\\", "/")
    if p.endswith("/__init__.py"):
        p = p[: -len("/__init__.py")]
    elif p.endswith(".py"):
        p = p[:-3]
    return p.strip("/").replace("/", ".")


def _resolve_py_relative_module(cur_rel: str, level: int, mod: str | None) -> str:
    parts = cur_rel.replace("\\", "/").split("/")[:-1]
    up = max(0, level - 1)
    base = parts[: max(0, len(parts) - up)]
    if mod:
        base.extend(mod.split("."))
    return ".".join(p for p in base if p)


def _py_dotted_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        lhs = _py_dotted_name(node.value)
        return f"{lhs}.{node.attr}" if lhs else node.attr
    if isinstance(node, ast.Call):
        return _py_dotted_name(node.func)
    return ""


_PY_STDLIB_CONST_ATTRS: frozenset[str] = frozenset(
    {
        "os.devnull", "os.sep", "os.altsep", "os.extsep", "os.pathsep", "os.linesep", "os.curdir", "os.pardir",
        "osp.devnull", "osp.sep", "posixpath.sep", "ntpath.sep", "sys.platform", "sys.executable",
        "string.ascii_letters", "string.ascii_lowercase", "string.ascii_uppercase", "string.digits", "string.hexdigits",
    }
)

_PY_BUILTIN_TYPE_OR_MOD_NAMES: frozenset[str] = frozenset(
    {
        "str", "int", "float", "bool", "bytes", "list", "tuple", "set", "dict", "frozenset",
        "len", "repr", "ord", "chr", "hex", "oct", "bin", "min", "max", "sum", "sorted", "reversed",
        "enumerate", "zip", "map", "filter", "any", "all", "isinstance", "issubclass", "getattr", "hasattr",
        "os", "osp", "sys", "re", "json", "math", "shlex", "pipes", "html", "markupsafe", "cgi",
        "posixpath", "ntpath", "pathlib", "Path", "urllib", "uuid", "UUID", "werkzeug",
    }
)


def _py_static_key_str(node: ast.AST | None, local_str_consts: dict[str, str] | None = None) -> str | None:
    if isinstance(node, ast.Constant):
        if isinstance(node.value, str) and node.value and "." not in node.value:
            return node.value
        if isinstance(node.value, int) and not isinstance(node.value, bool):
            return str(node.value)
    if isinstance(node, ast.Name) and local_str_consts and node.id in local_str_consts:
        kv = local_str_consts[node.id]
        if kv and "." not in kv:
            return kv
    return None


def _py_access_path(node: ast.AST | None, local_str_consts: dict[str, str] | None = None) -> str:
    if node is None:
        return ""
    if isinstance(node, ast.Name):
        if node.id in {"self", "cls"}:
            return "self"
        return node.id
    if isinstance(node, ast.Attribute):
        dn = _py_dotted_name(node)
        if dn in _PY_STDLIB_CONST_ATTRS:
            return ""
        base = _py_access_path(node.value, local_str_consts)
        if base:
            return f"{base}.{node.attr}"
    if isinstance(node, ast.Subscript):
        base = _py_access_path(node.value, local_str_consts)
        k = _py_static_key_str(node.slice, local_str_consts)
        if base and k is not None:
            return f"{base}.{k}"
    return ""


def _py_is_const_node(node: ast.AST | None) -> bool:
    if node is None:
        return True
    if isinstance(node, ast.Constant):
        return True
    if isinstance(node, ast.Attribute) and _py_dotted_name(node) in _PY_STDLIB_CONST_ATTRS:
        return True
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return all(_py_is_const_node(e) for e in node.elts)
    if isinstance(node, ast.Dict):
        return all((k is not None and _py_is_const_node(k)) and _py_is_const_node(v) for k, v in zip(node.keys, node.values))
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.USub, ast.UAdd, ast.Not)):
        return _py_is_const_node(node.operand)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return _py_is_const_node(node.left) and _py_is_const_node(node.right)
    if isinstance(node, ast.IfExp):
        return _py_is_const_node(node.body) and _py_is_const_node(node.orelse)
    if isinstance(node, ast.JoinedStr):
        return all(
            isinstance(v, ast.Constant) or (isinstance(v, ast.FormattedValue) and _py_is_const_node(v.value))
            for v in node.values
        )
    return False


def _py_is_direct_inline_sanitizer_call(call_node: ast.Call) -> set[str]:
    fn = _py_dotted_name(call_node.func)
    bare = fn.rsplit(".", 1)[-1]
    if fn in {"int", "float", "bool", "uuid.UUID", "UUID"}:
        return {"escape", "path", "host", "opt_nodash"}
    if bare in {"ImmutableSandboxedEnvironment", "SandboxedEnvironment"}:
        return {"escape", "ssti_sandbox"}
    if fn in {"shlex.quote", "pipes.quote", "html.escape", "markupsafe.escape", "cgi.escape", "json.dumps"}:
        return {"escape"}
    if fn in {"os.path.basename", "posixpath.basename", "ntpath.basename", "werkzeug.utils.secure_filename", "secure_filename"}:
        return {"path"}
    if fn in {"os.path.realpath", "os.path.abspath"} or bare in {"resolve", "realpath"}:
        return {"opt_nodash", "opt_path_anchored"}
    if fn in {"os.path.join", "posixpath.join"} and call_node.args:
        a0 = call_node.args[0]
        if isinstance(a0, ast.Constant) and isinstance(a0.value, str) and a0.value.startswith(("/", "./")):
            return {"opt_nodash", "opt_path_anchored"}
    return set()


def _py_collect_names(
    node: ast.AST | None,
    local_str_consts: dict[str, str] | None = None,
    *,
    skip_inline_sanitized_subtrees: bool = False,
) -> set[str]:
    if node is None:
        return set()
    out: set[str] = set()

    def _visit(n: ast.AST | None) -> None:
        if n is None or _py_is_const_node(n):
            return
        if isinstance(n, ast.Call):
            if skip_inline_sanitized_subtrees and _py_is_direct_inline_sanitizer_call(n):
                return
            # Key-sensitive `d.get("k"[, default])` / `d.pop("k"[, default])`
            if isinstance(n.func, ast.Attribute) and n.func.attr in {"get", "pop"} and n.args:
                base_ap = _py_access_path(n.func.value, local_str_consts)
                k_lit = _py_static_key_str(n.args[0], local_str_consts)
                if base_ap and base_ap not in _PY_BUILTIN_TYPE_OR_MOD_NAMES and k_lit is not None:
                    out.add(f"{base_ap}.{k_lit}")
                    if len(n.args) >= 2:
                        _visit(n.args[1])
                    return
            # Do NOT add callee function identifier itself (`shlex.quote(x)` -> only `x`, or `s.strip()` -> receiver `s`)
            if isinstance(n.func, ast.Attribute):
                recv_dn = _py_dotted_name(n.func.value)
                if recv_dn and recv_dn not in _PY_BUILTIN_TYPE_OR_MOD_NAMES and not recv_dn.startswith(("os.", "urllib.", "werkzeug.")):
                    _visit(n.func.value)
            for a in n.args:
                _visit(a)
            for kw in n.keywords:
                _visit(kw.value)
            return
        if isinstance(n, ast.Subscript):
            ap = _py_access_path(n, local_str_consts)
            if ap:
                out.add(ap)
                return
            _visit(n.value)
            _visit(n.slice)
            return
        if isinstance(n, ast.Attribute):
            if _py_dotted_name(n) in _PY_STDLIB_CONST_ATTRS:
                return
            ap = _py_access_path(n, local_str_consts)
            if ap and ap.split(".", 1)[0] not in _PY_BUILTIN_TYPE_OR_MOD_NAMES:
                out.add(ap)
                return
            _visit(n.value)
            return
        if isinstance(n, ast.Name):
            if isinstance(n.ctx, ast.Load) and n.id not in {"self", "cls"} and n.id not in _PY_BUILTIN_TYPE_OR_MOD_NAMES:
                out.add(n.id)
            return
        for child in ast.iter_child_nodes(n):
            _visit(child)

    _visit(node)
    return out


def _py_expr_has_taint_source(node: ast.AST | None) -> bool:
    if node is None:
        return False
    for sub in ast.walk(node):
        if isinstance(sub, ast.Attribute):
            dn = _py_dotted_name(sub)
            if any(dn == tc or dn.startswith(tc + ".") for tc in _PY_TAINT_ATTR_CHAINS):
                return True
        elif isinstance(sub, ast.Call):
            fn = _py_dotted_name(sub.func)
            if fn in {"input", "flask.request.get_json", "request.get_json"}:
                return True
            if any(fn.startswith(tc + ".") for tc in _PY_TAINT_ATTR_CHAINS):
                return True
    return False


def _py_expr_is_dynamic_concat(node: ast.AST | None) -> bool:
    if node is None:
        return False
    for sub in ast.walk(node):
        if isinstance(sub, ast.JoinedStr):
            if any(isinstance(v, ast.FormattedValue) for v in sub.values):
                return True
        elif isinstance(sub, ast.BinOp) and isinstance(sub.op, (ast.Add, ast.Mod)):
            if not (_py_is_const_node(sub.left) and _py_is_const_node(sub.right)):
                return True
        elif isinstance(sub, ast.Call) and isinstance(sub.func, ast.Attribute) and sub.func.attr == "format":
            return True
    return False


def _py_expr_is_anchored_path_prefix(node: ast.AST | None) -> bool:
    """True when `node` syntactically guarantees a leading `/` or `./` prefix (cannot start with `-` or `host:`)."""
    if node is None:
        return False
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        if isinstance(node.left, ast.Constant) and isinstance(node.left.value, str):
            if node.left.value.startswith(("/", "./", ".\\")):
                return True
    if isinstance(node, ast.JoinedStr) and node.values:
        v0 = node.values[0]
        if isinstance(v0, ast.Constant) and isinstance(v0.value, str) and v0.value.startswith(("/", "./", ".\\")):
            return True
    return False


def _py_expr_effective_inline_guards(node: ast.AST | None) -> set[str] | None:
    """Sound recursive guard evaluation on an AST expression (`None` represents constant TOP_G)."""
    if node is None or _py_is_const_node(node):
        return None
    if isinstance(node, ast.Call):
        direct = _py_is_direct_inline_sanitizer_call(node)
        if direct:
            return set(direct)
        if isinstance(node.func, ast.Attribute) and node.func.attr in {"strip", "lstrip", "rstrip", "lower", "upper", "encode", "decode"}:
            return _py_expr_effective_inline_guards(node.func.value)
        return set()
    if isinstance(node, ast.IfExp):
        g1 = _py_expr_effective_inline_guards(node.body)
        g2 = _py_expr_effective_inline_guards(node.orelse)
        if g1 is None:
            return g2
        if g2 is None:
            return g1
        return g1 & g2
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        g1 = _py_expr_effective_inline_guards(node.left)
        g2 = _py_expr_effective_inline_guards(node.right)
        res = g2 if g1 is None else (g1 if g2 is None else (g1 & g2))
        if _py_expr_is_anchored_path_prefix(node):
            res = set(res or set()) | {"opt_nodash", "opt_path_anchored"}
        return res
    if isinstance(node, ast.JoinedStr):
        inter: set[str] | None = None
        for v in node.values:
            if isinstance(v, ast.FormattedValue):
                gv = _py_expr_effective_inline_guards(v.value)
                if gv is not None:
                    inter = set(gv) if inter is None else (inter & gv)
        if _py_expr_is_anchored_path_prefix(node):
            inter = set(inter or set()) | {"opt_nodash", "opt_path_anchored"}
        return inter
    return set()


def _py_inline_sanitizer_guards(node: ast.AST | None) -> tuple[set[str], set[str]]:
    """Return `(sanitized_guard_domains, alias_origin_vars)` without leaking partial-concat guards."""
    if node is None:
        return set(), set()
    eff = _py_expr_effective_inline_guards(node)
    guards: set[str] = set(eff) if eff else set()
    if _py_expr_is_anchored_path_prefix(node):
        guards |= {"opt_nodash", "opt_path_anchored"}
    origins: set[str] = set()
    for sub in ast.walk(node):
        if not isinstance(sub, ast.Call):
            continue
        fn = _py_dotted_name(sub.func)
        bare = fn.rsplit(".", 1)[-1]
        if fn in {"os.path.realpath", "os.path.abspath", "os.path.normpath", "urlparse", "urllib.parse.urlparse"} or bare in {"resolve", "realpath"}:
            for a in sub.args:
                origins |= _py_collect_names(a)
            if isinstance(sub.func, ast.Attribute):
                origins |= _py_collect_names(sub.func.value)
    return guards, origins


def _py_extract_calls(node: ast.AST | None) -> list[_IrCall]:
    if node is None:
        return []
    calls: list[_IrCall] = []
    for sub in ast.walk(node):
        if not isinstance(sub, ast.Call):
            continue
        raw = _py_dotted_name(sub.func)
        if not raw:
            continue
        if "." in raw:
            recv, bare = raw.rsplit(".", 1)
        else:
            recv, bare = "", raw
        arg_vars = [_py_collect_names(a) for a in sub.args]
        arg_const = [_py_is_const_node(a) for a in sub.args]
        arg_ig = [set(_py_expr_effective_inline_guards(a) or ()) for a in sub.args]
        kw_map: dict[str, tuple[set[str], bool]] = {}
        kw_ig: dict[str, set[str]] = {}
        for kw in sub.keywords:
            if kw.value is not None:
                if kw.arg:
                    kw_map[kw.arg] = (_py_collect_names(kw.value), _py_is_const_node(kw.value))
                    kw_ig[kw.arg] = set(_py_expr_effective_inline_guards(kw.value) or ())
                else:
                    arg_vars.append(_py_collect_names(kw.value))
                    arg_const.append(_py_is_const_node(kw.value))
                    arg_ig.append(set(_py_expr_effective_inline_guards(kw.value) or ()))
        a0_self = bool(sub.args and isinstance(sub.args[0], ast.Name) and sub.args[0].id in {"self", "cls"})
        calls.append(
            _IrCall(
                raw_callee=raw,
                bare_name=bare,
                receiver=recv,
                arg_vars=arg_vars,
                arg_is_const=arg_const,
                line=getattr(sub, "lineno", 1),
                kw_args=kw_map,
                arg0_is_self=a0_self,
                arg_inline_guards=arg_ig,
                kw_inline_guards=kw_ig,
            )
        )
    return calls


# ---------------------------------------------------------------------------
# Pinpoint Atomic Path-Constraint Conflict Pruning (`P(C) ∩ N(C) != ∅`)
# ---------------------------------------------------------------------------

_PY_PROTOCOL_HOOK_DUNDERS: frozenset[str] = frozenset(
    {
        "__setstate__", "__getstate__", "__reduce__", "__reduce_ex__",
        "__repr__", "__str__", "__hash__", "__del__", "__sizeof__",
        "__copy__", "__deepcopy__", "__dir__",
    }
)


def _atom_mentions_var(atom: str, var_name: str) -> bool:
    parts = atom.split(":", 2)
    return len(parts) >= 2 and parts[1] == var_name


def _purge_atoms_for_var(atoms: set[str], var_name: str) -> set[str]:
    return {a for a in atoms if not _atom_mentions_var(a, var_name)}


def _atoms_conflict(pos_atoms: set[str], neg_atoms: set[str]) -> bool:
    """Return True iff `P(C)` and `N(C)` are mutually contradictory (infeasible path)."""
    if pos_atoms & neg_atoms:
        return True

    eq_by_var: dict[str, set[str]] = {}
    in_by_var: dict[str, list[set[str]]] = {}
    lb_by_var: dict[str, int] = {}
    ub_by_var: dict[str, int] = {}

    for a in pos_atoms:
        parts = a.split(":", 2)
        if len(parts) < 3:
            continue
        kind, v, payload = parts[0], parts[1], parts[2]
        if kind == "eq":
            eq_by_var.setdefault(v, set()).add(payload)
            try:
                iv = int(payload)
                lb_by_var[v] = max(lb_by_var.get(v, iv), iv)
                ub_by_var[v] = min(ub_by_var.get(v, iv), iv)
            except ValueError:
                pass
        elif kind == "in":
            in_by_var.setdefault(v, []).append(set(payload.split("|")))
        elif kind == "ge":
            iv = int(payload)
            lb_by_var[v] = max(lb_by_var.get(v, iv), iv)
        elif kind == "le":
            iv = int(payload)
            ub_by_var[v] = min(ub_by_var.get(v, iv), iv)

    for a in neg_atoms:
        parts = a.split(":", 2)
        if len(parts) < 3:
            continue
        kind, v, payload = parts[0], parts[1], parts[2]
        if kind == "ge":
            # `not (v >= k)` <=> `v <= k - 1`
            iv = int(payload) - 1
            ub_by_var[v] = min(ub_by_var.get(v, iv), iv)
        elif kind == "le":
            # `not (v <= k)` <=> `v >= k + 1`
            iv = int(payload) + 1
            lb_by_var[v] = max(lb_by_var.get(v, iv), iv)

    for v, eqs in eq_by_var.items():
        if len(eqs) >= 2:
            return True
        only_val = next(iter(eqs))
        for allowed in in_by_var.get(v, ()):
            if only_val not in allowed:
                return True

    for v, sets_list in in_by_var.items():
        if len(sets_list) >= 2:
            inter = set(sets_list[0])
            for s in sets_list[1:]:
                inter &= s
            if not inter:
                return True

    for v in set(lb_by_var) & set(ub_by_var):
        if lb_by_var[v] > ub_by_var[v]:
            return True

    return False


def _py_extract_path_atoms(
    test: ast.AST,
    bool_aliases: dict[str, tuple[set[str], set[str]]] | None = None,
) -> tuple[set[str], set[str]]:
    """Return `(req_pos, req_neg)` atomic predicates required for `test` to hold."""
    bmap = bool_aliases or {}
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        p, n = _py_extract_path_atoms(test.operand, bmap)
        return n, p
    if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.And):
        pos_all: set[str] = set()
        neg_all: set[str] = set()
        for val in test.values:
            p, n = _py_extract_path_atoms(val, bmap)
            pos_all |= p
            neg_all |= n
        return pos_all, neg_all
    if isinstance(test, ast.Name):
        if test.id in bmap:
            return set(bmap[test.id][0]), set(bmap[test.id][1])
        return {f"truthy:{test.id}"}, set()
    if isinstance(test, (ast.Attribute, ast.Subscript)):
        ap_t = _py_access_path(test)
        if ap_t:
            return {f"truthy:{ap_t}"}, set()
    if isinstance(test, ast.Compare) and len(test.ops) == 1 and len(test.comparators) == 1:
        op = test.ops[0]
        lhs, rhs = test.left, test.comparators[0]
        if isinstance(lhs, ast.Name):
            v = lhs.id
            if isinstance(rhs, ast.Constant) and isinstance(rhs.value, (str, int, bool)) and not isinstance(rhs.value, float):
                crepr = repr(rhs.value) if not isinstance(rhs.value, int) or isinstance(rhs.value, bool) else str(rhs.value)
                if isinstance(op, (ast.Eq, ast.Is)):
                    return {f"eq:{v}:{crepr}"}, set()
                if isinstance(op, (ast.NotEq, ast.IsNot)):
                    return set(), {f"eq:{v}:{crepr}"}
                if isinstance(rhs.value, int) and not isinstance(rhs.value, bool):
                    iv = rhs.value
                    if isinstance(op, ast.GtE):
                        return {f"ge:{v}:{iv}"}, set()
                    if isinstance(op, ast.Lt):
                        return set(), {f"ge:{v}:{iv}"}
                    if isinstance(op, ast.LtE):
                        return {f"le:{v}:{iv}"}, set()
                    if isinstance(op, ast.Gt):
                        return set(), {f"le:{v}:{iv}"}
            elif isinstance(rhs, ast.Constant) and rhs.value is None:
                if isinstance(op, (ast.Is, ast.Eq)):
                    return {f"eq:{v}:None"}, set()
                if isinstance(op, (ast.IsNot, ast.NotEq)):
                    return set(), {f"eq:{v}:None"}
            elif isinstance(rhs, (ast.Tuple, ast.List, ast.Set)) and rhs.elts and all(
                isinstance(e, ast.Constant) and isinstance(e.value, (str, int)) for e in rhs.elts
            ):
                toks = sorted(repr(e.value) if isinstance(e.value, str) else str(e.value) for e in rhs.elts)
                joined = "|".join(toks)
                if isinstance(op, ast.In):
                    return {f"in:{v}:{joined}"}, set()
                if isinstance(op, ast.NotIn):
                    return set(), {f"in:{v}:{joined}"}
    if isinstance(test, ast.Call):
        fn = _py_dotted_name(test.func)
        bare = fn.rsplit(".", 1)[-1]
        if fn == "isinstance" and len(test.args) >= 2 and isinstance(test.args[0], ast.Name):
            tsrc = ast.unparse(test.args[1]) if hasattr(ast, "unparse") else ""
            if tsrc:
                return {f"isinstance:{test.args[0].id}:{tsrc}"}, set()
        if bare == "startswith" and isinstance(test.func, ast.Attribute) and isinstance(test.func.value, ast.Name) and test.args:
            a0 = test.args[0]
            if isinstance(a0, ast.Constant) and isinstance(a0.value, str):
                return {f"startswith:{test.func.value.id}:{a0.value}"}, set()
    return set(), set()


def _py_block_contains_any_sink(
    stmts: list[ast.stmt],
    *,
    local_str_consts: dict[str, str],
    local_const_names: set[str],
    fn_kwarg_name: str,
) -> bool:
    mod_wrap = ast.Module(body=stmts, type_ignores=[])
    for sub in ast.walk(mod_wrap):
        if isinstance(sub, ast.Call):
            if _py_classify_sink_call(sub) is not None:
                return True
            if _py_extract_cwe88_sink(
                sub,
                local_str_consts=local_str_consts,
                local_const_names=local_const_names,
                fn_kwarg_name=fn_kwarg_name,
            ) is not None:
                return True
            if _py_dotted_name(sub.func) in {"setattr", "builtins.setattr"}:
                return True
    return False


def _py_classify_sink_call(
    call_node: ast.Call,
    *,
    sandboxed_vars: set[str] | None = None,
) -> _SinkStmt | None:
    fn = _py_dotted_name(call_node.func)
    if not fn:
        return None
    bare = fn.rsplit(".", 1)[-1]
    ln = getattr(call_node, "lineno", 1)
    kw_map = {kw.arg: kw.value for kw in call_node.keywords if kw.arg}

    # 1. OS Command Execution
    if fn in {
        "os.system", "os.popen", "os.execl", "os.execle", "os.execlp", "os.execv",
        "os.execve", "os.execvp", "os.execvpe", "commands.getoutput", "commands.getstatusoutput",
    }:
        a0 = call_node.args[0] if call_node.args else None
        ig, _ = _py_inline_sanitizer_guards(a0)
        return _SinkStmt(
            line=ln,
            sink_kind="command_exec",
            sink_signal="command_exec",
            required_guard="escape",
            arg_vars=_py_collect_names(a0),
            inline_calls=_py_extract_calls(a0),
            inline_guards=ig,
            is_const_arg=_py_is_const_node(a0),
            detail=f"{fn}(...)",
        )

    if fn.startswith("subprocess.") and bare in {
        "Popen", "run", "call", "check_call", "check_output", "getoutput", "getstatusoutput"
    }:
        a0 = call_node.args[0] if call_node.args else kw_map.get("args")
        shell_node = kw_map.get("shell")
        shell_true = isinstance(shell_node, ast.Constant) and shell_node.value is True
        if not shell_true and isinstance(a0, (ast.List, ast.Tuple)) and a0.elts and _py_is_const_node(a0.elts[0]):
            return None
        ig, _ = _py_inline_sanitizer_guards(a0)
        return _SinkStmt(
            line=ln,
            sink_kind="command_exec",
            sink_signal="command_exec",
            required_guard="escape",
            arg_vars=_py_collect_names(a0),
            inline_calls=_py_extract_calls(a0),
            inline_guards=ig,
            is_const_arg=_py_is_const_node(a0),
            detail=f"{fn}(..., shell={shell_true})",
        )

    # 2. Code Eval & SSTI (`ImmutableSandboxedEnvironment` / `SandboxedEnvironment` aware)
    if fn in {"eval", "exec"} or bare in {"render_template_string", "from_string"} or fn in {"jinja2.Template", "Template"}:
        if bare in {"eval", "exec"} and isinstance(call_node.func, ast.Attribute):
            return None
        a0 = call_node.args[0] if call_node.args else kw_map.get("source")
        ig, _ = _py_inline_sanitizer_guards(a0)
        if bare == "from_string" and isinstance(call_node.func, ast.Attribute):
            recv_node = call_node.func.value
            recv_dn = _py_dotted_name(recv_node)
            recv_bare = recv_dn.rsplit(".", 1)[-1]
            if isinstance(recv_node, ast.Call):
                if not (recv_bare.endswith("Environment") or recv_bare in {"Engine", "get_default"}):
                    return None
            else:
                if recv_bare and recv_bare[0].isupper() and not recv_bare.endswith(("Environment", "Engine")):
                    return None
                if not any(tok in recv_dn.lower() for tok in ("env", "jinja", "template", "tmpl", "engine")):
                    return None
            if recv_bare in {"ImmutableSandboxedEnvironment", "SandboxedEnvironment"} or (
                sandboxed_vars and recv_dn in sandboxed_vars
            ):
                ig |= {"escape", "ssti_sandbox"}
        sig = "template_ssti" if ("template" in fn.lower() or bare == "from_string") else "code_eval"
        return _SinkStmt(
            line=ln,
            sink_kind="command_exec",
            sink_signal=sig,
            required_guard="escape",
            arg_vars=_py_collect_names(a0),
            inline_calls=_py_extract_calls(a0),
            inline_guards=ig,
            is_const_arg=_py_is_const_node(a0),
            detail=f"{fn}(...)",
        )

    # 3. Dynamic Attribute Pollution (`setattr(obj, dyn_attr, val)`)
    if fn in {"setattr", "builtins.setattr"} and len(call_node.args) >= 2:
        key_arg = call_node.args[1]
        if _py_is_const_node(key_arg):
            return None
        ig, _ = _py_inline_sanitizer_guards(key_arg)
        return _SinkStmt(
            line=ln,
            sink_kind="command_exec",
            sink_signal="dynamic_attr_pollution",
            required_guard="escape",
            arg_vars=_py_collect_names(key_arg),
            inline_calls=_py_extract_calls(key_arg),
            inline_guards=ig,
            is_const_arg=False,
            detail="setattr(obj, dynamic_key, ...)",
        )

    # 4. Unsafe Deserialization
    if fn in {
        "pickle.loads", "pickle.load", "cPickle.loads", "cPickle.load",
        "dill.loads", "dill.load", "cloudpickle.loads", "cloudpickle.load",
        "marshal.loads", "marshal.load", "yaml.unsafe_load", "yaml.full_load",
    }:
        a0 = call_node.args[0] if call_node.args else None
        return _SinkStmt(
            line=ln,
            sink_kind="deserialization",
            sink_signal="deserialization_reflect",
            required_guard="escape",
            arg_vars=_py_collect_names(a0),
            inline_calls=_py_extract_calls(a0),
            is_const_arg=_py_is_const_node(a0),
            detail=f"{fn}(...)",
        )
    if fn == "yaml.load":
        loader_n = kw_map.get("Loader") or (call_node.args[1] if len(call_node.args) >= 2 else None)
        if loader_n is not None and "SafeLoader" in _py_dotted_name(loader_n):
            return None
        a0 = call_node.args[0] if call_node.args else None
        return _SinkStmt(
            line=ln,
            sink_kind="deserialization",
            sink_signal="deserialization_reflect",
            required_guard="escape",
            arg_vars=_py_collect_names(a0),
            inline_calls=_py_extract_calls(a0),
            is_const_arg=_py_is_const_node(a0),
            detail="yaml.load(..., unsafe Loader)",
        )
    if fn == "torch.load":
        wo = kw_map.get("weights_only")
        if isinstance(wo, ast.Constant) and wo.value is True:
            return None
        a0 = call_node.args[0] if call_node.args else None
        return _SinkStmt(
            line=ln,
            sink_kind="deserialization",
            sink_signal="deserialization_reflect",
            required_guard="escape",
            arg_vars=_py_collect_names(a0),
            inline_calls=_py_extract_calls(a0),
            is_const_arg=_py_is_const_node(a0),
            detail="torch.load(..., weights_only!=True)",
        )

    # 5. SQL / ORM Raw Query
    if bare in {"execute", "executemany", "raw", "RawSQL", "text"} and (
        isinstance(call_node.func, ast.Attribute) or bare in {"RawSQL", "text"}
    ):
        a0 = call_node.args[0] if call_node.args else None
        if a0 is None or _py_is_const_node(a0):
            return None
        ig, _ = _py_inline_sanitizer_guards(a0)
        is_inline_concat = _py_expr_is_dynamic_concat(a0)
        return _SinkStmt(
            line=ln,
            sink_kind="sql_raw",
            sink_signal="sql_query",
            required_guard="escape",
            arg_vars=_py_collect_names(a0),
            inline_calls=_py_extract_calls(a0),
            inline_guards=ig,
            is_const_arg=False,
            requires_concat_for_sql=not is_inline_concat and bare in {"execute", "executemany"},
            detail=f"{fn}(dynamic_sql)",
        )

    # 6. File / Path / Archive Sink
    if fn in {
        "open", "os.remove", "os.unlink", "shutil.rmtree", "shutil.copy", "shutil.move",
        "shutil.unpack_archive", "send_file", "flask.send_file", "FileResponse",
    } or (isinstance(call_node.func, ast.Attribute) and bare in {"read_text", "read_bytes", "write_text", "write_bytes"}):
        a0 = call_node.args[0] if call_node.args else (call_node.func.value if isinstance(call_node.func, ast.Attribute) else None)
        if a0 is None:
            return None
        ig, _ = _py_inline_sanitizer_guards(a0)
        return _SinkStmt(
            line=ln,
            sink_kind="path_file_io",
            sink_signal="path_file_zip",
            required_guard="path",
            arg_vars=_py_collect_names(a0),
            inline_calls=_py_extract_calls(a0),
            inline_guards=ig,
            is_const_arg=_py_is_const_node(a0),
            detail=f"{fn}(...)",
        )

    # 7. SSRF / Network Request Sink
    if fn in {
        "requests.get", "requests.post", "requests.put", "requests.delete", "requests.request",
        "urllib.request.urlopen", "urlopen", "httpx.get", "httpx.post", "httpx.request",
    }:
        a0 = call_node.args[1] if (fn.endswith(".request") and len(call_node.args) >= 2) else (call_node.args[0] if call_node.args else kw_map.get("url"))
        if a0 is None:
            return None
        ig, _ = _py_inline_sanitizer_guards(a0)
        return _SinkStmt(
            line=ln,
            sink_kind="web_view_load",
            sink_signal="ssrf_xxe_network",
            required_guard="host",
            arg_vars=_py_collect_names(a0),
            inline_calls=_py_extract_calls(a0),
            inline_guards=ig,
            is_const_arg=_py_is_const_node(a0),
            detail=f"{fn}(...)",
        )

    return None


def _py_expr_has_host_colon_template(node: ast.AST | None) -> bool:
    """True when `node` formats `<host>:<remote>` (e.g. `f"{host}:{path}"` or `host + ":" + path`)."""
    if isinstance(node, ast.JoinedStr):
        return any(isinstance(v, ast.Constant) and isinstance(v.value, str) and ":" in v.value for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        src = ast.unparse(node) if hasattr(ast, "unparse") else ""
        return '":"' in src or "':'" in src
    return False


def _py_extract_cwe88_sink(
    call_node: ast.Call,
    *,
    local_str_consts: dict[str, str],
    local_const_names: set[str],
    fn_kwarg_name: str,
    local_built_flag_lists: set[str] | None = None,
) -> _Cwe88Sink | None:
    """Extract binary-specific CWE-88 obligations for non-shell CLI invocations and `.git.<subcmd>` wrappers."""
    fn = _py_dotted_name(call_node.func)
    if not fn:
        return None
    bare = fn.rsplit(".", 1)[-1]
    ln = getattr(call_node, "lineno", 1)
    kw_map = {kw.arg: kw.value for kw in call_node.keywords if kw.arg}
    built_lists = local_built_flag_lists or set()

    def _is_const_expr(n: ast.AST | None) -> bool:
        if _py_is_const_node(n):
            return True
        return isinstance(n, ast.Name) and (n.id in local_const_names or n.id in local_str_consts)

    def _lit_str(n: ast.AST | None) -> str | None:
        if isinstance(n, ast.Constant) and isinstance(n.value, str):
            return n.value
        if isinstance(n, ast.Name) and n.id in local_str_consts:
            return local_str_consts[n.id]
        return None

    is_subproc_vec = (
        fn.startswith("subprocess.") and bare in {"Popen", "run", "call", "check_call", "check_output"}
    ) or (
        fn.startswith("os.") and bare in {"execv", "execve", "execvp", "execvpe", "spawnv", "spawnve", "spawnvp", "spawnvpe"}
    )
    is_asyncio_exec = bare == "create_subprocess_exec" and fn in {"asyncio.create_subprocess_exec", "create_subprocess_exec"}

    # Form A: Non-shell `subprocess.run([...])`, `["tar", ...] + extra`, `os.execv*`, & `asyncio.create_subprocess_exec(...)`
    if is_subproc_vec or is_asyncio_exec:
        sh = kw_map.get("shell")
        if isinstance(sh, ast.Constant) and sh.value is True:
            return None

        raw_elts: list[ast.AST] = []
        appended_bags: list[set[str]] = []

        if is_asyncio_exec:
            for a_node in call_node.args:
                if isinstance(a_node, ast.Starred) and isinstance(a_node.value, (ast.Tuple, ast.List)):
                    raw_elts.extend(a_node.value.elts)
                else:
                    raw_elts.append(a_node)
        else:
            a0 = call_node.args[0] if call_node.args else kw_map.get("args")
            # Unwrap `["tar", "-cf", out] + dynamic_files`
            while isinstance(a0, ast.BinOp) and isinstance(a0.op, ast.Add):
                if isinstance(a0.right, (ast.List, ast.Tuple)):
                    raw_elts = list(a0.right.elts) + raw_elts
                else:
                    rvs = _py_collect_names(a0.right)
                    if rvs:
                        appended_bags.append(rvs)
                a0 = a0.left
            if not isinstance(a0, (ast.List, ast.Tuple)) or not a0.elts:
                return None
            raw_elts = list(a0.elts) + raw_elts

        if not raw_elts:
            return None
        e0 = raw_elts[0]
        e0_lit = _lit_str(e0)
        if e0_lit is not None:
            bin_base = _normalize_cwe88_binary_name(f'"{e0_lit}"', local_str_consts)
        elif isinstance(e0, ast.Name):
            bin_base = _normalize_cwe88_binary_name(e0.id, local_str_consts)
        else:
            bin_base = ""
        if bin_base not in _CWE88_SENSITIVE_BINS:
            return None

        elts = raw_elts[1:]
        lit_tokens = [_lit_str(x) for x in elts]
        # OpenSSH `ssh -G` is a read-only config dump that never connects or executes ProxyCommand/LocalCommand
        if bin_base == "ssh" and "-G" in lit_tokens:
            return None

        subcmd = lit_tokens[0] if (lit_tokens and lit_tokens[0] is not None and not lit_tokens[0].startswith("-")) else ""
        if bin_base == "git" and subcmd and subcmd not in {"clone", "fetch", "pull", "push", "ls-remote", "archive", "remote"}:
            return None

        unsep: list[set[str]] = []
        opt_bags: list[set[str]] = []
        post_delim_pos: list[set[str]] = []
        all_dyn_pos: list[set[str]] = []
        all_dyn_nodes: list[tuple[ast.AST, set[str]]] = []
        seen_delim = False
        consume_next_safe_val = False
        consume_next_danger_val = False
        has_curl_proto_lock = False

        for idx_e, elt in enumerate(elts):
            lit_v = lit_tokens[idx_e]
            if lit_v == "--":
                seen_delim = True
                consume_next_safe_val = False
                consume_next_danger_val = False
                continue
            if idx_e == 0 and subcmd:
                continue

            if not seen_delim and lit_v is not None:
                if bin_base == "curl" and (lit_v == "--proto" or lit_v.startswith("--proto=")):
                    has_curl_proto_lock = True
                if consume_next_safe_val or consume_next_danger_val:
                    consume_next_safe_val = False
                    consume_next_danger_val = False
                    continue
                if lit_v in _CWE88_DANGEROUS_SINK_FLAGS.get(bin_base, ()):
                    consume_next_danger_val = True
                    continue
                if _is_cwe88_safe_value_flag(bin_base, lit_v):
                    consume_next_safe_val = True
                    continue
                continue

            # In `find`, value-consuming predicates like `-name <pat>` can appear anywhere
            if bin_base == "find" and lit_v is not None:
                if consume_next_safe_val or consume_next_danger_val:
                    consume_next_safe_val = False
                    consume_next_danger_val = False
                    continue
                if lit_v in _CWE88_DANGEROUS_SINK_FLAGS["find"]:
                    consume_next_danger_val = True
                    continue
                if _is_cwe88_safe_value_flag("find", lit_v):
                    consume_next_safe_val = True
                    continue
                continue

            if isinstance(elt, ast.Starred):
                consume_next_safe_val = False
                consume_next_danger_val = False
                if isinstance(elt.value, ast.Name) and (elt.value.id in local_const_names or elt.value.id in built_lists):
                    continue
                vs = _py_collect_names(elt.value)
                if vs:
                    if not seen_delim or bin_base == "find":
                        unsep.append(vs)
                        opt_bags.append(vs)
                    else:
                        post_delim_pos.append(vs)
                    all_dyn_pos.append(vs)
                    all_dyn_nodes.append((elt.value, vs))
            elif not _is_const_expr(elt):
                ig_elt, _ = _py_inline_sanitizer_guards(elt)
                vs = _py_collect_names(elt)
                if consume_next_danger_val:
                    consume_next_danger_val = False
                    if vs:
                        opt_bags.append(vs)
                    continue
                if consume_next_safe_val:
                    prev_lit = lit_tokens[idx_e - 1] if idx_e >= 1 else ""
                    consume_next_safe_val = False
                    if (
                        bin_base == "tar"
                        and prev_lit
                        and (prev_lit in {"-f", "--file"} or re.fullmatch(r"-[A-Za-z0-9]*f", prev_lit))
                        and "--force-local" not in lit_tokens
                        and "--" not in lit_tokens
                        and "opt_nodash" not in ig_elt
                        and vs
                    ):
                        unsep.append(vs)
                    continue
                # Check interpolated dangerous option flag like `f"--checkpoint-action={act}"` or `f"-o{opt}"`
                elt_src = ast.unparse(elt) if hasattr(ast, "unparse") else ""
                d_pat = _CWE88_DANGEROUS_INLINE_FLAG_RE.get(bin_base)
                if not seen_delim and d_pat is not None and d_pat.search(elt_src) and _py_expr_is_dynamic_concat(elt):
                    if vs:
                        opt_bags.append(vs)
                    continue
                if "opt_nodash" in ig_elt:
                    # Inline `os.path.abspath(x)` or `f"./{x}"` already disarms leading `-` (and `:` for local paths)
                    continue
                if vs:
                    # GNU `find` continues parsing `-exec`/`-delete` predicates even AFTER `"--"`!
                    if not seen_delim or bin_base == "find":
                        unsep.append(vs)
                    else:
                        post_delim_pos.append(vs)
                    all_dyn_pos.append(vs)
                    all_dyn_nodes.append((elt, vs))

        for ab in appended_bags:
            if not seen_delim or bin_base == "find":
                unsep.append(ab)
                opt_bags.append(ab)
            else:
                post_delim_pos.append(ab)
            all_dyn_pos.append(ab)

        proto_vars: list[set[str]] = []
        if bin_base == "git" and subcmd in {"clone", "fetch", "pull", "push", "ls-remote"}:
            cand_pos = post_delim_pos if seen_delim else all_dyn_pos
            if cand_pos:
                proto_vars.append(cand_pos[0])
        elif bin_base == "curl" and not has_curl_proto_lock:
            cand_pos = post_delim_pos if seen_delim else all_dyn_pos
            if cand_pos:
                proto_vars.append(cand_pos[-1])
        elif bin_base == "scp" and len(all_dyn_nodes) >= 2:
            has_explicit_remote = any(_py_expr_has_host_colon_template(n_ast) for n_ast, _ in all_dyn_nodes)
            if has_explicit_remote:
                for n_ast, n_vs in all_dyn_nodes:
                    if not _py_expr_has_host_colon_template(n_ast):
                        ig_n, _ = _py_inline_sanitizer_guards(n_ast)
                        if "opt_path_anchored" not in ig_n:
                            proto_vars.append(n_vs)

        return _Cwe88Sink(
            line=ln,
            binary=bin_base,
            subcmd=subcmd,
            unseparated_pos_vars=unsep,
            protocol_arg_vars=proto_vars,
            option_bag_vars=opt_bags,
        )

    # Form B: `<git_obj>.<subcmd>(*args, **kwargs)` CLI proxy
    if isinstance(call_node.func, ast.Attribute) and bare in {"clone", "fetch", "pull", "push", "ls_remote", "archive", "remote"}:
        recv_dn = _py_dotted_name(call_node.func.value)
        if not (recv_dn == "git" or recv_dn.endswith(".git")):
            return None
        remote_sub = ""
        if bare == "remote":
            if not call_node.args:
                return None
            ra0 = call_node.args[0]
            if isinstance(ra0, ast.Constant) and isinstance(ra0.value, str):
                remote_sub = ra0.value
            elif isinstance(ra0, ast.Name):
                remote_sub = local_str_consts.get(ra0.id, "")
            if remote_sub not in {"add", "set-url"}:
                return None

        unsep_b: list[set[str]] = []
        opt_bags_b: list[set[str]] = []
        post_delim_b: list[set[str]] = []
        all_dyn_b: list[set[str]] = []
        seen_delim_b = False

        for idx_a, arg_n in enumerate(call_node.args):
            if idx_a == 0 and bare == "remote":
                continue
            if isinstance(arg_n, ast.Constant) and arg_n.value == "--":
                seen_delim_b = True
                continue
            if isinstance(arg_n, ast.Name) and arg_n.id in {"self", "cls"}:
                continue
            is_star = isinstance(arg_n, ast.Starred)
            inner = arg_n.value if is_star else arg_n
            if not is_star and _is_const_expr(inner):
                continue
            vs = _py_collect_names(inner) - {"Git", "str", "list", "osp", "os"}
            if not vs:
                continue
            all_dyn_b.append(vs)
            if not seen_delim_b:
                unsep_b.append(vs)
                if bare in {"clone", "fetch", "pull", "push"} and (is_star or idx_a == 0):
                    opt_bags_b.append(vs)
            else:
                post_delim_b.append(vs)

        # Forwarded `**kwargs` (e.g. `**kwargs` or `**add_progress(kwargs, ...)`) bypasses `"--"` on exec subcommands!
        if bare in {"clone", "fetch", "pull", "push"} and fn_kwarg_name:
            for kw in call_node.keywords:
                if kw.arg is None and kw.value is not None:
                    kw_vs = _py_collect_names(kw.value)
                    if fn_kwarg_name in kw_vs:
                        opt_bags_b.append({fn_kwarg_name})

        proto_b: list[set[str]] = []
        cand_b = post_delim_b if seen_delim_b else all_dyn_b
        if bare == "clone":
            if post_delim_b:
                proto_b.append(post_delim_b[0])
            elif len(all_dyn_b) >= 2:
                proto_b.append(all_dyn_b[1])
            elif all_dyn_b:
                proto_b.append(all_dyn_b[0])
        elif bare == "remote" and remote_sub in {"add", "set-url"}:
            if len(cand_b) >= 2:
                proto_b.append(cand_b[1])
            elif cand_b:
                proto_b.append(cand_b[0])
        elif bare in {"fetch", "pull", "push", "ls_remote"}:
            if cand_b:
                proto_b.append(cand_b[0])

        return _Cwe88Sink(
            line=ln,
            binary="git",
            subcmd=bare,
            unseparated_pos_vars=unsep_b,
            protocol_arg_vars=proto_b,
            option_bag_vars=opt_bags_b,
        )

    return None


def _py_body_Always_Exits(stmts: list[ast.stmt]) -> bool:
    if not stmts:
        return False
    last = stmts[-1]
    if isinstance(last, (ast.Return, ast.Raise, ast.Continue, ast.Break)):
        return True
    if isinstance(last, ast.If):
        return bool(last.orelse) and _py_body_Always_Exits(last.body) and _py_body_Always_Exits(last.orelse)
    return False


def _py_extract_cond_guards(
    test: ast.AST,
    *,
    negated: bool,
    alias_origins: dict[str, set[str]],
) -> tuple[set[str], set[str], list[tuple[_IrCall, bool]]]:
    """Analyze a Python condition `test` (or its negation on early-exit `if test: raise/return/continue`)."""
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        return _py_extract_cond_guards(test.operand, negated=not negated, alias_origins=alias_origins)

    guarded_vars: set[str] = set()
    domains: set[str] = set()
    pred_calls: list[tuple[_IrCall, bool]] = []

    def _expand_origins(vs: set[str]) -> set[str]:
        res = set(vs)
        for v in list(vs):
            res |= alias_origins.get(v, set())
        return res

    if isinstance(test, ast.BoolOp):
        if (isinstance(test.op, ast.And) and not negated) or (isinstance(test.op, ast.Or) and negated):
            for val in test.values:
                gv, dm, pc = _py_extract_cond_guards(val, negated=negated, alias_origins=alias_origins)
                guarded_vars |= gv
                domains |= dm
                pred_calls.extend(pc)
            return guarded_vars, domains, pred_calls

    if negated and isinstance(test, ast.Call):
        fn_n = _py_dotted_name(test.func)
        bare_n = fn_n.rsplit(".", 1)[-1]
        if bare_n == "startswith" and isinstance(test.func, ast.Attribute) and test.args:
            a0 = test.args[0]
            if isinstance(a0, ast.Constant) and a0.value == "-":
                guarded_vars |= _expand_origins(_py_collect_names(test.func.value))
                domains |= {"opt_nodash", "opt_flags"}
                return guarded_vars, domains, pred_calls
    if negated and isinstance(test, ast.Compare) and len(test.ops) == 1 and len(test.comparators) == 1:
        op_n = test.ops[0]
        lhs_n, rhs_n = test.left, test.comparators[0]
        # `if ":" in local_path: raise/return` -> disarms `scp` / `tar` `host:path` remote-spec smuggling
        if isinstance(op_n, ast.In) and isinstance(lhs_n, ast.Constant) and lhs_n.value == ":":
            guarded_vars |= _expand_origins(_py_collect_names(rhs_n))
            domains.add("opt_proto")
            return guarded_vars, domains, pred_calls
        # `if opt not in ALLOWED_OPTS: raise/return` -> negated `NotIn` means `opt in ALLOWED_OPTS`!
        if isinstance(op_n, ast.NotIn) and not _py_is_const_node(lhs_n):
            guarded_vars |= _expand_origins(_py_collect_names(lhs_n))
            domains |= {"escape", "path", "host", "opt_nodash", "opt_flags"}
            return guarded_vars, domains, pred_calls
        # `if parsed.scheme not in ("http", "https"): raise/return`
        if isinstance(op_n, (ast.NotIn, ast.NotEq)):
            lhs_dn_n = _py_dotted_name(lhs_n)
            rhs_src_n = ast.unparse(rhs_n) if hasattr(ast, "unparse") else ""
            if "scheme" in lhs_dn_n and ("http" in rhs_src_n or "https" in rhs_src_n):
                guarded_vars |= _expand_origins(_py_collect_names(lhs_n))
                domains |= {"host", "opt_proto", "opt_nodash"}
                return guarded_vars, domains, pred_calls

    if not negated:
        if isinstance(test, ast.Call):
            fn = _py_dotted_name(test.func)
            bare = fn.rsplit(".", 1)[-1]
            if fn == "isinstance" and len(test.args) >= 2:
                type_src = ast.unparse(test.args[1]) if hasattr(ast, "unparse") else ""
                if any(t in type_src for t in ("int", "float", "bool", "UUID")):
                    guarded_vars |= _expand_origins(_py_collect_names(test.args[0]))
                    domains |= {"escape", "path", "host", "opt_nodash"}
                    return guarded_vars, domains, pred_calls
            if bare in {"startswith", "is_relative_to"} and isinstance(test.func, ast.Attribute):
                guarded_vars |= _expand_origins(_py_collect_names(test.func.value))
                arg0_src = (ast.unparse(test.args[0]) if (test.args and hasattr(ast, "unparse")) else "")
                if any(sc in arg0_src for sc in ("https://", "http://")):
                    domains |= {"host", "opt_proto", "opt_nodash"}
                elif any(sc in arg0_src for sc in ("ssh://", "git://")):
                    domains |= {"host", "opt_proto", "opt_nodash"}
                elif any(sc in arg0_src for sc in ("/", "./")):
                    domains |= {"path", "opt_nodash", "opt_path_anchored"}
                else:
                    domains.add("path")
                return guarded_vars, domains, pred_calls
            if bare in {"fullmatch", "match"}:
                target_arg = test.args[-1] if test.args else None
                pat_src = (ast.unparse(test.args[0]) if (len(test.args) >= 2 and hasattr(ast, "unparse")) else "")
                guarded_vars |= _expand_origins(_py_collect_names(target_arg))
                domains |= {"escape", "path"}
                # If regex starts with `^[A-Za-z0-9...]` (cannot match leading `-`), it also proves `opt_nodash`
                if re.search(r"\^\[[A-Za-z0-9_.@:/]+", pat_src):
                    domains.add("opt_nodash")
                if "https?" in pat_src:
                    domains |= {"host", "opt_proto", "opt_nodash"}
                return guarded_vars, domains, pred_calls
            calls = _py_extract_calls(test)
            if calls:
                pred_calls.append((calls[0], True))

        elif isinstance(test, ast.Compare) and len(test.ops) == 1 and len(test.comparators) == 1:
            op = test.ops[0]
            lhs, rhs = test.left, test.comparators[0]
            if isinstance(op, ast.NotIn) and isinstance(lhs, ast.Constant) and lhs.value == ":":
                guarded_vars |= _expand_origins(_py_collect_names(rhs))
                domains.add("opt_proto")
            elif isinstance(op, (ast.In, ast.Eq)):
                lhs_dn = _py_dotted_name(lhs)
                rhs_src = ast.unparse(rhs) if hasattr(ast, "unparse") else ""
                if any(h in lhs_dn for h in ("hostname", "netloc", "scheme", "origin")):
                    guarded_vars |= _expand_origins(_py_collect_names(lhs))
                    domains.add("host")
                    if "scheme" in lhs_dn and ("http" in rhs_src or "https" in rhs_src):
                        domains |= {"opt_proto", "opt_nodash"}
                elif "commonpath" in lhs_dn:
                    guarded_vars |= _expand_origins(_py_collect_names(lhs))
                    domains |= {"path", "opt_nodash", "opt_path_anchored"}
                elif isinstance(op, ast.In) and not _py_is_const_node(lhs):
                    gvs = _expand_origins(_py_collect_names(lhs))
                    if gvs:
                        guarded_vars |= gvs
                        domains |= {"escape", "path", "host", "opt_nodash", "opt_flags"}

    return guarded_vars, domains, pred_calls


def _lower_python_file(
    file_path: Path,
    rel_path: str,
    class_bases: dict[str, list[str]],
) -> list[_IrFunc]:
    try:
        raw_text = file_path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return []
    if "def " not in raw_text:
        return []

    tree, _ = _heal_python_source(raw_text)
    if tree is None:
        return []

    mod_key = _py_module_key_from_rel(rel_path)
    mod_stem = Path(rel_path).stem

    # 1. Collect module-level imports, explicit static `__all__`, and pure-`__slots__` classes
    imports_map: dict[str, tuple[str, str]] = {}
    module_dunder_all: set[str] | None = None
    dunder_all_dynamic = False
    file_pure_slots_classes: set[str] = set()

    for stmt in tree.body:
        if isinstance(stmt, ast.Import):
            for alias in stmt.names:
                asname = alias.asname or alias.name
                imports_map[asname] = (alias.name, "*")
        elif isinstance(stmt, ast.ImportFrom):
            target_mod = _resolve_py_relative_module(rel_path, stmt.level, stmt.module) if stmt.level > 0 else (stmt.module or "")
            for alias in stmt.names:
                if alias.name == "*":
                    continue
                asname = alias.asname or alias.name
                imports_map[asname] = (target_mod, alias.name)
        elif isinstance(stmt, (ast.Assign, ast.AnnAssign, ast.AugAssign)) and not dunder_all_dynamic:
            tgts = (
                stmt.targets if isinstance(stmt, ast.Assign)
                else ([stmt.target] if getattr(stmt, "target", None) is not None else [])
            )
            if any(isinstance(t, ast.Name) and t.id == "__all__" for t in tgts):
                v_all = stmt.value
                if isinstance(v_all, (ast.List, ast.Tuple, ast.Set)) and all(
                    isinstance(e, ast.Constant) and isinstance(e.value, str) for e in v_all.elts
                ):
                    if module_dunder_all is None:
                        module_dunder_all = set()
                    module_dunder_all.update(e.value for e in v_all.elts if isinstance(e, ast.Constant) and isinstance(e.value, str))
                else:
                    dunder_all_dynamic = True
                    module_dunder_all = None
        elif isinstance(stmt, ast.ClassDef):
            for c_item in stmt.body:
                if isinstance(c_item, (ast.Assign, ast.AnnAssign)):
                    c_tgts = c_item.targets if isinstance(c_item, ast.Assign) else ([c_item.target] if c_item.target else [])
                    if any(isinstance(ct, ast.Name) and ct.id == "__slots__" for ct in c_tgts):
                        sv = c_item.value
                        if isinstance(sv, ast.Constant) and isinstance(sv.value, str) and sv.value != "__dict__":
                            file_pure_slots_classes.add(stmt.name)
                        elif isinstance(sv, (ast.Tuple, ast.List, ast.Set)) and all(
                            isinstance(e, ast.Constant) and isinstance(e.value, str) for e in sv.elts
                        ):
                            slot_names = {e.value for e in sv.elts if isinstance(e, ast.Constant) and isinstance(e.value, str)}
                            if "__dict__" not in slot_names:
                                file_pure_slots_classes.add(stmt.name)

    funcs: list[_IrFunc] = []

    def _lower_fn(fn_node: ast.FunctionDef | ast.AsyncFunctionDef, cls_name: str) -> None:
        start_ln = fn_node.lineno
        if fn_node.decorator_list:
            start_ln = min(start_ln, min(d.lineno for d in fn_node.decorator_list))
        end_ln = getattr(fn_node, "end_lineno", None) or start_ln

        all_pos_args = list(fn_node.args.posonlyargs) + list(fn_node.args.args)
        raw_args = [a.arg for a in all_pos_args]
        is_method = bool(cls_name and raw_args and raw_args[0] in {"self", "cls"})
        params = raw_args[1:] if is_method else raw_args
        vararg_name = fn_node.args.vararg.arg if fn_node.args.vararg else ""
        kwarg_name = fn_node.args.kwarg.arg if fn_node.args.kwarg else ""


        is_web_entry = False
        entry_guards: set[str] = set()
        for dec in fn_node.decorator_list:
            dn = _py_dotted_name(dec)
            bare_d = dn.rsplit(".", 1)[-1]
            if bare_d in _PY_WEB_DEC_NAMES:
                is_web_entry = True
            if _PY_AUTH_DEC_RE.search(dn):
                entry_guards.add("auth")

        if not is_web_entry and params and params[0] in {"request", "req"} and not fn_node.name.startswith("_"):
            is_web_entry = True

        # Inspect parameter defaults for both FastAPI `Depends(...)` and constant defaults (`table="queue"`)
        dep_guarded_params: set[str] = set()
        param_defaults_const: set[int] = set()
        defaults = fn_node.args.defaults or []
        aligned_args = all_pos_args[-len(defaults) :] if defaults else []
        default_false_opt_in_neg_atoms: set[str] = set()
        for arg_obj, def_val in zip(aligned_args, defaults):
            if _py_is_const_node(def_val) and arg_obj.arg in params:
                param_defaults_const.add(params.index(arg_obj.arg))
                if (
                    isinstance(def_val, ast.Constant)
                    and def_val.value is False
                    and arg_obj.arg.startswith("allow_unsafe")
                ):
                    default_false_opt_in_neg_atoms.add(f"truthy:{arg_obj.arg}")
            if isinstance(def_val, ast.Call) and _py_dotted_name(def_val.func).endswith("Depends") and def_val.args:
                dep_target = _py_dotted_name(def_val.args[0])
                if re.search(r"(?:auth|token|perm|admin|user|verify)", dep_target, re.IGNORECASE):
                    entry_guards.add("auth")
                    dep_guarded_params.add(arg_obj.arg)

        tainted_params: set[int] = set()
        if is_web_entry:
            for idx, p in enumerate(params):
                if p not in dep_guarded_params:
                    tainted_params.add(idx)

        cls_label = cls_name or mod_stem
        sym = f"{cls_label}.{fn_node.name}"
        fid = f"python:{rel_path}:{cls_label}:{fn_node.name}:{start_ln}"

        ir_stmts: list[_Stmt] = []
        local_types: dict[str, str] = {}
        alias_origins: dict[str, set[str]] = {}
        sandboxed_vars: set[str] = set()
        sandboxed_self_fields: set[str] = set()
        elem_to_collection: dict[str, str] = {}
        cwe88_sinks: list[_Cwe88Sink] = []
        local_str_consts: dict[str, str] = {}
        local_const_names: set[str] = set()
        local_built_flag_lists: set[str] = set()
        bool_aliases: dict[str, tuple[set[str], set[str]]] = {}
        container_slots: dict[str, set[str]] = {}
        dyn_setattr_p0 = False
        pruned_dead_sink = False
        first_raw_arg = raw_args[0] if raw_args else ""

        def _invalidate_var_constraints(vname: str, p_atoms: set[str], n_atoms: set[str]) -> None:
            p_keep = _purge_atoms_for_var(p_atoms, vname)
            n_keep = _purge_atoms_for_var(n_atoms, vname)
            p_atoms.clear()
            p_atoms.update(p_keep)
            n_atoms.clear()
            n_atoms.update(n_keep)
            bool_aliases.pop(vname, None)
            for bk in list(bool_aliases.keys()):
                bp, bn = bool_aliases[bk]
                if any(_atom_mentions_var(a, vname) for a in (bp | bn)):
                    bool_aliases.pop(bk, None)

        def _promote_eq_in_atoms_to_const(new_pos: set[str], ln_here: int, out_stmts: list[_Stmt]) -> None:
            for a in new_pos:
                parts = a.split(":", 2)
                if len(parts) == 3 and parts[0] in {"eq", "in"}:
                    v_c = parts[1]
                    if v_c and parts[2] != "None":
                        local_const_names.add(v_c)
                        out_stmts.append(_AssignStmt(target=v_c, line=ln_here, is_const=True))

        def _make_py_assign_stmt(tn: str, val_expr: ast.AST, ln_here: int) -> _Stmt:
            if isinstance(val_expr, ast.IfExp):
                t_ap = _py_access_path(val_expr.test, local_str_consts)
                if t_ap and _py_is_const_node(val_expr.orelse):
                    alias_origins[tn] = {t_ap}
                return _BranchStmt(
                    line=ln_here,
                    then_stmts=[_make_py_assign_stmt(tn, val_expr.body, ln_here)],
                    else_stmts=[_make_py_assign_stmt(tn, val_expr.orelse, ln_here)],
                )
            is_c = _py_is_const_node(val_expr)
            src_t = _py_expr_has_taint_source(val_expr)
            dyn_cat = _py_expr_is_dynamic_concat(val_expr)
            evars = _py_collect_names(val_expr, local_str_consts, skip_inline_sanitized_subtrees=True)
            calls = _py_extract_calls(val_expr)
            s_guards, origs = _py_inline_sanitizer_guards(val_expr)
            if origs:
                alias_origins[tn] = set(origs)
            elif len(evars) == 1 and not is_c:
                alias_origins[tn] = set(evars)
            return _AssignStmt(
                target=tn,
                line=ln_here,
                is_const=is_c,
                source_taint=src_t,
                is_dynamic_concat=dyn_cat,
                expr_vars=evars,
                calls=calls,
                sanitized_guards=set(s_guards),
                alias_origin_vars=set(origs),
            )

        def _emit_py_container_slots(tn: str, val_expr: ast.AST, ln_here: int, out_stmts: list[_Stmt]) -> None:
            # 1. Dict literal `d = {"k": v, **src}`
            if isinstance(val_expr, ast.Dict):
                new_slots: set[str] = set()
                for k_node, v_node in zip(val_expr.keys, val_expr.values):
                    if k_node is None:
                        src_ap = _py_access_path(v_node, local_str_consts)
                        for sk in sorted(container_slots.get(src_ap, ())):
                            out_stmts.append(
                                _AssignStmt(
                                    target=f"{tn}.{sk}",
                                    line=ln_here,
                                    expr_vars={f"{src_ap}.{sk}"},
                                )
                            )
                            new_slots.add(sk)
                    else:
                        k_lit = _py_static_key_str(k_node, local_str_consts)
                        if k_lit is not None and v_node is not None:
                            out_stmts.append(_make_py_assign_stmt(f"{tn}.{k_lit}", v_node, ln_here))
                            new_slots.add(k_lit)
                if new_slots:
                    container_slots[tn] = new_slots
                return

            # 2. `d = dict(k1=v1, ...)` or `d2 = d1.copy()` / `d2 = dict(d1)`
            if isinstance(val_expr, ast.Call):
                fn_dn = _py_dotted_name(val_expr.func)
                if fn_dn == "dict":
                    new_slots_d: set[str] = set()
                    if val_expr.args and len(val_expr.args) == 1:
                        a0 = val_expr.args[0]
                        if isinstance(a0, ast.Dict):
                            _emit_py_container_slots(tn, a0, ln_here, out_stmts)
                            new_slots_d |= container_slots.get(tn, set())
                        else:
                            src_ap = _py_access_path(a0, local_str_consts)
                            for sk in sorted(container_slots.get(src_ap, ())):
                                out_stmts.append(_AssignStmt(target=f"{tn}.{sk}", line=ln_here, expr_vars={f"{src_ap}.{sk}"}))
                                new_slots_d.add(sk)
                    for kw in val_expr.keywords:
                        if kw.arg and kw.value is not None:
                            out_stmts.append(_make_py_assign_stmt(f"{tn}.{kw.arg}", kw.value, ln_here))
                            new_slots_d.add(kw.arg)
                        elif kw.arg is None and kw.value is not None:
                            src_ap = _py_access_path(kw.value, local_str_consts)
                            for sk in sorted(container_slots.get(src_ap, ())):
                                out_stmts.append(_AssignStmt(target=f"{tn}.{sk}", line=ln_here, expr_vars={f"{src_ap}.{sk}"}))
                                new_slots_d.add(sk)
                    if new_slots_d:
                        container_slots[tn] = new_slots_d
                    return
                if isinstance(val_expr.func, ast.Attribute) and val_expr.func.attr == "copy" and not val_expr.args:
                    src_ap = _py_access_path(val_expr.func.value, local_str_consts)
                    if src_ap in container_slots:
                        for sk in sorted(container_slots[src_ap]):
                            out_stmts.append(_AssignStmt(target=f"{tn}.{sk}", line=ln_here, expr_vars={f"{src_ap}.{sk}"}))
                        container_slots[tn] = set(container_slots[src_ap])
                        return

            # 3. Direct container alias `d2 = d1` / `self.cfg = cfg`
            src_ap = _py_access_path(val_expr, local_str_consts)
            if src_ap and src_ap in container_slots:
                for sk in sorted(container_slots[src_ap]):
                    out_stmts.append(_AssignStmt(target=f"{tn}.{sk}", line=ln_here, expr_vars={f"{src_ap}.{sk}"}))
                container_slots[tn] = set(container_slots[src_ap])

        def _walk_block(block: list[ast.stmt], pos_atoms: set[str], neg_atoms: set[str], out_stmts: list[_Stmt]) -> None:
            nonlocal dyn_setattr_p0, pruned_dead_sink
            for st in block:
                ln = getattr(st, "lineno", start_ln)
                if isinstance(st, (ast.Assign, ast.AnnAssign)):
                    val = st.value
                    targets = st.targets if isinstance(st, ast.Assign) else ([st.target] if st.target else [])
                    tgt_names: list[str] = []
                    dyn_subscripts: list[str] = []
                    for t in targets:
                        if isinstance(t, ast.Name):
                            tgt_names.append(t.id)
                        elif isinstance(t, ast.Attribute):
                            ap = _py_access_path(t, local_str_consts)
                            if ap:
                                tgt_names.append(ap)
                                if "." in ap:
                                    b_obj, k_slot = ap.rsplit(".", 1)
                                    container_slots.setdefault(b_obj, set()).add(k_slot)
                        elif isinstance(t, ast.Subscript):
                            ap = _py_access_path(t, local_str_consts)
                            if ap and "." in ap:
                                tgt_names.append(ap)
                                b_obj, k_slot = ap.rsplit(".", 1)
                                container_slots.setdefault(b_obj, set()).add(k_slot)
                            else:
                                b_dyn = _py_access_path(t.value, local_str_consts)
                                if b_dyn:
                                    dyn_subscripts.append(b_dyn)
                        elif isinstance(t, (ast.Tuple, ast.List)):
                            for elt in t.elts:
                                if isinstance(elt, ast.Name):
                                    tgt_names.append(elt.id)

                    if val is not None:
                        if isinstance(val, ast.Call):
                            val_bare = _py_dotted_name(val.func).rsplit(".", 1)[-1]
                            if val_bare in {"ImmutableSandboxedEnvironment", "SandboxedEnvironment"}:
                                for tn in tgt_names:
                                    sandboxed_vars.add(tn)
                                    if tn.startswith("self."):
                                        sandboxed_self_fields.add(tn)

                        if isinstance(val, ast.Constant) and isinstance(val.value, str):
                            for tn in tgt_names:
                                local_str_consts[tn] = val.value
                        if isinstance(val, ast.List) and val.elts and any(
                            isinstance(e, ast.Constant) and isinstance(e.value, str) and e.value.startswith("-")
                            for e in val.elts
                        ):
                            for tn in tgt_names:
                                local_built_flag_lists.add(tn)
                        if _py_is_const_node(val):
                            for tn in tgt_names:
                                local_const_names.add(tn)
                        else:
                            for tn in tgt_names:
                                local_const_names.discard(tn)
                                local_str_consts.pop(tn, None)
                                if not isinstance(val, ast.List):
                                    local_built_flag_lists.discard(tn)

                        for sub_c in [n for n in ast.walk(val) if isinstance(n, ast.Call)]:
                            sb = _py_dotted_name(sub_c.func).rsplit(".", 1)[-1]
                            if sb in {"ImmutableSandboxedEnvironment", "SandboxedEnvironment"}:
                                for tn in tgt_names:
                                    if tn.startswith("self."):
                                        sandboxed_self_fields.add(tn)
                            c88 = _py_extract_cwe88_sink(
                                sub_c,
                                local_str_consts=local_str_consts,
                                local_const_names=local_const_names,
                                fn_kwarg_name=kwarg_name,
                                local_built_flag_lists=local_built_flag_lists,
                            )
                            if c88 is not None:
                                cwe88_sinks.append(c88)
                            sk = _py_classify_sink_call(sub_c, sandboxed_vars=sandboxed_vars)
                            if sk is not None:
                                out_stmts.append(sk)

                        if isinstance(val, ast.Call):
                            cname = _py_dotted_name(val.func).rsplit(".", 1)[-1]
                            if cname and cname[0].isupper():
                                for tn in tgt_names:
                                    local_types[tn] = cname

                        p_val_atoms, n_val_atoms = _py_extract_path_atoms(val, bool_aliases)
                        for tn in tgt_names:
                            _invalidate_var_constraints(tn, pos_atoms, neg_atoms)
                            if (p_val_atoms or n_val_atoms) and not isinstance(val, ast.Name):
                                bool_aliases[tn] = (p_val_atoms, n_val_atoms)
                            out_stmts.append(_make_py_assign_stmt(tn, val, ln))
                            _emit_py_container_slots(tn, val, ln, out_stmts)

                        # Sound weak update on dynamic subscript `d[dyn_k] = val`
                        for b_dyn in dyn_subscripts:
                            local_const_names.discard(b_dyn)
                            weak_updates: list[_Stmt] = [_make_py_assign_stmt(b_dyn, val, ln)]
                            for sk in sorted(container_slots.get(b_dyn, ())):
                                weak_updates.append(_make_py_assign_stmt(f"{b_dyn}.{sk}", val, ln))
                            out_stmts.append(_BranchStmt(line=ln, then_stmts=weak_updates, else_stmts=[]))

                elif isinstance(st, ast.AugAssign):
                    ap_aug = _py_access_path(st.target, local_str_consts)
                    if ap_aug:
                        _invalidate_var_constraints(ap_aug, pos_atoms, neg_atoms)
                        rhs_const = _py_is_const_node(st.value)
                        if not rhs_const:
                            local_const_names.discard(ap_aug)
                            local_str_consts.pop(ap_aug, None)
                        rhs_evars = _py_collect_names(st.value, local_str_consts, skip_inline_sanitized_subtrees=True)
                        s_g_aug, _ = _py_inline_sanitizer_guards(st.value)
                        out_stmts.append(
                            _AssignStmt(
                                target=ap_aug,
                                line=ln,
                                is_const=False,
                                source_taint=_py_expr_has_taint_source(st.value),
                                is_dynamic_concat=True,
                                expr_vars={ap_aug} | rhs_evars,
                                calls=_py_extract_calls(st.value),
                                sanitized_guards=(s_g_aug if not rhs_evars else set()),
                            )
                        )

                elif isinstance(st, ast.Expr):
                    if isinstance(st.value, ast.Call):
                        # Handle `d.update({...})`, `d.update(k=v)`, and `d.setdefault("k", v)`
                        if isinstance(st.value.func, ast.Attribute) and st.value.func.attr in {"update", "setdefault"}:
                            b_upd = _py_access_path(st.value.func.value, local_str_consts)
                            m_attr = st.value.func.attr
                            if b_upd:
                                if m_attr == "update":
                                    if st.value.args and isinstance(st.value.args[0], ast.Dict):
                                        _emit_py_container_slots(b_upd, st.value.args[0], ln, out_stmts)
                                    elif st.value.args:
                                        src_u = _py_access_path(st.value.args[0], local_str_consts)
                                        for sk in sorted(container_slots.get(src_u, ())):
                                            out_stmts.append(_AssignStmt(target=f"{b_upd}.{sk}", line=ln, expr_vars={f"{src_u}.{sk}"}))
                                            container_slots.setdefault(b_upd, set()).add(sk)
                                    for kw in st.value.keywords:
                                        if kw.arg and kw.value is not None:
                                            out_stmts.append(_make_py_assign_stmt(f"{b_upd}.{kw.arg}", kw.value, ln))
                                            container_slots.setdefault(b_upd, set()).add(kw.arg)
                                elif m_attr == "setdefault" and len(st.value.args) >= 2:
                                    k_sd = _py_static_key_str(st.value.args[0], local_str_consts)
                                    if k_sd is not None:
                                        asgn_sd = _make_py_assign_stmt(f"{b_upd}.{k_sd}", st.value.args[1], ln)
                                        if k_sd in container_slots.get(b_upd, set()):
                                            out_stmts.append(_BranchStmt(line=ln, then_stmts=[asgn_sd], else_stmts=[]))
                                        else:
                                            out_stmts.append(asgn_sd)
                                            container_slots.setdefault(b_upd, set()).add(k_sd)

                        if (
                            not is_method
                            and first_raw_arg
                            and _py_dotted_name(st.value.func) in {"setattr", "builtins.setattr"}
                            and len(st.value.args) >= 2
                            and isinstance(st.value.args[0], ast.Name)
                            and st.value.args[0].id == first_raw_arg
                            and not _py_is_const_node(st.value.args[1])
                        ):
                            dyn_setattr_p0 = True
                        c88 = _py_extract_cwe88_sink(
                            st.value,
                            local_str_consts=local_str_consts,
                            local_const_names=local_const_names,
                            fn_kwarg_name=kwarg_name,
                            local_built_flag_lists=local_built_flag_lists,
                        )
                        if c88 is not None:
                            cwe88_sinks.append(c88)
                        sk = _py_classify_sink_call(st.value, sandboxed_vars=sandboxed_vars)
                        if sk is not None:
                            out_stmts.append(sk)
                        else:
                            calls = _py_extract_calls(st.value)
                            for c in calls:
                                out_stmts.append(_CallStmt(line=c.line, call=c))

                elif isinstance(st, ast.If):
                    req_p, req_n = _py_extract_path_atoms(st.test, bool_aliases)
                    else_p, else_n = set(req_n), set(req_p)
                    then_pos, then_neg = (pos_atoms | req_p), (neg_atoms | req_n)
                    else_pos, else_neg = (pos_atoms | else_p), (neg_atoms | else_n)
                    then_dead = _atoms_conflict(then_pos, then_neg)
                    else_dead = _atoms_conflict(else_pos, else_neg)
                    t_exits = _py_body_Always_Exits(st.body)
                    e_exits = _py_body_Always_Exits(st.orelse) if st.orelse else False

                    if t_exits and not st.orelse:
                        if then_dead:
                            if _py_block_contains_any_sink(
                                st.body,
                                local_str_consts=local_str_consts,
                                local_const_names=local_const_names,
                                fn_kwarg_name=kwarg_name,
                            ):
                                pruned_dead_sink = True
                        else:
                            then_branch: list[_Stmt] = []
                            saved_c = set(local_const_names)
                            saved_sc = dict(local_str_consts)
                            _walk_block(st.body, set(then_pos), set(then_neg), then_branch)
                            local_const_names.clear()
                            local_const_names.update(saved_c)
                            local_str_consts.clear()
                            local_str_consts.update(saved_sc)
                            if then_branch:
                                out_stmts.append(_BranchStmt(line=ln, then_stmts=then_branch, else_stmts=[], then_exits=True))
                            pos_atoms |= else_p
                            neg_atoms |= else_n
                            _promote_eq_in_atoms_to_const(else_p, ln, out_stmts)
                            gv, dm, pc = _py_extract_cond_guards(st.test, negated=True, alias_origins=alias_origins)
                            if gv or dm or pc:
                                out_stmts.append(_GuardStmt(line=ln, guarded_vars=gv, guards=dm, guard_calls=pc))
                    elif then_dead and else_dead:
                        if _py_block_contains_any_sink(
                            st.body + st.orelse,
                            local_str_consts=local_str_consts,
                            local_const_names=local_const_names,
                            fn_kwarg_name=kwarg_name,
                        ):
                            pruned_dead_sink = True
                    elif then_dead:
                        if _py_block_contains_any_sink(
                            st.body,
                            local_str_consts=local_str_consts,
                            local_const_names=local_const_names,
                            fn_kwarg_name=kwarg_name,
                        ):
                            pruned_dead_sink = True
                        if st.orelse:
                            _walk_block(st.orelse, set(else_pos), set(else_neg), out_stmts)
                    elif else_dead:
                        if st.orelse and _py_block_contains_any_sink(
                            st.orelse,
                            local_str_consts=local_str_consts,
                            local_const_names=local_const_names,
                            fn_kwarg_name=kwarg_name,
                        ):
                            pruned_dead_sink = True
                        gv, dm, pc = _py_extract_cond_guards(st.test, negated=False, alias_origins=alias_origins)
                        if gv or dm or pc:
                            out_stmts.append(_GuardStmt(line=ln, guarded_vars=gv, guards=dm, guard_calls=pc))
                        _promote_eq_in_atoms_to_const(req_p, ln, out_stmts)
                        _walk_block(st.body, set(then_pos), set(then_neg), out_stmts)
                    else:
                        then_branch_stmts: list[_Stmt] = []
                        else_branch_stmts: list[_Stmt] = []
                        gv, dm, pc = _py_extract_cond_guards(st.test, negated=False, alias_origins=alias_origins)
                        if gv or dm or pc:
                            then_branch_stmts.append(_GuardStmt(line=ln, guarded_vars=gv, guards=dm, guard_calls=pc))

                        saved_consts = set(local_const_names)
                        saved_str_consts = dict(local_str_consts)
                        _promote_eq_in_atoms_to_const(req_p, ln, then_branch_stmts)
                        _walk_block(st.body, set(then_pos), set(then_neg), then_branch_stmts)
                        then_consts = set(local_const_names)
                        then_strs = dict(local_str_consts)

                        local_const_names.clear()
                        local_const_names.update(saved_consts)
                        local_str_consts.clear()
                        local_str_consts.update(saved_str_consts)

                        for a_f in req_p:
                            if a_f.startswith("truthy:"):
                                vf = a_f.split(":", 1)[1]
                                else_branch_stmts.append(_AssignStmt(target=vf, line=ln, is_const=True))
                                for dv_a, orig_s in alias_origins.items():
                                    if orig_s == {vf}:
                                        else_branch_stmts.append(_AssignStmt(target=dv_a, line=ln, is_const=True))
                        if st.orelse:
                            gv_e, dm_e, pc_e = _py_extract_cond_guards(st.test, negated=True, alias_origins=alias_origins)
                            if gv_e or dm_e or pc_e:
                                else_branch_stmts.append(_GuardStmt(line=ln, guarded_vars=gv_e, guards=dm_e, guard_calls=pc_e))
                            _promote_eq_in_atoms_to_const(else_p, ln, else_branch_stmts)
                            _walk_block(st.orelse, set(else_pos), set(else_neg), else_branch_stmts)
                        else_consts = set(local_const_names)
                        else_strs = dict(local_str_consts)

                        local_const_names.clear()
                        local_str_consts.clear()
                        if t_exits and not e_exits:
                            local_const_names.update(else_consts)
                            local_str_consts.update(else_strs)
                            gv_dom, dm_dom, pc_dom = _py_extract_cond_guards(st.test, negated=True, alias_origins=alias_origins)
                        elif e_exits and not t_exits:
                            local_const_names.update(then_consts)
                            local_str_consts.update(then_strs)
                            gv_dom, dm_dom, pc_dom = set(), set(), []
                        else:
                            local_const_names.update(then_consts & else_consts)
                            for k_s, v_s in then_strs.items():
                                if else_strs.get(k_s) == v_s:
                                    local_str_consts[k_s] = v_s
                            gv_dom, dm_dom, pc_dom = set(), set(), []

                        out_stmts.append(
                            _BranchStmt(
                                line=ln,
                                then_stmts=then_branch_stmts,
                                else_stmts=else_branch_stmts,
                                then_exits=t_exits,
                                else_exits=e_exits,
                            )
                        )
                        if gv_dom or dm_dom or pc_dom:
                            out_stmts.append(_GuardStmt(line=ln, guarded_vars=gv_dom, guards=dm_dom, guard_calls=pc_dom))

                elif isinstance(st, ast.Assert):
                    req_pa, req_na = _py_extract_path_atoms(st.test, bool_aliases)
                    pos_atoms |= req_pa
                    neg_atoms |= req_na
                    _promote_eq_in_atoms_to_const(req_pa, ln, out_stmts)
                    gv, dm, pc = _py_extract_cond_guards(st.test, negated=False, alias_origins=alias_origins)
                    if gv or dm or pc:
                        out_stmts.append(_GuardStmt(line=ln, guarded_vars=gv, guards=dm, guard_calls=pc))

                elif isinstance(st, ast.Return):
                    if st.value is not None:
                        for sub_c in [n for n in ast.walk(st.value) if isinstance(n, ast.Call)]:
                            c88 = _py_extract_cwe88_sink(
                                sub_c,
                                local_str_consts=local_str_consts,
                                local_const_names=local_const_names,
                                fn_kwarg_name=kwarg_name,
                                local_built_flag_lists=local_built_flag_lists,
                            )
                            if c88 is not None:
                                cwe88_sinks.append(c88)
                            sk = _py_classify_sink_call(sub_c, sandboxed_vars=sandboxed_vars)
                            if sk is not None:
                                out_stmts.append(sk)
                    if isinstance(st.value, ast.IfExp):
                        tmp_ret = f"__ret_ifexp_{ln}"
                        out_stmts.append(_make_py_assign_stmt(tmp_ret, st.value, ln))
                        out_stmts.append(_ReturnStmt(line=ln, ret_vars={tmp_ret}, is_const=_py_is_const_node(st.value)))
                    else:
                        rg, _ = _py_inline_sanitizer_guards(st.value)
                        gv_ret, dm_ret, _ = _py_extract_cond_guards(st.value, negated=False, alias_origins=alias_origins) if st.value is not None else (set(), set(), [])
                        if gv_ret and dm_ret:
                            out_stmts.append(_GuardStmt(line=ln, guarded_vars=gv_ret, guards=dm_ret))
                            rg |= dm_ret
                        out_stmts.append(
                            _ReturnStmt(
                                line=ln,
                                ret_vars=_py_collect_names(st.value, local_str_consts, skip_inline_sanitized_subtrees=True) | gv_ret,
                                ret_calls=_py_extract_calls(st.value),
                                ret_guards=rg,
                                is_const=_py_is_const_node(st.value),
                            )
                        )

                elif isinstance(st, ast.Raise):
                    out_stmts.append(_RaiseStmt(line=ln))

                elif isinstance(st, (ast.For, ast.AsyncFor)):
                    it, tgt = st.iter, st.target
                    it_ap = _py_access_path(it, local_str_consts)
                    if isinstance(tgt, ast.Name) and it_ap:
                        elem_to_collection[tgt.id] = it_ap
                        alias_origins[tgt.id] = {it_ap}
                    if isinstance(tgt, ast.Name) and _py_is_const_node(it):
                        local_const_names.add(tgt.id)
                        out_stmts.append(_AssignStmt(target=tgt.id, line=ln, is_const=True))
                    elif (
                        isinstance(tgt, (ast.Tuple, ast.List))
                        and isinstance(it, (ast.Tuple, ast.List, ast.Set))
                        and it.elts
                        and all(isinstance(r, (ast.Tuple, ast.List)) for r in it.elts)
                    ):
                        for slot_idx, slot_t in enumerate(tgt.elts):
                            if isinstance(slot_t, ast.Name) and all(
                                slot_idx < len(r.elts) and _py_is_const_node(r.elts[slot_idx]) for r in it.elts
                            ):
                                out_stmts.append(_AssignStmt(target=slot_t.id, line=ln, is_const=True))
                    _walk_block(st.body, set(pos_atoms), set(neg_atoms), out_stmts)

                elif isinstance(st, (ast.With, ast.AsyncWith)):
                    for w_item in st.items:
                        for sub_c in [n for n in ast.walk(w_item.context_expr) if isinstance(n, ast.Call)]:
                            c88 = _py_extract_cwe88_sink(
                                sub_c,
                                local_str_consts=local_str_consts,
                                local_const_names=local_const_names,
                                fn_kwarg_name=kwarg_name,
                                local_built_flag_lists=local_built_flag_lists,
                            )
                            if c88 is not None:
                                cwe88_sinks.append(c88)
                            sk = _py_classify_sink_call(sub_c, sandboxed_vars=sandboxed_vars)
                            if sk is not None:
                                out_stmts.append(sk)
                        if isinstance(w_item.optional_vars, ast.Name):
                            out_stmts.append(_make_py_assign_stmt(w_item.optional_vars.id, w_item.context_expr, ln))
                    _walk_block(st.body, set(pos_atoms), set(neg_atoms), out_stmts)
                elif isinstance(st, ast.While):
                    _walk_block(st.body, set(pos_atoms), set(neg_atoms), out_stmts)
                elif isinstance(st, ast.Try):
                    try_stmts: list[_Stmt] = []
                    _walk_block(st.body, set(pos_atoms), set(neg_atoms), try_stmts)
                    if st.handlers:
                        all_h_exit = all(_py_body_Always_Exits(h.body) for h in st.handlers)
                        h_stmts: list[_Stmt] = []
                        for h in st.handlers:
                            _walk_block(h.body, set(pos_atoms), set(neg_atoms), h_stmts)
                        out_stmts.append(
                            _BranchStmt(
                                line=ln,
                                then_stmts=try_stmts,
                                else_stmts=h_stmts,
                                then_exits=_py_body_Always_Exits(st.body),
                                else_exits=all_h_exit,
                            )
                        )
                    else:
                        out_stmts.extend(try_stmts)
                    if st.finalbody:
                        _walk_block(st.finalbody, set(pos_atoms), set(neg_atoms), out_stmts)

        _walk_block(fn_node.body, set(), set(default_false_opt_in_neg_atoms), ir_stmts)

        # Nameless CWE-88 throwing validator & boolean predicate discovery (`opt_proto`, `opt_nodash`, `opt_flags:<bin>`)
        has_raise_here = any(isinstance(s, _RaiseStmt) for s in _iter_all_stmts(ir_stmts))
        fn_unparsed = (ast.unparse(fn_node) if hasattr(ast, "unparse") else "") if params else ""
        has_bool_reject = (not has_raise_here) and bool(re.search(r"\breturn\s+False\b", fn_unparsed))
        if (has_raise_here or has_bool_reject) and params:
            # 1. Protocol / remote-spec validator (`ext::` / `::`, `https?://` scheme, or local-path `:` before `/`)
            if re.search(r"protocol|::|scheme|https?://", fn_unparsed, re.IGNORECASE) and re.search(
                r"\.(?:match|search|startswith)\s*\(|\.scheme\b", fn_unparsed
            ):
                p_guards = {"opt_proto", "opt_nodash"} if re.search(r"https?://|\.scheme\b", fn_unparsed) else {"opt_proto"}
                for p in params:
                    if re.search(rf"\b{re.escape(p)}\b", fn_unparsed):
                        ir_stmts.insert(0, _GuardStmt(line=start_ln, guarded_vars={p}, guards=p_guards))
            if re.search(r"find\s*\(\s*['\"]:['\"]\s*\)|index\s*\(\s*['\"]:['\"]\s*\)|['\"]:['\"]\s+in\b", fn_unparsed):
                ir_stmts.insert(0, _GuardStmt(line=start_ln, guarded_vars={params[0]}, guards={"opt_proto"}))
            # 2. Binary-specific complete option-bag validator (`opt_flags:<bin>` or universal `opt_nodash`/`opt_flags`)
            inferred_opt_g = _infer_nameless_cwe88_option_validator_guards(fn_unparsed)
            if inferred_opt_g:
                if "opt_nodash" in inferred_opt_g and elem_to_collection.get(next(iter(elem_to_collection), "")) == params[0]:
                    inferred_opt_g = set(inferred_opt_g) | {"opt_flags"}
                ir_stmts.insert(0, _GuardStmt(line=start_ln, guarded_vars={params[0]}, guards=inferred_opt_g))

        is_proto_hook = fn_node.name in _PY_PROTOCOL_HOOK_DUNDERS
        if is_web_entry:
            py_is_exported = True
        elif is_proto_hook:
            py_is_exported = False
        elif cls_name:
            cls_exp = (not cls_name.startswith("_")) and (module_dunder_all is None or cls_name in module_dunder_all)
            meth_pub = (not fn_node.name.startswith("_")) or fn_node.name in {"__init__", "__new__", "__call__"}
            py_is_exported = cls_exp and meth_pub
        else:
            py_is_exported = (not fn_node.name.startswith("_")) and (module_dunder_all is None or fn_node.name in module_dunder_all)

        has_live_sink = bool(cwe88_sinks) or any(isinstance(s, _SinkStmt) for s in _iter_all_stmts(ir_stmts))
        funcs.append(
            _IrFunc(
                func_id=fid,
                language="python",
                rel_path=rel_path,
                module_key=mod_key,
                class_name=cls_label,
                method_name=fn_node.name,
                symbol=sym,
                start_line=start_ln,
                end_line=end_ln,
                params=params,
                is_method=is_method,
                is_entry=is_web_entry,
                is_exported=py_is_exported,
                param_defaults_const=param_defaults_const,
                tainted_entry_params=tainted_params,
                entry_guards=entry_guards,
                sandboxed_self_fields=sandboxed_self_fields,
                imports_map=dict(imports_map),
                local_var_types=local_types,
                stmts=ir_stmts,
                vararg_name=vararg_name,
                kwarg_name=kwarg_name,
                elem_to_collection=elem_to_collection,
                cwe88_sinks=cwe88_sinks,
                is_protocol_hook=is_proto_hook,
                dynamic_setattr_param0=dyn_setattr_p0,
                has_own_pure_slots=(cls_name in file_pure_slots_classes),
                infeasible_sink_pruned=(pruned_dead_sink and not has_live_sink),
            )
        )

    for stmt in tree.body:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            _lower_fn(stmt, "")
        elif isinstance(stmt, ast.ClassDef):
            bases = [_py_dotted_name(b).rsplit(".", 1)[-1] for b in stmt.bases if _py_dotted_name(b)]
            if bases:
                class_bases[stmt.name] = bases
            for item in stmt.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    _lower_fn(item, stmt.name)

    return funcs

__all__ = [k for k in list(globals()) if not k.startswith("__")]
