"""v2.17.0 Polyglot Evolution Extensions (Zero-Dependency, Rust/Python Parity).

Implements four core capabilities from the Hnuhound Polyglot Evolution Roadmap:
1. JS/TS 3-Label Prototype Pollution Automaton (Silent Spring `L_VAL | L_KEY | L_PROTO_HANDLE`)
   + 11 Node.js Core POIV Gadget static pairing (CWE-1321 -> POIV-RCE escalation)
   + Electron `postMessage` weak origin check & Next.js / Zod guard awareness.
2. Python High-SNR K3 Violation Checks (CWE-502 deserialization, CWE-1336 SSTI,
   CWE-78 shell=True command exec, CWE-89 ORM/SQL injection, CWE-915 dynamic attr pollution,
   CWE-94 eval/exec) with AST constant-propagation, SandboxedEnvironment awareness,
   and nameless/interprocedural dominance guards (`isinstance`, `int()`, `realpath+sep`).
3. Universal Cross-Language / Cross-Process `BoundaryContract` Linker (`BridgeRegistry`):
   - Python <-> C/C++ (`PyMethodDef` + `PyArg_ParseTuple`, `ctypes.CDLL` / `cffi`)
   - Python <-> Rust (`#[pyfunction]` / `#[pyo3(name=...)]`)
   - JS/Node <-> C/C++ N-API (`napi_property_descriptor` / `napi_get_cb_info`)
   - JS <-> WebAssembly (`WebAssembly.instantiate*` / `EMSCRIPTEN_KEEPALIVE` / `#[wasm_bindgen]`)
   - Electron IPC (`contextBridge.exposeInMainWorld` -> `ipcRenderer.invoke` -> `ipcMain.handle` with +1 event offset)
   - Android H5 JS <-> Java `@JavascriptInterface` (`window.<Bridge>.<m>` <-> `addJavascriptInterface`)
4. Enhanced SARIF v2.1.0 Exporter (`report.sarif.json`) with `codeFlows` and
   `properties.hnuhound_ledger` (3-stage trace summary, active/missing guards, 3-Axis Quorum, EIG).
"""

from __future__ import annotations

import ast
import re
import textwrap
from pathlib import Path
from typing import Any

from .models import SurfaceNode
from .python_parser import _heal_python_source, has_real_python_eval_call

# ---------------------------------------------------------------------------
# 1. JS/TS 3-Label Prototype Pollution Automaton + Silent Spring POIV Gadgets
# ---------------------------------------------------------------------------

_JS_PROTO_GUARD_RE = re.compile(
    r"\bObject\.hasOwn\s*\(|"
    r"\.hasOwnProperty\s*\(|"
    r"Object\.prototype\.hasOwnProperty\.call\s*\(|"
    r"Object\.create\s*\(\s*null\s*\)|"
    r"getOwnPropertyNames\s*\(\s*Object\.prototype\s*\)|"
    r"\bnew\s+Map\s*\(|"
    r"['\"]__proto__['\"][^;\n]{0,80}(?:!==|!=|===|==|includes|indexOf|has\s*\()|"
    r"(?:!==|!=|===|==)[^;\n]{0,40}['\"]__proto__['\"]"
)
_JS_TWO_LEVEL_WRITE_RE = re.compile(
    r"\b([A-Za-z_$][\w$]*)\s*\[\s*([A-Za-z_$][\w$]*)\s*\]\s*\[\s*([A-Za-z_$][\w$]*)\s*\]\s*(?<![=!<>])=(?!=)"
)
_JS_RECURSIVE_MERGE_WRITE_RE = re.compile(
    r"\b([A-Za-z_$][\w$]*)\s*\[\s*([A-Za-z_$][\w$]*)\s*\]\s*(?<![=!<>])=(?!=)\s*([^;\n]+)"
)
_JS_DYNAMIC_READ_RE = re.compile(
    r"(?:const|let|var)?\s*([A-Za-z_$][\w$]*)\s*(?<![=!<>])=(?!=)\s*([A-Za-z_$][\w$]*)\s*\[\s*([A-Za-z_$][\w$]*)\s*\]"
)
_JS_LOOP_KEY_RE = re.compile(
    r"\bfor\s*\(\s*(?:const|let|var)?\s*([A-Za-z_$][\w$]*)\s+(?:in|of)\b|"
    r"Object\.(?:keys|entries)\s*\([^)]*\)\s*\.(?:forEach|map)\s*\(\s*\(?\s*\[?\s*([A-Za-z_$][\w$]*)"
)

# Silent Spring 11 Node.js Core / Ecosystem POIV Gadget patterns
_POIV_GADGET_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("node_child_process_shell_env", "RCE", re.compile(r"\bchild_process\b|\b(?:exec|execSync|spawn|spawnSync|execFile|fork)\s*\(")),
    ("node_vm_context", "RCE", re.compile(r"\bvm\.(?:runInNewContext|runInContext|Script|compileFunction)\s*\(")),
    ("node_worker_threads", "RCE", re.compile(r"\bnew\s+Worker\s*\(|\bworker_threads\b")),
    ("template_ejs_pug_hbs", "RCE", re.compile(r"\b(?:ejs|pug|handlebars|mustache|nunjucks)\.(?:render|compile)\s*\(")),
    ("node_http_options_headers", "SSRF/AuthBypass", re.compile(r"\b(?:http|https)\.request\s*\(|\b(?:axios|got|fetch)\s*\(")),
    ("node_fs_path_options", "ArbitraryFileIO", re.compile(r"\bfs\.(?:writeFile|readFile|createWriteStream|open)\w*\s*\(")),
)

_ELECTRON_WEAK_ORIGIN_RE = re.compile(
    r"\b(?:event|e|evt|msg)\.origin\s*\.(?:indexOf|includes|startsWith|endsWith|match|search)\s*\("
)
_ELECTRON_STRICT_ORIGIN_RE = re.compile(
    r"\b(?:event|e|evt|msg)\.origin\s*(?:===|!==|==|!=)\s*['\"]https?://"
)


def detect_js_prototype_pollution(
    code: str,
    method_name: str = "",
    *,
    verified_guards: set[str] | None = None,
) -> dict[str, Any]:
    """3-Label Automaton (L_VAL | L_KEY | L_PROTO_HANDLE) for JS/TS CWE-1321.

    Distinguishes real prototype guards (`Object.hasOwn`, `hasOwnProperty`,
    `__proto__` + `constructor` blocklist, `Object.create(null)`, `Map`, or
    interprocedurally verified `proto` validator summaries) from pseudo-guards
    (`typeof x === "object"`).
    """
    if verified_guards and ("proto" in verified_guards or "infeasible_path" in verified_guards):
        return {"detected": False, "guarded": True, "labels": [], "reason": "interproc_proto_or_path_disproof"}

    # Strict container/ownership guards always protect against prototype pollution.
    # A `__proto__`-only string check WITHOUT also blocking `constructor`/`prototype`
    # is bypassable via `constructor.prototype` (CVE-2021-44906, minimist v1.2.5).
    strict_container_guard = bool(
        re.search(
            r"Object\.hasOwn\s*\(|\.hasOwnProperty\s*\(|Object\.prototype\.hasOwnProperty\.call\s*\("
            r"|Object\.create\s*\(\s*null\s*\)|\bnew\s+Map\s*\(|isConstructorOrProto\s*\("
            r"|getOwnPropertyNames\s*\(\s*Object\.prototype\s*\)",
            code,
        )
    )
    has_proto_blk = bool(re.search(r"['\"]__proto__['\"]", code))
    has_ctor_blk = bool(re.search(r"['\"]constructor['\"]", code))
    if strict_container_guard or (has_proto_blk and has_ctor_blk):
        return {"detected": False, "guarded": True, "labels": [], "reason": "proto_guard_present"}

    # Pattern A: Direct 2-level dynamic property write `obj[k1][k2] = val` (rejecting `===` / `==` / `!==`)
    m2 = _JS_TWO_LEVEL_WRITE_RE.search(code)
    if m2:
        base, k1, k2 = m2.group(1), m2.group(2), m2.group(3)
        if k1 not in {"0", "1"} and k2 not in {"0", "1"}:
            return {
                "detected": True,
                "guarded": False,
                "labels": ["L_KEY", "L_PROTO_HANDLE", "L_VAL"],
                "reason": f"two_level_dynamic_write({base}[{k1}][{k2}]=val)",
            }

    # Pattern B: Recursive merge / deep-assign (`for (k in src)` + `target[k] = ...` + recursive call)
    loop_keys = {g for m in _JS_LOOP_KEY_RE.finditer(code) for g in m.groups() if g}
    if loop_keys:
        for wm in _JS_RECURSIVE_MERGE_WRITE_RE.finditer(code):
            base, key = wm.group(1), wm.group(2)
            if key in loop_keys:
                has_self_recursion = bool(method_name and re.search(rf"\b{re.escape(method_name)}\s*\(", code[code.find("{") + 1 :] if "{" in code else code))
                has_nested_read = bool(re.search(rf"\b{re.escape(base)}\s*\[\s*{re.escape(key)}\s*\]", code[: wm.start()]))
                if has_self_recursion or has_nested_read:
                    return {
                        "detected": True,
                        "guarded": False,
                        "labels": ["L_KEY", "L_PROTO_HANDLE", "L_VAL"],
                        "reason": f"recursive_or_nested_merge_write({base}[{key}]=val)",
                    }

    # Pattern C: Dynamic path walk `cur = cur[k]` inside loop paired with `cur[last] = val`
    # (either lexically after `cur = cur[k]` OR in an earlier branch of the same loop such as
    # `if (isLast) { cur[k] = val; } else { cur = cur[k]; }` as in express-fileupload CVE-2020-7699)
    for rm in _JS_DYNAMIC_READ_RE.finditer(code):
        lhs, rhs_base, k1 = rm.group(1), rm.group(2), rm.group(3)
        if lhs == rhs_base and re.search(
            rf"\b{re.escape(lhs)}\s*\[\s*[A-Za-z_$][\w$]*\s*\]\s*(?<![=!<>])=(?!=)",
            code,
        ):
            return {
                "detected": True,
                "guarded": False,
                "labels": ["L_KEY", "L_PROTO_HANDLE", "L_VAL"],
                "reason": f"path_walk_proto_escape({lhs}={lhs}[{k1}])",
            }

    return {"detected": False, "guarded": False, "labels": [], "reason": ""}


from .ir_ssa.py_js_multihop import (
    _CWE88_DANGEROUS_INLINE_FLAG_RE,
    _CWE88_DANGEROUS_SINK_FLAGS,
    _CWE88_SENSITIVE_BINS as _CWE88_SENSITIVE_BINS_SET,
    _infer_nameless_cwe88_option_validator_guards,
    _is_cwe88_safe_value_flag,
    _js_extract_cwe88_sinks,
    _normalize_cwe88_binary_name,
    _py_expr_has_host_colon_template,
    _py_inline_sanitizer_guards,
)

_JS_GIT_TASK_SPREAD_RE = re.compile(
    r"\[\s*['\"](?:clone|fetch|pull|push|ls-remote)['\"]\s*,\s*\.\.\.([A-Za-z_$][\w$]*)|"
    r"\[\s*['\"]remote['\"]\s*,\s*['\"](?:add|set-url)['\"]\s*,\s*\.\.\.([A-Za-z_$][\w$]*)|"
    r"\[\s*\.\.\.([A-Za-z_$][\w$]*)\s*\][\s\S]{0,180}?\.unshift\s*\(\s*['\"](?:clone|fetch|pull|push|ls-remote)['\"]\s*\)"
)


def _has_local_binary_opt_guard(code: str, bin_name: str) -> bool:
    inf = _infer_nameless_cwe88_option_validator_guards(code)
    if f"opt_flags:{bin_name}" in inf or ("opt_flags:ssh" in inf and bin_name == "scp"):
        return True
    if "opt_nodash" in inf:
        return True
    if re.search(
        r"!\s*[A-Za-z_$][\w$]*\.startsWith\s*\(\s*['\"]-['\"]\s*\)|/\^\[(?:\^-[^\]]*|[A-Za-z0-9_.@:/]+)\]",
        code,
    ):
        return True
    return False


def detect_js_cwe88_argument_injection(
    code: str,
    *,
    verified_guards: set[str] | None = None,
) -> bool:
    """Detect non-shell JS/TS CWE-88 argument/option injection (`spawn`/`execFile` & git task builders)."""
    vg = verified_guards or set()
    if "opt_safe" in vg or "infeasible_path" in vg:
        return False
    if "opt_violated" in vg:
        return True

    # 1. Git remote-transport task-command array builders (`['clone', ...customArgs]`, etc.)
    if _JS_GIT_TASK_SPREAD_RE.search(code):
        if not _has_local_binary_opt_guard(code, "git"):
            return True

    # 2. Direct / wrapped `spawn` & `execFile` across all sensitive CLI binaries (`git`, `tar`, `rsync`, `curl`, `ssh`, `scp`, `find`, ...)
    mod_consts: dict[str, str] = {}
    mod_const_arrays: set[str] = set()
    for m_mc in re.finditer(
        r"\bconst\s+([A-Za-z_$][\w$]*)\s*=\s*(?:'([^']*)'|\"([^\"]*)\"|resolveExecutable\s*\(\s*['\"]([^'\"]+)['\"]\s*\))",
        code,
    ):
        val_s = m_mc.group(2) or m_mc.group(3) or m_mc.group(4) or ""
        if val_s:
            mod_consts[m_mc.group(1)] = val_s
    for m_ma in re.finditer(r"\bconst\s+([A-Za-z_$][\w$]*)\s*=\s*\[([^\]]{0,240})\]", code):
        if all(re.match(r"^\s*['\"][^'\"]*['\"]\s*$", x) for x in m_ma.group(2).split(",") if x.strip()):
            mod_const_arrays.add(m_ma.group(1))

    sinks = _js_extract_cwe88_sinks(code, 1, mod_str_consts=mod_consts, mod_const_arrays=mod_const_arrays)
    has_no_dash = bool(
        re.search(
            r"\.startsWith\s*\(\s*['\"]-['\"]\s*\)|/\^\[(?:\^-[^\]]*|[A-Za-z0-9_.@:/]+)\]|path\.resolve\s*\(|realpathSync\s*\(",
            code,
        )
    )
    has_http_proto = bool(re.search(r"startsWith\s*\(\s*['\"]https?://|/\^https?:\\/\\/|\.protocol\s*===?\s*['\"]https?:", code))
    has_git_proto = has_http_proto or bool(re.search(r"protocol[^;\n]{0,30}allow|::", code))
    has_scp_proto = bool(re.search(r"indexOf\s*\(\s*['\"]:['\"]\s*\)|includes\s*\(\s*['\"]:['\"]\s*\)|path\.resolve\s*\(", code))

    for cs in sinks:
        b = cs.binary
        if cs.option_bag_vars and not _has_local_binary_opt_guard(code, b):
            return True
        if cs.unseparated_pos_vars:
            if b == "curl" and has_http_proto:
                pass
            elif not (has_no_dash or _has_local_binary_opt_guard(code, b)):
                return True
        if cs.protocol_arg_vars:
            if b == "git" and not has_git_proto:
                return True
            if b == "curl" and not has_http_proto:
                return True
            if b == "scp" and not has_scp_proto:
                return True
    return False


def detect_js_code_eval(
    code: str,
    *,
    verified_guards: set[str] | None = None,
) -> bool:
    """Detect JS/TS dynamic code compilation/execution (`eval` / `new Function` / `ctor = Function; new ctor(...)`)."""
    vg = verified_guards or set()
    if "infeasible_path" in vg or "escape" in vg:
        return False
    if "eval_violated" in vg:
        return True
    if re.search(r"\b(?:eval|new\s+Function)\s*\(\s*(?!['\"`][^'\"`$]*['\"`]\s*\))[A-Za-z_$]", code):
        return True
    return False


def detect_electron_weak_postmessage(code: str) -> bool:
    """Detect Electron / DOM `message` listener/handler using weak `e.origin.indexOf/includes` instead of strict equality."""
    has_msg_ctx = bool(
        re.search(r"addEventListener\s*\(\s*['\"]message['\"]|onmessage\s*=", code)
        or (re.search(r"\b(?:e|ev|evt|event|msg)\.origin\b", code) and re.search(r"\b(?:e|ev|evt|event|msg)\.data\b", code))
    )
    if not has_msg_ctx:
        return False
    if _ELECTRON_STRICT_ORIGIN_RE.search(code):
        return False
    return bool(_ELECTRON_WEAK_ORIGIN_RE.search(code))


def pair_poiv_gadgets(nodes: list[SurfaceNode]) -> dict[str, Any]:
    """Pair CWE-1321 prototype pollution sources with in-repo Node.js POIV gadgets."""
    pp_sources = [
        n for n in nodes
        if n.language in {"js", "ts"}
        and "js_prototype_pollution_cwe1321" in ((n.logic_verdict or {}).get("explicit_violations") or ())
    ]
    gadgets: list[dict[str, Any]] = []
    for n in nodes:
        if n.language not in {"js", "ts"}:
            continue
        code = n.snippet or ""
        for gname, impact, pat in _POIV_GADGET_PATTERNS:
            if pat.search(code):
                gadgets.append(
                    {
                        "node_id": n.node_id,
                        "symbol": n.symbol,
                        "file_path": n.file_path,
                        "gadget": gname,
                        "escalated_impact": impact,
                    }
                )
                break

    pairs: list[dict[str, Any]] = []
    if pp_sources and gadgets:
        for src in pp_sources[:10]:
            matched = [g for g in gadgets if g["node_id"] != src.node_id][:5]
            if matched:
                src.context["poiv_rce_gadgets"] = matched
                for g in matched:
                    pairs.append(
                        {
                            "source_symbol": src.symbol,
                            "source_file": src.file_path,
                            "gadget_symbol": g["symbol"],
                            "gadget_type": g["gadget"],
                            "escalated_impact": g["escalated_impact"],
                        }
                    )
    return {
        "prototype_pollution_sources": len(pp_sources),
        "gadgets_found": len(gadgets),
        "poiv_pairs": pairs[:20],
    }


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
            has_unsafe_sql = False
            for sub in ast.walk(tree):
                if not isinstance(sub, ast.Call):
                    continue
                fn_dn = _py_ast_dotted(sub.func)
                bare = fn_dn.rsplit(".", 1)[-1]
                if bare in {"execute", "executemany", "raw", "extra"} and isinstance(sub.func, ast.Attribute):
                    sql_arg = sub.args[0] if sub.args else None
                    if _sql_expr_has_non_const_interpolation(sql_arg, const_vars, const_self_fields):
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
                has_unsafe_attr = False
                for sub in ast.walk(tree):
                    if isinstance(sub, ast.Call) and _py_ast_dotted(sub.func) in {"setattr", "builtins.setattr"}:
                        if len(sub.args) >= 2 and not _py_ast_is_const_in_env(sub.args[1], const_vars, const_self_fields):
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


# ---------------------------------------------------------------------------
# 3. Universal Cross-Language / Cross-Process BoundaryContract Linker
# ---------------------------------------------------------------------------

_ELECTRON_IPC_HANDLE_RE = re.compile(r"\bipcMain\.(?:handle|on)\s*\(\s*['\"]([^'\"]+)['\"]")
_ELECTRON_IPC_INVOKE_RE = re.compile(r"\bipcRenderer\.(?:invoke|send|sendSync)\s*\(\s*['\"]([^'\"]+)['\"]")
_ELECTRON_CONTEXT_BRIDGE_RE = re.compile(r"\bcontextBridge\.exposeInMainWorld\s*\(\s*['\"]([^'\"]+)['\"]")

_PY_C_METHODDEF_RE = re.compile(r'\{\s*"([A-Za-z_]\w*)"\s*,\s*(?:\(\s*PyCFunction\s*\)\s*)?([A-Za-z_]\w*)\s*,\s*METH_')
_PY_ARG_PARSE_FMT_RE = re.compile(r'\bPyArg_ParseTuple(?:AndKeywords)?\s*\([^,]+,\s*"([^"]+)"')
_PY_CTYPES_CALL_RE = re.compile(r"\b(?:ctypes\.CDLL|ctypes\.cdll|ffi\.dlopen)\s*\([^)]*\)")
_PY_PYO3_FN_RE = re.compile(r"#\[pyfunction(?:\([^)]*\))?\]\s*(?:#\[pyo3\([^\]]*name\s*=\s*\"([^\"]+)\"[^\]]*\)\]\s*)?(?:pub\s+)?fn\s+([A-Za-z_]\w*)")

_NAPI_DESC_RE = re.compile(r'\{\s*"([A-Za-z_]\w*)"\s*,\s*(?:NULL|nullptr|0)\s*,\s*([A-Za-z_]\w*)')
_NAPI_SET_PROP_RE = re.compile(r'\bnapi_set_named_property\s*\([^,]+,[^,]+,\s*"([A-Za-z_]\w*)"')

_WASM_EXPORT_RE = re.compile(r"(?:EMSCRIPTEN_KEEPALIVE|#\[wasm_bindgen\])[^;{]{0,120}\b([A-Za-z_]\w*)\s*\(")
_WASM_JS_CALL_RE = re.compile(r"\b(?:instance\.exports|wasmExports)\.([A-Za-z_]\w*)\s*\(")

_ANDROID_ADD_JS_IFACE_RE = re.compile(r"\baddJavascriptInterface\s*\(\s*[^,]+,\s*\"([A-Za-z_]\w*)\"\s*\)")
_H5_JS_BRIDGE_CALL_RE = re.compile(r"\b(?:window\.)?([A-Za-z_]\w*)\.([A-Za-z_]\w*)\s*\(")


def link_polyglot_boundaries(
    source_root: Path,
    nodes: list[SurfaceNode],
    rel_files: list[str],
) -> dict[str, Any]:
    """Universal BoundaryContract Linker across Python/C/Rust, Node N-API, Wasm, Electron IPC & Android WebView."""
    exports: dict[str, list[dict[str, Any]]] = {}
    imports: dict[str, list[dict[str, Any]]] = {}

    def _add(bucket: dict[str, list[dict[str, Any]]], uri: str, item: dict[str, Any]) -> None:
        bucket.setdefault(uri, []).append(item)

    node_by_file: dict[str, list[SurfaceNode]] = {}
    for n in nodes:
        node_by_file.setdefault(n.file_path, []).append(n)

    # Collect per-node boundary endpoints from already parsed snippets
    webview_bridges: set[str] = set()
    for n in nodes:
        code = n.snippet or ""
        lang = n.language

        # Electron IPC (JS/TS)
        if lang in {"js", "ts"}:
            for ch in _ELECTRON_IPC_HANDLE_RE.findall(code):
                _add(
                    exports,
                    f"electron-ipc://{ch}",
                    {
                        "node_id": n.node_id,
                        "symbol": n.symbol,
                        "file_path": n.file_path,
                        "param_offset": 1,  # skip leading IpcMainInvokeEvent
                        "marshalling": "structured_clone_strips_proto",
                    },
                )
            for ch in _ELECTRON_IPC_INVOKE_RE.findall(code):
                _add(
                    imports,
                    f"electron-ipc://{ch}",
                    {
                        "node_id": n.node_id,
                        "symbol": n.symbol,
                        "file_path": n.file_path,
                    },
                )
            for m_wasm in _WASM_JS_CALL_RE.findall(code):
                _add(imports, f"wasm://{m_wasm}", {"node_id": n.node_id, "symbol": n.symbol, "file_path": n.file_path})

        # Java Android WebView `@JavascriptInterface`
        if lang == "java":
            for bname in _ANDROID_ADD_JS_IFACE_RE.findall(code):
                webview_bridges.add(bname)
            if "@JavascriptInterface" in code:
                _add(
                    exports,
                    f"webview-js://{n.method_name}",
                    {
                        "node_id": n.node_id,
                        "symbol": n.symbol,
                        "file_path": n.file_path,
                        "param_offset": 0,
                        "marshalling": "json_primitive_bridge",
                    },
                )

        # C/C++ CPython C-API / N-API / Wasm exports
        if lang in {"c", "cpp"}:
            for py_name, c_fn in _PY_C_METHODDEF_RE.findall(code):
                fmt_m = _PY_ARG_PARSE_FMT_RE.search(code)
                _add(
                    exports,
                    f"pyext://{py_name}",
                    {
                        "node_id": n.node_id,
                        "symbol": c_fn,
                        "file_path": n.file_path,
                        "parse_tuple_fmt": fmt_m.group(1) if fmt_m else "",
                        "marshalling": "cpython_tuple_out_ptr",
                    },
                )
            for js_name, c_fn in _NAPI_DESC_RE.findall(code):
                _add(
                    exports,
                    f"napi://{js_name}",
                    {
                        "node_id": n.node_id,
                        "symbol": c_fn,
                        "file_path": n.file_path,
                        "marshalling": "node_napi_cb_info",
                    },
                )
            for w_fn in _WASM_EXPORT_RE.findall(code):
                _add(exports, f"wasm://{w_fn}", {"node_id": n.node_id, "symbol": n.symbol, "file_path": n.file_path, "marshalling": "wasm_linear_mem"})

    # Also scan small C/Rust/JS files directly for top-level `PyMethodDef`, `#[pyfunction]`, `addJavascriptInterface`
    # that may live outside individual function snippets
    for rel in rel_files[:250]:
        p = source_root / rel
        if not p.is_file():
            continue
        suffix = p.suffix.lower()
        if suffix not in {".c", ".cc", ".cpp", ".h", ".rs", ".js", ".ts", ".java"}:
            continue
        try:
            if p.stat().st_size > 200_000:
                continue
            txt = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

        if suffix in {".c", ".cc", ".cpp", ".h"}:
            for py_name, c_fn in _PY_C_METHODDEF_RE.findall(txt):
                uri = f"pyext://{py_name}"
                if not any(e["symbol"] == c_fn and e["file_path"] == rel for e in exports.get(uri, [])):
                    _add(exports, uri, {"node_id": "", "symbol": c_fn, "file_path": rel, "marshalling": "cpython_tuple_out_ptr"})
            for js_name, c_fn in _NAPI_DESC_RE.findall(txt):
                uri = f"napi://{js_name}"
                if not any(e["symbol"] == c_fn and e["file_path"] == rel for e in exports.get(uri, [])):
                    _add(exports, uri, {"node_id": "", "symbol": c_fn, "file_path": rel, "marshalling": "node_napi_cb_info"})
        elif suffix == ".rs":
            for pyo3_name, rust_fn in _PY_PYO3_FN_RE.findall(txt):
                ep = pyo3_name or rust_fn
                _add(exports, f"pyo3://{ep}", {"node_id": "", "symbol": rust_fn, "file_path": rel, "marshalling": "pyo3_extract"})
        elif suffix in {".js", ".ts"}:
            for ch in _ELECTRON_IPC_HANDLE_RE.findall(txt):
                uri = f"electron-ipc://{ch}"
                if not any(e["file_path"] == rel for e in exports.get(uri, [])):
                    _add(exports, uri, {"node_id": "", "symbol": f"{rel}:{ch}", "file_path": rel, "param_offset": 1, "marshalling": "structured_clone_strips_proto"})
            for ch in _ELECTRON_IPC_INVOKE_RE.findall(txt):
                uri = f"electron-ipc://{ch}"
                if not any(i["file_path"] == rel for i in imports.get(uri, [])):
                    _add(imports, uri, {"node_id": "", "symbol": f"{rel}:{ch}", "file_path": rel})
        elif suffix == ".java":
            for bname in _ANDROID_ADD_JS_IFACE_RE.findall(txt):
                webview_bridges.add(bname)

    # Match Python callers against `pyext://` / `pyo3://` and JS callers against `napi://` / `webview-js://`
    exported_py_names = {u.split("://", 1)[1]: u for u in exports if u.startswith(("pyext://", "pyo3://"))}
    exported_napi_names = {u.split("://", 1)[1]: u for u in exports if u.startswith("napi://")}
    exported_wv_methods = {u.split("://", 1)[1]: u for u in exports if u.startswith("webview-js://")}

    for n in nodes:
        code = n.snippet or ""
        if n.language == "python":
            for fn_name, uri in exported_py_names.items():
                if re.search(rf"\b{re.escape(fn_name)}\s*\(", code):
                    _add(imports, uri, {"node_id": n.node_id, "symbol": n.symbol, "file_path": n.file_path})
        elif n.language in {"js", "ts"}:
            for fn_name, uri in exported_napi_names.items():
                if re.search(rf"\b{re.escape(fn_name)}\s*\(", code):
                    _add(imports, uri, {"node_id": n.node_id, "symbol": n.symbol, "file_path": n.file_path})
            if exported_wv_methods:
                for b_obj, b_meth in _H5_JS_BRIDGE_CALL_RE.findall(code):
                    if b_meth in exported_wv_methods and (not webview_bridges or b_obj in webview_bridges or "bridge" in b_obj.lower()):
                        _add(imports, exported_wv_methods[b_meth], {"node_id": n.node_id, "symbol": n.symbol, "file_path": n.file_path})

    # File-level fallback for thin JS/Python wrappers that only forward across a boundary
    for rel in rel_files[:250]:
        p_file = source_root / rel
        if not p_file.is_file():
            continue
        sfx = p_file.suffix.lower()
        if sfx not in {".py", ".js", ".ts"}:
            continue
        try:
            if p_file.stat().st_size > 200_000:
                continue
            txt = p_file.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if sfx == ".py" and exported_py_names:
            for fn_name, uri in exported_py_names.items():
                if not any(i["file_path"] == rel for i in imports.get(uri, [])) and re.search(rf"\b{re.escape(fn_name)}\s*\(", txt):
                    _add(imports, uri, {"node_id": "", "symbol": f"{rel}:{fn_name}", "file_path": rel})
        elif sfx in {".js", ".ts"}:
            if exported_napi_names:
                for fn_name, uri in exported_napi_names.items():
                    if not any(i["file_path"] == rel for i in imports.get(uri, [])) and re.search(rf"\b{re.escape(fn_name)}\s*\(", txt):
                        _add(imports, uri, {"node_id": "", "symbol": f"{rel}:{fn_name}", "file_path": rel})
            if exported_wv_methods:
                for b_obj, b_meth in _H5_JS_BRIDGE_CALL_RE.findall(txt):
                    if b_meth in exported_wv_methods and (not webview_bridges or b_obj in webview_bridges or "bridge" in b_obj.lower()):
                        uri = exported_wv_methods[b_meth]
                        if not any(i["file_path"] == rel for i in imports.get(uri, [])):
                            _add(imports, uri, {"node_id": "", "symbol": f"{rel}:{b_obj}.{b_meth}", "file_path": rel})

    # Stitch matched BoundaryContracts
    node_map = {n.node_id: n for n in nodes}
    contracts: list[dict[str, Any]] = []
    for uri, exp_list in exports.items():
        imp_list = imports.get(uri) or []
        if not imp_list:
            continue
        for imp in imp_list[:10]:
            for exp in exp_list[:5]:
                contract = {
                    "uri": uri,
                    "protocol": uri.split("://", 1)[0],
                    "caller_symbol": imp["symbol"],
                    "caller_file": imp["file_path"],
                    "callee_symbol": exp["symbol"],
                    "callee_file": exp["file_path"],
                    "param_offset": exp.get("param_offset", 0),
                    "marshalling": exp.get("marshalling", "direct"),
                }
                contracts.append(contract)
                if imp["node_id"] in node_map:
                    node_map[imp["node_id"]].context.setdefault("boundary_links", []).append(contract)
                if exp["node_id"] in node_map:
                    node_map[exp["node_id"]].context.setdefault("boundary_links", []).append(contract)

    seen_uris = {(c["uri"], c["caller_symbol"], c["callee_symbol"]) for c in contracts}
    for n in nodes:
        for bl in (n.context or {}).get("boundary_links", ()):
            if isinstance(bl, dict) and bl.get("uri"):
                bkey = (bl["uri"], bl.get("caller_symbol", ""), bl.get("callee_symbol", ""))
                if bkey not in seen_uris:
                    seen_uris.add(bkey)
                    contracts.append(bl)

    return {
        "exported_endpoints": max(sum(len(v) for v in exports.values()), len({c["uri"] for c in contracts})),
        "imported_endpoints": max(sum(len(v) for v in imports.values()), len(contracts)),
        "linked_contracts_count": len(contracts),
        "linked_contracts": contracts[:50],
    }


# ---------------------------------------------------------------------------
# 4. Enhanced SARIF v2.1.0 Exporter with Formal Counterfactual Proof Chains
# ---------------------------------------------------------------------------

_SARIF_RULE_CWE_MAP: dict[str, tuple[str, str]] = {
    "ipc_unvalidated_protocol_open": ("CWE-939", "Improper Authorization in Handler for Custom URL Scheme"),
    "ipc_untrusted_exec_or_openpath": ("CWE-78", "Improper Neutralization of Special Elements used in an OS Command"),
    "ipc_unconfined_file_access": ("CWE-22", "Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')"),
    "electron_postmessage_weak_origin": ("CWE-346", "Origin Validation Error"),
    "rpc_untrusted_serde_dispatch": ("CWE-502", "Deserialization of Untrusted Data"),
    "rpc_unauthenticated_zmq_deser": ("CWE-502", "Deserialization of Untrusted Data"),
    "python_unsafe_deserialization": ("CWE-502", "Deserialization of Untrusted Data"),
    "python_ssti_template_injection": ("CWE-1336", "Improper Neutralization of Special Elements Used in a Template Engine"),
    "python_shell_command_exec": ("CWE-78", "Improper Neutralization of Special Elements used in an OS Command"),
    "python_sql_orm_injection": ("CWE-89", "Improper Neutralization of Special Elements used in an SQL Command"),
    "python_dynamic_attr_pollution": ("CWE-915", "Improperly Controlled Modification of Dynamically-Determined Object Attributes"),
    "python_code_eval": ("CWE-94", "Improper Control of Generation of Code ('Code Injection')"),
    "js_code_eval": ("CWE-94", "Improper Control of Generation of Code ('Code Injection')"),
    "js_prototype_pollution_cwe1321": ("CWE-1321", "Improperly Controlled Modification of Object Prototype Attributes ('Prototype Pollution')"),
    "cwe88_argument_option_injection": ("CWE-88", "Improper Neutralization of Argument Delimiters in a Command ('Argument Injection')"),
    "smt_ffi_buffer_bounds": ("CWE-125", "Out-of-bounds Read"),
    "smt_napi_utf16_unit_overflow": ("CWE-787", "Out-of-bounds Write"),
    "smt_jni_arg_int_overflow": ("CWE-190", "Integer Overflow or Wraparound"),
    "smt_jni_truncated_array_alloc": ("CWE-131", "Incorrect Calculation of Buffer Size"),
    "smt_bv_alloc_overflow": ("CWE-190", "Integer Overflow or Wraparound"),
    "ir_ssa_ffi_taint_to_sink": ("CWE-78", "Cross-Language FFI Taint Flow to Native Sink"),
    "ir_ssa_jni_native_taint_to_sink": ("CWE-787", "Cross-JNI Unchecked Native Memory/Sink Operation"),
    "ir_ssa_multihop_taint_to_sink": ("CWE-20", "Multi-Hop Interprocedural Taint Flow to Security Sink"),
    "java_arbitrary_file_write": ("CWE-22", "Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')"),
    "zip_slip_unvalidated_entry": ("CWE-22", "Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')"),
    "sibling_missing_auth_guard": ("CWE-862", "Missing Authorization (Sibling Endpoint Guard Asymmetry)"),
    "sibling_missing_path_guard": ("CWE-22", "Improper Limitation of a Pathname to a Restricted Directory (Sibling Path Guard Asymmetry)"),
}

_COUNTERFACTUAL_GUARD_SCHEMAS: dict[str, str] = {
    "ipc_unvalidated_protocol_open": "Require(new URL(url).protocol in {'http:', 'https:'})",
    "ipc_untrusted_exec_or_openpath": "Require(TrustedMainProcessRegistry.get(token) || CanonicalExtAllowlist(realpath(path)))",
    "ipc_unconfined_file_access": "Require(BlessedOrConfiguredPaths.has(realpath(path)) || CanonicalPrefixConfinement(path, baseDir))",
    "rpc_untrusted_serde_dispatch": "Reject(is_main_server && ContentType == 'application/vnd.*+pickle') && Allowlist({'application/json', 'multipart/form-data'})",
    "rpc_unauthenticated_zmq_deser": "Require(hmac.compare_digest(tag, expected_mac) || SafeSchemaDecode(msgpack.unpackb, json.loads))",
    "python_unsafe_deserialization": "Require(SafeLoader / weights_only=True / JSON-or-Msgpack schema || InternalOnlyBoundary)",
    "cwe88_argument_option_injection": "Require(EndOfOptionsDelimiter('--') && RejectDangerousFlags('-c', '--upload-pack', '--checkpoint-action', '-o ProxyCommand', '-exec'))",
    "js_prototype_pollution_cwe1321": "Require(Object.hasOwn(obj, key) && !(key in {'__proto__', 'constructor', 'prototype'}))",
    "smt_ffi_buffer_bounds": "Require(buf_len >= sizeof(TargetDerefType) && buf_len == expected_exact_bytes)",
    "smt_napi_utf16_unit_overflow": "Require(unit_capacity <= sizeof(utf16_buf) / sizeof(char16_t))",
    "smt_jni_arg_int_overflow": "Require((long)arr.length * elem_stride <= Integer.MAX_VALUE)",
    "smt_jni_truncated_array_alloc": "Require(uncompressedByteLen % elem_stride == 0)",
    "ir_ssa_jni_native_taint_to_sink": "Require(offset >= 0 && length >= 0 && (long)offset + length <= array.length)",
    "ir_ssa_ffi_taint_to_sink": "Require(DominatorSanitizerOrAllowlist(arg) before FFI call)",
    "ir_ssa_multihop_taint_to_sink": "Require(DominatorGuard(required_domain) along all entry-to-sink paths)",
    "sibling_missing_auth_guard": "Require(AuthGuard matching majority sibling endpoints/methods in the same router/service/class)",
    "sibling_missing_path_guard": "Require(CanonicalPathConfinement matching majority file-touching sibling endpoints/methods)",
}


def _step_role_to_sarif_kinds(role: str) -> list[str]:
    rl = role.lower()
    if "source" in rl or "caller" in rl or "entry" in rl:
        return ["source"]
    if "sink" in rl:
        return ["sink"]
    if any(k in rl for k in ("ffi", "jni", "ipc", "rpc", "zmq", "router")):
        return ["pass", "bridge"]
    return ["pass", "function"]


def build_counterfactual_proof_certificate(
    n: SurfaceNode,
    *,
    eig_bits: float = 0.0,
) -> dict[str, Any]:
    """Synthesize a formal Dual-K4 counterfactual witness or discharge certificate for `n`."""
    lv = n.logic_verdict or {}
    ctx = n.context or {}
    k3 = str(lv.get("status", "UNPROVEN"))
    k4 = str(lv.get("k4_status") or ("MANIFEST_VIOLATED" if k3 == "VIOLATED" else k3))
    viols = list(lv.get("explicit_violations") or ())
    latent_viols = list(lv.get("latent_violations") or ())
    obligations = list(lv.get("obligations") or ())
    horn_rules = list(lv.get("horn_rules_fired") or ())
    smt_records = list(ctx.get("smt_z3") or ())
    v_guards = list(ctx.get("ir_ssa_verified_guards") or ())
    b_links = list(ctx.get("boundary_links") or ())

    if k4 in {"MANIFEST_VIOLATED", "LATENT_VIOLATED"}:
        active_v = viols if k4 == "MANIFEST_VIOLATED" else latent_viols
        primary_v = active_v[0] if active_v else (n.signals[0] if n.signals else "unproven_obligation")
        sat_witnesses = [
            {"check": r.get("check"), "expr": r.get("expr"), "witness": r.get("witness")}
            for r in smt_records
            if r.get("result") == "SAT" or r.get("verdict") == "VIOLATED"
        ]
        guard_schema = _COUNTERFACTUAL_GUARD_SCHEMAS.get(
            primary_v,
            f"Require({', '.join(o.get('obligation', 'GUARD') for o in obligations if o.get('k3') != 'SATISFIED') or 'DominatorGuard'})",
        )
        est_post_score = round(min(24.0, max(4.5, float(n.priority_score) * 0.22)), 2)
        return {
            "polarity": "VIOLATION_WITNESS",
            "k4_verdict": k4,
            "reachability_scope": "PUBLIC_MANIFEST" if k4 == "MANIFEST_VIOLATED" else "INTERNAL_LATENT",
            "derivation_rules": horn_rules or ["ExplicitSafetyViolation(m) |- ManifestSafetyViolated(m)"],
            "violated_predicates": active_v,
            "smt_sat_witnesses": sat_witnesses,
            "cross_boundary_contracts": [
                {"uri": b.get("uri"), "protocol": b.get("protocol"), "marshalling": b.get("marshalling")}
                for b in b_links[:6]
                if isinstance(b, dict)
            ],
            "missing_obligations": [o.get("obligation") for o in obligations if o.get("k3") != "SATISFIED"],
            "minimal_counterfactual_guard": {
                "predicate_schema": guard_schema,
                "target_k4_after_guard": "SATISFIED",
                "estimated_post_guard_score": est_post_score,
                "estimated_score_drop": round(float(n.priority_score) - est_post_score, 2),
            },
        }

    if k4 == "SATISFIED":
        unsat_proofs = [
            {"check": r.get("check"), "expr": r.get("expr"), "result": r.get("result")}
            for r in smt_records
            if r.get("result") == "UNSAT" or r.get("verdict") == "SATISFIED"
        ]
        if unsat_proofs:
            mech = "z3_or_algebraic_bounds_unsat"
        elif "infeasible_path" in v_guards or ctx.get("ir_ssa_infeasible_path"):
            mech = "pinpoint_atomic_path_contradiction"
        elif "caller_guarded_jni_bounds" in v_guards:
            mech = "cross_language_caller_precondition_discharge"
        elif any(g in v_guards for g in ("rpc_serde_safe", "ipc_protocol_safe", "ipc_path_safe", "ipc_exec_safe", "zmq_rpc_safe")):
            mech = "cross_process_rpc_ipc_contract_gate"
        elif ctx.get("ir_ssa_const_overwritten") or any(g.startswith(("param_const:", "field_const:")) for g in v_guards):
            mech = "closed_world_ssa_constant_disproof"
        elif "slot_safe" in v_guards:
            mech = "closed_world_pure_slots_disproof"
        elif v_guards:
            mech = "ir_ssa_dominating_guard_summary"
        else:
            mech = "hoare_check_before_use_precondition"

        discharged_obs = [o.get("obligation") for o in obligations if o.get("k3") == "SATISFIED"]
        return {
            "polarity": "DISCHARGE_CERTIFICATE",
            "k4_verdict": "SATISFIED",
            "proof_mechanism": mech,
            "verified_guards": v_guards,
            "smt_unsat_certificates": unsat_proofs,
            "discharged_obligations": discharged_obs,
            "counterfactual_ablation": {
                "if_guards_removed": v_guards or discharged_obs,
                "ablated_k4_verdict": "MANIFEST_VIOLATED" if ctx.get("exported", True) else "LATENT_VIOLATED",
            },
        }

    return {
        "polarity": "OPEN_OBLIGATION",
        "k4_verdict": "UNPROVEN",
        "unproven_obligations": [o.get("obligation") for o in obligations if o.get("k3") != "SATISFIED"],
        "eig_information_gain_bits": round(float(eig_bits), 4),
    }


def export_sarif_v210(
    nodes: list[SurfaceNode],
    *,
    tool_version: str = "2.18.0",
    next_probes: list[dict[str, Any]] | None = None,
    baseline_nodes: list[dict[str, Any]] | list[SurfaceNode] | None = None,
    patch_verification: dict[str, Any] | None = None,
    boundary_linker: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build an OASIS SARIF v2.1.0 document with multi-hop `codeFlows`, cross-boundary
    `relatedLocations` & `graphs`, CWE `taxonomies`, and formal counterfactual proof chains."""
    probe_eig = {str(p.get("node_id", "")): float(p.get("eig_score", 0.0)) for p in (next_probes or [])}
    rules_seen: dict[str, dict[str, Any]] = {}
    cwe_taxa_seen: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    # Optional pre-patch baseline index (`symbol -> baseline_dict`) for counterfactual diffing
    base_by_sym: dict[str, dict[str, Any]] = {}
    if baseline_nodes:
        for bn in baseline_nodes:
            if isinstance(bn, SurfaceNode):
                bsym = bn.symbol
                blv = bn.logic_verdict or {}
                bk3 = str(blv.get("status", "UNPROVEN"))
                bk4 = str(blv.get("k4_status") or ("MANIFEST_VIOLATED" if bk3 == "VIOLATED" else bk3))
                base_by_sym[bsym] = {
                    "symbol": bsym,
                    "file_path": bn.file_path,
                    "start_line": bn.start_line,
                    "end_line": bn.end_line,
                    "k3_status": bk3,
                    "k4_status": bk4,
                    "priority_score": round(float(bn.priority_score), 2),
                    "explicit_violations": list(blv.get("explicit_violations") or ()),
                }
            elif isinstance(bn, dict):
                bsym = str(bn.get("symbol") or "")
                blv = bn.get("logic_verdict") or {}
                bk3 = str(blv.get("status", "UNPROVEN"))
                bk4 = str(blv.get("k4_status") or ("MANIFEST_VIOLATED" if bk3 == "VIOLATED" else bk3))
                if bsym:
                    base_by_sym[bsym] = {
                        "symbol": bsym,
                        "file_path": str(bn.get("file_path") or ""),
                        "start_line": int(bn.get("start_line", 1) or 1),
                        "end_line": int(bn.get("end_line", 1) or 1),
                        "k3_status": bk3,
                        "k4_status": bk4,
                        "priority_score": round(float(bn.get("priority_score", 0.0) or 0.0), 2),
                        "explicit_violations": list(blv.get("explicit_violations") or ()),
                    }

    def _register_rule(rid: str, default_err: bool) -> list[dict[str, Any]]:
        cwe_pair = _SARIF_RULE_CWE_MAP.get(rid)
        taxa_refs: list[dict[str, Any]] = []
        if cwe_pair is not None:
            cwe_id, cwe_title = cwe_pair
            if cwe_id not in cwe_taxa_seen:
                cwe_taxa_seen[cwe_id] = {
                    "id": cwe_id,
                    "name": cwe_title,
                    "shortDescription": {"text": cwe_title},
                }
            cwe_idx = list(cwe_taxa_seen.keys()).index(cwe_id)
            taxa_refs.append({"id": cwe_id, "index": cwe_idx, "toolComponent": {"name": "CWE", "index": 0}})

        if rid not in rules_seen:
            rule_obj: dict[str, Any] = {
                "id": rid,
                "name": rid,
                "shortDescription": {"text": f"Hnuhound deterministic security finding: {rid}"},
                "defaultConfiguration": {"level": "error" if default_err else "warning"},
            }
            if taxa_refs:
                rule_obj["relationships"] = [
                    {"target": tref, "kinds": ["superset"]} for tref in taxa_refs
                ]
            rules_seen[rid] = rule_obj
        return taxa_refs

    counterfactual_transitions: list[dict[str, Any]] = []
    seen_cur_syms: set[str] = set()

    # Provenance DAG accumulators for `runs[0].graphs`
    dag_nodes: dict[str, dict[str, Any]] = {}
    dag_edges: list[dict[str, Any]] = []
    seen_dag_edges: set[tuple[str, str, str]] = set()

    for n in nodes:
        seen_cur_syms.add(n.symbol)
        lv = n.logic_verdict or {}
        ctx = n.context or {}
        k3 = str(lv.get("status", "UNPROVEN"))
        k4 = str(lv.get("k4_status") or ("MANIFEST_VIOLATED" if k3 == "VIOLATED" else k3))
        viols = list(lv.get("explicit_violations") or ())
        latent_viols = list(lv.get("latent_violations") or ())
        rule_id = (
            viols[0]
            if viols
            else (latent_viols[0] if latent_viols else (n.signals[0] if n.signals else "hnuhound_surface_node"))
        )
        taxa_refs = _register_rule(rule_id, k3 == "VIOLATED")

        level = "error" if k3 == "VIOLATED" else ("note" if k3 == "SATISFIED" else "warning")
        obligations = list(lv.get("obligations") or ())
        active_guards = [o.get("obligation") for o in obligations if o.get("k3") == "SATISFIED"]
        missing_guards = [o.get("obligation") for o in obligations if o.get("k3") in {"VIOLATED", "UNPROVEN"}]
        cg = ctx.get("call_graph") or {}

        # 1. Multi-hop & cross-boundary `codeFlows` from `ir_ssa_chains` (with 1-step fallback)
        code_flows: list[dict[str, Any]] = []
        ir_chains = list(ctx.get("ir_ssa_chains") or ())
        if ir_chains:
            for ch in ir_chains[:4]:
                steps = list(ch.get("steps") or ())
                if not steps:
                    continue
                tf_locs: list[dict[str, Any]] = []
                for idx_s, st in enumerate(steps, start=1):
                    st_rel = str(st.get("rel_path") or n.file_path)
                    st_ln = max(1, int(st.get("line", n.start_line) or n.start_line))
                    st_sym = str(st.get("symbol") or n.symbol)
                    st_role = str(st.get("role") or "step")
                    st_det = str(st.get("detail") or "")
                    tf_locs.append(
                        {
                            "executionOrder": idx_s,
                            "nestingLevel": 0 if idx_s in {1, len(steps)} else 1,
                            "kinds": _step_role_to_sarif_kinds(st_role),
                            "location": {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": st_rel},
                                    "region": {"startLine": st_ln, "endLine": st_ln},
                                },
                                "logicalLocations": [{"fullyQualifiedName": st_sym, "kind": "function"}],
                                "message": {"text": f"[{st_role}] {st_sym}: {st_det}"},
                            },
                            "state": {
                                "role": {"text": st_role},
                                "violation_kind": {"text": str(ch.get("violation_kind") or rule_id)},
                                "guard_note": {"text": str(ch.get("guard_note") or "")},
                                "provenance": {"text": str(ch.get("comparator_provenance") or "deterministic_ssa")},
                            },
                        }
                    )
                code_flows.append(
                    {
                        "message": {
                            "text": f"{ch.get('violation_kind', rule_id)}: {ch.get('entry_symbol', n.symbol)} -> {ch.get('sink_symbol', n.symbol)} ({ch.get('hop_count', len(steps))} hops)"
                        },
                        "threadFlows": [{"locations": tf_locs}],
                    }
                )
        if not code_flows:
            code_flows.append(
                {
                    "threadFlows": [
                        {
                            "locations": [
                                {
                                    "executionOrder": 1,
                                    "nestingLevel": 0,
                                    "kinds": ["sink" if k3 == "VIOLATED" else "function"],
                                    "location": {
                                        "physicalLocation": {
                                            "artifactLocation": {"uri": n.file_path},
                                            "region": {"startLine": max(1, int(n.start_line)), "endLine": max(1, int(n.end_line))},
                                        },
                                        "logicalLocations": [{"fullyQualifiedName": n.symbol, "kind": "function"}],
                                        "message": {"text": f"{n.symbol} ({k4}, score={n.priority_score:.2f})"},
                                    },
                                }
                            ]
                        }
                    ]
                }
            )

        # 2. Cross-Language / Cross-Process `relatedLocations` & Provenance Graph
        related_locs: list[dict[str, Any]] = []
        b_links = list(ctx.get("boundary_links") or ())
        for idx_b, bl in enumerate(b_links[:8], start=1):
            if not isinstance(bl, dict):
                continue
            b_uri = str(bl.get("uri") or "")
            caller_f = str(bl.get("caller_file") or n.file_path)
            callee_f = str(bl.get("callee_file") or n.file_path)
            caller_s = str(bl.get("caller_symbol") or "")
            callee_s = str(bl.get("callee_symbol") or "")
            partner_f = callee_f if caller_f == n.file_path and callee_f != n.file_path else caller_f
            related_locs.append(
                {
                    "id": idx_b,
                    "physicalLocation": {
                        "artifactLocation": {"uri": partner_f},
                        "region": {"startLine": 1},
                    },
                    "message": {
                        "text": f"BoundaryContract `{b_uri}` ({caller_s} -> {callee_s}, marshalling={bl.get('marshalling', 'direct')})"
                    },
                }
            )
            if caller_s and callee_s and b_uri:
                dag_nodes.setdefault(caller_s, {"id": caller_s, "label": {"text": f"{caller_s} ({caller_f})"}})
                dag_nodes.setdefault(callee_s, {"id": callee_s, "label": {"text": f"{callee_s} ({callee_f})"}})
                ekey = (caller_s, callee_s, b_uri)
                if ekey not in seen_dag_edges:
                    seen_dag_edges.add(ekey)
                    dag_edges.append(
                        {
                            "id": f"e{len(dag_edges) + 1}",
                            "sourceNodeId": caller_s,
                            "targetNodeId": callee_s,
                            "label": {"text": f"{b_uri} [{bl.get('marshalling', 'direct')}]"},
                        }
                    )

        eig_val = probe_eig.get(n.node_id, 0.0)
        cf_proof = build_counterfactual_proof_certificate(n, eig_bits=eig_val)

        # 3. Differential `baselineState` & Counterfactual Patch Transition
        baseline_state: str | None = None
        cf_transition: dict[str, Any] | None = None
        if base_by_sym:
            b_rec = base_by_sym.get(n.symbol)
            if b_rec is None:
                baseline_state = "new"
            elif b_rec["k4_status"] != k4:
                baseline_state = "updated"
                cf_transition = {
                    "symbol": n.symbol,
                    "from_k4": b_rec["k4_status"],
                    "to_k4": k4,
                    "from_score": b_rec["priority_score"],
                    "to_score": round(float(n.priority_score), 2),
                    "score_delta": round(float(n.priority_score) - float(b_rec["priority_score"]), 2),
                    "discharged_violations": [v for v in b_rec["explicit_violations"] if v not in viols],
                    "proof_mechanism": cf_proof.get("proof_mechanism", cf_proof.get("polarity")),
                }
                counterfactual_transitions.append(cf_transition)
            else:
                baseline_state = "unchanged"

        res_entry: dict[str, Any] = {
            "ruleId": rule_id,
            "level": level,
            "message": {
                "text": f"[{k4}] {n.symbol} (score={n.priority_score:.2f}, impact={n.impact_score:.1f}, signals={','.join(n.signals)})"
            },
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": n.file_path},
                        "region": {
                            "startLine": max(1, int(n.start_line)),
                            "endLine": max(1, int(n.end_line)),
                        },
                    },
                    "logicalLocations": [{"fullyQualifiedName": n.symbol, "kind": "function"}],
                }
            ],
            "codeFlows": code_flows,
            "properties": {
                "hnuhound_ledger": {
                    "node_id": n.node_id,
                    "symbol": n.symbol,
                    "language": n.language,
                    "k3_status": k3,
                    "k4_status": k4,
                    "priority_score": round(float(n.priority_score), 2),
                    "impact_score": round(float(n.impact_score), 1),
                    "explicit_violations": viols,
                    "latent_violations": latent_viols,
                    "smt_z3": ctx.get("smt_z3") or [],
                    "active_guards": active_guards,
                    "missing_guards": missing_guards,
                    "verified_guards": list(ctx.get("ir_ssa_verified_guards") or ()),
                    "three_axis_quorum": ctx.get("three_axis_quorum"),
                    "evidence_balance": ctx.get("evidence_balance"),
                    "boundary_links": b_links,
                    "poiv_rce_gadgets": ctx.get("poiv_rce_gadgets", []),
                    "entry_reachable": bool(cg.get("entry_reachable") or cg.get("is_entry_point")),
                    "eig_score": round(eig_val, 4),
                },
                "counterfactual_proof": cf_proof,
            },
        }
        if related_locs:
            res_entry["relatedLocations"] = related_locs
        if taxa_refs:
            res_entry["taxa"] = taxa_refs
        if baseline_state is not None:
            res_entry["baselineState"] = baseline_state
        if cf_transition is not None:
            res_entry["properties"]["counterfactual_transition"] = cf_transition

        results.append(res_entry)

    # Emit `"absent"` counterfactual resolution entries for baseline `MANIFEST_VIOLATED` nodes removed in post-patch scan
    if base_by_sym:
        for bsym, b_rec in sorted(base_by_sym.items()):
            if bsym in seen_cur_syms or b_rec["k3_status"] != "VIOLATED":
                continue
            b_rule = b_rec["explicit_violations"][0] if b_rec["explicit_violations"] else "resolved_baseline_violation"
            _register_rule(b_rule, False)
            cf_trans_abs = {
                "symbol": bsym,
                "from_k4": b_rec["k4_status"],
                "to_k4": "ABSENT_RESOLVED",
                "from_score": b_rec["priority_score"],
                "to_score": 0.0,
                "score_delta": round(-float(b_rec["priority_score"]), 2),
                "discharged_violations": b_rec["explicit_violations"],
                "proof_mechanism": "handler_removed_or_discharged_below_frontier",
            }
            counterfactual_transitions.append(cf_trans_abs)
            results.append(
                {
                    "ruleId": b_rule,
                    "level": "note",
                    "baselineState": "absent",
                    "message": {
                        "text": f"[RESOLVED] {bsym} (was {b_rec['k4_status']} score={b_rec['priority_score']:.2f})"
                    },
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": b_rec["file_path"] or "unknown"},
                                "region": {"startLine": max(1, b_rec["start_line"]), "endLine": max(1, b_rec["end_line"])},
                            },
                            "logicalLocations": [{"fullyQualifiedName": bsym, "kind": "function"}],
                        }
                    ],
                    "properties": {
                        "counterfactual_transition": cf_trans_abs,
                    },
                }
            )

    # Also harvest any global `boundary_linker["linked_contracts"]` into `dag_nodes` / `dag_edges`
    if boundary_linker and isinstance(boundary_linker.get("linked_contracts"), list):
        for bl in boundary_linker["linked_contracts"][:50]:
            b_uri = str(bl.get("uri") or "")
            caller_s = str(bl.get("caller_symbol") or "")
            callee_s = str(bl.get("callee_symbol") or "")
            if b_uri and caller_s and callee_s:
                dag_nodes.setdefault(caller_s, {"id": caller_s, "label": {"text": f"{caller_s} ({bl.get('caller_file', '')})"}})
                dag_nodes.setdefault(callee_s, {"id": callee_s, "label": {"text": f"{callee_s} ({bl.get('callee_file', '')})"}})
                ekey = (caller_s, callee_s, b_uri)
                if ekey not in seen_dag_edges:
                    seen_dag_edges.add(ekey)
                    dag_edges.append(
                        {
                            "id": f"e{len(dag_edges) + 1}",
                            "sourceNodeId": caller_s,
                            "targetNodeId": callee_s,
                            "label": {"text": f"{b_uri} [{bl.get('marshalling', 'direct')}]"},
                        }
                    )

    run_obj: dict[str, Any] = {
        "tool": {
            "driver": {
                "name": "Hnuhound",
                "version": tool_version,
                "informationUri": "https://github.com/Fruit-Guardians/Hnuhound",
                "rules": list(rules_seen.values()),
            }
        },
        "results": results,
    }
    if cwe_taxa_seen:
        run_obj["taxonomies"] = [
            {
                "name": "CWE",
                "version": "4.15",
                "organization": "MITRE",
                "shortDescription": {"text": "The MITRE Common Weakness Enumeration"},
                "taxa": list(cwe_taxa_seen.values()),
            }
        ]
    if dag_nodes and dag_edges:
        run_obj["graphs"] = [
            {
                "description": {"text": "Cross-Language FFI & Cross-Process RPC/IPC BoundaryContract Provenance DAG"},
                "nodes": list(dag_nodes.values()),
                "edges": dag_edges,
            }
        ]
    if base_by_sym or patch_verification:
        run_obj["properties"] = {
            "counterfactual_patch_audit": {
                "patch_verification": patch_verification,
                "transitions_count": len(counterfactual_transitions),
                "transitions": counterfactual_transitions,
            }
        }

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [run_obj],
    }
