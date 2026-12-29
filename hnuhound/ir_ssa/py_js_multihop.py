"""Multi-hop interprocedural taint, guard, sanitizer & constant-disproof engine for Python & JS/TS.

Brings Python and JavaScript/TypeScript frontends to interprocedural parity with
Hnuhound's Java/Kotlin/C/C++ IR/SSA engine while keeping `dependencies = []`:

1. Whole-repo buildless lowering of Python (`ast` + fault-tolerant pre-healer) and
   JS/TS (ESM/CommonJS imports, default `module.exports = function(...)`, classes,
   arrow functions, Express/Fastify/Next routes, and Electron `ipcMain` handlers)
   into a unified statement-level Micro-IR.
2. Tarjan Strongly Connected Component (SCC) bottom-up fixed-point summary solver:
   - `validator_param_guards`: throwing/raising void validators (`ensure_safe_path(base, p)`)
   - `bool_pred_param_guards`: boolean predicate helpers (`if not is_allowed_host(u): return`,
     `if (!isSafeFromPollution(cur, k)) continue`)
   - `return_sanitized_guards`: sanitizer & numeric-narrowing return helpers (`clean_cmd(x)`)
   - `param_to_return`: N-hop passthrough data-flow transformers (`normalize(x) -> x.strip()`)
   - `param_sinks`: N-hop parameter-to-sink summaries with step-by-step witness chains
3. Two-pass Shannon EIG external sanitizer/validator summary inference verified
   through `comparator_kernel.py` (`verify_solver_result`).
4. SSA constant-overwrite, closed-world constant-caller (`param_const:*`), and
   constructor-initialized constant class-field (`field_const:self.*`) disproofs.
"""

from __future__ import annotations

import ast
import math
import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..java_parser import find_matching_brace_c_style, offset_to_line
from ..js_parser import is_js_bundle_file
from ..python_parser import _heal_python_source
from .comparator_kernel import verify_external_summary_spec
from .domain import _tarjan_scc_py

# ---------------------------------------------------------------------------
# Guard Domains, Sink Kinds & Generic Name Filters
# ---------------------------------------------------------------------------

_ALL_INJECTION_GUARDS: frozenset[str] = frozenset({"escape", "path", "host"})

_GENERIC_METHOD_NAMES: frozenset[str] = frozenset(
    {
        "get", "set", "run", "call", "apply", "init", "__init__", "main", "setup",
        "open", "close", "read", "write", "load", "save", "parse", "format",
        "process", "handle", "execute", "query", "update", "delete", "create",
        "render", "send", "to_dict", "from_dict", "toString", "valueOf", "then",
        "exports", "default", "clear", "pop", "put", "remove",
    }
)

# Known external third-party sanitizers/validators eligible for Pass-2 Auto-EIG summary verification
_KNOWN_EXTERNAL_SANITIZER_SPECS: dict[str, dict[str, Any]] = {
    "secure_filename": {"role": "sanitizer", "guards": ["path"], "clear_chars": ["path_sep"]},
    "werkzeug.utils.secure_filename": {"role": "sanitizer", "guards": ["path"], "clear_chars": ["path_sep"]},
    "bleach.clean": {"role": "sanitizer", "guards": ["escape"], "clear_chars": ["html_js"]},
    "DOMPurify.sanitize": {"role": "sanitizer", "guards": ["escape"], "clear_chars": ["html_js"]},
    "sanitizeFilename": {"role": "sanitizer", "guards": ["path"], "clear_chars": ["path_sep"]},
    "sanitizeHtml": {"role": "sanitizer", "guards": ["escape"], "clear_chars": ["html_js"]},
    "sqlstring.escape": {"role": "sanitizer", "guards": ["escape"], "clear_chars": ["sql_quote"]},
    "mysql.escape": {"role": "sanitizer", "guards": ["escape"], "clear_chars": ["sql_quote"]},
    "pgFormat": {"role": "sanitizer", "guards": ["escape"], "clear_chars": ["sql_quote"]},
    "validator.escape": {"role": "sanitizer", "guards": ["escape"], "clear_chars": ["html_js"]},
    "validator.isUUID": {"role": "validator", "guards": ["escape", "path"]},
    "validator.isInt": {"role": "validator", "guards": ["escape", "path"]},
    "validator.isAlphanumeric": {"role": "validator", "guards": ["escape", "path"]},
}


# ---------------------------------------------------------------------------
# Unified Micro-IR Data Structures
# ---------------------------------------------------------------------------

@dataclass(slots=True)
class _IrCall:
    raw_callee: str
    bare_name: str
    receiver: str  # e.g. "self", "this", module alias, or local var
    arg_vars: list[set[str]]  # positional argument variable references
    arg_is_const: list[bool]  # positional argument constant flags
    line: int
    kw_args: dict[str, tuple[set[str], bool]] = field(default_factory=dict)  # kw_name -> (vars, is_const)
    arg0_is_self: bool = False


def _align_call_arg(
    call: _IrCall,
    callee_params: list[str],
    param_idx: int,
) -> tuple[set[str], bool, bool]:
    """Resolve `(arg_vars, is_const, was_provided)` for formal `param_idx` of `callee_params`."""
    if param_idx < len(call.arg_vars):
        is_c = param_idx < len(call.arg_is_const) and call.arg_is_const[param_idx]
        return call.arg_vars[param_idx], is_c, True
    if param_idx < len(callee_params):
        pname = callee_params[param_idx]
        if pname in call.kw_args:
            kvs, kc = call.kw_args[pname]
            return kvs, kc, True
    return set(), False, False


@dataclass(slots=True)
class _AssignStmt:
    target: str
    line: int
    is_const: bool = False
    source_taint: bool = False
    is_dynamic_concat: bool = False
    expr_vars: set[str] = field(default_factory=set)
    calls: list[_IrCall] = field(default_factory=list)
    sanitized_guards: set[str] = field(default_factory=set)
    alias_origin_vars: set[str] = field(default_factory=set)  # e.g. `real = os.path.realpath(p)` -> {p}


@dataclass(slots=True)
class _GuardStmt:
    line: int
    guarded_vars: set[str] = field(default_factory=set)
    guards: set[str] = field(default_factory=set)
    # List of `(call, applies_on_truthy)` dominating predicate/validator calls
    guard_calls: list[tuple[_IrCall, bool]] = field(default_factory=list)


@dataclass(slots=True)
class _CallStmt:
    line: int
    call: _IrCall


@dataclass(slots=True)
class _SinkStmt:
    line: int
    sink_kind: str  # must be in comparator_kernel VALID_SINK_KINDS
    sink_signal: str
    required_guard: str  # "escape" | "path" | "host" | "proto"
    arg_vars: set[str] = field(default_factory=set)
    inline_calls: list[_IrCall] = field(default_factory=list)
    inline_guards: set[str] = field(default_factory=set)
    is_const_arg: bool = False
    requires_concat_for_sql: bool = False
    detail: str = ""


@dataclass(slots=True)
class _ReturnStmt:
    line: int
    ret_vars: set[str] = field(default_factory=set)
    ret_calls: list[_IrCall] = field(default_factory=list)
    ret_guards: set[str] = field(default_factory=set)
    is_const: bool = False


@dataclass(slots=True)
class _RaiseStmt:
    line: int


_Stmt = _AssignStmt | _GuardStmt | _CallStmt | _SinkStmt | _ReturnStmt | _RaiseStmt


_CWE88_SENSITIVE_BINS: frozenset[str] = frozenset(
    {"git", "tar", "rsync", "scp", "ssh", "curl", "wget", "zip", "7z", "find"}
)

_CWE88_BIN_ALIASES: dict[str, str] = {
    "git": "git",
    "tar": "tar",
    "gtar": "tar",
    "bsdtar": "tar",
    "rsync": "rsync",
    "scp": "scp",
    "ssh": "ssh",
    "sftp": "ssh",
    "curl": "curl",
    "wget": "wget",
    "zip": "zip",
    "7z": "7z",
    "7za": "7z",
    "7zr": "7z",
    "find": "find",
    "gfind": "find",
}

_CWE88_BIN_VAR_RE = re.compile(
    r"^(?:(GIT|TAR|RSYNC|SCP|SSH|SFTP|CURL|WGET|FIND)_(?:BIN|CMD|EXE|PATH)|"
    r"(git|tar|rsync|scp|ssh|sftp|curl|wget|find)(?:Bin|Cmd|Exe|Path|_(?:bin|cmd|exe|path)))$"
)

# Literal flags whose immediately following single scalar argument is consumed as passive data
_CWE88_SAFE_VALUE_FLAGS: dict[str, frozenset[str]] = {
    "git": frozenset({"-C", "--git-dir", "--work-tree", "-b", "--branch", "--depth", "-m", "--message", "--author", "--format"}),
    "tar": frozenset({"-f", "--file", "-C", "--directory", "--exclude", "--owner", "--group", "--mode", "--mtime"}),
    "rsync": frozenset({"--exclude", "--include", "--exclude-from", "--include-from", "--port", "--timeout", "--contimeout", "--bwlimit", "--chmod", "--chown", "--max-size", "--min-size", "--log-file"}),
    "curl": frozenset({"-X", "--request", "-H", "--header", "-A", "--user-agent", "-e", "--referer", "-b", "--cookie", "-m", "--max-time", "--connect-timeout", "--retry", "-u", "--user", "--data-raw", "--data-urlencode", "-w", "--write-out", "--proto"}),
    "wget": frozenset({"-U", "--user-agent", "--header", "-T", "--timeout", "-t", "--tries", "--referer"}),
    "ssh": frozenset({"-p", "-l", "-i", "-b", "-c", "-m", "-D", "-L", "-R", "-W", "-E"}),
    "scp": frozenset({"-P", "-i", "-c", "-l"}),
    "find": frozenset({"-name", "-iname", "-path", "-ipath", "-wholename", "-iwholename", "-regex", "-iregex", "-type", "-maxdepth", "-mindepth", "-mtime", "-mmin", "-atime", "-amin", "-ctime", "-cmin", "-newer", "-size", "-perm", "-user", "-group", "-uid", "-gid", "-links", "-inum", "-printf"}),
}

# Literal flags whose immediately following dynamic value IS an executable/config/file-write sink
_CWE88_DANGEROUS_SINK_FLAGS: dict[str, frozenset[str]] = {
    "git": frozenset({"-c", "--upload-pack", "--receive-pack", "--exec", "-u"}),
    "tar": frozenset({"-I", "--use-compress-program", "--to-command", "--checkpoint-action", "--rsh-command"}),
    "rsync": frozenset({"-e", "--rsh", "--rsync-path", "--config"}),
    "ssh": frozenset({"-o", "-F", "-S"}),
    "scp": frozenset({"-o", "-F", "-S"}),
    "curl": frozenset({"-K", "--config", "-o", "--output", "-T", "--upload-file"}),
    "wget": frozenset({"--config", "-O", "--output-document", "--post-file", "-i", "--input-file"}),
    "find": frozenset({"-exec", "-execdir", "-ok", "-okdir", "-fprint", "-fprint0", "-fls"}),
    "zip": frozenset({"-TT", "--unzip-command"}),
}

_CWE88_DANGEROUS_INLINE_FLAG_RE: dict[str, re.Pattern[str]] = {
    "git": re.compile(r"(?:--(?:upload-pack|receive-pack|exec|config)|-c|-u)"),
    "tar": re.compile(r"(?:--(?:checkpoint-action|to-command|use-compress-program|rsh-command)|-I)"),
    "rsync": re.compile(r"(?:--(?:rsh|rsync-path|config)|-e)"),
    "ssh": re.compile(r"(?:ProxyCommand|LocalCommand|-[oFS])"),
    "scp": re.compile(r"(?:ProxyCommand|LocalCommand|-[oFS])"),
    "curl": re.compile(r"(?:--(?:config|output|upload-file)|-[KoT])"),
    "find": re.compile(r"(?:-(?:exec|execdir|ok|okdir|delete|fprint))"),
}


def _normalize_cwe88_binary_name(raw_name: str, str_consts: dict[str, str] | None = None) -> str:
    s = raw_name.strip()
    if not s:
        return ""
    if (s[0] in {"'", '"'} and s[-1] == s[0]) and len(s) >= 2:
        lit = s[1:-1]
    elif str_consts and s in str_consts:
        lit = str_consts[s]
    else:
        m_var = _CWE88_BIN_VAR_RE.match(s)
        if not m_var:
            return ""
        lit = (m_var.group(1) or m_var.group(2) or "").lower()
    base = lit.rsplit("/", 1)[-1].rsplit("\\", 1)[-1].lower()
    if base.endswith(".exe"):
        base = base[:-4]
    return _CWE88_BIN_ALIASES.get(base, "")


def _is_cwe88_safe_value_flag(bin_base: str, flag_lit: str) -> bool:
    if flag_lit in _CWE88_SAFE_VALUE_FLAGS.get(bin_base, ()):
        return True
    if bin_base == "tar" and re.fullmatch(r"-[A-Za-z0-9]*[fC]", flag_lit):
        return True
    return False


def _infer_nameless_cwe88_option_validator_guards(body_src: str) -> set[str]:
    """Namelessly infer complete binary-specific `opt_flags:<bin>` or universal `opt_flags` from a validator body."""
    guards: set[str] = set()
    # 1. Universal leading-dash rejection on options (`opt.startswith("-")` / `opt.startsWith('-')`)
    if re.search(r"\.(?:startswith|startsWith)\s*\(\s*['\"]-['\"]\s*\)", body_src) and not re.search(
        r"lstrip\s*\(\s*['\"]-['\"]", body_src
    ):
        # Make sure it's rejecting `-`, not stripping it
        if not re.search(r"--(?:checkpoint|upload-pack|rsh|config|exec)", body_src):
            guards.add("opt_nodash")
    # 2. git: `--upload-pack` / `unsafe_options`
    if re.search(r"upload-pack|unsafe_option", body_src):
        if re.search(r"['\"]-c['\"]|protocol[^;\n]{0,40}allow|lstrip\s*\(\s*['\"]-['\"]|unsafe_option", body_src):
            guards.add("opt_flags:git")
    # 3. tar: requires BOTH `--checkpoint` / `--checkpoint-action` AND `--to-command` + (`--use-compress-program` or `-I`)
    if re.search(r"checkpoint", body_src) and re.search(r"to-command", body_src) and re.search(
        r"use-compress-program|['\"]-I['\"]", body_src
    ):
        guards.add("opt_flags:tar")
    # 4. rsync: requires BOTH (`--rsh` or `-e`) AND `--rsync-path`
    if re.search(r"(?:--rsh|['\"]-e['\"])", body_src) and re.search(r"rsync-path", body_src):
        guards.add("opt_flags:rsync")
    # 5. ssh / scp: requires BOTH (`ProxyCommand` or `-o`) AND `-F`
    if re.search(r"(?:ProxyCommand|['\"]-o['\"])", body_src, re.IGNORECASE) and re.search(r"['\"]-F['\"]", body_src):
        guards.add("opt_flags:ssh")
        if re.search(r"['\"]-S['\"]", body_src):
            guards.add("opt_flags:scp")
    # 6. curl: requires BOTH (`--config` or `-K`) AND (`--output` or `-o` or `--upload-file` or `-T`)
    if re.search(r"(?:--config|['\"]-K['\"])", body_src) and re.search(
        r"(?:--output|['\"]-o['\"]|--upload-file|['\"]-T['\"])", body_src
    ):
        guards.add("opt_flags:curl")
    # 7. find: requires BOTH `-exec` (covering `-execdir` or prefix `-exec`) AND (`-delete` or `-ok`)
    if re.search(r"-exec", body_src) and (
        re.search(r"-execdir|(?:startswith|startsWith)\s*\(\s*['\"]-exec['\"]|/\^-exec", body_src)
    ) and re.search(r"-(?:delete|ok)\b", body_src):
        guards.add("opt_flags:find")
    return guards


@dataclass(slots=True)
class _Cwe88Sink:
    line: int
    binary: str
    subcmd: str
    unseparated_pos_vars: list[set[str]] = field(default_factory=list)
    protocol_arg_vars: list[set[str]] = field(default_factory=list)
    option_bag_vars: list[set[str]] = field(default_factory=list)


@dataclass(slots=True)
class _IrFunc:
    func_id: str
    language: str  # "python" | "js" | "ts"
    rel_path: str
    module_key: str
    class_name: str
    method_name: str
    symbol: str
    start_line: int
    end_line: int
    params: list[str]  # call-site aligned (excludes leading `self`/`cls` on Python methods)
    is_method: bool = False
    is_entry: bool = False
    is_exported: bool = True
    param_defaults_const: set[int] = field(default_factory=set)
    tainted_entry_params: set[int] = field(default_factory=set)
    entry_guards: set[str] = field(default_factory=set)
    sandboxed_self_fields: set[str] = field(default_factory=set)
    imports_map: dict[str, tuple[str, str]] = field(default_factory=dict)  # local_alias -> (target_module_key, exported_symbol_or_*)
    local_var_types: dict[str, str] = field(default_factory=dict)
    stmts: list[_Stmt] = field(default_factory=list)
    vararg_name: str = ""
    kwarg_name: str = ""
    elem_to_collection: dict[str, str] = field(default_factory=dict)
    cwe88_sinks: list[_Cwe88Sink] = field(default_factory=list)
    has_js_git_task_spread: bool = False
    is_protocol_hook: bool = False
    dynamic_setattr_param0: bool = False
    has_own_pure_slots: bool = False
    infeasible_sink_pruned: bool = False


@dataclass(slots=True)
class _ParamSinkFlow:
    param_idx: int
    sink_kind: str
    sink_signal: str
    required_guard: str
    hop_count: int
    sink_func_id: str
    sink_line: int
    witness_tail: list[dict[str, Any]]


@dataclass(slots=True)
class _FuncSummary:
    validator_param_guards: dict[int, set[str]] = field(default_factory=dict)
    bool_pred_param_guards: dict[int, set[str]] = field(default_factory=dict)
    return_sanitized_guards: set[str] = field(default_factory=set)
    param_to_return: set[int] = field(default_factory=set)
    param_sinks: list[_ParamSinkFlow] = field(default_factory=list)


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
        "sys.argv", "os.environ",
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


def _py_is_const_node(node: ast.AST | None) -> bool:
    if node is None:
        return True
    if isinstance(node, ast.Constant):
        return True
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return all(_py_is_const_node(e) for e in node.elts)
    if isinstance(node, ast.Dict):
        return all(_py_is_const_node(k) and _py_is_const_node(v) for k, v in zip(node.keys, node.values))
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.USub, ast.UAdd)):
        return _py_is_const_node(node.operand)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return _py_is_const_node(node.left) and _py_is_const_node(node.right)
    return False


def _py_collect_names(node: ast.AST | None) -> set[str]:
    if node is None:
        return set()
    out: set[str] = set()
    for sub in ast.walk(node):
        if isinstance(sub, ast.Attribute) and isinstance(sub.value, ast.Name) and sub.value.id in {"self", "cls"}:
            out.add(f"self.{sub.attr}")
        elif isinstance(sub, ast.Name) and isinstance(sub.ctx, ast.Load) and sub.id not in {"self", "cls"}:
            out.add(sub.id)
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
            if fn in {"input", "os.getenv", "os.environ.get", "flask.request.get_json", "request.get_json"}:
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


def _py_inline_sanitizer_guards(node: ast.AST | None) -> tuple[set[str], set[str]]:
    """Return `(sanitized_guard_domains, alias_origin_vars)` for built-in Python sanitizers/transforms."""
    if node is None:
        return set(), set()
    guards: set[str] = set()
    origins: set[str] = set()
    if _py_expr_is_anchored_path_prefix(node):
        guards |= {"opt_nodash", "opt_path_anchored"}
    for sub in ast.walk(node):
        if not isinstance(sub, ast.Call):
            continue
        fn = _py_dotted_name(sub.func)
        bare = fn.rsplit(".", 1)[-1]
        arg_names = set()
        for a in sub.args:
            arg_names |= _py_collect_names(a)
        if fn in {"int", "float", "bool", "uuid.UUID", "UUID"}:
            guards |= {"escape", "path", "host", "opt_nodash"}
        elif bare in {"ImmutableSandboxedEnvironment", "SandboxedEnvironment"}:
            guards |= {"escape", "ssti_sandbox"}
        elif fn in {"shlex.quote", "pipes.quote", "html.escape", "markupsafe.escape", "cgi.escape"}:
            guards.add("escape")
        elif fn in {"os.path.basename", "posixpath.basename", "ntpath.basename", "werkzeug.utils.secure_filename", "secure_filename"}:
            guards.add("path")
        elif fn in {"os.path.realpath", "os.path.abspath"} or bare in {"resolve", "realpath"}:
            guards |= {"opt_nodash", "opt_path_anchored"}
            origins |= arg_names
            if isinstance(sub.func, ast.Attribute):
                origins |= _py_collect_names(sub.func.value)
        elif fn in {"os.path.join", "posixpath.join"} and sub.args:
            a0 = sub.args[0]
            if isinstance(a0, ast.Constant) and isinstance(a0.value, str) and a0.value.startswith(("/", "./")):
                guards |= {"opt_nodash", "opt_path_anchored"}
        elif fn in {"os.path.normpath", "urlparse", "urllib.parse.urlparse"}:
            origins |= arg_names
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
        kw_map: dict[str, tuple[set[str], bool]] = {}
        for kw in sub.keywords:
            if kw.value is not None:
                if kw.arg:
                    kw_map[kw.arg] = (_py_collect_names(kw.value), _py_is_const_node(kw.value))
                else:
                    arg_vars.append(_py_collect_names(kw.value))
                    arg_const.append(_py_is_const_node(kw.value))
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
    return bool(stmts) and isinstance(stmts[-1], (ast.Return, ast.Raise, ast.Continue, ast.Break))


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
        for arg_obj, def_val in zip(aligned_args, defaults):
            if _py_is_const_node(def_val) and arg_obj.arg in params:
                param_defaults_const.add(params.index(arg_obj.arg))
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

        def _promote_eq_in_atoms_to_const(new_pos: set[str], ln_here: int) -> None:
            for a in new_pos:
                parts = a.split(":", 2)
                if len(parts) == 3 and parts[0] in {"eq", "in"}:
                    v_c = parts[1]
                    if v_c and parts[2] != "None":
                        local_const_names.add(v_c)
                        ir_stmts.append(_AssignStmt(target=v_c, line=ln_here, is_const=True))

        def _walk_block(block: list[ast.stmt], pos_atoms: set[str], neg_atoms: set[str]) -> None:
            nonlocal dyn_setattr_p0, pruned_dead_sink
            for st in block:
                ln = getattr(st, "lineno", start_ln)
                if isinstance(st, (ast.Assign, ast.AnnAssign)):
                    val = st.value
                    targets = st.targets if isinstance(st, ast.Assign) else ([st.target] if st.target else [])
                    tgt_names: list[str] = []
                    for t in targets:
                        if isinstance(t, ast.Name):
                            tgt_names.append(t.id)
                        elif isinstance(t, ast.Attribute) and isinstance(t.value, ast.Name) and t.value.id in {"self", "cls"}:
                            tgt_names.append(f"self.{t.attr}")
                        elif isinstance(t, (ast.Tuple, ast.List)):
                            for elt in t.elts:
                                if isinstance(elt, ast.Name):
                                    tgt_names.append(elt.id)

                    if val is not None:
                        # Record `env = ImmutableSandboxedEnvironment(...)` before classifying chained `.from_string(...)`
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
                            if isinstance(sub_c, ast.Call):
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
                                ir_stmts.append(sk)

                        if isinstance(val, ast.Call):
                            cname = _py_dotted_name(val.func).rsplit(".", 1)[-1]
                            if cname and cname[0].isupper():
                                for tn in tgt_names:
                                    local_types[tn] = cname

                        is_c = _py_is_const_node(val)
                        src_t = _py_expr_has_taint_source(val)
                        dyn_cat = _py_expr_is_dynamic_concat(val)
                        evars = _py_collect_names(val)
                        calls = _py_extract_calls(val)
                        s_guards, origs = _py_inline_sanitizer_guards(val)
                        p_val_atoms, n_val_atoms = _py_extract_path_atoms(val, bool_aliases)
                        for tn in tgt_names:
                            _invalidate_var_constraints(tn, pos_atoms, neg_atoms)
                            if (p_val_atoms or n_val_atoms) and not isinstance(val, ast.Name):
                                bool_aliases[tn] = (p_val_atoms, n_val_atoms)
                            if origs:
                                alias_origins[tn] = set(origs)
                            elif len(evars) == 1 and not is_c:
                                alias_origins[tn] = set(evars)
                            ir_stmts.append(
                                _AssignStmt(
                                    target=tn,
                                    line=ln,
                                    is_const=is_c,
                                    source_taint=src_t,
                                    is_dynamic_concat=dyn_cat,
                                    expr_vars=evars,
                                    calls=calls,
                                    sanitized_guards=set(s_guards),
                                    alias_origin_vars=set(origs),
                                )
                            )

                elif isinstance(st, ast.AugAssign):
                    if isinstance(st.target, ast.Name):
                        tn = st.target.id
                        _invalidate_var_constraints(tn, pos_atoms, neg_atoms)
                        ir_stmts.append(
                            _AssignStmt(
                                target=tn,
                                line=ln,
                                is_const=False,
                                source_taint=_py_expr_has_taint_source(st.value),
                                is_dynamic_concat=True,
                                expr_vars={tn} | _py_collect_names(st.value),
                                calls=_py_extract_calls(st.value),
                            )
                        )

                elif isinstance(st, ast.Expr):
                    if isinstance(st.value, ast.Call):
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
                            ir_stmts.append(sk)
                        else:
                            calls = _py_extract_calls(st.value)
                            for c in calls:
                                ir_stmts.append(_CallStmt(line=c.line, call=c))

                elif isinstance(st, ast.If):
                    req_p, req_n = _py_extract_path_atoms(st.test, bool_aliases)
                    else_p, else_n = set(req_n), set(req_p)
                    then_pos, then_neg = (pos_atoms | req_p), (neg_atoms | req_n)
                    else_pos, else_neg = (pos_atoms | else_p), (neg_atoms | else_n)
                    then_dead = _atoms_conflict(then_pos, then_neg)
                    else_dead = _atoms_conflict(else_pos, else_neg)

                    if _py_body_Always_Exits(st.body) and not st.orelse:
                        if then_dead:
                            if _py_block_contains_any_sink(
                                st.body,
                                local_str_consts=local_str_consts,
                                local_const_names=local_const_names,
                                fn_kwarg_name=kwarg_name,
                            ):
                                pruned_dead_sink = True
                        else:
                            _walk_block(st.body, set(then_pos), set(then_neg))
                            pos_atoms |= else_p
                            neg_atoms |= else_n
                            _promote_eq_in_atoms_to_const(else_p, ln)
                            gv, dm, pc = _py_extract_cond_guards(st.test, negated=True, alias_origins=alias_origins)
                            if gv or dm or pc:
                                ir_stmts.append(_GuardStmt(line=ln, guarded_vars=gv, guards=dm, guard_calls=pc))
                    else:
                        if then_dead:
                            if _py_block_contains_any_sink(
                                st.body,
                                local_str_consts=local_str_consts,
                                local_const_names=local_const_names,
                                fn_kwarg_name=kwarg_name,
                            ):
                                pruned_dead_sink = True
                        else:
                            gv, dm, pc = _py_extract_cond_guards(st.test, negated=False, alias_origins=alias_origins)
                            if gv or dm or pc:
                                ir_stmts.append(_GuardStmt(line=ln, guarded_vars=gv, guards=dm, guard_calls=pc))
                            saved_consts = set(local_const_names)
                            _promote_eq_in_atoms_to_const(req_p, ln)
                            _walk_block(st.body, set(then_pos), set(then_neg))
                            local_const_names.clear()
                            local_const_names.update(saved_consts)
                        if st.orelse:
                            if else_dead:
                                if _py_block_contains_any_sink(
                                    st.orelse,
                                    local_str_consts=local_str_consts,
                                    local_const_names=local_const_names,
                                    fn_kwarg_name=kwarg_name,
                                ):
                                    pruned_dead_sink = True
                            else:
                                _walk_block(st.orelse, set(else_pos), set(else_neg))

                elif isinstance(st, ast.Assert):
                    req_pa, req_na = _py_extract_path_atoms(st.test, bool_aliases)
                    pos_atoms |= req_pa
                    neg_atoms |= req_na
                    _promote_eq_in_atoms_to_const(req_pa, ln)
                    gv, dm, pc = _py_extract_cond_guards(st.test, negated=False, alias_origins=alias_origins)
                    if gv or dm or pc:
                        ir_stmts.append(_GuardStmt(line=ln, guarded_vars=gv, guards=dm, guard_calls=pc))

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
                                ir_stmts.append(sk)
                    rg, _ = _py_inline_sanitizer_guards(st.value)
                    gv_ret, dm_ret, _ = _py_extract_cond_guards(st.value, negated=False, alias_origins=alias_origins) if st.value is not None else (set(), set(), [])
                    if gv_ret and dm_ret:
                        ir_stmts.append(_GuardStmt(line=ln, guarded_vars=gv_ret, guards=dm_ret))
                        rg |= dm_ret
                    ir_stmts.append(
                        _ReturnStmt(
                            line=ln,
                            ret_vars=_py_collect_names(st.value) | gv_ret,
                            ret_calls=_py_extract_calls(st.value),
                            ret_guards=rg,
                            is_const=_py_is_const_node(st.value),
                        )
                    )

                elif isinstance(st, ast.Raise):
                    ir_stmts.append(_RaiseStmt(line=ln))

                elif isinstance(st, (ast.For, ast.AsyncFor)):
                    # Emit constant assignment for literal loop iterables, or element->collection alias for list validation loops
                    it, tgt = st.iter, st.target
                    if isinstance(tgt, ast.Name) and isinstance(it, ast.Name):
                        elem_to_collection[tgt.id] = it.id
                        alias_origins[tgt.id] = {it.id}
                    if isinstance(tgt, ast.Name) and _py_is_const_node(it):
                        local_const_names.add(tgt.id)
                        ir_stmts.append(_AssignStmt(target=tgt.id, line=ln, is_const=True))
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
                                ir_stmts.append(_AssignStmt(target=slot_t.id, line=ln, is_const=True))
                    _walk_block(st.body, set(pos_atoms), set(neg_atoms))

                elif isinstance(st, (ast.While, ast.With, ast.AsyncWith)):
                    _walk_block(st.body, set(pos_atoms), set(neg_atoms))
                elif isinstance(st, ast.Try):
                    _walk_block(st.body, set(pos_atoms), set(neg_atoms))
                    for h in st.handlers:
                        _walk_block(h.body, set(pos_atoms), set(neg_atoms))
                    _walk_block(st.finalbody, set(pos_atoms), set(neg_atoms))

        _walk_block(fn_node.body, set(), set())

        # Nameless CWE-88 throwing validator & boolean predicate discovery (`opt_proto`, `opt_nodash`, `opt_flags:<bin>`)
        has_raise_here = any(isinstance(s, _RaiseStmt) for s in ir_stmts)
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

        has_live_sink = bool(cwe88_sinks) or any(isinstance(s, _SinkStmt) for s in ir_stmts)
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


# ---------------------------------------------------------------------------
# 2. JS / TS -> Micro-IR Lowerer (ESM + CommonJS + Express/Electron Routes)
# ---------------------------------------------------------------------------

_JS_BLOCK_COMMENT_RE = re.compile(r"/\*[\s\S]*?\*/")
_JS_LINE_COMMENT_RE = re.compile(r"//[^\n]*")

_JS_ESM_IMPORT_RE = re.compile(
    r"""^\s*import\s+(?:\{\s*([^}]+)\s*\}|([A-Za-z_$][\w$]*)|\*\s+as\s+([A-Za-z_$][\w$]*))\s+from\s+['"]([^'"]+)['"]""",
    re.MULTILINE,
)
_JS_CJS_REQUIRE_RE = re.compile(
    r"""\b(?:const|let|var)\s+(?:\{\s*([^}]+)\s*\}|([A-Za-z_$][\w$]*))\s*=\s*require\s*\(\s*['"]([^'"]+)['"]\s*\)"""
)
_JS_FN_HEADER_RE = re.compile(
    r"""^[ \t]*(?:export\s+(?:default\s+)?)?(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\(([^)]*)\)\s*(?::\s*(?:[^{=;]|<[^{};]*>)+)?\s*\{"""
    r"""|^[ \t]*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?(?:\(([^)]*)\)|([A-Za-z_$][\w$]*))\s*(?::\s*[^=]+)?=>\s*\{"""
    r"""|^[ \t]*(?:module\.)?exports\.([A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?function\s*\(([^)]*)\)\s*\{"""
    r"""|^[ \t]*(?:module\.)?exports\.([A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?\(([^)]*)\)\s*=>\s*\{"""
    r"""|^[ \t]*(module\.exports)\s*=\s*(?:async\s+)?function(?:\s+([A-Za-z_$][\w$]*))?\s*\(([^)]*)\)\s*\{"""
    r"""|^[ \t]*(module\.exports)\s*=\s*(?:async\s+)?\(([^)]*)\)\s*=>\s*\{""",
    re.MULTILINE,
)
_JS_ONE_LINE_ARROW_RE = re.compile(
    r"""^[ \t]*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?(?:\(([^)]*)\)|([A-Za-z_$][\w$]*))\s*=>\s*([^\n{;]+);?""",
    re.MULTILINE,
)
_JS_ROUTE_INLINE_RE = re.compile(
    r"""\b(?:app|router|server|fastify)\.(get|post|put|delete|patch|all|use)\s*\(\s*['"]([^'"]+)['"]\s*,\s*(?:async\s+)?\(([^)]*)\)\s*(?:=>)?\s*\{"""
    r"""|\bipcMain\.(handle|on)\s*\(\s*['"]([^'"]+)['"]\s*,\s*(?:async\s+)?\(([^)]*)\)\s*(?:=>)?\s*\{"""
)
_JS_ROUTE_REF_RE = re.compile(
    r"""\b(?:app|router|server|fastify)\.(?:get|post|put|delete|patch|all)\s*\(\s*['"][^'"]+['"]\s*,\s*([A-Za-z_$][\w$]*)\s*\)"""
    r"""|\bipcMain\.(?:handle|on)\s*\(\s*['"][^'"]+['"]\s*,\s*([A-Za-z_$][\w$]*)\s*\)"""
)
_JS_CLASS_HDR_RE = re.compile(
    r"""^[ \t]*(?:export\s+)?class\s+([A-Za-z_$][\w$]*)(?:\s+extends\s+([A-Za-z_$][\w$]*))?\s*\{""",
    re.MULTILINE,
)
_JS_CLASS_METH_RE = re.compile(
    r"""^[ \t]*(?:(?:public|private|protected|static|readonly|override|async)\s+)*([A-Za-z_$][\w$]*)\s*(?:<[^<>;{}\r\n]{1,120}>)?\s*\(((?:[^;{}()]|\{[^{};]{0,120}\}){0,450})\)\s*(?::\s*(?:[^{=;]|<[^{};]*>){1,160})?\s*\{""",
    re.MULTILINE,
)
_JS_KEYWORDS_SKIP: frozenset[str] = frozenset(
    {"if", "for", "while", "switch", "catch", "function", "return", "else", "try", "constructor"}
)
_JS_IDENT_RE = re.compile(r"\b([A-Za-z_$][\w$]*)\b")
_JS_CALL_RE = re.compile(r"\b((?:[A-Za-z_$][\w$]*\.)*[A-Za-z_$][\w$]*)\s*\(")
_JS_CONST_LIT_RE = re.compile(
    r"""^\s*(?:'[^']*'|"[^"]*"|`[^`${}]*`|-?\d+(?:\.\d+)?|true|false|null|undefined)\s*$"""
)


def _js_module_key_from_rel(rel_path: str) -> str:
    p = rel_path.replace("\\", "/")
    for ext in (".tsx", ".ts", ".jsx", ".mjs", ".cjs", ".js"):
        if p.endswith(ext):
            p = p[: -len(ext)]
            break
    if p.endswith("/index"):
        p = p[: -len("/index")]
    return p.strip("/")


def _resolve_js_import_key(cur_rel: str, spec: str) -> str:
    if not spec.startswith("."):
        return spec
    parts = cur_rel.replace("\\", "/").split("/")[:-1]
    for seg in spec.split("/"):
        if seg in {"", "."}:
            continue
        if seg == "..":
            if parts:
                parts.pop()
        else:
            parts.append(seg)
    joined = "/".join(parts)
    return _js_module_key_from_rel(joined)


def _js_split_top_args(arg_s: str) -> list[str]:
    out: list[str] = []
    depth = 0
    cur: list[str] = []
    q: str | None = None
    esc = False
    for ch in arg_s:
        if q is not None:
            cur.append(ch)
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == q:
                q = None
            continue
        if ch in {'"', "'", "`"}:
            q = ch
            cur.append(ch)
        elif ch in "([{":
            depth += 1
            cur.append(ch)
        elif ch in ")]}":
            depth = max(0, depth - 1)
            cur.append(ch)
        elif ch == "," and depth == 0:
            out.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    tail = "".join(cur).strip()
    if tail:
        out.append(tail)
    return out


def _js_extract_paren(text: str, open_idx: int) -> tuple[str, int] | None:
    if open_idx < 0 or open_idx >= len(text) or text[open_idx] != "(":
        return None
    depth = 0
    q: str | None = None
    esc = False
    for i in range(open_idx, len(text)):
        ch = text[i]
        if q is not None:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == q:
                q = None
            continue
        if ch in {'"', "'", "`"}:
            q = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return text[open_idx + 1 : i], i
    return None


def _js_clean_param_names(param_str: str) -> list[str]:
    params: list[str] = []
    for raw in _js_split_top_args(param_str):
        p = raw.split("=", 1)[0].split(":", 1)[0].strip().lstrip(".")
        if p and re.fullmatch(r"[A-Za-z_$][\w$]*", p):
            params.append(p)
    return params


def _js_collect_vars(expr: str) -> set[str]:
    interp_vars: set[str] = set()
    for tm in re.finditer(r"`(?:\\.|[^`\\])*`", expr):
        for im in re.finditer(r"\$\{([^}]+)\}", tm.group(0)):
            interp_vars |= set(_JS_IDENT_RE.findall(im.group(1)))
    stripped = re.sub(r"""'[^']*'|"[^"]*"|`(?:\\.|[^`\\])*`""", " ", expr)
    ids = {
        tok
        for tok in _JS_IDENT_RE.findall(stripped)
        if tok not in {"true", "false", "null", "undefined", "new", "await", "return", "typeof", "const", "let", "var"}
    }
    return ids | interp_vars


def _js_extract_bracket(text: str, open_idx: int) -> tuple[str, int] | None:
    if open_idx < 0 or open_idx >= len(text) or text[open_idx] != "[":
        return None
    depth = 0
    q: str | None = None
    esc = False
    for i in range(open_idx, len(text)):
        ch = text[i]
        if q is not None:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == q:
                q = None
            continue
        if ch in {'"', "'", "`"}:
            q = ch
        elif ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
            if depth == 0:
                return text[open_idx + 1 : i], i
    return None


def _js_expr_is_anchored_path(expr: str) -> bool:
    s = expr.strip()
    if re.match(r"^(?:['\"]\.?/|`\.?/)", s):
        return True
    if re.search(r"\b(?:path\.resolve|(?:fs\.)?realpathSync)\s*\(", s):
        return True
    if re.search(r"\b(?:resolve|join)\s*\(\s*['\"]\.?/", s):
        return True
    return False


def _js_inline_guards(expr: str, *, file_has_proto_keys: bool = False) -> tuple[set[str], set[str]]:
    guards: set[str] = set()
    origins: set[str] = set()
    if re.search(r"\b(?:parseInt|parseFloat|Number|BigInt)\s*\(", expr):
        guards |= {"escape", "path", "host", "opt_nodash"}
    if re.search(r"\b(?:shellEscape|escapeshellarg|sanitizeShellString|DOMPurify\.sanitize|escapeHtml|sqlstring\.escape)\s*\(", expr):
        guards.add("escape")
    if re.search(r"\bpath\.basename\s*\(", expr):
        guards.add("path")
    if _js_expr_is_anchored_path(expr):
        guards |= {"path", "opt_nodash", "opt_path_anchored"}
    if re.search(r"\b(?:Object\.hasOwn|\.hasOwnProperty|Object\.create\s*\(\s*null\s*\))\b", expr):
        guards.add("proto")
    if file_has_proto_keys and re.search(r"\.includes\s*\(", expr):
        guards.add("proto")
    if re.search(r"['\"]__proto__['\"]", expr) and re.search(r"['\"]constructor['\"]", expr):
        guards.add("proto")
    m_res = re.search(r"\b(?:path\.(?:resolve|normalize|join)|(?:fs\.)?realpathSync|new\s+URL)\s*\(([^)]+)\)", expr)
    if m_res:
        origins |= _js_collect_vars(m_res.group(1))
    return guards, origins


def _js_extract_calls(expr: str, line_no: int) -> list[_IrCall]:
    out: list[_IrCall] = []
    for m in _JS_CALL_RE.finditer(expr):
        raw = m.group(1)
        if raw in {"if", "for", "while", "switch", "catch", "function", "return", "typeof"}:
            continue
        pc = _js_extract_paren(expr, m.end() - 1)
        if pc is None:
            continue
        args = _js_split_top_args(pc[0])
        if "." in raw:
            recv, bare = raw.rsplit(".", 1)
        else:
            recv, bare = "", raw
        out.append(
            _IrCall(
                raw_callee=raw,
                bare_name=bare,
                receiver=recv,
                arg_vars=[_js_collect_vars(a) for a in args],
                arg_is_const=[bool(_JS_CONST_LIT_RE.match(a)) for a in args],
                line=line_no,
            )
        )
    return out


_JS_SPAWN_CALL_RE = re.compile(
    r"\b(?:(?:cp|child_process|execa)\.|this\._?)?(?:_?spawn(?:Sync|Async)?|_?execFile(?:Sync|Async)?|execa)\s*\("
)


def _js_extract_cwe88_sinks(
    body_text: str,
    base_line: int,
    *,
    mod_str_consts: dict[str, str],
    mod_const_arrays: set[str],
) -> list[_Cwe88Sink]:
    """Extract structured `_Cwe88Sink` items from non-shell JS/TS `spawn`/`execFile` calls (single or multi-line)."""
    sinks: list[_Cwe88Sink] = []
    local_arrays: dict[str, str] = {}
    for m_arr in re.finditer(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(\[[^;]{1,300}\])", body_text):
        local_arrays[m_arr.group(1)] = m_arr.group(2)

    for m in _JS_SPAWN_CALL_RE.finditer(body_text):
        open_p = m.end() - 1
        pc = _js_extract_paren(body_text, open_p)
        if pc is None:
            continue
        call_inner, _ = pc
        top_args = _js_split_top_args(call_inner)
        if len(top_args) < 2:
            continue
        # Skip explicit `{ ..., shell: true }` (handled by CWE-78 `command_exec`)
        if len(top_args) >= 3 and re.search(r"\bshell\s*:\s*true\b", top_args[2]):
            continue
        bin_base = _normalize_cwe88_binary_name(top_args[0], mod_str_consts)
        if bin_base not in _CWE88_SENSITIVE_BINS:
            continue

        arr_arg = top_args[1].strip()
        if not arr_arg.startswith("[") and arr_arg in local_arrays:
            arr_arg = local_arrays[arr_arg]
        if not arr_arg.startswith("["):
            # Raw dynamic array variable `spawn('tar', userArgs)` without inline array literal
            vs_raw = _js_collect_vars(arr_arg)
            if vs_raw and not (vs_raw <= mod_const_arrays):
                ln = base_line + body_text[: m.start()].count("\n")
                sinks.append(
                    _Cwe88Sink(
                        line=ln,
                        binary=bin_base,
                        subcmd="",
                        unseparated_pos_vars=[vs_raw],
                        option_bag_vars=[vs_raw],
                    )
                )
            continue

        bc = _js_extract_bracket(arr_arg, 0)
        if bc is None:
            continue
        elts = _js_split_top_args(bc[0])
        lit_tokens: list[str | None] = []
        for e in elts:
            es = e.strip()
            if len(es) >= 2 and es[0] in {"'", '"'} and es[-1] == es[0]:
                lit_tokens.append(es[1:-1])
            elif es in mod_str_consts:
                lit_tokens.append(mod_str_consts[es])
            else:
                lit_tokens.append(None)

        if bin_base == "ssh" and "-G" in lit_tokens:
            continue
        subcmd = lit_tokens[0] if (lit_tokens and lit_tokens[0] is not None and not lit_tokens[0].startswith("-")) else ""
        if bin_base == "git" and subcmd and subcmd not in {"clone", "fetch", "pull", "push", "ls-remote", "archive", "remote"}:
            continue

        unsep: list[set[str]] = []
        opt_bags: list[set[str]] = []
        post_delim_pos: list[set[str]] = []
        all_dyn_pos: list[set[str]] = []
        all_dyn_exprs: list[tuple[str, set[str]]] = []
        seen_delim = False
        consume_safe = False
        consume_danger = False
        has_curl_proto_lock = False

        for idx_e, elt_raw in enumerate(elts):
            es = elt_raw.strip()
            lit_v = lit_tokens[idx_e]
            if lit_v == "--":
                seen_delim = True
                consume_safe = False
                consume_danger = False
                continue
            if idx_e == 0 and subcmd:
                continue

            if not seen_delim and lit_v is not None:
                if bin_base == "curl" and (lit_v == "--proto" or lit_v.startswith("--proto=")):
                    has_curl_proto_lock = True
                if consume_safe or consume_danger:
                    consume_safe = False
                    consume_danger = False
                    continue
                if lit_v in _CWE88_DANGEROUS_SINK_FLAGS.get(bin_base, ()):
                    consume_danger = True
                    continue
                if _is_cwe88_safe_value_flag(bin_base, lit_v):
                    consume_safe = True
                    continue
                continue

            if bin_base == "find" and lit_v is not None:
                if consume_safe or consume_danger:
                    consume_safe = False
                    consume_danger = False
                    continue
                if lit_v in _CWE88_DANGEROUS_SINK_FLAGS["find"]:
                    consume_danger = True
                    continue
                if _is_cwe88_safe_value_flag("find", lit_v):
                    consume_safe = True
                    continue
                continue

            if es.startswith("..."):
                consume_safe = False
                consume_danger = False
                sp_expr = es[3:].strip()
                if sp_expr in mod_const_arrays:
                    continue
                vs = _js_collect_vars(sp_expr) - mod_const_arrays
                if vs:
                    if not seen_delim or bin_base == "find":
                        unsep.append(vs)
                        opt_bags.append(vs)
                    else:
                        post_delim_pos.append(vs)
                    all_dyn_pos.append(vs)
                    all_dyn_exprs.append((es, vs))
                continue

            if _JS_CONST_LIT_RE.match(es):
                consume_safe = False
                consume_danger = False
                continue

            vs = _js_collect_vars(es) - mod_const_arrays
            if consume_danger:
                consume_danger = False
                if vs:
                    opt_bags.append(vs)
                continue
            if consume_safe:
                consume_safe = False
                continue

            d_pat = _CWE88_DANGEROUS_INLINE_FLAG_RE.get(bin_base)
            if not seen_delim and d_pat is not None and d_pat.search(es) and (("+" in es) or ("${" in es)):
                if vs:
                    opt_bags.append(vs)
                continue
            if _js_expr_is_anchored_path(es):
                continue
            if vs:
                if not seen_delim or bin_base == "find":
                    unsep.append(vs)
                else:
                    post_delim_pos.append(vs)
                all_dyn_pos.append(vs)
                all_dyn_exprs.append((es, vs))

        proto_vars: list[set[str]] = []
        if bin_base == "git" and subcmd in {"clone", "fetch", "pull", "push", "ls-remote"}:
            cand_pos = post_delim_pos if seen_delim else all_dyn_pos
            if cand_pos:
                proto_vars.append(cand_pos[0])
        elif bin_base == "curl" and not has_curl_proto_lock:
            cand_pos = post_delim_pos if seen_delim else all_dyn_pos
            if cand_pos:
                proto_vars.append(cand_pos[-1])
        elif bin_base == "scp":
            has_remote_tpl = any((":" in ex and ("${" in ex or "+" in ex)) for ex, _ in all_dyn_exprs)
            if has_remote_tpl:
                for ex, ex_vs in all_dyn_exprs:
                    if not (":" in ex and ("${" in ex or "+" in ex)) and not _js_expr_is_anchored_path(ex):
                        proto_vars.append(ex_vs)
            elif len(all_dyn_exprs) == 1 and all_dyn_exprs[0][0].startswith("..."):
                # Spread tuple/pair `['--', ...paths]` on `scp` -> verify `opt_proto` on `paths` (or caller local-path element)
                proto_vars.append(all_dyn_exprs[0][1])

        ln = base_line + body_text[: m.start()].count("\n")
        sinks.append(
            _Cwe88Sink(
                line=ln,
                binary=bin_base,
                subcmd=subcmd,
                unseparated_pos_vars=unsep,
                protocol_arg_vars=proto_vars,
                option_bag_vars=opt_bags,
            )
        )
    return sinks


def _js_coalesce_multiline_statements(body_text: str) -> list[tuple[int, str]]:
    """Coalesce multi-line parenthesized call/return/assignment statements without crossing `{`/`}` blocks."""
    raw_lines = body_text.splitlines()
    out: list[tuple[int, str]] = []
    i = 0
    n = len(raw_lines)
    while i < n:
        s = raw_lines[i].strip()
        if not s or s in {"{", "}"}:
            i += 1
            continue
        if s.startswith(("if ", "if(", "for ", "for(", "while ", "while(", "switch ", "try", "catch")) or s.endswith(("{", "}", ";")):
            out.append((i, s))
            i += 1
            continue
        # Count net `(` / `[` balance outside string literals
        stripped_q = re.sub(r"""'[^']*'|"[^"]*"|`(?:\\.|[^`\\])*`""", "", s)
        bal = stripped_q.count("(") - stripped_q.count(")") + stripped_q.count("[") - stripped_q.count("]")
        start_i = i
        acc = [s]
        while bal > 0 and (i + 1) < n and (i - start_i) < 12:
            nxt = raw_lines[i + 1].strip()
            if nxt.endswith("{") and not nxt.endswith("({"):
                break
            i += 1
            acc.append(nxt)
            sq2 = re.sub(r"""'[^']*'|"[^"]*"|`(?:\\.|[^`\\])*`""", "", nxt)
            bal += sq2.count("(") - sq2.count(")") + sq2.count("[") - sq2.count("]")
            if bal <= 0 and nxt.endswith(";"):
                break
        out.append((start_i, " ".join(acc)))
        i += 1
    return out


def _js_extract_path_atoms(
    cond: str,
    bool_aliases: dict[str, tuple[set[str], set[str]]] | None = None,
) -> tuple[set[str], set[str]]:
    bmap = bool_aliases or {}
    c = cond.strip()
    while c.startswith("(") and c.endswith(")"):
        pc = _js_extract_paren(c, 0)
        if pc is not None and pc[1] == len(c) - 1:
            c = pc[0].strip()
        else:
            break
    if c.startswith("!"):
        p, n = _js_extract_path_atoms(c[1:], bmap)
        return n, p
    if "&&" in c and "||" not in c:
        pos_all: set[str] = set()
        neg_all: set[str] = set()
        for part in c.split("&&"):
            p, n = _js_extract_path_atoms(part, bmap)
            pos_all |= p
            neg_all |= n
        return pos_all, neg_all
    if re.fullmatch(r"[A-Za-z_$][\w$]*", c):
        if c in bmap:
            return set(bmap[c][0]), set(bmap[c][1])
        return {f"truthy:{c}"}, set()
    m_eq = re.fullmatch(r"""([A-Za-z_$][\w$]*)\s*(===|==|!==|!=)\s*('[^']*'|"[^"]*"|-?\d+|true|false|null)""", c)
    if m_eq:
        v, op, raw_lit = m_eq.group(1), m_eq.group(2), m_eq.group(3)
        if raw_lit == "null":
            lit_norm = "None"
        elif raw_lit in {"true", "false"}:
            lit_norm = "True" if raw_lit == "true" else "False"
        elif raw_lit.startswith(('"', "'")):
            lit_norm = repr(raw_lit[1:-1])
        else:
            lit_norm = str(int(raw_lit))
        if op in {"===", "=="}:
            return {f"eq:{v}:{lit_norm}"}, set()
        return set(), {f"eq:{v}:{lit_norm}"}
    m_cmp = re.fullmatch(r"([A-Za-z_$][\w$]*)\s*(>=|<=|>|<)\s*(-?\d+)", c)
    if m_cmp:
        v, op, iv = m_cmp.group(1), m_cmp.group(2), int(m_cmp.group(3))
        if op == ">=":
            return {f"ge:{v}:{iv}"}, set()
        if op == "<":
            return set(), {f"ge:{v}:{iv}"}
        if op == "<=":
            return {f"le:{v}:{iv}"}, set()
        if op == ">":
            return set(), {f"le:{v}:{iv}"}
    return set(), set()


def _js_text_has_any_sink(text: str) -> bool:
    return bool(
        re.search(
            r"\b(?:exec|execSync|spawn|spawnSync|execFile|execFileSync|eval|Function|readFile|readFileSync|writeFile|writeFileSync|unlink|unlinkSync|sendFile|loadURL|executeJavaScript|query)\s*\(",
            text,
        )
        or _JS_TWO_LEVEL_WRITE_CHECK_RE.search(text)
    )


_JS_TWO_LEVEL_WRITE_CHECK_RE = re.compile(
    r"\b[A-Za-z_$][\w$]*\s*\[\s*[A-Za-z_$][\w$]*\s*\]\s*\[\s*[A-Za-z_$][\w$]*\s*\]\s*(?<![=!<>])=(?!=)"
)


def _js_lower_body_statements(
    body_text: str,
    base_line: int,
    *,
    file_has_proto_keys: bool = False,
) -> tuple[list[_Stmt], dict[str, str], bool]:
    stmts: list[_Stmt] = []
    local_types: dict[str, str] = {}
    alias_origins: dict[str, set[str]] = {}
    pos_atoms: set[str] = set()
    neg_atoms: set[str] = set()
    bool_aliases: dict[str, tuple[set[str], set[str]]] = {}
    pruned_dead_sink = False
    skip_until_rel_idx = -1
    raw_lines = body_text.splitlines()

    def _js_invalidate_var(vname: str) -> None:
        nonlocal pos_atoms, neg_atoms
        pos_atoms = _purge_atoms_for_var(pos_atoms, vname)
        neg_atoms = _purge_atoms_for_var(neg_atoms, vname)
        bool_aliases.pop(vname, None)
        for bk in list(bool_aliases.keys()):
            bp, bn = bool_aliases[bk]
            if any(_atom_mentions_var(a, vname) for a in (bp | bn)):
                bool_aliases.pop(bk, None)

    for rel_idx, line in _js_coalesce_multiline_statements(body_text):
        if rel_idx <= skip_until_rel_idx:
            continue
        ln = base_line + rel_idx

        # 1. Early-exit or loop-skip (`return` / `throw` / `continue` / `break`) or positive `if (...)` guard
        if line.startswith("if ") or line.startswith("if("):
            open_p = line.find("(")
            pc = _js_extract_paren(line, open_p)
            if pc is not None:
                cond, close_p = pc
                tail = line[close_p + 1 :].strip()
                is_early_exit = bool(re.search(r"\b(?:return|throw|continue|break)\b", tail))
                if not is_early_exit and tail.startswith("{"):
                    lines_slice = body_text.splitlines()[rel_idx : rel_idx + 4]
                    joined_blk = " ".join(s.strip() for s in lines_slice)
                    if re.search(r"\{\s*(?:res\.status\([^)]*\)\.[^;]+;\s*)?(?:return|throw|continue|break)\b", joined_blk):
                        is_early_exit = True

                gv: set[str] = set()
                dm: set[str] = set()
                gcalls: list[tuple[_IrCall, bool]] = []

                def _exp_orig(vs: set[str]) -> set[str]:
                    r = set(vs)
                    for v in list(vs):
                        r |= alias_origins.get(v, set())
                    return r

                req_p, req_n = _js_extract_path_atoms(cond, bool_aliases)
                then_dead = _atoms_conflict(pos_atoms | req_p, neg_atoms | req_n)
                if then_dead:
                    if tail.startswith("{"):
                        sub_txt = "\n".join(raw_lines[rel_idx:])
                        b_open = sub_txt.find("{")
                        b_close = find_matching_brace_c_style(sub_txt, b_open) if b_open != -1 else -1
                        if b_close != -1:
                            dead_blk = sub_txt[b_open + 1 : b_close]
                            if _js_text_has_any_sink(dead_blk):
                                pruned_dead_sink = True
                            skip_until_rel_idx = rel_idx + sub_txt[:b_close].count("\n")
                            continue
                    else:
                        if _js_text_has_any_sink(tail):
                            pruned_dead_sink = True
                        continue

                if is_early_exit:
                    pos_atoms |= set(req_n)
                    neg_atoms |= set(req_p)
                    for a_eq in req_n:
                        parts_eq = a_eq.split(":", 2)
                        if len(parts_eq) == 3 and parts_eq[0] in {"eq", "in"} and parts_eq[2] != "None":
                            stmts.append(_AssignStmt(target=parts_eq[1], line=ln, is_const=True))
                    m_dash = re.search(r"\b([A-Za-z_$][\w$]*)\.startsWith\s*\(\s*['\"]-['\"]\s*\)", cond)
                    if m_dash and not cond.strip().startswith("!"):
                        gv |= _exp_orig({m_dash.group(1)})
                        dm |= {"opt_nodash", "opt_flags"}
                    m_colon = re.search(r"\b([A-Za-z_$][\w$]*)\.(?:includes|indexOf)\s*\(\s*['\"]:['\"]\s*\)", cond)
                    if m_colon and ("!==" in cond or ">=" in cond or not cond.strip().startswith("!")):
                        gv |= _exp_orig({m_colon.group(1)})
                        dm.add("opt_proto")
                    m_sw = re.search(r"!\s*([A-Za-z_$][\w$]*)\.startsWith\s*\(([^)]*)\)", cond)
                    if m_sw:
                        gv |= _exp_orig({m_sw.group(1)})
                        sw_arg = m_sw.group(2)
                        if "http://" in sw_arg or "https://" in sw_arg:
                            dm |= {"host", "opt_proto", "opt_nodash"}
                        elif "'/'" in sw_arg or '"/"' in sw_arg or "'./'" in sw_arg or '"./"' in sw_arg:
                            dm |= {"path", "opt_nodash", "opt_path_anchored"}
                        else:
                            dm.add("path")
                    m_inc = re.search(r"!\s*([^()]+)\.(?:includes|has|test)\s*\(\s*([A-Za-z_$][\w$]*)", cond)
                    if m_inc:
                        pat_lhs, v_tested = m_inc.group(1), m_inc.group(2)
                        gv |= _exp_orig({v_tested})
                        dm |= {"escape", "path", "host"}
                        if re.search(r"\^\[[A-Za-z0-9_.@:/]+", pat_lhs) or not pat_lhs.strip().startswith("/"):
                            dm.add("opt_nodash")
                        if "https?" in pat_lhs:
                            dm |= {"opt_proto", "opt_nodash"}
                    m_ty = re.search(r"typeof\s+([A-Za-z_$][\w$]*)\s*!==?\s*['\"]number['\"]", cond)
                    if m_ty:
                        gv |= _exp_orig({m_ty.group(1)})
                        dm |= {"escape", "path", "host"}
                    m_host = re.search(r"([A-Za-z_$][\w$]*)\.(?:hostname|host|origin)\s*!==?\s*['\"]", cond)
                    if m_host:
                        gv |= _exp_orig({m_host.group(1)})
                        dm.add("host")
                    if re.search(r"['\"]__proto__['\"]", cond) and re.search(r"['\"]constructor['\"]", cond):
                        gv |= _exp_orig(_js_collect_vars(cond))
                        dm.add("proto")
                    # `if (!helperPred(x)) return/throw/continue;`
                    if cond.strip().startswith("!"):
                        cs = _js_extract_calls(cond.strip()[1:], ln)
                        if cs:
                            gcalls.append((cs[0], True))
                else:
                    m_sw_p = re.search(r"\b([A-Za-z_$][\w$]*)\.startsWith\s*\(", cond)
                    if m_sw_p and not cond.strip().startswith("!"):
                        gv |= _exp_orig({m_sw_p.group(1)})
                        dm.add("path")
                    if not cond.strip().startswith("!"):
                        cs = _js_extract_calls(cond, ln)
                        if cs:
                            gcalls.append((cs[0], True))

                if gv or dm or gcalls:
                    stmts.append(_GuardStmt(line=ln, guarded_vars=gv, guards=dm, guard_calls=gcalls))
                if re.search(r"\bthrow\b", tail):
                    stmts.append(_RaiseStmt(line=ln))
                continue

        if line.startswith("throw ") or line.startswith("throw new "):
            stmts.append(_RaiseStmt(line=ln))
            continue

        # 2. Sinks check on line (Command, SQL, FS Path, Electron loadURL)
        for call in _js_extract_calls(line, ln):
            bare = call.bare_name
            raw_c = call.raw_callee
            m_pos = line.find(raw_c)
            open_idx = line.find("(", m_pos + len(raw_c)) if m_pos != -1 else -1
            pc_arg = _js_extract_paren(line, open_idx) if open_idx != -1 else None
            raw_args = _js_split_top_args(pc_arg[0]) if pc_arg else []
            a0_str = raw_args[0] if raw_args else ""

            if bare in {"exec", "execSync"} and raw_c not in {"RegExp.exec"} and not (call.receiver and "regex" in call.receiver.lower()):
                if not re.search(r"/[^/]+/[gimsuy]*\.exec\s*\(", line):
                    ig, _ = _js_inline_guards(a0_str, file_has_proto_keys=file_has_proto_keys)
                    stmts.append(
                        _SinkStmt(
                            line=ln,
                            sink_kind="command_exec",
                            sink_signal="command_exec",
                            required_guard="escape",
                            arg_vars=call.arg_vars[0] if call.arg_vars else set(),
                            inline_calls=_js_extract_calls(a0_str, ln),
                            inline_guards=ig,
                            is_const_arg=bool(_JS_CONST_LIT_RE.match(a0_str)),
                            detail=f"{raw_c}(...)",
                        )
                    )
            elif bare in {"spawn", "spawnSync"} and "shell" in line and "true" in line:
                ig, _ = _js_inline_guards(a0_str, file_has_proto_keys=file_has_proto_keys)
                stmts.append(
                    _SinkStmt(
                        line=ln,
                        sink_kind="command_exec",
                        sink_signal="command_exec",
                        required_guard="escape",
                        arg_vars=call.arg_vars[0] if call.arg_vars else set(),
                        inline_calls=_js_extract_calls(a0_str, ln),
                        inline_guards=ig,
                        is_const_arg=bool(_JS_CONST_LIT_RE.match(a0_str)),
                        detail=f"{raw_c}(..., shell:true)",
                    )
                )
            elif raw_c in {"eval", "Function", "vm.runInNewContext", "vm.runInThisContext"}:
                ig, _ = _js_inline_guards(a0_str, file_has_proto_keys=file_has_proto_keys)
                stmts.append(
                    _SinkStmt(
                        line=ln,
                        sink_kind="command_exec",
                        sink_signal="command_exec",
                        required_guard="escape",
                        arg_vars=call.arg_vars[0] if call.arg_vars else set(),
                        inline_calls=_js_extract_calls(a0_str, ln),
                        inline_guards=ig,
                        is_const_arg=bool(_JS_CONST_LIT_RE.match(a0_str)),
                        detail=f"{raw_c}(...)",
                    )
                )
            elif bare in {"readFile", "readFileSync", "writeFile", "writeFileSync", "unlink", "unlinkSync", "sendFile", "createReadStream"}:
                ig, _ = _js_inline_guards(a0_str, file_has_proto_keys=file_has_proto_keys)
                stmts.append(
                    _SinkStmt(
                        line=ln,
                        sink_kind="path_file_io",
                        sink_signal="path_file_zip",
                        required_guard="path",
                        arg_vars=call.arg_vars[0] if call.arg_vars else set(),
                        inline_calls=_js_extract_calls(a0_str, ln),
                        inline_guards=ig,
                        is_const_arg=bool(_JS_CONST_LIT_RE.match(a0_str)),
                        detail=f"{raw_c}(...)",
                    )
                )
            elif bare == "query" and call.receiver and not _JS_CONST_LIT_RE.match(a0_str):
                ig, _ = _js_inline_guards(a0_str, file_has_proto_keys=file_has_proto_keys)
                is_inline_cat = ("+" in a0_str) or ("${" in a0_str)
                stmts.append(
                    _SinkStmt(
                        line=ln,
                        sink_kind="sql_raw",
                        sink_signal="sql_query",
                        required_guard="escape",
                        arg_vars=call.arg_vars[0] if call.arg_vars else set(),
                        inline_calls=_js_extract_calls(a0_str, ln),
                        inline_guards=ig,
                        is_const_arg=False,
                        requires_concat_for_sql=not is_inline_cat,
                        detail=f"{raw_c}(dynamic_sql)",
                    )
                )
            elif bare in {"loadURL", "executeJavaScript"}:
                ig, _ = _js_inline_guards(a0_str, file_has_proto_keys=file_has_proto_keys)
                stmts.append(
                    _SinkStmt(
                        line=ln,
                        sink_kind="web_view_load",
                        sink_signal="electron_ipc",
                        required_guard="host" if bare == "loadURL" else "escape",
                        arg_vars=call.arg_vars[0] if call.arg_vars else set(),
                        inline_calls=_js_extract_calls(a0_str, ln),
                        inline_guards=ig,
                        is_const_arg=bool(_JS_CONST_LIT_RE.match(a0_str)),
                        detail=f"{raw_c}(...)",
                    )
                )

        # 3. Return statement
        if line.startswith("return ") or line == "return;":
            rhs = line[len("return") :].rstrip(";").strip()
            ig, _ = _js_inline_guards(rhs, file_has_proto_keys=file_has_proto_keys)
            if re.search(r"\.startsWith\s*\(", rhs):
                ig.add("path")
            elif re.search(r"\.(?:includes|has|test)\s*\(", rhs):
                ig |= {"escape", "path", "host"}
                if file_has_proto_keys:
                    ig.add("proto")
            elif re.search(r"\.(?:hostname|origin)\s*===", rhs):
                ig.add("host")
            stmts.append(
                _ReturnStmt(
                    line=ln,
                    ret_vars=_js_collect_vars(rhs),
                    ret_calls=_js_extract_calls(rhs, ln),
                    ret_guards=ig,
                    is_const=bool(not rhs or _JS_CONST_LIT_RE.match(rhs)),
                )
            )
            continue

        # 4. Destructuring assignment `const { a, b } = rhs;`
        m_destr = re.match(r"^(?:const|let|var)\s*\{\s*([^}]+)\s*\}\s*=\s*(.+?);?$", line)
        if m_destr:
            raw_fields, rhs = m_destr.group(1), m_destr.group(2).strip()
            src_t = bool(re.search(r"\b(?:req|request)\.(?:query|body|params|headers)|process\.argv|location\.search", rhs))
            evars = _js_collect_vars(rhs)
            for fpart in raw_fields.split(","):
                f_clean = fpart.split("=", 1)[0].strip()
                tgt = f_clean.split(":", 1)[-1].strip()
                if re.fullmatch(r"[A-Za-z_$][\w$]*", tgt):
                    _js_invalidate_var(tgt)
                    stmts.append(
                        _AssignStmt(
                            target=tgt,
                            line=ln,
                            is_const=False,
                            source_taint=src_t,
                            expr_vars=evars,
                            calls=_js_extract_calls(rhs, ln),
                        )
                    )
            continue

        # 5. Standard assignment `(const|let|var)? target = rhs;`
        m_asgn = re.match(r"^(?:(?:const|let|var)\s+)?([A-Za-z_$][\w$]*)\s*=\s*(?!=)(.+?);?$", line)
        if m_asgn:
            tgt, rhs = m_asgn.group(1), m_asgn.group(2).strip()
            m_new = re.match(r"^new\s+([A-Z][\w$]*)\s*\(", rhs)
            if m_new:
                local_types[tgt] = m_new.group(1)
            is_c = bool(_JS_CONST_LIT_RE.match(rhs))
            src_t = bool(
                re.search(
                    r"\b(?:req|request)\.(?:query|body|params|headers|cookies)|"
                    r"\b(?:event|ev)\.data\b|\bprocess\.argv\b|\bURLSearchParams\b",
                    rhs,
                )
            )
            dyn_cat = ("+" in rhs and not is_c) or ("${" in rhs)
            ig, origs = _js_inline_guards(rhs, file_has_proto_keys=file_has_proto_keys)
            evars = _js_collect_vars(rhs)
            p_rhs_atoms, n_rhs_atoms = _js_extract_path_atoms(rhs, bool_aliases)
            _js_invalidate_var(tgt)
            if (p_rhs_atoms or n_rhs_atoms) and not re.fullmatch(r"[A-Za-z_$][\w$]*", rhs):
                bool_aliases[tgt] = (p_rhs_atoms, n_rhs_atoms)
            if origs:
                alias_origins[tgt] = set(origs)
            elif len(evars) == 1 and not is_c:
                alias_origins[tgt] = set(evars)
            stmts.append(
                _AssignStmt(
                    target=tgt,
                    line=ln,
                    is_const=is_c,
                    source_taint=src_t,
                    is_dynamic_concat=dyn_cat,
                    expr_vars=evars,
                    calls=_js_extract_calls(rhs, ln),
                    sanitized_guards=ig,
                    alias_origin_vars=origs,
                )
            )
            continue

        # 6. Standalone call statement (`assertSafePath(base, p);`)
        cs_line = _js_extract_calls(line, ln)
        for c in cs_line:
            stmts.append(_CallStmt(line=ln, call=c))

    return stmts, local_types, pruned_dead_sink


def _lower_js_ts_file(
    file_path: Path,
    rel_path: str,
    class_bases: dict[str, list[str]],
) -> list[_IrFunc]:
    if is_js_bundle_file(file_path):
        return []
    try:
        if file_path.stat().st_size > 400_000:
            return []
        raw_text = file_path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return []
    if not raw_text.strip():
        return []

    cleaned = _JS_BLOCK_COMMENT_RE.sub(lambda m: "\n" * m.group(0).count("\n"), raw_text)
    cleaned = _JS_LINE_COMMENT_RE.sub("", cleaned)

    lang = "ts" if file_path.suffix.lower() in {".ts", ".tsx"} else "js"
    mod_key = _js_module_key_from_rel(rel_path)
    mod_stem = Path(rel_path).stem
    file_has_proto_keys = bool(
        re.search(r"getOwnPropertyNames\s*\(\s*Object\.prototype\s*\)|Object\.prototype\b", cleaned)
    )
    file_has_explicit_exports = bool(
        re.search(
            r"\b(?:export\s+(?:default|function|async|class|const|let|var|\{)|module\.exports\b|exports\.[A-Za-z_$])",
            cleaned,
        )
    )

    # 1. Imports (ESM + CommonJS)
    imports_map: dict[str, tuple[str, str]] = {}
    for m in _JS_ESM_IMPORT_RE.finditer(cleaned):
        named_s, def_s, ns_s, spec = m.group(1), m.group(2), m.group(3), m.group(4)
        tmod = _resolve_js_import_key(rel_path, spec)
        if named_s:
            for part in named_s.split(","):
                p = part.strip()
                if not p:
                    continue
                if " as " in p:
                    orig, alias = [x.strip() for x in p.split(" as ", 1)]
                else:
                    orig = alias = p
                imports_map[alias] = (tmod, orig)
        elif def_s:
            imports_map[def_s] = (tmod, "*")
        elif ns_s:
            imports_map[ns_s] = (tmod, "*")

    for m in _JS_CJS_REQUIRE_RE.finditer(cleaned):
        named_s, mod_var, spec = m.group(1), m.group(2), m.group(3)
        tmod = _resolve_js_import_key(rel_path, spec)
        if named_s:
            for part in named_s.split(","):
                p = part.strip()
                if not p:
                    continue
                if ":" in p:
                    orig, alias = [x.strip() for x in p.split(":", 1)]
                else:
                    orig = alias = p
                imports_map[alias] = (tmod, orig)
        elif mod_var:
            imports_map[mod_var] = (tmod, "*")

    route_ref_handlers: set[str] = {
        (m.group(1) or m.group(2)) for m in _JS_ROUTE_REF_RE.finditer(cleaned) if (m.group(1) or m.group(2))
    }

    # Collect module-level constant strings/binaries & constant flag arrays (`const STRICT_HOST_KEY_CHECKING = ['-o', ...]`)
    mod_str_consts: dict[str, str] = {}
    mod_const_arrays: set[str] = set()
    for m_mc in re.finditer(
        r"\b(?:export\s+)?const\s+([A-Za-z_$][\w$]*)\s*=\s*(?:'([^']*)'|\"([^\"]*)\"|resolveExecutable\s*\(\s*['\"]([^'\"]+)['\"]\s*\))",
        cleaned,
    ):
        val_s = m_mc.group(2) or m_mc.group(3) or m_mc.group(4) or ""
        if val_s:
            mod_str_consts[m_mc.group(1)] = val_s
    for m_ma in re.finditer(r"\b(?:export\s+)?const\s+([A-Za-z_$][\w$]*)\s*=\s*\[([^\]]{0,240})\]", cleaned):
        arr_items = _js_split_top_args(m_ma.group(2))
        if arr_items and all(_JS_CONST_LIT_RE.match(x) for x in arr_items):
            mod_const_arrays.add(m_ma.group(1))

    def _augment_js_cwe88_validators(body_slice: str, s_ln: int, params: list[str], stmts: list[_Stmt]) -> None:
        if not params:
            return
        has_throw = any(isinstance(s, _RaiseStmt) for s in stmts) or ("throw " in body_slice)
        has_ret_false = bool(re.search(r"\breturn\s+false\b", body_slice))
        if not (has_throw or has_ret_false):
            return
        if has_throw and not any(isinstance(s, _RaiseStmt) for s in stmts):
            stmts.append(_RaiseStmt(line=s_ln))
        # 1. Local-path colon-before-separator validator (`indexOf(':')` + separator check + throw, e.g. `_assertLocalPath`)
        if re.search(r"indexOf\s*\(\s*['\"]:['\"]\s*\)|includes\s*\(\s*['\"]:['\"]\s*\)", body_slice):
            stmts.insert(0, _GuardStmt(line=s_ln, guarded_vars={params[0]}, guards={"opt_proto"}))
        # 2. Protocol validator (`https?://` or `::` / `protocol`)
        if re.search(r"\^https?:\\/\\/|protocol\s*!==?\s*['\"]https?:", body_slice, re.IGNORECASE):
            stmts.insert(0, _GuardStmt(line=s_ln, guarded_vars={params[0]}, guards={"opt_proto", "opt_nodash", "host"}))
        elif re.search(r"ext::|::", body_slice) and re.search(r"\.(?:test|match)\s*\(", body_slice):
            stmts.insert(0, _GuardStmt(line=s_ln, guarded_vars={params[0]}, guards={"opt_proto"}))
        # 3. Host / identifier whitelist disallowing leading `-` (`/^[A-Za-z0-9_.@:]/.test(p)`)
        if re.search(r"/\^\[[A-Za-z0-9_.@:/]+\]", body_slice) and re.search(r"\.test\s*\(", body_slice):
            stmts.insert(0, _GuardStmt(line=s_ln, guarded_vars={params[0]}, guards={"opt_nodash"}))
        # 4. Binary-specific complete option-bag validator (`opt_flags:<bin>`)
        inf_g = _infer_nameless_cwe88_option_validator_guards(body_slice)
        if inf_g:
            if "opt_nodash" in inf_g and re.search(r"\b(?:for\s*\(|\.every\s*\(|\.some\s*\(|\.forEach\s*\()", body_slice):
                inf_g = set(inf_g) | {"opt_flags"}
            stmts.insert(0, _GuardStmt(line=s_ln, guarded_vars={params[0]}, guards=inf_g))

    funcs: list[_IrFunc] = []
    seen_spans: set[tuple[int, int]] = set()

    # 2. Class methods
    class_spans: list[tuple[int, int]] = []
    for cm in _JS_CLASS_HDR_RE.finditer(cleaned):
        cname, parent = cm.group(1), cm.group(2)
        if parent:
            class_bases[cname] = [parent]
        open_c = cm.end() - 1
        close_c = find_matching_brace_c_style(cleaned, open_c)
        if close_c == -1:
            continue
        class_spans.append((open_c, close_c))
        cls_hdr = cleaned[cm.start() : open_c]
        cls_is_exp = (not cname.startswith("_")) and (
            (not file_has_explicit_exports)
            or ("export " in cls_hdr)
            or bool(re.search(rf"\b{re.escape(cname)}\b", cleaned[close_c:]))
        )
        c_body = cleaned[open_c + 1 : close_c]
        c_base_offset = open_c + 1
        for mm in _JS_CLASS_METH_RE.finditer(c_body):
            mname = mm.group(1)
            if mname in _JS_KEYWORDS_SKIP:
                continue
            abs_open = c_base_offset + mm.end() - 1
            abs_close = find_matching_brace_c_style(cleaned, abs_open)
            if abs_close == -1:
                continue
            s_ln = offset_to_line(cleaned, c_base_offset + mm.start())
            e_ln = offset_to_line(cleaned, abs_close)
            if (s_ln, e_ln) in seen_spans:
                continue
            seen_spans.add((s_ln, e_ln))
            params = _js_clean_param_names(mm.group(2))
            m_body_slice = cleaned[abs_open + 1 : abs_close]
            m_base_ln = offset_to_line(cleaned, abs_open)
            stmts, ltypes, js_pruned_m = _js_lower_body_statements(
                m_body_slice,
                m_base_ln,
                file_has_proto_keys=file_has_proto_keys,
            )
            _augment_js_cwe88_validators(m_body_slice, s_ln, params, stmts)
            js_c88 = [] if js_pruned_m and not any(isinstance(s, _SinkStmt) for s in stmts) else _js_extract_cwe88_sinks(
                m_body_slice,
                m_base_ln,
                mod_str_consts=mod_str_consts,
                mod_const_arrays=mod_const_arrays,
            )
            has_live_m_sink = bool(js_c88) or any(isinstance(s, _SinkStmt) for s in stmts)
            funcs.append(
                _IrFunc(
                    func_id=f"{lang}:{rel_path}:{cname}:{mname}:{s_ln}",
                    language=lang,
                    rel_path=rel_path,
                    module_key=mod_key,
                    class_name=cname,
                    method_name=mname,
                    symbol=f"{cname}.{mname}",
                    start_line=s_ln,
                    end_line=e_ln,
                    params=params,
                    is_method=True,
                    is_entry=False,
                    is_exported=cls_is_exp and not mname.startswith("_"),
                    imports_map=dict(imports_map),
                    local_var_types=ltypes,
                    stmts=stmts,
                    cwe88_sinks=js_c88,
                    infeasible_sink_pruned=(js_pruned_m and not has_live_m_sink),
                )
            )

    # 3. Top-level named functions, CommonJS default `module.exports = function(...)`, & block arrow functions
    for fm in _JS_FN_HEADER_RE.finditer(cleaned):
        if any(cs <= fm.start() <= ce for cs, ce in class_spans):
            continue
        if fm.group(10):
            fname = fm.group(11) or "exports"
            pstr = fm.group(12) or ""
        elif fm.group(13):
            fname = "exports"
            pstr = fm.group(14) or ""
        else:
            fname = fm.group(1) or fm.group(3) or fm.group(6) or fm.group(8) or ""
            pstr = fm.group(2) or fm.group(4) or fm.group(5) or fm.group(7) or fm.group(9) or ""
        if not fname or fname in _JS_KEYWORDS_SKIP:
            continue
        open_b = fm.end() - 1
        close_b = find_matching_brace_c_style(cleaned, open_b)
        if close_b == -1:
            continue
        s_ln = offset_to_line(cleaned, fm.start())
        e_ln = offset_to_line(cleaned, close_b)
        if (s_ln, e_ln) in seen_spans:
            continue
        seen_spans.add((s_ln, e_ln))
        params = _js_clean_param_names(pstr)
        is_route = fname in route_ref_handlers or (len(params) >= 2 and params[0] in {"req", "request"} and params[1] in {"res", "reply"})
        tainted_p = {0} if (is_route and params) else set()
        body_slice = cleaned[open_b + 1 : close_b]
        fn_base_ln = offset_to_line(cleaned, open_b)
        stmts, ltypes, js_pruned_top = _js_lower_body_statements(
            body_slice,
            fn_base_ln,
            file_has_proto_keys=file_has_proto_keys,
        )
        _augment_js_cwe88_validators(body_slice, s_ln, params, stmts)
        js_c88_top = [] if js_pruned_top and not any(isinstance(s, _SinkStmt) for s in stmts) else _js_extract_cwe88_sinks(
            body_slice,
            fn_base_ln,
            mod_str_consts=mod_str_consts,
            mod_const_arrays=mod_const_arrays,
        )
        has_live_top_sink = bool(js_c88_top) or any(isinstance(s, _SinkStmt) for s in stmts)
        hdr_line = cleaned[fm.start() : open_b]
        is_exp = (
            is_route
            or (not file_has_explicit_exports)
            or ("export " in hdr_line)
            or ("exports" in hdr_line)
            or bool(re.search(rf"\b{re.escape(fname)}\b", cleaned[close_b:]))
        )
        has_task_spread = bool(
            re.search(
                r"\[\s*['\"](?:clone|fetch|pull|push|ls-remote)['\"]\s*,\s*\.\.\.|"
                r"\[\s*['\"]remote['\"]\s*,\s*['\"](?:add|set-url)['\"]\s*,\s*\.\.\.|"
                r"\[\s*\.\.\.[A-Za-z_$][\w$]*\s*\][\s\S]{0,180}?\.unshift\s*\(\s*['\"](?:clone|fetch|pull|push|ls-remote)['\"]\s*\)",
                body_slice,
            )
        )
        funcs.append(
            _IrFunc(
                func_id=f"{lang}:{rel_path}:{mod_stem}:{fname}:{s_ln}",
                language=lang,
                rel_path=rel_path,
                module_key=mod_key,
                class_name=mod_stem,
                method_name=fname,
                symbol=f"{mod_stem}.{fname}",
                start_line=s_ln,
                end_line=e_ln,
                params=params,
                is_entry=is_route,
                is_exported=is_exp and not fname.startswith("_"),
                tainted_entry_params=tainted_p,
                imports_map=dict(imports_map),
                local_var_types=ltypes,
                stmts=stmts,
                cwe88_sinks=js_c88_top,
                has_js_git_task_spread=has_task_spread,
                infeasible_sink_pruned=(js_pruned_top and not has_live_top_sink),
            )
        )

    # 4. Single-expression arrow helpers: `const clean = (x) => shellEscape(x);`
    for am in _JS_ONE_LINE_ARROW_RE.finditer(cleaned):
        fname = am.group(1)
        pstr = am.group(2) or am.group(3) or ""
        expr = am.group(4).strip()
        s_ln = offset_to_line(cleaned, am.start())
        if any(s <= s_ln <= e for s, e in seen_spans):
            continue
        seen_spans.add((s_ln, s_ln))
        params = _js_clean_param_names(pstr)
        stmts, ltypes, _ = _js_lower_body_statements(
            f"return {expr};",
            s_ln,
            file_has_proto_keys=file_has_proto_keys,
        )
        funcs.append(
            _IrFunc(
                func_id=f"{lang}:{rel_path}:{mod_stem}:{fname}:{s_ln}",
                language=lang,
                rel_path=rel_path,
                module_key=mod_key,
                class_name=mod_stem,
                method_name=fname,
                symbol=f"{mod_stem}.{fname}",
                start_line=s_ln,
                end_line=s_ln,
                params=params,
                is_entry=False,
                is_exported=not fname.startswith("_"),
                imports_map=dict(imports_map),
                local_var_types=ltypes,
                stmts=stmts,
            )
        )

    # 5. Inline anonymous route & Electron IPC handlers: `app.post('/run', (req, res) => { ... })`
    for rm in _JS_ROUTE_INLINE_RE.finditer(cleaned):
        open_b = rm.end() - 1
        close_b = find_matching_brace_c_style(cleaned, open_b)
        if close_b == -1:
            continue
        s_ln = offset_to_line(cleaned, rm.start())
        e_ln = offset_to_line(cleaned, close_b)
        if (s_ln, e_ln) in seen_spans:
            continue
        seen_spans.add((s_ln, e_ln))
        if rm.group(1):
            verb, route_path, pstr = rm.group(1).upper(), rm.group(2), rm.group(3)
            clean_r = re.sub(r"[^A-Za-z0-9_]+", "_", route_path).strip("_") or "root"
            mname = f"{verb}_{clean_r}"
            params = _js_clean_param_names(pstr)
            tainted_p = {0} if params else set()
        else:
            ipc_kind, chan, pstr = rm.group(4), rm.group(5), rm.group(6)
            clean_c = re.sub(r"[^A-Za-z0-9_]+", "_", chan).strip("_") or "channel"
            mname = f"ipc_{ipc_kind}_{clean_c}"
            params = _js_clean_param_names(pstr)
            tainted_p = set(range(1, len(params))) if len(params) >= 2 else ({0} if params else set())

        stmts, ltypes, _ = _js_lower_body_statements(
            cleaned[open_b + 1 : close_b],
            offset_to_line(cleaned, open_b),
            file_has_proto_keys=file_has_proto_keys,
        )
        funcs.append(
            _IrFunc(
                func_id=f"{lang}:{rel_path}:{mod_stem}:{mname}:{s_ln}",
                language=lang,
                rel_path=rel_path,
                module_key=mod_key,
                class_name=mod_stem,
                method_name=mname,
                symbol=f"{mod_stem}.{mname}",
                start_line=s_ln,
                end_line=e_ln,
                params=params,
                is_entry=True,
                is_exported=True,
                tainted_entry_params=tainted_p,
                imports_map=dict(imports_map),
                local_var_types=ltypes,
                stmts=stmts,
            )
        )

    return funcs


# ---------------------------------------------------------------------------
# 3. Call-Graph Linking & Tarjan SCC Multi-Hop Fixed-Point Summary Solver
# ---------------------------------------------------------------------------

class _CallResolver:
    def __init__(self, funcs: list[_IrFunc], class_bases: dict[str, list[str]]) -> None:
        self.by_id: dict[str, _IrFunc] = {f.func_id: f for f in funcs}
        self.by_mod_and_name: dict[tuple[str, str], list[_IrFunc]] = {}
        self.by_mod_and_class_init: dict[tuple[str, str], list[_IrFunc]] = {}
        self.by_file_and_name: dict[tuple[str, str], list[_IrFunc]] = {}
        self.by_class_and_name: dict[tuple[str, str], list[_IrFunc]] = {}
        self.by_class_init: dict[str, list[_IrFunc]] = {}
        self.by_bare_name: dict[str, list[_IrFunc]] = {}
        self.class_bases = class_bases

        self.subclasses: dict[str, set[str]] = {}
        for sub_c, bases in class_bases.items():
            for b in bases:
                self.subclasses.setdefault(b, set()).add(sub_c)

        for f in funcs:
            self.by_mod_and_name.setdefault((f.module_key, f.method_name), []).append(f)
            self.by_file_and_name.setdefault((f.rel_path, f.method_name), []).append(f)
            self.by_class_and_name.setdefault((f.class_name, f.method_name), []).append(f)
            self.by_bare_name.setdefault(f.method_name, []).append(f)
            if f.method_name in {"__init__", "constructor"}:
                self.by_mod_and_class_init.setdefault((f.module_key, f.class_name), []).append(f)
                self.by_class_init.setdefault(f.class_name, []).append(f)

    def _match_mod_key(self, tmod: str, candidate_mod: str) -> bool:
        if tmod == candidate_mod:
            return True
        # Handle package-root difference (`scrapyd.sqlite` vs `sqlite` when scanning `scrapyd/` directly)
        return tmod.endswith("." + candidate_mod) or candidate_mod.endswith("." + tmod)

    def resolve(self, caller: _IrFunc, call: _IrCall) -> list[_IrFunc]:
        bare = call.bare_name
        recv = call.receiver

        # 1. Direct imported function, class constructor, or CommonJS/ESM default export
        if not recv and bare in caller.imports_map:
            tmod, tsym = caller.imports_map[bare]
            target_name = bare if tsym == "*" else tsym
            hits = self.by_mod_and_name.get((tmod, target_name)) or self.by_mod_and_class_init.get((tmod, target_name))
            if not hits and tsym == "*":
                hits = self.by_mod_and_name.get((tmod, "exports")) or self.by_mod_and_name.get((tmod, "default"))
            if not hits and "." in tmod:
                short_mod = tmod.split(".", 1)[1]
                hits = (
                    self.by_mod_and_name.get((short_mod, target_name))
                    or self.by_mod_and_class_init.get((short_mod, target_name))
                )
            if hits:
                return [h for h in hits if h.language == caller.language]

        # 2. Imported module alias (`import pkg.sec as sec; sec.clean_cmd(...)` or `mod.ClassName(...)`)
        if recv and recv in caller.imports_map:
            tmod, tsym = caller.imports_map[recv]
            if tsym == "*":
                hits = self.by_mod_and_name.get((tmod, bare)) or self.by_mod_and_class_init.get((tmod, bare))
                if not hits and "." in tmod:
                    short_mod = tmod.split(".", 1)[1]
                    hits = self.by_mod_and_name.get((short_mod, bare)) or self.by_mod_and_class_init.get((short_mod, bare))
                if hits:
                    return [h for h in hits if h.language == caller.language]
            else:
                hits = self.by_class_and_name.get((tsym, bare)) or (
                    self.by_mod_and_name.get((f"{tmod}.{tsym}", bare))
                    or self.by_mod_and_class_init.get((f"{tmod}.{tsym}", bare))
                    or self.by_mod_and_name.get((tsym, bare))
                    or self.by_mod_and_class_init.get((tsym, bare))
                )
                if hits:
                    return [h for h in hits if h.language == caller.language]

        # 3. `self.m(...)` / `this.m(...)` or typed local receiver `svc.m(...)` (with CHA hierarchy!)
        if recv in {"self", "cls", "this"} or recv in caller.local_var_types or recv in self.by_class_and_name:
            base_cls = caller.class_name if recv in {"self", "cls", "this"} else caller.local_var_types.get(recv, recv)
            cand_classes = {base_cls}
            for anc in self.class_bases.get(base_cls, ()):
                cand_classes.add(anc)
            for sub in self.subclasses.get(base_cls, ()):
                cand_classes.add(sub)
            hits_m: list[_IrFunc] = []
            for cn in cand_classes:
                for h in self.by_class_and_name.get((cn, bare), ()):
                    if h.language == caller.language and h not in hits_m:
                        hits_m.append(h)
            if hits_m:
                return hits_m

        # 4. Same-file function or class constructor `ClassName(...)`
        same_file = [
            h for h in self.by_file_and_name.get((caller.rel_path, bare), ())
            if not h.is_method
        ]
        if same_file:
            return same_file
        if not recv and bare in self.by_class_init:
            inits = [h for h in self.by_class_init[bare] if h.language == caller.language]
            if len(inits) == 1 or any(h.rel_path == caller.rel_path for h in inits):
                same_inits = [h for h in inits if h.rel_path == caller.rel_path]
                return same_inits or inits

        # 5. Unique repo-wide non-generic function in the same language ecosystem
        if bare not in _GENERIC_METHOD_NAMES:
            same_eco = {"js", "ts"} if caller.language in {"js", "ts"} else {"python"}
            all_hits = [h for h in self.by_bare_name.get(bare, ()) if h.language in same_eco]
            if len(all_hits) == 1:
                return all_hits

        return []


def _solve_single_func_summary(
    fn: _IrFunc,
    resolver: _CallResolver,
    summaries: dict[str, _FuncSummary],
    ext_summaries: dict[str, dict[str, Any]],
    *,
    max_hops: int,
) -> _FuncSummary:
    """Compute intraprocedural symbolic taint & guard state transfer for `fn` using current callee summaries."""
    param_origins: dict[str, set[int]] = {p: {idx} for idx, p in enumerate(fn.params)}
    var_guards: dict[str, set[str]] = {p: set(fn.entry_guards) for p in fn.params}
    var_concat: dict[str, bool] = {}

    has_raise = any(isinstance(s, _RaiseStmt) for s in fn.stmts)
    dom_param_guards: dict[int, set[str]] = {}
    ret_guards_acc: list[set[str]] = []
    param_to_ret: set[int] = set()
    param_sinks: list[_ParamSinkFlow] = []
    seen_psink_keys: set[tuple[int, str, str]] = set()

    def _lookup_ext(call: _IrCall) -> dict[str, Any] | None:
        return ext_summaries.get(call.raw_callee) or ext_summaries.get(call.bare_name)

    def _call_return_effect(call: _IrCall) -> tuple[set[int], set[str]]:
        ext = _lookup_ext(call)
        if ext is not None:
            role = ext.get("role")
            if role == "sanitizer":
                return set(), set(ext.get("guards") or ())
            if role == "numeric_coercion":
                return set(), {"escape", "path", "host"}

        callees = resolver.resolve(fn, call)
        if not callees:
            p_orig: set[int] = set()
            g_inter: set[str] | None = None
            all_arg_sets = [*call.arg_vars, *(kvs for kvs, _ in call.kw_args.values())]
            for avs in all_arg_sets:
                for v in avs:
                    if v in param_origins:
                        p_orig |= param_origins[v]
                        vg = var_guards.get(v, set())
                        g_inter = set(vg) if g_inter is None else (g_inter & vg)
            return p_orig, (g_inter or set())

        union_orig: set[int] = set()
        inter_san: set[str] | None = None
        for cal in callees:
            csum = summaries.get(cal.func_id)
            if csum is None:
                inter_san = set()
                continue
            cal_san = set(csum.return_sanitized_guards)
            for p_idx in csum.param_to_return:
                avs, _, provided = _align_call_arg(call, cal.params, p_idx)
                if provided:
                    for av in avs:
                        union_orig |= param_origins.get(av, set())
            inter_san = cal_san if inter_san is None else (inter_san & cal_san)

        return union_orig, (inter_san or set())

    def _apply_validator_call(call: _IrCall, *, is_bool_pred: bool) -> None:
        ext = _lookup_ext(call)
        if ext is not None and ext.get("role") in {"validator", "sanitizer"}:
            eg = set(ext.get("guards") or ())
            for avs in call.arg_vars:
                for av in avs:
                    var_guards.setdefault(av, set()).update(eg)
                    for pidx in param_origins.get(av, ()):
                        dom_param_guards.setdefault(pidx, set()).update(eg)
            return

        callees = resolver.resolve(fn, call)
        if not callees:
            return
        max_p = max((len(c.params) for c in callees), default=len(call.arg_vars))
        for arg_i in range(max_p):
            inter_g: set[str] | None = None
            union_avs: set[str] = set()
            for cal in callees:
                avs, _, provided = _align_call_arg(call, cal.params, arg_i)
                if provided:
                    union_avs |= avs
                csum = summaries.get(cal.func_id)
                if csum is None:
                    inter_g = set()
                    break
                gmap = csum.bool_pred_param_guards if is_bool_pred else csum.validator_param_guards
                cg = gmap.get(arg_i, set())
                inter_g = set(cg) if inter_g is None else (inter_g & cg)
            if inter_g and union_avs:
                for av in union_avs:
                    var_guards.setdefault(av, set()).update(inter_g)
                    for pidx in param_origins.get(av, ()):
                        dom_param_guards.setdefault(pidx, set()).update(inter_g)

    def _check_callee_param_sinks(call: _IrCall) -> None:
        ext = _lookup_ext(call)
        if ext is not None and ext.get("role") == "sink":
            sk = str(ext.get("sink_kind") or "command_exec")
            s_arg = int(ext.get("sink_arg", 0))
            req_g = "path" if sk == "path_file_io" else ("host" if sk == "web_view_load" else "escape")
            if s_arg < len(call.arg_vars):
                for av in call.arg_vars[s_arg]:
                    if req_g in var_guards.get(av, set()):
                        continue
                    for pidx in param_origins.get(av, ()):
                        key = (pidx, sk, fn.func_id)
                        if key not in seen_psink_keys:
                            seen_psink_keys.add(key)
                            param_sinks.append(
                                _ParamSinkFlow(
                                    param_idx=pidx,
                                    sink_kind=sk,
                                    sink_signal=sk if sk != "sql_raw" else "sql_query",
                                    required_guard=req_g,
                                    hop_count=1,
                                    sink_func_id=fn.func_id,
                                    sink_line=call.line,
                                    witness_tail=[
                                        {
                                            "symbol": fn.symbol,
                                            "role": "sink",
                                            "rel_path": fn.rel_path,
                                            "line": call.line,
                                            "detail": f"external_sink:{call.raw_callee}",
                                        }
                                    ],
                                )
                            )
            return

        for cal in resolver.resolve(fn, call):
            csum = summaries.get(cal.func_id)
            if csum is None:
                continue
            for ps in csum.param_sinks:
                if ps.hop_count + 1 > max_hops:
                    continue
                avs, is_c, provided = _align_call_arg(call, cal.params, ps.param_idx)
                if not provided or is_c:
                    continue
                for av in avs:
                    if ps.required_guard in var_guards.get(av, set()):
                        continue
                    for pidx in param_origins.get(av, ()):
                        key = (pidx, ps.sink_kind, ps.sink_func_id)
                        if key not in seen_psink_keys:
                            seen_psink_keys.add(key)
                            step = {
                                "symbol": fn.symbol,
                                "role": "propagate_call",
                                "rel_path": fn.rel_path,
                                "line": call.line,
                                "detail": f"calls {cal.symbol} (param {pidx} -> arg {ps.param_idx})",
                            }
                            param_sinks.append(
                                _ParamSinkFlow(
                                    param_idx=pidx,
                                    sink_kind=ps.sink_kind,
                                    sink_signal=ps.sink_signal,
                                    required_guard=ps.required_guard,
                                    hop_count=ps.hop_count + 1,
                                    sink_func_id=ps.sink_func_id,
                                    sink_line=ps.sink_line,
                                    witness_tail=[step, *ps.witness_tail],
                                )
                            )

    for st in fn.stmts:
        if isinstance(st, _AssignStmt):
            for c in st.calls:
                _check_callee_param_sinks(c)
            if st.is_const:
                param_origins[st.target] = set()
                var_guards[st.target] = {"escape", "path", "host", "auth", "proto"}
                var_concat[st.target] = False
                continue

            new_orig: set[int] = set()
            carried_guards: set[str] | None = None
            for ev in st.expr_vars:
                if ev in param_origins and param_origins[ev]:
                    new_orig |= param_origins[ev]
                    eg = var_guards.get(ev, set())
                    carried_guards = set(eg) if carried_guards is None else (carried_guards & eg)

            call_guards: set[str] = set()
            for c in st.calls:
                c_orig, c_san = _call_return_effect(c)
                new_orig |= c_orig
                call_guards |= c_san

            eff_g = (carried_guards or set()) | set(st.sanitized_guards) | call_guards
            param_origins[st.target] = new_orig
            var_guards[st.target] = eff_g
            var_concat[st.target] = st.is_dynamic_concat or any(var_concat.get(ev, False) for ev in st.expr_vars)

        elif isinstance(st, _GuardStmt):
            for gv in st.guarded_vars:
                var_guards.setdefault(gv, set()).update(st.guards)
                for pidx in param_origins.get(gv, ()):
                    dom_param_guards.setdefault(pidx, set()).update(st.guards)
            for gc, truthy in st.guard_calls:
                if truthy:
                    _apply_validator_call(gc, is_bool_pred=True)

        elif isinstance(st, _CallStmt):
            _apply_validator_call(st.call, is_bool_pred=False)
            _check_callee_param_sinks(st.call)

        elif isinstance(st, _SinkStmt):
            for ic in st.inline_calls:
                _check_callee_param_sinks(ic)
            if st.is_const_arg:
                continue
            inline_san = set(st.inline_guards)
            for ic in st.inline_calls:
                _, c_san = _call_return_effect(ic)
                inline_san |= c_san
            if st.required_guard in inline_san:
                continue

            for av in st.arg_vars:
                if st.required_guard in var_guards.get(av, set()):
                    continue
                if st.requires_concat_for_sql and not var_concat.get(av, False) and av not in fn.params:
                    continue
                for pidx in param_origins.get(av, ()):
                    key = (pidx, st.sink_kind, fn.func_id)
                    if key not in seen_psink_keys:
                        seen_psink_keys.add(key)
                        param_sinks.append(
                            _ParamSinkFlow(
                                param_idx=pidx,
                                sink_kind=st.sink_kind,
                                sink_signal=st.sink_signal,
                                required_guard=st.required_guard,
                                hop_count=0,
                                sink_func_id=fn.func_id,
                                sink_line=st.line,
                                witness_tail=[
                                    {
                                        "symbol": fn.symbol,
                                        "role": "sink",
                                        "rel_path": fn.rel_path,
                                        "line": st.line,
                                        "detail": st.detail,
                                    }
                                ],
                            )
                        )

        elif isinstance(st, _ReturnStmt):
            for rc in st.ret_calls:
                _check_callee_param_sinks(rc)
            if st.is_const:
                continue
            r_san = set(st.ret_guards)
            for rc in st.ret_calls:
                c_orig, c_san = _call_return_effect(rc)
                r_san |= c_san
                param_to_ret |= c_orig
            for rv in st.ret_vars:
                param_to_ret |= param_origins.get(rv, set())
                r_san |= var_guards.get(rv, set())
            if r_san:
                ret_guards_acc.append(r_san)

    ret_san_final: set[str] = set()
    if ret_guards_acc:
        inter = set(ret_guards_acc[0])
        for s in ret_guards_acc[1:]:
            inter &= s
        ret_san_final = inter

    validator_guards = {k: set(v) for k, v in dom_param_guards.items() if v} if has_raise else {}
    bool_pred_guards: dict[int, set[str]] = {}
    if not has_raise and fn.params:
        if ret_san_final:
            for pidx in param_to_ret or {0}:
                if pidx < len(fn.params):
                    bool_pred_guards.setdefault(pidx, set()).update(ret_san_final)
        for pidx, dg in dom_param_guards.items():
            if dg and pidx < len(fn.params):
                bool_pred_guards.setdefault(pidx, set()).update(dg)

    return _FuncSummary(
        validator_param_guards=validator_guards,
        bool_pred_param_guards=bool_pred_guards,
        return_sanitized_guards=ret_san_final,
        param_to_return=param_to_ret,
        param_sinks=param_sinks,
    )


def _compute_constant_params_and_fields(
    funcs: list[_IrFunc],
    resolver: _CallResolver,
) -> tuple[dict[str, set[int]], dict[str, set[str]], dict[str, bool]]:
    """Compute closed-world constant formal parameters, constant class `self.<field>`s, and sandboxed class envs.

    - `const_params_by_fn[func_id]`: set of formal parameter indices proven constant across all
      intra-repo call sites (plus constant defaults when omitted) for non-entry functions/constructors.
    - `const_fields_by_cls[class_name]`: set of `"self.<field>"` attributes whose every assignment
      across all methods of `class_name` is a constant literal or proven constant parameter.
    - `sandbox_cls_env[class_name]`: True when `class_name` initializes a `self.<env>` field with
      `ImmutableSandboxedEnvironment` / `SandboxedEnvironment`.
    """
    # Collect all call sites `(caller_fn, call, callee_fn)` across the repo
    incoming_sites: dict[str, list[tuple[_IrFunc, _IrCall, _IrFunc]]] = {}
    for fn in funcs:
        for st in fn.stmts:
            calls_here: list[_IrCall] = []
            if isinstance(st, _AssignStmt):
                calls_here.extend(st.calls)
            elif isinstance(st, _GuardStmt):
                calls_here.extend(c for c, _ in st.guard_calls)
            elif isinstance(st, _CallStmt):
                calls_here.append(st.call)
            elif isinstance(st, _SinkStmt):
                calls_here.extend(st.inline_calls)
            elif isinstance(st, _ReturnStmt):
                calls_here.extend(st.ret_calls)
            for c in calls_here:
                for cal in resolver.resolve(fn, c):
                    incoming_sites.setdefault(cal.func_id, []).append((fn, c, cal))

    # Track local literal-constant variables inside each function
    local_const_vars: dict[str, set[str]] = {}
    for fn in funcs:
        cset: set[str] = set()
        reassigned_non_c: set[str] = set()
        for st in fn.stmts:
            if isinstance(st, _AssignStmt) and not st.target.startswith("self."):
                if st.is_const and st.target not in reassigned_non_c:
                    cset.add(st.target)
                else:
                    cset.discard(st.target)
                    reassigned_non_c.add(st.target)
        local_const_vars[fn.func_id] = cset

    # 2-round fixed-point for transitive constant parameters (e.g. `SqliteSpiderQueue.__init__` -> `JsonSqlitePriorityQueue.__init__`)
    const_params_by_fn: dict[str, set[int]] = {}
    for _ in range(3):
        updated: dict[str, set[int]] = {}
        for fn in funcs:
            if fn.is_entry or not fn.params:
                continue
            sites = incoming_sites.get(fn.func_id) or []
            is_ctor = fn.method_name in {"__init__", "constructor"}
            # Non-exported helpers require >=1 call site; constructors allow 0 call sites ONLY for params with constant defaults
            if not sites and not is_ctor:
                continue
            if not is_ctor and fn.is_exported:
                continue

            c_indices: set[int] = set()
            for p_idx in range(len(fn.params)):
                if not sites:
                    if is_ctor and p_idx in fn.param_defaults_const:
                        c_indices.add(p_idx)
                    continue
                all_sites_const = True
                for caller, call, _ in sites:
                    avs, is_c, provided = _align_call_arg(call, fn.params, p_idx)
                    if not provided:
                        if p_idx not in fn.param_defaults_const:
                            all_sites_const = False
                            break
                        continue
                    if is_c:
                        continue
                    # Check if argument references exclusively constant locals or proven-constant caller params
                    caller_c_locals = local_const_vars.get(caller.func_id, set())
                    caller_c_params = {
                        caller.params[i]
                        for i in const_params_by_fn.get(caller.func_id, set())
                        if i < len(caller.params)
                    }
                    if avs and avs.issubset(caller_c_locals | caller_c_params):
                        continue
                    all_sites_const = False
                    break
                if all_sites_const:
                    c_indices.add(p_idx)
            if c_indices:
                updated[fn.func_id] = c_indices
        const_params_by_fn = updated

    # Class-level `self.<field>` constant & SandboxedEnvironment provenance
    field_writes_by_cls: dict[str, dict[str, list[tuple[_IrFunc, _AssignStmt]]]] = {}
    sandbox_cls_env: dict[str, bool] = {}
    for fn in funcs:
        if not fn.is_method or not fn.class_name:
            continue
        if fn.sandboxed_self_fields:
            sandbox_cls_env[fn.class_name] = True
        for st in fn.stmts:
            if isinstance(st, _AssignStmt) and st.target.startswith("self."):
                field_writes_by_cls.setdefault(fn.class_name, {}).setdefault(st.target, []).append((fn, st))

    const_fields_by_cls: dict[str, set[str]] = {}
    for cls_name, fmap in field_writes_by_cls.items():
        cfields: set[str] = set()
        for ftarget, writes in fmap.items():
            all_w_const = True
            for writer_fn, wst in writes:
                if wst.source_taint or wst.calls:
                    all_w_const = False
                    break
                if wst.is_const:
                    continue
                writer_c_locals = local_const_vars.get(writer_fn.func_id, set())
                writer_c_params = {
                    writer_fn.params[i]
                    for i in const_params_by_fn.get(writer_fn.func_id, set())
                    if i < len(writer_fn.params)
                }
                if wst.expr_vars and wst.expr_vars.issubset(writer_c_locals | writer_c_params):
                    continue
                all_w_const = False
                break
            if all_w_const:
                cfields.add(ftarget)
        if cfields:
            const_fields_by_cls[cls_name] = cfields

    return const_params_by_fn, const_fields_by_cls, sandbox_cls_env


def _has_verified_js_spawn_args_guard(raw_js_by_rel: dict[str, str]) -> bool:
    """Namelessly verify whether a JS/TS repo wires a complete `'spawn.args'` CWE-88 guard plugin before `spawn(...)`.

    Requires 3 interprocedural links:
      1. A module defines a `'spawn.args'` plugin (`type: 'spawn.args'`) whose body/helpers throw on BOTH
         config-switch protocol overrides (`'-c'` + `protocol...allow`) AND pack/exec flags (`upload...pack`).
      2. Another module registers that exported plugin factory via `.add(<factory>(...))`.
      3. The `spawn(...)` executor module runs `.exec('spawn.args', ...)` before `spawn(...)`.
    """
    if not raw_js_by_rel:
        return False

    guard_factories: set[str] = set()
    has_spawn_args_exec_before_spawn = False

    for _rel, txt in raw_js_by_rel.items():
        if re.search(r"\.exec\s*\(\s*['\"]spawn\.args['\"]", txt) and re.search(r"\bspawn\s*\(", txt):
            has_spawn_args_exec_before_spawn = True

        if re.search(r"type\s*:\s*['\"]spawn\.args['\"]", txt) and "throw " in txt:
            has_cfg_block = bool(re.search(r"['\"]-c['\"]", txt) and re.search(r"protocol[^;\n]{0,40}allow", txt))
            has_pack_block = bool(re.search(r"upload[^;\n]{0,30}pack", txt))
            if has_cfg_block and has_pack_block:
                for m_exp in re.finditer(r"\bexport\s+(?:function|const)\s+([A-Za-z_$][\w$]*)\b", txt):
                    guard_factories.add(m_exp.group(1))

    if not (guard_factories and has_spawn_args_exec_before_spawn):
        return False

    for _rel, txt in raw_js_by_rel.items():
        for fac in guard_factories:
            if re.search(rf"\.add\s*\(\s*{re.escape(fac)}\s*\(", txt):
                return True
    return False


def _evaluate_entry_and_disproofs(
    funcs: list[_IrFunc],
    resolver: _CallResolver,
    summaries: dict[str, _FuncSummary],
    ext_summaries: dict[str, dict[str, Any]],
    *,
    max_hops: int,
    js_spawn_args_guarded: bool = False,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]], Counter[str]]:
    """Evaluate active entry/source -> multi-hop sink findings, verified guards, and SSA constant disproofs."""
    findings: list[dict[str, Any]] = []
    verified_guards_out: list[dict[str, Any]] = []
    const_disproofs_out: list[dict[str, Any]] = []
    unresolved_ext_hits: Counter[str] = Counter()
    seen_finding_keys: set[tuple[str, str, str, int]] = set()

    const_params_by_fn, const_fields_by_cls, sandbox_cls_env = _compute_constant_params_and_fields(
        funcs, resolver
    )

    incoming_calls_count: Counter[str] = Counter()
    incoming_all_const: dict[str, bool] = {}
    incoming_common_guards: dict[str, set[str] | None] = {}

    raw_slot_classes: set[str] = {f.class_name for f in funcs if f.has_own_pure_slots and f.class_name}
    all_repo_classes: set[str] = {f.class_name for f in funcs if f.is_method and f.class_name}

    def _is_sound_pure_slots_class(cn: str, seen: set[str] | None = None) -> bool:
        if cn not in raw_slot_classes:
            return False
        vis = set(seen or ())
        if cn in vis:
            return True
        vis.add(cn)
        for anc in resolver.class_bases.get(cn, ()):
            if anc in all_repo_classes and not _is_sound_pure_slots_class(anc, vis):
                return False
        return True

    pure_slots_classes: set[str] = {cn for cn in raw_slot_classes if _is_sound_pure_slots_class(cn)}
    direct_call_sites: dict[str, list[tuple[_IrFunc, _IrCall]]] = {}
    non_const_call_adj: dict[str, set[str]] = {}

    for caller_fn in funcs:
        for cst in caller_fn.stmts:
            calls_here: list[_IrCall] = []
            if isinstance(cst, _AssignStmt):
                calls_here.extend(cst.calls)
            elif isinstance(cst, _GuardStmt):
                calls_here.extend(c for c, _ in cst.guard_calls)
            elif isinstance(cst, _CallStmt):
                calls_here.append(cst.call)
            elif isinstance(cst, _SinkStmt):
                calls_here.extend(cst.inline_calls)
            elif isinstance(cst, _ReturnStmt):
                calls_here.extend(cst.ret_calls)
            for cc in calls_here:
                pos_c_pre = all(cc.arg_is_const) if cc.arg_is_const else True
                kw_c_pre = all(kc for _, kc in cc.kw_args.values()) if cc.kw_args else True
                is_all_const_call = (bool(cc.arg_is_const) or bool(cc.kw_args)) and pos_c_pre and kw_c_pre
                for cal_fn in resolver.resolve(caller_fn, cc):
                    direct_call_sites.setdefault(cal_fn.func_id, []).append((caller_fn, cc))
                    if not is_all_const_call:
                        non_const_call_adj.setdefault(caller_fn.func_id, set()).add(cal_fn.func_id)

    # Transitive Public Reachability Closure (Pulse-X MANIFEST vs LATENT boundary)
    public_reachable: set[str] = {f.func_id for f in funcs if f.is_entry or f.is_exported}
    bfs_queue = list(public_reachable)
    while bfs_queue:
        cur_fid = bfs_queue.pop()
        for nxt_fid in non_const_call_adj.get(cur_fid, ()):
            if nxt_fid not in public_reachable:
                public_reachable.add(nxt_fid)
                bfs_queue.append(nxt_fid)

    for fn in funcs:
        tainted_vars: set[str] = {
            fn.params[idx] for idx in fn.tainted_entry_params if idx < len(fn.params)
        }
        var_guards: dict[str, set[str]] = {p: set(fn.entry_guards) for p in fn.params}
        if fn.vararg_name:
            var_guards.setdefault(fn.vararg_name, set(fn.entry_guards))
        if fn.kwarg_name:
            var_guards.setdefault(fn.kwarg_name, set(fn.entry_guards))
        derived_from_vars: dict[str, set[str]] = {}
        var_const_overwritten: set[str] = set()
        var_ever_tainted: set[str] = set(tainted_vars)
        var_concat: dict[str, bool] = {}
        fn_verified_guards: set[str] = set(fn.entry_guards)

        # Seed proven closed-world constant parameters & constant class fields
        for c_pidx in const_params_by_fn.get(fn.func_id, set()):
            if c_pidx < len(fn.params):
                pname = fn.params[c_pidx]
                var_const_overwritten.add(pname)
                var_guards[pname] = {"escape", "path", "host", "auth", "proto"}
                fn_verified_guards.add(f"param_const:{pname}")
        if fn.is_method and fn.class_name:
            for cfield in const_fields_by_cls.get(fn.class_name, set()):
                var_const_overwritten.add(cfield)
                var_guards[cfield] = {"escape", "path", "host", "auth", "proto"}
                fn_verified_guards.add(f"field_const:{cfield}")
            if sandbox_cls_env.get(fn.class_name):
                fn_verified_guards.add("ssti_sandbox")

        had_sink_stmt = False
        all_sinks_const_overwritten = True
        unguarded_sink_domains: set[str] = set()

        def _lookup_ext(call: _IrCall) -> dict[str, Any] | None:
            return ext_summaries.get(call.raw_callee) or ext_summaries.get(call.bare_name)

        def _record_call_to_callees(call: _IrCall) -> tuple[bool, set[str]]:
            ext = _lookup_ext(call)
            if ext is not None:
                role = ext.get("role")
                if role == "sanitizer":
                    eg = set(ext.get("guards") or ())
                    fn_verified_guards.update(eg)
                    return False, eg
                if role == "numeric_coercion":
                    eg = {"escape", "path", "host"}
                    fn_verified_guards.update(eg)
                    return False, eg

            callees = resolver.resolve(fn, call)
            all_call_var_sets = [*call.arg_vars, *(kvs for kvs, _ in call.kw_args.values())]
            if not callees:
                if any(av & tainted_vars for av in all_call_var_sets):
                    unresolved_ext_hits[call.raw_callee] += 1
                any_t = any(av & tainted_vars for av in all_call_var_sets)
                g_int: set[str] | None = None
                for av in all_call_var_sets:
                    for v in av & tainted_vars:
                        vg = var_guards.get(v, set())
                        g_int = set(vg) if g_int is None else (g_int & vg)
                return any_t, (g_int or set())

            ret_tainted = False
            inter_san: set[str] | None = None

            for cal in callees:
                incoming_calls_count[cal.func_id] += 1
                pos_c = all(call.arg_is_const) if call.arg_is_const else True
                kw_c = all(kc for _, kc in call.kw_args.values()) if call.kw_args else True
                all_args_c = (bool(call.arg_is_const) or bool(call.kw_args)) and pos_c and kw_c
                incoming_all_const[cal.func_id] = incoming_all_const.get(cal.func_id, True) and all_args_c

                call_arg_guards: set[str] = set()
                for idx_a, avs in enumerate(call.arg_vars):
                    if idx_a < len(call.arg_is_const) and call.arg_is_const[idx_a]:
                        call_arg_guards |= {"escape", "path", "host"}
                    else:
                        for av in avs:
                            call_arg_guards |= var_guards.get(av, set())
                prev_cg = incoming_common_guards.get(cal.func_id, None)
                incoming_common_guards[cal.func_id] = (
                    set(call_arg_guards) if (cal.func_id not in incoming_common_guards or prev_cg is None) else (prev_cg & call_arg_guards)
                )

                csum = summaries.get(cal.func_id)
                if csum is None:
                    inter_san = set()
                    continue
                if csum.return_sanitized_guards:
                    fn_verified_guards.update(csum.return_sanitized_guards)
                inter_san = (
                    set(csum.return_sanitized_guards)
                    if inter_san is None
                    else (inter_san & csum.return_sanitized_guards)
                )
                for p_idx in csum.param_to_return:
                    avs, _, provided = _align_call_arg(call, cal.params, p_idx)
                    if provided and (avs & tainted_vars):
                        ret_tainted = True

                for ps in csum.param_sinks:
                    if ps.hop_count + 1 > max_hops:
                        continue
                    avs, is_c, provided = _align_call_arg(call, cal.params, ps.param_idx)
                    if not provided or is_c:
                        continue
                    tainted_args_here = avs & tainted_vars
                    for tav in tainted_args_here:
                        if ps.required_guard in var_guards.get(tav, set()):
                            fn_verified_guards.add(ps.required_guard)
                            continue
                        sink_fn = resolver.by_id.get(ps.sink_func_id, cal)
                        total_hops = ps.hop_count + 1
                        fkey = (fn.func_id, sink_fn.func_id, ps.sink_kind, ps.sink_line)
                        if fkey in seen_finding_keys:
                            continue
                        seen_finding_keys.add(fkey)
                        entry_step = {
                            "symbol": fn.symbol,
                            "role": "entry_source",
                            "rel_path": fn.rel_path,
                            "line": call.line,
                            "detail": f"tainted '{tav}' passed to {cal.symbol} (arg {ps.param_idx})",
                        }
                        findings.append(
                            {
                                "violation_kind": "ir_ssa_multihop_taint_to_sink",
                                "sink_kind": ps.sink_kind,
                                "sink_signal": ps.sink_signal,
                                "hop_count": total_hops,
                                "crosses_jni": False,
                                "entry_rel_path": fn.rel_path,
                                "entry_symbol": fn.symbol,
                                "entry_class": fn.class_name,
                                "entry_method": fn.method_name,
                                "entry_start_line": fn.start_line,
                                "entry_end_line": fn.end_line,
                                "entry_language": fn.language,
                                "sink_rel_path": sink_fn.rel_path,
                                "sink_symbol": sink_fn.symbol,
                                "sink_class": sink_fn.class_name,
                                "sink_method": sink_fn.method_name,
                                "sink_start_line": sink_fn.start_line,
                                "sink_end_line": sink_fn.end_line,
                                "sink_line": ps.sink_line,
                                "sink_language": sink_fn.language,
                                "guard_note": f"unguarded_{ps.required_guard}_{total_hops}hop",
                                "witness_chain": [entry_step, *ps.witness_tail],
                            }
                        )

            return ret_tainted, (inter_san or set())

        def _apply_guard_call(call: _IrCall, *, is_bool_pred: bool) -> None:
            ext = _lookup_ext(call)
            if ext is not None and ext.get("role") in {"validator", "sanitizer"}:
                eg = set(ext.get("guards") or ())
                for avs in call.arg_vars:
                    for av in avs:
                        var_guards.setdefault(av, set()).update(eg)
                fn_verified_guards.update(eg)
                return

            callees = resolver.resolve(fn, call)
            if not callees:
                if any(av & tainted_vars for av in call.arg_vars):
                    unresolved_ext_hits[call.raw_callee] += 1
                return
            max_p = max((len(c.params) for c in callees), default=len(call.arg_vars))
            for arg_i in range(max_p):
                inter_g: set[str] | None = None
                union_avs: set[str] = set()
                for cal in callees:
                    avs, _, provided = _align_call_arg(call, cal.params, arg_i)
                    if provided:
                        union_avs |= avs
                    csum = summaries.get(cal.func_id)
                    if csum is None:
                        inter_g = set()
                        break
                    gmap = csum.bool_pred_param_guards if is_bool_pred else csum.validator_param_guards
                    cg = gmap.get(arg_i, set())
                    inter_g = set(cg) if inter_g is None else (inter_g & cg)
                if inter_g:
                    for av in list(union_avs):
                        var_guards.setdefault(av, set()).update(inter_g)
                        # Propagate element-wise loop validation `for ref in args: validate(ref)` to `args`
                        coll = fn.elem_to_collection.get(av)
                        if coll:
                            var_guards.setdefault(coll, set()).update(inter_g)
                        # Propagate to local variables derived earlier from `av` (e.g. `multi = shlex.split(...multi_options...)`)
                        for dv, dsrcs in derived_from_vars.items():
                            if av in dsrcs:
                                var_guards.setdefault(dv, set()).update(inter_g)
                    fn_verified_guards.update(inter_g)

        for st in fn.stmts:
            if isinstance(st, _AssignStmt):
                call_tainted = False
                call_san: set[str] = set()
                for c in st.calls:
                    ct, cs = _record_call_to_callees(c)
                    call_tainted = call_tainted or ct
                    call_san |= cs

                if st.is_const:
                    if st.target in var_ever_tainted or not st.target.startswith("self."):
                        var_const_overwritten.add(st.target)
                    tainted_vars.discard(st.target)
                    var_guards[st.target] = {"escape", "path", "host", "auth", "proto"}
                    var_concat[st.target] = False
                    continue

                # Preserve constant provenance when assigning purely from already-proven constants (`q = "select %s" % self.table`)
                if (
                    not st.source_taint
                    and not st.calls
                    and st.expr_vars
                    and st.expr_vars.issubset(var_const_overwritten)
                    and not (st.expr_vars & tainted_vars)
                ):
                    var_const_overwritten.add(st.target)
                    tainted_vars.discard(st.target)
                    var_guards[st.target] = {"escape", "path", "host", "auth", "proto"}
                    var_concat[st.target] = False
                    continue

                is_t = st.source_taint or call_tainted or bool(st.expr_vars & tainted_vars)
                if is_t:
                    tainted_vars.add(st.target)
                    var_ever_tainted.add(st.target)
                    var_const_overwritten.discard(st.target)
                else:
                    tainted_vars.discard(st.target)
                    if st.target in var_const_overwritten and not st.expr_vars.issubset(var_const_overwritten):
                        var_const_overwritten.discard(st.target)

                carried: set[str] | None = None
                for ev in st.expr_vars & tainted_vars:
                    eg = var_guards.get(ev, set())
                    carried = set(eg) if carried is None else (carried & eg)
                if st.expr_vars:
                    derived_from_vars[st.target] = set(st.expr_vars)
                carried_all: set[str] | None = None
                for ev in st.expr_vars:
                    if ev in var_guards and var_guards[ev]:
                        eg_all = var_guards[ev]
                        carried_all = set(eg_all) if carried_all is None else (carried_all & eg_all)
                eff_g = (carried or set()) | (carried_all or set()) | set(st.sanitized_guards) | call_san
                var_guards[st.target] = eff_g
                if st.sanitized_guards:
                    fn_verified_guards.update(st.sanitized_guards)
                var_concat[st.target] = st.is_dynamic_concat or any(var_concat.get(ev, False) for ev in st.expr_vars)

            elif isinstance(st, _GuardStmt):
                for gv in st.guarded_vars:
                    var_guards.setdefault(gv, set()).update(st.guards)
                if st.guards:
                    fn_verified_guards.update(st.guards)
                for gc, truthy in st.guard_calls:
                    if truthy:
                        _apply_guard_call(gc, is_bool_pred=True)

            elif isinstance(st, _CallStmt):
                _apply_guard_call(st.call, is_bool_pred=False)
                _record_call_to_callees(st.call)

            elif isinstance(st, _SinkStmt):
                had_sink_stmt = True
                inline_san = set(st.inline_guards)
                for ic in st.inline_calls:
                    _, cs = _record_call_to_callees(ic)
                    inline_san |= cs
                if inline_san:
                    fn_verified_guards.update(inline_san)

                if st.is_const_arg:
                    continue
                if st.arg_vars and st.arg_vars.issubset(var_const_overwritten) and not (st.arg_vars & tainted_vars):
                    continue
                all_sinks_const_overwritten = False
                req_g = st.required_guard
                if req_g not in inline_san:
                    if not st.arg_vars or any(req_g not in var_guards.get(av, set()) for av in st.arg_vars):
                        if not (st.requires_concat_for_sql and all(not var_concat.get(av, False) and av not in fn.params for av in st.arg_vars)):
                            unguarded_sink_domains.add(req_g)

            elif isinstance(st, _ReturnStmt):
                for rc in st.ret_calls:
                    _record_call_to_callees(rc)

        if unguarded_sink_domains:
            fn_verified_guards -= unguarded_sink_domains
            if "escape" in unguarded_sink_domains:
                fn_verified_guards.discard("ssti_sandbox")

        # Evaluate multi-binary CWE-88 obligations across all `_Cwe88Sink`s in `fn` (Python & JS/TS)
        if fn.cwe88_sinks:
            all_cwe88_safe = True
            for cs88 in fn.cwe88_sinks:
                bin_flag_tok = f"opt_flags:{cs88.binary}"
                alt_flag_tok = "opt_flags:ssh" if cs88.binary == "scp" else bin_flag_tok

                def _has_pos_guard(v: str) -> bool:
                    if v in var_const_overwritten:
                        return True
                    vg = var_guards.get(v, set())
                    return bool(vg & {"opt_nodash", "opt_flags", bin_flag_tok, alt_flag_tok})

                def _has_bag_guard(v: str) -> bool:
                    if v in var_const_overwritten:
                        return True
                    vg = var_guards.get(v, set())
                    return bool(vg & {"opt_flags", bin_flag_tok, alt_flag_tok})

                def _has_proto_guard(v: str) -> bool:
                    if v in var_const_overwritten:
                        return True
                    vg = var_guards.get(v, set())
                    if "opt_proto" in vg:
                        return True
                    if cs88.binary in {"scp", "tar"} and "opt_path_anchored" in vg:
                        return True
                    # Check sibling-parameter array correlation at intra-class callers
                    # (e.g. `_scp(host, localPath, [localPath, `${host}:${remote}`])` where `localPath` is validated inside `_scp`)
                    if v in fn.params:
                        p_idx = fn.params.index(v)
                        sib_ok = False
                        caller_sites = 0
                        for caller_fn in funcs:
                            if caller_fn.func_id == fn.func_id:
                                continue
                            for cst in caller_fn.stmts:
                                c_list = (
                                    cst.calls if isinstance(cst, _AssignStmt)
                                    else ([cst.call] if isinstance(cst, _CallStmt)
                                          else (cst.ret_calls if isinstance(cst, _ReturnStmt) else []))
                                )
                                for cc in c_list:
                                    if fn in resolver.resolve(caller_fn, cc) and p_idx < len(cc.arg_vars):
                                        caller_sites += 1
                                        arr_vars = cc.arg_vars[p_idx]
                                        # Every caller variable feeding `arr_vars` that is also passed as a sibling parameter
                                        # must be guarded in `fn` (`opt_proto` for local path, `opt_nodash` for host)
                                        covered_siblings: set[str] = set()
                                        for sib_i in range(min(len(fn.params), len(cc.arg_vars))):
                                            if sib_i == p_idx:
                                                continue
                                            sib_param = fn.params[sib_i]
                                            sib_vg = var_guards.get(sib_param, set())
                                            if "opt_proto" in sib_vg or "opt_path_anchored" in sib_vg:
                                                covered_siblings |= cc.arg_vars[sib_i]
                                        if covered_siblings:
                                            sib_ok = True
                                        else:
                                            sib_ok = False
                                            break
                        if caller_sites > 0 and sib_ok:
                            return True
                    return False

                for uvs in cs88.unseparated_pos_vars:
                    if not all(_has_pos_guard(v) for v in uvs):
                        all_cwe88_safe = False
                        break
                if not all_cwe88_safe:
                    break
                for pvs in cs88.protocol_arg_vars:
                    if not all(_has_proto_guard(v) for v in pvs):
                        all_cwe88_safe = False
                        break
                if not all_cwe88_safe:
                    break
                for ovs in cs88.option_bag_vars:
                    if not all(_has_bag_guard(v) for v in ovs):
                        all_cwe88_safe = False
                        break
                if not all_cwe88_safe:
                    break
            if all_cwe88_safe:
                fn_verified_guards.add("opt_safe")
            else:
                fn_verified_guards.discard("opt_safe")
                fn_verified_guards.add("opt_violated")

        # Evaluate JS/TS git task-command spread pipeline (`simple-git` `spawn.args` plugin verification)
        if fn.has_js_git_task_spread and js_spawn_args_guarded:
            fn_verified_guards.add("opt_safe")

        # Closed-world pure-`__slots__` / `__setstate__` disproof for internal `setattr(param0, k, v)` helpers
        if not fn.is_exported and fn.dynamic_setattr_param0:
            sites_p0 = direct_call_sites.get(fn.func_id) or []
            if sites_p0 and all(
                (c_fn.class_name in pure_slots_classes and (c_call.arg0_is_self or c_fn.is_protocol_hook))
                for c_fn, c_call in sites_p0
            ):
                fn_verified_guards.add("slot_safe")

        # Pinpoint atomic path-constraint contradiction disproof (`P(C) ∩ N(C) != ∅`)
        if fn.infeasible_sink_pruned:
            fn_verified_guards.add("infeasible_path")
            const_disproofs_out.append(
                {
                    "rel_path": fn.rel_path,
                    "start_line": fn.start_line,
                    "method_name": fn.method_name,
                    "disproof_kind": "infeasible_path",
                    "overwritten_vars": [],
                }
            )

        # Mark non-public-reachable internal helpers for Dual K4 `LATENT_VIOLATED` stratification
        if fn.func_id not in public_reachable and not fn.infeasible_sink_pruned and "slot_safe" not in fn_verified_guards:
            fn_verified_guards.add("latent_boundary")

        if fn_verified_guards:
            verified_guards_out.append(
                {
                    "rel_path": fn.rel_path,
                    "start_line": fn.start_line,
                    "method_name": fn.method_name,
                    "guards": sorted(fn_verified_guards),
                }
            )

        if had_sink_stmt and all_sinks_const_overwritten and var_const_overwritten:
            const_disproofs_out.append(
                {
                    "rel_path": fn.rel_path,
                    "start_line": fn.start_line,
                    "method_name": fn.method_name,
                    "disproof_kind": "const_overwrite",
                    "overwritten_vars": sorted(var_const_overwritten),
                }
            )

    vg_by_key: dict[tuple[str, int, str], set[str]] = {
        (v["rel_path"], v["start_line"], v["method_name"]): set(v["guards"])
        for v in verified_guards_out
    }
    existing_disproofs = {
        (d["rel_path"], d["start_line"], d["method_name"]) for d in const_disproofs_out
    }
    for fn in funcs:
        if fn.is_entry or incoming_calls_count[fn.func_id] < 1:
            continue
        has_local_sink = any(isinstance(s, _SinkStmt) for s in fn.stmts)
        if not has_local_sink:
            continue
        if not fn.is_exported or not fn.is_entry:
            dkey = (fn.rel_path, fn.start_line, fn.method_name)
            if incoming_all_const.get(fn.func_id, False) and not fn.is_exported and dkey not in existing_disproofs:
                existing_disproofs.add(dkey)
                const_disproofs_out.append(
                    {
                        "rel_path": fn.rel_path,
                        "start_line": fn.start_line,
                        "method_name": fn.method_name,
                        "disproof_kind": "const_overwrite",
                        "overwritten_vars": list(fn.params[:4]),
                    }
                )
            cg = incoming_common_guards.get(fn.func_id)
            if cg:
                vg_by_key.setdefault(dkey, set()).update(cg)

    merged_vg = [
        {"rel_path": rel, "start_line": sln, "method_name": mn, "guards": sorted(gs), "py_js": True}
        for (rel, sln, mn), gs in vg_by_key.items()
        if gs
    ]
    return findings, merged_vg, const_disproofs_out, unresolved_ext_hits


_PY_IMPORT_EXTRACT_RE = re.compile(
    r"^[ \t]*(?:from[ \t]+([A-Za-z0-9_.]+)[ \t]+import[ \t]+([^#\n]+)|import[ \t]+([A-Za-z0-9_., \t]+))",
    re.MULTILINE,
)
_PY_ACTIVE_PARTICIPANT_RE = re.compile(
    r"(?:@\s*[A-Za-z_]|\b(?:request|req|Depends|input|argv|environ|subprocess|popen|system|"
    r"pickle|cPickle|dill|cloudpickle|marshal|yaml|torch|eval|exec|render_template_string|"
    r"from_string|Template|SandboxedEnvironment|ImmutableSandboxedEnvironment|execute|RawSQL|"
    r"open|send_file|FileResponse|rmtree|unlink|remove|"
    r"requests|urlopen|httpx|setattr|__dict__|realpath|commonpath|shlex|escape|secure_filename|"
    r"SafeLoader|urlparse|git|tar|gtar|bsdtar|rsync|curl|wget|ssh|scp|sftp|find|create_subprocess_exec|check_unsafe)\b)"
)


def _select_active_py_files(source_root: Path, py_rels: list[str]) -> list[str]:
    """Sound closed-world filter: keep `.py` files that are imported anywhere OR contain sources/entries/sinks/guards."""
    if len(py_rels) <= 40:
        return py_rels

    raw_by_rel: dict[str, str] = {}
    imported_tokens: set[str] = set()
    for rel in py_rels:
        fp = source_root / rel
        try:
            txt = fp.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        if "def " not in txt:
            continue
        raw_by_rel[rel] = txt
        for m in _PY_IMPORT_EXTRACT_RE.finditer(txt):
            if m.group(1):
                mod = m.group(1).lstrip(".")
                if mod:
                    imported_tokens.add(mod)
                    imported_tokens.add(mod.rsplit(".", 1)[-1])
                for item in m.group(2).split(","):
                    tok = item.strip().split(" as ", 1)[0].strip()
                    if tok and tok != "*":
                        imported_tokens.add(tok)
            elif m.group(3):
                for item in m.group(3).split(","):
                    mod = item.strip().split(" as ", 1)[0].strip()
                    if mod:
                        imported_tokens.add(mod)
                        imported_tokens.add(mod.rsplit(".", 1)[-1])

    kept: list[str] = []
    for rel, txt in raw_by_rel.items():
        mod_key = _py_module_key_from_rel(rel)
        stem = Path(rel).stem
        if (
            mod_key in imported_tokens
            or stem in imported_tokens
            or _PY_ACTIVE_PARTICIPANT_RE.search(txt)
        ):
            kept.append(rel)
    return kept


def analyze_py_js_ir_ssa(
    source_root: Path,
    py_js_rel_files: list[str],
    *,
    max_hops: int = 12,
    external_summaries: dict[str, dict[str, Any]] | None = None,
    auto_eig_second_pass: bool = True,
) -> dict[str, Any]:
    """Run multi-hop Tarjan SCC IR/SSA taint, guard & constant-disproof analysis across Python and JS/TS."""
    funcs: list[_IrFunc] = []
    class_bases: dict[str, list[str]] = {}

    py_only = [r for r in py_js_rel_files if Path(r).suffix.lower() == ".py"]
    js_only = [r for r in py_js_rel_files if Path(r).suffix.lower() in {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}]
    active_py = set(_select_active_py_files(source_root, py_only))

    for rel in py_only:
        if rel not in active_py:
            continue
        fp = source_root / rel
        if fp.is_file():
            funcs.extend(_lower_python_file(fp, rel, class_bases))
    raw_js_by_rel: dict[str, str] = {}
    for rel in js_only:
        fp = source_root / rel
        if fp.is_file():
            try:
                if fp.stat().st_size <= 400_000:
                    raw_js_by_rel[rel] = fp.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                pass
            funcs.extend(_lower_js_ts_file(fp, rel, class_bases))
    js_spawn_args_guarded = _has_verified_js_spawn_args_guard(raw_js_by_rel)

    if not funcs:
        return {
            "findings": [],
            "verified_guards": [],
            "ssa_const_disproofs": [],
            "auto_verified_summaries": {},
            "external_eig_summaries": [],
            "stats": {"py_js_functions_lowered": 0, "py_js_sccs": 0},
        }

    resolver = _CallResolver(funcs, class_bases)
    idx_of = {f.func_id: i for i, f in enumerate(funcs)}

    adj: list[list[int]] = [[] for _ in range(len(funcs))]
    for i, fn in enumerate(funcs):
        seen_c: set[int] = set()
        for st in fn.stmts:
            calls_in_st: list[_IrCall] = []
            if isinstance(st, _AssignStmt):
                calls_in_st.extend(st.calls)
            elif isinstance(st, _GuardStmt):
                calls_in_st.extend(c for c, _ in st.guard_calls)
            elif isinstance(st, _CallStmt):
                calls_in_st.append(st.call)
            elif isinstance(st, _SinkStmt):
                calls_in_st.extend(st.inline_calls)
            elif isinstance(st, _ReturnStmt):
                calls_in_st.extend(st.ret_calls)
            for c in calls_in_st:
                for cal in resolver.resolve(fn, c):
                    j = idx_of.get(cal.func_id)
                    if j is not None and j != i and j not in seen_c:
                        seen_c.add(j)
                        adj[i].append(j)

    sccs = _tarjan_scc_py(len(funcs), adj)

    def _run_scc_pass(active_ext: dict[str, dict[str, Any]]) -> dict[str, _FuncSummary]:
        sums: dict[str, _FuncSummary] = {f.func_id: _FuncSummary() for f in funcs}
        for comp in sccs:
            max_iter = 1 if len(comp) == 1 else min(6, len(comp) + 2)
            for _ in range(max_iter):
                changed = False
                for f_idx in comp:
                    fn = funcs[f_idx]
                    old_s = sums[fn.func_id]
                    new_s = _solve_single_func_summary(fn, resolver, sums, active_ext, max_hops=max_hops)
                    if (
                        new_s.validator_param_guards != old_s.validator_param_guards
                        or new_s.bool_pred_param_guards != old_s.bool_pred_param_guards
                        or new_s.return_sanitized_guards != old_s.return_sanitized_guards
                        or new_s.param_to_return != old_s.param_to_return
                        or len(new_s.param_sinks) != len(old_s.param_sinks)
                    ):
                        sums[fn.func_id] = new_s
                        changed = True
                if not changed:
                    break
        return sums

    active_ext: dict[str, dict[str, Any]] = dict(external_summaries or {})
    summaries = _run_scc_pass(active_ext)
    findings, verified_guards, const_disproofs, unresolved_hits = _evaluate_entry_and_disproofs(
        funcs, resolver, summaries, active_ext, max_hops=max_hops, js_spawn_args_guarded=js_spawn_args_guarded
    )

    auto_verified: dict[str, dict[str, Any]] = {}
    eig_candidates: list[dict[str, Any]] = []
    for ext_sym, hit_cnt in unresolved_hits.most_common(25):
        eig_score = round(math.log2(1.0 + hit_cnt) * 0.85, 4)
        eig_candidates.append({"symbol": ext_sym, "call_sites": hit_cnt, "eig_bits": eig_score})
        if auto_eig_second_pass and ext_sym not in active_ext:
            bare_ext = ext_sym.rsplit(".", 1)[-1]
            cand_spec = _KNOWN_EXTERNAL_SANITIZER_SPECS.get(ext_sym) or _KNOWN_EXTERNAL_SANITIZER_SPECS.get(bare_ext)
            if cand_spec is not None:
                ok, _ = verify_external_summary_spec(ext_sym, cand_spec, trust_tier="auto_eig")
                if ok:
                    auto_verified[ext_sym] = dict(cand_spec)

    if auto_verified:
        merged_ext = {**active_ext, **auto_verified}
        summaries = _run_scc_pass(merged_ext)
        findings, verified_guards, const_disproofs, _ = _evaluate_entry_and_disproofs(
            funcs, resolver, summaries, merged_ext, max_hops=max_hops, js_spawn_args_guarded=js_spawn_args_guarded
        )

    return {
        "findings": findings,
        "verified_guards": verified_guards,
        "ssa_const_disproofs": const_disproofs,
        "auto_verified_summaries": auto_verified,
        "external_eig_summaries": eig_candidates,
        "stats": {
            "py_js_functions_lowered": len(funcs),
            "py_js_sccs": len(sccs),
            "py_js_multihop_findings": len(findings),
            "py_js_verified_guards": len(verified_guards),
            "py_js_const_disproofs": len(const_disproofs),
        },
    }
