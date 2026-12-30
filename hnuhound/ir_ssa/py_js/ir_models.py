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

from ...java_parser import find_matching_brace_c_style, offset_to_line
from ...js_parser import is_js_bundle_file
from ...python_parser import _heal_python_source
from ..comparator_kernel import verify_external_summary_spec
from ..domain import _tarjan_scc_py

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
    arg_inline_guards: list[set[str]] = field(default_factory=list)
    kw_inline_guards: dict[str, set[str]] = field(default_factory=dict)


def _align_call_arg_inline_guards(call: _IrCall, callee_params: list[str], param_idx: int) -> set[str]:
    if param_idx < len(call.arg_vars):
        return call.arg_inline_guards[param_idx] if param_idx < len(call.arg_inline_guards) else set()
    if param_idx < len(callee_params):
        pname = callee_params[param_idx]
        if pname in call.kw_inline_guards:
            return call.kw_inline_guards[pname]
    return set()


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


@dataclass(slots=True)
class _BranchStmt:
    line: int
    then_stmts: list["_Stmt"] = field(default_factory=list)
    else_stmts: list["_Stmt"] = field(default_factory=list)
    then_exits: bool = False
    else_exits: bool = False
    idempotent_lazy_init: bool = False


_Stmt = _AssignStmt | _GuardStmt | _CallStmt | _SinkStmt | _ReturnStmt | _RaiseStmt | _BranchStmt


def _iter_all_stmts(stmts: list[_Stmt]):
    for st in stmts:
        yield st
        if isinstance(st, _BranchStmt):
            yield from _iter_all_stmts(st.then_stmts)
            yield from _iter_all_stmts(st.else_stmts)


def _iter_all_calls_in_stmts(stmts: list[_Stmt]):
    for st in _iter_all_stmts(stmts):
        if isinstance(st, _AssignStmt):
            yield from st.calls
        elif isinstance(st, _GuardStmt):
            for c, _ in st.guard_calls:
                yield c
        elif isinstance(st, _CallStmt):
            yield st.call
        elif isinstance(st, _SinkStmt):
            yield from st.inline_calls
        elif isinstance(st, _ReturnStmt):
            yield from st.ret_calls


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
    ffi_sink_meta: dict[str, Any] | None = None


@dataclass(slots=True)
class _FuncSummary:
    validator_param_guards: dict[int, set[str]] = field(default_factory=dict)
    bool_pred_param_guards: dict[int, set[str]] = field(default_factory=dict)
    return_sanitized_guards: set[str] = field(default_factory=set)
    param_to_return: set[int] = field(default_factory=set)
    param_sinks: list[_ParamSinkFlow] = field(default_factory=list)

__all__ = [k for k in list(globals()) if not k.startswith("__")]
