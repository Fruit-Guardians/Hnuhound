"""JS/TS prototype pollution automaton, POIV gadget pairing, CWE-88, and Electron postMessage checks."""

from __future__ import annotations

import re
from typing import Any

from ..models import SurfaceNode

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

    # Pattern B: Recursive merge / deep-assign (`for (k in src)` + `target[k] = ...` + recursive/nested merge)
    # Scope loop_keys & nested-read checks to a local window preceding each write so unrelated
    # functions in a `<top-level>` module node never cross-trigger on benign `kept[key] = value`.
    for wm in _JS_RECURSIVE_MERGE_WRITE_RE.finditer(code):
        base, key, rhs = wm.group(1), wm.group(2), wm.group(3)
        local_prefix = code[max(0, wm.start() - 1200) : wm.start()]
        local_loop_keys = {g for m in _JS_LOOP_KEY_RE.finditer(local_prefix) for g in m.groups() if g}
        if key not in local_loop_keys:
            continue
        has_self_recursion = bool(
            method_name
            and method_name != "<top-level>"
            and re.search(rf"\b{re.escape(method_name)}\s*\(", code[code.find("{") + 1 :] if "{" in code else code)
        )
        has_nested_read = bool(re.search(rf"\b{re.escape(base)}\s*\[\s*{re.escape(key)}\s*\]", local_prefix))
        rhs_merges_key = bool(
            re.search(rf"\[\s*{re.escape(key)}\s*\]|\bObject\.assign\s*\(|\|\|\s*\{{\s*\}}", rhs)
        )
        if has_self_recursion or (has_nested_read and rhs_merges_key):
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


from ..ir_ssa.py_js_multihop import (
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
