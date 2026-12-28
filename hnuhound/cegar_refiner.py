"""Demand-Driven Mini-CEGAR Deep Refiner & Non-Code Security Metadata Injector (v1.7.0).

Supplies genuinely NEW static information (ΔI > 0) into Hnuhound's closed-loop Kalman
controller without re-consuming Pass-0 evidence (zero double-counting):

1. Non-Code Security Metadata Injector (`extract_security_metadata`):
   Parses non-code trust-boundary configurations ignored in Pass 0:
   - OpenHarmony `*.idl` (declared remote IPC interface methods), `sa_profile/*.json`
     (`process`, `distributed`, `extension`), and `*.cfg` (`uid`, `caps`, privileged permissions).
   - Android `*file_paths*.xml` (`<root-path>`, `<external-path>` broad FileProvider exposures)
     and `network_security_config.xml` (`cleartextTrafficPermitted="true"`, user CAs).
   - Web global auth middleware (`app.use(auth...)`, `router.use(verifyJwt...)`, `->middleware('auth')`).

2. Demand-Driven Mini-CEGAR Inter-Procedural Refiner (`run_demand_driven_cegar`):
   Clarke et al. (CAV 2000, CEGAR) — runs lazily ONLY on the Top-M highest-EIG UNPROVEN
   probes (tracking `probed_ids` across rounds so Round 2 probes the NEXT unprobed batch):
   - Pre-call line-order dominator guard verification (`guard_line < call_line` across all callers).
   - 2-hop caller call-site argument origin tracing (tainted external source vs const/enum origin).
   - Callee body drill-down into custom `Check*`/`Verify*`/`Validate*`/`Safe*` helper definitions.
   - Sibling header / class declaration `const` / `constexpr` / `static final` field invariant checks.
"""

from __future__ import annotations

import json
import os
import re
from collections import Counter
from pathlib import Path
from typing import Any

from .cybernetics import RuntimeObservation, recommend_next_probes
from .disproof import _GUARD_CATEGORY_PATTERNS, _SIGNAL_TO_DISCHARGE_GUARDS
from .fs_walk import ALWAYS_SKIP_DIRS
from .models import SurfaceNode
from .rust_bridge import rust_scan_callsites

# ===========================================================================
# 1. NON-CODE SECURITY METADATA INJECTOR (IDL / SA / CFG / XML / MIDDLEWARE)
# ===========================================================================

_IDL_METHOD_RE = re.compile(
    r"(?:\[\s*ipccode\s+\d+\s*\]\s*)?"
    r"(?:void|int|long|boolean|bool|String|float|double|[\w.<>\[\]]+)\s+"
    r"([A-Za-z_]\w{3,})\s*\([^;{}]{0,300}\)\s*;"
)
_FILE_PATHS_BROAD_RE = re.compile(
    r"<(root-path|external-path|external-files-path|files-path)\b[^>]*\bpath\s*=\s*\"(\s*|\.|/|\\)\"",
    re.IGNORECASE,
)
_NETSEC_WEAK_RE = re.compile(
    r"cleartextTrafficPermitted\s*=\s*\"true\"|<certificates\s+[^>]*src\s*=\s*\"user\"",
    re.IGNORECASE,
)
_WEB_GLOBAL_AUTH_RE = re.compile(
    r"(?:\b(?:app|router)\.use\s*\([^;\n]{0,120}\b(?:auth|jwt|verifyToken|requireLogin|ensureAuth|passport)\w*|"
    r"->middleware\s*\(\s*['\"](?:auth|jwt|verified|can:)[^'\"]*['\"])",
    re.IGNORECASE,
)
_HIGH_PRIV_CAPS: frozenset[str] = frozenset(
    {"CAP_DAC_OVERRIDE", "CAP_SYS_ADMIN", "CAP_CHOWN", "CAP_SETUID", "CAP_SETGID", "CAP_NET_ADMIN", "CAP_SYS_PTRACE"}
)


def extract_security_metadata(
    source_root: Path,
    nodes: list[SurfaceNode],
    *,
    max_depth: int = 5,
) -> tuple[list[RuntimeObservation], dict[str, Any]]:
    """Discover non-code security configurations and synthesize new Kalman observations."""
    root = source_root.resolve() if source_root.is_dir() else source_root.parent.resolve()
    if not root.is_dir():
        return [], {"enabled": False, "reason": "no_directory"}

    idl_methods: set[str] = set()
    sa_profiles: list[dict[str, Any]] = []
    service_cfgs: list[dict[str, Any]] = []
    android_fileprovider_broad: list[str] = []
    android_netsec_weak: list[str] = []
    web_auth_middleware_files: set[str] = set()

    base_depth = len(root.parts)
    for dirpath, dirnames, filenames in os.walk(root):
        cur = Path(dirpath)
        rel_depth = len(cur.parts) - base_depth
        dirnames[:] = [d for d in sorted(dirnames) if d.lower() not in ALWAYS_SKIP_DIRS]
        if rel_depth >= max_depth:
            dirnames[:] = []

        dir_low = cur.as_posix().lower()
        for fname in sorted(filenames):
            low = fname.lower()
            fpath = cur / fname
            try:
                if fpath.stat().st_size > 256_000:
                    continue
            except OSError:
                continue

            if low.endswith(".idl"):
                try:
                    txt = fpath.read_text(encoding="utf-8", errors="ignore")
                    for m in _IDL_METHOD_RE.finditer(txt):
                        idl_methods.add(m.group(1))
                except OSError:
                    pass
            elif low.endswith(".json") and ("sa_profile" in dir_low or "profile" in dir_low):
                try:
                    data = json.loads(fpath.read_text(encoding="utf-8", errors="ignore"))
                    if isinstance(data, dict) and isinstance(data.get("systemability"), list):
                        proc_name = str(data.get("process") or "")
                        for sa in data["systemability"]:
                            if isinstance(sa, dict):
                                sa_profiles.append(
                                    {
                                        "file": fpath.relative_to(root).as_posix(),
                                        "process": proc_name,
                                        "sa_id": sa.get("name"),
                                        "distributed": bool(sa.get("distributed")),
                                        "libpath": str(sa.get("libpath") or ""),
                                        "extensions": sa.get("extension") or [],
                                    }
                                )
                except (OSError, ValueError):
                    pass
            elif low.endswith(".cfg"):
                try:
                    data = json.loads(fpath.read_text(encoding="utf-8", errors="ignore"))
                    if isinstance(data, dict) and isinstance(data.get("services"), list):
                        for svc in data["services"]:
                            if isinstance(svc, dict):
                                caps = [str(c) for c in (svc.get("caps") or [])]
                                perms = [str(p) for p in (svc.get("permission") or [])]
                                service_cfgs.append(
                                    {
                                        "file": fpath.relative_to(root).as_posix(),
                                        "name": str(svc.get("name") or ""),
                                        "uid": str(svc.get("uid") or ""),
                                        "caps": caps,
                                        "high_priv_caps": sorted(set(caps) & _HIGH_PRIV_CAPS),
                                        "permissions_count": len(perms),
                                        "secon": str(svc.get("secon") or ""),
                                    }
                                )
                except (OSError, ValueError):
                    pass
            elif low.endswith(".xml") and ("file_path" in low or "provider_path" in low):
                try:
                    txt = fpath.read_text(encoding="utf-8", errors="ignore")
                    for m in _FILE_PATHS_BROAD_RE.finditer(txt):
                        android_fileprovider_broad.append(f"{fpath.relative_to(root).as_posix()}:<{m.group(1)}>")
                except OSError:
                    pass
            elif low == "network_security_config.xml":
                try:
                    txt = fpath.read_text(encoding="utf-8", errors="ignore")
                    if _NETSEC_WEAK_RE.search(txt):
                        android_netsec_weak.append(fpath.relative_to(root).as_posix())
                except OSError:
                    pass
            elif low.endswith((".js", ".ts", ".php")) and ("route" in low or "app." in low or "server." in low or "routes" in dir_low):
                try:
                    txt = fpath.read_text(encoding="utf-8", errors="ignore")
                    if _WEB_GLOBAL_AUTH_RE.search(txt):
                        web_auth_middleware_files.add(fpath.relative_to(root).as_posix())
                except OSError:
                    pass

    observations: list[RuntimeObservation] = []
    meta_hits: Counter[str] = Counter()

    # Check whether the repo runs in a high-privilege daemon (`root`, `foundation`, or Linux CAPs)
    has_distributed_sa = any(sa.get("distributed") for sa in sa_profiles)
    has_high_priv_service = any(
        (cfg.get("uid") in {"root", "system", "foundation"} or bool(cfg.get("high_priv_caps")))
        for cfg in service_cfgs
    ) or any(sa.get("process") in {"foundation", "root"} for sa in sa_profiles)

    for n in nodes:
        # 1. OpenHarmony IDL declared remote IPC method -> confirmed exposed IPC surface
        if idl_methods and n.method_name in idl_methods and not n.context.get("is_client_proxy"):
            n.context["metadata_idl_exposed"] = True
            observations.append(
                RuntimeObservation(
                    event_type="hit",
                    target_node_id=n.node_id,
                    target_symbol=n.symbol,
                    count=25,
                    detail="idl_remote_ipc",
                    z_obs=2.15,
                    obs_variance=0.75,
                )
            )
            meta_hits["idl_remote_ipc"] += 1

        # 2. High-privilege OpenHarmony SA / Linux capability context -> enrich node metadata
        if (has_high_priv_service or has_distributed_sa) and (
            n.method_name == "OnRemoteRequest" or "ipc_deserialization" in n.signals or "kernel_driver_io" in n.signals
        ) and not n.context.get("is_client_proxy"):
            n.context["metadata_high_priv_service"] = {
                "distributed_sa": has_distributed_sa,
                "high_priv_daemon": has_high_priv_service,
            }
            if has_distributed_sa:
                observations.append(
                    RuntimeObservation(
                        event_type="hit",
                        target_node_id=n.node_id,
                        target_symbol=n.symbol,
                        count=40,
                        detail="distributed_sa_surface",
                        z_obs=2.35,
                        obs_variance=0.80,
                    )
                )
                meta_hits["distributed_sa_surface"] += 1

        # 3. Android broad FileProvider path XML exposure
        if android_fileprovider_broad and "path_file_zip" in n.signals:
            n.context["metadata_fileprovider_broad"] = android_fileprovider_broad[:4]
            observations.append(
                RuntimeObservation(
                    event_type="tainted_arg",
                    target_node_id=n.node_id,
                    target_symbol=n.symbol,
                    count=1,
                    detail="fileprovider_broad_xml",
                    z_obs=2.55,
                    obs_variance=0.65,
                )
            )
            meta_hits["fileprovider_broad_xml"] += 1

        # 4. Android weak network_security_config.xml
        if android_netsec_weak and ("tls_crypto_config" in n.signals or "webview_config" in n.signals):
            n.context["metadata_weak_netsec_xml"] = android_netsec_weak[:2]
            observations.append(
                RuntimeObservation(
                    event_type="hit",
                    target_node_id=n.node_id,
                    target_symbol=n.symbol,
                    count=10,
                    detail="weak_network_security_config",
                    z_obs=1.90,
                    obs_variance=0.90,
                )
            )
            meta_hits["weak_network_security_config"] += 1

        # 5. Web global auth middleware protecting route file
        if web_auth_middleware_files and n.file_path in web_auth_middleware_files and "http_route_entry" in n.signals:
            n.context["metadata_global_auth_middleware"] = True
            observations.append(
                RuntimeObservation(
                    event_type="guard_triggered",
                    target_node_id=n.node_id,
                    target_symbol=n.symbol,
                    count=1,
                    detail="global_auth_middleware",
                    z_obs=-2.20,
                    obs_variance=0.70,
                )
            )
            meta_hits["global_auth_middleware"] += 1

    meta = {
        "enabled": True,
        "idl_methods_found": len(idl_methods),
        "sa_profiles_found": len(sa_profiles),
        "service_cfgs_found": len(service_cfgs),
        "has_distributed_sa": has_distributed_sa,
        "has_high_priv_service": has_high_priv_service,
        "service_privileges": [
            {
                "name": c["name"],
                "uid": c["uid"],
                "high_priv_caps": c["high_priv_caps"],
                "permissions_count": c["permissions_count"],
            }
            for c in service_cfgs[:6]
        ],
        "android_broad_fileproviders": len(android_fileprovider_broad),
        "android_weak_netsec": len(android_netsec_weak),
        "web_auth_middleware_files": len(web_auth_middleware_files),
        "metadata_observations_emitted": len(observations),
        "by_type": dict(meta_hits.most_common()),
    }
    return observations, meta


# ===========================================================================
# 2. DEMAND-DRIVEN MINI-CEGAR DEEP REFINER (ON TOP-M HIGHEST-EIG PROBES ONLY)
# ===========================================================================

_UNTRUSTED_EXPR_RE = re.compile(
    r"(?:\b(?:ReadString|ReadUint32|ReadInt32|ReadUint64|ReadBuffer|ReadRawData|ReadParcelable|"
    r"ReadFileDescriptor|ReadCString|Unmarshalling|getIntent|getData|getDataString|getStringExtra|"
    r"getParcelableExtra|getQueryParameter|napi_get_value_\w+|GetStringUTFChars|copy_from_user|"
    r"recv|recvfrom|fread|getenv)\s*\(|\$_(?:GET|POST|REQUEST|COOKIE|FILES)\b|\b(?:req|ctx)\.(?:query|body|params)\b)"
)
_CONST_EXPR_RE = re.compile(
    r"""^\s*(?:(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')|-?\d+(?:\.\d+)?[uUlLfF]?|0x[0-9a-fA-F]+[uUlL]?|"""
    r"""true|false|null|nullptr|NULL|sizeof\s*\([^)]+\)|(?:[A-Za-z_]\w*(?:::|\.))?[A-Z][A-Z0-9_]{2,})\s*$"""
)
_HELPER_CALL_RE = re.compile(
    r"\b((?:Check|Verify|Validate|Safe|Canonical|IsValid|Sanitize|Filter|Ensure|Guard)[A-Za-z0-9_]{2,})\s*\("
)
_VALIDATOR_BODY_EVIDENCE_RE = re.compile(
    r"(?:\breturn\s+(?:false|ERR_[A-Z0-9_]+|MSERR_[A-Z0-9_]+|-1|nullptr|NULL)\b|"
    r"\b(?:PathToRealPath|realpath|getCanonicalPath|VerifyPermission|VerifyCallingPermission\w*|"
    r"CheckPermission|IsSystemApp|MAX_[A-Z0-9_]+|INT_MAX|UINT32_MAX|SIZE_MAX|SafeMul|CheckOverflow)\b)"
)
_CONST_DECL_RE = re.compile(
    r"\b(?:static\s+final|constexpr|const\s+(?:std::string|char\s*\*|int|uint\w+|size_t))\s+([A-Za-z_]\w*)\b"
)
# Generic/polymorphic method names that collide across unrelated classes in cross-file text search
_GENERIC_CROSS_FILE_METHODS: frozenset[str] = frozenset(
    {
        "ReadInt32", "ReadUint32", "ReadInt64", "ReadUint64", "ReadString", "ReadBool",
        "ReadBuffer", "ReadRawData", "ReadParcelable", "ReadFileDescriptor", "ReadCString",
        "ReadFloat", "ReadDouble", "ReadAt", "Read", "Write", "WriteInt32", "WriteUint32",
        "WriteString", "WriteBool", "Unmarshalling", "Marshalling", "OnRemoteRequest",
        "Init", "Create", "Destroy", "Release", "Reset", "Start", "Stop", "Pause", "Resume",
        "Close", "Open", "Clear", "Flush", "Update", "Delete", "Remove", "Process",
        "Execute", "Handle", "Parse", "Build", "Check", "Verify", "Validate", "ToString",
        "Equals", "HashCode", "GetData", "SetData", "SendRequest", "OnReceive", "Run",
    }
)
_QUALIFIER_BEFORE_CALL_RE = re.compile(r"([A-Za-z_]\w*)\s*::\s*$")


def _split_top_args(arg_str: str) -> list[str]:
    parts: list[str] = []
    cur: list[str] = []
    in_q = ""
    depth = 0
    for ch in arg_str:
        if in_q:
            cur.append(ch)
            if ch == in_q:
                in_q = ""
            continue
        if ch in ('"', "'"):
            in_q = ch
            cur.append(ch)
        elif ch in "([":
            depth += 1
            cur.append(ch)
        elif ch in ")]":
            depth = max(0, depth - 1)
            cur.append(ch)
        elif ch == "," and depth == 0:
            parts.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    if cur:
        parts.append("".join(cur).strip())
    return [p for p in parts if p]


def _analyze_call_site_window(
    prefix_before_call: str,
    arg_str: str,
    needed_cats: set[str],
) -> tuple[bool, bool, bool]:
    """Analyze one call site's preceding lines and argument expressions.

    Returns `(is_pre_guarded, has_tainted_arg, is_all_const)`.
    """
    is_pre_guarded = bool(
        needed_cats
        and any(
            _GUARD_CATEGORY_PATTERNS[cat].search(prefix_before_call)
            for cat in needed_cats
            if cat in _GUARD_CATEGORY_PATTERNS
        )
    )
    args = _split_top_args(arg_str)
    if not args:
        return is_pre_guarded, False, True

    any_tainted = False
    all_args_const = True
    for arg in args:
        if _UNTRUSTED_EXPR_RE.search(arg):
            any_tainted = True
            all_args_const = False
            continue
        if _CONST_EXPR_RE.match(arg):
            continue
        ident_m = re.match(r"^(?:&|\*)?([A-Za-z_]\w*)$", arg.strip())
        if ident_m:
            var = ident_m.group(1)
            assign_re = re.compile(rf"\b{re.escape(var)}\s*=\s*([^\n;]+)")
            assigns = assign_re.findall(prefix_before_call)
            if assigns:
                last_rhs = assigns[-1].strip()
                if _UNTRUSTED_EXPR_RE.search(last_rhs):
                    any_tainted = True
                    all_args_const = False
                    continue
                if _CONST_EXPR_RE.match(last_rhs):
                    continue
            if re.search(rf"\b(?:constexpr|const\s+[\w:<>*\s]+)\s+{re.escape(var)}\s*=", prefix_before_call):
                continue
            all_args_const = False
        else:
            all_args_const = False
    return is_pre_guarded, any_tainted, (all_args_const and not any_tainted)


def _build_repo_symbol_and_callsite_index(
    source_root: Path,
    rel_files: list[str],
    target_method_names: set[str],
    *,
    index_validators: bool = True,
    max_files_scan: int = 100_000,
    file_texts: dict[str, str] | None = None,
) -> tuple[dict[str, list[dict[str, Any]]], dict[str, str]]:
    """Single-pass repo-wide index of cross-file call sites AND custom validator bodies.

    Eliminates Pass-0's same-file blind spot: discovers untagged callers across ALL
    files (capturing the exact call line, preceding 15 lines, and call expression) AND
    indexes definitions of `Check*`/`Verify*`/`Validate*`/`Safe*`/`Canonical*` helpers.
    """
    call_sites_by_method: dict[str, list[dict[str, Any]]] = {}
    validator_bodies: dict[str, str] = {}
    if not rel_files:
        return call_sites_by_method, validator_bodies

    filtered_names = sorted(
        m for m in target_method_names if len(m) >= 6 and m not in _GENERIC_CROSS_FILE_METHODS
    )
    if not filtered_names and not index_validators:
        return call_sites_by_method, validator_bodies
    call_pat = (
        re.compile(r"\b(" + "|".join(re.escape(m) for m in filtered_names) + r")\s*\(([^)\n]{0,220})\)")
        if filtered_names
        else None
    )
    validator_def_pat = re.compile(
        r"^[ \t]*(?:(?:public|protected|private|static|inline|virtual|const)\s+)*"
        r"(?:[\w:<>&*,$.\[\]]+[ \t]+)?"
        r"(?:[A-Za-z_]\w*::)?"
        r"((?:Check|Verify|Validate|Safe|Canonical|IsValid|Sanitize|Filter|Ensure|Guard)[A-Za-z0-9_]{2,})"
        r"[ \t]*\([^;{}]{0,260}\)[^{;]{0,60}\{",
        re.MULTILINE,
    )
    def_prefix_re = re.compile(
        r"(?:public|protected|private|static|final|inline|virtual|void|bool|boolean|int|int32_t|uint32_t|long|size_t|String|ErrCode)\s+$"
    )

    root = source_root.resolve() if source_root.is_dir() else source_root.parent.resolve()
    cached = file_texts or {}
    for rel in rel_files[:max_files_scan]:
        if rel in cached:
            text = cached[rel]
        else:
            fpath = root / rel
            try:
                if not fpath.is_file() or fpath.stat().st_size > 512_000:
                    continue
                text = fpath.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue

        # 1. Index cross-file validator function bodies (first 900 chars of each definition)
        if index_validators:
            for vm in validator_def_pat.finditer(text):
                vname = vm.group(1)
                if vname not in validator_bodies:
                    body_win = text[vm.start() : min(len(text), vm.start() + 900)]
                    if _VALIDATOR_BODY_EVIDENCE_RE.search(body_win):
                        validator_bodies[vname] = body_win

        # 2. Index cross-file call sites for CEGAR probe target methods
        if call_pat is None or not call_pat.search(text):
            continue
        lines = text.splitlines()
        for idx, line in enumerate(lines, start=1):
            for cm in call_pat.finditer(line):
                mname = cm.group(1)
                after = line[cm.end() :].lstrip()
                if after.startswith("{") or after.startswith("throws ") or after.startswith("const {"):
                    continue
                before = line[: cm.start()]
                if def_prefix_re.search(before):
                    continue
                bucket = call_sites_by_method.setdefault(mname, [])
                if len(bucket) >= 12:
                    continue
                win_start = max(0, idx - 16)
                prefix = "\n".join(lines[win_start : idx - 1]) + "\n" + before
                last_brace = prefix.rfind("\n}")
                if last_brace != -1:
                    prefix = prefix[last_brace + 2 :]
                qm = _QUALIFIER_BEFORE_CALL_RE.search(before)
                scope_qual = qm.group(1) if qm else ""
                bucket.append(
                    {
                        "file_path": rel,
                        "line": idx,
                        "call_expr": cm.group(0)[:140],
                        "arg_str": cm.group(2),
                        "prefix": prefix,
                        "scope_qual": scope_qual,
                    }
                )

    return call_sites_by_method, validator_bodies


def _trace_caller_call_sites(
    target: SurfaceNode,
    callers: list[SurfaceNode],
    same_file_text: str = "",
    repo_call_sites: list[dict[str, Any]] | None = None,
) -> tuple[bool, bool, bool, list[dict[str, str]]]:
    """Inspect exact call lines across graph callers + repo-wide untagged call sites.

    Returns `(all_pre_call_guarded, any_caller_tainted_arg, all_callers_const_origin, evidence_sites)`.
    """
    if len(target.method_name) < 4:
        return False, False, False, []

    call_re = re.compile(rf"\b{re.escape(target.method_name)}\s*\(([^)\n]{{0,220}})\)")
    needed_cats: set[str] = set()
    for sig in target.signals:
        needed_cats.update(_SIGNAL_TO_DISCHARGE_GUARDS.get(sig, ()))

    callers_with_site = 0
    pre_call_guarded_cnt = 0
    any_tainted = False
    const_origin_cnt = 0
    evidence_sites: list[dict[str, str]] = []
    seen_locs: set[tuple[str, int]] = set()

    for caller in callers:
        code = caller.snippet
        m = call_re.search(code)
        if m is None:
            continue
        call_line = caller.start_line + code.count("\n", 0, m.start())
        seen_locs.add((caller.file_path, call_line))
        callers_with_site += 1
        pg, tnt, cst = _analyze_call_site_window(code[: m.start()], m.group(1), needed_cats)
        if pg:
            pre_call_guarded_cnt += 1
        if tnt:
            any_tainted = True
        if cst:
            const_origin_cnt += 1
        if len(evidence_sites) < 5:
            evidence_sites.append(
                {
                    "caller": caller.symbol,
                    "location": f"{caller.file_path}:{call_line}",
                    "call_expr": m.group(0)[:120],
                    "arg_origin": "tainted" if tnt else ("const" if cst else "unknown"),
                    "pre_guarded": str(pg).lower(),
                }
            )

    # Cross-file repo-wide untagged call sites (e.g. benign wrappers/initializers in other files)
    for site in repo_call_sites or ():
        s_fp = site["file_path"]
        s_ln = int(site["line"])
        if s_fp == target.file_path and target.start_line <= s_ln <= target.end_line:
            continue
        scope_qual = str(site.get("scope_qual") or "")
        if scope_qual and target.class_name and scope_qual != target.class_name:
            continue
        if (s_fp, s_ln) in seen_locs:
            continue
        seen_locs.add((s_fp, s_ln))
        callers_with_site += 1
        pg, tnt, cst = _analyze_call_site_window(site["prefix"], site["arg_str"], needed_cats)
        if pg:
            pre_call_guarded_cnt += 1
        if tnt:
            any_tainted = True
        if cst:
            const_origin_cnt += 1
        if len(evidence_sites) < 5:
            evidence_sites.append(
                {
                    "caller": "<cross-file-caller>",
                    "location": f"{s_fp}:{s_ln}",
                    "call_expr": site["call_expr"][:120],
                    "arg_origin": "tainted" if tnt else ("const" if cst else "unknown"),
                    "pre_guarded": str(pg).lower(),
                }
            )

    # Fallback: inspect untagged callers in the same file if repo index wasn't supplied
    if callers_with_site == 0 and same_file_text:
        lines = same_file_text.splitlines()
        for idx, line in enumerate(lines, start=1):
            if target.start_line <= idx <= target.end_line:
                continue
            m = call_re.search(line)
            if m is None:
                continue
            after = line[m.end() :].lstrip()
            if after.startswith("{") or after.startswith("throws "):
                continue
            win_start = max(0, idx - 16)
            prefix = "\n".join(lines[win_start : idx - 1]) + "\n" + line[: m.start()]
            last_brace = prefix.rfind("\n}")
            if last_brace != -1:
                prefix = prefix[last_brace + 2 :]
            callers_with_site += 1
            pg, tnt, cst = _analyze_call_site_window(prefix, m.group(1), needed_cats)
            if pg:
                pre_call_guarded_cnt += 1
            if tnt:
                any_tainted = True
            if cst:
                const_origin_cnt += 1
            if len(evidence_sites) < 5:
                evidence_sites.append(
                    {
                        "caller": "<same-file-caller>",
                        "location": f"{target.file_path}:{idx}",
                        "call_expr": m.group(0)[:120],
                        "arg_origin": "tainted" if tnt else ("const" if cst else "unknown"),
                        "pre_guarded": str(pg).lower(),
                    }
                )

    if callers_with_site == 0:
        return False, False, False, []
    return (
        pre_call_guarded_cnt == callers_with_site,
        any_tainted,
        (const_origin_cnt == callers_with_site and not any_tainted),
        evidence_sites,
    )


def _find_callee_validator_in_repo(
    target: SurfaceNode,
    nodes_by_method: dict[str, list[SurfaceNode]],
    source_root: Path,
    header_cache: dict[str, str],
    repo_validators: dict[str, str] | None = None,
) -> list[str]:
    """Drill into custom `Check*`/`Verify*`/`Safe*` helpers invoked inside `target` (same-file & cross-file)."""
    helpers = sorted(set(_HELPER_CALL_RE.findall(target.snippet)))
    if not helpers:
        return []
    confirmed: list[str] = []
    rv = repo_validators or {}
    for hname in helpers[:8]:
        if hname == target.method_name:
            continue
        if hname in rv:
            confirmed.append(hname)
            continue
        # Fast lookup among already-parsed nodes
        cands = nodes_by_method.get(hname) or []
        for cand in cands[:3]:
            if _VALIDATOR_BODY_EVIDENCE_RE.search(cand.snippet):
                confirmed.append(hname)
                break
        if hname in confirmed:
            continue
        # Fallback: inspect same file for private helper definition not tagged as a SurfaceNode
        fpath = source_root / target.file_path
        key = str(fpath)
        if key not in header_cache:
            try:
                header_cache[key] = fpath.read_text(encoding="utf-8", errors="ignore") if fpath.is_file() and fpath.stat().st_size <= 512_000 else ""
            except OSError:
                header_cache[key] = ""
        ftext = header_cache[key]
        if ftext:
            dm = re.search(rf"\b{re.escape(hname)}\s*\([^;{{}}]{{0,240}}\)[^{{;]{{0,40}}\{{", ftext)
            if dm is not None:
                body_win = ftext[dm.start() : min(len(ftext), dm.start() + 900)]
                if _VALIDATOR_BODY_EVIDENCE_RE.search(body_win):
                    confirmed.append(hname)
    return confirmed


def _check_header_const_invariants(
    target: SurfaceNode,
    source_root: Path,
    header_cache: dict[str, str],
) -> list[str]:
    """Inspect sibling header or class declaration for `const`/`constexpr`/`static final` fields used by `target`."""
    sink_vars = set((target.causal_analysis or {}).get("sink_vars") or [])
    if not sink_vars:
        return []

    rel = Path(target.file_path)
    cand_paths = [source_root / rel]
    if rel.suffix.lower() in {".cpp", ".cc", ".cxx", ".c"}:
        cand_paths.append(source_root / rel.with_suffix(".h"))
        cand_paths.append(source_root / rel.with_suffix(".hpp"))
        # Common OpenHarmony layout: `src/foo.cpp` -> `include/foo.h`
        parts = list(rel.parts)
        if "src" in parts:
            idx = parts.index("src")
            parts[idx] = "include"
            cand_paths.append(source_root / Path(*parts).with_suffix(".h"))

    const_vars: set[str] = set()
    for cp in cand_paths:
        key = str(cp)
        if key not in header_cache:
            try:
                header_cache[key] = cp.read_text(encoding="utf-8", errors="ignore") if cp.is_file() and cp.stat().st_size <= 512_000 else ""
            except OSError:
                header_cache[key] = ""
        txt = header_cache[key]
        if txt:
            for m in _CONST_DECL_RE.finditer(txt):
                const_vars.add(m.group(1))

    return sorted(sink_vars & const_vars)


def run_demand_driven_cegar(
    source_root: Path,
    nodes: list[SurfaceNode],
    directed_edges: list[tuple[str, str]],
    *,
    rel_files: list[str] | None = None,
    max_probes: int = 60,
    already_probed: set[str] | None = None,
    shared_validator_index: dict[str, str] | None = None,
    symbol_table: Any | None = None,
    non_exported_classes: set[str] | None = None,
) -> tuple[list[RuntimeObservation], dict[str, Any]]:
    """Run demand-driven Mini-CEGAR inter-procedural refinement on Top-M highest-EIG UNPROVEN probes.

    When `rel_files` is provided, performs a single-pass repo-wide index of cross-file call sites
    for this round's probe methods AND cross-file custom validator bodies, recording exact
    call-site evidence into `node.context["cegar_call_sites"]` for downstream auditing.
    """
    probed_set = set(already_probed or ())
    eligible = [
        n for n in nodes
        if (n.logic_verdict.get("status") == "UNPROVEN" or bool(n.context.get("ir_ssa_chains")))
        and n.node_id not in probed_set
        and not n.context.get("is_client_proxy")
        and not n.context.get("debug_only_gate")
        and not n.context.get("generated_aidl_stub")
        and not n.context.get("local_broadcast_only")
        and "client_proxy_stub" not in (n.context.get("disproofs") or {})
        and not (n.class_name and n.class_name.endswith("Proxy"))
    ]
    if not eligible:
        return [], {"enabled": True, "probed_count": 0, "new_observations": 0, "by_channel": {}}

    probe_dicts = recommend_next_probes(eligible, max_probes=max_probes)
    by_id = {n.node_id: n for n in nodes}
    by_method: dict[str, list[SurfaceNode]] = {}
    for n in nodes:
        by_method.setdefault(n.method_name, []).append(n)

    callers_of: dict[str, list[SurfaceNode]] = {}
    for u, v in directed_edges:
        if u != v and u in by_id and v in by_id:
            callers_of.setdefault(v, []).append(by_id[u])

    root = source_root.resolve() if source_root.is_dir() else source_root.parent.resolve()
    probe_method_names = {
        by_id[pd["node_id"]].method_name
        for pd in probe_dicts
        if pd["node_id"] in by_id
    }
    repo_call_sites: dict[str, list[dict[str, Any]]] = {}
    repo_validators: dict[str, str] = shared_validator_index if shared_validator_index is not None else {}
    # Seed validator set directly from pre-indexed RepoSymbolTable (e.g. Rust parallel indexer)
    pre_vals = getattr(symbol_table, "validator_names", None)
    if pre_vals and not repo_validators:
        for vn in pre_vals:
            repo_validators[vn] = "<indexed>"
    validators_already_indexed = bool(repo_validators) or str(
        getattr(symbol_table, "engine", "")
    ).startswith("rust-")
    if rel_files:
        filtered_probe_names = sorted(
            m for m in probe_method_names if len(m) >= 6 and m not in _GENERIC_CROSS_FILE_METHODS
        )
        r_scan = (
            rust_scan_callsites(root, rel_files, cegar_methods=filtered_probe_names)
            if (filtered_probe_names and validators_already_indexed)
            else None
        )
        if r_scan is not None and "cegar_callsites" in r_scan:
            repo_call_sites = r_scan.get("cegar_callsites") or {}
        elif filtered_probe_names or not validators_already_indexed:
            cs_map, val_map = _build_repo_symbol_and_callsite_index(
                root,
                rel_files,
                probe_method_names,
                index_validators=not validators_already_indexed,
                file_texts=getattr(symbol_table, "file_texts", None),
            )
            repo_call_sites = cs_map
            if shared_validator_index is not None:
                shared_validator_index.update(val_map)
            else:
                repo_validators = val_map

    file_cache: dict[str, str] = {}

    observations: list[RuntimeObservation] = []
    channel_counts: Counter[str] = Counter()
    probed_ids: list[str] = []

    precomputed_taint_chains: dict[tuple[str, str], list[list[str]]] = {}
    if symbol_table is not None and hasattr(symbol_table, "batch_trace_multihop_taint_chains"):
        batch_t_targets: list[tuple[str, str]] = []
        for pd in probe_dicts:
            pn = by_id.get(pd["node_id"])
            if pn is not None and pn.method_name not in _GENERIC_CROSS_FILE_METHODS:
                if len(pn.method_name) >= 6 or (1 <= len(pn.method_name) < 6 and bool(pn.class_name)):
                    batch_t_targets.append((pn.class_name, pn.method_name))
        if batch_t_targets:
            precomputed_taint_chains = symbol_table.batch_trace_multihop_taint_chains(
                batch_t_targets,
                max_hops=4,
                non_exported_classes=non_exported_classes,
            )

    for pd in probe_dicts:
        n = by_id.get(pd["node_id"])
        if n is None:
            continue
        probed_ids.append(n.node_id)
        node_cegar_notes: list[str] = []

        # Channel A & B: Exact pre-call dominator check + 2-hop cross-file caller argument tracing
        non_exp = non_exported_classes or set()
        callers = [
            c for c in callers_of.get(n.node_id, [])
            if not (
                non_exp
                and (
                    c.class_name in non_exp
                    or (c.class_name.split("$", 1)[0] in non_exp if c.class_name else False)
                )
            )
            and not c.context.get("debug_only_gate")
        ]
        fpath = root / n.file_path
        fkey = str(fpath)
        if fkey not in file_cache:
            try:
                file_cache[fkey] = fpath.read_text(encoding="utf-8", errors="ignore") if fpath.is_file() and fpath.stat().st_size <= 512_000 else ""
            except OSError:
                file_cache[fkey] = ""
        pre_guarded, any_tainted, all_const, ev_sites = _trace_caller_call_sites(
            n,
            callers,
            same_file_text=file_cache[fkey],
            repo_call_sites=repo_call_sites.get(n.method_name),
        )
        if ev_sites:
            n.context["cegar_call_sites"] = ev_sites
        if any_tainted:
            observations.append(
                RuntimeObservation(
                    event_type="tainted_arg",
                    target_node_id=n.node_id,
                    target_symbol=n.symbol,
                    count=1,
                    arg_entropy=2.4,
                    detail="cegar_caller_tainted_arg",
                    z_obs=2.80,
                    obs_variance=0.50,
                )
            )
            channel_counts["caller_tainted_arg"] += 1
            node_cegar_notes.append("caller_tainted_arg")
        elif all_const and not n.context.get("all_callers_constant_args"):
            observations.append(
                RuntimeObservation(
                    event_type="const_arg",
                    target_node_id=n.node_id,
                    target_symbol=n.symbol,
                    count=max(1, len(ev_sites)),
                    unique_args=1,
                    detail="cegar_caller_const_origin",
                    z_obs=-2.50,
                    obs_variance=0.55,
                )
            )
            channel_counts["caller_const_origin"] += 1
            node_cegar_notes.append("caller_const_origin")

        if pre_guarded and not any_tainted and not n.context.get("caller_guarded"):
            observations.append(
                RuntimeObservation(
                    event_type="guard_triggered",
                    target_node_id=n.node_id,
                    target_symbol=n.symbol,
                    count=max(1, len(ev_sites)),
                    detail="cegar_pre_call_dominator_guard",
                    z_obs=-2.30,
                    obs_variance=0.60,
                )
            )
            channel_counts["pre_call_dominator_guard"] += 1
            node_cegar_notes.append("pre_call_dominator_guard")

        # Channel C: Cross-file & same-file callee body validator drill-down
        validated_helpers = _find_callee_validator_in_repo(
            n, by_method, root, file_cache, repo_validators=repo_validators
        )
        if validated_helpers:
            observations.append(
                RuntimeObservation(
                    event_type="guard_triggered",
                    target_node_id=n.node_id,
                    target_symbol=n.symbol,
                    count=len(validated_helpers),
                    detail=f"cegar_callee_validator({','.join(validated_helpers[:2])})",
                    z_obs=-2.15,
                    obs_variance=0.65,
                )
            )
            channel_counts["callee_validated_guard"] += 1
            node_cegar_notes.append(f"callee_validator:{','.join(validated_helpers[:2])}")

        # Channel D: Sibling header / class `const`/`constexpr`/`static final` field invariant
        const_fields = _check_header_const_invariants(n, root, file_cache)
        if const_fields and not n.context.get("all_callers_constant_args"):
            observations.append(
                RuntimeObservation(
                    event_type="const_arg",
                    target_node_id=n.node_id,
                    target_symbol=n.symbol,
                    count=len(const_fields),
                    unique_args=1,
                    detail=f"cegar_const_field({','.join(const_fields[:2])})",
                    z_obs=-1.80,
                    obs_variance=0.80,
                )
            )
            channel_counts["const_member_invariant"] += 1
            node_cegar_notes.append(f"const_field:{','.join(const_fields[:2])}")

        # Channel E (v1.9.0 / v2.5.0): Up-to-4-Hop Typed Backward Taint Chain (batch Rust Rayon pre-computed below)
        if (
            not any_tainted
            and symbol_table is not None
            and (
                (len(n.method_name) >= 6 and n.method_name not in _GENERIC_CROSS_FILE_METHODS)
                or (1 <= len(n.method_name) < 6 and bool(n.class_name) and n.method_name not in _GENERIC_CROSS_FILE_METHODS)
            )
        ):
            taint_chains = precomputed_taint_chains.get((n.class_name, n.method_name)) or []
            if taint_chains:
                formatted_chains = [" -> ".join(ch) for ch in taint_chains]
                n.context["cegar_taint_chains"] = formatted_chains
                max_h = max(len(ch) - 1 for ch in taint_chains)
                observations.append(
                    RuntimeObservation(
                        event_type="tainted_arg",
                        target_node_id=n.node_id,
                        target_symbol=n.symbol,
                        count=len(taint_chains),
                        arg_entropy=2.3,
                        detail=f"cegar_multihop_taint_chain({max_h}hop)",
                        z_obs=2.65,
                        obs_variance=0.55,
                    )
                )
                channel_counts["multihop_tainted_chain"] += 1
                node_cegar_notes.append(f"multihop_taint:{max_h}hop")

        if node_cegar_notes:
            n.context["cegar_refinement"] = node_cegar_notes

    meta = {
        "enabled": True,
        "probed_count": len(probed_ids),
        "new_observations": len(observations),
        "by_channel": dict(channel_counts.most_common()),
        "probed_ids": probed_ids,
    }
    return observations, meta
