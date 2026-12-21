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


def _trace_caller_call_sites(
    target: SurfaceNode,
    callers: list[SurfaceNode],
    same_file_text: str = "",
) -> tuple[bool, bool, bool]:
    """Inspect exact call lines inside graph callers (with same-file fallback for untagged callers).

    Returns `(all_pre_call_guarded, any_caller_tainted_arg, all_callers_const_origin)`.
    """
    if len(target.method_name) < 4:
        return False, False, False

    call_re = re.compile(rf"\b{re.escape(target.method_name)}\s*\(([^)\n]{{0,220}})\)")
    needed_cats: set[str] = set()
    for sig in target.signals:
        needed_cats.update(_SIGNAL_TO_DISCHARGE_GUARDS.get(sig, ()))

    callers_with_site = 0
    pre_call_guarded_cnt = 0
    any_tainted = False
    const_origin_cnt = 0

    for caller in callers:
        code = caller.snippet
        m = call_re.search(code)
        if m is None:
            continue
        callers_with_site += 1
        pg, tnt, cst = _analyze_call_site_window(code[: m.start()], m.group(1), needed_cats)
        if pg:
            pre_call_guarded_cnt += 1
        if tnt:
            any_tainted = True
        if cst:
            const_origin_cnt += 1

    # Fallback: inspect untagged callers in the same file (e.g. `InitDefault()` passing const args)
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
            # Look back up to 15 lines within the enclosing caller function
            win_start = max(0, idx - 16)
            prefix = "\n".join(lines[win_start : idx - 1]) + "\n" + line[: m.start()]
            # Truncate at previous function closing brace so we don't bleed into unrelated functions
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

    if callers_with_site == 0:
        return False, False, False
    return (
        pre_call_guarded_cnt == callers_with_site,
        any_tainted,
        (const_origin_cnt == callers_with_site and not any_tainted),
    )


def _find_callee_validator_in_repo(
    target: SurfaceNode,
    nodes_by_method: dict[str, list[SurfaceNode]],
    source_root: Path,
    header_cache: dict[str, str],
) -> list[str]:
    """Drill into custom `Check*`/`Verify*`/`Safe*` helpers invoked inside `target`."""
    helpers = sorted(set(_HELPER_CALL_RE.findall(target.snippet)))
    if not helpers:
        return []
    confirmed: list[str] = []
    for hname in helpers[:6]:
        if hname == target.method_name:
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
    max_probes: int = 40,
    already_probed: set[str] | None = None,
) -> tuple[list[RuntimeObservation], dict[str, Any]]:
    """Run demand-driven Mini-CEGAR inter-procedural refinement on Top-M highest-EIG UNPROVEN probes.

    Each probe emits ONLY genuinely NEW inter-procedural/header observations that Pass 0
    did not compute, ready to be assimilated ONCE by the Kalman Belief Controller.
    """
    probed_set = set(already_probed or ())
    eligible = [
        n for n in nodes
        if n.logic_verdict.get("status") == "UNPROVEN" and n.node_id not in probed_set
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
    file_cache: dict[str, str] = {}

    observations: list[RuntimeObservation] = []
    channel_counts: Counter[str] = Counter()
    probed_ids: list[str] = []

    for pd in probe_dicts:
        n = by_id.get(pd["node_id"])
        if n is None:
            continue
        probed_ids.append(n.node_id)
        node_cegar_notes: list[str] = []

        # Channel A & B: Exact pre-call dominator check + 2-hop caller argument origin tracing
        callers = callers_of.get(n.node_id, [])
        fpath = root / n.file_path
        fkey = str(fpath)
        if fkey not in file_cache:
            try:
                file_cache[fkey] = fpath.read_text(encoding="utf-8", errors="ignore") if fpath.is_file() and fpath.stat().st_size <= 512_000 else ""
            except OSError:
                file_cache[fkey] = ""
        pre_guarded, any_tainted, all_const = _trace_caller_call_sites(
            n, callers, same_file_text=file_cache[fkey]
        )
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
                    count=max(1, len(callers)),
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
                    count=max(1, len(callers)),
                    detail="cegar_pre_call_dominator_guard",
                    z_obs=-2.30,
                    obs_variance=0.60,
                )
            )
            channel_counts["pre_call_dominator_guard"] += 1
            node_cegar_notes.append("pre_call_dominator_guard")

        # Channel C: Callee body validator drill-down
        validated_helpers = _find_callee_validator_in_repo(n, by_method, root, file_cache)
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
