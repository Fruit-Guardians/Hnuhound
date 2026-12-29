"""v2.16.0 Security Audit Extensions inspired by 2026 Anthropic & OpenAI Security Research.

Zero-dependency deterministic implementations:
1. Deterministic 3-Axis Quorum Gate (Reachability x Impact/Sink x Missing Defenses)
   complementing Bayesian Log-Odds + OpenAI BSD Two-Graph Energy Gap.
2. Early Reachability (Pre-Auth Parsing Exposure) & Configuration Interaction Conflict Detector.
3. Editable Repository Threat Model (Public / Gated / Private, trust boundaries, path/signal calibration).
4. Automated Variant Expansion from confirmed/VIOLATED seeds.
5. External SARIF 2.1.0 Deterministic Triage (confirmed / not_actionable / needs_review)
   honoring "Missing internal runtime setup is not suppression evidence".
6. Deterministic PR / Patch Counterfactual Second-Verifier (PASS / INCOMPLETE_FIX / REGRESSION_INTRODUCED).
"""

from __future__ import annotations

import fnmatch
import json
import math
import re
from collections import Counter
from pathlib import Path
from typing import Any


def clamp_probability(prob: float, eps: float = 1e-6) -> float:
    return max(eps, min(1.0 - eps, float(prob)))


def logit(prob: float) -> float:
    p = clamp_probability(prob)
    return math.log(p / (1.0 - p))


def sigmoid(value: float) -> float:
    if value >= 0.0:
        z = math.exp(-min(value, 60.0))
        return 1.0 / (1.0 + z)
    z = math.exp(max(value, -60.0))
    return z / (1.0 + z)
from .models import SurfaceNode

# ---------------------------------------------------------------------------
# 1. Cold-Path Loop Offset & Overflow-Branch Invariant Detector (EDK II style)
# ---------------------------------------------------------------------------

_LOOP_HEADER_RE = re.compile(r"\b(?:for|while)\s*\([^)]{1,200}\)\s*\{")
_MEMCPY_CALL_RE = re.compile(
    r"\b(?:memcpy|memmove|CopyMem|RtlCopyMemory|strncpy|bcopy)\s*\(\s*([^,]+),\s*([^,]+),\s*([^)]+)\)"
)
_PTR_ADVANCE_RE = re.compile(r"\b([A-Za-z_]\w*)\s*\+=\s*([A-Za-z_]\w*)\s*;")
_OVERFLOW_ELSE_INV_RE = re.compile(
    r"if\s*\(\s*([A-Za-z_]\w*)\s*(?:>|>=)\s*([A-Za-z0-9_]+)\s*\)[^{]*\{[^}]{0,400}"
    r"(?:\b\1\s*-\s*\2\b)",
    re.DOTALL,
)
_CUMULATIVE_VAR_HINT_RE = re.compile(r"(?:total|sum|accum|copied_total|running|all_len|offset_total)", re.I)
_CHUNK_VAR_HINT_RE = re.compile(r"(?:chunk|frag|copy|piece|delta|step|cur|part|n|len|size|count)", re.I)


def detect_cold_path_loop_overflow(code: str) -> dict[str, Any]:
    """Detect EDK II CVE-2026-97631 style cold-path copy-loop bugs:
    (a) inverted remaining-capacity subtraction (`total - MAX` instead of `MAX - prev_total`)
        inside an overflow branch (`if (total > MAX)`), or
    (b) destination pointer advanced by cumulative total (`dst += total`) while copying a per-chunk length.
    """
    if not code or not _LOOP_HEADER_RE.search(code):
        return {"detected": False, "reasons": []}

    reasons: list[str] = []
    memcpy_matches = list(_MEMCPY_CALL_RE.finditer(code))
    if not memcpy_matches:
        return {"detected": False, "reasons": []}

    # Pattern A: Inverted subtraction inside overflow branch (`if (total > LIMIT) { ... total - LIMIT ... }`)
    m_inv = _OVERFLOW_ELSE_INV_RE.search(code)
    if m_inv:
        var_name = m_inv.group(1)
        limit_name = m_inv.group(2)
        # Ensure the inverted difference flows into a copy length or assignment near memcpy
        if re.search(rf"=\s*{re.escape(var_name)}\s*-\s*{re.escape(limit_name)}\b", code) or any(
            re.search(rf"\b{re.escape(var_name)}\s*-\s*{re.escape(limit_name)}\b", mc.group(3))
            for mc in memcpy_matches
        ):
            reasons.append(f"inverted_overflow_subtraction({var_name}-{limit_name})")

    # Pattern B: Pointer advanced by cumulative total instead of chunk length copied
    for mc in memcpy_matches:
        dst_expr = mc.group(1).strip()
        len_expr = mc.group(3).strip()
        dst_var_m = re.match(r"^(?:\([^)]*\)\s*)?([A-Za-z_]\w*)$", dst_expr)
        len_var_m = re.match(r"^([A-Za-z_]\w*)$", len_expr)
        if not dst_var_m or not len_var_m:
            continue
        dst_var = dst_var_m.group(1)
        len_var = len_var_m.group(1)
        for adv in _PTR_ADVANCE_RE.finditer(code):
            if adv.group(1) == dst_var:
                adv_var = adv.group(2)
                if (
                    adv_var != len_var
                    and _CUMULATIVE_VAR_HINT_RE.search(adv_var)
                    and (_CHUNK_VAR_HINT_RE.search(len_var) or re.search(rf"\b{re.escape(adv_var)}\s*\+=\s*{re.escape(len_var)}\b", code))
                ):
                    reasons.append(f"cumulative_ptr_advance({dst_var}+={adv_var}_vs_copy_{len_var})")
                    break

    return {"detected": bool(reasons), "reasons": sorted(set(reasons))}


# ---------------------------------------------------------------------------
# 2. Deterministic 3-Axis Quorum Gate (Reachability x Impact/Sink x Defenses)
# ---------------------------------------------------------------------------

_HIGH_IMPACT_SINK_SIGNALS: frozenset[str] = frozenset(
    {
        "path_file_zip",
        "path_file_upload",
        "path_fs_io",
        "file_path_toctou",
        "deserialization",
        "deserialization_reflect",
        "sql_provider",
        "sql_query",
        "sql_nosql_query",
        "command_exec",
        "command_process",
        "unsafe_mem_copy",
        "integer_arith_alloc",
        "unbounded_loop_growth",
        "stream_archive_decode",
        "kernel_driver_io",
        "xxe_xml_parser",
        "ssrf_network",
        "intent_redirection",
        "webview_js_bridge",
        "webview_config",
        "ipc_deserialization",
        "dom_xss",
        "postmessage_webview",
    }
)

_ENTRY_SIGNALS: frozenset[str] = frozenset(
    {
        "http_route_entry",
        "intent_deeplink_input",
        "binder_ipc",
        "exported_entry_lifecycle",
        "dynamic_ipc_receiver",
        "jni_bridge",
        "ipc_deserialization",
    }
)


def evaluate_three_axis_quorum(
    nodes: list[SurfaceNode],
    entry_node_ids: set[str],
    directed_edges: list[tuple[str, str]],
) -> dict[str, Any]:
    """Evaluate 3 orthogonal verification axes per node (Reachability, Impact/Sink, Missing Defenses).

    - 3/3 votes -> HIGH quorum tier (small stability boost +0.08 LLR on UNPROVEN)
    - 2/3 votes -> MEDIUM quorum tier (neutral)
    - <=1/3 votes -> LOW quorum tier (bounded -0.45 LLR attenuation on non-VIOLATED nodes)
    Never mutates deterministic K3 status (VIOLATED / SATISFIED).
    """
    in_degree: Counter[str] = Counter()
    for _u, v in directed_edges:
        in_degree[v] += 1

    tier_counts: Counter[str] = Counter()
    attenuated_low = 0

    for n in nodes:
        ctx = n.context or {}
        cg = ctx.get("call_graph") or {}
        k3_status = n.logic_verdict.get("status", "UNPROVEN")
        viols = list(n.logic_verdict.get("explicit_violations") or ())
        sig_set = set(n.signals)

        # Axis 1: Reachability
        reach_reasons: list[str] = []
        if n.node_id in entry_node_ids or ctx.get("exported") or cg.get("is_entry_point"):
            reach_reasons.append("exported_or_entry")
        if cg.get("entry_reachable"):
            reach_reasons.append("entry_reachable_cg")
        if ctx.get("route") or (sig_set & _ENTRY_SIGNALS):
            reach_reasons.append("entry_signal_or_route")
        if "caller_tainted_arg" in (ctx.get("cegar_refinement") or []) or ctx.get("ir_ssa_interproc_taint"):
            reach_reasons.append("interproc_taint_flow")
        if in_degree.get(n.node_id, 0) > 0:
            reach_reasons.append(f"callers={in_degree[n.node_id]}")
        axis_reach = bool(reach_reasons)

        # Axis 2: Impact / Concrete Sink
        sink_hits = sorted(sig_set & _HIGH_IMPACT_SINK_SIGNALS)
        axis_impact = bool(sink_hits or viols)
        impact_reasons = list(viols[:3]) + sink_hits[:3]

        # Axis 3: Missing Defenses
        verified_guards = list(ctx.get("ir_ssa_verified_guards") or ())
        sheaf_h1 = float((ctx.get("sheaf_h1_obstruction") or {}).get("h1_energy", 0.0))
        defense_reasons: list[str] = []
        if k3_status == "VIOLATED":
            defense_reasons.append("k3_violated")
        elif k3_status == "UNPROVEN":
            if not n.has_guard_check and not verified_guards and not ctx.get("caller_guarded"):
                defense_reasons.append("unguarded_unproven")
            if sheaf_h1 >= 0.45:
                defense_reasons.append(f"sheaf_h1={sheaf_h1:.2f}")
            if float((n.causal_analysis or {}).get("ace", 0.0)) > 0.15:
                defense_reasons.append("positive_causal_ace")
        axis_defenses = bool(defense_reasons)

        votes = int(axis_reach) + int(axis_impact) + int(axis_defenses)
        if votes == 3:
            quorum_tier = "HIGH"
        elif votes == 2:
            quorum_tier = "MEDIUM"
        else:
            quorum_tier = "LOW"

        delta_llr = 0.0
        if quorum_tier == "LOW" and k3_status != "VIOLATED" and k3_status != "SATISFIED":
            delta_llr = -0.45
            attenuated_low += 1
        elif quorum_tier == "HIGH" and k3_status == "UNPROVEN":
            delta_llr = 0.08

        if abs(delta_llr) > 1e-9:
            cur_p = clamp_probability(n.posterior_probability)
            new_p = clamp_probability(sigmoid(logit(cur_p) + delta_llr))
            n.posterior_probability = round(new_p, 6)
            n.priority_score = round(new_p * 100.0, 2)
            n.shapley_attribution["three_axis_quorum"] = round(delta_llr, 4)

        n.context["three_axis_quorum"] = {
            "votes": votes,
            "quorum_tier": quorum_tier,
            "delta_llr": round(delta_llr, 4),
            "axes": {
                "reachability": {"vote": axis_reach, "evidence": reach_reasons[:4]},
                "impact_sink": {"vote": axis_impact, "evidence": impact_reasons[:4]},
                "missing_defenses": {"vote": axis_defenses, "evidence": defense_reasons[:4]},
            },
        }
        tier_counts[quorum_tier] += 1

    return {
        "enabled": True,
        "tier_distribution": dict(tier_counts),
        "low_quorum_attenuated_nodes": attenuated_low,
    }


# ---------------------------------------------------------------------------
# 3. Early Reachability (Pre-Auth Exposure) & Config Interaction Conflicts
# ---------------------------------------------------------------------------

_COMPLEX_PARSER_SIGNALS: frozenset[str] = frozenset(
    {
        "deserialization",
        "deserialization_reflect",
        "xxe_xml_parser",
        "path_file_zip",
        "stream_archive_decode",
        "unsafe_mem_copy",
        "ipc_deserialization",
        "jni_bridge",
    }
)

_AUTH_GUARD_ANNS: frozenset[str] = frozenset({"PreAuthorize", "Secured", "RolesAllowed", "RequiresAuthentication"})


def _scan_config_interaction_conflicts(source_root: Path, rel_files: list[str]) -> list[dict[str, Any]]:
    """Scan Android/Spring/server config files for fail-open configuration pairs."""
    conflicts: list[dict[str, Any]] = []
    config_candidates: list[Path] = []
    seen: set[str] = set()

    # Check common config files in repo
    for pat in (
        "**/AndroidManifest.xml",
        "**/network_security_config*.xml",
        "**/application*.yml",
        "**/application*.yaml",
        "**/application*.properties",
        "**/*SecurityConfig*.java",
        "**/sshd_config*",
        "**/httpd.conf",
    ):
        for p in source_root.glob(pat):
            if p.is_file():
                sp = str(p)
                if sp not in seen and len(config_candidates) < 60:
                    seen.add(sp)
                    config_candidates.append(p)

    # Also include any SecurityConfig already in rel_files
    for rf in rel_files:
        if "SecurityConfig" in rf or rf.endswith(".xml"):
            p = source_root / rf
            sp = str(p)
            if p.is_file() and sp not in seen and len(config_candidates) < 80:
                seen.add(sp)
                config_candidates.append(p)

    manifest_cleartext = False
    manifest_exported_unprotected = False
    manifest_rel = ""
    nsc_user_certs = False
    nsc_rel = ""

    for cfg in config_candidates:
        try:
            text = cfg.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        try:
            rel = str(cfg.relative_to(source_root))
        except ValueError:
            rel = cfg.name

        fname = cfg.name.lower()
        if fname == "androidmanifest.xml":
            manifest_rel = rel
            if 'usesCleartextTraffic="true"' in text:
                manifest_cleartext = True
            if 'android:exported="true"' in text and 'android:permission=' not in text:
                manifest_exported_unprotected = True
            if 'android:allowBackup="true"' in text and 'android:debuggable="true"' in text:
                conflicts.append(
                    {
                        "id": "android_backup_debuggable_pair",
                        "severity": "HIGH",
                        "files": [rel],
                        "summary": "allowBackup=true combined with debuggable=true exposes full app private data.",
                    }
                )
            if (
                'android:grantUriPermissions="true"' in text
                and 'android:exported="true"' in text
                and 'android:readPermission=' not in text
                and 'android:writePermission=' not in text
            ):
                conflicts.append(
                    {
                        "id": "android_exported_grant_uri_no_perm",
                        "severity": "HIGH",
                        "files": [rel],
                        "summary": "Exported provider enables grantUriPermissions without readPermission/writePermission.",
                    }
                )

        if "network_security_config" in fname:
            nsc_rel = rel
            if 'src="user"' in text:
                nsc_user_certs = True
            if 'cleartextTrafficPermitted="true"' in text and 'src="user"' in text:
                conflicts.append(
                    {
                        "id": "android_nsc_cleartext_plus_user_ca",
                        "severity": "MEDIUM",
                        "files": [rel],
                        "summary": "network_security_config permits cleartext traffic AND trusts user-installed CAs.",
                    }
                )

        if fname.endswith(".java") and "securityconfig" in fname:
            if re.search(r"csrf\s*\(\s*\)\s*\.disable\s*\(", text) and re.search(
                r"(?:antMatchers|requestMatchers)\s*\(\s*\"/(?:\*\*|api/\*\*)\"\s*\)\s*\.permitAll\s*\(", text
            ):
                conflicts.append(
                    {
                        "id": "spring_csrf_disabled_broad_permit_all",
                        "severity": "HIGH",
                        "files": [rel],
                        "summary": "Spring Security disables CSRF while granting broad permitAll() on /** or /api/**.",
                    }
                )
            if re.search(r"allowedOrigins\s*\(\s*\"\*\"\s*\)", text) and re.search(
                r"allowCredentials\s*\(\s*true\s*\)", text
            ):
                conflicts.append(
                    {
                        "id": "spring_cors_wildcard_with_credentials",
                        "severity": "HIGH",
                        "files": [rel],
                        "summary": "CORS wildcard origin '*' combined with allowCredentials(true) creates credentialed cross-origin exposure.",
                    }
                )

        if fname.endswith((".conf", ".cfg", ".yml", ".yaml", ".properties")) or "sshd_config" in fname:
            has_dns_off = bool(re.search(r"(?:UseDNS\s+no|HostnameLookups\s+Off|reverse_dns\s*[:=]\s*false)", text, re.I))
            has_host_deny = bool(re.search(r"(?:DenyHosts|Require\s+not\s+host|deny_host)", text, re.I))
            if has_dns_off and has_host_deny:
                conflicts.append(
                    {
                        "id": "hostname_deny_rule_with_dns_lookup_off",
                        "severity": "HIGH",
                        "files": [rel],
                        "summary": "Hostname-based deny rule paired with disabled reverse DNS lookup silently fails open.",
                    }
                )

    if manifest_cleartext and nsc_user_certs:
        conflicts.append(
            {
                "id": "android_manifest_cleartext_and_user_ca",
                "severity": "MEDIUM",
                "files": [manifest_rel, nsc_rel],
                "summary": "AndroidManifest enables cleartext traffic while network_security_config trusts user CAs.",
            }
        )
    elif manifest_exported_unprotected and nsc_user_certs:
        conflicts.append(
            {
                "id": "android_unprotected_exported_with_user_ca",
                "severity": "LOW",
                "files": [manifest_rel, nsc_rel],
                "summary": "Unprotected exported components coexist with user CA trust in network_security_config.",
            }
        )

    return conflicts[:32]


def analyze_attack_surface_exposure(
    nodes: list[SurfaceNode],
    source_root: Path,
    rel_files: list[str],
    entry_node_ids: set[str],
) -> dict[str, Any]:
    """Detect Pre-Auth Early Reachability parsing surfaces and configuration interaction conflicts."""
    early_nodes: list[dict[str, Any]] = []

    for n in nodes:
        ctx = n.context or {}
        cg = ctx.get("call_graph") or {}
        sig_set = set(n.signals)
        parser_hits = sorted(sig_set & _COMPLEX_PARSER_SIGNALS)
        if not parser_hits:
            continue

        is_public_entry = bool(
            n.node_id in entry_node_ids
            or ctx.get("exported")
            or ctx.get("route")
            or cg.get("is_entry_point")
            or cg.get("entry_reachable")
        )
        if not is_public_entry:
            continue

        verified_guards = set(ctx.get("ir_ssa_verified_guards") or ())
        anns = set(ctx.get("annotations") or ())
        has_auth_gate = bool(
            "auth" in verified_guards
            or (anns & _AUTH_GUARD_ANNS)
            or ctx.get("permission")
            or ctx.get("caller_guarded")
        )
        if has_auth_gate:
            continue

        k3_status = n.logic_verdict.get("status", "UNPROVEN")
        delta_llr = 0.0
        if k3_status == "UNPROVEN":
            delta_llr = 0.20
            cur_p = clamp_probability(n.posterior_probability)
            new_p = clamp_probability(sigmoid(logit(cur_p) + delta_llr))
            n.posterior_probability = round(new_p, 6)
            n.priority_score = round(new_p * 100.0, 2)
            n.shapley_attribution["early_reachability_pre_auth"] = round(delta_llr, 4)

        n.context["early_reachability_pre_auth"] = {
            "exposed": True,
            "parser_signals": parser_hits,
            "delta_llr": round(delta_llr, 4),
        }
        early_nodes.append(
            {
                "node_id": n.node_id,
                "symbol": n.symbol,
                "file_path": n.file_path,
                "parser_signals": parser_hits,
            }
        )

    config_conflicts = _scan_config_interaction_conflicts(source_root, rel_files)
    return {
        "enabled": True,
        "early_reachability_count": len(early_nodes),
        "early_reachability_top": early_nodes[:12],
        "config_conflicts_count": len(config_conflicts),
        "config_conflicts": config_conflicts,
    }


# ---------------------------------------------------------------------------
# 4. Automated Variant Expansion from Confirmed / VIOLATED Seeds
# ---------------------------------------------------------------------------

_API_TOKEN_RE = re.compile(r"\b([A-Za-z_]\w{2,})\s*\(")
_STOP_APIS: frozenset[str] = frozenset(
    {"if", "for", "while", "switch", "catch", "return", "new", "sizeof", "get", "set", "toString", "equals", "length", "size"}
)


def _structural_fingerprint(node: SurfaceNode) -> tuple[frozenset[str], frozenset[str]]:
    sigs = frozenset(node.signals)
    apis = frozenset(m.group(1) for m in _API_TOKEN_RE.finditer(node.snippet or "") if m.group(1) not in _STOP_APIS)
    return sigs, apis


def expand_confirmed_variants(nodes: list[SurfaceNode]) -> dict[str, Any]:
    """Use VIOLATED / confirmed_tp nodes as seeds to surface structural twins among UNPROVEN nodes."""
    seeds = [
        n
        for n in nodes
        if n.logic_verdict.get("status") == "VIOLATED" or n.context.get("feedback_status") == "confirmed_tp"
    ]
    if not seeds:
        return {"enabled": True, "seed_count": 0, "variants_found": 0, "variants": []}

    seed_fps = [(s, *_structural_fingerprint(s)) for s in seeds]
    variants: list[dict[str, Any]] = []

    for n in nodes:
        if n.logic_verdict.get("status") != "UNPROVEN":
            continue
        if n.has_guard_check or n.context.get("ir_ssa_verified_guards") or n.context.get("caller_guarded"):
            continue
        nsigs, napis = _structural_fingerprint(n)
        if not nsigs or not napis:
            continue

        best_seed: SurfaceNode | None = None
        best_sim = 0.0
        best_shared: list[str] = []
        for s, ssigs, sapis in seed_fps:
            if s.node_id == n.node_id:
                continue
            sig_inter = nsigs & ssigs
            if not (sig_inter & _HIGH_IMPACT_SINK_SIGNALS):
                continue
            api_inter = napis & sapis
            if len(api_inter) < 2:
                continue
            sig_j = len(sig_inter) / max(1, len(nsigs | ssigs))
            api_j = len(api_inter) / max(1, len(napis | sapis))
            sim = 0.55 * sig_j + 0.45 * api_j
            if sim > best_sim:
                best_sim = sim
                best_seed = s
                best_shared = sorted(api_inter)[:6]

        if best_seed is not None and best_sim >= 0.50:
            delta_llr = round(min(0.25, 0.12 + 0.20 * (best_sim - 0.50)), 4)
            cur_p = clamp_probability(n.posterior_probability)
            new_p = clamp_probability(sigmoid(logit(cur_p) + delta_llr))
            n.posterior_probability = round(new_p, 6)
            n.priority_score = round(new_p * 100.0, 2)
            n.shapley_attribution["variant_expansion"] = delta_llr
            n.context["variant_expansion"] = {
                "seed_node_id": best_seed.node_id,
                "seed_symbol": best_seed.symbol,
                "similarity": round(best_sim, 4),
                "shared_apis": best_shared,
                "delta_llr": delta_llr,
            }
            variants.append(
                {
                    "node_id": n.node_id,
                    "symbol": n.symbol,
                    "seed_symbol": best_seed.symbol,
                    "similarity": round(best_sim, 4),
                    "shared_apis": best_shared,
                }
            )

    variants.sort(key=lambda x: -x["similarity"])
    return {
        "enabled": True,
        "seed_count": len(seeds),
        "variants_found": len(variants),
        "variants": variants[:20],
    }


# ---------------------------------------------------------------------------
# 5. Editable Repository Threat Model (Public / Gated / Private)
# ---------------------------------------------------------------------------


def generate_default_threat_model(nodes: list[SurfaceNode], project_name: str = "repository") -> dict[str, Any]:
    """Generate an editable JSON threat model skeleton inferred from the scanned codebase."""
    has_http = any("http_route_entry" in n.signals for n in nodes)
    has_auth = any(
        bool(set(n.context.get("annotations") or ()) & _AUTH_GUARD_ANNS) or "auth" in (n.context.get("ir_ssa_verified_guards") or ())
        for n in nodes
    )
    if has_http and has_auth:
        pclass = "gated"
    elif has_http or any(n.context.get("exported") for n in nodes):
        pclass = "public"
    else:
        pclass = "private"

    return {
        "schema_version": "1.0",
        "project": project_name,
        "project_class": pclass,  # "public" | "gated" | "private"
        "trust_boundaries": ["network_http", "android_ipc_intent", "archive_zip_tar_input", "jni_native_boundary"],
        "high_value_paths": ["**/auth/**", "**/security/**", "**/crypto/**", "**/xml/**", "**/zip/**"],
        "excluded_paths": ["**/test/**", "**/tests/**", "**/example/**", "**/demo/**"],
        "signal_llr_overrides": {},
    }


def load_threat_model(path: Path) -> dict[str, Any]:
    """Load an editable JSON threat model file."""
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("Threat model must be a JSON object")
    return data


def apply_threat_model(nodes: list[SurfaceNode], threat_model: dict[str, Any] | None) -> dict[str, Any]:
    """Apply editable threat model calibration (project_class, high_value_paths, excluded_paths, signal overrides)."""
    if not threat_model:
        return {"enabled": False}

    pclass = str(threat_model.get("project_class", "public")).lower()
    hv_paths = [str(p) for p in (threat_model.get("high_value_paths") or [])]
    ex_paths = [str(p) for p in (threat_model.get("excluded_paths") or [])]
    sig_overrides = {str(k): float(v) for k, v in (threat_model.get("signal_llr_overrides") or {}).items()}

    boosted = 0
    demoted = 0
    for n in nodes:
        delta = 0.0
        reasons: list[str] = []

        if any(fnmatch.fnmatch(n.file_path, pat) for pat in ex_paths):
            delta -= 0.75
            reasons.append("excluded_path")
        elif any(fnmatch.fnmatch(n.file_path, pat) for pat in hv_paths):
            delta += 0.30
            reasons.append("high_value_path")

        if pclass == "gated" and (n.context.get("early_reachability_pre_auth") or {}).get("exposed"):
            delta += 0.25
            reasons.append("gated_pre_auth_exposure")
        elif pclass == "private" and not n.context.get("exported") and n.logic_verdict.get("status") == "UNPROVEN":
            delta -= 0.18
            reasons.append("private_internal_demotion")

        for s in n.signals:
            if s in sig_overrides:
                ov = max(-1.2, min(1.2, sig_overrides[s]))
                delta += ov
                reasons.append(f"override:{s}={ov:+.2f}")

        if abs(delta) > 1e-9:
            cur_p = clamp_probability(n.posterior_probability)
            new_p = clamp_probability(sigmoid(logit(cur_p) + delta))
            n.posterior_probability = round(new_p, 6)
            n.priority_score = round(new_p * 100.0, 2)
            n.shapley_attribution["threat_model"] = round(delta, 4)
            n.context["threat_model_adjustment"] = {"delta_llr": round(delta, 4), "reasons": reasons}
            if delta > 0:
                boosted += 1
            else:
                demoted += 1

    return {
        "enabled": True,
        "project_class": pclass,
        "boosted_nodes": boosted,
        "demoted_nodes": demoted,
    }


# ---------------------------------------------------------------------------
# 6. External SARIF 2.1.0 Deterministic Triage (confirmed / not_actionable / needs_review)
# ---------------------------------------------------------------------------


def triage_sarif_findings(sarif_payload: dict[str, Any], nodes: list[SurfaceNode]) -> dict[str, Any]:
    """Deterministically triage external SARIF 2.1.0 findings against Hnuhound's IR/SSA + K3 evidence.

    Strictly honors: "Missing internal runtime setup is not suppression evidence" —
    unmatched or UNPROVEN findings become `needs_review`, never suppressed as `not_actionable`.
    """
    by_file: dict[str, list[SurfaceNode]] = {}
    for n in nodes:
        norm = n.file_path.replace("\\", "/").lstrip("./")
        by_file.setdefault(norm, []).append(n)

    triaged: list[dict[str, Any]] = []
    counts: Counter[str] = Counter()

    for run in sarif_payload.get("runs") or []:
        tool_name = ((run.get("tool") or {}).get("driver") or {}).get("name", "external_sast")
        for res in run.get("results") or []:
            rule_id = str(res.get("ruleId", "unknown_rule"))
            msg = str((res.get("message") or {}).get("text", ""))
            locs = res.get("locations") or []
            uri = ""
            start_line = 0
            if locs:
                phys = (locs[0].get("physicalLocation") or {})
                uri = str((phys.get("artifactLocation") or {}).get("uri", "")).replace("\\", "/").lstrip("./")
                start_line = int((phys.get("region") or {}).get("startLine", 0) or 0)

            matched_node: SurfaceNode | None = None
            cands = by_file.get(uri, [])
            if not cands and uri:
                # Suffix match when SARIF uses relative or prefixed paths
                for k, v in by_file.items():
                    if k.endswith(uri) or uri.endswith(k):
                        cands = v
                        break
            for c in cands:
                if start_line <= 0 or (c.start_line <= start_line <= c.end_line):
                    matched_node = c
                    break

            if matched_node is None:
                verdict = "needs_review"
                reason = "no_matching_hnuhound_node_missing_context_not_suppression"
                node_ref = None
            else:
                k3 = matched_node.logic_verdict.get("status", "UNPROVEN")
                guards = list(matched_node.context.get("ir_ssa_verified_guards") or ())
                quorum = (matched_node.context.get("three_axis_quorum") or {}).get("quorum_tier", "MEDIUM")
                node_ref = {
                    "node_id": matched_node.node_id,
                    "symbol": matched_node.symbol,
                    "k3_status": k3,
                    "risk_score": matched_node.risk_score,
                    "quorum_tier": quorum,
                    "verified_guards": guards,
                }
                if k3 == "VIOLATED":
                    verdict = "confirmed"
                    reason = f"hnuhound_k3_violated:{','.join(matched_node.logic_verdict.get('explicit_violations') or [])}"
                elif k3 == "SATISFIED" and (guards or matched_node.context.get("caller_guarded")):
                    verdict = "not_actionable"
                    reason = f"hnuhound_k3_satisfied_with_verified_guards:{','.join(guards) or 'caller_guarded'}"
                else:
                    verdict = "needs_review"
                    reason = f"hnuhound_k3_{k3.lower()}_quorum_{quorum.lower()}"

            counts[verdict] += 1
            triaged.append(
                {
                    "tool": tool_name,
                    "rule_id": rule_id,
                    "file": uri,
                    "line": start_line,
                    "message": msg[:240],
                    "verdict": verdict,
                    "reason": reason,
                    "hnuhound_match": node_ref,
                }
            )

    return {
        "enabled": True,
        "total_external_findings": len(triaged),
        "verdict_counts": dict(counts),
        "results": triaged,
    }


# ---------------------------------------------------------------------------
# 7. Deterministic PR / Patch Counterfactual Second-Verifier
# ---------------------------------------------------------------------------


def verify_patch_counterfactual(
    baseline_nodes: list[dict[str, Any]],
    current_nodes: list[SurfaceNode],
) -> dict[str, Any]:
    """Compare pre-patch baseline nodes.json against current post-patch SurfaceNodes.

    Returns deterministic verdict:
    - PASS: all baseline VIOLATED findings resolved (or none existed) and zero new regressions
    - INCOMPLETE_FIX: one or more baseline VIOLATED findings remain VIOLATED
    - REGRESSION_INTRODUCED: patch introduced new VIOLATED findings or new cross-shard Sheaf H1 obstructions
    """
    base_violated: dict[str, dict[str, Any]] = {}
    base_sheaf_cross: set[str] = set()
    for bn in baseline_nodes:
        sym = str(bn.get("symbol") or bn.get("node_id") or "")
        k3 = str((bn.get("logic_verdict") or {}).get("status", "UNPROVEN"))
        if k3 == "VIOLATED":
            base_violated[sym] = bn
        sh = ((bn.get("context") or {}).get("sheaf_h1_obstruction") or {})
        if sh.get("cross_shard_mismatch"):
            base_sheaf_cross.add(sym)

    cur_by_sym: dict[str, SurfaceNode] = {n.symbol: n for n in current_nodes}

    resolved: list[str] = []
    remaining: list[str] = []
    for sym in sorted(base_violated):
        cn = cur_by_sym.get(sym)
        if cn is None or cn.logic_verdict.get("status") != "VIOLATED":
            resolved.append(sym)
        else:
            remaining.append(sym)

    new_violated: list[str] = []
    new_sheaf_cross: list[str] = []
    for n in current_nodes:
        if n.logic_verdict.get("status") == "VIOLATED" and n.symbol not in base_violated:
            new_violated.append(n.symbol)
        sh = (n.context.get("sheaf_h1_obstruction") or {})
        if sh.get("cross_shard_mismatch") and n.symbol not in base_sheaf_cross:
            new_sheaf_cross.append(n.symbol)

    if new_violated:
        verdict = "REGRESSION_INTRODUCED"
    elif remaining:
        verdict = "INCOMPLETE_FIX"
    elif new_sheaf_cross:
        verdict = "REGRESSION_INTRODUCED"
    else:
        verdict = "PASS"

    return {
        "verdict": verdict,
        "baseline_violated_count": len(base_violated),
        "resolved_violations": resolved,
        "remaining_violations": remaining,
        "new_violations": sorted(set(new_violated)),
        "new_cross_shard_sheaf_h1": sorted(set(new_sheaf_cross)),
    }
