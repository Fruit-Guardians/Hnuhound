"""Symmetric Disproof Engine & False-Positive Root-Cause Attribution for Hnuhound.

Balances vulnerability-discovery positive evidence with formal infeasibility disproofs
and systematic false-positive diagnosis, grounded in:

1. Sadowski et al. (ICSE 2015, Google Tricorder) & Muske & Serebrenik (SCAM 2016):
   Production static analyzers succeed or fail on effective false-positive rate;
   FPs cluster into recurring root-cause categories that require principled disproofs.
2. Cousot & Cousot (POPL 1977) — Dominator Precondition Propagation:
   Sound universal-quantifier guard propagation down the call graph:
       (¬Entry(v) ∧ |Callers(v)| >= 1 ∧ ∀u ∈ Callers(v): Guard_g(u)) ⇒ CallerGuarded_g(v)
   When every caller already enforces auth/bounds/path checks, internal callees are
   attenuated via negative Bayesian LLR instead of flooding Top-K.
3. Multi-Sink Inter-Procedural Constant-Argument & Unreachable-Helper Disproofs:
   Generalizes constant-caller checks across SQL, WebView, Path/Zip, Command, and
   Memory sinks, plus read-only/serialization-out and unreachable no-source attenuation.
4. Supervised & Unsupervised False-Positive Taxonomy Diagnosis:
   Attributes confirmed FPs (from `--feedback`) and audits Top-K FP-risk concentration
   to quantify exactly which disproof or rule change eliminates the most noise.
"""

from __future__ import annotations

import re
import math
from collections import Counter
from pathlib import Path
from typing import Any

from .cs_security import detect_constant_only_callers
from .models import SurfaceNode

# ===========================================================================
# 1. CALLER-DOMINATED GUARD PROPAGATION (Cousot & Cousot / Sound Intersection)
# ===========================================================================

_GUARD_CATEGORY_PATTERNS: dict[str, re.Pattern[str]] = {
    "auth": re.compile(
        r"\b(?:VerifyPermission|VerifyCallingPermission\w*|CheckPermission|CheckCallingPermission|"
        r"checkCallingPermission|checkCallingOrSelfPermission|enforceCallingPermission|"
        r"VerifySystemApp|IsSystemApp|GetCallingUid|GetCallingTokenId|checkRole|"
        r"requireAuth|isAuthenticated|isAdmin|authorize|verifySignature|checkSignature|"
        r"jwt\.verify|CheckUserFromShell|CheckAcrossUserPermission|CheckBundleInstallerManager)\b"
    ),
    "bounds": re.compile(
        r"(?:\b(?:MAX_[A-Z0-9_]+|INT_MAX|UINT32_MAX|SIZE_MAX|remainingCapacity|remainCapacity|"
        r"outputLimit|totalWritten|maxBytes|maxSize|SafeMul|CheckOverflow|__builtin_mul_overflow|"
        r"CheckSize|VerifySize)\b|<=?\s*sizeof\s*\()"
    ),
    "path": re.compile(
        r"\b(?:PathToRealPath|CanonicalizePath|RealPath|realpath|getCanonicalPath|"
        r"CheckPath|CheckFilePath|CanonicalPath|O_NOFOLLOW|basename|path\.resolve|path\.normalize)\b"
    ),
    "null_or_lock": re.compile(
        r"(?:\b(?:lock_guard|unique_lock|shared_lock|scoped_lock|synchronized|"
        r"CHECK_NULL\w*|CHECK_AND_RETURN\w*)\b|(?:==|!=)\s*(?:nullptr|NULL)\b)"
    ),
}

_SIGNAL_TO_DISCHARGE_GUARDS: dict[str, tuple[str, ...]] = {
    "ipc_deserialization": ("auth",),
    "access_control_gate": ("auth",),
    "dynamic_ipc_receiver": ("auth",),
    "exported_entry_lifecycle": ("auth",),
    "file_path_toctou": ("path", "auth"),
    "path_file_zip": ("path", "bounds"),
    "path_fs_io": ("path",),
    "path_file_upload": ("path", "auth"),
    "integer_arith_alloc": ("bounds",),
    "unsafe_mem_copy": ("bounds", "null_or_lock"),
    "unbounded_loop_growth": ("bounds",),
    "stream_archive_decode": ("bounds", "auth"),
    "kernel_driver_io": ("bounds", "auth"),
    "concurrency_sync": ("null_or_lock",),
    "alloc_lifecycle": ("null_or_lock",),
    "unchecked_container_access": ("null_or_lock", "bounds"),
    "command_exec": ("auth",),
    "command_process": ("auth", "path"),
    "sql_provider": ("auth",),
    "sql_query": ("auth",),
    "sql_nosql_query": ("auth",),
}


def _extract_own_guard_categories(node: SurfaceNode) -> set[str]:
    cats: set[str] = set()
    code = node.snippet
    for cat, pat in _GUARD_CATEGORY_PATTERNS.items():
        if pat.search(code):
            cats.add(cat)
    # Incorporate IRIS-mined repo-specific private guards by naming stem
    for gname in (node.context.get("iris_mined_guards") or ()):
        low = gname.lower()
        if any(tok in low for tok in ("perm", "auth", "system", "caller", "uid", "token", "shell", "user", "role")):
            cats.add("auth")
        elif any(tok in low for tok in ("path", "dir", "file", "canon", "real")):
            cats.add("path")
        elif any(tok in low for tok in ("size", "len", "bound", "limit", "max", "cap")):
            cats.add("bounds")
    return cats


def propagate_caller_guards(
    nodes: list[SurfaceNode],
    directed_edges: list[tuple[str, str]],
    entry_node_ids: set[str],
    *,
    max_iters: int = 3,
) -> tuple[dict[str, float], dict[str, Any]]:
    """Propagate security guards downward from callers to callees via sound intersection.

    A guard category `g` is inherited by a non-entry callee `v` ONLY IF `v` has at least
    one caller in the call graph AND **every** caller `u` of `v` holds `g` (either directly
    or inherited). Never suppresses nodes with explicit `K3 == VIOLATED` defects.

    Returns `(node_id -> negative_llr, summary_meta)`.
    """
    if not nodes or not directed_edges:
        return {}, {"enabled": True, "caller_guarded_nodes": 0, "by_guard_category": {}}

    by_id = {n.node_id: n for n in nodes}
    callers_of: dict[str, set[str]] = {}
    for u, v in directed_edges:
        if u != v and u in by_id and v in by_id:
            callers_of.setdefault(v, set()).add(u)

    own_guards: dict[str, set[str]] = {n.node_id: _extract_own_guard_categories(n) for n in nodes}
    eff_guards: dict[str, set[str]] = {nid: set(g) for nid, g in own_guards.items()}

    # Monotonic fixed-point intersection over non-entry callees
    for _ in range(max_iters):
        changed = False
        for nid, cset in callers_of.items():
            if nid in entry_node_ids or not cset:
                continue
            inter: set[str] | None = None
            for cid in cset:
                cg = eff_guards.get(cid, set())
                inter = set(cg) if inter is None else (inter & cg)
                if not inter:
                    break
            if inter:
                merged = eff_guards[nid] | inter
                if len(merged) > len(eff_guards[nid]):
                    eff_guards[nid] = merged
                    changed = True
        if not changed:
            break

    llr_map: dict[str, float] = {}
    cat_counts: Counter[str] = Counter()

    for n in nodes:
        if n.node_id in entry_node_ids:
            continue
        if n.logic_verdict.get("status") == "VIOLATED":
            continue
        cset = callers_of.get(n.node_id)
        if not cset:
            continue

        inherited = eff_guards[n.node_id] - own_guards[n.node_id]
        if not inherited:
            continue

        # Only count inherited guards that actually discharge one of this node's risk signals
        relevant_needed: set[str] = set()
        for sig in n.signals:
            relevant_needed.update(_SIGNAL_TO_DISCHARGE_GUARDS.get(sig, ()))
        discharged = sorted(inherited & relevant_needed)
        if not discharged:
            continue

        pen = -0.85 if len(discharged) == 1 else -1.10
        llr_map[n.node_id] = pen
        for g in discharged:
            cat_counts[g] += 1
        sample_callers = [by_id[cid].symbol for cid in sorted(cset)][:3]
        n.context["caller_guarded"] = {
            "discharged_guards": discharged,
            "callers_count": len(cset),
            "sample_callers": sample_callers,
            "llr": pen,
        }

    meta = {
        "enabled": True,
        "caller_guarded_nodes": len(llr_map),
        "by_guard_category": dict(cat_counts.most_common()),
    }
    return llr_map, meta


# ===========================================================================
# 2. GENERALIZED INFEASIBILITY, CONSTANT-CALLER & READ-ONLY IDIOM DISPROOFS
# ===========================================================================

_ARG_DRIVEN_SINK_SIGNALS: frozenset[str] = frozenset(
    {
        "sql_provider",
        "sql_query",
        "sql_nosql_query",
        "webview_config",
        "path_file_zip",
        "path_fs_io",
        "file_path_toctou",
        "command_exec",
        "command_process",
        "deserialization_reflect",
        "ssrf_network",
        "unsafe_mem_copy",
    }
)

_READONLY_OR_SERIALIZE_OUT_NAME_RE = re.compile(
    r"^(?:Dump|ToString|toString|Debug|Print|Format|Log|GetName|GetType|GetStatus|"
    r"Marshalling|WriteToParcel|Serialize|EncodeToString|Report\w*Event|Write\w*Log)\b"
)
_WRITE_OR_DANGEROUS_SINK_SIGNALS: frozenset[str] = frozenset(
    {
        "command_exec",
        "command_process",
        "code_eval",
        "sql_provider",
        "sql_query",
        "sql_nosql_query",
        "webview_js_bridge",
        "deserialization",
        "deserialization_reflect",
        "kernel_driver_io",
        "access_control_gate",
    }
)
_PRIVATE_OR_STATIC_HELPER_RE = re.compile(r"^\s*(?:private|static)\b")
_SAFE_C11_ONLY_RE = re.compile(r"\b(?:memcpy_s|memmove_s|strcpy_s|strncpy_s|snprintf_s|memset_s)\s*\(")
_UNSAFE_MEM_RAW_RE = re.compile(r"\b(?:memcpy|memmove|strcpy|strncpy|sprintf|vsprintf|gets)\s*\(")
_DIRECT_UNTRUSTED_READ_RE = re.compile(
    r"(?:\$_(?:GET|POST|REQUEST|COOKIE|FILES|SERVER)\b|\b(?:req|ctx)\.(?:query|body|params|headers)\b|"
    r"\b(?:getIntent|getData|getDataString|getStringExtra|getParcelableExtra|getQueryParameter|"
    r"ReadString|ReadBuffer|ReadRawData|ReadUint32|ReadInt32|copy_from_user|recv|recvfrom|getenv)\s*\()"
)
_XML_ROOT_WRAP_ARG_RE = re.compile(
    r"""(?:"(?:<\?xml[^"]*\?>\s*)?<[A-Za-z_][\w:-]*(?:\s[^>"]*)?>"\s*\+|"""
    r"""\.append\s*\(\s*"<[A-Za-z_][\w:-]*(?:\s[^>"]*)?>"\s*\)|"""
    r"""String\.format\s*\(\s*"(?:<\?xml[^"]*\?>\s*)?<[A-Za-z_][\w:-]*(?:\s[^>"]*)?>%s)"""
)


def _detect_xxe_root_tag_wrapped_callers(
    source_root: Path,
    rel_files: list[str],
    xxe_nodes: list[SurfaceNode],
    file_texts: dict[str, str] | None = None,
    *,
    max_files_scan: int = 100_000,
) -> dict[str, int]:
    """Return `{node_id: wrapped_call_count}` for XXE targets whose callers all wrap input in a literal XML root tag."""
    cands = [n for n in xxe_nodes if len(n.method_name) >= 5]
    if not cands or not rel_files:
        return {}
    by_name: dict[str, list[SurfaceNode]] = {}
    for n in cands:
        by_name.setdefault(n.method_name, []).append(n)
    call_pat = re.compile(r"\b(" + "|".join(re.escape(m) for m in sorted(by_name)) + r")\s*\(([^)\n]{0,240})\)")
    stats: dict[str, list[int]] = {m: [0, 0] for m in by_name}  # [wrapped_calls, unwrapped_calls]
    cached = file_texts or {}
    root = source_root.resolve()
    for rel in rel_files[:max_files_scan]:
        if rel in cached:
            text = cached[rel]
        else:
            fp = root / rel
            try:
                if not fp.is_file() or fp.stat().st_size > 512_000:
                    continue
                text = fp.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
        if not call_pat.search(text):
            continue
        lines = text.splitlines()
        for idx, line in enumerate(lines):
            for cm in call_pat.finditer(line):
                after = line[cm.end() :].lstrip()
                if after.startswith("{") or after.startswith("throws "):
                    continue
                mname = cm.group(1)
                args = cm.group(2)
                win = "\n".join(lines[max(0, idx - 8) : idx + 1])
                if _XML_ROOT_WRAP_ARG_RE.search(args) or _XML_ROOT_WRAP_ARG_RE.search(win):
                    stats[mname][0] += 1
                else:
                    stats[mname][1] += 1
    out: dict[str, int] = {}
    for mname, (w_cnt, uw_cnt) in stats.items():
        if w_cnt >= 1 and uw_cnt == 0:
            for n in by_name[mname]:
                out[n.node_id] = w_cnt
    return out


def compute_infeasibility_disproofs(
    source_root: Path,
    rel_files: list[str],
    nodes: list[SurfaceNode],
    entry_node_ids: set[str],
    cg_edges_count: int,
    *,
    file_texts: dict[str, str] | None = None,
) -> tuple[dict[str, dict[str, float]], dict[str, Any]]:
    """Compute multi-mechanism infeasibility disproofs across all nodes.

    Mechanisms:
    1. Multi-sink inter-procedural constant-only callers (`all_callers_constant_args`).
    2. Internal unreachable helper with zero untrusted sources (`internal_unreachable_no_source`).
    3. Read-only / outbound-marshalling / safe-C11-only framework idiom (`readonly_or_safe_idiom`).

    Returns `(node_id -> {disproof_name: negative_llr}, summary_meta)`.
    """
    disproof_llrs: dict[str, dict[str, float]] = {}
    counts: Counter[str] = Counter()

    # 1. Generalized constant-only caller scan for non-entry, non-SATISFIED argument-driven sinks
    #    (skip methods that directly read untrusted external I/O inside their own body)
    const_targets: list[SurfaceNode] = []
    for n in nodes:
        if n.node_id in entry_node_ids:
            continue
        if n.logic_verdict.get("status") == "SATISFIED":
            continue
        if _DIRECT_UNTRUSTED_READ_RE.search(n.snippet):
            continue
        has_sql_viol = "sql_string_concat" in (n.logic_verdict.get("explicit_violations") or [])
        if has_sql_viol or bool(set(n.signals) & _ARG_DRIVEN_SINK_SIGNALS):
            const_targets.append(n)

    # Scan up to 500 highest-priority candidates in one single regex pass for high-precision disproofs
    const_targets.sort(key=lambda x: -x.priority_score)
    const_hits = (
        detect_constant_only_callers(source_root, rel_files, const_targets[:500], file_texts=file_texts)
        if const_targets
        else {}
    )
    for n in const_targets[:500]:
        cinfo = const_hits.get(n.node_id)
        if not cinfo:
            continue
        n.context["all_callers_constant_args"] = cinfo
        viols = list(n.logic_verdict.get("explicit_violations") or [])
        if "sql_string_concat" in viols:
            viols = [v for v in viols if v != "sql_string_concat"]
            n.logic_verdict["explicit_violations"] = viols
            n.logic_verdict.setdefault("horn_rules_fired", []).append(
                "AllCallersConstantArgs(m) |- AttenuateRisk(m)"
            )
            if not viols:
                n.logic_verdict["status"] = "SATISFIED"
                n.logic_verdict["k4_status"] = "SATISFIED"
                n.shapley_attribution.pop("violation:sql_string_concat", None)
                disproof_llrs.setdefault(n.node_id, {})["hoare_k3_override"] = -1.35
        disproof_llrs.setdefault(n.node_id, {})["constant_callers"] = -1.15
        counts["all_callers_constant_args"] += 1

    # 1b. Inter-procedural XXE XML-prolog wrapper disproof (`"<root>" + input + "</root>"`)
    xxe_targets = [n for n in nodes if "xxe_xml_parser" in n.signals]
    if xxe_targets:
        wrapped_xxe = _detect_xxe_root_tag_wrapped_callers(source_root, rel_files, xxe_targets, file_texts=file_texts)
        for n in xxe_targets:
            wcnt = wrapped_xxe.get(n.node_id, 0)
            if wcnt <= 0:
                continue
            n.context["xxe_caller_root_tag_wrapped"] = {"wrapped_call_sites": wcnt}
            viols = list(n.logic_verdict.get("explicit_violations") or [])
            if "java_xxe_insecure_factory" in viols:
                viols = [v for v in viols if v != "java_xxe_insecure_factory"]
                n.logic_verdict["explicit_violations"] = viols
                n.logic_verdict.setdefault("horn_rules_fired", []).append(
                    "AllCallersWrapXmlRootTag(m) |- PrologDtdImpossible(m)"
                )
                if not viols:
                    n.logic_verdict["status"] = "SATISFIED"
                    n.logic_verdict["k4_status"] = "SATISFIED"
                    n.shapley_attribution.pop("violation:java_xxe_insecure_factory", None)
                    disproof_llrs.setdefault(n.node_id, {})["hoare_k3_override"] = -1.35
            disproof_llrs.setdefault(n.node_id, {})["xxe_caller_root_tag_wrapped"] = -1.65
            counts["xxe_caller_root_tag_wrapped"] += 1

    # 2. Internal unreachable no-source + Android release-gate / local-broadcast / unexported-provider / AIDL-stub disproofs
    has_repo_graph = len(entry_node_ids) >= 3 and cg_edges_count >= 10
    for n in nodes:
        k3_status = n.logic_verdict.get("status", "UNPROVEN")

        # 2a. Release-build debug-only gate (`FLAG_DEBUGGABLE` / `flags & 2` / `BuildConfig.DEBUG`)
        if n.context.get("debug_only_gate"):
            disproof_llrs.setdefault(n.node_id, {})["debug_only_build_gate"] = -2.60
            counts["debug_only_build_gate"] += 1

        # 2a-ii. Default-false static feature flag gate (`RNDebug`, `ENABLE_X = false`)
        if n.context.get("const_false_feature_gate"):
            disproof_llrs.setdefault(n.node_id, {})["const_false_feature_gate"] = -2.35
            counts["const_false_feature_gate"] += 1

        # 2a-iii. Empty/no-op JS bridge class or empty `@JavascriptInterface` stub
        if n.context.get("empty_js_bridge_impl") or n.context.get("empty_js_bridge_method"):
            disproof_llrs.setdefault(n.node_id, {})["empty_js_bridge_impl"] = -2.20
            counts["empty_js_bridge_impl"] += 1

        # 2b. LocalBroadcastManager-only receiver (in-process, not external IPC)
        if n.context.get("local_broadcast_only"):
            disproof_llrs.setdefault(n.node_id, {})["local_broadcast_only"] = -1.45
            counts["local_broadcast_only"] += 1

        # 2c. ContentProvider not declared or not exported in AndroidManifest.xml
        if n.context.get("unexported_provider") and not n.context.get("exported"):
            disproof_llrs.setdefault(n.node_id, {})["unexported_content_provider"] = -1.35
            counts["unexported_content_provider"] += 1

        # 2d. Auto-generated AIDL Stub.onTransact boilerplate dispatcher
        if n.context.get("generated_aidl_stub") and k3_status != "VIOLATED":
            disproof_llrs.setdefault(n.node_id, {})["generated_aidl_dispatcher"] = -1.15
            counts["generated_aidl_dispatcher"] += 1

        # 2e. Non-exported `Serializable`-only extra input (unreachable from external JSON/Web)
        if n.context.get("serializable_only_input") and not n.context.get("exported"):
            disproof_llrs.setdefault(n.node_id, {})["serializable_only_input"] = -1.25
            counts["serializable_only_input"] += 1

        # 2e-ii. Non-exported benign UI/navigation extra read with no dangerous sink
        if n.context.get("ui_navigation_extra_only") and not n.context.get("exported"):
            disproof_llrs.setdefault(n.node_id, {})["ui_navigation_extra_only"] = -1.05
            counts["ui_navigation_extra_only"] += 1

        cg = n.context.get("call_graph") or {}
        # 2f. Manifest-declared `exported="false"` component unreachable from any exported entry
        if (
            n.context.get("manifest_explicitly_unexported")
            and not n.context.get("exported")
            and not n.context.get("grant_uri_permissions")
            and not cg.get("entry_reachable")
            and not n.context.get("indirect_js_bridge")
        ):
            disproof_llrs.setdefault(n.node_id, {})["manifest_unexported_unreachable"] = -1.10
            counts["manifest_unexported_unreachable"] += 1

        if k3_status == "VIOLATED":
            continue

        causal = n.causal_analysis or {}

        if (
            has_repo_graph
            and k3_status == "UNPROVEN"
            and n.node_id not in entry_node_ids
            and not cg.get("entry_reachable")
            and not causal.get("source_vars")
            and not causal.get("causal_path_linked")
            and (
                _PRIVATE_OR_STATIC_HELPER_RE.search(n.snippet)
                or int(cg.get("fan_in", 0)) == 0
            )
        ):
            disproof_llrs.setdefault(n.node_id, {})["internal_unreachable_no_source"] = -0.55
            n.context["internal_unreachable_no_source"] = True
            counts["internal_unreachable_no_source"] += 1

        # 3. Read-only / outbound Marshalling / safe-C11-only framework idiom disproof
        if k3_status == "UNPROVEN" and not (set(n.signals) & _WRITE_OR_DANGEROUS_SINK_SIGNALS):
            is_readonly_name = bool(_READONLY_OR_SERIALIZE_OUT_NAME_RE.match(n.method_name))
            is_safe_c11_only = bool(
                _SAFE_C11_ONLY_RE.search(n.snippet)
                and not _UNSAFE_MEM_RAW_RE.search(n.snippet)
                and set(n.signals) <= {"unsafe_mem_copy", "raw_pointer_cast", "alloc_lifecycle"}
            )
            if is_readonly_name or is_safe_c11_only:
                reason = "readonly_or_serialize_out" if is_readonly_name else "safe_c11_bounded_copy_only"
                disproof_llrs.setdefault(n.node_id, {})["framework_safe_idiom"] = -0.60
                n.context["framework_safe_idiom"] = reason
                counts["framework_safe_idiom"] += 1

    meta = {
        "enabled": True,
        "total_disproof_hits": sum(counts.values()),
        "by_mechanism": dict(counts.most_common()),
    }
    return disproof_llrs, meta


# ===========================================================================
# 3. SYMMETRIC EVIDENCE LEDGER (POSITIVE PROOF VS NEGATIVE DISPROOF)
# ===========================================================================


def attach_evidence_balance(nodes: list[SurfaceNode]) -> dict[str, Any]:
    """Attach symmetric positive/negative LLR balance and human-readable disproof tags."""
    nodes_with_disproofs = 0
    disproof_hist: Counter[str] = Counter()

    for n in nodes:
        llrs = n.context.get("llr_breakdown") or {}
        pos_llr = round(sum(v for v in llrs.values() if v > 0.0), 3)
        neg_llr = round(sum(v for v in llrs.values() if v < 0.0), 3)

        disproofs: list[str] = []
        if n.logic_verdict.get("status") == "SATISFIED":
            disproofs.append("k3_guard_satisfied")
        if (n.causal_analysis or {}).get("constant_sink_only"):
            disproofs.append("constant_sink_only")
        if n.context.get("all_callers_constant_args"):
            disproofs.append("all_callers_constant_args")
        if n.context.get("caller_guarded"):
            gs = ",".join(n.context["caller_guarded"].get("discharged_guards", []))
            disproofs.append(f"caller_guarded({gs})")
        if n.context.get("internal_unreachable_no_source"):
            disproofs.append("internal_unreachable_no_source")
        if n.context.get("framework_safe_idiom"):
            disproofs.append(f"safe_idiom:{n.context['framework_safe_idiom']}")
        if n.context.get("is_client_proxy"):
            disproofs.append("client_proxy_stub")
        if n.context.get("iris_mined_guards"):
            disproofs.append("iris_private_guard")
        if n.context.get("pass2_mined_guard_spec_refined"):
            disproofs.append("pass2_mined_guard_spec")
        if n.context.get("debug_only_gate"):
            disproofs.append("debug_only_build_gate")
        if n.context.get("const_false_feature_gate"):
            disproofs.append(f"const_false_feature_gate:{n.context['const_false_feature_gate']}")
        if n.context.get("empty_js_bridge_impl") or n.context.get("empty_js_bridge_method"):
            disproofs.append("empty_js_bridge_impl")
        if n.context.get("serializable_only_input") and not n.context.get("exported"):
            disproofs.append("serializable_only_input")
        if n.context.get("ui_navigation_extra_only") and not n.context.get("exported"):
            disproofs.append("ui_navigation_extra_only")
        if (
            n.context.get("manifest_explicitly_unexported")
            and not n.context.get("exported")
            and not (n.context.get("call_graph") or {}).get("entry_reachable")
        ):
            disproofs.append("manifest_unexported_unreachable")
        if n.context.get("local_broadcast_only"):
            disproofs.append("local_broadcast_only")
        if n.context.get("unexported_provider") and not n.context.get("exported"):
            disproofs.append("unexported_content_provider")
        if n.context.get("generated_aidl_stub"):
            disproofs.append("generated_aidl_dispatcher")
        if n.context.get("xxe_caller_root_tag_wrapped"):
            disproofs.append("xxe_caller_root_tag_wrapped")
        if n.context.get("stale_callee_risk_withdrawn"):
            disproofs.append("stale_callee_risk_withdrawn")

        n.context["disproofs"] = disproofs
        tge = (n.context or {}).get("two_graph_energy") or {}
        eb_obj: dict[str, Any] = {
            "positive_llr": pos_llr,
            "negative_llr": neg_llr,
            "net_llr": round(pos_llr + neg_llr, 3),
            "disproof_count": len(disproofs),
        }
        if tge:
            eb_obj["two_graph_energy_gap"] = tge.get("energy_gap", 0.0)
            eb_obj["two_graph_conflict"] = bool(tge.get("is_conflict"))
        n.context["evidence_balance"] = eb_obj
        if disproofs:
            nodes_with_disproofs += 1
            for tag in disproofs:
                base_tag = tag.split("(", 1)[0].split(":", 1)[0]
                disproof_hist[base_tag] += 1

    return {
        "nodes_with_active_disproofs": nodes_with_disproofs,
        "disproof_coverage_ratio": round(nodes_with_disproofs / float(max(1, len(nodes))), 4),
        "disproof_tag_counts": dict(disproof_hist.most_common()),
    }


# ===========================================================================
# 4. SYSTEMATIC FALSE-POSITIVE ROOT-CAUSE DIAGNOSIS & TOP-K FP-RISK AUDIT
# ===========================================================================


def _classify_fp_root_causes(node: SurfaceNode, cluster_sizes: dict[str, int]) -> list[str]:
    causes: list[str] = []
    ctx = node.context or {}
    cg = ctx.get("call_graph") or {}
    causal = node.causal_analysis or {}

    if ctx.get("is_client_proxy") or _READONLY_OR_SERIALIZE_OUT_NAME_RE.match(node.method_name):
        causes.append("CLIENT_PROXY_OR_READONLY_IDIOM")
    if ctx.get("caller_guarded"):
        causes.append("CALLER_DOMINATED_GUARD")
    if ctx.get("all_callers_constant_args") or causal.get("constant_sink_only") or not causal.get("source_vars"):
        causes.append("CONSTANT_OR_NO_UNTRUSTED_SOURCE")
    if not cg.get("entry_reachable") and not ctx.get("exported"):
        causes.append("UNREACHABLE_FROM_EXPOSED_ENTRY")
    cid = str(ctx.get("cluster_id") or "")
    if cid and cluster_sizes.get(cid, 1) >= 3:
        causes.append("BOILERPLATE_STUB_CLUSTER")
    if ctx.get("has_guard_check") or node.has_guard_check or ctx.get("iris_mined_guards"):
        causes.append("GUARD_PRESENT_BUT_K3_UNPROVEN")
    if not causes:
        causes.append("SIGNAL_RULE_OVERMATCH")
    return causes


def diagnose_false_positives(
    exported_nodes: list[SurfaceNode],
    all_nodes: list[SurfaceNode],
    clusters: list[dict[str, Any]],
    feedback: dict[str, list[str]] | None = None,
    *,
    top_n_audit: int = 40,
) -> dict[str, Any]:
    """Run symmetric False-Positive Root-Cause Attribution & Top-K FP-Risk Audit.

    1. Always audits the Top-N exported nodes for residual FP-risk indicators
       (unreachable helpers, no untrusted sources, client proxies, boilerplate clusters).
    2. When analyst `fp` labels are supplied via `--feedback`, attributes every labeled FP
       to concrete root-cause categories, identifies the highest-noise signals/LLR drivers,
       and generates ranked disproof recommendations.
    """
    cluster_sizes: dict[str, int] = {
        c["cluster_id"]: int(c.get("cluster_size", 1))
        for c in clusters
    }

    # Unsupervised Top-N precision / FP-risk health audit
    top_slice = exported_nodes[:top_n_audit]
    n_top = max(1, len(top_slice))
    top_risk_flags: Counter[str] = Counter()
    top_k3_counts: Counter[str] = Counter()
    for n in top_slice:
        top_k3_counts[n.logic_verdict.get("status", "UNPROVEN")] += 1
        if n.logic_verdict.get("status") != "VIOLATED":
            for cause in _classify_fp_root_causes(n, cluster_sizes):
                top_risk_flags[cause] += 1

    top_audit = {
        "audited_top_k": len(top_slice),
        "k3_distribution": dict(top_k3_counts),
        "residual_fp_risk_indicators": dict(top_risk_flags.most_common()),
        "violated_ratio": round(top_k3_counts.get("VIOLATED", 0) / float(n_top), 4),
        "entry_reachable_ratio": round(
            sum(
                1
                for n in top_slice
                if (n.context.get("call_graph") or {}).get("entry_reachable")
                or n.context.get("exported")
            )
            / float(n_top),
            4,
        ),
    }

    # Supervised FP diagnosis when analyst labeled `fp` nodes are provided
    fp_keys = {k.strip() for k in ((feedback or {}).get("fp") or []) if k and k.strip()}
    if not fp_keys:
        return {
            "supervised_fp_count": 0,
            "top_k_precision_audit": top_audit,
            "fp_root_causes": {},
            "top_fp_signals": {},
            "recommendations": [],
        }

    matched_fps = [
        n
        for n in all_nodes
        if n.node_id in fp_keys or n.symbol in fp_keys or n.method_name in fp_keys
    ]
    cause_counts: Counter[str] = Counter()
    sig_counts: Counter[str] = Counter()
    llr_driver_counts: Counter[str] = Counter()
    per_fp_cases: list[dict[str, Any]] = []

    for n in matched_fps:
        causes = _classify_fp_root_causes(n, cluster_sizes)
        for c in causes:
            cause_counts[c] += 1
        for s in set(n.signals):
            sig_counts[s] += 1
        llrs = n.context.get("llr_breakdown") or {}
        pos_llrs = [(k, v) for k, v in llrs.items() if v > 0.0]
        top_pos = max(pos_llrs, key=lambda kv: kv[1])[0] if pos_llrs else "prior_only"
        llr_driver_counts[top_pos] += 1
        per_fp_cases.append(
            {
                "symbol": n.symbol,
                "file_path": f"{n.file_path}:{n.start_line}",
                "score": n.priority_score,
                "k3_status": n.logic_verdict.get("status", "UNPROVEN"),
                "signals": n.signals,
                "top_positive_llr": top_pos,
                "active_disproofs": n.context.get("disproofs", []),
                "root_causes": causes,
            }
        )

    rec_map = {
        "CLIENT_PROXY_OR_READONLY_IDIOM": "Expand client-proxy / outbound-marshalling & read-only disproof patterns.",
        "CALLER_DOMINATED_GUARD": "Strengthen caller-to-callee guard propagation (add repo-specific caller guard stems).",
        "CONSTANT_OR_NO_UNTRUSTED_SOURCE": "Tighten untrusted-source requirement or expand constant-caller argument propagation.",
        "UNREACHABLE_FROM_EXPOSED_ENTRY": "Increase negative LLR penalty on entry-unreachable internal helpers.",
        "BOILERPLATE_STUB_CLUSTER": "Use `--exclude-nodes Cxxx` or `--feedback` to collapse repetitive stub cluster families.",
        "GUARD_PRESENT_BUT_K3_UNPROVEN": "Add the project's custom guard predicate to Hoare K3 obligations or IRIS guard stems.",
        "SIGNAL_RULE_OVERMATCH": "Tighten regex/AST pattern for the top FP signal family listed in `top_fp_signals`.",
    }
    recommendations = [
        {
            "root_cause": cause,
            "affected_fps": cnt,
            "action": rec_map.get(cause, "Inspect signal precision."),
        }
        for cause, cnt in cause_counts.most_common(5)
    ]

    return {
        "supervised_fp_count": len(matched_fps),
        "top_k_precision_audit": top_audit,
        "fp_root_causes": dict(cause_counts.most_common()),
        "top_fp_signals": dict(sig_counts.most_common(10)),
        "top_fp_llr_drivers": dict(llr_driver_counts.most_common(6)),
        "recommendations": recommendations,
        "fp_cases": per_fp_cases[:30],
    }


# ===========================================================================
# 5. TWO-GRAPH CLIPPED-SCORE ENERGY GAP CONFLICT DETECTOR
#    (Near Graph: File/Cluster Siblings vs. Far Graph: Interprocedural Call/SSA)
# ===========================================================================


def _clipped_log_odds(priority_score: float, clip_height: float) -> float:
    p = max(0.01, min(0.99, float(priority_score) / 100.0))
    lo = math.log(p / (1.0 - p))
    return max(-clip_height, min(clip_height, lo))


def detect_two_graph_energy_conflicts(
    nodes: list[SurfaceNode],
    directed_edges: list[tuple[str, str]],
    *,
    clip_height: float = 3.0,
    shift_delta: float = 1.0,
    gap_threshold: float = 0.18,
) -> tuple[dict[str, dict[str, Any]], dict[str, Any]]:
    """Detect local-vs-global semantic conflicts via Two-Graph Clipped-Score Energy Gap.

    For each node v with clipped risk log-odds s_H(v) = clip(logit(P(v)), -H, H):
      - Near Graph G_local: same-file sibling methods (w=1.0) & same-cluster peers (w=1.2).
      - Far Graph G_global: interprocedural call-graph edges (w=1.0) & IR/SSA links (w=1.25).

    Computes exact O(|V| + |E|) local and global Dirichlet energies e_local(v), e_global(v)
    and counterfactual perturbation responses Δe_local(v), Δe_global(v) under a clipped shift
    s_H(v) -> clip(s_H(v) - δ, -H, H). A large normalized energy gap:

        g_2G(v) = |e_local(v) - e_global(v)| / (4 H^2)
                  + 0.5 * |Δe_local(v) - Δe_global(v)| / (4 H^2)

    signals a cross-view tear (e.g., missing third-party contract or sibling guard anomaly)
    and feeds directly into `cybernetics.recommend_next_probes` as an EIG trigger.
    """
    if len(nodes) < 2:
        return {}, {
            "enabled": False,
            "reason": "insufficient_nodes",
            "clip_height": clip_height,
            "dual_view_nodes": 0,
            "conflict_nodes": 0,
            "max_energy_gap": 0.0,
            "top_conflicts": [],
        }

    h = max(0.5, float(clip_height))
    norm_denom = 4.0 * h * h
    by_id = {n.node_id: n for n in nodes}
    s_val: dict[str, float] = {n.node_id: _clipped_log_odds(n.priority_score, h) for n in nodes}

    # Exact O(|V|) sufficient statistics for Near Graph (file groups + cluster groups)
    file_stats: dict[str, list[float]] = {}
    cluster_stats: dict[str, list[float]] = {}
    for n in nodes:
        sv = s_val[n.node_id]
        fs = file_stats.setdefault(n.file_path, [0.0, 0.0, 0.0])  # [count, sum_s, sum_s2]
        fs[0] += 1.0
        fs[1] += sv
        fs[2] += sv * sv

        cid = str((n.context or {}).get("cluster_id") or "")
        if cid:
            cs = cluster_stats.setdefault(cid, [0.0, 0.0, 0.0])
            cs[0] += 1.0
            cs[1] += sv
            cs[2] += sv * sv

    # Far Graph adjacency: undirected call-graph edges + IR/SSA interprocedural links
    far_adj: dict[str, dict[str, float]] = {}
    for u, v in directed_edges:
        if u == v or u not in by_id or v not in by_id:
            continue
        far_adj.setdefault(u, {})[v] = max(far_adj.get(u, {}).get(v, 0.0), 1.0)
        far_adj.setdefault(v, {})[u] = max(far_adj.get(v, {}).get(u, 0.0), 1.0)

    for n in nodes:
        nid = n.node_id
        for ch in (n.context or {}).get("ir_ssa_chains") or ():
            if not isinstance(ch, dict):
                continue
            src_id = ch.get("source_node_id")
            if src_id and src_id != nid and src_id in by_id:
                far_adj.setdefault(nid, {})[src_id] = max(far_adj.get(nid, {}).get(src_id, 0.0), 1.25)
                far_adj.setdefault(src_id, {})[nid] = max(far_adj.get(src_id, {}).get(nid, 0.0), 1.25)

    def _energy_from_moments(sv: float, w_sum: float, s1: float, s2: float) -> float:
        if w_sum <= 1e-9:
            return 0.0
        val = (w_sum * sv * sv - 2.0 * sv * s1 + s2) / w_sum
        return max(0.0, val)

    node_reports: dict[str, dict[str, Any]] = {}
    conflicts: list[dict[str, Any]] = []
    dual_view_count = 0
    max_gap = 0.0

    for n in nodes:
        nid = n.node_id
        sv = s_val[nid]
        # Shift toward 0 (counterfactual neutral perturbation) clipped to [-H, H]
        shift_dir = -shift_delta if sv >= 0.0 else shift_delta
        sv_shift = max(-h, min(h, sv + shift_dir))

        # Near Graph moments (excluding self)
        w_loc = 0.0
        s1_loc = 0.0
        s2_loc = 0.0
        fs = file_stats.get(n.file_path)
        if fs and fs[0] > 1.0:
            w_f = 1.0
            w_loc += w_f * (fs[0] - 1.0)
            s1_loc += w_f * (fs[1] - sv)
            s2_loc += w_f * (fs[2] - sv * sv)
        cid = str((n.context or {}).get("cluster_id") or "")
        if cid:
            cs = cluster_stats.get(cid)
            if cs and cs[0] > 1.0:
                w_c = 1.2
                w_loc += w_c * (cs[0] - 1.0)
                s1_loc += w_c * (cs[1] - sv)
                s2_loc += w_c * (cs[2] - sv * sv)

        # Far Graph moments
        nbrs = far_adj.get(nid)
        w_glob = 0.0
        s1_glob = 0.0
        s2_glob = 0.0
        if nbrs:
            for nb_id, w_e in nbrs.items():
                sn = s_val[nb_id]
                w_glob += w_e
                s1_glob += w_e * sn
                s2_glob += w_e * sn * sn

        if w_loc <= 1e-9 or w_glob <= 1e-9:
            continue

        dual_view_count += 1
        e_loc = _energy_from_moments(sv, w_loc, s1_loc, s2_loc)
        e_glob = _energy_from_moments(sv, w_glob, s1_glob, s2_glob)
        e_loc_s = _energy_from_moments(sv_shift, w_loc, s1_loc, s2_loc)
        e_glob_s = _energy_from_moments(sv_shift, w_glob, s1_glob, s2_glob)

        de_loc = abs(e_loc_s - e_loc)
        de_glob = abs(e_glob_s - e_glob)

        gap = abs(e_loc - e_glob) / norm_denom + 0.5 * abs(de_loc - de_glob) / norm_denom
        gap = round(gap, 4)
        if gap > max_gap:
            max_gap = gap

        is_conflict = gap >= gap_threshold
        if e_glob > e_loc:
            ctype = "global_tear_vs_local_calm"
        elif e_loc > e_glob:
            ctype = "local_spike_vs_global_calm"
        else:
            ctype = "consistent"

        rep = {
            "clipped_logit": round(sv, 4),
            "local_energy": round(e_loc, 4),
            "global_energy": round(e_glob, 4),
            "delta_local_energy": round(de_loc, 4),
            "delta_global_energy": round(de_glob, 4),
            "energy_gap": gap,
            "is_conflict": is_conflict,
            "conflict_type": ctype if is_conflict else "consistent",
        }
        n.context["two_graph_energy"] = rep
        node_reports[nid] = rep
        if is_conflict:
            conflicts.append(
                {
                    "node_id": nid,
                    "symbol": n.symbol,
                    "file_path": n.file_path,
                    "score": n.priority_score,
                    "k3_status": n.logic_verdict.get("status", "UNPROVEN"),
                    "energy_gap": gap,
                    "conflict_type": ctype,
                    "local_energy": rep["local_energy"],
                    "global_energy": rep["global_energy"],
                }
            )

    conflicts.sort(key=lambda c: (-c["energy_gap"], -c["score"], c["node_id"]))
    meta = {
        "enabled": dual_view_count > 0,
        "clip_height": h,
        "gap_threshold": gap_threshold,
        "dual_view_nodes": dual_view_count,
        "conflict_nodes": len(conflicts),
        "max_energy_gap": round(max_gap, 4),
        "top_conflicts": conflicts[:15],
    }
    return node_reports, meta
