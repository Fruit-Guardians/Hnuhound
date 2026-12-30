"""Classical Non-Transformer AI Inference for Static Vulnerability Analysis.

Combines two battle-tested, zero-dependency algorithms from program analysis literature,
with explicit mitigations for the classic ML-in-security pitfalls (Arp et al., USENIX Sec '22):

1. Merlin / Seldon Factor-Graph Loopy Belief Propagation (PLDI '09 / PLDI '19):
   - Operates over the interprocedural call graph (`directed_edges`) to infer unknown
     project-specific `inferred_sanitizer` helpers and `inferred_sink_wrapper` functions
     without relying on hardcoded function names.
   - Pitfall mitigations:
     * Damped message passing (lambda=0.5, max 8 iterations) guarantees convergence even on
       cyclic call graphs without destructive cycle-cutting.
     * Merlin B2 (sanitizer parsimony) + structural validation predicate requirement prevents
       pass-through wrappers from being misclassified as sanitizers (anti-P4 spurious correlation).
     * Base-rate protection (anti-P8): inferred sanitizers emit a bounded soft LLR attenuation
       and never override formal `MANIFEST_VIOLATED` proofs.

2. Chucky-Style Structural Neighborhood Missing-Check Anomaly (CCS '13) + H=1 WL Fingerprint:
   - Selects structural neighbors sharing the same dangerous sink/API family and high
     1-hop normalized structural similarity (capped at H=1 to avoid WL over-specialization).
   - Normalizes guard/branch conditions (stripping negations, mapping comparisons to `$CMP`)
     and computes the normality centroid `mu` and distance vector `d = mu - phi(x)`.
   - Exposes missing checks (e.g., missing bounds/null/type/auth/path check) that >=70% of
     structural neighbors enforce, with human-readable evidence and bounded LLR boost.
"""
from __future__ import annotations

import math
import re
from collections import Counter, defaultdict
from typing import Any

from .models import SurfaceNode

# ---------------------------------------------------------------------------
# 1. Structural feature & condition extractors (language-agnostic, zero-dep)
# ---------------------------------------------------------------------------

# Sink family buckets for Chucky neighborhood grouping (avoids noisy cross-domain neighbors)
_SINK_FAMILY_PATTERNS: dict[str, re.Pattern[str]] = {
    "cmd_exec": re.compile(
        r"\b(?:exec|execSync|execFile|spawn|spawnSync|system|popen|os\.system|subprocess\.(?:run|Popen|call|check_output|check_call)|Runtime\.getRuntime\(\)\.exec|ProcessBuilder|shell_exec|passthru)\s*\("
    ),
    "fs_io": re.compile(
        r"\b(?:readFile|readFileSync|writeFile|writeFileSync|unlink|unlinkSync|createReadStream|createWriteStream|open|os\.remove|shutil\.copy|Files\.read|Files\.write|FileInputStream|FileOutputStream|fopen|file_get_contents)\s*\("
    ),
    "mem_copy": re.compile(
        r"\b(?:memcpy|memmove|strcpy|strncpy|strcat|sprintf|snprintf|gets|read|recv)\s*\("
    ),
    "sql_exec": re.compile(
        r"\b(?:execute|executemany|execSQL|rawQuery|query|createStatement|prepareStatement|mysqli_query)\s*\("
    ),
    "code_eval": re.compile(
        r"\b(?:eval|Function|vm\.runIn|pickle\.loads|yaml\.load|unserialize|ObjectInputStream|readObject)\s*\("
    ),
}
_C_CPP_LANGS = frozenset({"c", "cpp", "c++", "cc", "cxx", "h", "hpp", "hh"})
_BLOCK_COMMENT_RE = re.compile(r"/\*[\s\S]*?\*/")
_LINE_COMMENT_RE = re.compile(r"//[^\n]*")
_HASH_COMMENT_RE = re.compile(r"#[^\n]*")


def _strip_comments(code: str, language: str) -> str:
    if not code:
        return ""
    lang = (language or "").lower()
    if lang == "python":
        return _HASH_COMMENT_RE.sub("", code)
    cleaned = _BLOCK_COMMENT_RE.sub(" ", code)
    cleaned = _LINE_COMMENT_RE.sub("", cleaned)
    return cleaned

# Structural evidence that a helper actually performs validation/filtering (anti-wrapper P4 guard)
_GUARD_BODY_STRUCTURE_RE = re.compile(
    r"\b(?:if|unless|switch|match|assert|raise|throw|return\s+(?:false|null|None|undefined|-1|0|ERR))\b|"
    r"\b(?:replace|strip|escape|encode|quote|normalize|realpath|resolve|abspath|startswith|startsWith|includes|contains|match|test|regex|isinstance|typeof|parseInt|Number\.isFinite|int\(|len\(|length)\b|"
    r"(?:==|!=|<=|>=|<|>)"
)

# Normalized condition extraction (Chucky §3.4: strip negations, canonicalize comparisons to $CMP)
_IF_COND_RE = re.compile(
    r"\b(?:if|elif|while|assert|require|check)\s*\(((?:[^()]|\([^()]*\)){2,140})\)|"
    r"\b(?:if|elif|assert)\s+([^\n:]{2,120}):"
)
_REL_OP_RE = re.compile(r"(?:===|!==|==|!=|<=|>=|<|>)")
_NEG_OP_RE = re.compile(r"(?:(?<!=)!(?!=)|\bnot\b)")
_NUM_LIT_RE = re.compile(r"\b\d+(?:\.\d+)?\b")
_STR_LIT_RE = re.compile(r"""(?:'[^']{0,60}'|"[^"]{0,60}")""")
_IDENT_TOKEN_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{1,40}")

# Semantic canonicalization buckets for normalized conditions (makes Chucky cross-variable!)
_COND_SEMANTIC_BUCKETS: list[tuple[str, re.Pattern[str]]] = [
    ("cond:null_check", re.compile(r"\b(?:null|None|nullptr|NULL|undefined)\b")),
    ("cond:bounds_len_check", re.compile(r"\b(?:len|length|size|sizeof|count|max|limit|cap|bounds|MAX_)\w*\b", re.IGNORECASE)),
    ("cond:path_confinement", re.compile(r"\b(?:realpath|abspath|resolve|canonical|startsWith|startswith|is_relative_to|commonpath|\.\.)\b")),
    ("cond:auth_perm_check", re.compile(r"\b(?:auth|admin|role|perm|permission|privilege|privileged|token|session|owner|user|caller|uid)\w*\b", re.IGNORECASE)),
    ("cond:allowlist_regex_check", re.compile(r"\b(?:allow|whitelist|allowlist|valid|safe|match|test|regex|pattern|in\s+[A-Z_]{2,}|has\(|includes\()\b", re.IGNORECASE)),
    ("cond:type_numeric_check", re.compile(r"\b(?:isinstance|typeof|isFinite|isInteger|isdigit|isnumeric|parseInt|Number)\b")),
]

# Structural 1-hop WL-style token vocabulary (H=1 abstraction of control/data ops, no raw identifiers)
_WL_STRUCT_OPS: list[tuple[str, re.Pattern[str]]] = [
    ("op:branch", re.compile(r"\b(?:if|else|elif|switch|case)\b")),
    ("op:loop", re.compile(r"\b(?:for|while|do)\b")),
    ("op:throw_return_err", re.compile(r"\b(?:throw|raise|return\s+(?:false|null|None|-1|ERR))\b")),
    ("op:try_catch", re.compile(r"\b(?:try|catch|except|finally)\b")),
    ("op:alloc", re.compile(r"\b(?:malloc|calloc|realloc|new\s+[A-Z])\b")),
    ("op:string_op", re.compile(r"\b(?:replace|split|join|trim|strip|substring|slice|concat|format)\b")),
    ("op:regex_op", re.compile(r"\b(?:re\.|RegExp|\.match\(|\.test\(|Pattern\.)")),
    ("op:path_op", re.compile(r"\b(?:path\.|os\.path|Path\(|realpath|resolve|join)\b")),
    ("op:net_io", re.compile(r"\b(?:fetch|axios|requests\.|urllib|http|socket|recv|send)\b")),
    ("op:db_op", re.compile(r"\b(?:SELECT|INSERT|UPDATE|DELETE|query|execute|findOne|save)\b")),
]

# Call-site helper name extractor for Chucky condition normalization
_GUARD_CALL_IN_COND_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]{2,36})\s*\(")
_IGNORE_COND_CALLS = frozenset({
    "if", "for", "while", "switch", "catch", "return", "sizeof", "len", "str",
    "int", "bool", "list", "dict", "set", "tuple", "print", "log", "debug",
})


def _extract_sink_families(node: SurfaceNode) -> list[str]:
    code = _strip_comments(node.snippet or "", node.language)
    lang = (node.language or "").lower()
    fams: list[str] = []
    for fam, pat in _SINK_FAMILY_PATTERNS.items():
        if fam == "mem_copy" and lang not in _C_CPP_LANGS:
            continue
        if pat.search(code):
            fams.append(fam)
    return fams


def _extract_wl1_structural_set(node: SurfaceNode) -> set[str]:
    """H=1 Weisfeiler-Lehman-inspired structural fingerprint (abstract ops + signal tags).

    Deliberately capped at H=1 and stripped of variable names to avoid both WL
    over-specialization and P4 spurious identifier correlations.
    """
    code = _strip_comments(node.snippet or "", node.language)
    feats: set[str] = set()
    for tag, pat in _WL_STRUCT_OPS:
        if pat.search(code):
            feats.add(tag)
    for sig in node.signals or ():
        feats.add(f"sig:{sig}")
    for fam in _extract_sink_families(node):
        feats.add(f"sink:{fam}")
    return feats


def _jaccard(a: set[str], b: set[str]) -> float:
    if not a or not b:
        return 0.0
    inter = len(a & b)
    union = len(a | b)
    return inter / union if union else 0.0


def _extract_normalized_conditions(node: SurfaceNode) -> set[str]:
    """Extract Chucky-style normalized condition predicates from a function snippet."""
    code = _strip_comments(node.snippet or "", node.language)
    preds: set[str] = set()

    # 1. Explicit branch/assert conditions
    for m in _IF_COND_RE.finditer(code):
        raw_cond = (m.group(1) or m.group(2) or "").strip()
        if not raw_cond:
            continue
        norm = _NEG_OP_RE.sub("", raw_cond)
        norm = _REL_OP_RE.sub(" $CMP ", norm)
        norm = _NUM_LIT_RE.sub("$NUM", norm)
        norm = _STR_LIT_RE.sub("$STR", norm)

        # Map to semantic check buckets (cross-variable generalization)
        matched_semantic = False
        for bucket, pat in _COND_SEMANTIC_BUCKETS:
            if pat.search(raw_cond):
                preds.add(bucket)
                matched_semantic = True

        # Also capture normalized guard function calls inside conditions (e.g., `is_privileged($ARG)`)
        for cm in _GUARD_CALL_IN_COND_RE.finditer(raw_cond):
            cname = cm.group(1)
            if cname not in _IGNORE_COND_CALLS and len(cname) >= 4:
                preds.add(f"call_cond:{cname}")
                matched_semantic = True

        if "$CMP" in norm and not matched_semantic:
            preds.add("cond:generic_cmp")

    # 2. Standalone guard/validator calls (e.g., `assertSafePath(x);` or `requireAuth(req)`)
    for cm in _GUARD_CALL_IN_COND_RE.finditer(code):
        cname = cm.group(1)
        if re.search(
            r"(?:check|verify|validate|assert|ensure|require|sanitize|escape|is_safe|isSafe|is_valid|isValid|is_auth|isAuth|is_admin|isAdmin|allow)",
            cname,
            re.IGNORECASE,
        ):
            preds.add(f"guard_call:{cname}")

    return preds


# ---------------------------------------------------------------------------
# 2. Stage A: Merlin / Seldon Factor-Graph Loopy Belief Propagation
# ---------------------------------------------------------------------------

def _run_merlin_belief_propagation(
    nodes: list[SurfaceNode],
    directed_edges: list[tuple[str, str]],
) -> tuple[dict[str, float], dict[str, float], dict[str, Any]]:
    """Run damped loopy belief propagation over the call graph to infer unknown
    project-specific sanitizers and sink wrappers.

    Returns:
      - `inferred_sanitizers`: `{node_id: posterior_prob}` for newly inferred custom guards
      - `inferred_sink_wrappers`: `{node_id: posterior_prob}` for newly inferred sink wrappers
      - `bp_meta`: summary statistics
    """
    by_id: dict[str, SurfaceNode] = {n.node_id: n for n in nodes}
    callers_of: dict[str, set[str]] = defaultdict(set)
    callees_of: dict[str, set[str]] = defaultdict(set)
    for src, dst in directed_edges:
        if src in by_id and dst in by_id and src != dst:
            callees_of[src].add(dst)
            callers_of[dst].add(src)

    if not callers_of:
        return {}, {}, {"iterations": 0, "inferred_sanitizers": 0, "inferred_sink_wrappers": 0}

    # Seed known roles from deterministic signals & parser annotations
    p_src: dict[str, float] = {}
    p_snk: dict[str, float] = {}
    p_san: dict[str, float] = {}
    known_san: set[str] = set()
    known_snk: set[str] = set()
    guard_helper_ids: set[str] = set()
    has_guard_structure: dict[str, bool] = {}
    _GUARD_HELPER_NAME_RE = re.compile(
        r"(?:^|[.:])(?:is_?auth|is_?authenticated|is_?authorized|check_?auth|get_?perm|has_?perm|"
        r"check_?perm|verify_?token|verify_?session|require_?auth|authorize|validate_?|sanitize_?)",
        re.IGNORECASE,
    )

    _ENTRY_SIGNALS = {
        "http_route_entry", "http_route_handler", "manifest_exported",
        "exported_entry_lifecycle", "intent_deeplink_input", "ipc_deserialization",
        "electron_ipc", "superglobal_input", "rn_native_bridge",
    }
    _SINK_SIGNALS = {
        "command_exec", "command_process", "path_fs_io", "path_file_zip",
        "sql_query", "sql_provider", "deserialization", "deserialization_reflect",
        "code_eval", "unsafe_mem_copy", "file_inclusion",
    }

    for n in nodes:
        sigs = set(n.signals or ())
        code = n.snippet or ""
        lv = n.logic_verdict or {}
        is_entry = bool(sigs & _ENTRY_SIGNALS) or bool(n.context.get("route"))
        is_sink = bool(sigs & _SINK_SIGNALS) or bool(_extract_sink_families(n))
        is_guard_known = (
            bool(n.has_guard_check)
            or lv.get("status") == "SATISFIED"
            or "access_control_gate" in sigs
            or bool(_GUARD_HELPER_NAME_RE.search(n.symbol or n.method_name or ""))
        )
        if is_guard_known:
            guard_helper_ids.add(n.node_id)
        has_g_struct = bool(_GUARD_BODY_STRUCTURE_RE.search(code))
        has_guard_structure[n.node_id] = has_g_struct

        p_src[n.node_id] = 0.88 if is_entry else 0.10
        p_snk[n.node_id] = 0.90 if is_sink else 0.08
        if is_sink:
            known_snk.add(n.node_id)
        if is_guard_known and not is_sink:
            p_san[n.node_id] = 0.85
            known_san.add(n.node_id)
        else:
            p_san[n.node_id] = 0.12 if (has_g_struct and not is_sink) else 0.02

    # Damped Loopy BP (Merlin B1/B2/B5 + Seldon soft propagation, 8 iterations)
    damping = 0.5
    max_iters = 8
    for _ in range(max_iters):
        next_src = dict(p_src)
        next_snk = dict(p_snk)
        next_san = dict(p_san)
        max_delta = 0.0

        for nid, n in by_id.items():
            c_in = callers_of.get(nid, set())
            c_out = callees_of.get(nid, set())

            # Factor 1 (Sink wrapper propagation - Merlin B5):
            # If a function calls a high-prob sink and does NOT perform strong guard checks,
            # it acts as a sink wrapper (unless it's a leaf).
            if c_out and nid not in known_snk:
                max_callee_snk = max(p_snk[cid] for cid in c_out)
                # Attenuate if this node itself is a likely sanitizer
                snk_msg = 0.72 * max_callee_snk * (1.0 - 0.65 * p_san[nid])
                target_snk = max(p_snk[nid], min(0.86, snk_msg))
                updated_snk = damping * target_snk + (1.0 - damping) * p_snk[nid]
                max_delta = max(max_delta, abs(updated_snk - p_snk[nid]))
                next_snk[nid] = updated_snk

            # Factor 2 (Source reachability propagation):
            if c_in:
                max_caller_src = max(p_src[pid] for pid in c_in)
                target_src = max(p_src[nid], min(0.82, 0.78 * max_caller_src))
                updated_src = damping * target_src + (1.0 - damping) * p_src[nid]
                max_delta = max(max_delta, abs(updated_src - p_src[nid]))
                next_src[nid] = updated_src

            # Factor 3 (Merlin B1 + B2 Sanitizer inference):
            # A helper node `nid` (not a sink itself, with real guard structure in body)
            # that is invoked by >= 2 distinct callers which ALSO invoke sinks (or sit on
            # source->sink paths) accumulates sanitizer belief, penalized if another callee
            # of the same callers already has higher sanitizer belief (B2 parsimony).
            if nid not in known_snk and has_guard_structure[nid] and len(c_in) >= 2:
                supporting_callers = 0
                competing_san_max = 0.0
                for pid in c_in:
                    # Caller is exposed/source-like AND also reaches a sink
                    caller_reaches_sink = any(
                        p_snk[sib] >= 0.65 for sib in callees_of.get(pid, set()) if sib != nid
                    )
                    if p_src[pid] >= 0.45 and caller_reaches_sink:
                        supporting_callers += 1
                        for sib in callees_of.get(pid, set()):
                            if sib != nid and sib not in known_snk:
                                competing_san_max = max(competing_san_max, p_san[sib])
                if supporting_callers >= 2:
                    # Log-odds boost scaled by number of independent supporting callers,
                    # dampened by B2 parsimony if a competing sibling helper is already the sanitizer.
                    raw_san = 1.0 - math.exp(-0.55 * supporting_callers)
                    b2_penalty = 0.70 if competing_san_max >= 0.78 else 1.0
                    target_san = min(0.92, max(p_san[nid], raw_san * b2_penalty))
                    updated_san = damping * target_san + (1.0 - damping) * p_san[nid]
                    max_delta = max(max_delta, abs(updated_san - p_san[nid]))
                    next_san[nid] = updated_san

        p_src, p_snk, p_san = next_src, next_snk, next_san
        if max_delta < 1e-3:
            break

    inferred_sanitizers: dict[str, float] = {}
    inferred_sink_wrappers: dict[str, float] = {}
    for nid in by_id:
        if nid not in known_san and nid not in known_snk and p_san[nid] >= 0.62:
            inferred_sanitizers[nid] = round(p_san[nid], 4)
        elif nid not in known_snk and nid not in guard_helper_ids and p_snk[nid] >= 0.62 and nid not in inferred_sanitizers:
            inferred_sink_wrappers[nid] = round(p_snk[nid], 4)

    bp_meta = {
        "iterations": max_iters,
        "inferred_sanitizers": len(inferred_sanitizers),
        "inferred_sink_wrappers": len(inferred_sink_wrappers),
        "sanitizer_symbols": [by_id[k].symbol for k in list(inferred_sanitizers.keys())[:10]],
        "sink_wrapper_symbols": [by_id[k].symbol for k in list(inferred_sink_wrappers.keys())[:10]],
    }
    return inferred_sanitizers, inferred_sink_wrappers, bp_meta


# ---------------------------------------------------------------------------
# 3. Stage B: Chucky-Style Structural Neighborhood Missing-Check Anomaly
# ---------------------------------------------------------------------------

def _run_chucky_missing_check_anomaly(
    nodes: list[SurfaceNode],
    llr_by_node: dict[str, dict[str, float]],
) -> dict[str, Any]:
    """Identify functions missing a security check enforced by >=70% of their
    structural neighbors (same sink family + H=1 WL Jaccard similarity >= 0.35).
    """
    # Index nodes by sink family
    by_family: dict[str, list[SurfaceNode]] = defaultdict(list)
    wl_cache: dict[str, set[str]] = {}
    cond_cache: dict[str, set[str]] = {}

    for n in nodes:
        if n.method_name in {"<top-level>", "<module>", "<anon>"}:
            continue
        fams = _extract_sink_families(n)
        if not fams:
            continue
        wl_cache[n.node_id] = _extract_wl1_structural_set(n)
        cond_cache[n.node_id] = _extract_normalized_conditions(n)
        for fam in fams:
            by_family[fam].append(n)

    anomalies: list[dict[str, Any]] = []
    seen_nodes: set[str] = set()

    for fam, fam_nodes in by_family.items():
        if len(fam_nodes) < 3:
            continue

        for target in fam_nodes:
            if target.node_id in seen_nodes:
                continue
            lv = target.logic_verdict or {}
            # Respect formally proved SATISFIED nodes (never override formal proof)
            if lv.get("status") == "SATISFIED" or lv.get("k4_status") == "SATISFIED":
                continue

            # Select structural neighbors in the same sink family with H=1 WL Jaccard >= 0.35
            t_wl = wl_cache[target.node_id]
            neighbors = [
                other for other in fam_nodes
                if other.node_id != target.node_id
                and _jaccard(t_wl, wl_cache[other.node_id]) >= 0.35
            ]
            if len(neighbors) < 2:
                continue

            # Compute Chucky normality centroid mu over neighbor normalized conditions
            pred_counts: Counter[str] = Counter()
            for nb in neighbors:
                for p in cond_cache[nb.node_id]:
                    pred_counts[p] += 1

            n_nb = len(neighbors)
            t_preds = cond_cache[target.node_id]
            missing: list[tuple[str, float, int]] = []
            for pred, cnt in pred_counts.items():
                if pred == "cond:generic_cmp":
                    continue
                mu_j = cnt / n_nb
                # Chucky distance d_j = mu_j - phi_j(target); since phi_j == 0 when missing, d_j = mu_j
                if mu_j >= 0.70 and cnt >= 2 and pred not in t_preds:
                    missing.append((pred, mu_j, cnt))

            if not missing:
                continue

            # Sort by highest normality distance d_j
            missing.sort(key=lambda item: (-item[1], item[0]))
            top_pred, top_d, top_cnt = missing[0]
            missing_labels = [m[0] for m in missing[:3]]

            # Bounded LLR boost (anti-P8 base rate fallacy: informative signal, never runaway)
            llr_boost = round(min(0.75, 0.35 + 0.40 * top_d), 4)
            llr_by_node.setdefault(target.node_id, {})["chucky_missing_check"] = llr_boost
            target.context["chucky_missing_check"] = {
                "sink_family": fam,
                "neighbor_count": n_nb,
                "missing_checks": missing_labels,
                "max_distance": round(top_d, 3),
                "support": f"{top_cnt}/{n_nb}",
                "detail": f"missing check `{top_pred}` ({top_cnt}/{n_nb} {fam} neighbors enforce it, d={top_d:.2f})",
            }
            seen_nodes.add(target.node_id)
            anomalies.append({
                "node_id": target.node_id,
                "symbol": target.symbol,
                "file_path": target.file_path,
                "sink_family": fam,
                "missing_checks": missing_labels,
                "support": f"{top_cnt}/{n_nb}",
                "max_distance": round(top_d, 3),
            })

    return {
        "families_analyzed": sum(1 for v in by_family.values() if len(v) >= 3),
        "anomalies_found": len(anomalies),
        "findings": anomalies[:20],
    }


# ---------------------------------------------------------------------------
# 4. Public Entrypoint
# ---------------------------------------------------------------------------

def run_merlin_chucky_inference(
    nodes: list[SurfaceNode],
    directed_edges: list[tuple[str, str]],
    llr_by_node: dict[str, dict[str, float]],
) -> dict[str, Any]:
    """Run Merlin/Seldon Belief Propagation + Chucky Missing-Check Anomaly Detection.

    Enriches `nodes` and `llr_by_node` in-place with explainable, bounded evidence.
    """
    by_id: dict[str, SurfaceNode] = {n.node_id: n for n in nodes}
    callees_of: dict[str, set[str]] = defaultdict(set)
    for src, dst in directed_edges:
        if src in by_id and dst in by_id and src != dst:
            callees_of[src].add(dst)

    inferred_sanitizers, inferred_sink_wrappers, bp_meta = _run_merlin_belief_propagation(
        nodes, directed_edges
    )

    # Apply Merlin BP discoveries as calibrated, explainable LLR adjustments
    attenuated_by_inferred_san = 0
    boosted_sink_wrappers = 0
    for n in nodes:
        nid = n.node_id
        lv = n.logic_verdict or {}
        k4 = lv.get("k4_status") or lv.get("status")

        # 1. If node calls a Merlin-inferred custom sanitizer, emit bounded soft attenuation
        #    ONLY for UNPROVEN/LATENT nodes (never override formal MANIFEST_VIOLATED proofs!)
        called_inferred_sans = [
            (cid, inferred_sanitizers[cid])
            for cid in callees_of.get(nid, set())
            if cid in inferred_sanitizers
        ]
        if called_inferred_sans and k4 not in {"MANIFEST_VIOLATED", "VIOLATED", "SATISFIED"}:
            best_cid, best_prob = max(called_inferred_sans, key=lambda x: x[1])
            soft_atten = round(-min(0.55, 0.50 * best_prob), 4)
            llr_by_node.setdefault(nid, {})["merlin_inferred_sanitizer"] = soft_atten
            n.context["merlin_inferred_sanitizer"] = {
                "helper_symbol": by_id[best_cid].symbol,
                "posterior_prob": best_prob,
                "llr_adjustment": soft_atten,
            }
            attenuated_by_inferred_san += 1

        # 2. If node is inferred as a custom sink wrapper, attach mild upstream risk LLR
        if nid in inferred_sink_wrappers and k4 != "SATISFIED":
            w_prob = inferred_sink_wrappers[nid]
            w_boost = round(min(0.45, 0.45 * w_prob), 4)
            llr_by_node.setdefault(nid, {})["merlin_sink_wrapper"] = w_boost
            n.context["merlin_sink_wrapper"] = {
                "posterior_prob": w_prob,
                "llr_adjustment": w_boost,
            }
            boosted_sink_wrappers += 1

    # Stage B: Chucky missing-check anomaly detection
    chucky_meta = _run_chucky_missing_check_anomaly(nodes, llr_by_node)

    bp_meta["nodes_attenuated_by_inferred_sanitizer"] = attenuated_by_inferred_san
    bp_meta["nodes_boosted_as_sink_wrapper"] = boosted_sink_wrappers
    return {
        "merlin_belief_propagation": bp_meta,
        "chucky_missing_check": chucky_meta,
    }
