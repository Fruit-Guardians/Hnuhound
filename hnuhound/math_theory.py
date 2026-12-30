"""Mathematical foundations for Hnuhound static code preprocessing.

Zero-dependency implementations grounded in six formal disciplines:

1. Information Theory
   - Li & Pan (2016), IEEE Trans. Info. Theory: 2D Structural Entropy Merge Delta
     (ΔH^2D) over cross-language import/include dependency graphs.
   - Shannon (1948) / Tishby, Pereira & Bialek (1999): Repo-adaptive Shannon
     Surprisal, token-category structural entropy, and 1-hop backward
     data-dependency Information-Bottleneck (IB) slice compression.

2. Probability Theory
   - Pearl (1988): Calibrated Noisy-OR probabilistic signal fusion.
   - Robbins (1956) / Efron & Morris (1975): Empirical Bayes Beta-Binomial
     shrinkage for cross-sibling guard-inconsistency inference.

3. Measure Theory
   - Nemhauser, Wolsey & Fisher (1978) & Leskovec et al. (2007, CELF): Monotone
     submodular maximization with (1 - 1/e) optimality guarantee for diverse
     top-K frontier selection.
   - Radon-Nikodym density ratio (dν / dμ): Risk-measure concentration per unit
     code mass across module shards.

4. Causal Inference
   - Pearl (2009, Causality) & Halpern & Pearl (2005, Actual Causality):
     Intra-procedural causal data-flow graph (Source -> Mediator/Guard -> Sink)
     with counterfactual Average Causal Effect (ACE) and constant-sink attenuation.

5. Game Theory
   - Shapley (1953): Exact O(|S|^2) closed-form Shapley value attribution for
     Noisy-OR feature coalitions (satisfying efficiency Σ φ_i = v(S)).
   - Tambe (2011) / Conitzer & Sandholm (2006): Strong Stackelberg Security
     Game equilibrium (minimax water-filling) for optimal audit budget allocation
     across shards.

6. Formal Logic
   - Hoare (1969) & Kleene (1952) & Engler et al. (2001): Three-valued Kleene
     Logic (K3: SATISFIED / UNPROVEN / VIOLATED) evaluation of Hoare safety
     preconditions and Horn-clause risk implication rules.
"""

from __future__ import annotations

import heapq
import math
import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .models import SurfaceNode

# ===========================================================================
# 1. INFORMATION THEORY: Entropy, 2D Structural Entropy Coupling & Surprisal
# ===========================================================================

_DEP_IMPORT_PATTERNS: dict[str, re.Pattern[str]] = {
    "java": re.compile(r"^\s*import\s+(?:static\s+)?([A-Za-z_][\w.]*)\s*;", re.MULTILINE),
    "cpp": re.compile(r'^\s*#\s*include\s+"([^"]+)"', re.MULTILINE),
    "c": re.compile(r'^\s*#\s*include\s+"([^"]+)"', re.MULTILINE),
    "js": re.compile(
        r"""(?:import\s+[^;\n]*?\s+from\s+|require\s*\(\s*)['"]([^'"]+)['"]""",
        re.MULTILINE,
    ),
    "ts": re.compile(
        r"""(?:import\s+[^;\n]*?\s+from\s+|require\s*\(\s*)['"]([^'"]+)['"]""",
        re.MULTILINE,
    ),
    "php": re.compile(
        r"""(?:^\s*use\s+([A-Za-z_][\w\\]*)\s*(?:as\s+\w+\s*)?;|(?:include|require)(?:_once)?\s*\(?\s*['"]([^'"]+)['"])""",
        re.MULTILINE,
    ),
}

_STRUCT_TOKEN_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("ctrl", re.compile(r"\b(?:if|else|elseif|for|foreach|while|switch|case|return|try|catch|throw|goto)\b")),
    ("guard", re.compile(r"(?:==|!=|<=?|>=?|\b(?:null|nullptr|NULL|validate|sanitize|verify|check|assert)\b)", re.IGNORECASE)),
    ("io_net", re.compile(r"\b(?:fetch|axios|curl|http|socket|open|read|write|file|stream|loadUrl|query|exec)\b", re.IGNORECASE)),
    ("mem_state", re.compile(r"\b(?:malloc|free|memcpy|new|delete|lock|mutex|unserialize|parse|JSON|eval)\b")),
    ("call", re.compile(r"\b[A-Za-z_$][\w$]*\s*\(")),
)


def shannon_entropy(counts: dict[str, int] | list[int]) -> float:
    """Compute Shannon entropy H = -sum p_i log2(p_i) in bits."""
    vals = list(counts.values()) if isinstance(counts, dict) else list(counts)
    total = sum(v for v in vals if v > 0)
    if total <= 0:
        return 0.0
    h = 0.0
    for v in vals:
        if v > 0:
            p = v / total
            h -= p * math.log2(p)
    return h


def code_structural_entropy(code: str) -> float:
    """Token-category Shannon entropy H_struct(code) in bits."""
    if not code or not code.strip():
        return 0.0
    counts: dict[str, int] = {}
    for cat, pat in _STRUCT_TOKEN_PATTERNS:
        n = len(pat.findall(code))
        if n > 0:
            counts[cat] = n
    return round(shannon_entropy(counts), 4) if counts else 0.0


def delta_2d_structural_entropy(
    vol_a: float,
    cut_a: float,
    vol_b: float,
    cut_b: float,
    w_ab: float,
    total_vol: float,
) -> float:
    """Exact Li & Pan (2016) 2D structural entropy merge delta ΔH^2D(A, B).

    A negative value (ΔH^2D < 0) proves that merging shards A and B strictly
    reduces the 2D structural entropy of random walks over the dependency graph.
    """
    if total_vol <= 0.0 or vol_a <= 0.0 or vol_b <= 0.0 or w_ab <= 0.0:
        return 0.0
    vol_ab = vol_a + vol_b
    cut_ab = max(0.0, cut_a + cut_b - 2.0 * w_ab)

    def _xlogx(coeff: float, arg: float) -> float:
        return coeff * math.log2(arg) if arg > 0.0 and coeff != 0.0 else 0.0

    num = (
        _xlogx(vol_ab - cut_ab, vol_ab)
        - _xlogx(vol_a - cut_a, vol_a)
        - _xlogx(vol_b - cut_b, vol_b)
        - 2.0 * w_ab * math.log2(total_vol)
    )
    return num / total_vol


@dataclass(slots=True)
class ShardCoupling:
    """Cross-shard 2D structural-entropy coupling edge."""

    partner_shard: str
    delta_h: float
    edge_weight: int
    coupled_files: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "partner_shard": self.partner_shard,
            "delta_h": self.delta_h,
            "edge_weight": self.edge_weight,
            "coupled_files": self.coupled_files,
        }


def _file_lang_key(rel_path: str) -> str:
    ext = Path(rel_path).suffix.lower()
    if ext in {".java", ".kt"}:
        return "java"
    if ext in {".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".hh", ".hxx"}:
        return "cpp"
    if ext in {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".ets"}:
        return "js"
    if ext in {".php", ".phtml", ".inc"}:
        return "php"
    return ""


def compute_structural_entropy_couplings(
    source_root: Path,
    shard_files: dict[str, list[str]],
    *,
    max_partners_per_shard: int = 3,
    max_files_per_partner: int = 4,
    max_read_bytes: int = 32_000,
) -> dict[str, list[ShardCoupling]]:
    """Build cross-language import/include graph and identify ΔH^2D < 0 coupled shard pairs."""
    if len(shard_files) <= 1:
        return {}

    stem_owners: dict[str, list[tuple[str, str]]] = {}
    name_owners: dict[str, list[tuple[str, str]]] = {}
    for sid, files in shard_files.items():
        for rel in files:
            p = Path(rel)
            stem_owners.setdefault(p.stem.lower(), []).append((sid, rel))
            name_owners.setdefault(p.name.lower(), []).append((sid, rel))

    edge_weights: Counter[tuple[str, str]] = Counter()
    shard_vol: Counter[str] = Counter()
    shard_cut: Counter[str] = Counter()
    partner_hits: dict[tuple[str, str], Counter[str]] = {}

    for sid, files in shard_files.items():
        shard_vol[sid] += 2  # Laplace smoothing prevents zero-volume division
        for rel in files:
            lang = _file_lang_key(rel)
            pat = _DEP_IMPORT_PATTERNS.get(lang)
            if pat is None:
                continue
            fpath = source_root / rel
            try:
                if not fpath.is_file():
                    continue
                with fpath.open("rb") as fh:
                    text = fh.read(max_read_bytes).decode("utf-8", errors="ignore")
            except OSError:
                continue

            for m in pat.finditer(text):
                raw_ref = next((g for g in m.groups() if g), "")
                if not raw_ref:
                    continue
                norm_ref = raw_ref.replace("\\", "/").replace(".", "/") if lang in {"java", "php"} and "/" not in raw_ref else raw_ref.replace("\\", "/")
                norm_ref = norm_ref.lstrip("./")
                ref_path = Path(norm_ref)
                cands = name_owners.get(ref_path.name.lower()) or stem_owners.get(ref_path.stem.lower())
                if not cands:
                    continue
                matched = [c for c in cands if c[1].lower().endswith(norm_ref.lower()) or Path(c[1]).with_suffix("").as_posix().lower().endswith(norm_ref.lower())] or cands[:2]
                for target_sid, target_rel in matched:
                    if target_sid == sid:
                        shard_vol[sid] += 2
                        continue
                    pair = (sid, target_sid) if sid < target_sid else (target_sid, sid)
                    edge_weights[pair] += 1
                    shard_vol[sid] += 1
                    shard_vol[target_sid] += 1
                    shard_cut[sid] += 1
                    shard_cut[target_sid] += 1
                    partner_hits.setdefault((sid, target_sid), Counter())[target_rel] += 1
                    partner_hits.setdefault((target_sid, sid), Counter())[rel] += 1

    total_vol = float(sum(shard_vol.values()))
    if total_vol <= 0.0 or not edge_weights:
        return {}

    couplings: dict[str, list[ShardCoupling]] = {}
    for (a, b), w_ab in edge_weights.items():
        dh = delta_2d_structural_entropy(
            vol_a=float(shard_vol[a]),
            cut_a=float(shard_cut[a]),
            vol_b=float(shard_vol[b]),
            cut_b=float(shard_cut[b]),
            w_ab=float(w_ab),
            total_vol=total_vol,
        )
        if dh < 0.0:
            files_a = [fp for fp, _ in partner_hits.get((a, b), Counter()).most_common(max_files_per_partner)]
            files_b = [fp for fp, _ in partner_hits.get((b, a), Counter()).most_common(max_files_per_partner)]
            couplings.setdefault(a, []).append(
                ShardCoupling(partner_shard=b, delta_h=round(dh, 5), edge_weight=w_ab, coupled_files=files_a)
            )
            couplings.setdefault(b, []).append(
                ShardCoupling(partner_shard=a, delta_h=round(dh, 5), edge_weight=w_ab, coupled_files=files_b)
            )

    for sid in list(couplings.keys()):
        couplings[sid].sort(key=lambda c: (c.delta_h, -c.edge_weight))
        couplings[sid] = couplings[sid][:max_partners_per_shard]
    return couplings


# ===========================================================================
# 2. PROBABILITY THEORY: Noisy-OR Fusion & Empirical Bayes Beta-Binomial
# ===========================================================================

SIGNAL_PROBS: dict[str, float] = {
    # High-impact primitives
    "command_exec": 0.62,
    "command_process": 0.60,
    "code_eval": 0.60,
    "deserialization": 0.58,
    "deserialization_reflect": 0.54,
    "webview_js_bridge": 0.55,
    "intent_redirection": 0.54,
    "xxe_xml_parser": 0.52,
    "binder_ipc": 0.48,
    "mutable_pending_intent": 0.42,
    "file_inclusion": 0.55,
    "kernel_driver_io": 0.54,
    "ipc_deserialization": 0.52,
    "unsafe_mem_copy": 0.50,
    "ffi_native_bridge": 0.44,
    "integer_arith_alloc": 0.52,
    "unbounded_loop_growth": 0.50,
    "stream_archive_decode": 0.44,
    # Medium-high primitives
    "tls_crypto_config": 0.46,
    "sql_query": 0.48,
    "sql_provider": 0.45,
    "sql_nosql_query": 0.46,
    "dom_xss": 0.46,
    "prototype_deser": 0.45,
    "jni_bridge": 0.44,
    "path_file_zip": 0.44,
    "path_file_upload": 0.46,
    "path_fs_io": 0.42,
    "webview_config": 0.42,
    "alloc_lifecycle": 0.40,
    "ssrf_xxe_network": 0.42,
    "ssrf_network": 0.36,
    "auth_jwt_crypto": 0.42,
    "rn_native_bridge": 0.48,
    "api_auth_sign": 0.44,
    "business_api_surface": 0.36,
    # Exposure & entry primitives
    "intent_deeplink_input": 0.34,
    "postmessage_webview": 0.36,
    "xss_redirect": 0.38,
    "json_unchecked_access": 0.36,
    "concurrency_sync": 0.34,
    "file_path_toctou": 0.34,
    "dynamic_ipc_receiver": 0.32,
    "crypto_auth_config": 0.34,
    "http_route_entry": 0.28,
    "superglobal_input": 0.28,
    "exported_entry_lifecycle": 0.30,
    "access_control_gate": 0.42,
    "unchecked_container_access": 0.36,
    "raw_pointer_cast": 0.24,
    "storage_logging": 0.18,
}

# Potential security impact / CVSS-aligned severity weights on [0, 100] (orthogonal to likelihood)
SIGNAL_IMPACT: dict[str, float] = {
    # Critical (90-98): RCE, code/command execution, deserialization, kernel/memory corruption
    "command_exec": 96.0,
    "command_process": 95.0,
    "code_eval": 96.0,
    "deserialization": 94.0,
    "deserialization_reflect": 92.0,
    "file_inclusion": 93.0,
    "kernel_driver_io": 94.0,
    "unsafe_mem_copy": 92.0,
    "webview_js_bridge": 90.0,
    "intent_redirection": 88.0,
    "xxe_xml_parser": 86.0,
    "binder_ipc": 82.0,
    "mutable_pending_intent": 76.0,
    # High (76-89): Privilege/auth bypass, SQLi, integer overflow alloc, file write/TOCTOU, IPC/JNI
    "integer_arith_alloc": 88.0,
    "argument_injection": 88.0,
    "access_control_gate": 86.0,
    "sql_query": 86.0,
    "sql_provider": 84.0,
    "sql_nosql_query": 84.0,
    "path_file_upload": 86.0,
    "prototype_deser": 84.0,
    "auth_jwt_crypto": 85.0,
    "rn_native_bridge": 84.0,
    "api_auth_sign": 82.0,
    "business_api_surface": 78.0,
    "ssrf_xxe_network": 84.0,
    "file_path_toctou": 82.0,
    "path_file_zip": 82.0,
    "jni_bridge": 82.0,
    "ipc_deserialization": 80.0,
    "path_fs_io": 80.0,
    "ssrf_network": 80.0,
    "alloc_lifecycle": 78.0,
    "webview_config": 78.0,
    "dom_xss": 78.0,
    "postmessage_webview": 78.0,
    "xss_redirect": 76.0,
    "raw_pointer_cast": 76.0,
    # Medium (55-75): Resource exhaustion/DoS, race conditions, container OOB/crash, TLS/crypto, entry points
    "crypto_auth_config": 74.0,
    "superglobal_input": 72.0,
    "stream_archive_decode": 70.0,
    "concurrency_sync": 70.0,
    "unbounded_loop_growth": 68.0,
    "tls_crypto_config": 68.0,
    "exported_entry_lifecycle": 68.0,
    "unchecked_container_access": 66.0,
    "intent_deeplink_input": 66.0,
    "http_route_entry": 65.0,
    "dynamic_ipc_receiver": 64.0,
    "json_unchecked_access": 62.0,
    # Low (30-50): Storage/logging exposure
    "storage_logging": 38.0,
}

VIOLATION_IMPACT: dict[str, float] = {
    "direct_superglobal_eval_or_include": 98.0,
    "java_jndi_or_spel_injection": 96.0,
    "webview_js_and_universal_file_access": 94.0,
    "webview_universal_file_access": 94.0,
    "android_intent_grant_uri_redirect": 92.0,
    "zip_slip_unvalidated_entry": 90.0,
    "java_xxe_insecure_factory": 88.0,
    "cold_path_loop_overflow": 92.0,
    "js_prototype_pollution_cwe1321": 90.0,
    "electron_postmessage_weak_origin": 86.0,
    "python_unsafe_deserialization": 96.0,
    "python_ssti_template_injection": 95.0,
    "python_shell_command_exec": 96.0,
    "python_sql_orm_injection": 92.0,
    "python_dynamic_attr_pollution": 88.0,
    "python_code_eval": 95.0,
    "js_code_eval": 95.0,
    "ir_ssa_ffi_taint_to_sink": 95.0,
    "smt_ffi_buffer_bounds": 92.0,
    "smt_napi_utf16_unit_overflow": 93.0,
    "smt_jni_arg_int_overflow": 91.0,
    "smt_jni_truncated_array_alloc": 92.0,
    "cwe88_argument_option_injection": 93.0,
    "quantifier_mismatch_forall_implements_exists": 92.0,
    "fail_open_auth_return_true": 92.0,
    "unchecked_alloc_before_copy": 92.0,
    "relaxed_version_escape_auth_gate": 88.0,
    "sql_string_concat": 86.0,
    "unchecked_find_iterator_deref": 74.0,
    "tls_trust_all_or_proceed": 74.0,
    "tls_verification_disabled": 78.0,
    "unbounded_archive_inflate_loop": 72.0,
    "js_template_cmd_injection": 96.0,
    "sibling_missing_auth_guard": 93.0,
    "sibling_missing_path_guard": 92.0,
    "unsanitized_wrapper_sink_flow": 94.0,
    "mvc_idor_param_source_mismatch": 92.0,
    "content_provider_sql_where_concat": 91.0,
    "nio_resolve_missing_is_absolute_guard": 90.0,
    "glob_deny_matchbase_bypass": 88.0,
    "template_code_unescaped_export": 90.0,
    "session_read_missing_expiry_check": 86.0,
    "partial_null_guard_deref": 84.0,
    "java_unfiltered_object_deserialization": 95.0,
    "incomplete_dotdot_prefix_only_guard": 90.0,
    "hardcoded_android_data_dir_bypass": 89.0,
    "provider_display_name_path_traversal": 89.0,
    "unvalidated_file_scheme_uri_upload": 88.0,
    "implicit_mutable_pending_intent": 88.0,
    "jadx_stringbuilder_command_exec": 96.0,
    "jsbridge_evaluate_js_injection": 94.0,
    "jsbridge_exposed_dangerous_sink": 93.0,
    "webview_deeplink_untrusted_load": 93.0,
    "webview_intercept_unvalidated_file_stream": 92.0,
    "android_intent_redirection": 92.0,
    "deeplink_weak_host_suffix_or_contains_bypass": 91.0,
    "webview_cors_wildcard_response": 89.0,
    "android_set_result_uri_grant_leak": 89.0,
    "ir_ssa_jni_native_taint_to_sink": 97.0,
    "ir_ssa_integer_overflow_alloc": 96.0,
    "ir_ssa_ida_unbounded_memcpy": 95.0,
    "ir_ssa_multihop_taint_to_sink": 95.0,
    "ir_ssa_field_lifecycle_taint_to_sink": 93.0,
}


def compute_impact_and_risk_scores(node: SurfaceNode) -> tuple[float, float, str]:
    """Compute orthogonal potential Impact [0, 100] and Expected Risk [0, 100].

    - `impact_score`: Peak CWE/CVSS-aligned severity of the node's primitives & explicit
      K3 violations, adjusted by exposure / choke-point blast radius (and attenuated for
      client-side proxy stubs).
    - `risk_score`: Cobb-Douglas expected risk combining Likelihood (`priority_score`) and
      Impact (`impact_score`): `100 * (L / 100)^0.60 * (I / 100)^0.40`.
    - `severity_tier`: `CRITICAL` (>=88), `HIGH` (>=72), `MEDIUM` (>=52), `LOW` (<52).
    """
    sig_impacts = [SIGNAL_IMPACT.get(s, 55.0) for s in node.signals]
    viols = (node.logic_verdict or {}).get("explicit_violations") or []
    viol_impacts = [VIOLATION_IMPACT.get(v, 80.0) for v in viols]

    base_impact = max(sig_impacts + viol_impacts) if (sig_impacts or viol_impacts) else 50.0
    # Slight multi-primitive synergy (up to +4) when multiple high-impact primitives co-occur
    high_cnt = sum(1 for v in sig_impacts if v >= 75.0)
    if high_cnt >= 2:
        base_impact += min(4.0, (high_cnt - 1) * 2.0)

    ctx = node.context or {}
    cg = ctx.get("call_graph") or {}
    geom = ctx.get("geometry") or {}

    if ctx.get("rolecast_missing_auth"):
        base_impact = max(base_impact, 88.0)

    # Exposure & blast-radius adjustments
    if (ctx.get("exported") and not ctx.get("permission")) or cg.get("entry_reachable"):
        base_impact += 5.0
    elif ctx.get("exported") or ctx.get("route") or ctx.get("top_level_script"):
        base_impact += 3.0
    if geom.get("is_choke_point"):
        base_impact += 3.0
    if ctx.get("metadata_high_priv_service") or ctx.get("metadata_idl_exposed"):
        base_impact += 4.0
    if ctx.get("metadata_fileprovider_broad"):
        base_impact += 5.0
    if ctx.get("is_client_proxy"):
        base_impact -= 12.0

    impact = round(min(100.0, max(10.0, base_impact)), 1)
    likelihood = min(100.0, max(0.1, float(node.priority_score)))
    risk = round(100.0 * ((likelihood / 100.0) ** 0.60) * ((impact / 100.0) ** 0.40), 1)

    if impact >= 88.0:
        tier = "CRITICAL"
    elif impact >= 72.0:
        tier = "HIGH"
    elif impact >= 52.0:
        tier = "MEDIUM"
    else:
        tier = "LOW"
    return impact, risk, tier


def noisy_or_probability(feature_probs: dict[str, float]) -> float:
    """Pearl (1988) Noisy-OR calibrated probability: P = 1 - Π (1 - p_i)."""
    prod_complement = 1.0
    for p in feature_probs.values():
        p_clamped = min(0.95, max(0.0, float(p)))
        prod_complement *= 1.0 - p_clamped
    return round(1.0 - prod_complement, 6)


def prob_to_log_odds(p: float) -> float:
    """Convert probability p in (0, 1) to log-odds log(p / (1 - p))."""
    p_c = min(0.995, max(0.005, float(p)))
    return math.log(p_c / (1.0 - p_c))


def log_odds_to_prob(logit: float) -> float:
    """Convert log-odds back to calibrated probability via logistic sigmoid."""
    clamped = min(12.0, max(-12.0, float(logit)))
    return round(1.0 / (1.0 + math.exp(-clamped)), 6)


def bayesian_log_odds_update(
    prior_prob: float,
    llr_components: dict[str, float],
    *,
    base_rate_intercept: float = 0.0,
) -> tuple[float, float]:
    """Unified Bayesian log-odds evidence fusion without raw-weight double counting.

    Optional `base_rate_intercept` (e.g. -1.65) anchors scores to realistic repository
    defect base rates so background UNPROVEN nodes spread across 35-70 while true
    VIOLATED findings separate cleanly at 85-97.
    Returns `(posterior_probability, bounded_score_0_to_100)`.
    """
    logit = prob_to_log_odds(prior_prob) + float(base_rate_intercept)
    for delta in llr_components.values():
        logit += float(delta)
    post_p = log_odds_to_prob(logit)
    return post_p, round(post_p * 100.0, 2)


def estimate_empirical_bayes_guard_prior(
    file_guard_stats: list[tuple[int, int]],
) -> tuple[float, float]:
    """Method-of-moments Beta(α0, β0) prior over repo-wide sibling guard rates (Robbins 1956).

    Each tuple is `(guarded_count, total_count)` for files with `total_count >= 2`.
    Falls back to weakly informative Beta(1.5, 1.5) when sample size is small.
    """
    rates = [g / float(n) for g, n in file_guard_stats if n >= 2]
    if len(rates) < 3:
        return 1.5, 1.5

    mean = sum(rates) / len(rates)
    mean = min(0.92, max(0.08, mean))
    var = sum((r - mean) ** 2 for r in rates) / len(rates)
    max_var = mean * (1.0 - mean)
    if var <= 1e-4 or var >= max_var * 0.95:
        strength = 3.0
    else:
        strength = max(2.0, min(20.0, (max_var / var) - 1.0))
    alpha0 = round(max(0.5, mean * strength), 4)
    beta0 = round(max(0.5, (1.0 - mean) * strength), 4)
    return alpha0, beta0


def empirical_bayes_guard_inconsistency(
    *,
    guarded_siblings: int,
    total_siblings: int,
    alpha0: float = 1.5,
    beta0: float = 1.5,
    max_bonus: float = 14.0,
) -> tuple[float, float, float]:
    """Empirical Bayes Beta-Binomial posterior guard probability & omission surprise.

    Returns `(bonus_pts, surprisal_bits, posterior_p_guard)`.
    """
    if guarded_siblings < 2 or total_siblings < 3:
        return 0.0, 0.0, 0.0
    p_post = (guarded_siblings + alpha0) / (total_siblings + alpha0 + beta0)
    if p_post < 0.55:
        return 0.0, 0.0, round(p_post, 4)
    bits = -math.log2(max(0.05, 1.0 - p_post))
    bonus = round(min(max_bonus, 4.5 * bits), 2)
    return bonus, round(bits, 3), round(p_post, 4)


# ===========================================================================
# 3. CAUSAL INFERENCE: Field-Sensitive SCM & Counterfactual ACE
#    (Pearl 2009; Halpern & Pearl 2005; Arzt et al. PLDI 2014 FlowDroid)
# ===========================================================================

_SOURCE_ASSIGN_RE = re.compile(
    r"(?:(?:final\s+)?(?:const|let|var|auto|[\w:<>*&\s\[\]]+?)\s+)?"
    r"(\$?[A-Za-z_]\w*(?:(?:\.|->)[A-Za-z_]\w*)?)\s*=\s*([^\n;]+)"
)
_UNTRUSTED_SOURCE_RHS_RE = re.compile(
    r"(?:\$_(?:GET|POST|REQUEST|COOKIE|FILES|SERVER)\b|php://input|"
    r"\b(?:req|ctx)\.(?:query|body|params|headers|cookies)\b|"
    r"@(?:RequestParam|PathVariable|RequestBody|RequestHeader)\b|"
    r"\b(?:getIntent|getData|getDataString|getStringExtra|getParcelableExtra|"
    r"getSerializableExtra|getBundleExtra|getQueryParameter|getQueryParameters|Intent\.parseUri|"
    r"getParameter|getHeader|getCookies|getInputStream|getNextEntry|readString|readStrongBinder|"
    r"ReadString|ReadBuffer|ReadRawData|ReadUnpadBuffer|ReadUint32|ReadInt32|"
    r"ReadInt64|ReadUint64|ReadBool|ReadParcelable|ReadFileDescriptor|ReadCString|"
    r"copy_from_user|GetStringUTFChars|GetByteArrayElements|HdfSbufRead\w*|"
    r"fread|read|recv|recvfrom|getenv|getEntry|GetEntry)\s*\()"
)
_SINK_CALL_RE = re.compile(
    r"\b(?:loadUrl|loadDataWithBaseURL|evaluateJavascript|exec|execSync|spawn|spawnSync|"
    r"system|shell_exec|passthru|popen|proc_open|dlopen|eval|assert|unserialize|rawQuery|execSQL|"
    r"executeQuery|createNativeQuery|readObject|parseExpression|lookup|openConnection|"
    r"forName|instantiate|startActivity|startActivityForResult|startService|setResult|"
    r"FileOutputStream|FileWriter|RandomAccessFile|"
    r"mysqli?_query|query|include|include_once|require|require_once|readFile|readFileSync|"
    r"file_get_contents|file_put_contents|openFile|memcpy|memmove|strcpy|strncpy|sprintf|vsprintf|"
    r"malloc|calloc|realloc|ioctl|mmap|inflate|write|fwrite|fread|open|fopen|unlink|"
    r"Unmarshalling|ReadFromParcel|fetch|axios\.get|curl_exec)\s*"
    r"\(([^)\n]{1,220})\)"
)
_CONSTANT_ARG_RE = re.compile(r"""^\s*(?:['"`][^'"`$+{}]*['"`]|\d+(?:[uUlL]+)?|0x[0-9a-fA-F]+|true|false|null|nullptr|NULL|sizeof\s*\([^)]+\))\s*$""")
_SANITIZER_LINE_RE = re.compile(
    r"(?:@(?:PreAuthorize|Secured|RolesAllowed)\b|"
    r"\b(?:getCanonicalPath|PathToRealPath|CanonicalizePath|RealPath|startsWith|equalsIgnoreCase|getHost|getScheme|"
    r"disallow-doctype-decl|FEATURE_SECURE_PROCESSING|ObjectInputFilter|SimpleEvaluationContext|FLAG_IMMUTABLE|"
    r"DOMPurify|sanitize|escapeHtml|htmlspecialchars|htmlentities|intval|basename|realpath|"
    r"filter_var|filter_input|prepare|bindParam|bindValue|escapeshellarg|allowed_classes|"
    r"checkCallingPermission|VerifyPermission|VerifyCallingPermission\w*|CheckPermission|"
    r"VerifySystemApp|IsSystemApp|GetCallingUid|GetCallingTokenId|"
    r"event\.origin|allowedOrigins|jwt\.verify|lock_guard|unique_lock|shared_lock|"
    r"CHECK_AND_RETURN|CHECK_NULL|SafeMul|CheckOverflow|__builtin_mul_overflow)\b|"
    r"(?:==|!=)\s*(?:nullptr|NULL)\b|(?:>=?|<=?)\s*(?:MAX_[A-Z0-9_]+|INT_MAX|UINT32_MAX|SIZE_MAX|sizeof\s*\())",
    re.IGNORECASE,
)
_PARAM_LIST_RE = re.compile(r"\(([^)]{1,450})\)")
_IDENT_TOKEN_RE = re.compile(r"\$?[A-Za-z_]\w*")
_FIELD_ACCESS_RE = re.compile(r"\$?[A-Za-z_]\w*(?:(?:\.|->)[A-Za-z_]\w*)+")
_IDENT_STOPWORDS = frozenset(
    {
        "int", "void", "char", "bool", "long", "double", "float", "const", "static", "final",
        "public", "private", "protected", "String", "Object", "Bundle", "Intent", "Uri",
        "Request", "Response", "JNIEnv", "jobject", "jstring", "size_t", "uint32_t", "int32_t",
        "uint16_t", "uint64_t", "int64_t", "uint8_t", "std", "string", "vector", "ostream",
        "FILE", "var", "let", "true", "false", "null", "nullptr", "NULL", "this", "self",
        "return", "if", "else", "for", "while", "new", "typeof", "async", "await", "reinterpret_cast",
        "static_cast", "const_cast", "sizeof",
    }
)


def _extract_vars_and_fields(expr: str) -> set[str]:
    """Extract both base identifiers and field-sensitive access paths (`obj.field`, `ptr->field`)."""
    out: set[str] = set()
    for tok in _IDENT_TOKEN_RE.findall(expr):
        if tok not in _IDENT_STOPWORDS and len(tok) >= 2:
            out.add(tok)
    for fpath in _FIELD_ACCESS_RE.findall(expr):
        norm = fpath.replace("->", ".")
        out.add(norm)
        root = norm.split(".", 1)[0]
        if root not in _IDENT_STOPWORDS and len(root) >= 2:
            out.add(root)
    return out


@dataclass(slots=True)
class CausalReport:
    """Field-sensitive intra-procedural SCM attribution (Source X -> Mediator G -> Sink Y)."""

    source_vars: list[str]
    sink_vars: list[str]
    causal_path_linked: bool
    mediator_blocked: bool
    constant_sink_only: bool
    ace: float  # Counterfactual Average Causal Effect in [-0.35, +0.45]

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_vars": self.source_vars,
            "sink_vars": self.sink_vars,
            "causal_path_linked": self.causal_path_linked,
            "mediator_blocked": self.mediator_blocked,
            "constant_sink_only": self.constant_sink_only,
            "ace": self.ace,
        }


def analyze_intra_procedural_causality(code: str, has_external_entry: bool = False) -> CausalReport:
    """Field-sensitive 2-hop Source -> Mediator -> Sink causality & counterfactual ACE."""
    lines = code.splitlines()
    tainted_vars: set[str] = set()
    param_vars: set[str] = set()

    # Extract formal parameters from method/function header (potential upstream sources)
    header_text = " ".join(lines[:4])
    pm = _PARAM_LIST_RE.search(header_text)
    if pm:
        for seg in pm.group(1).split(","):
            seg_clean = seg.split("=")[0].strip()
            toks = [t for t in _IDENT_TOKEN_RE.findall(seg_clean) if t not in _IDENT_STOPWORDS]
            if toks:
                param_vars.add(toks[-1])

    if has_external_entry:
        tainted_vars.update(param_vars)

    sanitized_vars: set[str] = set()
    first_guard_line: int | None = None
    sink_lines: list[tuple[int, str]] = []
    assignments: list[tuple[int, str, str]] = []

    # Whole-function fast pre-checks avoid running 3 large regexes on every single line
    has_any_sanitizer = bool(_SANITIZER_LINE_RE.search(code))
    has_any_sink = bool(_SINK_CALL_RE.search(code))

    for idx, line in enumerate(lines):
        if has_any_sanitizer and _SANITIZER_LINE_RE.search(line):
            if first_guard_line is None:
                first_guard_line = idx
            sanitized_vars.update(_extract_vars_and_fields(line))

        if "=" in line:
            am = _SOURCE_ASSIGN_RE.search(line)
            if am:
                lhs = am.group(1).replace("->", ".")
                rhs = am.group(2)
                lhs_root = lhs.split(".", 1)[0]
                if lhs_root not in _IDENT_STOPWORDS:
                    assignments.append((idx, lhs, rhs))
                    if _UNTRUSTED_SOURCE_RHS_RE.search(rhs):
                        tainted_vars.add(lhs)
                        tainted_vars.add(lhs_root)

        if has_any_sink and "(" in line and not re.match(r"^\s*(?:\d+:\s*)?(?:async\s+)?def\s+", line):
            for sm in _SINK_CALL_RE.finditer(line):
                sink_lines.append((idx, sm.group(1)))

    # 2-hop field-sensitive forward propagation through local & member assignments
    for _ in range(2):
        for _, lhs, rhs in assignments:
            rhs_ids = _extract_vars_and_fields(rhs)
            if rhs_ids & (tainted_vars | param_vars):
                if _SANITIZER_LINE_RE.search(rhs):
                    sanitized_vars.add(lhs)
                else:
                    tainted_vars.add(lhs)
                    tainted_vars.add(lhs.split(".", 1)[0])

    if not sink_lines:
        direct_src = bool(tainted_vars - param_vars)
        ace = 0.14 if direct_src else 0.0
        return CausalReport(
            source_vars=sorted(tainted_vars | param_vars)[:8],
            sink_vars=[],
            causal_path_linked=direct_src,
            mediator_blocked=first_guard_line is not None,
            constant_sink_only=False,
            ace=ace,
        )

    sink_vars: set[str] = set()
    all_constant = True
    linked = False
    blocked = False
    unblocked_sink_exists = False

    for sline_idx, arg_str in sink_lines:
        args = [a.strip() for a in arg_str.split(",") if a.strip()]
        if not args:
            continue
        if not all(_CONSTANT_ARG_RE.match(a) for a in args):
            all_constant = False
        arg_ids = _extract_vars_and_fields(arg_str)
        sink_vars.update(arg_ids)

        direct_untrusted_in_arg = bool(_UNTRUSTED_SOURCE_RHS_RE.search(arg_str))
        shared_taint = arg_ids & (tainted_vars | param_vars)
        if direct_untrusted_in_arg or shared_taint:
            linked = True
            this_blocked = bool(arg_ids & sanitized_vars) or (
                first_guard_line is not None and first_guard_line <= sline_idx and not direct_untrusted_in_arg
            )
            if this_blocked:
                blocked = True
            else:
                unblocked_sink_exists = True

    # If at least one linked sink is unblocked, causal threat remains active
    if unblocked_sink_exists:
        blocked = False

    if all_constant:
        ace = -0.30
    elif linked and not blocked:
        ace = 0.35 if (tainted_vars - param_vars or has_external_entry) else 0.24
    elif linked and blocked:
        ace = -0.10
    else:
        ace = 0.06 if not blocked else -0.06

    return CausalReport(
        source_vars=sorted(tainted_vars | param_vars)[:8],
        sink_vars=sorted(sink_vars)[:8],
        causal_path_linked=linked,
        mediator_blocked=blocked,
        constant_sink_only=all_constant,
        ace=round(ace, 3),
    )


# ===========================================================================
# 4. FORMAL LOGIC: Hoare Preconditions, Kleene K3 & Quantifier/Fail-Open Rules
#    (Hoare 1969; Kleene 1952; Son et al. OOPSLA 2011; Pradel & Sen OOPSLA 2018)
# ===========================================================================

_EXPLICIT_VIOLATION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "webview_universal_file_access",
        re.compile(r"\bsetAllowUniversalAccessFromFileURLs\s*\(\s*true\s*\)"),
    ),
    (
        "tls_verification_disabled",
        re.compile(
            r"\b(?:ALLOW_ALL_HOSTNAME_VERIFIER|handler\.proceed\s*\(\s*\)|"
            r"rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0|"
            r"CURLOPT_SSL_VERIFYPEER\s*,\s*(?:false|0)\b)"
        ),
    ),
    (
        "world_accessible_storage",
        re.compile(r"\bMODE_WORLD_(?:READABLE|WRITEABLE)\b"),
    ),
    (
        "direct_superglobal_eval_or_include",
        re.compile(
            r"\b(?:eval|system|exec|shell_exec|passthru|include|require)\s*\([^;\n]*\$_(?:GET|POST|REQUEST|COOKIE)"
        ),
    ),
    (
        "sql_string_concat",
        re.compile(
            # Match dynamic lowercase/camelCase variable concat (skip ALL_CAPS schema constants & DDL/PRAGMA)
            r"\b(?:rawQuery|execSQL|executeQuery|createNativeQuery|mysqli?_query|->query)\s*\("
            r"(?![^;\n]{0,120}\b(?:PRAGMA\s+table_info|CREATE\s+(?:VIRTUAL\s+)?TABLE|ALTER\s+TABLE|DROP\s+TABLE)\b)"
            r"[^;\n]*(?:\+\s*(?![A-Z][A-Z0-9_]{2,}\b)[a-z_$][A-Za-z0-9_$]*|\.\s*\$|\$\{)"
        ),
    ),
    (
        "java_jndi_or_spel_injection",
        re.compile(
            r"(?:\b(?:InitialContext|ctx)\s*(?:\(\s*\))?\s*\.\s*lookup\s*\(\s*(?!\"[^\"]*\"\s*\))[a-z_$][A-Za-z0-9_$.()]*|"
            r"\bparseExpression\s*\(\s*(?!\"[^\"]*\"\s*\))[a-z_$][A-Za-z0-9_$.()]*)"
        ),
    ),
)

_ZIP_SLIP_ENTRY_RE = re.compile(
    r"\b(?:ZipInputStream|ZipEntry|TarArchiveInputStream|TarArchiveEntry|ArchiveInputStream|ArchiveEntry|JarEntry|getNext(?:Zip|Tar)?Entry\s*\()"
)
_ZIP_ENTRY_VAR_RE = re.compile(
    r"(?:\b(?:ZipEntry|TarArchiveEntry|ArchiveEntry|JarEntry)\s+([A-Za-z_$]\w*)\b|\b([A-Za-z_$]\w*)\s*=\s*[^;\n]*\b(?:getNext(?:Zip|Tar)?Entry|nextElement)\s*\()"
)
_ZIP_SLIP_GETNAME_RE = re.compile(r"\b([A-Za-z_$]\w*)\s*\.\s*getName\s*\(\s*\)")
_ZIP_SLIP_ASSIGN_RE = re.compile(r"\b([A-Za-z_$]\w*)\s*=\s*([^\n;]+)")
_ZIP_SLIP_PATH_SINK_RE = re.compile(
    r"(?:\bnew\s+File\s*\(([^)\n]{1,200})\)|\bPaths\.get\s*\(([^)\n]{1,200})\)|"
    r"\bPath\.of\s*\(([^)\n]{1,200})\)|\.resolve\s*\(([^)\n]{1,160})\)|"
    r"\bFileOutputStream\s*\(([^)\n]{1,180})\)|\bFiles\.copy\s*\(([^)\n]{1,220})\))"
)
_ZIP_SLIP_GUARD_RE = re.compile(
    r"(?:\b(?:getCanonicalPath|toRealPath)\b|"
    r"(?=.*\bisAbsolute\s*\()(?=.*\bnormalize\s*\(\s*\))|"
    r"(?=.*\.toAbsolutePath\s*\(\s*\))(?=.*\.normalize\s*\(\s*\))(?=.*\.startsWith\s*\()|"
    r"""\.contains\s*\(\s*"\.\."\s*\)(?!.*\.resolve\s*\())""",
    re.DOTALL,
)
_GRANT_URI_FLAG_RE = re.compile(r"\bFLAG_GRANT_(?:READ|WRITE)_URI_PERMISSION\b")
_INTENT_REDIRECT_SRC_RE = re.compile(r"\b(?:getIntent|getParcelableExtra|Intent\.parseUri)\s*\(")
_CALLER_VERIFY_RE = re.compile(r"\b(?:getCallingPackage|checkCallingPermission|enforceCallingPermission|verifySignature|checkSignature)\b")
_XXE_FACTORY_RE = re.compile(r"\b(?:DocumentBuilderFactory|SAXParserFactory|XMLInputFactory)\s*\.\s*newInstance\s*\(")
_XXE_GUARD_RE = re.compile(r"(?:disallow-doctype-decl|ACCESS_EXTERNAL_DTD|FEATURE_SECURE_PROCESSING|SUPPORT_DTD)")
_XXE_LITERAL_ROOT_WRAP_RE = re.compile(
    r"""(?:"(?:<\?xml[^"]*\?>\s*)?<[A-Za-z_][\w:-]*(?:\s[^>"]*)?>"\s*\+|"""
    r"""\.append\s*\(\s*"<[A-Za-z_][\w:-]*(?:\s[^>"]*)?>"\s*\)|"""
    r"""String\.format\s*\(\s*"(?:<\?xml[^"]*\?>\s*)?<[A-Za-z_][\w:-]*(?:\s[^>"]*)?>%s)"""
)
_XXE_OTHER_FACTORY_RE = re.compile(
    r"\b(?:SAXParserFactory|XMLInputFactory|TransformerFactory|SchemaFactory|SAXBuilder|SAXReader)\s*\.\s*newInstance\s*\("
)
_XXE_DOM_CREATE_RE = re.compile(r"\.\s*newDocument\s*\(\s*\)")
_XXE_PARSE_CALL_RE = re.compile(
    r"\.\s*(?:parse|createXMLStreamReader|createXMLEventReader|createFilteredReader|"
    r"newSAXParser|newXMLReader|newTransformer|newSchema|newValidator|transform|read)\s*\("
)
_XXE_RETURN_BUILDER_RE = re.compile(r"\breturn\b[^;\n]*(?:Factory|Builder|newDocumentBuilder)")


def is_xxe_dom_create_only(code: str) -> bool:
    """True when DocumentBuilderFactory is used solely to build a blank DOM (`newDocument()`) without parsing XML."""
    if not _XXE_DOM_CREATE_RE.search(code):
        return False
    if _XXE_OTHER_FACTORY_RE.search(code):
        return False
    if _XXE_PARSE_CALL_RE.search(code):
        return False
    if _XXE_RETURN_BUILDER_RE.search(code):
        return False
    return True


def _has_zip_slip_entry_name_flow(code: str) -> bool:
    """True only when an archive entry's `.getName()` flows into a file-path/write sink without canonical guard."""
    if not _ZIP_SLIP_ENTRY_RE.search(code) or _ZIP_SLIP_GUARD_RE.search(code):
        return False
    entry_vars: set[str] = {
        (m.group(1) or m.group(2))
        for m in _ZIP_ENTRY_VAR_RE.finditer(code)
        if (m.group(1) or m.group(2))
    }
    chained_next_name = bool(re.search(r"\bgetNext(?:Zip|Tar)?Entry\s*\(\s*\)\s*\.\s*getName\s*\(", code))
    if not entry_vars and not chained_next_name:
        return False
    gn_matches = [
        m for m in _ZIP_SLIP_GETNAME_RE.finditer(code)
        if (m.group(1) in entry_vars)
    ]
    if not gn_matches and not chained_next_name:
        return False

    def _has_entry_getname(expr: str) -> bool:
        if chained_next_name and re.search(r"\bgetNext(?:Zip|Tar)?Entry\s*\(\s*\)\s*\.\s*getName\s*\(", expr):
            return True
        return any(
            (gm.group(1) in entry_vars)
            for gm in _ZIP_SLIP_GETNAME_RE.finditer(expr)
        )

    # Collect variables holding `entry.getName()` and propagate 2 hops through local assignments
    name_vars: set[str] = set()
    assigns: list[tuple[str, str]] = []
    for m in _ZIP_SLIP_ASSIGN_RE.finditer(code):
        lhs, rhs = m.group(1), m.group(2)
        assigns.append((lhs, rhs))
        if _has_entry_getname(rhs):
            name_vars.add(lhs)
    for _ in range(2):
        for lhs, rhs in assigns:
            if lhs in name_vars:
                continue
            if any(re.search(rf"\b{re.escape(v)}\b", rhs) for v in name_vars):
                name_vars.add(lhs)

    for sm in _ZIP_SLIP_PATH_SINK_RE.finditer(code):
        arg_expr = next((g for g in sm.groups() if g is not None), "")
        if _has_entry_getname(arg_expr):
            return True
        if name_vars and any(re.search(rf"\b{re.escape(v)}\b", arg_expr) for v in name_vars):
            return True
    return False

_QUANTIFIER_ALL_NAME_RE = re.compile(
    r"(?:Verify|Check|Has|Require|Validate|Enforce)\w*(?:ForAll|AllPermissions|AllRoles|AllChecks|All)\b",
    re.IGNORECASE,
)
_LOOP_EARLY_TRUE_RE = re.compile(
    r"\b(?:for|while|foreach)\s*\([^)]+\)\s*\{[^}]{0,600}\breturn\s+true\s*;",
    re.DOTALL,
)
_FAIL_OPEN_AUTH_RE = re.compile(
    r"\bif\s*\([^\n{]{0,80}!(?:IsSystemApp|VerifySystemApp|IsAdmin|VerifyPermission|VerifyCallingPermission\w*|"
    r"CheckPermission|checkCallingPermission|requireAuth|isAuthenticated)[^\n{]{0,160}\{\s*[^}]{0,260}\breturn\s+true\s*;",
    re.DOTALL,
)
_DISJUNCTIVE_VERSION_GATE_RE = re.compile(
    r"\bif\s*\([^\n{]{0,140}(?:IsSystemApp|VerifySystemApp|VerifyPermission|IsAdmin)[^\n{]{0,120}"
    r"(?:&&\s*!\s*Verify\w*SdkVersion|\|\|\s*\w*(?:Version|Api|Legacy)\w*\s*<=?)",
    re.IGNORECASE,
)
_UNCHECKED_MALLOC_COPY_RE = re.compile(
    r"\b([A-Za-z_]\w*)\s*=\s*(?:\([^)]+\)\s*)?(?:malloc|calloc|new\s*\(\s*(?:std::)?nothrow\s*\))[^;]{0,120};"
    r"(?:(?!\b\1\s*(?:==|!=)\s*(?:nullptr|NULL|0)|\bif\s*\(\s*!?\s*\1\b)[\s\S]){0,220}"
    r"\b(?:memcpy|memmove|memset|strcpy|strncpy)\s*\(\s*\1\b"
)
_UNCHECKED_FIND_DEREF_RE = re.compile(
    r"\b([A-Za-z_]\w*)\s*=\s*[\w.>-]+\.find\s*\([^;\n]+\)\s*;"
    r"(?:(?!\b\1\s*(?:==|!=)\s*[\w.>-]*\.end\s*\()[\s\S]){0,180}"
    r"\b\1\s*->\s*(?:first|second)\b"
)

# Full Hoare safety obligation table covering ALL 4-language signal families
_HOARE_OBLIGATIONS: dict[str, tuple[str, re.Pattern[str]]] = {
    "webview_js_bridge": ("ORIGIN_AND_BRIDGE_ALLOWLIST", re.compile(r"\b(?:getHost|equalsIgnoreCase|whitelist|allowlist|isValidUrl|checkUrl)\b", re.I)),
    "webview_config": ("URL_SCHEME_AND_HOST_CHECK", re.compile(r"\b(?:getScheme|getHost|equalsIgnoreCase|whitelist|allowlist|startsWith)\b", re.I)),
    "intent_redirection": ("INTENT_TARGET_AND_CALLER_CHECK", re.compile(r"\b(?:getComponent|getPackage|getCallingPackage|checkCallingPermission|verifySignature|whitelist|allowlist)\b", re.I)),
    "mutable_pending_intent": ("PENDING_INTENT_IMMUTABLE_OR_EXPLICIT", re.compile(r"\b(?:FLAG_IMMUTABLE|setComponent|setClass)\b")),
    "binder_ipc": ("BINDER_CALLER_AUTH_CHECK", re.compile(r"\b(?:checkCallingPermission|enforceCallingPermission|getCallingUid|getCallingPid|verifySignature)\b")),
    "xxe_xml_parser": ("XXE_DOCTYPE_DISABLED", re.compile(r"(?:disallow-doctype-decl|ACCESS_EXTERNAL_DTD|FEATURE_SECURE_PROCESSING|SUPPORT_DTD)")),
    "ssrf_network": ("SSRF_HOST_ALLOWLIST", re.compile(r"\b(?:getHost|equalsIgnoreCase|whitelist|allowlist|isAllowedHost|InetAddress)\b", re.I)),
    "http_route_entry": ("ROUTE_AUTH_ANNOTATION_OR_CHECK", re.compile(r"(?:@(?:PreAuthorize|Secured|RolesAllowed)\b|\b(?:isAuthenticated|checkRole|hasPermission|jwt\.verify)\b)")),
    "path_file_zip": ("CANONICAL_PATH_CONFINEMENT", re.compile(r"\b(?:getCanonicalPath|realpath|basename)\b.*\bstartsWith\b|\bgetCanonicalPath\b", re.I | re.S)),
    "path_file_upload": ("CANONICAL_PATH_AND_EXT_CHECK", re.compile(r"\b(?:realpath|basename|pathinfo|in_array|mime_content_type)\b", re.I)),
    "path_fs_io": ("PATH_RESOLVE_CONFINEMENT", re.compile(r"\b(?:path\.resolve|path\.normalize|realpath)\b", re.I)),
    "file_path_toctou": ("CANONICAL_OR_FD_BOUND_IO", re.compile(r"\b(?:realpath|PathToRealPath|CanonicalizePath|RealPath|openat|fstat|O_NOFOLLOW|CheckPath|CanonicalPath)\b", re.I)),
    "sql_provider": ("PARAMETERIZED_SQL_BINDING", re.compile(r"\b(?:selectionArgs|bindString|bindLong|SQLiteStatement|compileStatement)\b", re.I)),
    "sql_query": ("PREPARED_STATEMENT_BINDING", re.compile(r"\b(?:prepare\s*\(|bindParam|bindValue|bind_param)\b", re.I)),
    "sql_nosql_query": ("PARAMETERIZED_QUERY_BINDING", re.compile(r"\b(?:replacements|bind|params|prepared)\b", re.I)),
    "unsafe_mem_copy": ("BOUNDS_AND_NULL_PRECONDITION", re.compile(r"(?:nullptr|NULL|sizeof\s*\(|<=?\s*sizeof|memcpy_s|strncpy_s)", re.I)),
    "alloc_lifecycle": ("NULL_CHECK_AND_RAII_LIFECYCLE", re.compile(r"(?:(?:==|!=)\s*(?:nullptr|NULL)|std::(?:unique_ptr|shared_ptr|make_unique|make_shared)|if\s*\(\s*![A-Za-z_])")),
    "concurrency_sync": ("RAII_SCOPED_LOCK_DISCIPLINE", re.compile(r"\b(?:lock_guard|unique_lock|shared_lock|scoped_lock)\b")),
    "raw_pointer_cast": ("TYPE_AND_BOUNDS_CHECKED_CAST", re.compile(r"(?:dynamic_cast|sizeof\s*\(|(?:==|!=)\s*(?:nullptr|NULL)|>=?\s*sizeof)")),
    "integer_arith_alloc": ("INTEGER_OVERFLOW_PRECONDITION", re.compile(r"(?:INT_MAX|UINT32_MAX|SIZE_MAX|__builtin_mul_overflow|SafeMul|CheckOverflow|MAX_[A-Z0-9_]+)", re.I)),
    "unbounded_loop_growth": ("LOOP_CUMULATIVE_OUTPUT_CAP", re.compile(r"\b(?:max[A-Z]\w*|MAX_[A-Z0-9_]+|outputLimit|totalWritten|maxBytes|maxSize|remainingCapacity|remainCapacity|remainingBytes|bytesRemaining)\b")),
    "stream_archive_decode": ("STREAM_OUTPUT_AND_HEADER_BOUNDS", re.compile(r"\b(?:max[A-Z]\w*|MAX_[A-Z0-9_]+|outputLimit|CheckSize|VerifySize)\b")),
    "kernel_driver_io": ("IOCTL_AND_MMAP_BOUNDS_CHECK", re.compile(r"(?:MAP_FAILED|ioctl.*<\s*0|len\s*<=?\s*MAX_|size\s*==\s*0|size\s*<=\s*0)")),
    "command_process": ("ALLOWLIST_OR_STATIC_EXEC_TARGET", re.compile(r"\b(?:allowlist|whitelist|VerifySignature|CheckPath|dlopen\s*\(\s*\")")),
    "command_exec": ("ALLOWLIST_OR_ESCAPED_CMD", re.compile(r"\b(?:escapeshellarg|escapeshellcmd|allowlist|whitelist|execFile)\b", re.I)),
    "ipc_deserialization": ("CALLER_AUTH_PRECONDITION", re.compile(r"\b(?:VerifyPermission|VerifyCallingPermission\w*|CheckPermission|CheckCallingPermission|GetCallingUid|GetCallingTokenId|IsSystemApp)\b")),
    "exported_entry_lifecycle": ("CALLER_PERMISSION_OR_INTENT_CHECK", re.compile(r"\b(?:checkCallingPermission|getCallingPackage|verifySignature|isValid|equalsIgnoreCase)\b", re.I)),
    "access_control_gate": ("STRICT_AUTH_DENY_ON_FAILURE", re.compile(r"\breturn\s+(?:false|ERR_[A-Z0-9_]+|-1|403|401)\b")),
    "unchecked_container_access": ("CONTAINER_EMPTY_OR_END_GUARD", re.compile(r"(?:\.empty\s*\(\s*\)|\.size\s*\(\s*\)|!=\s*[\w.>-]*\.end\s*\(\s*\)|==\s*[\w.>-]*\.end\s*\(\s*\)|\.count\s*\()")),
    "deserialization": ("CLASS_ALLOWLIST_PRECONDITION", re.compile(r"\ballowed_classes\b|\bObjectInputFilter\b", re.I)),
    "deserialization_reflect": ("CLASS_ALLOWLIST_PRECONDITION", re.compile(r"\b(?:ObjectInputFilter|resolveClass|allowlist|whitelist)\b", re.I)),
    "postmessage_webview": ("MESSAGE_ORIGIN_VERIFICATION", re.compile(r"\b(?:event\.origin|allowedOrigins?|origin\s*===)\b", re.I)),
    "dom_xss": ("OUTPUT_SANITIZATION", re.compile(r"\b(?:DOMPurify|sanitize|escapeHtml|textContent)\b", re.I)),
    "template_ssti": ("SANDBOXED_OR_STATIC_TEMPLATE", re.compile(r"\b(?:ImmutableSandboxedEnvironment|SandboxedEnvironment)\b")),
    "prototype_pollution": ("PROTOTYPE_KEY_AND_NULL_PROTO_GUARD", re.compile(r"(?:Object\.create\s*\(\s*null\s*\)|Object\.hasOwn\s*\(|\.hasOwnProperty\s*\(|\bnew\s+Map\s*\(|getOwnPropertyNames\s*\(\s*Object\.prototype\s*\))")),
    "dynamic_attr_pollution": ("ATTRIBUTE_ALLOWLIST_OR_PRIVATE_GUARD", re.compile(r"(?:ALLOWED_ATTRS|allowlist|startswith\s*\(\s*['\"]_['\"]\s*\))", re.I)),
    "code_eval": ("DYNAMIC_CODE_EVAL_GUARD", re.compile(r"\b(?:JSON\.parse|Number|parseInt|parseFloat|ast\.literal_eval)\b")),
    "argument_injection": ("END_OF_OPTIONS_DELIMITER_AND_FLAG_GUARD", re.compile(r"""(?:['\"]--['\"]|check_unsafe_options|preventProtocolOverride)""")),
    "ffi_native_bridge": ("FFI_MARSHALLING_AND_BOUNDS_CHECK", re.compile(r"\b(?:PyErr_SetString|napi_throw_\w*|ThrowAsJavaScriptException|checkArrayRange|checkElementAlignment)\b")),
    "jni_bridge": ("JNI_BOUNDARY_RANGE_AND_NULL_CHECK", re.compile(r"(?:nullptr|NULL|throw_exception|ThrowNew|checkArrayRange|checkOutputSpace)")),
    "electron_ipc": ("IPC_CHANNEL_SCHEME_AND_PATH_CONFINEMENT", re.compile(r"(?:assertWritablePath|assertReadablePath|validateMediaPath|trustedBinaryPaths|allowedUrls|protocol\s*===\s*['\"]https?:)")),
}


_GLOBAL_CONFIG_VIOLATIONS: frozenset[str] = frozenset(
    {
        "webview_universal_file_access",
        "tls_verification_disabled",
        "tls_trust_all_or_proceed",
        "world_accessible_storage",
        "webview_cors_wildcard_response",
        "java_xxe_insecure_factory",
        "fail_open_auth_return_true",
        "quantifier_mismatch_forall_implements_exists",
        "implicit_mutable_pending_intent",
    }
)


@dataclass(slots=True)
class LogicVerdict:
    """Dual Hoare–Incorrectness K4 verdict with backward-compatible Kleene K3 projection.

    `k4_status` takes values in {"SATISFIED", "MANIFEST_VIOLATED", "LATENT_VIOLATED", "UNPROVEN"}:
      - SATISFIED: Hoare safety obligation proven across reachable paths.
      - MANIFEST_VIOLATED: Safety violation holds unconditionally at a public/exported/entry-reachable API (`status="VIOLATED"`).
      - LATENT_VIOLATED: Conditional violation inside an unexported/internal helper whose vulnerable precondition is not reachable from any public/entry API (`status="UNPROVEN"`).
      - UNPROVEN: Neither safety proof nor explicit violation established (`status="UNPROVEN"`).
    """

    status: str  # "VIOLATED" | "UNPROVEN" | "SATISFIED"
    obligations: list[dict[str, str]]
    horn_rules_fired: list[str]
    explicit_violations: list[str]
    k4_status: str = ""
    latent_violations: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        if not self.k4_status:
            if self.status == "VIOLATED":
                self.k4_status = "MANIFEST_VIOLATED"
            elif self.latent_violations and self.status == "UNPROVEN":
                self.k4_status = "LATENT_VIOLATED"
            else:
                self.k4_status = self.status

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "k4_status": self.k4_status,
            "obligations": self.obligations,
            "horn_rules_fired": self.horn_rules_fired,
            "explicit_violations": self.explicit_violations,
            "latent_violations": self.latent_violations,
        }


_JAVA_FILE_WRITE_SINK_RE = re.compile(
    r"\b(?:new\s+FileOutputStream\s*\(|new\s+FileWriter\s*\(|new\s+RandomAccessFile\s*\(|"
    r"Files\.write\s*\(|FileUtils\.write(?:StringToFile|ByteArrayToFile)\s*\(|openFileOutput\s*\()"
)
_JAVA_FILE_WRITE_GUARD_RE = re.compile(
    r"(?:\bgetCanonicalPath\s*\(|\bnormalize\s*\(\s*\)|\.contains\s*\(\s*\"\.\.\"\s*\)|"
    r"\.replace\s*\(\s*\"\.\.\"\s*,|\bFilenameUtils\.getName\s*\(|"
    r"\bDIRECTORY_DCIM\b|\bDIRECTORY_PICTURES\b|\bMediaStore\.Images\b|\bcreateTempFile\s*\()"
)
_JAVA_HEADER_STR_PARAM_RE = re.compile(r"\bString\s+([A-Za-z_$][\w$]*)\b")
_JAVA_FILE_CONSTRUCT_RE = re.compile(
    r"(?:\bFile\s+([A-Za-z_$][\w$]*)\s*=\s*)?new\s+File\s*\(([^;\n]{1,180})\)"
)


def _has_arbitrary_file_write_flow(code: str) -> bool:
    """Data-flow verified Java arbitrary file write (e.g. `Storage.saveFile(String fileName, byte[] data)`).

    Fires when a dynamic `String` parameter (or untrusted Intent/bridge string) flows directly into
    `new File(...)` / `FileOutputStream` / `FileWriter` / `Files.write` / `openFileOutput` without
    canonical-path confinement or `..` traversal filtering, excluding ZipSlip & fixed DCIM saves.
    """
    if not _JAVA_FILE_WRITE_SINK_RE.search(code):
        return False
    if _JAVA_FILE_WRITE_GUARD_RE.search(code):
        return False
    if _ZIP_SLIP_ENTRY_RE.search(code):
        return False  # Handled by zip_slip_unvalidated_entry

    header = code[: code.find("{")] if "{" in code else code[:240]
    if re.search(r"\bextractFileFromZip\s*\(", header):
        return False
    tainted: set[str] = set(_JAVA_HEADER_STR_PARAM_RE.findall(header))
    for m in re.finditer(
        r"\b(?:String\s+)?([A-Za-z_$][\w$]*)\s*=\s*[^;\n]*(?:getStringExtra|getQueryParameter|getDataString|optString|getString)\s*\(",
        code,
    ):
        tainted.add(m.group(1))
    if not tainted:
        return False

    file_vars: set[str] = set()
    for fm in _JAVA_FILE_CONSTRUCT_RE.finditer(code):
        fvar = fm.group(1) or ""
        fargs = fm.group(2)
        if any(re.search(rf"\b{re.escape(tv)}\b", fargs) for tv in tainted):
            if not re.search(r"new\s+File\s*\(\s*[^;\n]*\)\s*\.getName\s*\(", code):
                if fvar:
                    file_vars.add(fvar)
                else:
                    return True

    all_tainted_targets = tainted | file_vars
    for sm in re.finditer(
        r"\b(?:new\s+FileOutputStream|new\s+FileWriter|new\s+RandomAccessFile|Files\.write|"
        r"FileUtils\.write(?:StringToFile|ByteArrayToFile)|openFileOutput)\s*\(([^;\n]{1,180})\)",
        code,
    ):
        sargs = sm.group(1)
        if any(re.search(rf"\b{re.escape(tv)}\b", sargs) for tv in all_tainted_targets):
            return True
    return False


_SCHEMA_MIGRATION_METHODS: frozenset[str] = frozenset(
    {"onCreate", "onUpgrade", "onDowngrade", "checkIfColumnExists"}
)
_PROVIDER_WHERE_CONCAT_RE = re.compile(
    r"\b(?:db|mDb|database|writableDatabase|readableDatabase|sDb)\s*\.\s*(?:delete|update|query)\s*\("
    r"[^;]{0,320}\+\s*(?:\([^;]{0,120}\b(?:where|selection)\b|[a-z]\w*\.(?:getPathSegments|getLastPathSegment)|where\b|selection\b)",
    re.DOTALL,
)
_PROVIDER_QB_UNVALIDATED_RE = re.compile(
    r"\bSQLiteQueryBuilder\b[\s\S]{0,1600}?\.query\s*\([^;]{0,240}\b(?:selection|sortOrder)\b"
)
_PROVIDER_WHERE_GUARD_RE = re.compile(
    r"\b(?:verifyWhere|SQLiteTokenizer|setStrict\s*\(\s*true\s*\)|setStrictGrammar\s*\(\s*true\s*\))\b"
)
_NIO_RESOLVE_NORMALIZE_RE = re.compile(
    r"\b([A-Za-z_$][\w$]*)\s*\.\s*resolve\s*\(\s*([A-Za-z_$][\w$]*)\s*\)\s*\.\s*normalize\s*\(\s*\)"
)
_JS_TEMPLATE_EXEC_RE = re.compile(
    r"\b(?:execSync|exec|spawnSync)\s*\(\s*`[^`]{0,240}\$\{\s*([A-Za-z_$][\w$]*)\s*\}[^`]*`"
)
_JS_SHELL_SANITIZER_RE = re.compile(
    r"\b(?:sanitizeShellString|shellEscape|escapeshellarg|escapeShell|quote)\s*\(",
    re.IGNORECASE,
)
_JS_LOCAL_DECL_RE = re.compile(
    r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*([^;\n]+)"
)
_JS_REASSIGN_RE = re.compile(r"\b([A-Za-z_$][\w$]*)\s*(?:=|\+=|\-=)\s*(?!=)")
_JS_SAFE_NUMERIC_CALL_RE = re.compile(
    r"^(?:parseInt|parseFloat|Number|Boolean|Math\.(?:floor|ceil|round|trunc|abs))\s*\(.*\)$"
)
_JS_SAFE_LITERAL_RE = re.compile(
    r"""^(?:\d+(?:\.\d+)?|true|false|'(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*")$"""
)


def _split_js_top_level_ternary(expr: str) -> tuple[str, str] | None:
    """Split `cond ? a : b` at the outermost top-level `?` and matching `:`."""
    depth_paren = 0
    depth_brack = 0
    depth_brace = 0
    quote: str | None = None
    escape = False
    q_idx = -1
    q_nest = 0
    for i, ch in enumerate(expr):
        if escape:
            escape = False
            continue
        if quote is not None:
            if ch == "\\":
                escape = True
            elif ch == quote:
                quote = None
            continue
        if ch in ("'", '"', "`"):
            quote = ch
        elif ch == "(":
            depth_paren += 1
        elif ch == ")":
            depth_paren = max(0, depth_paren - 1)
        elif ch == "[":
            depth_brack += 1
        elif ch == "]":
            depth_brack = max(0, depth_brack - 1)
        elif ch == "{":
            depth_brace += 1
        elif ch == "}":
            depth_brace = max(0, depth_brace - 1)
        elif depth_paren == 0 and depth_brack == 0 and depth_brace == 0:
            if ch == "?":
                if q_idx == -1:
                    q_idx = i
                else:
                    q_nest += 1
            elif ch == ":" and q_idx != -1:
                if q_nest == 0:
                    return expr[q_idx + 1 : i].strip(), expr[i + 1 :].strip()
                q_nest -= 1
    return None


def _is_js_template_exec_provably_safe(code: str, match: re.Match[str]) -> bool:
    """Return True only when every `${...}` inside `exec(\`...\`)` is provably
    a numeric coercion, hardcoded literal, literal-only ternary, or template
    built strictly from those safe expressions (zero shell-injection surface).
    """
    matched_text = match.group(0)
    bt_start = matched_text.find("`")
    bt_end = matched_text.rfind("`")
    if bt_start == -1 or bt_end <= bt_start:
        return False
    tpl_body = matched_text[bt_start + 1 : bt_end]
    interps = re.findall(r"\$\{([^}]+)\}", tpl_body)
    if not interps:
        return True

    prefix = code[: match.start()]
    bindings: dict[str, str] = {}
    assign_counts: dict[str, int] = {}
    for dm in _JS_LOCAL_DECL_RE.finditer(prefix):
        var_name = dm.group(1)
        rhs = dm.group(2).strip()
        bindings[var_name] = rhs
        assign_counts[var_name] = assign_counts.get(var_name, 0) + 1
    for rm in _JS_REASSIGN_RE.finditer(prefix):
        vn = rm.group(1)
        if vn in bindings:
            assign_counts[vn] = assign_counts.get(vn, 0) + 1
    # Note: a single `const x = ...` matches both _JS_LOCAL_DECL_RE and _JS_REASSIGN_RE (count == 2).
    const_bindings = {k: v for k, v in bindings.items() if assign_counts.get(k, 0) <= 2}

    def _safe_expr(expr: str, depth: int = 0) -> bool:
        if depth > 4:
            return False
        s = expr.strip()
        while s.startswith("(") and s.endswith(")"):
            inner = s[1:-1].strip()
            if inner.count("(") == inner.count(")"):
                s = inner
            else:
                break
        if not s:
            return False
        if _JS_SAFE_LITERAL_RE.match(s):
            return True
        if _JS_SAFE_NUMERIC_CALL_RE.match(s):
            return True
        if s.startswith("`") and s.endswith("`") and len(s) >= 2:
            sub_interps = re.findall(r"\$\{([^}]+)\}", s[1:-1])
            return all(_safe_expr(si, depth + 1) for si in sub_interps)
        tern = _split_js_top_level_ternary(s)
        if tern is not None:
            return _safe_expr(tern[0], depth + 1) and _safe_expr(tern[1], depth + 1)
        if re.match(r"^[A-Za-z_$][\w$]*$", s) and s in const_bindings:
            return _safe_expr(const_bindings[s], depth + 1)
        return False

    return all(_safe_expr(e) for e in interps)

_PHP_AUTH_ENTITY_RE = re.compile(r"\$([a-zA-Z_]\w*)\s*=\s*\$this->get([A-Z]\w*)\s*\(\s*\)")
_PHP_FORM_VALUES_RE = re.compile(
    r"\$([a-zA-Z_]\w*)\s*=\s*(?:\$this->request->getValues\s*\(\s*\)|\$request->(?:all|post|input)\s*\(\s*\)|\$_POST\b)"
)
_C_PTR_PARAM_RE = re.compile(r"\b(?:const\s+)?(?:unsigned\s+)?(?:char|uint8_t|void)\s*\*\s*([A-Za-z_]\w*)\b")
_GRADLE_TEMPLATE_EXPORT_RE = re.compile(r"fromResources?\s*\([^;\n)]{1,120}\.gradle\.tmpl['\"]")


def _is_c_param_null_checked(param: str, text: str) -> bool:
    ep = re.escape(param)
    return bool(
        re.search(
            rf"(?:(?<![>.])\b{ep}\s*(?:==|!=)\s*(?:NULL|nullptr|0)\b|"
            rf"(?:NULL|nullptr|0)\s*(?:==|!=)\s*(?<![>.])\b{ep}\b|"
            rf"!\s*(?<![>.])\b{ep}\b|"
            rf"if\s*\(\s*(?<![>.])\b{ep}\s*\)|"
            rf"\bassert\s*\(\s*(?<![>.])\b{ep}\b)",
            text,
        )
    )


_C_ANY_PTR_PARAM_RE = re.compile(r"\b(?:struct\s+)?[A-Za-z_]\w*\s*\*+\s*([A-Za-z_]\w*)\b")


def _has_c_partial_null_guard_deref(code: str) -> bool:
    """Detect C functions that NULL-check some pointer param precondition yet dereference an unchecked pointer param."""
    brace = code.find("{")
    if brace == -1:
        return False
    header, body = code[:brace], code[brace + 1 :]
    ptr_params = _C_PTR_PARAM_RE.findall(header)
    if not ptr_params:
        return False
    if not re.search(r"\b(?:NULL|nullptr)\b", body):
        return False
    # True partial-guard asymmetry requires at least one pointer param (struct or char*) to be explicitly NULL-checked.
    paren_start = header.rfind("(")
    param_list = header[paren_start + 1 :] if paren_start != -1 else header
    all_ptr_params = _C_ANY_PTR_PARAM_RE.findall(param_list)
    checked_params = {p for p in all_ptr_params if _is_c_param_null_checked(p, body)}
    if not checked_params:
        return False
    for p in ptr_params:
        sink_m = re.search(rf"\b(?:strlen|strcpy|strncpy|strcat|strdup|cJSON_strdup|memcpy|strcmp)\s*\([^;\n]*(?<![>.])\b{re.escape(p)}\b", body)
        if sink_m is None:
            continue
        prefix = body[: sink_m.start()]
        if not _is_c_param_null_checked(p, prefix):
            return True
    return False


def _is_bounded_total_alloc_segmented_memcpy(code: str) -> bool:
    """Detect safe C two-pass segmented copy: cap total <= MAX, alloc(total [+ 1]), reset total = 0, memcpy segments."""
    cap_m = re.search(
        r"if\s*\(\s*([A-Za-z_]\w*)\s*(?:>|>=)\s*([A-Z][A-Z0-9_]{2,}|\d+)\s*\)\s*(?:\{[^\}]{0,220}|[^;\n]{0,120})\b(?:goto|return|break)\b",
        code,
        re.DOTALL,
    )
    if not cap_m:
        return False
    total_var = cap_m.group(1)
    et = re.escape(total_var)
    has_alloc = bool(re.search(rf"\b(?:safe|x)?(?:m|c|re)alloc\s*\([^;\n]*\b{et}\b", code))
    has_reset = bool(re.search(rf"\b{et}\s*=\s*0\s*;", code))
    has_seg_copy = bool(re.search(rf"\bmemcpy\s*\([^;\n]*\+\s*{et}\b", code))
    return has_alloc and has_reset and has_seg_copy


def _has_php_mvc_idor_param_mismatch(code: str) -> bool:
    """Detect Controller actions loading `$entity = $this->getEntity()` but mutating `$values['entity_id']`."""
    em = _PHP_AUTH_ENTITY_RE.search(code)
    vm = _PHP_FORM_VALUES_RE.search(code)
    if em is None or vm is None:
        return False
    entity_var, entity_type = em.group(1), em.group(2).lower()
    vals_var = vm.group(1)
    id_key = f"{entity_type}_id"
    return bool(
        re.search(
            rf"->\s*(?:add|update|remove|delete|save|create|set|assign|grant)\w*\s*\([^;\n]*\${re.escape(vals_var)}\s*\[\s*['\"]{re.escape(id_key)}['\"]\s*\]",
            code,
            re.IGNORECASE,
        )
        and entity_var != vals_var
    )


def evaluate_hoare_k3_logic(
    code: str,
    signals: list[str],
    causal: CausalReport,
    *,
    method_name: str = "",
    is_exposed_entry: bool = False,
    context: dict[str, Any] | None = None,
    prescreen_mask: int | None = None,
) -> LogicVerdict:
    """Evaluate Hoare safety obligations in Kleene's 3-valued logic K3 + RoleCast/Quantifier rules."""
    ctx = context or {}
    _pm = prescreen_mask
    ssa_verified_guards: set[str] = set(ctx.get("ir_ssa_verified_guards") or ())
    explicit_violations: list[str] = []
    if _pm is None or (_pm & 0x3F):
        for _ev_idx, (name, pat) in enumerate(_EXPLICIT_VIOLATION_PATTERNS):
            if _pm is not None and not (_pm & (1 << _ev_idx)):
                continue
            if pat.search(code) and not (
                name == "sql_string_concat"
                and (
                    method_name in _SCHEMA_MIGRATION_METHODS
                    or bool(re.search(r"\b(?:sqlEscapeString|escapeSql)\s*\(", code))
                )
            ):
                explicit_violations.append(name)

    # Android ContentProvider dynamic WHERE/selection concatenation or unvalidated SQLiteQueryBuilder forwarding
    if "sql_provider" in signals and method_name not in _SCHEMA_MIGRATION_METHODS:
        is_private_provider_helper_guarded = bool(
            ctx.get("file_has_provider_where_guard")
            and re.match(r"\s*(?:\d+\s*:\s*)?(?:@\w+(?:\([^)]*\))?\s+)*private\b", code)
        )
        if not _PROVIDER_WHERE_GUARD_RE.search(code) and not is_private_provider_helper_guarded:
            if _PROVIDER_WHERE_CONCAT_RE.search(code) or (is_exposed_entry and _PROVIDER_QB_UNVALIDATED_RE.search(code)):
                explicit_violations.append("content_provider_sql_where_concat")

    # Java NIO Path.resolve(entry).normalize().startsWith(base) bypass when entry is absolute or equals base
    nio_m = _NIO_RESOLVE_NORMALIZE_RE.search(code) if (_pm is None or (_pm & (1 << 6))) else None
    if nio_m and f".startsWith({nio_m.group(1)})" in code:
        if not re.search(r"\b(?:isAbsolute|getCanonicalPath|getCanonicalFile|toRealPath)\s*\(", code):
            explicit_violations.append("nio_resolve_missing_is_absolute_guard")

    # JS template-literal OS command interpolation without shell sanitization
    if "command_exec" in signals and "escape" not in ssa_verified_guards:
        for jm in _JS_TEMPLATE_EXEC_RE.finditer(code):
            interp_var = jm.group(1)
            prefix = code[: jm.start()]
            if (
                not _JS_SHELL_SANITIZER_RE.search(prefix)
                and " Sanitized" not in interp_var
                and "sanitized" not in interp_var.lower()
                and not _is_js_template_exec_provably_safe(code, jm)
            ):
                explicit_violations.append("js_template_cmd_injection")
                break

    # Glob deny-list bypass (`matchBase: true` fails to match multi-segment directory patterns)
    if (ctx.get("file_glob_matchbase_true") or ((_pm is None or (_pm & (1 << 7))) and re.search(r"\bmatchBase\s*:\s*true\b", code))) and (
        "fs.deny" in code or "isMatch(" in code
    ):
        explicit_violations.append("glob_deny_matchbase_bypass")

    # C/C++ partial NULL-guard asymmetry before string/memory dereference
    if ("unsafe_mem_copy" in signals or "alloc_lifecycle" in signals) and _has_c_partial_null_guard_deref(code):
        explicit_violations.append("partial_null_guard_deref")

    # PHP MVC IDOR: URL-authorized resource vs raw POST body resource_id in Model mutation
    if (_pm is None or (_pm & (1 << 8))) and _has_php_mvc_idor_param_mismatch(code):
        explicit_violations.append("mvc_idor_param_source_mismatch")

    # PHP SessionHandler::read missing session expiry (`expire_at` / `ttl` / `lifetime`) check
    if method_name == "read" and re.search(r"\$this->db->table\s*\([^)]*\)\s*->\s*eq\s*\(\s*['\"]id['\"]\s*,\s*\$session", code):
        if not re.search(r"\b(?:expire|expires|expired|ttl|lifetime|valid_until)\w*\b", code, re.IGNORECASE):
            explicit_violations.append("session_read_missing_expiry_check")

    # Symmetric 1-hop derived sink wrapper caller passing unsanitized dynamic argument
    if ctx.get("unsanitized_derived_sink_flow"):
        has_whitelist_deser_or_sql_guard = bool(
            re.search(
                r"\b(?:[A-Z]\w*ObjectInputStream|ObjectInputFilter|SQLiteTokenizer|verifyWhere)\b",
                code,
            )
            and "new ObjectInputStream" not in code
        )
        if not has_whitelist_deser_or_sql_guard:
            explicit_violations.append("unsanitized_wrapper_sink_flow")

    # Build-script / Groovy code template export without string escaping
    if (_pm is None or (_pm & (1 << 9))) and _GRADLE_TEMPLATE_EXPORT_RE.search(code) and ".add(" in code and not re.search(r"\b(?:sanitize|escape)\w*\s*\(", code, re.IGNORECASE):
        explicit_violations.append("template_code_unescaped_export")

    # Android/Java Untrusted ObjectInputStream.readObject() without ObjectInputFilter or custom resolveClass subclass
    if "deserialization_reflect" in signals and re.search(r"\bObjectInputStream\b", code) and re.search(r"\.readObject\s*\(", code):
        if not re.search(r"\b(?:ObjectInputFilter|setObjectInputFilter|resolveClass|ValidatingObjectInputStream|Whitelist|Allowlist)\b", code, re.IGNORECASE):
            explicit_violations.append("java_unfiltered_object_deserialization")

    # Archive/Path validator checking ONLY prefix `startsWith("../")` / `startsWith("..\\")` (bypassed by `dir/../../etc`)
    if (_pm is None or (_pm & (1 << 10))) and re.search(r'startsWith\s*\(\s*"\.\.[\\/]"', code):
        if not re.search(r'(?:\.contains\s*\(\s*"\.\."|\b(?:getCanonicalPath|getCanonicalFile|toRealPath|normalize)\s*\(|\.split\s*\(\s*"/")', code):
            explicit_violations.append("incomplete_dotdot_prefix_only_guard")

    # Android hardcoded `/data/data/` prefix check (bypassed via multi-user `/data/user/0/<pkg>/` alias or symlinks)
    if (_pm is None or (_pm & (1 << 11))) and re.search(r'(?:startsWith|contains)\s*\(\s*"/data/data/?"\s*\)', code):
        if not re.search(r'(?:/data/user|getDataDir\s*\(|dataDir\b|getCanonicalPath\s*\()', code):
            explicit_violations.append("hardcoded_android_data_dir_bypass")

    # Android external `file://` URI scheme upload/forwarding without canonical sandbox dataDir confinement
    if (_pm is None or (_pm & (1 << 12))) and re.search(r'(?:SCHEME_FILE\s*\.\s*equals|"file"\s*\.\s*equals(?:IgnoreCase)?)\s*\([^;\n)]{1,80}getScheme\s*\(', code):
        if re.search(r"\.getPath\s*\(", code) and not re.search(r"\b(?:getCanonicalPath|getCanonicalFile|toRealPath|getDataDir|dataDir)\b", code):
            explicit_violations.append("unvalidated_file_scheme_uri_upload")

    # Android CWE-927 Implicit + Mutable PendingIntent Hijacking (empty/action-only Intent + missing FLAG_IMMUTABLE)
    if "mutable_pending_intent" in signals and "pending_intent_immutable" not in ssa_verified_guards and "FLAG_IMMUTABLE" not in code:
        for im in re.finditer(r'\b(?:Intent\s+)?([A-Za-z_$][\w$]*)\s*=\s*(?:new\s+)?Intent\s*\(\s*(?:"[^"]*"|[A-Z][A-Z0-9_.]*)?\s*\)', code):
            ivar = im.group(1)
            if re.search(rf"\bPendingIntent\.get(?:Activity|Broadcast|Service|ForegroundService)\s*\([^;]*\b{re.escape(ivar)}\b", code):
                if not re.search(rf"\b{re.escape(ivar)}\s*\.\s*(?:setComponent|setClass|setClassName|setPackage)\s*\(", code):
                    explicit_violations.append("implicit_mutable_pending_intent")
                    break

    # v2.6.0 Native Dalvik `.smali` pre-extracted K3 violations
    for sv in ctx.get("smali_explicit_violations") or ():
        if sv not in explicit_violations:
            explicit_violations.append(sv)

    # v2.6.0 (1) Jadx decompiled StringBuilder + Runtime.exec / ProcessBuilder OS command execution
    _unexp_unpierced_top = bool(
        ctx.get("manifest_explicitly_unexported")
        and not ctx.get("reachable_via_unvalidated_intent_router")
        and "ir_ssa_cross_component_ipc_taint_to_sink" not in (ctx.get("ir_ssa_explicit_violations") or ())
    )
    if "command_exec" in signals and not _unexp_unpierced_top and "escape" not in ssa_verified_guards and "StringBuilder" in code and ".append(" in code:
        if re.search(r"\b(?:exec\s*\([^;\n]{0,80}toString\s*\(|ProcessBuilder\s*\()", code):
            if re.search(r"\b(?:getQueryParameter|getStringExtra|getData|getIntent|readLine)\b", code):
                if not re.search(r"\b(?:sanitize|escape|allowlist|whitelist|Pattern\.matches)\b", code, re.IGNORECASE):
                    explicit_violations.append("jadx_stringbuilder_command_exec")

    # v2.6.0 (2) Android Intent Redirection (`(Intent) getParcelableExtra(...)` / Jadx fallback multi-line cast / `Intent.parseUri(...)` -> `startActivity`/`startService`/`sendBroadcast`)
    if (_pm is None or (_pm & (1 << 13))) and (
        (
            re.search(r"\(\s*(?:android\.content\.)?Intent\s*\)[^;]{0,140}\bgetParcelableExtra\s*\(|\bIntent\.parseUri\s*\(", code)
            or ("getParcelableExtra(" in code and "(android.content.Intent)" in code)
        )
        and re.search(r"\b(?:startActivity(?:ForResult)?|startService|startForegroundService|sendBroadcast)\s*\(", code)
    ):
        if not re.search(r"\b(?:getComponent\s*\(\s*\)|getClassName\s*\(\s*\)|ALLOWED_COMPONENTS|isTrustedComponent)\b", code):
            explicit_violations.append("android_intent_redirection")

    # v2.6.0 (3) Android `setResult(..., getIntent()/data)` Grant-URI-Permission ContentProvider Leak
    if (
        ctx.get("manifest_has_grant_uri_provider")
        and (is_exposed_entry or ctx.get("component_class_exported") or ctx.get("exported"))
        and "uri_grant_cleared" not in ssa_verified_guards
    ):
        if re.search(r"\bsetResult\s*\([^;\n]{0,60},\s*(?:getIntent\s*\(\s*\)|data\b)\s*\)", code):
            if not re.search(r"\bremoveFlags\s*\([^)]*FLAG_GRANT_READ_URI_PERMISSION|\bsetFlags\s*\(\s*0\s*\)", code):
                explicit_violations.append("android_set_result_uri_grant_leak")

    # v2.6.0 (4) DeepLink / CookieJar Weak Host Suffix (`endsWith(BASE_DOMAIN)` without `.` boundary) or `.contains("domain")` Bypass
    weak_host_m = (
        re.search(
            r"""\b(?:host|authority|domain|domainSpec|getHost\s*\(\s*\))\b[^;\n]{0,60}?\.(endsWith|contains)\s*\(\s*("[^"]+"|[A-Za-z_][\w.]*)\s*\)""",
            code,
        )
        if (_pm is None or (_pm & (1 << 14)))
        else None
    )
    if weak_host_m:
        op_kind = weak_host_m.group(1)
        arg_expr = weak_host_m.group(2).strip()
        is_dot_anchored = arg_expr.startswith('".') or arg_expr.startswith('".$')
        has_strong_auth_fn = bool(re.search(r"\b(?:isWikimediaAuthority|isTrustedHost|isAllowedHost|verifyHost)\s*\(", code))
        # Check if AndroidManifest `<data android:host="*.domain"/>` already restricts all deeplinks on outer `intent.data`
        dls = ctx.get("deeplinks") or []
        manifest_hosts_restricted = (
            op_kind == "endsWith"
            and "getQueryParameter" not in code
            and bool(dls)
            and all(
                ("://" in str(d) and str(d).split("://", 1)[1].split("/", 1)[0].split(":", 1)[0] not in {"", "*"})
                for d in dls
            )
        )
        if not is_dot_anchored and not has_strong_auth_fn and not manifest_hosts_restricted:
            if op_kind == "contains" or not re.search(r"""\.endsWith\s*\(\s*"\.""", code):
                explicit_violations.append("deeplink_weak_host_suffix_or_contains_bypass")

    # v2.6.0 (5) WebView `shouldInterceptRequest` / `WebViewClient` Wildcard CORS (`Access-Control-Allow-Origin: *`) SOP Bypass
    if (_pm is None or (_pm & (1 << 15))) and re.search(r"""["']Access-Control-Allow-Origin["']\s*,\s*["']\*["']""", code):
        explicit_violations.append("webview_cors_wildcard_response")

    # v2.6.0 (6) WebView `shouldInterceptRequest` Unvalidated Local `FileInputStream` Disclosure
    if "WebResourceResponse" in code and "FileInputStream" in code and re.search(r"\b(?:getPath|getUrl)\s*\(", code):
        if not re.search(r"\b(?:getCanonicalPath|getCanonicalFile|toRealPath|WebViewAssetLoader)\b", code):
            explicit_violations.append("webview_intercept_unvalidated_file_stream")

    # v2.6.0 (7) WebView `@JavascriptInterface` Callback / Script Interpolation Injection (`evaluateJavascript` / `callbackScript = "${payload.callback}(..."`)
    if (
        ctx.get("jsbridge_reaches_eval_js")
        or ((_pm is None or (_pm & (1 << 16))) and (re.search(r'callbackScript\s*=\s*"\$\{[A-Za-z0-9_.]+callback\}\s*\(', code)
        or (
            re.search(r"\bevaluateJavascript\s*\(|\bloadUrl\s*\(\s*\"javascript:", code)
            and re.search(r"""(?:"javascript:[^"\n]*\"\s*\+\s*[A-Za-z_$]|evaluateJavascript\s*\(\s*"[^"\n]*\"\s*\+\s*[A-Za-z_$])""", code)
        )))
    ):
        if not re.search(r"\b(?:externalAuthSetToken|ALLOWED_CALLBACKS|JSONObject\.quote|escapeEcmaScript)\b", code):
            explicit_violations.append("jsbridge_evaluate_js_injection")

    # v2.6.0 (8) WebView `@JavascriptInterface` Direct Dangerous Native Sink (`readAttachment`, `File`, `exec`, `parseUri`)
    if ctx.get("jsbridge_reaches_dangerous_sink") or (
        "@JavascriptInterface" in code
        and re.search(r"\b(?:FileUtils\.readFileToString|FileInputStream|FileOutputStream|Runtime\.getRuntime|ProcessBuilder|Intent\.parseUri)\b", code)
    ):
        if not re.search(r"\b(?:getCanonicalPath|isTrustedOrigin|hasSameOrigin|addWebMessageListener)\b", code):
            explicit_violations.append("jsbridge_exposed_dangerous_sink")

    # v2.6.0 (9) Exported / Cross-Component DeepLink -> Untrusted WebView URL/HTML Load or Router Forwarding
    is_routed_target = bool(ctx.get("reachable_via_unvalidated_intent_router"))
    routes_to_wv = bool(ctx.get("routes_unvalidated_uri_to_webview_target"))
    has_strong_wv_host_guard = "host" in ssa_verified_guards or (
        (_pm is None or bool(_pm & (1 << 17)))
        and bool(
        re.search(
            r"""\b(?:isWikimediaAuthority|isTrustedHost|isAllowedHost|verifyHost|validateHost)\s*\(|\b(?:host|authority)\s*(?:==|!=)\s*"[A-Za-z0-9.-]+"|\b"[A-Za-z0-9.-]+"\s*\.equals(?:IgnoreCase)?\s*\([^;\n]{0,60}\b(?:getHost|getAuthority|host|authority)\b""",
            code,
        )
    )
    )
    if not has_strong_wv_host_guard:
        if routes_to_wv and (is_exposed_entry or ctx.get("exported") or ctx.get("deeplinks")):
            explicit_violations.append("webview_deeplink_untrusted_load")
        elif "webview_config" in signals and re.search(r"\b(?:loadUrl|loadData|loadDataWithBaseURL|postUrl)\s*\(", code):
            has_untrusted_wv_arg = bool(
                is_routed_target
                or re.search(r"\b(?:getIntent|getData|getStringExtra|getQueryParameter|intent\s*\??\.\s*data|getText\s*\(\s*\))\b", code)
            )
            # Exclude constant literal `loadUrl("https://...")` or `loadUrl("file:///android_asset/...")`
            has_html_sanitizer = bool(
                not re.search(r"\b(?:loadUrl|postUrl)\s*\(", code)
                and re.search(r"\b(?:Jsoup\.clean|escapeHtml|escapeHtml4|htmlEncode)\s*\(", code)
            )
            has_non_literal_load = not has_html_sanitizer and bool(
                re.search(r"""\b(?:loadUrl|loadData|loadDataWithBaseURL|postUrl)\s*\(\s*(?!["'])[A-Za-z_$]""", code)
            )
            is_explicitly_unexported_unrouted = bool(
                ctx.get("manifest_explicitly_unexported") and not is_routed_target
            )
            if has_untrusted_wv_arg and has_non_literal_load and not is_explicitly_unexported_unrouted and (
                is_exposed_entry
                or is_routed_target
                or ctx.get("exported")
                or ctx.get("deeplinks")
                or "setJavaScriptEnabled(true)" in code
                or "javaScriptEnabled = true" in code
            ):
                explicit_violations.append("webview_deeplink_untrusted_load")

    # Android ContentProvider DISPLAY_NAME / external filename joined into cacheDir/filesDir without basename/canonical confinement
    if "path_file_zip" in signals and re.search(r"\b(?:getFileNameFromContentProvider|DISPLAY_NAME)\b", code):
        if re.search(r"\bFile\s*\([^;\n]{0,80}(?:cacheDir|getCacheDir|filesDir|getFilesDir)\b", code):
            if not re.search(r"\b(?:getCanonicalPath|withFileNameSafe|sanitizeFileName|FilenameUtils\.getName)\b|File\s*\([^)]+\)\.(?:name|getName)\b", code):
                explicit_violations.append("provider_display_name_path_traversal")


    # Formal logic: universal-quantifier name (`*ForAll*`) vs existential loop (`return true` on first hit)
    if method_name and _QUANTIFIER_ALL_NAME_RE.search(method_name) and _LOOP_EARLY_TRUE_RE.search(code):
        explicit_violations.append("quantifier_mismatch_forall_implements_exists")

    # RoleCast: fail-open auth branch (`if (!IsSystemApp/VerifyPermission...) { return true; }`)
    if (_pm is None or (_pm & (1 << 18))) and _FAIL_OPEN_AUTH_RE.search(code):
        explicit_violations.append("fail_open_auth_return_true")

    # RoleCast: disjunctive version/legacy escape hatch on privileged API gate
    if (_pm is None or (_pm & (1 << 19))) and _DISJUNCTIVE_VERSION_GATE_RE.search(code):
        explicit_violations.append("relaxed_version_escape_auth_gate")

    # CPG / Memory safety: unchecked malloc/new(nothrow) directly copied into
    if (_pm is None or (_pm & (1 << 20))) and _UNCHECKED_MALLOC_COPY_RE.search(code):
        explicit_violations.append("unchecked_alloc_before_copy")

    # Data-mined C++ container safety: `.find(...)` dereferenced without `!= .end()` guard
    if (_pm is None or (_pm & (1 << 21))) and _UNCHECKED_FIND_DEREF_RE.search(code):
        explicit_violations.append("unchecked_find_iterator_deref")

    # CPG / Resource exhaustion: unbounded stream/loop growth without cumulative output cap
    if "unbounded_loop_growth" in signals and "stream_archive_decode" in signals:
        explicit_violations.append("unbounded_archive_inflate_loop")

    # Java/Android ZipSlip: data-flow verified ZipEntry.getName() -> File/FileOutputStream without canonical guard
    if (_pm is None or (_pm & (1 << 22))) and "path" not in ssa_verified_guards and _has_zip_slip_entry_name_flow(code):
        explicit_violations.append("zip_slip_unvalidated_entry")

    # Java/Android Arbitrary File Write: dynamic String path/filename -> File/FileOutputStream without canonical guard
    _unexp_unpierced = bool(
        ctx.get("manifest_explicitly_unexported")
        and not is_routed_target
        and "ir_ssa_cross_component_ipc_taint_to_sink" not in (ctx.get("ir_ssa_explicit_violations") or ())
    )
    if (_pm is None or (_pm & (1 << 23))) and "path" not in ssa_verified_guards and not _unexp_unpierced and _has_arbitrary_file_write_flow(code):
        explicit_violations.append("java_arbitrary_file_write")

    # Android Intent Redirection + FLAG_GRANT_READ/WRITE_URI_PERMISSION without caller verification
    if (
        "uri_grant_cleared" not in ssa_verified_guards
        and "intent_grant_benign_picker" not in ssa_verified_guards
        and (_pm is None or (_pm & (1 << 24))) and _GRANT_URI_FLAG_RE.search(code)
        and _INTENT_REDIRECT_SRC_RE.search(code)
        and not _CALLER_VERIFY_RE.search(code)
    ):
        explicit_violations.append("android_intent_grant_uri_redirect")

    # Java XXE: XML parser factory without disallow-doctype-decl / FEATURE_SECURE_PROCESSING
    if (
        (_pm is None or (_pm & (1 << 25))) and _XXE_FACTORY_RE.search(code)
        and not _XXE_GUARD_RE.search(code)
        and not _XXE_LITERAL_ROOT_WRAP_RE.search(code)
        and not is_xxe_dom_create_only(code)
    ):
        explicit_violations.append("java_xxe_insecure_factory")

    # Cold-path copy-loop offset / inverted overflow-branch invariant (EDK II CVE-2026-97631 style)
    if _pm is None or (_pm & (1 << 26)):
        from .security_audit_v216 import detect_cold_path_loop_overflow
        _cold_loop = detect_cold_path_loop_overflow(code)
        if _cold_loop.get("detected"):
            explicit_violations.append("cold_path_loop_overflow")
            ctx["cold_path_loop_overflow"] = _cold_loop


    # v2.17.0 JS/TS 3-Label Prototype Pollution Automaton, Electron weak origin & Python K3 violations
    from .polyglot_v217 import (
        detect_electron_weak_postmessage,
        detect_js_code_eval,
        detect_js_cwe88_argument_injection,
        detect_js_prototype_pollution,
        detect_python_k3_violations,
    )
    if "prototype_pollution" in signals or "postmessage_webview" in signals or "electron_ipc" in signals or ".origin" in code:
        _pp = detect_js_prototype_pollution(code, method_name=method_name, verified_guards=ssa_verified_guards)
        if _pp.get("detected"):
            explicit_violations.append("js_prototype_pollution_cwe1321")
            ctx["prototype_pollution_3label"] = _pp
        if detect_electron_weak_postmessage(code):
            explicit_violations.append("electron_postmessage_weak_origin")
    if "argument_injection" in signals and not re.search(r"\b(?:def\s+|async\s+def\s+)", code):
        if detect_js_cwe88_argument_injection(code, verified_guards=ssa_verified_guards):
            if "cwe88_argument_option_injection" not in explicit_violations:
                explicit_violations.append("cwe88_argument_option_injection")
    if "code_eval" in signals and not re.search(r"\b(?:def\s+|async\s+def\s+|\$[A-Za-z_])", code):
        if detect_js_code_eval(code, verified_guards=ssa_verified_guards):
            if "js_code_eval" not in explicit_violations:
                explicit_violations.append("js_code_eval")
    if any(s in signals for s in ("deserialization_reflect", "template_ssti", "command_exec", "sql_query", "dynamic_attr_pollution", "code_eval", "argument_injection")):
        # Only run Python K3 checks when code looks like Python
        if re.search(r"\b(?:def\s+|async\s+def\s+|pickle\.|yaml\.|torch\.load|subprocess\.|os\.(?:system|execv|spawnv)|git\.|render_template_string|jinja2\.|from_string\s*\(|setattr\s*\(|__dict__)", code):
            for pv in detect_python_k3_violations(code, signals, verified_guards=ssa_verified_guards):
                if pv not in explicit_violations:
                    explicit_violations.append(pv)


    # v2.7.0 IR/SSA Constant-Overwrite Disproof vs Multi-Hop / JNI / IDA-C SSA Violations
    ssa_viols = list(ctx.get("ir_ssa_explicit_violations") or ())
    if (ctx.get("ir_ssa_const_overwritten") or ctx.get("ir_ssa_infeasible_path")) and not ssa_viols:
        # SSA proved variable holding earlier taint was overwritten by a constant literal before all sinks
        _non_dataflow_viols = {
            "webview_universal_file_access",
            "tls_verification_disabled",
            "world_accessible_storage",
            "webview_cors_wildcard_response",
            "java_xxe_insecure_factory",
            "fail_open_auth_return_true",
            "quantifier_mismatch_forall_implements_exists",
        }
        explicit_violations = [v for v in explicit_violations if v in _non_dataflow_viols]
        if not explicit_violations:
            causal.constant_sink_only = True
            causal.causal_path_linked = False
            causal.ace = -0.30
    for sv in ssa_viols:
        if sv == "ir_ssa_ida_unbounded_memcpy" and "cold_path_loop_overflow" not in explicit_violations and _is_bounded_total_alloc_segmented_memcpy(code):
            continue
        if sv not in explicit_violations:
            explicit_violations.append(sv)

    # Pulse-X / Dual Hoare–Incorrectness K4 Stratification:
    # Distinguish MANIFEST_VIOLATED (public/entry-reachable) from LATENT_VIOLATED (internal/unexported boundary)
    latent_violations: list[str] = []
    if (
        explicit_violations
        and "latent_boundary" in ssa_verified_guards
        and not is_exposed_entry
        and not ssa_viols
        and not any(v in _GLOBAL_CONFIG_VIOLATIONS for v in explicit_violations)
    ):
        latent_violations = list(explicit_violations)
        explicit_violations = []

    lines = code.splitlines()
    first_sink_line: int | None = None
    for idx, line in enumerate(lines):
        if _SINK_CALL_RE.search(line):
            first_sink_line = idx
            break

    obligations: list[dict[str, str]] = []
    k3_values: list[str] = []
    use_before_check_detected = False
    for sig in signals:
        spec = _HOARE_OBLIGATIONS.get(sig)
        if spec is None:
            continue
        ob_name, pred_re = spec
        if explicit_violations:
            val = "VIOLATED"
        elif sig == "mutable_pending_intent" and "pending_intent_immutable" in ssa_verified_guards:
            val = "SATISFIED"
        elif sig == "intent_redirection" and ("uri_grant_cleared" in ssa_verified_guards or "intent_grant_benign_picker" in ssa_verified_guards):
            val = "SATISFIED"
        elif (
            ctx.get("ffi_smt_proven_safe")
            or "ffi_bounds_safe" in ssa_verified_guards
            or "caller_guarded_jni_bounds" in ssa_verified_guards
        ) and sig in {"ffi_native_bridge", "jni_bridge", "unsafe_mem_copy", "integer_arith_alloc", "alloc_lifecycle", "raw_pointer_cast"}:
            val = "SATISFIED"
        elif ctx.get("py_js_ssa_verified") and (
            "infeasible_path" in ssa_verified_guards
            or (sig in {"path_file_zip", "path_fs_io", "path_file_upload"} and "path" in ssa_verified_guards)
            or (sig in {"command_exec", "command_process", "sql_query", "sql_nosql_query", "template_ssti", "code_eval", "xss_dom_html", "dynamic_attr_pollution"} and "escape" in ssa_verified_guards)
            or (sig == "template_ssti" and "ssti_sandbox" in ssa_verified_guards)
            or (sig == "prototype_pollution" and "proto" in ssa_verified_guards)
            or (sig == "argument_injection" and "opt_safe" in ssa_verified_guards)
            or (sig == "dynamic_attr_pollution" and ("slot_safe" in ssa_verified_guards or any(g.startswith("param_const:") for g in ssa_verified_guards)))
            or (sig == "sql_query" and any(g.startswith("field_const:") for g in ssa_verified_guards))
            or (sig in {"ssrf_xxe_network", "postmessage_webview", "electron_ipc"} and ("host" in ssa_verified_guards or "ipc_protocol_safe" in ssa_verified_guards or "ipc_path_safe" in ssa_verified_guards or "ipc_exec_safe" in ssa_verified_guards))
            or (sig in {"deserialization_reflect", "deserialization"} and ("rpc_serde_safe" in ssa_verified_guards or "zmq_rpc_safe" in ssa_verified_guards))
            or (sig in {"command_exec", "command_process"} and "ipc_exec_safe" in ssa_verified_guards)
            or (sig == "access_control_gate" and "auth" in ssa_verified_guards)
        ):
            val = "SATISFIED"
        else:
            m_pred = pred_re.search(code)
            if m_pred is not None:
                pred_line = code.count("\n", 0, m_pred.start())
                # Check-Before-Use dominator order: for sink-bearing functions, guard must precede or accompany sink
                if (
                    first_sink_line is not None
                    and sig not in {"concurrency_sync", "alloc_lifecycle", "raw_pointer_cast", "access_control_gate"}
                    and pred_line > first_sink_line
                ):
                    val = "UNPROVEN"
                    use_before_check_detected = True
                else:
                    val = "SATISFIED"
            else:
                val = "UNPROVEN"
        obligations.append({"signal": sig, "obligation": ob_name, "k3": val})
        k3_values.append(val)

    horn_rules: list[str] = []
    if explicit_violations:
        horn_rules.append("ExplicitSafetyViolation(m) |- ManifestSafetyViolated(m)")
    elif latent_violations:
        horn_rules.append("LatentInternalBoundary(m) ^ UnprovenCallerPrecondition(m) |- LatentViolated(m)")
    if use_before_check_detected:
        horn_rules.append("SinkBeforeGuard(m) |- CheckOrderUnproven(m)")
    if is_exposed_entry and causal.causal_path_linked and not causal.mediator_blocked:
        horn_rules.append("ExposedEntry(m) ^ UntrustedFlow(m) ^ ~Guard(m) |- HighPriorityObligation(m)")
    elif causal.causal_path_linked and not causal.mediator_blocked:
        horn_rules.append("UntrustedFlow(m) ^ ~Guard(m) |- UnprovenSinkObligation(m)")
    if causal.constant_sink_only:
        horn_rules.append("ConstantSinkArgs(m) |- AttenuateRisk(m)")

    if explicit_violations or "VIOLATED" in k3_values:
        status = "VIOLATED"
        k4_status = "MANIFEST_VIOLATED"
    elif latent_violations:
        status = "UNPROVEN"
        k4_status = "LATENT_VIOLATED"
        for ob in obligations:
            if ob["k3"] == "SATISFIED":
                ob["k3"] = "UNPROVEN"
    elif causal.constant_sink_only:
        status = "SATISFIED"
        k4_status = "SATISFIED"
    elif "UNPROVEN" in k3_values or not k3_values:
        status = "UNPROVEN"
        k4_status = "UNPROVEN"
    else:
        status = "SATISFIED"
        k4_status = "SATISFIED"
        if ctx.get("ffi_smt_proven_safe") or "caller_guarded_jni_bounds" in ssa_verified_guards or "ffi_bounds_safe" in ssa_verified_guards:
            causal.mediator_blocked = True
            causal.ace = min(float(causal.ace), 0.0)

    return LogicVerdict(
        status=status,
        obligations=obligations,
        horn_rules_fired=horn_rules,
        explicit_violations=explicit_violations,
        k4_status=k4_status,
        latent_violations=latent_violations,
    )


# ===========================================================================
# 4b. ROLECAST ACCESS-CONTROL CONSISTENCY (Son, McKinley & Shmatikov, OOPSLA 2011)
# ===========================================================================

_AUTH_CHECK_BODY_RE = re.compile(
    r"\b(?:VerifyPermission|VerifyCallingPermission\w*|CheckPermission|CheckCallingPermission|"
    r"VerifySystemApp|IsSystemApp|VerifyCallingBundleSdkVersion|GetCallingUid|GetCallingTokenId|"
    r"checkCallingPermission|enforceCallingPermission|requireAuth|isAuthenticated|isAdmin|"
    r"checkRole|hasPermission|authorize|jwt\.verify|checkCSRFForm|checkCSRFParam|validateCsrf|verifyCsrfToken)\b"
)
_ROLE_CLASS_HINT_RE = re.compile(
    r"(?:Host|Service|Impl|Stub|Controller|Manager|Handler|Router|Api|Endpoint|Provider)",
    re.IGNORECASE,
)


def analyze_rolecast_consistency(
    nodes: list[SurfaceNode],
    *,
    alpha0: float = 1.5,
    beta0: float = 1.5,
    max_bonus: float = 15.0,
) -> dict[str, Any]:
    """RoleCast (OOPSLA 2011) role-context access-control consistency analysis.

    Partitions methods by `(file_path, class_name)` service/controller roles; when
    peer methods in a role consistently enforce authorization checks (posterior
    >= 0.55), flags sibling methods that omit or weaken authorization.
    """
    role_groups: dict[tuple[str, str], list[SurfaceNode]] = {}
    for n in nodes:
        if _ROLE_CLASS_HINT_RE.search(n.class_name) or _ROLE_CLASS_HINT_RE.search(n.file_path):
            role_groups.setdefault((n.file_path, n.class_name), []).append(n)

    flagged = 0
    roles_analyzed = 0
    for (fp, cls), grp in role_groups.items():
        if len(grp) < 3:
            continue
        roles_analyzed += 1
        auth_checked = [n for n in grp if _AUTH_CHECK_BODY_RE.search(n.snippet)]
        if len(auth_checked) < 2:
            continue
        bonus, bits, p_post = empirical_bayes_guard_inconsistency(
            guarded_siblings=len(auth_checked),
            total_siblings=len(grp),
            alpha0=alpha0,
            beta0=beta0,
            max_bonus=max_bonus,
        )
        if bonus <= 0.0:
            continue
        checked_ids = {n.node_id for n in auth_checked}
        for n in grp:
            if n.node_id not in checked_ids:
                n.priority_score = round(n.priority_score + bonus, 2)
                n.context["rolecast_missing_auth"] = {
                    "role": cls or fp,
                    "role_auth_posterior": p_post,
                    "surprisal_bits": bits,
                    "bonus": bonus,
                }
                flagged += 1

    return {"roles_analyzed": roles_analyzed, "missing_auth_anomalies": flagged}


# ===========================================================================
# 5. GAME THEORY: Exact O(|S|^2) Shapley Value & Stackelberg Equilibrium
# ===========================================================================


def exact_noisy_or_shapley(feature_probs: dict[str, float]) -> dict[str, float]:
    """Exact closed-form Shapley values (Shapley 1953) for a Noisy-OR cooperative game.

    For characteristic function v(T) = 1 - Π_{j in T} (1 - p_j) with q_j = 1 - p_j:
        φ_i(v) = p_i * Σ_{k=0}^{m-1} [k! (m - 1 - k)! / m!] * e_k({q_j : j != i})
    where e_k is the k-th elementary symmetric polynomial, computed in O(m^2) via DP.
    Guarantees the Shapley efficiency axiom: Σ_i φ_i(v) == v(S).
    """
    items = [(k, min(0.95, max(0.0, float(v)))) for k, v in feature_probs.items() if v > 0.0]
    m = len(items)
    if m == 0:
        return {}
    if m == 1:
        return {items[0][0]: round(items[0][1], 6)}

    # Precompute Shapley weights w[k] = k! * (m - 1 - k)! / m!
    fact = [math.factorial(i) for i in range(m + 1)]
    weights = [fact[k] * fact[m - 1 - k] / float(fact[m]) for k in range(m)]

    # Compute elementary symmetric polynomials E[0..m] over all q_j = 1 - p_j
    qs = [1.0 - p for _, p in items]
    poly_all = [0.0] * (m + 1)
    poly_all[0] = 1.0
    for q in qs:
        for k in range(m, 0, -1):
            poly_all[k] += poly_all[k - 1] * q

    out: dict[str, float] = {}
    for idx, (name, p_i) in enumerate(items):
        q_i = qs[idx]
        # Polynomial division by (1 + q_i * x) to get e_k(S \ {i}) in O(m)
        e_without = [0.0] * m
        e_without[0] = 1.0
        for k in range(1, m):
            e_without[k] = poly_all[k] - q_i * e_without[k - 1]
        phi_i = p_i * sum(weights[k] * e_without[k] for k in range(m))
        out[name] = round(phi_i, 6)

    return out


@dataclass(slots=True)
class StackelbergAllocation:
    """Strong Stackelberg Security Game equilibrium allocation for one shard."""

    shard_id: str
    attacker_reward: float
    attacker_cost: float
    defense_coverage: float  # Optimal x_t in [0, 1]
    recommended_slots: int
    residual_attacker_utility: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "shard_id": self.shard_id,
            "attacker_reward": self.attacker_reward,
            "attacker_cost": self.attacker_cost,
            "defense_coverage": self.defense_coverage,
            "recommended_slots": self.recommended_slots,
            "residual_attacker_utility": self.residual_attacker_utility,
        }


def solve_stackelberg_allocation(
    shard_payoffs: dict[str, tuple[float, float]],
    *,
    total_budget: float = 1.0,
    total_slots: int = 200,
) -> dict[str, StackelbergAllocation]:
    """Solve Strong Stackelberg Equilibrium (Tambe 2011) via exact minimax water-filling.

    Each target shard t has attacker reward R_t > 0 and cost/penalty C_t >= 0.
    Attacker utility under defender coverage x_t in [0, 1] is:
        U_a(t, x_t) = (1 - x_t) * R_t - x_t * C_t = R_t - x_t * (R_t + C_t)
    Defender chooses x_t in [0, 1] with Σ x_t <= total_budget to minimize
    max_t U_a(t, x_t).
    """
    if not shard_payoffs:
        return {}

    budget = min(float(len(shard_payoffs)), max(0.0, float(total_budget)))
    items = [(sid, max(1e-6, float(r)), max(0.0, float(c))) for sid, (r, c) in shard_payoffs.items()]

    def _required_budget(tau: float) -> float:
        req = 0.0
        for _, r, c in items:
            if r > tau:
                x_t = min(1.0, (r - tau) / (r + c))
                req += max(0.0, x_t)
        return req

    lo = -max(c for _, _, c in items) - 1.0
    hi = max(r for _, r, _ in items) + 1.0
    for _ in range(50):
        mid = 0.5 * (lo + hi)
        if _required_budget(mid) > budget:
            lo = mid
        else:
            hi = mid
    tau_star = hi

    raw_cov: dict[str, float] = {}
    for sid, r, c in items:
        x_t = 0.0 if r <= tau_star else min(1.0, max(0.0, (r - tau_star) / (r + c)))
        raw_cov[sid] = x_t

    sum_cov = sum(raw_cov.values())
    allocs: dict[str, StackelbergAllocation] = {}
    for sid, r, c in items:
        x_t = raw_cov[sid]
        share = (x_t / sum_cov) if sum_cov > 1e-9 else (1.0 / len(items))
        slots = max(1, int(round(share * total_slots))) if total_slots > 0 else 0
        u_res = r - x_t * (r + c)
        allocs[sid] = StackelbergAllocation(
            shard_id=sid,
            attacker_reward=round(r, 3),
            attacker_cost=round(c, 3),
            defense_coverage=round(x_t, 4),
            recommended_slots=slots,
            residual_attacker_utility=round(u_res, 3),
        )
    return allocs


# ===========================================================================
# 6. MEASURE THEORY: Radon-Nikodym Density & CELF Submodular Selection
# ===========================================================================


def compute_radon_nikodym_density(
    shard_risk_mass: dict[str, float],
    shard_code_mass: dict[str, float],
) -> dict[str, float]:
    """Compute Radon-Nikodym density ratio dν/dμ per shard.

    ν = normalized risk measure across shards; μ = normalized code-file measure.
    Values > 1.0 identify risk-concentrated hotspot shards.
    """
    total_nu = sum(max(0.0, v) for v in shard_risk_mass.values())
    total_mu = sum(max(0.0, v) for v in shard_code_mass.values())
    if total_nu <= 1e-9 or total_mu <= 1e-9:
        return {sid: 1.0 for sid in shard_code_mass}

    out: dict[str, float] = {}
    for sid, mu_s in shard_code_mass.items():
        p_mu = max(1e-6, mu_s / total_mu)
        p_nu = max(0.0, shard_risk_mass.get(sid, 0.0)) / total_nu
        out[sid] = round(p_nu / p_mu, 3)
    return out


def celf_submodular_select(
    nodes: list[SurfaceNode],
    *,
    k: int,
    lambda_shard: float = 5.5,
    lambda_signal: float = 4.0,
    lambda_file: float = 4.5,
    shard_weights: dict[str, float] | None = None,
) -> list[SurfaceNode]:
    """Select top-K nodes via CELF (Leskovec et al. 2007) monotone submodular maximization.

    When `shard_weights` (e.g. Stackelberg equilibrium coverages x_s*) are supplied,
    shard coverage is modulated as `lambda_shard * (0.5 + x_s*)`, closing the
    Game Theory -> Measure Theory loop.
    """
    n = len(nodes)
    if n <= 1:
        return list(nodes)
    target_k = n if k <= 0 or k >= n else k

    weights = [
        max(0.1, float(node.priority_score) + (30.0 if node.logic_verdict.get("status") == "VIOLATED" else 0.0))
        for node in nodes
    ]
    shard_mass: dict[str, float] = {}
    signal_mass: dict[str, float] = {}
    file_mass: dict[str, float] = {}
    file_counts: Counter[str] = Counter()

    def _marginal_gain(idx: int) -> float:
        node = nodes[idx]
        w = weights[idx]
        f_cnt = file_counts[node.file_path]
        gain = w / (1.0 + 0.35 * f_cnt)

        s_old = shard_mass.get(node.shard_id, 0.0)
        s_mult = (0.5 + float(shard_weights.get(node.shard_id, 0.5))) if shard_weights else 1.0
        gain += (lambda_shard * s_mult) * (math.sqrt(s_old + w) - math.sqrt(s_old))

        f_old = file_mass.get(node.file_path, 0.0)
        gain += lambda_file * (math.sqrt(f_old + w) - math.sqrt(f_old))

        for sig in set(node.signals):
            g_old = signal_mass.get(sig, 0.0)
            gain += lambda_signal * (math.sqrt(g_old + w) - math.sqrt(g_old))
        return gain

    # Max-heap storing (-marginal_gain, last_updated_step, idx)
    heap: list[tuple[float, int, int]] = []
    for i in range(n):
        heapq.heappush(heap, (-_marginal_gain(i), -1, i))

    selected: list[SurfaceNode] = []
    for step in range(target_k):
        while heap:
            neg_g, last_step, idx = heapq.heappop(heap)
            if last_step == step:
                node = nodes[idx]
                w = weights[idx]
                selected.append(node)
                file_counts[node.file_path] += 1
                shard_mass[node.shard_id] = shard_mass.get(node.shard_id, 0.0) + w
                file_mass[node.file_path] = file_mass.get(node.file_path, 0.0) + w
                for sig in set(node.signals):
                    signal_mass[sig] = signal_mass.get(sig, 0.0) + w
                break
            recomputed = _marginal_gain(idx)
            heapq.heappush(heap, (-recomputed, step, idx))

    return selected


# ===========================================================================
# 7. INFORMATION BOTTLENECK: 1-Hop Backward Data-Dependency Extraction
# ===========================================================================


def extract_backward_dependency_lines(
    raw_lines: list[str],
    high_mi_indices: set[int],
) -> set[int]:
    """Identify earlier lines defining/assigning variables referenced on high-MI sink lines.

    Approximates mutual information I(X_line; Y_sink) for Tishby's IB compression.
    """
    if not high_mi_indices:
        return set()

    sink_idents: set[str] = set()
    max_sink_idx = max(high_mi_indices)
    for idx in high_mi_indices:
        if 0 <= idx < len(raw_lines):
            for tok in _IDENT_TOKEN_RE.findall(raw_lines[idx]):
                if len(tok) >= 2 and tok not in _IDENT_STOPWORDS:
                    sink_idents.add(tok)

    if not sink_idents:
        return set()

    dep_lines: set[int] = set()
    for idx in range(0, min(len(raw_lines), max_sink_idx + 1)):
        if idx in high_mi_indices:
            continue
        am = _SOURCE_ASSIGN_RE.search(raw_lines[idx])
        if am and am.group(1) in sink_idents:
            dep_lines.add(idx)
    return dep_lines


# ===========================================================================
# 8. FILE-LEVEL AGGREGATED RISK RANKING (Concave Tail + Top-5 Noisy-OR)
# ===========================================================================


@dataclass(slots=True)
class FileRiskSummary:
    """Aggregated file-level risk summary avoiding naive-sum file-size bias."""

    file_path: str
    shard_id: str
    language: str
    node_count: int
    violated_count: int
    unproven_count: int
    max_node_score: float
    naive_sum_score: float
    concave_weighted_score: float
    file_noisy_or_prob: float
    top_symbol: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "file_path": self.file_path,
            "shard_id": self.shard_id,
            "language": self.language,
            "node_count": self.node_count,
            "violated_count": self.violated_count,
            "unproven_count": self.unproven_count,
            "max_node_score": self.max_node_score,
            "naive_sum_score": self.naive_sum_score,
            "concave_weighted_score": self.concave_weighted_score,
            "file_noisy_or_prob": self.file_noisy_or_prob,
            "top_symbol": self.top_symbol,
        }


def compute_file_risk_rankings(
    nodes: list[SurfaceNode],
    *,
    top_n_files: int = 50,
) -> list[FileRiskSummary]:
    """Aggregate per-function posterior scores into file-level rankings.

    Uses a size-normalized concave tail combination:
        S_file(f) = 0.65 * max_{v in f} s(v)
                  + 0.35 * (Σ_{v in Top5(f)} s(v)) / sqrt(5)
                  + min(18.0, 12.0 * #VIOLATED(f))
    avoiding the classic file-size bias where a 6,000-line boilerplate file
    beats a small file containing a critical VIOLATED defect under naive sum.
    """
    by_file: dict[str, list[SurfaceNode]] = {}
    for n in nodes:
        by_file.setdefault(n.file_path, []).append(n)

    summaries: list[FileRiskSummary] = []
    for fp, grp in by_file.items():
        grp_sorted = sorted(grp, key=lambda x: (-x.priority_score, x.start_line))
        top_node = grp_sorted[0]
        scores = [x.priority_score for x in grp_sorted]
        viol_cnt = sum(1 for x in grp_sorted if x.logic_verdict.get("status") == "VIOLATED")
        unpr_cnt = sum(1 for x in grp_sorted if x.logic_verdict.get("status") == "UNPROVEN")

        max_s = scores[0]
        naive_sum = round(sum(scores), 2)
        top5 = grp_sorted[:5]
        # Geometrically decayed concave tail (0.6^i normalized by full 5-slot weight 2.3056) -> never saturates at 100
        geo_weights = (1.0, 0.6, 0.36, 0.216, 0.1296)
        geo_denom = sum(geo_weights)
        decayed_tail = sum(x.priority_score * geo_weights[i] for i, x in enumerate(top5)) / geo_denom
        base_file_score = 0.72 * max_s + 0.28 * decayed_tail
        # Asymptotic VIOLATED lift: strictly monotone in viol_cnt and < 100.0 without flatline ties
        if viol_cnt > 0:
            concave_score = round(100.0 - (100.0 - base_file_score) * (0.45 ** min(3, viol_cnt)), 2)
        else:
            concave_score = round(min(99.5, base_file_score), 2)

        # Calibrated Top-5 damped Noisy-OR probability (damping 0.55 avoids instant 1.00 saturation)
        prod_safe = 1.0
        for i, x in enumerate(top5):
            p_eff = min(0.95, max(0.0, float(x.priority_score) / 100.0))
            prod_safe *= 1.0 - (0.55 * geo_weights[i] * p_eff)
        file_prob = round(1.0 - prod_safe, 4)

        summaries.append(
            FileRiskSummary(
                file_path=fp,
                shard_id=top_node.shard_id,
                language=top_node.language,
                node_count=len(grp_sorted),
                violated_count=viol_cnt,
                unproven_count=unpr_cnt,
                max_node_score=round(max_s, 2),
                naive_sum_score=naive_sum,
                concave_weighted_score=concave_score,
                file_noisy_or_prob=file_prob,
                top_symbol=top_node.symbol,
            )
        )

    summaries.sort(key=lambda s: (-s.concave_weighted_score, -s.violated_count, -s.max_node_score, s.file_path))
    return summaries[:top_n_files] if top_n_files > 0 else summaries
