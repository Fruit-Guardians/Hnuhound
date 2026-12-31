"""Probability & Empirical Bayes: signal priors, impact/risk scoring, Noisy-OR, and Beta-Binomial shrinkage."""

from __future__ import annotations

import math

from ..models import SurfaceNode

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
    "authz_missing_auth_vs_siblings": 0.54,
    "authz_missing_role_vs_siblings": 0.50,
    "authz_missing_ownership_idor": 0.52,
    "template_ssti": 0.54,
    "go_ssti": 0.54,
    "go_zip_slip": 0.48,
    "go_open_redirect": 0.38,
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
    "authz_missing_auth_vs_siblings": 88.0,
    "authz_missing_role_vs_siblings": 84.0,
    "authz_missing_ownership_idor": 86.0,
    "template_ssti": 92.0,
    "go_ssti": 90.0,
    "go_zip_slip": 86.0,
    "go_open_redirect": 74.0,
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
    "js_ssti_template_injection": 94.0,
    "java_ssti_or_el_injection": 95.0,
    "php_ssti_template_injection": 94.0,
    "go_ssti_template_injection": 90.0,
    "js_unsafe_deserialization": 94.0,
    "java_unsafe_deserialization_framework": 95.0,
    "php_unsafe_deserialization": 94.0,
    "framework_ssrf_unvalidated_url": 88.0,
    "framework_open_redirect": 76.0,
    "js_orm_raw_sql_injection": 91.0,
    "go_orm_raw_sql_injection": 91.0,
    "java_orm_raw_sql_injection": 91.0,
    "php_orm_raw_sql_injection": 91.0,
    "python_archive_zip_slip": 89.0,
    "go_archive_zip_slip": 89.0,
    "js_archive_zip_slip": 89.0,
    "php_unrestricted_file_upload": 92.0,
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
