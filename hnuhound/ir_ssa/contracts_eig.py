"""Pure-Python Pass 3a Android IPC Extra-key pairing, Pass 3b JNI BoundaryContracts, and Pass 3c Shannon EIG ranker."""

from __future__ import annotations

import math
from typing import Any

from .domain import (
    _py_bin_entropy_bits,
    _py_describe_taint_profile,
    _py_is_sink_blocked_by_profile_or_lock,
    _py_req_guards_set,
)


def finalize_py_contracts_and_eig(
    *,
    funcs: list[dict[str, Any]],
    sccs: list[list[int]],
    summaries: list[dict[str, Any]],
    all_ipc_dispatches_py: list[dict[str, Any]],
    all_ext_obs_py: list[dict[str, Any]],
    boundary_contracts_py: list[dict[str, Any]],
    findings: list[dict[str, Any]],
    disproofs: list[dict[str, Any]],
    verified_guards_out: list[dict[str, Any]],
    jni_links: list[dict[str, Any]],
    c_by_name: dict[str, int],
    jni_numeric_c_params_py: dict[int, set[int]],
    trans_subtypes_py: dict[str, list[str]],
    cha_rta_edges_py: int,
    closures_lowered_py: int,
    exp_short: set[str],
    unexp_short: set[str],
) -> dict[str, Any]:
    # Pass 3a: Cross-Component Android Intent Extra-Key & Data-URI BoundaryContract Solver
    funcs_by_short_cls_py: dict[str, list[int]] = {}
    for fn_m in funcs:
        if fn_m["lang"] == "java" and fn_m["class_name"] and not fn_m.get("is_closure"):
            funcs_by_short_cls_py.setdefault(fn_m["class_name"].split("$", 1)[0], []).append(fn_m["id"])

    ipc_extra_pairs_matched_py = 0
    seen_bc_keys_py: set[tuple[str, str, str, str]] = set()
    for disp in all_ipc_dispatches_py:
        efn = funcs[disp["entry_fid"]]
        if efn["class_name"].split("$", 1)[0] in unexp_short and efn["class_name"].split("$", 1)[0] not in exp_short:
            continue
        for tfid_i in funcs_by_short_cls_py.get(disp["target_cls"], ()):
            tfn = funcs[tfid_i]
            for ik_s in summaries[tfid_i]["intent_key_to_sinks"]:
                if ik_s["extra_key"] != disp["extra_key"]:
                    continue
                ipc_extra_pairs_matched_py += 1
                comb_g_i = set(disp["guards"]) | set(ik_s["guards"])
                req_g_i = {
                    "path_file_io": "path",
                    "web_view_load": "host",
                    "intent_redirect": "host",
                    "command_exec": "escape",
                    "sql_raw": "escape",
                }.get(ik_s["sink_kind"], "upper")
                blocked_p = _py_is_sink_blocked_by_profile_or_lock(
                    disp["vuln_mask"],
                    disp["char_mask"],
                    disp["url_host_locked"],
                    False,
                    False,
                    ik_s["sink_kind"],
                    ik_s.get("sink_api", ""),
                )
                guarded_p = bool(comb_g_i & _py_req_guards_set(ik_s["sink_kind"]))
                st_str = "discharged_by_profile" if blocked_p else ("guarded_by_contract" if guarded_p else "violated")
                bck = (efn["symbol"], tfn["symbol"], disp["extra_key"], st_str)
                if bck not in seen_bc_keys_py:
                    seen_bc_keys_py.add(bck)
                    boundary_contracts_py.append(
                        {
                            "contract_kind": "android_intent_ipc",
                            "source_symbol": efn["symbol"],
                            "target_symbol": tfn["symbol"],
                            "channel_keys": [disp["extra_key"]],
                            "taint_profile": _py_describe_taint_profile(disp["vuln_mask"], disp["char_mask"], disp["url_host_locked"]),
                            "guards_applied": sorted(comb_g_i),
                            "status": st_str,
                        }
                    )
                if not blocked_p and not guarded_p:
                    sfn_i = funcs[ik_s["sink_fid"]]
                    ep_i = sfn_i.get("enclosing_parent")
                    findings.append(
                        {
                            "violation_kind": "ir_ssa_cross_component_ipc_taint_to_sink",
                            "sink_kind": ik_s["sink_kind"],
                            "sink_signal": ik_s["sink_sig"],
                            "entry_symbol": efn["symbol"],
                            "entry_class": efn["class_name"],
                            "entry_method": efn["method_name"],
                            "entry_rel_path": efn["rel_path"],
                            "entry_start_line": efn["start_line"],
                            "entry_end_line": efn["end_line"],
                            "entry_language": efn["lang"],
                            "sink_symbol": ep_i[0] if ep_i else sfn_i["symbol"],
                            "sink_class": sfn_i["class_name"],
                            "sink_method": ep_i[1] if ep_i else sfn_i["method_name"],
                            "sink_rel_path": sfn_i["rel_path"],
                            "sink_start_line": ep_i[2] if ep_i else sfn_i["start_line"],
                            "sink_end_line": ep_i[3] if ep_i else sfn_i["end_line"],
                            "sink_line": ik_s["sink_line"],
                            "sink_language": sfn_i["lang"],
                            "hop_count": disp["hops"] + ik_s["hops"] + 1,
                            "crosses_jni": False,
                            "via_field_or_offset": f"intent_extra:{disp['extra_key']}",
                            "guard_note": "cross_component_ipc_extra_contract_violation",
                            "witness_chain": [
                                {"symbol": efn["symbol"], "rel_path": efn["rel_path"], "line": disp["source_line"], "role": "entry_source", "detail": f"reads untrusted `{disp['source_label']}`"},
                                *disp["steps"],
                                {"symbol": tfn["symbol"], "rel_path": tfn["rel_path"], "line": tfn["start_line"], "role": "ipc_boundary_receive", "detail": f"receives Intent extra `{disp['extra_key']}` in `{tfn['symbol']}`"},
                                *ik_s["steps"],
                            ],
                        }
                    )

    # Pass 3b: Record JNI BoundaryContractRecords (`jni_java_to_native` & `jni_native_to_java_upcall`)
    jni_upcalls_linked_py = 0
    for jl in jni_links:
        is_up = jl["binding_kind"] == "jni_upcall"
        if is_up:
            jni_upcalls_linked_py += 1
        j_short = jl["java_class"].rsplit(".", 1)[-1]
        src_s = jl["native_func"] if is_up else f"{j_short}.{jl['java_method']}"
        dst_s = f"{j_short}.{jl['java_method']}" if is_up else jl["native_func"]
        prof_s = "jni_ref_bridge"
        st_j = "linked"
        g_j: list[str] = []
        if not is_up and jl["native_func"] in c_by_name:
            cfid_j = c_by_name[jl["native_func"]]
            if cfid_j in jni_numeric_c_params_py:
                prof_s = "numeric_jint_constrained"
            if summaries[cfid_j]["param_to_sinks"]:
                st_j = "active_sink_summary"
            for gm_s in summaries[cfid_j]["normal_exit_param_guards"].values():
                for gn_s in gm_s:
                    if gn_s not in g_j:
                        g_j.append(gn_s)
        if len(boundary_contracts_py) < 128:
            boundary_contracts_py.append(
                {
                    "contract_kind": "jni_native_to_java_upcall" if is_up else "jni_java_to_native",
                    "source_symbol": src_s,
                    "target_symbol": dst_s,
                    "channel_keys": [jl["binding_kind"]],
                    "taint_profile": prof_s,
                    "guards_applied": sorted(g_j),
                    "status": st_j,
                }
            )

    # Pass 3c: Shannon EIG External Library Summary Ranker
    ext_agg_py: dict[str, list[Any]] = {}
    for obs in all_ext_obs_py:
        ent = ext_agg_py.setdefault(
            obs["ext_symbol"],
            [obs["owner_type"], obs["method_name"], obs["arity"], 0, 0, 0, set()],
        )
        if obs["sink_kind"]:
            ent[4] += 1
            ent[6].add(obs["sink_kind"])
        else:
            ent[3] += 1
            if obs["in_branch_guard"]:
                ent[5] += 1

    external_eig_py: list[dict[str, Any]] = []
    for ext_sym, (own_t, meth_n, ar_v, c_cnt, s_cnt, g_cnt, dsinks) in ext_agg_py.items():
        ml = meth_n.lower()
        if ml.startswith(("sanitize", "escape", "clean", "encode", "quote")):
            inf_role = "candidate_sanitizer_guard"
            priors = [0.25, 0.65, 0.10]
            p_prior = 0.48
            sugg = {"role": "sanitizer", "guards": ["escape", "path"], "clear_chars": ["shell_meta", "sql_quote", "html_js", "path_sep"]}
        elif ml.startswith(("isvalid", "validate", "verify", "check")) or g_cnt > 0:
            inf_role = "candidate_validator_predicate"
            priors = [0.20, 0.70, 0.10]
            p_prior = 0.45
            sugg = {"role": "validator", "guards": ["path", "host", "escape"]}
        elif ml.startswith(("toint", "parseint", "parselong")) or "hash" in ml:
            inf_role = "numeric_coercion"
            priors = [0.15, 0.60, 0.25]
            p_prior = 0.35
            sugg = {"role": "numeric_coercion"}
        else:
            inf_role = "taint_passthrough"
            priors = [0.72, 0.13, 0.15]
            p_prior = 0.56
            sugg = {"role": "passthrough"}
        h_before = _py_bin_entropy_bits(p_prior)
        h_after = (
            priors[0] * _py_bin_entropy_bits(min(p_prior + 0.36, 0.96))
            + priors[1] * _py_bin_entropy_bits(max(p_prior * 0.12, 0.03))
            + priors[2] * _py_bin_entropy_bits(0.02)
        )
        single_mi = max(h_before - h_after, 0.05)
        imp_mult = 1.45 if dsinks else 0.85
        p_weight = max(math.log1p(max(c_cnt, 1)) + 1.6 * s_cnt + 0.9 * g_cnt, 0.6)
        eig_bits = round(single_mi * imp_mult * p_weight, 4)
        external_eig_py.append(
            {
                "rank": 0,
                "external_symbol": ext_sym,
                "owner_type": own_t,
                "method_name": meth_n,
                "arity": ar_v,
                "eig_bits": eig_bits,
                "call_sites_count": max(c_cnt, 1),
                "affected_sink_paths": s_cnt,
                "downstream_sinks": sorted(dsinks),
                "inferred_role": inf_role,
                "prior_probs": priors,
                "suggested_contract": sugg,
            }
        )
    external_eig_py.sort(key=lambda r: (-r["eig_bits"], r["external_symbol"]))
    ext_eig_total = len(external_eig_py)
    external_eig_py = external_eig_py[:32]
    for i_e, rec_e in enumerate(external_eig_py, start=1):
        rec_e["rank"] = i_e

    dedup_findings: list[dict[str, Any]] = []
    seen_k: set[tuple[str, str, str]] = set()
    for fnd in findings:
        k = (fnd["entry_symbol"], fnd["sink_symbol"], fnd["violation_kind"])
        if k not in seen_k:
            seen_k.add(k)
            dedup_findings.append(fnd)

    return {
        "stats": {
            "functions_lowered": len(funcs),
            "scc_count": len(sccs),
            "jni_bridges_linked": len(jni_links),
            "max_chain_hops": max((x["hop_count"] for x in dedup_findings), default=0),
            "findings_count": len(dedup_findings),
            "ssa_const_disproofs_count": len(disproofs),
            "verified_guard_functions_count": len(verified_guards_out),
            "polymorphic_types_indexed": len(trans_subtypes_py),
            "cha_rta_call_edges": cha_rta_edges_py,
            "closures_lowered": closures_lowered_py,
            "callback_summaries_inferred": sum(1 for s in summaries if s["callback_effects"]),
            "boundary_contracts_verified": len(boundary_contracts_py),
            "ipc_extra_pairs_matched": ipc_extra_pairs_matched_py,
            "jni_upcalls_linked": jni_upcalls_linked_py,
            "external_eig_candidates_count": ext_eig_total,
        },
        "findings": dedup_findings,
        "ssa_const_disproofs": disproofs,
        "verified_guards": verified_guards_out,
        "jni_links": jni_links,
        "boundary_contracts": boundary_contracts_py,
        "external_eig_summaries": external_eig_py,
    }

