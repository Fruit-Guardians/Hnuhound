"""Pure-Python Pass 3a Android IPC Extra-key pairing, Pass 3b JNI BoundaryContracts,
Pass 3c Shannon EIG ranker, and static Auto-Verification Gate for Round-2 closed-loop solving."""

from __future__ import annotations

import math
from typing import Any

from .domain import (
    _PY_SINK_KIND_SIG,
    _py_bin_entropy_bits,
    _py_describe_taint_profile,
    _py_is_sink_blocked_by_profile_or_lock,
    _py_req_guards_set,
)


def _py_infer_external_sink_spec(owner_t: str, meth_n: str, arity: int) -> tuple[str, int] | None:
    if arity <= 0:
        return None
    dot_short = owner_t.rsplit(".", 1)[-1]
    short_own = dot_short.rsplit("::", 1)[-1]
    if meth_n in {"execSQL", "rawQuery", "compileStatement", "createNativeQuery", "createSQLQuery"}:
        return ("sql_raw", 0)
    if meth_n in {"execute", "executeQuery", "executeUpdate", "batchUpdate", "query", "queryForObject", "queryForList", "update"} and short_own in {
        "SupportSQLiteDatabase",
        "SQLiteDatabase",
        "JdbcTemplate",
        "NamedParameterJdbcTemplate",
        "Statement",
        "Connection",
    }:
        return ("sql_raw", 0)
    if meth_n in {"load", "loadAll", "loadAs"} and short_own == "Yaml" and (arity == 1 or meth_n != "loadAs"):
        return ("deserialization", 0)
    if meth_n == "lookup" and short_own in {"InitialContext", "DirContext", "InitialDirContext"}:
        return ("deserialization", 0)
    if meth_n == "setDataSourceName" and short_own == "JdbcRowSetImpl":
        return ("deserialization", 0)
    if meth_n == "readObject" and short_own == "XMLDecoder":
        return ("deserialization", 0)
    if meth_n == "load" and ("torch::jit" in owner_t or short_own == "jit"):
        return ("path_file_io", 0)
    if meth_n in {"writeStringToFile", "writeByteArrayToFile", "forceDelete"} and short_own == "FileUtils":
        return ("path_file_io", 0)
    if meth_n in {"copyFile", "copyInputStreamToFile"} and short_own == "FileUtils" and arity >= 2:
        return ("path_file_io", 1)
    if meth_n == "execute" and ("commons.exec" in owner_t or short_own == "DefaultExecutor"):
        return ("command_exec", 0)
    return None


def _py_infer_domain_sanitizer_spec(owner_t: str, meth_n: str) -> tuple[list[str], list[str]] | None:
    ml = meth_n.lower()
    short_own = owner_t.rsplit(".", 1)[-1]
    if ml.startswith(("escapehtml", "forhtml", "htmlescape", "escapexml")) or (short_own == "Builder" and meth_n == "escape"):
        return ([], ["html_js"])
    if ml.startswith("escapesql") or ml in {"sqlescapestring", "quoteidentifier"}:
        return (["escape"], ["sql_quote"])
    if ml.startswith("escapeshell") or ml in {"quoteargument", "shellquote"}:
        return (["escape"], ["shell_meta"])
    if ml.startswith("sanitizefilename") or ml == "cleanpath" or (short_own == "FilenameUtils" and meth_n == "getName"):
        return (["path"], ["path_sep"])
    if ml.startswith(("sanitize", "escape", "encode", "quote")):
        return (["escape"], ["shell_meta", "sql_quote", "html_js"])
    return None


def _py_infer_domain_validator_guards(meth_n: str, arity: int) -> list[str] | None:
    if arity <= 0:
        return None
    ml = meth_n.lower()
    if not ml.startswith(
        (
            "isvalid",
            "validate",
            "verify",
            "checkpath",
            "checkhost",
            "checkurl",
            "checkdomain",
            "checkpermission",
            "enforcepermission",
            "assertvalid",
        )
    ):
        return None
    if any(k in ml for k in ("path", "file", "entry", "dir")):
        return ["path"]
    if any(k in ml for k in ("host", "url", "domain", "origin", "uri")):
        return ["host"]
    if any(k in ml for k in ("sql", "cmd", "shell", "command")):
        return ["escape"]
    if any(k in ml for k in ("permission", "caller", "signature", "auth")):
        return ["auth"]
    return ["path", "host", "escape"]


def _py_is_high_confidence_data_passthrough(owner_t: str, meth_n: str, arity: int, affected_sink_paths: int) -> bool:
    ml = meth_n.lower()
    if (
        ml
        in {
            "equals",
            "equalsignorecase",
            "contains",
            "containskey",
            "containsvalue",
            "startswith",
            "endswith",
            "isempty",
            "isblank",
            "matches",
            "size",
            "length",
            "count",
            "exists",
        }
        or ml.startswith("has")
        or ml.startswith("is")
    ):
        return False
    if affected_sink_paths >= 1:
        return True
    short_own = owner_t.rsplit(".", 1)[-1].rsplit("::", 1)[-1]
    if meth_n in {
        "GetStringFromJString",
        "GetStringUTFChars",
        "GetVecFromJStringArray",
        "jstring2string",
        "jstringToStdString",
        "getParcelable",
        "getParcelableExtra",
        "getSerializable",
        "getSerializableExtra",
        "getOptionValue",
        "getOptionValues",
        "getLaunchIntentForPackage",
        "getPathFileSaved",
        "getPrefixFileSaved",
        "toArray",
        "item",
        "getTextContent",
        "getAttribute",
        "readFileToString",
        "fromJson",
        "readTree",
        "getAsString",
    }:
        return True
    if meth_n == "toString" and short_own == "IOUtils" and arity >= 1:
        return True
    if arity == 0 and ml.startswith(("getpath", "geturl", "geturi", "getcommand", "getquery", "getsql", "getfile")):
        return True
    return False


def rank_and_verify_py_eig_summaries(
    all_ext_obs_py: list[dict[str, Any]],
    user_supplied: dict[str, dict[str, Any]],
    enable_auto_verify: bool = True,
) -> tuple[int, list[dict[str, Any]], dict[str, dict[str, Any]]]:
    ext_agg_py: dict[str, list[Any]] = {}
    for obs in all_ext_obs_py:
        ent = ext_agg_py.setdefault(
            obs["ext_symbol"],
            [obs["owner_type"], obs["method_name"], obs["arity"], 0, 0, 0, set()],
        )
        if obs["arity"] > ent[2]:
            ent[2] = obs["arity"]
        if obs["sink_kind"]:
            ent[4] += 1
            ent[6].add(obs["sink_kind"])
        else:
            ent[3] += 1
            if obs["in_branch_guard"]:
                ent[5] += 1

    pending: list[tuple[dict[str, Any], dict[str, Any] | None]] = []
    for ext_sym, (own_t, meth_n, ar_v, c_cnt, s_cnt, g_cnt, dsinks) in ext_agg_py.items():
        ml = meth_n.lower()
        dsinks_set = set(dsinks)
        sink_sp = _py_infer_external_sink_spec(own_t, meth_n, ar_v)
        san_sp = _py_infer_domain_sanitizer_spec(own_t, meth_n)
        val_gs = _py_infer_domain_validator_guards(meth_n, ar_v)

        if sink_sp is not None:
            sk_name, s_arg = sink_sp
            if sk_name in _PY_SINK_KIND_SIG:
                dsinks_set.add(_PY_SINK_KIND_SIG[sk_name][1])
            inf_role = "candidate_external_sink"
            priors = [0.82, 0.08, 0.10]
            p_prior = 0.64
            sugg: dict[str, Any] = {"role": "sink", "sink_kind": sk_name, "sink_arg": s_arg}
            ver_opt: dict[str, Any] | None = dict(sugg)
            ver_lbl = "auto_verified_sink"
        elif san_sp is not None:
            g_v, c_v = san_sp
            inf_role = "candidate_sanitizer_guard"
            priors = [0.25, 0.65, 0.10]
            p_prior = 0.48
            sugg = {"role": "sanitizer", "guards": g_v, "clear_chars": c_v}
            ver_opt = dict(sugg)
            ver_lbl = "auto_verified_sanitizer"
        elif val_gs is not None:
            inf_role = "candidate_validator_predicate"
            priors = [0.20, 0.70, 0.10]
            p_prior = 0.45
            sugg = {"role": "validator", "guards": val_gs}
            ver_opt = dict(sugg)
            ver_lbl = "auto_verified_validator"
        elif (
            ml.startswith(("toint", "tolong", "parseint", "parselong"))
            or ml == "ordinal"
            or meth_n in {"GetVecFromJLongArray", "GetVecFromJIntArray", "GetVecFromJFloatArray"}
            or "hash" in ml
        ):
            inf_role = "numeric_coercion"
            priors = [0.15, 0.60, 0.25]
            p_prior = 0.35
            sugg = {"role": "numeric_coercion"}
            ver_opt = dict(sugg)
            ver_lbl = "auto_verified_coercion"
        else:
            is_hi = _py_is_high_confidence_data_passthrough(own_t, meth_n, ar_v, s_cnt)
            inf_role = "taint_passthrough"
            priors = [0.72, 0.13, 0.15]
            p_prior = 0.56
            sugg = {"role": "passthrough"}
            ver_opt = dict(sugg) if is_hi else None
            ver_lbl = "auto_verified_passthrough" if is_hi else "candidate_unapplied"

        h_before = _py_bin_entropy_bits(p_prior)
        h_after = (
            priors[0] * _py_bin_entropy_bits(min(p_prior + 0.36, 0.96))
            + priors[1] * _py_bin_entropy_bits(max(p_prior * 0.12, 0.03))
            + priors[2] * _py_bin_entropy_bits(0.02)
        )
        single_mi = max(h_before - h_after, 0.05)
        imp_mult = 1.45 if dsinks_set else 0.85
        p_weight = max(math.log1p(max(c_cnt, 1)) + 1.6 * s_cnt + 0.9 * g_cnt, 0.6)
        eig_bits = round(single_mi * imp_mult * p_weight, 4)

        short_own = own_t.rsplit(".", 1)[-1]
        already_user = (
            ext_sym in user_supplied
            or f"{short_own}.{meth_n}" in user_supplied
            or meth_n in user_supplied
        )
        eligible = eig_bits >= 0.25 or s_cnt >= 1 or inf_role == "candidate_external_sink"
        final_sp = ver_opt if (enable_auto_verify and not already_user and eligible) else None
        final_st = "user_supplied" if already_user else (ver_lbl if final_sp is not None else "candidate_unapplied")

        pending.append(
            (
                {
                    "rank": 0,
                    "external_symbol": ext_sym,
                    "owner_type": own_t,
                    "method_name": meth_n,
                    "arity": ar_v,
                    "eig_bits": eig_bits,
                    "call_sites_count": max(c_cnt, 1),
                    "affected_sink_paths": s_cnt,
                    "downstream_sinks": sorted(dsinks_set),
                    "inferred_role": inf_role,
                    "prior_probs": priors,
                    "suggested_contract": sugg,
                    "verification_status": final_st,
                    "auto_applied": False,
                    "round2_contracts_fired": 0,
                },
                final_sp,
            )
        )

    pending.sort(key=lambda pair: (-pair[0]["eig_bits"], pair[0]["external_symbol"]))
    ext_eig_total = len(pending)
    auto_verified_map: dict[str, dict[str, Any]] = {}
    external_eig_py: list[dict[str, Any]] = []
    for idx_e, (rec_e, sp_opt) in enumerate(pending):
        if sp_opt is not None:
            if len(auto_verified_map) < 24:
                rec_e["auto_applied"] = True
                auto_verified_map[rec_e["external_symbol"]] = sp_opt
            else:
                rec_e["verification_status"] = "budget_deferred"
        if idx_e < 32:
            rec_e["rank"] = idx_e + 1
            external_eig_py.append(rec_e)

    return ext_eig_total, external_eig_py, auto_verified_map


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
    user_supplied_ext: dict[str, dict[str, Any]] | None = None,
    enable_auto_verify: bool = True,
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

    # Pass 3b: Record JNI BoundaryContractRecords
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
        if st_j == "active_sink_summary" or is_up or len(boundary_contracts_py) < 192:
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

    ext_eig_total, external_eig_py, auto_verified_map = rank_and_verify_py_eig_summaries(
        all_ext_obs_py,
        user_supplied_ext or {},
        enable_auto_verify=enable_auto_verify,
    )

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
            "eig_auto_verified_count": len(auto_verified_map),
            "eig_second_pass_executed": False,
            "eig_round2_new_findings": 0,
            "eig_round2_new_verified_guards": 0,
            "eig_round2_contracts_activated": 0,
        },
        "findings": dedup_findings,
        "ssa_const_disproofs": disproofs,
        "verified_guards": verified_guards_out,
        "jni_links": jni_links,
        "boundary_contracts": boundary_contracts_py,
        "external_eig_summaries": external_eig_py,
        "auto_verified_summaries": auto_verified_map,
    }
