"""Per-function summary aggregation and disproof recording for IR-SSA core."""

from __future__ import annotations

from typing import Any

from ..domain import _PY_CHAR_ALL, _PY_VULN_ALL, _py_flag_exact, _py_flag_join
from .state import FunctionEvalState, SolverSharedState


def finalize_function_summary(fs: FunctionEvalState, ss: SolverSharedState) -> None:
    """Aggregate exit guards, flag facts, function summaries, and sweep-1 disproofs."""
    f = fs.f
    fid = fs.fid
    sweep = fs.sweep
    summaries = ss.summaries
    verified_guards_out = ss.verified_guards_out
    disproofs = ss.disproofs

    env = fs.env
    ended_with_terminal = fs.ended_with_terminal
    non_bool_exit_guards = fs.non_bool_exit_guards
    has_false_return = fs.has_false_return
    true_return_guards = fs.true_return_guards
    s_pguards = fs.s_pguards
    saw_unguarded_taint_sink = fs.saw_unguarded_taint_sink
    pending_selective_guards = fs.pending_selective_guards
    verified_fn_guards = fs.verified_fn_guards
    saw_safe_pi_py = fs.saw_safe_pi_py
    saw_vuln_pi_py = fs.saw_vuln_pi_py
    saw_benign_picker_py = fs.saw_benign_picker_py
    saw_tainted_uri_grant_py = fs.saw_tainted_uri_grant_py
    s_ret_flag_facts = fs.s_ret_flag_facts
    has_sdk_branch_py = fs.has_sdk_branch_py
    s_ret_flag_or_params = fs.s_ret_flag_or_params
    has_throw_exit = fs.has_throw_exit
    called_throwing_validator = fs.called_throwing_validator
    s_p2r_guards = fs.s_p2r_guards
    s_normal_pguards = fs.s_normal_pguards
    s_normal_pmasks = fs.s_normal_pmasks
    s_p2r = fs.s_p2r
    s_p2r_vuln = fs.s_p2r_vuln
    s_p2r_char = fs.s_p2r_char
    s_ret_url_locked_list = fs.s_ret_url_locked_list
    s_ret_intent_locked_list = fs.s_ret_intent_locked_list
    s_ret_uri_grant = fs.s_ret_uri_grant
    s_ret_closures = fs.s_ret_closures
    s_s2r = fs.s_s2r
    s_ret_types = fs.s_ret_types
    s_p2f = fs.s_p2f
    s_p2off = fs.s_p2off
    s_out_p2p = fs.s_out_p2p
    s_out_src = fs.s_out_src
    s_p2sinks = fs.s_p2sinks
    s_f2sinks = fs.s_f2sinks
    s_cap2sinks = fs.s_cap2sinks
    s_cap2ret = fs.s_cap2ret
    s_cb_effects = fs.s_cb_effects
    s_ret_intent_target_cls = fs.s_ret_intent_target_cls
    s_ret_intent_extra_slots = fs.s_ret_intent_extra_slots
    s_ik2sinks = fs.s_ik2sinks
    s_p2ipc = fs.s_p2ipc
    s_ret_intent_implicit = fs.s_ret_intent_implicit
    any_sink = fs.any_sink
    any_tainted_sink = fs.any_tainted_sink
    overwritten_const = fs.overwritten_const
    saw_infeasible_sink = fs.saw_infeasible_sink

    if not ended_with_terminal:
        non_bool_exit_guards.append(
            {
                pidx_s: set(env.get(pn_s, {}).get("guards", set()))
                for pidx_s, pn_s in enumerate(f["params"])
            }
        )
    if has_false_return and true_return_guards:
        for pidx_s in range(len(f["params"])):
            inter_s: set[str] | None = None
            for snap_t in true_return_guards:
                gh = snap_t.get(pidx_s, set())
                inter_s = set(gh) if inter_s is None else (inter_s & gh)
            if inter_s:
                s_pguards.setdefault(pidx_s, set()).update(inter_s)
    if not saw_unguarded_taint_sink and pending_selective_guards:
        verified_fn_guards |= pending_selective_guards
    if saw_safe_pi_py and not saw_vuln_pi_py:
        verified_fn_guards.add("pending_intent_immutable")
    if saw_benign_picker_py and not saw_tainted_uri_grant_py:
        verified_fn_guards.add("intent_grant_benign_picker")
    joined_rff = _py_flag_join(s_ret_flag_facts, has_sdk_branch_py) if s_ret_flag_facts else _py_flag_exact(0)
    has_rff = bool(s_ret_flag_facts) and (joined_rff["may"] != 0 or joined_rff["cleared"] != 0 or bool(s_ret_flag_or_params))

    if (has_throw_exit or called_throwing_validator) and not has_false_return and non_bool_exit_guards:
        for pidx_s, pn_s in enumerate(f["params"]):
            inter_n: set[str] | None = None
            for snap_n in non_bool_exit_guards:
                gh = snap_n.get(pidx_s, set())
                inter_n = set(gh) if inter_n is None else (inter_n & gh)
            fin_n = set(inter_n or ())
            if len(non_bool_exit_guards) == 1:
                fin_n |= s_p2r_guards.get(pidx_s, set())
            if fin_n:
                s_normal_pguards[pidx_s] = fin_n
            if pn_s in env and (env[pn_s]["vuln_mask"] != _PY_VULN_ALL or env[pn_s]["char_mask"] != _PY_CHAR_ALL):
                s_normal_pmasks[pidx_s] = (env[pn_s]["vuln_mask"], env[pn_s]["char_mask"])

    summaries[fid] = {
        "param_to_ret": s_p2r,
        "param_to_ret_guards": s_p2r_guards,
        "param_to_ret_vuln": s_p2r_vuln,
        "param_to_ret_char": s_p2r_char,
        "ret_url_host_locked": bool(s_ret_url_locked_list) and all(s_ret_url_locked_list),
        "ret_intent_locked": bool(s_ret_intent_locked_list) and all(s_ret_intent_locked_list),
        "ret_intent_uri_grant": s_ret_uri_grant,
        "ret_closures": s_ret_closures,
        "source_to_ret": s_s2r,
        "ret_concrete_types": s_ret_types,
        "param_guards": s_pguards,
        "normal_exit_param_guards": s_normal_pguards,
        "normal_exit_param_masks": s_normal_pmasks,
        "param_to_field": s_p2f,
        "param_to_offset": s_p2off,
        "out_param_from_param": s_out_p2p,
        "out_param_from_source": s_out_src,
        "param_to_sinks": s_p2sinks,
        "field_to_sinks": s_f2sinks,
        "captured_to_sinks": s_cap2sinks,
        "captured_to_ret": s_cap2ret,
        "callback_effects": s_cb_effects,
        "ret_intent_target_cls": s_ret_intent_target_cls,
        "ret_intent_extra_slots": s_ret_intent_extra_slots,
        "intent_key_to_sinks": s_ik2sinks,
        "param_to_ipc_dispatches": s_p2ipc,
        "has_ret_flag": has_rff,
        "ret_flag_fact": joined_rff,
        "ret_flag_or_params": s_ret_flag_or_params,
        "ret_intent_implicit": s_ret_intent_implicit,
    }
    if sweep == 1 and verified_fn_guards:
        verified_guards_out.append(
            {
                "rel_path": f["rel_path"],
                "symbol": f["symbol"],
                "method_name": f["method_name"],
                "start_line": f["start_line"],
                "guards": sorted(verified_fn_guards),
            }
        )
    if sweep == 1 and any_sink and not any_tainted_sink:
        if overwritten_const:
            disproofs.append(
                {
                    "rel_path": f["rel_path"],
                    "symbol": f["symbol"],
                    "method_name": f["method_name"],
                    "start_line": f["start_line"],
                    "overwritten_vars": sorted(overwritten_const),
                    "disproof_kind": "const_overwrite",
                }
            )
        elif saw_infeasible_sink:
            disproofs.append(
                {
                    "rel_path": f["rel_path"],
                    "symbol": f["symbol"],
                    "method_name": f["method_name"],
                    "start_line": f["start_line"],
                    "overwritten_vars": ["<infeasible_branch_predicate>"],
                    "disproof_kind": "infeasible_path",
                }
            )

