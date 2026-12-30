"""2-sweep bottom-up Tarjan SCC IR-SSA solver orchestrator & closed-loop EIG runner."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from ..comparator_kernel import filter_verified_external_summaries
from ..contracts_eig import finalize_py_contracts_and_eig
from ..lowering_index import build_py_ir_index
from .assignments import step_stores_and_assignments
from .call_dispatch import step_call_dispatch
from .control_flow import step_control_flow
from .state import SolverSharedState, init_function_state
from .summary_builder import finalize_function_summary


def analyze_ir_ssa(
    source_root: Path,
    rel_files: list[str],
    exported_classes: list[str],
    unexported_classes: list[str],
    max_hops: int = 12,
    external_summaries: dict[str, dict[str, Any]] | None = None,
    auto_eig_second_pass: bool = True,
    _prebuilt_idx: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Self-contained pure-Python micro-SSA + BoundaryContract + Closed-Loop EIG + Tarjan SCC analyzer."""
    user_ext_copy: dict[str, dict[str, Any]] = dict(external_summaries or {})
    idx_ctx = (
        _prebuilt_idx
        if _prebuilt_idx is not None
        else build_py_ir_index(
            source_root,
            rel_files,
            exported_classes,
            unexported_classes,
            user_ext_copy,
        )
    )
    if "funcs" not in idx_ctx:
        return idx_ctx

    ss = SolverSharedState.from_index(idx_ctx, max_hops=max_hops)

    for sweep in range(2):
        for comp in ss.sccs:
            for fid in comp:
                fs = init_function_state(ss, sweep=sweep, fid=fid)
                for l_off, raw_ln in fs.logical_lines:
                    if step_control_flow(fs, ss, l_off, raw_ln):
                        continue
                    if step_stores_and_assignments(fs, ss):
                        continue
                    step_call_dispatch(fs, ss)
                    fs.pop_inline()
                finalize_function_summary(fs, ss)

    round1_res = finalize_py_contracts_and_eig(
        funcs=ss.funcs,
        sccs=ss.sccs,
        summaries=ss.summaries,
        all_ipc_dispatches_py=ss.all_ipc_dispatches_py,
        all_ext_obs_py=ss.all_ext_obs_py,
        boundary_contracts_py=ss.boundary_contracts_py,
        findings=ss.findings,
        disproofs=ss.disproofs,
        verified_guards_out=ss.verified_guards_out,
        jni_links=ss.jni_links,
        c_by_name=ss.c_by_name,
        jni_numeric_c_params_py=ss.jni_numeric_c_params_py,
        trans_subtypes_py=ss.trans_subtypes_py,
        cha_rta_edges_py=ss.cha_rta_edges_py,
        closures_lowered_py=ss.closures_lowered_py,
        exp_short=ss.exp_short,
        unexp_short=ss.unexp_short,
        user_supplied_ext=user_ext_copy,
        enable_auto_verify=auto_eig_second_pass,
    )
    raw_auto_ver_map = round1_res.get("auto_verified_summaries") or {}
    auto_ver_map, _rej_r1_auto = filter_verified_external_summaries(raw_auto_ver_map, trust_tier="auto_eig")
    round1_res["auto_verified_summaries"] = auto_ver_map

    if auto_eig_second_pass and _prebuilt_idx is None and auto_ver_map:
        ext_map_ref = idx_ctx["ext_summaries_map"]
        for ek_a, esp_a in auto_ver_map.items():
            ext_map_ref.setdefault(ek_a, esp_a)
        round2_res = analyze_ir_ssa(
            source_root,
            rel_files,
            exported_classes,
            unexported_classes,
            max_hops=max_hops,
            external_summaries=user_ext_copy,
            auto_eig_second_pass=False,
            _prebuilt_idx=idx_ctx,
        )
        r1_eigs = round1_res["external_eig_summaries"]
        fired_by_t: dict[str, int] = {}
        act_total = 0
        for bc_r2 in round2_res["boundary_contracts"]:
            if bc_r2["contract_kind"] == "external_library_summary" and bc_r2["target_symbol"] not in user_ext_copy:
                fired_by_t[bc_r2["target_symbol"]] = fired_by_t.get(bc_r2["target_symbol"], 0) + 1
                act_total += 1
        for rec_r1 in r1_eigs:
            rec_r1["round2_contracts_fired"] = fired_by_t.get(rec_r1["external_symbol"], 0)
        round2_res["external_eig_summaries"] = r1_eigs
        round2_res["auto_verified_summaries"] = auto_ver_map
        st_r2 = round2_res["stats"]
        st_r2["external_eig_candidates_count"] = round1_res["stats"]["external_eig_candidates_count"]
        st_r2["eig_auto_verified_count"] = len(auto_ver_map)
        st_r2["eig_second_pass_executed"] = True
        st_r2["eig_round2_new_findings"] = max(0, len(round2_res["findings"]) - len(round1_res["findings"]))
        st_r2["eig_round2_new_verified_guards"] = max(0, len(round2_res["verified_guards"]) - len(round1_res["verified_guards"]))
        st_r2["eig_round2_contracts_activated"] = act_total
        return round2_res
    return round1_res


__all__ = ["analyze_ir_ssa"]
