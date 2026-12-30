"""Top-level Z3 SMT refinement orchestrator for candidate SurfaceNodes."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from ..models import SurfaceNode

from .syntax import get_z3_version, is_z3_available
from .interproc import build_interproc_z3_context
from .verifiers import (
    verify_buffer_bounds_z3,
    verify_bv_alloc_overflow_z3,
    verify_path_feasibility_z3,
    verify_signed_int_accum_overflow_z3,
)

# ---------------------------------------------------------------------------
# Pipeline Entry Point
# ---------------------------------------------------------------------------

def refine_nodes_with_z3(
    nodes: list[SurfaceNode],
    *,
    enabled: bool = True,
    max_nodes: int = 48,
    timeout_ms: int = 300,
    source_root: Path | None = None,
    rel_files: list[str] | None = None,
    entry_node_ids: set[str] | None = None,
) -> dict[str, Any]:
    """Run optional Z3 SMT refinement (with interprocedural wrappers, validators & caller bounds) on top nodes."""
    if not enabled or not is_z3_available():
        return {
            "enabled": False,
            "available": is_z3_available(),
            "z3_version": get_z3_version(),
            "nodes_checked": 0,
            "sat_violations": 0,
            "unsat_proofs": 0,
            "unknowns": 0,
            "alloc_wrappers_discovered": 0,
            "validator_summaries_discovered": 0,
            "interproc_proofs": 0,
        }

    interproc = build_interproc_z3_context(
        nodes,
        source_root=source_root,
        rel_files=rel_files,
        entry_node_ids=entry_node_ids,
    )

    checked = 0
    sat_violations = 0
    unsat_proofs = 0
    unknowns = 0
    interproc_proofs = 0

    candidates = [
        n for n in nodes
        if n.language in {"c", "cpp", "java", "kotlin", "js", "ts", "php", "python"}
    ]
    # Boost custom-alloc-wrapper callers into candidate window even if initial base score was modest
    candidates.sort(
        key=lambda x: (
            0 if ((x.context or {}).get("custom_alloc_wrapper_callee") or (x.context or {}).get("smt_z3")) else 1,
            -float(x.priority_score),
            x.file_path,
            x.start_line,
        )
    )

    for n in candidates[:max_nodes]:
        code = n.snippet or ""
        if not code:
            continue

        smt_results: list[dict[str, Any]] = list((n.context or {}).get("smt_z3") or [])
        if n.language in {"c", "cpp"}:
            r_buf = verify_buffer_bounds_z3(code, timeout_ms=timeout_ms, node=n, interproc=interproc)
            if r_buf is not None:
                smt_results.append(r_buf)
            r_alloc = verify_bv_alloc_overflow_z3(code, timeout_ms=timeout_ms, node=n, interproc=interproc)
            if r_alloc is not None:
                smt_results.append(r_alloc)
            r_sacc = verify_signed_int_accum_overflow_z3(code, timeout_ms=timeout_ms, node=n, interproc=interproc)
            if r_sacc is not None:
                smt_results.append(r_sacc)
        r_path = verify_path_feasibility_z3(code, timeout_ms=timeout_ms)
        if r_path is not None:
            smt_results.append(r_path)

        if not smt_results:
            continue

        checked += 1
        n.context["smt_z3"] = smt_results
        lv = n.logic_verdict or {}
        viols = list(lv.get("explicit_violations") or ())

        has_sat_viol = False
        has_unsat_proof = False
        used_interproc = False
        for r in smt_results:
            if (
                r.get("alloc_wrapper")
                or r.get("interproc_validators_applied")
                or r.get("caller_sites_modeled")
                or str(r.get("check", "")).startswith(("smt_ffi_", "smt_napi_", "smt_jni_"))
            ):
                used_interproc = True
            if r["result"] == "SAT" and r["verdict"] == "VIOLATED":
                has_sat_viol = True
                sat_violations += 1
                tag = r["check"]
                if tag not in viols:
                    viols.append(tag)
            elif r["result"] == "UNSAT" and r["verdict"] == "SATISFIED":
                has_unsat_proof = True
                unsat_proofs += 1
            else:
                unknowns += 1

        if used_interproc:
            interproc_proofs += 1

        if has_sat_viol:
            lv["status"] = "VIOLATED"
            lv["k4_status"] = "MANIFEST_VIOLATED"
            lv["explicit_violations"] = viols
            lv["smt_proven"] = "SAT_COUNTEREXAMPLE"
            n.logic_verdict = lv
            _cur = float(n.priority_score)
            n.priority_score = round(max(_cur + (100.0 - _cur) * 0.20, 74.0 + _cur * 0.10), 2)
        elif has_unsat_proof:
            # Allow formal Z3 UNSAT proof to discharge heuristic arithmetic/alloc suspicions when no non-SMT violation holds
            non_arith_viols = [
                v for v in viols
                if v not in {
                    "unchecked_alloc_before_copy",
                    "cold_path_loop_overflow",
                    "smt_bv_alloc_overflow",
                    "smt_buffer_bounds",
                    "smt_signed_int_accum_overflow",
                    "smt_ffi_buffer_bounds",
                    "smt_napi_utf16_unit_overflow",
                    "smt_jni_arg_int_overflow",
                    "smt_jni_truncated_array_alloc",
                }
            ]
            if not non_arith_viols:
                lv["status"] = "SATISFIED"
                lv["k4_status"] = "SATISFIED"
                lv["explicit_violations"] = []
                lv["smt_proven"] = "UNSAT_PROOF"
                n.logic_verdict = lv
                n.priority_score = round(min(float(n.priority_score), 24.0), 2)

    return {
        "enabled": True,
        "available": True,
        "z3_version": get_z3_version(),
        "nodes_checked": checked,
        "sat_violations": sat_violations,
        "unsat_proofs": unsat_proofs,
        "unknowns": unknowns,
        "alloc_wrappers_discovered": len(interproc.alloc_wrappers),
        "alloc_wrappers": sorted(interproc.alloc_wrappers.keys())[:20],
        "validator_summaries_discovered": len(interproc.validators),
        "validator_summaries": sorted(interproc.validators.keys())[:20],
        "interproc_proofs": interproc_proofs,
    }
