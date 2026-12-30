"""Minimal Trusted Comparator Kernel for Hnuhound IR/SSA Closed-Loop Verification.

Follows the Proof-Carrying / Comparator separation principle:
  - Untrusted Proposal Layer: Round-1 Shannon EIG summary inference, heuristic miners,
    external JSON specs, and solver outputs are treated strictly as untrusted data.
  - Minimal Trusted Kernel (this module): Independently re-checks every external summary
    schema and every IR/SSA finding witness chain against closed-world invariants before
    any summary enters Round-2 solving or any finding is permitted to promote `K3 = VIOLATED`.

Zero third-party dependencies; deterministic, side-effect free, and auditable.
"""

from __future__ import annotations

from collections import Counter
from typing import Any

from .domain import _PY_SINK_KIND_SIG

KERNEL_VERSION = "comparator_v1"

VALID_ROLES = frozenset({"sink", "sanitizer", "validator", "numeric_coercion", "passthrough"})
VALID_GUARDS = frozenset({
    "path", "host", "escape", "auth", "proto",
    "opt_safe", "opt_nodash", "opt_path_anchored", "opt_flags", "opt_proto", "slot_safe", "latent_boundary", "infeasible_path", "eval_violated",
    "ffi_bounds_safe", "caller_guarded_jni_bounds",
    "rpc_serde_safe", "ipc_protocol_safe", "ipc_path_safe", "ipc_exec_safe", "zmq_rpc_safe",
    "opt_flags:git", "opt_flags:tar", "opt_flags:rsync", "opt_flags:curl",
    "opt_flags:ssh", "opt_flags:scp", "opt_flags:find",
})
VALID_CLEAR_CHARS = frozenset({"path_sep", "shell_meta", "sql_quote", "html_js", "crlf", "null_byte"})
VALID_SINK_KINDS = frozenset(_PY_SINK_KIND_SIG.keys())

_DISCHARGED_NOTE_TOKENS = ("guarded_by_contract", "discharged_by_profile", "safe_const_disproved")


def verify_external_summary_spec(
    symbol: str,
    spec: Any,
    *,
    trust_tier: str = "auto_eig",
) -> tuple[bool, str]:
    """Deterministically validate a single external library summary proposal.

    Rejects malformed roles, unknown sink kinds, out-of-range argument indices,
    empty/invalid guard sets, or non-dict payloads before Round-2 injection.
    """
    if not isinstance(symbol, str) or not symbol.strip():
        return False, "invalid_empty_symbol"
    if not isinstance(spec, dict):
        return False, "spec_not_a_dict"

    role = str(spec.get("role") or "").strip()
    if role not in VALID_ROLES:
        return False, f"invalid_role:{role or 'missing'}"

    if role == "sink":
        sk = str(spec.get("sink_kind") or "").strip()
        if sk not in VALID_SINK_KINDS:
            return False, f"invalid_sink_kind:{sk or 'missing'}"
        s_arg = spec.get("sink_arg", 0)
        if not isinstance(s_arg, int) or isinstance(s_arg, bool) or s_arg < 0 or s_arg > 16:
            return False, f"invalid_sink_arg:{s_arg}"
        return True, f"accepted:{trust_tier}:sink"

    if role == "sanitizer":
        guards = spec.get("guards") or []
        clears = spec.get("clear_chars") or []
        if not isinstance(guards, list) or not isinstance(clears, list):
            return False, "invalid_sanitizer_fields"
        bad_g = [g for g in guards if not isinstance(g, str) or g not in VALID_GUARDS]
        bad_c = [c for c in clears if not isinstance(c, str) or c not in VALID_CLEAR_CHARS]
        if bad_g:
            return False, f"invalid_sanitizer_guards:{bad_g[0]}"
        if bad_c:
            return False, f"invalid_sanitizer_clear_chars:{bad_c[0]}"
        if not guards and not clears:
            return False, "empty_sanitizer_effect"
        return True, f"accepted:{trust_tier}:sanitizer"

    if role == "validator":
        guards = spec.get("guards") or []
        if not isinstance(guards, list) or not guards:
            return False, "empty_validator_guards"
        bad_g = [g for g in guards if not isinstance(g, str) or g not in VALID_GUARDS]
        if bad_g:
            return False, f"invalid_validator_guards:{bad_g[0]}"
        return True, f"accepted:{trust_tier}:validator"

    # numeric_coercion / passthrough
    return True, f"accepted:{trust_tier}:{role}"


def filter_verified_external_summaries(
    proposed: dict[str, Any],
    *,
    trust_tier: str = "auto_eig",
) -> tuple[dict[str, dict[str, Any]], list[dict[str, Any]]]:
    """Filter proposed external summaries through the Trusted Comparator Kernel."""
    accepted: dict[str, dict[str, Any]] = {}
    rejected: list[dict[str, Any]] = []
    for sym, spec in (proposed or {}).items():
        ok, reason = verify_external_summary_spec(sym, spec, trust_tier=trust_tier)
        if ok:
            accepted[sym] = dict(spec)
        else:
            rejected.append({"kind": "external_summary", "symbol": str(sym), "reason": reason})
    return accepted, rejected


def verify_finding_witness(
    finding: Any,
    *,
    auto_verified_symbols: set[str] | None = None,
) -> tuple[bool, str, str]:
    """Independently verify an IR/SSA finding witness before allowing `K3 = VIOLATED`.

    Returns `(accepted, reason, provenance)`.
    """
    if not isinstance(finding, dict):
        return False, "finding_not_a_dict", "unknown"

    required_str = (
        "violation_kind",
        "sink_kind",
        "sink_signal",
        "entry_symbol",
        "sink_symbol",
        "entry_rel_path",
        "sink_rel_path",
    )
    for k in required_str:
        val = finding.get(k)
        if not isinstance(val, str) or not val.strip():
            return False, f"missing_required_field:{k}", "unknown"

    try:
        e_start = int(finding.get("entry_start_line", 0))
        e_end = int(finding.get("entry_end_line", 0))
        s_start = int(finding.get("sink_start_line", 0))
        s_end = int(finding.get("sink_end_line", 0))
        s_line = int(finding.get("sink_line", 0))
        hops = int(finding.get("hop_count", -1))
    except (TypeError, ValueError):
        return False, "invalid_line_or_hop_integer", "unknown"

    if e_start < 1 or e_end < e_start or s_start < 1 or s_end < s_start or s_line < 1 or hops < 0:
        return False, "invalid_line_or_hop_bounds", "unknown"

    guard_note = str(finding.get("guard_note") or "").lower()
    if any(tok in guard_note for tok in _DISCHARGED_NOTE_TOKENS):
        return False, f"contradictory_guard_note:{guard_note}", "unknown"

    wchain = finding.get("witness_chain")
    if not isinstance(wchain, list) or len(wchain) == 0:
        return False, "empty_witness_chain", "unknown"

    auto_syms = auto_verified_symbols or set()
    used_auto = False
    for st in wchain:
        if not isinstance(st, dict):
            return False, "malformed_witness_step", "unknown"
        sym = str(st.get("symbol") or "").strip()
        role = str(st.get("role") or "").strip()
        if not sym or not role:
            return False, "incomplete_witness_step", "unknown"
        detail = str(st.get("detail") or "")
        if auto_syms and (sym in auto_syms or any(a in detail for a in auto_syms)):
            used_auto = True

    provenance = "auto_eig_round2" if used_auto else "deterministic_ssa"
    return True, "witness_verified", provenance


def verify_solver_result(
    res: dict[str, Any],
    *,
    user_supplied_symbols: set[str] | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Run the Trusted Comparator Kernel over raw Rust/Python IR/SSA solver output.

    Quarantines any invalid external summary or unwitnessed/contradictory finding so
    untrusted proposals can never silently corrupt deterministic `K3 = VIOLATED` states.
    """
    raw_auto = dict(res.get("auto_verified_summaries") or {})
    accepted_auto, rej_summaries = filter_verified_external_summaries(raw_auto, trust_tier="auto_eig")

    user_syms = set(user_supplied_symbols or ())
    auto_only_syms = set(accepted_auto.keys()) - user_syms

    raw_findings = list(res.get("findings") or ())
    accepted_findings: list[dict[str, Any]] = []
    rejected_findings: list[dict[str, Any]] = []
    prov_counts: Counter[str] = Counter()

    for fnd in raw_findings:
        ok, reason, prov = verify_finding_witness(fnd, auto_verified_symbols=auto_only_syms)
        if ok:
            fnd_copy = dict(fnd)
            fnd_copy["comparator_provenance"] = prov
            accepted_findings.append(fnd_copy)
            prov_counts[prov] += 1
        else:
            rejected_findings.append(
                {
                    "kind": "finding",
                    "entry_symbol": str(fnd.get("entry_symbol", "")) if isinstance(fnd, dict) else "",
                    "sink_symbol": str(fnd.get("sink_symbol", "")) if isinstance(fnd, dict) else "",
                    "reason": reason,
                }
            )

    verified_res = dict(res)
    verified_res["auto_verified_summaries"] = accepted_auto
    verified_res["findings"] = accepted_findings

    audit = {
        "enabled": True,
        "kernel_version": KERNEL_VERSION,
        "summaries_checked": len(raw_auto),
        "summaries_accepted": len(accepted_auto),
        "summaries_rejected": len(rej_summaries),
        "findings_checked": len(raw_findings),
        "findings_accepted": len(accepted_findings),
        "findings_rejected": len(rejected_findings),
        "provenance_counts": dict(prov_counts),
        "rejected_records": (rej_summaries + rejected_findings)[:20],
    }
    return verified_res, audit
