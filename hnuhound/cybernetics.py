"""Cybernetic Closed-Loop Runtime Belief Controller for Hnuhound (v1.5.0).

Implements a zero-dependency discrete-time Kalman / Sequential Bayesian Log-Odds Filter
with Lyapunov-stable damped graph diffusion and Expected-Information-Gain (EIG) active
probe selection (Wiener 1948; Kalman 1960; Lindley 1956):

    Static Prior (θ_0, σ_0^2)
        ──► Active Probe Selection (next_probes.json, max EIG)
        ──► Runtime Telemetry Observation z_t (JSONL / LCOV / Crash stacktrace)
        ──► Kalman Belief Update (θ_t, σ_t^2) + Damped Graph/Cluster Diffusion
        ──► Persistent State (--state state.json) & Updated Rankings

Key properties:
- Every node maintains a latent log-odds vulnerability belief θ_i(t) and epistemic
  variance σ_i^2(t). `VIOLATED` / `SATISFIED` nodes start with low variance; `UNPROVEN`
  nodes start with high variance so runtime evidence produces high Kalman gain K_i.
- Supports three zero-dependency telemetry formats:
    1. Generic JSON / JSONL events (`crash`, `tainted_arg`, `const_arg`, `arg_obs`,
       `hit`, `miss`, `guard_triggered`)
    2. Standard LCOV `.info` coverage files (`SF:` / `FN:` / `FNDA:` / `DA:`)
    3. Plaintext C/C++/Java crash & sanitizer stacktrace logs
- Row-normalized damped diffusion (spectral radius < 1) guarantees non-oscillatory
  Lyapunov stability across call-graph and root-cause cluster neighbors.
"""

from __future__ import annotations

import json
import math
import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .math_theory import log_odds_to_prob, prob_to_log_odds
from .models import SurfaceNode

# ===========================================================================
# 0. INTERNAL STATIC CLOSED-LOOP FIXED-POINT REFINEMENT (Pass 0 -> Pass T)
#    (Cousot & Cousot 1977; Murphy et al. UAI 1999; Kremenek et al. OSDI 2006)
# ===========================================================================


def _classify_iris_guard_category(guard_name: str) -> str:
    low = guard_name.lower()
    if any(tok in low for tok in ("perm", "auth", "system", "caller", "uid", "token", "shell", "user", "role")):
        return "auth"
    if any(tok in low for tok in ("path", "dir", "file", "canon", "real")):
        return "path"
    if any(tok in low for tok in ("size", "len", "bound", "limit", "max", "cap")):
        return "bounds"
    return "generic"


_SIGNAL_GUARD_FAMILY: dict[str, str] = {
    "ipc_deserialization": "auth",
    "access_control_gate": "auth",
    "dynamic_ipc_receiver": "auth",
    "exported_entry_lifecycle": "auth",
    "file_path_toctou": "path",
    "path_file_zip": "path",
    "path_fs_io": "path",
    "path_file_upload": "path",
    "integer_arith_alloc": "bounds",
    "unsafe_mem_copy": "bounds",
    "unbounded_loop_growth": "bounds",
    "stream_archive_decode": "bounds",
    "kernel_driver_io": "bounds",
}


def run_internal_fixed_point_refinement(
    nodes: list[SurfaceNode],
    directed_edges: list[tuple[str, str]],
    mined_guards: dict[str, int] | None = None,
    *,
    max_iters: int = 10,
    tol: float = 0.01,
    damping: float = 0.45,
) -> dict[str, Any]:
    """Use cross-chunk Pass-0 discoveries to iteratively refine Pass-0 static scores.

    Treats chunk-by-chunk static analysis as an internal closed-loop feedback system
    converging to a Banach fixed point (spectral radius < 1):
      1. Spec-Refinement Feedback: High-support repo-specific guards mined across all
         chunks (count >= 5) refine UNPROVEN nodes whose signal family matches that guard.
      2. Disproof-Withdrawal & Multi-Hop Violation Propagation: Callees disproved in Pass 0
         (`SATISFIED` / constant-caller / client-proxy) withdraw stale risk from callers,
         while high-confidence `VIOLATED` callees propagate multi-hop risk upward.
      3. Cluster Co-Belief Feedback: Within multi-member structural clusters, high-certainty
         `VIOLATED`/`SATISFIED` peers exert a conservative damped pull on `UNPROVEN` siblings.

    Never overrides a node's own explicit `K3 = VIOLATED` verdict.
    """
    if len(nodes) < 2:
        return {
            "enabled": True,
            "iterations": 0,
            "converged": True,
            "max_delta_trace": [],
            "nodes_refined": 0,
            "spec_guard_refined": 0,
            "stale_risk_withdrawn": 0,
        }

    by_id = {n.node_id: n for n in nodes}
    callees_of: dict[str, set[str]] = {}
    for u, v in directed_edges:
        if u != v and u in by_id and v in by_id:
            callees_of.setdefault(u, set()).add(v)

    cluster_members: dict[str, list[str]] = {}
    for n in nodes:
        cid = str(n.context.get("cluster_id") or "")
        if cid:
            cluster_members.setdefault(cid, []).append(n.node_id)

    # Channel 1: Pass-0 mined project guard specification feedback (Kremenek et al. OSDI 2006)
    strong_guards = {g: c for g, c in (mined_guards or {}).items() if c >= 5}
    spec_guard_refined = 0
    spec_delta: dict[str, float] = {}
    if strong_guards:
        for n in nodes:
            if n.logic_verdict.get("status") != "UNPROVEN":
                continue
            hits = [g for g in (n.context.get("iris_mined_guards") or ()) if g in strong_guards]
            if not hits:
                continue
            hit_cats = {_classify_iris_guard_category(g) for g in hits}
            node_cats = {_SIGNAL_GUARD_FAMILY[s] for s in n.signals if s in _SIGNAL_GUARD_FAMILY}
            if hit_cats & node_cats:
                # Additional negative LLR on top of Pass-0's timid -0.22
                spec_delta[n.node_id] = -0.52
                n.context["pass2_mined_guard_spec_refined"] = sorted(hits)[:4]
                spec_guard_refined += 1

    # Channel 2a: Withdraw stale Pass-0 call-graph boost if ALL risky callees were later disproved
    stale_risk_withdrawn = 0
    withdrawal_delta: dict[str, float] = {}
    for n in nodes:
        if n.logic_verdict.get("status") == "VIOLATED":
            continue
        cg = n.context.get("call_graph") or {}
        cg_llr = float(cg.get("call_graph_llr", 0.0))
        if cg_llr <= 0.05:
            continue
        c_ids = callees_of.get(n.node_id)
        if not c_ids:
            continue
        all_disproved = all(
            by_id[cid].logic_verdict.get("status") == "SATISFIED"
            or bool(by_id[cid].context.get("all_callers_constant_args"))
            or bool(by_id[cid].context.get("is_client_proxy"))
            for cid in c_ids
        )
        if all_disproved and not cg.get("entry_reachable"):
            withdrawal_delta[n.node_id] = -min(0.45, cg_llr * 0.70)
            n.context["stale_callee_risk_withdrawn"] = True
            stale_risk_withdrawn += 1

    # Initial Pass-0 log-odds state θ^(0)
    theta0: dict[str, float] = {
        n.node_id: prob_to_log_odds(max(0.01, min(0.99, n.priority_score / 100.0)))
        for n in nodes
    }
    theta: dict[str, float] = {
        nid: max(-6.0, min(6.0, t0 + spec_delta.get(nid, 0.0) + withdrawal_delta.get(nid, 0.0)))
        for nid, t0 in theta0.items()
    }

    # Fixed-point damped belief propagation (Banach contraction: damping * msg_weight < 1)
    max_delta_trace: list[float] = []
    converged = False
    iters_run = 0

    last_fp_causes: dict[str, list[str]] = {}
    for it in range(1, max_iters + 1):
        iters_run = it
        next_theta: dict[str, float] = {}
        max_diff = 0.0
        iter_causes: dict[str, list[str]] = {}

        for n in nodes:
            nid = n.node_id
            k3 = n.logic_verdict.get("status", "UNPROVEN")
            causes: list[str] = []
            if abs(spec_delta.get(nid, 0.0)) > 1e-6:
                causes.append("mined_guard_spec_refined")
            if abs(withdrawal_delta.get(nid, 0.0)) > 1e-6:
                causes.append("stale_callee_risk_withdrawn")
            # Anchor at Pass-0 + spec/withdrawal base so beliefs stay grounded (no runaway drift)
            base_t = theta0[nid] + spec_delta.get(nid, 0.0) + withdrawal_delta.get(nid, 0.0)

            # Never pull a proven VIOLATED node downward via neighbor smoothing
            if k3 == "VIOLATED":
                next_theta[nid] = theta[nid]
                if causes:
                    iter_causes[nid] = causes
                continue

            msg = 0.0
            # Multi-hop upward propagation from high-confidence VIOLATED / very-high-risk callees
            c_ids = callees_of.get(nid)
            if c_ids:
                risky_pairs = [
                    (max(0.0, theta[cid] - 1.4), by_id[cid].symbol)
                    for cid in c_ids
                    if by_id[cid].logic_verdict.get("status") == "VIOLATED" or theta[cid] >= 2.2
                ]
                if risky_pairs:
                    top_ex, top_callee_sym = max(risky_pairs, key=lambda kv: kv[0])
                    if top_ex > 1e-6:
                        msg += min(0.55, 0.24 * top_ex)
                        causes.append(f"risky_callee_pull({top_callee_sym})")

            # Structural cluster co-belief from high-certainty VIOLATED/SATISFIED peers
            cid_str = str(n.context.get("cluster_id") or "")
            if cid_str and k3 == "UNPROVEN":
                peers = [p for p in cluster_members.get(cid_str, ()) if p != nid]
                if peers:
                    certain_peers = [
                        (theta[p], by_id[p].logic_verdict.get("status", ""))
                        for p in peers
                        if by_id[p].logic_verdict.get("status") in {"VIOLATED", "SATISFIED"}
                    ]
                    if certain_peers:
                        peer_mean = sum(v for v, _ in certain_peers) / float(len(certain_peers))
                        peer_delta = max(-0.45, min(0.45, 0.22 * (peer_mean - base_t)))
                        if abs(peer_delta) > 1e-4:
                            msg += peer_delta
                            v_cnt = sum(1 for _, st in certain_peers if st == "VIOLATED")
                            s_cnt = sum(1 for _, st in certain_peers if st == "SATISFIED")
                            causes.append(f"cluster_peer_pull({cid_str}: {v_cnt}V/{s_cnt}S)")
            if causes:
                iter_causes[nid] = causes

            target_t = max(-6.0, min(6.0, base_t + msg))
            updated_t = (1.0 - damping) * theta[nid] + damping * target_t
            diff = abs(updated_t - theta[nid])
            if diff > max_diff:
                max_diff = diff
            next_theta[nid] = updated_t

        theta = next_theta
        last_fp_causes = iter_causes
        max_delta_trace.append(round(max_diff, 5))
        if max_diff < tol:
            converged = True
            break

    # Apply converged beliefs back to nodes & record Pass-0 -> Fixed-Point delta
    nodes_refined = 0
    promoted = 0
    attenuated = 0
    for n in nodes:
        nid = n.node_id
        s_pass0 = n.priority_score
        p_fp = log_odds_to_prob(theta[nid])
        s_fp = round(p_fp * 100.0, 2)
        d_sc = round(s_fp - s_pass0, 2)
        if abs(d_sc) >= 0.5:
            n.posterior_probability = p_fp
            n.priority_score = s_fp
            nodes_refined += 1
            if d_sc > 0:
                promoted += 1
            else:
                attenuated += 1
            llrs = dict(n.context.get("llr_breakdown") or {})
            llrs["internal_fixed_point"] = round(theta[nid] - theta0[nid], 4)
            n.context["llr_breakdown"] = llrs
            n.context["internal_refinement"] = {
                "pass0_score": s_pass0,
                "refined_score": s_fp,
                "delta": d_sc,
                "reasons": last_fp_causes.get(nid, []),
            }

    return {
        "enabled": True,
        "iterations": iters_run,
        "converged": converged,
        "max_delta_trace": max_delta_trace,
        "nodes_refined": nodes_refined,
        "nodes_promoted": promoted,
        "nodes_attenuated": attenuated,
        "spec_guard_refined": spec_guard_refined,
        "stale_risk_withdrawn": stale_risk_withdrawn,
    }


# ===========================================================================
# 1. RUNTIME TELEMETRY DATA MODEL & MULTI-FORMAT PARSERS
# ===========================================================================


@dataclass(slots=True)
class RuntimeObservation:
    """Normalized runtime telemetry observation targeting a function/file/line."""

    event_type: str  # crash | tainted_arg | const_arg | hit | miss | guard_triggered
    target_node_id: str = ""
    target_symbol: str = ""
    target_method: str = ""
    target_file: str = ""
    target_line: int | None = None
    count: int = 1
    arg_entropy: float | None = None
    unique_args: int | None = None
    detail: str = ""
    z_obs: float = 0.0
    obs_variance: float = 1.0


def _shannon_entropy_samples(samples: list[Any]) -> float:
    if len(samples) <= 1:
        return 0.0
    cnt = Counter(str(s) for s in samples)
    total = float(len(samples))
    ent = 0.0
    for c in cnt.values():
        p = c / total
        if p > 0.0:
            ent -= p * math.log2(p)
    return round(ent, 4)


def _observation_to_kalman_measurement(obs: RuntimeObservation) -> tuple[float, float]:
    """Map a normalized runtime event to `(z_logit_target, R_noise_variance)`."""
    et = obs.event_type.lower()
    if et in {"crash", "sanitizer", "asan", "ubsan", "exception", "anr"}:
        return 4.2, 0.18
    if et == "tainted_arg":
        ent = obs.arg_entropy if obs.arg_entropy is not None else 2.5
        z = min(3.8, 2.5 + 0.35 * max(0.0, ent))
        return round(z, 3), 0.42
    if et == "const_arg":
        # Stronger negative confidence as more identical constant invocations are observed
        r_var = 0.35 if obs.count >= 10 else 0.55
        return -3.0, r_var
    if et == "guard_triggered":
        return -2.8, 0.50
    if et == "hit":
        z = min(2.6, 0.95 + 0.32 * math.log1p(max(1, obs.count)))
        return round(z, 3), 1.15
    if et == "miss":
        # Conservative negative evidence: 0 hits doesn't prove absence of deep bugs
        r_var = 1.90 if obs.count >= 1000 else 2.60
        return -1.25, r_var
    return 0.0, 4.0


def _parse_json_event(item: dict[str, Any]) -> RuntimeObservation | None:
    raw_ev = str(item.get("event") or item.get("type") or "hit").strip().lower()
    cnt = int(item.get("count") or item.get("hits") or item.get("total_runs") or 1)
    samples = item.get("samples") if isinstance(item.get("samples"), list) else None
    ent = item.get("arg_entropy")
    if ent is not None:
        ent = float(ent)
    elif samples:
        ent = _shannon_entropy_samples(samples)

    uniq = item.get("unique_args")
    if uniq is not None:
        uniq = int(uniq)
    elif samples:
        uniq = len({str(s) for s in samples})

    # Normalize generic `arg_obs` into `tainted_arg` vs `const_arg`
    ev_type = raw_ev
    detail = str(item.get("detail") or item.get("sanitizer") or "")
    if raw_ev == "arg_obs":
        if item.get("tainted") is True or (ent is not None and ent >= 1.2) or (uniq is not None and uniq >= 4):
            ev_type = "tainted_arg"
            detail = detail or f"H={ent or 0.0:.2f},uniq={uniq or 0}"
        elif (uniq is not None and uniq <= 1 and (cnt >= 2 or (samples and len(samples) >= 2))) or (
            ent is not None and ent <= 0.05 and cnt >= 2
        ):
            ev_type = "const_arg"
            sample_preview = str(samples[0])[:40] if samples else "const"
            detail = detail or f"const_only({sample_preview},n={cnt})"
        else:
            ev_type = "hit"
    elif raw_ev in {"sanitizer", "asan", "ubsan", "exception", "anr"}:
        ev_type = "crash"
    elif raw_ev in {"coverage", "exec", "reached"}:
        ev_type = "hit" if cnt > 0 else "miss"
    elif raw_ev in {"unreached", "cold"}:
        ev_type = "miss"

    line_val = item.get("line")
    obs = RuntimeObservation(
        event_type=ev_type,
        target_node_id=str(item.get("node_id") or "").strip(),
        target_symbol=str(item.get("symbol") or "").strip(),
        target_method=str(item.get("method_name") or item.get("method") or "").strip(),
        target_file=str(item.get("file_path") or item.get("file") or "").strip().replace("\\", "/"),
        target_line=int(line_val) if line_val is not None and str(line_val).isdigit() else None,
        count=max(0, cnt),
        arg_entropy=ent,
        unique_args=uniq,
        detail=detail,
    )
    obs.z_obs, obs.obs_variance = _observation_to_kalman_measurement(obs)
    return obs


def _parse_lcov_file(text: str) -> list[RuntimeObservation]:
    """Parse standard LCOV `.info` files into `hit` / `miss` runtime observations."""
    obs_list: list[RuntimeObservation] = []
    cur_file = ""
    fn_lines: dict[str, int] = {}
    fn_hits: dict[str, int] = {}
    file_any_hit = False
    line_hits: list[tuple[int, int]] = []

    def _flush() -> None:
        nonlocal cur_file, fn_lines, fn_hits, file_any_hit, line_hits
        if not cur_file:
            return
        if fn_hits:
            for fname, hits in fn_hits.items():
                ln = fn_lines.get(fname)
                ev = "hit" if hits > 0 else ("miss" if file_any_hit else "")
                if not ev:
                    continue
                ob = RuntimeObservation(
                    event_type=ev,
                    target_symbol=fname,
                    target_method=fname.rsplit("::", 1)[-1],
                    target_file=cur_file,
                    target_line=ln,
                    count=hits if hits > 0 else 100,
                    detail=f"lcov_fnda={hits}",
                )
                ob.z_obs, ob.obs_variance = _observation_to_kalman_measurement(ob)
                obs_list.append(ob)
        elif line_hits:
            # Fallback to DA line hits when FNDA is omitted
            for ln, hits in line_hits:
                if hits > 0:
                    ob = RuntimeObservation(
                        event_type="hit",
                        target_file=cur_file,
                        target_line=ln,
                        count=hits,
                        detail=f"lcov_da={hits}",
                    )
                    ob.z_obs, ob.obs_variance = _observation_to_kalman_measurement(ob)
                    obs_list.append(ob)
        cur_file = ""
        fn_lines = {}
        fn_hits = {}
        file_any_hit = False
        line_hits = []

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if line.startswith("SF:"):
            _flush()
            cur_file = line[3:].strip().replace("\\", "/")
        elif line.startswith("FN:"):
            parts = line[3:].split(",", 1)
            if len(parts) == 2 and parts[0].isdigit():
                fn_lines[parts[1].strip()] = int(parts[0])
        elif line.startswith("FNDA:"):
            parts = line[5:].split(",", 1)
            if len(parts) == 2 and parts[0].isdigit():
                h = int(parts[0])
                fn_hits[parts[1].strip()] = h
                if h > 0:
                    file_any_hit = True
        elif line.startswith("DA:"):
            parts = line[3:].split(",")
            if len(parts) >= 2 and parts[0].isdigit() and parts[1].isdigit():
                h = int(parts[1])
                line_hits.append((int(parts[0]), h))
                if h > 0:
                    file_any_hit = True
        elif line == "end_of_record":
            _flush()
    _flush()
    return obs_list


_CPP_FRAME_RE = re.compile(
    r"#\d+\s+(?:0x[0-9a-fA-F]+\s+)?in\s+([A-Za-z_][\w:<>~]*)\s*(?:\([^)]*\))?\s+"
    r"(?:at\s+)?([A-Za-z0-9_./\\-]+\.(?:c|cc|cpp|cxx|h|hpp)):(\d+)"
)
_JAVA_FRAME_RE = re.compile(
    r"\bat\s+([\w.$]+)\.([A-Za-z_$][\w$]*)\s*\(([A-Za-z0-9_$-]+\.(?:java|kt)):(\d+)\)"
)


def _parse_stacktrace_log(text: str) -> list[RuntimeObservation]:
    """Extract crash/sanitizer stack frames from C/C++ ASan/GDB or Java stacktrace logs."""
    obs_list: list[RuntimeObservation] = []
    seen: set[tuple[str, str, int]] = set()
    for m in _CPP_FRAME_RE.finditer(text):
        sym, fpath, ln_s = m.group(1), m.group(2).replace("\\", "/"), int(m.group(3))
        key = (sym, fpath, ln_s)
        if key in seen:
            continue
        seen.add(key)
        ob = RuntimeObservation(
            event_type="crash",
            target_symbol=sym,
            target_method=sym.rsplit("::", 1)[-1],
            target_file=fpath,
            target_line=ln_s,
            count=1,
            detail="stacktrace_frame",
        )
        ob.z_obs, ob.obs_variance = _observation_to_kalman_measurement(ob)
        obs_list.append(ob)

    for m in _JAVA_FRAME_RE.finditer(text):
        fq_cls, meth, fname, ln_s = m.group(1), m.group(2), m.group(3), int(m.group(4))
        simple_cls = fq_cls.rsplit(".", 1)[-1]
        sym = f"{simple_cls}.{meth}"
        key = (sym, fname, ln_s)
        if key in seen:
            continue
        seen.add(key)
        ob = RuntimeObservation(
            event_type="crash",
            target_symbol=sym,
            target_method=meth,
            target_file=fname,
            target_line=ln_s,
            count=1,
            detail="java_stacktrace_frame",
        )
        ob.z_obs, ob.obs_variance = _observation_to_kalman_measurement(ob)
        obs_list.append(ob)
    return obs_list


def load_runtime_observations(trace_paths: list[Path] | None) -> list[RuntimeObservation]:
    """Load runtime observations from one or more JSONL, JSON, LCOV `.info`, or crash log files."""
    if not trace_paths:
        return []
    out: list[RuntimeObservation] = []
    for path in trace_paths:
        if not path.is_file():
            continue
        raw = path.read_text(encoding="utf-8", errors="ignore").strip()
        if not raw:
            continue
        suf = path.suffix.lower()
        if suf == ".info" or raw.startswith(("TN:", "SF:")):
            out.extend(_parse_lcov_file(raw))
            continue
        if suf in {".json", ".jsonl"} or raw.startswith(("{", "[")):
            parsed_any = False
            if raw.startswith("[") or (suf == ".json" and raw.startswith("{")):
                try:
                    data = json.loads(raw)
                    items = data if isinstance(data, list) else (data.get("events") or data.get("observations") or [data])
                    for it in items:
                        if isinstance(it, dict):
                            ob = _parse_json_event(it)
                            if ob is not None:
                                out.append(ob)
                                parsed_any = True
                except ValueError:
                    parsed_any = False
            if not parsed_any:
                for line in raw.splitlines():
                    ls = line.strip()
                    if not ls or ls.startswith("#"):
                        continue
                    try:
                        it = json.loads(ls)
                    except ValueError:
                        continue
                    if isinstance(it, dict):
                        ob = _parse_json_event(it)
                        if ob is not None:
                            out.append(ob)
                            parsed_any = True
            if parsed_any:
                continue
        # Fallback: C/C++/Java crash or sanitizer stacktrace text
        out.extend(_parse_stacktrace_log(raw))
    return out


# ===========================================================================
# 2. PERSISTENT BELIEF STATE I/O
# ===========================================================================


def load_belief_state(state_path: Path | None) -> dict[str, dict[str, Any]]:
    """Load persisted node belief states `node_id -> {theta, variance, rounds, events}`."""
    if state_path is None or not state_path.is_file():
        return {}
    try:
        data = json.loads(state_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if isinstance(data, dict) and isinstance(data.get("nodes"), dict):
        return data["nodes"]
    return {}


def save_belief_state(state_path: Path, state_payload: dict[str, Any]) -> None:
    state_path.parent.mkdir(parents=True, exist_ok=True)
    state_path.write_text(
        json.dumps(state_payload, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )


# ===========================================================================
# 3. KALMAN BELIEF CONTROLLER + LYAPUNOV-STABLE GRAPH DIFFUSION
# ===========================================================================


def _initial_epistemic_variance(node: SurfaceNode) -> float:
    k3 = node.logic_verdict.get("status", "UNPROVEN")
    if k3 == "VIOLATED":
        return 0.55
    if k3 == "SATISFIED":
        return 0.65
    # High epistemic uncertainty on UNPROVEN nodes -> responsive Kalman gain
    return 2.25


def _match_observation_nodes(obs: RuntimeObservation, nodes: list[SurfaceNode]) -> list[SurfaceNode]:
    matched: list[SurfaceNode] = []
    for n in nodes:
        if obs.target_node_id and n.node_id == obs.target_node_id:
            matched.append(n)
            continue
        if obs.target_symbol and n.symbol == obs.target_symbol:
            matched.append(n)
            continue
        fp = n.file_path.replace("\\", "/")
        file_ok = bool(obs.target_file and (fp == obs.target_file or fp.endswith("/" + obs.target_file) or obs.target_file.endswith("/" + fp)))
        if file_ok and obs.target_line is not None and n.start_line <= obs.target_line <= n.end_line:
            matched.append(n)
            continue
        if file_ok and obs.target_method and n.method_name == obs.target_method:
            matched.append(n)
            continue
        if not obs.target_file and not obs.target_symbol and obs.target_method and n.method_name == obs.target_method:
            matched.append(n)
    return matched


def apply_cybernetic_control(
    nodes: list[SurfaceNode],
    directed_edges: list[tuple[str, str]],
    *,
    observations: list[RuntimeObservation] | None = None,
    prior_state: dict[str, dict[str, Any]] | None = None,
    process_noise_q: float = 0.05,
    cg_damping: float = 0.25,
    cluster_damping: float = 0.30,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Run discrete-time Kalman belief update & Lyapunov-stable graph diffusion.

    Returns `(controller_summary_meta, next_state_payload)`.
    """
    obs_list = observations or []
    prev_map = prior_state or {}

    # 1. Initialize per-node (theta, variance) from static prior or persisted state
    static_scores: dict[str, float] = {n.node_id: n.priority_score for n in nodes}
    theta: dict[str, float] = {}
    var: dict[str, float] = {}
    rounds_map: dict[str, int] = {}
    events_log: dict[str, list[str]] = {}
    last_gain: dict[str, float] = {}
    falsified_disproofs: dict[str, list[str]] = {}

    restored_count = 0
    for n in nodes:
        prev = prev_map.get(n.node_id)
        if prev is not None and "theta" in prev and "variance" in prev:
            theta[n.node_id] = float(prev["theta"])
            # Add small process noise Q so controller stays responsive across rounds
            var[n.node_id] = min(2.5, max(0.08, float(prev["variance"]) + process_noise_q))
            rounds_map[n.node_id] = int(prev.get("rounds", 0))
            events_log[n.node_id] = list(prev.get("events", []))[-6:]
            restored_count += 1
        else:
            theta[n.node_id] = prob_to_log_odds(max(0.01, min(0.99, n.priority_score / 100.0)))
            var[n.node_id] = _initial_epistemic_variance(n)
            rounds_map[n.node_id] = 0
            events_log[n.node_id] = []

    theta_before_obs = dict(theta)
    directly_updated: set[str] = set()
    event_type_counts: Counter[str] = Counter()

    # 2. Sequential Kalman measurement updates for all incoming runtime observations
    for obs in obs_list:
        targets = _match_observation_nodes(obs, nodes)
        if not targets:
            continue
        for n in targets:
            nid = n.node_id
            v_cur = var[nid]
            r_obs = max(0.05, obs.obs_variance)
            k_gain = v_cur / (v_cur + r_obs)
            innovation = obs.z_obs - theta[nid]
            theta[nid] = max(-6.0, min(6.0, theta[nid] + k_gain * innovation))
            var[nid] = max(0.08, (1.0 - k_gain) * v_cur)
            rounds_map[nid] += 1
            last_gain[nid] = round(k_gain, 4)
            tag = f"{obs.event_type}({obs.detail})" if obs.detail else obs.event_type
            events_log[nid].append(tag)
            directly_updated.add(nid)
            event_type_counts[obs.event_type] += 1

            # Revoke static infeasibility disproofs if live runtime directly contradicts them
            if obs.event_type in {"crash", "tainted_arg", "hit"}:
                revoked: list[str] = []
                if n.context.get("internal_unreachable_no_source"):
                    revoked.append("internal_unreachable_no_source")
                if obs.event_type in {"crash", "tainted_arg"} and n.context.get("all_callers_constant_args"):
                    revoked.append("all_callers_constant_args")
                if revoked:
                    falsified_disproofs.setdefault(nid, []).extend(revoked)

    # 3. Lyapunov-stable damped diffusion over call-graph & root-cause cluster neighbors
    by_id = {n.node_id: n for n in nodes}
    cg_neighbors: dict[str, set[str]] = {}
    for u, v in directed_edges:
        if u != v and u in by_id and v in by_id:
            cg_neighbors.setdefault(u, set()).add(v)
            cg_neighbors.setdefault(v, set()).add(u)

    cluster_members: dict[str, list[str]] = {}
    for n in nodes:
        cid = str(n.context.get("cluster_id") or "")
        if cid:
            cluster_members.setdefault(cid, []).append(n.node_id)

    diffused_delta: dict[str, float] = {}
    for src_id in directly_updated:
        delta_src = theta[src_id] - theta_before_obs[src_id]
        if abs(delta_src) < 1e-4:
            continue

        # Call-graph damped diffusion (degree-normalized spectral radius < 1)
        nbrs = cg_neighbors.get(src_id, set())
        if nbrs:
            scale = cg_damping / math.sqrt(float(len(nbrs)))
            for nb in nbrs:
                if nb not in directly_updated:
                    diffused_delta[nb] = diffused_delta.get(nb, 0.0) + scale * delta_src

        # Root-cause cluster sibling diffusion
        cid = str(by_id[src_id].context.get("cluster_id") or "")
        if cid:
            sibs = [s for s in cluster_members.get(cid, ()) if s != src_id and s not in directly_updated]
            if sibs:
                for sb in sibs:
                    diffused_delta[sb] = diffused_delta.get(sb, 0.0) + cluster_damping * delta_src

    diffused_count = 0
    for nid, d_val in diffused_delta.items():
        clamped_d = max(-1.5, min(1.5, d_val))
        if abs(clamped_d) < 1e-3:
            continue
        theta[nid] = max(-6.0, min(6.0, theta[nid] + clamped_d))
        var[nid] = max(0.12, var[nid] * 0.92)
        diffused_count += 1

    # 4. Write updated beliefs back to SurfaceNodes & serialize next persistent state
    has_any_update = bool(directly_updated or restored_count)
    state_nodes: dict[str, dict[str, Any]] = {}
    promoted_nodes = 0
    attenuated_nodes = 0

    for n in nodes:
        nid = n.node_id
        s_old = static_scores[nid]
        if has_any_update and (nid in directly_updated or nid in diffused_delta or nid in prev_map):
            p_new = log_odds_to_prob(theta[nid])
            s_new = round(p_new * 100.0, 2)
            n.posterior_probability = p_new
            n.priority_score = s_new
        else:
            s_new = s_old

        delta_score = round(s_new - s_old, 2)
        if delta_score >= 1.0:
            promoted_nodes += 1
        elif delta_score <= -1.0:
            attenuated_nodes += 1

        sigma = round(math.sqrt(var[nid]), 3)
        n.context["cybernetics"] = {
            "static_score": s_old,
            "dynamic_score": s_new,
            "score_delta": delta_score,
            "uncertainty_sigma": sigma,
            "rounds_observed": rounds_map[nid],
            "kalman_gain_last": last_gain.get(nid),
            "events": events_log[nid][-6:],
            "diffused_delta_logit": round(diffused_delta.get(nid, 0.0), 4),
            "falsified_static_disproofs": sorted(set(falsified_disproofs.get(nid, []))),
        }

        if nid in directly_updated or nid in diffused_delta or nid in prev_map:
            state_nodes[nid] = {
                "symbol": n.symbol,
                "file_path": n.file_path,
                "theta": round(theta[nid], 5),
                "variance": round(var[nid], 5),
                "rounds": rounds_map[nid],
                "events": events_log[nid][-6:],
            }

    avg_sigma = round(sum(math.sqrt(v) for v in var.values()) / float(max(1, len(var))), 3)
    meta = {
        "enabled": bool(has_any_update),
        "observations_ingested": len(obs_list),
        "nodes_directly_updated": len(directly_updated),
        "nodes_diffused": diffused_count,
        "nodes_restored_from_state": restored_count,
        "nodes_promoted": promoted_nodes,
        "nodes_attenuated": attenuated_nodes,
        "event_type_counts": dict(event_type_counts.most_common()),
        "avg_epistemic_sigma": avg_sigma,
    }
    next_state = {
        "schema": "hnuhound_cybernetic_state_v1",
        "tracked_nodes": len(state_nodes),
        "nodes": state_nodes,
    }
    return meta, next_state


# ===========================================================================
# 4. ACTIVE EXPLORATION CONTROLLER: NEXT HIGHEST-EIG PROBES
# ===========================================================================


def _suggest_probe_action(node: SurfaceNode) -> str:
    sigs = set(node.signals)
    ctx = node.context or {}
    tge = ctx.get("two_graph_energy") or {}
    if tge.get("is_conflict"):
        if tge.get("conflict_type") == "global_tear_vs_local_calm":
            return "verify_cross_boundary_contract_or_caller_guard"
        if tge.get("conflict_type") == "local_spike_vs_global_calm":
            return "audit_local_vs_sibling_guard_discrepancy"
    if sigs & {"sql_provider", "sql_query", "sql_nosql_query", "webview_config", "webview_js_bridge", "command_exec", "command_process"}:
        return "hook_args_measure_entropy_and_taint"
    if sigs & {"unbounded_loop_growth", "stream_archive_decode", "integer_arith_alloc"}:
        return "fuzz_boundary_sizes_and_check_output_cap"
    if sigs & {"ipc_deserialization", "access_control_gate", "exported_entry_lifecycle"}:
        return "verify_unprivileged_caller_reachability_and_auth"
    if not (ctx.get("call_graph") or {}).get("entry_reachable"):
        return "collect_runtime_coverage_to_confirm_reachability"
    return "dynamic_trace_or_targeted_unit_test"


def recommend_next_probes(
    nodes: list[SurfaceNode],
    *,
    max_probes: int = 20,
    root_cause_clusters: list[dict[str, Any]] | None = None,
    directed_edges: list[tuple[str, str]] | None = None,
    merlin_chucky_meta: dict[str, Any] | None = None,
    feedback: dict[str, Any] | None = None,
    use_cluster_voi: bool = True,
) -> list[dict[str, Any]]:
    """Rank nodes by Cluster-Weighted Value of Information (VOI) + EIG to guide human/dynamic probes.

        VOI(i) = EIG(i) * ClusterGain(C_i) * BoundaryMargin(i) * GraphLeverage(i)

    where:
      - EIG(i) = σ_i(t) * (Impact_i / 100) * (0.35 + 0.65 * 4 * P_i(t) * (1 - P_i(t)))
      - ClusterGain(C_i) = 1 + 0.45 * ln(|C_i|): favors cluster representatives whose label
        propagates to multiple structurally homologous siblings.
      - BoundaryMargin(i): boosts UNPROVEN nodes near the Tier A/B decision boundary
        (score 40..75) while de-prioritizing already-certain extremes.
      - GraphLeverage(i): boosts nodes connected to shared helpers or multi-caller hubs.
      - Greedy diversity selection penalizes selecting multiple probes from the same cluster.
    """
    # Build cluster size lookup from root_cause_clusters or node.context['cluster_id']
    cluster_size_by_id: dict[str, int] = {}
    if root_cause_clusters:
        for cl in root_cause_clusters:
            cid = str(cl.get("cluster_id") or "")
            if cid:
                cluster_size_by_id[cid] = max(
                    cluster_size_by_id.get(cid, 0),
                    int(cl.get("cluster_size") or cl.get("member_count") or len(cl.get("members") or []) or 1),
                )
    if not cluster_size_by_id:
        cid_counts: dict[str, int] = {}
        for n in nodes:
            cid = str((n.context or {}).get("cluster_id") or "")
            if cid:
                cid_counts[cid] = cid_counts.get(cid, 0) + 1
        cluster_size_by_id = cid_counts

    # Build call-graph leverage map (shared callees / neighbor degree)
    callees_of: dict[str, set[str]] = {}
    callers_of: dict[str, set[str]] = {}
    for src, dst in (directed_edges or ()):
        if src != dst:
            callees_of.setdefault(src, set()).add(dst)
            callers_of.setdefault(dst, set()).add(src)

    # Known labeled keys to avoid re-querying already-labeled nodes
    labeled_keys: set[str] = set()
    if isinstance(feedback, dict):
        for bucket in ("tp", "fp"):
            for item in (feedback.get(bucket) or ()):
                s = str(item).strip()
                if s:
                    labeled_keys.add(s)

    # Merlin unresolved/borderline sanitizer symbols (0.55 <= posterior < 0.95)
    merlin_borderline_syms: set[str] = set()
    if isinstance(merlin_chucky_meta, dict):
        bp = merlin_chucky_meta.get("merlin_belief_propagation") or {}
        for d in (bp.get("sanitizer_details") or ()):
            if not d.get("clamped_by_feedback") and 0.55 <= float(d.get("posterior_prob", 0.0)) < 0.95:
                sym = str(d.get("symbol") or "").strip()
                if sym:
                    merlin_borderline_syms.add(sym)

    candidates: list[dict[str, Any]] = []
    for n in nodes:
        if n.logic_verdict.get("status") == "SATISFIED":
            continue
        fb_status = (n.context or {}).get("feedback_status")
        if fb_status in {"confirmed_tp", "confirmed_fp"}:
            continue
        if labeled_keys and (n.node_id in labeled_keys or n.symbol in labeled_keys or n.method_name in labeled_keys):
            continue

        cyb = n.context.get("cybernetics") or {}
        sigma = float(cyb.get("uncertainty_sigma", 1.2))
        p = max(0.01, min(0.99, n.priority_score / 100.0))
        impact = max(10.0, float(n.impact_score or 60.0))
        # Bernoulli variance 4*P*(1-P) peaks at P=0.5 (maximum decision uncertainty)
        boundary_var = 4.0 * p * (1.0 - p)
        base_eig = sigma * (impact / 100.0) * (0.35 + 0.65 * boundary_var)
        # Two-Graph Clipped-Score Energy Gap trigger: prioritize local-vs-global conflict nodes
        tge = (n.context or {}).get("two_graph_energy") or {}
        tge_gap = float(tge.get("energy_gap", 0.0))
        if tge_gap > 0.0:
            base_eig *= 1.0 + min(0.85, 1.6 * tge_gap)
        # Mild boost for nodes not yet observed dynamically
        if int(cyb.get("rounds_observed", 0)) == 0:
            base_eig *= 1.15

        cid = str((n.context or {}).get("cluster_id") or "")
        c_size = max(1, int(cluster_size_by_id.get(cid, 1))) if cid else 1

        # Shared-helper peer count via directed call graph
        shared_peers: set[str] = set()
        for callee in callees_of.get(n.node_id, ()):
            peers = callers_of.get(callee, set())
            if len(peers) >= 2:
                shared_peers.update(peers)
        shared_peers.discard(n.node_id)
        helper_peer_cnt = len(shared_peers)

        # Check if node invokes a Merlin borderline inferred sanitizer (high-leverage human query)
        merlin_san_ctx = (n.context or {}).get("merlin_inferred_sanitizer") or {}
        calls_borderline_helper = bool(
            merlin_san_ctx.get("helper_symbol") in merlin_borderline_syms
        )

        if use_cluster_voi:
            cluster_mult = 1.0 + 0.45 * math.log(float(c_size))
            k3_status = (n.logic_verdict or {}).get("status", "UNPROVEN")
            tier = str((n.context or {}).get("evidence_tier") or "")
            if k3_status == "UNPROVEN" and 40.0 <= float(n.priority_score) <= 78.0:
                margin_mult = 1.22
            elif tier == "TIER_A_PROVEN" and float(n.priority_score) >= 90.0:
                margin_mult = 0.78
            elif float(n.priority_score) <= 15.0:
                margin_mult = 0.72
            else:
                margin_mult = 1.0

            graph_mult = 1.0 + min(0.40, 0.12 * math.log1p(helper_peer_cnt))
            if calls_borderline_helper:
                graph_mult = min(1.55, graph_mult + 0.18)

            voi = round(base_eig * cluster_mult * margin_mult * graph_mult, 4)
        else:
            cluster_mult = 1.0
            margin_mult = 1.0
            graph_mult = 1.0
            voi = round(base_eig, 4)

        candidates.append({
            "node": n,
            "base_eig": round(base_eig, 4),
            "voi": voi,
            "cluster_id": cid,
            "cluster_size": c_size,
            "estimated_impacted_nodes": max(1, c_size + helper_peer_cnt),
            "voi_components": {
                "base_eig": round(base_eig, 4),
                "cluster_mult": round(cluster_mult, 3),
                "margin_mult": round(margin_mult, 3),
                "graph_mult": round(graph_mult, 3),
            },
        })

    # Greedy diversity-aware selection when use_cluster_voi=True so top probes cover distinct clusters
    selected: list[dict[str, Any]] = []
    if use_cluster_voi and len(candidates) > 1:
        remaining = list(candidates)
        picked_clusters: dict[str, int] = {}
        while remaining and len(selected) < max_probes:
            best_idx = 0
            best_eff = -1.0
            for idx, cand in enumerate(remaining):
                cid = cand["cluster_id"]
                seen_cnt = picked_clusters.get(cid, 0) if cid else 0
                div_pen = 0.35 ** seen_cnt if seen_cnt > 0 else 1.0
                eff = cand["voi"] * div_pen
                if eff > best_eff + 1e-9 or (
                    abs(eff - best_eff) <= 1e-9
                    and (
                        cand["node"].impact_score,
                        cand["node"].priority_score,
                    )
                    > (
                        remaining[best_idx]["node"].impact_score,
                        remaining[best_idx]["node"].priority_score,
                    )
                ):
                    best_eff = eff
                    best_idx = idx
            chosen = remaining.pop(best_idx)
            chosen["effective_voi"] = round(best_eff, 4)
            selected.append(chosen)
            if chosen["cluster_id"]:
                picked_clusters[chosen["cluster_id"]] = picked_clusters.get(chosen["cluster_id"], 0) + 1
    else:
        candidates.sort(
            key=lambda c: (-c["voi"], -c["node"].impact_score, -c["node"].priority_score)
        )
        for c in candidates[:max_probes]:
            c["effective_voi"] = c["voi"]
            selected.append(c)

    out: list[dict[str, Any]] = []
    for idx, cand in enumerate(selected, start=1):
        n = cand["node"]
        cyb = n.context.get("cybernetics") or {}
        tge = (n.context or {}).get("two_graph_energy") or {}
        out.append(
            {
                "probe_rank": idx,
                "eig_score": cand["effective_voi"],
                "voi_score": cand["effective_voi"],
                "base_eig": cand["base_eig"],
                "query_strategy": "cluster_weighted_voi" if use_cluster_voi else "naive_eig",
                "cluster_id": cand["cluster_id"],
                "cluster_size": cand["cluster_size"],
                "estimated_impacted_nodes": cand["estimated_impacted_nodes"],
                "voi_components": cand["voi_components"],
                "node_id": n.node_id,
                "symbol": n.symbol,
                "file_path": n.file_path,
                "lines": f"{n.start_line}-{n.end_line}",
                "score": n.priority_score,
                "impact_score": n.impact_score,
                "uncertainty_sigma": cyb.get("uncertainty_sigma", 1.5),
                "two_graph_energy_gap": tge.get("energy_gap", 0.0),
                "two_graph_conflict": bool(tge.get("is_conflict")),
                "conflict_type": tge.get("conflict_type", "consistent"),
                "k3_status": n.logic_verdict.get("status", "UNPROVEN"),
                "signals": n.signals,
                "recommended_probe": _suggest_probe_action(n),
            }
        )
    return out
