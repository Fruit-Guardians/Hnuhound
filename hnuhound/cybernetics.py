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
) -> list[dict[str, Any]]:
    """Rank nodes by Expected Information Gain (EIG) to guide the next dynamic test/hook round.

        EIG(i) = σ_i(t) * (Impact_i / 100) * (0.35 + 0.65 * 4 * P_i(t) * (1 - P_i(t)))

    Prioritizes high-impact UNPROVEN nodes near the decision boundary with high epistemic
    uncertainty σ_i, rather than wasting dynamic probes on already-proven VIOLATED/SATISFIED nodes.
    """
    scored: list[tuple[float, SurfaceNode]] = []
    for n in nodes:
        if n.logic_verdict.get("status") == "SATISFIED":
            continue
        cyb = n.context.get("cybernetics") or {}
        sigma = float(cyb.get("uncertainty_sigma", 1.2))
        p = max(0.01, min(0.99, n.priority_score / 100.0))
        impact = max(10.0, float(n.impact_score or 60.0))
        # Bernoulli variance 4*P*(1-P) peaks at P=0.5 (maximum decision uncertainty)
        boundary_var = 4.0 * p * (1.0 - p)
        eig = sigma * (impact / 100.0) * (0.35 + 0.65 * boundary_var)
        # Mild boost for nodes not yet observed dynamically
        if int(cyb.get("rounds_observed", 0)) == 0:
            eig *= 1.15
        scored.append((round(eig, 4), n))

    scored.sort(key=lambda pair: (-pair[0], -pair[1].impact_score, -pair[1].priority_score))
    out: list[dict[str, Any]] = []
    for idx, (eig, n) in enumerate(scored[:max_probes], start=1):
        cyb = n.context.get("cybernetics") or {}
        out.append(
            {
                "probe_rank": idx,
                "eig_score": eig,
                "node_id": n.node_id,
                "symbol": n.symbol,
                "file_path": n.file_path,
                "lines": f"{n.start_line}-{n.end_line}",
                "score": n.priority_score,
                "impact_score": n.impact_score,
                "uncertainty_sigma": cyb.get("uncertainty_sigma", 1.5),
                "k3_status": n.logic_verdict.get("status", "UNPROVEN"),
                "signals": n.signals,
                "recommended_probe": _suggest_probe_action(n),
            }
        )
    return out
