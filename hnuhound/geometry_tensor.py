"""Discrete differential geometry, algebraic topology, 3rd-order tensor CP-ALS,
IRIS-inspired private guard mining, and bottom-up call-chain packaging.

Zero-dependency pure-Python implementations grounded in:
1. Sreejith, Jost, Saucan & Samal (2016, J. Stat. Mech.) & Samal et al. (2018, Sci. Rep.):
   Augmented Forman-Ricci Curvature F#(e) = 4 - deg(u) - deg(v) + 3 * #triangles(e)
   to identify architectural choke points / cross-module bridges (F# << 0).
2. Tarjan (1972) / Discrete Hodge Curl (H1 1-cycles):
   Strongly Connected Components (|SCC| >= 2) detecting mutual-recursion & callback cycles.
3. Kolda & Bader (2009, SIAM Review):
   3rd-order CP-ALS Tensor Decomposition over (Shard x Signal x SecurityState)
   for high-order reconstruction-residual anomaly detection.
4. Li et al. (ICLR 2025, IRIS) / Wang et al. (NeurIPS 2024, LLMDFA) / RepoAudit (ICML 2025):
   Zero-hardcoding private fail-closed guard mining and bottom-up 1-hop call-chain bundles.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass
from typing import Any

from .models import SurfaceNode

# ===========================================================================
# 1. IRIS-INSPIRED PRIVATE GUARD MINER (Li et al., ICLR 2025)
# ===========================================================================

_FAIL_CLOSED_GUARD_CALL_RE = re.compile(
    r"\bif\s*\(\s*!?\s*(?:[A-Za-z_]\w*(?:::|\.|->))*"
    r"([A-Za-z_]\w{4,})\s*\([^;\n]{0,160}\)"
    r"(?:\s*(?:==\s*(?:false|0|nullptr|NULL)|!=\s*(?:true|0|ERR_OK|OK)))?"
    r"\s*\)\s*\{[^}]{0,220}\b(?:return\s+(?:false|nullptr|NULL|-1|ERR_[A-Z0-9_]+|403|401)|throw\b)",
    re.DOTALL,
)

_GUARD_STEM_RE = re.compile(
    r"^(?:is|has|can|should)[A-Z]|"
    r"(?:check|verify|valid|auth|perm|safe|sanit|filter|guard|allow|deny|"
    r"limit|bound|realpath|canonical|path|token|uid|pid|system|caller|"
    r"origin|host|scheme|sign|cert|acl|role|admin|size|range|overflow)",
    re.IGNORECASE,
)
_GUARD_PREFIX_CASE_RE = re.compile(r"^(?:is|has|can|should)[A-Z]")

_GUARD_STOPNAMES = frozenset(
    {
        "empty", "isEmpty", "exists", "isFile", "isDirectory", "isHidden",
        "isDestroyed", "isFinishing", "isAdded", "isShowing", "isAttached",
        "isConnected", "isEnabled", "isVisible", "isCancelled", "isDone",
        "equals", "equalsIgnoreCase", "contains", "startsWith",
        "endsWith", "length", "size", "count", "begin", "end", "find", "open",
        "close", "read", "write", "insert", "emplace", "push_back", "malloc",
        "calloc", "realloc", "memcpy", "memmove", "strcmp", "strncmp", "strlen",
        "snprintf", "sprintf", "printf", "system", "popen", "ioctl", "mmap",
    }
)


def mine_repo_private_guards(
    nodes: list[SurfaceNode],
    *,
    min_occurrences: int = 3,
    max_guards: int = 40,
) -> dict[str, int]:
    """Automatically discover repository-specific fail-closed guard/validator APIs.

    Scans extracted function bodies for recurring `if (!CustomCheck(...)) { return false/ERR; }`
    idioms with security/validation naming stems so Hnuhound adapts to proprietary
    sanitizers (e.g. `PathToRealPath`, `CheckBundlePath`, `VerifyCallerToken`) without hardcoding.
    """
    counts: Counter[str] = Counter()
    for n in nodes:
        seen_in_node: set[str] = set()
        for m in _FAIL_CLOSED_GUARD_CALL_RE.finditer(n.snippet):
            fn = m.group(1)
            if fn in _GUARD_STOPNAMES or fn in seen_in_node:
                continue
            if _GUARD_PREFIX_CASE_RE.match(fn) or _GUARD_STEM_RE.search(fn):
                # Reject accidental substring `is...` matches inside non-prefix words (e.g. `exists`)
                if fn.lower().startswith(("is", "has", "can", "should")) and not _GUARD_PREFIX_CASE_RE.match(fn):
                    continue
                counts[fn] += 1
                seen_in_node.add(fn)

    return {
        fn: cnt
        for fn, cnt in counts.most_common(max_guards)
        if cnt >= min_occurrences
    }


# ===========================================================================
# 2. DISCRETE DIFFERENTIAL GEOMETRY: Augmented Forman-Ricci Curvature
#    (Sreejith, Jost, Saucan & Samal 2016; Samal et al. 2018)
# ===========================================================================


@dataclass(slots=True)
class FormanGeometryReport:
    """Node-level Forman-Ricci curvature & architectural choke-point report."""

    node_curvature: dict[str, float]
    choke_point_ids: set[str]
    min_edge_curvature: float
    avg_node_curvature: float
    edges_analyzed: int


def compute_forman_ricci_curvature(
    directed_edges: list[tuple[str, str]],
) -> FormanGeometryReport:
    """Compute Augmented Forman-Ricci Curvature F#(e) = 4 - deg(u) - deg(v) + 3 * #tri(e).

    Strongly negative node curvature (F#(v) << 0) identifies cross-module geometric
    choke points / bridges where a defect impacts many otherwise disconnected modules.
    """
    adj: dict[str, set[str]] = {}
    undirected: set[tuple[str, str]] = set()
    for u, v in directed_edges:
        if u == v:
            continue
        a, b = (u, v) if u < v else (v, u)
        undirected.add((a, b))
        adj.setdefault(a, set()).add(b)
        adj.setdefault(b, set()).add(a)

    if not undirected:
        return FormanGeometryReport(
            node_curvature={},
            choke_point_ids=set(),
            min_edge_curvature=0.0,
            avg_node_curvature=0.0,
            edges_analyzed=0,
        )

    edge_curv_sum: dict[str, float] = {v: 0.0 for v in adj}
    min_e = 0.0
    for u, v in undirected:
        nu = adj[u]
        nv = adj[v]
        # Exact triangle count |N(u) ∩ N(v)|
        tri = len(nu & nv) if len(nu) <= len(nv) else len(nv & nu)
        f_e = float(4 - len(nu) - len(nv) + 3 * tri)
        if f_e < min_e:
            min_e = f_e
        edge_curv_sum[u] += f_e
        edge_curv_sum[v] += f_e

    node_curv: dict[str, float] = {}
    for v, total in edge_curv_sum.items():
        deg = len(adj[v])
        if deg > 0:
            node_curv[v] = round(total / float(deg), 3)

    vals = sorted(node_curv.values())
    avg_c = round(sum(vals) / float(len(vals)), 3) if vals else 0.0
    # Robust architectural choke points: immune to single extreme hub skewing p10
    p10_idx = max(0, int(len(vals) * 0.10) - 1)
    neg_thresh = min(-6.0, vals[p10_idx]) if vals else -6.0
    choke_ids = {
        v
        for v, c in node_curv.items()
        if (len(adj[v]) >= 3 and c <= neg_thresh) or (len(adj[v]) >= 8 and c <= -20.0)
    }

    return FormanGeometryReport(
        node_curvature=node_curv,
        choke_point_ids=choke_ids,
        min_edge_curvature=round(min_e, 3),
        avg_node_curvature=avg_c,
        edges_analyzed=len(undirected),
    )


# ===========================================================================
# 3. ALGEBRAIC TOPOLOGY: H1 Call Cycles (Tarjan Strongly Connected Components)
# ===========================================================================


def find_h1_call_cycles(
    directed_edges: list[tuple[str, str]],
) -> dict[str, list[str]]:
    """Find non-trivial H1 homology 1-cycles (SCCs with |C| >= 2) via iterative Tarjan's algorithm.

    Returns mapping `{node_id: sorted_cycle_member_ids}` for all nodes participating
    in mutual recursion or callback loops (Hodge curl components).
    """
    adj: dict[str, list[str]] = {}
    vertices: set[str] = set()
    for u, v in directed_edges:
        if u == v:
            continue
        adj.setdefault(u, []).append(v)
        vertices.add(u)
        vertices.add(v)

    if not vertices:
        return {}

    index_counter = 0
    indices: dict[str, int] = {}
    lowlink: dict[str, int] = {}
    on_stack: set[str] = set()
    scc_stack: list[str] = []
    cycles: dict[str, list[str]] = {}

    for start in sorted(vertices):
        if start in indices:
            continue
        call_stack: list[tuple[str, int]] = [(start, 0)]
        indices[start] = lowlink[start] = index_counter
        index_counter += 1
        scc_stack.append(start)
        on_stack.add(start)

        while call_stack:
            v, ni = call_stack[-1]
            nbrs = adj.get(v, ())
            if ni < len(nbrs):
                call_stack[-1] = (v, ni + 1)
                w = nbrs[ni]
                if w not in indices:
                    indices[w] = lowlink[w] = index_counter
                    index_counter += 1
                    scc_stack.append(w)
                    on_stack.add(w)
                    call_stack.append((w, 0))
                elif w in on_stack:
                    if indices[w] < lowlink[v]:
                        lowlink[v] = indices[w]
            else:
                call_stack.pop()
                if call_stack:
                    parent = call_stack[-1][0]
                    if lowlink[v] < lowlink[parent]:
                        lowlink[parent] = lowlink[v]
                if lowlink[v] == indices[v]:
                    comp: list[str] = []
                    while True:
                        w = scc_stack.pop()
                        on_stack.discard(w)
                        comp.append(w)
                        if w == v:
                            break
                    if len(comp) >= 2:
                        comp_sorted = sorted(comp)
                        for member in comp_sorted:
                            cycles[member] = comp_sorted

    return cycles


# ===========================================================================
# 4. 3RD-ORDER TENSOR CP-ALS ANOMALY DETECTION (Kolda & Bader, SIAM Review 2009)
# ===========================================================================

_TENSOR_STATES = ("VIOLATED", "UNPROVEN_UNBLOCKED", "UNPROVEN_GUARDED", "SATISFIED")


def _node_tensor_state(node: SurfaceNode) -> int:
    st = node.logic_verdict.get("status", "UNPROVEN")
    if st == "VIOLATED":
        return 0
    if st == "SATISFIED":
        return 3
    blocked = bool(node.causal_analysis.get("mediator_blocked")) or node.has_guard_check
    return 2 if blocked else 1


def _solve_small_linear(mat: list[list[float]], rhs: list[float]) -> list[float]:
    """Gaussian elimination with partial pivoting for tiny R x R systems (R <= 4)."""
    r = len(rhs)
    a = [row[:] + [rhs[i]] for i, row in enumerate(mat)]
    for col in range(r):
        piv = max(range(col, r), key=lambda i: abs(a[i][col]))
        a[col], a[piv] = a[piv], a[col]
        diag = a[col][col]
        if abs(diag) < 1e-12:
            continue
        inv = 1.0 / diag
        for j in range(col, r + 1):
            a[col][j] *= inv
        for i in range(r):
            if i == col:
                continue
            factor = a[i][col]
            if factor != 0.0:
                for j in range(col, r + 1):
                    a[i][j] -= factor * a[col][j]
    return [a[i][r] for i in range(r)]


def cp_als_3d_decompose(
    entries: dict[tuple[int, int, int], float],
    shape: tuple[int, int, int],
    *,
    rank: int = 2,
    n_iter: int = 18,
    reg: float = 1e-3,
) -> tuple[list[list[float]], list[list[float]], list[list[float]], float]:
    """Zero-dependency sparse 3rd-order CP-ALS decomposition X ≈ Σ_r a_r ∘ b_r ∘ c_r.

    Deterministic initialization (no random seed drift) and O(nnz * R^2) per iteration.
    Returns `(A, B, C, relative_reconstruction_error)`.
    """
    n0, n1, n2 = shape
    r = max(1, min(rank, n0, n1, n2, 4))

    # Deterministic smooth non-degenerate factor initialization
    def _init_factor(dim: int) -> list[list[float]]:
        out: list[list[float]] = []
        for i in range(dim):
            row = [0.5 + 0.4 * math.sin((i + 1) * (k + 1) * 0.73) for k in range(r)]
            out.append(row)
        return out

    A = _init_factor(n0)
    B = _init_factor(n1)
    C = _init_factor(n2)

    if not entries:
        return A, B, C, 0.0

    # Group sparse entries by mode for fast MTTKRP
    by_0: dict[int, list[tuple[int, int, float]]] = {}
    by_1: dict[int, list[tuple[int, int, float]]] = {}
    by_2: dict[int, list[tuple[int, int, float]]] = {}
    norm_x_sq = 0.0
    for (i, j, k), val in entries.items():
        by_0.setdefault(i, []).append((j, k, val))
        by_1.setdefault(j, []).append((i, k, val))
        by_2.setdefault(k, []).append((i, j, val))
        norm_x_sq += val * val

    def _gram(F: list[list[float]]) -> list[list[float]]:
        g = [[0.0] * r for _ in range(r)]
        for row in F:
            for p in range(r):
                rp = row[p]
                for q in range(r):
                    g[p][q] += rp * row[q]
        return g

    def _update_mode(
        dim: int,
        grouped: dict[int, list[tuple[int, int, float]]],
        F1: list[list[float]],
        F2: list[list[float]],
    ) -> list[list[float]]:
        g1 = _gram(F1)
        g2 = _gram(F2)
        v_mat = [[g1[p][q] * g2[p][q] + (reg if p == q else 0.0) for q in range(r)] for p in range(r)]
        new_F: list[list[float]] = [[0.0] * r for _ in range(dim)]
        for idx, items in grouped.items():
            rhs = [0.0] * r
            for i1, i2, val in items:
                r1 = F1[i1]
                r2 = F2[i2]
                for p in range(r):
                    rhs[p] += val * r1[p] * r2[p]
            new_F[idx] = _solve_small_linear(v_mat, rhs)
        return new_F

    for _ in range(n_iter):
        A = _update_mode(n0, by_0, B, C)
        B = _update_mode(n1, by_1, A, C)
        C = _update_mode(n2, by_2, A, B)

    # Compute relative reconstruction error over observed entries
    err_sq = 0.0
    for (i, j, k), val in entries.items():
        pred = sum(A[i][p] * B[j][p] * C[k][p] for p in range(r))
        diff = val - pred
        err_sq += diff * diff
    rel_err = round(math.sqrt(err_sq / max(1e-12, norm_x_sq)), 4)
    return A, B, C, rel_err


def compute_cp_tensor_anomalies(
    nodes: list[SurfaceNode],
    *,
    rank: int = 2,
    z_threshold: float = 1.5,
) -> tuple[dict[str, float], dict[str, Any]]:
    """Detect anomalous 3-way (Shard x Signal x State) cells via CP-ALS reconstruction residuals.

    Returns `(node_tensor_llr_map, summary_meta)`.
    """
    shards = sorted({n.shard_id for n in nodes})
    signals = sorted({s for n in nodes for s in n.signals})
    if len(shards) < 2 or len(signals) < 3 or len(nodes) < 12:
        return {}, {
            "enabled": False,
            "reason": "insufficient_tensor_dimensions",
            "shape": [len(shards), len(signals), len(_TENSOR_STATES)],
            "anomalous_cells": [],
        }

    s_idx = {s: i for i, s in enumerate(shards)}
    g_idx = {g: i for i, g in enumerate(signals)}

    cell_counts: Counter[tuple[int, int, int]] = Counter()
    cell_nodes: dict[tuple[int, int, int], list[str]] = {}
    for n in nodes:
        si = s_idx[n.shard_id]
        ki = _node_tensor_state(n)
        for sig in set(n.signals):
            gi = g_idx[sig]
            key = (si, gi, ki)
            cell_counts[key] += 1
            cell_nodes.setdefault(key, []).append(n.node_id)

    entries = {k: math.log1p(float(v)) for k, v in cell_counts.items()}
    shape = (len(shards), len(signals), len(_TENSOR_STATES))
    A, B, C, rel_err = cp_als_3d_decompose(entries, shape, rank=rank)
    eff_r = len(A[0])

    # Positive reconstruction residuals (observed significantly exceeds low-rank manifold expectation)
    residuals: dict[tuple[int, int, int], float] = {}
    for key, val in entries.items():
        i, j, k = key
        pred = sum(A[i][p] * B[j][p] * C[k][p] for p in range(eff_r))
        residuals[key] = max(0.0, val - pred)

    res_vals = list(residuals.values())
    mean_r = sum(res_vals) / float(len(res_vals))
    std_r = math.sqrt(sum((x - mean_r) ** 2 for x in res_vals) / float(len(res_vals)))
    if std_r < 1e-6:
        return {}, {
            "enabled": True,
            "shape": list(shape),
            "rank": eff_r,
            "relative_error": rel_err,
            "anomalous_cells": [],
        }

    node_llr: dict[str, float] = {}
    anomalous_cells: list[dict[str, Any]] = []
    for key, r_val in sorted(residuals.items(), key=lambda kv: -kv[1]):
        z = (r_val - mean_r) / std_r
        if z < z_threshold:
            break
        i, j, k = key
        state_name = _TENSOR_STATES[k]
        # Only boost risk-relevant states (not SATISFIED safe boilerplate bursts)
        if state_name == "SATISFIED":
            continue
        anomalous_cells.append(
            {
                "shard": shards[i],
                "signal": signals[j],
                "state": state_name,
                "count": cell_counts[key],
                "residual_z": round(z, 3),
            }
        )
        cell_boost = round(min(0.40, 0.14 * (z - z_threshold + 0.5)), 4)
        for nid in cell_nodes.get(key, ()):
            if cell_boost > node_llr.get(nid, 0.0):
                node_llr[nid] = cell_boost

    return node_llr, {
        "enabled": True,
        "shape": list(shape),
        "rank": eff_r,
        "relative_error": rel_err,
        "anomalous_cells_count": len(anomalous_cells),
        "top_anomalous_cells": anomalous_cells[:12],
    }


# ===========================================================================
# 5. BOTTOM-UP CALL-CHAIN CONTEXT BUNDLES (LLMDFA 2024 / RepoAudit 2025)
# ===========================================================================


def _node_compact_summary(node: SurfaceNode) -> dict[str, Any]:
    top_driver = None
    if node.shapley_attribution:
        k_best, v_best = max(node.shapley_attribution.items(), key=lambda kv: kv[1])
        top_driver = {"feature": k_best, "shapley": v_best}
    return {
        "node_id": node.node_id,
        "symbol": node.symbol,
        "file_path": node.file_path,
        "lines": f"{node.start_line}-{node.end_line}",
        "language": node.language,
        "score": node.priority_score,
        "impact_score": node.impact_score,
        "risk_score": node.risk_score,
        "severity_tier": node.context.get("severity_tier", "MEDIUM"),
        "k3_status": node.logic_verdict.get("status", "UNPROVEN"),
        "signals": node.signals,
        "source_vars": node.causal_analysis.get("source_vars", []),
        "sink_vars": node.causal_analysis.get("sink_vars", []),
        "disproofs": node.context.get("disproofs", []),
        "evidence_balance": node.context.get("evidence_balance", {}),
        "top_shapley": top_driver,
    }


def _compact_excerpt(snippet: str, max_lines: int = 16) -> str:
    lines = snippet.splitlines()
    if len(lines) <= max_lines:
        return snippet
    return "\n".join(lines[:max_lines] + [f"      // ... ({len(lines) - max_lines} lines omitted) ..."])


def build_call_chain_bundles(
    top_nodes: list[SurfaceNode],
    all_nodes: list[SurfaceNode],
    directed_edges: list[tuple[str, str]],
    *,
    max_bundles: int = 50,
) -> list[dict[str, Any]]:
    """Package Top-K nodes with 1-hop upstream callers, downstream callees, snippets & CEGAR/metadata context."""
    by_id = {n.node_id: n for n in all_nodes}
    callers_of: dict[str, list[str]] = {}
    callees_of: dict[str, list[str]] = {}
    for u, v in directed_edges:
        callees_of.setdefault(u, []).append(v)
        callers_of.setdefault(v, []).append(u)

    bundles: list[dict[str, Any]] = []
    for rank_idx, node in enumerate(top_nodes[:max_bundles], start=1):
        up_nodes = sorted(
            [by_id[cid] for cid in set(callers_of.get(node.node_id, ())) if cid in by_id],
            key=lambda x: -x.priority_score,
        )[:4]
        down_nodes = sorted(
            [by_id[cid] for cid in set(callees_of.get(node.node_id, ())) if cid in by_id],
            key=lambda x: -x.priority_score,
        )[:4]
        raw_geom = node.context.get("geometry")
        geom = (
            {**raw_geom, "has_call_edges": True}
            if raw_geom
            else {
                "has_call_edges": False,
                "forman_ricci_curvature": 0.0,
                "is_choke_point": False,
                "in_h1_call_cycle": False,
                "h1_cycle_size": 0,
                "note": "isolated_node_no_callgraph_edges",
            }
        )
        ctx = node.context or {}
        deep_context = {
            "cegar_refinement": ctx.get("cegar_refinement", []),
            "cegar_call_sites": ctx.get("cegar_call_sites", []),
            "cegar_taint_chains": ctx.get("cegar_taint_chains", []),
            "ir_ssa_chains": ctx.get("ir_ssa_chains", []),
            "field_taint_flow": ctx.get("field_taint_flow", []),
            "indirect_js_bridge": ctx.get("indirect_js_bridge", []),
            "shared_state_flows": ctx.get("shared_state_flows", []),
            "shared_state_writes": ctx.get("shared_state_writes", []),
            "caller_guarded": ctx.get("caller_guarded"),
            "all_callers_constant_args": ctx.get("all_callers_constant_args"),
            "metadata_idl_exposed": bool(ctx.get("metadata_idl_exposed")),
            "metadata_high_priv_service": ctx.get("metadata_high_priv_service"),
            "metadata_fileprovider_broad": ctx.get("metadata_fileprovider_broad"),
            "cybernetics": ctx.get("cybernetics"),
        }
        up_summaries = []
        for idx_u, u in enumerate(up_nodes):
            sm = _node_compact_summary(u)
            if idx_u < 2:
                sm["snippet_excerpt"] = _compact_excerpt(u.snippet, max_lines=16)
            up_summaries.append(sm)
        down_summaries = []
        for idx_d, d in enumerate(down_nodes):
            sm = _node_compact_summary(d)
            if idx_d < 2:
                sm["snippet_excerpt"] = _compact_excerpt(d.snippet, max_lines=16)
            down_summaries.append(sm)

        bundles.append(
            {
                "rank": rank_idx,
                "celf_rank": ctx.get("celf_rank", rank_idx),
                "target": _node_compact_summary(node),
                "geometry": geom,
                "deep_context": deep_context,
                "coupled_partner_files": ctx.get("coupled_partner_files", []),
                "upstream_callers": up_summaries,
                "downstream_callees": down_summaries,
                "snippet": node.snippet,
            }
        )
    return bundles
