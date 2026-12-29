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
from .rust_bridge import rust_cp_als_3d, rust_effective_ranks_batch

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
    if entries:
        rust_res = rust_cp_als_3d(entries, shape, rank=rank, n_iter=n_iter, reg=reg)
        if rust_res is not None:
            return rust_res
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


# ===========================================================================
# 6. SOURCE-TO-SINK EFFECTIVE NUMERICAL RANK (JOINT RESTRICTION RANK)
#    (Roy & Vetterli, EUSIPCO 2007; Spectral Source-to-Sink Transport)
# ===========================================================================


@dataclass(slots=True)
class ShardRestrictionRank:
    """Per-shard Source-to-Sink effective numerical rank and Stackelberg modulation."""

    shard_id: str
    num_sources: int
    num_sinks: int
    nonzero_entries: int
    effective_rank: float
    independence_ratio: float
    leading_energy_share: float
    stackelberg_multiplier: float
    dominant_sources: list[dict[str, Any]]

    def to_dict(self) -> dict[str, Any]:
        return {
            "shard_id": self.shard_id,
            "num_sources": self.num_sources,
            "num_sinks": self.num_sinks,
            "nonzero_entries": self.nonzero_entries,
            "effective_rank": self.effective_rank,
            "independence_ratio": self.independence_ratio,
            "leading_energy_share": self.leading_energy_share,
            "stackelberg_multiplier": self.stackelberg_multiplier,
            "dominant_sources": self.dominant_sources,
        }


def _symmetric_jacobi_eigen(
    mat: list[list[float]],
    *,
    max_sweeps: int = 24,
    tol: float = 1e-10,
) -> tuple[list[float], list[list[float]]]:
    """Deterministic cyclic Jacobi eigensolver for small symmetric PSD matrices.

    Returns `(eigenvalues, eigenvectors)` sorted descending by eigenvalue, where
    each entry of `eigenvectors` is a unit-length list of floats of length `n`.
    """
    n = len(mat)
    if n == 0:
        return [], []
    if n == 1:
        return [float(mat[0][0])], [[1.0]]

    a = [[float(mat[i][j]) for j in range(n)] for i in range(n)]
    v = [[1.0 if i == j else 0.0 for j in range(n)] for i in range(n)]

    for _ in range(max_sweeps):
        max_off = 0.0
        for p in range(n - 1):
            ap = a[p]
            for q in range(p + 1, n):
                apq = ap[q]
                abs_apq = abs(apq)
                if abs_apq > max_off:
                    max_off = abs_apq
                if abs_apq <= tol:
                    continue
                app = a[p][p]
                aqq = a[q][q]
                tau = (aqq - app) / (2.0 * apq)
                if tau >= 0.0:
                    t = 1.0 / (tau + math.sqrt(1.0 + tau * tau))
                else:
                    t = -1.0 / (-tau + math.sqrt(1.0 + tau * tau))
                c = 1.0 / math.sqrt(1.0 + t * t)
                s = t * c

                a[p][p] = app - t * apq
                a[q][q] = aqq + t * apq
                a[p][q] = 0.0
                a[q][p] = 0.0

                for r in range(n):
                    if r == p or r == q:
                        continue
                    arp = a[r][p]
                    arq = a[r][q]
                    nrp = c * arp - s * arq
                    nrq = s * arp + c * arq
                    a[r][p] = nrp
                    a[p][r] = nrp
                    a[r][q] = nrq
                    a[q][r] = nrq

                for r in range(n):
                    vrp = v[r][p]
                    vrq = v[r][q]
                    v[r][p] = c * vrp - s * vrq
                    v[r][q] = s * vrp + c * vrq

        if max_off <= tol:
            break

    order = sorted(range(n), key=lambda idx: -a[idx][idx])
    eigvals = [a[idx][idx] for idx in order]
    eigvecs = [[v[row][idx] for row in range(n)] for idx in order]
    return eigvals, eigvecs


def compute_matrix_effective_rank(
    matrix: list[list[float]],
    *,
    eps: float = 1e-9,
) -> tuple[float, list[float], list[list[float]]]:
    """Compute Roy-Vetterli effective numerical rank r_eff(M) = exp(H(sigma / ||sigma||_1)).

    Uses exact Gram-matrix Jacobi eigen-decomposition on the smaller dimension min(m, n)
    and recovers left singular vectors for source-side spectral transport attribution.
    Returns `(effective_rank, positive_singular_values, left_singular_vectors)`.
    """
    if not matrix or not matrix[0]:
        return 0.0, [], []
    m = len(matrix)
    n = len(matrix[0])

    if m <= n:
        # Gram matrix G = M M^T (m x m)
        gram = [[0.0] * m for _ in range(m)]
        for i in range(m):
            mi = matrix[i]
            for j in range(i, m):
                mj = matrix[j]
                val = sum(mi[k] * mj[k] for k in range(n))
                gram[i][j] = val
                gram[j][i] = val
        eigvals, eigvecs = _symmetric_jacobi_eigen(gram)
        max_lam = eigvals[0] if eigvals else 0.0
        lam_cutoff = max(eps * eps, max_lam * 1e-12)
        sigmas: list[float] = []
        u_vecs: list[list[float]] = []
        for lam, vec in zip(eigvals, eigvecs):
            if lam > lam_cutoff:
                sigmas.append(math.sqrt(lam))
                u_vecs.append(vec)
    else:
        # Gram matrix G = M^T M (n x n)
        gram = [[0.0] * n for _ in range(n)]
        for i in range(n):
            for j in range(i, n):
                val = sum(matrix[r][i] * matrix[r][j] for r in range(m))
                gram[i][j] = val
                gram[j][i] = val
        eigvals, v_vecs = _symmetric_jacobi_eigen(gram)
        max_lam = eigvals[0] if eigvals else 0.0
        lam_cutoff = max(eps * eps, max_lam * 1e-12)
        sigmas = []
        u_vecs = []
        for lam, vvec in zip(eigvals, v_vecs):
            if lam > lam_cutoff:
                sig = math.sqrt(lam)
                sigmas.append(sig)
                inv_sig = 1.0 / sig
                u = [sum(matrix[r][c] * vvec[c] for c in range(n)) * inv_sig for r in range(m)]
                u_vecs.append(u)

    if not sigmas:
        return 0.0, [], []

    total_sig = sum(sigmas)
    if total_sig <= eps:
        return 0.0, [], []

    entropy = 0.0
    for sig in sigmas:
        p = sig / total_sig
        if p > eps:
            entropy -= p * math.log(p)
    eff_rank = math.exp(entropy)
    return eff_rank, sigmas, u_vecs


def compute_source_sink_restriction_ranks(
    nodes: list[SurfaceNode],
    directed_edges: list[tuple[str, str]],
    *,
    max_dim: int = 48,
) -> tuple[dict[str, ShardRestrictionRank], dict[str, Any]]:
    """Compute per-shard Source-to-Sink effective numerical rank (Joint Restriction Rank).

    Builds a non-negative dependency matrix M^(s) in R^(|S| x |T|) for each shard from:
      1. Interprocedural IR/SSA witness chains (`ir_ssa_chains`),
      2. Upstream call-graph callers feeding unguarded/risky sinks, and
      3. Intraprocedural causal SCM `(source_vars -> sink)` channels.

    Low effective rank (r_eff ~ 1) indicates multiple sink alerts collapse onto a single
    shared root source; high effective rank indicates independent attack vectors, yielding
    a bounded structural multiplier `stackelberg_multiplier in [0.70, 1.45]` that modulates
    attacker reward R_a in `solve_stackelberg_allocation`.
    """
    if not nodes:
        return {}, {
            "enabled": False,
            "reason": "no_nodes",
            "shards_analyzed": 0,
            "mean_effective_rank": 0.0,
            "top_rank_shards": [],
        }

    by_id = {n.node_id: n for n in nodes}
    callers_of: dict[str, list[str]] = {}
    for u, v in directed_edges:
        if u != v:
            callers_of.setdefault(v, []).append(u)

    # Accumulate sparse (source_key, sink_key) -> weight per shard
    shard_edges: dict[str, dict[tuple[str, str], float]] = {}
    all_shards = sorted({n.shard_id for n in nodes})
    for sid in all_shards:
        shard_edges[sid] = {}

    for n in nodes:
        status = n.logic_verdict.get("status", "UNPROVEN")
        if status == "SATISFIED":
            continue
        if n.causal_analysis.get("constant_sink_only"):
            continue

        sid = n.shard_id
        em = shard_edges.setdefault(sid, {})
        score_scale = max(0.20, min(1.0, float(n.priority_score) / 100.0))
        blocked = bool(n.causal_analysis.get("mediator_blocked")) or bool(n.has_guard_check)
        base_w = (1.0 if status == "VIOLATED" else (0.35 if blocked else 0.80)) * score_scale

        # Channel 1: Interprocedural IR/SSA witness chains
        ssa_chains = (n.context or {}).get("ir_ssa_chains") or []
        ssa_added = False
        for ch in ssa_chains:
            if not isinstance(ch, dict):
                continue
            src_origin = (
                ch.get("source_node_id")
                or ch.get("source_symbol")
                or ch.get("caller")
                or ch.get("source_var")
                or ch.get("source")
            )
            sink_kind = ch.get("sink_kind") or ch.get("sink") or (n.signals[0] if n.signals else "sink")
            if not src_origin:
                continue
            src_key = f"ssa:{src_origin}"
            sink_key = f"{n.node_id}::{sink_kind}"
            w = max(base_w, 0.90 * score_scale)
            if w > em.get((src_key, sink_key), 0.0):
                em[(src_key, sink_key)] = w
            ssa_added = True

        # Channel 2: Direct upstream callers (captures shared-root fan-out collapse)
        up_callers = callers_of.get(n.node_id, ())
        primary_sig = n.signals[0] if n.signals else "risk"
        sink_key_node = f"{n.node_id}::{primary_sig}"
        if up_callers:
            for cid in up_callers[:6]:
                caller_node = by_id.get(cid)
                src_label = f"caller:{caller_node.symbol}" if caller_node else f"caller:{cid}"
                if base_w > em.get((src_label, sink_key_node), 0.0):
                    em[(src_label, sink_key_node)] = base_w

        # Channel 3: Intraprocedural causal SCM source_vars -> sink
        src_vars = n.causal_analysis.get("source_vars") or []
        if src_vars and not up_callers and not ssa_added:
            ace = abs(float(n.causal_analysis.get("ace", 0.0)))
            w_scm = max(base_w, min(1.0, ace)) * score_scale
            for sv in src_vars[:6]:
                src_key = f"local:{n.file_path}::{n.method_name}::{sv}"
                if w_scm > em.get((src_key, sink_key_node), 0.0):
                    em[(src_key, sink_key_node)] = w_scm
        elif not up_callers and not ssa_added and status == "VIOLATED":
            # Entry-point violated sink with implicit external source
            src_key = f"entry:{n.symbol}"
            if base_w > em.get((src_key, sink_key_node), 0.0):
                em[(src_key, sink_key_node)] = base_w

    raw_results: dict[str, tuple[int, int, int, float, float, float, list[dict[str, Any]]]] = {}
    pos_ranks: list[float] = []

    # Prebuild all active shard matrices so Rust can solve Jacobi SVD across all shards in parallel
    prepared_shards: list[tuple[str, list[str], list[str], list[list[float]], int]] = []
    for sid in all_shards:
        em = shard_edges.get(sid, {})
        if not em:
            raw_results[sid] = (0, 0, 0, 0.0, 0.0, 0.0, [])
            continue

        # Cap to top max_dim sources and sinks by total incident weight for O(d^3) safety
        src_weights: Counter[str] = Counter()
        sink_weights: Counter[str] = Counter()
        for (u, v), w in em.items():
            src_weights[u] += w
            sink_weights[v] += w

        top_sources = [k for k, _ in sorted(src_weights.items(), key=lambda kv: (-kv[1], kv[0]))[:max_dim]]
        top_sinks = [k for k, _ in sorted(sink_weights.items(), key=lambda kv: (-kv[1], kv[0]))[:max_dim]]
        s_map = {k: i for i, k in enumerate(top_sources)}
        t_map = {k: j for j, k in enumerate(top_sinks)}

        mat = [[0.0] * len(top_sinks) for _ in range(len(top_sources))]
        nnz = 0
        for (u, v), w in em.items():
            si = s_map.get(u)
            tj = t_map.get(v)
            if si is not None and tj is not None and w > 0.0:
                mat[si][tj] = w
                nnz += 1
        prepared_shards.append((sid, top_sources, top_sinks, mat, nnz))

    rust_ranks_map = (
        rust_effective_ranks_batch([{"shard_id": sid, "matrix": mat} for sid, _, _, mat, _ in prepared_shards])
        if prepared_shards
        else None
    )

    for sid, top_sources, top_sinks, mat, nnz in prepared_shards:
        if rust_ranks_map is not None and sid in rust_ranks_map:
            eff_rank, sigmas, u_vecs = rust_ranks_map[sid]
        else:
            eff_rank, sigmas, u_vecs = compute_matrix_effective_rank(mat)
        min_dim = max(1, min(len(top_sources), len(top_sinks)))
        indep_ratio = eff_rank / float(min_dim) if eff_rank > 0.0 else 0.0
        frob_sq = sum(s * s for s in sigmas)
        lead_share = (sigmas[0] * sigmas[0] / frob_sq) if (sigmas and frob_sq > 1e-12) else 0.0

        # Spectral back-transport: rank top sources by energy across top-3 singular modes
        dom_sources: list[dict[str, Any]] = []
        if sigmas and u_vecs and frob_sq > 1e-12:
            top_k_modes = min(3, len(sigmas))
            src_energy: list[tuple[float, str, int]] = []
            for idx_u, src_name in enumerate(top_sources):
                energy = sum(
                    (sigmas[m] * sigmas[m] / frob_sq) * (u_vecs[m][idx_u] ** 2)
                    for m in range(top_k_modes)
                )
                fanout = sum(1 for val in mat[idx_u] if val > 0.0)
                src_energy.append((energy, src_name, fanout))
            src_energy.sort(key=lambda x: (-x[0], x[1]))
            for energy, src_name, fanout in src_energy[:3]:
                if energy > 1e-4:
                    dom_sources.append(
                        {
                            "source": src_name,
                            "spectral_share": round(energy, 4),
                            "sink_fanout": fanout,
                        }
                    )

        if eff_rank > 0.0:
            pos_ranks.append(eff_rank)
        raw_results[sid] = (
            len(top_sources),
            len(top_sinks),
            nnz,
            round(eff_rank, 4),
            round(indep_ratio, 4),
            round(lead_share, 4),
            dom_sources,
        )

    mean_rank = (sum(pos_ranks) / float(len(pos_ranks))) if pos_ranks else 1.0
    denom_log = math.log1p(max(1e-6, mean_rank))

    reports: dict[str, ShardRestrictionRank] = {}
    for sid in all_shards:
        n_src, n_snk, nnz, eff_r, indep_r, lead_sh, dom_src = raw_results[sid]
        if eff_r <= 0.0:
            mult = 0.85
        else:
            raw_mult = 0.75 + 0.25 * (math.log1p(eff_r) / denom_log)
            mult = min(1.45, max(0.70, raw_mult))
        reports[sid] = ShardRestrictionRank(
            shard_id=sid,
            num_sources=n_src,
            num_sinks=n_snk,
            nonzero_entries=nnz,
            effective_rank=eff_r,
            independence_ratio=indep_r,
            leading_energy_share=lead_sh,
            stackelberg_multiplier=round(mult, 4),
            dominant_sources=dom_src,
        )

    top_shards = [
        rep.to_dict()
        for rep in sorted(reports.values(), key=lambda r: (-r.effective_rank, r.shard_id))[:10]
        if rep.effective_rank > 0.0
    ]
    summary = {
        "enabled": bool(pos_ranks),
        "shards_analyzed": len(all_shards),
        "active_shards": len(pos_ranks),
        "mean_effective_rank": round(mean_rank, 4) if pos_ranks else 0.0,
        "max_effective_rank": round(max(pos_ranks), 4) if pos_ranks else 0.0,
        "top_rank_shards": top_shards,
    }
    return reports, summary


# ===========================================================================
# 7. LOCAL-TO-GLOBAL OBSTRUCTION (CELLULAR SHEAF COHOMOLOGY H^1)
#    (Tate-Shafarevich Sha Obstruction Analogy via Discrete Sheaf Laplacian)
# ===========================================================================

_SHEAF_DOMAINS = ("auth", "path", "escape", "bounds")

_SIGNAL_TO_SHEAF_DOMAIN: dict[str, str] = {
    "ipc_deserialization": "auth",
    "access_control_gate": "auth",
    "dynamic_ipc_receiver": "auth",
    "exported_entry_lifecycle": "auth",
    "intent_ipc": "auth",
    "pending_intent_mutability": "auth",
    "file_path_toctou": "path",
    "path_file_zip": "path",
    "path_fs_io": "path",
    "path_file_upload": "path",
    "sql_provider": "escape",
    "sql_query": "escape",
    "sql_nosql_query": "escape",
    "command_exec": "escape",
    "command_process": "escape",
    "webview_config": "escape",
    "webview_js_bridge": "escape",
    "xxe_xml_parser": "escape",
    "integer_arith_alloc": "bounds",
    "unsafe_mem_copy": "bounds",
    "unbounded_loop_growth": "bounds",
    "stream_archive_decode": "bounds",
    "kernel_driver_io": "bounds",
}


def _node_sheaf_posture(node: SurfaceNode) -> list[float]:
    """Build 4-channel local contract posture vector x_v in [-1, 1]^4 over (auth, path, escape, bounds).

    +1.0: node verifies/supplies a guard in domain d
    -1.0: node requires a guard in domain d (unproven/violated unguarded sink)
     0.0: domain inactive at node v
    """
    ctx = node.context or {}
    status = node.logic_verdict.get("status", "UNPROVEN")
    vec = [0.0, 0.0, 0.0, 0.0]
    dom_idx = {d: i for i, d in enumerate(_SHEAF_DOMAINS)}

    # Guard domains explicitly supplied/verified by this node
    supplied: set[str] = set()
    for g in ctx.get("ir_ssa_verified_guards") or ():
        gl = str(g).lower()
        if gl in dom_idx:
            supplied.add(gl)
        elif gl == "host":
            supplied.add("escape")
    cg_discharged = (ctx.get("caller_guarded") or {}).get("discharged_guards") or ()
    for g in cg_discharged:
        gl = str(g).lower()
        if gl in dom_idx:
            supplied.add(gl)
    for g in ctx.get("iris_mined_guards") or ():
        gl = str(g).lower()
        if any(k in gl for k in ("perm", "auth", "caller", "uid", "role", "token")):
            supplied.add("auth")
        if any(k in gl for k in ("path", "file", "canon", "real", "dir")):
            supplied.add("path")
        if any(k in gl for k in ("sql", "html", "shell", "escap", "sanit", "host", "url")):
            supplied.add("escape")
        if any(k in gl for k in ("size", "len", "bound", "limit", "cap", "overflow")):
            supplied.add("bounds")

    # Domains required by this node's sink signals
    active_doms: set[str] = set()
    for sig in node.signals:
        d = _SIGNAL_TO_SHEAF_DOMAIN.get(sig)
        if d:
            active_doms.add(d)

    for d in supplied:
        vec[dom_idx[d]] = 1.0

    for d in active_doms:
        idx = dom_idx[d]
        if status == "SATISFIED" or d in supplied:
            vec[idx] = 1.0
        elif node.has_guard_check and not (status == "VIOLATED"):
            # Locally guarded, but K3 is still UNPROVEN -> partial local supply (+0.35)
            vec[idx] = max(vec[idx], 0.35)
        else:
            # Unguarded requirement -> relies on caller/global contract (-1.0)
            vec[idx] = -1.0

    return vec


def compute_sheaf_h1_obstructions(
    nodes: list[SurfaceNode],
    directed_edges: list[tuple[str, str]],
    *,
    relax_iters: int = 8,
    step_size: float = 0.20,
    obstruction_threshold: float = 0.45,
) -> tuple[dict[str, float], dict[str, Any]]:
    """Detect local-to-global contract obstructions via Cellular Sheaf H^1 Harmonic Energy.

    Models cross-function / cross-shard security assumptions as a 4-domain cellular sheaf
    F(v) = R^4 over (auth, path, escape, bounds). On every directed call edge e = (u -> v),
    the coboundary defect measures unsatisfied contract assumptions where callee v requires
    domain d (x_v[d] < 0) while caller u fails to supply domain d (x_u[d] <= 0), including
    "domain-mismatch" cases where u is locally guarded in d' != d.

    Running pinned Sheaf Laplacian relaxation L_F = delta^T W delta (with unguarded entry
    sources and proven sinks pinned) isolates irreducible H^1 obstructions where no global
    consistent guard section exists. Emits a conservative bounded LLR in [0, 0.32] only for
    UNPROVEN nodes with high irreducible H^1 obstruction energy.
    """
    if len(nodes) < 2 or not directed_edges:
        return {}, {
            "enabled": False,
            "reason": "insufficient_graph",
            "sheaf_edges_analyzed": 0,
            "obstruction_nodes": 0,
            "cross_shard_obstructions": 0,
            "max_h1_energy": 0.0,
            "top_obstructions": [],
        }

    by_id = {n.node_id: n for n in nodes}
    # Deduplicate valid directed call edges
    edges: list[tuple[str, str, float, bool]] = []
    seen_e: set[tuple[str, str]] = set()
    in_deg: Counter[str] = Counter()
    for u, v in directed_edges:
        if u == v or u not in by_id or v not in by_id or (u, v) in seen_e:
            continue
        seen_e.add((u, v))
        cross_shard = by_id[u].shard_id != by_id[v].shard_id
        w_e = 1.35 if cross_shard else 1.0
        edges.append((u, v, w_e, cross_shard))
        in_deg[v] += 1

    if not edges:
        return {}, {
            "enabled": False,
            "reason": "no_valid_edges",
            "sheaf_edges_analyzed": 0,
            "obstruction_nodes": 0,
            "cross_shard_obstructions": 0,
            "max_h1_energy": 0.0,
            "top_obstructions": [],
        }

    # Initial 0-cochain x^(0): node_id -> 4-dim contract posture
    x_state: dict[str, list[float]] = {nid: _node_sheaf_posture(n) for nid, n in by_id.items()}

    # Pin boundary conditions: entry callers (in_deg == 0 or exported) and proven SATISFIED/VIOLATED nodes
    pinned: set[str] = set()
    for nid, n in by_id.items():
        st = n.logic_verdict.get("status", "UNPROVEN")
        if st in {"SATISFIED", "VIOLATED"} or in_deg[nid] == 0 or bool((n.context or {}).get("exported")):
            pinned.add(nid)

    # Active adjacency for damped Sheaf Laplacian relaxation over interior unpinned nodes
    adj_w: dict[str, list[tuple[str, float]]] = {}
    deg_w: dict[str, float] = {}
    for u, v, w_e, _ in edges:
        adj_w.setdefault(u, []).append((v, w_e))
        adj_w.setdefault(v, []).append((u, w_e))
        deg_w[u] = deg_w.get(u, 0.0) + w_e
        deg_w[v] = deg_w.get(v, 0.0) + w_e

    for _ in range(relax_iters):
        next_x: dict[str, list[float]] = {}
        for nid, vec in x_state.items():
            if nid in pinned or nid not in adj_w:
                next_x[nid] = vec
                continue
            dw = deg_w[nid]
            nbrs = adj_w[nid]
            updated = [0.0, 0.0, 0.0, 0.0]
            for d in range(4):
                # Only relax non-negative supply channels (never erase explicit sink demand < 0)
                if vec[d] < 0.0:
                    updated[d] = vec[d]
                    continue
                lap = sum(w * (vec[d] - max(0.0, x_state[nb][d])) for nb, w in nbrs) / dw
                updated[d] = max(0.0, min(1.0, vec[d] - step_size * lap))
            next_x[nid] = updated
        x_state = next_x

    # Evaluate residual H^1 coboundary obstruction energy on each directed edge u -> v
    node_h1_sum: dict[str, float] = {}
    node_edge_cnt: Counter[str] = Counter()
    node_mismatch_doms: dict[str, set[str]] = {}
    node_cross_shard: dict[str, bool] = {}
    node_local_mismatch: dict[str, bool] = {}

    for u, v, w_e, cross_shard in edges:
        xu = x_state[u]
        xv = x_state[v]
        edge_energy = 0.0
        mismatched: list[str] = []
        u_has_other_guard = any(xu[k] >= 0.35 for k in range(4))
        for d_i, d_name in enumerate(_SHEAF_DOMAINS):
            if xv[d_i] < -1e-6:
                # Callee v demands domain d_name; caller u supplies max(0, xu[d_i])
                defect = max(0.0, (-xv[d_i]) - max(0.0, xu[d_i]))
                if defect > 1e-4:
                    # Extra local-to-global penalty when caller IS locally guarded in a DIFFERENT domain
                    dom_mismatch_mult = 1.15 if (u_has_other_guard and xu[d_i] <= 0.0) else 1.0
                    edge_energy += w_e * dom_mismatch_mult * (defect * defect)
                    mismatched.append(d_name)
        node_edge_cnt[v] += 1
        if edge_energy > 0.0:
            node_h1_sum[v] = node_h1_sum.get(v, 0.0) + edge_energy
            node_mismatch_doms.setdefault(v, set()).update(mismatched)
            if cross_shard:
                node_cross_shard[v] = True
            if u_has_other_guard:
                node_local_mismatch[v] = True

    node_llr: dict[str, float] = {}
    obstructions: list[dict[str, Any]] = []
    cross_shard_cnt = 0
    max_h1 = 0.0

    for nid, h1_tot in node_h1_sum.items():
        cnt = max(1, node_edge_cnt[nid])
        h1_avg = round(h1_tot / float(cnt), 4)
        if h1_avg > max_h1:
            max_h1 = h1_avg
        n = by_id[nid]
        is_cross = bool(node_cross_shard.get(nid))
        is_dom_mismatch = bool(node_local_mismatch.get(nid))
        doms = sorted(node_mismatch_doms.get(nid, set()))

        llr_boost = 0.0
        if h1_avg >= obstruction_threshold and n.logic_verdict.get("status") == "UNPROVEN":
            raw_boost = 0.14 + 0.12 * min(1.5, h1_avg - obstruction_threshold)
            if is_cross:
                raw_boost += 0.05
            if is_dom_mismatch:
                raw_boost += 0.04
            llr_boost = round(min(0.32, raw_boost), 4)
            node_llr[nid] = llr_boost

        if h1_avg >= obstruction_threshold:
            if is_cross:
                cross_shard_cnt += 1
            n.context["sheaf_h1_obstruction"] = {
                "h1_energy": h1_avg,
                "mismatched_domains": doms,
                "cross_shard_mismatch": is_cross,
                "caller_other_domain_guarded": is_dom_mismatch,
                "obstruction_llr": llr_boost,
            }
            obstructions.append(
                {
                    "node_id": nid,
                    "symbol": n.symbol,
                    "file_path": n.file_path,
                    "k3_status": n.logic_verdict.get("status", "UNPROVEN"),
                    "h1_energy": h1_avg,
                    "mismatched_domains": doms,
                    "cross_shard_mismatch": is_cross,
                    "caller_other_domain_guarded": is_dom_mismatch,
                    "obstruction_llr": llr_boost,
                }
            )

    obstructions.sort(key=lambda o: (-o["h1_energy"], -int(o["cross_shard_mismatch"]), o["node_id"]))
    meta = {
        "enabled": True,
        "sheaf_edges_analyzed": len(edges),
        "obstruction_threshold": obstruction_threshold,
        "obstruction_nodes": len(obstructions),
        "cross_shard_obstructions": cross_shard_cnt,
        "llr_boosted_nodes": len(node_llr),
        "max_h1_energy": round(max_h1, 4),
        "top_obstructions": obstructions[:12],
    }
    return node_llr, meta
