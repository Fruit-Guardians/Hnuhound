"""Game theory, measure theory & risk aggregation: RoleCast, Shapley, Stackelberg, CELF, IB slicing, and file risk."""

from __future__ import annotations

import heapq
import math
import re
from collections import Counter
from dataclasses import dataclass
from typing import Any

from ..models import SurfaceNode

from .probability import empirical_bayes_guard_inconsistency
from .causality import _IDENT_STOPWORDS, _IDENT_TOKEN_RE, _SOURCE_ASSIGN_RE

# 4b. ROLECAST ACCESS-CONTROL CONSISTENCY (Son, McKinley & Shmatikov, OOPSLA 2011)
# ===========================================================================

_AUTH_CHECK_BODY_RE = re.compile(
    r"\b(?:VerifyPermission|VerifyCallingPermission\w*|CheckPermission|CheckCallingPermission|"
    r"VerifySystemApp|IsSystemApp|VerifyCallingBundleSdkVersion|GetCallingUid|GetCallingTokenId|"
    r"checkCallingPermission|enforceCallingPermission|requireAuth|isAuthenticated|isAdmin|"
    r"checkRole|hasPermission|authorize|jwt\.verify|checkCSRFForm|checkCSRFParam|validateCsrf|verifyCsrfToken)\b"
)
_ROLE_CLASS_HINT_RE = re.compile(
    r"(?:Host|Service|Impl|Stub|Controller|Manager|Handler|Router|Api|Endpoint|Provider)",
    re.IGNORECASE,
)


def analyze_rolecast_consistency(
    nodes: list[SurfaceNode],
    *,
    alpha0: float = 1.5,
    beta0: float = 1.5,
    max_bonus: float = 15.0,
) -> dict[str, Any]:
    """RoleCast (OOPSLA 2011) role-context access-control consistency analysis.

    Partitions methods by `(file_path, class_name)` service/controller roles; when
    peer methods in a role consistently enforce authorization checks (posterior
    >= 0.55), flags sibling methods that omit or weaken authorization.
    """
    role_groups: dict[tuple[str, str], list[SurfaceNode]] = {}
    for n in nodes:
        if _ROLE_CLASS_HINT_RE.search(n.class_name) or _ROLE_CLASS_HINT_RE.search(n.file_path):
            role_groups.setdefault((n.file_path, n.class_name), []).append(n)

    flagged = 0
    roles_analyzed = 0
    for (fp, cls), grp in role_groups.items():
        if len(grp) < 3:
            continue
        roles_analyzed += 1
        auth_checked = [n for n in grp if _AUTH_CHECK_BODY_RE.search(n.snippet)]
        if len(auth_checked) < 2:
            continue
        bonus, bits, p_post = empirical_bayes_guard_inconsistency(
            guarded_siblings=len(auth_checked),
            total_siblings=len(grp),
            alpha0=alpha0,
            beta0=beta0,
            max_bonus=max_bonus,
        )
        if bonus <= 0.0:
            continue
        checked_ids = {n.node_id for n in auth_checked}
        for n in grp:
            if n.node_id not in checked_ids:
                n.priority_score = round(n.priority_score + bonus, 2)
                n.context["rolecast_missing_auth"] = {
                    "role": cls or fp,
                    "role_auth_posterior": p_post,
                    "surprisal_bits": bits,
                    "bonus": bonus,
                }
                flagged += 1

    return {"roles_analyzed": roles_analyzed, "missing_auth_anomalies": flagged}


# ===========================================================================
# 5. GAME THEORY: Exact O(|S|^2) Shapley Value & Stackelberg Equilibrium
# ===========================================================================


def exact_noisy_or_shapley(feature_probs: dict[str, float]) -> dict[str, float]:
    """Exact closed-form Shapley values (Shapley 1953) for a Noisy-OR cooperative game.

    For characteristic function v(T) = 1 - Π_{j in T} (1 - p_j) with q_j = 1 - p_j:
        φ_i(v) = p_i * Σ_{k=0}^{m-1} [k! (m - 1 - k)! / m!] * e_k({q_j : j != i})
    where e_k is the k-th elementary symmetric polynomial, computed in O(m^2) via DP.
    Guarantees the Shapley efficiency axiom: Σ_i φ_i(v) == v(S).
    """
    items = [(k, min(0.95, max(0.0, float(v)))) for k, v in feature_probs.items() if v > 0.0]
    m = len(items)
    if m == 0:
        return {}
    if m == 1:
        return {items[0][0]: round(items[0][1], 6)}

    # Precompute Shapley weights w[k] = k! * (m - 1 - k)! / m!
    fact = [math.factorial(i) for i in range(m + 1)]
    weights = [fact[k] * fact[m - 1 - k] / float(fact[m]) for k in range(m)]

    # Compute elementary symmetric polynomials E[0..m] over all q_j = 1 - p_j
    qs = [1.0 - p for _, p in items]
    poly_all = [0.0] * (m + 1)
    poly_all[0] = 1.0
    for q in qs:
        for k in range(m, 0, -1):
            poly_all[k] += poly_all[k - 1] * q

    out: dict[str, float] = {}
    for idx, (name, p_i) in enumerate(items):
        q_i = qs[idx]
        # Polynomial division by (1 + q_i * x) to get e_k(S \ {i}) in O(m)
        e_without = [0.0] * m
        e_without[0] = 1.0
        for k in range(1, m):
            e_without[k] = poly_all[k] - q_i * e_without[k - 1]
        phi_i = p_i * sum(weights[k] * e_without[k] for k in range(m))
        out[name] = round(phi_i, 6)

    return out


@dataclass(slots=True)
class StackelbergAllocation:
    """Strong Stackelberg Security Game equilibrium allocation for one shard."""

    shard_id: str
    attacker_reward: float
    attacker_cost: float
    defense_coverage: float  # Optimal x_t in [0, 1]
    recommended_slots: int
    residual_attacker_utility: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "shard_id": self.shard_id,
            "attacker_reward": self.attacker_reward,
            "attacker_cost": self.attacker_cost,
            "defense_coverage": self.defense_coverage,
            "recommended_slots": self.recommended_slots,
            "residual_attacker_utility": self.residual_attacker_utility,
        }


def solve_stackelberg_allocation(
    shard_payoffs: dict[str, tuple[float, float]],
    *,
    total_budget: float = 1.0,
    total_slots: int = 200,
) -> dict[str, StackelbergAllocation]:
    """Solve Strong Stackelberg Equilibrium (Tambe 2011) via exact minimax water-filling.

    Each target shard t has attacker reward R_t > 0 and cost/penalty C_t >= 0.
    Attacker utility under defender coverage x_t in [0, 1] is:
        U_a(t, x_t) = (1 - x_t) * R_t - x_t * C_t = R_t - x_t * (R_t + C_t)
    Defender chooses x_t in [0, 1] with Σ x_t <= total_budget to minimize
    max_t U_a(t, x_t).
    """
    if not shard_payoffs:
        return {}

    budget = min(float(len(shard_payoffs)), max(0.0, float(total_budget)))
    items = [(sid, max(1e-6, float(r)), max(0.0, float(c))) for sid, (r, c) in shard_payoffs.items()]

    def _required_budget(tau: float) -> float:
        req = 0.0
        for _, r, c in items:
            if r > tau:
                x_t = min(1.0, (r - tau) / (r + c))
                req += max(0.0, x_t)
        return req

    lo = -max(c for _, _, c in items) - 1.0
    hi = max(r for _, r, _ in items) + 1.0
    for _ in range(50):
        mid = 0.5 * (lo + hi)
        if _required_budget(mid) > budget:
            lo = mid
        else:
            hi = mid
    tau_star = hi

    raw_cov: dict[str, float] = {}
    for sid, r, c in items:
        x_t = 0.0 if r <= tau_star else min(1.0, max(0.0, (r - tau_star) / (r + c)))
        raw_cov[sid] = x_t

    sum_cov = sum(raw_cov.values())
    allocs: dict[str, StackelbergAllocation] = {}
    for sid, r, c in items:
        x_t = raw_cov[sid]
        share = (x_t / sum_cov) if sum_cov > 1e-9 else (1.0 / len(items))
        slots = max(1, int(round(share * total_slots))) if total_slots > 0 else 0
        u_res = r - x_t * (r + c)
        allocs[sid] = StackelbergAllocation(
            shard_id=sid,
            attacker_reward=round(r, 3),
            attacker_cost=round(c, 3),
            defense_coverage=round(x_t, 4),
            recommended_slots=slots,
            residual_attacker_utility=round(u_res, 3),
        )
    return allocs


# ===========================================================================
# 6. MEASURE THEORY: Radon-Nikodym Density & CELF Submodular Selection
# ===========================================================================


def compute_radon_nikodym_density(
    shard_risk_mass: dict[str, float],
    shard_code_mass: dict[str, float],
) -> dict[str, float]:
    """Compute Radon-Nikodym density ratio dν/dμ per shard.

    ν = normalized risk measure across shards; μ = normalized code-file measure.
    Values > 1.0 identify risk-concentrated hotspot shards.
    """
    total_nu = sum(max(0.0, v) for v in shard_risk_mass.values())
    total_mu = sum(max(0.0, v) for v in shard_code_mass.values())
    if total_nu <= 1e-9 or total_mu <= 1e-9:
        return {sid: 1.0 for sid in shard_code_mass}

    out: dict[str, float] = {}
    for sid, mu_s in shard_code_mass.items():
        p_mu = max(1e-6, mu_s / total_mu)
        p_nu = max(0.0, shard_risk_mass.get(sid, 0.0)) / total_nu
        out[sid] = round(p_nu / p_mu, 3)
    return out


def celf_submodular_select(
    nodes: list[SurfaceNode],
    *,
    k: int,
    lambda_shard: float = 5.5,
    lambda_signal: float = 4.0,
    lambda_file: float = 4.5,
    shard_weights: dict[str, float] | None = None,
) -> list[SurfaceNode]:
    """Select top-K nodes via CELF (Leskovec et al. 2007) monotone submodular maximization.

    When `shard_weights` (e.g. Stackelberg equilibrium coverages x_s*) are supplied,
    shard coverage is modulated as `lambda_shard * (0.5 + x_s*)`, closing the
    Game Theory -> Measure Theory loop.
    """
    n = len(nodes)
    if n <= 1:
        return list(nodes)
    target_k = n if k <= 0 or k >= n else k

    weights = [
        max(0.1, float(node.priority_score) + (30.0 if node.logic_verdict.get("status") == "VIOLATED" else 0.0))
        for node in nodes
    ]
    shard_mass: dict[str, float] = {}
    signal_mass: dict[str, float] = {}
    file_mass: dict[str, float] = {}
    file_counts: Counter[str] = Counter()

    def _marginal_gain(idx: int) -> float:
        node = nodes[idx]
        w = weights[idx]
        f_cnt = file_counts[node.file_path]
        gain = w / (1.0 + 0.35 * f_cnt)

        s_old = shard_mass.get(node.shard_id, 0.0)
        s_mult = (0.5 + float(shard_weights.get(node.shard_id, 0.5))) if shard_weights else 1.0
        gain += (lambda_shard * s_mult) * (math.sqrt(s_old + w) - math.sqrt(s_old))

        f_old = file_mass.get(node.file_path, 0.0)
        gain += lambda_file * (math.sqrt(f_old + w) - math.sqrt(f_old))

        for sig in set(node.signals):
            g_old = signal_mass.get(sig, 0.0)
            gain += lambda_signal * (math.sqrt(g_old + w) - math.sqrt(g_old))
        return gain

    # Max-heap storing (-marginal_gain, last_updated_step, idx)
    heap: list[tuple[float, int, int]] = []
    for i in range(n):
        heapq.heappush(heap, (-_marginal_gain(i), -1, i))

    selected: list[SurfaceNode] = []
    for step in range(target_k):
        while heap:
            neg_g, last_step, idx = heapq.heappop(heap)
            if last_step == step:
                node = nodes[idx]
                w = weights[idx]
                selected.append(node)
                file_counts[node.file_path] += 1
                shard_mass[node.shard_id] = shard_mass.get(node.shard_id, 0.0) + w
                file_mass[node.file_path] = file_mass.get(node.file_path, 0.0) + w
                for sig in set(node.signals):
                    signal_mass[sig] = signal_mass.get(sig, 0.0) + w
                break
            recomputed = _marginal_gain(idx)
            heapq.heappush(heap, (-recomputed, step, idx))

    return selected


# ===========================================================================
# 7. INFORMATION BOTTLENECK: 1-Hop Backward Data-Dependency Extraction
# ===========================================================================


def extract_backward_dependency_lines(
    raw_lines: list[str],
    high_mi_indices: set[int],
) -> set[int]:
    """Identify earlier lines defining/assigning variables referenced on high-MI sink lines.

    Approximates mutual information I(X_line; Y_sink) for Tishby's IB compression.
    """
    if not high_mi_indices:
        return set()

    sink_idents: set[str] = set()
    max_sink_idx = max(high_mi_indices)
    for idx in high_mi_indices:
        if 0 <= idx < len(raw_lines):
            for tok in _IDENT_TOKEN_RE.findall(raw_lines[idx]):
                if len(tok) >= 2 and tok not in _IDENT_STOPWORDS:
                    sink_idents.add(tok)

    if not sink_idents:
        return set()

    dep_lines: set[int] = set()
    for idx in range(0, min(len(raw_lines), max_sink_idx + 1)):
        if idx in high_mi_indices:
            continue
        am = _SOURCE_ASSIGN_RE.search(raw_lines[idx])
        if am and am.group(1) in sink_idents:
            dep_lines.add(idx)
    return dep_lines


# ===========================================================================
# 8. FILE-LEVEL AGGREGATED RISK RANKING (Concave Tail + Top-5 Noisy-OR)
# ===========================================================================


@dataclass(slots=True)
class FileRiskSummary:
    """Aggregated file-level risk summary avoiding naive-sum file-size bias."""

    file_path: str
    shard_id: str
    language: str
    node_count: int
    violated_count: int
    unproven_count: int
    max_node_score: float
    naive_sum_score: float
    concave_weighted_score: float
    file_noisy_or_prob: float
    top_symbol: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "file_path": self.file_path,
            "shard_id": self.shard_id,
            "language": self.language,
            "node_count": self.node_count,
            "violated_count": self.violated_count,
            "unproven_count": self.unproven_count,
            "max_node_score": self.max_node_score,
            "naive_sum_score": self.naive_sum_score,
            "concave_weighted_score": self.concave_weighted_score,
            "file_noisy_or_prob": self.file_noisy_or_prob,
            "top_symbol": self.top_symbol,
        }


def compute_file_risk_rankings(
    nodes: list[SurfaceNode],
    *,
    top_n_files: int = 50,
) -> list[FileRiskSummary]:
    """Aggregate per-function posterior scores into file-level rankings.

    Uses a size-normalized concave tail combination:
        S_file(f) = 0.65 * max_{v in f} s(v)
                  + 0.35 * (Σ_{v in Top5(f)} s(v)) / sqrt(5)
                  + min(18.0, 12.0 * #VIOLATED(f))
    avoiding the classic file-size bias where a 6,000-line boilerplate file
    beats a small file containing a critical VIOLATED defect under naive sum.
    """
    by_file: dict[str, list[SurfaceNode]] = {}
    for n in nodes:
        by_file.setdefault(n.file_path, []).append(n)

    summaries: list[FileRiskSummary] = []
    for fp, grp in by_file.items():
        grp_sorted = sorted(grp, key=lambda x: (-x.priority_score, x.start_line))
        top_node = grp_sorted[0]
        scores = [x.priority_score for x in grp_sorted]
        viol_cnt = sum(1 for x in grp_sorted if x.logic_verdict.get("status") == "VIOLATED")
        unpr_cnt = sum(1 for x in grp_sorted if x.logic_verdict.get("status") == "UNPROVEN")

        max_s = scores[0]
        naive_sum = round(sum(scores), 2)
        top5 = grp_sorted[:5]
        # Geometrically decayed concave tail (0.6^i normalized by full 5-slot weight 2.3056) -> never saturates at 100
        geo_weights = (1.0, 0.6, 0.36, 0.216, 0.1296)
        geo_denom = sum(geo_weights)
        decayed_tail = sum(x.priority_score * geo_weights[i] for i, x in enumerate(top5)) / geo_denom
        base_file_score = 0.72 * max_s + 0.28 * decayed_tail
        # Asymptotic VIOLATED lift: strictly monotone in viol_cnt and < 100.0 without flatline ties
        if viol_cnt > 0:
            concave_score = round(100.0 - (100.0 - base_file_score) * (0.45 ** min(3, viol_cnt)), 2)
        else:
            concave_score = round(min(99.5, base_file_score), 2)

        # Calibrated Top-5 damped Noisy-OR probability (damping 0.55 avoids instant 1.00 saturation)
        prod_safe = 1.0
        for i, x in enumerate(top5):
            p_eff = min(0.95, max(0.0, float(x.priority_score) / 100.0))
            prod_safe *= 1.0 - (0.55 * geo_weights[i] * p_eff)
        file_prob = round(1.0 - prod_safe, 4)

        summaries.append(
            FileRiskSummary(
                file_path=fp,
                shard_id=top_node.shard_id,
                language=top_node.language,
                node_count=len(grp_sorted),
                violated_count=viol_cnt,
                unproven_count=unpr_cnt,
                max_node_score=round(max_s, 2),
                naive_sum_score=naive_sum,
                concave_weighted_score=concave_score,
                file_noisy_or_prob=file_prob,
                top_symbol=top_node.symbol,
            )
        )

    summaries.sort(key=lambda s: (-s.concave_weighted_score, -s.violated_count, -s.max_node_score, s.file_path))
    return summaries[:top_n_files] if top_n_files > 0 else summaries
