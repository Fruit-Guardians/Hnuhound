"""Six-pillar ranking, multi-language sharding, and IB slice compression.

Integrates Information Theory, Probability Theory, Measure Theory,
Causal Inference, Game Theory, and Formal Logic from `math_theory.py`.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .ast_backend import get_available_ast_languages
from .cs_security import (
    analyze_cpg_structural_patterns,
    compute_git_churn_prior,
    compute_halstead_metrics,
    compute_mccabe_complexity,
    enrich_interprocedural_callgraph,
)
from .math_theory import (
    SIGNAL_PROBS,
    analyze_intra_procedural_causality,
    analyze_rolecast_consistency,
    celf_submodular_select,
    code_structural_entropy,
    compute_radon_nikodym_density,
    compute_structural_entropy_couplings,
    empirical_bayes_guard_inconsistency,
    estimate_empirical_bayes_guard_prior,
    evaluate_hoare_k3_logic,
    exact_noisy_or_shapley,
    extract_backward_dependency_lines,
    noisy_or_probability,
    solve_stackelberg_allocation,
)
from .models import SurfaceNode

BUILD_MARKERS: frozenset[str] = frozenset(
    {
        "BUILD.gn",
        "CMakeLists.txt",
        "Makefile",
        "Android.bp",
        "meson.build",
        "build.gradle",
        "build.gradle.kts",
        "pom.xml",
        "package.json",
        "tsconfig.json",
        "composer.json",
    }
)

GENERIC_CONTAINER_DIRS: frozenset[str] = frozenset(
    {"src", "source", "sources", "include", "inc", "impl", "internal", "main", "java", "cpp", "app", "lib"}
)

_HIGH_MI_JAVA_RE = re.compile(
    r"\b(?:if|else|for|while|switch|case|return|throw|catch|try|"
    r"loadUrl|loadDataWithBaseURL|evaluateJavascript|addJavascriptInterface|JavascriptInterface|"
    r"getIntent|getData|getStringExtra|getParcelableExtra|getQueryParameter|parseUri|"
    r"ZipInputStream|getNextEntry|openFile|FileProvider|rawQuery|execSQL|"
    r"ObjectInputStream|readObject|DexClassLoader|Class\.forName|Runtime|ProcessBuilder|"
    r"X509TrustManager|HostnameVerifier|onReceivedSslError|proceed|Cipher|MessageDigest|"
    r"registerReceiver|sendBroadcast|PendingIntent|checkCallingPermission|getCanonicalPath)\b"
)

_HIGH_MI_CPP_RE = re.compile(
    r"\b(?:if|else|for|while|switch|case|return|goto|throw|catch|try|"
    r"memcpy|memmove|strcpy|strncpy|strcat|sprintf|vsprintf|sscanf|gets|"
    r"malloc|calloc|realloc|free|new|delete|alloca|reinterpret_cast|const_cast|"
    r"mutex|lock_guard|unique_lock|shared_lock|pthread_mutex|lock|unlock|"
    r"OnRemoteRequest|MessageParcel|ReadBuffer|ReadRawData|ReadUint32|ReadInt32|ReadString|ReadFileDescriptor|"
    r"copy_from_user|copy_to_user|ioctl|kmalloc|kzalloc|vmalloc|mmap|"
    r"system|popen|execv|execve|dlopen|JNIEXPORT|GetStringUTFChars|RegisterNatives|"
    r"VerifyPermission|CheckPermission|GetCallingUid|IsSystemApp)\b"
    r"|->|\[\s*[^\]]+\s*\]"
)

_HIGH_MI_JS_RE = re.compile(
    r"\b(?:if|else|for|while|switch|case|return|throw|catch|try|await|"
    r"eval|Function|child_process|exec|execSync|spawn|spawnSync|"
    r"innerHTML|outerHTML|dangerouslySetInnerHTML|document\.write|insertAdjacentHTML|"
    r"fetch|axios|request|readFile|writeFile|sendFile|download|unlink|path\.join|path\.resolve|"
    r"query|execute|__proto__|merge|JSON\.parse|yaml\.load|jwt\.decode|jwt\.verify|"
    r"postMessage|addEventListener|loadUrl|runJavaScript|req\.query|req\.body|req\.params|event\.origin)\b"
)

_HIGH_MI_PHP_RE = re.compile(
    r"\b(?:if|else|elseif|for|foreach|while|switch|case|return|throw|catch|try|"
    r"system|exec|shell_exec|passthru|proc_open|popen|eval|assert|call_user_func|"
    r"unserialize|__wakeup|__destruct|include|include_once|require|require_once|"
    r"file_get_contents|file_put_contents|fopen|readfile|unlink|move_uploaded_file|"
    r"mysqli_query|mysql_query|query|prepare|curl_exec|curl_setopt|simplexml_load_string|"
    r"echo|print|header|extract|parse_str|htmlspecialchars|realpath|basename|filter_var)\b"
    r"|\$_(?:GET|POST|REQUEST|COOKIE|FILES|SERVER)\b"
)

_LOW_MI_LOG_RE = re.compile(
    r"^\s*(?://.*|#.*|/\*.*|\*.*|\*/\s*|"
    r"(?:Log|Timber|Logger|Slog|XLog|HiLog)\.[a-zA-Z]+\s*\(.*|"
    r"System\.(?:out|err)\.print(?:ln)?\s*\(.*|"
    r"console\.(?:log|debug|info|warn|trace)\s*\(.*|"
    r"error_log\s*\(.*|"
    r"(?:HILOG|ZLOG|ALOG[DIEFW]|DLOG[DIEFW]|SLOG[DIEFW]|LOG_[DIEFW]|PRINT_LOG|HITRACE|BYTRACE)[A-Za-z0-9_]*\s*\(.*)$"
)


@dataclass(slots=True)
class ModuleShard:
    """Zero-copy logical shard enriched with 2D entropy coupling, Radon-Nikodym density & Stackelberg budget."""

    shard_id: str
    files: list[str] = field(default_factory=list)
    node_count: int = 0
    has_build_file: bool = False
    radon_nikodym_density: float = 1.0
    coupled_shards: list[dict[str, Any]] = field(default_factory=list)
    stackelberg: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "shard_id": self.shard_id,
            "file_count": len(self.files),
            "node_count": self.node_count,
            "has_build_file": self.has_build_file,
            "radon_nikodym_density": self.radon_nikodym_density,
            "coupled_shards": self.coupled_shards,
            "stackelberg": self.stackelberg,
        }


def _has_build_marker(dir_path: Path, cache: dict[Path, bool]) -> bool:
    cached = cache.get(dir_path)
    if cached is not None:
        return cached
    found = any((dir_path / m).is_file() for m in BUILD_MARKERS)
    cache[dir_path] = found
    return found


def _normalize_shard_dir(rel_dir: str) -> str:
    parts = [p for p in rel_dir.replace("\\", "/").split("/") if p and p != "."]
    while len(parts) > 1 and parts[-1].lower() in GENERIC_CONTAINER_DIRS:
        parts.pop()
    return "/".join(parts) if parts else "."


def partition_repo_shards(
    source_root: Path,
    rel_files: list[str],
    *,
    small_threshold: int = 35,
    max_files_per_shard: int = 30,
) -> dict[str, ModuleShard]:
    """Partition relative POSIX file paths into build-unit / package-aligned shards."""
    unique_files = sorted(set(rel_files))
    if len(unique_files) <= small_threshold:
        return {".": ModuleShard(shard_id=".", files=unique_files, has_build_file=True)}

    resolved_root = source_root.resolve()
    build_cache: dict[Path, bool] = {}
    buckets: dict[str, list[str]] = {}
    has_build: dict[str, bool] = {}

    for rel in unique_files:
        dir_parts = rel.split("/")[:-1]
        if not dir_parts:
            sid, is_bld = ".", False
        else:
            sid, is_bld = "", False
            for depth in range(len(dir_parts), 0, -1):
                cand_rel = "/".join(dir_parts[:depth])
                if _has_build_marker(resolved_root / cand_rel, build_cache):
                    sid = _normalize_shard_dir(cand_rel)
                    is_bld = True
                    break
            if not sid:
                anchor_depth = 3 if rel.endswith((".java", ".kt")) else 2
                anchor = list(dir_parts[: min(anchor_depth, len(dir_parts))])
                while len(anchor) > 1 and anchor[-1].lower() in GENERIC_CONTAINER_DIRS:
                    anchor.pop()
                sid = "/".join(anchor) if anchor else "."
        buckets.setdefault(sid, []).append(rel)
        has_build[sid] = has_build.get(sid, False) or is_bld

    final_buckets: dict[str, list[str]] = {}
    final_build: dict[str, bool] = {}
    for sid, bfiles in buckets.items():
        if len(bfiles) <= max_files_per_shard or sid == ".":
            final_buckets[sid] = bfiles
            final_build[sid] = has_build.get(sid, False)
            continue
        depth = len(sid.split("/"))
        sub: dict[str, list[str]] = {}
        for rel in bfiles:
            parts = rel.split("/")[:-1]
            sub_id = "/".join(parts[: depth + 1]) if len(parts) > depth else sid
            sub.setdefault(sub_id, []).append(rel)
        if len(sub) > 1:
            for k, v in sub.items():
                final_buckets[k] = v
                final_build[k] = has_build.get(sid, False)
        else:
            final_buckets[sid] = bfiles
            final_build[sid] = has_build.get(sid, False)

    return {
        sid: ModuleShard(
            shard_id=sid,
            files=sorted(files),
            has_build_file=final_build.get(sid, False),
        )
        for sid, files in sorted(final_buckets.items())
    }


def assign_shard_id(rel_path: str, shards: dict[str, ModuleShard]) -> str:
    if "." in shards and len(shards) == 1:
        return "."
    best = "."
    for sid in shards:
        if sid == ".":
            continue
        if rel_path.startswith(sid + "/") and len(sid) > len(best):
            best = sid
    return best


def compute_node_surprisal_bonuses(
    signal_map: dict[str, list[str]],
    *,
    max_bonus: float = 12.0,
) -> dict[str, tuple[float, float]]:
    """Repo-adaptive Shannon Surprisal bonus over risk-signal families."""
    n_nodes = len(signal_map)
    if n_nodes < 4:
        return {}

    df: Counter[str] = Counter()
    for sigs in signal_map.values():
        for s in set(sigs):
            df[s] += 1

    out: dict[str, tuple[float, float]] = {}
    for nid, sigs in signal_map.items():
        bits = 0.0
        for s in set(sigs):
            p = (df[s] + 1.0) / (n_nodes + 2.0)
            if p < 0.35:
                bits += -math.log2(p)
        if bits > 0.0:
            bonus = round(min(max_bonus, 2.2 * bits), 2)
            out[nid] = (bonus, round(bits, 3))
    return out


def _high_mi_pattern_for_language(language: str) -> re.Pattern[str]:
    if language == "java":
        return _HIGH_MI_JAVA_RE
    if language in {"js", "ts"}:
        return _HIGH_MI_JS_RE
    if language == "php":
        return _HIGH_MI_PHP_RE
    return _HIGH_MI_CPP_RE


def compress_code_slice(
    code: str,
    start_line: int,
    *,
    language: str = "java",
    max_lines: int = 80,
) -> str:
    """Information-Bottleneck slice compression preserving 1-hop backward variable dependencies."""
    raw_lines = code.splitlines()
    if len(raw_lines) <= max_lines:
        return "\n".join(f"{start_line + i:>5}: {line}" for i, line in enumerate(raw_lines))

    high_mi_re = _high_mi_pattern_for_language(language)
    keep = [False] * len(raw_lines)
    for i in range(min(8, len(raw_lines))):
        keep[i] = True
    for i in range(max(0, len(raw_lines) - 4), len(raw_lines)):
        keep[i] = True

    high_mi_indices: set[int] = set()
    for i, line in enumerate(raw_lines):
        if _LOW_MI_LOG_RE.match(line):
            continue
        if high_mi_re.search(line):
            high_mi_indices.add(i)
            keep[i] = True
            if i > 0:
                keep[i - 1] = True
            if i + 1 < len(raw_lines):
                keep[i + 1] = True

    # Tishby IB 1-hop backward data-dependency preservation: keep assignments feeding sink variables
    for dep_idx in extract_backward_dependency_lines(raw_lines, high_mi_indices):
        if not _LOW_MI_LOG_RE.match(raw_lines[dep_idx]):
            keep[dep_idx] = True

    out: list[str] = []
    skipped = 0
    for i, line in enumerate(raw_lines):
        if keep[i]:
            if skipped > 0:
                out.append(f"      // ... ({skipped} low-MI lines omitted) ...")
                skipped = 0
            out.append(f"{start_line + i:>5}: {line}")
        else:
            skipped += 1
    if skipped > 0:
        out.append(f"      // ... ({skipped} low-MI lines omitted) ...")

    if len(out) > max_lines:
        head = out[: max_lines - 1]
        head.append(f"      // ... (truncated to {max_lines} lines) ...")
        return "\n".join(head)
    return "\n".join(out)


def _is_exposed_entry(node: SurfaceNode) -> bool:
    ctx = node.context or {}
    if ctx.get("exported") or ctx.get("route") or ctx.get("top_level_script"):
        return True
    return bool(
        set(node.signals)
        & {"http_route_entry", "superglobal_input", "exported_entry_lifecycle", "ipc_deserialization", "jni_bridge"}
    )


def rank_and_enrich_nodes(
    source_root: Path,
    nodes: list[SurfaceNode],
    rel_files: list[str],
    *,
    top_k: int = 200,
    compress_snippets: bool = True,
    max_snippet_lines: int = 80,
    use_submodular_selection: bool = True,
    use_git_churn: bool = True,
) -> tuple[list[SurfaceNode], dict[str, ModuleShard], dict[str, Any]]:
    """Apply all 6 mathematical frameworks to enrich, score, and select the frontier."""
    shards = partition_repo_shards(source_root, rel_files)
    for n in nodes:
        sid = assign_shard_id(n.file_path, shards)
        n.shard_id = sid
        if sid in shards:
            shards[sid].node_count += 1

    # 1. Information Theory: 2D Structural Entropy cross-shard coupling (Li & Pan 2016)
    shard_file_map = {sid: sh.files for sid, sh in shards.items()}
    couplings = compute_structural_entropy_couplings(source_root, shard_file_map)
    for sid, edges in couplings.items():
        if sid in shards:
            shards[sid].coupled_shards = [e.to_dict() for e in edges]

    # 2. Per-node CS/Security metrics (McCabe, Halstead, CPG), Causal Inference (Pearl SCM),
    #    Formal Logic (Hoare + Kleene K3), Probability Theory (Noisy-OR), Game Theory (exact Shapley)
    for n in nodes:
        raw_code = n.snippet
        exposed = _is_exposed_entry(n)
        n.structural_entropy = code_structural_entropy(raw_code)

        v_g, max_nest = compute_mccabe_complexity(raw_code)
        hal = compute_halstead_metrics(raw_code)
        cpg_pat = analyze_cpg_structural_patterns(raw_code)
        if cpg_pat["unbounded_loop_growth"] and "unbounded_loop_growth" not in n.signals:
            n.signals.append("unbounded_loop_growth")
        if cpg_pat["int_arith_before_alloc_or_copy"] and "integer_arith_alloc" not in n.signals:
            n.signals.append("integer_arith_alloc")

        n.cs_metrics = {
            "cyclomatic_complexity": v_g,
            "max_nesting_depth": max_nest,
            "halstead": hal.to_dict(),
            "cpg_patterns": cpg_pat,
        }

        causal = analyze_intra_procedural_causality(raw_code, has_external_entry=exposed)
        n.causal_analysis = causal.to_dict()

        logic = evaluate_hoare_k3_logic(
            raw_code,
            n.signals,
            causal,
            method_name=n.method_name,
            is_exposed_entry=exposed,
        )
        n.logic_verdict = logic.to_dict()

        # Construct Noisy-OR coalition features for calibrated prior & exact Shapley attribution
        feat_probs: dict[str, float] = {}
        for sig in n.signals:
            feat_probs[sig] = SIGNAL_PROBS.get(sig, 0.30)
        if n.context.get("exported"):
            feat_probs["manifest_exported"] = 0.45 if not n.context.get("permission") else 0.22
        if n.context.get("deeplinks"):
            feat_probs["manifest_deeplink"] = 0.35
        if n.context.get("route"):
            feat_probs["http_route_handler"] = 0.30
        if causal.causal_path_linked and not causal.mediator_blocked:
            feat_probs["causal_unblocked_flow"] = 0.38
        for ev in logic.explicit_violations:
            feat_probs[f"violation:{ev}"] = 0.62

        p_prior = noisy_or_probability(feat_probs)
        # Apply counterfactual causal & Hoare K3 attenuation when proven safe or constant-only
        if causal.constant_sink_only and logic.status != "VIOLATED":
            p_prior = round(max(0.05, p_prior * 0.45), 6)
        elif logic.status == "SATISFIED":
            p_prior = round(max(0.06, p_prior * 0.60), 6)

        n.prior_probability = p_prior
        n.shapley_attribution = exact_noisy_or_shapley(feat_probs)

        # Calibrated combination: Noisy-OR prior + Hoare K3 verdict + Causal ACE + Complexity
        k3_delta = (
            20.0 + min(12.0, max(0, len(logic.explicit_violations) - 1) * 6.0)
            if logic.status == "VIOLATED"
            else (-14.0 if logic.status == "SATISFIED" else 0.0)
        )
        causal_delta = round(causal.ace * 24.0, 2)
        entropy_bonus = round(min(4.0, n.structural_entropy * 1.4), 2)
        complexity_bonus = round(min(6.0, 1.3 * math.log1p(max(0, v_g - 1)) + min(2.5, hal.estimated_bugs * 3.0)), 2)
        n.priority_score = round(
            max(1.0, p_prior * 68.0 + 0.25 * n.priority_score + k3_delta + causal_delta + entropy_bonus + complexity_bonus),
            2,
        )

    # 3. Information Theory: Repo-adaptive Shannon Surprisal
    sig_map = {n.node_id: n.signals for n in nodes}
    surprisals = compute_node_surprisal_bonuses(sig_map)
    for n in nodes:
        if n.node_id in surprisals:
            pts, bits = surprisals[n.node_id]
            n.priority_score = round(n.priority_score + pts, 2)
            n.surprisal_bits = bits

    # 4. Probability Theory: Empirical Bayes Beta-Binomial shrinkage for sibling guard anomalies
    by_file: dict[str, list[SurfaceNode]] = {}
    for n in nodes:
        by_file.setdefault(n.file_path, []).append(n)
    file_guard_stats = [
        (sum(1 for x in grp if x.has_guard_check), len(grp))
        for grp in by_file.values()
        if len(grp) >= 2
    ]
    alpha0, beta0 = estimate_empirical_bayes_guard_prior(file_guard_stats)
    for grp in by_file.values():
        if len(grp) < 3:
            continue
        guarded = sum(1 for x in grp if x.has_guard_check)
        bonus, bits, p_post = empirical_bayes_guard_inconsistency(
            guarded_siblings=guarded,
            total_siblings=len(grp),
            alpha0=alpha0,
            beta0=beta0,
        )
        if bonus <= 0.0:
            continue
        for n in grp:
            if not n.has_guard_check:
                n.priority_score = round(n.priority_score + bonus, 2)
                n.guard_inconsistency_bits = bits
                n.context["eb_sibling_guard_posterior"] = p_post

    # 4b. RoleCast (OOPSLA 2011) Role-Context Access-Control Consistency
    rolecast_stats = analyze_rolecast_consistency(nodes, alpha0=alpha0, beta0=beta0)

    # 4c. CS & Security: 1-hop Inter-Procedural Call-Graph Risk Propagation & Nagappan-Ball Git Churn Prior
    cg_stats = enrich_interprocedural_callgraph(nodes)
    churn_files_hit = 0
    if use_git_churn and nodes:
        churn_map = compute_git_churn_prior(source_root)
        if churn_map:
            for n in nodes:
                ch = churn_map.get(n.file_path)
                if ch is not None:
                    n.priority_score = round(n.priority_score + ch["churn_bonus"], 2)
                    n.context["git_churn"] = ch
                    churn_files_hit += 1

    # 5. Measure Theory (Radon-Nikodym density) & Game Theory (Strong Stackelberg Equilibrium)
    shard_risk_mass: dict[str, float] = {sid: 0.0 for sid in shards}
    shard_code_mass: dict[str, float] = {sid: float(max(1, len(sh.files))) for sid, sh in shards.items()}
    shard_guarded_counts: Counter[str] = Counter()
    for n in nodes:
        shard_risk_mass[n.shard_id] = shard_risk_mass.get(n.shard_id, 0.0) + n.priority_score
        if n.has_guard_check:
            shard_guarded_counts[n.shard_id] += 1

    rn_densities = compute_radon_nikodym_density(shard_risk_mass, shard_code_mass)
    shard_payoffs: dict[str, tuple[float, float]] = {}
    for sid, sh in shards.items():
        sh.radon_nikodym_density = rn_densities.get(sid, 1.0)
        r_a = max(1.0, shard_risk_mass.get(sid, 0.0) / max(1.0, math.sqrt(len(sh.files))))
        guard_ratio = shard_guarded_counts[sid] / float(max(1, sh.node_count))
        c_a = round(5.0 + 25.0 * guard_ratio, 3)
        shard_payoffs[sid] = (r_a, c_a)

    effective_slots = top_k if top_k > 0 else max(1, len(nodes))
    stackelberg_budget = max(1.0, len(shards) * 0.45)
    stackelberg_allocs = solve_stackelberg_allocation(
        shard_payoffs,
        total_budget=stackelberg_budget,
        total_slots=effective_slots,
    )
    for sid, alloc in stackelberg_allocs.items():
        if sid in shards:
            shards[sid].stackelberg = alloc.to_dict()

    # 6. Information Bottleneck: Format/compress snippets with 1-hop backward dependency preservation
    for n in nodes:
        if compress_snippets:
            n.snippet = compress_code_slice(
                n.snippet,
                n.start_line,
                language=n.language,
                max_lines=max_snippet_lines,
            )
        else:
            n.snippet = "\n".join(
                f"{n.start_line + i:>5}: {line}"
                for i, line in enumerate(n.snippet.splitlines())
            )

    # 7. Measure Theory: Monotone Submodular Maximization (CELF) for diverse top-K ordering
    nodes.sort(key=lambda x: (-x.priority_score, x.file_path, x.start_line))
    if use_submodular_selection and len(nodes) > 1:
        ordered = celf_submodular_select(nodes, k=top_k if top_k > 0 else len(nodes))
    else:
        ordered = nodes[:top_k] if top_k > 0 else nodes

    k3_counts = Counter(n.logic_verdict.get("status", "UNPROVEN") for n in nodes)
    nonzero_ace = sum(1 for n in nodes if abs(float(n.causal_analysis.get("ace", 0.0))) > 1e-6)
    ast_langs = get_available_ast_languages()
    theory_meta = {
        "empirical_bayes_guard_prior": {"alpha0": alpha0, "beta0": beta0},
        "logic_k3_distribution": dict(k3_counts),
        "causal_nonzero_ace_nodes": nonzero_ace,
        "rolecast": rolecast_stats,
        "coupled_shard_pairs": sum(len(v) for v in couplings.values()) // 2,
        "call_graph": cg_stats,
        "git_churn_nodes_enriched": churn_files_hit,
        "parser_backend": f"tree_sitter({','.join(ast_langs)})" if ast_langs else "regex_brace_zero_dep",
        "selection_algorithm": "celf_monotone_submodular" if use_submodular_selection else "linear_sort",
        "stackelberg_total_budget": round(stackelberg_budget, 3),
    }
    return ordered, shards, theory_meta
