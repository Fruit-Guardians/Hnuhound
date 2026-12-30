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

from .ir_ssa_flow import run_ir_ssa_multihop_analysis
from .sibling_guard_anomaly import detect_sibling_guard_anomalies
from .merlin_chucky_inference import build_merlin_eig_guard_candidates, run_merlin_chucky_inference
from .exploitability import synthesize_exploitability_profiles
from .score_trace import ScoreLedger, ScoringHook
from .v3_scoring import (
    StageProfiler,
    apply_merlin_closed_loop_refinement,
    deduplicate_correlated_llrs,
    stratify_evidence_tiers,
)
from .android_flows import (
    analyze_cross_component_intent_and_webview_flows,
    analyze_indirect_js_bridges,
    analyze_shared_preferences_flows,
)
from .api_surface import extract_api_surface
from .ast_backend import get_available_ast_languages
from .rust_bridge import (
    get_rust_backend_info,
    rust_batch_causality,
    rust_batch_k3_prescreen,
    rust_batch_metrics,
    rust_compress_slices,
)
from .symbol_table import build_repo_symbol_table
from .cegar_refiner import (
    extract_security_metadata,
    run_demand_driven_cegar,
)
from .cs_security import (
    analyze_cpg_structural_patterns,
    build_glue_symbol_reachability,
    compute_git_churn_prior,
    compute_halstead_metrics,
    compute_mccabe_complexity,
    enrich_interprocedural_callgraph,
)
from .cybernetics import (
    RuntimeObservation,
    apply_cybernetic_control,
    recommend_next_probes,
    run_internal_fixed_point_refinement,
)
from .data_pipeline import (
    apply_feedback_rerank,
    build_paired_fix_dataset,
    cluster_root_causes,
    filter_excluded_nodes,
    structural_hash,
    train_pairwise_ltr,
)
from .disproof import (
    attach_evidence_balance,
    compute_infeasibility_disproofs,
    detect_two_graph_energy_conflicts,
    diagnose_false_positives,
    propagate_caller_guards,
)
from .feature_miner import mine_git_fix_features
from .geometry_tensor import (
    build_call_chain_bundles,
    compute_cp_tensor_anomalies,
    compute_forman_ricci_curvature,
    compute_sheaf_h1_obstructions,
    compute_source_sink_restriction_ranks,
    find_h1_call_cycles,
    mine_repo_private_guards,
)
from .math_theory import (
    CausalReport,
    SIGNAL_PROBS,
    analyze_intra_procedural_causality,
    analyze_rolecast_consistency,
    bayesian_log_odds_update,
    celf_submodular_select,
    code_structural_entropy,
    compute_file_risk_rankings,
    compute_impact_and_risk_scores,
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
from .smt_z3 import refine_nodes_with_z3
from .polyglot_v217 import (
    link_polyglot_boundaries,
    pair_poiv_gadgets,
)
from .security_audit_v216 import (
    analyze_attack_surface_exposure,
    apply_threat_model,
    evaluate_three_axis_quorum,
    expand_confirmed_variants,
)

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
    r"FLAG_GRANT_READ_URI_PERMISSION|FLAG_GRANT_WRITE_URI_PERMISSION|startActivity|setResult|"
    r"ZipInputStream|getNextEntry|openFile|FileProvider|Paths\.get|Files\.readAllBytes|Files\.write|"
    r"rawQuery|execSQL|executeQuery|createNativeQuery|DocumentBuilderFactory|SAXParserFactory|XMLInputFactory|"
    r"openConnection|HttpURLConnection|RestTemplate|SpelExpressionParser|parseExpression|InitialContext|lookup|"
    r"ObjectInputStream|readObject|DexClassLoader|Class\.forName|Runtime|ProcessBuilder|"
    r"X509TrustManager|HostnameVerifier|onReceivedSslError|proceed|Cipher|onTransact|"
    r"registerReceiver|sendBroadcast|PendingIntent|checkCallingPermission|getCanonicalPath)\b|"
    r"@(?:RequestMapping|GetMapping|PostMapping|PutMapping|DeleteMapping|PreAuthorize)\b"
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
    joint_restriction_rank: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "shard_id": self.shard_id,
            "file_count": len(self.files),
            "node_count": self.node_count,
            "has_build_file": self.has_build_file,
            "radon_nikodym_density": self.radon_nikodym_density,
            "coupled_shards": self.coupled_shards,
            "stackelberg": self.stackelberg,
            "joint_restriction_rank": self.joint_restriction_rank,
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

    # Tishby IB 2-hop backward data-dependency preservation: keep multi-step assignments feeding sink variables
    hop1_deps = extract_backward_dependency_lines(raw_lines, high_mi_indices)
    hop2_deps = extract_backward_dependency_lines(raw_lines, high_mi_indices | hop1_deps)
    for dep_idx in hop1_deps | hop2_deps:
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


_PLUGIN_ENTRY_CLASS_RE = re.compile(
    r"(?:WebFragment|WebViewFragment|RootFragment|PluginEntry|PluginProvider|PluginRootActivity|JSBridge|JsBridge)",
    re.IGNORECASE,
)


def _is_exposed_entry(node: SurfaceNode, *, plugin_mode: bool = False) -> bool:
    ctx = node.context or {}
    if (
        ctx.get("is_client_proxy")
        or ctx.get("debug_only_gate")
        or ctx.get("generated_aidl_stub")
        or ctx.get("local_broadcast_only")
        or ctx.get("manifest_explicitly_unexported")
    ):
        return False
    if ctx.get("exported") or ctx.get("route") or ctx.get("top_level_script"):
        return True
    sig_set = set(node.signals)
    if sig_set & {
        "http_route_entry",
        "superglobal_input",
        "exported_entry_lifecycle",
        "ipc_deserialization",
        "binder_ipc",
        "jni_bridge",
    }:
        return True
    if plugin_mode and node.language == "java":
        if "webview_js_bridge" in sig_set or "dynamic_ipc_receiver" in sig_set:
            return True
        if _PLUGIN_ENTRY_CLASS_RE.search(node.class_name or "") and (
            sig_set & {"webview_config", "intent_deeplink_input", "intent_redirection", "path_file_zip"}
        ):
            return True
    return False


def _deduplicate_vendored_nodes(nodes: list[SurfaceNode]) -> tuple[list[SurfaceNode], int]:
    """Collapse identical vendored/copied symbols across sibling plugin/module directories.

    Two nodes with the same `(language, module_name, class_name, method_name, structural_hash)`
    from different paths (e.g. `okio.ByteString.readObject` bundled in 35 plugins) are merged
    into the highest-scoring representative while recording all duplicate paths in `context`.
    """
    if len(nodes) <= 1:
        return nodes, 0

    ordered = sorted(nodes, key=lambda n: (-n.priority_score, n.file_path, n.start_line))
    kept: list[SurfaceNode] = []
    by_key: dict[tuple[str, str, str, str, str], SurfaceNode] = {}
    collapsed = 0

    for n in ordered:
        # Only collapse when a qualified module/class identity exists
        if not (n.module_name or n.class_name):
            kept.append(n)
            continue
        key = (n.language, n.module_name, n.class_name, n.method_name, structural_hash(n.snippet))
        rep = by_key.get(key)
        if rep is None:
            by_key[key] = n
            kept.append(n)
        elif rep.file_path != n.file_path:
            collapsed += 1
            locs = rep.context.setdefault("duplicate_locations", [])
            if len(locs) < 12:
                locs.append(f"{n.file_path}:{n.start_line}-{n.end_line}")
            rep.context["duplicate_count"] = int(rep.context.get("duplicate_count", 1)) + 1
        else:
            # Same file (e.g. overloaded method with identical body): keep separately
            kept.append(n)

    return kept, collapsed



_OPT_IN_JS_DELETE_RE = re.compile(
    r"\bif\s*\(\s*!\s*([A-Za-z_$][\w$.?]*?(?:config|options|opts|settings|experimental|enable|allow)[\w$.?]*)\s*\)\s*\{?[^{};]{0,180}\.(?:delete|pop)\s*\(\s*['\"]([A-Za-z0-9_.-]+)['\"]\s*\)",
    re.IGNORECASE,
)
_OPT_IN_PY_DELETE_RE = re.compile(
    r"\bif\s+not\s+([A-Za-z_][\w.]*?(?:config|options|opts|settings|experimental|enable|allow)[\w.]*)\s*:\s*[^\n#]{0,140}(?:\.pop\s*\(\s*['\"]([A-Za-z0-9_.-]+)['\"]|del\s+[A-Za-z_][\w.]*\[\s*['\"]([A-Za-z0-9_.-]+)['\"]\s*\])",
    re.IGNORECASE,
)


def _demote_opt_in_config_gated_nodes(
    source_root: Path,
    rel_files: list[str],
    nodes: list[SurfaceNode],
    directed_edges: list[tuple[str, str]],
    file_texts: dict[str, str],
    llr_by_node: dict[str, dict[str, float]],
) -> int:
    """Demote explicitly opt-in config-gated tool chains from MANIFEST_VIOLATED to LATENT_VIOLATED.

    Positive-evidence only: requires an explicit negative config guard in the repository that
    removes/unregisters the named tool by default (e.g. `if (!this.config.experimentalX) this.tools.delete('foo')`).
    Never deletes or hides findings; preserves them as LATENT_VIOLATED with moderate calibrated priority.
    """
    scan_texts: dict[str, str] = dict(file_texts)
    for rf in rel_files:
        if rf in scan_texts:
            continue
        if not rf.endswith((".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py")):
            continue
        fp = source_root / rf
        try:
            if fp.is_file() and fp.stat().st_size <= 524_288:
                scan_texts[rf] = fp.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

    gated_tools: dict[str, str] = {}
    for text in scan_texts.values():
        if not text:
            continue
        if ".delete(" in text or ".pop(" in text:
            for m in _OPT_IN_JS_DELETE_RE.finditer(text):
                gated_tools.setdefault(m.group(2), f"!{m.group(1)}")
        if "if not " in text and (".pop(" in text or "del " in text):
            for m in _OPT_IN_PY_DELETE_RE.finditer(text):
                tname = m.group(2) or m.group(3)
                if tname:
                    gated_tools.setdefault(tname, f"not {m.group(1)}")
    if not gated_tools:
        return 0

    node_by_id = {n.node_id: n for n in nodes}
    callers_of: dict[str, set[str]] = {}
    callees_of: dict[str, set[str]] = {}
    for src, dst in directed_edges:
        callers_of.setdefault(dst, set()).add(src)
        callees_of.setdefault(src, set()).add(dst)

    gated_node_info: dict[str, tuple[str, str]] = {}
    for n in nodes:
        snip = n.snippet or ""
        for tname, guard in gated_tools.items():
            if tname not in snip:
                continue
            if re.search(
                rf"(?:\.set|registerTool|register_tool|addTool|add_tool)\s*\(\s*['\"]{re.escape(tname)}['\"]|\[\s*['\"]{re.escape(tname)}['\"]\s*\]\s*=",
                snip,
            ):
                gated_node_info[n.node_id] = (tname, guard)
                break

    # Also locate tool registration blocks directly in file_texts in case the outer
    # registration call wraps an inner `execute` method node whose snippet starts after `tools.set(...)`
    gated_callee_methods: dict[str, tuple[str, str]] = {}
    for rel_path, text in scan_texts.items():
        if not text:
            continue
        for tname, guard in gated_tools.items():
            if tname not in text:
                continue
            for rm in re.finditer(
                rf"(?:\.set|registerTool|register_tool|addTool|add_tool)\s*\(\s*['\"]{re.escape(tname)}['\"]",
                text,
            ):
                block = text[rm.start() : rm.start() + 900]
                start_line = text.count("\n", 0, rm.start()) + 1
                end_line = start_line + block.count("\n")
                for n in nodes:
                    if n.file_path == rel_path and start_line <= n.start_line <= end_line:
                        gated_node_info.setdefault(n.node_id, (tname, guard))
                for cm in re.finditer(r"\.([A-Za-z_$][\w$]*)\s*\(", block):
                    mname = cm.group(1)
                    if mname not in {"set", "get", "object", "string", "throwIfAborted", "log", "error"}:
                        gated_callee_methods.setdefault(mname, (tname, guard))

    if not gated_node_info and not gated_callee_methods:
        return 0

    # Propagate 1 hop to exclusive callees of gated tool registrations
    for reg_id, (tname, guard) in list(gated_node_info.items()):
        for callee_id in callees_of.get(reg_id, ()):
            c_callers = callers_of.get(callee_id, set())
            if c_callers and c_callers.issubset(gated_node_info.keys()):
                gated_node_info.setdefault(callee_id, (tname, guard))

    # Fallback: match exclusive method callee by short symbol name if no external non-gated caller exists
    for n in nodes:
        if n.node_id in gated_node_info:
            continue
        short_sym = (n.symbol or "").rsplit(".", 1)[-1].rsplit("::", 1)[-1]
        if short_sym in gated_callee_methods:
            c_callers = callers_of.get(n.node_id, set())
            if not c_callers or c_callers.issubset(gated_node_info.keys()):
                gated_node_info[n.node_id] = gated_callee_methods[short_sym]

    demoted = 0
    for nid, (tname, guard) in gated_node_info.items():
        n = node_by_id.get(nid)
        if n is None:
            continue
        lv = n.logic_verdict or {}
        n.context["opt_in_config_gated"] = {"tool": tname, "guard": guard}
        if lv.get("status") != "VIOLATED" and lv.get("k4_status") != "MANIFEST_VIOLATED":
            continue
        ex_viols = list(lv.get("explicit_violations") or [])
        lat_viols = list(lv.get("latent_violations") or [])
        for v in ex_viols:
            if v not in lat_viols:
                lat_viols.append(v)
        lv["status"] = "UNPROVEN"
        lv["k4_status"] = "LATENT_VIOLATED"
        lv["explicit_violations"] = []
        lv["latent_violations"] = lat_viols
        for ob in lv.get("obligations") or ():
            if ob.get("k3") == "VIOLATED":
                ob["k3"] = "UNPROVEN"
        lv["horn_rules_fired"] = [
            hr for hr in (lv.get("horn_rules_fired") or ()) if "ExplicitSafetyViolation" not in hr
        ] + [f"OptInConfigGated({tname}, {guard}) |- LatentViolated(m)"]
        n.logic_verdict = lv

        re_feats: dict[str, float] = {sig: SIGNAL_PROBS.get(sig, 0.30) for sig in n.signals}
        for lv_tag in lat_viols:
            re_feats[f"latent_violation:{lv_tag}"] = 0.42
        n.prior_probability = round(min(noisy_or_probability(re_feats), 0.78), 6)
        if nid in llr_by_node:
            llr_by_node[nid]["hoare_k3"] = 0.85
            llr_by_node[nid]["opt_in_config_gated"] = -0.15
        demoted += 1
    return demoted


def rank_and_enrich_nodes(
    source_root: Path,
    nodes: list[SurfaceNode],
    rel_files: list[str],
    *,
    top_k: int = 200,
    compress_snippets: bool = True,
    max_snippet_lines: int = 100,
    max_chains: int = 50,
    use_submodular_selection: bool = True,
    use_git_churn: bool = True,
    mine_git_features: bool = False,
    feedback: dict[str, list[str]] | None = None,
    exclude_patterns: list[str] | None = None,
    exclude_feedback: bool = False,
    runtime_observations: list[RuntimeObservation] | None = None,
    prior_belief_state: dict[str, dict[str, Any]] | None = None,
    cegar_rounds: int = 3,
    cegar_max_probes: int = 60,
    use_metadata: bool = True,
    build_paired_dataset: bool = False,
    sort_by: str = "score",
    manifest_package: str = "",
    plugin_mode: bool = False,
    non_exported_classes: set[str] | None = None,
    reachable_only: bool = False,
    base_rate_intercept: float = -1.65,
    external_summaries: dict[str, dict[str, Any]] | None = None,
    auto_eig_second_pass: bool = True,
    threat_model: dict[str, Any] | None = None,
    use_smt: bool = True,
    legacy_v2_math: bool = False,
    scoring_hooks: list[ScoringHook] | None = None,
    disabled_stages: set[str] | frozenset[str] | None = None,
) -> tuple[list[SurfaceNode], dict[str, ModuleShard], dict[str, Any]]:
    """Enrich, prove, stratify, and rank vulnerability candidates (v3 pipeline)."""
    profiler = StageProfiler()
    score_ledger = ScoreLedger()
    _disabled = frozenset(disabled_stages or ())
    profiler.start("ir_ssa")
    exp_cls_for_ssa = {
        n.class_name.split("$", 1)[0]
        for n in nodes
        if n.class_name and (n.context.get("exported") or n.context.get("component_class_exported") or n.context.get("deeplinks"))
    }
    unexp_cls_for_ssa = set(non_exported_classes or ()) | {
        n.class_name.split("$", 1)[0]
        for n in nodes
        if n.class_name and (n.context.get("manifest_explicitly_unexported") or n.context.get("debug_only_gate"))
    }
    ir_ssa_res = run_ir_ssa_multihop_analysis(
        source_root,
        rel_files,
        nodes,
        app_package=manifest_package,
        exported_classes=exp_cls_for_ssa,
        unexported_classes=unexp_cls_for_ssa,
        external_summaries=external_summaries,
        auto_eig_second_pass=auto_eig_second_pass,
    )

    profiler.stop("ir_ssa")
    profiler.start("local_and_context")
    shards = partition_repo_shards(source_root, rel_files)
    for n in nodes:
        sid = assign_shard_id(n.file_path, shards)
        n.shard_id = sid
        if sid in shards:
            shards[sid].node_count += 1

    # 1. Information Theory: 2D Structural Entropy cross-shard coupling (Li & Pan 2016)
    shard_file_map = {sid: sh.files for sid, sh in shards.items()}
    couplings = compute_structural_entropy_couplings(source_root, shard_file_map)
    coupled_shards_map: dict[str, set[str]] = {}
    coupled_files_map: dict[str, list[str]] = {}
    for sid, edges in couplings.items():
        if sid in shards:
            shards[sid].coupled_shards = [e.to_dict() for e in edges]
        coupled_shards_map[sid] = {e.partner_shard for e in edges}
        partner_files: list[str] = []
        for e in edges:
            for cf in e.coupled_files:
                if cf not in partner_files:
                    partner_files.append(cf)
        coupled_files_map[sid] = partner_files[:6]

    # 1b. IRIS-inspired (ICLR 2025) repo-specific private fail-closed guard mining
    mined_guards = mine_repo_private_guards(nodes)
    mined_guard_re = (
        re.compile(r"\b(?:" + "|".join(re.escape(g) for g in mined_guards) + r")\s*\(")
        if mined_guards
        else None
    )

    # 2. Local Stage: Per-node CS/Security metrics, Field-Sensitive Causal SCM,
    #    Check-Before-Use Hoare K3, Noisy-OR prior, Exact Shapley, & Local Log-Odds
    entry_node_ids: set[str] = set()
    llr_by_node: dict[str, dict[str, float]] = {}

    pierced_by_ssa = set(ir_ssa_res.get("pierced_unexported_classes") or ())
    eff_non_exported: set[str] = set(non_exported_classes or ()) - pierced_by_ssa
    for n in nodes:
        if n.context.get("debug_only_gate") or n.context.get("manifest_explicitly_unexported"):
            if n.class_name:
                root_cn = n.class_name.split("$", 1)[0]
                if root_cn not in pierced_by_ssa:
                    eff_non_exported.add(n.class_name)
                    eff_non_exported.add(root_cn)

    rust_metrics_map = rust_batch_metrics(
        [{"node_id": n.node_id, "method_name": n.method_name, "code": n.snippet} for n in nodes]
    )
    exposed_map = {n.node_id: _is_exposed_entry(n, plugin_mode=plugin_mode) for n in nodes}
    rust_causal_map = rust_batch_causality(
        [
            {"node_id": n.node_id, "code": n.snippet, "has_external_entry": exposed_map[n.node_id]}
            for n in nodes
        ]
    )
    rust_k3_masks = rust_batch_k3_prescreen(
        [{"node_id": n.node_id, "code": n.snippet} for n in nodes]
    )

    for n in nodes:
        raw_code = n.snippet
        exposed = exposed_map[n.node_id]
        if exposed:
            entry_node_ids.add(n.node_id)
        if coupled_files_map.get(n.shard_id):
            n.context["coupled_partner_files"] = coupled_files_map[n.shard_id]

        # Apply IRIS mined private guards before guard-inconsistency & logic calibration
        mined_hits: list[str] = []
        if mined_guard_re is not None:
            mined_hits = sorted(set(m.group(0).rstrip("( \t") for m in mined_guard_re.finditer(raw_code)))
            if mined_hits:
                n.has_guard_check = True
                n.context["iris_mined_guards"] = mined_hits

        rm = rust_metrics_map.get(n.node_id) if rust_metrics_map is not None else None
        if rm is not None:
            n.structural_entropy = float(rm["structural_entropy"])
            v_g = int(rm["cyclomatic_complexity"])
            max_nest = int(rm["max_nesting_depth"])
            hal_dict = rm["halstead"]
            est_bugs = float(hal_dict["estimated_bugs"])
            cpg_pat = rm["cpg_patterns"]
        else:
            n.structural_entropy = code_structural_entropy(raw_code)
            v_g, max_nest = compute_mccabe_complexity(raw_code)
            hal = compute_halstead_metrics(raw_code)
            hal_dict = hal.to_dict()
            est_bugs = hal.estimated_bugs
            cpg_pat = analyze_cpg_structural_patterns(raw_code, method_name=n.method_name)

        if cpg_pat["unbounded_loop_growth"] and "unbounded_loop_growth" not in n.signals:
            n.signals.append("unbounded_loop_growth")
        if cpg_pat["int_arith_before_alloc_or_copy"] and "integer_arith_alloc" not in n.signals:
            n.signals.append("integer_arith_alloc")

        n.cs_metrics = {
            "cyclomatic_complexity": v_g,
            "max_nesting_depth": max_nest,
            "halstead": hal_dict,
            "cpg_patterns": cpg_pat,
        }

        rc = rust_causal_map.get(n.node_id) if rust_causal_map is not None else None
        if rc is not None:
            causal = CausalReport(
                source_vars=list(rc.get("source_vars") or []),
                sink_vars=list(rc.get("sink_vars") or []),
                causal_path_linked=bool(rc.get("causal_path_linked", False)),
                mediator_blocked=bool(rc.get("mediator_blocked", False)),
                constant_sink_only=bool(rc.get("constant_sink_only", False)),
                ace=float(rc.get("ace", 0.0)),
            )
        else:
            causal = analyze_intra_procedural_causality(raw_code, has_external_entry=exposed)
        n.causal_analysis = causal.to_dict()

        logic = evaluate_hoare_k3_logic(
            raw_code,
            n.signals,
            causal,
            method_name=n.method_name,
            is_exposed_entry=exposed,
            context=n.context,
            prescreen_mask=(rust_k3_masks.get(n.node_id) if rust_k3_masks is not None else None),
        )
        if n.language == "go" and isinstance(n.logic_verdict, dict) and n.logic_verdict.get("status") in {"VIOLATED", "SATISFIED"}:
            pass
        else:
            n.logic_verdict = logic.to_dict()

        # Pure Noisy-OR prior (no double counting with raw parser BaseWeight)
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
        for lv_tag in logic.latent_violations:
            feat_probs[f"latent_violation:{lv_tag}"] = 0.28

        p_prior = noisy_or_probability(feat_probs)
        if logic.status == "UNPROVEN":
            p_prior = round(min(p_prior, 0.78), 6)
        n.prior_probability = p_prior
        n.shapley_attribution = exact_noisy_or_shapley(feat_probs)

        # Local Log-Likelihood Ratio (LLR) evidence terms (Dual K4 calibration)
        if logic.status == "VIOLATED":
            k3_llr = 1.65 + min(0.90, max(0, len(logic.explicit_violations) - 1) * 0.45)
        elif logic.k4_status == "LATENT_VIOLATED":
            k3_llr = 0.55
        elif logic.status == "SATISFIED":
            k3_llr = -1.35
        else:
            k3_llr = 0.0
        causal_llr = round(causal.ace * 2.2, 4)
        if causal.constant_sink_only and logic.status != "VIOLATED":
            causal_llr = min(causal_llr, -0.95)
        complexity_llr = round(
            min(0.45, 0.12 * math.log1p(max(0, v_g - 1)) + min(0.18, est_bugs * 0.22) + min(0.12, n.structural_entropy * 0.05)),
            4,
        )
        proxy_llr = -1.25 if (n.context.get("is_client_proxy") and logic.status != "VIOLATED") else 0.0

        local_llrs = {
            "hoare_k3": round(k3_llr, 4),
            "causal_ace": causal_llr,
            "complexity": complexity_llr,
        }
        if mined_hits and logic.status == "UNPROVEN":
            local_llrs["iris_private_guard"] = -0.22
        if proxy_llr != 0.0:
            local_llrs["client_proxy"] = proxy_llr
        # Business app-package affinity vs internal platform/SDK/framework/MIUI stub layer attenuation
        if manifest_package and n.language == "java":
            mod_name = n.module_name or ""
            mod_low = mod_name.lower()
            fp_low = "/" + n.file_path.lower() + "/"
            in_app_pkg = bool(
                mod_name == manifest_package or mod_name.startswith(manifest_package + ".")
            )
            is_framework_layer = bool(
                re.search(r"/(?:platform|sdk|framework|infra|common/base|thirdparty|third_party|libbase|miui|aidl)/", fp_low)
                or re.search(r"(?:^|\.)(?:platform|sdk|framework|infra|miui|aidl)\b", mod_low)
            )
            if in_app_pkg and not is_framework_layer:
                n.context["in_app_package"] = True
                local_llrs["business_app_package"] = 0.65
            elif is_framework_layer and not n.context.get("exported") and logic.status != "VIOLATED":
                n.context["framework_sdk_layer"] = True
                local_llrs["framework_sdk_layer"] = -0.65
        llr_by_node[n.node_id] = local_llrs

        # Preliminary local posterior score (used as input to backward call-graph propagation)
        p_local, score_local = bayesian_log_odds_update(
            p_prior, local_llrs, base_rate_intercept=base_rate_intercept
        )
        n.posterior_probability = p_local
        n.priority_score = score_local

    # 3. Global Context Stage: Shannon Surprisal, Empirical Bayes Guard, RoleCast, Bidirectional Call-Graph, Git Churn
    sig_map = {n.node_id: n.signals for n in nodes}
    surprisals = compute_node_surprisal_bonuses(sig_map)
    for n in nodes:
        if n.node_id in surprisals:
            _, bits = surprisals[n.node_id]
            n.surprisal_bits = bits
            llr_by_node[n.node_id]["shannon_surprisal"] = round(min(0.55, 0.065 * bits), 4)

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
                n.guard_inconsistency_bits = bits
                n.context["eb_sibling_guard_posterior"] = p_post
                llr_by_node[n.node_id]["eb_guard_anomaly"] = round(min(0.75, 0.22 * bits), 4)

    # RoleCast consistency (record LLR instead of raw double-counted addition)
    rolecast_stats = analyze_rolecast_consistency(nodes, alpha0=alpha0, beta0=beta0)
    for n in nodes:
        rc_info = n.context.get("rolecast_missing_auth")
        if rc_info:
            llr_by_node[n.node_id]["rolecast_missing_auth"] = round(
                min(0.85, 0.25 * float(rc_info.get("surprisal_bits", 0.0))), 4
            )

    # Build dual-mode AST / Structural Symbol, Inheritance & Type Table (single pass, shared file cache)
    symbol_table = build_repo_symbol_table(source_root, rel_files)

    # Client-to-server business API & dynamic-testing attack-surface map (IDOR / State Machine / Signing / Device Sharing)
    api_surface_full = extract_api_surface(
        source_root, rel_files, file_texts=symbol_table.file_texts
    )
    api_surface_summary = {
        "files_with_api_surface": api_surface_full.get("files_with_api_surface", 0),
        "total_endpoints": api_surface_full.get("total_endpoints", 0),
        "by_category": api_surface_full.get("by_category", {}),
        "rn_native_bridges_count": api_surface_full.get("rn_native_bridges_count", 0),
        "signing_sites_count": api_surface_full.get("signing_sites_count", 0),
    }

    # Cross-method member-field taint flow (`onCreate` writes `this.mUrl` -> `initWebView` reads `mUrl`)
    field_taint_links = symbol_table.find_class_field_taint_links(
        nodes, entry_node_ids, eff_non_exported
    )
    field_taint_edges: list[tuple[str, str]] = []
    for w_node, r_node, fname in field_taint_links:
        field_taint_edges.append((w_node.node_id, r_node.node_id))
        r_node.context.setdefault("field_taint_flow", []).append(
            {"writer": w_node.symbol, "field": fname}
        )
        llr_by_node[r_node.node_id]["field_taint_flow"] = 0.85

    # Cross-method indirect `addJavascriptInterface` wrapper tracking + empty bridge detection
    bridge_edges, bridge_llrs, indirect_bridge_meta = analyze_indirect_js_bridges(
        source_root, rel_files, nodes, symbol_table
    )
    for nid, bllr in bridge_llrs.items():
        if nid in llr_by_node:
            llr_by_node[nid]["indirect_js_bridge"] = round(bllr, 4)

    # Cross-component SharedPreferences / MMKV literal-key write -> read state flow
    prefs_edges, prefs_llrs, shared_prefs_meta = analyze_shared_preferences_flows(
        source_root, rel_files, nodes, entry_node_ids, symbol_table
    )
    for nid, pllr in prefs_llrs.items():
        if nid in llr_by_node:
            llr_by_node[nid]["shared_prefs_taint_flow"] = round(pllr, 4)

    # v2.6.0 Cross-component Intent / DeepLink router -> target WebView & @JavascriptInterface sink flows
    intent_edges, intent_llrs, intent_flow_meta = analyze_cross_component_intent_and_webview_flows(
        source_root,
        rel_files,
        nodes,
        entry_node_ids,
        eff_non_exported,
        symbol_table,
        ir_ssa_boundary_contracts=ir_ssa_res.get("boundary_contracts"),
    )
    node_by_id_tmp = {n.node_id: n for n in nodes}
    for nid, illr in intent_llrs.items():
        if nid in llr_by_node:
            llr_by_node[nid]["cross_component_intent_flow"] = round(illr, 4)
            _nd = node_by_id_tmp.get(nid)
            if _nd is not None and _nd.logic_verdict.get("status") == "VIOLATED":
                llr_by_node[nid]["hoare_k3"] = 1.65

    for n in nodes:
        if n.context.get("minified_third_party_sdk") and not n.context.get("reachable_via_unvalidated_intent_router"):
            llr_by_node[n.node_id]["minified_third_party_sdk"] = -1.35

    extra_flow_edges = [*field_taint_edges, *bridge_edges, *prefs_edges, *intent_edges, *(ir_ssa_res.get('edges') or [])]

    # Type- & topology-disambiguated bidirectional call graph + 4-hop full-repo glue reachability
    glue_dist = build_glue_symbol_reachability(
        source_root,
        rel_files,
        nodes,
        entry_node_ids,
        max_hops=4,
        file_texts=symbol_table.file_texts,
        precomputed_glue_callees=symbol_table.glue_callees or None,
    )
    cg_raw = enrich_interprocedural_callgraph(
        nodes,
        entry_node_ids=entry_node_ids,
        coupled_shards_map=coupled_shards_map,
        glue_reachable_dist=glue_dist,
        symbol_table=symbol_table,
        extra_directed_edges=extra_flow_edges,
        apply_direct_score_boost=False,
        return_edges=True,
    )
    directed_edges: list[tuple[str, str]] = cg_raw.pop("directed_edges", [])
    cg_stats = cg_raw
    _direct_untrusted_src_re = re.compile(
        r"\b(?:getIntent|getStringExtra|getQueryParameter|getData|getDataString|parseUri|getLastPathSegment|getParcelableExtra)\s*\("
    )
    has_android_manifest = bool(manifest_package) or any(
        ("component_type" in x.context or "manifest_explicitly_unexported" in x.context) for x in nodes
    )
    for n in nodes:
        cg_info = n.context.get("call_graph") or {}
        cg_llr = float(cg_info.get("call_graph_llr", 0.0))
        if abs(cg_llr) > 1e-6:
            llr_by_node[n.node_id]["call_graph"] = round(cg_llr, 4)
        # v2.9.0 Call-Graph Entry-Reachability Disambiguation for Internal File-IO Wrappers in Android Apps
        if (
            has_android_manifest
            and entry_node_ids
            and n.node_id not in entry_node_ids
            and cg_info.get("entry_reachable") is False
            and n.logic_verdict.get("status") == "VIOLATED"
            and n.logic_verdict.get("explicit_violations") == ["java_arbitrary_file_write"]
            and not n.context.get("exported")
            and not n.context.get("component_class_exported")
            and not n.context.get("deeplinks")
            and not n.context.get("route")
            and not n.context.get("reachable_via_unvalidated_intent_router")
            and not (set(n.signals) & {"webview_js_bridge", "rn_native_bridge", "exported_entry_lifecycle"})
            and "@JavascriptInterface" not in n.snippet
            and not _direct_untrusted_src_re.search(n.snippet)
        ):
            n.logic_verdict["status"] = "UNPROVEN"
            n.logic_verdict["k4_status"] = "LATENT_VIOLATED"
            n.logic_verdict["latent_violations"] = ["java_arbitrary_file_write"]
            n.logic_verdict["explicit_violations"] = []
            for ob in n.logic_verdict.get("obligations") or ():
                if ob.get("k3") == "VIOLATED":
                    ob["k3"] = "UNPROVEN"
            n.logic_verdict["horn_rules_fired"] = [
                hr for hr in (n.logic_verdict.get("horn_rules_fired") or ()) if "ExplicitSafetyViolation" not in hr
            ]
            n.context["disproof_unreachable_io_wrapper"] = True
            llr_by_node[n.node_id]["hoare_k3"] = 0.0
            llr_by_node[n.node_id]["unreachable_io_wrapper"] = -0.55
            re_feats = {sig: SIGNAL_PROBS.get(sig, 0.30) for sig in n.signals}
            n.prior_probability = round(min(noisy_or_probability(re_feats), 0.78), 6)

    # 3a. Symmetric Disproof Engine: Caller-Dominated Guard Propagation & Multi-Sink Infeasibility Disproofs
    caller_guard_llrs, caller_guard_meta = propagate_caller_guards(
        nodes, directed_edges, entry_node_ids
    )
    for nid, cg_pen in caller_guard_llrs.items():
        if nid in llr_by_node:
            llr_by_node[nid]["caller_guarded"] = cg_pen

    infeas_llrs, infeas_meta = compute_infeasibility_disproofs(
        source_root,
        rel_files,
        nodes,
        entry_node_ids,
        len(directed_edges),
        file_texts=symbol_table.file_texts,
    )
    for nid, dmap in infeas_llrs.items():
        if nid not in llr_by_node:
            continue
        for k, v in dmap.items():
            if k == "hoare_k3_override":
                llr_by_node[nid]["hoare_k3"] = v
            else:
                llr_by_node[nid][k] = v

    _demote_opt_in_config_gated_nodes(
        source_root, rel_files, nodes, directed_edges, symbol_table.file_texts, llr_by_node
    )

    if "sibling_guard" in _disabled:
        sibling_new_nodes, sibling_anomaly_meta = [], {"enabled": False, "disabled_by_flag": True}
    else:
        sibling_new_nodes, sibling_anomaly_meta = detect_sibling_guard_anomalies(
            source_root, rel_files, nodes, symbol_table.file_texts, llr_by_node
        )
    for _sn in sibling_new_nodes:
        _sn.shard_id = assign_shard_id(_sn.file_path, shards)
        nodes.append(_sn)
        llr_by_node.setdefault(_sn.node_id, {})

    profiler.stop("local_and_context")
    profiler.start("merlin_and_closed_loop")
    if "merlin_chucky" in _disabled:
        merlin_chucky_meta = {"enabled": False, "disabled_by_flag": True}
        merlin_eig_candidates, merlin_candidate_summaries = [], {}
        merlin_closed_loop_meta = {"enabled": False, "promoted_to_satisfied": 0, "sanitizers_applied": []}
    else:
        merlin_chucky_meta = run_merlin_chucky_inference(nodes, directed_edges, llr_by_node, symbol_table=symbol_table, source_root=source_root, rel_files=rel_files)
        merlin_eig_candidates, merlin_candidate_summaries = build_merlin_eig_guard_candidates(merlin_chucky_meta)
        merlin_closed_loop_meta = apply_merlin_closed_loop_refinement(nodes, merlin_chucky_meta)
    profiler.stop("merlin_and_closed_loop")

    # Legacy v2 speculative geometry / tensor / sheaf layers: disabled by default in v3
    if legacy_v2_math:
        forman_rep = compute_forman_ricci_curvature(directed_edges)
        h1_cycles = find_h1_call_cycles(directed_edges)
        unique_cycles = {tuple(c) for c in h1_cycles.values()}
        for n in nodes:
            f_v = forman_rep.node_curvature.get(n.node_id)
            is_choke = n.node_id in forman_rep.choke_point_ids
            cyc_members = h1_cycles.get(n.node_id)
            if f_v is not None or cyc_members:
                n.context["geometry"] = {
                    "forman_ricci_curvature": f_v if f_v is not None else 0.0,
                    "is_choke_point": is_choke,
                    "in_h1_call_cycle": bool(cyc_members),
                    "h1_cycle_size": len(cyc_members) if cyc_members else 0,
                }
            if is_choke and f_v is not None and f_v < 0.0:
                llr_by_node[n.node_id]["forman_choke_point"] = round(min(0.45, 0.08 * math.log1p(-f_v)), 4)
            if cyc_members:
                llr_by_node[n.node_id]["h1_call_cycle"] = 0.25

        tensor_llrs, tensor_meta = compute_cp_tensor_anomalies(nodes)
        for nid, t_llr in tensor_llrs.items():
            if nid in llr_by_node:
                llr_by_node[nid]["tensor_cp_anomaly"] = t_llr

        sheaf_llrs, sheaf_h1_meta = compute_sheaf_h1_obstructions(nodes, directed_edges)
        for nid, s_llr in sheaf_llrs.items():
            if nid in llr_by_node:
                llr_by_node[nid]["sheaf_h1_obstruction"] = s_llr
    else:
        from types import SimpleNamespace
        forman_rep = SimpleNamespace(
            edges_analyzed=0,
            avg_node_curvature=0.0,
            min_edge_curvature=0.0,
            choke_point_ids=set(),
            node_curvature={},
        )
        h1_cycles = {}
        unique_cycles = set()
        tensor_meta = {"enabled": False, "skipped_in_v3": True}
        sheaf_h1_meta = {"enabled": False, "skipped_in_v3": True}

    churn_files_hit = 0
    if use_git_churn and nodes:
        churn_map = compute_git_churn_prior(source_root)
        if churn_map:
            for n in nodes:
                ch = churn_map.get(n.file_path)
                if ch is not None:
                    n.context["git_churn"] = ch
                    llr_by_node[n.node_id]["git_churn"] = round(min(0.40, 0.05 * float(ch["churn_bonus"])), 4)
                    churn_files_hit += 1

    # Optional counterfactual Git fix-diff feature mining & empirical LLR calibration
    git_feature_mining: dict[str, Any] = {"enabled": False}
    if mine_git_features and nodes:
        git_feature_mining = mine_git_fix_features(source_root)
        learned_llrs = git_feature_mining.get("learned_signal_llrs") or {}
        if learned_llrs:
            for n in nodes:
                if n.logic_verdict.get("status") == "SATISFIED":
                    continue
                matched_vals = [learned_llrs[s] for s in n.signals if s in learned_llrs]
                if matched_vals:
                    llr_by_node[n.node_id]["learned_git_prior"] = round(max(matched_vals), 4)

    # Unified Bayesian Log-Odds Calibration with v3 correlated-LLR deduplication
    profiler.start("scoring_and_cegar")
    llr_dedup_dropped = 0
    for n in nodes:
        raw_llrs = llr_by_node[n.node_id]
        is_unproven_node = (n.logic_verdict or {}).get("status", "UNPROVEN") == "UNPROVEN" and not (n.logic_verdict or {}).get("latent_violations")
        eff_llrs, dedup_info = deduplicate_correlated_llrs(
            raw_llrs, legacy_v2_math=legacy_v2_math, is_unproven=is_unproven_node
        )
        if dedup_info.get("dedup_applied"):
            llr_dedup_dropped += len(dedup_info.get("dropped_keys") or [])
            n.context["llr_dedup"] = dedup_info
        post_p, score_100 = bayesian_log_odds_update(
            n.prior_probability, eff_llrs, base_rate_intercept=base_rate_intercept
        )
        n.posterior_probability = post_p
        n.priority_score = score_100
        n.context["llr_breakdown"] = eff_llrs
        score_ledger.record_bayesian_llr(
            n,
            prior_probability=n.prior_probability,
            eff_llrs=eff_llrs,
            base_rate_intercept=base_rate_intercept,
            final_score=score_100,
            dropped_keys=dedup_info.get("dropped_keys") or [],
        )

    # 3b. Vendored Multi-Plugin Duplicate Collapse + Structural Shingle Root-Cause Clustering
    nodes, vendored_dups_collapsed = _deduplicate_vendored_nodes(nodes)
    all_nodes_for_chains = list(nodes)
    root_cause_clusters, cluster_meta = cluster_root_causes(nodes)

    # 3b-0. Internal Static Closed-Loop Fixed-Point Refinement (Pass 0 -> Pass T)
    internal_fp_meta = run_internal_fixed_point_refinement(
        all_nodes_for_chains,
        directed_edges,
        mined_guards=mined_guards,
    )
    if internal_fp_meta.get("nodes_refined", 0) > 0:
        root_cause_clusters, cluster_meta = cluster_root_causes(nodes)

    feedback_meta: dict[str, Any] = {"enabled": False}
    if feedback:
        nodes, feedback_meta = apply_feedback_rerank(
            nodes, feedback, base_rate_intercept=base_rate_intercept
        )
        root_cause_clusters, cluster_meta = cluster_root_causes(nodes)

    # Pre-compute initial Impact & Risk so EIG active probe selection has accurate stakes
    for n in all_nodes_for_chains:
        imp, rsk, tier = compute_impact_and_risk_scores(n)
        n.impact_score = imp
        n.risk_score = rsk
        n.context["severity_tier"] = tier

    # 3b-ia. Non-Code Security Metadata Injection (IDL / SA / CFG / XML / Middleware)
    meta_obs: list[RuntimeObservation] = []
    sec_metadata: dict[str, Any] = {"enabled": False}
    if use_metadata:
        meta_obs, sec_metadata = extract_security_metadata(source_root, all_nodes_for_chains)

    # 3b-ib. Cybernetic Closed-Loop Kalman Controller (Metadata + External Runtime Telemetry)
    pre_kalman_scores: dict[str, float] = score_ledger.snapshot_scores(all_nodes_for_chains)
    combined_init_obs = [*meta_obs, *(runtime_observations or [])]
    cyber_meta, next_belief_state = apply_cybernetic_control(
        all_nodes_for_chains,
        directed_edges,
        observations=combined_init_obs,
        prior_state=prior_belief_state,
    )

    # 3b-ic. Demand-Driven Mini-CEGAR Deep Refiner (Cross-File Call-Site + Validator Indexing)
    cegar_round_reports: list[dict[str, Any]] = []
    cegar_probed_ids: set[str] = set()
    cegar_total_obs = 0
    cegar_channel_totals: Counter[str] = Counter()
    shared_validator_index: dict[str, str] = {}
    if cegar_rounds > 0 and cegar_max_probes > 0:
        for r_idx in range(1, cegar_rounds + 1):
            c_obs, c_meta = run_demand_driven_cegar(
                source_root,
                all_nodes_for_chains,
                directed_edges,
                rel_files=rel_files,
                max_probes=cegar_max_probes,
                already_probed=cegar_probed_ids,
                shared_validator_index=shared_validator_index,
                symbol_table=symbol_table,
                non_exported_classes=eff_non_exported,
            )
            cegar_probed_ids.update(c_meta.get("probed_ids") or [])
            cegar_total_obs += len(c_obs)
            for ck, cv in (c_meta.get("by_channel") or {}).items():
                cegar_channel_totals[ck] += cv
            cegar_round_reports.append(
                {
                    "round": r_idx,
                    "probed": c_meta.get("probed_count", 0),
                    "new_observations": len(c_obs),
                    "by_channel": c_meta.get("by_channel", {}),
                }
            )
            if not c_obs:
                break
            r_cyb_meta, next_belief_state = apply_cybernetic_control(
                all_nodes_for_chains,
                directed_edges,
                observations=c_obs,
                prior_state=next_belief_state.get("nodes"),
                process_noise_q=0.0,
            )
            cyber_meta["enabled"] = True
            cyber_meta["observations_ingested"] = int(cyber_meta.get("observations_ingested", 0)) + len(c_obs)
            cyber_meta["nodes_directly_updated"] = int(cyber_meta.get("nodes_directly_updated", 0)) + int(r_cyb_meta.get("nodes_directly_updated", 0))
            cyber_meta["nodes_diffused"] = int(cyber_meta.get("nodes_diffused", 0)) + int(r_cyb_meta.get("nodes_diffused", 0))
            cyber_meta["avg_epistemic_sigma"] = r_cyb_meta.get("avg_epistemic_sigma", cyber_meta.get("avg_epistemic_sigma", 1.0))
            for n in all_nodes_for_chains:
                # Preserve cumulative static_score & score_delta across all CEGAR rounds
                cyb_n = n.context.get("cybernetics")
                if isinstance(cyb_n, dict) and n.node_id in pre_kalman_scores:
                    s0 = pre_kalman_scores[n.node_id]
                    cyb_n["static_score"] = s0
                    cyb_n["dynamic_score"] = n.priority_score
                    cyb_n["score_delta"] = round(n.priority_score - s0, 2)
                imp, rsk, tier = compute_impact_and_risk_scores(n)
                n.impact_score = imp
                n.risk_score = rsk
                n.context["severity_tier"] = tier

    if not legacy_v2_math:
        # Prevent soft Kalman diffusion from penalizing formally proven MANIFEST_VIOLATED nodes
        for n in all_nodes_for_chains:
            lv_st = (n.logic_verdict or {}).get("status")
            b_sc = pre_kalman_scores.get(n.node_id)
            if lv_st == "VIOLATED" and b_sc is not None and n.priority_score < b_sc:
                n.priority_score = b_sc
    score_ledger.record_stage_delta(
        all_nodes_for_chains,
        stage="cybernetics_and_cegar",
        scorer="cybernetics.apply_cybernetic_control + cegar_refiner",
        before_scores=pre_kalman_scores,
    )
    cegar_summary = {
        "enabled": cegar_rounds > 0,
        "rounds_requested": cegar_rounds,
        "rounds_executed": len(cegar_round_reports),
        "total_probed": len(cegar_probed_ids),
        "total_new_observations": cegar_total_obs,
        "by_channel": dict(cegar_channel_totals.most_common()),
        "rounds": cegar_round_reports,
    }
    if cyber_meta.get("enabled") or cegar_total_obs > 0:
        root_cause_clusters, cluster_meta = cluster_root_causes(nodes)

    # 3b-ii. Exclude already-audited / baseline findings AFTER context, variant, CEGAR & runtime updates
    eff_excludes: list[str] = list(exclude_patterns or [])
    if exclude_feedback and feedback:
        for n in nodes:
            if n.context.get("feedback_status") in {"confirmed_tp", "confirmed_fp"}:
                eff_excludes.append(n.node_id)
    excluded_meta: dict[str, Any] = {"enabled": False, "excluded_count": 0}
    if eff_excludes:
        nodes, excluded_meta = filter_excluded_nodes(nodes, eff_excludes)
        root_cause_clusters, cluster_meta = cluster_root_causes(nodes)

    # 3b-iii. Optional strict `--reachable-only` gate & reachability filter
    reachable_filter_meta: dict[str, Any] = {"enabled": bool(reachable_only), "filtered_out": 0}
    if reachable_only and nodes:
        kept_reach: list[SurfaceNode] = []
        for n in nodes:
            ctx = n.context or {}
            cg = ctx.get("call_graph") or {}
            is_dead_gated = bool(
                ctx.get("debug_only_gate")
                or ctx.get("const_false_feature_gate")
                or ctx.get("empty_js_bridge_impl")
                or ctx.get("empty_js_bridge_method")
                or (ctx.get("unexported_provider") and not ctx.get("exported"))
            )
            if is_dead_gated:
                continue
            is_reach = bool(
                ctx.get("exported")
                or cg.get("entry_reachable")
                or cg.get("is_entry_point")
                or ctx.get("route")
                or ctx.get("indirect_js_bridge")
                or any(
                    f.get("writer_exported") or f.get("writer_tainted")
                    for f in (ctx.get("shared_state_flows") or [])
                )
            )
            if is_reach:
                kept_reach.append(n)
        reachable_filter_meta["filtered_out"] = len(nodes) - len(kept_reach)
        reachable_filter_meta["kept_nodes"] = len(kept_reach)
        nodes = kept_reach
        root_cause_clusters, cluster_meta = cluster_root_causes(nodes)

    # v2.16.0: Early Reachability + Config Conflicts, 3-Axis Quorum Gate, Variant Expansion & Editable Threat Model
    attack_surface_meta = analyze_attack_surface_exposure(
        all_nodes_for_chains, source_root, rel_files, entry_node_ids
    )
    quorum_meta = evaluate_three_axis_quorum(all_nodes_for_chains, entry_node_ids, directed_edges)
    variant_meta = expand_confirmed_variants(all_nodes_for_chains)
    threat_model_meta = apply_threat_model(all_nodes_for_chains, threat_model)
    # v2.17.0: POIV Gadget Pairing + Universal Cross-Language / Cross-Process BoundaryContract Linker
    poiv_meta = pair_poiv_gadgets(all_nodes_for_chains)
    boundary_linker_meta = link_polyglot_boundaries(source_root, all_nodes_for_chains, rel_files)
    pre_smt_scores = score_ledger.snapshot_scores(all_nodes_for_chains)
    # Z3 SMT refinement (first-class in v3)
    smt_z3_meta = refine_nodes_with_z3(
        all_nodes_for_chains,
        enabled=(use_smt and "smt_z3" not in _disabled),
        source_root=source_root,
        rel_files=rel_files,
        entry_node_ids=entry_node_ids,
    )
    if smt_z3_meta.get("enabled") and (smt_z3_meta.get("sat_violations", 0) or smt_z3_meta.get("unsat_proofs", 0)):
        nodes.sort(key=lambda x: (-x.priority_score, -x.posterior_probability, x.file_path, x.start_line))
        all_nodes_for_chains.sort(key=lambda x: (-x.priority_score, -x.posterior_probability, x.file_path, x.start_line))

    score_ledger.record_stage_delta(
        all_nodes_for_chains,
        stage="smt_z3",
        scorer="smt_z3.refine_nodes_with_z3",
        before_scores=pre_smt_scores,
    )
    profiler.stop("scoring_and_cegar")
    profiler.start("stratify_and_finalize")

    # Run any registered external v3 ScoringHooks with automatic score-delta tracing
    hook_reports: list[dict[str, Any]] = []
    if scoring_hooks:
        hook_ctx = {
            "source_root": source_root,
            "rel_files": rel_files,
            "directed_edges": directed_edges,
            "entry_node_ids": entry_node_ids,
            "merlin_chucky_meta": merlin_chucky_meta,
        }
        for hk in scoring_hooks:
            h_before = score_ledger.snapshot_scores(all_nodes_for_chains)
            h_meta = hk.apply(all_nodes_for_chains, hook_ctx)
            h_changed = score_ledger.record_stage_delta(
                all_nodes_for_chains,
                stage=f"hook:{hk.name}",
                scorer=f"hook.{hk.name}",
                before_scores=h_before,
            )
            hook_reports.append({"name": hk.name, "nodes_modified": h_changed, "meta": h_meta or {}})

    pre_tier_scores = score_ledger.snapshot_scores(all_nodes_for_chains)
    v3_tier_meta = stratify_evidence_tiers(all_nodes_for_chains)
    score_ledger.record_stage_delta(
        all_nodes_for_chains,
        stage="tier_stratification",
        scorer="v3_scoring.stratify_evidence_tiers",
        before_scores=pre_tier_scores,
    )
    score_attribution_meta = score_ledger.attach_to_nodes(all_nodes_for_chains)
    exploitability_meta = synthesize_exploitability_profiles(all_nodes_for_chains)
    if not legacy_v2_math:
        nodes.sort(key=lambda x: (-x.priority_score, int(x.context.get("evidence_tier_rank", 2)), -x.posterior_probability, x.file_path, x.start_line))
        all_nodes_for_chains.sort(key=lambda x: (-x.priority_score, int(x.context.get("evidence_tier_rank", 2)), -x.posterior_probability, x.file_path, x.start_line))

    # Finalize orthogonal Impact [0, 100], Expected Risk [0, 100], and symmetric Evidence Ledger
    _, two_graph_meta = detect_two_graph_energy_conflicts(all_nodes_for_chains, directed_edges)
    evidence_meta = attach_evidence_balance(all_nodes_for_chains)
    for n in all_nodes_for_chains:
        imp, rsk, tier = compute_impact_and_risk_scores(n)
        n.impact_score = imp
        n.risk_score = rsk
        n.context["severity_tier"] = tier

    # Active Exploration Controller: rank next highest-EIG targets (excluding already CEGAR-probed nodes when possible)
    unprobed_active = [n for n in nodes if n.node_id not in cegar_probed_ids]
    next_probes = recommend_next_probes(unprobed_active if len(unprobed_active) >= 10 else nodes, max_probes=20)

    # 3c. Optional PrimeVul-style Clean Paired Dataset Builder + Chronological Pairwise LTR
    paired_samples_dicts: list[dict[str, Any]] = []
    paired_dataset_meta: dict[str, Any] = {"enabled": False}
    pairwise_ltr_meta: dict[str, Any] = {"enabled": False}
    if build_paired_dataset:
        paired_samples, paired_dataset_meta = build_paired_fix_dataset(source_root)
        paired_samples_dicts = [p.to_dict() for p in paired_samples]
        if paired_samples:
            pairwise_ltr_meta = train_pairwise_ltr(paired_samples)
        else:
            pairwise_ltr_meta = {"enabled": False, "reason": paired_dataset_meta.get("reason", "no_pairs")}

    # 4. Measure Theory (Radon-Nikodym & File-Level Ranking) + Game Theory (Strong Stackelberg Equilibrium)
    shard_risk_mass: dict[str, float] = {sid: 0.0 for sid in shards}
    shard_code_mass: dict[str, float] = {sid: float(max(1, len(sh.files))) for sid, sh in shards.items()}
    shard_guarded_counts: Counter[str] = Counter()
    for n in nodes:
        shard_risk_mass[n.shard_id] = shard_risk_mass.get(n.shard_id, 0.0) + n.priority_score
        if n.has_guard_check:
            shard_guarded_counts[n.shard_id] += 1

    rn_densities = compute_radon_nikodym_density(shard_risk_mass, shard_code_mass)
    restriction_ranks, restriction_rank_meta = compute_source_sink_restriction_ranks(
        nodes, directed_edges
    )
    shard_payoffs: dict[str, tuple[float, float]] = {}
    for sid, sh in shards.items():
        sh.radon_nikodym_density = rn_densities.get(sid, 1.0)
        rank_rep = restriction_ranks.get(sid)
        rank_mult = rank_rep.stackelberg_multiplier if rank_rep is not None else 1.0
        if rank_rep is not None:
            sh.joint_restriction_rank = rank_rep.to_dict()
        base_r_a = shard_risk_mass.get(sid, 0.0) / max(1.0, math.sqrt(len(sh.files)))
        r_a = max(1.0, base_r_a * rank_mult)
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
    stackelberg_shard_weights: dict[str, float] = {}
    for sid, alloc in stackelberg_allocs.items():
        if sid in shards:
            st_dict = alloc.to_dict()
            rank_rep = restriction_ranks.get(sid)
            if rank_rep is not None:
                st_dict["effective_rank"] = rank_rep.effective_rank
                st_dict["rank_multiplier"] = rank_rep.stackelberg_multiplier
            shards[sid].stackelberg = st_dict
            stackelberg_shard_weights[sid] = alloc.defense_coverage

    # Aggregated File-Level Risk Ranking (Concave Tail + Top-5 Noisy-OR)
    file_rankings = compute_file_risk_rankings(nodes, top_n_files=50)

    # 5. Information Bottleneck: Format/compress snippets with 2-hop backward dependency preservation
    if compress_snippets and nodes:
        rust_slices = rust_compress_slices(
            [
                {
                    "node_id": n.node_id,
                    "code": n.snippet,
                    "start_line": n.start_line,
                    "language": n.language,
                    "max_lines": max_snippet_lines,
                }
                for n in nodes
            ]
        )
        if rust_slices is not None:
            for n in nodes:
                if n.node_id in rust_slices:
                    n.snippet = rust_slices[n.node_id]
        else:
            for n in nodes:
                n.snippet = compress_code_slice(
                    n.snippet,
                    n.start_line,
                    language=n.language,
                    max_lines=max_snippet_lines,
                )
    else:
        for n in nodes:
            n.snippet = "\n".join(
                f"{n.start_line + i:>5}: {line}"
                for i, line in enumerate(n.snippet.splitlines())
            )

    # 6. Stackelberg -> CELF Closed-Loop Monotone Submodular Selection
    nodes.sort(key=lambda x: (-x.priority_score, x.file_path, x.start_line))
    if use_submodular_selection and len(nodes) > 1:
        ordered = celf_submodular_select(
            nodes,
            k=top_k if top_k > 0 else len(nodes),
            shard_weights=stackelberg_shard_weights,
        )
    else:
        ordered = nodes[:top_k] if top_k > 0 else nodes

    for celf_idx, n in enumerate(ordered, start=1):
        n.context["celf_rank"] = celf_idx

    if sort_by == "score":
        ordered = sorted(
            ordered,
            key=lambda x: (
                -x.priority_score,
                int(x.context.get("evidence_tier_rank", 2)) if not legacy_v2_math else 0,
                -x.risk_score,
                int(x.context.get("celf_rank", 999999)),
                x.file_path,
                x.start_line,
            ),
        )
    elif sort_by == "risk":
        ordered = sorted(
            ordered,
            key=lambda x: (
                -x.risk_score,
                -x.impact_score,
                -x.priority_score,
                x.file_path,
                x.start_line,
            ),
        )
    elif sort_by == "impact":
        ordered = sorted(
            ordered,
            key=lambda x: (
                -x.impact_score,
                -x.priority_score,
                x.file_path,
                x.start_line,
            ),
        )

    # 7. Bottom-Up Call-Chain Bundles (LLMDFA 2024 / RepoAudit 2025) & FP Root-Cause Diagnosis
    # Keep full pre-exclusion node lookup so upstream/downstream call context remains intact
    call_chain_bundles = build_call_chain_bundles(
        ordered, all_nodes_for_chains, directed_edges, max_bundles=max_chains
    )
    fp_diagnosis = diagnose_false_positives(ordered, all_nodes_for_chains, root_cause_clusters, feedback=feedback)

    def _resolve_k4_label(nd: SurfaceNode) -> str:
        lv = nd.logic_verdict or {}
        st_k3 = str(lv.get("status", "UNPROVEN"))
        if st_k3 == "VIOLATED":
            return "MANIFEST_VIOLATED"
        if st_k3 == "SATISFIED":
            return "SATISFIED"
        st_k4 = str(lv.get("k4_status") or "")
        if st_k4 == "LATENT_VIOLATED" or lv.get("latent_violations"):
            return "LATENT_VIOLATED"
        return "UNPROVEN"

    for n in nodes:
        if n.logic_verdict is not None:
            n.logic_verdict["k4_status"] = _resolve_k4_label(n)

    k3_counts = Counter(n.logic_verdict.get("status", "UNPROVEN") for n in nodes)
    k4_counts = Counter(_resolve_k4_label(n) for n in nodes)
    nonzero_ace = sum(1 for n in nodes if abs(float(n.causal_analysis.get("ace", 0.0))) > 1e-6)
    ast_langs = get_available_ast_languages()
    rust_info = get_rust_backend_info()
    if rust_info and rust_info.get("ast") == "tree-sitter":
        r_langs = ",".join(rust_info.get("languages") or ["java", "c", "cpp", "js", "ts", "php"])
        parser_backend_label = f"rust_tree_sitter({r_langs})"
    elif ast_langs:
        parser_backend_label = f"tree_sitter({','.join(ast_langs)})"
    else:
        parser_backend_label = "regex_brace_zero_dep"
    profiler.stop("stratify_and_finalize")
    theory_meta = {
        "scoring_model": "v3_stratified_bayesian_log_odds" if not legacy_v2_math else "bayesian_log_odds_bounded_0_100",
        "v3_scoring": {
            "legacy_v2_math": bool(legacy_v2_math),
            "llr_dedup_dropped_channels": llr_dedup_dropped,
            "merlin_closed_loop": merlin_closed_loop_meta,
            "evidence_tiers": v3_tier_meta,
        },
        "exploitability_profiles": exploitability_meta,
        "score_attribution": score_attribution_meta,
        "scoring_hooks": hook_reports,
        "disabled_stages": sorted(_disabled),
        "pipeline_profile": profiler.summary(),
        "empirical_bayes_guard_prior": {"alpha0": alpha0, "beta0": beta0},
        "logic_k3_distribution": dict(k3_counts),
        "logic_k4_distribution": dict(k4_counts),
        "causal_nonzero_ace_nodes": nonzero_ace,
        "rolecast": rolecast_stats,
        "iris_mined_guards": mined_guards,
        "geometry_topology": {
            "forman_edges_analyzed": forman_rep.edges_analyzed,
            "forman_avg_curvature": forman_rep.avg_node_curvature,
            "forman_min_edge_curvature": forman_rep.min_edge_curvature,
            "choke_points_count": len(forman_rep.choke_point_ids),
            "h1_call_cycles_count": len(unique_cycles),
            "nodes_in_h1_cycles": len(h1_cycles),
            "sheaf_h1_obstruction": sheaf_h1_meta,
            "sibling_guard_anomaly": sibling_anomaly_meta,
            "classical_ai_inference": merlin_chucky_meta,
        },
        "tensor_cp_als": tensor_meta,
        "joint_restriction_rank": restriction_rank_meta,
        "three_axis_quorum": quorum_meta,
        "attack_surface_reduction": attack_surface_meta,
        "variant_expansion": variant_meta,
        "threat_model": threat_model_meta,
        "poiv_gadgets": poiv_meta,
        "boundary_linker": boundary_linker_meta,
        "smt_z3": smt_z3_meta,
        "git_counterfactual_mining": git_feature_mining,
        "root_cause_clustering": cluster_meta,
        "vendored_duplicates_collapsed": vendored_dups_collapsed,
        "constant_caller_attenuated_nodes": int((infeas_meta.get("by_mechanism") or {}).get("all_callers_constant_args", 0)),
        "disproof_engine": {
            "caller_guard_propagation": caller_guard_meta,
            "infeasibility_disproofs": infeas_meta,
            "evidence_balance": evidence_meta,
            "two_graph_energy_gap": two_graph_meta,
        },
        "fp_diagnosis": {k: v for k, v in fp_diagnosis.items() if k != "fp_cases"},
        "fp_diagnosis_full": fp_diagnosis,
        "cybernetics": cyber_meta,
        "internal_fixed_point": internal_fp_meta,
        "security_metadata": sec_metadata,
        "mini_cegar": cegar_summary,
        "next_probes": next_probes,
        "cybernetic_state": next_belief_state,
        "sort_by": sort_by,
        "feedback_rerank": feedback_meta,
        "excluded_findings": excluded_meta,
        "paired_dataset": paired_dataset_meta,
        "pairwise_ltr": pairwise_ltr_meta,
        "base_rate_intercept": base_rate_intercept,
        "coupled_shard_pairs": sum(len(v) for v in couplings.values()) // 2,
        "symbol_table": {**symbol_table.summary_dict(), "class_field_taint_links": len(field_taint_links)},
        "ir_ssa": {
            "stats": ir_ssa_res.get("stats", {}),
            "jni_links": ir_ssa_res.get("jni_links", [])[:32],
            "boundary_contracts": sorted(ir_ssa_res.get("boundary_contracts", []), key=lambda b: 0 if b.get("status") in {"violated", "active_sink_summary", "guarded_by_contract", "discharged_by_profile"} else 1)[:256],
            "external_eig_summaries": (
                list(ir_ssa_res.get("external_eig_summaries", [])[:32])
                + [
                    c for c in merlin_eig_candidates
                    if c["external_symbol"] not in {
                        e.get("external_symbol") for e in ir_ssa_res.get("external_eig_summaries", [])
                    }
                ]
            )[:40],
            "auto_verified_summaries": ir_ssa_res.get("auto_verified_summaries", {}),
            "merlin_candidate_summaries": merlin_candidate_summaries,
            "comparator_kernel": ir_ssa_res.get("comparator_kernel", {}),
            "witness_chains": (ir_ssa_res.get("bundles") or [])[:max_chains if max_chains > 0 else 50],
        },
        "android_flows": {
            "indirect_js_bridges": indirect_bridge_meta,
            "shared_preferences_flows": shared_prefs_meta,
            "cross_component_intent_flows": intent_flow_meta,
            "reachable_only_filter": reachable_filter_meta,
        },
        "api_surface": api_surface_summary,
        "api_surface_full": api_surface_full,
        "call_graph": cg_stats,
        "git_churn_nodes_enriched": churn_files_hit,
        "parser_backend": parser_backend_label,
        "native_accelerator": rust_info or {"enabled": False},
        "selection_algorithm": "stackelberg_celf_submodular" if use_submodular_selection else "linear_sort",
        "stackelberg_total_budget": round(stackelberg_budget, 3),
        "top_files": [fr.to_dict() for fr in file_rankings],
        "call_chain_bundles": call_chain_bundles,
        "root_cause_clusters": root_cause_clusters,
        "paired_samples": paired_samples_dicts,
    }
    return ordered, shards, theory_meta
