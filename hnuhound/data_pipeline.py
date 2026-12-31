"""Research-grade data processing pipeline for Hnuhound.

Zero-dependency pure-Python implementations of four modern vulnerability &
static-analysis data management primitives:

1. Structural Shingle Deduplication & Root-Cause Clustering:
   Normalizes code skeletons (stripping line numbers, comments, literals, and
   local variable names) and groups near-duplicate alerts via 3-gram Jaccard
   similarity + shared signal families, collapsing repetitive stub boilerplate.

2. PrimeVul-Style Clean Paired Dataset Builder & Pairwise Win-Rate Evaluator
   (Ding et al., ICSE 2025 — *Vulnerability Detection with Code Language Models*):
   - Filters Git fix commits to clean, small-blast-radius changes (<= 3 files,
     <= 80 changed lines, non-merge, non-test) to eliminate label noise.
   - Extracts paired `(Pre-Fix, Post-Fix)` counterfactual blocks with surrounding
     context, deduplicates via structural hashes, and preserves chronological order.
   - Evaluates Pairwise Win-Rate (`Score(Pre-Fix) > Score(Post-Fix)`).

3. Pairwise Learning-to-Rank (L2 Logistic Calibration on Chronological Split):
   Trains a compact, interpretable weight vector w* maximizing
   Σ ln σ(w^T (x_buggy - x_fixed)) - (λ/2) ||w||^2 on older commits and tests
   generalization on strictly newer commits (zero temporal leakage).

4. Interactive Feedback-Driven Re-Ranker & Variant Hunter (Z-Ranking + Variants):
   Given user-labeled `TP` / `FP` nodes, suppresses structurally similar FP
   families and surfaces homologous TP variants across the entire codebase.
"""

from __future__ import annotations

import fnmatch
import hashlib
import json
import math
import os
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .cs_security import analyze_cpg_structural_patterns
from .math_theory import (
    analyze_intra_procedural_causality,
    bayesian_log_odds_update,
    evaluate_hoare_k3_logic,
)
from .models import SurfaceNode
from .rust_bridge import rust_cluster_skeletons

# ===========================================================================
# 1. STRUCTURAL SHINGLE DEDUPLICATION & ROOT-CAUSE CLUSTERING
# ===========================================================================

_LINE_PREFIX_RE = re.compile(r"^\s*\d+:\s*", re.MULTILINE)
_COMMENT_RE = re.compile(r"//[^\n]*|/\*[\s\S]*?\*/|#[^\n]*")
_STR_LIT_RE = re.compile(r"""'(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*"|`(?:\\.|[^`\\])*`""")
_NUM_LIT_RE = re.compile(r"\b(?:0x[0-9a-fA-F]+|\d+(?:\.\d+)?)\b")
_TOKEN_RE = re.compile(r"[A-Za-z_]\w*|==|!=|<=|>=|&&|\|\||->|::|[{}()\[\];,<>+\-*/]")

_PRESERVE_TOKENS: frozenset[str] = frozenset(
    {
        "if", "else", "for", "foreach", "while", "switch", "case", "return", "break",
        "continue", "try", "catch", "throw", "new", "delete", "nullptr", "NULL", "null",
        "true", "false", "sizeof", "static_cast", "reinterpret_cast", "const_cast",
        # Security-relevant API stems preserved in skeleton
        "malloc", "calloc", "realloc", "free", "memcpy", "memmove", "strcpy", "strncpy",
        "sprintf", "snprintf", "inflate", "unzReadCurrentFile", "write", "fwrite", "read",
        "fread", "open", "fopen", "ioctl", "mmap", "dlopen", "system", "popen", "exec",
        "eval", "unserialize", "include", "require", "loadUrl", "addJavascriptInterface",
        "OnRemoteRequest", "ReadUint32", "ReadInt32", "ReadString", "ReadBuffer",
        "ReadRawData", "WriteInterfaceToken", "VerifyPermission", "CheckPermission",
        "IsSystemApp", "lock_guard", "unique_lock", "shared_lock", "empty", "find", "end",
        "STR", "NUM",
    }
)


def normalize_code_skeleton(code: str) -> list[str]:
    """Strip line prefixes, comments, literals, and local identifiers to get structural tokens."""
    cleaned = _LINE_PREFIX_RE.sub("", code)
    cleaned = _COMMENT_RE.sub(" ", cleaned)
    cleaned = _STR_LIT_RE.sub(" STR ", cleaned)
    cleaned = _NUM_LIT_RE.sub(" NUM ", cleaned)
    tokens: list[str] = []
    for tok in _TOKEN_RE.findall(cleaned):
        if tok in _PRESERVE_TOKENS or not tok[0].isalpha():
            tokens.append(tok)
        else:
            tokens.append("ID")
    return tokens


def code_shingles(code: str, k: int = 3) -> set[str]:
    """Build k-gram structural token shingles for fast Jaccard similarity."""
    toks = normalize_code_skeleton(code)
    if len(toks) < k:
        return {" ".join(toks)} if toks else set()
    return {" ".join(toks[i : i + k]) for i in range(len(toks) - k + 1)}


def shingle_jaccard(a: set[str], b: set[str]) -> float:
    if not a or not b:
        return 0.0
    inter = len(a & b) if len(a) <= len(b) else len(b & a)
    if inter == 0:
        return 0.0
    return inter / float(len(a) + len(b) - inter)


def structural_hash(code: str) -> str:
    toks = normalize_code_skeleton(code)
    return hashlib.sha1(" ".join(toks).encode("utf-8")).hexdigest()[:16]


def cluster_root_causes(
    nodes: list[SurfaceNode],
    *,
    similarity_threshold: float = 0.72,
    max_clusters: int = 120,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Group structurally near-duplicate nodes into root-cause clusters.

    Preserves the highest-scoring representative per cluster while collapsing
    repetitive stub/proxy boilerplate (e.g. identical `OnRemoteRequest` handlers).
    """
    if not nodes:
        return [], {"total_nodes": 0, "clusters_count": 0, "compression_ratio": 1.0}

    # Fast path: 32-core Rayon Rust skeleton normalization + 3-gram Jaccard clustering
    if len(nodes) >= 12:
        r_clusters = rust_cluster_skeletons(
            [
                {
                    "node_id": n.node_id,
                    "language": n.language,
                    "method_name": n.method_name,
                    "priority_score": float(n.priority_score),
                    "signals": list(n.signals),
                    "snippet": n.snippet,
                }
                for n in nodes
            ],
            jaccard_threshold=similarity_threshold,
        )
        if r_clusters is not None:
            by_id = {n.node_id: n for n in nodes}
            out_clusters_r: list[dict[str, Any]] = []
            for rcl in r_clusters:
                rep = by_id.get(rcl["representative_id"])
                if rep is None:
                    continue
                cid = rcl["cluster_id"]
                members_out: list[dict[str, Any]] = []
                score_sum = 0.0
                for mem in rcl.get("members") or []:
                    mn = by_id.get(mem["node_id"])
                    if mn is None:
                        continue
                    mn.context["cluster_id"] = cid
                    score_sum += mn.priority_score
                    members_out.append(
                        {
                            "node_id": mn.node_id,
                            "symbol": mn.symbol,
                            "file_path": mn.file_path,
                            "lines": f"{mn.start_line}-{mn.end_line}",
                            "score": mn.priority_score,
                            "similarity": float(mem.get("similarity", 1.0)),
                        }
                    )
                if not members_out:
                    continue
                sz = len(members_out)
                out_clusters_r.append(
                    {
                        "cluster_id": cid,
                        "cluster_size": sz,
                        "language": rep.language,
                        "k3_status": rep.logic_verdict.get("status", "UNPROVEN"),
                        "shared_signals": sorted(set(rep.signals)),
                        "representative": {
                            "node_id": rep.node_id,
                            "symbol": rep.symbol,
                            "file_path": rep.file_path,
                            "lines": f"{rep.start_line}-{rep.end_line}",
                            "score": rep.priority_score,
                        },
                        "avg_score": round(score_sum / float(sz), 2),
                        "members": members_out[:20],
                    }
                )
            out_clusters_r.sort(key=lambda c: (-c["representative"]["score"], -c["cluster_size"]))
            multi_c = sum(1 for c in out_clusters_r if c["cluster_size"] > 1)
            deduped = len(nodes) - len(out_clusters_r)
            meta_r = {
                "total_nodes": len(nodes),
                "clusters_count": len(out_clusters_r),
                "multi_member_clusters": multi_c,
                "redundant_nodes_collapsed": deduped,
                "compression_ratio": round(len(nodes) / float(max(1, len(out_clusters_r))), 2),
            }
            return out_clusters_r[:max_clusters], meta_r

    ordered = sorted(nodes, key=lambda n: (-n.priority_score, n.file_path, n.start_line))
    shingles_by_id: dict[str, set[str]] = {}
    hash_by_id: dict[str, str] = {}
    sig_key_by_id: dict[str, tuple[str, ...]] = {}
    for n in ordered:
        toks = normalize_code_skeleton(n.snippet)
        shingles_by_id[n.node_id] = (
            {" ".join(toks[i : i + 3]) for i in range(len(toks) - 2)}
            if len(toks) >= 3
            else ({" ".join(toks)} if toks else set())
        )
        hash_by_id[n.node_id] = hashlib.sha1(" ".join(toks).encode("utf-8")).hexdigest()[:16]
        sig_key_by_id[n.node_id] = tuple(sorted(set(n.signals)))

    # Index existing cluster reps by (language, signal_tuple) + exact structural hash for fast O(N) matching
    clusters: list[dict[str, Any]] = []
    buckets: dict[tuple[str, tuple[str, ...]], list[int]] = {}
    exact_hash_map: dict[tuple[str, tuple[str, ...], str], int] = {}

    for node in ordered:
        n_sh = shingles_by_id[node.node_id]
        n_len = len(n_sh)
        key = (node.language, sig_key_by_id[node.node_id])
        eh_key = (node.language, sig_key_by_id[node.node_id], hash_by_id[node.node_id])
        matched_cidx: int | None = exact_hash_map.get(eh_key)
        best_sim = 1.0 if matched_cidx is not None else 0.0

        if matched_cidx is None:
            for cidx in buckets.get(key, ())[:40]:
                rep: SurfaceNode = clusters[cidx]["_rep_node"]
                r_sh = shingles_by_id[rep.node_id]
                r_len = len(r_sh)
                max_len = max(n_len, r_len)
                min_len = min(n_len, r_len)
                # Fast exact-template match for identical stub method names across sibling files
                if (
                    node.method_name == rep.method_name
                    and node.method_name in {"OnRemoteRequest", "Unmarshalling", "ReadFromParcel", "OnReceive", "onCreate"}
                ):
                    if max_len > 0 and (min_len / float(max_len)) >= 0.45:
                        sim = shingle_jaccard(n_sh, r_sh)
                        if sim >= 0.45:
                            matched_cidx = cidx
                            best_sim = max(0.90, sim)
                            break
                if max_len == 0 or (min_len / float(max_len)) < similarity_threshold:
                    continue
                sim = shingle_jaccard(n_sh, r_sh)
                if sim >= similarity_threshold and sim > best_sim:
                    best_sim = sim
                    matched_cidx = cidx

        if matched_cidx is not None:
            cl = clusters[matched_cidx]
            cl["members"].append(
                {
                    "node_id": node.node_id,
                    "symbol": node.symbol,
                    "file_path": node.file_path,
                    "lines": f"{node.start_line}-{node.end_line}",
                    "score": node.priority_score,
                    "similarity": round(best_sim, 3),
                }
            )
            cl["_score_sum"] += node.priority_score
            node.context["cluster_id"] = cl["cluster_id"]
        else:
            cid = f"C{len(clusters) + 1:03d}"
            node.context["cluster_id"] = cid
            cidx = len(clusters)
            clusters.append(
                {
                    "cluster_id": cid,
                    "_rep_node": node,
                    "_score_sum": node.priority_score,
                    "language": node.language,
                    "k3_status": node.logic_verdict.get("status", "UNPROVEN"),
                    "shared_signals": list(sig_key_by_id[node.node_id]),
                    "representative": {
                        "node_id": node.node_id,
                        "symbol": node.symbol,
                        "file_path": node.file_path,
                        "lines": f"{node.start_line}-{node.end_line}",
                        "score": node.priority_score,
                    },
                    "members": [
                        {
                            "node_id": node.node_id,
                            "symbol": node.symbol,
                            "file_path": node.file_path,
                            "lines": f"{node.start_line}-{node.end_line}",
                            "score": node.priority_score,
                            "similarity": 1.0,
                        }
                    ],
                }
            )
            buckets.setdefault(key, []).append(cidx)
            exact_hash_map[eh_key] = cidx

    out_clusters: list[dict[str, Any]] = []
    for cl in clusters:
        size = len(cl["members"])
        out_clusters.append(
            {
                "cluster_id": cl["cluster_id"],
                "cluster_size": size,
                "language": cl["language"],
                "k3_status": cl["k3_status"],
                "shared_signals": cl["shared_signals"],
                "representative": cl["representative"],
                "avg_score": round(cl["_score_sum"] / float(size), 2),
                "members": cl["members"][:20],
            }
        )

    out_clusters.sort(key=lambda c: (-c["representative"]["score"], -c["cluster_size"]))
    multi_clusters = sum(1 for c in out_clusters if c["cluster_size"] > 1)
    deduped_count = len(nodes) - len(out_clusters)
    meta = {
        "total_nodes": len(nodes),
        "clusters_count": len(out_clusters),
        "multi_member_clusters": multi_clusters,
        "redundant_nodes_collapsed": deduped_count,
        "compression_ratio": round(len(nodes) / float(max(1, len(out_clusters))), 3),
    }
    return out_clusters[:max_clusters], meta


# ===========================================================================
# 2. PRIMEVUL-STYLE CLEAN PAIRED COUNTERFACTUAL DATASET BUILDER
#    (Ding et al., ICSE 2025)
# ===========================================================================

_PAIR_FIX_GREP = r"fix|bug|cve|crash|overflow|oob|uaf|null|nullptr|leak|race|deadlock|dos|security|vuln|perm|auth|bound"
_PAIR_TEST_RE = re.compile(r"(?:^|/)(?:test|tests|unittest|fuzztest|moduletest|systemtest|mock|mocks)/", re.I)
_PAIR_CODE_EXT_RE = re.compile(r"\.(?:c|cc|cpp|cxx|h|hpp|java|kt|js|ts|tsx|jsx|php)$", re.I)


@dataclass(slots=True)
class PairedSample:
    """Clean paired (Pre-Fix Buggy, Post-Fix Patched) sample from one focused commit."""

    sample_id: str
    commit_hash: str
    timestamp: int
    subject: str
    file_path: str
    pre_code: str
    post_code: str
    added_lines: int
    removed_lines: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "sample_id": self.sample_id,
            "commit_hash": self.commit_hash,
            "timestamp": self.timestamp,
            "subject": self.subject,
            "file_path": self.file_path,
            "added_lines": self.added_lines,
            "removed_lines": self.removed_lines,
            "pre_code": self.pre_code,
            "post_code": self.post_code,
        }


def build_paired_fix_dataset(
    repo_root: Path,
    *,
    max_commits: int = 300,
    max_files_per_commit: int = 3,
    max_changed_lines_per_commit: int = 80,
    timeout_sec: float = 15.0,
) -> tuple[list[PairedSample], dict[str, Any]]:
    """Extract a clean, deduplicated, chronologically ordered PrimeVul-style paired dataset.

    Applies strict hygiene:
    - Refuses `promisor=true` partial clones (never hangs on network blob fetches).
    - Keeps only focused commits touching <= `max_files_per_commit` code files and
      <= `max_changed_lines_per_commit` lines (suppressing refactor label noise).
    - Deduplicates by structural hash of `(pre_code, post_code)`.
    - Returns pairs sorted strictly chronologically (oldest -> newest).
    """
    git_dir = repo_root if repo_root.is_dir() else repo_root.parent
    env = dict(os.environ)
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_NO_LAZY_FETCH"] = "1"
    try:
        top = subprocess.run(
            ["git", "-C", str(git_dir), "rev-parse", "--show-toplevel"],
            capture_output=True, text=True, timeout=2.0, env=env, check=False,
        )
        if top.returncode != 0:
            return [], {"enabled": False, "reason": "not_a_git_repo"}
        repo_top = Path(top.stdout.strip()).resolve()

        prom = subprocess.run(
            ["git", "-C", str(repo_top), "config", "--get", "remote.origin.promisor"],
            capture_output=True, text=True, timeout=1.5, env=env, check=False,
        )
        if prom.returncode == 0 and prom.stdout.strip().lower() == "true":
            return [], {"enabled": False, "reason": "partial_clone_promisor_skipped"}

        proc = subprocess.run(
            [
                "git", "-C", str(repo_top), "log",
                f"-n{max_commits}", "--no-merges",
                "--extended-regexp", "--regexp-ignore-case", f"--grep={_PAIR_FIX_GREP}",
                "--format=COMMIT_START|%H|%ct|%s",
                "-p", "--unified=10", "--no-color",
            ],
            capture_output=True, text=True, encoding="utf-8", errors="ignore",
            timeout=timeout_sec, env=env, check=False,
        )
        if proc.returncode != 0 or not proc.stdout:
            return [], {"enabled": False, "reason": "no_fix_commits"}
    except (OSError, subprocess.SubprocessError) as exc:
        return [], {"enabled": False, "reason": f"git_error:{type(exc).__name__}"}

    # Parse commits -> hunks
    raw_commits: list[dict[str, Any]] = []
    cur_commit: dict[str, Any] | None = None
    cur_file = ""
    skip_file = False
    cur_hunk: dict[str, Any] | None = None

    def _flush_hunk() -> None:
        nonlocal cur_hunk
        if cur_commit is not None and cur_hunk is not None and (cur_hunk["added"] > 0 or cur_hunk["removed"] > 0):
            cur_commit["hunks"].append(cur_hunk)
            cur_commit["files"].add(cur_hunk["file"])
            cur_commit["changed_lines"] += cur_hunk["added"] + cur_hunk["removed"]
        cur_hunk = None

    for line in proc.stdout.splitlines():
        if line.startswith("COMMIT_START|"):
            _flush_hunk()
            parts = line.split("|", 3)
            cur_commit = {
                "hash": parts[1][:12],
                "ts": int(parts[2]) if len(parts) > 2 and parts[2].isdigit() else 0,
                "subject": parts[3] if len(parts) > 3 else "",
                "files": set(),
                "changed_lines": 0,
                "hunks": [],
            }
            raw_commits.append(cur_commit)
            cur_file = ""
            skip_file = False
            continue
        if cur_commit is None:
            continue
        if line.startswith("diff --git "):
            _flush_hunk()
            cur_file = ""
            skip_file = False
            continue
        if line.startswith("+++ b/"):
            cur_file = line[6:].strip()
            skip_file = bool(_PAIR_TEST_RE.search(cur_file)) or not bool(_PAIR_CODE_EXT_RE.search(cur_file))
            continue
        if skip_file:
            continue
        if line.startswith("@@ "):
            _flush_hunk()
            cur_hunk = {"file": cur_file, "pre": [], "post": [], "added": 0, "removed": 0}
            continue
        if cur_hunk is None:
            continue
        if line.startswith("+") and not line.startswith("+++"):
            cur_hunk["post"].append(line[1:])
            cur_hunk["added"] += 1
        elif line.startswith("-") and not line.startswith("---"):
            cur_hunk["pre"].append(line[1:])
            cur_hunk["removed"] += 1
        elif line.startswith(" "):
            cur_hunk["pre"].append(line[1:])
            cur_hunk["post"].append(line[1:])
    _flush_hunk()

    pairs: list[PairedSample] = []
    seen_hashes: set[str] = set()
    skipped_large = 0
    skipped_dups = 0

    for cm in raw_commits:
        if not cm["hunks"]:
            continue
        if len(cm["files"]) > max_files_per_commit or cm["changed_lines"] > max_changed_lines_per_commit:
            skipped_large += 1
            continue
        for idx, hk in enumerate(cm["hunks"]):
            pre_txt = "\n".join(hk["pre"]).strip()
            post_txt = "\n".join(hk["post"]).strip()
            if len(pre_txt) < 25 or len(post_txt) < 25 or pre_txt == post_txt:
                continue
            dedup_key = f"{structural_hash(pre_txt)}:{structural_hash(post_txt)}"
            if dedup_key in seen_hashes:
                skipped_dups += 1
                continue
            seen_hashes.add(dedup_key)
            sid = hashlib.sha1(f"{cm['hash']}:{hk['file']}:{idx}".encode("utf-8")).hexdigest()[:12]
            pairs.append(
                PairedSample(
                    sample_id=sid,
                    commit_hash=cm["hash"],
                    timestamp=cm["ts"],
                    subject=cm["subject"][:140],
                    file_path=hk["file"],
                    pre_code=pre_txt,
                    post_code=post_txt,
                    added_lines=hk["added"],
                    removed_lines=hk["removed"],
                )
            )

    # Strictly chronological order (oldest -> newest) for leakage-free splits
    pairs.sort(key=lambda p: (p.timestamp, p.commit_hash, p.file_path))
    meta = {
        "enabled": True,
        "commits_scanned": len(raw_commits),
        "skipped_noisy_large_commits": skipped_large,
        "skipped_duplicate_pairs": skipped_dups,
        "clean_pairs_extracted": len(pairs),
    }
    return pairs, meta


# ===========================================================================
# 3. PAIRWISE LEARNING-TO-RANK (CHRONOLOGICAL L2 LOGISTIC CALIBRATION)
# ===========================================================================

_PAIR_FEATURE_EXTRACTORS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("null_guard_cnt", re.compile(r"(?:(?:==|!=)\s*(?:nullptr|NULL|null)\b|\bif\s*\(\s*![A-Za-z_]\w*\s*\))")),
    ("check_macro_cnt", re.compile(r"\b(?:CHECK_AND_RETURN\w*|CHECK_NULL\w*|MEDIA_CHECK\w*|RETURN_IF\w*|VERIFY_\w*)\s*\(")),
    ("bounds_cap_cnt", re.compile(r"(?:\b(?:MAX_[A-Z0-9_]+|INT_MAX|UINT32_MAX|SIZE_MAX|remainingCapacity|maxSize)\b|\.(?:size|length)\s*\(\s*\)\s*(?:>=?|<=?))")),
    ("container_guard_cnt", re.compile(r"(?:\.empty\s*\(\s*\)|!=\s*[\w.>-]*\.end\s*\(\s*\)|==\s*[\w.>-]*\.end\s*\(\s*\)|\.count\s*\()")),
    ("raii_lock_cnt", re.compile(r"\b(?:lock_guard|unique_lock|shared_lock|scoped_lock|synchronized)\b")),
    ("auth_check_cnt", re.compile(r"\b(?:VerifyPermission|VerifyCallingPermission\w*|CheckPermission|IsSystemApp|GetCallingUid|requireAuth|checkRole)\b")),
    ("safe_copy_cnt", re.compile(r"\b(?:memcpy_s|memmove_s|strcpy_s|strncpy_s|snprintf_s|memset_s)\b")),
    ("unsafe_copy_cnt", re.compile(r"\b(?:memcpy|memmove|strcpy|strncpy|sprintf|vsprintf)\s*\(")),
    ("path_canon_cnt", re.compile(r"\b(?:PathToRealPath|realpath|getCanonicalPath|CanonicalizePath|O_NOFOLLOW)\b")),
    ("err_check_cnt", re.compile(r"\b(?:ret|err|errCode|status|rc|res)\s*(?:!=|==|<)\s*(?:ERR_OK|MSERR_OK|OK|0|false|nullptr)\b")),
    ("resource_cleanup_cnt", re.compile(r"\b(?:close|fclose|free|delete(?:\s*\[\s*\])?|release|inflateEnd|unlock|reset)\s*\(")),
    ("ptr_zeroing_cnt", re.compile(r"=\s*(?:nullptr|NULL)\s*;")),
    ("state_guard_cnt", re.compile(r"\b(?:isReleased|isClosed|isDestroyed|isInitialized|isValid|isRunning|isStop)\w*\b")),
    ("fail_open_true_cnt", re.compile(r"\breturn\s+true\s*;")),
    ("fail_closed_ret_cnt", re.compile(r"\breturn\s+(?:false|ERR_[A-Z0-9_]+|MSERR_[A-Z0-9_]+|-1|nullptr|NULL)\s*;")),
)


def extract_pair_feature_vector(code: str) -> dict[str, float]:
    """Extract count-based abstract risk/guard feature vector for a code block.

    Uses bounded occurrence counts (instead of binary presence) so adding a second
    null/bounds/lock guard inside a diff hunk with surrounding context is captured
    without collapsing into a zero-difference tie.
    """
    vec: dict[str, float] = {}
    for name, pat in _PAIR_FEATURE_EXTRACTORS:
        vec[name] = float(min(10, len(pat.findall(code))))

    cpg = analyze_cpg_structural_patterns(code)
    vec["cpg_unbounded_loop"] = 1.0 if cpg["unbounded_loop_growth"] else 0.0
    vec["cpg_int_arith_alloc"] = 1.0 if cpg["int_arith_before_alloc_or_copy"] else 0.0

    causal = analyze_intra_procedural_causality(code)
    vec["causal_ace"] = float(causal.ace)

    # Dynamically infer lightweight signal families for accurate K3 check-before-use evaluation
    inferred_sigs: list[str] = ["alloc_lifecycle", "concurrency_sync", "unchecked_container_access"]
    if vec["unsafe_copy_cnt"] > 0.0:
        inferred_sigs.append("memory_copy")
    if vec["cpg_unbounded_loop"] > 0.0:
        inferred_sigs.append("unbounded_loop_growth")
    if vec["cpg_int_arith_alloc"] > 0.0:
        inferred_sigs.append("integer_arith_alloc")
    if re.search(r"\b(?:OnRemoteRequest|ReadUint32|ReadInt32|ReadString|ReadBuffer|ReadRawData)\b", code):
        inferred_sigs.append("ipc_deserialization")
    if re.search(r"\b(?:open|fopen|unlink|realpath|PathToRealPath|getCanonicalPath)\b", code):
        inferred_sigs.append("path_traversal")

    k3 = evaluate_hoare_k3_logic(
        code,
        inferred_sigs,
        causal,
    )
    vec["k3_violated"] = 1.0 if k3.status == "VIOLATED" else 0.0
    vec["k3_satisfied"] = 1.0 if k3.status == "SATISFIED" else 0.0
    return vec


def _default_heuristic_weights() -> dict[str, float]:
    return {
        "null_guard_cnt": -1.2,
        "check_macro_cnt": -1.3,
        "bounds_cap_cnt": -1.0,
        "container_guard_cnt": -1.0,
        "raii_lock_cnt": -1.1,
        "auth_check_cnt": -0.9,
        "safe_copy_cnt": -1.0,
        "unsafe_copy_cnt": +1.1,
        "path_canon_cnt": -0.8,
        "err_check_cnt": -0.7,
        "resource_cleanup_cnt": -0.6,
        "ptr_zeroing_cnt": -0.7,
        "state_guard_cnt": -0.5,
        "fail_open_true_cnt": +0.4,
        "fail_closed_ret_cnt": -0.6,
        "cpg_unbounded_loop": +1.3,
        "cpg_int_arith_alloc": +1.0,
        "causal_ace": +1.2,
        "k3_violated": +1.8,
        "k3_satisfied": -1.2,
    }


def _dot(w: dict[str, float], x: dict[str, float]) -> float:
    return sum(w.get(k, 0.0) * v for k, v in x.items())


def _evaluate_vecs_win_rate(
    pair_vecs: list[tuple[dict[str, float], dict[str, float]]],
    weights: dict[str, float],
) -> dict[str, Any]:
    if not pair_vecs:
        return {"pairs": 0, "win_rate": 0.0, "tie_rate": 0.0, "loss_rate": 0.0, "non_tie_win_rate": 0.0}

    wins = 0
    ties = 0
    losses = 0
    margins: list[float] = []

    for v_pre, v_post in pair_vecs:
        margin = _dot(weights, v_pre) - _dot(weights, v_post)
        margins.append(margin)
        if margin > 1e-4:
            wins += 1
        elif margin < -1e-4:
            losses += 1
        else:
            ties += 1

    n = len(pair_vecs)
    decided = wins + losses
    return {
        "pairs": n,
        "wins": wins,
        "ties": ties,
        "losses": losses,
        "win_rate": round(wins / float(n), 4),
        "tie_rate": round(ties / float(n), 4),
        "loss_rate": round(losses / float(n), 4),
        "non_tie_win_rate": round(wins / float(decided), 4) if decided > 0 else 0.0,
        "mean_margin": round(sum(margins) / float(n), 4),
    }


def evaluate_pairwise_win_rate(
    pairs: list[PairedSample],
    weights: dict[str, float] | None = None,
) -> dict[str, Any]:
    """Evaluate PrimeVul-style Pairwise Win-Rate: Score(Pre-Fix) > Score(Post-Fix)."""
    if not pairs:
        return {"pairs": 0, "win_rate": 0.0, "tie_rate": 0.0, "loss_rate": 0.0, "non_tie_win_rate": 0.0}
    w = weights if weights is not None else _default_heuristic_weights()
    pair_vecs = [(extract_pair_feature_vector(p.pre_code), extract_pair_feature_vector(p.post_code)) for p in pairs]
    return _evaluate_vecs_win_rate(pair_vecs, w)


def train_pairwise_ltr(
    pairs: list[PairedSample],
    *,
    train_ratio: float = 0.70,
    l2_reg: float = 4.0,
    lr: float = 0.12,
    epochs: int = 160,
) -> dict[str, Any]:
    """Zero-dependency Bayesian MAP Pairwise Logistic Ranker on a strict chronological split.

    Maximizes:
        Σ_{(pre, post) ∈ Train} ln σ(w^T (x_pre - x_post)) - (λ / 2) ||w - w_0||_2^2
    anchored at the domain heuristic prior `w_0`, so repo-specific patterns with strong
    empirical support adapt freely while scarce/confounded features stay regularised.
    Trains on the oldest `train_ratio` commits and evaluates on strictly newer commits.
    """
    if len(pairs) < 8:
        return {"enabled": False, "reason": "insufficient_clean_pairs", "pairs": len(pairs)}

    # Pre-extract feature vectors and differences Δx = x(pre) - x(post) once
    pair_vecs: list[tuple[dict[str, float], dict[str, float]]] = []
    diffs: list[dict[str, float]] = []
    feat_names: set[str] = set()
    for p in pairs:
        v_pre = extract_pair_feature_vector(p.pre_code)
        v_post = extract_pair_feature_vector(p.post_code)
        pair_vecs.append((v_pre, v_post))
        d = {k: v_pre[k] - v_post[k] for k in v_pre}
        diffs.append(d)
        feat_names.update(d.keys())

    split_idx = max(4, min(len(pairs) - 2, int(len(pairs) * train_ratio)))
    train_vecs = pair_vecs[:split_idx]
    test_vecs = pair_vecs[split_idx:]
    train_diffs = diffs[:split_idx]

    active_train_diffs = [d for d in train_diffs if any(abs(v) > 1e-9 for v in d.values())]
    prior_w = _default_heuristic_weights()
    w: dict[str, float] = {k: prior_w.get(k, 0.0) for k in sorted(feat_names)}
    n_active = float(max(1, len(active_train_diffs)))
    for _ in range(epochs):
        grad: dict[str, float] = {k: 0.0 for k in w}
        for d in active_train_diffs:
            z = max(-20.0, min(20.0, _dot(w, d)))
            # d/dw [-ln(sigmoid(z))] = -(1 - sigmoid(z)) * d
            err = 1.0 - (1.0 / (1.0 + math.exp(-z)))
            for k, val in d.items():
                if val != 0.0:
                    grad[k] += err * val
        for k in w:
            w0_k = prior_w.get(k, 0.0)
            step = (grad[k] / n_active) - (l2_reg / n_active) * (w[k] - w0_k)
            w[k] += lr * step

    heuristic_test = _evaluate_vecs_win_rate(test_vecs, prior_w)
    ltr_train = _evaluate_vecs_win_rate(train_vecs, w)
    ltr_test = _evaluate_vecs_win_rate(test_vecs, w)

    sorted_weights = {
        k: round(v, 4)
        for k, v in sorted(w.items(), key=lambda kv: -abs(kv[1]))
    }
    weight_deltas = {
        k: round(w[k] - prior_w.get(k, 0.0), 4)
        for k in sorted(w, key=lambda kk: -abs(w[kk] - prior_w.get(kk, 0.0)))
        if abs(w[k] - prior_w.get(k, 0.0)) >= 0.02
    }
    return {
        "enabled": True,
        "total_pairs": len(pairs),
        "train_pairs": len(train_vecs),
        "test_pairs": len(test_vecs),
        "active_train_pairs": len(active_train_diffs),
        "heuristic_baseline_test": heuristic_test,
        "ltr_train": ltr_train,
        "ltr_chronological_test": ltr_test,
        "learned_weights": sorted_weights,
        "map_weight_shifts": weight_deltas,
    }


# ===========================================================================
# 4. INTERACTIVE FEEDBACK-DRIVEN RE-RANKER & VARIANT HUNTER (Z-Ranking)
# ===========================================================================


def apply_feedback_rerank(
    nodes: list[SurfaceNode],
    feedback: dict[str, list[str]],
    *,
    base_rate_intercept: float = -1.65,
) -> tuple[list[SurfaceNode], dict[str, Any]]:
    """Re-rank nodes using analyst TP/FP feedback (Z-Ranking suppression + Variant Hunting).

    `feedback` accepts `{"tp": [...node_ids or symbols...], "fp": [...node_ids or symbols...]}`.
    - Nodes structurally similar to `FP` are suppressed via negative Bayesian LLR.
    - Nodes structurally similar or sharing risk signatures with `TP` are promoted as variants.
    """
    tp_keys = {k.strip() for k in (feedback.get("tp") or []) if k and k.strip()}
    fp_keys = {k.strip() for k in (feedback.get("fp") or []) if k and k.strip()}
    if not tp_keys and not fp_keys:
        return nodes, {"enabled": False, "reason": "empty_feedback"}

    def _matches(node: SurfaceNode, keys: set[str]) -> bool:
        return node.node_id in keys or node.symbol in keys or node.method_name in keys

    tp_nodes = [n for n in nodes if _matches(n, tp_keys)]
    fp_nodes = [n for n in nodes if _matches(n, fp_keys)]
    shingles = {n.node_id: code_shingles(n.snippet) for n in nodes}
    sig_sets = {n.node_id: set(n.signals) for n in nodes}
    viol_sets = {
        n.node_id: set((n.logic_verdict or {}).get("explicit_violations") or [])
        for n in nodes
    }
    # Inverse document frequency over signals so rare defect families (e.g. stream_archive_decode)
    # carry stronger variant-hunting weight than ubiquitous background signals (e.g. raw_pointer_cast).
    sig_df: dict[str, int] = {}
    for sset in sig_sets.values():
        for s in sset:
            sig_df[s] = sig_df.get(s, 0) + 1
    n_total = float(max(1, len(nodes)))
    sig_idf: dict[str, float] = {
        s: math.log((n_total + 1.0) / (cnt + 1.0)) + 1.0 for s, cnt in sig_df.items()
    }

    def _weighted_sig_sim(a: set[str], b: set[str]) -> float:
        if not a or not b:
            return 0.0
        inter = a & b
        if not inter:
            return 0.0
        num = sum(sig_idf.get(s, 1.0) for s in inter)
        den = sum(sig_idf.get(s, 1.0) for s in (a | b))
        return num / den if den > 0.0 else 0.0

    def _shingle_overlap(a: set[str], b: set[str]) -> float:
        """Szymkiewicz-Simpson overlap: captures short homologous helpers inside larger TP functions."""
        if not a or not b:
            return 0.0
        inter = len(a & b) if len(a) <= len(b) else len(b & a)
        return inter / float(min(len(a), len(b)))

    variants_promoted = 0
    fps_suppressed = 0

    for n in nodes:
        if n in tp_nodes:
            n.context["feedback_status"] = "confirmed_tp"
            llrs = dict(n.context.get("llr_breakdown") or {})
            llrs["analyst_feedback"] = 2.4
            post_p, score_100 = bayesian_log_odds_update(
                n.prior_probability if n.prior_probability > 0 else max(0.05, n.priority_score / 100.0),
                llrs,
                base_rate_intercept=base_rate_intercept,
            )
            n.posterior_probability = post_p
            n.priority_score = score_100
            n.context["llr_breakdown"] = llrs
            continue
        if n in fp_nodes:
            n.context["feedback_status"] = "confirmed_fp"
            n.priority_score = round(max(1.0, n.priority_score * 0.15), 2)
            n.posterior_probability = round(n.priority_score / 100.0, 6)
            fps_suppressed += 1
            continue

        n_sh = shingles[n.node_id]
        n_sig = sig_sets[n.node_id]
        n_viol = viol_sets[n.node_id]
        n_cid = n.context.get("cluster_id")

        best_tp_sim = 0.0
        best_tp_sym = ""
        for tp in tp_nodes:
            jac = shingle_jaccard(n_sh, shingles[tp.node_id])
            ovl = _shingle_overlap(n_sh, shingles[tp.node_id])
            code_sim = 0.50 * jac + 0.50 * ovl
            sig_sim = _weighted_sig_sim(n_sig, sig_sets[tp.node_id])
            same_viol = bool(n_viol and (n_viol & viol_sets[tp.node_id]))
            same_cluster = bool(n_cid and n_cid == tp.context.get("cluster_id"))
            comb = max(
                0.88 if same_cluster else 0.0,
                0.78 if same_viol else 0.0,
                0.50 * code_sim + 0.50 * sig_sim,
            )
            # Require either structural overlap or shared rare defect family/violation
            if not same_cluster and not same_viol and sig_sim < 0.28:
                comb *= 0.5
            if comb > best_tp_sim:
                best_tp_sim = comb
                best_tp_sym = tp.symbol

        best_fp_sim = 0.0
        best_fp_sym = ""
        for fp in fp_nodes:
            code_sim = shingle_jaccard(n_sh, shingles[fp.node_id])
            sig_sim = _weighted_sig_sim(n_sig, sig_sets[fp.node_id])
            same_cluster = bool(n_cid and n_cid == fp.context.get("cluster_id"))
            # High-precision FP suppression: must share cluster OR strong code-skeleton similarity
            if same_cluster:
                comb = 0.90
            elif code_sim >= 0.52 and sig_sim >= 0.50:
                comb = 0.70 * code_sim + 0.30 * sig_sim
            else:
                comb = 0.0
            if comb > best_fp_sim:
                best_fp_sim = comb
                best_fp_sym = fp.symbol

        fb_llr = 0.0
        fb_meta: dict[str, Any] = {}
        if best_tp_sim >= 0.42:
            tp_boost = round(min(2.2, 2.4 * best_tp_sim), 4)
            fb_llr += tp_boost
            fb_meta["variant_of"] = best_tp_sym
            fb_meta["tp_similarity"] = round(best_tp_sim, 3)
            variants_promoted += 1
        if best_fp_sim >= 0.52:
            fp_pen = round(-min(2.0, 2.2 * best_fp_sim), 4)
            fb_llr += fp_pen
            fb_meta["similar_to_fp"] = best_fp_sym
            fb_meta["fp_similarity"] = round(best_fp_sim, 3)
            fps_suppressed += 1

        if abs(fb_llr) > 1e-6:
            llrs = dict(n.context.get("llr_breakdown") or {})
            llrs["analyst_feedback"] = round(fb_llr, 4)
            post_p, score_100 = bayesian_log_odds_update(
                n.prior_probability if n.prior_probability > 0 else max(0.05, n.priority_score / 100.0),
                llrs,
                base_rate_intercept=base_rate_intercept,
            )
            n.posterior_probability = post_p
            n.priority_score = score_100
            n.context["llr_breakdown"] = llrs
            n.context["feedback_rerank"] = fb_meta

    reranked = sorted(
        nodes,
        key=lambda x: (
            1 if x.context.get("feedback_status") == "confirmed_fp" else 0,
            -x.priority_score,
            x.file_path,
            x.start_line,
        ),
    )
    meta = {
        "enabled": True,
        "confirmed_tp_matched": [n.symbol for n in tp_nodes],
        "confirmed_fp_matched": [n.symbol for n in fp_nodes],
        "variants_promoted": variants_promoted,
        "nodes_suppressed": fps_suppressed,
    }
    return reranked, meta


# ===========================================================================
# 5. AUDIT BASELINE / ALREADY-AUDITED FINDING EXCLUSION
# ===========================================================================


def load_exclude_patterns(
    exclude_file: Path | None = None,
    inline_patterns: list[str] | None = None,
) -> list[str]:
    """Load node/finding exclusion patterns from CLI CSV and/or a baseline ignore file.

    Supported `--exclude-file` formats:
    - Plain text (`.txt` / `.ignore`): one pattern per line, `#` comments allowed.
    - JSON list of strings: `["ZipFile::UnzipWithInflated", "src/foo.cpp:42"]`.
    - JSON Hnuhound `nodes.json` baseline (list of node dicts with `node_id` / `symbol`).
    - JSON dict with any of keys `exclude`, `audited`, `ignore`, `baseline`, `tp`, `fp`.
    """
    patterns: list[str] = []
    for item in inline_patterns or []:
        s = item.strip()
        if s:
            patterns.append(s)

    if exclude_file is not None and exclude_file.is_file():
        raw = exclude_file.read_text(encoding="utf-8").strip()
        if raw:
            parsed_json: Any = None
            if exclude_file.suffix.lower() == ".json" or raw.startswith(("[", "{")):
                try:
                    parsed_json = json.loads(raw)
                except ValueError:
                    parsed_json = None

            if isinstance(parsed_json, list):
                for entry in parsed_json:
                    if isinstance(entry, str) and entry.strip():
                        patterns.append(entry.strip())
                    elif isinstance(entry, dict):
                        nid = str(entry.get("node_id") or "").strip()
                        sym = str(entry.get("symbol") or "").strip()
                        fp = str(entry.get("file_path") or "").strip()
                        sl = entry.get("start_line")
                        if nid:
                            patterns.append(nid)
                        elif fp and sl is not None:
                            patterns.append(f"{fp}:{sl}")
                        elif sym:
                            patterns.append(sym)
            elif isinstance(parsed_json, dict):
                for key in ("exclude", "audited", "ignore", "baseline", "nodes", "tp", "fp"):
                    vals = parsed_json.get(key)
                    if isinstance(vals, list):
                        for v in vals:
                            if isinstance(v, str) and v.strip():
                                patterns.append(v.strip())
            else:
                for line in raw.splitlines():
                    cleaned = line.split("#", 1)[0].strip()
                    if cleaned:
                        patterns.append(cleaned)

    # Preserve order while deduplicating
    seen: set[str] = set()
    out: list[str] = []
    for p in patterns:
        norm = p.replace("\\", "/")
        if norm not in seen:
            seen.add(norm)
            out.append(norm)
    return out


def _node_matches_exclude_pattern(node: SurfaceNode, pat: str) -> bool:
    fp = node.file_path.replace("\\", "/")
    fp_line = f"{fp}:{node.start_line}"
    cid = str(node.context.get("cluster_id") or "")

    # Exact match against node_id, symbol, method_name, file_path, file:line, or cluster_id
    if pat in {node.node_id, node.symbol, node.method_name, fp, fp_line}:
        return True
    if cid and pat == cid:
        return True

    # Glob match when wildcard is present
    if "*" in pat or "?" in pat:
        return (
            fnmatch.fnmatch(node.symbol, pat)
            or fnmatch.fnmatch(fp, pat)
            or fnmatch.fnmatch(fp_line, pat)
            or fnmatch.fnmatch(node.method_name, pat)
        )

    # Suffix match for relative file or file:line (e.g. `zip_file.cpp:553` or `src/zip_file.cpp`)
    if "/" in pat or ":" in pat or pat.endswith((".java", ".kt", ".c", ".cc", ".cpp", ".h", ".hpp", ".js", ".ts", ".php")):
        if fp.endswith("/" + pat) or fp_line.endswith("/" + pat):
            return True
        if ":" in pat:
            p_file, p_line = pat.rsplit(":", 1)
            if p_line.isdigit():
                ln = int(p_line)
                if (fp == p_file or fp.endswith("/" + p_file)) and node.start_line <= ln <= node.end_line:
                    return True

    return False


def filter_excluded_nodes(
    nodes: list[SurfaceNode],
    patterns: list[str],
) -> tuple[list[SurfaceNode], dict[str, Any]]:
    """Filter out already-audited / ignored findings after full-repo context enrichment."""
    clean_pats = [p.strip().replace("\\", "/") for p in patterns if p and p.strip()]
    if not clean_pats:
        return nodes, {"enabled": False, "excluded_count": 0}

    kept: list[SurfaceNode] = []
    excluded_syms: list[str] = []
    excluded_count = 0

    for n in nodes:
        if any(_node_matches_exclude_pattern(n, pat) for pat in clean_pats):
            excluded_count += 1
            if len(excluded_syms) < 50:
                excluded_syms.append(f"{n.symbol} ({n.file_path}:{n.start_line})")
        else:
            kept.append(n)

    meta = {
        "enabled": True,
        "patterns_count": len(clean_pats),
        "excluded_count": excluded_count,
        "excluded_findings": excluded_syms,
    }
    return kept, meta
