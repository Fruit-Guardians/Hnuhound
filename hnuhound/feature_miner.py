"""Data-driven counterfactual feature mining & attribution engine for Hnuhound.

Zero-dependency implementation grounded in:
- Perl et al. (ACM CCS 2015, *VCCFinder*) & Zhou & Sharma (FSE 2017):
  Mining vulnerability-fixing commits (VFCs) to extract paired counterfactual
  `(Pre-Fix Buggy, Post-Fix Patched)` code hunks.
- Arp et al. (USENIX Security 2022, *Dos and Don'ts of ML in Computer Security*):
  Restricts statistical mining to abstract structural/invariant micro-features
  (never raw business variable names) to prevent spurious correlations.
- Information-theoretic feature selection: Pointwise Mutual Information (PMI),
  Shannon Information Gain (IG), and Laplace-smoothed empirical Log-Likelihood
  Ratios (LLR) for data-calibrated Bayesian scoring.
"""

from __future__ import annotations

import math
import os
import re
import subprocess
from collections import Counter
from pathlib import Path
from typing import Any

from .models import SurfaceNode

# ---------------------------------------------------------------------------
# Abstract structural fix micro-features (variable-name-agnostic)
# ---------------------------------------------------------------------------

_FIX_PATTERN_RULES: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    (
        "missing_null_check",
        "alloc_lifecycle",
        re.compile(
            r"(?:(?:==|!=)\s*(?:nullptr|NULL|null)\b|\bif\s*\(\s*![A-Za-z_]\w*\s*\)\s*\{?\s*(?:return|continue|break|throw))"
        ),
    ),
    (
        "missing_bounds_or_size_cap",
        "integer_arith_alloc",
        re.compile(
            r"(?:\b(?:MAX_[A-Z0-9_]+|INT_MAX|UINT32_MAX|SIZE_MAX|outputLimit|remainingCapacity|maxSize|maxBytes)\b|"
            r"\.(?:size|length)\s*\(\s*\)\s*(?:>=?|<=?|==)\s*(?:\d+|[A-Z_]{3,}))"
        ),
    ),
    (
        "missing_container_empty_or_key_check",
        "unchecked_container_access",
        re.compile(r"\.(?:empty|isEmpty)\s*\(\s*\)|\b(?:find|count|contains|containsKey)\s*\("),
    ),
    (
        "missing_lock_or_sync",
        "concurrency_sync",
        re.compile(r"\b(?:lock_guard|unique_lock|shared_lock|scoped_lock|std::mutex|synchronized|pthread_mutex_lock)\b"),
    ),
    (
        "missing_auth_or_perm_gate",
        "access_control_gate",
        re.compile(
            r"\b(?:VerifyPermission|VerifyCallingPermission\w*|CheckPermission|CheckCallingPermission|"
            r"VerifySystemApp|IsSystemApp|GetCallingUid|GetCallingTokenId|checkCallingPermission|"
            r"requireAuth|isAdmin|checkRole|authorize)\s*\("
        ),
    ),
    (
        "unsafe_mem_copy_replaced",
        "unsafe_mem_copy",
        re.compile(r"\b(?:memcpy_s|memmove_s|strcpy_s|strncpy_s|snprintf_s|memset_s|sizeof\s*\()"),
    ),
    (
        "missing_path_canonicalize",
        "file_path_toctou",
        re.compile(r"\b(?:PathToRealPath|realpath|getCanonicalPath|CanonicalizePath|path\.resolve|O_NOFOLLOW)\b|\.\./"),
    ),
    (
        "missing_resource_cleanup",
        "alloc_lifecycle",
        re.compile(r"\b(?:close|fclose|free|delete(?:\s*\[\s*\])?|release|inflateEnd|unzClose|unlock)\s*\("),
    ),
    (
        "missing_error_status_check",
        "ipc_deserialization",
        re.compile(r"\b(?:ret|err|errCode|result|status|rc)\s*(?:!=|==|<)\s*(?:ERR_OK|OK|0|nullptr|false)\b"),
    ),
    (
        "missing_int_overflow_guard",
        "integer_arith_alloc",
        re.compile(r"\b(?:__builtin_mul_overflow|__builtin_add_overflow|SafeMul|CheckOverflow|checked_cast)\b"),
    ),
    (
        "missing_loop_cap_or_break",
        "unbounded_loop_growth",
        re.compile(r"\b(?:break\s*;|maxCount|maxRetry|loopCount|totalWritten|totalBytes)\b"),
    ),
    (
        "missing_sql_or_xss_sanitize",
        "sql_query",
        re.compile(r"\b(?:prepare\s*\(|bindParam|bindValue|htmlspecialchars|DOMPurify|sanitize|escapeHtml)\b", re.I),
    ),
    (
        "missing_origin_or_tls_check",
        "webview_config",
        re.compile(r"\b(?:event\.origin|getHost|getScheme|equalsIgnoreCase|allowlist|whitelist|SSL_VERIFYPEER)\b", re.I),
    ),
)

_CONTEXT_FAMILY_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("ipc_parcel", re.compile(r"\b(?:MessageParcel|OnRemoteRequest|ReadUint32|ReadInt32|ReadString|ReadBuffer|ReadRawData|Unmarshalling)\b")),
    ("memory_alloc_copy", re.compile(r"\b(?:malloc|calloc|realloc|memcpy|memmove|strcpy|new\s+|delete|buf|buffer|ptr)\b")),
    ("archive_stream", re.compile(r"\b(?:inflate|zip|unzip|zstream|unzRead|fread|fwrite|ostream|codec|decode)\b", re.I)),
    ("access_control", re.compile(r"\b(?:Permission|SystemApp|CallingUid|TokenId|Auth|Role|Admin|Acl)\b")),
    ("concurrency_lock", re.compile(r"\b(?:mutex|lock|thread|async|shared_mutex|atomic)\b", re.I)),
    ("file_path_io", re.compile(r"\b(?:path|file|open|fopen|unlink|mkdir|rename|stat|realpath)\b", re.I)),
    ("web_sql_ui", re.compile(r"\b(?:WebView|loadUrl|innerHTML|query|execSQL|req\.|res\.|\$_GET|\$_POST)\b")),
)

_FIX_COMMIT_GREP_RE = (
    r"fix|bug|cve|crash|overflow|oob|uaf|null|nullptr|leak|race|deadlock|dos|security|vuln|perm|auth|bound|check"
)

_TEST_PATH_RE = re.compile(r"(?:^|/)(?:test|tests|unittest|fuzztest|moduletest|systemtest|mock|mocks)/", re.I)
_CODE_EXT_RE = re.compile(r"\.(?:c|cc|cpp|cxx|h|hpp|java|kt|js|ts|tsx|jsx|php)$", re.I)


def _binary_entropy(p: float) -> float:
    p = min(max(p, 1e-12), 1.0 - 1e-12)
    return -(p * math.log2(p) + (1.0 - p) * math.log2(1.0 - p))


def compute_feature_stats(
    tp: int,
    fp: int,
    n_pos: int,
    n_neg: int,
) -> dict[str, float]:
    """Compute Laplace-smoothed Empirical LLR, PMI, and Information Gain (IG) for a binary feature."""
    n_pos = max(1, n_pos)
    n_neg = max(1, n_neg)
    n_tot = n_pos + n_neg

    # Laplace-smoothed conditional probabilities
    p_f_given_pos = (tp + 1.0) / (n_pos + 2.0)
    p_f_given_neg = (fp + 1.0) / (n_neg + 2.0)
    llr = math.log(p_f_given_pos / p_f_given_neg)

    p_pos = n_pos / float(n_tot)
    p_f = (tp + fp + 1.0) / float(n_tot + 2.0)
    p_joint = (tp + 0.5) / float(n_tot + 2.0)
    pmi = math.log2(max(1e-9, p_joint / max(1e-9, p_f * p_pos)))

    # Shannon Information Gain IG(Y; F) = H(Y) - [P(F=1) H(Y|F=1) + P(F=0) H(Y|F=0)]
    h_y = _binary_entropy(p_pos)
    cnt_f1 = tp + fp
    cnt_f0 = max(0, n_tot - cnt_f1)
    cond_h = 0.0
    if cnt_f1 > 0:
        cond_h += (cnt_f1 / float(n_tot)) * _binary_entropy(tp / float(cnt_f1))
    if cnt_f0 > 0:
        fn = max(0, n_pos - tp)
        cond_h += (cnt_f0 / float(n_tot)) * _binary_entropy(fn / float(cnt_f0))
    ig = max(0.0, h_y - cond_h)

    return {
        "llr": round(llr, 4),
        "pmi": round(pmi, 4),
        "info_gain": round(ig, 5),
        "p_given_pos": round(p_f_given_pos, 4),
        "p_given_neg": round(p_f_given_neg, 4),
    }


def _classify_context_family(text: str) -> str:
    for fam, pat in _CONTEXT_FAMILY_RULES:
        if pat.search(text):
            return fam
    return "general_logic"


def _parse_diff_hunks(diff_text: str) -> list[dict[str, Any]]:
    """Extract per-hunk (removed_lines, added_lines, context_lines) from unified git diff."""
    hunks: list[dict[str, Any]] = []
    cur_file = ""
    skip_file = False
    cur_hunk: dict[str, Any] | None = None

    def _flush() -> None:
        nonlocal cur_hunk
        if cur_hunk is not None and (cur_hunk["added"] or cur_hunk["removed"]):
            hunks.append(cur_hunk)
        cur_hunk = None

    for line in diff_text.splitlines():
        if line.startswith("diff --git "):
            _flush()
            cur_file = ""
            skip_file = False
            continue
        if line.startswith("+++ b/"):
            cur_file = line[6:].strip()
            skip_file = bool(_TEST_PATH_RE.search(cur_file)) or not bool(_CODE_EXT_RE.search(cur_file))
            continue
        if skip_file:
            continue
        if line.startswith("@@ "):
            _flush()
            cur_hunk = {"file": cur_file, "added": [], "removed": [], "context": []}
            continue
        if cur_hunk is None:
            continue
        if line.startswith("+") and not line.startswith("+++"):
            cur_hunk["added"].append(line[1:])
        elif line.startswith("-") and not line.startswith("---"):
            cur_hunk["removed"].append(line[1:])
        elif line.startswith(" "):
            cur_hunk["context"].append(line[1:])

    _flush()
    return hunks


_SUBJECT_FIX_CATEGORY_RULES: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("missing_null_check", "alloc_lifecycle", re.compile(r"\b(?:null|nullptr|npe|null[- ]?pointer|deref)\b", re.I)),
    ("missing_bounds_or_size_cap", "integer_arith_alloc", re.compile(r"\b(?:overflow|oob|out[- ]of[- ]bounds?|bound|size|truncat)\b", re.I)),
    ("missing_lock_or_sync", "concurrency_sync", re.compile(r"\b(?:deadlock|race|lock|mutex|concurren|thread[- ]?safe)\b", re.I)),
    ("missing_auth_or_perm_gate", "access_control_gate", re.compile(r"\b(?:perm|permission|auth|privilege|systemapp|token|acl|access[- ]?control)\b", re.I)),
    ("missing_resource_cleanup", "alloc_lifecycle", re.compile(r"\b(?:leak|uaf|use[- ]after[- ]free|double[- ]free|fd[- ]leak|memory[- ]leak)\b", re.I)),
    ("missing_path_canonicalize", "file_path_toctou", re.compile(r"\b(?:path|traversal|symlink|realpath|toctou)\b", re.I)),
    ("missing_loop_cap_or_break", "unbounded_loop_growth", re.compile(r"\b(?:dos|infinite|unbounded|zip[- ]?bomb|loop|hang|timeout)\b", re.I)),
    ("missing_error_status_check", "ipc_deserialization", re.compile(r"\b(?:crash|abort|parcel|ipc|exception|check|crash)\b", re.I)),
)


def _mine_promisor_subject_fallback(
    repo_top: Path,
    max_commits: int,
    timeout_sec: float,
    env: dict[str, str],
) -> dict[str, Any]:
    """Fast offline fallback for `--filter=blob:none` partial clones (never fetches remote blobs)."""
    try:
        proc = subprocess.run(
            [
                "git",
                "-C",
                str(repo_top),
                "log",
                f"-n{max_commits * 2}",
                "--no-merges",
                "--no-renames",
                "--extended-regexp",
                "--regexp-ignore-case",
                f"--grep={_FIX_COMMIT_GREP_RE}",
                "--format=@@@%s",
                "--name-only",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="ignore",
            timeout=timeout_sec,
            env=env,
            check=False,
        )
        if proc.returncode != 0 or not proc.stdout:
            return {"enabled": False, "reason": "no_fix_commits_found"}
    except (OSError, subprocess.SubprocessError) as exc:
        return {"enabled": False, "reason": f"git_error:{type(exc).__name__}"}

    feat_counts: Counter[str] = Counter()
    sig_hits: Counter[str] = Counter()
    commits_seen = 0
    for line in proc.stdout.splitlines():
        if not line.startswith("@@@"):
            continue
        subj = line[3:]
        commits_seen += 1
        for feat_name, mapped_sig, pat in _SUBJECT_FIX_CATEGORY_RULES:
            if pat.search(subj):
                feat_counts[feat_name] += 1
                sig_hits[mapped_sig] += 1

    if commits_seen == 0:
        return {"enabled": False, "reason": "no_fix_commits_found"}

    total_hits = max(1, sum(sig_hits.values()))
    learned_signal_llrs = {
        sig: round(min(0.45, max(0.05, 0.18 * math.log1p(cnt) * (0.4 + cnt / float(total_hits)))), 4)
        for sig, cnt in sig_hits.most_common()
    }
    rankings = [
        {
            "feature": feat,
            "added_in_fix_hunks": cnt,
            "removed_in_fix_hunks": 0,
            "counterfactual_asymmetry": float(cnt + 1),
            "empirical_llr": compute_feature_stats(cnt, 0, commits_seen, commits_seen)["llr"],
            "pmi": compute_feature_stats(cnt, 0, commits_seen, commits_seen)["pmi"],
            "info_gain": compute_feature_stats(cnt, 0, commits_seen, commits_seen)["info_gain"],
        }
        for feat, cnt in feat_counts.most_common(12)
    ]
    return {
        "enabled": True,
        "mode": "partial_clone_subject_mining",
        "repo_root": str(repo_top),
        "fix_commits_analyzed": commits_seen,
        "code_hunks_analyzed": 0,
        "fail_open_polarity_flips": 0,
        "top_counterfactual_features": rankings,
        "top_context_invariant_pairs": [],
        "learned_signal_llrs": learned_signal_llrs,
    }


def mine_git_fix_features(
    repo_root: Path,
    *,
    max_commits: int = 250,
    timeout_sec: float = 12.0,
) -> dict[str, Any]:
    """Counterfactually mine structural defect features from historical Git fix diffs.

    Automatically detects `--filter=blob:none` partial clones (`promisor=true`) and
    switches to offline commit-subject mining so it never hangs fetching remote blobs.
    """
    git_dir = repo_root if repo_root.is_dir() else repo_root.parent
    env = dict(os.environ)
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_NO_LAZY_FETCH"] = "1"
    try:
        top = subprocess.run(
            ["git", "-C", str(git_dir), "rev-parse", "--show-toplevel"],
            capture_output=True,
            text=True,
            timeout=2.0,
            env=env,
            check=False,
        )
        if top.returncode != 0:
            return {"enabled": False, "reason": "not_a_git_repo"}
        repo_top = Path(top.stdout.strip()).resolve()

        prom = subprocess.run(
            ["git", "-C", str(repo_top), "config", "--get", "remote.origin.promisor"],
            capture_output=True,
            text=True,
            timeout=1.5,
            env=env,
            check=False,
        )
        if prom.returncode == 0 and prom.stdout.strip().lower() == "true":
            return _mine_promisor_subject_fallback(repo_top, max_commits, timeout_sec, env)

        proc = subprocess.run(
            [
                "git",
                "-C",
                str(repo_top),
                "log",
                f"-n{max_commits}",
                "--no-merges",
                "--extended-regexp",
                "--regexp-ignore-case",
                f"--grep={_FIX_COMMIT_GREP_RE}",
                "-p",
                "--unified=2",
                "--no-color",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="ignore",
            timeout=timeout_sec,
            env=env,
            check=False,
        )
        if proc.returncode != 0 or not proc.stdout:
            return {"enabled": False, "reason": "no_fix_commits_found"}
    except (OSError, subprocess.SubprocessError) as exc:
        return {"enabled": False, "reason": f"git_error:{type(exc).__name__}"}

    hunks = _parse_diff_hunks(proc.stdout)
    if not hunks:
        return {"enabled": False, "reason": "no_code_hunks_extracted"}

    # Counterfactual contrast:
    # A feature is a "missing-guard fix" when the guard appears in `added` (Post-Fix)
    # and was ABSENT in `removed` (Pre-Fix) — i.e., `Pre-Fix` lacked this invariant!
    missing_in_buggy: Counter[str] = Counter()
    present_in_buggy: Counter[str] = Counter()
    pair_counts: Counter[tuple[str, str]] = Counter()
    signal_fix_hits: Counter[str] = Counter()
    polarity_flips = 0

    for hk in hunks:
        added_txt = "\n".join(hk["added"])
        removed_txt = "\n".join(hk["removed"])
        ctx_txt = "\n".join(hk["context"] + hk["removed"] + hk["added"])
        ctx_fam = _classify_context_family(ctx_txt)

        # Special counterfactual: fail-open `return true` flipped to fail-closed `return false/ERR`
        if re.search(r"\breturn\s+true\s*;", removed_txt) and re.search(
            r"\breturn\s+(?:false|ERR_[A-Z0-9_]+|-1|nullptr)\s*;", added_txt
        ):
            polarity_flips += 1
            missing_in_buggy["fail_open_return_polarity"] += 1
            pair_counts[(ctx_fam, "fail_open_return_polarity")] += 1
            signal_fix_hits["access_control_gate"] += 1

        for feat_name, mapped_sig, pat in _FIX_PATTERN_RULES:
            in_add = bool(pat.search(added_txt))
            in_rem = bool(pat.search(removed_txt))
            if in_add and not in_rem:
                missing_in_buggy[feat_name] += 1
                pair_counts[(ctx_fam, feat_name)] += 1
                signal_fix_hits[mapped_sig] += 1
            elif in_rem and not in_add:
                present_in_buggy[feat_name] += 1

    n_hunks = len(hunks)
    feature_rankings: list[dict[str, Any]] = []
    for feat_name, cnt_missing in missing_in_buggy.most_common():
        cnt_opposite = present_in_buggy.get(feat_name, 0)
        # Compare rate of missing-before-fix vs removed-by-fix (true directional asymmetry!)
        stats = compute_feature_stats(
            tp=cnt_missing,
            fp=cnt_opposite,
            n_pos=n_hunks,
            n_neg=n_hunks,
        )
        asymmetry_ratio = round((cnt_missing + 1.0) / (cnt_opposite + 1.0), 3)
        feature_rankings.append(
            {
                "feature": feat_name,
                "added_in_fix_hunks": cnt_missing,
                "removed_in_fix_hunks": cnt_opposite,
                "counterfactual_asymmetry": asymmetry_ratio,
                "empirical_llr": stats["llr"],
                "pmi": stats["pmi"],
                "info_gain": stats["info_gain"],
            }
        )

    feature_rankings.sort(key=lambda x: (-x["info_gain"], -x["added_in_fix_hunks"]))

    # Map empirical repo defect profile -> bounded calibration LLR adjustments per Hnuhound signal
    total_sig_hits = max(1, sum(signal_fix_hits.values()))
    learned_signal_llrs: dict[str, float] = {}
    for sig, cnt in signal_fix_hits.most_common():
        share = cnt / float(total_sig_hits)
        # Smooth empirical prior adjustment in [+0.05, +0.45] for empirically dominant defect families
        learned_signal_llrs[sig] = round(min(0.45, max(0.05, 0.22 * math.log1p(cnt) * (0.4 + share))), 4)

    top_interactions = [
        {
            "context_family": ctx_f,
            "missing_invariant": feat,
            "fix_hunks": cnt,
        }
        for (ctx_f, feat), cnt in pair_counts.most_common(12)
        if cnt >= 2
    ]

    return {
        "enabled": True,
        "repo_root": str(repo_top),
        "fix_commits_limit": max_commits,
        "code_hunks_analyzed": n_hunks,
        "fail_open_polarity_flips": polarity_flips,
        "top_counterfactual_features": feature_rankings[:15],
        "top_context_invariant_pairs": top_interactions,
        "learned_signal_llrs": learned_signal_llrs,
    }


# ---------------------------------------------------------------------------
# Supervised Micro-Feature Attribution (Positives vs Background Nodes)
# ---------------------------------------------------------------------------


def extract_atomic_micro_features(node: SurfaceNode) -> set[str]:
    """Extract abstract, variable-name-agnostic micro-features for supervised attribution."""
    feats: set[str] = set()
    for s in node.signals:
        feats.add(f"sig:{s}")

    k3 = node.logic_verdict.get("status", "UNPROVEN")
    feats.add(f"k3:{k3}")
    for ev in node.logic_verdict.get("explicit_violations", []):
        feats.add(f"viol:{ev}")

    ca = node.causal_analysis or {}
    if ca.get("causal_path_linked") and not ca.get("mediator_blocked"):
        feats.add("causal:unblocked_flow")
    if ca.get("constant_sink_only"):
        feats.add("causal:constant_sink")

    cs = node.cs_metrics or {}
    vg = int(cs.get("cyclomatic_complexity", 1))
    if vg >= 10:
        feats.add("complexity:vg_ge_10")
    elif vg >= 5:
        feats.add("complexity:vg_5_to_9")
    cpg = cs.get("cpg_patterns") or {}
    if cpg.get("unbounded_loop_growth"):
        feats.add("cpg:unbounded_loop_growth")
    if cpg.get("int_arith_before_alloc_or_copy"):
        feats.add("cpg:int_arith_alloc")

    cg = (node.context or {}).get("call_graph") or {}
    if cg.get("entry_reachable"):
        feats.add("cg:entry_reachable")
    if int(cg.get("fan_in", 0)) >= 5:
        feats.add("cg:high_fan_in_ge_5")

    geom = (node.context or {}).get("geometry") or {}
    if geom.get("is_choke_point"):
        feats.add("geom:forman_choke_point")
    if geom.get("in_h1_call_cycle"):
        feats.add("geom:h1_call_cycle")

    if node.surprisal_bits >= 8.0:
        feats.add("info:high_surprisal_ge_8")
    if not node.has_guard_check:
        feats.add("guard:none")

    return feats


def attribute_positive_nodes(
    all_nodes: list[SurfaceNode],
    positive_symbols: set[str],
) -> dict[str, Any]:
    """Quantitatively rank which abstract micro-features best separate known positives from background."""
    pos_nodes = [n for n in all_nodes if n.symbol in positive_symbols or n.method_name in positive_symbols]
    neg_nodes = [n for n in all_nodes if n.node_id not in {p.node_id for p in pos_nodes}]
    if not pos_nodes or not neg_nodes:
        return {"positives_matched": len(pos_nodes), "negatives": len(neg_nodes), "ranked_features": []}

    pos_counts: Counter[str] = Counter()
    neg_counts: Counter[str] = Counter()
    for n in pos_nodes:
        for f in extract_atomic_micro_features(n):
            pos_counts[f] += 1
    for n in neg_nodes:
        for f in extract_atomic_micro_features(n):
            neg_counts[f] += 1

    all_feats = sorted(set(pos_counts) | set(neg_counts))
    ranked: list[dict[str, Any]] = []
    for f in all_feats:
        tp = pos_counts.get(f, 0)
        fp = neg_counts.get(f, 0)
        st = compute_feature_stats(tp=tp, fp=fp, n_pos=len(pos_nodes), n_neg=len(neg_nodes))
        ranked.append(
            {
                "feature": f,
                "pos_hits": tp,
                "neg_hits": fp,
                **st,
            }
        )
    ranked.sort(key=lambda x: (-x["llr"], -x["info_gain"]))
    return {
        "positives_matched": len(pos_nodes),
        "negatives": len(neg_nodes),
        "ranked_features": ranked[:20],
    }
