"""Information-theoretic ranking, package sharding, and slice compression.

Extracted and adapted from ArkHound's `info_theory.py` and `repo_sharding.py`
for zero-dependency Java/Android preprocessing.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from .java_parser import JavaSurfaceNode

_JAVA_HIGH_MI_RE = re.compile(
    r"\b(?:if|else|for|while|switch|case|return|throw|catch|try|"
    r"loadUrl|loadDataWithBaseURL|evaluateJavascript|addJavascriptInterface|JavascriptInterface|"
    r"getIntent|getData|getStringExtra|getParcelableExtra|getQueryParameter|parseUri|"
    r"ZipInputStream|getNextEntry|openFile|FileProvider|rawQuery|execSQL|"
    r"ObjectInputStream|readObject|DexClassLoader|Class\.forName|Runtime|ProcessBuilder|"
    r"X509TrustManager|HostnameVerifier|onReceivedSslError|proceed|Cipher|MessageDigest|"
    r"registerReceiver|sendBroadcast|PendingIntent|checkCallingPermission|getCanonicalPath)\b"
)

_JAVA_LOW_MI_LOG_RE = re.compile(
    r"^\s*(?://.*|/\*.*|\*.*|\*/\s*|"
    r"(?:Log|Timber|Logger|Slog|XLog|HiLog)\.[a-zA-Z]+\s*\(.*|"
    r"System\.(?:out|err)\.print(?:ln)?\s*\(.*)$"
)


@dataclass(slots=True)
class PackageShard:
    """Zero-copy logical shard grouped by Java package/directory hierarchy."""

    shard_id: str
    files: list[str] = field(default_factory=list)
    node_count: int = 0


def partition_java_shards(
    rel_files: list[str],
    *,
    small_threshold: int = 35,
    max_files_per_shard: int = 30,
) -> dict[str, PackageShard]:
    """Partition relative POSIX Java file paths into package-aligned shards."""
    unique_files = sorted(set(rel_files))
    if len(unique_files) <= small_threshold:
        return {".": PackageShard(shard_id=".", files=unique_files)}

    # Group at depth 3 (e.g., `com/example/feature`), then subdivide oversized shards
    buckets: dict[str, list[str]] = {}
    for rel in unique_files:
        parts = rel.split("/")[:-1]
        sid = "/".join(parts[: min(3, len(parts))]) if parts else "."
        buckets.setdefault(sid, []).append(rel)

    final_buckets: dict[str, list[str]] = {}
    for sid, bfiles in buckets.items():
        if len(bfiles) <= max_files_per_shard or sid == ".":
            final_buckets[sid] = bfiles
            continue
        depth = len(sid.split("/"))
        sub: dict[str, list[str]] = {}
        for rel in bfiles:
            parts = rel.split("/")[:-1]
            sub_id = "/".join(parts[: depth + 1]) if len(parts) > depth else sid
            sub.setdefault(sub_id, []).append(rel)
        if len(sub) > 1:
            final_buckets.update(sub)
        else:
            final_buckets[sid] = bfiles

    return {
        sid: PackageShard(shard_id=sid, files=sorted(files))
        for sid, files in sorted(final_buckets.items())
    }


def assign_shard_id(rel_path: str, shards: dict[str, PackageShard]) -> str:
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
    """Repo-adaptive Shannon Surprisal bonus over risk-signal families.

    Rare signals (df / N < 0.35) receive higher self-information `I = -log2(p)`
    so unusual high-risk primitives float above ubiquitous boilerplate.
    """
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


def compute_guard_inconsistency_surprisal(
    *,
    guarded_siblings: int,
    total_siblings: int,
    max_bonus: float = 14.0,
) -> tuple[float, float]:
    """Conditional surprisal when a method omits guards present in >= 60% of siblings."""
    if guarded_siblings < 2 or total_siblings < 3:
        return 0.0, 0.0
    p_guard = guarded_siblings / float(total_siblings)
    if p_guard < 0.60:
        return 0.0, 0.0
    bits = -math.log2(max(0.05, 1.0 - p_guard + 0.05))
    bonus = round(min(max_bonus, 5.0 * bits), 2)
    return bonus, round(bits, 3)


def compress_java_slice(
    code: str,
    start_line: int,
    *,
    max_lines: int = 80,
) -> str:
    """Compress a long Java method slice while preserving exact 1-based line numbers.

    Always keeps the signature header, closing brace, and high-MI lines (control flow,
    tagged sinks, guards) while collapsing runs of low-MI logging/comment boilerplate.
    """
    raw_lines = code.splitlines()
    if len(raw_lines) <= max_lines:
        return "\n".join(f"{start_line + i:>5}: {line}" for i, line in enumerate(raw_lines))

    keep = [False] * len(raw_lines)
    # Keep head (signature/annotations) and tail
    for i in range(min(8, len(raw_lines))):
        keep[i] = True
    for i in range(max(0, len(raw_lines) - 4), len(raw_lines)):
        keep[i] = True

    for i, line in enumerate(raw_lines):
        if _JAVA_LOW_MI_LOG_RE.match(line):
            continue
        if _JAVA_HIGH_MI_RE.search(line):
            keep[i] = True
            if i > 0:
                keep[i - 1] = True
            if i + 1 < len(raw_lines):
                keep[i + 1] = True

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


def rank_and_enrich_nodes(
    nodes: list[JavaSurfaceNode],
    rel_files: list[str],
    *,
    compress_snippets: bool = True,
    max_snippet_lines: int = 80,
) -> tuple[list[JavaSurfaceNode], dict[str, PackageShard]]:
    """Assign shards, apply Shannon & guard-inconsistency surprisal, and sort nodes."""
    shards = partition_java_shards(rel_files)
    for n in nodes:
        sid = assign_shard_id(n.file_path, shards)
        n.shard_id = sid
        if sid in shards:
            shards[sid].node_count += 1

    # 1. Repo-adaptive Shannon Surprisal over signal families
    sig_map = {n.node_id: n.signals for n in nodes}
    surprisals = compute_node_surprisal_bonuses(sig_map)
    for n in nodes:
        if n.node_id in surprisals:
            pts, bits = surprisals[n.node_id]
            n.priority_score = round(n.priority_score + pts, 2)
            n.surprisal_bits = bits

    # 2. Cross-sibling guard-inconsistency surprisal within the same file
    by_file: dict[str, list[JavaSurfaceNode]] = {}
    for n in nodes:
        by_file.setdefault(n.file_path, []).append(n)
    for grp in by_file.values():
        if len(grp) < 3:
            continue
        guarded = [n for n in grp if n.has_guard_check]
        bonus, bits = compute_guard_inconsistency_surprisal(
            guarded_siblings=len(guarded),
            total_siblings=len(grp),
        )
        if bonus <= 0.0:
            continue
        for n in grp:
            if not n.has_guard_check:
                n.priority_score = round(n.priority_score + bonus, 2)
                n.guard_inconsistency_bits = bits

    # 3. Format/compress snippets with exact line numbers
    for n in nodes:
        if compress_snippets:
            n.snippet = compress_java_slice(n.snippet, n.start_line, max_lines=max_snippet_lines)
        else:
            n.snippet = "\n".join(
                f"{n.start_line + i:>5}: {line}"
                for i, line in enumerate(n.snippet.splitlines())
            )

    # 4. Sort by priority descending, with gentle per-file cooldown so one giant file doesn't monopolize top-K
    nodes.sort(key=lambda x: (-x.priority_score, x.file_path, x.start_line))
    file_seen: Counter[str] = Counter()
    cooled: list[tuple[float, JavaSurfaceNode]] = []
    for n in nodes:
        seen = file_seen[n.file_path]
        effective = round(n.priority_score - min(18.0, seen * 3.0), 2)
        file_seen[n.file_path] += 1
        cooled.append((effective, n))
    cooled.sort(key=lambda pair: (-pair[0], pair[1].file_path, pair[1].start_line))
    return [n for _, n in cooled], shards
