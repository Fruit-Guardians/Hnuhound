"""Information-theoretic ranking, multi-language sharding, and IB slice compression.

Extracted and generalized from ArkHound's `info_theory.py` and `repo_sharding.py`
for zero-dependency Java/Kotlin, C/C++, JS/TS, and PHP preprocessing.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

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
    """Zero-copy logical shard grouped by build-unit or package/directory hierarchy."""

    shard_id: str
    files: list[str] = field(default_factory=list)
    node_count: int = 0
    has_build_file: bool = False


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


def compute_guard_inconsistency_surprisal(
    *,
    guarded_siblings: int,
    total_siblings: int,
    max_bonus: float = 14.0,
) -> tuple[float, float]:
    """Conditional surprisal when a node omits guards present in >= 60% of sibling functions."""
    if guarded_siblings < 2 or total_siblings < 3:
        return 0.0, 0.0
    p_guard = guarded_siblings / float(total_siblings)
    if p_guard < 0.60:
        return 0.0, 0.0
    bits = -math.log2(max(0.05, 1.0 - p_guard + 0.05))
    bonus = round(min(max_bonus, 5.0 * bits), 2)
    return bonus, round(bits, 3)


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
    """Compress a long Java, C/C++, JS/TS, or PHP function slice while preserving exact 1-based line numbers."""
    raw_lines = code.splitlines()
    if len(raw_lines) <= max_lines:
        return "\n".join(f"{start_line + i:>5}: {line}" for i, line in enumerate(raw_lines))

    high_mi_re = _high_mi_pattern_for_language(language)
    keep = [False] * len(raw_lines)
    for i in range(min(8, len(raw_lines))):
        keep[i] = True
    for i in range(max(0, len(raw_lines) - 4), len(raw_lines)):
        keep[i] = True

    for i, line in enumerate(raw_lines):
        if _LOW_MI_LOG_RE.match(line):
            continue
        if high_mi_re.search(line):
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
    source_root: Path,
    nodes: list[SurfaceNode],
    rel_files: list[str],
    *,
    compress_snippets: bool = True,
    max_snippet_lines: int = 80,
) -> tuple[list[SurfaceNode], dict[str, ModuleShard]]:
    """Assign shards, apply Shannon & guard-inconsistency surprisal, and sort nodes."""
    shards = partition_repo_shards(source_root, rel_files)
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
    by_file: dict[str, list[SurfaceNode]] = {}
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

    # 4. Sort with per-file cooldown so one huge file does not starve other modules
    nodes.sort(key=lambda x: (-x.priority_score, x.file_path, x.start_line))
    file_seen: Counter[str] = Counter()
    cooled: list[tuple[float, SurfaceNode]] = []
    for n in nodes:
        seen = file_seen[n.file_path]
        effective = round(n.priority_score - min(18.0, seen * 3.0), 2)
        file_seen[n.file_path] += 1
        cooled.append((effective, n))
    cooled.sort(key=lambda pair: (-pair[0], pair[1].file_path, pair[1].start_line))
    return [n for _, n in cooled], shards
