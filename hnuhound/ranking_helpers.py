"""Sharding, snippet compression, surprisal, deduplication & attack-surface gating helpers.

Extracted from the monolithic `hnuhound/ranking.py` in v3.0.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .data_pipeline import structural_hash
from .math_theory import (
    SIGNAL_PROBS,
    extract_backward_dependency_lines,
    noisy_or_probability,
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



__all__ = [k for k in list(globals()) if not k.startswith("__")]
