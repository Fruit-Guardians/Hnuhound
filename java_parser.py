"""Deterministic Java method chunker and static risk-signal tagger.

Splits `.java` files along method boundaries (ignoring braces inside strings,
char literals, and comments), attaches AndroidManifest component context when
available, and emits structured `JavaSurfaceNode` records for downstream review.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .manifest_parser import ManifestComponent, ManifestInfo

PACKAGE_RE = re.compile(r"^\s*package\s+([A-Za-z_][\w.]*)\s*;", re.MULTILINE)
CLASS_DECL_RE = re.compile(
    r"\b(?:class|interface|enum|record)\s+([A-Za-z_$][\w$]*)\b"
)

# Matches Java method / constructor declarations with optional annotations on preceding lines.
JAVA_METHOD_RE = re.compile(
    r"^[ \t]*"
    r"(?:(?:public|protected|private|static|final|abstract|synchronized|native|strictfp|default)\s+)*"
    r"(?:<[^<>;{}\r\n]{1,120}>\s+)?"
    r"(?:(?:[\w$.]+(?:\s*<[^<>;{}\r\n]{1,120}>)?(?:\s*\[\s*\])*)\s+)?"
    r"([A-Za-z_$][\w$]*)\s*"
    r"\(([^;{}]{0,600})\)\s*"
    r"(?:throws\s+[\w$.,\s]+)?\s*\{",
    re.MULTILINE,
)

JAVA_CONTROL_KEYWORDS: frozenset[str] = frozenset(
    {
        "if",
        "else",
        "for",
        "while",
        "switch",
        "catch",
        "try",
        "finally",
        "synchronized",
        "do",
        "return",
        "throw",
        "new",
        "class",
        "interface",
        "enum",
        "record",
        "static",
    }
)

# Static risk-signal rules: (signal_name, base_weight, regex)
SIGNAL_RULES: tuple[tuple[str, float, re.Pattern[str]], ...] = (
    (
        "webview_js_bridge",
        24.0,
        re.compile(r"@JavascriptInterface\b|\baddJavascriptInterface\s*\("),
    ),
    (
        "webview_config",
        18.0,
        re.compile(
            r"\b(?:setJavaScriptEnabled\s*\(\s*true\s*\)|"
            r"setAllowFileAccess\s*\(\s*true\s*\)|"
            r"setAllowFileAccessFromFileURLs\s*\(\s*true\s*\)|"
            r"setAllowUniversalAccessFromFileURLs\s*\(\s*true\s*\)|"
            r"setMixedContentMode\s*\(|"
            r"loadUrl\s*\(|loadDataWithBaseURL\s*\(|evaluateJavascript\s*\(|"
            r"shouldOverrideUrlLoading\s*\(|shouldInterceptRequest\s*\()"
        ),
    ),
    (
        "intent_deeplink_input",
        16.0,
        re.compile(
            r"\b(?:getIntent\s*\(\s*\)|getData\s*\(\s*\)|getDataString\s*\(\s*\)|"
            r"getStringExtra\s*\(|getParcelableExtra\s*\(|getSerializableExtra\s*\(|"
            r"getBundleExtra\s*\(|getQueryParameter\s*\(|Intent\.parseUri\s*\(|"
            r"setResult\s*\(|startActivity\s*\(|startActivityForResult\s*\()"
        ),
    ),
    (
        "path_file_zip",
        18.0,
        re.compile(
            r"\b(?:ZipInputStream|ZipFile|getNextEntry\s*\(|"
            r"openFile\s*\(|openAssetFile\s*\(|openFileOutput\s*\(|"
            r"FileProvider|ParcelFileDescriptor\.open\s*\(|"
            r"new\s+File\s*\([^;\n]{1,120}\+)"
        ),
    ),
    (
        "sql_provider",
        17.0,
        re.compile(
            r"\b(?:rawQuery\s*\(|execSQL\s*\(|SQLiteDatabase|ContentProvider|"
            r"ContentResolver|query\s*\([^;\n]{0,160}\+)"
        ),
    ),
    (
        "deserialization_reflect",
        22.0,
        re.compile(
            r"\b(?:ObjectInputStream|readObject\s*\(|"
            r"DexClassLoader|PathClassLoader|InMemoryDexClassLoader|"
            r"Class\.forName\s*\(|Runtime\.getRuntime\s*\(\s*\)\.exec\s*\(|"
            r"ProcessBuilder\s*\()"
        ),
    ),
    (
        "tls_crypto_config",
        20.0,
        re.compile(
            r"\b(?:X509TrustManager|checkServerTrusted\s*\(|HostnameVerifier|"
            r"ALLOW_ALL_HOSTNAME_VERIFIER|onReceivedSslError\s*\(|"
            r"handler\.proceed\s*\(\s*\)|"
            r"Cipher\.getInstance\s*\(\s*\"(?:AES|DES|ECB|AES/ECB)[^\"]*\"|"
            r"MessageDigest\.getInstance\s*\(\s*\"(?:MD5|SHA-?1)\")"
        ),
    ),
    (
        "dynamic_ipc_receiver",
        14.0,
        re.compile(
            r"\b(?:registerReceiver\s*\(|sendBroadcast\s*\(|sendOrderedBroadcast\s*\(|"
            r"PendingIntent\.get(?:Activity|Broadcast|Service)\s*\(|"
            r"onReceive\s*\(|onHandleIntent\s*\(|onBind\s*\(|onTransact\s*\()"
        ),
    ),
    (
        "storage_logging",
        8.0,
        re.compile(
            r"\b(?:MODE_WORLD_READABLE|MODE_WORLD_WRITEABLE|"
            r"getExternalStorageDirectory\s*\(|getSharedPreferences\s*\()"
        ),
    ),
)

# Defensive guard / validation patterns (used for sibling guard-inconsistency detection)
GUARD_CHECK_RE = re.compile(
    r"\b(?:checkCallingPermission|checkCallingOrSelfPermission|enforceCallingPermission|"
    r"enforceCallingOrSelfPermission|getCallingUid|getCallingPackage|"
    r"getCanonicalPath|startsWith\s*\(|"
    r"equalsIgnoreCase\s*\(|getHost\s*\(\s*\)|getScheme\s*\(\s*\)|"
    r"isValid|validate|verifySignature|checkSignature|whitelist|allowlist)\b",
    re.IGNORECASE,
)


@dataclass(slots=True)
class JavaSurfaceNode:
    """Single preprocessed Java method node ready for ranking and review."""

    node_id: str
    file_path: str  # Repo-relative POSIX path
    package_name: str
    class_name: str
    method_name: str
    start_line: int
    end_line: int
    line_count: int
    signals: list[str] = field(default_factory=list)
    has_guard_check: bool = False
    priority_score: float = 0.0
    surprisal_bits: float = 0.0
    guard_inconsistency_bits: float = 0.0
    shard_id: str = "."
    manifest_context: dict[str, Any] = field(default_factory=dict)
    snippet: str = ""

    @property
    def symbol(self) -> str:
        return f"{self.class_name}.{self.method_name}"

    def to_dict(self, *, include_snippet: bool = True) -> dict[str, Any]:
        out: dict[str, Any] = {
            "node_id": self.node_id,
            "file_path": self.file_path,
            "package_name": self.package_name,
            "class_name": self.class_name,
            "method_name": self.method_name,
            "symbol": self.symbol,
            "start_line": self.start_line,
            "end_line": self.end_line,
            "line_count": self.line_count,
            "signals": self.signals,
            "has_guard_check": self.has_guard_check,
            "priority_score": self.priority_score,
            "surprisal_bits": self.surprisal_bits,
            "guard_inconsistency_bits": self.guard_inconsistency_bits,
            "shard_id": self.shard_id,
            "manifest_context": self.manifest_context,
        }
        if include_snippet:
            out["snippet"] = self.snippet
        return out


def _find_matching_brace_java(text: str, open_idx: int) -> int:
    """Find the closing `}` matching `text[open_idx] == '{'`, skipping strings & comments."""
    n = len(text)
    depth = 0
    i = open_idx
    in_line_comment = False
    in_block_comment = False
    in_str = False
    in_char = False

    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""

        if in_line_comment:
            if ch == "\n":
                in_line_comment = False
            i += 1
            continue
        if in_block_comment:
            if ch == "*" and nxt == "/":
                in_block_comment = False
                i += 2
            else:
                i += 1
            continue
        if in_str:
            if ch == "\\":
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if in_char:
            if ch == "\\":
                i += 2
                continue
            if ch == "'":
                in_char = False
            i += 1
            continue

        if ch == "/" and nxt == "/":
            in_line_comment = True
            i += 2
            continue
        if ch == "/" and nxt == "*":
            in_block_comment = True
            i += 2
            continue
        if ch == '"':
            in_str = True
            i += 1
            continue
        if ch == "'":
            in_char = True
            i += 1
            continue

        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return i
        i += 1

    return -1


def _offset_to_line(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _preceding_annotation_start(text: str, match_start: int) -> int:
    """Include up to 3 immediately preceding `@Annotation` lines in the method window."""
    line_start = text.rfind("\n", 0, match_start) + 1
    cur = line_start
    for _ in range(3):
        if cur <= 0:
            break
        prev_nl = text.rfind("\n", 0, cur - 1)
        prev_line = text[prev_nl + 1 : cur].strip()
        if prev_line.startswith("@"):
            cur = prev_nl + 1
        else:
            break
    return cur


def _lookup_manifest_component(
    manifest: ManifestInfo | None,
    package_name: str,
    class_name: str,
) -> ManifestComponent | None:
    if manifest is None or not manifest.class_index:
        return None
    fqcn = f"{package_name}.{class_name}" if package_name else class_name
    return manifest.class_index.get(fqcn)


def parse_java_file(
    file_path: Path,
    source_root: Path,
    *,
    manifest: ManifestInfo | None = None,
    min_method_lines: int = 1,
    max_file_bytes: int = 512_000,
    include_untagged_exported: bool = True,
) -> list[JavaSurfaceNode]:
    """Parse a single `.java` file and extract method-level `JavaSurfaceNode` items."""
    try:
        size = file_path.stat().st_size
        if size == 0 or size > max_file_bytes:
            return []
        text = file_path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return []

    try:
        rel_path = file_path.resolve().relative_to(source_root.resolve()).as_posix()
    except ValueError:
        rel_path = file_path.as_posix()

    pkg_m = PACKAGE_RE.search(text)
    package_name = pkg_m.group(1) if pkg_m else ""
    cls_m = CLASS_DECL_RE.search(text)
    class_name = cls_m.group(1) if cls_m else file_path.stem

    comp = _lookup_manifest_component(manifest, package_name, class_name)
    manifest_ctx: dict[str, Any] = {}
    manifest_bonus = 0.0
    if comp is not None:
        manifest_ctx = {
            "component_type": comp.component_type,
            "exported": comp.exported,
            "exported_source": comp.exported_source,
            "permission": comp.permission,
            "deeplinks": [d.to_uri_pattern() for d in comp.deeplinks],
        }
        if comp.exported:
            manifest_bonus += 25.0 if not comp.permission else 12.0
        if comp.deeplinks:
            manifest_bonus += 15.0

    nodes: list[JavaSurfaceNode] = []
    seen_spans: set[tuple[int, int]] = set()

    for m in JAVA_METHOD_RE.finditer(text):
        method_name = m.group(1)
        if method_name in JAVA_CONTROL_KEYWORDS:
            continue

        open_brace = m.end() - 1
        close_brace = _find_matching_brace_java(text, open_brace)
        if close_brace == -1:
            continue

        win_start = _preceding_annotation_start(text, m.start())
        start_line = _offset_to_line(text, win_start)
        end_line = _offset_to_line(text, close_brace)
        line_count = end_line - start_line + 1
        if line_count < min_method_lines:
            continue

        span = (start_line, end_line)
        if span in seen_spans:
            continue
        seen_spans.add(span)

        body = text[win_start : close_brace + 1]
        signals: list[str] = []
        base_score = 0.0
        for sig_name, weight, pat in SIGNAL_RULES:
            if pat.search(body):
                signals.append(sig_name)
                base_score += weight

        is_exported_lifecycle = (
            include_untagged_exported
            and comp is not None
            and comp.exported
            and method_name
            in {
                "onCreate",
                "onNewIntent",
                "onStartCommand",
                "onBind",
                "onReceive",
                "onHandleIntent",
                "openFile",
                "query",
                "insert",
                "update",
                "delete",
                "call",
            }
        )
        if not signals and not is_exported_lifecycle:
            continue

        if is_exported_lifecycle and "exported_entry_lifecycle" not in signals:
            signals.append("exported_entry_lifecycle")
            base_score += 10.0

        has_guard = bool(GUARD_CHECK_RE.search(body))
        # Multi-signal combination bonus (e.g., intent_deeplink_input + webview_config)
        combo_bonus = min(15.0, max(0, len(signals) - 1) * 5.0)
        priority = round(base_score + manifest_bonus + combo_bonus, 2)

        raw_id = f"{rel_path}:{start_line}:{method_name}"
        node_id = hashlib.sha1(raw_id.encode("utf-8")).hexdigest()[:12]

        nodes.append(
            JavaSurfaceNode(
                node_id=node_id,
                file_path=rel_path,
                package_name=package_name,
                class_name=class_name,
                method_name=method_name,
                start_line=start_line,
                end_line=end_line,
                line_count=line_count,
                signals=signals,
                has_guard_check=has_guard,
                priority_score=priority,
                manifest_context=manifest_ctx,
                snippet=body,
            )
        )

    return nodes
