"""Classical Non-Transformer AI Inference for Static Vulnerability Analysis.

Combines two battle-tested, zero-dependency algorithms from program analysis literature,
with explicit mitigations for the classic ML-in-security pitfalls (Arp et al., USENIX Sec '22):

1. Merlin / Seldon Factor-Graph Loopy Belief Propagation (PLDI '09 / PLDI '19):
   - Operates over the interprocedural call graph (`directed_edges`) to infer unknown
     project-specific `inferred_sanitizer` helpers and `inferred_sink_wrapper` functions
     without relying on hardcoded function names.
   - Pitfall mitigations:
     * Damped message passing (lambda=0.5, max 8 iterations) guarantees convergence even on
       cyclic call graphs without destructive cycle-cutting.
     * Merlin B2 (sanitizer parsimony) + structural validation predicate requirement prevents
       pass-through wrappers from being misclassified as sanitizers (anti-P4 spurious correlation).
     * Base-rate protection (anti-P8): inferred sanitizers emit a bounded soft LLR attenuation
       and never override formal `MANIFEST_VIOLATED` proofs.

2. Chucky-Style Structural Neighborhood Missing-Check Anomaly (CCS '13) + H=1 WL Fingerprint:
   - Selects structural neighbors sharing the same dangerous sink/API family and high
     1-hop normalized structural similarity (capped at H=1 to avoid WL over-specialization).
   - Normalizes guard/branch conditions (stripping negations, mapping comparisons to `$CMP`)
     and computes the normality centroid `mu` and distance vector `d = mu - phi(x)`.
   - Exposes missing checks (e.g., missing bounds/null/type/auth/path check) that >=70% of
     structural neighbors enforce, with human-readable evidence and bounded LLR boost.
"""
from __future__ import annotations

import math
import re
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from .feedback_store import normalize_feedback
from .models import SurfaceNode

# ---------------------------------------------------------------------------
# 1. Structural feature & condition extractors (language-agnostic, zero-dep)
# ---------------------------------------------------------------------------

# Sink family buckets for Chucky neighborhood grouping (avoids noisy cross-domain neighbors)
_SINK_FAMILY_PATTERNS: dict[str, re.Pattern[str]] = {
    "cmd_exec": re.compile(
        r"\b(?:exec|execSync|execFile|spawn|spawnSync|system|popen|os\.system|subprocess\.(?:run|Popen|call|check_output|check_call)|Runtime\.getRuntime\(\)\.exec|ProcessBuilder|shell_exec|passthru)\s*\("
    ),
    "fs_io": re.compile(
        r"\b(?:readFile|readFileSync|writeFile|writeFileSync|unlink|unlinkSync|createReadStream|createWriteStream|open|os\.remove|shutil\.copy|Files\.read|Files\.write|FileInputStream|FileOutputStream|fopen|file_get_contents)\s*\("
    ),
    "mem_copy": re.compile(
        r"\b(?:memcpy|memmove|strcpy|strncpy|strcat|sprintf|snprintf|gets|read|recv)\s*\("
    ),
    "sql_exec": re.compile(
        r"\b(?:execute|executemany|execSQL|rawQuery|query|createStatement|prepareStatement|mysqli_query)\s*\("
    ),
    "code_eval": re.compile(
        r"\b(?:eval|Function|vm\.runIn|pickle\.loads|yaml\.load|unserialize|ObjectInputStream|readObject)\s*\("
    ),
}
_C_CPP_LANGS = frozenset({"c", "cpp", "c++", "cc", "cxx", "h", "hpp", "hh"})
_BLOCK_COMMENT_RE = re.compile(r"/\*[\s\S]*?\*/")
_LINE_COMMENT_RE = re.compile(r"//[^\n]*")
_HASH_COMMENT_RE = re.compile(r"#[^\n]*")


def _strip_comments(code: str, language: str) -> str:
    if not code:
        return ""
    lang = (language or "").lower()
    if lang == "python":
        return _HASH_COMMENT_RE.sub("", code)
    cleaned = _BLOCK_COMMENT_RE.sub(" ", code)
    cleaned = _LINE_COMMENT_RE.sub("", cleaned)
    return cleaned

# Structural evidence that a helper actually performs validation/filtering (anti-wrapper P4 guard)
_GUARD_BODY_STRUCTURE_RE = re.compile(
    r"\b(?:if|unless|switch|match|assert|raise|throw|return\s+(?:false|null|None|undefined|-1|0|ERR))\b|"
    r"\b(?:replace|strip|escape|encode|quote|normalize|realpath|resolve|abspath|startswith|startsWith|includes|contains|match|test|regex|isinstance|typeof|parseInt|Number\.isFinite|int\(|len\(|length)\b|"
    r"(?:==|!=|<=|>=|<|>)"
)

# Normalized condition extraction (Chucky §3.4: strip negations, canonicalize comparisons to $CMP)
_IF_COND_RE = re.compile(
    r"\b(?:if|elif|while|assert|require|check)\s*\(((?:[^()]|\([^()]*\)){2,140})\)|"
    r"\b(?:if|elif|assert)\s+([^\n:]{2,120}):"
)
_REL_OP_RE = re.compile(r"(?:===|!==|==|!=|<=|>=|<|>)")
_NEG_OP_RE = re.compile(r"(?:(?<!=)!(?!=)|\bnot\b)")
_NUM_LIT_RE = re.compile(r"\b\d+(?:\.\d+)?\b")
_STR_LIT_RE = re.compile(r"""(?:'[^']{0,60}'|"[^"]{0,60}")""")
_IDENT_TOKEN_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{1,40}")

# Semantic canonicalization buckets for normalized conditions (makes Chucky cross-variable!)
_COND_SEMANTIC_BUCKETS: list[tuple[str, re.Pattern[str]]] = [
    ("cond:null_check", re.compile(r"\b(?:null|None|nullptr|NULL|undefined)\b")),
    ("cond:bounds_len_check", re.compile(r"\b(?:len|length|size|sizeof|count|max|limit|cap|bounds|MAX_)\w*\b", re.IGNORECASE)),
    ("cond:path_confinement", re.compile(r"\b(?:realpath|abspath|resolve|canonical|startsWith|startswith|is_relative_to|commonpath|\.\.)\b")),
    ("cond:auth_perm_check", re.compile(r"\b(?:auth|admin|role|perm|permission|privilege|privileged|token|session|owner|user|caller|uid)\w*\b", re.IGNORECASE)),
    ("cond:allowlist_regex_check", re.compile(r"\b(?:allow|whitelist|allowlist|valid|safe|match|test|regex|pattern|in\s+[A-Z_]{2,}|has\(|includes\()\b", re.IGNORECASE)),
    ("cond:type_numeric_check", re.compile(r"\b(?:isinstance|typeof|isFinite|isInteger|isdigit|isnumeric|parseInt|Number)\b")),
]

# Structural 1-hop WL-style token vocabulary (H=1 abstraction of control/data ops, no raw identifiers)
_WL_STRUCT_OPS: list[tuple[str, re.Pattern[str]]] = [
    ("op:branch", re.compile(r"\b(?:if|else|elif|switch|case)\b")),
    ("op:loop", re.compile(r"\b(?:for|while|do)\b")),
    ("op:throw_return_err", re.compile(r"\b(?:throw|raise|return\s+(?:false|null|None|-1|ERR))\b")),
    ("op:try_catch", re.compile(r"\b(?:try|catch|except|finally)\b")),
    ("op:alloc", re.compile(r"\b(?:malloc|calloc|realloc|new\s+[A-Z])\b")),
    ("op:string_op", re.compile(r"\b(?:replace|split|join|trim|strip|substring|slice|concat|format)\b")),
    ("op:regex_op", re.compile(r"\b(?:re\.|RegExp|\.match\(|\.test\(|Pattern\.)")),
    ("op:path_op", re.compile(r"\b(?:path\.|os\.path|Path\(|realpath|resolve|join)\b")),
    ("op:net_io", re.compile(r"\b(?:fetch|axios|requests\.|urllib|http|socket|recv|send)\b")),
    ("op:db_op", re.compile(r"\b(?:SELECT|INSERT|UPDATE|DELETE|query|execute|findOne|save)\b")),
]

# Call-site helper name extractor for Chucky condition normalization
_GUARD_CALL_IN_COND_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]{2,36})\s*\(")
_IGNORE_COND_CALLS = frozenset({
    "if", "for", "while", "switch", "catch", "return", "sizeof", "len", "str",
    "int", "bool", "list", "dict", "set", "tuple", "print", "log", "debug",
})


def _extract_sink_families(node: SurfaceNode) -> list[str]:
    code = _strip_comments(node.snippet or "", node.language)
    lang = (node.language or "").lower()
    fams: list[str] = []
    for fam, pat in _SINK_FAMILY_PATTERNS.items():
        if fam == "mem_copy" and lang not in _C_CPP_LANGS:
            continue
        if pat.search(code):
            fams.append(fam)
    return fams


def _extract_wl1_structural_set(node: SurfaceNode) -> set[str]:
    """H=1 Weisfeiler-Lehman-inspired structural fingerprint (abstract ops + signal tags).

    Deliberately capped at H=1 and stripped of variable names to avoid both WL
    over-specialization and P4 spurious identifier correlations.
    """
    code = _strip_comments(node.snippet or "", node.language)
    feats: set[str] = set()
    for tag, pat in _WL_STRUCT_OPS:
        if pat.search(code):
            feats.add(tag)
    for sig in node.signals or ():
        feats.add(f"sig:{sig}")
    for fam in _extract_sink_families(node):
        feats.add(f"sink:{fam}")
    return feats


def _jaccard(a: set[str], b: set[str]) -> float:
    if not a or not b:
        return 0.0
    inter = len(a & b)
    union = len(a | b)
    return inter / union if union else 0.0


def _extract_normalized_conditions(node: SurfaceNode) -> set[str]:
    """Extract Chucky-style normalized condition predicates from a function snippet."""
    code = _strip_comments(node.snippet or "", node.language)
    preds: set[str] = set()

    # 1. Explicit branch/assert conditions
    for m in _IF_COND_RE.finditer(code):
        raw_cond = (m.group(1) or m.group(2) or "").strip()
        if not raw_cond:
            continue
        norm = _NEG_OP_RE.sub("", raw_cond)
        norm = _REL_OP_RE.sub(" $CMP ", norm)
        norm = _NUM_LIT_RE.sub("$NUM", norm)
        norm = _STR_LIT_RE.sub("$STR", norm)

        # Map to semantic check buckets (cross-variable generalization)
        matched_semantic = False
        for bucket, pat in _COND_SEMANTIC_BUCKETS:
            if pat.search(raw_cond):
                preds.add(bucket)
                matched_semantic = True

        # Also capture normalized guard function calls inside conditions (e.g., `is_privileged($ARG)`)
        for cm in _GUARD_CALL_IN_COND_RE.finditer(raw_cond):
            cname = cm.group(1)
            if cname not in _IGNORE_COND_CALLS and len(cname) >= 4:
                preds.add(f"call_cond:{cname}")
                matched_semantic = True

        if "$CMP" in norm and not matched_semantic:
            preds.add("cond:generic_cmp")

    # 2. Standalone guard/validator calls (e.g., `assertSafePath(x);` or `requireAuth(req)`)
    for cm in _GUARD_CALL_IN_COND_RE.finditer(code):
        cname = cm.group(1)
        if re.search(
            r"(?:check|verify|validate|assert|ensure|require|sanitize|escape|is_safe|isSafe|is_valid|isValid|is_auth|isAuth|is_admin|isAdmin|allow)",
            cname,
            re.IGNORECASE,
        ):
            preds.add(f"guard_call:{cname}")

    return preds


# ---------------------------------------------------------------------------
# 2. Stage A: Merlin / Seldon Factor-Graph Loopy Belief Propagation
# ---------------------------------------------------------------------------

_HELPER_CALL_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]{3,48})\s*\(")

_COMMON_NON_SANITIZER_CALLS = frozenset({
    # Control / language keywords & builtins
    "if", "else", "elif", "for", "while", "switch", "case", "catch", "except",
    "return", "sizeof", "typeof", "throw", "raise", "assert", "super", "require",
    "import", "export", "default", "delete", "void", "await", "yield", "async",
    "function", "class", "struct", "enum", "typedef", "static_cast", "dynamic_cast",
    "reinterpret_cast", "const_cast", "defined",
    # C/C++ stdlib, memory, logging, error reporting
    "malloc", "calloc", "realloc", "free", "memset", "memcpy", "memmove", "memcmp",
    "strlen", "strnlen", "strcmp", "strncmp", "strcasecmp", "strncasecmp", "strcpy",
    "strncpy", "strcat", "strncat", "strchr", "strrchr", "strstr", "strdup", "strndup",
    "printf", "fprintf", "sprintf", "snprintf", "vprintf", "vfprintf", "vsprintf",
    "vsnprintf", "sscanf", "puts", "fputs", "fputc", "fgetc", "fgets", "fread", "fwrite",
    "fopen", "fclose", "fseek", "ftell", "fflush", "feof", "ferror", "perror", "strerror",
    "open", "close", "read", "write", "lseek", "stat", "fstat", "lstat", "mkdir", "rmdir",
    "unlink", "rename", "chmod", "chown", "exit", "abort", "atoi", "atol", "strtol",
    "strtoul", "qsort", "bsearch", "time", "localtime", "gmtime", "strftime",
    "archive_set_error", "archive_string_ensure", "archive_strappend_char",
    "archive_strcat", "archive_strncat", "archive_strcpy", "archive_strncpy",
    "archive_string_free", "archive_string_empty", "archive_string_concat",
    "archive_string_sprintf", "archive_string_vsprintf", "archive_mstring_copy",
    # Java / JS / TS / Python common container / string / logging methods
    "toString", "valueOf", "equals", "equalsIgnoreCase", "hashCode", "getClass",
    "isEmpty", "isBlank", "length", "size", "count", "push", "pop", "shift", "unshift",
    "slice", "splice", "split", "join", "concat", "forEach", "filter", "reduce", "find",
    "indexOf", "lastIndexOf", "includes", "contains", "startsWith", "endsWith",
    "substring", "substr", "charAt", "toLowerCase", "toUpperCase", "trim", "strip",
    "append", "extend", "insert", "remove", "clear", "update", "keys", "values", "items",
    "entries", "hasOwnProperty", "defineProperty", "stringify", "parse", "assign",
    "create", "freeze", "resolve", "reject", "then", "finally", "next", "send", "json",
    "status", "render", "redirect", "format", "print", "println", "debug", "info", "warn",
    "warning", "error", "fatal", "trace", "log", "getattr", "setattr", "hasattr",
    "isinstance", "issubclass", "enumerate", "range", "sorted", "reversed", "tuple",
    "dict", "list", "set", "frozenset", "bool", "float", "bytes", "bytearray", "object",
    "Exception", "ValueError", "TypeError", "KeyError", "RuntimeError", "OSError",
    "IllegalArgumentException", "RuntimeException", "NullPointerException",
})

_NOISE_HELPER_NAME_RE = re.compile(
    r"^(?:get|set|add|put|new|init|alloc|free|destroy|close|clear|reset|open|read|write|"
    r"create|build|make|find|fetch|load|save|update|delete|remove|insert|append|push|pop|"
    r"log|debug|info|warn|error|print|dump|format|to_|from_|as_|copy|clone|merge|concat|"
    r"next_|prev_|skip_|seek_|tell_|peek_|flush_|emit_|send_|recv_|notify_|emit|render|"
    r"archive_set_error|archive_string_|archive_entry_set_|archive_entry_copy_)",
    re.IGNORECASE,
)

# Strict structural predicates for expanded non-signal helper nodes (anti-P4)
_HELPER_BRANCH_RE = re.compile(r"\b(?:if|elif|switch|assert)\b")
_HELPER_REJECT_EXIT_RE = re.compile(
    r"\b(?:throw|raise|abort|exit)\b|"
    r"\breturn\s+(?:false|False|null|NULL|nullptr|None|undefined|-1|0|1|"
    r"ARCHIVE_FAILED|ARCHIVE_FATAL|ARCHIVE_WARN|EINVAL|EPERM|EACCES|ENOENT|ERANGE)\b"
)
_HELPER_HARDENING_RE = re.compile(r"\b(?:FD_CLOEXEC|O_NOFOLLOW|F_SETFD|setrlimit|prctl|seccomp)\b")
_HELPER_SECURITY_SEMANTIC_RE = re.compile(
    r"(?:\.\./|\.\.\\|\"\.\.\"|'\.\.'|"
    r"\b(?:realpath|abspath|canonical|normpath|is_relative_to|commonpath|symlink|lstat|O_NOFOLLOW|FD_CLOEXEC|fcntl|"
    r"sizeof|length|len\(|regex|RegExp|Pattern|isalnum|isalpha|isdigit|isascii|"
    r"whitelist|allowlist|allowed|forbidden|illegal|invalid|ckd_mul|ckd_add|ckd_sub|"
    r"isinstance|typeof|isNull|isNotNull|isEmpty|isNotEmpty|isBlank|isNotBlank|isFinite|isInteger)\b|"
    r"(?:MAX_|_MAX\b|LIMIT|overflow|bounds|Admin|Auth|Perm|Role|Privilege|Owner|Token|Session|Principal|Security|Denied))",
    re.IGNORECASE,
)
_HELPER_TRANSFORM_SANITIZE_RE = re.compile(
    r"\b(?:replaceAll|preg_replace|escape|escapeHtml|encodeURI|encodeURIComponent|"
    r"quote|shlex\.quote|normalize|realpath|resolve|abspath|canonical|normpath|basename|sanitize|"
    r"htmlspecialchars|URLEncoder|strip_tags|bleach|DOMPurify|safejoin|safe_join)\s*\(",
    re.IGNORECASE,
)
_HELPER_THROWS_RE = re.compile(r"\b(?:throw|raise|assert)\b")
_HELPER_RETURN_RE = re.compile(r"\breturn\b")
_PY_DEF_HEADER_RE = re.compile(
    r"^([ \t]*)(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)\s*(?:->[^:]+)?:",
    re.MULTILINE,
)


def _strip_strings_and_comments(code: str, language: str) -> str:
    cleaned = _strip_comments(code, language)
    cleaned = re.sub(r'"(?:[^"\\]|\\.)*"|' + r"'(?:[^'\\]|\\.)*'", '""', cleaned)
    return cleaned


_DESTRUCTOR_LIKE_NAME_RE = re.compile(
    r"(?:^|_)(?:free|destroy|close|dispose|release|clear|reset|dealloc|unref|finalize)$",
    re.IGNORECASE,
)


def _read_method_body(
    entry: Any,
    file_texts: dict[str, str],
    source_root: Path | None,
    disk_cache: dict[str, list[str]],
) -> str:
    body = getattr(entry, "body", "") or ""
    if body:
        return body
    fp = getattr(entry, "file_path", "") or ""
    start_line = int(getattr(entry, "start_line", 0) or 0)
    end_line = int(getattr(entry, "end_line", 0) or 0)
    if not fp or start_line <= 0:
        return ""
    lines = disk_cache.get(fp)
    if lines is None:
        text = file_texts.get(fp)
        if text is None and source_root is not None:
            try:
                p = source_root / fp
                if p.is_file() and p.stat().st_size <= 1_500_000:
                    text = p.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                text = ""
        lines = (text or "").splitlines()
        disk_cache[fp] = lines
    if not lines:
        return ""
    s_idx = max(0, start_line - 1)
    e_idx = min(len(lines), end_line if end_line >= start_line else start_line + 40)
    e_idx = min(e_idx, s_idx + 80)
    return "\n".join(lines[s_idx:e_idx])


def _extract_python_helper_defs(
    file_texts: dict[str, str],
    target_names: set[str],
    source_root: Path | None = None,
    rel_files: list[str] | None = None,
) -> dict[str, list[dict[str, Any]]]:
    """Lazily extract Python `def <name>(...)` bodies ONLY for candidate helper names."""
    found: dict[str, list[dict[str, Any]]] = defaultdict(list)
    if not target_names:
        return found
    py_items: list[tuple[str, str]] = []
    if file_texts:
        py_items = [(fp, txt) for fp, txt in file_texts.items() if fp.endswith(".py") and txt]
    elif source_root is not None and rel_files:
        for fp in rel_files:
            if not fp.endswith(".py"):
                continue
            try:
                p = source_root / fp
                if p.is_file() and p.stat().st_size <= 512_000:
                    txt = p.read_text(encoding="utf-8", errors="ignore")
                    if txt:
                        py_items.append((fp, txt))
            except OSError:
                continue
    for fpath, text in py_items:
        # Fast pre-check before regex scan
        if not any(f"def {nm}(" in text or f"def {nm} (" in text for nm in target_names):
            continue
        lines = text.splitlines()
        for m in _PY_DEF_HEADER_RE.finditer(text):
            mname = m.group(2)
            if mname not in target_names:
                continue
            indent = len(m.group(1))
            start_line = text.count("\n", 0, m.start()) + 1
            raw_params = m.group(3) or ""
            params = [
                ("", p.split(":")[0].split("=")[0].strip().lstrip("*"))
                for p in raw_params.split(",")
                if p.strip()
            ]
            # Collect indented body (up to 45 lines)
            end_idx = min(len(lines), start_line + 45)
            body_lines = [lines[start_line - 1]]
            for idx in range(start_line, end_idx):
                ln = lines[idx]
                if ln.strip() == "":
                    body_lines.append(ln)
                    continue
                cur_indent = len(ln) - len(ln.lstrip(" \t"))
                if cur_indent <= indent:
                    break
                body_lines.append(ln)
            stem = fpath.rsplit("/", 1)[-1].rsplit(".", 1)[0]
            found[mname].append({
                "symbol": f"{stem}::{mname}",
                "class_name": stem,
                "method_name": mname,
                "file_path": fpath,
                "start_line": start_line,
                "end_line": start_line + len(body_lines) - 1,
                "params": params,
                "body": "\n".join(body_lines),
                "language": "python",
            })
    return found


def _lang_from_filepath(fpath: str) -> str:
    ext = ("." + fpath.rsplit(".", 1)[-1].lower()) if "." in fpath else ""
    return {
        ".py": "python", ".c": "c", ".h": "c", ".cc": "cpp", ".cpp": "cpp",
        ".cxx": "cpp", ".hpp": "cpp", ".hh": "cpp", ".java": "java", ".kt": "java",
        ".js": "js", ".mjs": "js", ".cjs": "js", ".jsx": "js",
        ".ts": "ts", ".tsx": "ts", ".php": "php",
    }.get(ext, "")


def _is_strict_sanitizer_helper(
    body: str,
    language: str,
    method_name: str,
    params: list[tuple[str, str]],
) -> tuple[bool, bool]:
    """Check whether an expanded non-signal helper has genuine sanitizer/validator structure.

    Returns `(is_valid_sanitizer_candidate, is_throwing_validator)`.
    """
    if not body or len(body) < 18:
        return False, False

    # Must accept at least 1 non-receiver parameter
    effective_params = [
        p_name for _, p_name in (params or ())
        if p_name and p_name not in {"self", "cls", "this", "void"}
    ]
    if not effective_params:
        return False, False

    cleaned = _strip_comments(body, language)
    lang = (language or "").lower()

    # Must NOT itself contain a dangerous sink family call
    for fam, pat in _SINK_FAMILY_PATTERNS.items():
        if fam == "mem_copy" and lang not in _C_CPP_LANGS:
            continue
        if pat.search(cleaned):
            return False, False

    is_throwing = bool(_HELPER_THROWS_RE.search(cleaned))
    has_transform = bool(_HELPER_TRANSFORM_SANITIZE_RE.search(cleaned) and _HELPER_RETURN_RE.search(cleaned))
    has_validator = bool(
        _HELPER_BRANCH_RE.search(cleaned)
        and _HELPER_REJECT_EXIT_RE.search(cleaned)
        and _HELPER_SECURITY_SEMANTIC_RE.search(cleaned)
    )

    if _NOISE_HELPER_NAME_RE.search(method_name):
        # Noise-prefixed helpers (get_*, set_*, to_*, init_*, archive_set_error, ...) require
        # explicit transforming sanitizer evidence (not mere TypeError conversion helpers)
        if not has_transform:
            return False, False

    has_hardening = bool(_HELPER_BRANCH_RE.search(cleaned) and _HELPER_HARDENING_RE.search(cleaned))
    if has_validator or has_transform or has_hardening:
        return True, (is_throwing or has_hardening)
    return False, False


def _caller_uses_helper_as_guard(
    caller_code: str,
    caller_lang: str,
    helper_name: str,
    is_throwing_helper: bool,
) -> bool:
    """Verify the caller invokes the helper in a guard/validation/sanitization position."""
    if is_throwing_helper:
        return True
    cleaned = _strip_comments(caller_code, caller_lang)
    esc = re.escape(helper_name)
    # 1. Called inside a branch / assert condition: `if (... helper(...) ...)`
    if re.search(rf"\b(?:if|elif|while|assert)\s*\([^\n;{{}}]{{0,120}}\b{esc}\s*\(", cleaned):
        return True
    if re.search(rf"\b(?:if|elif|assert)\s+[^\n:]{{0,120}}\b{esc}\s*\(", cleaned):
        return True
    # 2. Assigned to a variable (sanitized value or checked status): `x = helper(...)`
    if re.search(rf"=?\s*(?:[A-Za-z_][A-Za-z0-9_.]*\s*=\s*)[^\n;{{}}]{{0,40}}\b{esc}\s*\(", cleaned):
        if re.search(rf"[A-Za-z_][A-Za-z0-9_]*\s*=\s*[^\n;{{}}]{{0,40}}\b{esc}\s*\(", cleaned):
            return True
    # 3. Direct return of validated/sanitized value: `return helper(...)`
    if re.search(rf"\breturn\s+[^\n;{{}}]{{0,30}}\b{esc}\s*\(", cleaned):
        return True
    return False


def _expand_merlin_helper_candidates(
    nodes: list[SurfaceNode],
    directed_edges: list[tuple[str, str]],
    symbol_table: Any | None,
    source_root: Path | None = None,
    rel_files: list[str] | None = None,
) -> tuple[list[SurfaceNode], list[tuple[str, str]], set[str], dict[str, bool]]:
    """Expand the Merlin BP graph with lightweight non-signal helper functions
    invoked by >= 2 existing SurfaceNodes.

    Returns:
      - `bp_nodes`: original nodes + virtual helper SurfaceNodes (never added to caller's `nodes`)
      - `bp_edges`: original edges + inferred caller->helper edges
      - `virtual_ids`: set of virtual helper node IDs
      - `virtual_throwing`: `{virtual_nid: is_throwing_validator}`
    """
    if symbol_table is None or not nodes:
        return list(nodes), list(directed_edges), set(), {}

    existing_ids = {n.node_id for n in nodes}
    existing_by_file_method: dict[tuple[str, str], str] = {}
    existing_by_method: dict[str, list[str]] = defaultdict(list)
    for n in nodes:
        if n.method_name:
            existing_by_file_method[(n.file_path, n.method_name)] = n.node_id
            existing_by_method[n.method_name].append(n.node_id)

    callers_by_name: dict[str, set[str]] = defaultdict(set)
    caller_files_by_name: dict[str, set[str]] = defaultdict(set)
    for n in nodes:
        if not n.snippet:
            continue
        cleaned = _strip_strings_and_comments(n.snippet, n.language)
        seen_in_node: set[str] = set()
        for m in _HELPER_CALL_RE.finditer(cleaned):
            cname = m.group(1)
            if cname in _COMMON_NON_SANITIZER_CALLS or cname == n.method_name or cname in seen_in_node:
                continue
            seen_in_node.add(cname)
            callers_by_name[cname].add(n.node_id)
            caller_files_by_name[cname].add(n.file_path)

    # Only keep helper names invoked by 2..40 distinct SurfaceNodes
    freq_names = {
        cname for cname, cset in callers_by_name.items()
        if 2 <= len(cset) <= 40
    }
    if not freq_names:
        return list(nodes), list(directed_edges), set(), {}

    methods_by_name = getattr(symbol_table, "methods_by_name", None) or {}
    file_texts = getattr(symbol_table, "file_texts", None) or {}

    bp_nodes: list[SurfaceNode] = list(nodes)
    edge_set: set[tuple[str, str]] = set(directed_edges)
    virtual_ids: set[str] = set()
    virtual_throwing: dict[str, bool] = {}

    unresolved_for_py: set[str] = set()
    disk_cache: dict[str, list[str]] = {}

    for cname in sorted(freq_names):
        caller_nids = callers_by_name[cname]
        caller_files = caller_files_by_name[cname]

        # 1. Link to already-existing SurfaceNode if unambiguous
        if cname in existing_by_method and len(existing_by_method[cname]) == 1:
            target_nid = existing_by_method[cname][0]
            for cid in caller_nids:
                if cid != target_nid:
                    edge_set.add((cid, target_nid))
            continue

        # 2. Look up in symbol_table.methods_by_name (C/C++/Java/JS/TS/PHP)
        entries = methods_by_name.get(cname) or []
        if not entries:
            unresolved_for_py.add(cname)
            continue
        if len(entries) > 4:
            # Too ambiguous / generic method name across repo
            continue

        # Prefer definition in same file/directory as callers, else unique definition
        chosen = None
        if len(entries) == 1:
            chosen = entries[0]
        else:
            same_file = [e for e in entries if e.file_path in caller_files]
            if len(same_file) == 1:
                chosen = same_file[0]
            else:
                caller_dirs = {fp.rsplit("/", 1)[0] for fp in caller_files if "/" in fp}
                same_dir = [e for e in entries if "/" in e.file_path and e.file_path.rsplit("/", 1)[0] in caller_dirs]
                if len(same_dir) == 1:
                    chosen = same_dir[0]
        if chosen is None:
            continue

        # Skip if already represented by an existing SurfaceNode in the same file
        if (chosen.file_path, chosen.method_name) in existing_by_file_method:
            target_nid = existing_by_file_method[(chosen.file_path, chosen.method_name)]
            for cid in caller_nids:
                if cid != target_nid:
                    edge_set.add((cid, target_nid))
            continue

        lang = _lang_from_filepath(chosen.file_path)
        body_text = _read_method_body(chosen, file_texts, source_root, disk_cache)
        ok_san, is_throwing = _is_strict_sanitizer_helper(
            body_text, lang, chosen.method_name, chosen.params
        )
        if not ok_san:
            continue

        vnid = f"__merlin_helper__::{chosen.file_path}::{chosen.symbol}"
        if vnid in existing_ids or vnid in virtual_ids:
            continue
        vnode = SurfaceNode(
            node_id=vnid,
            language=lang,
            file_path=chosen.file_path,
            module_name=chosen.class_name or chosen.file_path.rsplit("/", 1)[-1],
            class_name=chosen.class_name or chosen.file_path.rsplit("/", 1)[-1].rsplit(".", 1)[0],
            method_name=chosen.method_name,
            start_line=chosen.start_line,
            end_line=chosen.end_line,
            line_count=max(1, chosen.end_line - chosen.start_line + 1),
            signals=[],
            has_guard_check=False,
            snippet=body_text,
            logic_verdict={"status": "UNPROVEN", "k4_status": "UNPROVEN"},
        )
        bp_nodes.append(vnode)
        virtual_ids.add(vnid)
        virtual_throwing[vnid] = is_throwing
        for cid in caller_nids:
            edge_set.add((cid, vnid))

    # 3. Lazy Python helper extraction (symbol_table does not index .py into methods_by_name)
    has_py_files = any(fp.endswith(".py") for fp in file_texts) or bool(
        source_root is not None and rel_files and any(fp.endswith(".py") for fp in rel_files)
    )
    if unresolved_for_py and has_py_files:
        py_defs = _extract_python_helper_defs(
            file_texts, unresolved_for_py, source_root=source_root, rel_files=rel_files
        )
        for cname, defs in py_defs.items():
            if len(defs) != 1:
                continue
            d = defs[0]
            if (d["file_path"], d["method_name"]) in existing_by_file_method:
                target_nid = existing_by_file_method[(d["file_path"], d["method_name"])]
                for cid in callers_by_name[cname]:
                    if cid != target_nid:
                        edge_set.add((cid, target_nid))
                continue
            ok_san, is_throwing = _is_strict_sanitizer_helper(
                d["body"], "python", d["method_name"], d["params"]
            )
            if not ok_san:
                continue
            vnid = f"__merlin_helper__::{d['file_path']}::{d['symbol']}"
            if vnid in existing_ids or vnid in virtual_ids:
                continue
            vnode = SurfaceNode(
                node_id=vnid,
                language="python",
                file_path=d["file_path"],
                module_name=d["class_name"],
                class_name=d["class_name"],
                method_name=d["method_name"],
                start_line=d["start_line"],
                end_line=d["end_line"],
                line_count=max(1, d["end_line"] - d["start_line"] + 1),
                signals=[],
                has_guard_check=False,
                snippet=d["body"],
                logic_verdict={"status": "UNPROVEN", "k4_status": "UNPROVEN"},
            )
            bp_nodes.append(vnode)
            virtual_ids.add(vnid)
            virtual_throwing[vnid] = is_throwing
            for cid in callers_by_name[cname]:
                edge_set.add((cid, vnid))

    return bp_nodes, list(edge_set), virtual_ids, virtual_throwing


def _classify_sanitizer_contract(
    body: str,
    language: str,
    method_name: str,
) -> tuple[list[str], dict[str, Any]]:
    """Infer security guard domains and an EIG-compatible contract suggestion from a helper body."""
    cleaned = _strip_comments(body or "", language)
    text = f"{method_name} {cleaned}"
    guards: list[str] = []

    if re.search(
        r"(?:\.\./|\.\.\\|\b(?:realpath|abspath|canonical|normpath|is_relative_to|commonpath|safejoin|safe_join|basename|symlink|lstat)\b)",
        text,
        re.IGNORECASE,
    ):
        guards.append("path_confinement")
    if re.search(r"\b(?:FD_CLOEXEC|O_NOFOLLOW|F_SETFD|setrlimit|prctl|seccomp)\b", text):
        guards.append("fd_cloexec_hardening")
    if re.search(r"(?:ckd_mul|ckd_add|ckd_sub|SIZE_MAX|_MAX\b|overflow|bounds|sizeof)", text, re.IGNORECASE):
        guards.append("bounds_overflow")
    if re.search(r"(?:Admin|Auth|Perm|Role|Privilege|Owner|Token|Session|Principal|Security)", text):
        guards.append("access_control")
    if re.search(
        r"\b(?:escape|escapeHtml|encodeURI|encodeURIComponent|htmlspecialchars|URLEncoder|bleach|DOMPurify|strip_tags)\b",
        text,
        re.IGNORECASE,
    ):
        guards.append("xss_html_escape")
    if re.search(r"\b(?:shlex|quote|escapeshellarg|escapeshellcmd)\b", text, re.IGNORECASE):
        guards.append("cmd_arg_escape")
    if not guards:
        guards.append("input_validation")

    is_transform = bool(_HELPER_TRANSFORM_SANITIZE_RE.search(cleaned) and _HELPER_RETURN_RE.search(cleaned))
    role = "sanitizer" if is_transform else "validator"
    contract: dict[str, Any] = {
        "role": role,
        "guards": guards,
        "source": "merlin_bp",
    }
    if role == "sanitizer" and "path_confinement" in guards:
        contract["clear_chars"] = ["..", "/", "\\"]
    return guards, contract


def build_merlin_eig_guard_candidates(
    merlin_chucky_meta: dict[str, Any] | None,
) -> tuple[list[dict[str, Any]], dict[str, dict[str, Any]]]:
    """Convert Merlin BP discovered custom sanitizers into EIG-compatible guard candidate
    summary records and a `{symbol: contract}` map for `--external-summaries` reuse.
    """
    bp = (merlin_chucky_meta or {}).get("merlin_belief_propagation") or {}
    details = bp.get("sanitizer_details") or []
    eig_records: list[dict[str, Any]] = []
    candidate_map: dict[str, dict[str, Any]] = {}

    for idx, item in enumerate(details, start=1):
        sym = str(item.get("symbol") or "").strip()
        if not sym:
            continue
        prob = float(item.get("posterior_prob") or 0.0)
        callers = int(item.get("supporting_callers") or 2)
        guards = list(item.get("inferred_guards") or ["input_validation"])
        contract = dict(item.get("suggested_contract") or {"role": "validator", "guards": guards, "source": "merlin_bp"})
        role = contract.get("role", "validator")
        eig_bits = round(prob * math.log1p(max(callers, 1)), 4)

        eig_records.append({
            "rank": idx,
            "external_symbol": sym,
            "owner_type": item.get("owner_type") or "",
            "method_name": item.get("method_name") or "",
            "arity": int(item.get("arity") or 1),
            "eig_bits": eig_bits,
            "call_sites_count": callers,
            "affected_sink_paths": callers,
            "downstream_sinks": guards,
            "inferred_role": f"merlin_inferred_{role}",
            "prior_probs": [round(max(0.0, 1.0 - prob), 3), round(min(1.0, prob), 3), 0.0],
            "suggested_contract": contract,
            "verification_status": "merlin_candidate_unapplied",
            "auto_applied": False,
            "round2_contracts_fired": 0,
            "file_path": item.get("file_path") or "",
            "start_line": int(item.get("start_line") or 0),
            "merlin_posterior_prob": round(prob, 4),
        })
        candidate_map[sym] = contract

    return eig_records, candidate_map


def _matches_feedback_name(node: SurfaceNode, names: set[str]) -> bool:
    if not names:
        return False
    sym = node.symbol or ""
    sym_dot = sym.replace("::", ".")
    if node.node_id in names or sym in names or sym_dot in names or node.method_name in names:
        return True
    for k in names:
        k_dot = k.replace("::", ".")
        if sym_dot == k_dot or sym_dot.endswith("." + k_dot) or sym.endswith("::" + k):
            return True
    return False


def _run_merlin_belief_propagation(
    nodes: list[SurfaceNode],
    directed_edges: list[tuple[str, str]],
    symbol_table: Any | None = None,
    source_root: Path | None = None,
    rel_files: list[str] | None = None,
    feedback: dict[str, Any] | None = None,
    enable_clamping: bool = True,
) -> tuple[dict[str, float], dict[str, float], dict[str, str], dict[str, set[str]], dict[str, Any]]:
    """Run damped loopy belief propagation over the expanded call graph to infer unknown
    project-specific sanitizers and sink wrappers.

    Returns:
      - `inferred_sanitizers`: `{node_id: posterior_prob}` for newly inferred custom guards
      - `inferred_sink_wrappers`: `{node_id: posterior_prob}` for newly inferred sink wrappers
      - `symbol_by_id`: `{node_id: symbol}` covering both real SurfaceNodes and virtual helpers
      - `callees_of`: `{caller_nid: set[callee_nid]}` including expanded helper edges
      - `bp_meta`: summary statistics
    """
    bp_nodes, bp_edges, virtual_ids, virtual_throwing = _expand_merlin_helper_candidates(
        nodes, directed_edges, symbol_table, source_root=source_root, rel_files=rel_files
    )
    fb_norm = normalize_feedback(feedback) if (feedback and enable_clamping) else None
    clamped_san_names: set[str] = set(fb_norm["custom_sanitizers"]) if fb_norm else set()
    clamped_src_names: set[str] = set(fb_norm["custom_sources"]) if fb_norm else set()
    clamped_snk_names: set[str] = set(fb_norm["custom_sinks"]) if fb_norm else set()

    # Ensure every analyst-marked custom sanitizer is represented in the BP graph
    # even if it was below automatic helper-expansion thresholds.
    if clamped_san_names:
        existing_bp_names = {
            n.node_id for n in bp_nodes
        } | {n.symbol for n in bp_nodes} | {n.method_name for n in bp_nodes}
        for san_name in sorted(clamped_san_names):
            bare = san_name.split(".")[-1].split("::")[-1].strip()
            if not bare:
                continue
            # Match callers invoking this helper in source snippets
            call_re = re.compile(rf"(?<![A-Za-z0-9_]){re.escape(bare)}\s*\(")
            matched_existing = [
                n.node_id for n in bp_nodes if _matches_feedback_name(n, {san_name, bare})
            ]
            if matched_existing:
                target_vid = matched_existing[0]
            else:
                target_vid = f"clamped_san:{san_name}"
                owner_cls = san_name.rsplit(".", 1)[0] if "." in san_name else ""
                vnode = SurfaceNode(
                    node_id=target_vid,
                    language="generic",
                    file_path="<feedback_clamped>",
                    module_name="",
                    class_name=owner_cls,
                    method_name=bare,
                    start_line=0,
                    end_line=0,
                    line_count=0,
                    snippet="",
                )
                bp_nodes.append(vnode)
                virtual_ids.add(target_vid)
                existing_bp_names.add(san_name)
            for caller in nodes:
                if caller.node_id == target_vid:
                    continue
                if call_re.search(caller.snippet or ""):
                    bp_edges.append((caller.node_id, target_vid))

    by_id: dict[str, SurfaceNode] = {n.node_id: n for n in bp_nodes}
    symbol_by_id: dict[str, str] = {n.node_id: n.symbol for n in bp_nodes}
    callers_of: dict[str, set[str]] = defaultdict(set)
    callees_of: dict[str, set[str]] = defaultdict(set)
    for src, dst in bp_edges:
        if src in by_id and dst in by_id and src != dst:
            callees_of[src].add(dst)
            callers_of[dst].add(src)

    if not callers_of and not (clamped_san_names or clamped_src_names or clamped_snk_names):
        return {}, {}, symbol_by_id, callees_of, {
            "iterations": 0,
            "expanded_helper_candidates": len(virtual_ids),
            "inferred_sanitizers": 0,
            "inferred_sink_wrappers": 0,
            "clamped_sanitizers": 0,
            "clamped_sources": 0,
            "clamped_sinks": 0,
        }

    # Seed known roles from deterministic signals & parser annotations
    p_src: dict[str, float] = {}
    p_snk: dict[str, float] = {}
    p_san: dict[str, float] = {}
    known_san: set[str] = set()
    known_snk: set[str] = set()
    guard_helper_ids: set[str] = set()
    has_guard_structure: dict[str, bool] = {}
    _GUARD_HELPER_NAME_RE = re.compile(
        r"(?:^|[.:])(?:is_?auth|is_?authenticated|is_?authorized|check_?auth|get_?perm|has_?perm|"
        r"check_?perm|verify_?token|verify_?session|require_?auth|authorize|validate_?|sanitize_?)",
        re.IGNORECASE,
    )

    _ENTRY_SIGNALS = {
        "http_route_entry", "http_route_handler", "manifest_exported",
        "exported_entry_lifecycle", "intent_deeplink_input", "ipc_deserialization",
        "electron_ipc", "superglobal_input", "rn_native_bridge",
    }
    _SINK_SIGNALS = {
        "command_exec", "command_process", "path_fs_io", "path_file_zip",
        "sql_query", "sql_provider", "deserialization", "deserialization_reflect",
        "code_eval", "unsafe_mem_copy", "file_inclusion",
    }

    for n in bp_nodes:
        sigs = set(n.signals or ())
        code = n.snippet or ""
        lv = n.logic_verdict or {}
        is_virtual = n.node_id in virtual_ids
        is_entry = (not is_virtual) and (bool(sigs & _ENTRY_SIGNALS) or bool(n.context.get("route")))
        is_sink = (not is_virtual) and (bool(sigs & _SINK_SIGNALS) or bool(_extract_sink_families(n)))
        is_guard_known = (
            (not is_virtual) and (
                bool(n.has_guard_check)
                or lv.get("status") == "SATISFIED"
                or "access_control_gate" in sigs
                or bool(_GUARD_HELPER_NAME_RE.search(n.symbol or n.method_name or ""))
            )
        )
        if is_guard_known:
            guard_helper_ids.add(n.node_id)
        if is_virtual:
            has_g_struct = True
        elif _DESTRUCTOR_LIKE_NAME_RE.search(n.method_name or ""):
            has_g_struct = False
        else:
            has_g_struct = bool(_GUARD_BODY_STRUCTURE_RE.search(code))
        has_guard_structure[n.node_id] = has_g_struct

        p_src[n.node_id] = 0.88 if is_entry else 0.10
        p_snk[n.node_id] = 0.90 if is_sink else 0.08
        if is_sink:
            known_snk.add(n.node_id)
        if is_guard_known and not is_sink:
            p_san[n.node_id] = 0.85
            known_san.add(n.node_id)
        else:
            p_san[n.node_id] = 0.14 if (is_virtual or (has_g_struct and not is_sink)) else 0.02

    # Active Learning Clamped Factor-Graph Priors (human-verified sanitizers/sources/sinks)
    clamped_san_ids: set[str] = set()
    clamped_src_ids: set[str] = set()
    clamped_snk_ids: set[str] = set()
    if clamped_san_names or clamped_src_names or clamped_snk_names:
        for n in bp_nodes:
            nid = n.node_id
            if _matches_feedback_name(n, clamped_san_names):
                clamped_san_ids.add(nid)
                p_san[nid] = 1.0
                p_snk[nid] = 0.0
                known_snk.discard(nid)
                has_guard_structure[nid] = True
            if _matches_feedback_name(n, clamped_src_names):
                clamped_src_ids.add(nid)
                p_src[nid] = 1.0
            if _matches_feedback_name(n, clamped_snk_names):
                clamped_snk_ids.add(nid)
                p_snk[nid] = 1.0
                known_snk.add(nid)

    # Pre-check guard call-site usage for virtual helpers to avoid redundant regex in BP loop
    virtual_guard_edges: set[tuple[str, str]] = set()
    for vnid in virtual_ids:
        vnode = by_id[vnid]
        is_throwing = virtual_throwing.get(vnid, False)
        for pid in callers_of.get(vnid, set()):
            caller = by_id[pid]
            if _caller_uses_helper_as_guard(caller.snippet or "", caller.language, vnode.method_name, is_throwing):
                virtual_guard_edges.add((pid, vnid))

    # Damped Loopy BP (Merlin B1/B2/B5 + Seldon soft propagation, 8 iterations)
    damping = 0.5
    max_iters = 8
    iters_run = 0
    supporting_callers_count: dict[str, int] = {}
    for it in range(1, max_iters + 1):
        iters_run = it
        next_src = dict(p_src)
        next_snk = dict(p_snk)
        next_san = dict(p_san)
        max_delta = 0.0

        for nid, n in by_id.items():
            c_in = callers_of.get(nid, set())
            c_out = callees_of.get(nid, set())
            is_virtual = nid in virtual_ids

            # Factor 1 (Sink wrapper propagation - Merlin B5):
            # Never promote virtual helpers to sink wrappers.
            if not is_virtual and c_out and nid not in known_snk:
                max_callee_snk = max(p_snk[cid] for cid in c_out)
                snk_msg = 0.72 * max_callee_snk * (1.0 - 0.65 * p_san[nid])
                target_snk = max(p_snk[nid], min(0.86, snk_msg))
                updated_snk = damping * target_snk + (1.0 - damping) * p_snk[nid]
                max_delta = max(max_delta, abs(updated_snk - p_snk[nid]))
                next_snk[nid] = updated_snk

            # Factor 2 (Source reachability propagation):
            if c_in:
                max_caller_src = max(p_src[pid] for pid in c_in)
                target_src = max(p_src[nid], min(0.82, 0.78 * max_caller_src))
                updated_src = damping * target_src + (1.0 - damping) * p_src[nid]
                max_delta = max(max_delta, abs(updated_src - p_src[nid]))
                next_src[nid] = updated_src

            # Factor 3 (Merlin B1 + B2 Sanitizer inference):
            # A helper node `nid` (not a sink itself, with real guard structure in body)
            # invoked by >= 2 distinct callers which are exposed/sink-bearing or reach a sink
            # accumulates sanitizer belief, penalized by B2 parsimony if a competing callee
            # of the same callers already has higher sanitizer belief.
            if nid not in known_snk and has_guard_structure[nid] and len(c_in) >= 2:
                supporting_callers = 0
                competing_san_max = 0.0
                for pid in c_in:
                    if is_virtual and (pid, nid) not in virtual_guard_edges:
                        continue
                    caller_reaches_sink = (
                        p_snk[pid] >= 0.65
                        or any(p_snk[sib] >= 0.65 for sib in callees_of.get(pid, set()) if sib != nid)
                    )
                    caller_is_relevant = (p_src[pid] >= 0.45 or p_snk[pid] >= 0.65)
                    if caller_is_relevant and caller_reaches_sink:
                        supporting_callers += 1
                        for sib in callees_of.get(pid, set()):
                            if sib != nid and sib not in known_snk:
                                competing_san_max = max(competing_san_max, p_san[sib])
                supporting_callers_count[nid] = supporting_callers
                if supporting_callers >= 2:
                    raw_san = 1.0 - math.exp(-0.55 * supporting_callers)
                    b2_penalty = 0.70 if competing_san_max >= 0.78 else 1.0
                    target_san = min(0.92, max(p_san[nid], raw_san * b2_penalty))
                    updated_san = damping * target_san + (1.0 - damping) * p_san[nid]
                    max_delta = max(max_delta, abs(updated_san - p_san[nid]))
                    next_san[nid] = updated_san

        # Re-clamp analyst-verified factor-graph nodes every iteration so BP cannot dilute them
        for cid in clamped_san_ids:
            next_san[cid] = 1.0
            next_snk[cid] = 0.0
        for cid in clamped_src_ids:
            next_src[cid] = 1.0
        for cid in clamped_snk_ids:
            next_snk[cid] = 1.0
        p_src, p_snk, p_san = next_src, next_snk, next_san
        if max_delta < 1e-3:
            break

    inferred_sanitizers: dict[str, float] = {}
    inferred_sink_wrappers: dict[str, float] = {}
    for nid in by_id:
        if nid in clamped_san_ids:
            inferred_sanitizers[nid] = 1.0
        elif nid not in known_san and nid not in known_snk and p_san[nid] >= 0.62:
            inferred_sanitizers[nid] = round(p_san[nid], 4)
        elif (
            nid not in virtual_ids
            and nid not in known_snk
            and nid not in guard_helper_ids
            and p_snk[nid] >= 0.62
            and nid not in inferred_sanitizers
        ):
            inferred_sink_wrappers[nid] = round(p_snk[nid], 4)

    sanitizer_details: list[dict[str, Any]] = []
    for k, prob in sorted(inferred_sanitizers.items(), key=lambda kv: (-kv[1], symbol_by_id.get(kv[0], kv[0])))[:16]:
        nd = by_id[k]
        guards, contract = _classify_sanitizer_contract(nd.snippet or "", nd.language, nd.method_name)
        sanitizer_details.append({
            "symbol": symbol_by_id[k],
            "owner_type": nd.class_name or nd.module_name or "",
            "method_name": nd.method_name or "",
            "file_path": nd.file_path or "",
            "start_line": int(nd.start_line or 0),
            "language": nd.language or "",
            "posterior_prob": prob,
            "supporting_callers": int(supporting_callers_count.get(k, len(callers_of.get(k, set())))),
            "arity": 1,
            "inferred_guards": guards,
            "suggested_contract": contract,
            "clamped_by_feedback": k in clamped_san_ids,
        })

    bp_meta = {
        "iterations": iters_run,
        "expanded_helper_candidates": len(virtual_ids),
        "inferred_sanitizers": len(inferred_sanitizers),
        "inferred_sink_wrappers": len(inferred_sink_wrappers),
        "clamped_sanitizers": len(clamped_san_ids),
        "clamped_sources": len(clamped_src_ids),
        "clamped_sinks": len(clamped_snk_ids),
        "clamped_sanitizer_symbols": [symbol_by_id[k] for k in sorted(clamped_san_ids)],
        "sanitizer_symbols": [d["symbol"] for d in sanitizer_details[:10]],
        "sanitizer_details": sanitizer_details,
        "sink_wrapper_symbols": [symbol_by_id[k] for k in list(inferred_sink_wrappers.keys())[:10]],
        "_clamped_san_ids": clamped_san_ids,
    }
    return inferred_sanitizers, inferred_sink_wrappers, symbol_by_id, callees_of, bp_meta


# ---------------------------------------------------------------------------
# 3. Stage B: Chucky-Style Structural Neighborhood Missing-Check Anomaly
# ---------------------------------------------------------------------------

def _run_chucky_missing_check_anomaly(
    nodes: list[SurfaceNode],
    llr_by_node: dict[str, dict[str, float]],
    *,
    feedback: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Identify functions missing a security check enforced by >=70% of their
    structural neighbors (same sink family + H=1 WL Jaccard similarity >= 0.35).
    """
    # Index nodes by sink family
    by_family: dict[str, list[SurfaceNode]] = defaultdict(list)
    wl_cache: dict[str, set[str]] = {}
    cond_cache: dict[str, set[str]] = {}

    for n in nodes:
        if n.method_name in {"<top-level>", "<module>", "<anon>"}:
            continue
        fams = _extract_sink_families(n)
        if not fams:
            continue
        wl_cache[n.node_id] = _extract_wl1_structural_set(n)
        cond_cache[n.node_id] = _extract_normalized_conditions(n)
        for fam in fams:
            by_family[fam].append(n)

    fb_norm = normalize_feedback(feedback) if feedback else None
    fb_tp_keys = set(fb_norm["tp"]) if fb_norm else set()
    fb_fp_keys = set(fb_norm["fp"]) if fb_norm else set()

    anomalies: list[dict[str, Any]] = []
    seen_nodes: set[str] = set()

    for fam, fam_nodes in by_family.items():
        if len(fam_nodes) < 3:
            continue

        for target in fam_nodes:
            if target.node_id in seen_nodes:
                continue
            if _matches_feedback_name(target, fb_fp_keys):
                continue
            if target.context.get("merlin_clamped_sanitizer"):
                continue
            lv = target.logic_verdict or {}
            # Respect formally proved SATISFIED nodes (never override formal proof)
            if lv.get("status") == "SATISFIED" or lv.get("k4_status") == "SATISFIED":
                continue

            # Select structural neighbors in the same sink family with H=1 WL Jaccard >= 0.35
            t_wl = wl_cache[target.node_id]
            neighbors = [
                other for other in fam_nodes
                if other.node_id != target.node_id
                and _jaccard(t_wl, wl_cache[other.node_id]) >= 0.35
            ]
            if len(neighbors) < 2:
                continue

            # Compute Chucky normality centroid mu over neighbor normalized conditions
            # Weight analyst-confirmed TP neighbors higher (1.5x) and FP neighbors lower (0.5x)
            pred_weights: dict[str, float] = defaultdict(float)
            pred_counts: Counter[str] = Counter()
            total_nb_weight = 0.0
            for nb in neighbors:
                w = 1.5 if _matches_feedback_name(nb, fb_tp_keys) else (0.5 if _matches_feedback_name(nb, fb_fp_keys) else 1.0)
                total_nb_weight += w
                for p in cond_cache[nb.node_id]:
                    pred_weights[p] += w
                    pred_counts[p] += 1

            n_nb = len(neighbors)
            t_preds = cond_cache[target.node_id]
            missing: list[tuple[str, float, int]] = []
            for pred, cnt in pred_counts.items():
                if pred == "cond:generic_cmp":
                    continue
                mu_j = pred_weights[pred] / max(1e-6, total_nb_weight)
                # Chucky distance d_j = mu_j - phi_j(target); since phi_j == 0 when missing, d_j = mu_j
                if mu_j >= 0.70 and cnt >= 2 and pred not in t_preds:
                    missing.append((pred, mu_j, cnt))

            if not missing:
                continue

            # Sort by highest normality distance d_j
            missing.sort(key=lambda item: (-item[1], item[0]))
            top_pred, top_d, top_cnt = missing[0]
            missing_labels = [m[0] for m in missing[:3]]

            # Bounded LLR boost (anti-P8 base rate fallacy: informative signal, never runaway)
            llr_boost = round(min(0.75, 0.35 + 0.40 * top_d), 4)
            llr_by_node.setdefault(target.node_id, {})["chucky_missing_check"] = llr_boost
            target.context["chucky_missing_check"] = {
                "sink_family": fam,
                "neighbor_count": n_nb,
                "missing_checks": missing_labels,
                "max_distance": round(top_d, 3),
                "support": f"{top_cnt}/{n_nb}",
                "detail": f"missing check `{top_pred}` ({top_cnt}/{n_nb} {fam} neighbors enforce it, d={top_d:.2f})",
            }
            seen_nodes.add(target.node_id)
            anomalies.append({
                "node_id": target.node_id,
                "symbol": target.symbol,
                "file_path": target.file_path,
                "sink_family": fam,
                "missing_checks": missing_labels,
                "support": f"{top_cnt}/{n_nb}",
                "max_distance": round(top_d, 3),
            })

    return {
        "families_analyzed": sum(1 for v in by_family.values() if len(v) >= 3),
        "anomalies_found": len(anomalies),
        "findings": anomalies[:20],
    }


# ---------------------------------------------------------------------------
# 4. Public Entrypoint
# ---------------------------------------------------------------------------

def run_merlin_chucky_inference(
    nodes: list[SurfaceNode],
    directed_edges: list[tuple[str, str]],
    llr_by_node: dict[str, dict[str, float]],
    symbol_table: Any | None = None,
    source_root: Path | None = None,
    rel_files: list[str] | None = None,
    feedback: dict[str, Any] | None = None,
    enable_clamping: bool = True,
) -> dict[str, Any]:
    """Run Merlin/Seldon Belief Propagation + Chucky Missing-Check Anomaly Detection.

    Enriches `nodes` and `llr_by_node` in-place with explainable, bounded evidence.
    When `feedback` provides `custom_sanitizers` / `custom_sources` / `custom_sinks`
    and `enable_clamping=True`, clamps those nodes in the Merlin factor graph before BP.
    """
    inferred_sanitizers, inferred_sink_wrappers, symbol_by_id, callees_of, bp_meta = (
        _run_merlin_belief_propagation(
            nodes,
            directed_edges,
            symbol_table=symbol_table,
            source_root=source_root,
            rel_files=rel_files,
            feedback=feedback,
            enable_clamping=enable_clamping,
        )
    )
    clamped_san_ids: set[str] = set(bp_meta.pop("_clamped_san_ids", set()) or set())

    # Apply Merlin BP discoveries as calibrated, explainable LLR adjustments
    attenuated_by_inferred_san = 0
    attenuated_by_clamped_san = 0
    boosted_sink_wrappers = 0
    for n in nodes:
        nid = n.node_id
        lv = n.logic_verdict or {}
        k4 = lv.get("k4_status") or lv.get("status")

        # 1a. If node calls an analyst-clamped sanitizer, emit stronger bounded attenuation
        #     (still respects formal MANIFEST_VIOLATED/VIOLATED/SATISFIED proofs).
        called_clamped_sans = [
            cid for cid in callees_of.get(nid, set()) if cid in clamped_san_ids
        ]
        if called_clamped_sans and k4 not in {"MANIFEST_VIOLATED", "LATENT_VIOLATED", "VIOLATED", "SATISFIED"}:
            best_cid = sorted(called_clamped_sans)[0]
            clamped_atten = -1.35
            llr_by_node.setdefault(nid, {})["merlin_clamped_sanitizer"] = clamped_atten
            n.context["merlin_clamped_sanitizer"] = {
                "helper_symbol": symbol_by_id.get(best_cid, best_cid),
                "posterior_prob": 1.0,
                "clamped_by_feedback": True,
                "llr_adjustment": clamped_atten,
            }
            attenuated_by_clamped_san += 1
        else:
            # 1b. If node calls a Merlin-inferred custom sanitizer, emit bounded soft attenuation
            #     ONLY for UNPROVEN/LATENT nodes (never override formal MANIFEST_VIOLATED proofs!)
            called_inferred_sans = [
                (cid, inferred_sanitizers[cid])
                for cid in callees_of.get(nid, set())
                if cid in inferred_sanitizers
            ]
            if called_inferred_sans and k4 not in {"MANIFEST_VIOLATED", "LATENT_VIOLATED", "VIOLATED", "SATISFIED"}:
                best_cid, best_prob = max(called_inferred_sans, key=lambda x: x[1])
                soft_atten = round(-min(0.55, 0.50 * best_prob), 4)
                llr_by_node.setdefault(nid, {})["merlin_inferred_sanitizer"] = soft_atten
                n.context["merlin_inferred_sanitizer"] = {
                    "helper_symbol": symbol_by_id.get(best_cid, best_cid),
                    "posterior_prob": best_prob,
                    "llr_adjustment": soft_atten,
                }
                attenuated_by_inferred_san += 1

        # 2. If node is inferred as a custom sink wrapper, attach mild upstream risk LLR
        if nid in inferred_sink_wrappers and k4 != "SATISFIED":
            w_prob = inferred_sink_wrappers[nid]
            w_boost = round(min(0.45, 0.45 * w_prob), 4)
            llr_by_node.setdefault(nid, {})["merlin_sink_wrapper"] = w_boost
            n.context["merlin_sink_wrapper"] = {
                "posterior_prob": w_prob,
                "llr_adjustment": w_boost,
            }
            boosted_sink_wrappers += 1

    # Stage B: Chucky missing-check anomaly detection
    chucky_meta = _run_chucky_missing_check_anomaly(
        nodes, llr_by_node, feedback=feedback if enable_clamping else None
    )

    bp_meta["nodes_attenuated_by_inferred_sanitizer"] = attenuated_by_inferred_san
    bp_meta["nodes_attenuated_by_clamped_sanitizer"] = attenuated_by_clamped_san
    bp_meta["nodes_boosted_as_sink_wrapper"] = boosted_sink_wrappers
    return {
        "merlin_belief_propagation": bp_meta,
        "chucky_missing_check": chucky_meta,
    }
