"""Causal inference: intra-procedural structural causal model (SCM) and counterfactual ACE."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

# 3. CAUSAL INFERENCE: Field-Sensitive SCM & Counterfactual ACE
#    (Pearl 2009; Halpern & Pearl 2005; Arzt et al. PLDI 2014 FlowDroid)
# ===========================================================================

_SOURCE_ASSIGN_RE = re.compile(
    r"(?:(?:final\s+)?(?:const|let|var|auto|[\w:<>*&\s\[\]]+?)\s+)?"
    r"(\$?[A-Za-z_]\w*(?:(?:\.|->)[A-Za-z_]\w*)?)\s*=\s*([^\n;]+)"
)
_UNTRUSTED_SOURCE_RHS_RE = re.compile(
    r"(?:\$_(?:GET|POST|REQUEST|COOKIE|FILES|SERVER)\b|php://input|"
    r"\b(?:req|ctx)\.(?:query|body|params|headers|cookies)\b|"
    r"@(?:RequestParam|PathVariable|RequestBody|RequestHeader)\b|"
    r"\b(?:getIntent|getData|getDataString|getStringExtra|getParcelableExtra|"
    r"getSerializableExtra|getBundleExtra|getQueryParameter|getQueryParameters|Intent\.parseUri|"
    r"getParameter|getHeader|getCookies|getInputStream|getNextEntry|readString|readStrongBinder|"
    r"ReadString|ReadBuffer|ReadRawData|ReadUnpadBuffer|ReadUint32|ReadInt32|"
    r"ReadInt64|ReadUint64|ReadBool|ReadParcelable|ReadFileDescriptor|ReadCString|"
    r"copy_from_user|GetStringUTFChars|GetByteArrayElements|HdfSbufRead\w*|"
    r"fread|read|recv|recvfrom|getenv|getEntry|GetEntry)\s*\()"
)
_SINK_CALL_RE = re.compile(
    r"\b(?:loadUrl|loadDataWithBaseURL|evaluateJavascript|exec|execSync|spawn|spawnSync|"
    r"system|shell_exec|passthru|popen|proc_open|dlopen|eval|assert|unserialize|rawQuery|execSQL|"
    r"executeQuery|createNativeQuery|readObject|parseExpression|lookup|openConnection|"
    r"forName|instantiate|startActivity|startActivityForResult|startService|setResult|"
    r"FileOutputStream|FileWriter|RandomAccessFile|"
    r"mysqli?_query|query|include|include_once|require|require_once|readFile|readFileSync|"
    r"file_get_contents|file_put_contents|openFile|memcpy|memmove|strcpy|strncpy|sprintf|vsprintf|"
    r"malloc|calloc|realloc|ioctl|mmap|inflate|write|fwrite|fread|open|fopen|unlink|"
    r"Unmarshalling|ReadFromParcel|fetch|axios\.get|curl_exec)\s*"
    r"\(([^)\n]{1,220})\)"
)
_CONSTANT_ARG_RE = re.compile(r"""^\s*(?:['"`][^'"`$+{}]*['"`]|\d+(?:[uUlL]+)?|0x[0-9a-fA-F]+|true|false|null|nullptr|NULL|sizeof\s*\([^)]+\))\s*$""")
_SANITIZER_LINE_RE = re.compile(
    r"(?:@(?:PreAuthorize|Secured|RolesAllowed)\b|"
    r"\b(?:getCanonicalPath|PathToRealPath|CanonicalizePath|RealPath|startsWith|equalsIgnoreCase|getHost|getScheme|"
    r"disallow-doctype-decl|FEATURE_SECURE_PROCESSING|ObjectInputFilter|SimpleEvaluationContext|FLAG_IMMUTABLE|"
    r"DOMPurify|sanitize|escapeHtml|htmlspecialchars|htmlentities|intval|basename|realpath|"
    r"filter_var|filter_input|prepare|bindParam|bindValue|escapeshellarg|allowed_classes|"
    r"checkCallingPermission|VerifyPermission|VerifyCallingPermission\w*|CheckPermission|"
    r"VerifySystemApp|IsSystemApp|GetCallingUid|GetCallingTokenId|"
    r"event\.origin|allowedOrigins|jwt\.verify|lock_guard|unique_lock|shared_lock|"
    r"CHECK_AND_RETURN|CHECK_NULL|SafeMul|CheckOverflow|__builtin_mul_overflow)\b|"
    r"(?:==|!=)\s*(?:nullptr|NULL)\b|(?:>=?|<=?)\s*(?:MAX_[A-Z0-9_]+|INT_MAX|UINT32_MAX|SIZE_MAX|sizeof\s*\())",
    re.IGNORECASE,
)
_PARAM_LIST_RE = re.compile(r"\(([^)]{1,450})\)")
_IDENT_TOKEN_RE = re.compile(r"\$?[A-Za-z_]\w*")
_FIELD_ACCESS_RE = re.compile(r"\$?[A-Za-z_]\w*(?:(?:\.|->)[A-Za-z_]\w*)+")
_IDENT_STOPWORDS = frozenset(
    {
        "int", "void", "char", "bool", "long", "double", "float", "const", "static", "final",
        "public", "private", "protected", "String", "Object", "Bundle", "Intent", "Uri",
        "Request", "Response", "JNIEnv", "jobject", "jstring", "size_t", "uint32_t", "int32_t",
        "uint16_t", "uint64_t", "int64_t", "uint8_t", "std", "string", "vector", "ostream",
        "FILE", "var", "let", "true", "false", "null", "nullptr", "NULL", "this", "self",
        "return", "if", "else", "for", "while", "new", "typeof", "async", "await", "reinterpret_cast",
        "static_cast", "const_cast", "sizeof",
        # Common type annotations, built-in constructors, stdlib modules & pure helper names
        "Any", "Dict", "List", "Tuple", "Set", "Optional", "Union", "Callable", "Sequence",
        "Mapping", "Iterable", "Type", "None", "True", "False", "undefined", "NaN", "Infinity",
        "RequestInit", "Promise", "Record", "Partial", "Readonly", "Date", "Error", "Array",
        "Map", "RegExp", "JSON", "Math", "Number", "Boolean", "Integer", "Long", "Double",
        "Float", "Byte", "Short", "Character", "Class", "System", "fmt", "os", "sys", "re",
        "io", "json", "math", "time", "typing", "strcmp", "strncmp", "strlen", "strnlen",
        "strchr", "strstr", "getattr", "setattr", "hasattr", "isinstance", "len", "str",
        "bytes", "dict", "list", "tuple", "set", "range", "enumerate", "printf", "fprintf",
        "snprintf", "vsnprintf", "malloc", "calloc", "realloc", "free",
    }
)
_MACRO_CONST_IDENT_RE = re.compile(r"^_{0,2}[A-Z][A-Z0-9_]{2,}$")


def _is_non_var_token(tok: str) -> bool:
    return (
        len(tok) < 2
        or tok in _IDENT_STOPWORDS
        or bool(_MACRO_CONST_IDENT_RE.match(tok))
    )


def _extract_vars_and_fields(expr: str) -> set[str]:
    """Extract both base identifiers and field-sensitive access paths (`obj.field`, `ptr->field`)."""
    out: set[str] = set()
    for tok in _IDENT_TOKEN_RE.findall(expr):
        if not _is_non_var_token(tok):
            out.add(tok)
    for fpath in _FIELD_ACCESS_RE.findall(expr):
        norm = fpath.replace("->", ".")
        root = norm.split(".", 1)[0]
        if _is_non_var_token(root):
            continue
        out.add(norm)
        out.add(root)
    return out


@dataclass(slots=True)
class CausalReport:
    """Field-sensitive intra-procedural SCM attribution (Source X -> Mediator G -> Sink Y)."""

    source_vars: list[str]
    sink_vars: list[str]
    causal_path_linked: bool
    mediator_blocked: bool
    constant_sink_only: bool
    ace: float  # Counterfactual Average Causal Effect in [-0.35, +0.45]

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_vars": self.source_vars,
            "sink_vars": self.sink_vars,
            "causal_path_linked": self.causal_path_linked,
            "mediator_blocked": self.mediator_blocked,
            "constant_sink_only": self.constant_sink_only,
            "ace": self.ace,
        }


def analyze_intra_procedural_causality(code: str, has_external_entry: bool = False) -> CausalReport:
    """Field-sensitive 2-hop Source -> Mediator -> Sink causality & counterfactual ACE."""
    lines = code.splitlines()
    tainted_vars: set[str] = set()
    param_vars: set[str] = set()

    # Extract formal parameters from method/function header (potential upstream sources)
    header_text = " ".join(lines[:4])
    pm = _PARAM_LIST_RE.search(header_text)
    if pm:
        for seg in pm.group(1).split(","):
            seg_clean = seg.split("=")[0].strip()
            # Python / TypeScript `param: Type` annotations: keep parameter name on the left of `:`
            if ":" in seg_clean and "::" not in seg_clean:
                seg_clean = seg_clean.split(":", 1)[0].strip()
            toks = [t for t in _IDENT_TOKEN_RE.findall(seg_clean) if not _is_non_var_token(t)]
            if toks:
                param_vars.add(toks[-1])

    if has_external_entry:
        tainted_vars.update(param_vars)

    sanitized_vars: set[str] = set()
    first_guard_line: int | None = None
    sink_lines: list[tuple[int, str]] = []
    assignments: list[tuple[int, str, str]] = []

    # Whole-function fast pre-checks avoid running 3 large regexes on every single line
    has_any_sanitizer = bool(_SANITIZER_LINE_RE.search(code))
    has_any_sink = bool(_SINK_CALL_RE.search(code))

    for idx, line in enumerate(lines):
        if has_any_sanitizer and _SANITIZER_LINE_RE.search(line):
            if first_guard_line is None:
                first_guard_line = idx
            sanitized_vars.update(_extract_vars_and_fields(line))

        if "=" in line:
            am = _SOURCE_ASSIGN_RE.search(line)
            if am:
                lhs = am.group(1).replace("->", ".")
                rhs = am.group(2)
                lhs_root = lhs.split(".", 1)[0]
                if lhs_root not in _IDENT_STOPWORDS:
                    assignments.append((idx, lhs, rhs))
                    if _UNTRUSTED_SOURCE_RHS_RE.search(rhs):
                        tainted_vars.add(lhs)
                        tainted_vars.add(lhs_root)

        if has_any_sink and "(" in line and not re.match(r"^\s*(?:\d+:\s*)?(?:async\s+)?def\s+", line):
            for sm in _SINK_CALL_RE.finditer(line):
                sink_lines.append((idx, sm.group(1)))

    # 2-hop field-sensitive forward propagation through local & member assignments
    for _ in range(2):
        for _, lhs, rhs in assignments:
            rhs_ids = _extract_vars_and_fields(rhs)
            if rhs_ids & (tainted_vars | param_vars):
                if _SANITIZER_LINE_RE.search(rhs):
                    sanitized_vars.add(lhs)
                else:
                    tainted_vars.add(lhs)
                    tainted_vars.add(lhs.split(".", 1)[0])

    if not sink_lines:
        direct_src = bool(tainted_vars - param_vars)
        ace = 0.14 if direct_src else 0.0
        return CausalReport(
            source_vars=sorted(tainted_vars | param_vars)[:8],
            sink_vars=[],
            causal_path_linked=direct_src,
            mediator_blocked=first_guard_line is not None,
            constant_sink_only=False,
            ace=ace,
        )

    sink_vars: set[str] = set()
    all_constant = True
    linked = False
    blocked = False
    unblocked_sink_exists = False

    for sline_idx, arg_str in sink_lines:
        args = [a.strip() for a in arg_str.split(",") if a.strip()]
        if not args:
            continue
        if not all(_CONSTANT_ARG_RE.match(a) for a in args):
            all_constant = False
        arg_ids = _extract_vars_and_fields(arg_str)
        sink_vars.update(arg_ids)

        direct_untrusted_in_arg = bool(_UNTRUSTED_SOURCE_RHS_RE.search(arg_str))
        shared_taint = arg_ids & (tainted_vars | param_vars)
        if direct_untrusted_in_arg or shared_taint:
            linked = True
            this_blocked = bool(arg_ids & sanitized_vars) or (
                first_guard_line is not None and first_guard_line <= sline_idx and not direct_untrusted_in_arg
            )
            if this_blocked:
                blocked = True
            else:
                unblocked_sink_exists = True

    # If at least one linked sink is unblocked, causal threat remains active
    if unblocked_sink_exists:
        blocked = False

    if all_constant:
        ace = -0.30
    elif linked and not blocked:
        ace = 0.35 if (tainted_vars - param_vars or has_external_entry) else 0.24
    elif linked and blocked:
        ace = -0.10
    else:
        ace = 0.06 if not blocked else -0.06

    return CausalReport(
        source_vars=sorted(tainted_vars | param_vars)[:8],
        sink_vars=sorted(sink_vars)[:8],
        causal_path_linked=linked,
        mediator_blocked=blocked,
        constant_sink_only=all_constant,
        ace=round(ace, 3),
    )


# ===========================================================================
