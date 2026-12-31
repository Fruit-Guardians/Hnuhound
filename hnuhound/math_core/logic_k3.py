"""Formal logic: Hoare safety preconditions and Kleene three-valued (K3) rule evaluation."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from .causality import CausalReport, _SINK_CALL_RE

# 4. FORMAL LOGIC: Hoare Preconditions, Kleene K3 & Quantifier/Fail-Open Rules
#    (Hoare 1969; Kleene 1952; Son et al. OOPSLA 2011; Pradel & Sen OOPSLA 2018)
# ===========================================================================

_EXPLICIT_VIOLATION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "webview_universal_file_access",
        re.compile(r"\bsetAllowUniversalAccessFromFileURLs\s*\(\s*true\s*\)"),
    ),
    (
        "tls_verification_disabled",
        re.compile(
            r"\b(?:ALLOW_ALL_HOSTNAME_VERIFIER|handler\.proceed\s*\(\s*\)|"
            r"rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0|"
            r"CURLOPT_SSL_VERIFYPEER\s*,\s*(?:false|0)\b)"
        ),
    ),
    (
        "world_accessible_storage",
        re.compile(r"\bMODE_WORLD_(?:READABLE|WRITEABLE)\b"),
    ),
    (
        "direct_superglobal_eval_or_include",
        re.compile(
            r"\b(?:eval|system|exec|shell_exec|passthru|include|require)\s*\([^;\n]*\$_(?:GET|POST|REQUEST|COOKIE)"
        ),
    ),
    (
        "sql_string_concat",
        re.compile(
            # Match dynamic lowercase/camelCase variable concat (skip ALL_CAPS schema constants & DDL/PRAGMA)
            r"\b(?:rawQuery|execSQL|executeQuery|createNativeQuery|mysqli?_query|->query)\s*\("
            r"(?![^;\n]{0,120}\b(?:PRAGMA\s+table_info|CREATE\s+(?:VIRTUAL\s+)?TABLE|ALTER\s+TABLE|DROP\s+TABLE)\b)"
            r"[^;\n]*(?:\+\s*(?![A-Z][A-Z0-9_]{2,}\b)[a-z_$][A-Za-z0-9_$]*|\.\s*\$|\$\{)"
        ),
    ),
    (
        "java_jndi_or_spel_injection",
        re.compile(
            r"(?:\b(?:InitialContext|ctx)\s*(?:\(\s*\))?\s*\.\s*lookup\s*\(\s*(?!\"[^\"]*\"\s*\))[a-z_$][A-Za-z0-9_$.()]*|"
            r"\bparseExpression\s*\(\s*(?!\"[^\"]*\"\s*\))[a-z_$][A-Za-z0-9_$.()]*)"
        ),
    ),
)

_ZIP_SLIP_ENTRY_RE = re.compile(
    r"\b(?:ZipInputStream|ZipEntry|TarArchiveInputStream|TarArchiveEntry|ArchiveInputStream|ArchiveEntry|JarEntry|getNext(?:Zip|Tar)?Entry\s*\()"
)
_ZIP_ENTRY_VAR_RE = re.compile(
    r"(?:\b(?:ZipEntry|TarArchiveEntry|ArchiveEntry|JarEntry)\s+([A-Za-z_$]\w*)\b|\b([A-Za-z_$]\w*)\s*=\s*[^;\n]*\b(?:getNext(?:Zip|Tar)?Entry|nextElement)\s*\()"
)
_ZIP_SLIP_GETNAME_RE = re.compile(r"\b([A-Za-z_$]\w*)\s*\.\s*getName\s*\(\s*\)")
_ZIP_SLIP_ASSIGN_RE = re.compile(r"\b([A-Za-z_$]\w*)\s*=\s*([^\n;]+)")
_ZIP_SLIP_PATH_SINK_RE = re.compile(
    r"(?:\bnew\s+File\s*\(([^)\n]{1,200})\)|\bPaths\.get\s*\(([^)\n]{1,200})\)|"
    r"\bPath\.of\s*\(([^)\n]{1,200})\)|\.resolve\s*\(([^)\n]{1,160})\)|"
    r"\bFileOutputStream\s*\(([^)\n]{1,180})\)|\bFiles\.copy\s*\(([^)\n]{1,220})\))"
)
_ZIP_SLIP_GUARD_RE = re.compile(
    r"(?:\b(?:getCanonicalPath|toRealPath)\b|"
    r"(?=.*\bisAbsolute\s*\()(?=.*\bnormalize\s*\(\s*\))|"
    r"(?=.*\.toAbsolutePath\s*\(\s*\))(?=.*\.normalize\s*\(\s*\))(?=.*\.startsWith\s*\()|"
    r"""\.contains\s*\(\s*"\.\."\s*\)(?!.*\.resolve\s*\())""",
    re.DOTALL,
)
_GRANT_URI_FLAG_RE = re.compile(r"\bFLAG_GRANT_(?:READ|WRITE)_URI_PERMISSION\b")
_INTENT_REDIRECT_SRC_RE = re.compile(r"\b(?:getIntent|getParcelableExtra|Intent\.parseUri)\s*\(")
_CALLER_VERIFY_RE = re.compile(r"\b(?:getCallingPackage|checkCallingPermission|enforceCallingPermission|verifySignature|checkSignature)\b")
_XXE_FACTORY_RE = re.compile(r"\b(?:DocumentBuilderFactory|SAXParserFactory|XMLInputFactory)\s*\.\s*newInstance\s*\(")
_XXE_GUARD_RE = re.compile(r"(?:disallow-doctype-decl|ACCESS_EXTERNAL_DTD|FEATURE_SECURE_PROCESSING|SUPPORT_DTD)")
_XXE_LITERAL_ROOT_WRAP_RE = re.compile(
    r"""(?:"(?:<\?xml[^"]*\?>\s*)?<[A-Za-z_][\w:-]*(?:\s[^>"]*)?>"\s*\+|"""
    r"""\.append\s*\(\s*"<[A-Za-z_][\w:-]*(?:\s[^>"]*)?>"\s*\)|"""
    r"""String\.format\s*\(\s*"(?:<\?xml[^"]*\?>\s*)?<[A-Za-z_][\w:-]*(?:\s[^>"]*)?>%s)"""
)
_XXE_OTHER_FACTORY_RE = re.compile(
    r"\b(?:SAXParserFactory|XMLInputFactory|TransformerFactory|SchemaFactory|SAXBuilder|SAXReader)\s*\.\s*newInstance\s*\("
)
_XXE_DOM_CREATE_RE = re.compile(r"\.\s*newDocument\s*\(\s*\)")
_XXE_PARSE_CALL_RE = re.compile(
    r"\.\s*(?:parse|createXMLStreamReader|createXMLEventReader|createFilteredReader|"
    r"newSAXParser|newXMLReader|newTransformer|newSchema|newValidator|transform|read)\s*\("
)
_XXE_RETURN_BUILDER_RE = re.compile(r"\breturn\b[^;\n]*(?:Factory|Builder|newDocumentBuilder)")


def is_xxe_dom_create_only(code: str) -> bool:
    """True when DocumentBuilderFactory is used solely to build a blank DOM (`newDocument()`) without parsing XML."""
    if not _XXE_DOM_CREATE_RE.search(code):
        return False
    if _XXE_OTHER_FACTORY_RE.search(code):
        return False
    if _XXE_PARSE_CALL_RE.search(code):
        return False
    if _XXE_RETURN_BUILDER_RE.search(code):
        return False
    return True


def _has_zip_slip_entry_name_flow(code: str) -> bool:
    """True only when an archive entry's `.getName()` flows into a file-path/write sink without canonical guard."""
    if not _ZIP_SLIP_ENTRY_RE.search(code) or _ZIP_SLIP_GUARD_RE.search(code):
        return False
    entry_vars: set[str] = {
        (m.group(1) or m.group(2))
        for m in _ZIP_ENTRY_VAR_RE.finditer(code)
        if (m.group(1) or m.group(2))
    }
    chained_next_name = bool(re.search(r"\bgetNext(?:Zip|Tar)?Entry\s*\(\s*\)\s*\.\s*getName\s*\(", code))
    if not entry_vars and not chained_next_name:
        return False
    gn_matches = [
        m for m in _ZIP_SLIP_GETNAME_RE.finditer(code)
        if (m.group(1) in entry_vars)
    ]
    if not gn_matches and not chained_next_name:
        return False

    def _has_entry_getname(expr: str) -> bool:
        if chained_next_name and re.search(r"\bgetNext(?:Zip|Tar)?Entry\s*\(\s*\)\s*\.\s*getName\s*\(", expr):
            return True
        return any(
            (gm.group(1) in entry_vars)
            for gm in _ZIP_SLIP_GETNAME_RE.finditer(expr)
        )

    # Collect variables holding `entry.getName()` and propagate 2 hops through local assignments
    name_vars: set[str] = set()
    assigns: list[tuple[str, str]] = []
    for m in _ZIP_SLIP_ASSIGN_RE.finditer(code):
        lhs, rhs = m.group(1), m.group(2)
        assigns.append((lhs, rhs))
        if _has_entry_getname(rhs):
            name_vars.add(lhs)
    for _ in range(2):
        for lhs, rhs in assigns:
            if lhs in name_vars:
                continue
            if any(re.search(rf"\b{re.escape(v)}\b", rhs) for v in name_vars):
                name_vars.add(lhs)

    for sm in _ZIP_SLIP_PATH_SINK_RE.finditer(code):
        arg_expr = next((g for g in sm.groups() if g is not None), "")
        if _has_entry_getname(arg_expr):
            return True
        if name_vars and any(re.search(rf"\b{re.escape(v)}\b", arg_expr) for v in name_vars):
            return True
    return False

_QUANTIFIER_ALL_NAME_RE = re.compile(
    r"(?:Verify|Check|Has|Require|Validate|Enforce)\w*(?:ForAll|AllPermissions|AllRoles|AllChecks|All)\b",
    re.IGNORECASE,
)
_LOOP_EARLY_TRUE_RE = re.compile(
    r"\b(?:for|while|foreach)\s*\([^)]+\)\s*\{[^}]{0,600}\breturn\s+true\s*;",
    re.DOTALL,
)
_FAIL_OPEN_AUTH_RE = re.compile(
    r"\bif\s*\([^\n{]{0,80}!(?:IsSystemApp|VerifySystemApp|IsAdmin|VerifyPermission|VerifyCallingPermission\w*|"
    r"CheckPermission|checkCallingPermission|requireAuth|isAuthenticated)[^\n{]{0,160}\{\s*[^}]{0,260}\breturn\s+true\s*;",
    re.DOTALL,
)
_DISJUNCTIVE_VERSION_GATE_RE = re.compile(
    r"\bif\s*\([^\n{]{0,140}(?:IsSystemApp|VerifySystemApp|VerifyPermission|IsAdmin)[^\n{]{0,120}"
    r"(?:&&\s*!\s*Verify\w*SdkVersion|\|\|\s*\w*(?:Version|Api|Legacy)\w*\s*<=?)",
    re.IGNORECASE,
)
_UNCHECKED_MALLOC_COPY_RE = re.compile(
    r"\b([A-Za-z_]\w*)\s*=\s*(?:\([^)]+\)\s*)?(?:malloc|calloc|new\s*\(\s*(?:std::)?nothrow\s*\))[^;]{0,120};"
    r"(?:(?!\b\1\s*(?:==|!=)\s*(?:nullptr|NULL|0)|\bif\s*\(\s*!?\s*\1\b)[\s\S]){0,220}"
    r"\b(?:memcpy|memmove|memset|strcpy|strncpy)\s*\(\s*\1\b"
)
_UNCHECKED_FIND_DEREF_RE = re.compile(
    r"\b([A-Za-z_]\w*)\s*=\s*[\w.>-]+\.find\s*\([^;\n]+\)\s*;"
    r"(?:(?!\b\1\s*(?:==|!=)\s*[\w.>-]*\.end\s*\()[\s\S]){0,180}"
    r"\b\1\s*->\s*(?:first|second)\b"
)

# Full Hoare safety obligation table covering ALL 4-language signal families
_HOARE_OBLIGATIONS: dict[str, tuple[str, re.Pattern[str]]] = {
    "webview_js_bridge": ("ORIGIN_AND_BRIDGE_ALLOWLIST", re.compile(r"\b(?:getHost|equalsIgnoreCase|whitelist|allowlist|isValidUrl|checkUrl)\b", re.I)),
    "webview_config": ("URL_SCHEME_AND_HOST_CHECK", re.compile(r"\b(?:getScheme|getHost|equalsIgnoreCase|whitelist|allowlist|startsWith)\b", re.I)),
    "intent_redirection": ("INTENT_TARGET_AND_CALLER_CHECK", re.compile(r"\b(?:getComponent|getPackage|getCallingPackage|checkCallingPermission|verifySignature|whitelist|allowlist)\b", re.I)),
    "mutable_pending_intent": ("PENDING_INTENT_IMMUTABLE_OR_EXPLICIT", re.compile(r"\b(?:FLAG_IMMUTABLE|setComponent|setClass)\b")),
    "binder_ipc": ("BINDER_CALLER_AUTH_CHECK", re.compile(r"\b(?:checkCallingPermission|enforceCallingPermission|getCallingUid|getCallingPid|verifySignature)\b")),
    "xxe_xml_parser": ("XXE_DOCTYPE_DISABLED", re.compile(r"(?:disallow-doctype-decl|ACCESS_EXTERNAL_DTD|FEATURE_SECURE_PROCESSING|SUPPORT_DTD)")),
    "ssrf_network": ("SSRF_HOST_ALLOWLIST", re.compile(r"\b(?:getHost|equalsIgnoreCase|whitelist|allowlist|isAllowedHost|InetAddress)\b", re.I)),
    "http_route_entry": ("ROUTE_AUTH_ANNOTATION_OR_CHECK", re.compile(r"(?:@(?:PreAuthorize|Secured|RolesAllowed)\b|\b(?:isAuthenticated|checkRole|hasPermission|jwt\.verify)\b)")),
    "path_file_zip": ("CANONICAL_PATH_CONFINEMENT", re.compile(r"\b(?:getCanonicalPath|realpath|basename)\b.*\bstartsWith\b|\bgetCanonicalPath\b", re.I | re.S)),
    "path_file_upload": ("CANONICAL_PATH_AND_EXT_CHECK", re.compile(r"\b(?:realpath|basename|pathinfo|in_array|mime_content_type)\b", re.I)),
    "path_fs_io": ("PATH_RESOLVE_CONFINEMENT", re.compile(r"\b(?:path\.resolve|path\.normalize|realpath)\b", re.I)),
    "file_path_toctou": ("CANONICAL_OR_FD_BOUND_IO", re.compile(r"\b(?:realpath|PathToRealPath|CanonicalizePath|RealPath|openat|fstat|O_NOFOLLOW|CheckPath|CanonicalPath)\b", re.I)),
    "sql_provider": ("PARAMETERIZED_SQL_BINDING", re.compile(r"\b(?:selectionArgs|bindString|bindLong|SQLiteStatement|compileStatement)\b", re.I)),
    "sql_query": ("PREPARED_STATEMENT_BINDING", re.compile(r"\b(?:prepare\s*\(|bindParam|bindValue|bind_param)\b", re.I)),
    "sql_nosql_query": ("PARAMETERIZED_QUERY_BINDING", re.compile(r"\b(?:replacements|bind|params|prepared)\b", re.I)),
    "unsafe_mem_copy": ("BOUNDS_AND_NULL_PRECONDITION", re.compile(r"(?:nullptr|NULL|sizeof\s*\(|<=?\s*sizeof|memcpy_s|strncpy_s)", re.I)),
    "alloc_lifecycle": ("NULL_CHECK_AND_RAII_LIFECYCLE", re.compile(r"(?:(?:==|!=)\s*(?:nullptr|NULL)|std::(?:unique_ptr|shared_ptr|make_unique|make_shared)|if\s*\(\s*![A-Za-z_])")),
    "concurrency_sync": ("RAII_SCOPED_LOCK_DISCIPLINE", re.compile(r"\b(?:lock_guard|unique_lock|shared_lock|scoped_lock)\b")),
    "raw_pointer_cast": ("TYPE_AND_BOUNDS_CHECKED_CAST", re.compile(r"(?:dynamic_cast|sizeof\s*\(|(?:==|!=)\s*(?:nullptr|NULL)|>=?\s*sizeof)")),
    "integer_arith_alloc": ("INTEGER_OVERFLOW_PRECONDITION", re.compile(r"(?:INT_MAX|UINT32_MAX|SIZE_MAX|__builtin_mul_overflow|SafeMul|CheckOverflow|MAX_[A-Z0-9_]+)", re.I)),
    "unbounded_loop_growth": ("LOOP_CUMULATIVE_OUTPUT_CAP", re.compile(r"\b(?:max[A-Z]\w*|MAX_[A-Z0-9_]+|outputLimit|totalWritten|maxBytes|maxSize|remainingCapacity|remainCapacity|remainingBytes|bytesRemaining)\b")),
    "stream_archive_decode": ("STREAM_OUTPUT_AND_HEADER_BOUNDS", re.compile(r"\b(?:max[A-Z]\w*|MAX_[A-Z0-9_]+|outputLimit|CheckSize|VerifySize)\b")),
    "kernel_driver_io": ("IOCTL_AND_MMAP_BOUNDS_CHECK", re.compile(r"(?:MAP_FAILED|ioctl.*<\s*0|len\s*<=?\s*MAX_|size\s*==\s*0|size\s*<=\s*0)")),
    "command_process": ("ALLOWLIST_OR_STATIC_EXEC_TARGET", re.compile(r"\b(?:allowlist|whitelist|VerifySignature|CheckPath|dlopen\s*\(\s*\")")),
    "command_exec": ("ALLOWLIST_OR_ESCAPED_CMD", re.compile(r"\b(?:escapeshellarg|allowlist|whitelist|execFile)\b", re.I)),
    "ipc_deserialization": ("CALLER_AUTH_PRECONDITION", re.compile(r"\b(?:VerifyPermission|VerifyCallingPermission\w*|CheckPermission|CheckCallingPermission|GetCallingUid|GetCallingTokenId|IsSystemApp)\b")),
    "exported_entry_lifecycle": ("CALLER_PERMISSION_OR_INTENT_CHECK", re.compile(r"\b(?:checkCallingPermission|getCallingPackage|verifySignature|isValid|equalsIgnoreCase)\b", re.I)),
    "access_control_gate": ("STRICT_AUTH_DENY_ON_FAILURE", re.compile(r"\breturn\s+(?:false|ERR_[A-Z0-9_]+|-1|403|401)\b")),
    "unchecked_container_access": ("CONTAINER_EMPTY_OR_END_GUARD", re.compile(r"(?:\.empty\s*\(\s*\)|\.size\s*\(\s*\)|!=\s*[\w.>-]*\.end\s*\(\s*\)|==\s*[\w.>-]*\.end\s*\(\s*\)|\.count\s*\()")),
    "deserialization": ("CLASS_ALLOWLIST_PRECONDITION", re.compile(r"\ballowed_classes\b|\bObjectInputFilter\b", re.I)),
    "deserialization_reflect": ("CLASS_ALLOWLIST_PRECONDITION", re.compile(r"\b(?:ObjectInputFilter|resolveClass|allowlist|whitelist)\b", re.I)),
    "postmessage_webview": ("MESSAGE_ORIGIN_VERIFICATION", re.compile(r"\b(?:event\.origin|allowedOrigins?|origin\s*===)\b", re.I)),
    "dom_xss": ("OUTPUT_SANITIZATION", re.compile(r"\b(?:DOMPurify|sanitize|escapeHtml|textContent)\b", re.I)),
    "template_ssti": ("SANDBOXED_OR_STATIC_TEMPLATE", re.compile(r"\b(?:ImmutableSandboxedEnvironment|SandboxedEnvironment|SandboxExtension|SecureASTCustomizer|ALLOWS_NOTHING_RESOLVER)\b")),
    "go_ssti": ("STATIC_GO_TEMPLATE_SOURCE", re.compile(r"\b(?:template\.Must|ParseFS|ParseFiles)\b")),
    "go_zip_slip": ("CANONICAL_PATH_CONFINEMENT", re.compile(r"\bfilepath\.Clean\b[\s\S]{0,160}\bstrings\.HasPrefix\b")),
    "go_open_redirect": ("REDIRECT_HOST_ALLOWLIST", re.compile(r"\b(?:allowedHosts|isSafeRedirect|url\.Parse)\b", re.I)),
    "prototype_pollution": ("PROTOTYPE_KEY_AND_NULL_PROTO_GUARD", re.compile(r"(?:Object\.create\s*\(\s*null\s*\)|Object\.hasOwn\s*\(|\.hasOwnProperty\s*\(|\bnew\s+Map\s*\(|getOwnPropertyNames\s*\(\s*Object\.prototype\s*\))")),
    "dynamic_attr_pollution": ("ATTRIBUTE_ALLOWLIST_OR_PRIVATE_GUARD", re.compile(r"(?:ALLOWED_ATTRS|allowlist|startswith\s*\(\s*['\"]_['\"]\s*\))", re.I)),
    "code_eval": ("DYNAMIC_CODE_EVAL_GUARD", re.compile(r"\b(?:JSON\.parse|Number|parseInt|parseFloat|ast\.literal_eval)\b")),
    "argument_injection": ("END_OF_OPTIONS_DELIMITER_AND_FLAG_GUARD", re.compile(r"""(?:['\"]--['\"]|check_unsafe_options|preventProtocolOverride)""")),
    "ffi_native_bridge": ("FFI_MARSHALLING_AND_BOUNDS_CHECK", re.compile(r"\b(?:PyErr_SetString|napi_throw_\w*|ThrowAsJavaScriptException|checkArrayRange|checkElementAlignment)\b")),
    "jni_bridge": ("JNI_BOUNDARY_RANGE_AND_NULL_CHECK", re.compile(r"(?:nullptr|NULL|throw_exception|ThrowNew|checkArrayRange|checkOutputSpace)")),
    "electron_ipc": ("IPC_CHANNEL_SCHEME_AND_PATH_CONFINEMENT", re.compile(r"(?:assertWritablePath|assertReadablePath|validateMediaPath|trustedBinaryPaths|allowedUrls|protocol\s*===\s*['\"]https?:)")),
}


_GLOBAL_CONFIG_VIOLATIONS: frozenset[str] = frozenset(
    {
        "webview_universal_file_access",
        "tls_verification_disabled",
        "tls_trust_all_or_proceed",
        "world_accessible_storage",
        "webview_cors_wildcard_response",
        "java_xxe_insecure_factory",
        "fail_open_auth_return_true",
        "quantifier_mismatch_forall_implements_exists",
        "implicit_mutable_pending_intent",
    }
)


@dataclass(slots=True)
class LogicVerdict:
    """Dual Hoare–Incorrectness K4 verdict with backward-compatible Kleene K3 projection.

    `k4_status` takes values in {"SATISFIED", "MANIFEST_VIOLATED", "LATENT_VIOLATED", "UNPROVEN"}:
      - SATISFIED: Hoare safety obligation proven across reachable paths.
      - MANIFEST_VIOLATED: Safety violation holds unconditionally at a public/exported/entry-reachable API (`status="VIOLATED"`).
      - LATENT_VIOLATED: Conditional violation inside an unexported/internal helper whose vulnerable precondition is not reachable from any public/entry API (`status="UNPROVEN"`).
      - UNPROVEN: Neither safety proof nor explicit violation established (`status="UNPROVEN"`).
    """

    status: str  # "VIOLATED" | "UNPROVEN" | "SATISFIED"
    obligations: list[dict[str, str]]
    horn_rules_fired: list[str]
    explicit_violations: list[str]
    k4_status: str = ""
    latent_violations: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        if not self.k4_status:
            if self.status == "VIOLATED":
                self.k4_status = "MANIFEST_VIOLATED"
            elif self.latent_violations and self.status == "UNPROVEN":
                self.k4_status = "LATENT_VIOLATED"
            else:
                self.k4_status = self.status

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "k4_status": self.k4_status,
            "obligations": self.obligations,
            "horn_rules_fired": self.horn_rules_fired,
            "explicit_violations": self.explicit_violations,
            "latent_violations": self.latent_violations,
        }


_JAVA_FILE_WRITE_SINK_RE = re.compile(
    r"\b(?:new\s+FileOutputStream\s*\(|new\s+FileWriter\s*\(|new\s+RandomAccessFile\s*\(|"
    r"Files\.write\s*\(|FileUtils\.write(?:StringToFile|ByteArrayToFile)\s*\(|openFileOutput\s*\()"
)
_JAVA_FILE_WRITE_GUARD_RE = re.compile(
    r"(?:\bgetCanonicalPath\s*\(|\bnormalize\s*\(\s*\)|\.contains\s*\(\s*\"\.\.\"\s*\)|"
    r"\.replace\s*\(\s*\"\.\.\"\s*,|\bFilenameUtils\.getName\s*\(|"
    r"\bDIRECTORY_DCIM\b|\bDIRECTORY_PICTURES\b|\bMediaStore\.Images\b|\bcreateTempFile\s*\()"
)
_JAVA_HEADER_STR_PARAM_RE = re.compile(r"\bString\s+([A-Za-z_$][\w$]*)\b")
_JAVA_FILE_CONSTRUCT_RE = re.compile(
    r"(?:\bFile\s+([A-Za-z_$][\w$]*)\s*=\s*)?new\s+File\s*\(([^;\n]{1,180})\)"
)


def _has_arbitrary_file_write_flow(code: str) -> bool:
    """Data-flow verified Java arbitrary file write (e.g. `Storage.saveFile(String fileName, byte[] data)`).

    Fires when a dynamic `String` parameter (or untrusted Intent/bridge string) flows directly into
    `new File(...)` / `FileOutputStream` / `FileWriter` / `Files.write` / `openFileOutput` without
    canonical-path confinement or `..` traversal filtering, excluding ZipSlip & fixed DCIM saves.
    """
    if not _JAVA_FILE_WRITE_SINK_RE.search(code):
        return False
    if _JAVA_FILE_WRITE_GUARD_RE.search(code):
        return False
    if _ZIP_SLIP_ENTRY_RE.search(code):
        return False  # Handled by zip_slip_unvalidated_entry

    header = code[: code.find("{")] if "{" in code else code[:240]
    if re.search(r"\bextractFileFromZip\s*\(", header):
        return False
    tainted: set[str] = set(_JAVA_HEADER_STR_PARAM_RE.findall(header))
    for m in re.finditer(
        r"\b(?:String\s+)?([A-Za-z_$][\w$]*)\s*=\s*[^;\n]*(?:getStringExtra|getQueryParameter|getDataString|optString|getString)\s*\(",
        code,
    ):
        tainted.add(m.group(1))
    if not tainted:
        return False

    file_vars: set[str] = set()
    for fm in _JAVA_FILE_CONSTRUCT_RE.finditer(code):
        fvar = fm.group(1) or ""
        fargs = fm.group(2)
        if any(re.search(rf"\b{re.escape(tv)}\b", fargs) for tv in tainted):
            if not re.search(r"new\s+File\s*\(\s*[^;\n]*\)\s*\.getName\s*\(", code):
                if fvar:
                    file_vars.add(fvar)
                else:
                    return True

    all_tainted_targets = tainted | file_vars
    for sm in re.finditer(
        r"\b(?:new\s+FileOutputStream|new\s+FileWriter|new\s+RandomAccessFile|Files\.write|"
        r"FileUtils\.write(?:StringToFile|ByteArrayToFile)|openFileOutput)\s*\(([^;\n]{1,180})\)",
        code,
    ):
        sargs = sm.group(1)
        if any(re.search(rf"\b{re.escape(tv)}\b", sargs) for tv in all_tainted_targets):
            return True
    return False


_SCHEMA_MIGRATION_METHODS: frozenset[str] = frozenset(
    {"onCreate", "onUpgrade", "onDowngrade", "checkIfColumnExists"}
)
_PROVIDER_WHERE_CONCAT_RE = re.compile(
    r"\b(?:db|mDb|database|writableDatabase|readableDatabase|sDb)\s*\.\s*(?:delete|update|query)\s*\("
    r"[^;]{0,320}\+\s*(?:\([^;]{0,120}\b(?:where|selection)\b|[a-z]\w*\.(?:getPathSegments|getLastPathSegment)|where\b|selection\b)",
    re.DOTALL,
)
_PROVIDER_QB_UNVALIDATED_RE = re.compile(
    r"\bSQLiteQueryBuilder\b[\s\S]{0,1600}?\.query\s*\([^;]{0,240}\b(?:selection|sortOrder)\b"
)
_PROVIDER_WHERE_GUARD_RE = re.compile(
    r"\b(?:verifyWhere|SQLiteTokenizer|setStrict\s*\(\s*true\s*\)|setStrictGrammar\s*\(\s*true\s*\))\b"
)
_NIO_RESOLVE_NORMALIZE_RE = re.compile(
    r"\b([A-Za-z_$][\w$]*)\s*\.\s*resolve\s*\(\s*([A-Za-z_$][\w$]*)\s*\)\s*\.\s*normalize\s*\(\s*\)"
)
_JS_TEMPLATE_EXEC_RE = re.compile(
    r"\b(?:execSync|exec|spawnSync)\s*\(\s*`[^`]{0,240}\$\{\s*([A-Za-z_$][\w$]*)\s*\}[^`]*`"
)
_JS_SHELL_SANITIZER_RE = re.compile(
    r"\b(?:sanitizeShellString|shellEscape|escapeshellarg|escapeShell|quote)\s*\(",
    re.IGNORECASE,
)
_JS_LOCAL_DECL_RE = re.compile(
    r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*([^;\n]+)"
)
_JS_REASSIGN_RE = re.compile(r"\b([A-Za-z_$][\w$]*)\s*(?:=|\+=|\-=)\s*(?!=)")
_JS_SAFE_NUMERIC_CALL_RE = re.compile(
    r"^(?:parseInt|parseFloat|Number|Boolean|Math\.(?:floor|ceil|round|trunc|abs))\s*\(.*\)$"
)
_JS_SAFE_LITERAL_RE = re.compile(
    r"""^(?:\d+(?:\.\d+)?|true|false|'(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*")$"""
)


def _split_js_top_level_ternary(expr: str) -> tuple[str, str] | None:
    """Split `cond ? a : b` at the outermost top-level `?` and matching `:`."""
    depth_paren = 0
    depth_brack = 0
    depth_brace = 0
    quote: str | None = None
    escape = False
    q_idx = -1
    q_nest = 0
    for i, ch in enumerate(expr):
        if escape:
            escape = False
            continue
        if quote is not None:
            if ch == "\\":
                escape = True
            elif ch == quote:
                quote = None
            continue
        if ch in ("'", '"', "`"):
            quote = ch
        elif ch == "(":
            depth_paren += 1
        elif ch == ")":
            depth_paren = max(0, depth_paren - 1)
        elif ch == "[":
            depth_brack += 1
        elif ch == "]":
            depth_brack = max(0, depth_brack - 1)
        elif ch == "{":
            depth_brace += 1
        elif ch == "}":
            depth_brace = max(0, depth_brace - 1)
        elif depth_paren == 0 and depth_brack == 0 and depth_brace == 0:
            if ch == "?":
                if q_idx == -1:
                    q_idx = i
                else:
                    q_nest += 1
            elif ch == ":" and q_idx != -1:
                if q_nest == 0:
                    return expr[q_idx + 1 : i].strip(), expr[i + 1 :].strip()
                q_nest -= 1
    return None


def _is_js_template_exec_provably_safe(code: str, match: re.Match[str]) -> bool:
    """Return True only when every `${...}` inside `exec(\`...\`)` is provably
    a numeric coercion, hardcoded literal, literal-only ternary, or template
    built strictly from those safe expressions (zero shell-injection surface).
    """
    matched_text = match.group(0)
    bt_start = matched_text.find("`")
    bt_end = matched_text.rfind("`")
    if bt_start == -1 or bt_end <= bt_start:
        return False
    tpl_body = matched_text[bt_start + 1 : bt_end]
    interps = re.findall(r"\$\{([^}]+)\}", tpl_body)
    if not interps:
        return True

    prefix = code[: match.start()]
    bindings: dict[str, str] = {}
    assign_counts: dict[str, int] = {}
    for dm in _JS_LOCAL_DECL_RE.finditer(prefix):
        var_name = dm.group(1)
        rhs = dm.group(2).strip()
        bindings[var_name] = rhs
        assign_counts[var_name] = assign_counts.get(var_name, 0) + 1
    for rm in _JS_REASSIGN_RE.finditer(prefix):
        vn = rm.group(1)
        if vn in bindings:
            assign_counts[vn] = assign_counts.get(vn, 0) + 1
    # Note: a single `const x = ...` matches both _JS_LOCAL_DECL_RE and _JS_REASSIGN_RE (count == 2).
    const_bindings = {k: v for k, v in bindings.items() if assign_counts.get(k, 0) <= 2}

    def _safe_expr(expr: str, depth: int = 0) -> bool:
        if depth > 4:
            return False
        s = expr.strip()
        while s.startswith("(") and s.endswith(")"):
            inner = s[1:-1].strip()
            if inner.count("(") == inner.count(")"):
                s = inner
            else:
                break
        if not s:
            return False
        if _JS_SAFE_LITERAL_RE.match(s):
            return True
        if _JS_SAFE_NUMERIC_CALL_RE.match(s):
            return True
        if s.startswith("`") and s.endswith("`") and len(s) >= 2:
            sub_interps = re.findall(r"\$\{([^}]+)\}", s[1:-1])
            return all(_safe_expr(si, depth + 1) for si in sub_interps)
        tern = _split_js_top_level_ternary(s)
        if tern is not None:
            return _safe_expr(tern[0], depth + 1) and _safe_expr(tern[1], depth + 1)
        if re.match(r"^[A-Za-z_$][\w$]*$", s) and s in const_bindings:
            return _safe_expr(const_bindings[s], depth + 1)
        return False

    return all(_safe_expr(e) for e in interps)

_PHP_AUTH_ENTITY_RE = re.compile(r"\$([a-zA-Z_]\w*)\s*=\s*\$this->get([A-Z]\w*)\s*\(\s*\)")
_PHP_FORM_VALUES_RE = re.compile(
    r"\$([a-zA-Z_]\w*)\s*=\s*(?:\$this->request->getValues\s*\(\s*\)|\$request->(?:all|post|input)\s*\(\s*\)|\$_POST\b)"
)
_C_PTR_PARAM_RE = re.compile(r"\b(?:const\s+)?(?:unsigned\s+)?(?:char|uint8_t|void)\s*\*\s*([A-Za-z_]\w*)\b")
_GRADLE_TEMPLATE_EXPORT_RE = re.compile(r"fromResources?\s*\([^;\n)]{1,120}\.gradle\.tmpl['\"]")


def _is_c_param_null_checked(param: str, text: str) -> bool:
    ep = re.escape(param)
    return bool(
        re.search(
            rf"(?:(?<![>.])\b{ep}\s*(?:==|!=)\s*(?:NULL|nullptr|0)\b|"
            rf"(?:NULL|nullptr|0)\s*(?:==|!=)\s*(?<![>.])\b{ep}\b|"
            rf"!\s*(?<![>.])\b{ep}\b|"
            rf"if\s*\(\s*(?<![>.])\b{ep}\s*\)|"
            rf"\bassert\s*\(\s*(?<![>.])\b{ep}\b)",
            text,
        )
    )


_C_ANY_PTR_PARAM_RE = re.compile(r"\b(?:struct\s+)?[A-Za-z_]\w*\s*\*+\s*([A-Za-z_]\w*)\b")


def _is_c_param_precondition_null_guard(param: str, text: str) -> bool:
    """Return True if `param` itself (not `*param` out-deref) has an early-exit NULL precondition guard."""
    ep = re.escape(param)
    return bool(
        re.search(
            rf"\bif\s*\([^;\n]{{0,120}}(?:(?<![>.*])\b{ep}\s*==\s*(?:NULL|nullptr|0)\b|"
            rf"(?:NULL|nullptr|0)\s*==\s*(?<![>.*])\b{ep}\b|"
            rf"!\s*(?<![>.*])\b{ep}\b)[^;\n]{{0,120}}\)\s*(?:\{{[^\}}]{{0,160}}|[^;\n]{{0,80}})\b(?:return|goto)\b",
            text,
            re.DOTALL,
        )
    )


def _has_c_partial_null_guard_deref(code: str) -> bool:
    """Detect non-static C APIs that NULL-check some pointer param precondition yet dereference an unchecked string param."""
    brace = code.find("{")
    if brace == -1:
        return False
    header, body = code[:brace], code[brace + 1 :]
    paren_start = header.rfind("(")
    # Static internal helpers rely on internal caller invariants (and often use assert/realloc patterns).
    if re.search(r"\bstatic\b", header[:paren_start] if paren_start != -1 else header):
        return False
    param_list = header[paren_start + 1 :] if paren_start != -1 else header
    ptr_params = _C_PTR_PARAM_RE.findall(param_list)
    if not ptr_params:
        return False
    if not re.search(r"\b(?:NULL|nullptr)\b", body):
        return False
    # True partial-guard asymmetry requires at least one pointer param to have a real early-exit NULL precondition guard.
    all_ptr_params = _C_ANY_PTR_PARAM_RE.findall(param_list)
    checked_params = {p for p in all_ptr_params if _is_c_param_precondition_null_guard(p, body)}
    if not checked_params:
        return False
    has_len_param = bool(
        re.search(r"\b(?:size_t|ssize_t|uint(?:32|64)_t|unsigned\s+int|int|long)\s+[A-Za-z_]*?(?:len|length|size|count)\b", param_list, re.IGNORECASE)
    )
    for p in ptr_params:
        sink_m = re.search(
            rf"\b(strlen|strcpy|strncpy|strcat|strdup|cJSON_strdup|memcpy|strcmp)\s*\([^;\n]*(?<![>.])\b{re.escape(p)}\b",
            body,
        )
        if sink_m is None:
            continue
        if sink_m.group(1) == "memcpy" and has_len_param:
            continue
        prefix = body[: sink_m.start()]
        # Skip if `p` was reassigned before the sink (e.g. `p = realloc(p, ...)` / `n = newn`).
        if re.search(rf"(?<![=!<>])\b{re.escape(p)}\s*=(?!=)", prefix):
            continue
        if not _is_c_param_null_checked(p, prefix):
            return True
    return False


def _is_bounded_total_alloc_segmented_memcpy(code: str) -> bool:
    """Detect safe C two-pass segmented copy: cap total <= MAX, alloc(total [+ 1]), reset total = 0, memcpy segments."""
    cap_m = re.search(
        r"if\s*\(\s*([A-Za-z_]\w*)\s*(?:>|>=)\s*([A-Z][A-Z0-9_]{2,}|\d+)\s*\)\s*(?:\{[^\}]{0,220}|[^;\n]{0,120})\b(?:goto|return|break)\b",
        code,
        re.DOTALL,
    )
    if not cap_m:
        return False
    total_var = cap_m.group(1)
    et = re.escape(total_var)
    has_alloc = bool(re.search(rf"\b(?:safe|x)?(?:m|c|re)alloc\s*\([^;\n]*\b{et}\b", code))
    has_reset = bool(re.search(rf"\b{et}\s*=\s*0\s*;", code))
    has_seg_copy = bool(re.search(rf"\bmemcpy\s*\([^;\n]*\+\s*{et}\b", code))
    return has_alloc and has_reset and has_seg_copy


def _is_matched_alloc_len_memcpy(code: str) -> bool:
    """Detect safe C idiom: `dst = *alloc*(len [+ const]); if (dst == NULL) return; memcpy(dst, src, len)`.

    Every memcpy/memmove in the function must copy at most the exact variable `len` allocated
    for `dst` (without multiplicative overflow in the alloc expression) and guard `dst` against NULL.
    """
    copies = list(
        re.finditer(
            r"\b(?:memcpy|memmove)\s*\(\s*([A-Za-z_]\w*)\s*,\s*[^,;\n]+?,\s*([A-Za-z_]\w*)\s*\)",
            code,
        )
    )
    if not copies:
        return False
    for cm in copies:
        dst_v, len_v = cm.group(1), cm.group(2)
        ed, el = re.escape(dst_v), re.escape(len_v)
        alloc_m = re.search(
            rf"\b{ed}\s*=\s*(?:\([^;\n]{{1,40}}\)\s*)?[A-Za-z_]\w*alloc\w*\s*\(\s*{el}(?:\s*\+\s*\d+)?\s*\)",
            code,
        )
        if not alloc_m or alloc_m.start() >= cm.start():
            return False
        between = code[alloc_m.end() : cm.start()]
        if not re.search(rf"\b(?:if\s*\(\s*!\s*{ed}\b|{ed}\s*(?:==|!=)\s*(?:NULL|nullptr|0)\b)", between):
            return False
    return True


def _has_php_mvc_idor_param_mismatch(code: str) -> bool:
    """Detect Controller actions loading `$entity = $this->getEntity()` but mutating `$values['entity_id']`."""
    em = _PHP_AUTH_ENTITY_RE.search(code)
    vm = _PHP_FORM_VALUES_RE.search(code)
    if em is None or vm is None:
        return False
    entity_var, entity_type = em.group(1), em.group(2).lower()
    vals_var = vm.group(1)
    id_key = f"{entity_type}_id"
    return bool(
        re.search(
            rf"->\s*(?:add|update|remove|delete|save|create|set|assign|grant)\w*\s*\([^;\n]*\${re.escape(vals_var)}\s*\[\s*['\"]{re.escape(id_key)}['\"]\s*\]",
            code,
            re.IGNORECASE,
        )
        and entity_var != vals_var
    )


def evaluate_hoare_k3_logic(
    code: str,
    signals: list[str],
    causal: CausalReport,
    *,
    method_name: str = "",
    is_exposed_entry: bool = False,
    context: dict[str, Any] | None = None,
    prescreen_mask: int | None = None,
) -> LogicVerdict:
    """Evaluate Hoare safety obligations in Kleene's 3-valued logic K3 + RoleCast/Quantifier rules."""
    ctx = context or {}
    _pm = prescreen_mask
    ssa_verified_guards: set[str] = set(ctx.get("ir_ssa_verified_guards") or ())
    explicit_violations: list[str] = []
    if _pm is None or (_pm & 0x3F):
        for _ev_idx, (name, pat) in enumerate(_EXPLICIT_VIOLATION_PATTERNS):
            if _pm is not None and not (_pm & (1 << _ev_idx)):
                continue
            if pat.search(code) and not (
                name == "sql_string_concat"
                and (
                    method_name in _SCHEMA_MIGRATION_METHODS
                    or bool(re.search(r"\b(?:sqlEscapeString|escapeSql|quoteColumn|quoteIdentifier|quoteTableName|quoteName|escapeId|escapeIdentifier)\s*\(", code))
                )
            ):
                explicit_violations.append(name)

    # Android ContentProvider dynamic WHERE/selection concatenation or unvalidated SQLiteQueryBuilder forwarding
    if "sql_provider" in signals and method_name not in _SCHEMA_MIGRATION_METHODS:
        is_private_provider_helper_guarded = bool(
            ctx.get("file_has_provider_where_guard")
            and re.match(r"\s*(?:\d+\s*:\s*)?(?:@\w+(?:\([^)]*\))?\s+)*private\b", code)
        )
        if not _PROVIDER_WHERE_GUARD_RE.search(code) and not is_private_provider_helper_guarded:
            if _PROVIDER_WHERE_CONCAT_RE.search(code) or (is_exposed_entry and _PROVIDER_QB_UNVALIDATED_RE.search(code)):
                explicit_violations.append("content_provider_sql_where_concat")

    # Java NIO Path.resolve(entry).normalize().startsWith(base) bypass when entry is absolute or equals base
    nio_m = _NIO_RESOLVE_NORMALIZE_RE.search(code) if (_pm is None or (_pm & (1 << 6))) else None
    if nio_m and f".startsWith({nio_m.group(1)})" in code:
        if not re.search(r"\b(?:isAbsolute|getCanonicalPath|getCanonicalFile|toRealPath)\s*\(", code):
            explicit_violations.append("nio_resolve_missing_is_absolute_guard")

    # JS template-literal OS command interpolation without shell sanitization
    if "command_exec" in signals and "escape" not in ssa_verified_guards:
        for jm in _JS_TEMPLATE_EXEC_RE.finditer(code):
            interp_var = jm.group(1)
            prefix = code[: jm.start()]
            if (
                not _JS_SHELL_SANITIZER_RE.search(prefix)
                and " Sanitized" not in interp_var
                and "sanitized" not in interp_var.lower()
                and not _is_js_template_exec_provably_safe(code, jm)
            ):
                explicit_violations.append("js_template_cmd_injection")
                break

    # Glob deny-list bypass (`matchBase: true` fails to match multi-segment directory patterns)
    if (ctx.get("file_glob_matchbase_true") or ((_pm is None or (_pm & (1 << 7))) and re.search(r"\bmatchBase\s*:\s*true\b", code))) and (
        "fs.deny" in code or "isMatch(" in code
    ):
        explicit_violations.append("glob_deny_matchbase_bypass")

    # C/C++ partial NULL-guard asymmetry before string/memory dereference
    if ("unsafe_mem_copy" in signals or "alloc_lifecycle" in signals) and _has_c_partial_null_guard_deref(code):
        explicit_violations.append("partial_null_guard_deref")

    # PHP MVC IDOR: URL-authorized resource vs raw POST body resource_id in Model mutation
    if (_pm is None or (_pm & (1 << 8))) and _has_php_mvc_idor_param_mismatch(code):
        explicit_violations.append("mvc_idor_param_source_mismatch")

    # PHP SessionHandler::read missing session expiry (`expire_at` / `ttl` / `lifetime`) check
    if method_name == "read" and re.search(r"\$this->db->table\s*\([^)]*\)\s*->\s*eq\s*\(\s*['\"]id['\"]\s*,\s*\$session", code):
        if not re.search(r"\b(?:expire|expires|expired|ttl|lifetime|valid_until)\w*\b", code, re.IGNORECASE):
            explicit_violations.append("session_read_missing_expiry_check")

    # Symmetric 1-hop derived sink wrapper caller passing unsanitized dynamic argument
    if ctx.get("unsanitized_derived_sink_flow"):
        has_whitelist_deser_or_sql_guard = bool(
            re.search(
                r"\b(?:[A-Z]\w*ObjectInputStream|ObjectInputFilter|SQLiteTokenizer|verifyWhere|escapeshellarg|isShellSafe)\b",
                code,
            )
            and "new ObjectInputStream" not in code
        )
        if not has_whitelist_deser_or_sql_guard:
            explicit_violations.append("unsanitized_wrapper_sink_flow")

    # Build-script / Groovy code template export without string escaping
    if (_pm is None or (_pm & (1 << 9))) and _GRADLE_TEMPLATE_EXPORT_RE.search(code) and ".add(" in code and not re.search(r"\b(?:sanitize|escape)\w*\s*\(", code, re.IGNORECASE):
        explicit_violations.append("template_code_unescaped_export")

    # Android/Java Untrusted ObjectInputStream.readObject() without ObjectInputFilter or custom resolveClass subclass
    if "deserialization_reflect" in signals and re.search(r"\bObjectInputStream\b", code) and re.search(r"\.readObject\s*\(", code):
        if not re.search(r"\b(?:ObjectInputFilter|setObjectInputFilter|resolveClass|ValidatingObjectInputStream|Whitelist|Allowlist)\b", code, re.IGNORECASE):
            # Exclude standard Java Serializable field-restoration callbacks (`private void readObject(ObjectInputStream in)`)
            # unless the callback itself invokes a dangerous gadget sink (reflection/exec/JNDI/file-write).
            _is_benign_serializable_hook = bool(
                re.search(r"\bprivate\s+void\s+readObject\s*\(\s*(?:final\s+)?ObjectInputStream\b", code)
                and "new ObjectInputStream" not in code
                and not re.search(
                    r"\b(?:Runtime\.getRuntime|ProcessBuilder|Method\.invoke|\.invoke\s*\(|Class\.forName|InitialContext|lookup\s*\(|FileOutputStream|FileWriter|RandomAccessFile|ScriptEngine)\b",
                    code,
                )
            )
            if not _is_benign_serializable_hook:
                explicit_violations.append("java_unfiltered_object_deserialization")

    # P0: Java ScriptEngine.eval(...) dynamic script execution (CWE-94, e.g. Text4Shell / Nashorn / Rhino)
    if re.search(r"\bScriptEngine(?:Manager)?\b", code) and re.search(
        r"\.eval\s*\(\s*(?![\"'][^\"']*[\"']\s*[,)])", code
    ):
        if not re.search(r"\b(?:ClassFilter|ScriptEngineFilter|ScriptSandbox|ALLOWED_SCRIPTS)\b", code):
            explicit_violations.append("java_script_engine_eval")

    # P3: PHP 5-arg mail($to, $subject, $msg, $headers, $additional_params) dynamic 5th param (CWE-88)
    # Note: escapeshellcmd() does NOT neutralize sendmail option injection (-OQueueDirectory / -X).
    if "command_exec" in signals and re.search(
        r"@?\bmail\s*\((?:[^;\n,]+,){4}[^;\n)]*\$", code
    ):
        if not re.search(r"\b(?:escapeshellarg|isShellSafe|allowlist|whitelist)\b", code, re.IGNORECASE):
            explicit_violations.append("php_mail_arg_injection")

    # Archive/Path validator checking ONLY prefix `startsWith("../")` / `startsWith("..\\")` (bypassed by `dir/../../etc`)
    if (_pm is None or (_pm & (1 << 10))) and re.search(r'startsWith\s*\(\s*"\.\.[\\/]"', code):
        if not re.search(r'(?:\.contains\s*\(\s*"\.\."|\b(?:getCanonicalPath|getCanonicalFile|toRealPath|normalize)\s*\(|\.split\s*\(\s*"/")', code):
            explicit_violations.append("incomplete_dotdot_prefix_only_guard")

    # Android hardcoded `/data/data/` prefix check (bypassed via multi-user `/data/user/0/<pkg>/` alias or symlinks)
    if (_pm is None or (_pm & (1 << 11))) and re.search(r'(?:startsWith|contains)\s*\(\s*"/data/data/?"\s*\)', code):
        if not re.search(r'(?:/data/user|getDataDir\s*\(|dataDir\b|getCanonicalPath\s*\()', code):
            explicit_violations.append("hardcoded_android_data_dir_bypass")

    # Android external `file://` URI scheme upload/forwarding without canonical sandbox dataDir confinement
    if (_pm is None or (_pm & (1 << 12))) and re.search(r'(?:SCHEME_FILE\s*\.\s*equals|"file"\s*\.\s*equals(?:IgnoreCase)?)\s*\([^;\n)]{1,80}getScheme\s*\(', code):
        if re.search(r"\.getPath\s*\(", code) and not re.search(r"\b(?:getCanonicalPath|getCanonicalFile|toRealPath|getDataDir|dataDir)\b", code):
            explicit_violations.append("unvalidated_file_scheme_uri_upload")

    # Android CWE-927 Implicit + Mutable PendingIntent Hijacking (empty/action-only Intent + missing FLAG_IMMUTABLE)
    if "mutable_pending_intent" in signals and "pending_intent_immutable" not in ssa_verified_guards and "FLAG_IMMUTABLE" not in code:
        for im in re.finditer(r'\b(?:Intent\s+)?([A-Za-z_$][\w$]*)\s*=\s*(?:new\s+)?Intent\s*\(\s*(?:"[^"]*"|[A-Z][A-Z0-9_.]*)?\s*\)', code):
            ivar = im.group(1)
            if re.search(rf"\bPendingIntent\.get(?:Activity|Broadcast|Service|ForegroundService)\s*\([^;]*\b{re.escape(ivar)}\b", code):
                if not re.search(rf"\b{re.escape(ivar)}\s*\.\s*(?:setComponent|setClass|setClassName|setPackage)\s*\(", code):
                    explicit_violations.append("implicit_mutable_pending_intent")
                    break

    # v2.6.0 Native Dalvik `.smali` pre-extracted K3 violations
    for sv in ctx.get("smali_explicit_violations") or ():
        if sv not in explicit_violations:
            explicit_violations.append(sv)

    # v2.6.0 (1) Jadx decompiled StringBuilder + Runtime.exec / ProcessBuilder OS command execution
    _unexp_unpierced_top = bool(
        ctx.get("manifest_explicitly_unexported")
        and not ctx.get("reachable_via_unvalidated_intent_router")
        and "ir_ssa_cross_component_ipc_taint_to_sink" not in (ctx.get("ir_ssa_explicit_violations") or ())
    )
    if "command_exec" in signals and not _unexp_unpierced_top and "escape" not in ssa_verified_guards and "StringBuilder" in code and ".append(" in code:
        _cmd_exec_m = re.search(r"\b(?:exec\s*\([^;\n]{0,80}toString\s*\(|ProcessBuilder\s*\()", code)
        if _cmd_exec_m:
            _sb_pos = code.find("StringBuilder")
            _sb_before_cmd = _sb_pos != -1 and _sb_pos < _cmd_exec_m.start()
            _has_ipc_src = bool(re.search(r"\b(?:getQueryParameter|getStringExtra|getData|getIntent)\b", code))
            _has_readline_src = bool(re.search(r"\breadLine\b", code)) and not bool(
                re.search(r"\.get(?:Input|Error)Stream\s*\(", code)
            )
            if _sb_before_cmd and (_has_ipc_src or _has_readline_src):
                if not re.search(r"\b(?:sanitize|escape|allowlist|whitelist|Pattern\.matches)\b", code, re.IGNORECASE):
                    explicit_violations.append("jadx_stringbuilder_command_exec")

    # v2.6.0 (2) Android Intent Redirection (`(Intent) getParcelableExtra(...)` / Jadx fallback multi-line cast / `Intent.parseUri(...)` -> `startActivity`/`startService`/`sendBroadcast`)
    if (_pm is None or (_pm & (1 << 13))) and (
        (
            re.search(r"\(\s*(?:android\.content\.)?Intent\s*\)[^;]{0,140}\bgetParcelableExtra\s*\(|\bIntent\.parseUri\s*\(", code)
            or ("getParcelableExtra(" in code and "(android.content.Intent)" in code)
        )
        and re.search(r"\b(?:startActivity(?:ForResult)?|startService|startForegroundService|sendBroadcast)\s*\(", code)
    ):
        if not re.search(r"\b(?:getComponent\s*\(\s*\)|getClassName\s*\(\s*\)|ALLOWED_COMPONENTS|isTrustedComponent)\b", code):
            explicit_violations.append("android_intent_redirection")

    # v2.6.0 (3) Android `setResult(..., getIntent()/data)` Grant-URI-Permission ContentProvider Leak
    if (
        ctx.get("manifest_has_grant_uri_provider")
        and (is_exposed_entry or ctx.get("component_class_exported") or ctx.get("exported"))
        and "uri_grant_cleared" not in ssa_verified_guards
    ):
        if re.search(r"\bsetResult\s*\([^;\n]{0,60},\s*(?:getIntent\s*\(\s*\)|data\b)\s*\)", code):
            if not re.search(r"\bremoveFlags\s*\([^)]*FLAG_GRANT_READ_URI_PERMISSION|\bsetFlags\s*\(\s*0\s*\)", code):
                explicit_violations.append("android_set_result_uri_grant_leak")

    # v2.6.0 (4) DeepLink / CookieJar Weak Host Suffix (`endsWith(BASE_DOMAIN)` without `.` boundary) or `.contains("domain")` Bypass
    weak_host_m = (
        re.search(
            r"""\b(?:host|authority|domain|domainSpec|getHost\s*\(\s*\))\b[^;\n]{0,60}?\.(endsWith|contains)\s*\(\s*("[^"]+"|[A-Za-z_][\w.]*)\s*\)""",
            code,
        )
        if (_pm is None or (_pm & (1 << 14)))
        else None
    )
    if weak_host_m:
        op_kind = weak_host_m.group(1)
        arg_expr = weak_host_m.group(2).strip()
        is_dot_anchored = arg_expr.startswith('".') or arg_expr.startswith('".$')
        has_strong_auth_fn = bool(re.search(r"\b(?:isWikimediaAuthority|isTrustedHost|isAllowedHost|verifyHost)\s*\(", code))
        # Check if AndroidManifest `<data android:host="*.domain"/>` already restricts all deeplinks on outer `intent.data`
        dls = ctx.get("deeplinks") or []
        manifest_hosts_restricted = (
            op_kind == "endsWith"
            and "getQueryParameter" not in code
            and bool(dls)
            and all(
                ("://" in str(d) and str(d).split("://", 1)[1].split("/", 1)[0].split(":", 1)[0] not in {"", "*"})
                for d in dls
            )
        )
        if not is_dot_anchored and not has_strong_auth_fn and not manifest_hosts_restricted:
            if op_kind == "contains" or not re.search(r"""\.endsWith\s*\(\s*"\.""", code):
                explicit_violations.append("deeplink_weak_host_suffix_or_contains_bypass")

    # v2.6.0 (5) WebView `shouldInterceptRequest` / `WebViewClient` Wildcard CORS (`Access-Control-Allow-Origin: *`) SOP Bypass
    if (_pm is None or (_pm & (1 << 15))) and re.search(r"""["']Access-Control-Allow-Origin["']\s*,\s*["']\*["']""", code):
        # Do not flag standard HTTP backend response headers or JS/TS file-level `<top-level>` utility modules as WebView SOP bypass
        _is_backend_http_cors = (
            method_name == "<top-level>"
            or (
                bool(re.search(r"""\b(?:res|response|ctx|reply)\.(?:setHeader|header|set)\s*\(\s*["']Access-Control-Allow-Origin["']""", code))
                and not re.search(r"\b(?:WebResourceResponse|shouldInterceptRequest|WebView)\b", code)
            )
        )
        if not _is_backend_http_cors:
            explicit_violations.append("webview_cors_wildcard_response")

    # v2.6.0 (6) WebView `shouldInterceptRequest` Unvalidated Local `FileInputStream` Disclosure
    if "WebResourceResponse" in code and "FileInputStream" in code and re.search(r"\b(?:getPath|getUrl)\s*\(", code):
        if not re.search(r"\b(?:getCanonicalPath|getCanonicalFile|toRealPath|WebViewAssetLoader)\b", code):
            explicit_violations.append("webview_intercept_unvalidated_file_stream")

    # v2.6.0 (7) WebView `@JavascriptInterface` Callback / Script Interpolation Injection (`evaluateJavascript` / `callbackScript = "${payload.callback}(..."`)
    if (
        ctx.get("jsbridge_reaches_eval_js")
        or ((_pm is None or (_pm & (1 << 16))) and (re.search(r'callbackScript\s*=\s*"\$\{[A-Za-z0-9_.]+callback\}\s*\(', code)
        or (
            re.search(r"\bevaluateJavascript\s*\(|\bloadUrl\s*\(\s*\"javascript:", code)
            and re.search(r"""(?:"javascript:[^"\n]*\"\s*\+\s*[A-Za-z_$]|evaluateJavascript\s*\(\s*"[^"\n]*\"\s*\+\s*[A-Za-z_$])""", code)
        )))
    ):
        if not re.search(r"\b(?:externalAuthSetToken|ALLOWED_CALLBACKS|JSONObject\.quote|escapeEcmaScript)\b", code):
            explicit_violations.append("jsbridge_evaluate_js_injection")

    # v2.6.0 (8) WebView `@JavascriptInterface` Direct Dangerous Native Sink (`readAttachment`, `File`, `exec`, `parseUri`)
    if ctx.get("jsbridge_reaches_dangerous_sink") or (
        "@JavascriptInterface" in code
        and re.search(r"\b(?:FileUtils\.readFileToString|FileInputStream|FileOutputStream|Runtime\.getRuntime|ProcessBuilder|Intent\.parseUri)\b", code)
    ):
        if not re.search(r"\b(?:getCanonicalPath|isTrustedOrigin|hasSameOrigin|addWebMessageListener)\b", code):
            explicit_violations.append("jsbridge_exposed_dangerous_sink")

    # v2.6.0 (9) Exported / Cross-Component DeepLink -> Untrusted WebView URL/HTML Load or Router Forwarding
    is_routed_target = bool(ctx.get("reachable_via_unvalidated_intent_router"))
    routes_to_wv = bool(ctx.get("routes_unvalidated_uri_to_webview_target"))
    has_strong_wv_host_guard = "host" in ssa_verified_guards or (
        (_pm is None or bool(_pm & (1 << 17)))
        and bool(
        re.search(
            r"""\b(?:isWikimediaAuthority|isTrustedHost|isAllowedHost|verifyHost|validateHost)\s*\(|\b(?:host|authority)\s*(?:==|!=)\s*"[A-Za-z0-9.-]+"|\b"[A-Za-z0-9.-]+"\s*\.equals(?:IgnoreCase)?\s*\([^;\n]{0,60}\b(?:getHost|getAuthority|host|authority)\b""",
            code,
        )
    )
    )
    if not has_strong_wv_host_guard:
        if routes_to_wv and (is_exposed_entry or ctx.get("exported") or ctx.get("deeplinks")):
            explicit_violations.append("webview_deeplink_untrusted_load")
        elif "webview_config" in signals and re.search(r"\b(?:loadUrl|loadData|loadDataWithBaseURL|postUrl)\s*\(", code):
            has_untrusted_wv_arg = bool(
                is_routed_target
                or re.search(r"\b(?:getIntent|getData|getStringExtra|getQueryParameter|intent\s*\??\.\s*data|getText\s*\(\s*\))\b", code)
            )
            # Exclude constant literal `loadUrl("https://...")` or `loadUrl("file:///android_asset/...")`
            has_html_sanitizer = bool(
                not re.search(r"\b(?:loadUrl|postUrl)\s*\(", code)
                and re.search(r"\b(?:Jsoup\.clean|escapeHtml|escapeHtml4|htmlEncode)\s*\(", code)
            )
            has_non_literal_load = not has_html_sanitizer and bool(
                re.search(r"""\b(?:loadUrl|loadData|loadDataWithBaseURL|postUrl)\s*\(\s*(?!["'])[A-Za-z_$]""", code)
            )
            is_explicitly_unexported_unrouted = bool(
                ctx.get("manifest_explicitly_unexported") and not is_routed_target
            )
            if has_untrusted_wv_arg and has_non_literal_load and not is_explicitly_unexported_unrouted and (
                is_exposed_entry
                or is_routed_target
                or ctx.get("exported")
                or ctx.get("deeplinks")
                or "setJavaScriptEnabled(true)" in code
                or "javaScriptEnabled = true" in code
            ):
                explicit_violations.append("webview_deeplink_untrusted_load")

    # Android ContentProvider DISPLAY_NAME / external filename joined into cacheDir/filesDir without basename/canonical confinement
    if "path_file_zip" in signals and re.search(r"\b(?:getFileNameFromContentProvider|DISPLAY_NAME)\b", code):
        if re.search(r"\bFile\s*\([^;\n]{0,80}(?:cacheDir|getCacheDir|filesDir|getFilesDir)\b", code):
            if not re.search(r"\b(?:getCanonicalPath|withFileNameSafe|sanitizeFileName|FilenameUtils\.getName)\b|File\s*\([^)]+\)\.(?:name|getName)\b", code):
                explicit_violations.append("provider_display_name_path_traversal")


    # Formal logic: universal-quantifier name (`*ForAll*`) vs existential loop (`return true` on first hit)
    if method_name and _QUANTIFIER_ALL_NAME_RE.search(method_name) and _LOOP_EARLY_TRUE_RE.search(code):
        explicit_violations.append("quantifier_mismatch_forall_implements_exists")

    # RoleCast: fail-open auth branch (`if (!IsSystemApp/VerifyPermission...) { return true; }`)
    if (_pm is None or (_pm & (1 << 18))) and _FAIL_OPEN_AUTH_RE.search(code):
        explicit_violations.append("fail_open_auth_return_true")

    # RoleCast: disjunctive version/legacy escape hatch on privileged API gate
    if (_pm is None or (_pm & (1 << 19))) and _DISJUNCTIVE_VERSION_GATE_RE.search(code):
        explicit_violations.append("relaxed_version_escape_auth_gate")

    # CPG / Memory safety: unchecked malloc/new(nothrow) directly copied into
    if (_pm is None or (_pm & (1 << 20))) and _UNCHECKED_MALLOC_COPY_RE.search(code):
        explicit_violations.append("unchecked_alloc_before_copy")

    # Data-mined C++ container safety: `.find(...)` dereferenced without `!= .end()` guard
    if (_pm is None or (_pm & (1 << 21))) and _UNCHECKED_FIND_DEREF_RE.search(code):
        explicit_violations.append("unchecked_find_iterator_deref")

    # CPG / Resource exhaustion: unbounded stream/loop growth without cumulative output cap
    if "unbounded_loop_growth" in signals and "stream_archive_decode" in signals:
        explicit_violations.append("unbounded_archive_inflate_loop")

    # Java/Android ZipSlip: data-flow verified ZipEntry.getName() -> File/FileOutputStream without canonical guard
    if (_pm is None or (_pm & (1 << 22))) and "path" not in ssa_verified_guards and _has_zip_slip_entry_name_flow(code):
        explicit_violations.append("zip_slip_unvalidated_entry")

    # Java/Android Arbitrary File Write: dynamic String path/filename -> File/FileOutputStream without canonical guard
    _unexp_unpierced = bool(
        ctx.get("manifest_explicitly_unexported")
        and not is_routed_target
        and "ir_ssa_cross_component_ipc_taint_to_sink" not in (ctx.get("ir_ssa_explicit_violations") or ())
    )
    if (_pm is None or (_pm & (1 << 23))) and "path" not in ssa_verified_guards and not _unexp_unpierced and _has_arbitrary_file_write_flow(code):
        explicit_violations.append("java_arbitrary_file_write")

    # Android Intent Redirection + FLAG_GRANT_READ/WRITE_URI_PERMISSION without caller verification
    if (
        "uri_grant_cleared" not in ssa_verified_guards
        and "intent_grant_benign_picker" not in ssa_verified_guards
        and (_pm is None or (_pm & (1 << 24))) and _GRANT_URI_FLAG_RE.search(code)
        and _INTENT_REDIRECT_SRC_RE.search(code)
        and not _CALLER_VERIFY_RE.search(code)
    ):
        explicit_violations.append("android_intent_grant_uri_redirect")

    # Java XXE: XML parser factory without disallow-doctype-decl / FEATURE_SECURE_PROCESSING
    if (
        (_pm is None or (_pm & (1 << 25))) and _XXE_FACTORY_RE.search(code)
        and not _XXE_GUARD_RE.search(code)
        and not _XXE_LITERAL_ROOT_WRAP_RE.search(code)
        and not is_xxe_dom_create_only(code)
    ):
        explicit_violations.append("java_xxe_insecure_factory")

    # Cold-path copy-loop offset / inverted overflow-branch invariant (EDK II CVE-2026-97631 style)
    if _pm is None or (_pm & (1 << 26)):
        from ..security_audit_v216 import detect_cold_path_loop_overflow
        _cold_loop = detect_cold_path_loop_overflow(code)
        if _cold_loop.get("detected"):
            explicit_violations.append("cold_path_loop_overflow")
            ctx["cold_path_loop_overflow"] = _cold_loop


    # v2.17.0 JS/TS 3-Label Prototype Pollution Automaton, Electron weak origin & Python K3 violations
    from ..polyglot_v217 import (
        detect_electron_weak_postmessage,
        detect_js_code_eval,
        detect_js_cwe88_argument_injection,
        detect_js_prototype_pollution,
        detect_python_k3_violations,
    )
    if "prototype_pollution" in signals or "postmessage_webview" in signals or "electron_ipc" in signals or ".origin" in code:
        _pp = detect_js_prototype_pollution(code, method_name=method_name, verified_guards=ssa_verified_guards)
        if _pp.get("detected"):
            explicit_violations.append("js_prototype_pollution_cwe1321")
            ctx["prototype_pollution_3label"] = _pp
        if detect_electron_weak_postmessage(code):
            explicit_violations.append("electron_postmessage_weak_origin")
    if "argument_injection" in signals and not re.search(r"\b(?:def\s+|async\s+def\s+)", code):
        if detect_js_cwe88_argument_injection(code, verified_guards=ssa_verified_guards):
            if "cwe88_argument_option_injection" not in explicit_violations:
                explicit_violations.append("cwe88_argument_option_injection")
    if "code_eval" in signals and not re.search(r"\b(?:def\s+|async\s+def\s+|\$[A-Za-z_])", code):
        if detect_js_code_eval(code, verified_guards=ssa_verified_guards):
            if "js_code_eval" not in explicit_violations:
                explicit_violations.append("js_code_eval")
    if any(s in signals for s in ("deserialization_reflect", "template_ssti", "command_exec", "sql_query", "dynamic_attr_pollution", "code_eval", "argument_injection")):
        # Only run Python K3 checks when code looks like Python
        if re.search(r"\b(?:def\s+|async\s+def\s+|pickle\.|yaml\.|torch\.load|joblib\.load|jsonpickle\.|subprocess\.|os\.(?:system|execv|spawnv)|git\.|render_template_string|jinja2\.|from_string\s*\(|setattr\s*\(|__dict__)", code):
            for pv in detect_python_k3_violations(code, signals, verified_guards=ssa_verified_guards):
                if pv not in explicit_violations:
                    explicit_violations.append(pv)

    # Direction 2: Cross-language framework-specific K3 detectors (SSTI, Deser, SSRF/Redirect, ORM Raw SQL, Zip-Slip/Upload)
    if any(
        s in signals
        for s in (
            "template_ssti",
            "go_ssti",
            "deserialization_reflect",
            "deserialization",
            "prototype_deser",
            "ssrf_network",
            "ssrf_xxe_network",
            "go_ssrf",
            "xss_redirect",
            "go_open_redirect",
            "sql_nosql_query",
            "sql_query",
            "sql_provider",
            "go_sql_injection",
            "path_file_zip",
            "path_fs_io",
            "path_file_upload",
            "go_path_traversal",
            "go_zip_slip",
        )
    ):
        from ..polyglot.framework_rules import detect_framework_k3_violations
        for fv in detect_framework_k3_violations(
            code,
            signals,
            method_name=method_name,
            is_exposed_entry=is_exposed_entry,
            verified_guards=ssa_verified_guards,
        ):
            if fv not in explicit_violations:
                explicit_violations.append(fv)


    # v2.7.0 IR/SSA Constant-Overwrite Disproof vs Multi-Hop / JNI / IDA-C SSA Violations
    ssa_viols = list(ctx.get("ir_ssa_explicit_violations") or ())
    if (ctx.get("ir_ssa_const_overwritten") or ctx.get("ir_ssa_infeasible_path")) and not ssa_viols:
        # SSA proved variable holding earlier taint was overwritten by a constant literal before all sinks
        _non_dataflow_viols = {
            "webview_universal_file_access",
            "tls_verification_disabled",
            "world_accessible_storage",
            "webview_cors_wildcard_response",
            "java_xxe_insecure_factory",
            "fail_open_auth_return_true",
            "quantifier_mismatch_forall_implements_exists",
        }
        explicit_violations = [v for v in explicit_violations if v in _non_dataflow_viols]
        if not explicit_violations:
            causal.constant_sink_only = True
            causal.causal_path_linked = False
            causal.ace = -0.30
    for sv in ssa_viols:
        if sv == "ir_ssa_ida_unbounded_memcpy" and "cold_path_loop_overflow" not in explicit_violations and (_is_bounded_total_alloc_segmented_memcpy(code) or _is_matched_alloc_len_memcpy(code)):
            continue
        if sv not in explicit_violations:
            explicit_violations.append(sv)

    # Pulse-X / Dual Hoare–Incorrectness K4 Stratification:
    # Distinguish MANIFEST_VIOLATED (public/entry-reachable) from LATENT_VIOLATED (internal/unexported boundary)
    latent_violations: list[str] = []
    if (
        explicit_violations
        and "latent_boundary" in ssa_verified_guards
        and not is_exposed_entry
        and not ssa_viols
        and not any(v in _GLOBAL_CONFIG_VIOLATIONS for v in explicit_violations)
    ):
        latent_violations = list(explicit_violations)
        explicit_violations = []

    lines = code.splitlines()
    first_sink_line: int | None = None
    for idx, line in enumerate(lines):
        if _SINK_CALL_RE.search(line):
            first_sink_line = idx
            break

    obligations: list[dict[str, str]] = []
    k3_values: list[str] = []
    use_before_check_detected = False
    for sig in signals:
        spec = _HOARE_OBLIGATIONS.get(sig)
        if spec is None:
            continue
        ob_name, pred_re = spec
        if explicit_violations:
            val = "VIOLATED"
        elif sig == "mutable_pending_intent" and "pending_intent_immutable" in ssa_verified_guards:
            val = "SATISFIED"
        elif sig == "intent_redirection" and ("uri_grant_cleared" in ssa_verified_guards or "intent_grant_benign_picker" in ssa_verified_guards):
            val = "SATISFIED"
        elif (
            ctx.get("ffi_smt_proven_safe")
            or "ffi_bounds_safe" in ssa_verified_guards
            or "caller_guarded_jni_bounds" in ssa_verified_guards
        ) and sig in {"ffi_native_bridge", "jni_bridge", "unsafe_mem_copy", "integer_arith_alloc", "alloc_lifecycle", "raw_pointer_cast"}:
            val = "SATISFIED"
        elif ctx.get("py_js_ssa_verified") and (
            "infeasible_path" in ssa_verified_guards
            or (sig in {"path_file_zip", "path_fs_io", "path_file_upload"} and "path" in ssa_verified_guards)
            or (sig in {"command_exec", "command_process", "sql_query", "sql_nosql_query", "template_ssti", "code_eval", "xss_dom_html", "dynamic_attr_pollution"} and "escape" in ssa_verified_guards)
            or (sig == "template_ssti" and "ssti_sandbox" in ssa_verified_guards)
            or (sig == "prototype_pollution" and "proto" in ssa_verified_guards)
            or (sig == "argument_injection" and "opt_safe" in ssa_verified_guards)
            or (sig == "dynamic_attr_pollution" and ("slot_safe" in ssa_verified_guards or any(g.startswith("param_const:") for g in ssa_verified_guards)))
            or (sig == "sql_query" and any(g.startswith("field_const:") for g in ssa_verified_guards))
            or (sig in {"ssrf_xxe_network", "postmessage_webview", "electron_ipc"} and ("host" in ssa_verified_guards or "ipc_protocol_safe" in ssa_verified_guards or "ipc_path_safe" in ssa_verified_guards or "ipc_exec_safe" in ssa_verified_guards))
            or (sig in {"deserialization_reflect", "deserialization"} and ("rpc_serde_safe" in ssa_verified_guards or "zmq_rpc_safe" in ssa_verified_guards))
            or (sig in {"command_exec", "command_process"} and "ipc_exec_safe" in ssa_verified_guards)
            or (sig == "access_control_gate" and "auth" in ssa_verified_guards)
        ):
            val = "SATISFIED"
        else:
            m_pred = pred_re.search(code)
            if m_pred is not None:
                pred_line = code.count("\n", 0, m_pred.start())
                # Check-Before-Use dominator order: for sink-bearing functions, guard must precede or accompany sink
                if (
                    first_sink_line is not None
                    and sig not in {"concurrency_sync", "alloc_lifecycle", "raw_pointer_cast", "access_control_gate"}
                    and pred_line > first_sink_line
                ):
                    val = "UNPROVEN"
                    use_before_check_detected = True
                else:
                    val = "SATISFIED"
            else:
                val = "UNPROVEN"
        obligations.append({"signal": sig, "obligation": ob_name, "k3": val})
        k3_values.append(val)

    horn_rules: list[str] = []
    if explicit_violations:
        horn_rules.append("ExplicitSafetyViolation(m) |- ManifestSafetyViolated(m)")
    elif latent_violations:
        horn_rules.append("LatentInternalBoundary(m) ^ UnprovenCallerPrecondition(m) |- LatentViolated(m)")
    if use_before_check_detected:
        horn_rules.append("SinkBeforeGuard(m) |- CheckOrderUnproven(m)")
    if is_exposed_entry and causal.causal_path_linked and not causal.mediator_blocked:
        horn_rules.append("ExposedEntry(m) ^ UntrustedFlow(m) ^ ~Guard(m) |- HighPriorityObligation(m)")
    elif causal.causal_path_linked and not causal.mediator_blocked:
        horn_rules.append("UntrustedFlow(m) ^ ~Guard(m) |- UnprovenSinkObligation(m)")
    if causal.constant_sink_only:
        horn_rules.append("ConstantSinkArgs(m) |- AttenuateRisk(m)")

    if explicit_violations or "VIOLATED" in k3_values:
        status = "VIOLATED"
        k4_status = "MANIFEST_VIOLATED"
    elif latent_violations:
        status = "UNPROVEN"
        k4_status = "LATENT_VIOLATED"
        for ob in obligations:
            if ob["k3"] == "SATISFIED":
                ob["k3"] = "UNPROVEN"
    elif causal.constant_sink_only:
        status = "SATISFIED"
        k4_status = "SATISFIED"
    elif "UNPROVEN" in k3_values or not k3_values:
        status = "UNPROVEN"
        k4_status = "UNPROVEN"
    else:
        status = "SATISFIED"
        k4_status = "SATISFIED"
        if ctx.get("ffi_smt_proven_safe") or "caller_guarded_jni_bounds" in ssa_verified_guards or "ffi_bounds_safe" in ssa_verified_guards:
            causal.mediator_blocked = True
            causal.ace = min(float(causal.ace), 0.0)

    return LogicVerdict(
        status=status,
        obligations=obligations,
        horn_rules_fired=horn_rules,
        explicit_violations=explicit_violations,
        k4_status=k4_status,
        latent_violations=latent_violations,
    )


# ===========================================================================
