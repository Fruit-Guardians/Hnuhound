"""Sink-independent Route / Endpoint AuthZ & Resource-Ownership Consistency Matrix.

Extracts HTTP, RPC, Socket.IO, and controller/action endpoints across JS/TS, Python,
Go, PHP, and Java/Kotlin independently of traditional dangerous-sink rules, builds a
structured ``(endpoint, resource, action, auth_guards, role_guards, ownership_guards)``
matrix, and detects statistical sibling consistency anomalies:

1. ``authz_missing_auth_vs_siblings`` (CWE-862): non-public endpoint omits
   authentication while >=65% of sibling endpoints in the same router/service enforce it.
2. ``authz_missing_role_vs_siblings`` (CWE-863): mutating endpoint omits role/admin
   authorization while >=70% of mutating siblings enforce it.
3. ``authz_missing_ownership_idor`` (CWE-639): object-ID endpoint omits resource
   ownership / tenant scoping while >=60% of sibling ID endpoints on the same
   router/resource enforce ownership checks.
"""

from __future__ import annotations

import hashlib
import math
import re
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from .models import SurfaceNode

# ---------------------------------------------------------------------------
# File / path skip filters (tests, vendored, generated protobuf/gateway code)
# ---------------------------------------------------------------------------
_SKIP_PATH_RE = re.compile(
    r"(?:^|/)(?:test|tests|__tests__|spec|specs|mock|mocks|fixtures|vendor|node_modules|"
    r"third_party|dist|build|generated|proto/gen|migrations|docs|examples?)(?:/|$)|"
    r"(?:_test\.go|\.pb\.go|\.pb\.gw\.go|\.connect\.go|\.min\.js|\.d\.ts)$",
    re.IGNORECASE,
)

# ---------------------------------------------------------------------------
# Public / intentionally unauthenticated route/event/method names
# ---------------------------------------------------------------------------
_PUBLIC_NAME_RE = re.compile(
    r"(?:^|[\s/_\-.(])(?:login|logout|signin|sign_in|sign-in|signup|sign_up|sign-up|"
    r"register|auth|oauth|sso|oidc|saml|callback|remotecallback|webhook|health|healthz|"
    r"ready|readyz|livez|ping|pong|metrics|version|info|status|status-page|status_page|"
    r"badge|rss|public|shared|share|captcha|csrf|favicon|robots|sitemap|manifest|"
    r"well-known|static|assets|openapi|swagger|docs|refresh_token|refreshtoken|"
    r"forgot_password|reset_password|verify_email|needsetup|setup|init|disconnect|"
    r"connect|connection|error|heartbeat|listidentityproviders|getinstanceprofile|"
    r"getinstancesetting|getshared|getlinkmetadata|checkversion|flashgot|clicknload|"
    r"cnl|crossdomain|jdcheck|redirector)(?:$|[\s/_\-.)0-9])",
    re.IGNORECASE,
)
_ROOT_OR_WILDCARD_ROUTE_RE = re.compile(r"^\s*(?:GET|HEAD|OPTIONS)\s+(?:/|\*|/\*)\s*(?:\([^)]*\))?\s*$", re.IGNORECASE)

# ---------------------------------------------------------------------------
# Action-kind token sets (evaluated on CamelCase/snake_case split tokens)
# ---------------------------------------------------------------------------
_MUTATING_HTTP = {"POST", "PUT", "PATCH", "DELETE"}
_DELETE_TOKENS = {"delete", "remove", "destroy", "drop", "purge", "revoke", "clear", "uninstall", "deactivate", "unlink", "leave"}
_CREATE_TOKENS = {"create", "add", "new", "insert", "register", "upload", "import", "submit", "clone", "duplicate"}
_UPDATE_TOKENS = {
    "update", "edit", "modify", "patch", "set", "save", "put", "rename", "move",
    "toggle", "pause", "resume", "start", "stop", "restart", "enable", "disable",
    "activate", "approve", "spam", "waiting", "mark", "reply", "assign", "bind",
    "config", "configure", "change", "reset", "replace", "sort", "reorder", "pin",
    "archive", "restore", "retry", "run", "trigger", "send",
}
_LIST_TOKENS = {"list", "search", "query", "find", "all", "index", "browse", "export", "stats", "count", "summary", "feed", "history"}
_READ_TOKENS = {"get", "fetch", "read", "show", "view", "detail", "details", "load", "download", "inspect", "check", "describe", "exists"}
_ADMIN_TOKENS = {"admin", "system", "settings", "backup", "plugin", "theme", "license", "audit", "role", "permission", "migrate", "shutdown", "reboot", "install", "upgrade"}

# ---------------------------------------------------------------------------
# Guard recognition patterns (general across JS/TS, Python, Go, PHP, Java/Kt)
# ---------------------------------------------------------------------------
_AUTH_GUARD_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "auth_call",
        re.compile(
            r"\b(?:checkLogin|requireAuth|requireLogin|requireApiKey|ensureAuth|"
            r"ensureAuthenticated|verifyAuth|verifyToken|verifyJwt|verifyJWT|authenticate|"
            r"authenticateRequest|isAuthenticated|is_authenticated|login_required|"
            r"apikey_auth|jwt_required|auth_required|require_auth|require_login|"
            r"fetchCurrentUser|getCurrentUser|GetCurrentUser|getSessionFromHeaders|"
            r"getSession|currentUser|current_user|get_current_user|get_current_active_user|"
            r"checkAuth|checkSession|validateSession|validateToken|verifySession|"
            r"authMiddleware|protect|guardAuth|mustLogin|requireUser|"
            r"requireCurrent\w*User|authorize[A-Z]\w*)\b"
        ),
    ),
    (
        "auth_decorator_or_annotation",
        re.compile(
            r"@(?:login_required|apikey_auth|jwt_required|auth_required|requires_auth|"
            r"authenticated|PreAuthorize|Secured|RolesAllowed|Authorize)\b"
        ),
    ),
    (
        "auth_member_or_middleware",
        re.compile(
            r"(?:\$this->user->(?:hasLogin|pass)\s*\(|"
            r"\b(?:flask\.g\.user_info|request\.user\.is_authenticated|req\.user\b|"
            r"req\.session\.user|socket\.userID\b|SecurityContextHolder\.getContext|"
            r"Depends\s*\(\s*(?:get_current_user|verify_|require_|auth))|"
            r"codes\.Unauthenticated|http\.StatusUnauthorized|status\.HTTP_401)"
        ),
    ),
)

_ROLE_GUARD_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "role_call",
        re.compile(
            r"\b(?:requireAdmin|checkAdmin|isAdmin|is_admin|isSuperUser|is_superuser|"
            r"isStaff|is_staff|requireRole|requireRoles|hasRole|has_role|hasPermission|"
            r"has_permission|checkPermission|check_permission|is_authorized|isAuthorized|"
            r"permission_required|roles_required|admin_required|requireHost|ensureAdmin|"
            r"doubleCheckPassword|requireSuperuser|"
            r"require\w*(?:Admin|Administrator|Host|Superuser|Role|Permission)\w*)\b"
        ),
    ),
    (
        "role_check_expr",
        re.compile(
            r"(?:\$this->user->pass\s*\(\s*['\"](?:administrator|editor|contributor)['\"]|"
            r"@login_required\s*\(\s*['\"][A-Z_]+['\"]|"
            r"@(?:PreAuthorize|Secured|RolesAllowed)\s*\(|"
            r"\bRole(?:Host|Admin|SuperAdmin)\b|\bROLE_(?:ADMIN|SUPER|MODERATOR)\b|"
            r"\buser\.(?:role|Role|is_admin|isAdmin|is_superuser)\s*(?:==|!=|===|!==)|"
            r"\b(?:role|permission)\b.{0,24}\b(?:ADMIN|HOST|SUPERUSER|STAFF|MODERATOR)\b)"
        ),
    ),
)

_OWNERSHIP_GUARD_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "owner_field_compare",
        re.compile(
            r"(?:\b(?:user_id|userId|UserID|owner_id|ownerId|OwnerID|creator_id|creatorId|"
            r"CreatorID|author_id|authorId|AuthorID|tenant_id|tenantId|TenantID|account_id|"
            r"accountId|member_id|memberId|created_by|createdBy|uid|targetUser\.ID)\b\s*"
            r"(?:===?|!==?|=|:)\s*[^\n;,)]{0,60}"
            r"(?:user\.ID|user\.id|user_id|userId|socket\.userID|current_user|currentUser|"
            r"req\.user|request\.user|session\.user|this->user->uid|authUser|principal|\?|\$\d)|"
            r"(?:user\.ID|user\.id|socket\.userID|current_user\.id|req\.user\.id|"
            r"request\.user\.id|\$this->user->uid|currentUser\.ID)\s*(?:===?|!==?)\s*[^\n;,)]{0,60}"
            r"\b(?:user_id|userId|UserID|owner_id|ownerId|OwnerID|creator_id|creatorId|"
            r"CreatorID|author_id|authorId|AuthorID|uid|targetUser\.ID)\b)"
        ),
    ),
    (
        "owner_query_scope",
        re.compile(
            r"(?:WHERE\b[^\n;]{0,120}\b(?:user_id|owner_id|creator_id|author_id|tenant_id)\s*=\s*(?:\?|\$\d|:\w)|"
            r"\b(?:CreatorID|OwnerID|UserID|AuthorID|TenantID)\s*:\s*&?\s*(?:user\.ID|currentUser\.ID|uid|userID)|"
            r"\b(?:user_id|owner_id|creator_id|author_id)\s*:\s*(?:socket\.userID|req\.user|user\.id|current_user)|"
            r"\.(?:filter|filter_by|where)\s*\([^\n)]{0,100}\b(?:user|owner|creator|author|user_id|owner_id)\s*=)"
        ),
    ),
    (
        "owner_helper_call",
        re.compile(
            r"\b(?:checkOwner|checkOwnership|requireOwner|ensureOwner|verifyOwner|"
            r"isOwner|is_owner|belongsTo|belongs_to|canEdit|canModify|canDelete|canAccess|"
            r"isWriteable|commentIsWriteable|postIsWriteable|authorize|Gate::allows|"
            r"checkAccess|hasAccess|checkResourceOwner|validateOwnership|assertOwner|"
            r"authorize[A-Z]\w*(?:Access|Management|Owner\w*|Resource\w*)|"
            r"resolve\w*MemberResource)\b"
        ),
    ),
)

# Public visibility / shared-object guard (not an IDOR when read-only & visibility-checked)
_VISIBILITY_GUARD_RE = re.compile(
    r"\b(?:Visibility|visibility|VISIBILITY_PUBLIC|isPublic|is_public|status_page|"
    r"shareToken|share_token|AllowPublic|publiclyAccessible)\b"
)

# Object ID parameter indicators in route path, params, or body
_ROUTE_ID_PARAM_RE = re.compile(
    r"(?::[a-zA-Z_]*id\b|:[a-zA-Z_]*(?:slug|uuid|key|name|token|uid|cid|coid|pid|fid)\b|"
    r"<(?:int:|str:|uuid:)?[a-zA-Z_]*(?:id|slug|uuid|key|name|uid|cid|coid|pid|fid)>|"
    r"\{[a-zA-Z_]*(?:id|slug|uuid|key|name|uid|cid|coid|pid|fid)\})",
    re.IGNORECASE,
)
_BODY_ID_PARAM_RE = re.compile(
    r"\b(?:[a-zA-Z_]{2,20}(?:ID|Id|_id)|coid|cid|pid|fid|uid|monitorID|maintenanceID|"
    r"proxyID|dockerHostID|notificationID|keyID|tagID|groupID|memoID|attachmentID|"
    r"request\.(?:Id|Name|Uid|MemoId|UserId|AttachmentId)|"
    r"req\.(?:params|body|query)\.(?:id|uid|slug|keyId|monitorId|maintenanceId)|"
    r"params\.(?:id|slug|uid)|get\(['\"](?:id|coid|cid|uid|pid|fid)['\"]\))\b"
)

_ACTION_STRIP_PREFIXES = (
    "get", "list", "fetch", "read", "show", "view", "load", "find", "search",
    "create", "add", "new", "insert", "post", "upload", "import", "batch",
    "update", "edit", "modify", "patch", "set", "save", "put", "change", "reset",
    "delete", "remove", "destroy", "drop", "clear", "revoke", "purge",
    "toggle", "pause", "resume", "start", "stop", "restart", "enable", "disable",
    "activate", "deactivate", "approve", "spam", "waiting", "reply", "test",
    "check", "verify", "validate", "send", "run", "sync", "export", "download",
)

_GENERIC_RESOURCE_WORDS = {
    "api", "v1", "v2", "v3", "json", "app", "router", "routes", "route", "handler",
    "handlers", "socket", "controller", "service", "blueprint", "widget", "edit",
    "action", "index", "main", "server", "http", "rpc", "data", "item", "items",
    "id", "all", "list", "get", "post", "put", "delete", "patch", "by", "from", "to",
}


@dataclass(slots=True)
class EndpointRecord:
    """Single extracted API / RPC / Socket.IO / controller endpoint."""

    endpoint_id: str
    language: str
    framework: str
    file_path: str
    start_line: int
    end_line: int
    group_key: str
    resource_key: str
    handler_name: str
    http_method: str
    action_kind: str
    mutating: bool
    is_public_exempt: bool
    has_object_id_param: bool
    auth_guards: list[str] = field(default_factory=list)
    role_guards: list[str] = field(default_factory=list)
    ownership_guards: list[str] = field(default_factory=list)
    visibility_guarded: bool = False
    snippet: str = ""

    def to_dict(self, *, include_snippet: bool = False) -> dict[str, Any]:
        d = asdict(self)
        if not include_snippet:
            d.pop("snippet", None)
        return d


@dataclass(slots=True)
class AuthzAnomaly:
    """Detected sibling consistency anomaly for authentication, role, or ownership/IDOR."""

    anomaly_id: str
    anomaly_type: str  # authz_missing_auth_vs_siblings | authz_missing_role_vs_siblings | authz_missing_ownership_idor
    cwe: str  # CWE-862 | CWE-863 | CWE-639
    endpoint_id: str
    language: str
    framework: str
    file_path: str
    start_line: int
    end_line: int
    handler_name: str
    http_method: str
    group_key: str
    resource_key: str
    action_kind: str
    mutating: bool
    peer_scope: str
    peer_total: int
    peer_guarded: int
    peer_guard_ratio: float
    surprisal_bits: float
    confidence: float
    rationale: str
    guarded_examples: list[str] = field(default_factory=list)
    snippet: str = ""

    def to_dict(self, *, include_snippet: bool = False) -> dict[str, Any]:
        d = asdict(self)
        if not include_snippet:
            d.pop("snippet", None)
        return d


# ---------------------------------------------------------------------------
# Utility helpers
# ---------------------------------------------------------------------------
def _make_id(prefix: str, *parts: Any) -> str:
    raw = "|".join(str(p) for p in parts)
    return f"{prefix}_{hashlib.sha1(raw.encode('utf-8', errors='ignore')).hexdigest()[:12]}"


def _split_camel_snake(text: str) -> list[str]:
    s = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", text)
    return [tok.lower() for tok in re.split(r"[^a-zA-Z0-9]+", s) if tok]


def _infer_action_kind(handler_name: str, http_method: str) -> tuple[str, bool]:
    hm = http_method.upper()
    if _ROOT_OR_WILDCARD_ROUTE_RE.match(handler_name) or _PUBLIC_NAME_RE.search(handler_name):
        return "auth_public", hm in _MUTATING_HTTP

    toks = _split_camel_snake(handler_name)
    tok_set = set(toks)
    # Remove leading HTTP method token if present (e.g. "get", "post")
    verb_toks = toks[1:] if toks and toks[0] in {"get", "post", "put", "patch", "delete", "head", "options"} else toks
    lead = verb_toks[0] if verb_toks else ""
    lead_set = set(verb_toks[:2])

    if lead in _DELETE_TOKENS or hm == "DELETE":
        return "delete", True
    if lead in _CREATE_TOKENS or (tok_set & _CREATE_TOKENS and not (tok_set & (_READ_TOKENS | _LIST_TOKENS))):
        return "create", True
    if lead in _LIST_TOKENS:
        return "list", hm in _MUTATING_HTTP
    if lead in _READ_TOKENS or (verb_toks and verb_toks[-1] == "exists"):
        return "read", hm in _MUTATING_HTTP
    if lead in _UPDATE_TOKENS or (lead_set & _UPDATE_TOKENS) or hm in {"PUT", "PATCH"}:
        return "update", True
    if tok_set & _DELETE_TOKENS:
        return "delete", True
    if tok_set & _ADMIN_TOKENS:
        return "admin", True
    if hm == "POST":
        return "update", True
    if hm == "GET":
        return "read", False
    return "other", hm in _MUTATING_HTTP


def _infer_resource_key(handler_name: str, file_path: str) -> str:
    """Derive a normalized domain resource noun from route/event/method name or file stem."""
    if "/" in handler_name:
        segs = [
            seg for seg in handler_name.split("/")
            if seg and not seg.startswith((":", "<", "{"))
        ]
        for seg in reversed(segs):
            toks = [t for t in _split_camel_snake(seg) if t not in _GENERIC_RESOURCE_WORDS and len(t) >= 3]
            if toks:
                noun = toks[-1]
                return noun[:-1] if noun.endswith("s") and len(noun) > 4 else noun

    toks = _split_camel_snake(handler_name)
    while toks and toks[0] in _ACTION_STRIP_PREFIXES:
        toks.pop(0)
    meaningful = [t for t in toks if t not in _GENERIC_RESOURCE_WORDS and len(t) >= 3]
    if meaningful:
        noun = meaningful[-1]
        return noun[:-1] if noun.endswith("s") and len(noun) > 4 else noun

    stem_toks = [
        t for t in _split_camel_snake(Path(file_path).stem)
        if t not in _GENERIC_RESOURCE_WORDS and len(t) >= 3
    ]
    if stem_toks:
        noun = stem_toks[0]
        return noun[:-1] if noun.endswith("s") and len(noun) > 4 else noun
    return Path(file_path).stem.lower()


def _detect_guards(code: str) -> tuple[list[str], list[str], list[str], bool]:
    auth_g: list[str] = []
    role_g: list[str] = []
    owner_g: list[str] = []
    for label, pat in _AUTH_GUARD_PATTERNS:
        m = pat.search(code)
        if m:
            auth_g.append(f"{label}:{m.group(0).strip()[:40]}")
    for label, pat in _ROLE_GUARD_PATTERNS:
        m = pat.search(code)
        if m:
            role_g.append(f"{label}:{m.group(0).strip()[:40]}")
    for label, pat in _OWNERSHIP_GUARD_PATTERNS:
        m = pat.search(code)
        if m:
            owner_g.append(f"{label}:{m.group(0).strip()[:40]}")
    vis = bool(_VISIBILITY_GUARD_RE.search(code))
    return auth_g, role_g, owner_g, vis


def _slice_brace_block(lines: list[str], start_idx: int, max_lines: int = 200) -> tuple[int, str]:
    """Slice from start_idx (0-based) to the matching closing brace '}'."""
    depth = 0
    seen_open = False
    end_idx = min(len(lines) - 1, start_idx + max_lines - 1)
    for i in range(start_idx, min(len(lines), start_idx + max_lines)):
        line = lines[i]
        stripped = re.sub(r"//.*$", "", line)
        opens = stripped.count("{")
        closes = stripped.count("}")
        if opens > 0:
            seen_open = True
        depth += opens - closes
        if seen_open and depth <= 0:
            end_idx = i
            break
    return end_idx, "\n".join(lines[start_idx : end_idx + 1])


def _slice_indent_block(lines: list[str], def_idx: int, max_lines: int = 180) -> tuple[int, str]:
    """Slice a Python def/async def block by indentation."""
    base_indent = len(lines[def_idx]) - len(lines[def_idx].lstrip(" \t"))
    end_idx = def_idx
    for i in range(def_idx + 1, min(len(lines), def_idx + max_lines)):
        ln = lines[i]
        if not ln.strip() or ln.lstrip().startswith("#"):
            continue
        indent = len(ln) - len(ln.lstrip(" \t"))
        if indent <= base_indent:
            break
        end_idx = i
    return end_idx, "\n".join(lines[def_idx : end_idx + 1])


def _index_same_file_helpers(text: str, lang: str) -> dict[str, str]:
    """Index local helper functions/methods in the same file for 1-hop guard resolution."""
    helpers: dict[str, str] = {}
    lines = text.splitlines()
    if lang in {"js", "ts"}:
        pat = re.compile(
            r"^\s*(?:async\s+)?(?:function\s+([A-Za-z_]\w*)|(?:const|let|var)\s+([A-Za-z_]\w*)\s*=\s*(?:async\s*)?\([^)]*\)\s*=>)"
        )
        for i, ln in enumerate(lines):
            m = pat.match(ln)
            if m:
                name = m.group(1) or m.group(2)
                if name and name not in helpers:
                    _, body = _slice_brace_block(lines, i, max_lines=90)
                    helpers[name] = body
    elif lang == "py":
        pat = re.compile(r"^\s*(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(")
        for i, ln in enumerate(lines):
            m = pat.match(ln)
            if m:
                name = m.group(1)
                if name and name not in helpers:
                    _, body = _slice_indent_block(lines, i, max_lines=90)
                    helpers[name] = body
    elif lang == "go":
        pat = re.compile(r"^func\s+(?:\([^)]+\)\s*)?([A-Za-z_]\w*)\s*\(")
        for i, ln in enumerate(lines):
            m = pat.match(ln)
            if m:
                name = m.group(1)
                if name and name not in helpers:
                    _, body = _slice_brace_block(lines, i, max_lines=90)
                    helpers[name] = body
    elif lang == "php":
        pat = re.compile(r"^\s*(?:public|protected|private)?\s*(?:static\s+)?function\s+([A-Za-z_]\w*)\s*\(")
        for i, ln in enumerate(lines):
            m = pat.match(ln)
            if m:
                name = m.group(1)
                if name and name not in helpers:
                    _, body = _slice_brace_block(lines, i, max_lines=90)
                    helpers[name] = body
    elif lang in {"java", "kt"}:
        pat = re.compile(
            r"^\s*(?:public|private|protected)?\s*(?:static\s+)?(?:[\w<>\[\], ?]+\s+)?([A-Za-z_]\w*)\s*\([^;]*\)\s*\{"
        )
        for i, ln in enumerate(lines):
            m = pat.match(ln)
            if m:
                name = m.group(1)
                if name and name not in {"if", "for", "while", "switch", "catch"} and name not in helpers:
                    _, body = _slice_brace_block(lines, i, max_lines=90)
                    helpers[name] = body
    return helpers


def _augment_guards_via_helpers(
    body: str,
    own_name: str,
    helpers: dict[str, str],
    auth_g: list[str],
    role_g: list[str],
    owner_g: list[str],
    vis: bool,
) -> tuple[list[str], list[str], list[str], bool]:
    """Check 1-hop same-file/package helper calls so wrapper-based auth/ownership checks are recognized."""
    if not helpers:
        return auth_g, role_g, owner_g, vis
    called_names = set(re.findall(r"\b([A-Za-z_]\w*)\s*\(", body))
    called_names.discard(own_name)
    for cname in called_names:
        hbody = helpers.get(cname)
        if not hbody:
            continue
        ha, hr, ho, hv = _detect_guards(hbody)
        if ha and not auth_g:
            auth_g = [f"helper({cname})->{ha[0]}"]
        if hr and not role_g:
            role_g = [f"helper({cname})->{hr[0]}"]
        if ho and not owner_g:
            owner_g = [f"helper({cname})->{ho[0]}"]
        vis = vis or hv
    return auth_g, role_g, owner_g, vis


# ---------------------------------------------------------------------------
# Per-language endpoint extractors
# ---------------------------------------------------------------------------
_JS_SOCKET_ON_RE = re.compile(
    r"""\bsocket\.on\s*\(\s*(?:([A-Za-z_]\w*)\s*\+\s*)?['"`]([^'"`]+)['"`]\s*,\s*(?:async\s*)?\(([^)]*)\)"""
)
_JS_EXPRESS_ROUTE_RE = re.compile(
    r"""\b(?:router|app|server|fastify)\.(get|post|put|patch|delete|all)\s*\(\s*['"`]([^'"`]+)['"`]\s*,"""
)
_JS_ROUTER_USE_AUTH_RE = re.compile(
    r"""\b(?:router|app)\.(?:use|all)\s*\([^\n;]{0,160}\b(?:requireAuth|requireLogin|requireApiKey|authenticate|authMiddleware|verifyToken|verifyJwt|isAuthenticated|protect|checkLogin)\b"""
)


def _extract_js_endpoints(rel_path: str, text: str, lang: str) -> list[EndpointRecord]:
    lines = text.splitlines()
    helpers = _index_same_file_helpers(text, lang)
    file_level_auth = bool(_JS_ROUTER_USE_AUTH_RE.search(text))
    records: list[EndpointRecord] = []

    for i, ln in enumerate(lines):
        # 1. Socket.IO event handler
        m_sock = _JS_SOCKET_ON_RE.search(ln)
        if m_sock:
            prefix_var, ev_name, params_str = m_sock.group(1) or "", m_sock.group(2), m_sock.group(3)
            handler_name = f"{prefix_var}+{ev_name}" if prefix_var else ev_name
            end_i, body = _slice_brace_block(lines, i, max_lines=200)
            auth_g, role_g, owner_g, vis = _detect_guards(body)
            auth_g, role_g, owner_g, vis = _augment_guards_via_helpers(
                body, ev_name, helpers, auth_g, role_g, owner_g, vis
            )
            action_kind, mutating = _infer_action_kind(ev_name, "EVENT")
            has_id = bool(_BODY_ID_PARAM_RE.search(params_str) or _BODY_ID_PARAM_RE.search(body))
            records.append(
                EndpointRecord(
                    endpoint_id=_make_id("ep", rel_path, i + 1, handler_name),
                    language=lang,
                    framework="socketio",
                    file_path=rel_path,
                    start_line=i + 1,
                    end_line=end_i + 1,
                    group_key=f"{lang}:socketio:{rel_path}",
                    resource_key=_infer_resource_key(ev_name, rel_path),
                    handler_name=handler_name,
                    http_method="EVENT",
                    action_kind=action_kind,
                    mutating=mutating,
                    is_public_exempt=(action_kind == "auth_public"),
                    has_object_id_param=has_id,
                    auth_guards=auth_g,
                    role_guards=role_g,
                    ownership_guards=owner_g,
                    visibility_guarded=vis,
                    snippet=body,
                )
            )
            continue

        # 2. Express / Fastify / Koa route
        m_exp = _JS_EXPRESS_ROUTE_RE.search(ln)
        if m_exp:
            http_m = m_exp.group(1).upper()
            route_path = m_exp.group(2)
            end_i, body = _slice_brace_block(lines, i, max_lines=200)
            header_slice = "\n".join(lines[i : min(len(lines), i + 4)])
            auth_g, role_g, owner_g, vis = _detect_guards(header_slice + "\n" + body)
            if file_level_auth and not auth_g:
                auth_g = ["router_use_middleware"]
            auth_g, role_g, owner_g, vis = _augment_guards_via_helpers(
                body, route_path, helpers, auth_g, role_g, owner_g, vis
            )
            hname = f"{http_m} {route_path}"
            action_kind, mutating = _infer_action_kind(hname, http_m)
            has_id = bool(_ROUTE_ID_PARAM_RE.search(route_path) or _BODY_ID_PARAM_RE.search(body))
            records.append(
                EndpointRecord(
                    endpoint_id=_make_id("ep", rel_path, i + 1, http_m, route_path),
                    language=lang,
                    framework="express",
                    file_path=rel_path,
                    start_line=i + 1,
                    end_line=end_i + 1,
                    group_key=f"{lang}:express:{rel_path}",
                    resource_key=_infer_resource_key(route_path, rel_path),
                    handler_name=hname,
                    http_method=http_m,
                    action_kind=action_kind,
                    mutating=mutating,
                    is_public_exempt=(action_kind == "auth_public"),
                    has_object_id_param=has_id,
                    auth_guards=auth_g,
                    role_guards=role_g,
                    ownership_guards=owner_g,
                    visibility_guarded=vis,
                    snippet=body,
                )
            )
    return records


_PY_ROUTE_DEC_RE = re.compile(
    r"""^\s*@[A-Za-z_][\w.]*\.(route|get|post|put|patch|delete|api_route)\s*\(\s*['"]([^'"]+)['"]([^)]*)\)"""
)
_PY_BEFORE_REQ_AUTH_RE = re.compile(
    r"""@\w+\.before_request\s*\n\s*def\s+\w+\([^)]*\):[\s\S]{0,600}?\b(?:login_required|is_authenticated|current_user|user_info|abort\s*\(\s*401)""",
    re.MULTILINE,
)


def _extract_py_endpoints(rel_path: str, text: str) -> list[EndpointRecord]:
    lines = text.splitlines()
    helpers = _index_same_file_helpers(text, "py")
    bp_before_auth = bool(_PY_BEFORE_REQ_AUTH_RE.search(text))
    records: list[EndpointRecord] = []
    group_key = f"py:flask_fastapi:{rel_path}"

    i = 0
    while i < len(lines):
        m = _PY_ROUTE_DEC_RE.match(lines[i])
        if not m:
            i += 1
            continue
        dec_kind = m.group(1).lower()
        route_path = m.group(2)
        dec_rest = m.group(3)
        dec_start = i
        j = i + 1
        while j < len(lines) and (lines[j].lstrip().startswith("@") or lines[j].lstrip().startswith("#") or not lines[j].strip()):
            j += 1
        if j >= len(lines) or not re.match(r"^\s*(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(", lines[j]):
            i += 1
            continue
        fn_match = re.match(r"^\s*(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(([^)]*)\)", lines[j])
        fn_name = fn_match.group(1) if fn_match else route_path
        fn_params = fn_match.group(2) if fn_match else ""
        end_i, fn_body = _slice_indent_block(lines, j, max_lines=180)
        full_block = "\n".join(lines[dec_start : end_i + 1])

        if dec_kind in {"get", "post", "put", "patch", "delete"}:
            http_m = dec_kind.upper()
        else:
            ms = re.findall(r"['\"](GET|POST|PUT|PATCH|DELETE)['\"]", dec_rest)
            if any(x in _MUTATING_HTTP for x in ms):
                http_m = next(x for x in ms if x in _MUTATING_HTTP)
            elif ms:
                http_m = ms[0]
            else:
                http_m = "GET"

        auth_g, role_g, owner_g, vis = _detect_guards(full_block)
        if bp_before_auth and not auth_g:
            auth_g = ["blueprint_before_request"]
        auth_g, role_g, owner_g, vis = _augment_guards_via_helpers(
            fn_body, fn_name, helpers, auth_g, role_g, owner_g, vis
        )
        hname = f"{http_m} {route_path} ({fn_name})"
        action_kind, mutating = _infer_action_kind(hname, http_m)
        has_id = bool(
            _ROUTE_ID_PARAM_RE.search(route_path)
            or _BODY_ID_PARAM_RE.search(fn_params)
            or _BODY_ID_PARAM_RE.search(fn_body)
        )
        records.append(
            EndpointRecord(
                endpoint_id=_make_id("ep", rel_path, dec_start + 1, fn_name),
                language="py",
                framework="flask_fastapi",
                file_path=rel_path,
                start_line=dec_start + 1,
                end_line=end_i + 1,
                group_key=group_key,
                resource_key=_infer_resource_key(route_path or fn_name, rel_path),
                handler_name=hname,
                http_method=http_m,
                action_kind=action_kind,
                mutating=mutating,
                is_public_exempt=(action_kind == "auth_public"),
                has_object_id_param=has_id,
                auth_guards=auth_g,
                role_guards=role_g,
                ownership_guards=owner_g,
                visibility_guarded=vis,
                snippet=full_block,
            )
        )
        i = end_i + 1
    return records


_GO_GRPC_METHOD_RE = re.compile(
    r"^func\s+\(\s*\w+\s+\*?([A-Za-z_]\w*(?:Service|Server|Handler|API))\s*\)\s+([A-Z][A-Za-z0-9_]*)\s*\(\s*ctx\s+context\.Context\s*,"
)
_GO_HTTP_ROUTE_RE = re.compile(
    r"""\b(?:[a-zA-Z_]\w*)\.(GET|POST|PUT|PATCH|DELETE|Get|Post|Put|Patch|Delete|HandleFunc)\s*\(\s*"([^"]+)"\s*,"""
)
_GO_PUBLIC_ALLOWLIST_RE = re.compile(r'"/[A-Za-z0-9_.]+\.([A-Za-z0-9_]+)/([A-Z][A-Za-z0-9_]*)"\s*:\s*\{\s*\}')


def _collect_go_public_allowlist(file_texts: dict[str, str]) -> set[str]:
    """Collect Go RPC/HTTP methods explicitly listed in PublicMethods / publicRoutes allowlists."""
    pub: set[str] = set()
    for rel, txt in file_texts.items():
        if not rel.endswith(".go") or _SKIP_PATH_RE.search(rel):
            continue
        if "PublicMethods" not in txt and "publicMethods" not in txt and "PublicRoutes" not in txt:
            continue
        for m in _GO_PUBLIC_ALLOWLIST_RE.finditer(txt):
            pub.add(m.group(2))
    return pub


def _extract_go_endpoints(
    rel_path: str,
    text: str,
    *,
    go_public_methods: set[str],
    pkg_helpers: dict[str, str] | None = None,
) -> list[EndpointRecord]:
    lines = text.splitlines()
    helpers = dict(pkg_helpers or {})
    helpers.update(_index_same_file_helpers(text, "go"))
    records: list[EndpointRecord] = []

    for i, ln in enumerate(lines):
        m_grpc = _GO_GRPC_METHOD_RE.match(ln)
        if m_grpc:
            recv_type, meth_name = m_grpc.group(1), m_grpc.group(2)
            end_i, body = _slice_brace_block(lines, i, max_lines=220)
            auth_g, role_g, owner_g, vis = _detect_guards(body)
            auth_g, role_g, owner_g, vis = _augment_guards_via_helpers(
                body, meth_name, helpers, auth_g, role_g, owner_g, vis
            )
            action_kind, mutating = _infer_action_kind(meth_name, "RPC")
            is_pub = (action_kind == "auth_public") or (meth_name in go_public_methods)
            has_id = bool(
                _BODY_ID_PARAM_RE.search(body)
                or re.search(r"\b(?:req|request)\.(?:Name|Id|Uid|GetName|GetId|GetUid)\b", body)
                or re.search(r"\bExtract\w+(?:ID|UID|Name)\b", body)
            )
            records.append(
                EndpointRecord(
                    endpoint_id=_make_id("ep", rel_path, i + 1, recv_type, meth_name),
                    language="go",
                    framework="grpc_connect",
                    file_path=rel_path,
                    start_line=i + 1,
                    end_line=end_i + 1,
                    group_key=f"go:grpc_connect:{rel_path}:{recv_type}",
                    resource_key=_infer_resource_key(meth_name, rel_path),
                    handler_name=f"{recv_type}.{meth_name}",
                    http_method="RPC",
                    action_kind=action_kind,
                    mutating=mutating,
                    is_public_exempt=is_pub,
                    has_object_id_param=has_id,
                    auth_guards=auth_g,
                    role_guards=role_g,
                    ownership_guards=owner_g,
                    visibility_guarded=vis,
                    snippet=body,
                )
            )
            continue

        m_http = _GO_HTTP_ROUTE_RE.search(ln)
        if m_http:
            verb = m_http.group(1).upper()
            if verb == "HANDLEFUNC":
                verb = "HTTP"
            route_path = m_http.group(2)
            end_i, body = _slice_brace_block(lines, i, max_lines=160)
            auth_g, role_g, owner_g, vis = _detect_guards(body)
            auth_g, role_g, owner_g, vis = _augment_guards_via_helpers(
                body, route_path, helpers, auth_g, role_g, owner_g, vis
            )
            hname = f"{verb} {route_path}"
            action_kind, mutating = _infer_action_kind(hname, verb)
            has_id = bool(_ROUTE_ID_PARAM_RE.search(route_path) or _BODY_ID_PARAM_RE.search(body))
            records.append(
                EndpointRecord(
                    endpoint_id=_make_id("ep", rel_path, i + 1, verb, route_path),
                    language="go",
                    framework="go_http",
                    file_path=rel_path,
                    start_line=i + 1,
                    end_line=end_i + 1,
                    group_key=f"go:go_http:{rel_path}",
                    resource_key=_infer_resource_key(route_path, rel_path),
                    handler_name=hname,
                    http_method=verb,
                    action_kind=action_kind,
                    mutating=mutating,
                    is_public_exempt=(action_kind == "auth_public"),
                    has_object_id_param=has_id,
                    auth_guards=auth_g,
                    role_guards=role_g,
                    ownership_guards=owner_g,
                    visibility_guarded=vis,
                    snippet=body,
                )
            )
    return records


_PHP_ACTION_DISPATCH_RE = re.compile(
    r"\$this->on\s*\((?:[^()]+|\((?:[^()]+|\([^()]*\))*\))*\)\s*->\s*([A-Za-z_]\w*)\s*\("
)
_PHP_PUBLIC_METHOD_RE = re.compile(r"^\s*public\s+function\s+([A-Za-z_]\w*)\s*\(([^)]*)\)")
_PHP_CLASS_RE = re.compile(r"^\s*(?:final\s+|abstract\s+)?class\s+([A-Za-z_]\w*)")


def _extract_php_endpoints(rel_path: str, text: str) -> list[EndpointRecord]:
    lines = text.splitlines()
    helpers = _index_same_file_helpers(text, "php")
    records: list[EndpointRecord] = []

    is_action_class = (
        "ActionInterface" in text
        or "extends Controller" in text
        or bool(_PHP_ACTION_DISPATCH_RE.search(text))
    )
    if not is_action_class:
        return records

    cls_m = _PHP_CLASS_RE.search(text)
    cls_name = cls_m.group(1) if cls_m else Path(rel_path).stem

    # Check if `public function action()` enforces class-level auth/role before dispatching
    action_auth: list[str] = []
    action_role: list[str] = []
    dispatched_methods: set[str] = set()
    if "action" in helpers:
        act_body = helpers["action"]
        action_auth, action_role, _, _ = _detect_guards(act_body)
        dispatched_methods = set(_PHP_ACTION_DISPATCH_RE.findall(act_body))

    group_key = f"php:php_action:{rel_path}:{cls_name}"
    for i, ln in enumerate(lines):
        m = _PHP_PUBLIC_METHOD_RE.match(ln)
        if not m:
            continue
        meth_name, params_str = m.group(1), m.group(2)
        if meth_name.startswith("__") or meth_name in {"action", "execute", "init", "form"}:
            continue
        if dispatched_methods and meth_name not in dispatched_methods:
            continue
        end_i, body = _slice_brace_block(lines, i, max_lines=180)
        auth_g, role_g, owner_g, vis = _detect_guards(body)
        if meth_name in dispatched_methods:
            if action_auth and not auth_g:
                auth_g = [f"action()->{action_auth[0]}"]
            if action_role and not role_g:
                role_g = [f"action()->{action_role[0]}"]
        auth_g, role_g, owner_g, vis = _augment_guards_via_helpers(
            body, meth_name, helpers, auth_g, role_g, owner_g, vis
        )
        action_kind, mutating = _infer_action_kind(meth_name, "ACTION")
        has_id = bool(_BODY_ID_PARAM_RE.search(params_str) or _BODY_ID_PARAM_RE.search(body))
        records.append(
            EndpointRecord(
                endpoint_id=_make_id("ep", rel_path, i + 1, cls_name, meth_name),
                language="php",
                framework="php_action",
                file_path=rel_path,
                start_line=i + 1,
                end_line=end_i + 1,
                group_key=group_key,
                resource_key=_infer_resource_key(meth_name, rel_path),
                handler_name=f"{cls_name}::{meth_name}",
                http_method="ACTION",
                action_kind=action_kind,
                mutating=mutating,
                is_public_exempt=(action_kind == "auth_public"),
                has_object_id_param=has_id,
                auth_guards=auth_g,
                role_guards=role_g,
                ownership_guards=owner_g,
                visibility_guarded=vis,
                snippet=body,
            )
        )
    return records


_JAVA_MAPPING_RE = re.compile(
    r"""^\s*@(GetMapping|PostMapping|PutMapping|PatchMapping|DeleteMapping|RequestMapping)\s*(?:\(([^)]*)\))?"""
)
_JAVA_CLASS_AUTH_RE = re.compile(
    r"@(?:PreAuthorize|Secured|RolesAllowed)\s*\([^)]*\)\s*(?:\n\s*@\w+[^\n]*)*\n\s*(?:public\s+)?class\b"
)


def _extract_java_endpoints(rel_path: str, text: str, lang: str) -> list[EndpointRecord]:
    if not _JAVA_MAPPING_RE.search(text):
        return []
    lines = text.splitlines()
    helpers = _index_same_file_helpers(text, lang)
    class_auth = bool(_JAVA_CLASS_AUTH_RE.search(text))
    records: list[EndpointRecord] = []
    group_key = f"{lang}:spring:{rel_path}"

    i = 0
    while i < len(lines):
        m = _JAVA_MAPPING_RE.match(lines[i])
        if not m:
            i += 1
            continue
        ann_name = m.group(1)
        ann_args = m.group(2) or ""
        ann_start = i
        j = i + 1
        while j < len(lines) and (lines[j].lstrip().startswith("@") or not lines[j].strip()):
            j += 1
        if j >= len(lines):
            break
        end_i, meth_body = _slice_brace_block(lines, j, max_lines=180)
        full_block = "\n".join(lines[ann_start : end_i + 1])
        mn = re.search(r"\b([A-Za-z_]\w*)\s*\(", lines[j])
        meth_name = mn.group(1) if mn else ann_name
        http_map = {
            "GetMapping": "GET",
            "PostMapping": "POST",
            "PutMapping": "PUT",
            "PatchMapping": "PATCH",
            "DeleteMapping": "DELETE",
            "RequestMapping": "HTTP",
        }
        http_m = http_map.get(ann_name, "HTTP")
        if http_m == "HTTP":
            mm = re.search(r"RequestMethod\.(GET|POST|PUT|PATCH|DELETE)", ann_args)
            if mm:
                http_m = mm.group(1)
        path_m = re.search(r'["\']([^"\']+)["\']', ann_args)
        route_path = path_m.group(1) if path_m else meth_name

        auth_g, role_g, owner_g, vis = _detect_guards(full_block)
        if class_auth:
            if not auth_g:
                auth_g = ["class_PreAuthorize"]
            if not role_g:
                role_g = ["class_PreAuthorize"]
        auth_g, role_g, owner_g, vis = _augment_guards_via_helpers(
            meth_body, meth_name, helpers, auth_g, role_g, owner_g, vis
        )
        hname = f"{http_m} {route_path} ({meth_name})"
        action_kind, mutating = _infer_action_kind(hname, http_m)
        has_id = bool(
            _ROUTE_ID_PARAM_RE.search(route_path)
            or "@PathVariable" in full_block
            or _BODY_ID_PARAM_RE.search(meth_body)
        )
        records.append(
            EndpointRecord(
                endpoint_id=_make_id("ep", rel_path, ann_start + 1, meth_name),
                language=lang,
                framework="spring",
                file_path=rel_path,
                start_line=ann_start + 1,
                end_line=end_i + 1,
                group_key=group_key,
                resource_key=_infer_resource_key(route_path, rel_path),
                handler_name=hname,
                http_method=http_m,
                action_kind=action_kind,
                mutating=mutating,
                is_public_exempt=(action_kind == "auth_public"),
                has_object_id_param=has_id,
                auth_guards=auth_g,
                role_guards=role_g,
                ownership_guards=owner_g,
                visibility_guarded=vis,
                snippet=full_block,
            )
        )
        i = end_i + 1
    return records


# ---------------------------------------------------------------------------
# Statistical Sibling Consistency Matrix & Anomaly Detection
# ---------------------------------------------------------------------------
def _eb_surprisal_bits(guarded: int, total: int, alpha0: float = 1.5, beta0: float = 1.5) -> float:
    """Empirical Bayes Beta-Binomial surprisal in bits: -log2(1 - p_post)."""
    p_post = (guarded + alpha0) / max(1e-6, total + alpha0 + beta0)
    p_clamped = min(0.995, max(0.05, p_post))
    return round(-math.log2(1.0 - p_clamped), 3)


def _detect_matrix_anomalies(endpoints: list[EndpointRecord]) -> list[AuthzAnomaly]:
    by_group: dict[str, list[EndpointRecord]] = defaultdict(list)
    by_resource: dict[str, list[EndpointRecord]] = defaultdict(list)
    for ep in endpoints:
        by_group[ep.group_key].append(ep)
        by_resource[ep.resource_key].append(ep)

    anomalies: list[AuthzAnomaly] = []
    seen_keys: set[tuple[str, str]] = set()

    # 1. Missing Authentication vs Siblings (CWE-862)
    for gkey, grp in by_group.items():
        non_pub = [e for e in grp if not e.is_public_exempt]
        if len(non_pub) < 3:
            continue
        guarded = [e for e in non_pub if e.auth_guards or e.role_guards]
        ratio = len(guarded) / len(non_pub)
        if len(guarded) < 2 or ratio < 0.65:
            continue
        bits = _eb_surprisal_bits(len(guarded), len(non_pub))
        examples = [e.handler_name for e in guarded[:4]]
        for ep in non_pub:
            if ep.auth_guards or ep.role_guards:
                continue
            if not ep.mutating and ep.visibility_guarded:
                continue
            key = (ep.endpoint_id, "authz_missing_auth_vs_siblings")
            if key in seen_keys:
                continue
            seen_keys.add(key)
            conf = min(
                0.96,
                0.52 + 0.25 * ratio + (0.12 if ep.mutating else 0.0) + (0.06 if ep.has_object_id_param else 0.0),
            )
            anomalies.append(
                AuthzAnomaly(
                    anomaly_id=_make_id("az", ep.endpoint_id, "missing_auth"),
                    anomaly_type="authz_missing_auth_vs_siblings",
                    cwe="CWE-862",
                    endpoint_id=ep.endpoint_id,
                    language=ep.language,
                    framework=ep.framework,
                    file_path=ep.file_path,
                    start_line=ep.start_line,
                    end_line=ep.end_line,
                    handler_name=ep.handler_name,
                    http_method=ep.http_method,
                    group_key=ep.group_key,
                    resource_key=ep.resource_key,
                    action_kind=ep.action_kind,
                    mutating=ep.mutating,
                    peer_scope=f"group:{gkey}",
                    peer_total=len(non_pub),
                    peer_guarded=len(guarded),
                    peer_guard_ratio=round(ratio, 3),
                    surprisal_bits=bits,
                    confidence=round(conf, 3),
                    rationale=(
                        f"{len(guarded)}/{len(non_pub)} ({ratio*100:.0f}%) non-public sibling endpoints in "
                        f"`{ep.file_path}` enforce authentication (e.g., {', '.join(examples[:3])}), "
                        f"but `{ep.handler_name}` omits authentication checks."
                    ),
                    guarded_examples=examples,
                    snippet=ep.snippet,
                )
            )

    # 2. Missing Role / Admin Authorization vs Mutating Siblings (CWE-863)
    for gkey, grp in by_group.items():
        mut_peers = [e for e in grp if not e.is_public_exempt and e.mutating]
        if len(mut_peers) < 3:
            continue
        role_guarded = [e for e in mut_peers if e.role_guards]
        ratio = len(role_guarded) / len(mut_peers)
        if len(role_guarded) < 2 or ratio < 0.70:
            continue
        bits = _eb_surprisal_bits(len(role_guarded), len(mut_peers))
        examples = [e.handler_name for e in role_guarded[:4]]
        for ep in mut_peers:
            if ep.role_guards or ep.ownership_guards:
                continue
            key = (ep.endpoint_id, "authz_missing_role_vs_siblings")
            if key in seen_keys:
                continue
            seen_keys.add(key)
            conf = min(0.94, 0.50 + 0.28 * ratio + (0.08 if ep.action_kind in {"delete", "admin"} else 0.0))
            anomalies.append(
                AuthzAnomaly(
                    anomaly_id=_make_id("az", ep.endpoint_id, "missing_role"),
                    anomaly_type="authz_missing_role_vs_siblings",
                    cwe="CWE-863",
                    endpoint_id=ep.endpoint_id,
                    language=ep.language,
                    framework=ep.framework,
                    file_path=ep.file_path,
                    start_line=ep.start_line,
                    end_line=ep.end_line,
                    handler_name=ep.handler_name,
                    http_method=ep.http_method,
                    group_key=ep.group_key,
                    resource_key=ep.resource_key,
                    action_kind=ep.action_kind,
                    mutating=ep.mutating,
                    peer_scope=f"group:{gkey}",
                    peer_total=len(mut_peers),
                    peer_guarded=len(role_guarded),
                    peer_guard_ratio=round(ratio, 3),
                    surprisal_bits=bits,
                    confidence=round(conf, 3),
                    rationale=(
                        f"{len(role_guarded)}/{len(mut_peers)} ({ratio*100:.0f}%) mutating siblings in "
                        f"`{ep.file_path}` enforce role/permission checks (e.g., {', '.join(examples[:3])}), "
                        f"but mutating endpoint `{ep.handler_name}` omits role authorization."
                    ),
                    guarded_examples=examples,
                    snippet=ep.snippet,
                )
            )

    # 3. Missing Resource-Ownership / Tenant Scoping (IDOR, CWE-639)
    def _scan_idor_peer_bucket(scope_label: str, bucket: list[EndpointRecord]) -> None:
        id_peers = [
            e
            for e in bucket
            if not e.is_public_exempt
            and e.has_object_id_param
            and not e.role_guards
            and e.action_kind not in {"create", "list", "auth_public"}
        ]
        if len(id_peers) < 3:
            return
        owner_guarded = [e for e in id_peers if e.ownership_guards]
        ratio = len(owner_guarded) / len(id_peers)
        if len(owner_guarded) < 2 or ratio < 0.60:
            return
        bits = _eb_surprisal_bits(len(owner_guarded), len(id_peers))
        examples = [e.handler_name for e in owner_guarded[:4]]
        for ep in id_peers:
            if ep.ownership_guards or ep.role_guards:
                continue
            if not ep.mutating and ep.visibility_guarded:
                continue
            key = (ep.endpoint_id, "authz_missing_ownership_idor")
            if key in seen_keys:
                continue
            seen_keys.add(key)
            conf = min(
                0.95,
                0.50 + 0.25 * ratio + (0.14 if ep.mutating else 0.0) + (0.05 if ep.action_kind == "delete" else 0.0),
            )
            anomalies.append(
                AuthzAnomaly(
                    anomaly_id=_make_id("az", ep.endpoint_id, "missing_ownership"),
                    anomaly_type="authz_missing_ownership_idor",
                    cwe="CWE-639",
                    endpoint_id=ep.endpoint_id,
                    language=ep.language,
                    framework=ep.framework,
                    file_path=ep.file_path,
                    start_line=ep.start_line,
                    end_line=ep.end_line,
                    handler_name=ep.handler_name,
                    http_method=ep.http_method,
                    group_key=ep.group_key,
                    resource_key=ep.resource_key,
                    action_kind=ep.action_kind,
                    mutating=ep.mutating,
                    peer_scope=scope_label,
                    peer_total=len(id_peers),
                    peer_guarded=len(owner_guarded),
                    peer_guard_ratio=round(ratio, 3),
                    surprisal_bits=bits,
                    confidence=round(conf, 3),
                    rationale=(
                        f"{len(owner_guarded)}/{len(id_peers)} ({ratio*100:.0f}%) object-ID siblings in "
                        f"`{scope_label}` enforce resource ownership scoping (e.g., {', '.join(examples[:3])}), "
                        f"but `{ep.handler_name}` operates on an object ID without an ownership check."
                    ),
                    guarded_examples=examples,
                    snippet=ep.snippet,
                )
            )

    for gkey, grp in by_group.items():
        _scan_idor_peer_bucket(f"group:{gkey}", grp)
    for rkey, grp in by_resource.items():
        if rkey in _GENERIC_RESOURCE_WORDS or len(rkey) < 3:
            continue
        _scan_idor_peer_bucket(f"resource:{rkey}", grp)

    anomalies.sort(key=lambda a: (-a.confidence, -a.surprisal_bits, not a.mutating, a.file_path, a.start_line))
    return anomalies


# ---------------------------------------------------------------------------
# Public Entry Point & SurfaceNode Promotion
# ---------------------------------------------------------------------------
def analyze_authz_consistency_matrix(
    source_root: Path,
    rel_files: list[str],
    *,
    existing_nodes: list[SurfaceNode] | None = None,
    file_texts: dict[str, str] | None = None,
    promote_to_nodes: bool = True,
    max_promoted_nodes: int = 30,
) -> tuple[dict[str, Any], list[SurfaceNode]]:
    """Build the sink-independent AuthZ/Ownership Consistency Matrix and promote anomalies.

    Returns ``(matrix_summary_dict, newly_promoted_surface_nodes)``.
    If ``existing_nodes`` is supplied and an anomaly overlaps an existing ``SurfaceNode``,
    that node is enriched in place instead of creating a duplicate node.
    """
    cache: dict[str, str] = {}
    supported_exts = {".js", ".mjs", ".cjs", ".ts", ".tsx", ".py", ".go", ".php", ".java", ".kt"}

    for rel in rel_files:
        if _SKIP_PATH_RE.search(rel):
            continue
        ext = Path(rel).suffix.lower()
        if ext not in supported_exts:
            continue
        if file_texts and rel in file_texts:
            cache[rel] = file_texts[rel]
            continue
        fp = source_root / rel
        try:
            if fp.is_file() and fp.stat().st_size <= 1_500_000:
                cache[rel] = fp.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

    go_public_methods = _collect_go_public_allowlist(cache)
    # Index Go helpers per package directory for 1-hop cross-file helper resolution
    go_pkg_helpers: dict[str, dict[str, str]] = defaultdict(dict)
    for rel, txt in cache.items():
        if rel.endswith(".go"):
            pkg_dir = str(Path(rel).parent)
            go_pkg_helpers[pkg_dir].update(_index_same_file_helpers(txt, "go"))

    endpoints: list[EndpointRecord] = []
    for rel, txt in cache.items():
        ext = Path(rel).suffix.lower()
        if ext in {".js", ".mjs", ".cjs", ".ts", ".tsx"}:
            lang = "ts" if ext in {".ts", ".tsx"} else "js"
            endpoints.extend(_extract_js_endpoints(rel, txt, lang))
        elif ext == ".py":
            endpoints.extend(_extract_py_endpoints(rel, txt))
        elif ext == ".go":
            pkg_dir = str(Path(rel).parent)
            endpoints.extend(
                _extract_go_endpoints(
                    rel,
                    txt,
                    go_public_methods=go_public_methods,
                    pkg_helpers=go_pkg_helpers.get(pkg_dir),
                )
            )
        elif ext == ".php":
            endpoints.extend(_extract_php_endpoints(rel, txt))
        elif ext in {".java", ".kt"}:
            endpoints.extend(_extract_java_endpoints(rel, txt, "kt" if ext == ".kt" else "java"))

    anomalies = _detect_matrix_anomalies(endpoints)

    promoted: list[SurfaceNode] = []
    enriched_existing = 0

    if promote_to_nodes and anomalies:
        existing_by_file: dict[str, list[SurfaceNode]] = defaultdict(list)
        for nd in existing_nodes or ():
            existing_by_file[nd.file_path].append(nd)

        for anom in anomalies[:max_promoted_nodes]:
            matched_node: SurfaceNode | None = None
            for cand in existing_by_file.get(anom.file_path, ()):
                if cand.start_line <= anom.start_line <= cand.end_line or (
                    anom.start_line <= cand.start_line <= anom.end_line
                ):
                    matched_node = cand
                    break

            anom_payload = anom.to_dict(include_snippet=False)
            if matched_node is not None:
                if anom.anomaly_type not in matched_node.signals:
                    matched_node.signals.append(anom.anomaly_type)
                matched_node.context["authz_matrix_anomaly"] = anom_payload
                matched_node.context.setdefault("authz_matrix_anomalies", []).append(anom_payload)
                matched_node.guard_inconsistency_bits = max(
                    matched_node.guard_inconsistency_bits, anom.surprisal_bits
                )
                enriched_existing += 1
            else:
                stem = Path(anom.file_path).stem
                mod_name = str(Path(anom.file_path).parent).replace("\\", "/")
                if mod_name == ".":
                    mod_name = stem
                snippet_lines = anom.snippet.splitlines()
                line_count = max(1, anom.end_line - anom.start_line + 1)
                new_node = SurfaceNode(
                    node_id=_make_id("authz", anom.file_path, anom.start_line, anom.anomaly_type),
                    language=anom.language,
                    file_path=anom.file_path,
                    module_name=mod_name,
                    class_name=stem,
                    method_name=anom.handler_name,
                    start_line=anom.start_line,
                    end_line=anom.end_line,
                    line_count=line_count,
                    signals=[anom.anomaly_type, "http_route_entry"],
                    has_guard_check=False,
                    guard_inconsistency_bits=anom.surprisal_bits,
                    context={
                        "exported": True,
                        "authz_matrix_promoted": True,
                        "authz_matrix_anomaly": anom_payload,
                        "authz_matrix_anomalies": [anom_payload],
                        "framework": anom.framework,
                        "resource_key": anom.resource_key,
                        "cwe": anom.cwe,
                    },
                    snippet="\n".join(snippet_lines[:140]),
                )
                promoted.append(new_node)
                existing_by_file[anom.file_path].append(new_node)

    by_type = Counter(a.anomaly_type for a in anomalies)
    by_framework = Counter(e.framework for e in endpoints)
    by_resource = Counter(e.resource_key for e in endpoints)

    matrix_summary: dict[str, Any] = {
        "total_endpoints": len(endpoints),
        "auth_guarded_endpoints": sum(1 for e in endpoints if e.auth_guards or e.role_guards),
        "role_guarded_endpoints": sum(1 for e in endpoints if e.role_guards),
        "ownership_guarded_endpoints": sum(1 for e in endpoints if e.ownership_guards),
        "public_exempt_endpoints": sum(1 for e in endpoints if e.is_public_exempt),
        "by_framework": dict(by_framework),
        "top_resources": dict(by_resource.most_common(15)),
        "anomaly_count": len(anomalies),
        "anomalies_by_type": dict(by_type),
        "promoted_nodes_count": len(promoted),
        "enriched_existing_nodes_count": enriched_existing,
        "anomalies": [a.to_dict(include_snippet=False) for a in anomalies[:100]],
        "endpoints_preview": [e.to_dict(include_snippet=False) for e in endpoints[:250]],
    }
    return matrix_summary, promoted
