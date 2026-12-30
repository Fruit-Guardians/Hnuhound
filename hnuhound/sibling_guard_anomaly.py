"""Generalized Sibling Guard Asymmetry Detector (Sheaf H^1 Obstruction).

Extends Hnuhound's sibling-action authorization symmetry analysis beyond Electron IPC
to three universal multi-language surfaces:
  1. HTTP Route Groups (Express/Koa/Fastify, FastAPI/Flask, Spring MVC, PHP controllers)
  2. RPC / Tool Handler Groups (MCP `registerTool`, gRPC/RPC servicers, WebSocket/IPC routers)
  3. Public Class Method Groups (Controller / Service / FileManager classes in Python, JS/TS, Java, PHP)

Detects two high-impact vulnerability classes without requiring application-specific business rules:
  - `sibling_missing_auth_guard` (CWE-862): Majority (>=2 and >=60%) of sibling endpoints/methods
    enforce authentication/authorization while a sensitive sibling omits it (excluding public
    endpoints like `/login`, `/health`, `/public` and respecting router/class-level global guards).
  - `sibling_missing_path_guard` (CWE-22): Majority (>=2 and >=60%) of file-touching sibling
    endpoints/methods enforce canonical path confinement while a file-touching sibling omits it.
"""
from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from hnuhound.models import SurfaceNode

# Public/unauthenticated route path segments exempt from missing-auth anomaly
_PUBLIC_ROUTE_EXEMPT_RE = re.compile(
    r"(?:^|/|_)(?:login|signin|sign[-_]?in|signup|sign[-_]?up|register|logout|signout|"
    r"health|healthz|ready|readyz|live|livez|ping|status|metrics|version|"
    r"public|static|assets|favicon|robots|sitemap|manifest|docs|openapi|swagger|redoc|"
    r"oauth|callback|sso|saml|webhook|forgot|reset[-_]?password|verify[-_]?email|"
    r"captcha|csrf|well-known|mine|me|self|profile|center|updatePass|updateAvatar|updateEmail)(?:$|/|_|\.|-)",
    re.IGNORECASE,
)

# Router-level or class-level global auth middleware/decorators covering all siblings
_JS_GLOBAL_AUTH_USE_RE = re.compile(
    r"\b(?:router|app)\s*\.\s*use\s*\([^;\n]{0,160}\b(?:requireAuth|authenticate|authMiddleware|verifyToken|verifyJwt|isAuthenticated|ensureAuth|protect|jwtAuth|passport\.authenticate)\b",
    re.IGNORECASE,
)
_PY_GLOBAL_AUTH_RE = re.compile(
    r"@\s*(?:app|bp|blueprint|router)\s*\.\s*before_request\b[\s\S]{0,400}\b(?:auth|token|session|login|current_user|verify|permission)\b|"
    r"dependencies\s*=\s*\[\s*Depends\s*\([^)]*(?:auth|user|token|perm|admin)",
    re.IGNORECASE,
)
_JAVA_CLASS_AUTH_RE = re.compile(
    r"@(?:PreAuthorize|Secured|RolesAllowed|UseGuards|RequiresAuthentication|RequiresPermissions)\b"
)

# Concrete auth/authorization guard evidence patterns (captures guard name)
_AUTH_GUARD_RE = re.compile(
    r"(?:@(?P<dec>login_required|permission_required|jwt_required|requires_auth|admin_required|"
    r"auth_required|PreAuthorize|Secured|RolesAllowed|UseGuards|RequiresPermissions)\b|"
    r"\bDepends\s*\(\s*(?P<dep>[A-Za-z_][\w.]*(?:auth|user|token|perm|admin|role|session)[\w.]*)\b|"
    r"\b(?P<call>requireAuth|requireAdmin|requireRole|requirePermission|authenticate|authenticateRequest|"
    r"authMiddleware|verifyToken|verifyJwt|verifySession|isAuthenticated|ensureAuth|ensureAuthenticated|"
    r"checkAuth|checkPermission|checkPermissions|checkRole|checkAccess|checkOwnership|assertAuthorized|"
    r"authorize|enforceCallingPermission|enforceCallingOrSelfPermission|checkCallingPermission|"
    r"checkCallingOrSelfPermission|get_current_user|require_auth|require_admin|check_permission|"
    r"check_permissions|check_auth|check_role|check_access|has_permission|is_authenticated|is_authorized|"
    r"ensure_authenticated|verify_session|verify_token|login_required|requireLogin|Auth::check|"
    r"isAuthorized|denyAll|appendUserId|allowAll|SecurityUtils\.getCurrentUser(?:Id|name)|"
    r"AuthenticationPrincipal|SecurityContextHolder\.getContext)\s*(?:\(|,|\)))",
    re.IGNORECASE,
)

# Concrete path-confinement guard patterns
_PATH_GUARD_CALL_RE = re.compile(
    r"(?<![A-Za-z0-9])(?P<call>_*(?:assertSafePath|assertWritablePath|assertWithinRoot|assertAllowedPath|"
    r"validatePath|validateFilePath|isSafePath|is_safe_path|safe_join|safeJoin|"
    r"sanitizePath|resolveSafePath|checkPathTraversal|ensureWithinBase|confinedPath|"
    r"verifyPathInBase|normalizeAndCheckPath))\s*\(",
    re.IGNORECASE,
)
_PATH_CANON_RE = re.compile(
    r"\b(?:realpath|realpathSync|path\.resolve|os\.path\.abspath|os\.path\.realpath|"
    r"Path\([^)]*\)\.resolve|getCanonicalPath|getCanonicalFile|toRealPath)\b"
)
_PATH_BOUND_CHECK_RE = re.compile(
    r"\.(?:startsWith|startswith|is_relative_to)\s*\(|\b(?:commonpath|relpath)\s*\(|\b\.\.\b"
)

# Filesystem I/O sink patterns (to scope path-guard symmetry strictly to file-touching siblings)
_FS_IO_RE = re.compile(
    r"\b(?:fs\.(?:readFile|readFileSync|writeFile|writeFileSync|unlink|unlinkSync|rm|rmSync|"
    r"stat|statSync|readdir|readdirSync|createReadStream|createWriteStream|mkdir|mkdirSync|open|copyFile)|"
    r"fsProm\.(?:readFile|writeFile|unlink|stat|readdir|mkdir)|"
    r"res\.(?:sendFile|download)|send_file|send_from_directory|FileResponse|"
    r"open\s*\(|os\.(?:remove|unlink|listdir|makedirs)|shutil\.(?:copy|move|rmtree)|"
    r"Files\.(?:read|write|delete|copy|move|newInputStream|newOutputStream)|"
    r"new\s+File(?:InputStream|OutputStream|Reader|Writer)?\s*\(|"
    r"file_get_contents|file_put_contents|fopen|unlink|readfile)\b"
)

# Sensitive / state-mutating operations (used to qualify non-public auth outliers)
_SENSITIVE_OP_RE = re.compile(
    r"\b(?:delete|remove|destroy|drop|update|insert|create|write|save|set|put|patch|post|"
    r"admin|user|account|role|permission|secret|token|key|config|setting|export|download|"
    r"order|payment|invoice|billing|transfer|refund|exec|spawn|eval|query|execute|"
    r"db\.|prisma\.|mongoose|repository\.|model\.|SELECT|INSERT|UPDATE|DELETE)\b",
    re.IGNORECASE,
)

# Trivial/boilerplate class methods to skip in class-method sibling groups
_SKIP_METHOD_NAMES = frozenset({
    "__init__", "__new__", "__repr__", "__str__", "__eq__", "__hash__", "__len__",
    "__enter__", "__exit__", "constructor", "toString", "hashCode", "equals",
    "clone", "finalize", "getClass", "close", "dispose", "destroy",
})

# Regexes for lightweight multi-language sibling extraction from file texts
_JS_ROUTE_RE = re.compile(
    r"\b(?P<router>[A-Za-z_$][\w$]*)\s*\.\s*(?P<method>get|post|put|delete|patch|all)\s*\(\s*"
    r"['\"](?P<path>/[^'\"]{0,120})['\"]\s*,(?P<rest>[^\n{]{0,220})\{",
    re.IGNORECASE,
)
_JS_MOUNTED_ROUTE_RE = re.compile(
    r"\b(?P<router>[A-Za-z_$][\w$]*)\s*\.\s*(?P<method>get|post|put|delete|patch|all)\s*\(\s*"
    r"['\"](?P<path>/[^'\"]{0,120})['\"]\s*,(?P<rest>[^\n{;]{1,260})\)",
    re.IGNORECASE,
)
_JS_RPC_REG_RE = re.compile(
    r"\b(?P<router>[A-Za-z_$][\w$]*)\s*\.\s*(?P<reg>registerTool|handle|on|addHandler|method)\s*\(\s*"
    r"['\"](?P<name>[A-Za-z0-9_.:/-]{2,80})['\"]\s*,",
)
_JAVA_MAPPING_RE = re.compile(
    r"@(?P<ann>GetMapping|PostMapping|PutMapping|DeleteMapping|PatchMapping|RequestMapping)\s*"
    r"(?:\(\s*(?:value\s*=\s*|path\s*=\s*)?['\"](?P<path>[^'\"]{0,120})['\"][^)]*\))?",
)


@dataclass
class _SiblingUnit:
    group_id: str
    group_kind: str  # "http_route" | "rpc_handler" | "class_method"
    rel_path: str
    language: str
    name: str
    route_or_action: str
    http_method: str
    start_line: int
    end_line: int
    code: str
    auth_guards: list[str] = field(default_factory=list)
    path_guards: list[str] = field(default_factory=list)
    touches_fs: bool = False
    is_sensitive: bool = False
    is_public_exempt: bool = False
    is_exposed_surface: bool = False
    node: SurfaceNode | None = None


def _extract_brace_block(text: str, open_brace_idx: int, max_chars: int = 8000) -> tuple[str, int]:
    depth = 0
    quote: str | None = None
    esc = False
    end = min(len(text), open_brace_idx + max_chars)
    for i in range(open_brace_idx, end):
        ch = text[i]
        if esc:
            esc = False
            continue
        if quote is not None:
            if ch == "\\":
                esc = True
            elif ch == quote:
                quote = None
            continue
        if ch in ("'", '"', "`"):
            quote = ch
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[open_brace_idx : i + 1], i + 1
    return text[open_brace_idx:end], end


def _find_auth_guards(code: str) -> list[str]:
    guards: list[str] = []
    for m in _AUTH_GUARD_RE.finditer(code):
        g = m.group("dec") or m.group("dep") or m.group("call")
        if g:
            norm = g.strip()
            if norm not in guards:
                guards.append(norm)
    return guards


def _find_path_guards(code: str) -> list[str]:
    guards: list[str] = []
    for m in _PATH_GUARD_CALL_RE.finditer(code):
        g = m.group("call")
        if g and g not in guards:
            guards.append(g)
    if _PATH_CANON_RE.search(code) and _PATH_BOUND_CHECK_RE.search(code):
        if "canonical_prefix_check" not in guards:
            guards.append("canonical_prefix_check")
    if re.search(r"\b(?:blessed|allowed|trusted|safe)\w*Paths?\s*\.\s*(?:has|includes|contains)\s*\(", code, re.IGNORECASE):
        if "blessed_path_allowlist" not in guards:
            guards.append("blessed_path_allowlist")
    return guards


_STR_LITERAL_RE = re.compile(r'''(?:"[^"\\]*(?:\\.[^"\\]*)*"|'[^'\\]*(?:\\.[^'\\]*)*')''')
_CONST_STATIC_SEND_RE = re.compile(
    r"""\b(?:send_from_directory|send_file|sendFile)\s*\(\s*(?:'[^']*'|"[^"]*")(?:\s*,\s*(?:'[^']*'|"[^"]*"))?\s*\)"""
)
_DYNAMIC_FS_REQ_RE = re.compile(
    r"\b(?:req|request|params|query|body|form|args|kwargs|filename|filepath|file_path|file_name|dirpath|dir_path|target_path|rel_path|subpath)\b",
    re.IGNORECASE,
)


def _is_const_static_fs(code: str) -> bool:
    """Return True if all filesystem calls in `code` use purely constant string arguments."""
    if not _CONST_STATIC_SEND_RE.search(code):
        return False
    stripped = _CONST_STATIC_SEND_RE.sub("", code)
    return not bool(_FS_IO_RE.search(stripped))


def _has_dynamic_fs_input(code: str) -> bool:
    """Check whether a file-touching function plausibly accepts external/non-numeric path input."""
    if _is_const_static_fs(code):
        return False
    if _DYNAMIC_FS_REQ_RE.search(code):
        return True
    # Inspect Python/JS/Java signature for at least one non-self, non-numeric parameter
    sig_m = re.search(r"def\s+[A-Za-z_]\w*\s*\(([^)]{0,200})\)", code)
    if sig_m:
        raw_params = [p.strip() for p in sig_m.group(1).split(",") if p.strip()]
        non_self = [p for p in raw_params if not re.match(r"^(?:self|cls)\b", p)]
        if not non_self:
            return False
        # If every non-self parameter is explicitly typed int/float/bool, it cannot carry a path string
        all_numeric = all(
            bool(re.search(r":\s*(?:int|float|bool)\b", p)) or bool(re.match(r"^[A-Za-z_]\w*\s*=\s*(?:\d+|True|False)\b", p))
            for p in non_self
        )
        if all_numeric:
            return False
    return True


def _is_sensitive_unit(http_method: str, name: str, route: str, code: str, node: SurfaceNode | None) -> bool:
    if http_method.upper() in {"POST", "PUT", "DELETE", "PATCH"}:
        return True
    if _is_const_static_fs(code) and not (node is not None and bool(node.signals)):
        return False
    if node is not None and bool(node.signals):
        return True
    if _FS_IO_RE.search(code) and not _is_const_static_fs(code):
        return True
    code_no_lits = _STR_LITERAL_RE.sub("", code)
    if re.search(r"/(?:api|rest|admin)/[^\s]*(?::[A-Za-z_]|\{[A-Za-z_])", route, re.IGNORECASE):
        return True
    if _SENSITIVE_OP_RE.search(name) or _SENSITIVE_OP_RE.search(route) or _SENSITIVE_OP_RE.search(code_no_lits):
        return True
    return False


def _match_existing_node(
    nodes_by_file: dict[str, list[SurfaceNode]], rel_path: str, start_line: int, end_line: int
) -> SurfaceNode | None:
    best: SurfaceNode | None = None
    best_dist = 10**9
    for n in nodes_by_file.get(rel_path, ()):
        if n.method_name in {"<top-level>", "<module>", "<anon>"}:
            continue
        if n.start_line <= end_line and n.end_line >= start_line:
            # Do not collapse a concise route registration into a giant enclosing setup function
            if (n.end_line - n.start_line) > 120 and (end_line - start_line) <= 15 and abs(n.start_line - start_line) > 5:
                continue
            d = abs(n.start_line - start_line)
            if d < best_dist:
                best = n
                best_dist = d
    return best


def _extract_js_ts_units(
    rel_path: str, text: str, nodes_by_file: dict[str, list[SurfaceNode]]
) -> list[_SiblingUnit]:
    units: list[_SiblingUnit] = []
    global_auth = bool(_JS_GLOBAL_AUTH_USE_RE.search(text))

    # 1. HTTP routes (Express / Koa / Fastify inline-body AND centralized mounted routes)
    inline_starts: set[int] = set()
    http_units: list[_SiblingUnit] = []
    for m in _JS_ROUTE_RE.finditer(text):
        inline_starts.add(m.start())
        router = m.group("router")
        method = m.group("method").upper()
        route_path = m.group("path")
        header = m.group(0)
        brace_idx = m.end() - 1
        body, end_idx = _extract_brace_block(text, brace_idx)
        full_code = header[:-1] + body
        s_line = text.count("\n", 0, m.start()) + 1
        e_line = text.count("\n", 0, end_idx) + 1
        nd = _match_existing_node(nodes_by_file, rel_path, s_line, e_line)
        auth_g = ["router.use(auth)"] if global_auth else _find_auth_guards(full_code)
        path_g = _find_path_guards(full_code)
        http_units.append(
            _SiblingUnit(
                group_id=f"http_route:{rel_path}:{router}",
                group_kind="http_route",
                rel_path=rel_path,
                language="js",
                name=f"{router}.{method}_{route_path}",
                route_or_action=route_path,
                http_method=method,
                start_line=s_line,
                end_line=e_line,
                code=full_code,
                auth_guards=auth_g,
                path_guards=path_g,
                touches_fs=bool(_FS_IO_RE.search(body)),
                is_sensitive=_is_sensitive_unit(method, router, route_path, full_code, nd),
                is_public_exempt=bool(_PUBLIC_ROUTE_EXEMPT_RE.search(route_path)),
                is_exposed_surface=True,
                node=nd,
            )
        )

    for m in _JS_MOUNTED_ROUTE_RE.finditer(text):
        if m.start() in inline_starts:
            continue
        # Skip client-side HTTP calls (e.g., axios.get('/x', opts), http.post('/x', data))
        router = m.group("router")
        if router.lower() in {"axios", "http", "https", "client", "fetch", "got", "superagent", "request", "frisby"}:
            continue
        method = m.group("method").upper()
        route_path = m.group("path")
        full_code = m.group(0)
        s_line = text.count("\n", 0, m.start()) + 1
        e_line = text.count("\n", 0, m.end()) + 1
        nd = None
        auth_g = ["router.use(auth)"] if global_auth else _find_auth_guards(full_code)
        path_g = _find_path_guards(full_code)
        http_units.append(
            _SiblingUnit(
                group_id=f"http_route:{rel_path}:{router}",
                group_kind="http_route",
                rel_path=rel_path,
                language="js",
                name=f"{router}.{method}_{route_path}",
                route_or_action=route_path,
                http_method=method,
                start_line=s_line,
                end_line=e_line,
                code=full_code,
                auth_guards=auth_g,
                path_guards=path_g,
                touches_fs=bool(_FS_IO_RE.search(full_code)),
                is_sensitive=_is_sensitive_unit(method, router, route_path, full_code, nd),
                is_public_exempt=bool(_PUBLIC_ROUTE_EXEMPT_RE.search(route_path)),
                is_exposed_surface=True,
                node=nd,
            )
        )

    # For large centralized routers (>=15 routes in one file), sub-group by top-level path prefix
    # (e.g. /rest/admin, /api, /rest) so distinct security zones don't dilute each other.
    by_gid: dict[str, list[_SiblingUnit]] = {}
    for hu in http_units:
        by_gid.setdefault(hu.group_id, []).append(hu)
    for gid, items in by_gid.items():
        if len(items) >= 15:
            for hu in items:
                segs = [seg for seg in hu.route_or_action.split("/") if seg and not seg.startswith(":")]
                prefix = "/".join(segs[:2]) if len(segs) >= 2 and segs[0] in {"rest", "api", "v1", "v2"} else (segs[0] if segs else "root")
                hu.group_id = f"{gid}:/{prefix}"
    units.extend(http_units)

    # 2. RPC / Tool / IPC registrations
    for m in _JS_RPC_REG_RE.finditer(text):
        router = m.group("router")
        reg_kind = m.group("reg")
        if router in {"console", "process", "window", "document", "event", "emitter"}:
            continue
        act_name = m.group("name")
        brace_idx = text.find("{", m.end(), min(len(text), m.end() + 260))
        if brace_idx == -1:
            continue
        body, end_idx = _extract_brace_block(text, brace_idx)
        full_code = text[m.start() : end_idx]
        s_line = text.count("\n", 0, m.start()) + 1
        e_line = text.count("\n", 0, end_idx) + 1
        nd = _match_existing_node(nodes_by_file, rel_path, s_line, e_line)
        units.append(
            _SiblingUnit(
                group_id=f"rpc_handler:{rel_path}:{router}.{reg_kind}",
                group_kind="rpc_handler",
                rel_path=rel_path,
                language="js",
                name=f"{router}.{act_name}",
                route_or_action=act_name,
                http_method="RPC",
                start_line=s_line,
                end_line=e_line,
                code=full_code,
                auth_guards=_find_auth_guards(full_code),
                path_guards=_find_path_guards(full_code),
                touches_fs=bool(_FS_IO_RE.search(body)),
                is_sensitive=_is_sensitive_unit("POST", act_name, act_name, full_code, nd),
                is_public_exempt=bool(_PUBLIC_ROUTE_EXEMPT_RE.search(act_name)),
                is_exposed_surface=True,
                node=nd,
            )
        )

    return units


def _extract_python_units(
    rel_path: str, text: str, nodes_by_file: dict[str, list[SurfaceNode]]
) -> list[_SiblingUnit]:
    units: list[_SiblingUnit] = []
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return units

    lines = text.splitlines()
    global_auth = bool(_PY_GLOBAL_AUTH_RE.search(text))

    def _slice(node: ast.AST) -> str:
        s = getattr(node, "lineno", 1)
        decs = getattr(node, "decorator_list", []) or []
        if decs:
            s = min(s, min(getattr(d, "lineno", s) for d in decs))
        e = getattr(node, "end_lineno", s)
        return "\n".join(lines[max(0, s - 1) : e])

    def _route_info_from_decorators(decs: list[ast.expr]) -> tuple[str, str, str] | None:
        for d in decs:
            if not isinstance(d, ast.Call):
                continue
            func = d.func
            if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
                obj = func.value.id
                attr = func.attr.lower()
                if attr in {"route", "get", "post", "put", "delete", "patch", "api_route"}:
                    rpath = ""
                    if d.args and isinstance(d.args[0], ast.Constant) and isinstance(d.args[0].value, str):
                        rpath = d.args[0].value
                    http_m = attr.upper() if attr != "route" else "GET"
                    for kw in d.keywords:
                        if kw.arg == "methods" and isinstance(kw.value, (ast.List, ast.Tuple)):
                            ms = [
                                elt.value.upper()
                                for elt in kw.value.elts
                                if isinstance(elt, ast.Constant) and isinstance(elt.value, str)
                            ]
                            if any(x in {"POST", "PUT", "DELETE", "PATCH"} for x in ms):
                                http_m = next(x for x in ms if x in {"POST", "PUT", "DELETE", "PATCH"})
                    return obj, http_m, rpath
                if attr in {"tool", "method", "rpc", "handler", "on"}:
                    rname = ""
                    if d.args and isinstance(d.args[0], ast.Constant) and isinstance(d.args[0].value, str):
                        rname = d.args[0].value
                    return f"rpc:{obj}", "RPC", rname
        return None

    # Top-level route/RPC functions
    for stmt in tree.body:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            rinfo = _route_info_from_decorators(stmt.decorator_list)
            if rinfo is None:
                continue
            obj, method, rpath = rinfo
            code = _slice(stmt)
            s_line = stmt.lineno
            e_line = getattr(stmt, "end_lineno", s_line)
            nd = _match_existing_node(nodes_by_file, rel_path, s_line, e_line)
            is_rpc = obj.startswith("rpc:")
            auth_g = ["router.before_request(auth)"] if (global_auth and not is_rpc) else _find_auth_guards(code)
            units.append(
                _SiblingUnit(
                    group_id=f"{'rpc_handler' if is_rpc else 'http_route'}:{rel_path}:{obj}",
                    group_kind="rpc_handler" if is_rpc else "http_route",
                    rel_path=rel_path,
                    language="python",
                    name=stmt.name,
                    route_or_action=rpath or stmt.name,
                    http_method=method,
                    start_line=s_line,
                    end_line=e_line,
                    code=code,
                    auth_guards=auth_g,
                    path_guards=_find_path_guards(code),
                    touches_fs=bool(_FS_IO_RE.search(code)),
                    is_sensitive=_is_sensitive_unit(method, stmt.name, rpath, code, nd),
                    is_public_exempt=bool(_PUBLIC_ROUTE_EXEMPT_RE.search(rpath or stmt.name)),
                    is_exposed_surface=True,
                    node=nd,
                )
            )
        elif isinstance(stmt, ast.ClassDef):
            cls_name = stmt.name
            cls_decs = "\n".join(_slice(d) for d in stmt.decorator_list) if stmt.decorator_list else ""
            cls_auth = bool(_find_auth_guards(cls_decs))
            is_rpc_cls = bool(re.search(r"(?:Servicer|Handler|Controller|View|Resource|API|Rpc|Endpoint)$", cls_name))
            for item in stmt.body:
                if not isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    continue
                if item.name.startswith("_") or item.name in _SKIP_METHOD_NAMES:
                    continue
                code = _slice(item)
                s_line = item.lineno
                e_line = getattr(item, "end_lineno", s_line)
                nd = _match_existing_node(nodes_by_file, rel_path, s_line, e_line)
                auth_g = ["class_decorator_auth"] if cls_auth else _find_auth_guards(code)
                units.append(
                    _SiblingUnit(
                        group_id=f"{'rpc_handler' if is_rpc_cls else 'class_method'}:{rel_path}:{cls_name}",
                        group_kind="rpc_handler" if is_rpc_cls else "class_method",
                        rel_path=rel_path,
                        language="python",
                        name=f"{cls_name}.{item.name}",
                        route_or_action=item.name,
                        http_method="RPC" if is_rpc_cls else "METHOD",
                        start_line=s_line,
                        end_line=e_line,
                        code=code,
                        auth_guards=auth_g,
                        path_guards=_find_path_guards(code),
                        touches_fs=bool(_FS_IO_RE.search(code)),
                        is_sensitive=_is_sensitive_unit("POST" if is_rpc_cls else "GET", item.name, item.name, code, nd),
                        is_public_exempt=bool(_PUBLIC_ROUTE_EXEMPT_RE.search(item.name)),
                        is_exposed_surface=is_rpc_cls,
                        node=nd,
                    )
                )

    return units


def _extract_java_units(
    rel_path: str, text: str, nodes_by_file: dict[str, list[SurfaceNode]]
) -> list[_SiblingUnit]:
    units: list[_SiblingUnit] = []
    # Check for class-level auth annotation
    cls_m = re.search(r"\bclass\s+([A-Za-z_]\w*)\b", text)
    if not cls_m:
        return units
    cls_name = cls_m.group(1)
    cls_header = text[max(0, cls_m.start() - 300) : cls_m.start()]
    cls_auth = bool(_JAVA_CLASS_AUTH_RE.search(cls_header))

    # Spring MVC HTTP endpoint methods
    for m in _JAVA_MAPPING_RE.finditer(text):
        ann = m.group("ann")
        rpath = m.group("path") or ""
        sig_window = text[m.end() : min(len(text), m.end() + 260)]
        meth_m = re.search(r"\b([A-Za-z_]\w*)\s*\([^)]*\)[^{;]{0,80}\{", sig_window)
        if not meth_m:
            continue
        mname = meth_m.group(1)
        brace_idx = m.end() + meth_m.end() - 1
        body, end_idx = _extract_brace_block(text, brace_idx)
        prev_sep = max(text.rfind("}", 0, m.start()), text.rfind("{", 0, m.start()), text.rfind(";", 0, m.start()))
        ann_start = max(prev_sep + 1, m.start() - 200) if prev_sep >= 0 else max(0, m.start() - 200)
        ann_prefix = text[ann_start:brace_idx]
        full_code = ann_prefix + body
        s_line = text.count("\n", 0, m.start()) + 1
        e_line = text.count("\n", 0, end_idx) + 1
        nd = _match_existing_node(nodes_by_file, rel_path, s_line, e_line)
        http_m = ann.replace("Mapping", "").upper()
        if http_m == "REQUEST":
            http_m = "POST" if "POST" in m.group(0).upper() else "GET"
        auth_g = ["class_auth_annotation"] if cls_auth else _find_auth_guards(full_code)
        units.append(
            _SiblingUnit(
                group_id=f"http_route:{rel_path}:{cls_name}",
                group_kind="http_route",
                rel_path=rel_path,
                language="java",
                name=f"{cls_name}.{mname}",
                route_or_action=rpath or mname,
                http_method=http_m,
                start_line=s_line,
                end_line=e_line,
                code=full_code,
                auth_guards=auth_g,
                path_guards=_find_path_guards(full_code),
                touches_fs=bool(_FS_IO_RE.search(body)),
                is_sensitive=_is_sensitive_unit(http_m, mname, rpath, full_code, nd),
                is_public_exempt=bool(_PUBLIC_ROUTE_EXEMPT_RE.search(rpath or mname)),
                is_exposed_surface=True,
                node=nd,
            )
        )
    return units


def _extract_class_method_units_from_nodes(nodes: list[SurfaceNode]) -> list[_SiblingUnit]:
    """Group existing class-method SurfaceNodes across all languages for path/auth symmetry."""
    units: list[_SiblingUnit] = []
    for n in nodes:
        if n.language == "python":
            # Python classes already extracted with full AST above
            continue
        sym = n.symbol or ""
        if "." not in sym and "::" not in sym:
            continue
        sep = "::" if "::" in sym else "."
        cls_part, meth_part = sym.rsplit(sep, 1)
        if not cls_part or not meth_part or meth_part.startswith("_") or meth_part in _SKIP_METHOD_NAMES:
            continue
        if meth_part in {"<top-level>", "<module>", "<anon>"}:
            continue
        if n.context.get("route"):
            continue
        snip = n.snippet or ""
        units.append(
            _SiblingUnit(
                group_id=f"class_method:{n.file_path}:{cls_part}",
                group_kind="class_method",
                rel_path=n.file_path,
                language=n.language,
                name=sym,
                route_or_action=meth_part,
                http_method="METHOD",
                start_line=n.start_line,
                end_line=n.end_line,
                code=snip,
                auth_guards=_find_auth_guards(snip),
                path_guards=_find_path_guards(snip),
                touches_fs=bool(_FS_IO_RE.search(snip)),
                is_sensitive=_is_sensitive_unit("GET", meth_part, meth_part, snip, n),
                is_public_exempt=bool(_PUBLIC_ROUTE_EXEMPT_RE.search(meth_part)),
                is_exposed_surface=bool(n.context.get("exported")),
                node=n,
            )
        )
    return units


def detect_sibling_guard_anomalies(
    source_root: Path,
    rel_files: list[str],
    nodes: list[SurfaceNode],
    file_texts: dict[str, str],
    llr_by_node: dict[str, dict[str, float]],
) -> tuple[list[SurfaceNode], dict[str, Any]]:
    """Run generalized sibling guard symmetry checks across HTTP routes, RPC handlers, and class methods.

    Returns `(newly_materialized_nodes, summary_meta)` while also enriching existing outlier nodes in-place.
    """
    nodes_by_file: dict[str, list[SurfaceNode]] = {}
    for n in nodes:
        nodes_by_file.setdefault(n.file_path, []).append(n)

    scan_texts: dict[str, str] = dict(file_texts)
    for rf in rel_files:
        if rf in scan_texts:
            continue
        if not rf.endswith((".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py", ".java")):
            continue
        fp = source_root / rf
        try:
            if fp.is_file() and fp.stat().st_size <= 524_288:
                scan_texts[rf] = fp.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

    all_units: list[_SiblingUnit] = []
    for rf, txt in scan_texts.items():
        if not txt:
            continue
        if rf.endswith((".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs")):
            all_units.extend(_extract_js_ts_units(rf, txt, nodes_by_file))
        elif rf.endswith(".py"):
            all_units.extend(_extract_python_units(rf, txt, nodes_by_file))
        elif rf.endswith(".java"):
            all_units.extend(_extract_java_units(rf, txt, nodes_by_file))

    all_units.extend(_extract_class_method_units_from_nodes(nodes))

    groups: dict[str, list[_SiblingUnit]] = {}
    for u in all_units:
        groups.setdefault(u.group_id, []).append(u)

    new_nodes: list[SurfaceNode] = []
    findings: list[dict[str, Any]] = []
    seen_node_viol: set[tuple[str, str]] = set()

    def _apply_anomaly(
        u: _SiblingUnit,
        viol_kind: str,
        guard_family: str,
        dominant_guards: list[str],
        guarded_names: list[str],
        total_n: int,
    ) -> None:
        is_manifest = u.group_kind in {"http_route", "rpc_handler"}
        nd = u.node
        if nd is not None:
            _cur_lv = nd.logic_verdict or {}
            if _cur_lv.get("status") == "SATISFIED" or _cur_lv.get("k4_status") == "SATISFIED":
                return
        if nd is None:
            nid = f"{u.rel_path}::{u.name}::{u.start_line}"
            sigs = ["access_control_gate"] if guard_family == "auth" else ["path_fs_io"]
            if u.group_kind == "http_route":
                sigs.append("http_route_entry")
            if "." in u.name:
                _cn, _mn = u.name.split(".", 1)
            elif "::" in u.name:
                _cn, _mn = u.name.split("::", 1)
            else:
                _cn, _mn = Path(u.rel_path).stem, u.name
            nd = SurfaceNode(
                node_id=nid,
                language=u.language,
                file_path=u.rel_path,
                module_name=Path(u.rel_path).stem,
                class_name=_cn,
                method_name=_mn,
                start_line=u.start_line,
                end_line=u.end_line,
                line_count=max(1, u.end_line - u.start_line + 1),
                priority_score=89.0 if is_manifest else 66.0,
                signals=sigs,
                snippet=u.code[:2400],
                context={
                    "exported": True,
                    "route": u.route_or_action if u.group_kind == "http_route" else "",
                    "http_method": u.http_method,
                },
            )
            u.node = nd
            new_nodes.append(nd)
            nodes_by_file.setdefault(u.rel_path, []).append(nd)

        key = (nd.node_id, viol_kind)
        if key in seen_node_viol:
            return
        seen_node_viol.add(key)

        guard_list_str = ", ".join(dominant_guards[:3])
        ratio_str = f"{len(guarded_names)}/{total_n}"
        nd.context["sibling_guard_anomaly"] = {
            "group_id": u.group_id,
            "group_kind": u.group_kind,
            "guard_family": guard_family,
            "violation_kind": viol_kind,
            "dominant_guards": dominant_guards[:4],
            "guarded_siblings": guarded_names[:5],
            "ratio": ratio_str,
            "detail": f"missing {guard_family} guard ({ratio_str} siblings enforce {guard_list_str})",
        }

        lv = dict(nd.logic_verdict or {})
        ex_viols = list(lv.get("explicit_violations") or [])
        lat_viols = list(lv.get("latent_violations") or [])
        horn = list(lv.get("horn_rules_fired") or [])
        if is_manifest:
            if viol_kind not in ex_viols:
                ex_viols.append(viol_kind)
            lv["status"] = "VIOLATED"
            lv["k4_status"] = "MANIFEST_VIOLATED"
            lv["explicit_violations"] = ex_viols
            lv["latent_violations"] = lat_viols
            horn.append(
                f"SiblingGuardAsymmetry({u.group_kind}, {ratio_str}, {guard_list_str}) |- ManifestSafetyViolated(m)"
            )
            nd.priority_score = max(float(nd.priority_score), 88.5)
            nd.prior_probability = max(float(nd.prior_probability or 0.0), 0.78)
            llr_map = llr_by_node.setdefault(nd.node_id, {})
            llr_map["hoare_k3"] = max(float(llr_map.get("hoare_k3", 0.0)), 1.65)
            llr_map["sibling_guard_anomaly"] = 0.85
        else:
            if viol_kind not in lat_viols and viol_kind not in ex_viols:
                lat_viols.append(viol_kind)
            if lv.get("k4_status") != "MANIFEST_VIOLATED":
                lv["status"] = "UNPROVEN"
                lv["k4_status"] = "LATENT_VIOLATED"
            lv["explicit_violations"] = ex_viols
            lv["latent_violations"] = lat_viols
            horn.append(
                f"SiblingGuardAsymmetry({u.group_kind}, {ratio_str}, {guard_list_str}) |- LatentViolated(m)"
            )
            nd.priority_score = max(float(nd.priority_score), 64.0)
            nd.prior_probability = max(float(nd.prior_probability or 0.0), 0.58)
            llr_map = llr_by_node.setdefault(nd.node_id, {})
            llr_map["hoare_k3"] = max(float(llr_map.get("hoare_k3", 0.0)), 0.75)
            llr_map["sibling_guard_anomaly"] = 0.45
        lv["horn_rules_fired"] = horn
        nd.logic_verdict = lv

        findings.append({
            "node_id": nd.node_id,
            "symbol": nd.symbol,
            "file_path": nd.file_path,
            "line": nd.start_line,
            "group_id": u.group_id,
            "group_kind": u.group_kind,
            "violation_kind": viol_kind,
            "ratio": ratio_str,
            "dominant_guards": dominant_guards[:4],
            "k4_status": lv["k4_status"],
        })

    for gid, members in groups.items():
        if len(members) < 3:
            continue

        # 1. Auth/AuthZ sibling symmetry check (exclude explicitly public endpoints from denominator & outliers)
        auth_candidates = [m for m in members if not m.is_public_exempt]
        if len(auth_candidates) >= 3:
            guarded = [m for m in auth_candidates if m.auth_guards]
            unguarded = [m for m in auth_candidates if not m.auth_guards and m.is_sensitive]
            if len(guarded) >= 2 and unguarded and (len(guarded) / len(auth_candidates)) >= 0.60:
                guard_freq: dict[str, int] = {}
                for gm in guarded:
                    for g in gm.auth_guards:
                        guard_freq[g] = guard_freq.get(g, 0) + 1
                dominant = [k for k, _ in sorted(guard_freq.items(), key=lambda kv: (-kv[1], kv[0]))]
                guarded_names = [gm.name for gm in guarded]
                for out in unguarded:
                    _apply_anomaly(
                        out,
                        "sibling_missing_auth_guard",
                        "auth",
                        dominant,
                        guarded_names,
                        len(auth_candidates),
                    )

        # 2. Path-confinement sibling symmetry check (strictly among file-touching siblings with dynamic input)
        fs_members = [m for m in members if m.touches_fs and (m.path_guards or _has_dynamic_fs_input(m.code))]
        if len(fs_members) >= 3:
            p_guarded = [m for m in fs_members if m.path_guards]
            p_unguarded = [m for m in fs_members if not m.path_guards]
            if len(p_guarded) >= 2 and p_unguarded and (len(p_guarded) / len(fs_members)) >= 0.60:
                p_freq: dict[str, int] = {}
                for gm in p_guarded:
                    for g in gm.path_guards:
                        p_freq[g] = p_freq.get(g, 0) + 1
                dominant_p = [k for k, _ in sorted(p_freq.items(), key=lambda kv: (-kv[1], kv[0]))]
                guarded_p_names = [gm.name for gm in p_guarded]
                for out in p_unguarded:
                    _apply_anomaly(
                        out,
                        "sibling_missing_path_guard",
                        "path",
                        dominant_p,
                        guarded_p_names,
                        len(fs_members),
                    )

    meta = {
        "groups_analyzed": len(groups),
        "anomalies_found": len(findings),
        "materialized_nodes": len(new_nodes),
        "findings": findings[:20],
    }
    return new_nodes, meta
