"""Cross-language framework-specific high-SNR K3 violation detectors.

Covers five modern web/backend vulnerability classes across Python, JS/TS, Go,
Java, and PHP beyond classic `exec`/`eval`/raw-SQL concatenation:
  1. Framework SSTI & Expression Injection (CWE-1336 / CWE-94)
  2. Framework Unsafe Deserialization Variants (CWE-502)
  3. Unvalidated-URL SSRF & Open Redirect (CWE-918 / CWE-601)
  4. ORM Raw Query & Dynamic SQL Injection (CWE-89)
  5. Cross-Language Archive Zip-Slip / Tar-Slip & Unrestricted File Upload (CWE-22 / CWE-434)

Every rule enforces two SNR gates:
  - Dynamic (non-literal) argument flow into the framework sink;
  - Absence of a domain-specific safety guard (allowlist, sandbox, safe schema,
    parameterized binding, or canonical path confinement).
"""

from __future__ import annotations

import re
from typing import AbstractSet

# ---------------------------------------------------------------------------
# Shared external/user input source & guard patterns
# ---------------------------------------------------------------------------

_EXTERNAL_INPUT_SOURCE_RE = re.compile(
    r"(?:"
    # JS / TS (Express, Fastify, Koa, Next, Socket.IO, GraphQL)
    r"\breq\.(?:body|query|params|headers|cookies|url|originalUrl)\b|"
    r"\brequest\.(?:body|query|params|headers|cookies|args|form|json|values|data|files|GET|POST|META|query_params|path_params)\b|"
    r"\bctx\.(?:request\.body|query|params|headers)\b|"
    r"\bsearchParams\.get\s*\(|"
    # Python (FastAPI, Flask, Django, aiohttp, Tornado)
    r"\b(?:Query|Body|Form|Header|Cookie|File|UploadFile)\s*\(|"
    r"\bself\.get_(?:argument|query_argument|body_argument)\s*\(|"
    # Go (net/http, Gin, Echo, Fiber, gRPC / Connect-RPC)
    r"\b(?:r\.URL\.Query|r\.FormValue|r\.PostFormValue|r\.Header\.Get|r\.Body|"
    r"c\.Query|c\.Param|c\.Params|c\.PostForm|c\.ShouldBind|c\.BindJSON|c\.QueryParam|c\.FormValue|"
    r"req\.Get[A-Z]\w*|request\.Get[A-Z]\w*|req\.Msg\.)\b|"
    # Java (Spring MVC, JAX-RS, Servlet)
    r"@(?:RequestParam|PathVariable|RequestBody|RequestHeader|CookieValue|QueryParam|FormParam)\b|"
    r"\b(?:getParameter|getHeader|getQueryString|getInputStream|getReader)\s*\(|"
    # PHP (Superglobals, Laravel, Symfony, Typecho)
    r"\$_(?:GET|POST|REQUEST|COOKIE|FILES|SERVER)\b|php://input|"
    r"\$(?:this->)?request->(?:get|input|all|post|query|json|getValues|getString|getRawValue|getParam|getQuery|getPost)\s*\("
    r")"
)

_SSRF_GUARD_RE = re.compile(
    r"\b(?:"
    r"isPrivateIP|isInternalIP|isLocalIP|isLoopback|isLinkLocal|isSiteLocalAddress|"
    r"isAnyLocalAddress|isLoopbackAddress|isPrivate|is_private|is_loopback|is_reserved|is_link_local|"
    r"ssrfFilter|ssrfGuard|ssrfCheck|preventSSRF|blockPrivate|checkSSRF|validateUrl|validateURL|"
    r"isAllowedHost|isAllowedUrl|isAllowedDomain|allowedHosts|allowedDomains|allowedOrigins|"
    r"ALLOWED_HOSTS|ALLOWED_DOMAINS|ALLOWED_URLS|HOST_ALLOWLIST|URL_ALLOWLIST|"
    r"whitelist|allowlist|FILTER_FLAG_NO_PRIV_RANGE|FILTER_FLAG_NO_RES_RANGE|"
    r"private-ip|ipaddr\.parse|ipaddress\.ip_address|net\.ParseIP|safeFetch|safeAxios"
    r")\b",
    re.IGNORECASE,
)

_REDIRECT_GUARD_RE = re.compile(
    r"\b(?:"
    r"url_has_allowed_host_and_scheme|is_safe_url|isSafeRedirect|isSafeUrl|validateRedirect|"
    r"allowedHosts|allowedDomains|ALLOWED_HOSTS|allowedRedirect|whitelist|allowlist|"
    r"sameOrigin|startsWith\s*\(\s*['\"]/['\"]|startswith\s*\(\s*['\"]/['\"]|"
    r"url\.Parse\s*\([^)]+\)[\s\S]{0,120}\.Host\s*==\s*\"\"|"
    r"\bpath\.Clean\s*\(\s*r\.URL\."
    r")\b",
    re.IGNORECASE,
)

_PATH_CONFINEMENT_GUARD_RE = re.compile(
    r"(?:"
    r"\b(?:getCanonicalPath|toRealPath|realpath|abspath|commonpath|is_relative_to)\b|"
    r"\bpath\.resolve\s*\([\s\S]{0,200}\.startsWith\s*\(|"
    r"\bfilepath\.Clean\s*\([\s\S]{0,200}\bstrings\.HasPrefix\s*\(|"
    r"\bfilter\s*=\s*['\"](?:data|tar)['\"]"
    r")"
)

# ---------------------------------------------------------------------------
# 1. Framework SSTI & Expression Injection (CWE-1336 / CWE-94)
# ---------------------------------------------------------------------------

# Python additional template engines beyond Jinja2 (Mako, Tornado, Django, Chameleon)
_PY_EXTRA_SSTI_RE = re.compile(
    r"\b(?:mako\.template\.Template|tornado\.template\.Template|"
    r"django\.template\.Template|chameleon\.PageTemplate|PageTemplate)\s*\(\s*"
    r"(?![\"'][^\"']*[\"']\s*[,)])[A-Za-z_][\w.()\[\]\"' ]*"
)

# JS/TS template engines rendering dynamic template string (not literal)
_JS_SSTI_RE = re.compile(
    r"\b(?:ejs\.(?:render|compile)|pug\.(?:render|compile)|"
    r"nunjucks\.renderString|Handlebars\.compile|eta\.renderString|dot\.template)\s*\(\s*"
    r"(?![\"'`][^\"'`$]*[\"'`]\s*[,)])"
    r"(?!fs\.readFile(?:Sync)?\s*\()"
    r"[A-Za-z_$][\w$.()\[\]]*"
)
_JS_SSTI_GUARD_RE = re.compile(r"\b(?:allowedTemplates|templateAllowlist|sanitizeTemplate|escapeHtml)\b", re.IGNORECASE)

# Java SSTI / Expression Language (Velocity, MVEL, GroovyShell, EL, Freemarker StringReader)
_JAVA_SSTI_EL_RE = re.compile(
    r"(?:"
    r"\bVelocity\.evaluate\s*\([^;\n]{0,180},\s*(?!\"[^\"]*\"\s*\))[a-z_$][\w$.()]*|"
    r"\bMVEL\.eval\s*\(\s*(?!\"[^\"]*\"\s*[,)])[a-z_$][\w$.()]*|"
    r"\bGroovyShell\b[\s\S]{0,180}\.evaluate\s*\(\s*(?!\"[^\"]*\"\s*[,)])[a-z_$][\w$.()]*|"
    r"\bcreateValueExpression\s*\([^;\n]{0,120},\s*(?!\"[^\"]*\"\s*,)[a-z_$][\w$.()]*|"
    r"\bnew\s+Template\s*\([^;\n]{0,100},\s*new\s+StringReader\s*\(\s*(?!\"[^\"]*\"\s*\))[a-z_$][\w$.()]*"
    r")"
)
_JAVA_SSTI_GUARD_RE = re.compile(
    r"\b(?:Sandbox|SecureASTCustomizer|TemplateClassResolver\.ALLOWS_NOTHING_RESOLVER|SAFER_RESOLVER|allowlist|whitelist)\b",
    re.IGNORECASE,
)

# PHP SSTI (Twig createTemplate, Smarty string:, Laravel Blade::render)
_PHP_SSTI_RE = re.compile(
    r"(?:"
    r"->\s*createTemplate\s*\(\s*[^;\n)]*\$|"
    r"->\s*(?:fetch|display)\s*\(\s*['\"]string:['\"]\s*\.\s*\$|"
    r"\bBlade::render\s*\(\s*[^;\n)]*\$"
    r")"
)
_PHP_SSTI_GUARD_RE = re.compile(r"\b(?:SandboxExtension|enableSandbox|SecurityPolicy|allowlist|whitelist)\b", re.IGNORECASE)

# Go text/template or html/template Parse(dynamic)
_GO_SSTI_PARSE_RE = re.compile(
    r"\btemplate\.New\s*\([^)\n]*\)\s*(?:\.[A-Za-z_]\w*\([^)\n]*\)\s*)*\.Parse\s*\(\s*"
    r"(?![\"`][^\"`]*[\"`]\s*\))[A-Za-z_][\w.()\[\]]*"
)

# ---------------------------------------------------------------------------
# 2. Framework Unsafe Deserialization Variants (CWE-502)
# ---------------------------------------------------------------------------

_PY_EXTRA_DESER_RE = re.compile(
    r"(?:"
    r"\bjoblib\.load\s*\(\s*(?![\"'][^\"']*[\"']\s*[,)])|"
    r"\b(?:numpy|np)\.load\s*\([^)\n]*\ballow_pickle\s*=\s*True\b|"
    r"\bjsonpickle\.decode\s*\(\s*(?![\"'][^\"']*[\"']\s*[,)])"
    r")"
)

_JS_UNSAFE_DESER_RE = re.compile(
    r"(?:"
    r"\b(?:serialize|nodeSerialize|node_serialize)\.unserialize\s*\(\s*(?![\"'`][^\"'`$]*[\"'`]\s*\))|"
    r"\byaml\.load\s*\(\s*(?![\"'`][^\"'`$]*[\"'`]\s*[,)])"
    r")"
)
_JS_YAML_SAFE_SCHEMA_RE = re.compile(
    r"\b(?:JSON_SCHEMA|FAILSAFE_SCHEMA|CORE_SCHEMA|DEFAULT_SAFE_SCHEMA|safeLoad)\b"
)

_JAVA_FRAMEWORK_DESER_RE = re.compile(
    r"(?:"
    r"\bXMLDecoder\b[\s\S]{0,220}\.readObject\s*\(|"
    r"\bXStream\b[\s\S]{0,260}\.fromXML\s*\(\s*(?!\"[^\"]*\"\s*\))|"
    r"\bnew\s+Yaml\s*\(\s*\)\s*\.load(?:As|All)?\s*\(\s*(?!\"[^\"]*\"\s*[,)])|"
    r"\bHessian2?Input\b[\s\S]{0,220}\.readObject\s*\(|"
    r"\bkryo\.readClassAndObject\s*\(|"
    r"\b(?:enableDefaultTyping|activateDefaultTyping)\s*\(|"
    r"\bsetAutoTypeSupport\s*\(\s*true\s*\)"
    r")"
)
_JAVA_DESER_GUARD_RE = re.compile(
    r"\b(?:SafeConstructor|setupDefaultSecurity|allowTypes|allowTypesByWildcard|addPermission|NoTypePermission|"
    r"ObjectInputFilter|PolymorphicTypeValidator|BasicPolymorphicTypeValidator|setRegistrationRequired\s*\(\s*true\s*\))\b"
)

_PHP_UNSERIALIZE_RE = re.compile(r"(?<!->)(?<!::)(?<!function\s)(?<!function\s&)\b@?unserialize\s*\(\s*([^;\n)]+)\)")
_PHP_UNSERIALIZE_SAFE_RE = re.compile(r"['\"]allowed_classes['\"]\s*=>\s*(?:false|\[)")

# ---------------------------------------------------------------------------
# 3. Unvalidated-URL SSRF & Open Redirect (CWE-918 / CWE-601)
# ---------------------------------------------------------------------------

_SSRF_SINK_PATTERNS: tuple[re.Pattern[str], ...] = (
    # Python
    re.compile(
        r"\b(?:requests\.(?:get|post|put|delete|head|patch|request)|"
        r"urllib\.request\.urlopen|httpx\.(?:get|post|put|delete|request)|"
        r"session\.(?:get|post|put|delete|request))\s*\(\s*"
        r"(?![\"'][^\"']*[\"']\s*[,)])(?![frb]?[\"']https?://[A-Za-z0-9._-]+/)[A-Za-z_][\w.\[\]]*"
    ),
    # JS / TS (fetch, axios, got, http.get/request, puppeteer/playwright page.goto)
    re.compile(
        r"\b(?:fetch|axios(?:\.(?:get|post|put|delete|patch|head|request))?|"
        r"got(?:\.(?:get|post|put|delete))?|https?\.(?:get|request)|page\.goto)\s*\(\s*"
        r"(?![\"'`][^\"'`$]*[\"'`]\s*[,)])"
        r"(?!`https?://[A-Za-z0-9._-]+(?::\d+)?/)"
        r"(?!['\"]https?://[A-Za-z0-9._-]+(?::\d+)?/)"
        r"(?!['\"]/)"
        r"(?!`/)"
        r"[A-Za-z_$][\w$.\[\]]*"
    ),
    # Go (http.Get, http.Post, http.Head, http.NewRequest/WithContext with dynamic URL arg)
    re.compile(
        r"(?:\bhttp\.(?:Get|Post|Head)\s*\(\s*(?![\"`][^\"`]*[\"`]\s*[,)])[A-Za-z_][\w.()\[\]]*|"
        r"\bhttp\.NewRequest(?:WithContext)?\s*\([^;\n]{0,120},\s*(?![\"`][^\"`]*[\"`]\s*[,)])[A-Za-z_][\w.()\[\]]*)"
    ),
    # Java (RestTemplate, URL.openConnection, URI.create, Request.Builder().url)
    re.compile(
        r"(?:\.(?:getForObject|getForEntity|postForObject|exchange)\s*\(\s*(?!\"[^\"]*\"\s*,)[a-z_$][\w$.()]*|"
        r"\bnew\s+URL\s*\(\s*(?!\"[^\"]*\"\s*\))[a-z_$][\w$.()]*\s*\)\s*\.openConnection\s*\(|"
        r"\.url\s*\(\s*(?!\"[^\"]*\"\s*\))[a-z_$][\w$.()]*\s*\)|"
        r"\bHttpRequest\.newBuilder\s*\(\s*URI\.create\s*\(\s*(?!\"[^\"]*\"\s*\))[a-z_$][\w$.()]*)"
    ),
    # PHP (curl_setopt CURLOPT_URL, curl_init, Laravel Http::get/post)
    re.compile(
        r"(?:\bcurl_setopt\s*\([^;\n,]+,\s*CURLOPT_URL\s*,\s*[^;\n)]*\$|"
        r"\bcurl_init\s*\(\s*\$|"
        r"\bHttp::(?:get|post|put|delete|head)\s*\(\s*\$)"
    ),
)

# Relative-only URL pattern (e.g. `fetch('/api/' + id)` or `axios.get(`${base}/...`)`)
_RELATIVE_URL_PREFIX_RE = re.compile(
    r"""(?:\bfetch|\baxios(?:\.\w+)?|\bgot(?:\.\w+)?|\bpage\.goto|\bhttp\.(?:Get|Post|NewRequest(?:WithContext)?))\s*\(\s*(?:[^,\n]*,\s*)?[`"'](?:/|\$\{(?:base|api|endpoint|origin|host)[A-Za-z0-9_]*\}/)"""
)

_OPEN_REDIRECT_PATTERNS: tuple[re.Pattern[str], ...] = (
    # JS / Express
    re.compile(
        r"\bres\.redirect\s*\(\s*(?:\d{3}\s*,\s*)?"
        r"(?![\"'`][^\"'`$]*[\"'`]\s*\))(?![\"'`]/)"
        r"[A-Za-z_$][\w$.\[\]]*"
    ),
    # Python (Flask / Django / FastAPI)
    re.compile(
        r"\b(?:flask\.redirect|redirect|HttpResponseRedirect|RedirectResponse)\s*\(\s*"
        r"(?![\"'][^\"']*[\"']\s*[,)])(?![\"']/)(?!url_for\s*\()"
        r"[A-Za-z_][\w.\[\]()\"']*"
    ),
    # Go (net/http, Gin, Echo)
    re.compile(
        r"(?:\bhttp\.Redirect\s*\([^;\n,]+,[^;\n,]+,\s*(?![\"`][^\"`]*[\"`]\s*,)(?![\"`]/)[A-Za-z_][\w.()]*|"
        r"\bc\.Redirect\s*\([^;\n,]+,\s*(?![\"`][^\"`]*[\"`]\s*\))(?![\"`]/)(?!http\.Status[A-Za-z]+\b)(?!\d{3}\b)[A-Za-z_][\w.()]*)"
    ),
    # Java / Spring
    re.compile(
        r"(?:\.sendRedirect\s*\(\s*(?!\"[^\"]*\"\s*\))(?!\"/)[a-z_$][\w$.()]*|"
        r"\breturn\s+\"redirect:\"\s*\+\s*[a-z_$][\w$.()]*)"
    ),
    # PHP
    re.compile(
        r"\bheader\s*\(\s*['\"]Location:\s*['\"]\s*\.\s*\$|"
        r"\bheader\s*\(\s*\"Location:\s*\$"
    ),
)

# ---------------------------------------------------------------------------
# 4. ORM Raw Query & Framework SQL Injection (CWE-89)
# ---------------------------------------------------------------------------

_JS_ORM_RAW_SQL_RE = re.compile(
    r"(?:"
    r"\b(?:sequelize\.query|knex\.raw|db\.raw|prisma\.\$(?:query|execute)RawUnsafe)\s*\(\s*"
    r"(?:`[^`]*\$\{[^`]*`|[^;\n)]*(?:\+\s*[A-Za-z_$][\w$.]*))|"
    r"\b(?:sequelize\.query|knex\.raw|db\.raw|pool\.query|db\.query|conn(?:ection)?\.query|client\.query)\s*\(\s*"
    r"`[^`]*\b(?:SELECT|INSERT|UPDATE|DELETE|WHERE|ORDER\s+BY)\b[^`]*\$\{[^`]*`"
    r")",
    re.IGNORECASE,
)
_JS_ORM_SAFE_RE = re.compile(r"\b(?:replacements|bind|escapeId|escape|Prisma\.sql)\b")

_GO_ORM_RAW_SQL_RE = re.compile(
    r"\.\s*(?:Raw|Exec|Where|Query|QueryRow|QueryContext|ExecContext)\s*\(\s*"
    r"(?:fmt\.Sprintf\s*\([^;\n)]*|"
    r"[\"`][^\"`]*(?:SELECT|INSERT|UPDATE|DELETE|WHERE|ORDER\s+BY)[^\"`]*[\"`]\s*\+\s*[A-Za-z_]\w*)",
    re.IGNORECASE,
)
_GO_ORM_PARAM_SAFE_RE = re.compile(
    r"\.\s*(?:Raw|Exec|Where|Query|QueryRow)\s*\(\s*[\"`][^\"`]*(?:\?|\$\d+)[^\"`]*[\"`]\s*,"
)

_JAVA_ORM_RAW_SQL_RE = re.compile(
    r"(?:"
    r"\b(?:jdbcTemplate\.(?:query|queryForObject|queryForList|update|execute)|"
    r"entityManager\.create(?:Native)?Query|session\.create(?:Native|SQL)?Query)\s*\(\s*"
    r"[^;\n)]*\+\s*(?![A-Z][A-Z0-9_]{2,}\b)[a-z_$][\w$.()]*|"
    r"@(?:Select|Update|Delete|Insert)\s*\([^)]*\$\{[^}]+\}"
    r")"
)
_JAVA_SQL_SAFE_RE = re.compile(r"\b(?:setParameter|PreparedStatement|SqlParameterSource|quoteIdentifier)\b")

_PHP_ORM_RAW_SQL_RE = re.compile(
    r"(?:\bDB::(?:raw|select|statement|unprepared)|(?:->|::)\s*(?:whereRaw|orderByRaw|selectRaw|havingRaw))\s*\(\s*"
    r"(?:['\"][^'\"]*['\"]\s*\.\s*\$|\"[^\"]*\$[A-Za-z_]\w*[^\"]*\")"
)

# ---------------------------------------------------------------------------
# 5. Cross-Language Archive Zip-Slip / Tar-Slip & Unrestricted File Upload
# ---------------------------------------------------------------------------

_PY_TAR_EXTRACTALL_RE = re.compile(r"\b(?:tar|tf|tarfile|archive)\w*\.extractall\s*\(([^)\n]*)\)")
_PY_ZIP_EXTRACT_RE = re.compile(r"\b(?:zf|zipf|zip_file|zipfile|archive)\w*\.extract(?:all)?\s*\(")

_GO_ARCHIVE_READER_RE = re.compile(r"\b(?:zip\.OpenReader|zip\.NewReader|tar\.NewReader)\s*\(")
_GO_ARCHIVE_JOIN_WRITE_RE = re.compile(
    r"\bfilepath\.Join\s*\([^;\n)]*\.(?:Name|Header\.Name)\b"
)

_JS_ARCHIVE_EXTRACT_RE = re.compile(
    r"(?:\.extractAllTo\s*\(|\bunzipper\.Extract\s*\(|"
    r"\byauzl\b[\s\S]{0,400}\bfileName\b[\s\S]{0,200}\b(?:createWriteStream|writeFile)\s*\()"
)

_PHP_UPLOAD_MOVE_RE = re.compile(
    r"\bmove_uploaded_file\s*\(\s*\$_FILES\b[^;\n]*\)"
)
_PHP_UPLOAD_ORIG_NAME_RE = re.compile(r"\$_FILES\s*\[[^\]]+\]\s*\[\s*['\"]name['\"]\s*\]")
_PHP_UPLOAD_GUARD_RE = re.compile(
    r"\b(?:pathinfo|in_array|mime_content_type|finfo_file|getimagesize|allowed_ext|allowedExtensions|whitelist|allowlist)\b",
    re.IGNORECASE,
)


def _has_user_input(code: str, signals: set[str], method_name: str = "") -> bool:
    """True only when code directly reads external request/RPC input or is an HTTP route handler.

    Avoids firing SSRF/Open-Redirect on generic public helper methods or `<top-level>`
    module code that merely take a URL parameter or read server-side config.
    """
    if method_name == "<top-level>":
        return False
    if _EXTERNAL_INPUT_SOURCE_RE.search(code):
        return True
    if signals & {"http_route_entry", "http_route_handler"}:
        return True
    return False


def detect_framework_k3_violations(
    code: str,
    signals: list[str],
    *,
    method_name: str = "",
    is_exposed_entry: bool = False,
    verified_guards: AbstractSet[str] | None = None,
) -> list[str]:
    """Run cross-language framework-specific high-SNR K3 violation checks.

    Returns a deduplicated list of explicit violation names to merge into
    `LogicVerdict.explicit_violations`.
    """
    guards = verified_guards or frozenset()
    sig_set = set(signals)
    violations: list[str] = []

    def _add(name: str) -> None:
        if name not in violations:
            violations.append(name)

    has_input = _has_user_input(code, sig_set, method_name)

    # ------------------------------------------------------------------
    # 1. Framework SSTI & Expression Injection
    # ------------------------------------------------------------------
    if "template_ssti" in sig_set or "go_ssti" in sig_set or "deserialization_reflect" in sig_set:
        # Python extra engines (Mako / Tornado / Django / Chameleon)
        if _PY_EXTRA_SSTI_RE.search(code) and not re.search(r"\b(?:SandboxedEnvironment|ImmutableSandboxedEnvironment)\b", code):
            _add("python_ssti_template_injection")

        # JS/TS SSTI
        if _JS_SSTI_RE.search(code) and not _JS_SSTI_GUARD_RE.search(code):
            _add("js_ssti_template_injection")

        # Java SSTI / EL (Velocity / MVEL / GroovyShell / EL / Freemarker)
        if _JAVA_SSTI_EL_RE.search(code) and not _JAVA_SSTI_GUARD_RE.search(code):
            _add("java_ssti_or_el_injection")

        # PHP SSTI (Twig / Smarty / Blade)
        if _PHP_SSTI_RE.search(code) and not _PHP_SSTI_GUARD_RE.search(code):
            _add("php_ssti_template_injection")

        # Go text/template dynamic Parse
        if _GO_SSTI_PARSE_RE.search(code) and has_input:
            _add("go_ssti_template_injection")

    # ------------------------------------------------------------------
    # 2. Framework Unsafe Deserialization Variants
    # ------------------------------------------------------------------
    if sig_set & {"deserialization_reflect", "deserialization", "prototype_deser"}:
        # Python extra deserialization (joblib, numpy allow_pickle, jsonpickle)
        if _PY_EXTRA_DESER_RE.search(code):
            _add("python_unsafe_deserialization")

        # JS/TS unsafe deserialization (node-serialize, js-yaml unsafe load)
        if _JS_UNSAFE_DESER_RE.search(code) and not _JS_YAML_SAFE_SCHEMA_RE.search(code):
            _add("js_unsafe_deserialization")

        # Java framework deserialization (XMLDecoder, XStream, SnakeYAML, Hessian, Kryo, Jackson/Fastjson)
        if _JAVA_FRAMEWORK_DESER_RE.search(code) and not _JAVA_DESER_GUARD_RE.search(code):
            _add("java_unsafe_deserialization_framework")

        # PHP unserialize without allowed_classes => false
        if "deserialization" in sig_set:
            for um in _PHP_UNSERIALIZE_RE.finditer(code):
                arg_str = um.group(1)
                if "$" in arg_str and not _PHP_UNSERIALIZE_SAFE_RE.search(arg_str):
                    _add("php_unsafe_deserialization")
                    break

    # ------------------------------------------------------------------
    # 3. Unvalidated-URL SSRF & Open Redirect (gated on user input!)
    # ------------------------------------------------------------------
    if sig_set & {"ssrf_network", "ssrf_xxe_network", "go_ssrf", "xss_redirect", "go_open_redirect"}:
        if has_input and "ssrf" not in guards and not _SSRF_GUARD_RE.search(code):
            if not _RELATIVE_URL_PREFIX_RE.search(code):
                for pat in _SSRF_SINK_PATTERNS:
                    if pat.search(code):
                        _add("framework_ssrf_unvalidated_url")
                        break

        if has_input and "redirect" not in guards and not _REDIRECT_GUARD_RE.search(code):
            for pat in _OPEN_REDIRECT_PATTERNS:
                if pat.search(code):
                    _add("framework_open_redirect")
                    break

    # ------------------------------------------------------------------
    # 4. ORM Raw Query & Framework SQL Injection
    # ------------------------------------------------------------------
    if sig_set & {"sql_nosql_query", "sql_query", "sql_provider", "go_sql_injection"}:
        if "sql" not in guards and "parameterized" not in guards:
            if _JS_ORM_RAW_SQL_RE.search(code) and not _JS_ORM_SAFE_RE.search(code):
                _add("js_orm_raw_sql_injection")

            if (
                _GO_ORM_RAW_SQL_RE.search(code)
                and not _GO_ORM_PARAM_SAFE_RE.search(code)
                and not re.search(r"\b(?:setval\s*\(|CREATE\s+(?:UNIQUE\s+)?(?:TABLE|INDEX)|ALTER\s+TABLE|DROP\s+(?:TABLE|INDEX))", code, re.IGNORECASE)
            ):
                _add("go_orm_raw_sql_injection")

            if _JAVA_ORM_RAW_SQL_RE.search(code) and not _JAVA_SQL_SAFE_RE.search(code):
                _add("java_orm_raw_sql_injection")

            if _PHP_ORM_RAW_SQL_RE.search(code):
                _add("php_orm_raw_sql_injection")

    # ------------------------------------------------------------------
    # 5. Cross-Language Archive Zip-Slip & Unrestricted File Upload
    # ------------------------------------------------------------------
    if sig_set & {"path_file_zip", "path_fs_io", "path_file_upload", "go_path_traversal", "go_zip_slip"}:
        if "path" not in guards and not _PATH_CONFINEMENT_GUARD_RE.search(code):
            # Python tarfile.extractall without PEP 706 filter=
            for tm in _PY_TAR_EXTRACTALL_RE.finditer(code):
                if "filter=" not in tm.group(1):
                    _add("python_archive_zip_slip")
                    break
            # Python zipfile.extractall with external input
            if "python_archive_zip_slip" not in violations and has_input and _PY_ZIP_EXTRACT_RE.search(code):
                _add("python_archive_zip_slip")

            # Go zip/tar extraction into filepath.Join(..., f.Name) without prefix guard
            if _GO_ARCHIVE_READER_RE.search(code) and _GO_ARCHIVE_JOIN_WRITE_RE.search(code):
                _add("go_archive_zip_slip")

            # JS/TS archive extraction
            if _JS_ARCHIVE_EXTRACT_RE.search(code) and has_input:
                _add("js_archive_zip_slip")

        # PHP move_uploaded_file using client $_FILES[...]['name'] without extension/MIME check
        if _PHP_UPLOAD_MOVE_RE.search(code) and _PHP_UPLOAD_ORIG_NAME_RE.search(code):
            if not _PHP_UPLOAD_GUARD_RE.search(code):
                _add("php_unrestricted_file_upload")

    return violations
