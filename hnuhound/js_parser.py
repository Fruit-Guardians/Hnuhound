"""Deterministic JavaScript / TypeScript / ArkTS function chunker and static tagger.

Supports standard function declarations, arrow functions, class/object methods,
CommonJS default `module.exports = function(...)` exports, Express/Koa/Fastify
route handlers, and top-level script fallback while skipping braces inside
quotes, template literals, and comments.
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any

from .java_parser import mask_ast_noise_spans, offset_to_line
from .models import SurfaceNode

JS_CLASS_RE = re.compile(r"\bclass\s+([A-Za-z_$][\w$]*)\b")

# 1. Standard function declarations: `export async function foo(...) {` (supports `options = {}` & TS object param types)
JS_FUNC_DECL_RE = re.compile(
    r"^[ \t]*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s*\*?\s*"
    r"([A-Za-z_$][\w$]*)\s*(?:<[^<>;{}\r\n]{1,120}>)?\s*\((?:[^;{}()]|\{[^{};]{0,120}\}){0,450}\)"
    r"(?:\s*:\s*(?:[^{;]|<[^{};]*>){1,160})?\s*\{",
    re.MULTILINE,
)

# 2. Assigned arrow / function expressions:
#    `const foo = async (...) => {`, `exports.foo = function(...) {`, or `module.exports = function(...) {`
JS_ASSIGNED_FN_RE = re.compile(
    r"^[ \t]*(?:(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)|"
    r"(?:exports|module\.exports)\.([A-Za-z_$][\w$]*)|"
    r"(module\.exports))\s*"
    r"(?::\s*[^=\n]{1,80})?=\s*(?:async\s+)?"
    r"(?:function(?:\s+([A-Za-z_$][\w$]*))?\s*\((?:[^;{}()]|\{[^{};]{0,120}\}){0,450}\)|"
    r"\((?:[^;{}()]|\{[^{};]{0,120}\}){0,450}\)\s*(?::\s*[^{;]{1,80})?=>|"
    r"[A-Za-z_$][\w$]*\s*=>)\s*\{",
    re.MULTILINE,
)

# 3. Class / object methods: `public async handle(req, res, opts = {}) {`
JS_METHOD_RE = re.compile(
    r"^[ \t]{2,8}(?:(?:public|private|protected|static|readonly|override|async|get|set)\s+)*"
    r"([A-Za-z_$][\w$]*)\s*(?:<[^<>;{}\r\n]{1,120}>)?\s*\((?:[^;{}()]|\{[^{};]{0,120}\}){0,450}\)"
    r"(?:\s*:\s*(?:[^{;]|<[^{};]*>){1,160})?\s*\{",
    re.MULTILINE,
)

# 4. Express / Koa / Fastify route handlers: `router.post('/login', async (req, res) => {`
JS_ROUTE_RE = re.compile(
    r"^[ \t]*[A-Za-z_$][\w$.]*\.(get|post|put|delete|patch|all|use)\s*\(\s*"
    r"['\"`]([^'\"`\r\n]{1,120})['\"`][^\n{]{0,240}\{\s*$",
    re.MULTILINE | re.IGNORECASE,
)

JS_KEYWORDS: frozenset[str] = frozenset(
    {
        "if",
        "else",
        "for",
        "while",
        "switch",
        "catch",
        "try",
        "finally",
        "with",
        "return",
        "throw",
        "new",
        "class",
        "function",
        "constructor",
        "super",
        "typeof",
        "delete",
        "void",
    }
)

JS_SIGNAL_RULES: tuple[tuple[str, float, re.Pattern[str]], ...] = (
    (
        "code_eval",
        24.0,
        re.compile(
            r"\b(?:eval\s*\(|new\s+Function\s*\(|vm\.runIn(?:New|This)?Context\s*\(|"
            r"set(?:Timeout|Interval)\s*\(\s*['\"`]|"
            r"=\s*Function\s*;[\s\S]{0,240}?\bnew\s+[A-Za-z_$][\w$]*\s*\()"
        ),
    ),
    (
        "command_exec",
        24.0,
        re.compile(
            r"\b(?:child_process|execSync\s*\(|spawnSync\s*\(|execFileSync\s*\(|"
            r"(?:cp|child_process|execa)\.(?:exec|spawn|execFile)\s*\(|"
            r"(?:^|[^\w.])exec\s*\(\s*[^,\n]{1,120}(?:\+|\$\{))"
        ),
    ),
    (
        "dom_xss",
        20.0,
        re.compile(
            r"\b(?:innerHTML|outerHTML|dangerouslySetInnerHTML|v-html|"
            r"document\.write(?:ln)?\s*\(|insertAdjacentHTML\s*\(|\$\([^)\n]{1,80}\)\.html\s*\()"
        ),
    ),
    (
        "ssrf_network",
        16.0,
        re.compile(
            r"\b(?:fetch\s*\(|axios(?:\.(?:get|post|put|delete|patch|head|request))?\s*\(|"
            r"https?\.(?:get|request)\s*\(|got(?:\.(?:get|post|put|delete))?\s*\(|"
            r"page\.goto\s*\(|res\.redirect\s*\(|urllib\.request\s*\()"
        ),
    ),
    (
        "path_fs_io",
        18.0,
        re.compile(
            r"\b(?:fs\.(?:readFile|readFileSync|writeFile|writeFileSync|createReadStream|"
            r"createWriteStream|unlink|unlinkSync|open|openSync|rm|rmSync)\s*\(|"
            r"res\.(?:sendFile|download)\s*\(|extractAllTo\s*\(|unzipper\.Extract\s*\(|"
            r"fileIo\.open\s*\(|path\.join\s*\()"
        ),
    ),
    (
        "sql_nosql_query",
        19.0,
        re.compile(
            r"\b(?:sequelize\.query\s*\(|prisma\.\$(?:query|execute)RawUnsafe\s*\(|"
            r"createQueryBuilder\s*\(|\$where\b|\$regex\b|"
            r"(?:db|pool|conn|connection|client|knex|mysql|pg)\.(?:query|execute|raw)\s*\()"
        ),
    ),
    (
        "prototype_deser",
        20.0,
        re.compile(
            r"\b(?:__proto__|constructor\.prototype|lodash\.merge|_\.merge|deepmerge|"
            r"node-serialize|serialize-javascript|\.unserialize\s*\(|yaml\.load\s*\(|JSON\.parse\s*\()"
        ),
    ),
    (
        "auth_jwt_crypto",
        18.0,
        re.compile(
            r"\b(?:jwt\.decode\s*\(|rejectUnauthorized\s*:\s*false|"
            r"NODE_TLS_REJECT_UNAUTHORIZED|createHash\s*\(\s*['\"](?:md5|sha1)['\"]\s*\))"
        ),
    ),
    (
        "postmessage_webview",
        16.0,
        re.compile(
            r"\b(?:postMessage\s*\(|addEventListener\s*\(\s*['\"]message['\"]|"
            r"loadUrl\s*\(|runJavaScript\s*\(|window\.open\s*\(|want\.uri\b)"
        ),
    ),
    (
        "access_control_gate",
        14.0,
        re.compile(
            r"\b(?:requireAuth|isAuthenticated|isAdmin|checkPermission|hasPermission|"
            r"checkRole|authorize|verifyRole|isFileServingAllowed|ensureServingAccess|"
            r"isParentDirectory)\s*\(|\bserver\.(?:config\.)?server\.fs\.(?:deny|allow)\b"
        ),
    ),
    (
        "template_ssti",
        23.0,
        re.compile(
            r"\b(?:ejs\.(?:render|compile)|pug\.(?:render|compile)|"
            r"nunjucks\.renderString|Handlebars\.compile|eta\.renderString|dot\.template)\s*\("
        ),
    ),
    (
        "prototype_pollution",
        23.0,
        re.compile(
            r"\b[A-Za-z_$][\w$]*\s*\[\s*[A-Za-z_$][\w$]*\s*\]\s*\[\s*[A-Za-z_$][\w$]*\s*\]\s*(?<![=!<>])=(?!=)|"
            r"\b__proto__\b|\bconstructor\b[^;\n]{0,40}\bprototype\b|"
            r"\bfor\s*\([^)]*\b(?:in|of)\b[^\n]*\n?[^{]*\{[^}]{0,300}\[\s*[A-Za-z_$][\w$]*\s*\]\s*(?<![=!<>])=(?!=)|"
            r"\b([A-Za-z_$][\w$]*)\s*(?<![=!<>])=(?!=)\s*\1\s*\[\s*[A-Za-z_$][\w$]*\s*\]"
        ),
    ),
    (
        "electron_ipc",
        18.0,
        re.compile(
            r"\b(?:ipcMain\.(?:handle|on)|ipcRenderer\.(?:invoke|send|sendSync)|"
            r"contextBridge\.exposeInMainWorld|shell\.openExternal)\s*\("
        ),
    ),
    (
        "http_route_entry",
        12.0,
        re.compile(
            r"\b(?:req\.(?:query|body|params|headers|cookies)|"
            r"ctx\.(?:query|request\.body|params)|"
            r"(?:app|router)\.(?:get|post|put|delete|patch|all)\s*\()"
        ),
    ),
    (
        "argument_injection",
        23.0,
        re.compile(
            r"\b(?:(?:cp|child_process|execa)\.|this\._?)?(?:_?spawn(?:Sync|Async)?|_?execFile(?:Sync|Async)?|execa)\s*\(\s*(?:['\"](?:[^'\"]*[/\\])?(?:git|g?tar|bsdtar|rsync|scp|ssh|sftp|curl|wget|zip|7z[ar]?|g?find)(?:\.exe)?['\"]|(?:GIT|TAR|RSYNC|SCP|SSH|SFTP|CURL|WGET|FIND)_(?:BIN|CMD|EXE|PATH)\b|(?:git|tar|rsync|scp|ssh|sftp|curl|wget|find)(?:Bin|Cmd|Exe|Path|_(?:bin|cmd|exe|path))\b)\s*,|"
            r"\[\s*['\"](?:clone|fetch|pull|push|ls-remote)['\"]\s*,\s*\.\.\.|"
            r"\[\s*['\"]remote['\"]\s*,\s*['\"](?:add|set-url)['\"]\s*,\s*\.\.\.|"
            r"\[\s*\.\.\.[A-Za-z_$][\w$]*\s*\][\s\S]{0,180}?\.unshift\s*\(\s*['\"](?:clone|fetch|pull|push|ls-remote)['\"]\s*\)"
        ),
    ),
)

JS_GUARD_CHECK_RE = re.compile(
    r"\b(?:event\.origin|allowedOrigins?|DOMPurify|sanitize|escapeHtml|Object\.hasOwn|hasOwnProperty|"
    r"Object\.create\s*\(\s*null\s*\)|getOwnPropertyNames\s*\(\s*Object\.prototype\s*\)|"
    r"isValid|validate|validator|zod|Joi|yup|path\.resolve\s*\(|startsWith\s*\(|"
    r"requireAuth|isAuthenticated|verifyToken|jwt\.verify\s*\(|"
    r"checkPermission|authorize|whitelist|allowlist|csrf)\b",
    re.IGNORECASE,
)


def find_matching_brace_js(text: str, open_idx: int) -> int:
    """Find closing `}` matching `text[open_idx] == '{'`, skipping JS strings, template literals & comments."""
    n = len(text)
    depth = 0
    i = open_idx
    in_line_comment = False
    in_block_comment = False
    in_single = False
    in_double = False
    in_template = False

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
        if in_single:
            if ch == "\\":
                i += 2
                continue
            if ch == "'":
                in_single = False
            i += 1
            continue
        if in_double:
            if ch == "\\":
                i += 2
                continue
            if ch == '"':
                in_double = False
            i += 1
            continue
        if in_template:
            if ch == "\\":
                i += 2
                continue
            if ch == "`":
                in_template = False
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
        if ch == "'":
            in_single = True
            i += 1
            continue
        if ch == '"':
            in_double = True
            i += 1
            continue
        if ch == "`":
            in_template = True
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


def _detect_js_language(file_path: Path) -> str:
    ext = file_path.suffix.lower()
    if ext in {".ts", ".tsx", ".ets"}:
        return "ts"
    return "js"


_JS_CONST_FETCH_ONLY_RE = re.compile(
    r"""\bfetch\s*\(\s*['"][^'"]+['"]\s*(?:,|\))"""
)
_JS_DYNAMIC_NET_RE = re.compile(
    r"""\b(?:fetch|axios(?:\.(?:get|post|put|delete|request))?|https?\.request|got(?:\.(?:get|post))?)\s*\(\s*(?!['"][^'"]+['"]\s*(?:,|\)))"""
)
_JS_REAL_FS_CALL_RE = re.compile(
    r"\b(?:fs\.(?:readFile|readFileSync|writeFile|writeFileSync|createReadStream|"
    r"createWriteStream|unlink|unlinkSync|open|openSync|rm|rmSync)|res\.(?:sendFile|download)|fileIo\.open|"
    r"fsPathFromUrl|serveStatic|sirv)\s*\("
)
_JS_FILE_MATCHBASE_TRUE_RE = re.compile(r"\bmatchBase\s*:\s*true\b")
_JS_PATH_JOIN_CALL_RE = re.compile(r"\bpath\.join\s*\(([^)\n]{1,200})\)")
_JS_STATIC_PATH_ARG_RE = re.compile(r"""^\s*(?:__dirname|__filename|['"][^'"$]+['"])\s*$""")

# ---------------------------------------------------------------------------
# React Native / Metro / Webpack Minified JS Bundle Dedicated Scanner (v2.2.0)
# ---------------------------------------------------------------------------

_RN_BUNDLE_MARKER_RE = re.compile(
    r"(?:\b__d\s*\(\s*function\b|\b__r\s*\(\s*\d+\s*\)|\bNativeModules\b|"
    r"\bTurboModuleRegistry\b|\bwebpackChunk\w*|\b__webpack_require__\b|"
    r"\bMiRN\w*|\bcallSmartHomeAPI\b|\bHost\.api\b)"
)
_RN_NATIVE_MOD_CALL_RE = re.compile(
    r"\b(?:NativeModules(?:\.[A-Za-z_$][\w$]*|\s*\[\s*['\"]([A-Za-z_$][\w$]*)['\"]\s*\])"
    r"(?:\.([A-Za-z_$][\w$]*))?\s*\(|"
    r"TurboModuleRegistry\.get(?:Enforcing)?\s*\(\s*['\"]([A-Za-z_$][\w$]*)['\"]\s*\)|"
    r"(?:MiRNBridge|Host\.api|Host\.ui|Service)\.([A-Za-z_$][\w$]*)\s*\(|"
    r"(?:callNative|invokeNative)\s*\(\s*['\"]([A-Za-z0-9_./:-]{2,64})['\"]|"
    r"ReactNativeWebView\.postMessage\s*\()"
)
_RN_API_URL_RE = re.compile(
    r"""['"]((?:https?://[A-Za-z0-9._-]+)?/(?:api|v\d+|app|mishop|mihome|miot|aiguide|shop|user|order|pay|coupon|device|home|family|share|auth|account|rpc|graphql|gateway)[A-Za-z0-9_./:-]{2,120})['"]""",
    re.IGNORECASE,
)
_RN_AUTH_SIGN_CTX_RE = re.compile(
    r"\b(?:Authorization|X-Sign|X-Signature|signature|HmacSHA256|HmacSHA1|CryptoJS|"
    r"appSecret|signKey|secretKey|nonce|timestamp|accessToken|serviceToken|cUserId|passToken)\b",
    re.IGNORECASE,
)
_RN_BIZ_PARAM_CTX_RE = re.compile(
    r"\b(?:userId|uid|orderId|deviceId|did|homeId|familyId|shareId|couponId|addressId|"
    r"memberId|ownerId|guest|owner|revoke|share|refund|cancel|confirm|redeem|claim|"
    r"payStatus|orderStatus|isAdmin|role|price|amount|discount)\b",
    re.IGNORECASE,
)
_RN_DANGEROUS_SINK_RE = re.compile(
    r"\b(?:eval\s*\(|new\s+Function\s*\(|dangerouslySetInnerHTML|innerHTML\s*=|"
    r"document\.write\s*\(|loadUrl\s*\(|runJavaScript\s*\(|postMessage\s*\()"
)


def is_js_bundle_file(file_path: Path, text: str | None = None) -> bool:
    """Detect React Native / Metro / Webpack minified JS bundles."""
    low = file_path.name.lower()
    if low.endswith((".bundle", ".jsbundle", ".bundle.js")):
        return True
    if text is None:
        try:
            if file_path.stat().st_size > 512_000:
                return True
        except OSError:
            return False
        return False
    if len(text) > 512_000:
        return True
    lines = text.splitlines()
    if lines and (len(text) / max(1, len(lines))) > 350.0 and _RN_BUNDLE_MARKER_RE.search(text[:65536]):
        return True
    return False


def _extract_bundle_window(text: str, start: int, end: int, radius: int = 240) -> tuple[str, int, int]:
    ws = max(0, start - radius)
    we = min(len(text), end + radius)
    chunk = text[ws:we].replace("\r\n", "\n").replace("\r", "\n")
    # Pretty-break long single-line bundle chunks for readable snippets
    if "\n" not in chunk and len(chunk) > 140:
        chunk = re.sub(r"([;{}])", r"\1\n", chunk)
    s_line = offset_to_line(text, ws)
    e_line = offset_to_line(text, we)
    return chunk.strip(), s_line, e_line


def _parse_js_bundle_content(
    text: str,
    rel_path: str,
    lang: str,
    module_name: str,
    default_class: str,
) -> list[SurfaceNode]:
    """Extract high-signal RN NativeModules bridges, API endpoints, auth/sign & sink nodes from a JS bundle."""
    nodes: list[SurfaceNode] = []
    seen_keys: set[str] = set()
    max_nodes_per_bundle = 80

    # 1. React Native NativeModules / TurboModule bridge calls
    native_hits: dict[str, tuple[int, int, str]] = {}
    for m in _RN_NATIVE_MOD_CALL_RE.finditer(text):
        raw_call = m.group(0)
        if "NativeModules" in raw_call:
            mod_name = m.group(1) or ""
            meth_name = m.group(2) or ""
            if not mod_name:
                dm = re.search(r"NativeModules\.([A-Za-z_$][\w$]*)(?:\.([A-Za-z_$][\w$]*))?", raw_call)
                if dm:
                    mod_name = dm.group(1)
                    meth_name = dm.group(2) or ""
            key = f"NativeModules.{mod_name}.{meth_name}" if meth_name else f"NativeModules.{mod_name}"
        elif "TurboModuleRegistry" in raw_call:
            key = f"TurboModule.{m.group(3) or 'unknown'}"
        elif m.group(4):
            prefix = raw_call.split("(", 1)[0].strip()
            key = prefix
        elif m.group(5):
            key = f"callNative.{m.group(5)}"
        else:
            key = "ReactNativeWebView.postMessage"
        if key not in native_hits:
            native_hits[key] = (m.start(), m.end(), raw_call)
        if len(native_hits) >= 30:
            break

    for key, (ms, me, _raw) in native_hits.items():
        if key in seen_keys or len(nodes) >= max_nodes_per_bundle:
            continue
        seen_keys.add(key)
        excerpt, s_line, e_line = _extract_bundle_window(text, ms, me)
        signals = ["rn_native_bridge"]
        base_score = 22.0
        if _RN_AUTH_SIGN_CTX_RE.search(excerpt):
            signals.append("api_auth_sign")
            base_score += 14.0
        if _RN_BIZ_PARAM_CTX_RE.search(excerpt):
            signals.append("business_api_surface")
            base_score += 10.0
        node_id = hashlib.sha1(f"{lang}:{rel_path}:bundle:{key}".encode("utf-8")).hexdigest()[:12]
        nodes.append(
            SurfaceNode(
                node_id=node_id,
                language=lang,
                file_path=rel_path,
                module_name=module_name,
                class_name=default_class,
                method_name=key,
                start_line=s_line,
                end_line=e_line,
                line_count=max(1, excerpt.count("\n") + 1),
                signals=signals,
                has_guard_check=bool(JS_GUARD_CHECK_RE.search(excerpt)),
                priority_score=round(base_score + min(15.0, max(0, len(signals) - 1) * 5.0), 2),
                context={"is_rn_bundle": True, "rn_native_bridge": key},
                snippet=excerpt,
            )
        )

    # 2. Business / New-Feature API Endpoints + Auth/Sign contexts inside the bundle
    api_hits: dict[str, tuple[int, int]] = {}
    for m in _RN_API_URL_RE.finditer(text):
        ep = m.group(1)
        # Skip pure static asset paths
        if re.search(r"\.(?:png|jpg|jpeg|gif|svg|webp|woff2?|ttf|css|ico|mp4|mp3)$", ep, re.I):
            continue
        if ep not in api_hits:
            api_hits[ep] = (m.start(), m.end())
        if len(api_hits) >= 40:
            break

    for ep, (ms, me) in api_hits.items():
        mkey = f"api:{ep}"
        if mkey in seen_keys or len(nodes) >= max_nodes_per_bundle:
            continue
        seen_keys.add(mkey)
        excerpt, s_line, e_line = _extract_bundle_window(text, ms, me)
        signals = ["business_api_surface"]
        base_score = 16.0
        auth_hit = bool(_RN_AUTH_SIGN_CTX_RE.search(excerpt))
        biz_params = sorted(set(_RN_BIZ_PARAM_CTX_RE.findall(excerpt)))[:8]
        if auth_hit:
            signals.append("api_auth_sign")
            base_score += 14.0
        if biz_params:
            base_score += 6.0
        node_id = hashlib.sha1(f"{lang}:{rel_path}:bundle:{mkey}".encode("utf-8")).hexdigest()[:12]
        nodes.append(
            SurfaceNode(
                node_id=node_id,
                language=lang,
                file_path=rel_path,
                module_name=module_name,
                class_name=default_class,
                method_name=f"bundle_api_{ep}",
                start_line=s_line,
                end_line=e_line,
                line_count=max(1, excerpt.count("\n") + 1),
                signals=signals,
                has_guard_check=bool(JS_GUARD_CHECK_RE.search(excerpt)),
                priority_score=round(base_score + min(15.0, max(0, len(signals) - 1) * 5.0), 2),
                context={
                    "is_rn_bundle": True,
                    "route": ep,
                    "bundle_api_endpoint": ep,
                    "business_params": biz_params,
                },
                snippet=excerpt,
            )
        )

    # 3. Direct JS security sinks (eval / innerHTML / postMessage / loadUrl) inside bundle
    sink_count = 0
    for m in _RN_DANGEROUS_SINK_RE.finditer(text):
        if len(nodes) >= max_nodes_per_bundle or sink_count >= 12:
            break
        excerpt, s_line, e_line = _extract_bundle_window(text, m.start(), m.end(), radius=180)
        sigs, bscore = _score_js_body(excerpt)
        if not sigs:
            continue
        tok = re.sub(r"\W+", "_", m.group(0)).strip("_")
        skey = f"sink_{tok}_L{s_line}_{m.start() // 500}"
        if skey in seen_keys:
            continue
        seen_keys.add(skey)
        sink_count += 1
        node_id = hashlib.sha1(f"{lang}:{rel_path}:bundle:{skey}".encode("utf-8")).hexdigest()[:12]
        nodes.append(
            SurfaceNode(
                node_id=node_id,
                language=lang,
                file_path=rel_path,
                module_name=module_name,
                class_name=default_class,
                method_name=f"bundle_{tok}",
                start_line=s_line,
                end_line=e_line,
                line_count=max(1, excerpt.count("\n") + 1),
                signals=sigs,
                has_guard_check=bool(JS_GUARD_CHECK_RE.search(excerpt)),
                priority_score=round(bscore + min(15.0, max(0, len(sigs) - 1) * 5.0), 2),
                context={"is_rn_bundle": True},
                snippet=excerpt,
            )
        )

    return nodes


def _has_dynamic_path_join(body: str) -> bool:
    for m in _JS_PATH_JOIN_CALL_RE.finditer(body):
        args = [a.strip() for a in m.group(1).split(",") if a.strip()]
        if any(not _JS_STATIC_PATH_ARG_RE.match(a) for a in args):
            return True
    return False


_JS_PROTO_OBJ_HDR_RE = re.compile(r"\b([A-Za-z_$][\w$]*)\.prototype\s*=\s*\{")
_JS_PROTO_PROP_FN_RE = re.compile(
    r"^[ \t]*([A-Za-z_$][\w$]*)\s*:\s*(?:async\s+)?function\b(?:[^{;]|\([^{;]*\)){0,240}\{",
    re.MULTILINE,
)
_JS_PROTO_DIRECT_FN_RE = re.compile(
    r"^[ \t]*([A-Za-z_$][\w$]*)\.prototype\.([A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?function\b(?:[^{;]|\([^{;]*\)){0,240}\{",
    re.MULTILINE,
)


def _extract_es5_prototype_methods(
    text: str,
    min_func_lines: int,
) -> list[tuple[str, str, int, int, str, str, dict[str, str]]]:
    items: list[tuple[str, str, int, int, str, str, dict[str, str]]] = []
    for pm in _JS_PROTO_OBJ_HDR_RE.finditer(text):
        cls_name = pm.group(1)
        open_obj = pm.end() - 1
        close_obj = find_matching_brace_js(text, open_obj)
        if close_obj == -1:
            continue
        obj_slice = text[open_obj + 1 : close_obj]
        base_off = open_obj + 1
        for fm in _JS_PROTO_PROP_FN_RE.finditer(obj_slice):
            mname = fm.group(1)
            if mname in JS_KEYWORDS:
                continue
            abs_start = base_off + fm.start()
            abs_open = base_off + fm.end() - 1
            abs_close = find_matching_brace_js(text, abs_open)
            if abs_close == -1 or abs_close > close_obj:
                continue
            s_ln = offset_to_line(text, abs_start)
            e_ln = offset_to_line(text, abs_close)
            if e_ln - s_ln + 1 < min_func_lines:
                continue
            body = text[abs_start : abs_close + 1]
            items.append((cls_name, mname, s_ln, e_ln, body, body, {}))
    for dm in _JS_PROTO_DIRECT_FN_RE.finditer(text):
        cls_name, mname = dm.group(1), dm.group(2)
        if mname in JS_KEYWORDS:
            continue
        abs_open = dm.end() - 1
        abs_close = find_matching_brace_js(text, abs_open)
        if abs_close == -1:
            continue
        s_ln = offset_to_line(text, dm.start())
        e_ln = offset_to_line(text, abs_close)
        if e_ln - s_ln + 1 < min_func_lines:
            continue
        body = text[dm.start() : abs_close + 1]
        items.append((cls_name, mname, s_ln, e_ln, body, body, {}))
    return items


def _score_js_body(body: str) -> tuple[list[str], float]:
    signals: list[str] = []
    score = 0.0
    for sig_name, weight, pat in JS_SIGNAL_RULES:
        if pat.search(body):
            if sig_name == "ssrf_network" and _JS_CONST_FETCH_ONLY_RE.search(body) and not _JS_DYNAMIC_NET_RE.search(body):
                continue
            if sig_name == "path_fs_io" and not _JS_REAL_FS_CALL_RE.search(body) and not _has_dynamic_path_join(body):
                continue
            signals.append(sig_name)
            score += weight
    return signals, score


def parse_js_file(
    file_path: Path,
    source_root: Path,
    *,
    min_func_lines: int = 1,
    max_file_bytes: int = 512_000,
    max_bundle_bytes: int = 25_000_000,
    rel_path: str | None = None,
    ast_methods: list[dict[str, Any]] | None = None,
) -> list[SurfaceNode]:
    """Parse a single JS/TS/JSX/TSX/ETS or RN JS bundle file and emit `SurfaceNode` items.

    When `ast_methods` from the Rust `tree-sitter` engine is provided, exact AST spans
    for functions, methods, arrow functions, and Express/Koa routes are used directly.
    Minified / large React Native Metro / Webpack bundles (up to 25 MB) are routed to
    the dedicated bundle analyzer extracting NativeModules, API endpoints & auth/sign clues.
    """
    try:
        size = file_path.stat().st_size
        is_bundle_hint = is_js_bundle_file(file_path)
        cap = max_bundle_bytes if is_bundle_hint else max_file_bytes
        if size == 0 or size > cap:
            return []
        text = file_path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return []

    if rel_path is None:
        try:
            rel_path = file_path.resolve().relative_to(source_root.resolve()).as_posix()
        except ValueError:
            rel_path = file_path.as_posix()

    lang = _detect_js_language(file_path)
    module_name = str(Path(rel_path).parent).replace("\\", "/")
    if module_name == ".":
        module_name = ""
    cls_m = JS_CLASS_RE.search(text[:65536])
    default_class_name = cls_m.group(1) if cls_m else file_path.stem

    if is_bundle_hint or is_js_bundle_file(file_path, text):
        bundle_nodes = _parse_js_bundle_content(text, rel_path, lang, module_name, default_class_name)
        if bundle_nodes:
            return bundle_nodes
        # Fall through to standard parser only for small non-minified files
        if size > max_file_bytes:
            return []

    nodes: list[SurfaceNode] = []
    seen_spans: set[tuple[int, int]] = set()
    file_has_matchbase_true = bool(_JS_FILE_MATCHBASE_TRUE_RE.search(text))

    # Unified candidate list: (cls_name, method_name, start_line, end_line, body, match_body, extra_ctx)
    parsed_items: list[tuple[str, str, int, int, str, str, dict[str, str]]] = []
    if ast_methods is not None:
        for am in ast_methods:
            method_name = str(am.get("method_name") or "")
            if not method_name or method_name in JS_KEYWORDS:
                continue
            sc = int(am["start_char"])
            ec = int(am["end_char"])
            start_line = int(am["start_line"])
            end_line = int(am["end_line"])
            if end_line - start_line + 1 < min_func_lines or ec <= sc:
                continue
            cls_name = str(am.get("class_name") or "") or default_class_name
            extra_ctx: dict[str, str] = {}
            if am.get("http_method"):
                extra_ctx["http_method"] = str(am["http_method"])
            if am.get("route"):
                extra_ctx["route"] = str(am["route"])
            body = text[sc:ec]
            match_body = mask_ast_noise_spans(body, am.get("mask_spans"))
            parsed_items.append((cls_name, method_name, start_line, end_line, body, match_body, extra_ctx))
    else:
        candidates: list[tuple[int, int, str, dict[str, str]]] = []
        for m in JS_ROUTE_RE.finditer(text):
            http_verb = m.group(1).upper()
            route_path = m.group(2)
            open_brace = m.end() - 1
            candidates.append(
                (m.start(), open_brace, f"route_{http_verb}_{route_path}", {"http_method": http_verb, "route": route_path})
            )
        for m in JS_FUNC_DECL_RE.finditer(text):
            name = m.group(1)
            if name not in JS_KEYWORDS:
                candidates.append((m.start(), m.end() - 1, name, {}))
        for m in JS_ASSIGNED_FN_RE.finditer(text):
            name = m.group(1) or m.group(2) or (m.group(4) if m.group(3) else "") or ("exports" if m.group(3) else "")
            if name and name not in JS_KEYWORDS:
                candidates.append((m.start(), m.end() - 1, name, {}))
        for m in JS_METHOD_RE.finditer(text):
            name = m.group(1)
            if name not in JS_KEYWORDS:
                candidates.append((m.start(), m.end() - 1, name, {}))

        candidates.sort(key=lambda item: item[0])
        for start_off, open_brace, method_name, extra_ctx in candidates:
            close_brace = find_matching_brace_js(text, open_brace)
            if close_brace == -1:
                continue
            start_line = offset_to_line(text, start_off)
            end_line = offset_to_line(text, close_brace)
            if end_line - start_line + 1 < min_func_lines:
                continue
            body = text[start_off : close_brace + 1]
            parsed_items.append((default_class_name, method_name, start_line, end_line, body, body, extra_ctx))

    existing_spans = {(s_ln, e_ln) for _, _, s_ln, e_ln, _, _, _ in parsed_items}
    for proto_item in _extract_es5_prototype_methods(text, min_func_lines):
        if (proto_item[2], proto_item[3]) not in existing_spans:
            parsed_items.append(proto_item)
            existing_spans.add((proto_item[2], proto_item[3]))

    for class_name, method_name, start_line, end_line, body, match_body, extra_ctx in parsed_items:
        line_count = end_line - start_line + 1
        span = (start_line, end_line)
        if span in seen_spans:
            continue
        seen_spans.add(span)

        signals, base_score = _score_js_body(match_body)
        if not signals:
            continue

        route_bonus = 10.0 if extra_ctx.get("route") else 0.0
        has_guard = bool(JS_GUARD_CHECK_RE.search(match_body))
        combo_bonus = min(15.0, max(0, len(signals) - 1) * 5.0)
        priority = round(base_score + route_bonus + combo_bonus, 2)

        if file_has_matchbase_true and ("fs.deny" in match_body or "isMatch(" in match_body):
            extra_ctx = dict(extra_ctx)
            extra_ctx["file_glob_matchbase_true"] = "true"
            if "path_fs_io" not in signals:
                signals.append("path_fs_io")
                priority = round(priority + 14.0, 2)

        raw_id = f"{lang}:{rel_path}:{start_line}:{method_name}"
        node_id = hashlib.sha1(raw_id.encode("utf-8")).hexdigest()[:12]

        nodes.append(
            SurfaceNode(
                node_id=node_id,
                language=lang,
                file_path=rel_path,
                module_name=module_name,
                class_name=class_name,
                method_name=method_name,
                start_line=start_line,
                end_line=end_line,
                line_count=line_count,
                signals=signals,
                has_guard_check=has_guard,
                priority_score=priority,
                context=extra_ctx,
                snippet=body,
            )
        )

    # Top-level fallback for scripts that run dangerous sinks outside any function block
    if not nodes:
        signals, base_score = _score_js_body(text)
        if signals:
            total_lines = text.count("\n") + 1
            has_guard = bool(JS_GUARD_CHECK_RE.search(text))
            combo_bonus = min(15.0, max(0, len(signals) - 1) * 5.0)
            priority = round(base_score + combo_bonus, 2)
            node_id = hashlib.sha1(f"{lang}:{rel_path}:1:<top-level>".encode("utf-8")).hexdigest()[:12]
            nodes.append(
                SurfaceNode(
                    node_id=node_id,
                    language=lang,
                    file_path=rel_path,
                    module_name=module_name,
                    class_name=default_class_name,
                    method_name="<top-level>",
                    start_line=1,
                    end_line=total_lines,
                    line_count=total_lines,
                    signals=signals,
                    has_guard_check=has_guard,
                    priority_score=priority,
                    context={"top_level_script": True},
                    snippet=text,
                )
            )

    return nodes
