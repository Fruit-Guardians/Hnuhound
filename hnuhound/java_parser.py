"""Deterministic Java method chunker and static risk-signal tagger."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any

from .android_flows import is_empty_or_noop_java_method
from .manifest_parser import ManifestComponent, ManifestInfo
from .math_theory import is_xxe_dom_create_only
from .models import SurfaceNode

PACKAGE_RE = re.compile(r"^\s*package\s+([A-Za-z_][\w.]*)(?:\s*;|[ \t]*(?://[^\r\n]*)?\r?$)", re.MULTILINE)
CLASS_DECL_RE = re.compile(r"\b(?:class|interface|enum|record|object)\s+([A-Za-z_$][\w$]*)\b")
_CLASS_SPAN_RE = re.compile(
    r"\b(?:class|interface|enum|record|object)\s+([A-Za-z_$][\w$]*)(?:[^{;]{0,240})\{",
    re.DOTALL,
)
_ANON_CLASS_SPAN_RE = re.compile(
    r"\bnew\s+(?:[\w.]+\.)?(WebViewClient|WebChromeClient|BroadcastReceiver|X509TrustManager|"
    r"HostnameVerifier|Handler|Runnable|OnClickListener|ContentObserver|Stub)\s*\([^;{}]{0,120}\)\s*\{",
)
_ANNOTATION_NAME_RE = re.compile(r"@([A-Za-z_]\w*)(?:\s*\(([^)\n]{0,160})\))?")
_SPRING_ROUTE_ANN_RE = re.compile(
    r"@(?:RequestMapping|GetMapping|PostMapping|PutMapping|DeleteMapping|PatchMapping|Path)\b"
)

JAVA_METHOD_RE = re.compile(
    r"^[ \t]*"
    r"(?:(?:public|protected|private|static|final|abstract|synchronized|native|strictfp|default|/\*[^*\n]{0,48}\*/)\s+)*"
    r"(?:@[A-Za-z_]\w*(?:\([^)\n]{0,120}\))?\s+)*"
    r"(?:<[^<>;{}\r\n]{1,120}>\s+)?"
    r"(?:(?:[\w$.]+(?:\s*<[^<>;{}\r\n]{1,120}>)?(?:\s*\[\s*\])*)\s+)?"
    r"([A-Za-z_$][\w$]*)\s*"
    r"\(([^;{}]{0,600})\)\s*"
    r"(?:throws\s+[\w$.,\s]+)?\s*\{",
    re.MULTILINE,
)
KOTLIN_FUN_RE = re.compile(
    r"^[ \t]*(?:@[A-Za-z_]\w*(?:\([^)\n]{0,120}\))?\s+)*"
    r"(?:(?:public|protected|private|internal|override|open|final|suspend|inline|operator|infix|tailrec|external)\s+)*"
    r"fun\s+(?:<[^<>;{}]{1,120}>\s+)?(?:[A-Za-z_][\w.<>?*]*\.)?([A-Za-z_]\w*)\s*"
    r"\(([^;{}]{0,800})\)[^{;=]{0,160}\{",
    re.MULTILINE,
)
KOTLIN_EXPR_FUN_RE = re.compile(
    r"^[ \t]*(?:@[A-Za-z_]\w*(?:\([^)\n]{0,120}\))?\s+)*"
    r"(?:(?:public|protected|private|internal|override|open|final|suspend|inline|operator|infix|tailrec)\s+)*"
    r"fun\s+(?:<[^<>;{}]{1,120}>\s+)?(?:[A-Za-z_][\w.<>?*]*\.)?([A-Za-z_]\w*)\s*"
    r"\(([^;{}]{0,600})\)\s*(?::\s*[^=\n{]{1,80})?=\s*([^\n{][^\n]*(?:\n[ \t]+[^\n]+){0,6})",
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

JAVA_SIGNAL_RULES: tuple[tuple[str, float, re.Pattern[str]], ...] = (
    (
        "webview_js_bridge",
        24.0,
        re.compile(r"@JavascriptInterface\b|\baddJavascriptInterface\s*\(|\bcallbackScript\s*=\s*\"[^\"]*\$\{"),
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
            r"loadUrl\s*\(|loadData\s*\(|postUrl\s*\(|loadDataWithBaseURL\s*\(|evaluateJavascript\s*\(|"
            r"shouldOverrideUrlLoading\s*\(|shouldInterceptRequest\s*\(|"
            r"WebResourceResponse\s*\(|Access-Control-Allow-Origin)"
        ),
    ),
    (
        "intent_deeplink_input",
        16.0,
        re.compile(
            r"\b(?:getData\s*\(\s*\)|getDataString\s*\(\s*\)|"
            r"intent\.(?:data|dataString|extras)\b|"
            r"getStringExtra\s*\(|getParcelableExtra\s*\(|getSerializableExtra\s*\(|"
            r"getBundleExtra\s*\(|getByteArrayExtra\s*\(|getExtras\s*\(\s*\)|"
            r"getQueryParameter\s*\(|getQueryParameters\s*\(|Intent\.parseUri\s*\(|"
            r"(?:startActivity(?:ForResult)?|setResult)\s*\([^;\n]{0,120}\b(?:getIntent\s*\(|intent\b)|"
            r"\b(?:authority|domainSpec|host)\b[^;\n]{0,60}\.endsWith\s*\()"
        ),
    ),
    (
        "path_file_zip",
        18.0,
        re.compile(
            r"\b(?:ZipInputStream|ZipFile|getNextEntry\s*\(|"
            r"openFile\s*\(|openAssetFile\s*\(|openFileOutput\s*\(|"
            r"FileProvider|ParcelFileDescriptor\.open\s*\(|"
            r"Paths\.get\s*\(|Path\.of\s*\(|\.resolve\s*\([^;\n)]{1,120}\)\s*\.normalize\s*\(|"
            r"Files\.(?:readAllBytes|write|copy|newInputStream|newOutputStream)\s*\(|"
            r"FileUtils\.(?:readFileToString|writeStringToFile|writeByteArrayToFile|copyFile)\s*\(|"
            r"(?:new\s+)?FileOutputStream\s*\(|(?:new\s+)?FileWriter\s*\(|(?:new\s+)?RandomAccessFile\s*\(|"
            r"new\s+File\s*\([^;\n]{1,120}\+|"
            r"(?:new\s+)?File\s*\([^;\n,]{1,80},\s*(?![\"'])[A-Za-z_$][\w$.]*\s*\)|"
            r"fromResources?\s*\([^;\n)]{1,120}\.(?:gradle|groovy|sh|py|tmpl)\b|"
            r"startsWith\s*\(\s*\"(?:\.\.[\\/]|/data/data/?)\"|"
            r"SCHEME_FILE\s*\.\s*equals\s*\([^;\n)]{1,80}getScheme\s*\(|"
            r"\"file\"\s*\.\s*equals(?:IgnoreCase)?\s*\([^;\n)]{1,80}getScheme\s*\()"
        ),
    ),
    (
        "sql_provider",
        17.0,
        re.compile(
            r"\b(?:rawQuery\s*\(|execSQL\s*\(|executeQuery\s*\(|createStatement\s*\(|"
            r"create(?:Native|SQL)?Query\s*\(|jdbcTemplate\.(?:query|queryForObject|queryForList|execute|update)\s*\(|"
            r"@(?:Select|Update|Delete|Insert)\s*\([^)]*\$\{|"
            r"SQLiteQueryBuilder\b|appendWhere\s*\(|"
            r"(?:\b(?:db|mDb|database|writableDatabase|readableDatabase|sDb)\s*\.\s*)?"
            r"(?:query|delete|update)\s*\([^;]{0,320}\+)"
        ),
    ),
    (
        "command_exec",
        24.0,
        re.compile(
            r"\b(?:Runtime\.getRuntime\s*\(\s*\)\s*\.\s*(?:exec|load|loadLibrary)\s*\(|(?:runtime|rt)\.exec\s*\(|(?:new\s+)?ProcessBuilder\s*\(|"
            r"ChannelExec\b|executeShellCommand\s*\(|execShellCommand\w*\s*\(|"
            r"String\.format\s*\(\s*\"shell[,:])"
        ),
    ),
    (
        "deserialization_reflect",
        22.0,
        re.compile(
            r"\b(?:ObjectInputStream|readObject\s*\(|"
            r"DexClassLoader|PathClassLoader|InMemoryDexClassLoader|"
            r"Class\.forName\s*\(|Runtime\.getRuntime\s*\(\s*\)\.exec\s*\(|"
            r"ProcessBuilder\s*\(|SpelExpressionParser|parseExpression\s*\(|"
            r"Ognl\.getValue\s*\(|ScriptEngineManager|InitialContext|(?:\w+Context|ctx)\.lookup\s*\(|"
            r"JSON\.parseObject\s*\(|new\s+Yaml\s*\(|XMLDecoder|XStream|Hessian2?Input|readClassAndObject\s*\(|"
            r"Velocity\.evaluate\s*\(|MVEL\.eval\s*\(|GroovyShell\b|createValueExpression\s*\(|"
            r"Fragment\.instantiate\s*\(|getFragmentFactory\s*\(\s*\)\s*\.instantiate\s*\(|"
            r"enableDefaultTyping\s*\(|activateDefaultTyping\s*\(|setAutoTypeSupport\s*\()"
        ),
    ),
    (
        "xxe_xml_parser",
        21.0,
        re.compile(
            r"\b(?:DocumentBuilderFactory|SAXParserFactory|XMLInputFactory|TransformerFactory|"
            r"SchemaFactory|SAXBuilder|SAXReader)\s*\.\s*newInstance\s*\("
        ),
    ),
    (
        "ssrf_network",
        18.0,
        re.compile(
            r"\b(?:openConnection\s*\(|HttpURLConnection|Request\.Builder\s*\(\s*\)\s*\.url\s*\(|"
            r"RestTemplate\b|\.(?:getForObject|getForEntity|postForObject|exchange)\s*\(|WebClient\b|"
            r"HttpRequest\.newBuilder\s*\(|\.sendRedirect\s*\()"
        ),
    ),
    (
        "intent_redirection",
        23.0,
        re.compile(
            r"(?:\bFLAG_GRANT_(?:READ|WRITE)_URI_PERMISSION\b|"
            r"\b(?:startActivity(?:ForResult)?|startService|startForegroundService|sendBroadcast|setResult)\s*\("
            r"[^;\n]{0,140}\b(?:getParcelableExtra|parseUri|getIntent|data)\b|"
            r"\(\s*Intent\s*\)[^;\n]{0,120}\bgetParcelableExtra\s*\(|"
            r"\bIntent\.parseUri\s*\(|"
            r"\bstartActivity\s*\(\s*[A-Z][A-Za-z0-9_$]*\.(?:newInstance|newIntent)\s*\()"
        ),
    ),
    (
        "mutable_pending_intent",
        17.0,
        re.compile(
            r"\bPendingIntent\.get(?:Activity|Broadcast|Service|ForegroundService)\s*\("
        ),
    ),
    (
        "binder_ipc",
        20.0,
        re.compile(
            r"\b(?:onTransact\s*\(|readStrongBinder\s*\(|readFileDescriptor\s*\(|"
            r"Parcel\.obtain\s*\(|enforceInterface\s*\()"
        ),
    ),
    (
        "http_route_entry",
        14.0,
        re.compile(
            r"(?:@(?:RequestMapping|GetMapping|PostMapping|PutMapping|DeleteMapping|PatchMapping|Path)\b|"
            r"\b(?:doGet|doPost|doPut|doDelete)\s*\(\s*HttpServletRequest\b)"
        ),
    ),
    (
        "tls_crypto_config",
        20.0,
        re.compile(
            r"\b(?:X509TrustManager|checkServerTrusted\s*\(|HostnameVerifier|"
            r"ALLOW_ALL_HOSTNAME_VERIFIER|onReceivedSslError\s*\(|"
            r"handler\.proceed\s*\(\s*\)|"
            r"Cipher\.getInstance\s*\(\s*\"(?:AES|DES|ECB|AES/ECB)[^\"]*\")"
        ),
    ),
    (
        "dynamic_ipc_receiver",
        14.0,
        re.compile(
            r"\b(?:registerReceiver\s*\(|sendBroadcast\s*\(|sendOrderedBroadcast\s*\(|"
            r"onReceive\s*\(|onHandleIntent\s*\(|onBind\s*\()"
        ),
    ),
    (
        "access_control_gate",
        14.0,
        re.compile(
            r"(?:@(?:PreAuthorize|Secured|RolesAllowed)\b|"
            r"\b(?:checkCallingPermission|checkCallingOrSelfPermission|enforceCallingPermission|"
            r"enforceCallingOrSelfPermission|checkUidPermission|hasPermission|isAdmin|checkRole|"
            r"hasRole|authorize|isOwner|checkOwner|verifyOwner|checkAuth|verifyToken|checkSign|verifySign)\s*\()"
        ),
    ),
    (
        "storage_logging",
        8.0,
        re.compile(
            r"\b(?:MODE_WORLD_READABLE|MODE_WORLD_WRITEABLE|"
            r"getExternalStorageDirectory\s*\()"
        ),
    ),
)

_DUMMY_JS_BRIDGE_RE = re.compile(
    r"\baddJavascriptInterface\s*\(\s*(?:new\s+(?:java\.lang\.)?Object\s*\(\s*\)|null)\s*,"
)
_REAL_JS_BRIDGE_CALL_RE = re.compile(
    r"@JavascriptInterface\b|\baddJavascriptInterface\s*\(\s*(?!new\s+(?:java\.lang\.)?Object\s*\(\s*\)\s*,|null\s*,)"
)
_NON_FASTJSON_DESER_RE = re.compile(
    r"\b(?:ObjectInputStream|readObject\s*\(|DexClassLoader|PathClassLoader|InMemoryDexClassLoader|"
    r"Class\.forName\s*\(|Runtime\.getRuntime\s*\(\s*\)\.exec\s*\(|ProcessBuilder\s*\(|"
    r"SpelExpressionParser|parseExpression\s*\(|Ognl\.getValue\s*\(|ScriptEngineManager|"
    r"InitialContext|(?:\w+Context|ctx)\.lookup\s*\(|new\s+Yaml\s*\(|XMLDecoder|XStream|"
    r"enableDefaultTyping\s*\(|activateDefaultTyping\s*\()"
)
_FASTJSON_AUTOTYPE_RE = re.compile(
    r"\b(?:SupportAutoType|setAutoTypeSupport\s*\(\s*true|ParserConfig\.getGlobalInstance)\b|@type"
)
_FASTJSON_PARSE_OBJ_RE = re.compile(r"\bJSON\.parseObject\s*\(")
_FASTJSON_TYPED_SECOND_ARG_RE = re.compile(
    r",\s*(?:new\s+(?:[\w.]+\.)?TypeReference\b|[\w.]+\.TypeReference\b|"
    r"(?!(?:java\.lang\.)?(?:Object|Class|Serializable)\.class\b|JSONObject\.class\b|Map\.class\b)"
    r"[A-Za-z_][\w$.]*\.class\b)"
)
_NON_CLASS_FORNAME_DESER_RE = re.compile(
    r"\b(?:ObjectInputStream|readObject\s*\(|DexClassLoader|PathClassLoader|InMemoryDexClassLoader|"
    r"Runtime\.getRuntime\s*\(\s*\)\.exec\s*\(|ProcessBuilder\s*\(|"
    r"SpelExpressionParser|parseExpression\s*\(|Ognl\.getValue\s*\(|ScriptEngineManager|"
    r"InitialContext|(?:\w+Context|ctx)\.lookup\s*\(|JSON\.parseObject\s*\(|new\s+Yaml\s*\(|"
    r"XMLDecoder|XStream|enableDefaultTyping\s*\(|activateDefaultTyping\s*\()"
)
_CLASS_FORNAME_CALL_RE = re.compile(
    r"\bClass\.forName\s*\(([^;()\n]*(?:\([^;()\n]*\)[^;()\n]*)*)\)"
)
_CONST_CLASS_ARG_RE = re.compile(
    r"""^\s*(?:"[A-Za-z0-9_.$]+"|(?:[A-Za-z_]\w*\.)*[A-Z][A-Z0-9_]{2,})\s*(?:,|$)"""
)
_CLASS_OBJ_GETNAME_ARG_RE = re.compile(
    r"^\s*[A-Za-z_$][\w$]*\.(?:getName|getCanonicalName|getSimpleName)\s*\(\s*\)\s*(?:,|$)"
)
_CLASS_WILDCARD_PARAM_RE = re.compile(r"\bClass\s*<")
_FALSE_BOOL_FIELD_RE = re.compile(
    r"\b(?:(?:private|public|protected)\s+)?(?:static\s+)?(?:final\s+)?boolean\s+"
    r"([A-Za-z_]\w*)\s*=\s*false\s*;"
)
_OTHER_INTENT_INPUT_RE = re.compile(
    r"\b(?:getData\s*\(\s*\)|getDataString\s*\(\s*\)|"
    r"getStringExtra\s*\(|getParcelableExtra\s*\(|getBundleExtra\s*\(|"
    r"getByteArrayExtra\s*\(|getExtras\s*\(\s*\)|getQueryParameter\s*\(|"
    r"getQueryParameters\s*\(|Intent\.parseUri\s*\()"
)
_FIXED_MEDIA_DCIM_RE = re.compile(
    r"\b(?:DIRECTORY_DCIM|DIRECTORY_PICTURES|DIRECTORY_MOVIES|DIRECTORY_SCREENSHOTS|"
    r"MediaStore\.Images|MediaStore\.Video|MediaScannerConnection|ACTION_MEDIA_SCANNER_SCAN_FILE|"
    r"Bitmap\.CompressFormat|\.compress\s*\(\s*Bitmap\.CompressFormat)\b"
)
_GENERATED_FILENAME_RE = re.compile(
    r"\b(?:System\.currentTimeMillis\s*\(|UUID\.randomUUID\s*\(|SimpleDateFormat|createTempFile\s*\()"
)
_ZIP_OR_PROVIDER_FILE_RE = re.compile(
    r"\b(?:ZipInputStream|ZipFile|ZipEntry|getNextEntry|FileProvider|openFile\s*\(|openAssetFile\s*\()"
)
_JAVA_STRING_PATH_PARAM_RE = re.compile(
    r"\bString\s+([A-Za-z_]\w*(?:path|file|name|dir|uri|key|dest|target|out)\w*)\b",
    re.IGNORECASE,
)
_UI_EXTRA_KEY_CALL_RE = re.compile(
    r"""\bget(?:String|Int|Boolean|Long)Extra\s*\(\s*"([^"\r\n]{1,64})" """.strip()
)
_UI_BENIGN_EXTRA_KEY_RE = re.compile(
    r"^(?:title|sub_?title|from|source|src_?page|tab|tab_?index|index|position|pos|"
    r"page|page_?name|name|type|flag|tag|refer|referer|spm|track|channel|scene|"
    r"show_\w+|is_\w+|has_\w+|need_\w+|enable_\w+|from_\w+)$",
    re.IGNORECASE,
)
_UI_WIDGET_OR_EXPLICIT_INTENT_RE = re.compile(
    r"\b(?:setText\s*\(|setTitle\s*\(|setVisibility\s*\(|new\s+Intent\s*\([^;\n]{1,80}\.class\s*\))"
)


def _is_fixed_media_dcim_save(match_body: str) -> bool:
    """Return True iff `path_file_zip` is only a fixed DCIM/MediaStore image/video save."""
    if _ZIP_OR_PROVIDER_FILE_RE.search(match_body):
        return False
    if not _FIXED_MEDIA_DCIM_RE.search(match_body):
        return False
    # If a dynamic String path/filename parameter flows into File/FileOutputStream, do NOT suppress!
    header = match_body[: match_body.find("{")] if "{" in match_body else match_body[:240]
    for pm in _JAVA_STRING_PATH_PARAM_RE.finditer(header):
        pname = pm.group(1)
        if re.search(rf"\bnew\s+File(?:OutputStream|Writer)?\s*\([^;\n]*\b{re.escape(pname)}\b", match_body):
            return False
    return bool(
        _GENERATED_FILENAME_RE.search(match_body)
        or re.search(r"""\.(?:jpg|jpeg|png|webp|mp4|gif)["']""", match_body, re.IGNORECASE)
    )


def _is_ui_navigation_extra_only(signals: list[str], match_body: str) -> bool:
    """Return True iff a method only reads benign UI/navigation extras with no dangerous sink."""
    if signals != ["intent_deeplink_input"]:
        return False
    if re.search(r"\b(?:getData\s*\(|getDataString\s*\(|getQueryParameter\s*\(|Intent\.parseUri\s*\(|getParcelableExtra\s*\()", match_body):
        return False
    keys = _UI_EXTRA_KEY_CALL_RE.findall(match_body)
    if keys and all(_UI_BENIGN_EXTRA_KEY_RE.match(k) for k in keys):
        return True
    if _UI_WIDGET_OR_EXPLICIT_INTENT_RE.search(match_body) and not re.search(
        r"\b(?:url|link|path|file|cmd|sql|host|redirect|script|html)\b", match_body, re.IGNORECASE
    ):
        return True
    return False
_ANDROID_RUNTIME_PERM_RE = re.compile(
    r"\b(?:Manifest\.permission\.(?:ACCESS_FINE_LOCATION|ACCESS_COARSE_LOCATION|ACCESS_BACKGROUND_LOCATION|"
    r"READ_CALENDAR|WRITE_CALENDAR|CAMERA|RECORD_AUDIO|READ_CONTACTS|WRITE_CONTACTS|"
    r"READ_EXTERNAL_STORAGE|WRITE_EXTERNAL_STORAGE|READ_MEDIA_\w+|POST_NOTIFICATIONS|"
    r"BLUETOOTH\w*|CALL_PHONE|READ_PHONE_STATE|BODY_SENSORS|SEND_SMS|READ_SMS)|"
    r"checkSelfPermission\s*\(|requestPermissions\s*\(|shouldShowRequestPermissionRationale\s*\(|"
    r"onRequestPermissionsResult\s*\(|onPermissionRequest\s*\(|PermissionRequest\b|"
    r"CalendarContract\b|LocationManager\b|FusedLocationProvider\b)"
)
_ANDROID_RUNTIME_PERM_METHOD_RE = re.compile(
    r"(?:onPermissionRequest|Calendar|Location|Camera|Audio|Contact|Storage|Bluetooth|Notification|Gps)",
    re.IGNORECASE,
)
_TRUE_SECURITY_AUTHZ_RE = re.compile(
    r"(?:@(?:PreAuthorize|Secured|RolesAllowed)\b|"
    r"\b(?:checkCallingPermission|checkCallingOrSelfPermission|enforceCallingPermission|"
    r"enforceCallingOrSelfPermission|checkUidPermission|getCallingUid|isAdmin|checkRole|"
    r"hasRole|authorize|isOwner|checkOwner|verifyOwner|checkAuth|verifyToken|checkSign|verifySign)\s*\()"
)


def _is_safe_typed_fastjson_only(match_body: str) -> bool:
    """Return True iff `deserialization_reflect` is triggered ONLY by typed FastJSON `parseObject`."""
    if _NON_FASTJSON_DESER_RE.search(match_body) or _FASTJSON_AUTOTYPE_RE.search(match_body):
        return False
    calls = list(_FASTJSON_PARSE_OBJ_RE.finditer(match_body))
    if not calls:
        return False
    for cm in calls:
        window = match_body[cm.end() : min(len(match_body), cm.end() + 260)]
        if not _FASTJSON_TYPED_SECOND_ARG_RE.search(window):
            return False
    return True


def _is_non_string_or_const_class_forname_only(match_body: str) -> bool:
    """Return True iff `deserialization_reflect` is triggered ONLY by constant or `Class<?>` `Class.forName`."""
    if _NON_CLASS_FORNAME_DESER_RE.search(match_body):
        return False
    calls = list(_CLASS_FORNAME_CALL_RE.finditer(match_body))
    if not calls:
        return False
    has_class_param = bool(_CLASS_WILDCARD_PARAM_RE.search(match_body))
    for cm in calls:
        arg_str = cm.group(1)
        if _CONST_CLASS_ARG_RE.match(arg_str):
            continue
        if has_class_param and _CLASS_OBJ_GETNAME_ARG_RE.match(arg_str):
            continue
        return False
    return True


def _find_file_const_false_flags(text: str) -> list[str]:
    """Return boolean flag identifiers initialized to `false` and never reassigned `true` in this file."""
    if "false" not in text:
        return []
    flags: list[str] = []
    for fm in _FALSE_BOOL_FIELD_RE.finditer(text):
        fname = fm.group(1)
        if len(fname) < 3 or fname in flags:
            continue
        # Ensure it's not toggled to `true` elsewhere in this file
        if re.search(rf"\b{re.escape(fname)}\s*=\s*true\b", text):
            continue
        flags.append(fname)
    return flags


def _detect_const_false_gate(match_body: str, file_false_flags: list[str]) -> str | None:
    """Return the gating default-false flag name if `match_body` is guarded by a constant-false check."""
    if re.search(r"\bif\s*\(\s*false\s*\)", match_body):
        return "literal_false"
    for flag in file_false_flags:
        esc = re.escape(flag)
        if re.search(rf"\bif\s*\(\s*!\s*(?:[A-Za-z_]\w*\.)?{esc}\b[^)\n]{{0,40}}\)\s*(?:\{{\s*)?return\b", match_body):
            return flag
        if re.search(rf"\bif\s*\(\s*(?:[A-Za-z_]\w*\.)?{esc}\b(?:\s*&&|\s*\))", match_body):
            return flag
    return None
_DEBUG_BUILD_GATE_RE = re.compile(
    r"(?:\bApplicationInfo\.FLAG_DEBUGGABLE\b|\bFLAG_DEBUGGABLE\b|\bBuildConfig\.DEBUG\b|"
    r"\b(?:isDebuggable|isApkInDebug|isAppDebuggable|isDebugMode)\s*\(|"
    r"(?:getApplicationInfo\s*\(\s*\)|app(?:lication)?Info|\binfo)\s*\.flags\s*&\s*(?:2|0x0*2)\b)"
)
_JADX_FLAGS_AND_2_RE = re.compile(r"\.flags\s*&\s*(?:2|0x0*2)\b")
_GENERATED_AIDL_DISPATCH_RE = re.compile(r"\b(?:enforceInterface\s*\(|TRANSACTION_|super\.onTransact\s*\()")
_LOCAL_BROADCAST_RE = re.compile(r"\bLocalBroadcastManager\b")
_EXTERNAL_BROADCAST_REG_RE = re.compile(
    r"(?<!LocalBroadcastManager\.)(?<!localBroadcastManager\.)\b(?:registerReceiver|sendBroadcast|sendOrderedBroadcast)\s*\("
)
_CONTENT_PROVIDER_CLASS_RE = re.compile(r"\bextends\s+(?:[\w.]+\.)?ContentProvider\b")
_PROVIDER_OPS: frozenset[str] = frozenset(
    {"query", "insert", "update", "delete", "openFile", "openAssetFile", "openTypedAssetFile", "call"}
)

_LIFECYCLE_BY_COMPONENT_TYPE: dict[str, frozenset[str]] = {
    "activity": frozenset({"onCreate", "onNewIntent", "onStart", "onResume", "onActivityResult", "handleIntent"}),
    "activity-alias": frozenset({"onCreate", "onNewIntent", "onStart", "onResume", "onActivityResult", "handleIntent"}),
    "service": frozenset({"onStartCommand", "onBind", "onHandleIntent", "onHandleWork", "onCreate"}),
    "receiver": frozenset({"onReceive"}),
    "provider": frozenset({"openFile", "openAssetFile", "openTypedAssetFile", "query", "insert", "update", "delete", "call"}),
}
_ALL_COMPONENT_LIFECYCLES: frozenset[str] = frozenset().union(*_LIFECYCLE_BY_COMPONENT_TYPE.values())
_ENTRY_RELEVANT_SIGNALS: frozenset[str] = frozenset(
    {
        "intent_deeplink_input",
        "intent_redirection",
        "webview_config",
        "webview_js_bridge",
        "path_file_zip",
        "sql_provider",
        "deserialization_reflect",
        "xxe_xml_parser",
        "ssrf_network",
        "binder_ipc",
        "http_route_entry",
    }
)

JAVA_GUARD_CHECK_RE = re.compile(
    r"(?:@(?:PreAuthorize|Secured|RolesAllowed)\b|"
    r"\b(?:checkCallingPermission|checkCallingOrSelfPermission|enforceCallingPermission|"
    r"enforceCallingOrSelfPermission|getCallingUid|getCallingPackage|"
    r"getCanonicalPath|startsWith\s*\(|FLAG_IMMUTABLE|ObjectInputFilter|"
    r"disallow-doctype-decl|FEATURE_SECURE_PROCESSING|SimpleEvaluationContext|"
    r"equalsIgnoreCase\s*\(|getHost\s*\(\s*\)|getScheme\s*\(\s*\)|"
    r"isValid|validate|verifySignature|checkSignature|whitelist|allowlist)\b)",
    re.IGNORECASE,
)


def find_matching_brace_c_style(text: str, open_idx: int) -> int:
    """Find closing `}` matching `text[open_idx] == '{'`, skipping strings & C-style comments."""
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


def offset_to_line(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def mask_ast_noise_spans(body: str, mask_spans: list[Any] | None) -> str:
    """Replace AST-identified comment / raw-string spans with spaces (preserving newlines) for signal matching."""
    if not mask_spans:
        return body
    chars = list(body)
    n = len(chars)
    for sp in mask_spans:
        s, e = int(sp[0]), int(sp[1])
        s = max(0, min(s, n))
        e = max(s, min(e, n))
        for i in range(s, e):
            if chars[i] != "\n":
                chars[i] = " "
    return "".join(chars)


def _preceding_annotation_start(text: str, match_start: int) -> int:
    line_start = text.rfind("\n", 0, match_start) + 1
    cur = line_start
    for _ in range(8):
        if cur <= 0:
            break
        prev_nl = text.rfind("\n", 0, cur - 1)
        prev_line = text[prev_nl + 1 : cur].strip()
        if prev_line.startswith("@"):
            cur = prev_nl + 1
        else:
            break
    return cur


def _extract_java_class_spans(
    text: str,
    brace_map: dict[int, int] | None,
) -> list[tuple[int, int, str]]:
    """Return sorted list of `(open_brace, close_brace, class_name)` covering outer, inner & anonymous classes."""
    spans: list[tuple[int, int, str]] = []
    for cm in _CLASS_SPAN_RE.finditer(text):
        ob = cm.end() - 1
        cb = brace_map.get(ob, -1) if brace_map is not None else -1
        if cb == -1:
            cb = find_matching_brace_c_style(text, ob)
        if cb != -1:
            spans.append((ob, cb, cm.group(1)))
    for am in _ANON_CLASS_SPAN_RE.finditer(text):
        ob = am.end() - 1
        cb = brace_map.get(ob, -1) if brace_map is not None else -1
        if cb == -1:
            cb = find_matching_brace_c_style(text, ob)
        if cb != -1:
            spans.append((ob, cb, am.group(1)))
    spans.sort(key=lambda x: (x[0], -(x[1] - x[0])))
    return spans


def _resolve_enclosing_class_name(
    offset: int,
    class_spans: list[tuple[int, int, str]],
    default_class: str,
) -> str:
    """Resolve `Outer$Inner` class name enclosing `offset`."""
    chain: list[str] = []
    for ob, cb, cname in class_spans:
        if ob < offset < cb:
            if not chain or chain[-1] != cname:
                chain.append(cname)
    return "$".join(chain) if chain else default_class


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
    rel_path: str | None = None,
    brace_map: dict[int, int] | None = None,
    ast_methods: list[dict[str, Any]] | None = None,
) -> list[SurfaceNode]:
    """Parse a single `.java` / `.kt` file and extract method-level `SurfaceNode` items.

    When `ast_methods` from the Rust `tree-sitter` engine is provided, exact AST spans,
    enclosing inner/anonymous classes, annotations, and comment masks are used directly
    instead of regex method-header matching and brace-stack scanning.
    """
    try:
        size = file_path.stat().st_size
        if size == 0 or size > max_file_bytes:
            return []
        text = file_path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return []

    if rel_path is None:
        try:
            rel_path = file_path.relative_to(source_root).as_posix()
        except ValueError:
            try:
                rel_path = file_path.resolve().relative_to(source_root.resolve()).as_posix()
            except ValueError:
                rel_path = file_path.as_posix()

    pkg_m = PACKAGE_RE.search(text)
    package_name = pkg_m.group(1) if pkg_m else ""
    cls_m = CLASS_DECL_RE.search(text)
    outer_class_name = cls_m.group(1) if cls_m else file_path.stem
    class_spans = [] if ast_methods is not None else _extract_java_class_spans(text, brace_map)
    outer_comp = _lookup_manifest_component(manifest, package_name, outer_class_name)

    manifest_is_debuggable = bool(manifest is not None and manifest.debuggable is True)
    file_has_debug_gate = bool(
        not manifest_is_debuggable
        and (
            _DEBUG_BUILD_GATE_RE.search(text)
            or ("getApplicationInfo" in text and _JADX_FLAGS_AND_2_RE.search(text))
        )
    )
    file_uses_local_broadcast = bool(_LOCAL_BROADCAST_RE.search(text))
    file_has_external_broadcast_reg = False
    if file_uses_local_broadcast:
        for rm in re.finditer(r"\bregisterReceiver\s*\(", text):
            before_reg = text[max(0, rm.start() - 60) : rm.start()]
            if not re.search(r"(?:LocalBroadcastManager|localBroadcastManager)", before_reg):
                file_has_external_broadcast_reg = True
                break
    is_provider_file = bool(
        _CONTENT_PROVIDER_CLASS_RE.search(text)
        or (outer_comp is not None and outer_comp.component_type == "provider")
        or outer_class_name.endswith("Provider")
    )
    manifest_has_components = bool(manifest is not None and bool(manifest.class_index))
    file_const_false_flags = _find_file_const_false_flags(text)
    file_has_provider_where_guard = bool(
        is_provider_file
        and re.search(
            r"\b(?:verifyWhere|SQLiteTokenizer|setStrict\s*\(\s*true\s*\)|setStrictGrammar\s*\(\s*true\s*\))\b",
            text,
        )
    )

    if "$$ExternalSyntheticLambda" in outer_class_name:
        return []
    manifest_has_grant_uri_provider = bool(manifest is not None and manifest.has_grant_uri_provider)
    nodes: list[SurfaceNode] = []
    seen_spans: set[tuple[int, int]] = set()

    is_kotlin = file_path.suffix.lower() == ".kt"

    # Build unified method candidate tuples:
    # (method_name, class_name, start_line, end_line, body, match_body, annotations, route_str)
    candidates: list[tuple[str, str, int, int, str, str, list[str], str | None]] = []
    if ast_methods is not None and not is_kotlin:
        for am in ast_methods:
            method_name = str(am.get("method_name") or "")
            if not method_name or method_name in JAVA_CONTROL_KEYWORDS:
                continue
            sc = int(am["start_char"])
            ec = int(am["end_char"])
            start_line = int(am["start_line"])
            end_line = int(am["end_line"])
            if end_line - start_line + 1 < min_method_lines or ec <= sc:
                continue
            body = text[sc:ec]
            match_body = mask_ast_noise_spans(body, am.get("mask_spans"))
            cls_name = str(am.get("class_name") or "") or outer_class_name
            anns = [str(a) for a in (am.get("annotations") or [])]
            route_str = am.get("route")
            candidates.append((method_name, cls_name, start_line, end_line, body, match_body, anns, route_str))
    else:
        method_iter = KOTLIN_FUN_RE.finditer(text) if is_kotlin else JAVA_METHOD_RE.finditer(text)
        for m in method_iter:
            method_name = m.group(1)
            if method_name in JAVA_CONTROL_KEYWORDS:
                continue

            open_brace = m.end() - 1
            if brace_map is not None:
                close_brace = brace_map.get(open_brace, -1)
                if close_brace == -1:
                    close_brace = find_matching_brace_c_style(text, open_brace)
            else:
                close_brace = find_matching_brace_c_style(text, open_brace)
            if close_brace == -1:
                continue

            win_start = _preceding_annotation_start(text, m.start())
            start_line = offset_to_line(text, win_start)
            end_line = offset_to_line(text, close_brace)
            if end_line - start_line + 1 < min_method_lines:
                continue
            cls_name = _resolve_enclosing_class_name(m.start(), class_spans, outer_class_name)
            body = text[win_start : close_brace + 1]
            ann_header = text[win_start : m.start()]
            anns = [am.group(1) for am in _ANNOTATION_NAME_RE.finditer(ann_header)]
            srm = _SPRING_ROUTE_ANN_RE.search(ann_header)
            route_str = srm.group(0) if srm else None
            candidates.append((method_name, cls_name, start_line, end_line, body, body, anns, route_str))

        if is_kotlin:
            for em in KOTLIN_EXPR_FUN_RE.finditer(text):
                method_name = em.group(1)
                if method_name in JAVA_CONTROL_KEYWORDS:
                    continue
                win_start = _preceding_annotation_start(text, em.start())
                start_line = offset_to_line(text, win_start)
                end_line = offset_to_line(text, em.end())
                cls_name = _resolve_enclosing_class_name(em.start(), class_spans, outer_class_name)
                body = text[win_start : em.end()]
                ann_header = text[win_start : em.start()]
                anns = [am.group(1) for am in _ANNOTATION_NAME_RE.finditer(ann_header)]
                srm = _SPRING_ROUTE_ANN_RE.search(ann_header)
                route_str = srm.group(0) if srm else None
                candidates.append((method_name, cls_name, start_line, end_line, body, body, anns, route_str))

    for method_name, class_name, start_line, end_line, body, match_body, method_annotations, route_str in candidates:
        if "$r8$lambda$" in method_name and (end_line - start_line + 1) <= 6:
            continue
        if method_name in {"<init>", "<clinit>"} and outer_class_name == method_name and "r0.<init>()" in body and (end_line - start_line + 1) <= 7:
            continue
        line_count = end_line - start_line + 1
        span = (start_line, end_line)
        if span in seen_spans:
            continue
        seen_spans.add(span)

        comp = _lookup_manifest_component(manifest, package_name, class_name) or outer_comp
        is_unexported_provider_class = bool(
            (is_provider_file or class_name.endswith("Provider"))
            and manifest_has_components
            and (comp is None or (not comp.exported and not comp.grant_uri_permissions))
        )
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
            if comp.grant_uri_permissions:
                manifest_ctx["grant_uri_permissions"] = True
                if comp.path_permissions:
                    manifest_ctx["path_permissions"] = list(comp.path_permissions)
            if manifest is not None and manifest.target_sdk_version is not None:
                manifest_ctx["target_sdk_version"] = manifest.target_sdk_version
            if comp.exported:
                manifest_bonus += 25.0 if not comp.permission else 12.0
            elif comp.grant_uri_permissions:
                manifest_bonus += 10.0
            if comp.deeplinks:
                manifest_bonus += 15.0

        signals: list[str] = []
        base_score = 0.0
        dummy_js_bridge_ignored = False
        empty_js_bridge_method = False
        fastjson_typed_parse_ignored = False
        non_string_reflection_ignored = False
        android_runtime_perm_ignored = False
        fixed_media_dcim_ignored = False
        is_local_broadcast_only = bool(
            file_uses_local_broadcast
            and not file_has_external_broadcast_reg
            and not (comp is not None and comp.exported and comp.component_type == "receiver")
            and (method_name == "onReceive" or _LOCAL_BROADCAST_RE.search(match_body))
        )
        for sig_name, weight, pat in JAVA_SIGNAL_RULES:
            if pat.search(match_body):
                if sig_name == "webview_js_bridge":
                    if _DUMMY_JS_BRIDGE_RE.search(match_body) and not _REAL_JS_BRIDGE_CALL_RE.search(match_body):
                        dummy_js_bridge_ignored = True
                        continue
                    if (
                        "addJavascriptInterface" not in match_body
                        and ("@JavascriptInterface" in match_body or "JavascriptInterface" in method_annotations)
                        and is_empty_or_noop_java_method(match_body)
                    ):
                        empty_js_bridge_method = True
                        continue
                if sig_name == "path_file_zip":
                    if _is_fixed_media_dcim_save(match_body):
                        fixed_media_dcim_ignored = True
                        continue
                if sig_name == "deserialization_reflect":
                    if _is_safe_typed_fastjson_only(match_body):
                        fastjson_typed_parse_ignored = True
                        continue
                    if _is_non_string_or_const_class_forname_only(match_body):
                        non_string_reflection_ignored = True
                        continue
                if sig_name == "access_control_gate":
                    if (
                        (
                            _ANDROID_RUNTIME_PERM_RE.search(match_body)
                            or _ANDROID_RUNTIME_PERM_METHOD_RE.search(method_name)
                        )
                        and not _TRUE_SECURITY_AUTHZ_RE.search(match_body)
                    ):
                        android_runtime_perm_ignored = True
                        continue
                if sig_name == "dynamic_ipc_receiver" and is_local_broadcast_only:
                    continue
                if sig_name == "mutable_pending_intent" and "FLAG_IMMUTABLE" in match_body and "FLAG_MUTABLE" not in match_body:
                    continue
                if sig_name == "xxe_xml_parser" and is_xxe_dom_create_only(match_body):
                    continue
                signals.append(sig_name)
                base_score += weight

        const_false_gate = _detect_const_false_gate(match_body, file_const_false_flags)
        is_serializable_only_input = bool(
            "intent_deeplink_input" in signals
            and "getSerializableExtra" in match_body
            and not _OTHER_INTENT_INPUT_RE.search(match_body)
            and "deserialization_reflect" not in signals
        )
        is_ui_nav_extra_only = _is_ui_navigation_extra_only(signals, match_body)

        valid_lifecycles = (
            _LIFECYCLE_BY_COMPONENT_TYPE.get(comp.component_type, _ALL_COMPONENT_LIFECYCLES)
            if comp is not None
            else frozenset()
        )
        is_exported_lifecycle = (
            include_untagged_exported
            and comp is not None
            and comp.exported
            and method_name in valid_lifecycles
        )
        # Prevent attaching an Activity's `exported=True` to unrelated inner BroadcastReceiver.onReceive
        # or non-entry utility helpers that do not touch entry/sink primitives.
        is_mismatched_callback = (
            comp is not None
            and method_name in _ALL_COMPONENT_LIFECYCLES
            and method_name not in valid_lifecycles
        )
        attach_manifest_entry = bool(
            comp is not None
            and (comp.exported or comp.grant_uri_permissions)
            and not is_mismatched_callback
            and (is_exported_lifecycle or bool(set(signals) & _ENTRY_RELEVANT_SIGNALS))
        )

        is_debug_gated_method = bool(
            not manifest_is_debuggable
            and (
                _DEBUG_BUILD_GATE_RE.search(match_body)
                or ("getApplicationInfo" in match_body and _JADX_FLAGS_AND_2_RE.search(match_body))
                or (file_has_debug_gate and (is_exported_lifecycle or method_name in _ALL_COMPONENT_LIFECYCLES))
            )
        )
        is_aidl_proxy_class = bool(class_name.endswith("Proxy") or "$Proxy" in class_name)
        is_generated_aidl_stub = bool(
            method_name == "onTransact" and _GENERATED_AIDL_DISPATCH_RE.search(match_body)
        )

        if not signals and not is_exported_lifecycle:
            continue

        if is_exported_lifecycle and not is_debug_gated_method and "exported_entry_lifecycle" not in signals:
            signals.append("exported_entry_lifecycle")
            base_score += 10.0

        node_ctx: dict[str, Any] = {}
        eff_manifest_bonus = 0.0
        if attach_manifest_entry and not is_debug_gated_method:
            node_ctx = dict(manifest_ctx)
            eff_manifest_bonus = manifest_bonus
        elif is_debug_gated_method and comp is not None and comp.exported:
            node_ctx = {
                "component_type": comp.component_type,
                "exported": False,
                "exported_blocked_by_debug_gate": True,
            }
        elif comp is not None and comp.exported:
            node_ctx = {
                "component_type": comp.component_type,
                "component_class_exported": True,
                "exported": False,
            }
        elif comp is not None and not comp.exported:
            node_ctx = {
                "component_type": comp.component_type,
                "exported": False,
                "manifest_explicitly_unexported": not comp.grant_uri_permissions,
            }
            if comp.grant_uri_permissions:
                node_ctx["grant_uri_permissions"] = True
                if comp.path_permissions:
                    node_ctx["path_permissions"] = list(comp.path_permissions)
        if is_kotlin:
            node_ctx["is_kotlin"] = True
        if file_has_provider_where_guard:
            node_ctx["file_has_provider_where_guard"] = True
        if manifest_has_grant_uri_provider:
            node_ctx["manifest_has_grant_uri_provider"] = True
        if (
            manifest is not None
            and manifest.package_name
            and "." in manifest.package_name
            and package_name
            and not package_name.startswith(manifest.package_name)
            and comp is None
            and all(len(seg) <= 2 for seg in package_name.split("."))
        ):
            node_ctx["minified_third_party_sdk"] = True
        if dummy_js_bridge_ignored:
            node_ctx["dummy_js_bridge_ignored"] = True
        if empty_js_bridge_method:
            node_ctx["empty_js_bridge_method"] = True
        if fastjson_typed_parse_ignored:
            node_ctx["fastjson_typed_parse_ignored"] = True
        if non_string_reflection_ignored:
            node_ctx["non_string_reflection_ignored"] = True
        if android_runtime_perm_ignored:
            node_ctx["android_runtime_permission_ignored"] = True
        if fixed_media_dcim_ignored:
            node_ctx["fixed_media_dcim_ignored"] = True
        if is_ui_nav_extra_only:
            node_ctx["ui_navigation_extra_only"] = True
        if const_false_gate:
            node_ctx["const_false_feature_gate"] = const_false_gate
        if is_serializable_only_input:
            node_ctx["serializable_only_input"] = True
        if method_annotations:
            node_ctx["annotations"] = method_annotations[:8]
        if route_str or "http_route_entry" in signals:
            node_ctx["route"] = route_str if route_str else method_name
        if is_local_broadcast_only:
            node_ctx["local_broadcast_only"] = True
        if is_debug_gated_method:
            node_ctx["debug_only_gate"] = True
        if is_aidl_proxy_class:
            node_ctx["is_client_proxy"] = True
        if is_generated_aidl_stub:
            node_ctx["generated_aidl_stub"] = True
        if is_unexported_provider_class and (method_name in _PROVIDER_OPS or "sql_provider" in signals):
            node_ctx["unexported_provider"] = True
            node_ctx["provider_declared_in_manifest"] = comp is not None

        has_guard = bool(JAVA_GUARD_CHECK_RE.search(match_body))
        combo_bonus = min(15.0, max(0, len(signals) - 1) * 5.0)
        priority = round(base_score + eff_manifest_bonus + combo_bonus, 2)

        raw_id = f"java:{rel_path}:{start_line}:{method_name}"
        node_id = hashlib.sha1(raw_id.encode("utf-8")).hexdigest()[:12]

        nodes.append(
            SurfaceNode(
                node_id=node_id,
                language="java",
                file_path=rel_path,
                module_name=package_name,
                class_name=class_name,
                method_name=method_name,
                start_line=start_line,
                end_line=end_line,
                line_count=line_count,
                signals=signals,
                has_guard_check=has_guard,
                priority_score=priority,
                context=node_ctx,
                snippet=body,
            )
        )

    return nodes
