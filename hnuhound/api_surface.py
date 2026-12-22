"""Client-to-Server Business API & Dynamic-Testing Attack-Surface Mapper (v2.2.0).

Static scanning of client code (APK/plugin Java, RN JS bundles, web JS/TS, PHP)
cannot unilaterally *prove* server-side authorization or state-machine flaws,
because ground-truth ACL and state enforcement live on the backend.

What static analysis *can* do with high leverage is automate pre-dynamic
reconnaissance across tens of thousands of files—producing `api_surface.json`
and a dedicated `report.md` section categorizing candidate targets for:
  1. `idor_authz`         — Horizontal/vertical IDOR & object-ownership tests
  2. `state_machine`      — Order/payment/refund/coupon out-of-order & race tests
  3. `api_auth_sign`      — Custom signing, hardcoded secrets, replay & tamper tests
  4. `device_sharing_acl` — Owner/guest/revoked/cross-home IoT sharing ACL tests
plus an inventory of React Native `NativeModules` bridge calls.
"""

from __future__ import annotations

import re
from collections import Counter
from pathlib import Path
from typing import Any

from .js_parser import is_js_bundle_file

# ---------------------------------------------------------------------------
# Fast File Pre-Filter & Extraction Regexes
# ---------------------------------------------------------------------------

_FILE_API_OR_SIGN_HINT_RE = re.compile(
    r"(?:@(?:GET|POST|PUT|DELETE|PATCH|HTTP|RequestMapping|GetMapping|PostMapping|PutMapping|DeleteMapping)\b|"
    r"\b(?:Request\.Builder|HttpURLConnection|openConnection|OkHttpClient|Retrofit|Volley|"
    r"addQueryParameter|addHeader|HmacSHA\d+|Mac\.getInstance|NativeModules|TurboModuleRegistry|"
    r"MiRNBridge|callSmartHomeAPI|Host\.api|callNative|invokeNative|"
    r"fetch\s*\(|axios|XMLHttpRequest|APP_SECRET|SIGN_KEY|API_SECRET|HMAC_KEY)\b|"
    r"""['"](?:https?://[^'"]+)?/(?:api|v\d+|app|mishop|mihome|miot|aiguide|shop|order|pay|coupon|device|home|family|share|auth|rpc|graphql)/)""",
    re.IGNORECASE,
)

# 1. Java Retrofit / Spring / JAX-RS endpoint declarations
_JAVA_ANN_ENDPOINT_RE = re.compile(
    r"""@(GET|POST|PUT|DELETE|PATCH|HEAD|RequestMapping|GetMapping|PostMapping|PutMapping|DeleteMapping|PatchMapping|Path)\s*"""
    r"""\(\s*(?:(?:value|path)\s*=\s*)?"([^"\r\n]{2,160})"[^)\n]{0,120}\)"""
    r"""([\s\S]{0,420}?)\b([A-Za-z_$][\w$]*)\s*\(([^;{}]{0,420})\)""",
)
_JAVA_PARAM_ANN_RE = re.compile(
    r"""@(?:Query|Field|Path|Header|Part|RequestParam|PathVariable)\s*\(\s*(?:value\s*=\s*)?"([A-Za-z0-9_.-]{1,64})" """.strip()
)
_JAVA_OKHTTP_URL_RE = re.compile(
    r"""(?:\.url\s*\(\s*|new\s+URL\s*\(\s*|https?://[A-Za-z0-9._-]+|"""
    r"""(?:API|URL|PATH|ENDPOINT|HOST)[A-Z0-9_]*\s*=\s*)"""
    r"""['"]((?:https?://[A-Za-z0-9._:-]+)?/[A-Za-z0-9_./:{}-]{3,140})['"]"""
)
_JAVA_KV_PUT_RE = re.compile(
    r"""\b(?:addQueryParameter|addHeader|header|addFormDataPart|put|add)\s*\(\s*"([A-Za-z0-9_.-]{2,48})"\s*,"""
)

# 2. JS / TS / RN Bundle endpoints & NativeModules
_JS_API_URL_RE = re.compile(
    r"""['"]((?:https?://[A-Za-z0-9._:-]+)?/(?:api|v\d+|app|mishop|mihome|miot|aiguide|shop|user|order|pay|payment|refund|coupon|device|home|family|share|auth|account|rpc|graphql|gateway)[A-Za-z0-9_./:{}-]{2,140})['"]""",
    re.IGNORECASE,
)
_JS_HTTP_METHOD_NEAR_RE = re.compile(
    r"""\b(?:method\s*:\s*['"]?(GET|POST|PUT|DELETE|PATCH)['"]?|\.(get|post|put|delete|patch)\s*\()""",
    re.IGNORECASE,
)
_JS_OBJ_KEY_RE = re.compile(r"""(?:['"]|\b)([A-Za-z_][A-Za-z0-9_]{2,40})['"]?\s*:""")
_RN_NATIVE_MOD_RE = re.compile(
    r"\b(?:NativeModules(?:\.([A-Za-z_$][\w$]*)|\[\s*['\"]([A-Za-z_$][\w$]*)['\"]\s*\])(?:\.([A-Za-z_$][\w$]*))?|"
    r"TurboModuleRegistry\.get(?:Enforcing)?\s*\(\s*['\"]([A-Za-z_$][\w$]*)['\"]\s*\)|"
    r"(MiRNBridge|Host\.api|Host\.ui|Service)\.([A-Za-z_$][\w$]*)\s*\(|"
    r"(callNative|invokeNative)\s*\(\s*['\"]([A-Za-z0-9_./:-]{2,64})['\"])"
)

# 3. Client-side signing, auth headers & hardcoded secret clues
_SIGNING_IMPL_RE = re.compile(
    r"\b(?:Mac\.getInstance\s*\(\s*\"(Hmac\w+)\"|Signature\.getInstance\s*\(|"
    r"HmacSHA(?:256|1|512)|CryptoJS\.Hmac\w+|"
    r"(?:generate|build|compute|calc|create|make|get)Sign(?:ature)?\s*\(|"
    r"X-Sign(?:ature)?|Authorization)\b",
    re.IGNORECASE,
)
_HARDCODED_SECRET_RE = re.compile(
    r"""\b(?:APP_SECRET|SIGN_KEY|SIGN_SECRET|API_SECRET|HMAC_KEY|HMAC_SECRET|SECRET_KEY|CLIENT_SECRET)\b"""
    r"""\s*(?:=|:)\s*['"]([^'"\r\n]{6,96})['"]"""
)
_WEAK_HASH_SIGN_RE = re.compile(
    r"""(?:MessageDigest\.getInstance\s*\(\s*"(?:MD5|SHA-?1)"|CryptoJS\.(?:MD5|SHA1)\b|\bmd5\s*\()""",
    re.IGNORECASE,
)
_NONCE_TS_RE = re.compile(r"\b(?:nonce|timestamp|ts|reqTime|requestTime|expire|ttl)\b", re.IGNORECASE)

# 4. Category classifiers & dynamic-testing signals
_IDOR_PARAM_RE = re.compile(
    r"\b(?:user_?id|uid|cUserId|account_?id|order_?id|sub_?order_?id|address_?id|addr_?id|"
    r"cart_?id|coupon_?id|voucher_?id|member_?id|owner_?id|target_?uid|profile_?id|"
    r"card_?id|ticket_?id|msg_?id|message_?id|doc_?id|record_?id|invoice_?id|bill_?id|sn)\b",
    re.IGNORECASE,
)
_IDOR_PATH_RE = re.compile(
    r"(?:/(?:user|account|profile|address|order|cart|coupon|member|admin|role|auth|detail|delete|edit|update|modify|info|bind)\b|\{[A-Za-z0-9_]*id\})",
    re.IGNORECASE,
)
_STATE_MACHINE_RE = re.compile(
    r"\b(?:order_?status|pay_?status|refund|cancel|confirm|coupon|voucher|redeem|claim|"
    r"checkout|submit_?order|create_?order|pay|payment|callback|notify|withdraw|transfer|"
    r"seckill|flash_?sale|lottery|draw|exchange|upgrade|downgrade|verify_?code|step|stage|state)\b",
    re.IGNORECASE,
)
_DEVICE_SHARING_RE = re.compile(
    r"\b(?:share_?device|device_?share|revoke_?share|unshare|invite_?member|accept_?share|"
    r"home_?id|family_?id|room_?id|device_?id|\bdid\b|share_?id|member_?role|"
    r"\bguest\b|\bowner\b|iot|miot|mihome|smart_?home|device_?control|scene_?id|rpc|acl)\b",
    re.IGNORECASE,
)
_TRUST_CLIENT_PARAM_RE = re.compile(
    r"\b(?:isAdmin|is_admin|isOwner|is_owner|role|roleId|price|totalPrice|amount|payAmount|"
    r"discount|fee|shippingFee|orderStatus|payStatus|verified|isVerified|vipLevel|free)\b",
    re.IGNORECASE,
)

_STATIC_ASSET_EXT_RE = re.compile(
    r"\.(?:png|jpg|jpeg|gif|svg|webp|woff2?|ttf|eot|css|scss|ico|mp4|mp3|wav|zip|apk|so|dex|pdf|html?)$",
    re.IGNORECASE,
)

_CATEGORY_HINTS: dict[str, str] = {
    "idor_authz": "Dual-account IDOR test: replay Account A token with Account B object/owner IDs and role params.",
    "state_machine": "State-machine test: try step skipping, out-of-order transitions, replay, and concurrent race requests.",
    "api_auth_sign": "Auth/signing test: strip/replay signature, check timestamp/nonce window, and tamper client-controlled fields.",
    "device_sharing_acl": "Device-sharing ACL matrix: test owner / guest / revoked-guest / stranger / cross-home access & control.",
}


def _classify_endpoint(
    path: str,
    params: list[str],
    context_text: str,
    *,
    has_sign_or_auth: bool = False,
) -> tuple[list[str], list[str], list[str], list[str]]:
    """Classify an API endpoint into the 4 dynamic-audit categories + suspicious params."""
    blob = f"{path} {' '.join(params)} {context_text[:320]}"
    cats: list[str] = []
    idor_ids = sorted(set(m.group(0) for m in _IDOR_PARAM_RE.finditer(blob)))[:8]
    trust_params = sorted(set(m.group(0) for m in _TRUST_CLIENT_PARAM_RE.finditer(blob)))[:8]

    if idor_ids or _IDOR_PATH_RE.search(path):
        cats.append("idor_authz")
    if _STATE_MACHINE_RE.search(blob):
        cats.append("state_machine")
    if _DEVICE_SHARING_RE.search(blob):
        cats.append("device_sharing_acl")
    if has_sign_or_auth or trust_params or re.search(r"\b(?:sign|signature|token|auth|aiguide)\b", blob, re.I):
        cats.append("api_auth_sign")

    if not cats:
        cats.append("api_auth_sign")
    hints = [_CATEGORY_HINTS[c] for c in cats if c in _CATEGORY_HINTS]
    return cats, idor_ids, trust_params, hints


def _clean_endpoint_path(raw: str) -> str:
    s = raw.strip()
    # Ignore pure schema or template noise
    if not s or len(s) < 3 or _STATIC_ASSET_EXT_RE.search(s):
        return ""
    if s.startswith("//"):
        return ""
    return s


def extract_api_surface(
    source_root: Path,
    rel_files: list[str],
    *,
    file_texts: dict[str, str] | None = None,
    max_files_scan: int = 100_000,
    max_file_bytes: int = 512_000,
    max_bundle_bytes: int = 25_000_000,
) -> dict[str, Any]:
    """Scan Java/Kotlin, JS/TS/RN-Bundle & PHP sources for client-to-server API & business targets.

    Returns a JSON-serializable report dict suitable for `api_surface.json` and `report.md`.
    """
    root = source_root.resolve() if source_root.is_dir() else source_root.parent.resolve()
    cached = file_texts or {}

    endpoints_by_key: dict[str, dict[str, Any]] = {}
    signing_sites: list[dict[str, Any]] = []
    seen_sign_keys: set[tuple[str, int]] = set()
    rn_bridges: dict[str, dict[str, Any]] = {}
    files_with_surface = 0

    for rel in rel_files[:max_files_scan]:
        ext = Path(rel).suffix.lower()
        if ext not in {".java", ".kt", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".ets", ".bundle", ".jsbundle", ".php"}:
            continue
        fp = root / rel
        is_bundle = is_js_bundle_file(fp)
        text = cached.get(rel)
        if text is None:
            try:
                if not fp.is_file():
                    continue
                sz = fp.stat().st_size
                cap = max_bundle_bytes if is_bundle else max_file_bytes
                if sz == 0 or sz > cap:
                    continue
                text = fp.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue

        if not _FILE_API_OR_SIGN_HINT_RE.search(text):
            continue
        files_with_surface += 1

        def _record_endpoint(
            ep: str,
            http_method: str,
            symbol: str,
            line_no: int,
            params: list[str],
            ctx_snippet: str,
            source_kind: str,
            has_auth: bool = False,
        ) -> None:
            clean_ep = _clean_endpoint_path(ep)
            if not clean_ep:
                return
            cats, idor_ids, trust_params, hints = _classify_endpoint(
                clean_ep, params, ctx_snippet, has_sign_or_auth=has_auth
            )
            ek = f"{http_method.upper()}:{clean_ep}"
            existing = endpoints_by_key.get(ek)
            if existing is None:
                if len(endpoints_by_key) >= 400:
                    return
                endpoints_by_key[ek] = {
                    "http_method": http_method.upper(),
                    "endpoint": clean_ep,
                    "source_kind": source_kind,
                    "file_path": rel,
                    "line": line_no,
                    "symbol": symbol,
                    "params": sorted(set(params))[:12],
                    "categories": cats,
                    "idor_id_params": idor_ids,
                    "client_trust_params": trust_params,
                    "dynamic_test_hints": hints[:2],
                }
            else:
                # Merge newly seen params/categories across call sites
                existing["params"] = sorted(set(existing["params"]) | set(params))[:12]
                for c in cats:
                    if c not in existing["categories"]:
                        existing["categories"].append(c)
                existing["idor_id_params"] = sorted(set(existing["idor_id_params"]) | set(idor_ids))[:8]
                existing["client_trust_params"] = sorted(set(existing["client_trust_params"]) | set(trust_params))[:8]

        # ---- A. Java / Kotlin: Retrofit, Spring, OkHttp, Custom Signing ----
        if ext in {".java", ".kt"}:
            cls_name = Path(rel).stem
            # 1. Retrofit / Spring annotated endpoints
            for m in _JAVA_ANN_ENDPOINT_RE.finditer(text):
                ann = m.group(1)
                ep = m.group(2)
                meth = m.group(4)
                param_sig = m.group(5) or ""
                verb = (
                    ann.replace("Mapping", "").upper()
                    if ann.upper() in {"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD"}
                    or ann.endswith("Mapping")
                    else "ANY"
                )
                if verb == "REQUEST":
                    verb = "ANY"
                pnames = _JAVA_PARAM_ANN_RE.findall(param_sig)
                # Also grab plain identifier parameter names
                for pm in re.finditer(r"\b([a-z][A-Za-z0-9_]{2,32})\s*(?:,|$)", param_sig):
                    if pm.group(1) not in pnames:
                        pnames.append(pm.group(1))
                line_no = text.count("\n", 0, m.start()) + 1
                has_hdr = "@Header" in param_sig or "Authorization" in param_sig or "sign" in param_sig.lower()
                _record_endpoint(ep, verb, f"{cls_name}.{meth}", line_no, pnames, param_sig, "java_retrofit_spring", has_auth=has_hdr)

            # 2. OkHttp / URL builder endpoints
            if "Request.Builder" in text or "HttpURLConnection" in text or ".url(" in text or "addQueryParameter" in text:
                for m in _JAVA_OKHTTP_URL_RE.finditer(text):
                    ep = m.group(1)
                    win = text[max(0, m.start() - 180) : min(len(text), m.end() + 360)]
                    pnames = _JAVA_KV_PUT_RE.findall(win)
                    verb = "POST" if re.search(r"\.(?:post|put)\s*\(|RequestBody", win, re.I) else "GET"
                    line_no = text.count("\n", 0, m.start()) + 1
                    has_hdr = bool(re.search(r"Authorization|X-Sign|sign|token", win, re.I))
                    _record_endpoint(ep, verb, cls_name, line_no, pnames, win, "java_http_client", has_auth=has_hdr)

            # 3. Client signing / auth header / hardcoded secret locations
            if len(signing_sites) < 100 and (
                _SIGNING_IMPL_RE.search(text) or _HARDCODED_SECRET_RE.search(text)
            ):
                for hm in _HARDCODED_SECRET_RE.finditer(text):
                    line_no = text.count("\n", 0, hm.start()) + 1
                    if (rel, line_no) not in seen_sign_keys:
                        seen_sign_keys.add((rel, line_no))
                        signing_sites.append(
                            {
                                "file_path": rel,
                                "line": line_no,
                                "symbol": cls_name,
                                "kind": "client_hardcoded_secret",
                                "flags": ["client_hardcoded_secret"],
                                "detail": hm.group(0)[:100],
                            }
                        )
                for sm in _SIGNING_IMPL_RE.finditer(text):
                    line_no = text.count("\n", 0, sm.start()) + 1
                    if (rel, line_no) in seen_sign_keys or len(signing_sites) >= 100:
                        continue
                    win = text[max(0, sm.start() - 240) : min(len(text), sm.end() + 420)]
                    flags: list[str] = []
                    if _WEAK_HASH_SIGN_RE.search(win):
                        flags.append("weak_hash_signature")
                    if "sign" in sm.group(0).lower() and not _NONCE_TS_RE.search(win):
                        flags.append("missing_nonce_or_timestamp")
                    if _HARDCODED_SECRET_RE.search(win):
                        flags.append("client_hardcoded_secret")
                    seen_sign_keys.add((rel, line_no))
                    signing_sites.append(
                        {
                            "file_path": rel,
                            "line": line_no,
                            "symbol": cls_name,
                            "kind": sm.group(0)[:48],
                            "flags": flags,
                            "detail": win.replace("\n", " ").strip()[:140],
                        }
                    )
                    break  # 1 representative signing site per file to prevent noise

        # ---- B. JS / TS / React Native Metro Bundle ----
        elif ext in {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".ets", ".bundle", ".jsbundle"}:
            stem = Path(rel).stem
            src_kind = "rn_js_bundle" if (is_bundle or is_js_bundle_file(fp, text)) else "js_ts"

            # 1. RN / MiRN NativeModules / TurboModuleRegistry / Host.api inventory
            if (
                "NativeModules" in text
                or "TurboModuleRegistry" in text
                or "MiRNBridge" in text
                or "Host.api" in text
                or "callSmartHomeAPI" in text
                or "callNative" in text
                or "invokeNative" in text
            ):
                for nm in _RN_NATIVE_MOD_RE.finditer(text):
                    if nm.group(5):
                        mod = nm.group(5)
                        meth = nm.group(6) or ""
                    elif nm.group(7):
                        mod = nm.group(7)
                        meth = nm.group(8) or ""
                    else:
                        mod = nm.group(1) or nm.group(2) or nm.group(4) or ""
                        meth = nm.group(3) or ""
                    if not mod:
                        continue
                    key = f"{mod}.{meth}" if meth else mod
                    if key not in rn_bridges and len(rn_bridges) < 120:
                        rn_bridges[key] = {
                            "bridge": key,
                            "module": mod,
                            "method": meth,
                            "file_path": rel,
                            "line": text.count("\n", 0, nm.start()) + 1,
                        }

            # 2. API paths inside RN bundle / JS
            ep_count_in_file = 0
            for m in _JS_API_URL_RE.finditer(text):
                if ep_count_in_file >= 80:
                    break
                ep = m.group(1)
                win = text[max(0, m.start() - 160) : min(len(text), m.end() + 260)]
                mm = _JS_HTTP_METHOD_NEAR_RE.search(win)
                verb = (mm.group(1) or mm.group(2) or "ANY").upper() if mm else "ANY"
                pnames = [
                    k
                    for k in _JS_OBJ_KEY_RE.findall(win)
                    if k.lower() not in {"url", "method", "headers", "data", "body", "params", "type", "content", "function", "return", "true", "false"}
                ][:10]
                has_auth = bool(re.search(r"Authorization|X-Sign|signature|token|nonce|timestamp|Hmac", win, re.I))
                line_no = text.count("\n", 0, m.start()) + 1
                _record_endpoint(ep, verb, stem, line_no, pnames, win, src_kind, has_auth=has_auth)
                ep_count_in_file += 1

            # 3. Client signing / hardcoded secret in JS/RN
            if len(signing_sites) < 100:
                for hm in _HARDCODED_SECRET_RE.finditer(text):
                    line_no = text.count("\n", 0, hm.start()) + 1
                    if (rel, line_no) not in seen_sign_keys:
                        seen_sign_keys.add((rel, line_no))
                        signing_sites.append(
                            {
                                "file_path": rel,
                                "line": line_no,
                                "symbol": stem,
                                "kind": "client_hardcoded_secret",
                                "flags": ["client_hardcoded_secret"],
                                "detail": hm.group(0)[:100],
                            }
                        )
                sm = _SIGNING_IMPL_RE.search(text)
                if sm:
                    line_no = text.count("\n", 0, sm.start()) + 1
                    if (rel, line_no) not in seen_sign_keys:
                        win = text[max(0, sm.start() - 200) : min(len(text), sm.end() + 300)]
                        flags = []
                        if _WEAK_HASH_SIGN_RE.search(win):
                            flags.append("weak_hash_signature")
                        if "sign" in sm.group(0).lower() and not _NONCE_TS_RE.search(win):
                            flags.append("missing_nonce_or_timestamp")
                        seen_sign_keys.add((rel, line_no))
                        signing_sites.append(
                            {
                                "file_path": rel,
                                "line": line_no,
                                "symbol": stem,
                                "kind": sm.group(0)[:48],
                                "flags": flags,
                                "detail": win.replace("\n", " ").strip()[:140],
                            }
                        )

    # Sort endpoints prioritizing multi-category + IDOR/sharing/state-machine richness
    endpoints = sorted(
        endpoints_by_key.values(),
        key=lambda e: (
            -len(e["categories"]),
            -len(e["idor_id_params"]),
            -len(e["client_trust_params"]),
            e["endpoint"],
        ),
    )

    by_category: Counter[str] = Counter()
    for e in endpoints:
        for c in e["categories"]:
            by_category[c] += 1

    return {
        "note": (
            "Static client-to-server attack-surface map for dynamic verification "
            "(dual-account IDOR, state-machine replay/race, API signing, device-sharing ACL). "
            "Server-side enforcement must be confirmed dynamically."
        ),
        "files_with_api_surface": files_with_surface,
        "total_endpoints": len(endpoints),
        "by_category": dict(by_category.most_common()),
        "rn_native_bridges_count": len(rn_bridges),
        "signing_sites_count": len(signing_sites),
        "endpoints": endpoints,
        "rn_native_bridges": sorted(rn_bridges.values(), key=lambda x: x["bridge"]),
        "signing_and_auth_sites": signing_sites,
    }
