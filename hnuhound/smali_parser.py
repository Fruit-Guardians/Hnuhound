"""Native Dalvik `.smali` bytecode parser for APKTool / Baksmali / Jadx-Smali dumps (v2.6.0).

Uses multi-core Rust (`hnuhound_scan_smali_files_json`) when available and falls back
transparently to an equivalent zero-dependency Python parser when `HNUHOUND_DISABLE_RUST=1`.
"""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

from .manifest_parser import ManifestComponent, ManifestInfo
from .models import SurfaceNode
from .rust_bridge import rust_scan_smali_files


def _smali_desc_to_dotted(desc: str) -> str:
    t = desc.strip()
    if t.startswith("L"):
        t = t[1:]
    if t.endswith(";"):
        t = t[:-1]
    return t.replace("/", ".")


def _python_scan_smali_files(source_root: Path, rel_files: list[str]) -> list[dict[str, Any]]:
    """Pure-Python fallback mirroring `hnuhound_scan_smali_files_json`."""
    root = source_root.resolve() if source_root.is_dir() else source_root.parent.resolve()
    out: list[dict[str, Any]] = []
    for rel in rel_files:
        fp = root / rel
        try:
            if not fp.is_file() or fp.stat().st_size > 512_000:
                continue
            text = fp.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        lines = text.splitlines()
        full_cls = ""
        super_cls = ""
        for l in lines[:12]:
            lt = l.strip()
            if lt.startswith(".class "):
                full_cls = _smali_desc_to_dotted(lt.split()[-1])
            elif lt.startswith(".super "):
                super_cls = _smali_desc_to_dotted(lt.split()[-1])
        if "$$ExternalSyntheticLambda" in full_cls:
            continue
        short_cls = full_cls.rsplit(".", 1)[-1] if full_cls else fp.stem
        is_provider_cls = super_cls.endswith("ContentProvider") or short_cls.endswith("Provider")

        i = 0
        n_lines = len(lines)
        while i < n_lines:
            lt = lines[i].strip()
            if not lt.startswith(".method "):
                i += 1
                continue
            start_line = i + 1
            hdr = lt[len(".method ") :]
            is_synthetic = " synthetic " in hdr or " bridge " in hdr
            is_private = hdr.startswith("private ") or " private " in hdr
            sig_tok = hdr.split()[-1] if hdr.split() else ""
            mname = sig_tok.split("(", 1)[0]
            end_idx = i
            while end_idx < n_lines and not lines[end_idx].strip().startswith(".end method"):
                end_idx += 1
            end_line = min(end_idx + 1, n_lines)
            body_lines = lines[i:end_line]
            i = end_idx + 1

            if (
                not mname
                or mname in {"<init>", "<clinit>"}
                or "$r8$lambda$" in mname
                or mname.startswith("access$")
            ):
                continue
            if is_synthetic and len(body_lines) <= 16:
                continue

            body = "\n".join(body_lines)
            is_js_iface = "Landroid/webkit/JavascriptInterface;" in body
            has_intent_input = any(
                tok in body
                for tok in (
                    "->getIntent()Landroid/content/Intent;",
                    "Landroid/content/Intent;->getData",
                    "Landroid/content/Intent;->getStringExtra",
                    "Landroid/content/Intent;->getParcelableExtra",
                    "Landroid/content/Intent;->getSerializableExtra",
                    "Landroid/net/Uri;->getQueryParameter",
                    "Landroid/content/Intent;->parseUri",
                )
            )
            has_webview_load = any(
                tok in body
                for tok in (
                    "Landroid/webkit/WebView;->loadUrl",
                    "Landroid/webkit/WebView;->loadData",
                    "Landroid/webkit/WebView;->evaluateJavascript",
                    "Landroid/webkit/WebView;->postUrl",
                )
            )
            has_js_enabled = "Landroid/webkit/WebSettings;->setJavaScriptEnabled" in body
            has_univ_file = (
                "setAllowUniversalAccessFromFileURLs" in body
                or "setAllowFileAccessFromFileURLs" in body
            )
            has_add_js = "Landroid/webkit/WebView;->addJavascriptInterface" in body
            has_sql = any(
                tok in body
                for tok in (
                    "Landroid/database/sqlite/SQLiteDatabase;->rawQuery",
                    "Landroid/database/sqlite/SQLiteDatabase;->execSQL",
                    "Landroid/database/sqlite/SQLiteDatabase;->query",
                    "Landroid/database/sqlite/SQLiteDatabase;->delete",
                    "Landroid/database/sqlite/SQLiteDatabase;->update",
                    "Landroid/database/sqlite/SQLiteQueryBuilder;->query",
                )
            )
            has_str_builder = "Ljava/lang/StringBuilder;->append" in body
            has_ois = "Ljava/io/ObjectInputStream;->readObject" in body
            has_deser = has_ois or any(
                tok in body
                for tok in (
                    "Ldalvik/system/DexClassLoader;",
                    "Ldalvik/system/InMemoryDexClassLoader;",
                    "Ljava/lang/Class;->forName",
                )
            )
            has_cmd = "Ljava/lang/Runtime;->exec" in body or "Ljava/lang/ProcessBuilder;" in body
            has_start_comp = any(
                tok in body
                for tok in ("->startActivity(", "->startActivityForResult(", "->startService(", "->sendBroadcast(")
            )
            has_parcelable_intent = (
                "->getParcelableExtra(" in body
                and "check-cast" in body
                and "Landroid/content/Intent;" in body
            )
            has_parse_uri = "Landroid/content/Intent;->parseUri" in body
            has_file_sink = any(
                tok in body
                for tok in (
                    "Ljava/io/FileOutputStream;-><init>",
                    "Ljava/io/FileInputStream;-><init>",
                    "Ljava/util/zip/ZipInputStream;->getNextEntry",
                )
            )
            has_weak_crypto_tls = any(
                tok in body
                for tok in (
                    "Ljavax/crypto/Cipher;->getInstance",
                    "Ljavax/net/ssl/X509TrustManager;",
                    "Landroid/webkit/SslErrorHandler;->proceed",
                )
            )

            signals: list[str] = []
            base_score = 0.0
            if is_js_iface or has_add_js:
                signals.append("webview_js_bridge")
                base_score += 24.0
            if has_webview_load or has_js_enabled or has_univ_file:
                signals.append("webview_config")
                base_score += 18.0
            if has_intent_input:
                signals.append("intent_deeplink_input")
                base_score += 16.0
            if has_sql:
                signals.append("sql_provider")
                base_score += 17.0
            if has_cmd:
                signals.append("command_exec")
                base_score += 24.0
            if has_deser:
                signals.append("deserialization_reflect")
                base_score += 22.0
            if has_file_sink:
                signals.append("path_file_zip")
                base_score += 18.0
            if (has_parcelable_intent or has_parse_uri) and has_start_comp:
                signals.append("intent_redirection")
                base_score += 22.0
            if has_weak_crypto_tls:
                signals.append("tls_crypto_config")
                base_score += 16.0

            if not signals:
                continue

            explicit_violations: list[str] = []
            if (has_parcelable_intent or has_parse_uri) and has_start_comp and "getComponent()" not in body:
                explicit_violations.append("android_intent_redirection")
            if (
                is_provider_cls
                and not is_private
                and ("Landroid/database/sqlite/SQLiteQueryBuilder;->query" in body or (has_sql and has_str_builder))
                and "setStrict" not in body
                and "verifyWhere" not in body
            ):
                explicit_violations.append("content_provider_sql_where_concat")
            elif has_sql and has_str_builder:
                explicit_violations.append("sql_string_concat")
            if has_ois and "resolveClass" not in body and "ObjectInputFilter" not in body:
                explicit_violations.append("java_unfiltered_object_deserialization")
            if has_univ_file:
                explicit_violations.append("webview_universal_file_access")
            if (
                has_webview_load
                and (has_intent_input or "getText()Landroid/text/Editable;" in body)
                and "getHost()" not in body
            ):
                explicit_violations.append("webview_deeplink_untrusted_load")
            if has_cmd and has_str_builder:
                explicit_violations.append("jadx_stringbuilder_command_exec")
            if is_js_iface and (has_cmd or has_file_sink or has_parse_uri):
                explicit_violations.append("jsbridge_exposed_dangerous_sink")
            if "Landroid/webkit/SslErrorHandler;->proceed" in body:
                explicit_violations.append("tls_trust_all_or_proceed")

            is_lifecycle = mname in {
                "onCreate",
                "onStartCommand",
                "onReceive",
                "onBind",
                "onNewIntent",
                "onResume",
                "onCreateView",
                "query",
                "insert",
                "update",
                "delete",
                "openFile",
                "call",
            }
            out.append(
                {
                    "rel_path": rel,
                    "class_name": short_cls,
                    "full_class_name": full_cls,
                    "super_class": super_cls,
                    "method_name": mname,
                    "start_line": start_line,
                    "end_line": end_line,
                    "signals": signals,
                    "base_score": base_score,
                    "explicit_violations": explicit_violations,
                    "is_lifecycle": is_lifecycle,
                    "is_js_interface": is_js_iface,
                    "body": body,
                }
            )
    return out


def _lookup_manifest_comp(manifest: ManifestInfo | None, full_cls: str, short_cls: str) -> ManifestComponent | None:
    if manifest is None or not manifest.class_index:
        return None
    if full_cls in manifest.class_index:
        return manifest.class_index[full_cls]
    outer_full = full_cls.split("$", 1)[0]
    if outer_full in manifest.class_index:
        return manifest.class_index[outer_full]
    outer_short = short_cls.split("$", 1)[0]
    for k, comp in manifest.class_index.items():
        if k.rsplit(".", 1)[-1] == outer_short:
            return comp
    return None


def parse_smali_batch(
    source_root: Path,
    local_rels: list[str],
    global_rels: list[str],
    manifest: ManifestInfo | None = None,
) -> list[SurfaceNode]:
    """Batch-parse `.smali` files via multi-core Rust (with pure-Python fallback)."""
    if not local_rels:
        return []
    local_to_global = dict(zip(local_rels, global_rels))
    raw_methods = rust_scan_smali_files(source_root, local_rels)
    if raw_methods is None:
        raw_methods = _python_scan_smali_files(source_root, local_rels)

    nodes: list[SurfaceNode] = []
    app_pkg = (manifest.package_name or "").strip() if manifest else ""
    for item in raw_methods:
        r_local = str(item["rel_path"])
        r_global = local_to_global.get(r_local, r_local)
        short_cls = str(item["class_name"])
        full_cls = str(item.get("full_class_name") or short_cls)
        mname = str(item["method_name"])
        start_line = int(item["start_line"])
        end_line = int(item["end_line"])
        signals = list(item["signals"])
        base_score = float(item["base_score"])
        smali_viols = list(item.get("explicit_violations") or [])
        body = str(item["body"])

        comp = _lookup_manifest_comp(manifest, full_cls, short_cls)
        node_ctx: dict[str, Any] = {"is_smali": True}
        is_exposed = False
        if comp is not None:
            node_ctx["component_type"] = comp.component_type
            node_ctx["exported"] = comp.exported
            node_ctx["exported_source"] = comp.exported_source
            node_ctx["permission"] = comp.permission
            if comp.deeplinks:
                node_ctx["deeplinks"] = [d.to_dict() for d in comp.deeplinks]
            if comp.exported:
                is_exposed = True
                base_score += 14.0
                if item.get("is_lifecycle") and "exported_entry_lifecycle" not in signals:
                    signals.append("exported_entry_lifecycle")
                    base_score += 10.0
            elif not comp.grant_uri_permissions:
                node_ctx["manifest_explicitly_unexported"] = True
        elif item.get("is_js_interface"):
            is_exposed = True
        if app_pkg and full_cls.startswith(app_pkg):
            node_ctx["in_app_package"] = True
        if smali_viols:
            node_ctx["smali_explicit_violations"] = smali_viols

        numbered_lines = [
            f"{start_line + idx:4d}: {ln}" for idx, ln in enumerate(body.splitlines())
        ]
        numbered = "\n".join(numbered_lines)
        sym = f"{short_cls}.{mname}" if short_cls else mname
        nid = hashlib.sha1(f"{r_global}:{start_line}:{sym}".encode("utf-8")).hexdigest()[:12]
        nodes.append(
            SurfaceNode(
                node_id=nid,
                language="java",
                file_path=r_global,
                module_name=str(Path(r_global).parent).replace("\\", "/").lstrip("."),
                class_name=short_cls,
                method_name=mname,
                start_line=start_line,
                end_line=end_line,
                line_count=max(1, end_line - start_line + 1),
                signals=signals,
                priority_score=round(min(99.0, base_score), 2),
                context=node_ctx,
                snippet=numbered,
            )
        )
    return nodes
