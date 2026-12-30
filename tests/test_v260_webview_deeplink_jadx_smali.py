"""Regression tests for v2.6.0 Android WebView DeepLink/JSBridge cross-component taint flows,
Jadx R8/ProGuard & fallback pseudocode support, and native Dalvik .smali bytecode scanning.
"""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from hnuhound.cli import run_preprocess
from hnuhound.rust_bridge import (
    get_rust_backend_info,
    rust_analyze_android_flows,
    rust_scan_smali_files,
)


class TestV260WebViewDeepLinkJadxSmali(unittest.TestCase):
    def test_agp8_kotlin_io_package_and_cross_component_deeplink_to_unexported_webview(self) -> None:
        """Verify `src/main/kotlin/io/...` is not pruned, AGP 8+ `build.gradle.kts` `namespace`
        and `<activity-alias>` sibling `<data>` merge properly, and exported DeepLink routers
        pierce unexported WebView targets pre-fix while clearing to 0 VIOLATED post-fix.
        """
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "app").mkdir(parents=True)
            (root / "app" / "build.gradle.kts").write_text(
                'android {\n    namespace = "io.acme.companion"\n}\n',
                encoding="utf-8",
            )
            manifest_xml = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android">
    <application>
        <activity android:name=".router.DeepLinkRouterActivity" android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.VIEW" />
                <category android:name="android.intent.category.DEFAULT" />
                <category android:name="android.intent.category.BROWSABLE" />
                <data android:scheme="https" />
                <data android:host="portal.acme.org" android:pathPrefix="/open/" />
            </intent-filter>
        </activity>
        <activity android:name=".main.AliasTargetActivity" android:exported="true" />
        <activity-alias
            android:name=".DefaultAlias"
            android:targetActivity=".main.AliasTargetActivity"
            android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.VIEW" />
                <data android:scheme="acmeapp" />
            </intent-filter>
        </activity-alias>
        <activity android:name=".web.InternalWebViewActivity" android:exported="false" />
    </application>
</manifest>
"""
            src_main = root / "app" / "src" / "main"
            (src_main / "kotlin" / "io" / "acme" / "companion" / "router").mkdir(parents=True)
            (src_main / "kotlin" / "io" / "acme" / "companion" / "main").mkdir(parents=True)
            (src_main / "kotlin" / "io" / "acme" / "companion" / "web").mkdir(parents=True)
            (src_main / "AndroidManifest.xml").write_text(manifest_xml, encoding="utf-8")

            router_kt = src_main / "kotlin" / "io" / "acme" / "companion" / "router" / "DeepLinkRouterActivity.kt"
            alias_kt = src_main / "kotlin" / "io" / "acme" / "companion" / "main" / "AliasTargetActivity.kt"
            webview_kt = src_main / "kotlin" / "io" / "acme" / "companion" / "web" / "InternalWebViewActivity.kt"

            router_kt.write_text(
                """package io.acme.companion.router

import android.app.Activity
import android.content.Intent
import android.os.Bundle
import io.acme.companion.web.InternalWebViewActivity

class DeepLinkRouterActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        handleIntent(intent)
    }

    private fun handleIntent(intent: Intent) {
        val uri = intent.data ?: return
        startActivity(InternalWebViewActivity.newIntent(this, uri.toString()))
    }
}
""",
                encoding="utf-8",
            )
            alias_kt.write_text(
                """package io.acme.companion.main

import android.app.Activity
import android.content.Intent

class AliasTargetActivity : Activity() {
    companion object {
        const val BASE_DOMAIN = "acme.org"
    }

    private fun handleIntent(intent: Intent) {
        val uri = intent.data ?: return
        if (uri.authority.orEmpty().endsWith(BASE_DOMAIN)) {
            startActivity(Intent(Intent.ACTION_VIEW, uri))
        }
    }
}
""",
                encoding="utf-8",
            )
            webview_kt.write_text(
                """package io.acme.companion.web

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.webkit.WebView

class InternalWebViewActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val targetUrl = intent.getStringExtra(EXTRA_URL) ?: return
        val wv = WebView(this)
        wv.settings.javaScriptEnabled = true
        wv.loadUrl(targetUrl)
    }

    companion object {
        const val EXTRA_URL = "extra_url"
        fun newIntent(ctx: Context, url: String): Intent {
            return Intent(ctx, InternalWebViewActivity::class.java).putExtra(EXTRA_URL, url)
        }
    }
}
""",
                encoding="utf-8",
            )

            pre = run_preprocess(root)
            by_sym_pre = {n.symbol: n for n in pre["nodes"]}
            self.assertIn("DeepLinkRouterActivity.handleIntent", by_sym_pre)
            self.assertIn("InternalWebViewActivity.onCreate", by_sym_pre)
            self.assertIn("AliasTargetActivity.handleIntent", by_sym_pre)
            self.assertEqual(by_sym_pre["DeepLinkRouterActivity.handleIntent"].logic_verdict["status"], "VIOLATED")
            self.assertIn(
                "webview_deeplink_untrusted_load",
                by_sym_pre["DeepLinkRouterActivity.handleIntent"].logic_verdict["explicit_violations"],
            )
            self.assertEqual(by_sym_pre["InternalWebViewActivity.onCreate"].logic_verdict["status"], "VIOLATED")
            self.assertIn(
                "webview_deeplink_untrusted_load",
                by_sym_pre["InternalWebViewActivity.onCreate"].logic_verdict["explicit_violations"],
            )
            self.assertEqual(by_sym_pre["AliasTargetActivity.handleIntent"].logic_verdict["status"], "VIOLATED")
            self.assertIn(
                "deeplink_weak_host_suffix_or_contains_bypass",
                by_sym_pre["AliasTargetActivity.handleIntent"].logic_verdict["explicit_violations"],
            )

            # Now apply post-fix: (1) strong authority check in DeepLinkRouterActivity, AND
            # (2) sibling `<data android:host="*.acme.org" />` on `<activity-alias>`
            router_kt.write_text(
                """package io.acme.companion.router

import android.app.Activity
import android.content.Intent
import android.os.Bundle
import io.acme.companion.web.InternalWebViewActivity

class DeepLinkRouterActivity : Activity() {
    private fun handleIntent(intent: Intent) {
        val uri = intent.data ?: return
        if (!isAllowedHost(uri.authority)) {
            finish()
            return
        }
        startActivity(InternalWebViewActivity.newIntent(this, uri.toString()))
    }

    private fun isAllowedHost(authority: String?): Boolean = authority == "portal.acme.org"
}
""",
                encoding="utf-8",
            )
            (src_main / "AndroidManifest.xml").write_text(
                manifest_xml.replace(
                    '<data android:scheme="acmeapp" />',
                    '<data android:scheme="acmeapp" />\n                <data android:host="*.acme.org" />',
                ),
                encoding="utf-8",
            )

            post = run_preprocess(root)
            for n in post["nodes"]:
                self.assertNotEqual(
                    n.logic_verdict["status"],
                    "VIOLATED",
                    f"Expected 0 VIOLATED after fix, got {n.symbol}: {n.logic_verdict}",
                )

    def test_webview_cors_wildcard_file_intercept_and_weak_cookie_domain(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "WebClientAndCookieJar.kt").write_text(
                """package org.acme.web

import android.webkit.WebResourceRequest
import android.webkit.WebResourceResponse
import java.io.File
import java.io.FileInputStream

class WebClientAndCookieJar {
    companion object {
        const val BASE_DOMAIN = "acme.org"
    }

    fun addCorsVuln(): WebResourceResponse {
        val headers = mapOf("Access-Control-Allow-Origin" to "*")
        return WebResourceResponse("application/json", "utf-8", 200, "OK", headers, null)
    }

    fun interceptFileVuln(request: WebResourceRequest): WebResourceResponse {
        val path = request.url.getPath()
        return WebResourceResponse("text/plain", "utf-8", FileInputStream(path))
    }

    fun interceptFileSafe(baseDir: File, request: WebResourceRequest): WebResourceResponse? {
        val f = File(baseDir, request.url.getPath() ?: return null)
        if (!f.getCanonicalPath().startsWith(baseDir.getCanonicalPath() + File.separator)) {
            return null
        }
        return WebResourceResponse("text/plain", "utf-8", FileInputStream(f))
    }

    fun matchCookieVuln(domainSpec: String): Boolean {
        return domainSpec.endsWith(BASE_DOMAIN)
    }

    fun matchCookieFixed(domainSpec: String): Boolean {
        return domainSpec == BASE_DOMAIN || domainSpec.endsWith(".${BASE_DOMAIN}")
    }
}
""",
                encoding="utf-8",
            )
            (root / "JavaCorsClient.java").write_text(
                """package org.acme.web;
import java.util.*;

public class JavaCorsClient {
    public Map<String, String> buildHeadersVuln() {
        Map<String, String> h = new HashMap<>();
        h.put("Access-Control-Allow-Origin", "*");
        return h;
    }
}
""",
                encoding="utf-8",
            )
            res = run_preprocess(root)
            by_name = {n.method_name: n for n in res["nodes"]}
            self.assertIn("webview_cors_wildcard_response", by_name["buildHeadersVuln"].logic_verdict["explicit_violations"])
            self.assertIn("webview_intercept_unvalidated_file_stream", by_name["interceptFileVuln"].logic_verdict["explicit_violations"])
            self.assertNotIn(
                "webview_intercept_unvalidated_file_stream",
                by_name["interceptFileSafe"].logic_verdict["explicit_violations"],
            )
            self.assertIn(
                "deeplink_weak_host_suffix_or_contains_bypass",
                by_name["matchCookieVuln"].logic_verdict["explicit_violations"],
            )
            self.assertNotIn(
                "deeplink_weak_host_suffix_or_contains_bypass",
                by_name["matchCookieFixed"].logic_verdict["explicit_violations"],
            )

    def test_jsbridge_callback_interpolation_and_dangerous_native_sink(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "SessionBridge.kt").write_text(
                """package io.acme.bridge

import android.webkit.JavascriptInterface
import android.webkit.WebView
import java.io.FileInputStream

class SessionBridge(private val webView: WebView) {
    @JavascriptInterface
    fun getExternalAuthVuln(callbackName: String) {
        val script = "javascript:" + callbackName + "('token')"
        webView.evaluateJavascript(script, null)
    }

    @JavascriptInterface
    fun getExternalAuthFixed(tokenJson: String) {
        webView.evaluateJavascript("externalAuthSetToken(" + org.json.JSONObject.quote(tokenJson) + ")", null)
    }

    @JavascriptInterface
    fun readLocalAttachmentVuln(path: String): ByteArray {
        return FileInputStream(path).readBytes()
    }
}
""",
                encoding="utf-8",
            )
            res = run_preprocess(root)
            by_name = {n.method_name: n for n in res["nodes"]}
            self.assertEqual(by_name["getExternalAuthVuln"].logic_verdict["status"], "VIOLATED")
            self.assertIn(
                "jsbridge_evaluate_js_injection",
                by_name["getExternalAuthVuln"].logic_verdict["explicit_violations"],
            )
            self.assertNotIn(
                "jsbridge_evaluate_js_injection",
                by_name["getExternalAuthFixed"].logic_verdict["explicit_violations"],
            )
            self.assertEqual(by_name["readLocalAttachmentVuln"].logic_verdict["status"], "VIOLATED")
            self.assertIn(
                "jsbridge_exposed_dangerous_sink",
                by_name["readLocalAttachmentVuln"].logic_verdict["explicit_violations"],
            )

    def test_jadx_r8_obfuscated_helper_stringbuilder_exec_and_fallback_pseudocode(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "AndroidManifest.xml").write_text(
                """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.acme.decompiled">
    <application>
        <activity android:name=".ExportedProxyActivity" android:exported="true" />
        <activity android:name=".CommandRunnerActivity" android:exported="true" />
        <activity android:name=".ResultLeakActivity" android:exported="true" />
        <activity android:name=".FallbackProxyActivity" android:exported="true" />
        <activity android:name=".ProtectedWebActivity" android:exported="false" />
        <provider
            android:name="androidx.core.content.FileProvider"
            android:authorities="com.acme.decompiled.provider"
            android:exported="false"
            android:grantUriPermissions="true" />
    </application>
</manifest>
""",
                encoding="utf-8",
            )
            # 1. R8 1-char obfuscated intra-class helper `onResume -> F(getIntent())` + `$r8$lambda$` synthetic stub
            (root / "ExportedProxyActivity.java").write_text(
                """package com.acme.decompiled;
import android.app.Activity;
import android.content.Intent;
import android.view.View;

public class ExportedProxyActivity extends Activity {
    public static /* synthetic */ void $r8$lambda$abc123(ExportedProxyActivity act, View v) {
        act.onResume();
    }

    private void F(Intent intent) {
        Intent next = (Intent) intent.getParcelableExtra("next_intent");
        if (next.resolveActivity(getPackageManager()).getPackageName().equals("com.acme.decompiled")) {
            startActivity(next);
        }
    }

    @Override
    protected void onResume() {
        super.onResume();
        F(getIntent());
    }
}
""",
                encoding="utf-8",
            )
            # 2. Unexported WebView Activity pierced by `ExportedProxyActivity.F`
            (root / "ProtectedWebActivity.java").write_text(
                """package com.acme.decompiled;
import android.app.Activity;
import android.os.Bundle;
import android.webkit.WebView;

public class ProtectedWebActivity extends Activity {
    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        WebView wv = new WebView(this);
        wv.getSettings().setJavaScriptEnabled(true);
        wv.loadData(getIntent().getStringExtra("html_body"), "text/html", "UTF-8");
    }
}
""",
                encoding="utf-8",
            )
            # 3. Jadx two-step `StringBuilder` -> `Runtime runtime = Runtime.getRuntime(); runtime.exec(sb.toString())`
            (root / "CommandRunnerActivity.java").write_text(
                """package com.acme.decompiled;
import android.app.Activity;
import android.os.Bundle;

public class CommandRunnerActivity extends Activity {
    @Override
    protected void onCreate(Bundle b) throws Exception {
        super.onCreate(b);
        String arg = getIntent().getData().getQueryParameter("cmd");
        StringBuilder sb = new StringBuilder();
        sb.append(getFilesDir().getParent());
        sb.append("/bin/");
        sb.append(arg);
        Runtime runtime = Runtime.getRuntime();
        runtime.exec(sb.toString());
    }
}
""",
                encoding="utf-8",
            )
            # 4. `setResult(-1, getIntent())` Grant-URI permission reflection leak
            (root / "ResultLeakActivity.java").write_text(
                """package com.acme.decompiled;
import android.app.Activity;
import android.os.Bundle;

public class ResultLeakActivity extends Activity {
    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        setResult(-1, getIntent());
        finish();
    }
}
""",
                encoding="utf-8",
            )
            # 5. Jadx `--decompilation-mode fallback` semicolon-free register pseudocode
            (root / "FallbackProxyActivity.java").write_text(
                """package com.acme.decompiled;
import android.app.Activity;
import android.content.Intent;
import android.os.Bundle;

public class FallbackProxyActivity extends Activity {
    /*
        Code decompiled incorrectly, please refer to instructions dump.
    */
    protected void onCreate(Bundle r3) {
        r2 = this
        super.onCreate(r3)
        r0 = r2.getIntent()
        java.lang.String r1 = "extra_intent"
        android.os.Parcelable r0 = r0.getParcelableExtra(r1)
        android.content.Intent r0 = (android.content.Intent) r0
        r2.startActivity(r0)
        return
    }
}
""",
                encoding="utf-8",
            )

            res = run_preprocess(root)
            by_sym = {n.symbol: n for n in res["nodes"]}
            # Synthetic `$r8$lambda$` trampoline must be filtered out
            self.assertFalse(any("$r8$lambda$" in s for s in by_sym))
            self.assertIn("android_intent_redirection", by_sym["ExportedProxyActivity.F"].logic_verdict["explicit_violations"])
            self.assertIn("webview_deeplink_untrusted_load", by_sym["ProtectedWebActivity.onCreate"].logic_verdict["explicit_violations"])
            self.assertIn("jadx_stringbuilder_command_exec", by_sym["CommandRunnerActivity.onCreate"].logic_verdict["explicit_violations"])
            self.assertIn("android_set_result_uri_grant_leak", by_sym["ResultLeakActivity.onCreate"].logic_verdict["explicit_violations"])
            self.assertIn("android_intent_redirection", by_sym["FallbackProxyActivity.onCreate"].logic_verdict["explicit_violations"])

    def test_native_smali_scanner_and_rust_python_fallback_parity(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "AndroidManifest.xml").write_text(
                """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.acme.smaliapp">
    <application>
        <activity android:name="com.acme.smaliapp.SmaliProxyActivity" android:exported="true" />
        <provider android:name="com.acme.smaliapp.SmaliDataProvider" android:authorities="com.acme.smaliapp.db" android:exported="true" />
    </application>
</manifest>
""",
                encoding="utf-8",
            )
            smali_dir = root / "smali" / "com" / "acme" / "smaliapp"
            smali_dir.mkdir(parents=True)
            (smali_dir / "SmaliProxyActivity.smali").write_text(
                """.class public Lcom/acme/smaliapp/SmaliProxyActivity;
.super Landroid/app/Activity;

.method protected onCreate(Landroid/os/Bundle;)V
    .locals 2
    invoke-super {p0, p1}, Landroid/app/Activity;->onCreate(Landroid/os/Bundle;)V
    invoke-virtual {p0}, Lcom/acme/smaliapp/SmaliProxyActivity;->getIntent()Landroid/content/Intent;
    move-result-object v0
    const-string v1, "extra_intent"
    invoke-virtual {v0, v1}, Landroid/content/Intent;->getParcelableExtra(Ljava/lang/String;)Landroid/os/Parcelable;
    move-result-object v0
    check-cast v0, Landroid/content/Intent;
    invoke-virtual {p0, v0}, Lcom/acme/smaliapp/SmaliProxyActivity;->startActivity(Landroid/content/Intent;)V
    return-void
.end method
""",
                encoding="utf-8",
            )
            (smali_dir / "SmaliDataProvider.smali").write_text(
                """.class public Lcom/acme/smaliapp/SmaliDataProvider;
.super Landroid/content/ContentProvider;

.method public query(Landroid/net/Uri;[Ljava/lang/String;Ljava/lang/String;[Ljava/lang/String;Ljava/lang/String;)Landroid/database/Cursor;
    .locals 3
    new-instance v0, Ljava/lang/StringBuilder;
    invoke-direct {v0}, Ljava/lang/StringBuilder;-><init>()V
    const-string v1, "SELECT * FROM notes WHERE "
    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    invoke-virtual {v0, p3}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
    invoke-virtual {v0}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;
    move-result-object v0
    iget-object v1, p0, Lcom/acme/smaliapp/SmaliDataProvider;->db:Landroid/database/sqlite/SQLiteDatabase;
    const/4 v2, 0x0
    invoke-virtual {v1, v0, v2}, Landroid/database/sqlite/SQLiteDatabase;->rawQuery(Ljava/lang/String;[Ljava/lang/String;)Landroid/database/Cursor;
    move-result-object v0
    return-object v0
.end method
""",
                encoding="utf-8",
            )

            res_default = run_preprocess(root)
            syms_default = {
                n.symbol: sorted(n.logic_verdict["explicit_violations"])
                for n in res_default["nodes"]
            }
            self.assertIn("android_intent_redirection", syms_default["SmaliProxyActivity.onCreate"])
            self.assertTrue(
                set(syms_default["SmaliDataProvider.query"])
                & {"content_provider_sql_where_concat", "sql_string_concat"}
            )

            # Verify 100% parity under pure-Python fallback (`HNUHOUND_DISABLE_RUST=1`)
            with mock.patch.dict(os.environ, {"HNUHOUND_DISABLE_RUST": "1"}):
                res_py = run_preprocess(root)
                syms_py = {
                    n.symbol: sorted(n.logic_verdict["explicit_violations"])
                    for n in res_py["nodes"]
                }
                self.assertEqual(syms_default, syms_py)

            info = get_rust_backend_info()
            if info and info.get("available"):
                self.assertIn(info.get("version"), ("2.6.0", "2.8.0", "2.9.0", "2.10.0", "2.12.0", "2.13.0", "2.14.0", "2.15.0", "2.16.0", "2.17.0", "3.0.0-alpha.4"))
                rels = [
                    "smali/com/acme/smaliapp/SmaliProxyActivity.smali",
                    "smali/com/acme/smaliapp/SmaliDataProvider.smali",
                ]
                raw_smali = rust_scan_smali_files(root, rels)
                self.assertIsNotNone(raw_smali)
                self.assertEqual(len(raw_smali or []), 2)
                flow_res = rust_analyze_android_flows(root, [])
                self.assertIsNotNone(flow_res)


if __name__ == "__main__":
    unittest.main()
