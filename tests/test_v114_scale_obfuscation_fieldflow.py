"""Unit tests for Hnuhound v1.14.0: 100k file cap, Manifest grantUri/targetSdk, ProGuard obfuscation, field taint flow, return-value taint, JS/PHP noise pruning, and Rust/Python prefilter parity."""

from __future__ import annotations

import inspect
import tempfile
import unittest
from pathlib import Path

from hnuhound.cegar_refiner import _build_repo_symbol_and_callsite_index
from hnuhound.cli import run_preprocess
from hnuhound.cs_security import detect_constant_only_callers
from hnuhound.manifest_parser import parse_android_manifest
from hnuhound.rust_bridge import get_rust_backend_info, rust_prefilter_c_style
from hnuhound.symbol_table import build_repo_symbol_table


class TestV114ScaleObfuscationFieldFlow(unittest.TestCase):
    def test_100k_file_scan_limits_removed_12k_truncation(self) -> None:
        self.assertGreaterEqual(inspect.signature(build_repo_symbol_table).parameters["max_files_scan"].default, 100_000)
        self.assertGreaterEqual(inspect.signature(detect_constant_only_callers).parameters["max_files_scan"].default, 100_000)
        self.assertGreaterEqual(inspect.signature(_build_repo_symbol_and_callsite_index).parameters["max_files_scan"].default, 100_000)

    def test_manifest_grant_uri_permissions_and_target_sdk(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            mf = root / "AndroidManifest.xml"
            mf.write_text(
                """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.myshop.app">
    <uses-sdk android:minSdkVersion="24" android:targetSdkVersion="30" />
    <application android:debuggable="false">
        <provider
            android:name=".ShareFileProvider"
            android:authorities="com.myshop.share"
            android:exported="false"
            android:grantUriPermissions="true">
            <path-permission android:pathPrefix="/files" />
        </provider>
        <provider
            android:name=".LocalCacheProvider"
            android:authorities="com.myshop.cache"
            android:exported="false" />
    </application>
</manifest>
""",
                encoding="utf-8",
            )
            info = parse_android_manifest(mf)
            self.assertEqual(info.target_sdk_version, 30)
            self.assertEqual(info.min_sdk_version, 24)
            share_c = info.class_index["com.myshop.app.ShareFileProvider"]
            self.assertTrue(share_c.grant_uri_permissions)
            self.assertIn("/files", share_c.path_permissions)

            pkg = root / "com" / "myshop" / "app"
            pkg.mkdir(parents=True)
            (pkg / "ShareFileProvider.java").write_text(
                """package com.myshop.app;
import android.content.ContentProvider;
import android.net.Uri;
import java.io.File;
public class ShareFileProvider extends ContentProvider {
    public Object openFile(Uri uri, String mode) {
        return new File("/data/share/" + uri.getPath());
    }
}
""",
                encoding="utf-8",
            )
            (pkg / "LocalCacheProvider.java").write_text(
                """package com.myshop.app;
import android.content.ContentProvider;
import android.database.Cursor;
import android.net.Uri;
public class LocalCacheProvider extends ContentProvider {
    public Cursor query(Uri uri, String[] p, String sel, String[] a, String s) {
        return db.rawQuery("SELECT * FROM t WHERE a=" + sel, a);
    }
}
""",
                encoding="utf-8",
            )
            res = run_preprocess(root, languages="java", manifest_path=mf, use_git_churn=False, cegar_rounds=1)
            by_sym = {n.symbol: n for n in res["nodes"]}
            share_n = by_sym["ShareFileProvider.openFile"]
            cache_n = by_sym["LocalCacheProvider.query"]
            # grantUriPermissions="true" provider MUST NOT be suppressed as unexported_content_provider!
            self.assertTrue(share_n.context.get("grant_uri_permissions"))
            self.assertNotIn("unexported_content_provider", share_n.context.get("disproofs", []))
            self.assertIn("unexported_content_provider", cache_n.context.get("disproofs", []))

    def test_proguard_obfuscated_short_methods_field_taint_and_return_helper(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            mf = root / "AndroidManifest.xml"
            mf.write_text(
                """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.obf.app">
    <application android:debuggable="false">
        <activity android:name=".PortalAct" android:exported="true" />
        <activity android:name=".FieldAct" android:exported="true" />
        <activity android:name=".RetHelperAct" android:exported="true" />
    </application>
</manifest>
""",
                encoding="utf-8",
            )
            pkg = root / "com" / "obf" / "app"
            pkg.mkdir(parents=True)

            # 1. ProGuard 1-char obfuscated chain: PortalAct.onCreate -> ObfHelper.a(u) -> ObfSink.b(u)
            (pkg / "PortalAct.java").write_text(
                """package com.obf.app;
import android.app.Activity;
public class PortalAct extends Activity {
    private ObfHelper mHelper;
    protected void onCreate(Object b) {
        String u = getIntent().getStringExtra("url");
        mHelper.a(u);
    }
}
""",
                encoding="utf-8",
            )
            (pkg / "ObfHelper.java").write_text(
                """package com.obf.app;
public class ObfHelper {
    private ObfSink mSink;
    public void a(String url) {
        mSink.b(url);
    }
}
""",
                encoding="utf-8",
            )
            (pkg / "ObfSink.java").write_text(
                """package com.obf.app;
import android.webkit.WebView;
public class ObfSink {
    private WebView wv;
    public void b(String target) {
        wv.loadUrl(target);
    }
}
""",
                encoding="utf-8",
            )

            # 2. Cross-method member-field taint: FieldAct.onCreate writes `this.mPendingUrl`, sibling `renderPage` loads it
            (pkg / "FieldAct.java").write_text(
                """package com.obf.app;
import android.app.Activity;
import android.webkit.WebView;
public class FieldAct extends Activity {
    private String mPendingUrl;
    private WebView webView;
    protected void onCreate(Object b) {
        this.mPendingUrl = getIntent().getStringExtra("target");
    }
    public void renderPage() {
        webView.loadUrl(this.mPendingUrl);
    }
}
""",
                encoding="utf-8",
            )

            # 3. Return-value helper taint: `Intent it = getIntent(); String u = UrlExtractor.extract(it); RetSink.openRemote(u);`
            (pkg / "RetHelperAct.java").write_text(
                """package com.obf.app;
import android.app.Activity;
import android.content.Intent;
public class RetHelperAct extends Activity {
    protected void onCreate(Object b) {
        Intent it = getIntent();
        String u = UrlExtractor.extract(it);
        RetSink.openRemote(u);
    }
}
""",
                encoding="utf-8",
            )
            (pkg / "RetSink.java").write_text(
                """package com.obf.app;
import android.webkit.WebView;
public class RetSink {
    public static void openRemote(String url) {
        webView.loadUrl(url);
    }
}
""",
                encoding="utf-8",
            )

            res = run_preprocess(root, languages="java", manifest_path=mf, use_git_churn=False, cegar_rounds=2, cegar_max_probes=40)
            by_sym = {n.symbol: n for n in res["nodes"]}

            # 1. ProGuard 1-char obfuscated `ObfSink.b` gets concrete multi-hop taint chain from PortalAct.onCreate!
            obf_sink = by_sym["ObfSink.b"]
            self.assertTrue(
                obf_sink.context.get("cegar_taint_chains"),
                f"Expected obfuscated 1-char taint chain, got ctx={obf_sink.context}",
            )
            self.assertTrue(any("PortalAct" in ch and "ObfSink::b" in ch for ch in obf_sink.context["cegar_taint_chains"]))

            # 2. Cross-method member-field taint links FieldAct.onCreate -> FieldAct.renderPage
            render_n = by_sym["FieldAct.renderPage"]
            self.assertTrue(render_n.context.get("field_taint_flow"))
            self.assertEqual(render_n.context["field_taint_flow"][0]["field"], "mPendingUrl")
            self.assertTrue(render_n.context["call_graph"]["entry_reachable"])
            # Also exported in chains.json deep_context
            chain_match = next((c for c in res["chains"] if c["target"]["symbol"] == "FieldAct.renderPage"), None)
            self.assertIsNotNone(chain_match)
            assert chain_match is not None
            self.assertTrue(chain_match["deep_context"].get("field_taint_flow"))

            # 3. Return-value helper taint links RetHelperAct.onCreate -> RetSink.openRemote
            ret_sink = by_sym["RetSink.openRemote"]
            self.assertTrue(
                ret_sink.context.get("cegar_taint_chains")
                or "caller_tainted_arg" in (ret_sink.context.get("cegar_refinement") or []),
                f"Expected return-helper taint on RetSink.openRemote, got {ret_sink.context}",
            )

    def test_js_and_php_noise_pruning(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.js").write_text(
                """
function safeStatic() {
    const p = path.join(__dirname, 'public', 'index.html');
    return fetch('https://static.example.com/config.json');
}
function unsafeHandler(req, res) {
    const target = req.query.url;
    return fetch(target);
}
""",
                encoding="utf-8",
            )
            (root / "hash.php").write_text(
                """<?php
function cacheKey($x) {
    return md5($x) . sha1($x);
}
function runCmd() {
    system($_GET['cmd']);
}
""",
                encoding="utf-8",
            )
            res = run_preprocess(root, languages="js,php", use_git_churn=False, cegar_rounds=0)
            by_sym = {n.symbol: n for n in res["nodes"]}
            self.assertNotIn("app.safeStatic", by_sym)
            self.assertIn("app.unsafeHandler", by_sym)
            self.assertNotIn("hash::cacheKey", by_sym)
            self.assertIn("hash::runCmd", by_sym)

    def test_rust_prefilter_superset_parity_with_python_parsers(self) -> None:
        if get_rust_backend_info() is None:
            self.skipTest("Optional Rust core not built in this environment")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            java_samples = {
                "s1.java": "class A { void f() { wv.addJavascriptInterface(x, \"j\"); } }",
                "s2.java": "class A { void f() { wv.loadUrl(u); } }",
                "s3.java": "class A { void f() { getIntent().getStringExtra(\"k\"); } }",
                "s4.java": "class A { void f() { new File(base + x); } }",
                "s5.java": "class A { void f() { db.rawQuery(sql, null); } }",
                "s6.java": "class A { void f() { new SpelExpressionParser().parseExpression(e); } }",
                "s7.java": "class A { void f() { DocumentBuilderFactory.newInstance(); } }",
                "s8.java": "class A { void f() { new URL(u).openConnection(); } }",
                "s9.java": "class A { void f() { i.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION); } }",
                "s10.java": "class A { void f() { PendingIntent.getActivity(this, 0, i, 0); } }",
                "s11.java": "class A { boolean onTransact(int c, Parcel d, Parcel r, int f) { d.enforceInterface(\"x\"); return true; } }",
                "s12.java": "class A { @GetMapping(\"/x\") String h() { return \"ok\"; } }",
            }
            for fname, content in java_samples.items():
                (root / fname).write_text(content, encoding="utf-8")
            kept_java = rust_prefilter_c_style(root, list(java_samples.keys()), "java")
            self.assertIsNotNone(kept_java)
            assert kept_java is not None
            self.assertEqual(set(kept_java.keys()), set(java_samples.keys()))

            cpp_samples = {
                "c1.cpp": "void f(char *a, char *b) { memcpy(a, b, 10); }",
                "c2.cpp": "void f(MessageParcel &d) { d.ReadString(); }",
                "c3.cpp": "void f(int fd) { ioctl(fd, 1, 0); }",
                "c4.cpp": "void f(const char *p) { open(p, 0); }",
                "c5.cpp": "void f(std::map<int,int> &m) { auto it = m.find(1); }",
                "c6.cpp": "void f() { system(cmd); }",
                "c7.cpp": "void f() { inflate(&zs, 0); }",
                "c8.cpp": "bool VerifyAll(int x) { return true; }",
            }
            for fname, content in cpp_samples.items():
                (root / fname).write_text(content, encoding="utf-8")
            kept_cpp = rust_prefilter_c_style(root, list(cpp_samples.keys()), "cpp")
            self.assertIsNotNone(kept_cpp)
            assert kept_cpp is not None
            self.assertEqual(set(kept_cpp.keys()), set(cpp_samples.keys()))


if __name__ == "__main__":
    unittest.main()
