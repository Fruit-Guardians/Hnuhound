"""Regression tests for Hnuhound v1.11.0 Android/Java field feedback & Rust prefilter parity."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from hnuhound.cli import run_preprocess


class TestV111AndroidFieldFeedback(unittest.TestCase):
    def test_five_android_field_feedback_precision_fixes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest_xml = root / "AndroidManifest.xml"
            manifest_xml.write_text(
                """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.myshop.app">
    <application android:debuggable="false">
        <activity android:name=".MiotStoreMainActivity" android:exported="true" />
        <activity android:name=".ADBDebugActivity" android:exported="true" />
    </application>
</manifest>
""",
                encoding="utf-8",
            )
            shop_dir = root / "com" / "myshop" / "app"
            shop_dir.mkdir(parents=True)
            sdk_dir = root / "com" / "myshop" / "platform" / "sdk"
            sdk_dir.mkdir(parents=True)

            # 1. Exported MiotStoreMainActivity + same-class handler + downstream helper (all entry_reachable!)
            (shop_dir / "MiotStoreMainActivity.java").write_text(
                """package com.myshop.app;
import android.app.Activity;
import android.os.Bundle;
import android.webkit.WebView;
public class MiotStoreMainActivity extends Activity {
    private WebView webView;
    private WebBridgeHelper helper;
    protected void onCreate(Bundle savedInstanceState) {
        String url = getIntent().getStringExtra("url");
        loadExternalUrl(url);
    }
    private void loadExternalUrl(String url) {
        webView.getSettings().setJavaScriptEnabled(true);
        helper.openExternalPage(webView, url);
    }
}
""",
                encoding="utf-8",
            )
            (shop_dir / "WebBridgeHelper.java").write_text(
                """package com.myshop.app;
import android.webkit.WebView;
public class WebBridgeHelper {
    public void openExternalPage(WebView webView, String url) {
        webView.loadUrl(url);
    }
}
""",
                encoding="utf-8",
            )

            # 2. Exported ADBDebugActivity gated by ApplicationInfo.FLAG_DEBUGGABLE (release unreachable!)
            (shop_dir / "ADBDebugActivity.java").write_text(
                """package com.myshop.app;
import android.app.Activity;
import android.content.pm.ApplicationInfo;
import android.os.Bundle;
public class ADBDebugActivity extends Activity {
    protected void onCreate(Bundle savedInstanceState) {
        if ((getApplicationInfo().flags & ApplicationInfo.FLAG_DEBUGGABLE) == 0) {
            finish();
            return;
        }
        String url = getIntent().getStringExtra("url");
        webView.loadUrl(url);
    }
}
""",
                encoding="utf-8",
            )

            # 3. RNStoreApiProviderImp.onReceive using LocalBroadcastManager (NOT external IPC)
            (shop_dir / "RNStoreApiProviderImp.java").write_text(
                """package com.myshop.app;
import android.content.Context;
import android.content.Intent;
import androidx.localbroadcastmanager.content.LocalBroadcastManager;
public class RNStoreApiProviderImp {
    public void init(Context ctx) {
        LocalBroadcastManager.getInstance(ctx).registerReceiver(receiver, filter);
    }
    public void onReceive(Context ctx, Intent intent) {
        String extra = intent.getStringExtra("event");
        handleLocal(extra);
    }
}
""",
                encoding="utf-8",
            )

            # 4. CacheDataProvider.query NOT declared in AndroidManifest.xml
            (shop_dir / "CacheDataProvider.java").write_text(
                """package com.myshop.app;
import android.content.ContentProvider;
import android.database.Cursor;
import android.database.sqlite.SQLiteDatabase;
import android.net.Uri;
public class CacheDataProvider extends ContentProvider {
    private SQLiteDatabase db;
    public Cursor query(Uri uri, String[] proj, String sel, String[] args, String sort) {
        return db.rawQuery("SELECT * FROM cache WHERE k = " + sel, args);
    }
}
""",
                encoding="utf-8",
            )

            # 5. Business receiver vs internal platform/sdk noise
            (shop_dir / "SubProcessLoginManager.java").write_text(
                """package com.myshop.app;
import android.content.Context;
import android.content.Intent;
public class SubProcessLoginManager {
    public void init(Context ctx) {
        ctx.registerReceiver(this, filter);
    }
    public void onReceive(Context ctx, Intent intent) {
        String token = intent.getStringExtra("token");
        applyToken(token);
    }
}
""",
                encoding="utf-8",
            )
            (sdk_dir / "PlatformWebHelper.java").write_text(
                """package com.myshop.platform.sdk;
import android.content.Intent;
public class PlatformWebHelper {
    public void handleHelper(Intent intent) {
        String x = intent.getStringExtra("k");
        process(x);
    }
}
""",
                encoding="utf-8",
            )

            res = run_preprocess(
                root,
                languages="java",
                manifest_path=manifest_xml,
                use_git_churn=False,
                cegar_rounds=1,
            )
            by_sym = {n.symbol: n for n in res["nodes"]}

            # Verify 1: MiotStoreMainActivity.onCreate, loadExternalUrl, and downstream WebBridgeHelper are entry_reachable!
            main_act = by_sym["MiotStoreMainActivity.onCreate"]
            main_handler = by_sym["MiotStoreMainActivity.loadExternalUrl"]
            downstream_helper = by_sym["WebBridgeHelper.openExternalPage"]
            self.assertTrue(main_act.context["call_graph"]["entry_reachable"])
            self.assertEqual(main_act.context["call_graph"]["entry_distance"], 0)
            self.assertTrue(main_handler.context["call_graph"]["entry_reachable"])
            self.assertTrue(downstream_helper.context["call_graph"]["entry_reachable"])
            self.assertGreaterEqual(downstream_helper.context["call_graph"]["entry_distance"], 1)

            # Verify 2: ADBDebugActivity gets debug_only_build_gate disproof & drops well below MiotStoreMainActivity
            adb_act = by_sym["ADBDebugActivity.onCreate"]
            self.assertTrue(adb_act.context.get("debug_only_gate"))
            self.assertIn("debug_only_build_gate", adb_act.context.get("disproofs", []))
            self.assertGreater(main_act.priority_score, adb_act.priority_score + 15.0)

            # Verify 3: RNStoreApiProviderImp.onReceive strips dynamic_ipc_receiver & gets local_broadcast_only
            rn_recv = by_sym["RNStoreApiProviderImp.onReceive"]
            self.assertNotIn("dynamic_ipc_receiver", rn_recv.signals)
            self.assertIn("local_broadcast_only", rn_recv.context.get("disproofs", []))

            # Verify 4: CacheDataProvider.query gets unexported_content_provider disproof
            cache_prov = by_sym["CacheDataProvider.query"]
            self.assertTrue(cache_prov.context.get("unexported_provider"))
            self.assertIn("unexported_content_provider", cache_prov.context.get("disproofs", []))

            # Verify 5: Business package SubProcessLoginManager outranks internal platform/sdk helper
            biz_recv = by_sym["SubProcessLoginManager.onReceive"]
            sdk_helper = by_sym["PlatformWebHelper.handleHelper"]
            self.assertTrue(biz_recv.context.get("in_app_package"))
            self.assertTrue(sdk_helper.context.get("framework_sdk_layer"))
            self.assertGreater(biz_recv.priority_score, sdk_helper.priority_score + 10.0)

    def test_v112_java_inner_classes_annotations_android_and_spring_vulns(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pkg = root / "com" / "acme" / "service"
            pkg.mkdir(parents=True)

            # 1. Inner class + anonymous WebViewClient + inline @Nullable annotation + Intent Grant URI + ZipSlip + Mutable/Immutable PendingIntent
            (pkg / "PortalActivity.java").write_text(
                """package com.acme.service;
import android.app.Activity;
import android.app.PendingIntent;
import android.content.Intent;
import android.webkit.JavascriptInterface;
import android.webkit.SslErrorHandler;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import java.io.File;
import java.io.FileOutputStream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

public class PortalActivity extends Activity {
    public class JsBridge {
        @JavascriptInterface
        public @Nullable String runCmd(String cmd) throws Exception {
            Runtime.getRuntime().exec(cmd);
            return "ok";
        }
    }

    public void setupWebView(WebView wv) {
        wv.setWebViewClient(new WebViewClient() {
            public void onReceivedSslError(WebView v, SslErrorHandler handler, Object err) {
                handler.proceed();
            }
        });
    }

    public void redirectGrantUri() {
        Intent next = getIntent().getParcelableExtra("target");
        next.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
        setResult(RESULT_OK, next);
    }

    public void unsafeUnzip(ZipInputStream zis, File destDir) throws Exception {
        ZipEntry e = zis.getNextEntry();
        File out = new File(destDir, e.getName());
        FileOutputStream fos = new FileOutputStream(out);
    }

    public void safePendingIntent(Intent explicit) {
        PendingIntent.getActivity(this, 0, explicit, PendingIntent.FLAG_IMMUTABLE);
    }

    public void noiseHelpers(String s) throws Exception {
        java.security.MessageDigest.getInstance("MD5").digest(s.getBytes());
        getSharedPreferences("prefs", 0);
    }
}
""",
                encoding="utf-8",
            )

            # 2. Spring Controller with multi-line annotations, XXE, SpEL, and SSRF
            (pkg / "AdminController.java").write_text(
                """package com.acme.service;
import javax.xml.parsers.DocumentBuilderFactory;
import java.net.URL;
import org.springframework.expression.spel.standard.SpelExpressionParser;

public class AdminController {
    @SuppressWarnings("all")
    @GetMapping("/api/parse")
    public String parseXml(@RequestParam("xml") String xml) throws Exception {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.newDocumentBuilder().parse(xml);
        return "ok";
    }

    @PostMapping("/api/eval")
    public Object evalExpr(@RequestParam("expr") String expr) {
        SpelExpressionParser parser = new SpelExpressionParser();
        return parser.parseExpression(expr).getValue();
    }

    @PreAuthorize("hasRole('ADMIN')")
    @GetMapping("/api/fetch")
    public void fetchUrl(@RequestParam("u") String u) throws Exception {
        new URL(u).openConnection();
    }
}
""",
                encoding="utf-8",
            )

            res = run_preprocess(root, languages="java", use_git_churn=False, cegar_rounds=1)
            by_sym = {n.symbol: n for n in res["nodes"]}

            # Inner class & anonymous class attribution + inline @Nullable parsing
            self.assertIn("PortalActivity$JsBridge.runCmd", by_sym)
            self.assertIn("JavascriptInterface", by_sym["PortalActivity$JsBridge.runCmd"].context.get("annotations", []))
            self.assertIn("PortalActivity$WebViewClient.onReceivedSslError", by_sym)
            self.assertEqual(
                by_sym["PortalActivity$WebViewClient.onReceivedSslError"].logic_verdict["status"], "VIOLATED"
            )

            # Intent Grant URI Redirect -> K3 VIOLATED
            redir = by_sym["PortalActivity.redirectGrantUri"]
            self.assertIn("intent_redirection", redir.signals)
            self.assertEqual(redir.logic_verdict["status"], "VIOLATED")
            self.assertIn("android_intent_grant_uri_redirect", redir.logic_verdict["explicit_violations"])

            # ZipSlip -> K3 VIOLATED
            zslip = by_sym["PortalActivity.unsafeUnzip"]
            self.assertEqual(zslip.logic_verdict["status"], "VIOLATED")
            self.assertIn("zip_slip_unvalidated_entry", zslip.logic_verdict["explicit_violations"])

            # Safe FLAG_IMMUTABLE PendingIntent & MD5/getSharedPreferences noise NOT emitted
            self.assertNotIn("PortalActivity.safePendingIntent", by_sym)
            self.assertNotIn("PortalActivity.noiseHelpers", by_sym)

            # Spring routes, XXE, SpEL, SSRF + @PreAuthorize guard recognition
            xxe = by_sym["AdminController.parseXml"]
            self.assertIn("http_route_entry", xxe.signals)
            self.assertIn("xxe_xml_parser", xxe.signals)
            self.assertEqual(xxe.logic_verdict["status"], "VIOLATED")
            self.assertIn("java_xxe_insecure_factory", xxe.logic_verdict["explicit_violations"])

            spel = by_sym["AdminController.evalExpr"]
            self.assertEqual(spel.logic_verdict["status"], "VIOLATED")
            self.assertIn("java_jndi_or_spel_injection", spel.logic_verdict["explicit_violations"])

            ssrf = by_sym["AdminController.fetchUrl"]
            self.assertIn("ssrf_network", ssrf.signals)
            self.assertTrue(ssrf.has_guard_check)
            self.assertIn("PreAuthorize", ssrf.context.get("annotations", []))

    def test_v113_field_feedback_zipslip_xxe_jadx_debug_unexported_taint_aidl_and_plugin(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest_xml = root / "AndroidManifest.xml"
            manifest_xml.write_text(
                """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.myshop.app">
    <application android:debuggable="false">
        <activity android:name=".MiotStoreMainActivity" android:exported="true" />
        <activity android:name=".ADBDebugActivity" android:exported="true" />
        <activity android:name=".PermissionActivity" android:exported="false" />
    </application>
</manifest>
""",
                encoding="utf-8",
            )
            pkg = root / "com" / "myshop" / "app"
            pkg.mkdir(parents=True)

            # 1. RichTextRender.getSpanned XXE wrapped by caller in "<root>" + input + "</root>"
            (pkg / "RichTextRender.java").write_text(
                """package com.myshop.app;
import javax.xml.parsers.DocumentBuilderFactory;
public class RichTextRender {
    public String renderCaller(String html) throws Exception {
        return getSpanned("<root>" + html + "</root>");
    }
    public String getSpanned(String xml) throws Exception {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.newDocumentBuilder().parse(xml);
        return xml;
    }
}
""",
                encoding="utf-8",
            )

            # 2. Lottie NetworkFetcher (in-memory ZipInputStream + unrelated cache File) & BasePatchInternal.extract (caller-provided File)
            (pkg / "ZipAuditCases.java").write_text(
                """package com.myshop.app;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipInputStream;
public class ZipAuditCases {
    public void lottieFetch(InputStream in, File cacheDir) throws Exception {
        ZipInputStream zis = new ZipInputStream(in);
        ZipEntry e = zis.getNextEntry();
        File cacheFile = new File(cacheDir, "anim_cache.json");
        FileOutputStream fos = new FileOutputStream(cacheFile);
    }
    public void basePatchExtract(ZipFile zf, ZipEntry entry, File outputFile) throws Exception {
        InputStream is = zf.getInputStream(entry);
        FileOutputStream fos = new FileOutputStream(outputFile);
    }
    public void realZipSlip(ZipInputStream zis, File destDir) throws Exception {
        ZipEntry entry = zis.getNextEntry();
        String relName = entry.getName();
        File out = new File(destDir, relName);
        FileOutputStream fos = new FileOutputStream(out);
    }
}
""",
                encoding="utf-8",
            )

            # 3. ADBDebugActivity using JADX-inlined `getApplicationInfo().flags & 2`
            (pkg / "ADBDebugActivity.java").write_text(
                """package com.myshop.app;
import android.app.Activity;
import android.os.Bundle;
import android.webkit.WebView;
public class ADBDebugActivity extends Activity {
    private WebView webView;
    protected void onCreate(Bundle savedInstanceState) {
        if ((getApplicationInfo().flags & 2) == 0) {
            finish();
            return;
        }
        String url = getIntent().getStringExtra("url");
        webView.loadUrl(url);
    }
}
""",
                encoding="utf-8",
            )

            # 4. Real exported Activity
            (pkg / "MiotStoreMainActivity.java").write_text(
                """package com.myshop.app;
import android.app.Activity;
import android.os.Bundle;
import android.webkit.WebView;
public class MiotStoreMainActivity extends Activity {
    private WebView webView;
    protected void onCreate(Bundle savedInstanceState) {
        String url = getIntent().getStringExtra("url");
        webView.loadUrl(url);
    }
}
""",
                encoding="utf-8",
            )

            # 5. Unexported PermissionActivity -> PermissionUtil -> OverlayPermissionHelper (must NOT be external taint chain!)
            (pkg / "PermissionActivity.java").write_text(
                """package com.myshop.app;
import android.app.Activity;
import android.os.Bundle;
public class PermissionActivity extends Activity {
    protected void onCreate(Bundle savedInstanceState) {
        String pkgName = getIntent().getStringExtra("pkg");
        PermissionUtil.dispatchOverlay(pkgName);
    }
}
""",
                encoding="utf-8",
            )
            (pkg / "PermissionUtil.java").write_text(
                """package com.myshop.app;
public class PermissionUtil {
    public static void dispatchOverlay(String pkgName) {
        OverlayPermissionHelper.applyOverlayPath(pkgName);
    }
}
""",
                encoding="utf-8",
            )
            (pkg / "OverlayPermissionHelper.java").write_text(
                """package com.myshop.app;
import java.io.File;
public class OverlayPermissionHelper {
    public static void applyOverlayPath(String pkgName) {
        File f = new File("/data/local/" + pkgName);
    }
}
""",
                encoding="utf-8",
            )

            # 6. Auto-generated AIDL Stub.onTransact & Stub$Proxy
            (pkg / "IMiuiDemoService.java").write_text(
                """package com.myshop.app;
import android.os.Binder;
import android.os.Parcel;
public interface IMiuiDemoService {
    public static abstract class Stub extends Binder {
        public boolean onTransact(int code, Parcel data, Parcel reply, int flags) throws Exception {
            data.enforceInterface("com.miui.IDemo");
            return super.onTransact(code, data, reply, flags);
        }
        private static class Proxy implements IMiuiDemoService {
            public void callRemote(Parcel data) {
                data.readStrongBinder();
            }
        }
    }
}
""",
                encoding="utf-8",
            )

            res = run_preprocess(
                root,
                languages="java",
                manifest_path=manifest_xml,
                use_git_churn=False,
                cegar_rounds=2,
                cegar_max_probes=40,
            )
            by_sym = {n.symbol: n for n in res["nodes"]}

            # 1. RichTextRender.getSpanned XXE disproved by caller `<root>` wrapper
            rtr = by_sym["RichTextRender.getSpanned"]
            self.assertNotEqual(rtr.logic_verdict["status"], "VIOLATED")
            self.assertIn("xxe_caller_root_tag_wrapped", rtr.context.get("disproofs", []))

            # 2. Lottie & BasePatchInternal NOT ZipSlip VIOLATED; realZipSlip IS VIOLATED
            self.assertNotIn("zip_slip_unvalidated_entry", by_sym["ZipAuditCases.lottieFetch"].logic_verdict.get("explicit_violations", []))
            if "ZipAuditCases.basePatchExtract" in by_sym:
                self.assertNotIn("zip_slip_unvalidated_entry", by_sym["ZipAuditCases.basePatchExtract"].logic_verdict.get("explicit_violations", []))
            self.assertEqual(by_sym["ZipAuditCases.realZipSlip"].logic_verdict["status"], "VIOLATED")
            self.assertIn("zip_slip_unvalidated_entry", by_sym["ZipAuditCases.realZipSlip"].logic_verdict["explicit_violations"])

            # 3. ADBDebugActivity with JADX `flags & 2` neutralized & NOT entry_reachable
            adb = by_sym["ADBDebugActivity.onCreate"]
            self.assertTrue(adb.context.get("debug_only_gate"))
            self.assertFalse(adb.context.get("exported"))
            self.assertFalse(adb.context["call_graph"]["entry_reachable"])
            self.assertIn("debug_only_build_gate", adb.context.get("disproofs", []))
            self.assertGreater(by_sym["MiotStoreMainActivity.onCreate"].priority_score, adb.priority_score + 25.0)

            # 4. Unexported PermissionActivity must NOT produce external taint chain on OverlayPermissionHelper
            ov = by_sym["OverlayPermissionHelper.applyOverlayPath"]
            self.assertFalse(ov.context.get("cegar_taint_chains"))
            self.assertNotIn("caller_tainted_arg", ov.context.get("cegar_refinement", []))

            # 5. Generated AIDL Stub.onTransact & Proxy disproved
            stub = by_sym["IMiuiDemoService$Stub.onTransact"]
            self.assertTrue(stub.context.get("generated_aidl_stub"))
            self.assertIn("generated_aidl_dispatcher", stub.context.get("disproofs", []))
            self.assertFalse(stub.context["call_graph"]["entry_reachable"])

        # 6. Plugin mode entry_reachable (plugins without exported host manifest) + --app-package-only
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plug = root / "pluginA"
            (plug / "com" / "plugin" / "ui").mkdir(parents=True)
            (plug / "AndroidManifest.xml").write_text(
                '<manifest package="com.plugin.ui"><application /></manifest>', encoding="utf-8"
            )
            (plug / "com" / "plugin" / "ui" / "DiscoveryWebFragment.java").write_text(
                """package com.plugin.ui;
import android.webkit.WebView;
public class DiscoveryWebFragment {
    public void initWebView(WebView wv, String url) {
        wv.getSettings().setJavaScriptEnabled(true);
        PluginUrlLoader.openPage(wv, url);
    }
}
""",
                encoding="utf-8",
            )
            (plug / "com" / "plugin" / "ui" / "PluginUrlLoader.java").write_text(
                """package com.plugin.ui;
import android.webkit.WebView;
public class PluginUrlLoader {
    public static void openPage(WebView wv, String url) {
        wv.loadUrl(url);
    }
}
""",
                encoding="utf-8",
            )
            res_p = run_preprocess(root, languages="java", use_git_churn=False, cegar_rounds=1)
            p_by_sym = {n.symbol: n for n in res_p["nodes"]}
            self.assertTrue(p_by_sym["DiscoveryWebFragment.initWebView"].context["call_graph"]["entry_reachable"])
            self.assertTrue(p_by_sym["PluginUrlLoader.openPage"].context["call_graph"]["entry_reachable"])

    def test_v1131_audit_hardening_all_seven_fixes(self) -> None:
        # 1. Host + plugin manifest merge (no TypeError) & Windows CRLF brace_map parity & Kotlin .kt parsing & ctx.registerReceiver
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            host_mf = root / "HostManifest.xml"
            host_mf.write_text(
                '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.host.app"><application>'
                '<activity android:name=".HostBridgeActivity" android:exported="true" />'
                "</application></manifest>",
                encoding="utf-8",
            )
            plugins_dir = root / "plugins"
            plug = plugins_dir / "plugA"
            pkg_dir = plug / "com" / "host" / "app"
            pkg_dir.mkdir(parents=True)
            (plug / "AndroidManifest.xml").write_text(
                '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.host.app"><application>'
                '<activity android:name=".PlugExportedActivity" android:exported="true" />'
                "</application></manifest>",
                encoding="utf-8",
            )
            # Write with explicit Windows CRLF (\r\n) line endings!
            crlf_java = (
                "package com.host.app;\r\n"
                "import android.app.Activity;\r\n"
                "import android.webkit.WebView;\r\n"
                "public class HostBridgeActivity extends Activity {\r\n"
                "    public void helperBefore() {\r\n"
                "        int x = 1;\r\n"
                "    }\r\n"
                "    protected void onCreate(Object b) {\r\n"
                "        String u = getIntent().getStringExtra(\"url\");\r\n"
                "        webView.loadUrl(u);\r\n"
                "    }\r\n"
                "}\r\n"
            )
            (pkg_dir / "HostBridgeActivity.java").write_bytes(crlf_java.encode("utf-8"))
            (pkg_dir / "PlugExportedActivity.java").write_text(
                """package com.host.app;
import android.app.Activity;
public class PlugExportedActivity extends Activity {
    protected void onCreate(Object b) {
        String u = getIntent().getStringExtra("u");
    }
}
""",
                encoding="utf-8",
            )
            # Uses BOTH LocalBroadcastManager and external ctx.registerReceiver -> must NOT be local_broadcast_only!
            (pkg_dir / "MixedReceiver.java").write_text(
                """package com.host.app;
import android.content.Context;
import android.content.Intent;
import androidx.localbroadcastmanager.content.LocalBroadcastManager;
public class MixedReceiver {
    public void init(Context ctx) {
        LocalBroadcastManager.getInstance(ctx).registerReceiver(localR, f1);
        ctx.registerReceiver(extR, f2);
    }
    public void onReceive(Context ctx, Intent intent) {
        String s = intent.getStringExtra("k");
    }
}
""",
                encoding="utf-8",
            )
            # Kotlin .kt file parsing
            (pkg_dir / "KotlinWebViewHelper.kt").write_text(
                """package com.host.app
import android.webkit.WebView
class KotlinWebViewHelper {
    fun loadRemote(wv: WebView, url: String) {
        wv.settings.setJavaScriptEnabled(true)
        wv.loadUrl(url)
    }
}
""",
                encoding="utf-8",
            )

            res = run_preprocess(
                plugins_dir,
                languages="java",
                manifest_path=host_mf,
                use_git_churn=False,
                cegar_rounds=1,
            )
            by_sym = {n.symbol: n for n in res["nodes"]}
            # Host + plugin manifests merged cleanly without TypeError
            self.assertIn("HostBridgeActivity.onCreate", by_sym)
            self.assertTrue(by_sym["HostBridgeActivity.onCreate"].context.get("exported"))
            self.assertIn("webView.loadUrl(u)", by_sym["HostBridgeActivity.onCreate"].snippet)
            self.assertIn("PlugExportedActivity.onCreate", by_sym)
            self.assertTrue(by_sym["PlugExportedActivity.onCreate"].context.get("exported"))
            # Mixed local + external ctx.registerReceiver retains dynamic_ipc_receiver
            self.assertIn("dynamic_ipc_receiver", by_sym["MixedReceiver.onReceive"].signals)
            self.assertFalse(by_sym["MixedReceiver.onReceive"].context.get("local_broadcast_only"))
            # Kotlin .kt file parsed
            self.assertIn("KotlinWebViewHelper.loadRemote", by_sym)
            self.assertTrue(by_sym["KotlinWebViewHelper.loadRemote"].context.get("is_kotlin"))

        # 2. Multi-root mode (--sources rootA rootB) actually resolves cross-root files in symbol_table & CEGAR
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root_a = base / "modA"
            root_b = base / "modB"
            root_a.mkdir()
            root_b.mkdir()
            (root_a / "caller_a.cpp").write_text(
                """
int32_t HostA::OnRemoteRequest(uint32_t code, MessageParcel &data) {
    std::string p = data.ReadString();
    return WorkerB::OpenCrossRootPath(p);
}
""",
                encoding="utf-8",
            )
            (root_b / "worker_b.cpp").write_text(
                """
int32_t WorkerB::OpenCrossRootPath(const std::string &path) {
    return open(path.c_str(), O_RDWR);
}
""",
                encoding="utf-8",
            )
            res_mr = run_preprocess(
                [root_a, root_b],
                languages="cpp",
                use_git_churn=False,
                cegar_rounds=1,
            )
            self.assertGreaterEqual(res_mr["theory"]["symbol_table"]["files_indexed"], 2)
            self.assertGreaterEqual(res_mr["theory"]["symbol_table"]["methods_indexed"], 2)
            mr_by_sym = {n.symbol: n for n in res_mr["nodes"]}
            self.assertIn("WorkerB::OpenCrossRootPath", mr_by_sym)
            self.assertIn(
                "caller_tainted_arg",
                mr_by_sym["WorkerB::OpenCrossRootPath"].context.get("cegar_refinement", []),
            )


    def test_v2150_xxe_dom_new_document_only_not_false_positive(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "ResXmlPatcher.java").write_text(
                """
package brut.androlib.res.xml;

import java.io.File;
import java.io.InputStream;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import org.w3c.dom.Document;
import org.w3c.dom.Element;

public class ResXmlPatcher {
    public static void modNetworkSecurityConfig(File file) throws Exception {
        DocumentBuilderFactory documentFactory = DocumentBuilderFactory.newInstance();
        DocumentBuilder documentBuilder = documentFactory.newDocumentBuilder();
        Document document = documentBuilder.newDocument();
        Element root = document.createElement("network-security-config");
        document.appendChild(root);
        saveDocument(file, document);
    }

    public static Document parseUntrustedXml(InputStream input) throws Exception {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        DocumentBuilder builder = factory.newDocumentBuilder();
        return builder.parse(input);
    }
}
""",
                encoding="utf-8",
            )
            res = run_preprocess(root, languages="java", use_git_churn=False)
            by_sym = {n.symbol: n for n in res["nodes"]}
            # Pure DOM creation via newDocument() must NOT be flagged as XXE or K3 VIOLATED
            if "ResXmlPatcher.modNetworkSecurityConfig" in by_sym:
                dom_node = by_sym["ResXmlPatcher.modNetworkSecurityConfig"]
                self.assertNotIn("xxe_xml_parser", dom_node.signals)
                self.assertNotIn("java_xxe_insecure_factory", dom_node.logic_verdict.get("explicit_violations", []))
                self.assertNotEqual(dom_node.logic_verdict.get("status"), "VIOLATED")
            # True XML parsing without XXE guards MUST remain K3 VIOLATED
            self.assertIn("ResXmlPatcher.parseUntrustedXml", by_sym)
            xxe_node = by_sym["ResXmlPatcher.parseUntrustedXml"]
            self.assertIn("xxe_xml_parser", xxe_node.signals)
            self.assertEqual(xxe_node.logic_verdict["status"], "VIOLATED")
            self.assertIn("java_xxe_insecure_factory", xxe_node.logic_verdict["explicit_violations"])

if __name__ == "__main__":
    unittest.main()
