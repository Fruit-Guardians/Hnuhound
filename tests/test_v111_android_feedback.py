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


if __name__ == "__main__":
    unittest.main()
