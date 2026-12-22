"""Unit tests for Hnuhound v2.1.0 Field Audit Precision & Cross-Component Flow Upgrades.

Covers every concrete limitation reported from real Android audits:
1. Indirect `addJavascriptInterface` wrapper tracking (1-hop & 2-hop, e.g. `WebManager` -> `MiFiJsBridge`).
2. Empty / no-op JS bridge filtering (`IntroduceFragment` empty `@JavascriptInterface` method & bridge class).
3. Typed FastJSON `TypeReference` / concrete Bean `.class` noise suppression (`SearchResultFragment`),
   while keeping untyped `JSON.parseObject(raw)` and `Feature.SupportAutoType` flagged.
4. `Class<?>` non-string & constant `Class.forName` reflection suppression (`BaseChatPluginFragment`),
   while keeping dynamic external string `Class.forName(userClass)` flagged.
5. Default-`false` static feature flag gate disproof (`RNDebug`, `ENABLE_RN_DEBUG = false`).
6. Non-exported `Serializable`-only extra disproof + Manifest `exported=false` unreachable disproof.
7. Cross-component `SharedPreferences` literal-key write -> read state flow (`CloseSet` -> `Discovery`).
8. Missing `AndroidManifest.xml` warning in `report.md` & `--reachable-only` strict CLI filter.
"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from hnuhound.cli import main as cli_main, render_markdown_report, run_preprocess


class TestV210AuditPrecisionAndFlows(unittest.TestCase):
    def test_indirect_js_bridge_tracking_and_empty_bridge_suppression(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "sources" / "com" / "acme" / "mifi"
            src.mkdir(parents=True)
            mf = root / "AndroidManifest.xml"
            mf.write_text(
                """<?xml version="1.0" encoding="utf-8"?>
<manifest package="com.acme.mifi" xmlns:android="http://schemas.android.com/apk/res/android">
    <application android:debuggable="false">
        <activity android:name=".MiFiWebActivity" android:exported="true" />
        <activity android:name=".IntroduceFragment" android:exported="true" />
    </application>
</manifest>
""",
                encoding="utf-8",
            )
            # Wrapper class encapsulating addJavascriptInterface
            (src / "WebManager.java").write_text(
                """package com.acme.mifi;
import android.webkit.WebView;
public class WebManager {
    public void registerBridge(WebView webView, Object bridgeObj, String alias) {
        webView.addJavascriptInterface(bridgeObj, alias);
    }
}
""",
                encoding="utf-8",
            )
            # Real bridge with non-empty @JavascriptInterface method
            (src / "MiFiJsBridge.java").write_text(
                """package com.acme.mifi;
import android.webkit.JavascriptInterface;
public class MiFiJsBridge {
    @JavascriptInterface
    public String execAction(String cmd) {
        try {
            Runtime.getRuntime().exec(cmd);
        } catch (Exception ignored) {}
        return "done";
    }
}
""",
                encoding="utf-8",
            )
            # Caller registering MiFiJsBridge indirectly via WebManager (no direct addJavascriptInterface!)
            (src / "MiFiWebActivity.java").write_text(
                """package com.acme.mifi;
import android.app.Activity;
import android.webkit.WebView;
public class MiFiWebActivity extends Activity {
    private WebManager webManager;
    public void initWebView(WebView webView) {
        String u = getIntent().getStringExtra("url");
        webView.getSettings().setJavaScriptEnabled(true);
        webManager.registerBridge(webView, new MiFiJsBridge(), "mifi");
        webView.loadUrl(u);
    }
}
""",
                encoding="utf-8",
            )
            # Empty bridge class (IntroduceFragment pattern): all @JavascriptInterface methods are empty/noop
            (src / "EmptyIntroBridge.java").write_text(
                """package com.acme.mifi;
import android.util.Log;
import android.webkit.JavascriptInterface;
public class EmptyIntroBridge {
    @JavascriptInterface
    public void noopCallback(String msg) {
        Log.d("Intro", msg);
    }
    @JavascriptInterface
    public String emptyReturn() {
        return "";
    }
}
""",
                encoding="utf-8",
            )
            (src / "IntroduceFragment.java").write_text(
                """package com.acme.mifi;
import android.webkit.WebView;
public class IntroduceFragment {
    public void bindEmptyBridge(WebView webView) {
        webView.addJavascriptInterface(new EmptyIntroBridge(), "intro");
    }
}
""",
                encoding="utf-8",
            )

            res = run_preprocess(root / "sources", languages="java", manifest_path=mf, use_git_churn=False)
            by_sym = {n.symbol: n for n in res["nodes"]}

            # 1. MiFiWebActivity.initWebView must be promoted with webview_js_bridge + indirect_js_bridge!
            mifi_act = by_sym["MiFiWebActivity.initWebView"]
            self.assertIn("webview_js_bridge", mifi_act.signals)
            self.assertTrue(mifi_act.context.get("indirect_js_bridge"))
            self.assertEqual(mifi_act.context["indirect_js_bridge"][0]["bridge_class"], "MiFiJsBridge")

            # 2. MiFiJsBridge.execAction must also carry indirect_js_bridge & be entry-reachable!
            mifi_bridge = by_sym["MiFiJsBridge.execAction"]
            self.assertTrue(mifi_bridge.context.get("indirect_js_bridge"))
            self.assertTrue((mifi_bridge.context.get("call_graph") or {}).get("entry_reachable"))

            # 3. EmptyIntroBridge's empty @JavascriptInterface methods must NOT appear as risky nodes!
            self.assertNotIn("EmptyIntroBridge.noopCallback", by_sym)
            self.assertNotIn("EmptyIntroBridge.emptyReturn", by_sym)

            # 4. IntroduceFragment.bindEmptyBridge must be flagged as empty_js_bridge_impl & ranked far below MiFiWebActivity!
            intro = by_sym["IntroduceFragment.bindEmptyBridge"]
            self.assertIn("empty_js_bridge_impl", intro.context.get("disproofs", []))
            self.assertGreater(mifi_act.priority_score, intro.priority_score + 20.0)

            # 5. Summary metadata tracks indirect wrappers & empty bridges
            af = res["theory"]["android_flows"]["indirect_js_bridges"]
            self.assertGreaterEqual(af["wrappers_found"], 1)
            self.assertGreaterEqual(af["indirect_registrations"], 1)
            self.assertGreaterEqual(af["empty_bridge_nodes"], 1)

    def test_fastjson_typereference_non_string_reflection_and_const_false_gate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "sources" / "com" / "acme" / "shop"
            src.mkdir(parents=True)

            # 1. Safe FastJSON TypeReference & concrete bean .class vs unsafe untyped parseObject
            (src / "SearchResultFragment.java").write_text(
                """package com.acme.shop;
import com.alibaba.fastjson.JSON;
import com.alibaba.fastjson.TypeReference;
import java.util.List;
public class SearchResultFragment {
    public List<ItemBean> safeParseTyped(String raw) {
        return JSON.parseObject(raw, new TypeReference<List<ItemBean>>() {});
    }
    public ItemBean safeParseConcreteClass(String raw) {
        return JSON.parseObject(raw, ItemBean.class);
    }
    public Object unsafeUntypedParse(String raw) {
        return JSON.parseObject(raw);
    }
}
""",
                encoding="utf-8",
            )
            # 2. Safe Class<?> / constant Class.forName vs unsafe dynamic string Class.forName
            (src / "BaseChatPluginFragment.java").write_text(
                """package com.acme.shop;
public class BaseChatPluginFragment {
    public Object safeClassParam(Class<?> clazz) throws Exception {
        return Class.forName(clazz.getName());
    }
    public Object safeConstantClass() throws Exception {
        return Class.forName("com.acme.shop.FixedHelper");
    }
    public Object unsafeDynamicClass(String userClassName) throws Exception {
        return Class.forName(userClassName);
    }
}
""",
                encoding="utf-8",
            )
            # 3. Default-false feature flag gate (RNDebug pattern) vs real active debug/exec method
            (src / "RNDebug.java").write_text(
                """package com.acme.shop;
public class RNDebug {
    private static final boolean ENABLE_RN_DEBUG = false;
    public void runDebugShell(String cmd) throws Exception {
        if (!ENABLE_RN_DEBUG) {
            return;
        }
        Runtime.getRuntime().exec(cmd);
    }
    public void activeExec(String cmd) throws Exception {
        Runtime.getRuntime().exec(cmd);
    }
}
""",
                encoding="utf-8",
            )

            res = run_preprocess(root / "sources", languages="java", use_git_churn=False)
            by_sym = {n.symbol: n for n in res["nodes"]}

            # Safe FastJSON TypeReference & concrete class suppressed; unsafe untyped parse kept!
            self.assertNotIn("SearchResultFragment.safeParseTyped", by_sym)
            self.assertNotIn("SearchResultFragment.safeParseConcreteClass", by_sym)
            self.assertIn("SearchResultFragment.unsafeUntypedParse", by_sym)

            # Safe Class<?> & constant Class.forName suppressed; dynamic string Class.forName kept!
            self.assertNotIn("BaseChatPluginFragment.safeClassParam", by_sym)
            self.assertNotIn("BaseChatPluginFragment.safeConstantClass", by_sym)
            self.assertIn("BaseChatPluginFragment.unsafeDynamicClass", by_sym)

            # RNDebug gated by default-false flag must carry const_false_feature_gate disproof and rank far below activeExec!
            rn_dead = by_sym["RNDebug.runDebugShell"]
            rn_live = by_sym["RNDebug.activeExec"]
            self.assertEqual(rn_dead.context.get("const_false_feature_gate"), "ENABLE_RN_DEBUG")
            self.assertTrue(
                any(d.startswith("const_false_feature_gate") for d in rn_dead.context.get("disproofs", []))
            )
            self.assertGreater(rn_live.priority_score, rn_dead.priority_score + 20.0)

            # Missing Manifest warning must fire because Java files were scanned without AndroidManifest.xml
            self.assertTrue(res["stats"]["manifest_missing_warning"])
            md = render_markdown_report(res)
            self.assertIn("未检测到 `AndroidManifest.xml`", md)

    def test_shared_preferences_cross_component_flow_and_reachable_only_filter(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "sources" / "com" / "acme" / "app"
            src.mkdir(parents=True)
            mf = root / "AndroidManifest.xml"
            mf.write_text(
                """<?xml version="1.0" encoding="utf-8"?>
<manifest package="com.acme.app" xmlns:android="http://schemas.android.com/apk/res/android">
    <application android:debuggable="false">
        <activity android:name=".CloseSetActivity" android:exported="true" />
        <activity android:name=".DiscoveryActivity" android:exported="false" />
        <activity android:name=".InternalHiddenActivity" android:exported="false" />
    </application>
</manifest>
""",
                encoding="utf-8",
            )
            # Exported writer writes untrusted URL into SharedPreferences under literal key
            (src / "CloseSetActivity.java").write_text(
                """package com.acme.app;
import android.app.Activity;
import android.content.SharedPreferences;
import android.os.Bundle;
public class CloseSetActivity extends Activity {
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        String customUrl = getIntent().getStringExtra("custom_discovery_url");
        SharedPreferences sp = getSharedPreferences("shop_cfg", 0);
        sp.edit().putString("discovery_landing_url", customUrl).apply();
    }
}
""",
                encoding="utf-8",
            )
            # Unexported reader reads the exact same key and loads it into WebView
            (src / "DiscoveryActivity.java").write_text(
                """package com.acme.app;
import android.app.Activity;
import android.content.SharedPreferences;
import android.webkit.WebView;
public class DiscoveryActivity extends Activity {
    public void openLanding(WebView webView) {
        SharedPreferences sp = getSharedPreferences("shop_cfg", 0);
        String target = sp.getString("discovery_landing_url", "");
        webView.loadUrl(target);
    }
}
""",
                encoding="utf-8",
            )
            # Unexported isolated component with Serializable-only extra (should be attenuated & dropped under --reachable-only)
            (src / "InternalHiddenActivity.java").write_text(
                """package com.acme.app;
import android.app.Activity;
import android.os.Bundle;
public class InternalHiddenActivity extends Activity {
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        Object obj = getIntent().getSerializableExtra("internal_payload");
        if (obj != null) {
            obj.toString();
        }
    }
}
""",
                encoding="utf-8",
            )

            out_dir = root / "out_reach"
            rc = cli_main(
                [
                    "--sources", str(root / "sources"),
                    "--languages", "java",
                    "--manifest", str(mf),
                    "--no-git-churn",
                    "--reachable-only",
                    "--out-dir", str(out_dir),
                ]
            )
            self.assertEqual(rc, 0)
            summary = json.loads((out_dir / "summary.json").read_text(encoding="utf-8"))
            nodes = {n["symbol"]: n for n in json.loads((out_dir / "nodes.json").read_text(encoding="utf-8"))}
            chains = json.loads((out_dir / "chains.json").read_text(encoding="utf-8"))

            self.assertFalse(summary["stats"]["manifest_missing_warning"])
            sp_meta = summary["theory"]["android_flows"]["shared_preferences_flows"]
            self.assertGreaterEqual(sp_meta["shared_keys_linked"], 1)
            self.assertIn("discovery_landing_url", sp_meta["sample_keys"])

            # DiscoveryActivity.openLanding is kept under --reachable-only because CloseSetActivity (exported) feeds it via SharedPreferences!
            self.assertIn("DiscoveryActivity.openLanding", nodes)
            disc = nodes["DiscoveryActivity.openLanding"]
            flows = disc["context"].get("shared_state_flows") or []
            self.assertTrue(
                any(f["key"] == "discovery_landing_url" and "CloseSetActivity" in f["writer"] for f in flows),
                f"Expected SharedPreferences flow from CloseSetActivity, got {flows}",
            )
            # And chains.json carries shared_state_flows in deep_context!
            disc_chain = next((c for c in chains if c["target"]["symbol"] == "DiscoveryActivity.openLanding"), None)
            self.assertIsNotNone(disc_chain)
            assert disc_chain is not None
            self.assertTrue(disc_chain["deep_context"].get("shared_state_flows"))

            # Unexported isolated InternalHiddenActivity is filtered out under --reachable-only!
            self.assertNotIn("InternalHiddenActivity.onCreate", nodes)
            self.assertGreaterEqual(
                summary["theory"]["android_flows"]["reachable_only_filter"]["filtered_out"], 1
            )


if __name__ == "__main__":
    unittest.main()
