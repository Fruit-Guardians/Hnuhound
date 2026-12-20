"""Unit tests for the standalone Java/Android static preprocessor."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from java_preprocessor.cli import main, run_preprocess
from java_preprocessor.fs_walk import index_java_sources
from java_preprocessor.java_parser import parse_java_file
from java_preprocessor.manifest_parser import parse_android_manifest
from java_preprocessor.ranking import compress_java_slice


SAMPLE_MANIFEST = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.demo.app">
    <application android:debuggable="false" android:allowBackup="true">
        <activity android:name=".WebHostActivity" android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.VIEW" />
                <data android:scheme="demoapp" android:host="open" />
            </intent-filter>
        </activity>
        <service android:name="com.demo.app.InternalService" android:exported="false" />
    </application>
</manifest>
"""

SAMPLE_WEB_ACTIVITY = """package com.demo.app;

import android.app.Activity;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.webkit.JavascriptInterface;
import android.webkit.WebView;

public class WebHostActivity extends Activity {
    private WebView webView;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        Intent intent = getIntent();
        Uri data = intent.getData();
        String url = data != null ? data.getQueryParameter("url") : "";
        webView.getSettings().setJavaScriptEnabled(true);
        webView.addJavascriptInterface(this, "NativeBridge");
        webView.loadUrl(url);
    }

    @JavascriptInterface
    public String getToken() {
        String braceInString = "{ not a real brace }";
        return braceInString;
    }

    public void helperCheckA(String host) {
        if (host != null && host.equalsIgnoreCase("example.com")) {
            webView.loadUrl("https://" + host);
        }
    }

    public void helperCheckB(String host) {
        if (host != null && host.equalsIgnoreCase("example.org")) {
            webView.loadUrl("https://" + host);
        }
    }
}
"""

SAMPLE_THIRD_PARTY = """package androidx.core.app;

public class ActivityCompat {
    public static void noop() {
        Runtime.getRuntime().exec("noop");
    }
}
"""


class TestJavaPreprocessor(unittest.TestCase):
    def test_end_to_end_pipeline_and_cli(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "sources"
            res = root / "resources"
            out = root / "out"

            (src / "com" / "demo" / "app").mkdir(parents=True)
            (src / "androidx" / "core" / "app").mkdir(parents=True)
            res.mkdir(parents=True)

            (res / "AndroidManifest.xml").write_text(SAMPLE_MANIFEST, encoding="utf-8")
            (src / "com" / "demo" / "app" / "WebHostActivity.java").write_text(
                SAMPLE_WEB_ACTIVITY, encoding="utf-8"
            )
            (src / "androidx" / "core" / "app" / "ActivityCompat.java").write_text(
                SAMPLE_THIRD_PARTY, encoding="utf-8"
            )

            # 1. File walker skips androidx by default and auto-discovers sibling manifest
            idx = index_java_sources(src)
            self.assertEqual(len(idx.java_files), 1)
            self.assertGreaterEqual(idx.skipped_third_party_dirs, 1)
            self.assertEqual(idx.manifest_path, (res / "AndroidManifest.xml").resolve())

            # 2. Manifest parser resolves shorthand `.WebHostActivity` and DeepLinks
            mf = parse_android_manifest(idx.manifest_path)
            self.assertEqual(mf.package_name, "com.demo.app")
            self.assertEqual(len(mf.exported_components), 1)
            comp = mf.class_index["com.demo.app.WebHostActivity"]
            self.assertTrue(comp.exported)
            self.assertEqual(comp.deeplinks[0].to_uri_pattern(), "demoapp://open")

            # 3. Java parser handles braces inside strings & attaches manifest context
            nodes = parse_java_file(idx.java_files[0], src, manifest=mf)
            method_names = {n.method_name for n in nodes}
            self.assertIn("onCreate", method_names)
            self.assertIn("getToken", method_names)
            on_create = next(n for n in nodes if n.method_name == "onCreate")
            self.assertIn("webview_js_bridge", on_create.signals)
            self.assertIn("intent_deeplink_input", on_create.signals)
            self.assertTrue(on_create.manifest_context.get("exported"))

            # 4. Full pipeline & CLI output generation
            rc = main(["--sources", str(src), "--out-dir", str(out), "--top-k", "10"])
            self.assertEqual(rc, 0)
            self.assertTrue((out / "summary.json").is_file())
            self.assertTrue((out / "nodes.json").is_file())
            self.assertTrue((out / "report.md").is_file())

            summary = json.loads((out / "summary.json").read_text(encoding="utf-8"))
            self.assertEqual(summary["stats"]["java_files_scanned"], 1)
            self.assertGreaterEqual(summary["stats"]["total_nodes"], 3)

            nodes_json = json.loads((out / "nodes.json").read_text(encoding="utf-8"))
            self.assertEqual(nodes_json[0]["method_name"], "onCreate")

    def test_include_packages_filter(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "sources"
            (src / "com" / "alpha" / "mod").mkdir(parents=True)
            (src / "com" / "beta" / "mod").mkdir(parents=True)
            (src / "com" / "alpha" / "mod" / "A.java").write_text(
                "package com.alpha.mod;\nclass A {\n    void f() { Runtime.getRuntime().exec(\"x\"); }\n}\n",
                encoding="utf-8",
            )
            (src / "com" / "beta" / "mod" / "B.java").write_text(
                "package com.beta.mod;\nclass B {\n    void f() { Runtime.getRuntime().exec(\"x\"); }\n}\n",
                encoding="utf-8",
            )
            res = run_preprocess(src, include_packages=["com.alpha"])
            self.assertEqual(res["stats"]["java_files_scanned"], 1)
            self.assertEqual(len(res["nodes"]), 1)
            self.assertEqual(res["nodes"][0].package_name, "com.alpha.mod")

    def test_slice_compression_preserves_line_numbers(self) -> None:
        body_lines = ["public void longMethod() {"]
        for i in range(100):
            body_lines.append(f'    Log.d("TAG", "line {i}");')
        body_lines.append("    webView.loadUrl(inputUrl);")
        body_lines.append("}")
        compressed = compress_java_slice("\n".join(body_lines), start_line=10, max_lines=30)
        self.assertIn("111:     webView.loadUrl(inputUrl);", compressed)
        self.assertIn("low-MI lines omitted", compressed)


if __name__ == "__main__":
    unittest.main()
