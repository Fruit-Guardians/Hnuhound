"""Unit tests for Hnuhound multi-language (Java/Android + C/C++) preprocessor."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from hnuhound.cli import main, run_preprocess
from hnuhound.cpp_parser import parse_cpp_file
from hnuhound.fs_walk import index_sources
from hnuhound.java_parser import parse_java_file
from hnuhound.manifest_parser import parse_android_manifest
from hnuhound.ranking import compress_code_slice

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
}
"""

SAMPLE_CPP_SERVICE = """#include <cstring>
#include <cstdlib>

namespace demo::native {

int AudioStub::OnRemoteRequest(uint32_t code, MessageParcel &data) {
    uint32_t len = data.ReadUint32();
    char *buf = (char *)malloc(len);
    memcpy(buf, data.ReadRawData(len), len);
    return 0;
}

int AudioStub::SafeHelper(const char *src, size_t n) {
    if (src == nullptr || n == 0) {
        return -1;
    }
    char dst[64];
    memcpy(dst, src, n < sizeof(dst) ? n : sizeof(dst));
    return 0;
}

} // namespace demo::native
"""

SAMPLE_C_JNI = """#include <jni.h>
#include <stdlib.h>

JNIEXPORT jint JNICALL Java_com_demo_app_NativeLib_runCmd(JNIEnv *env, jobject thiz, jstring cmd) {
    const char *raw = (*env)->GetStringUTFChars(env, cmd, 0);
    int rc = system(raw);
    return rc;
}
"""

SAMPLE_THIRD_PARTY = """package androidx.core.app;

public class ActivityCompat {
    public static void noop() {
        Runtime.getRuntime().exec("noop");
    }
}
"""


class TestHnuhoundPreprocessor(unittest.TestCase):
    def test_mixed_java_and_cpp_pipeline_and_cli(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "sources"
            res = root / "resources"
            out = root / "out"

            (src / "com" / "demo" / "app").mkdir(parents=True)
            (src / "androidx" / "core" / "app").mkdir(parents=True)
            (src / "native" / "service").mkdir(parents=True)
            res.mkdir(parents=True)

            (res / "AndroidManifest.xml").write_text(SAMPLE_MANIFEST, encoding="utf-8")
            (src / "com" / "demo" / "app" / "WebHostActivity.java").write_text(
                SAMPLE_WEB_ACTIVITY, encoding="utf-8"
            )
            (src / "androidx" / "core" / "app" / "ActivityCompat.java").write_text(
                SAMPLE_THIRD_PARTY, encoding="utf-8"
            )
            (src / "native" / "service" / "audio_stub.cpp").write_text(
                SAMPLE_CPP_SERVICE, encoding="utf-8"
            )
            (src / "native" / "service" / "jni_bridge.c").write_text(
                SAMPLE_C_JNI, encoding="utf-8"
            )

            # 1. Walker indexes Java + C + C++, skips androidx, discovers manifest
            idx = index_sources(src)
            self.assertEqual(len(idx.java_files), 1)
            self.assertEqual(len(idx.cpp_files), 1)
            self.assertEqual(len(idx.c_files), 1)
            self.assertGreaterEqual(idx.skipped_third_party_dirs, 1)
            self.assertEqual(idx.manifest_path, (res / "AndroidManifest.xml").resolve())

            # 2. Manifest & Java parser
            mf = parse_android_manifest(idx.manifest_path)
            self.assertEqual(mf.package_name, "com.demo.app")
            j_nodes = parse_java_file(idx.java_files[0], src, manifest=mf)
            self.assertIn("onCreate", {n.method_name for n in j_nodes})

            # 3. C++ parser & C/JNI parser
            cpp_nodes = parse_cpp_file(idx.cpp_files[0], src)
            cpp_names = {n.method_name for n in cpp_nodes}
            self.assertIn("OnRemoteRequest", cpp_names)
            self.assertIn("SafeHelper", cpp_names)
            ipc_node = next(n for n in cpp_nodes if n.method_name == "OnRemoteRequest")
            self.assertEqual(ipc_node.language, "cpp")
            self.assertIn("ipc_deserialization", ipc_node.signals)
            self.assertIn("unsafe_mem_copy", ipc_node.signals)
            self.assertIn("alloc_lifecycle", ipc_node.signals)

            c_nodes = parse_cpp_file(idx.c_files[0], src)
            self.assertEqual(len(c_nodes), 1)
            self.assertEqual(c_nodes[0].language, "c")
            self.assertIn("jni_bridge", c_nodes[0].signals)
            self.assertIn("command_process", c_nodes[0].signals)

            # 4. End-to-end CLI
            rc = main(["--sources", str(src), "--out-dir", str(out), "--top-k", "20"])
            self.assertEqual(rc, 0)
            summary = json.loads((out / "summary.json").read_text(encoding="utf-8"))
            self.assertEqual(summary["stats"]["java_files_scanned"], 1)
            self.assertEqual(summary["stats"]["cpp_files_scanned"], 1)
            self.assertEqual(summary["stats"]["c_files_scanned"], 1)
            self.assertIn("java", summary["stats"]["nodes_by_language"])
            self.assertIn("cpp", summary["stats"]["nodes_by_language"])
            self.assertIn("c", summary["stats"]["nodes_by_language"])

            nodes_json = json.loads((out / "nodes.json").read_text(encoding="utf-8"))
            self.assertGreaterEqual(len(nodes_json), 5)

    def test_language_filter_cpp_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "src"
            src.mkdir()
            (src / "App.java").write_text(
                "package com.a;\nclass App {\n    void f() { Runtime.getRuntime().exec(\"x\"); }\n}\n",
                encoding="utf-8",
            )
            (src / "worker.cpp").write_text(
                "void copyBuf(char *a, const char *b) {\n    memcpy(a, b, 16);\n}\n",
                encoding="utf-8",
            )
            res = run_preprocess(src, languages="cpp")
            self.assertEqual(res["stats"]["java_files_scanned"], 0)
            self.assertEqual(res["stats"]["cpp_files_scanned"], 1)
            self.assertEqual(len(res["nodes"]), 1)
            self.assertEqual(res["nodes"][0].language, "cpp")

    def test_cpp_slice_compression_preserves_line_numbers(self) -> None:
        lines = ["int handle(char *dst, const char *src) {"]
        for i in range(95):
            lines.append(f'    HILOG_INFO("step {i}");')
        lines.append("    memcpy(dst, src, 32);")
        lines.append("    return 0;")
        lines.append("}")
        compressed = compress_code_slice("\n".join(lines), start_line=20, language="cpp", max_lines=30)
        self.assertIn("116:     memcpy(dst, src, 32);", compressed)
        self.assertIn("low-MI lines omitted", compressed)


if __name__ == "__main__":
    unittest.main()
