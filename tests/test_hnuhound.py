"""Unit tests for Hnuhound multi-language (Java/Android, C/C++, JS/TS, PHP) preprocessor."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from hnuhound.cli import main, run_preprocess
from hnuhound.cpp_parser import parse_cpp_file
from hnuhound.fs_walk import index_sources
from hnuhound.java_parser import parse_java_file
from hnuhound.js_parser import parse_js_file
from hnuhound.manifest_parser import parse_android_manifest
from hnuhound.php_parser import parse_php_file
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

SAMPLE_JS_EXPRESS = """const express = require("express");
const { execSync } = require("child_process");
const fs = require("fs");
const router = express.Router();

router.post("/preview", async (req, res) => {
    const target = req.body.file;
    const tpl = `{ literal brace in template }`;
    const content = fs.readFileSync(target, "utf8");
    res.send(content + tpl);
});

const runDiag = (cmd) => {
    return execSync(cmd).toString();
};

function renderHtml(el, html) {
    el.innerHTML = html;
}
"""

SAMPLE_PHP_CLASS = """<?php
namespace App\\Controllers;

class ReportController {
    public function loadProfile($rawData) {
        $obj = unserialize($rawData);
        $rows = $this->db->query($obj->sql);
        return $rows;
    }

    public function safeView($name) {
        $clean = htmlspecialchars($name, ENT_QUOTES, 'UTF-8');
        return $clean;
    }
}
"""

SAMPLE_PHP_PROCEDURAL = """<?php
$page = $_GET['page'];
$brace = "{ ignored brace in string }";
include($page . ".php");
echo $_GET['msg'];
"""

SAMPLE_THIRD_PARTY = """package androidx.core.app;

public class ActivityCompat {
    public static void noop() {
        Runtime.getRuntime().exec("noop");
    }
}
"""


class TestHnuhoundPreprocessor(unittest.TestCase):
    def test_all_four_languages_pipeline_and_cli(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "sources"
            res = root / "resources"
            out = root / "out"

            (src / "com" / "demo" / "app").mkdir(parents=True)
            (src / "androidx" / "core" / "app").mkdir(parents=True)
            (src / "native" / "service").mkdir(parents=True)
            (src / "web" / "routes").mkdir(parents=True)
            (src / "node_modules" / "pkg").mkdir(parents=True)
            (src / "php" / "controllers").mkdir(parents=True)
            (src / "vendor" / "lib").mkdir(parents=True)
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
            (src / "web" / "routes" / "preview.js").write_text(
                SAMPLE_JS_EXPRESS, encoding="utf-8"
            )
            (src / "web" / "routes" / "bundle.min.js").write_text(
                "function minFn(el, v) { el.innerHTML = v; }\n", encoding="utf-8"
            )
            (src / "node_modules" / "pkg" / "index.js").write_text(
                "function depFn(el, v) { el.innerHTML = v; }\n", encoding="utf-8"
            )
            (src / "php" / "controllers" / "ReportController.php").write_text(
                SAMPLE_PHP_CLASS, encoding="utf-8"
            )
            (src / "php" / "index.php").write_text(
                SAMPLE_PHP_PROCEDURAL, encoding="utf-8"
            )
            (src / "vendor" / "lib" / "helper.php").write_text(
                "<?php\nfunction depHelper($p) { return file_get_contents($p); }\n",
                encoding="utf-8",
            )

            # 1. Walker indexes all 4 languages and skips androidx, node_modules, vendor, *.min.js
            idx = index_sources(src)
            self.assertEqual(len(idx.java_files), 1)
            self.assertEqual(len(idx.cpp_files), 1)
            self.assertEqual(len(idx.c_files), 1)
            self.assertEqual(len(idx.js_ts_files), 1)
            self.assertEqual(len(idx.php_files), 2)
            self.assertGreaterEqual(idx.skipped_third_party_dirs, 3)
            self.assertEqual(idx.skipped_minified_files, 1)

            # 2. JS parser handles Express routes, arrow functions, template literal braces
            js_nodes = parse_js_file(idx.js_ts_files[0], src)
            js_names = {n.method_name for n in js_nodes}
            self.assertIn("route_POST_/preview", js_names)
            self.assertIn("runDiag", js_names)
            self.assertIn("renderHtml", js_names)
            route_node = next(n for n in js_nodes if n.method_name == "route_POST_/preview")
            self.assertIn("path_fs_io", route_node.signals)
            self.assertIn("http_route_entry", route_node.signals)

            # 3. PHP parser handles OOP class methods AND procedural top-level scripts
            php_by_name = {p.name: p for p in idx.php_files}
            cls_nodes = parse_php_file(php_by_name["ReportController.php"], src)
            self.assertEqual(len(cls_nodes), 1)
            self.assertEqual(cls_nodes[0].method_name, "loadProfile")
            self.assertIn("deserialization", cls_nodes[0].signals)
            self.assertIn("sql_query", cls_nodes[0].signals)

            proc_nodes = parse_php_file(php_by_name["index.php"], src)
            self.assertEqual(len(proc_nodes), 1)
            self.assertEqual(proc_nodes[0].method_name, "<top-level>")
            self.assertIn("file_inclusion", proc_nodes[0].signals)
            self.assertIn("superglobal_input", proc_nodes[0].signals)
            self.assertIn("xss_redirect", proc_nodes[0].signals)

            # 4. End-to-end CLI across all languages
            rc = main(["--sources", str(src), "--out-dir", str(out), "--top-k", "30"])
            self.assertEqual(rc, 0)
            summary = json.loads((out / "summary.json").read_text(encoding="utf-8"))
            langs_found = summary["stats"]["nodes_by_language"]
            for expected_lang in ("java", "cpp", "c", "js", "php"):
                self.assertIn(expected_lang, langs_found)

    def test_language_filter_js_and_php_only(self) -> None:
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
            (src / "app.ts").write_text(
                "export function render(el: HTMLElement, x: string): void {\n    el.innerHTML = x;\n}\n",
                encoding="utf-8",
            )
            (src / "api.php").write_text(
                "<?php\nfunction handle($db) {\n    return $db->query($_POST['q']);\n}\n",
                encoding="utf-8",
            )
            res = run_preprocess(src, languages="js,php")
            self.assertEqual(res["stats"]["java_files_scanned"], 0)
            self.assertEqual(res["stats"]["cpp_files_scanned"], 0)
            self.assertEqual(res["stats"]["js_ts_files_scanned"], 1)
            self.assertEqual(res["stats"]["php_files_scanned"], 1)
            self.assertEqual({n.language for n in res["nodes"]}, {"ts", "php"})

    def test_slice_compression_for_cpp_js_and_php(self) -> None:
        cpp_lines = ["int handle(char *dst, const char *src) {"] + [f'    HILOG_INFO("step {i}");' for i in range(95)] + [
            "    memcpy(dst, src, 32);",
            "    return 0;",
            "}",
        ]
        cpp_comp = compress_code_slice("\n".join(cpp_lines), start_line=20, language="cpp", max_lines=30)
        self.assertIn("116:     memcpy(dst, src, 32);", cpp_comp)
        self.assertIn("low-MI lines omitted", cpp_comp)

        js_lines = ["function handle(req, res) {"] + [f'    console.log("step {i}");' for i in range(95)] + [
            "    return fs.readFileSync(req.query.path);",
            "}",
        ]
        js_comp = compress_code_slice("\n".join(js_lines), start_line=10, language="js", max_lines=30)
        self.assertIn("106:     return fs.readFileSync(req.query.path);", js_comp)
        self.assertIn("low-MI lines omitted", js_comp)

        php_lines = ["function handle() {"] + [f'    error_log("step {i}");' for i in range(95)] + [
            "    return unserialize($_POST['data']);",
            "}",
        ]
        php_comp = compress_code_slice("\n".join(php_lines), start_line=5, language="php", max_lines=30)
        self.assertIn("101:     return unserialize($_POST['data']);", php_comp)
        self.assertIn("low-MI lines omitted", php_comp)


if __name__ == "__main__":
    unittest.main()
