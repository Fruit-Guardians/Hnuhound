"""Regression tests for Hnuhound v1.1.0 real-world Android/multi-plugin audit feedback.

Covers:
1. Nested multi-module/plugin third-party package pruning (com/taobao, okio, org/webrtc, com/hw)
   without pruning `src/main/java`.
2. Manifest scoping: sub-module `plugins/` never inherits unrelated parent host Manifest,
   per-module Manifest auto-discovery works, and JADX `sources/` sibling still works.
3. MD5 / SHA streaming hash & hex-formatting loops no longer trigger `unbounded_loop_growth`.
4. Dummy `addJavascriptInterface(new Object(), "WE")` ignored; real bridge kept.
5. Inter-procedural constant-only caller attenuation for SQL string concat (`getCookieSetting("api.mipay.com")`).
6. Component-type scoped `manifest_exported` (Activity `onReceive` not falsely exported) & no shared context dict.
7. Tightened `intent_deeplink_input` (plain `startActivity` UI navigation ignored).
8. Vendored cross-plugin duplicate collapse, strict descending `score` sort with `celf_rank`,
   explicit `chains.json` isolated geometry, IRIS `exists` filter, and multi-root CLI `--sources A B`.
"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from hnuhound.cli import main as cli_main, run_preprocess
from hnuhound.cs_security import analyze_cpg_structural_patterns
from hnuhound.fs_walk import index_sources
from hnuhound.geometry_tensor import mine_repo_private_guards
from hnuhound.models import SurfaceNode


class TestV110FieldFeedback(unittest.TestCase):
    def test_nested_third_party_excludes_and_manifest_scope(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Parent host app manifest that MUST NOT leak into `plugins/`
            (root / "AndroidManifest.xml").write_text(
                """<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.host.app">
                    <application>
                        <activity android:name=".HostMainActivity" android:exported="true" />
                    </application>
                </manifest>""",
                encoding="utf-8",
            )
            plugins = root / "plugins"
            # Nested third-party SDKs inside plugin sources
            for tp_rel in [
                "mishopX/sources/com/taobao/tlog/TLog.java",
                "mishopX/sources/okio/ByteString.java",
                "mishopY/sources/org/webrtc/PeerConn.java",
                "mishopY/sources/com/hw/sdk/HwHelper.java",
            ]:
                p = plugins / tp_rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text("package p; class C { void readObject() {} }", encoding="utf-8")

            # Real plugin code under `src/main/java` (must NOT be pruned!) + its own module Manifest
            mod_mf = plugins / "mishopX" / "resources" / "AndroidManifest.xml"
            mod_mf.parent.mkdir(parents=True, exist_ok=True)
            mod_mf.write_text(
                """<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.myapp.plugin">
                    <application>
                        <activity android:name=".PluginWebActivity" android:exported="true" />
                    </application>
                </manifest>""",
                encoding="utf-8",
            )
            real_java = plugins / "mishopX" / "src" / "main" / "java" / "com" / "myapp" / "plugin" / "PluginWebActivity.java"
            real_java.parent.mkdir(parents=True, exist_ok=True)
            real_java.write_text(
                """package com.myapp.plugin;
public class PluginWebActivity {
    public void onCreate(Bundle b) {
        String u = getIntent().getStringExtra("url");
        webView.loadUrl(u);
    }
}
""",
                encoding="utf-8",
            )

            idx = index_sources(plugins, languages="java")
            self.assertIsNone(idx.manifest_path)
            self.assertEqual(idx.manifest_scope, "multi_module_in_root")
            self.assertEqual(len(idx.module_manifests), 1)
            self.assertGreaterEqual(idx.skipped_third_party_dirs, 4)
            self.assertEqual(len(idx.java_files), 1)
            self.assertEqual(idx.java_files[0].name, "PluginWebActivity.java")

            # Run full preprocess and confirm per-module manifest attached to PluginWebActivity
            res = run_preprocess(plugins, languages="java", use_git_churn=False)
            self.assertEqual(res["stats"]["manifest_scope"], "multi_module_in_root")
            self.assertEqual(res["stats"]["module_manifests_discovered"], 1)
            self.assertEqual(len(res["nodes"]), 1)
            self.assertTrue(res["nodes"][0].context.get("exported"))

            # Classic JADX `sources/` sibling SHOULD still find parent `resources/AndroidManifest.xml`
            jadx = root / "jadx_out"
            (jadx / "sources").mkdir(parents=True)
            (jadx / "resources").mkdir(parents=True)
            (jadx / "resources" / "AndroidManifest.xml").write_text(
                '<manifest package="com.jadx.app"><application/></manifest>', encoding="utf-8"
            )
            jadx_idx = index_sources(jadx / "sources", languages="java")
            self.assertEqual(jadx_idx.manifest_scope, "parent_jadx_sibling")
            self.assertIsNotNone(jadx_idx.manifest_path)

    def test_md5_streaming_and_hex_loops_not_flagged_unbounded(self) -> None:
        md5_hex_code = """
public static String stringToMD5(String plainText) {
    MessageDigest md = MessageDigest.getInstance("MD5");
    byte[] secretBytes = md.digest(plainText.getBytes());
    StringBuilder sb = new StringBuilder();
    for (byte b : secretBytes) {
        sb.append(Integer.toHexString(b & 0xff));
    }
    return sb.toString();
}
"""
        file_md5_code = """
public static String fileMD5(File f) {
    MessageDigest md = MessageDigest.getInstance("MD5");
    FileInputStream fis = new FileInputStream(f);
    byte[] buf = new byte[4096];
    int len;
    while ((len = fis.read(buf)) != -1) {
        md.update(buf, 0, len);
    }
    return toHex(md.digest());
}
"""
        real_zip_code = """
public void unZipBundle(ZipInputStream zis, FileOutputStream fos) {
    byte[] buf = new byte[4096];
    int len;
    while ((len = zis.read(buf)) > 0) {
        fos.write(buf, 0, len);
    }
}
"""
        self.assertFalse(analyze_cpg_structural_patterns(md5_hex_code, method_name="stringToMD5")["unbounded_loop_growth"])
        self.assertFalse(analyze_cpg_structural_patterns(file_md5_code, method_name="fileMD5")["unbounded_loop_growth"])
        self.assertTrue(analyze_cpg_structural_patterns(real_zip_code, method_name="unZipBundle")["unbounded_loop_growth"])

    def test_dummy_js_bridge_constant_sql_caller_manifest_scope_and_intent_precision(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "AndroidManifest.xml").write_text(
                """<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.demo.app">
                    <application>
                        <activity android:name=".MainActivity" android:exported="true" />
                    </application>
                </manifest>""",
                encoding="utf-8",
            )
            pkg = root / "com" / "demo" / "app"
            pkg.mkdir(parents=True)
            (pkg / "MainActivity.java").write_text(
                """package com.demo.app;
public class MainActivity {
    public void onCreate(Bundle b) {
        String u = getIntent().getStringExtra("target");
        webView.loadUrl(u);
    }
    public void openSettingsPage() {
        startActivity(new Intent(this, SettingsActivity.class));
    }
    public void initDummyBridge() {
        webView.addJavascriptInterface(new Object(), "WE");
        webView.setJavaScriptEnabled(true);
    }
    public void initRealBridge() {
        webView.addJavascriptInterface(new MyBridge(), "AppBridge");
    }
    public void onReceive(Context c, Intent i) {
        registerReceiver(r, filter);
    }
}
""",
                encoding="utf-8",
            )
            (pkg / "WebLoginIssueDiagnosis.java").write_text(
                """package com.demo.app;
public class WebLoginIssueDiagnosis {
    public String getCookieSetting(String domain) {
        Cursor c = db.rawQuery("SELECT * FROM cookies WHERE host = '" + domain + "'", null);
        return c.getString(0);
    }
    public void runDiag() {
        getCookieSetting("api.mipay.com");
    }
    public Cursor searchUserDynamic(String userInput) {
        return db.rawQuery("SELECT * FROM users WHERE name = '" + userInput + "'", null);
    }
    public void handleSearch(Intent intent) {
        String q = intent.getStringExtra("q");
        searchUserDynamic(q);
    }
}
""",
                encoding="utf-8",
            )

            res = run_preprocess(root, languages="java", use_git_churn=False)
            by_sym = {n.symbol: n for n in res["nodes"]}

            # 1. Plain `startActivity(new Intent(...))` should not even be tagged
            self.assertNotIn("MainActivity.openSettingsPage", by_sym)

            # 2. Dummy JS bridge ignored, real JS bridge kept
            self.assertNotIn("webview_js_bridge", by_sym["MainActivity.initDummyBridge"].signals)
            self.assertTrue(by_sym["MainActivity.initDummyBridge"].context.get("dummy_js_bridge_ignored"))
            self.assertIn("webview_js_bridge", by_sym["MainActivity.initRealBridge"].signals)

            # 3. Component-type scoped manifest_exported: onCreate exported, mismatched onReceive NOT exported
            self.assertTrue(by_sym["MainActivity.onCreate"].context.get("exported"))
            self.assertFalse(by_sym["MainActivity.onReceive"].context.get("exported"))
            self.assertTrue(by_sym["MainActivity.onReceive"].context.get("component_class_exported"))

            # 4. Constant-only caller attenuated `getCookieSetting("api.mipay.com")`, while dynamic SQL stayed VIOLATED
            cookie_node = by_sym["WebLoginIssueDiagnosis.getCookieSetting"]
            dyn_sql_node = by_sym["WebLoginIssueDiagnosis.searchUserDynamic"]
            self.assertEqual(cookie_node.logic_verdict["status"], "SATISFIED")
            self.assertIn("all_callers_constant_args", cookie_node.context)
            self.assertEqual(dyn_sql_node.logic_verdict["status"], "VIOLATED")
            self.assertGreater(dyn_sql_node.priority_score, cookie_node.priority_score + 20.0)

            # 5. Exported nodes are strictly sorted descending by score
            scores = [n.priority_score for n in res["nodes"]]
            self.assertEqual(scores, sorted(scores, reverse=True))
            # And chains.json never has empty `{}` geometry
            for ch in res["chains"]:
                self.assertIn("has_call_edges", ch["geometry"])

    def test_vendored_dedup_iris_stopword_and_multi_root_cli(self) -> None:
        # IRIS must NOT mine `exists` as a private guard
        dummy_nodes = [
            SurfaceNode(
                node_id=f"d{i}",
                language="java",
                file_path=f"a{i}.java",
                module_name="com.a",
                class_name=f"A{i}",
                method_name="f",
                start_line=1,
                end_line=5,
                line_count=5,
                snippet="void f(File f) { if (!f.exists()) { return false; } }",
            )
            for i in range(5)
        ]
        self.assertNotIn("exists", mine_repo_private_guards(dummy_nodes))

        # Multi-root CLI + vendored duplicate merge across two roots
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            r1 = root / "modA"
            r2 = root / "modB"
            (r1 / "com" / "sharedlib").mkdir(parents=True)
            (r2 / "com" / "sharedlib").mkdir(parents=True)
            dup_src = """package com.sharedlib;
public class CustomCodec {
    public Object decodeObj(InputStream is) throws Exception {
        ObjectInputStream ois = new ObjectInputStream(is);
        return ois.readObject();
    }
}
"""
            (r1 / "com" / "sharedlib" / "CustomCodec.java").write_text(dup_src, encoding="utf-8")
            (r2 / "com" / "sharedlib" / "CustomCodec.java").write_text(dup_src, encoding="utf-8")
            out_dir = root / "out"

            rc = cli_main(
                [
                    "--sources", str(r1), str(r2),
                    "--languages", "java",
                    "--no-git-churn",
                    "--out-dir", str(out_dir),
                ]
            )
            self.assertEqual(rc, 0)
            summary = json.loads((out_dir / "summary.json").read_text(encoding="utf-8"))
            nodes = json.loads((out_dir / "nodes.json").read_text(encoding="utf-8"))
            self.assertEqual(summary["stats"]["input_mode"], "multi_root")
            self.assertEqual(summary["theory"]["vendored_duplicates_collapsed"], 1)
            self.assertEqual(len(nodes), 1)
            self.assertEqual(nodes[0]["context"]["duplicate_count"], 2)

    def test_likelihood_impact_and_risk_scores_in_report_and_sort_modes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "src"
            src.mkdir()
            (src / "mixed.cpp").write_text(
                """
bool ZipDoS::InflateNoCap(FILE *fp, uint8_t *buf) {
    while (true) {
        int r = unzReadCurrentFile(fp, buf, 4096);
        if (r <= 0) break;
        fwrite(buf, 1, r, out);
    }
    return true;
}
bool AuthMgr::VerifyCallingPermissionsForAll(const std::vector<std::string> &perms) {
    for (const auto &p : perms) {
        if (VerifyPermission(p)) {
            return true;
        }
    }
    return false;
}
void ShellExec::RunCmd(const char *arg) {
    system(arg);
}
""",
                encoding="utf-8",
            )
            out_dir = root / "out_risk"
            rc = cli_main(
                [
                    "--sources", str(src),
                    "--languages", "cpp",
                    "--no-git-churn",
                    "--sort-by", "risk",
                    "--out-dir", str(out_dir),
                ]
            )
            self.assertEqual(rc, 0)
            nodes = json.loads((out_dir / "nodes.json").read_text(encoding="utf-8"))
            report_md = (out_dir / "report.md").read_text(encoding="utf-8")
            self.assertIn("| # | CELF# | Lang | Score(P) | Impact | Risk |", report_md)
            by_sym = {n["symbol"]: n for n in nodes}

            # All 3 scores populated and risk sorted descending
            risks = [n["risk_score"] for n in nodes]
            self.assertEqual(risks, sorted(risks, reverse=True))
            # RCE (`system`) and ForAll permission bypass have CRITICAL impact > Zip DoS impact
            self.assertGreater(by_sym["ShellExec::RunCmd"]["impact_score"], by_sym["ZipDoS::InflateNoCap"]["impact_score"])
            self.assertGreater(
                by_sym["AuthMgr::VerifyCallingPermissionsForAll"]["impact_score"],
                by_sym["ZipDoS::InflateNoCap"]["impact_score"],
            )
            self.assertEqual(by_sym["ShellExec::RunCmd"]["context"]["severity_tier"], "CRITICAL")

    def test_v161_unmarshalling_stl_range_for_and_report_cluster_collapse(self) -> None:
        # 1. Pure in-memory range-for + vector::reserve(a + b) should NOT trigger loop growth or int arith alloc
        stl_copy = """
void InfoMgr::GetBundleInfo(const std::vector<Item> &src, std::vector<Item> &out) {
    out.reserve(src.size() + 4);
    for (const auto &item : src) {
        out.emplace_back(item);
    }
}
"""
        cpg = analyze_cpg_structural_patterns(stl_copy, method_name="GetBundleInfo")
        self.assertFalse(cpg["unbounded_loop_growth"])
        self.assertFalse(cpg["int_arith_before_alloc_or_copy"])

        # Real malloc(n * sizeof) + while-inflate still triggers both!
        real_alloc = "void f(size_t n) { char *p = (char *)malloc(n * sizeof(int)); }"
        self.assertTrue(analyze_cpg_structural_patterns(real_alloc)["int_arith_before_alloc_or_copy"])

        # 2. Unmarshalling is only ipc_deserialization (not stream_archive_decode),
        #    and report.md folds repetitive sibling stubs into 1 row with cluster badge
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "src"
            src.mkdir()
            stub_tpl = """
int32_t Stub{i}::OnRemoteRequest(uint32_t code, MessageParcel &data, MessageParcel &reply) {{
    auto *obj = Data::Unmarshalling(data);
    return Handle(obj, reply);
}}
"""
            for i in range(3):
                (src / f"stub_{i}.cpp").write_text(stub_tpl.format(i=i), encoding="utf-8")
            out_dir = root / "out"
            rc = cli_main(["--sources", str(src), "--languages", "cpp", "--no-git-churn", "--out-dir", str(out_dir)])
            self.assertEqual(rc, 0)
            nodes = json.loads((out_dir / "nodes.json").read_text(encoding="utf-8"))
            self.assertEqual(len(nodes), 3)
            for n in nodes:
                self.assertIn("ipc_deserialization", n["signals"])
                self.assertNotIn("stream_archive_decode", n["signals"])
            rep = (out_dir / "report.md").read_text(encoding="utf-8")
            # Top Ranked Nodes section should fold the 3 identical stubs into 1 row with `x3` badge
            top_sec = rep.split("## Top Ranked Nodes", 1)[1]
            self.assertIn("x3)", top_sec)
            self.assertEqual(top_sec.count("::OnRemoteRequest"), 1)


if __name__ == "__main__":
    unittest.main()
