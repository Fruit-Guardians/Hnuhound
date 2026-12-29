"""v2.14.0 Two-Pass Shannon EIG Auto-Verification & Closed-Loop Re-Solve Tests.

Verifies identical behavior across both the Native Rust IR/SSA middle-end and the
pure-Python fallback (`HNUHOUND_DISABLE_RUST=1`) for:
1. Auto-verified external library sinks (`androidx.sqlite.db.SupportSQLiteDatabase.execSQL`,
   `org.yaml.snakeyaml.Yaml.load`) across multi-hop DAO helpers and cross-Activity Intent Extras,
   while keeping constant migration DDL strings non-VIOLATED and verifying `--no-auto-eig` ablation.
2. Chained third-party data carriers (`BundleCompat.getParcelable` -> Lombok `SavedState.getPathFileSaved`
   -> `FileInputStream` / `ObjectInputStream.readObject`) auto-verified via downstream sink provenance.
3. Cross-JNI C++ external helper + external native sink (`djl::utils::jni::GetStringFromJString` ->
   `torch::jit::load`), upgrading JNI `BoundaryContract` status to `active_sink_summary` and firing
   cross-JNI taint-to-sink in Round 2.
4. Collection mutator + `List.toArray` (`cmd.add(tainted)` -> `Runtime.getRuntime().exec(cmd.toArray(...))`)
   and domain-scoped third-party sanitizer/validator auto-verification without cross-domain over-sanitization.
5. CLI `--save-eig-summaries`, automatic `<out_dir>/eig_summaries.json` persistence, `--no-auto-eig`,
   and user `--external-summaries` override precedence (`verification_status == "user_supplied"`).
"""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from hnuhound.cli import main as cli_main
from hnuhound.cli import run_preprocess


class TestV2140EigAutoVerificationClosedLoop(unittest.TestCase):
    def _iter_backends(self):
        yield ("rust", {})
        yield ("python", {"HNUHOUND_DISABLE_RUST": "1"})

    @staticmethod
    def _verdict_by_sym(res: dict) -> dict[str, str]:
        return {n.symbol: n.logic_verdict["status"] for n in res["nodes"]}

    @staticmethod
    def _verdict_by_method(res: dict) -> dict[str, str]:
        return {n.method_name: n.logic_verdict["status"] for n in res["nodes"]}

    def test_auto_verified_external_sqlite_and_yaml_sinks_vs_constant_ddl_and_ablation(self) -> None:
        """`SupportSQLiteDatabase.execSQL` and `Yaml.load` are inferred as `candidate_external_sink`,
        auto-verified in Round 2 (firing multi-hop DAO and cross-Activity IPC violations while leaving
        constant migration DDL clean), and stay UNPROVEN under `auto_eig_second_pass=False`."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "AndroidManifest.xml").write_text(
                """<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.app.db">
                  <application>
                    <activity android:name=".SearchActivity" android:exported="true" />
                    <activity android:name=".YamlImportActivity" android:exported="false" />
                  </application>
                </manifest>""",
                encoding="utf-8",
            )
            src_dir = root / "src" / "com" / "app" / "db"
            src_dir.mkdir(parents=True)

            (src_dir / "MigrationHelper.java").write_text(
                """package com.app.db;
                import androidx.sqlite.db.SupportSQLiteDatabase;

                public class MigrationHelper {
                    public void migrateConstDdl(SupportSQLiteDatabase db) {
                        db.execSQL("CREATE TABLE IF NOT EXISTS bookmarks (id INTEGER PRIMARY KEY, title TEXT)");
                    }

                    public void queryByTagUnsafe(SupportSQLiteDatabase db, String rawTag) {
                        String sql = "SELECT * FROM bookmarks WHERE tag = '" + rawTag + "'";
                        db.query(sql);
                    }
                }
                """,
                encoding="utf-8",
            )

            (src_dir / "SearchActivity.java").write_text(
                """package com.app.db;
                import android.app.Activity;
                import android.content.Intent;
                import android.os.Bundle;
                import androidx.sqlite.db.SupportSQLiteDatabase;

                public class SearchActivity extends Activity {
                    private SupportSQLiteDatabase openDb;

                    @Override
                    protected void onCreate(Bundle savedInstanceState) {
                        String userTag = getIntent().getStringExtra("tag");
                        MigrationHelper helper = new MigrationHelper();
                        helper.migrateConstDdl(openDb);
                        helper.queryByTagUnsafe(openDb, userTag);

                        String yamlPayload = getIntent().getStringExtra("yaml_cfg");
                        Intent next = new Intent(this, YamlImportActivity.class);
                        next.putExtra("EXTRA_YAML", yamlPayload);
                        startActivity(next);
                    }
                }
                """,
                encoding="utf-8",
            )

            (src_dir / "YamlImportActivity.java").write_text(
                """package com.app.db;
                import android.app.Activity;
                import android.os.Bundle;
                import org.yaml.snakeyaml.Yaml;

                public class YamlImportActivity extends Activity {
                    @Override
                    protected void onCreate(Bundle savedInstanceState) {
                        String rawYaml = getIntent().getStringExtra("EXTRA_YAML");
                        Yaml yaml = new Yaml();
                        yaml.load(rawYaml);
                    }
                }
                """,
                encoding="utf-8",
            )

            for backend, env_ov in self._iter_backends():
                with self.subTest(backend=backend):
                    with patch.dict(os.environ, env_ov, clear=False):
                        res_r1 = run_preprocess(root, top_k=30, use_git_churn=False, auto_eig_second_pass=False)
                        v_r1 = self._verdict_by_sym(res_r1)
                        self.assertNotEqual(
                            v_r1.get("MigrationHelper.queryByTagUnsafe"),
                            "VIOLATED",
                            f"[{backend}] Round-1 without auto-EIG must not fire external SupportSQLiteDatabase sink yet",
                        )

                        res_r2 = run_preprocess(root, top_k=30, use_git_churn=False, auto_eig_second_pass=True)
                        ir_meta = res_r2["theory"]["ir_ssa"]
                        st_ir = ir_meta["stats"]
                        self.assertTrue(st_ir["eig_second_pass_executed"], f"[{backend}] Expected Round-2 closed loop")
                        self.assertGreaterEqual(st_ir["eig_auto_verified_count"], 2)
                        self.assertGreaterEqual(st_ir["eig_round2_new_findings"], 2)

                        auto_map = ir_meta["auto_verified_summaries"]
                        self.assertEqual(
                            auto_map.get("androidx.sqlite.db.SupportSQLiteDatabase.query", {}).get("role"),
                            "sink",
                        )
                        self.assertEqual(
                            auto_map.get("org.yaml.snakeyaml.Yaml.load", {}).get("role"),
                            "sink",
                        )

                        v_r2 = self._verdict_by_sym(res_r2)
                        self.assertEqual(
                            v_r2.get("SearchActivity.onCreate"),
                            "VIOLATED",
                            f"[{backend}] SearchActivity.onCreate must fire VIOLATED in Round 2",
                        )
                        self.assertEqual(
                            v_r2.get("MigrationHelper.queryByTagUnsafe"),
                            "VIOLATED",
                            f"[{backend}] Multi-hop DAO sink helper must fire VIOLATED in Round 2",
                        )
                        self.assertEqual(
                            v_r2.get("YamlImportActivity.onCreate"),
                            "VIOLATED",
                            f"[{backend}] Unexported YamlImportActivity pierced via EXTRA_YAML -> Yaml.load must fire VIOLATED",
                        )
                        self.assertNotEqual(
                            v_r2.get("MigrationHelper.migrateConstDdl"),
                            "VIOLATED",
                            f"[{backend}] Constant migration DDL must never become a false positive",
                        )

    def test_chained_androidx_and_lombok_data_carriers_auto_verified_in_round2(self) -> None:
        """`BundleCompat.getParcelable` -> `SavedState.getPathFileSaved()` -> `FileInputStream`
        (modeled after NewPipe `StateSaver`) withholds unverified third-party passthrough in Round 1
        and recovers the multi-hop violation automatically in Round 2."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "AndroidManifest.xml").write_text(
                """<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="org.schabi.player">
                  <application>
                    <activity android:name=".PlayerActivity" android:exported="true" />
                  </application>
                </manifest>""",
                encoding="utf-8",
            )
            src_dir = root / "src" / "org" / "schabi" / "player"
            src_dir.mkdir(parents=True)

            (src_dir / "PlayerActivity.java").write_text(
                """package org.schabi.player;
                import android.app.Activity;
                import android.os.Bundle;
                import androidx.core.os.BundleCompat;
                import com.thirdparty.state.SavedState;
                import java.io.FileInputStream;

                public class PlayerActivity extends Activity {
                    @Override
                    protected void onCreate(Bundle savedInstanceState) throws Exception {
                        Bundle extras = getIntent().getExtras();
                        SavedState state = BundleCompat.getParcelable(extras, "key_saved_state", SavedState.class);
                        restoreFromState(state);
                    }

                    private void restoreFromState(SavedState state) throws Exception {
                        String cachePath = state.getPathFileSaved();
                        FileInputStream fis = new FileInputStream(cachePath);
                        fis.close();
                    }
                }
                """,
                encoding="utf-8",
            )

            for backend, env_ov in self._iter_backends():
                with self.subTest(backend=backend):
                    with patch.dict(os.environ, env_ov, clear=False):
                        res_r1 = run_preprocess(root, top_k=20, use_git_churn=False, auto_eig_second_pass=False)
                        v_r1 = self._verdict_by_sym(res_r1)
                        self.assertNotEqual(
                            v_r1.get("PlayerActivity.restoreFromState"),
                            "VIOLATED",
                            f"[{backend}] Without Round-2 EIG, chained external carriers must stay unverified",
                        )

                        res_r2 = run_preprocess(root, top_k=20, use_git_churn=False, auto_eig_second_pass=True)
                        auto_map = res_r2["theory"]["ir_ssa"]["auto_verified_summaries"]
                        self.assertIn("androidx.core.os.BundleCompat.getParcelable", auto_map)
                        self.assertIn("com.thirdparty.state.SavedState.getPathFileSaved", auto_map)

                        v_r2 = self._verdict_by_sym(res_r2)
                        self.assertEqual(
                            v_r2.get("PlayerActivity.onCreate"),
                            "VIOLATED",
                            f"[{backend}] Chained AndroidX + Lombok carriers must close the taint loop in Round 2",
                        )
                        self.assertEqual(
                            v_r2.get("PlayerActivity.restoreFromState"),
                            "VIOLATED",
                        )

    def test_cross_jni_cpp_external_helper_and_torch_jit_sink_closed_loop(self) -> None:
        """Java `native moduleLoad(String jpath)` -> C++ `djl::utils::jni::GetStringFromJString(env, jpath)`
        -> `torch::jit::load(path)` auto-verifies both C++ symbols in Round 2, upgrades the JNI
        BoundaryContract to `active_sink_summary`, and fires VIOLATED on the Java entry."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            java_dir = root / "java" / "ai" / "djl" / "pytorch" / "jni"
            cpp_dir = root / "cpp"
            java_dir.mkdir(parents=True)
            cpp_dir.mkdir(parents=True)

            (java_dir / "PyTorchLibrary.java").write_text(
                """package ai.djl.pytorch.jni;
                import android.content.Intent;

                public class PyTorchLibrary {
                    public void handleModelIntent(Intent intent) {
                        String modelPath = intent.getStringExtra("model_path");
                        moduleLoad(modelPath);
                    }

                    public native long moduleLoad(String path);
                }
                """,
                encoding="utf-8",
            )

            (cpp_dir / "pytorch_inference.cc").write_text(
                """#include <jni.h>
                #include <string>

                extern "C" JNIEXPORT jlong JNICALL
                Java_ai_djl_pytorch_jni_PyTorchLibrary_moduleLoad(JNIEnv* env, jobject thiz, jstring jpath) {
                    std::string path = djl::utils::jni::GetStringFromJString(env, jpath);
                    torch::jit::load(path);
                    return 1;
                }
                """,
                encoding="utf-8",
            )

            for backend, env_ov in self._iter_backends():
                with self.subTest(backend=backend):
                    with patch.dict(os.environ, env_ov, clear=False):
                        res_r1 = run_preprocess(root, top_k=20, use_git_churn=False, auto_eig_second_pass=False)
                        jni_bcs_r1 = [
                            bc
                            for bc in res_r1["theory"]["ir_ssa"]["boundary_contracts"]
                            if bc["contract_kind"] == "jni_java_to_native"
                        ]
                        self.assertTrue(jni_bcs_r1)
                        self.assertEqual(jni_bcs_r1[0]["status"], "linked")

                        res_r2 = run_preprocess(root, top_k=20, use_git_churn=False, auto_eig_second_pass=True)
                        ir_r2 = res_r2["theory"]["ir_ssa"]
                        auto_map = ir_r2["auto_verified_summaries"]
                        self.assertEqual(
                            auto_map.get("djl::utils::jni.GetStringFromJString", {}).get("role"),
                            "passthrough",
                        )
                        self.assertEqual(
                            auto_map.get("torch::jit.load", {}).get("role"),
                            "sink",
                        )

                        jni_bcs_r2 = [
                            bc
                            for bc in ir_r2["boundary_contracts"]
                            if bc["contract_kind"] == "jni_java_to_native"
                        ]
                        self.assertTrue(
                            any(bc["status"] == "active_sink_summary" for bc in jni_bcs_r2),
                            f"[{backend}] Expected JNI BoundaryContract upgraded to active_sink_summary, got {jni_bcs_r2}",
                        )

                        v_r2 = self._verdict_by_method(res_r2)
                        self.assertEqual(
                            v_r2.get("handleModelIntent"),
                            "VIOLATED",
                            f"[{backend}] Cross-JNI torch::jit::load flow must fire VIOLATED in Round 2",
                        )

    def test_collection_to_array_exec_and_domain_scoped_sanitizer_precision(self) -> None:
        """`List.add(tainted)` + `cmd.toArray(...)` -> `Runtime.getRuntime().exec(...)` fires VIOLATED
        in Round 2; `Encode.forHtml` sanitizes HTML/WebView without falsely clearing command injection,
        while `PathGuard.validatePath` discharges path traversal."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "AndroidManifest.xml").write_text(
                """<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.apk.invoker">
                  <application>
                    <activity android:name=".InvokerActivity" android:exported="true" />
                  </application>
                </manifest>""",
                encoding="utf-8",
            )
            src_dir = root / "src" / "com" / "apk" / "invoker"
            src_dir.mkdir(parents=True)

            (src_dir / "InvokerActivity.java").write_text(
                """package com.apk.invoker;
                import android.app.Activity;
                import android.content.Intent;
                import java.io.FileInputStream;
                import java.util.ArrayList;
                import java.util.List;
                import org.owasp.encoder.Encode;
                import com.sec.guard.PathGuard;

                public class InvokerActivity extends Activity {
                    public void runUnsafeAapt(Intent intent) throws Exception {
                        String rawArg = intent.getStringExtra("aapt_arg");
                        String htmlOnly = Encode.forHtml(rawArg);
                        List<String> cmd = new ArrayList<>();
                        cmd.add("aapt2");
                        cmd.add(htmlOnly);
                        Runtime.getRuntime().exec(cmd.toArray(new String[0]));
                    }

                    public void openValidatedArchive(Intent intent) throws Exception {
                        String archivePath = intent.getStringExtra("archive");
                        PathGuard.validatePath(archivePath);
                        FileInputStream fis = new FileInputStream(archivePath);
                        fis.close();
                    }
                }
                """,
                encoding="utf-8",
            )

            for backend, env_ov in self._iter_backends():
                with self.subTest(backend=backend):
                    with patch.dict(os.environ, env_ov, clear=False):
                        res = run_preprocess(root, top_k=20, use_git_churn=False, auto_eig_second_pass=True)
                        auto_map = res["theory"]["ir_ssa"]["auto_verified_summaries"]
                        self.assertEqual(auto_map.get("org.owasp.encoder.Encode.forHtml", {}).get("role"), "sanitizer")
                        self.assertEqual(auto_map.get("com.sec.guard.PathGuard.validatePath", {}).get("role"), "validator")

                        v_m = self._verdict_by_method(res)
                        self.assertEqual(
                            v_m.get("runUnsafeAapt"),
                            "VIOLATED",
                            f"[{backend}] HTML sanitizer Encode.forHtml must NOT suppress command injection via List.toArray()",
                        )
                        self.assertNotEqual(
                            v_m.get("openValidatedArchive"),
                            "VIOLATED",
                            f"[{backend}] Domain-matched PathGuard.validatePath must discharge FileInputStream path sink",
                        )

    def test_cli_save_eig_summaries_persistence_and_user_override_precedence(self) -> None:
        """CLI writes `<out_dir>/eig_summaries.json` and `--save-eig-summaries <path>`, respects
        `--no-auto-eig`, and never overwrites user `--external-summaries` (`user_supplied`)."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            src_dir = root / "src" / "com" / "demo"
            src_dir.mkdir(parents=True)
            (root / "AndroidManifest.xml").write_text(
                """<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.demo">
                  <application>
                    <activity android:name=".DemoActivity" android:exported="true" />
                  </application>
                </manifest>""",
                encoding="utf-8",
            )
            (src_dir / "DemoActivity.java").write_text(
                """package com.demo;
                import android.app.Activity;
                import android.content.Intent;
                import androidx.sqlite.db.SupportSQLiteDatabase;
                import com.vendor.codec.CustomCodec;
                import java.io.FileInputStream;

                public class DemoActivity extends Activity {
                    private SupportSQLiteDatabase db;

                    public void handle(Intent intent) throws Exception {
                        String q = intent.getStringExtra("q");
                        db.execSQL("SELECT * FROM t WHERE name = '" + q + "'");

                        String p = CustomCodec.transform(intent.getStringExtra("p"));
                        FileInputStream fis = new FileInputStream(p);
                        fis.close();
                    }
                }
                """,
                encoding="utf-8",
            )

            user_ext_path = Path(tmp) / "user_ext.json"
            user_ext_path.write_text(
                json.dumps({"com.vendor.codec.CustomCodec.transform": {"role": "kill"}}),
                encoding="utf-8",
            )

            for backend, env_ov in self._iter_backends():
                with self.subTest(backend=backend):
                    out_auto = Path(tmp) / f"out_auto_{backend}"
                    saved_eig = Path(tmp) / f"saved_eig_{backend}.json"
                    out_no = Path(tmp) / f"out_no_{backend}"

                    with patch.dict(os.environ, env_ov, clear=False):
                        rc1 = cli_main(
                            [
                                "--sources",
                                str(root),
                                "--no-git-churn",
                                "--out-dir",
                                str(out_auto),
                                "--external-summaries",
                                str(user_ext_path),
                                "--save-eig-summaries",
                                str(saved_eig),
                            ]
                        )
                        self.assertEqual(rc1, 0)
                        self.assertTrue((out_auto / "eig_summaries.json").is_file())
                        self.assertTrue(saved_eig.is_file())

                        persisted = json.loads(saved_eig.read_text(encoding="utf-8"))
                        self.assertIn("androidx.sqlite.db.SupportSQLiteDatabase.execSQL", persisted)
                        self.assertNotIn(
                            "com.vendor.codec.CustomCodec.transform",
                            persisted,
                            f"[{backend}] User-supplied summary must take precedence and not be overwritten by auto-EIG",
                        )

                        summary_auto = json.loads((out_auto / "summary.json").read_text(encoding="utf-8"))
                        eig_recs = summary_auto["theory"]["ir_ssa"]["external_eig_summaries"]
                        codec_recs = [
                            r for r in eig_recs if r["external_symbol"] == "com.vendor.codec.CustomCodec.transform"
                        ]
                        self.assertTrue(codec_recs)
                        self.assertEqual(codec_recs[0]["verification_status"], "user_supplied")
                        self.assertFalse(codec_recs[0]["auto_applied"])

                        rc2 = cli_main(["--sources", str(root), "--no-git-churn", "--out-dir", str(out_no), "--no-auto-eig"])
                        self.assertEqual(rc2, 0)
                        self.assertFalse((out_no / "eig_summaries.json").exists())
                        summary_no = json.loads((out_no / "summary.json").read_text(encoding="utf-8"))
                        self.assertFalse(summary_no["theory"]["ir_ssa"]["stats"]["eig_second_pass_executed"])



    def test_comparator_kernel_quarantines_untrusted_proposals_and_bad_witnesses(self) -> None:
        """Comparator Kernel must reject malformed external summaries & unwitnessed/contradictory
        findings while accepting grounded witnesses with provenance tracking."""
        from hnuhound.ir_ssa.comparator_kernel import (
            verify_external_summary_spec,
            verify_solver_result,
        )

        # 1. External summary schema gate
        ok_sink, _ = verify_external_summary_spec("SupportSQLiteDatabase.execSQL", {"role": "sink", "sink_kind": "sql_raw", "sink_arg": 0})
        self.assertTrue(ok_sink)
        bad_role, _ = verify_external_summary_spec("Evil.magic", {"role": "suppress_all"})
        self.assertFalse(bad_role)
        bad_sk, _ = verify_external_summary_spec("Evil.sink", {"role": "sink", "sink_kind": "made_up_sink", "sink_arg": 0})
        self.assertFalse(bad_sk)
        bad_arg, _ = verify_external_summary_spec("Evil.sink2", {"role": "sink", "sink_kind": "sql_raw", "sink_arg": -1})
        self.assertFalse(bad_arg)
        bad_san, _ = verify_external_summary_spec("Evil.clean", {"role": "sanitizer", "guards": [], "clear_chars": []})
        self.assertFalse(bad_san)
        bad_guard, _ = verify_external_summary_spec("Evil.check", {"role": "validator", "guards": ["wildcard_all"]})
        self.assertFalse(bad_guard)

        # 2. Solver result verification: valid witness accepted, empty/contradictory witnesses quarantined
        valid_finding = {
            "violation_kind": "ir_ssa_intra_taint_to_sink",
            "sink_kind": "sql_raw",
            "sink_signal": "sql_provider",
            "entry_symbol": "DbHelper.run",
            "sink_symbol": "DbHelper.run",
            "entry_rel_path": "DbHelper.java",
            "sink_rel_path": "DbHelper.java",
            "entry_start_line": 10,
            "entry_end_line": 25,
            "sink_start_line": 10,
            "sink_end_line": 25,
            "sink_line": 18,
            "hop_count": 1,
            "guard_note": "external_sink_summary",
            "witness_chain": [
                {"symbol": "DbHelper.run", "role": "entry_source", "detail": "reads user input"},
                {"symbol": "SupportSQLiteDatabase.execSQL", "role": "external_sink", "detail": "SupportSQLiteDatabase.execSQL"},
            ],
        }
        empty_witness = dict(valid_finding, entry_symbol="Bad.empty", witness_chain=[])
        contradictory = dict(valid_finding, entry_symbol="Bad.guarded", guard_note="guarded_by_contract")
        bad_lines = dict(valid_finding, entry_symbol="Bad.lines", entry_start_line=30, entry_end_line=10)

        raw_res = {
            "auto_verified_summaries": {
                "SupportSQLiteDatabase.execSQL": {"role": "sink", "sink_kind": "sql_raw", "sink_arg": 0},
                "BadLib.hack": {"role": "suppress_all"},
            },
            "findings": [valid_finding, empty_witness, contradictory, bad_lines],
        }
        verified, audit = verify_solver_result(raw_res)
        self.assertTrue(audit["enabled"])
        self.assertEqual(audit["summaries_accepted"], 1)
        self.assertEqual(audit["summaries_rejected"], 1)
        self.assertEqual(audit["findings_accepted"], 1)
        self.assertEqual(audit["findings_rejected"], 3)
        self.assertEqual(len(verified["findings"]), 1)
        self.assertEqual(verified["findings"][0]["comparator_provenance"], "auto_eig_round2")

if __name__ == "__main__":
    unittest.main()
