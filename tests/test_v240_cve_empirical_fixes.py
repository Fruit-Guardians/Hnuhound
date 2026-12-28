"""Regression tests for v2.4.0 empirical CVE-driven improvements (Pre-Fix vs Post-Fix pairs)."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from hnuhound.cli import run_preprocess


class TestV240CveEmpiricalFixes(unittest.TestCase):
    def test_c_export_macro_return_type_and_partial_null_guard_deref(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "cjson_demo.c").write_text(
                """
                #define MYLIB_PUBLIC(type) type
                typedef struct Item { int type; char *valuestring; } Item;

                MYLIB_PUBLIC(char*) Item_SetValuestring_Vuln(Item *object, const char *valuestring)
                {
                    if (object == NULL || object->valuestring == NULL) {
                        return NULL;
                    }
                    if (strlen(valuestring) <= strlen(object->valuestring)) {
                        strcpy(object->valuestring, valuestring);
                        return object->valuestring;
                    }
                    return NULL;
                }

                MYLIB_PUBLIC(char*) Item_SetValuestring_Fixed(Item *object, const char *valuestring)
                {
                    if (object == NULL || object->valuestring == NULL || valuestring == NULL) {
                        return NULL;
                    }
                    if (strlen(valuestring) <= strlen(object->valuestring)) {
                        strcpy(object->valuestring, valuestring);
                        return object->valuestring;
                    }
                    return NULL;
                }
                """,
                encoding="utf-8",
            )
            res = run_preprocess(root)
            by_name = {n.method_name: n for n in res["nodes"]}
            self.assertIn("Item_SetValuestring_Vuln", by_name)
            self.assertIn("Item_SetValuestring_Fixed", by_name)
            self.assertEqual(by_name["Item_SetValuestring_Vuln"].logic_verdict["status"], "VIOLATED")
            self.assertIn(
                "partial_null_guard_deref",
                by_name["Item_SetValuestring_Vuln"].logic_verdict["explicit_violations"],
            )
            self.assertNotIn(
                "partial_null_guard_deref",
                by_name["Item_SetValuestring_Fixed"].logic_verdict["explicit_violations"],
            )

    def test_kotlin_constructor_without_new_and_expr_fun(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "FileHelper.kt").write_text(
                """
                package com.example.app
                import java.io.File
                import java.io.FileOutputStream
                import android.content.Intent

                class FileHelper {
                    fun writeFromIntent(intent: Intent, baseDir: File) {
                        val rel = intent.data?.lastPathSegment ?: "default.bin"
                        val out = File(baseDir, rel)
                        FileOutputStream(out).use { it.write(byteArrayOf(1)) }
                    }

                    fun openShell(cmd: String) = ProcessBuilder(cmd).start()
                }
                """,
                encoding="utf-8",
            )
            res = run_preprocess(root)
            by_name = {n.method_name: n for n in res["nodes"]}
            self.assertIn("writeFromIntent", by_name)
            self.assertIn("path_file_zip", by_name["writeFromIntent"].signals)
            self.assertIn("intent_deeplink_input", by_name["writeFromIntent"].signals)
            self.assertIn("openShell", by_name)
            self.assertIn("command_exec", by_name["openShell"].signals)

    def test_android_provider_sql_where_concat_vs_ddl_migration(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "DemoProvider.java").write_text(
                """
                package com.example.provider;
                import android.content.ContentProvider;
                import android.database.sqlite.SQLiteDatabase;
                import android.net.Uri;

                public class DemoProvider extends ContentProvider {
                    private SQLiteDatabase db;

                    private void onUpgrade(SQLiteDatabase db, int o, int n) {
                        String tbl = "files";
                        db.execSQL("ALTER TABLE " + tbl + " ADD COLUMN flag INTEGER");
                    }

                    private int deleteSingle(SQLiteDatabase db, Uri uri, String where, String[] args) {
                        return db.delete(
                            "files",
                            "_id=" + uri.getPathSegments().get(1)
                                + (where != null ? " AND (" + where + ")" : ""),
                            args
                        );
                    }
                }
                """,
                encoding="utf-8",
            )
            res = run_preprocess(root)
            by_name = {n.method_name: n for n in res["nodes"]}
            self.assertIn("deleteSingle", by_name)
            self.assertEqual(by_name["deleteSingle"].logic_verdict["status"], "VIOLATED")
            self.assertIn(
                "content_provider_sql_where_concat",
                by_name["deleteSingle"].logic_verdict["explicit_violations"],
            )
            self.assertNotEqual(by_name["onUpgrade"].logic_verdict["status"], "VIOLATED")

    def test_java_nio_resolve_missing_is_absolute_vs_patched(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "ZipGuard.java").write_text(
                """
                package com.example.zip;
                import java.nio.file.Path;
                import java.nio.file.Paths;

                public class ZipGuard {
                    private static final Path CWD = Paths.get(".").toAbsolutePath().normalize();

                    public boolean isValidVuln(String entryName) {
                        Path entryPath = CWD.resolve(entryName).normalize();
                        if (entryPath.startsWith(CWD)) {
                            return true;
                        }
                        return false;
                    }

                    public boolean isValidFixed(String entryName) {
                        Path part = Paths.get(entryName).normalize();
                        if (part.isAbsolute() || part.startsWith(CWD)) {
                            return false;
                        }
                        Path entryPath = CWD.resolve(part).normalize();
                        return entryPath.startsWith(CWD);
                    }
                }
                """,
                encoding="utf-8",
            )
            res = run_preprocess(root)
            by_name = {n.method_name: n for n in res["nodes"]}
            self.assertEqual(by_name["isValidVuln"].logic_verdict["status"], "VIOLATED")
            self.assertIn(
                "nio_resolve_missing_is_absolute_guard",
                by_name["isValidVuln"].logic_verdict["explicit_violations"],
            )
            self.assertNotIn(
                "nio_resolve_missing_is_absolute_guard",
                by_name["isValidFixed"].logic_verdict["explicit_violations"],
            )

    def test_js_template_cmd_injection_and_1hop_derived_sink_promotion(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "wifi.js").write_text(
                """
                const { execSync } = require('child_process');
                const util = require('./util');

                function nmiConnectionLinux(ssid) {
                    return execSync(`nmcli connection show "${ssid}"`);
                }

                function wpaConnectionLinux(iface) {
                    return execSync(`wpa_cli -i "${iface}" status`);
                }

                function wifiConnectionsVuln(rawIface, rawSsid) {
                    const ifaceSanitized = util.sanitizeShellString(rawIface);
                    const a = wpaConnectionLinux(ifaceSanitized);
                    const b = nmiConnectionLinux(rawSsid);
                    return [a, b];
                }
                """,
                encoding="utf-8",
            )
            res = run_preprocess(root)
            by_name = {n.method_name: n for n in res["nodes"]}
            self.assertIn("wifiConnectionsVuln", by_name)
            self.assertEqual(by_name["wifiConnectionsVuln"].logic_verdict["status"], "VIOLATED")
            self.assertIn(
                "unsanitized_wrapper_sink_flow",
                by_name["wifiConnectionsVuln"].logic_verdict["explicit_violations"],
            )

    def test_ts_fs_deny_glob_matchbase_bypass(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "static.ts").write_text(
                """
                const _matchOptions = { matchBase: true, nocase: true }

                export function isFileServingAllowed(url: string, server: any): boolean {
                    const file = fsPathFromUrl(url)
                    if (server.config.server.fs.deny.some((i: string) => isMatch(file, i, _matchOptions)))
                        return false
                    return true
                }
                """,
                encoding="utf-8",
            )
            res = run_preprocess(root)
            by_name = {n.method_name: n for n in res["nodes"]}
            self.assertIn("isFileServingAllowed", by_name)
            self.assertEqual(by_name["isFileServingAllowed"].logic_verdict["status"], "VIOLATED")
            self.assertIn(
                "glob_deny_matchbase_bypass",
                by_name["isFileServingAllowed"].logic_verdict["explicit_violations"],
            )

    def test_php_mvc_idor_mismatch_and_session_expiry_missing(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "ProjectPermissionController.php").write_text(
                """<?php
                class ProjectPermissionController {
                    public function addUser() {
                        $project = $this->getProject();
                        $values = $this->request->getValues();
                        return $this->projectUserRoleModel->addUser($values['project_id'], $values['user_id'], $values['role']);
                    }
                    public function addUserFixed() {
                        $this->checkCSRFForm();
                        $project = $this->getProject();
                        $values = $this->request->getValues();
                        return $this->projectUserRoleModel->addUser($project['id'], $values['user_id'], $values['role']);
                    }
                }
                """,
                encoding="utf-8",
            )
            (root / "SessionHandler.php").write_text(
                """<?php
                class SessionHandler {
                    public function read($sessionID) {
                        return $this->db->table('sessions')->eq('id', $sessionID)->findOneColumn('data');
                    }
                }
                """,
                encoding="utf-8",
            )
            res = run_preprocess(root)
            by_name = {n.method_name: n for n in res["nodes"]}
            self.assertEqual(by_name["addUser"].logic_verdict["status"], "VIOLATED")
            self.assertIn(
                "mvc_idor_param_source_mismatch",
                by_name["addUser"].logic_verdict["explicit_violations"],
            )
            self.assertNotEqual(by_name["addUserFixed"].logic_verdict["status"], "VIOLATED")
            self.assertEqual(by_name["read"].logic_verdict["status"], "VIOLATED")
            self.assertIn(
                "session_read_missing_expiry_check",
                by_name["read"].logic_verdict["explicit_violations"],
            )


if __name__ == "__main__":
    unittest.main()
