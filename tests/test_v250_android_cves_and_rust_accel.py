"""Regression tests for v2.5.0 Java/Android App CVE detectors & multi-core Rust acceleration kernels."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from hnuhound.cli import run_preprocess
from hnuhound.rust_bridge import (
    get_rust_backend_info,
    rust_batch_metrics,
    rust_compress_slices,
    rust_scan_derived_sinks,
    rust_trace_taint_chains,
)


class TestV250AndroidCvesAndRustAccel(unittest.TestCase):
    def test_java_unfiltered_object_input_stream_vs_whitelist_subclass(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "BackupImporter.java").write_text(
                """
                package org.example.backup;
                import java.io.*;

                public class BackupImporter {
                    public Object loadVuln(InputStream src) throws Exception {
                        try (ObjectInputStream ois = new ObjectInputStream(src)) {
                            return ois.readObject();
                        }
                    }

                    public Object loadSafe(InputStream src) throws Exception {
                        try (ObjectInputStream ois = new ObjectInputStream(src)) {
                            ois.setObjectInputFilter(ObjectInputFilter.Config.createFilter("java.util.*;!*"));
                            return ois.readObject();
                        }
                    }
                }
                """,
                encoding="utf-8",
            )
            res = run_preprocess(root)
            by_name = {n.method_name: n for n in res["nodes"]}
            self.assertEqual(by_name["loadVuln"].logic_verdict["status"], "VIOLATED")
            self.assertIn(
                "java_unfiltered_object_deserialization",
                by_name["loadVuln"].logic_verdict["explicit_violations"],
            )
            self.assertNotIn(
                "java_unfiltered_object_deserialization",
                by_name["loadSafe"].logic_verdict["explicit_violations"],
            )

    def test_archive_dotdot_prefix_only_validator_bypass(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "CompressedHelper.java").write_text(
                """
                package com.example.zip;

                public class CompressedHelper {
                    public static boolean isEntryPathValidVuln(String entryPath) {
                        return !entryPath.startsWith("..\\\\") && !entryPath.startsWith("../") && !entryPath.equals("..");
                    }

                    public static boolean isEntryPathValidFixed(String entryPath) {
                        String normalized = entryPath.replace('\\\\', '/');
                        for (String seg : normalized.split("/")) {
                            if ("..".equals(seg)) return false;
                        }
                        return !normalized.startsWith("../");
                    }
                }
                """,
                encoding="utf-8",
            )
            res = run_preprocess(root)
            by_name = {n.method_name: n for n in res["nodes"]}
            self.assertEqual(by_name["isEntryPathValidVuln"].logic_verdict["status"], "VIOLATED")
            self.assertIn(
                "incomplete_dotdot_prefix_only_guard",
                by_name["isEntryPathValidVuln"].logic_verdict["explicit_violations"],
            )
            self.assertNotIn(
                "incomplete_dotdot_prefix_only_guard",
                by_name["isEntryPathValidFixed"].logic_verdict["explicit_violations"],
            )

    def test_android_hardcoded_data_dir_and_file_scheme_uri_exfiltration(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "UriUploadHelper.java").write_text(
                """
                package com.example.upload;
                import android.content.ContentResolver;
                import android.net.Uri;
                import java.io.File;

                public class UriUploadHelper {
                    public void checkPathVuln(File f) {
                        if (f.getPath().startsWith("/data/data/")) {
                            return;
                        }
                    }

                    public void handleSharedUriVuln(Uri sourceUri) {
                        if (ContentResolver.SCHEME_FILE.equals(sourceUri.getScheme())) {
                            enqueueUpload(sourceUri.getPath());
                        }
                    }

                    private void enqueueUpload(String p) {}
                }
                """,
                encoding="utf-8",
            )
            res = run_preprocess(root)
            by_name = {n.method_name: n for n in res["nodes"]}
            self.assertIn(
                "hardcoded_android_data_dir_bypass",
                by_name["checkPathVuln"].logic_verdict["explicit_violations"],
            )
            self.assertIn(
                "unvalidated_file_scheme_uri_upload",
                by_name["handleSharedUriVuln"].logic_verdict["explicit_violations"],
            )

    def test_android_implicit_mutable_pending_intent_vs_immutable(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "Notifier.java").write_text(
                """
                package com.example.notify;
                import android.app.PendingIntent;
                import android.content.Context;
                import android.content.Intent;

                public class Notifier {
                    public PendingIntent buildVuln(Context ctx) {
                        Intent showDetailsIntent = new Intent();
                        return PendingIntent.getActivity(ctx, 1, showDetailsIntent, 0);
                    }

                    public PendingIntent buildFixed(Context ctx) {
                        Intent showDetailsIntent = new Intent();
                        return PendingIntent.getActivity(ctx, 1, showDetailsIntent, PendingIntent.FLAG_IMMUTABLE);
                    }
                }
                """,
                encoding="utf-8",
            )
            res = run_preprocess(root)
            by_name = {n.method_name: n for n in res["nodes"]}
            self.assertEqual(by_name["buildVuln"].logic_verdict["status"], "VIOLATED")
            self.assertIn(
                "implicit_mutable_pending_intent",
                by_name["buildVuln"].logic_verdict["explicit_violations"],
            )
            self.assertNotIn("buildFixed", by_name)

    def test_provider_display_name_cache_path_traversal(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "ImportUtils.kt").write_text(
                """
                package com.example.imp
                import android.content.Context
                import android.net.Uri
                import java.io.File

                class ImportUtils {
                    fun cacheSharedVuln(context: Context, uri: Uri): File {
                        val filename = getFileNameFromContentProvider(context, uri)
                        val tempFile = File(context.cacheDir, filename)
                        return tempFile
                    }
                    private fun getFileNameFromContentProvider(c: Context, u: Uri): String = "a"
                }
                """,
                encoding="utf-8",
            )
            res = run_preprocess(root)
            by_name = {n.method_name: n for n in res["nodes"]}
            self.assertIn("cacheSharedVuln", by_name)
            self.assertEqual(by_name["cacheSharedVuln"].logic_verdict["status"], "VIOLATED")
            self.assertIn(
                "provider_display_name_path_traversal",
                by_name["cacheSharedVuln"].logic_verdict["explicit_violations"],
            )

    def test_rust_v250_batch_kernels_active_and_accurate(self) -> None:
        info = get_rust_backend_info()
        if info is None:
            self.skipTest("Rust native library not active")
        self.assertIn(info.get("version"), ("2.5.0", "2.6.0", "2.8.0", "2.9.0", "2.10.0", "2.12.0", "2.13.0", "2.14.0", "2.15.0", "2.16.0", "2.17.0", "3.0.0-alpha.4"))

        m_res = rust_batch_metrics(
            [{"node_id": "n1", "method_name": "parsePacket", "code": "void parsePacket(int n) { if (n > 0) { char *p = malloc(n * 4); } }"}]
        )
        self.assertIsNotNone(m_res)
        assert m_res is not None
        self.assertGreaterEqual(m_res["n1"]["cyclomatic_complexity"], 2)
        self.assertTrue(m_res["n1"]["cpg_patterns"]["int_arith_before_alloc_or_copy"])

        code_lines = "\n".join([f"int x{i} = {i};" for i in range(40)] + ["String raw = intent.getStringExtra(\"k\");", "Runtime.getRuntime().exec(raw);"])
        s_res = rust_compress_slices(
            [{"node_id": "s1", "code": code_lines, "start_line": 10, "language": "java", "max_lines": 18}]
        )
        self.assertIsNotNone(s_res)
        assert s_res is not None
        self.assertIn("getStringExtra", s_res["s1"])
        self.assertIn("exec(raw)", s_res["s1"])

        t_res = rust_trace_taint_chains(
            methods=[
                {"symbol": "Entry::onReceive", "class_name": "Entry", "method_name": "onReceive", "params": [["Intent", "it"]]},
                {"symbol": "Worker::runCmd", "class_name": "Worker", "method_name": "runCmd", "params": [["String", "cmd"]]},
            ],
            reverse_callsites={
                "runCmd": [
                    {
                        "caller_symbol": "Entry::onReceive",
                        "resolved_types": ["Worker"],
                        "args": ["u"],
                        "prefix": "String u = it.getStringExtra(\"cmd\");",
                    }
                ]
            },
            class_parents={},
            non_exported_classes=[],
            targets=[{"key": "Worker::runCmd", "target_class": "Worker", "target_method": "runCmd"}],
            graph_token=12345,
            use_cached_graph=False,
        )
        self.assertIsNotNone(t_res)
        assert t_res is not None
        self.assertEqual(t_res["Worker::runCmd"], [["Entry::onReceive", "Worker::runCmd"]])
        # Verify cached graph hit with empty methods/callsites on Round 2!
        t_cached = rust_trace_taint_chains(
            methods=[],
            reverse_callsites={},
            class_parents={},
            non_exported_classes=[],
            targets=[{"key": "Worker::runCmd", "target_class": "Worker", "target_method": "runCmd"}],
            graph_token=12345,
            use_cached_graph=True,
        )
        self.assertEqual(t_cached, t_res)


if __name__ == "__main__":
    unittest.main()
