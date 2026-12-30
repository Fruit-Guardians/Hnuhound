"""v2.9.0 Empirical IR/SSA Exception-Dominated Guard Summaries, ProcessBuilder/SQL Wrappers & Reachability Tests.

Verifies in BOTH native Rust (`rust_core`) and pure-Python (`HNUHOUND_DISABLE_RUST=1`) modes:
1. Name-independent `void` exception-throwing validator summary inference (including R8-obfuscated `b.a(s, p)`
   and 2-hop `c.a -> b.a`), Check-After-Use rejection, and fail-open early-`return;` rejection.
2. R8-obfuscated sanitizer-return (`File f = b.c(dir, name)`) and multi-arg boolean-predicate (`if (!b.d(dir, name)) return;`)
   guard summary inference.
3. Multi-arg non-shell `ProcessBuilder(FIXED_BIN, "install", path)` exclusion vs `ProcessBuilder("sh", "-c", cmd)` detection.
4. Parameterized `=?` SQL `selectionArgs` DAO (`Log.e(TAG, "err " + path)`) exclusion vs true SQL `selection` concatenation.
5. Android Manifest call-graph entry-reachability disambiguation for unreachable internal file-IO wrappers (`FileStream`)
   vs reachable Android component file writers and standalone Java library sinks.
"""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from hnuhound import __version__
from hnuhound.cli import run_preprocess
from hnuhound.rust_bridge import get_rust_backend_info


class TestV290EmpiricalGuardSummariesAndReachability(unittest.TestCase):
    def test_version_is_2_9_0(self) -> None:
        self.assertIn(__version__, ("2.9.0", "2.10.0", "2.12.0", "2.13.0", "2.14.0", "2.15.0", "2.16.0", "2.17.0", "3.0.0-alpha.4"))
        info = get_rust_backend_info()
        if info and info.get("available"):
            self.assertIn(info.get("version"), ("2.9.0", "2.10.0", "2.12.0", "2.13.0", "2.14.0", "2.15.0", "2.16.0", "2.17.0", "3.0.0-alpha.4"))

    def _run_both_modes(self, root: Path):
        res_native = run_preprocess(root, use_git_churn=False)
        with mock.patch.dict(os.environ, {"HNUHOUND_DISABLE_RUST": "1"}):
            res_py = run_preprocess(root, use_git_churn=False)
        return res_native, res_py

    def test_r8_obfuscated_throwing_void_validator_vs_fail_open_and_check_after_use(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pkg = root / "src" / "main" / "java" / "com" / "acme" / "arch"
            pkg.mkdir(parents=True)

            # R8-obfuscated validator class `b` + 2-hop wrapper `c` (zero semantic words in identifiers!)
            (pkg / "b.java").write_text(
                """package com.acme.arch;
import java.io.IOException;
import java.nio.file.Path;

public final class b {
    // Sound fail-closed throwing validator (`DJL CVE-2025-0851` idiom, obfuscated as `b.a`)
    public static void a(String s, Path p) throws IOException {
        if (s.contains("..")) {
            throw new IOException("bad: " + s);
        }
        Path x = p.resolve(s).toAbsolutePath().normalize();
        if (!x.startsWith(p.normalize())) {
            throw new IOException("escape: " + s);
        }
    }

    // Unsound validator with a fail-open early `return;` branch (must NOT produce guard summary!)
    public static void badOpen(String s, Path p, boolean skip) throws IOException {
        if (skip) {
            return;
        }
        Path x = p.resolve(s).toAbsolutePath().normalize();
        if (!x.startsWith(p.normalize())) {
            throw new IOException("escape");
        }
    }
}
""",
                encoding="utf-8",
            )
            (pkg / "c.java").write_text(
                """package com.acme.arch;
import java.io.IOException;
import java.nio.file.Path;

public final class c {
    // 2-hop void validator delegation `c.k -> b.a`
    public static void k(String s, Path p) throws IOException {
        b.a(s, p);
    }
}
""",
                encoding="utf-8",
            )
            (pkg / "ArchiveWorker.java").write_text(
                """package com.acme.arch;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

public class ArchiveWorker {
    public static void unzipGuarded1Hop(InputStream is, Path dest) throws IOException {
        try (ZipInputStream zis = new ZipInputStream(is)) {
            ZipEntry entry;
            while ((entry = zis.getNextEntry()) != null) {
                String entryName = entry.getName();
                b.a(entry.getName(), dest);
                Path out = dest.resolve(entryName).toAbsolutePath();
                Files.copy(zis, out);
            }
        }
    }

    public static void unzipGuarded2Hop(InputStream is, Path dest) throws IOException {
        try (ZipInputStream zis = new ZipInputStream(is)) {
            ZipEntry entry;
            while ((entry = zis.getNextEntry()) != null) {
                String entryName = entry.getName();
                c.k(entryName, dest);
                Path out = dest.resolve(entryName).toAbsolutePath();
                Files.copy(zis, out);
            }
        }
    }

    public static void unzipFailOpenValidator(InputStream is, Path dest) throws IOException {
        try (ZipInputStream zis = new ZipInputStream(is)) {
            ZipEntry entry;
            while ((entry = zis.getNextEntry()) != null) {
                String entryName = entry.getName();
                b.badOpen(entryName, dest, true);
                Path out = dest.resolve(entryName).toAbsolutePath();
                Files.copy(zis, out);
            }
        }
    }

    public static void unzipUnguarded(InputStream is, Path dest) throws IOException {
        try (ZipInputStream zis = new ZipInputStream(is)) {
            ZipEntry entry;
            while ((entry = zis.getNextEntry()) != null) {
                String entryName = entry.getName();
                Path out = dest.resolve(entryName).toAbsolutePath();
                Files.copy(zis, out);
            }
        }
    }
}
""",
                encoding="utf-8",
            )

            for label, res in zip(("rust", "python"), self._run_both_modes(root)):
                by_sym = {n.symbol: n for n in res["nodes"]}
                self.assertEqual(
                    by_sym["ArchiveWorker.unzipUnguarded"].logic_verdict["status"],
                    "VIOLATED",
                    msg=label,
                )
                self.assertEqual(
                    by_sym["ArchiveWorker.unzipFailOpenValidator"].logic_verdict["status"],
                    "VIOLATED",
                    msg=label,
                )
                if "ArchiveWorker.unzipGuarded1Hop" in by_sym:
                    g1 = by_sym["ArchiveWorker.unzipGuarded1Hop"]
                    self.assertNotEqual(g1.logic_verdict["status"], "VIOLATED", msg=label)
                    self.assertIn("path", g1.context.get("ir_ssa_verified_guards", []), msg=label)
                    self.assertGreater(
                        by_sym["ArchiveWorker.unzipUnguarded"].priority_score,
                        g1.priority_score + 20.0,
                        msg=label,
                    )
                if "ArchiveWorker.unzipGuarded2Hop" in by_sym:
                    g2 = by_sym["ArchiveWorker.unzipGuarded2Hop"]
                    self.assertNotEqual(g2.logic_verdict["status"], "VIOLATED", msg=label)
                    self.assertIn("path", g2.context.get("ir_ssa_verified_guards", []), msg=label)

    def test_obfuscated_sanitizer_return_and_multiarg_boolean_predicate_guards(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pkg = root / "src" / "main" / "java" / "com" / "acme" / "util"
            pkg.mkdir(parents=True)
            (pkg / "q.java").write_text(
                """package com.acme.util;
import java.io.File;
import java.io.IOException;
import java.nio.file.Path;
import java.nio.file.Paths;

public final class q {
    // Sanitizer-returning helper (`BrutIO.sanitizeFilepath` idiom, obfuscated as `q.m`)
    public static String m(File d, String e) throws IOException {
        String base = d.getCanonicalPath() + File.separator;
        String full = new File(d, e).getCanonicalPath();
        if (!full.startsWith(base)) {
            throw new IOException("traversal");
        }
        return full.substring(base.length());
    }

    // Boolean return true/false predicate (`JadxZipSecurity.isValidEntryName` post-fix idiom, obfuscated as `q.p`)
    public static boolean p(Path rootDir, String entryName) {
        Path part = Paths.get(entryName).normalize();
        if (part.startsWith(rootDir) || part.isAbsolute()) {
            return false;
        }
        Path resolved = rootDir.resolve(part).normalize();
        if (resolved.startsWith(rootDir)) {
            return true;
        }
        return false;
    }
}
""",
                encoding="utf-8",
            )
            (pkg / "FileSaver.java").write_text(
                """package com.acme.util;
import java.io.File;
import java.io.FileOutputStream;
import java.nio.file.Path;

public class FileSaver {
    public void saveViaSanitizer(File dir, String name, byte[] data) throws Exception {
        String rel = q.m(dir, name);
        File out = new File(dir, rel);
        try (FileOutputStream fos = new FileOutputStream(out)) {
            fos.write(data);
        }
    }

    public void saveViaBoolPredicate(Path rootDir, File dir, String name, byte[] data) throws Exception {
        if (!q.p(rootDir, name)) {
            return;
        }
        File out = new File(dir, name);
        try (FileOutputStream fos = new FileOutputStream(out)) {
            fos.write(data);
        }
    }

    public void saveRawUnchecked(File dir, String name, byte[] data) throws Exception {
        File out = new File(dir, name);
        try (FileOutputStream fos = new FileOutputStream(out)) {
            fos.write(data);
        }
    }
}
""",
                encoding="utf-8",
            )

            for label, res in zip(("rust", "python"), self._run_both_modes(root)):
                by_sym = {n.symbol: n for n in res["nodes"]}
                self.assertEqual(by_sym["FileSaver.saveRawUnchecked"].logic_verdict["status"], "VIOLATED", msg=label)
                if "FileSaver.saveViaSanitizer" in by_sym:
                    self.assertNotEqual(by_sym["FileSaver.saveViaSanitizer"].logic_verdict["status"], "VIOLATED", msg=label)
                if "FileSaver.saveViaBoolPredicate" in by_sym:
                    self.assertNotEqual(by_sym["FileSaver.saveViaBoolPredicate"].logic_verdict["status"], "VIOLATED", msg=label)

    def test_multiarg_nonshell_processbuilder_and_parameterized_sql_log_concat_exclusion(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pkg = root / "src" / "main" / "java" / "com" / "acme" / "sys"
            pkg.mkdir(parents=True)
            (pkg / "DesktopInstaller.java").write_text(
                """package com.acme.sys;
import java.nio.file.Path;

public class DesktopInstaller {
    private static final String XDG_ICON_BIN = "/usr/bin/xdg-icon-resource";

    private static boolean installIconFixedBin(int size, Path iconPath) throws Exception {
        ProcessBuilder pb = new ProcessBuilder(XDG_ICON_BIN, "install", "--size", String.valueOf(size), iconPath.toString(), "app");
        return pb.start().waitFor() == 0;
    }

    public static boolean setupIcons(Path tempFolder) throws Exception {
        Path p = tempFolder.resolve(32 + ".png");
        return installIconFixedBin(32, p);
    }

    private static boolean runShellWrapper(String shellCmd) throws Exception {
        ProcessBuilder pb = new ProcessBuilder("sh", "-c", shellCmd);
        return pb.start().waitFor() == 0;
    }

    public static boolean triggerShell(String userArg) throws Exception {
        return runShellWrapper("ls " + userArg);
    }
}
""",
                encoding="utf-8",
            )
            (pkg / "MediaDao.java").write_text(
                """package com.acme.sys;
import android.content.ContentResolver;
import android.content.Context;
import android.database.Cursor;
import android.net.Uri;
import android.util.Log;

public class MediaDao {
    public static Uri getUriParameterized(String path, Context context) {
        ContentResolver resolver = context.getContentResolver();
        Cursor c = resolver.query(
            Uri.parse("content://media/external/file"),
            new String[]{"_id"},
            "_data = ?",
            new String[]{path},
            null
        );
        if (c == null) {
            Log.e("MediaDao", "Error looking up file " + path);
            return null;
        }
        c.close();
        return Uri.parse("content://media/external/file/1");
    }

    public static void openMediaSafe(Context context, String filePath) {
        Uri u = getUriParameterized(filePath + ".mp3", context);
    }

    public static Cursor queryUnsafeConcat(String rawFilter, Context context) {
        return context.getContentResolver().query(
            Uri.parse("content://media/external/file"),
            null,
            "_data = '" + rawFilter + "'",
            null,
            null
        );
    }

    public static Cursor searchMediaUnsafe(Context context, String input) {
        return queryUnsafeConcat(input + "_suffix", context);
    }
}
""",
                encoding="utf-8",
            )

            for label, res in zip(("rust", "python"), self._run_both_modes(root)):
                by_sym = {n.symbol: n for n in res["nodes"]}
                if "DesktopInstaller.setupIcons" in by_sym:
                    self.assertNotEqual(by_sym["DesktopInstaller.setupIcons"].logic_verdict["status"], "VIOLATED", msg=label)
                self.assertIn("DesktopInstaller.triggerShell", by_sym, msg=label)
                self.assertEqual(by_sym["DesktopInstaller.triggerShell"].logic_verdict["status"], "VIOLATED", msg=label)

                if "MediaDao.openMediaSafe" in by_sym:
                    self.assertNotEqual(by_sym["MediaDao.openMediaSafe"].logic_verdict["status"], "VIOLATED", msg=label)
                self.assertIn("MediaDao.searchMediaUnsafe", by_sym, msg=label)
                self.assertEqual(by_sym["MediaDao.searchMediaUnsafe"].logic_verdict["status"], "VIOLATED", msg=label)

    def test_android_unreachable_internal_io_wrapper_disambiguation_vs_reachable_writer(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "app" / "src" / "main").mkdir(parents=True)
            (root / "app" / "src" / "main" / "AndroidManifest.xml").write_text(
                """<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.acme.player">
    <application>
        <activity android:name=".ExportedSyncActivity" android:exported="true" />
    </application>
</manifest>
""",
                encoding="utf-8",
            )
            jroot = root / "app" / "src" / "main" / "java" / "com" / "acme" / "player"
            jroot.mkdir(parents=True)
            (jroot / "ExportedSyncActivity.java").write_text(
                """package com.acme.player;
import android.app.Activity;
import android.os.Bundle;

public class ExportedSyncActivity extends Activity {
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        String target = getIntent().getStringExtra("target_file");
        ReachableFileWriter.writePayload(target, new byte[]{1, 2, 3});
    }
}
""",
                encoding="utf-8",
            )
            (jroot / "ReachableFileWriter.java").write_text(
                """package com.acme.player;
import java.io.FileOutputStream;

public class ReachableFileWriter {
    public static void writePayload(String path, byte[] payload) {
        try (FileOutputStream fos = new FileOutputStream(path)) {
            fos.write(payload);
        } catch (Exception ignored) {
        }
    }
}
""",
                encoding="utf-8",
            )
            (jroot / "DeadInternalFileStream.java").write_text(
                """package com.acme.player;
import java.io.FileNotFoundException;
import java.io.RandomAccessFile;

public class DeadInternalFileStream {
    public RandomAccessFile raf;

    public DeadInternalFileStream(String path) throws FileNotFoundException {
        this.raf = new RandomAccessFile(path, "rw");
    }
}
""",
                encoding="utf-8",
            )

            for label, res in zip(("rust", "python"), self._run_both_modes(root)):
                by_sym = {n.symbol: n for n in res["nodes"]}
                self.assertEqual(
                    by_sym["ReachableFileWriter.writePayload"].logic_verdict["status"],
                    "VIOLATED",
                    msg=label,
                )
                dead_n = by_sym["DeadInternalFileStream.DeadInternalFileStream"]
                self.assertEqual(dead_n.logic_verdict["status"], "UNPROVEN", msg=label)
                self.assertTrue(dead_n.context.get("disproof_unreachable_io_wrapper"), msg=label)
                self.assertGreater(
                    by_sym["ReachableFileWriter.writePayload"].priority_score,
                    dead_n.priority_score + 20.0,
                    msg=label,
                )


if __name__ == "__main__":
    unittest.main()
