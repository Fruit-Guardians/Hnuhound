from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import hnuhound
from hnuhound.cli import main as cli_main
from hnuhound.cli import run_preprocess


class TestV2120BoundaryContractsAndEigSummaries(unittest.TestCase):
    """v2.12.0 Unified Cross-Component IPC & Bidirectional JNI BoundaryContracts + EIG External Summaries."""

    def test_version_bumped_to_2_12_0(self) -> None:
        self.assertIn(hnuhound.__version__, ("2.12.0", "2.13.0", "2.14.0", "2.15.0", "2.16.0", "2.17.0", "3.0.0-alpha.4"))

    def _run_both_backends(self, root: Path, **kwargs):
        res_rust = run_preprocess(root, **kwargs)
        with mock.patch.dict(os.environ, {"HNUHOUND_DISABLE_RUST": "1"}):
            res_py = run_preprocess(root, **kwargs)
        return res_rust, res_py

    def test_cross_activity_intent_extra_exact_key_pairing_and_profile_discharge(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            src_dir = root / "app" / "src" / "main"
            java_dir = src_dir / "java" / "com" / "acme" / "ipc"
            java_dir.mkdir(parents=True)

            (src_dir / "AndroidManifest.xml").write_text(
                """<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.acme.ipc">
    <application>
        <activity android:name=".RouterActivity" android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.VIEW" />
                <category android:name="android.intent.category.DEFAULT" />
            </intent-filter>
        </activity>
        <activity android:name=".InternalWorkerActivity" android:exported="false" />
        <activity android:name=".MismatchedWorkerActivity" android:exported="false" />
        <activity android:name=".ProfileSafeActivity" android:exported="false" />
        <activity android:name=".GuardedWorkerActivity" android:exported="false" />
    </application>
</manifest>
""",
                encoding="utf-8",
            )

            (java_dir / "Constants.java").write_text(
                """package com.acme.ipc;

public final class Constants {
    public static final String KEY_CMD = "cmd_payload";
    public static final String KEY_OTHER = "benign_note";
    public static final String KEY_NUMERIC_ID = "numeric_id";
    public static final String KEY_HELP_URL = "help_url";
}
""",
                encoding="utf-8",
            )

            (java_dir / "LaunchHelper.java").write_text(
                """package com.acme.ipc;

import android.app.Activity;
import android.content.Intent;

public class LaunchHelper {
    public static void dispatchCmd(Activity act, String rawCmd) {
        Intent i = new Intent(act, InternalWorkerActivity.class);
        i.putExtra(Constants.KEY_CMD, rawCmd);
        act.startActivity(i);
    }
}
""",
                encoding="utf-8",
            )

            (java_dir / "RouterActivity.java").write_text(
                """package com.acme.ipc;

import android.app.Activity;
import android.content.Intent;

public class RouterActivity extends Activity {
    @Override
    protected void onNewIntent(Intent intent) {
        String rawCmd = intent.getStringExtra("ext_cmd");
        LaunchHelper.dispatchCmd(this, rawCmd);

        Intent wrongKey = new Intent(this, MismatchedWorkerActivity.class);
        wrongKey.putExtra(Constants.KEY_OTHER, rawCmd);
        startActivity(wrongKey);

        int parsedId = Integer.parseInt(intent.getStringExtra("ext_id"));
        String safeUrl = "https://docs.acme.org/articles/" + intent.getStringExtra("slug");
        Intent safeProfile = new Intent(this, ProfileSafeActivity.class);
        safeProfile.putExtra(Constants.KEY_NUMERIC_ID, String.valueOf(parsedId));
        safeProfile.putExtra(Constants.KEY_HELP_URL, safeUrl);
        startActivity(safeProfile);

        Intent guarded = new Intent(this, GuardedWorkerActivity.class);
        guarded.putExtra(Constants.KEY_CMD, rawCmd);
        startActivity(guarded);
    }
}
""",
                encoding="utf-8",
            )

            (java_dir / "InternalWorkerActivity.java").write_text(
                """package com.acme.ipc;

import android.app.Activity;
import android.os.Bundle;
import com.topjohnwu.superuser.Shell;

public class InternalWorkerActivity extends Activity {
    private String pendingCmd;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        this.pendingCmd = getIntent().getStringExtra(Constants.KEY_CMD);
        new Thread(() -> Shell.su(pendingCmd).exec()).start();
    }
}
""",
                encoding="utf-8",
            )

            (java_dir / "MismatchedWorkerActivity.java").write_text(
                """package com.acme.ipc;

import android.app.Activity;
import android.os.Bundle;

public class MismatchedWorkerActivity extends Activity {
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        String secretCmd = getIntent().getStringExtra("internal_only_key");
        try {
            Runtime.getRuntime().exec(secretCmd);
        } catch (Exception ignored) {}
    }
}
""",
                encoding="utf-8",
            )

            (java_dir / "ProfileSafeActivity.java").write_text(
                """package com.acme.ipc;

import android.app.Activity;
import android.database.sqlite.SQLiteDatabase;
import android.os.Bundle;
import android.webkit.WebView;

public class ProfileSafeActivity extends Activity {
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        String idVal = getIntent().getStringExtra(Constants.KEY_NUMERIC_ID);
        SQLiteDatabase db = null;
        if (db != null) {
            db.rawQuery("SELECT * FROM items WHERE id = " + idVal, null);
        }
        String url = getIntent().getStringExtra(Constants.KEY_HELP_URL);
        WebView wv = new WebView(this);
        wv.loadUrl(url);
    }
}
""",
                encoding="utf-8",
            )

            (java_dir / "GuardedWorkerActivity.java").write_text(
                """package com.acme.ipc;

import android.app.Activity;
import android.os.Bundle;
import java.io.File;
import java.io.FileOutputStream;

public class GuardedWorkerActivity extends Activity {
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        String p = getIntent().getStringExtra(Constants.KEY_CMD);
        try {
            File base = getFilesDir().getCanonicalFile();
            File target = new File(base, p).getCanonicalFile();
            if (!target.getPath().startsWith(base.getPath())) {
                return;
            }
            new FileOutputStream(target).close();
        } catch (Exception ignored) {}
    }
}
""",
                encoding="utf-8",
            )

            for label, res in zip(("rust", "python"), self._run_both_backends(root)):
                with self.subTest(backend=label):
                    by_sym = {n.symbol: n for n in res["nodes"]}
                    self.assertEqual(by_sym["RouterActivity.onNewIntent"].logic_verdict["status"], "VIOLATED")
                    self.assertIn(
                        "ir_ssa_cross_component_ipc_taint_to_sink",
                        by_sym["RouterActivity.onNewIntent"].logic_verdict["explicit_violations"],
                    )
                    self.assertEqual(by_sym["InternalWorkerActivity.onCreate"].logic_verdict["status"], "VIOLATED")

                    # Mismatched Extra key, Profile-discharged Extra, and Guarded Extra MUST NOT be VIOLATED!
                    for safe_sym in (
                        "MismatchedWorkerActivity.onCreate",
                        "ProfileSafeActivity.onCreate",
                        "GuardedWorkerActivity.onCreate",
                    ):
                        if safe_sym in by_sym:
                            self.assertNotEqual(
                                by_sym[safe_sym].logic_verdict["status"],
                                "VIOLATED",
                                f"{label}: {safe_sym} should NOT be VIOLATED: {by_sym[safe_sym].logic_verdict}",
                            )

                    bcs = res["theory"]["ir_ssa"]["boundary_contracts"]
                    statuses = {
                        (bc["target_symbol"], tuple(bc["channel_keys"])): bc["status"]
                        for bc in bcs
                        if bc["contract_kind"] == "android_intent_ipc"
                    }
                    self.assertEqual(statuses.get(("InternalWorkerActivity.onCreate", ("cmd_payload",))), "violated")
                    self.assertEqual(
                        statuses.get(("ProfileSafeActivity.onCreate", ("numeric_id",))),
                        "discharged_by_profile",
                    )
                    self.assertEqual(
                        statuses.get(("ProfileSafeActivity.onCreate", ("help_url",))),
                        "discharged_by_profile",
                    )
                    self.assertEqual(
                        statuses.get(("GuardedWorkerActivity.onCreate", ("cmd_payload",))),
                        "guarded_by_contract",
                    )

    def test_bidirectional_jni_numeric_param_masking_and_c_to_java_upcalls(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            jdir = root / "java" / "com" / "acme" / "jni"
            cdir = root / "cpp"
            jdir.mkdir(parents=True)
            cdir.mkdir(parents=True)

            (jdir / "NativeBridge.java").write_text(
                """package com.acme.jni;

import android.app.Activity;
import android.content.Intent;

public class NativeBridge extends Activity {
    public native void queryByNumericId(int userId);
    public native void allocPacketBuffer(int itemCount);

    public void onNewIntent(Intent intent) {
        int uid = intent.getIntExtra("uid", 0);
        queryByNumericId(uid);

        int count = intent.getIntExtra("cnt", 0);
        allocPacketBuffer(count);
    }

    public void onNativeCommand(String cmd) {
        try {
            Runtime.getRuntime().exec(cmd);
        } catch (Exception ignored) {}
    }

    public void onIdaVtableMsg(String sql) {
        android.database.sqlite.SQLiteDatabase db = null;
        if (db != null) {
            db.execSQL("DELETE FROM logs WHERE tag = '" + sql + "'");
        }
    }
}
""",
                encoding="utf-8",
            )

            (cdir / "bridge_jni.c").write_text(
                """#include <jni.h>
#include <stdint.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

extern int sqlite3_exec(void *db, const char *sql, void *cb, void *arg, char **err);

JNIEXPORT void JNICALL Java_com_acme_jni_NativeBridge_queryByNumericId(
    JNIEnv *env, jobject thiz, jint userId
) {
    char sql[128];
    sprintf(sql, "SELECT * FROM users WHERE id = %d", userId);
    sqlite3_exec(0, sql, 0, 0, 0);
}

JNIEXPORT void JNICALL Java_com_acme_jni_NativeBridge_allocPacketBuffer(
    JNIEnv *env, jobject thiz, jint itemCount
) {
    uint32_t total = itemCount * 16 + 8;
    char *buf = (char *)malloc(total);
    if (buf) {
        memcpy(buf, "HEADER", total);
    }
}

void nativeNamedUpcallPump(JNIEnv *env, jobject bridgeObj) {
    const char *raw = getenv("UNTRUSTED_NATIVE_CMD");
    jclass cls = (*env)->FindClass(env, "com/acme/jni/NativeBridge");
    jmethodID mid = (*env)->GetMethodID(env, cls, "onNativeCommand", "(Ljava/lang/String;)V");
    jstring jcmd = (*env)->NewStringUTF(env, raw);
    (*env)->CallVoidMethod(env, bridgeObj, mid, jcmd);
}

void idaVtableUpcallPump(long long a1, long long a2) {
    const char *pkt = getenv("UNTRUSTED_IDA_PKT");
    long long v_cls = (*(__int64 (__fastcall **)(long long, const char *))(*(_QWORD *)a1 + 48LL))(a1, "com/acme/jni/NativeBridge");
    long long v_mid = (*(__int64 (__fastcall **)(long long, long long, const char *, const char *))(*(_QWORD *)a1 + 264LL))(a1, v_cls, "onIdaVtableMsg", "(Ljava/lang/String;)V");
    long long v_jstr = (*(__int64 (__fastcall **)(long long, const char *))(*(_QWORD *)a1 + 1336LL))(a1, pkt);
    (*(__int64 (__fastcall **)(long long, long long, long long, long long))(*(_QWORD *)a1 + 488LL))(a1, a2, v_mid, v_jstr);
}
""",
                encoding="utf-8",
            )

            for label, res in zip(("rust", "python"), self._run_both_backends(root)):
                with self.subTest(backend=label):
                    chains = res["theory"]["ir_ssa"]["witness_chains"]
                    jni_links = res["theory"]["ir_ssa"]["jni_links"]
                    bcs = res["theory"]["ir_ssa"]["boundary_contracts"]

                    # 1) Numeric jint parameter across JNI MUST NOT fire sql_raw / mem_copy_unbounded_src on queryByNumericId,
                    #    while STILL firing 32-bit malloc overflow on allocPacketBuffer!
                    chain_sinks = {(c["entry_symbol"], c["sink_symbol"], c["violation_kind"]) for c in chains}
                    self.assertFalse(
                        any("queryByNumericId" in s_sym for _, s_sym, _ in chain_sinks),
                        f"{label}: numeric jint should block SQL/sprintf injection: {chain_sinks}",
                    )
                    self.assertTrue(
                        any("allocPacketBuffer" in s_sym and vk == "ir_ssa_integer_overflow_alloc" for _, s_sym, vk in chain_sinks),
                        f"{label}: numeric jint must preserve 32-bit malloc overflow: {chain_sinks}",
                    )

                    # 2) Both named NDK C -> Java upcall AND IDA raw vtable C -> Java upcall MUST fire VIOLATED with crosses_jni=True!
                    upcall_chains = [c for c in chains if c["crosses_jni"] and "UpcallPump" in c["entry_symbol"]]
                    self.assertGreaterEqual(len(upcall_chains), 2, f"{label}: expected >=2 C->Java JNI upcall chains, got {chains}")
                    upcall_links = [l for l in jni_links if l["binding_kind"] == "jni_upcall"]
                    self.assertGreaterEqual(len(upcall_links), 2)
                    self.assertTrue(any(bc["contract_kind"] == "jni_native_to_java_upcall" for bc in bcs))

    def test_third_party_library_contracts_and_eig_closed_loop_summaries(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            jdir = root / "src" / "com" / "acme" / "ext"
            jdir.mkdir(parents=True)

            (jdir / "ExternalFlowController.java").write_text(
                """package com.acme.ext;

import android.app.Activity;
import android.content.Intent;
import android.database.DatabaseUtils;
import android.database.sqlite.SQLiteDatabase;
import android.webkit.WebView;
import com.vendor.codec.MysteryCodec;
import java.io.FileInputStream;
import org.apache.commons.codec.digest.DigestUtils;
import org.jsoup.Jsoup;
import org.jsoup.safety.Safelist;

public class ExternalFlowController extends Activity {
    public void onNewIntent(Intent intent) {
        String raw = intent.getStringExtra("payload");
        try {
            String hexName = DigestUtils.sha256Hex(raw);
            new FileInputStream("/data/cache/" + hexName).close();

            SQLiteDatabase db = null;
            if (db != null) {
                String q = DatabaseUtils.sqlEscapeString(raw);
                db.rawQuery("SELECT * FROM notes WHERE body = " + q, null);
            }

            WebView wv = new WebView(this);
            String cleanHtml = Jsoup.clean(raw, Safelist.basic());
            wv.loadData(cleanHtml, "text/html", "UTF-8");

            String transformed = MysteryCodec.decodeEnvelope(raw);
            Runtime.getRuntime().exec(transformed);
        } catch (Exception ignored) {}
    }
}
""",
                encoding="utf-8",
            )

            # Step 1: Without external_summaries, built-in third-party sanitizers block File/SQL/HTML FPs,
            #         and Shannon EIG ranks `com.vendor.codec.MysteryCodec.decodeEnvelope` at #1!
            for label, res0 in zip(("rust", "python"), self._run_both_backends(root)):
                with self.subTest(backend=label, phase="eig_discovery"):
                    eigs = res0["theory"]["ir_ssa"]["external_eig_summaries"]
                    self.assertTrue(len(eigs) >= 1, f"{label}: expected EIG external summary candidates, got {eigs}")
                    top_eig = eigs[0]
                    self.assertEqual(top_eig["external_symbol"], "com.vendor.codec.MysteryCodec.decodeEnvelope")
                    self.assertGreater(top_eig["eig_bits"], 0.1)
                    self.assertIn("command_exec", top_eig["downstream_sinks"])

            # Step 2: Injecting EIG's suggested `passthrough` contract links the 3rd-party hop and fires VIOLATED!
            pass_contract = {"com.vendor.codec.MysteryCodec.decodeEnvelope": {"role": "passthrough"}}
            for label, res_pass in zip(("rust", "python"), self._run_both_backends(root, external_summaries=pass_contract)):
                with self.subTest(backend=label, phase="injected_passthrough"):
                    by_sym = {n.symbol: n for n in res_pass["nodes"]}
                    self.assertEqual(by_sym["ExternalFlowController.onNewIntent"].logic_verdict["status"], "VIOLATED")

            # Step 3: Injecting a `sanitizer` contract (also verified via CLI `--external-summaries`) discharges VIOLATED!
            san_contract = {
                "com.vendor.codec.MysteryCodec.decodeEnvelope": {
                    "role": "sanitizer",
                    "guards": ["escape"],
                    "clear_chars": ["shell_meta", "path_sep"],
                }
            }
            for label, res_san in zip(("rust", "python"), self._run_both_backends(root, external_summaries=san_contract)):
                with self.subTest(backend=label, phase="injected_sanitizer"):
                    by_sym = {n.symbol: n for n in res_san["nodes"]}
                    self.assertNotEqual(by_sym["ExternalFlowController.onNewIntent"].logic_verdict["status"], "VIOLATED")
                    ext_bcs = [
                        bc
                        for bc in res_san["theory"]["ir_ssa"]["boundary_contracts"]
                        if bc["contract_kind"] == "external_library_summary"
                    ]
                    self.assertTrue(any(bc["status"] == "guarded_by_contract" for bc in ext_bcs))

            # Also verify CLI `--external-summaries <json>` end-to-end
            ext_json_path = root / "ext_summaries.json"
            ext_json_path.write_text(json.dumps(pass_contract), encoding="utf-8")
            out_dir = root / "cli_out"
            rc = cli_main(["--sources", str(root), "--external-summaries", str(ext_json_path), "--out-dir", str(out_dir)])
            self.assertEqual(rc, 0)
            summary_data = json.loads((out_dir / "summary.json").read_text(encoding="utf-8"))
            self.assertGreaterEqual((summary_data.get("logic_k3_distribution") or summary_data.get("k3_distribution") or (summary_data.get("theory") or {}).get("logic_k3_distribution") or {}).get("VIOLATED", 0), 1)

    def test_amaze_kotlin_object_interpolation_and_libsu_counterfactual_pattern(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            jdir = root / "app" / "src" / "main" / "java" / "com" / "acme" / "filemgr"
            jdir.mkdir(parents=True)

            (root / "app" / "src" / "main" / "AndroidManifest.xml").write_text(
                """<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.acme.filemgr">
    <application>
        <activity android:name=".DatabaseViewerActivity" android:exported="true" />
    </application>
</manifest>
""",
                encoding="utf-8",
            )

            (jdir / "RootHelper.java").write_text(
                """package com.acme.filemgr;

public class RootHelper {
    private static final String UNIX_INPUT_WHITELIST = "[^a-zA-Z0-9@/:}{\\\\-_=+.,'\\"\\\\s]";

    public static String getCommandLineString(String input) {
        return input.replaceAll(UNIX_INPUT_WHITELIST, "");
    }
}
""",
                encoding="utf-8",
            )

            (jdir / "IRootCommand.kt").write_text(
                """package com.acme.filemgr

import com.topjohnwu.superuser.Shell

open class IRootCommand {
    fun runShellCommand(cmd: String): Shell.Result {
        return Shell.su(cmd).exec()
    }
}
""",
                encoding="utf-8",
            )

            (jdir / "CopyFilesCommand.kt").write_text(
                """package com.acme.filemgr

object CopyFilesCommand : IRootCommand() {
    fun copyFiles(source: String, dest: String) {
        runShellCommand("cp -r \\"${RootHelper.getCommandLineString(source)}\\" \\"$dest\\"")
    }
}
""",
                encoding="utf-8",
            )

            db_viewer = jdir / "DatabaseViewerActivity.java"
            db_viewer.write_text(
                """package com.acme.filemgr;

import android.app.Activity;
import android.os.Bundle;
import java.io.File;

public class DatabaseViewerActivity extends Activity {
    private File pathFile;

    @Override
    public void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        String path = getIntent().getStringExtra("path");
        pathFile = new File(path);
        load(pathFile);
    }

    private void load(File file) {
        new Thread(() -> {
            CopyFilesCommand.INSTANCE.copyFiles(file.getPath(), getExternalCacheDir().getPath());
        }).start();
    }
}
""",
                encoding="utf-8",
            )

            # PRE-FIX: must detect multi-file Java -> Thread lambda -> Kotlin object -> `${...}` -> libsu `Shell.su` command injection!
            for label, res_pre in zip(("rust", "python"), self._run_both_backends(root)):
                with self.subTest(backend=label, state="pre_fix"):
                    by_sym = {n.symbol: n for n in res_pre["nodes"]}
                    self.assertEqual(by_sym["DatabaseViewerActivity.onCreate"].logic_verdict["status"], "VIOLATED")

            # POST-FIX (commit 27de7c6f9 pattern: canonical-path + strict sanitizeInput allowlist before use)
            db_viewer.write_text(
                """package com.acme.filemgr;

import android.app.Activity;
import android.os.Bundle;
import java.io.File;

public class DatabaseViewerActivity extends Activity {
    private File pathFile;

    @Override
    public void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        String raw = getIntent().getStringExtra("path");
        if (raw == null || !raw.matches("^[A-Za-z0-9_./-]+$") || !isValidPath(raw)) {
            finish();
            return;
        }
        pathFile = new File(raw);
        load(pathFile);
    }

    private boolean isValidPath(String p) {
        try {
            File f = new File(p);
            String canon = f.getCanonicalPath();
            if (canon.contains("..") || !canon.endsWith(".db")) {
                return false;
            }
            return f.exists() && f.isFile();
        } catch (Exception e) {
            return false;
        }
    }

    private void load(File file) {
        new Thread(() -> {
            CopyFilesCommand.INSTANCE.copyFiles(file.getPath(), getExternalCacheDir().getPath());
        }).start();
    }
}
""",
                encoding="utf-8",
            )

            for label, res_post in zip(("rust", "python"), self._run_both_backends(root)):
                with self.subTest(backend=label, state="post_fix"):
                    by_sym = {n.symbol: n for n in res_post["nodes"]}
                    self.assertNotEqual(
                        by_sym["DatabaseViewerActivity.onCreate"].logic_verdict["status"],
                        "VIOLATED",
                        f"{label}: post-fix DatabaseViewerActivity.onCreate must not be VIOLATED",
                    )


if __name__ == "__main__":
    unittest.main()
