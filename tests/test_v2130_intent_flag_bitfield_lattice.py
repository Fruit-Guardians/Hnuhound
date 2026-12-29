from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from hnuhound.cli import run_preprocess


class TestV2130IntentFlagBitfieldLattice(unittest.TestCase):
    """Intent & PendingIntent Must/May/Cleared/SdkGated Bitfield Abstract Domain (`IntentFlagFact`)."""

    def _run_both_backends(self, root: Path, **kwargs):
        res_rust = run_preprocess(root, use_git_churn=False, **kwargs)
        with mock.patch.dict(os.environ, {"HNUHOUND_DISABLE_RUST": "1"}):
            res_py = run_preprocess(root, use_git_churn=False, **kwargs)
        return res_rust, res_py

    def test_interprocedural_sdk_gated_pending_intent_flag_vs_mutable_and_non_sdk_branch(self) -> None:
        """Amaze `AbstractProgressiveService.getPendingIntentFlag` (Java superclass + Kotlin subclass + static import)
        must discharge `implicit_mutable_pending_intent`, whereas `FLAG_MUTABLE` or non-SDK partial branches MUST fire `VIOLATED`.
        """
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            src = root / "app" / "src" / "main" / "java" / "com" / "acme" / "svc"
            src.mkdir(parents=True)

            (src / "AbstractProgressiveService.java").write_text(
                """package com.acme.svc;

import static android.app.PendingIntent.FLAG_IMMUTABLE;
import static android.app.PendingIntent.FLAG_MUTABLE;
import static android.os.Build.VERSION.SDK_INT;
import static android.os.Build.VERSION_CODES.S;
import android.app.Service;

public abstract class AbstractProgressiveService extends Service {
    public static int getPendingIntentFlag(final int pendingIntentFlag) {
        if (SDK_INT < S) {
            return pendingIntentFlag;
        } else {
            return pendingIntentFlag | FLAG_IMMUTABLE;
        }
    }

    public static int getBuggyMutableFlag(final int pendingIntentFlag) {
        if (SDK_INT < S) {
            return pendingIntentFlag;
        } else {
            return pendingIntentFlag | FLAG_MUTABLE;
        }
    }
}
""",
                encoding="utf-8",
            )

            (src / "CopyService.java").write_text(
                """package com.acme.svc;

import static android.app.PendingIntent.FLAG_UPDATE_CURRENT;
import android.app.PendingIntent;
import android.content.Intent;

public class CopyService extends AbstractProgressiveService {
    public static final String TAG_CANCEL = "com.acme.COPY_CANCEL";

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String target = intent.getStringExtra("target");
        Intent stopIntent = new Intent(TAG_CANCEL);
        PendingIntent stopPi =
            PendingIntent.getBroadcast(this, 1234, stopIntent, getPendingIntentFlag(FLAG_UPDATE_CURRENT));
        return 0;
    }

    public PendingIntent buildBuggyHelperMutable(Intent incoming) {
        Intent stopIntent = new Intent(TAG_CANCEL);
        return PendingIntent.getBroadcast(this, 1234, stopIntent, getBuggyMutableFlag(FLAG_UPDATE_CURRENT));
    }

    public PendingIntent buildNonSdkPartialMutable(boolean allowReply) {
        int dynFlags = allowReply ? 0 : PendingIntent.FLAG_IMMUTABLE;
        Intent actionOnly = new Intent("com.acme.REPLY");
        return PendingIntent.getBroadcast(this, 7, actionOnly, dynFlags);
    }

    public PendingIntent buildPackageLockedBroadcast() {
        Intent pkgLocked = new Intent("com.acme.INTERNAL_TICK");
        pkgLocked.setPackage(getPackageName());
        return PendingIntent.getBroadcast(this, 8, pkgLocked, PendingIntent.FLAG_MUTABLE);
    }
}
""",
                encoding="utf-8",
            )

            (src / "ZipService.kt").write_text(
                """package com.acme.svc

import android.app.PendingIntent
import android.app.PendingIntent.FLAG_UPDATE_CURRENT
import android.content.Intent

class ZipService : AbstractProgressiveService() {
    override fun onStartCommand(intent: Intent, flags: Int, startId: Int): Int {
        val zipPath = intent.getStringExtra("zip_path")
        val stopIntent = Intent("com.acme.ZIP_CANCEL")
        val stopPendingIntent =
            PendingIntent.getBroadcast(
                applicationContext,
                1234,
                stopIntent,
                getPendingIntentFlag(FLAG_UPDATE_CURRENT),
            )
        return 0
    }
}
""",
                encoding="utf-8",
            )

            (src / "FtpNotifier.java").write_text(
                """package com.acme.svc;

import static android.app.PendingIntent.FLAG_ONE_SHOT;
import static com.acme.svc.AbstractProgressiveService.getPendingIntentFlag;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;

public class FtpNotifier {
    public static PendingIntent createStopPi(Context ctx) {
        Intent stop = new Intent("com.acme.FTP_STOP");
        return PendingIntent.getBroadcast(ctx, 0, stop, getPendingIntentFlag(FLAG_ONE_SHOT));
    }
}
""",
                encoding="utf-8",
            )

            for label, res in zip(("rust", "python"), self._run_both_backends(root)):
                with self.subTest(backend=label):
                    by_sym = {n.symbol: n for n in res["nodes"]}
                    for safe_sym in (
                        "CopyService.onStartCommand",
                        "ZipService.onStartCommand",
                        "FtpNotifier.createStopPi",
                        "CopyService.buildPackageLockedBroadcast",
                    ):
                        if safe_sym in by_sym:
                            self.assertNotEqual(
                                by_sym[safe_sym].logic_verdict["status"],
                                "VIOLATED",
                                f"[{label}] {safe_sym} must NOT be VIOLATED: {by_sym[safe_sym].logic_verdict}",
                            )

                    for vuln_sym in (
                        "CopyService.buildBuggyHelperMutable",
                        "CopyService.buildNonSdkPartialMutable",
                    ):
                        self.assertIn(vuln_sym, by_sym, f"[{label}] missing {vuln_sym}")
                        self.assertEqual(
                            by_sym[vuln_sym].logic_verdict["status"],
                            "VIOLATED",
                            f"[{label}] {vuln_sym} MUST be VIOLATED",
                        )
                        self.assertIn(
                            "implicit_mutable_pending_intent",
                            by_sym[vuln_sym].logic_verdict["explicit_violations"],
                        )

    def test_androidx_pending_intent_compat_and_jadx_numeric_flag_bitmasks(self) -> None:
        """Verifies `PendingIntentCompat` boolean `isMutable` parameter and Jadx folded numeric constants
        (`201326592 = 0x08000000 | 0x04000000` immutable vs `167772160 = 0x08000000 | 0x02000000` mutable).
        """
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "JadxNotify.java").write_text(
                """package com.acme.jadx;

import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import androidx.core.app.PendingIntentCompat;

public class JadxNotify {
    public PendingIntent compatSafe(Context ctx) {
        Intent i = new Intent("com.acme.OPEN");
        return PendingIntentCompat.getBroadcast(ctx, 1, i, 0, false);
    }

    public PendingIntent compatVuln(Context ctx) {
        Intent i = new Intent("com.acme.OPEN");
        return PendingIntentCompat.getBroadcast(ctx, 1, i, 0, true);
    }

    public PendingIntent jadxNumericSafe(Context ctx) {
        Intent i = new Intent("com.acme.OPEN");
        return PendingIntent.getBroadcast(ctx, 2, i, 201326592);
    }

    public PendingIntent jadxNumericVuln(Context ctx) {
        Intent i = new Intent("com.acme.OPEN");
        return PendingIntent.getBroadcast(ctx, 3, i, 167772160);
    }
}
""",
                encoding="utf-8",
            )

            for label, res in zip(("rust", "python"), self._run_both_backends(root)):
                with self.subTest(backend=label):
                    by_sym = {n.symbol: n for n in res["nodes"]}
                    for safe_s in ("JadxNotify.compatSafe", "JadxNotify.jadxNumericSafe"):
                        if safe_s in by_sym:
                            self.assertNotEqual(by_sym[safe_s].logic_verdict["status"], "VIOLATED")
                    for vuln_s in ("JadxNotify.compatVuln", "JadxNotify.jadxNumericVuln"):
                        self.assertIn(vuln_s, by_sym)
                        self.assertEqual(by_sym[vuln_s].logic_verdict["status"], "VIOLATED")
                        self.assertIn(
                            "implicit_mutable_pending_intent",
                            by_sym[vuln_s].logic_verdict["explicit_violations"],
                        )

    def test_benign_get_content_picker_vs_tainted_uri_grant_set_result(self) -> None:
        """Amaze `MainFragment.returnIntentResults` UI file picker (`new Intent()` + `FLAG_GRANT_READ_URI_PERMISSION`
        + untainted FileProvider URI -> `setResult`) must NOT be `VIOLATED`, whereas tainted incoming path/URI
        converted to `FileProvider.getUriForFile` + `FLAG_GRANT_READ_URI_PERMISSION` -> `setResult` MUST be `VIOLATED`.
        """
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "PickerFragment.java").write_text(
                """package com.acme.picker;

import android.app.Activity;
import android.content.Intent;
import android.net.Uri;
import androidx.core.content.FileProvider;
import java.io.File;

public class PickerFragment extends Activity {
    // Benign UI file picker (even with an unrelated getIntent() boolean read!)
    public void returnUserPickedFile(File selectedFromUiList) {
        boolean darkTheme = getIntent().getBooleanExtra("dark_theme", false);
        Uri resultUri = FileProvider.getUriForFile(this, "com.acme.provider", selectedFromUiList);
        Intent intent = new Intent();
        intent.setFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
        intent.setDataAndType(resultUri, "application/octet-stream");
        setResult(Activity.RESULT_OK, intent);
    }

    // Attacker-controlled path in incoming Intent converted to FileProvider URI and granted back!
    public void leakRequestedInternalFile() {
        String attackerPath = getIntent().getStringExtra("sneaky_path");
        Uri stolenUri = FileProvider.getUriForFile(this, "com.acme.provider", new File(attackerPath));
        Intent out = new Intent();
        out.setData(stolenUri);
        out.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
        setResult(Activity.RESULT_OK, out);
    }
}
""",
                encoding="utf-8",
            )

            for label, res in zip(("rust", "python"), self._run_both_backends(root)):
                with self.subTest(backend=label):
                    by_sym = {n.symbol: n for n in res["nodes"]}
                    if "PickerFragment.returnUserPickedFile" in by_sym:
                        self.assertNotEqual(
                            by_sym["PickerFragment.returnUserPickedFile"].logic_verdict["status"],
                            "VIOLATED",
                            f"[{label}] Benign UI picker must NOT be VIOLATED: {by_sym['PickerFragment.returnUserPickedFile'].logic_verdict}",
                        )
                    self.assertIn("PickerFragment.leakRequestedInternalFile", by_sym)
                    self.assertEqual(
                        by_sym["PickerFragment.leakRequestedInternalFile"].logic_verdict["status"],
                        "VIOLATED",
                    )
                    self.assertIn(
                        "android_intent_grant_uri_redirect",
                        by_sym["PickerFragment.leakRequestedInternalFile"].logic_verdict["explicit_violations"],
                    )

    def test_remove_flags_bit_level_precision_read_vs_write_vs_new_task(self) -> None:
        """`removeFlags(FLAG_GRANT_WRITE_URI_PERMISSION)` or `removeFlags(FLAG_ACTIVITY_NEW_TASK)` leaves
        `FLAG_GRANT_READ_URI_PERMISSION` bit active (MUST remain `VIOLATED`), whereas removing `READ | WRITE`
        or calling `setFlags(0)` clears all grant bits (MUST discharge).
        """
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            src_dir = root / "app" / "src" / "main"
            java_dir = src_dir / "java" / "com" / "acme" / "grant"
            java_dir.mkdir(parents=True)

            (src_dir / "AndroidManifest.xml").write_text(
                """<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.acme.grant">
    <application>
        <activity android:name=".BitMaskActivity" android:exported="true" />
        <activity android:name=".SafeViewerActivity" android:exported="false" />
        <provider
            android:name="androidx.core.content.FileProvider"
            android:authorities="com.acme.grant.provider"
            android:exported="false"
            android:grantUriPermissions="true" />
    </application>
</manifest>
""",
                encoding="utf-8",
            )

            (java_dir / "SafeViewerActivity.java").write_text(
                """package com.acme.grant;
import android.app.Activity;
import android.os.Bundle;
public class SafeViewerActivity extends Activity {
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
    }
}
""",
                encoding="utf-8",
            )
            (java_dir / "BitMaskActivity.java").write_text(
                """package com.acme.grant;

import android.app.Activity;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;

public class BitMaskActivity extends Activity {
    // Bug 1: Adds READ | WRITE, removes ONLY WRITE -> READ bit remains active!
    public void partialRemoveStillVulnerable() {
        Uri u = getIntent().getData();
        Intent next = new Intent(this, SafeViewerActivity.class);
        next.setData(u);
        next.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION | Intent.FLAG_GRANT_WRITE_URI_PERMISSION);
        next.removeFlags(Intent.FLAG_GRANT_WRITE_URI_PERMISSION);
        startActivity(next);
    }

    // Safe 1: Adds READ | WRITE, removes BOTH READ | WRITE -> 0 grant bits left!
    public void fullRemoveDischarged() {
        Uri u = getIntent().getData();
        Intent next = new Intent(this, SafeViewerActivity.class);
        next.setData(u);
        next.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION | Intent.FLAG_GRANT_WRITE_URI_PERMISSION);
        next.removeFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION | Intent.FLAG_GRANT_WRITE_URI_PERMISSION);
        startActivity(next);
    }

    // Bug 2: Incoming getIntent() echoed to setResult after removing ONLY FLAG_ACTIVITY_NEW_TASK!
    public void wrongBitRemovedOnIncomingLeak() {
        Intent data = getIntent();
        data.removeFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
        setResult(RESULT_OK, data);
    }

    // Safe 2: Incoming getIntent() echoed to setResult after removing READ | WRITE URI grants!
    public void incomingGrantProperlyStripped() {
        Intent data = getIntent();
        data.removeFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION | Intent.FLAG_GRANT_WRITE_URI_PERMISSION);
        setResult(RESULT_OK, data);
    }
}
""",
                encoding="utf-8",
            )

            for label, res in zip(("rust", "python"), self._run_both_backends(root)):
                with self.subTest(backend=label):
                    by_sym = {n.symbol: n for n in res["nodes"]}
                    self.assertEqual(
                        by_sym["BitMaskActivity.partialRemoveStillVulnerable"].logic_verdict["status"],
                        "VIOLATED",
                        f"[{label}] Partial removeFlags(WRITE) must leave READ active",
                    )
                    if "BitMaskActivity.fullRemoveDischarged" in by_sym:
                        self.assertNotEqual(
                            by_sym["BitMaskActivity.fullRemoveDischarged"].logic_verdict["status"],
                            "VIOLATED",
                            f"[{label}] Full removeFlags(READ|WRITE) must discharge: {by_sym['BitMaskActivity.fullRemoveDischarged'].logic_verdict}",
                        )
                    self.assertEqual(
                        by_sym["BitMaskActivity.wrongBitRemovedOnIncomingLeak"].logic_verdict["status"],
                        "VIOLATED",
                        f"[{label}] removeFlags(NEW_TASK) must NOT suppress setResult URI grant leak",
                    )
                    if "BitMaskActivity.incomingGrantProperlyStripped" in by_sym:
                        self.assertNotEqual(
                            by_sym["BitMaskActivity.incomingGrantProperlyStripped"].logic_verdict["status"],
                            "VIOLATED",
                            f"[{label}] Proper removeFlags(READ|WRITE) on incoming Intent must discharge",
                        )


if __name__ == "__main__":
    unittest.main()
