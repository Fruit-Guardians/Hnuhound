"""Regression tests for v2.7.0 Fault-Tolerant Micro-IR, Intra-Procedural CFG/SSA,
Tarjan SCC N-Hop Function Summaries, and Jadx Java <-> IDA Hex-Rays C JNI Taint Analysis.
"""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from hnuhound.cli import run_preprocess
from hnuhound.rust_bridge import get_rust_backend_info


class TestV270IrSsaMultihopJadxIda(unittest.TestCase):
    def test_5hop_obfuscated_jadx_chain_and_derived_custom_validator_guard(self) -> None:
        """Verify 5-hop R8-obfuscated chain across untagged helpers (`onCreate -> F -> G -> b.a -> b.c -> b.d`)
        is proven VIOLATED with full witness path, while a sibling multi-hop chain guarded by an
        obfuscated custom path validator (`v.a` returning `getCanonicalPath().startsWith(...)`) is NOT flagged.
        """
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "AndroidManifest.xml").write_text(
                """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.acme.obf">
    <application>
        <activity android:name=".DeepHopActivity" android:exported="true" />
        <activity android:name=".GuardedHopActivity" android:exported="true" />
    </application>
</manifest>
""",
                encoding="utf-8",
            )
            pkg_dir = root / "src" / "com" / "acme" / "obf"
            pkg_dir.mkdir(parents=True)

            (pkg_dir / "DeepHopActivity.java").write_text(
                """package com.acme.obf;
import android.app.Activity;
import android.os.Bundle;

public class DeepHopActivity extends Activity {
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        String raw = getIntent().getStringExtra("payload");
        F(raw);
    }

    private void F(String s1) {
        String s2 = G(s1);
        b.a(s2);
    }

    private String G(String in) {
        return in.trim();
    }
}
""",
                encoding="utf-8",
            )
            (pkg_dir / "b.java").write_text(
                """package com.acme.obf;

public final class b {
    public static void a(String x) {
        c(x);
    }

    private static void c(String y) {
        d(y);
    }

    private static void d(String z) {
        try {
            Runtime.getRuntime().exec(z);
        } catch (Exception ignored) {
        }
    }
}
""",
                encoding="utf-8",
            )
            # Sibling 4-hop file chain protected by R8-obfuscated custom canonical-path validator `v.a(p)`
            (pkg_dir / "v.java").write_text(
                """package com.acme.obf;
import java.io.File;

public final class v {
    public static boolean a(String p) throws Exception {
        File f = new File("/data/user/0/com.acme.obf/files", p);
        return f.getCanonicalPath().startsWith("/data/user/0/com.acme.obf/files/");
    }
}
""",
                encoding="utf-8",
            )
            (pkg_dir / "GuardedHopActivity.java").write_text(
                """package com.acme.obf;
import android.app.Activity;
import android.os.Bundle;
import java.io.FileInputStream;

public class GuardedHopActivity extends Activity {
    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        String rel = getIntent().getStringExtra("rel_file");
        try {
            if (!v.a(rel)) {
                return;
            }
            step1(rel);
        } catch (Exception ignored) {
        }
    }

    private void step1(String p) throws Exception {
        step2(p);
    }

    private void step2(String p) throws Exception {
        FileInputStream fis = new FileInputStream(p);
        fis.close();
    }
}
""",
                encoding="utf-8",
            )

            res = run_preprocess(root, use_git_churn=False)
            by_sym = {n.symbol: n for n in res["nodes"]}
            self.assertIn("DeepHopActivity.onCreate", by_sym)
            self.assertEqual(by_sym["DeepHopActivity.onCreate"].logic_verdict["status"], "VIOLATED")
            self.assertIn(
                "ir_ssa_multihop_taint_to_sink",
                by_sym["DeepHopActivity.onCreate"].logic_verdict["explicit_violations"],
            )
            chains = res["theory"]["ir_ssa"]["witness_chains"]
            deep_chain = next((c for c in chains if c["entry_symbol"] == "DeepHopActivity.onCreate"), None)
            self.assertIsNotNone(deep_chain)
            self.assertGreaterEqual(deep_chain["hop_count"], 4)
            self.assertEqual(deep_chain["sink_symbol"], "b.d")

            # Guarded multi-hop chain must NOT trigger any VIOLATED finding
            if "GuardedHopActivity.onCreate" in by_sym:
                self.assertNotEqual(by_sym["GuardedHopActivity.onCreate"].logic_verdict["status"], "VIOLATED")
            if "GuardedHopActivity.step2" in by_sym:
                self.assertNotEqual(by_sym["GuardedHopActivity.step2"].logic_verdict["status"], "VIOLATED")

    def test_jadx_java_to_ida_hexrays_static_jni_vtable_1352_and_struct_offset_multihop(self) -> None:
        """Verify end-to-end Jadx `@JavascriptInterface` -> Java helper -> `native process_cmd`
        -> IDA Hex-Rays `Java_com_acme_shell_NativeCore_process_1cmd` (with raw ARM64 JNIEnv vtable
        `+1352LL` = `GetStringUTFChars`) -> `sub_1520` (`*(_QWORD *)(ctx + 24) = str`) -> `sub_1680` (`popen`).
        """
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            jdir = root / "jadx_sources" / "com" / "acme" / "shell"
            ndir = root / "ida_pseudocode"
            jdir.mkdir(parents=True)
            ndir.mkdir(parents=True)

            (jdir / "JsPortal.java").write_text(
                """package com.acme.shell;
import android.webkit.JavascriptInterface;

public class JsPortal {
    @JavascriptInterface
    public int invokeBridge(String rawArg) {
        String unwrapped = unwrapArg(rawArg);
        return NativeCore.process_cmd(unwrapped, unwrapped.length());
    }

    private String unwrapArg(String s) {
        return s.trim();
    }
}
""",
                encoding="utf-8",
            )
            (jdir / "NativeCore.java").write_text(
                """package com.acme.shell;

public class NativeCore {
    static {
        System.loadLibrary("native_core");
    }

    public static native int process_cmd(String payload, int len);
}
""",
                encoding="utf-8",
            )
            # Authentic IDA Pro / Hex-Rays ARM64 C pseudocode dump
            (ndir / "libnative_core.c").write_text(
                """/* This file was generated by the Hex-Rays decompiler 8.4. */
typedef long long __int64;
typedef unsigned long long _QWORD;
typedef unsigned int _DWORD;
typedef unsigned char _BYTE;

void *popen(const char *command, const char *type);

int __fastcall sub_1680(__int64 a1)
{
  const char *v2; // x19
  v2 = *(const char **)(a1 + 24);
  popen(v2, "r");
  return 0;
}

void __fastcall sub_1520(__int64 a1, const char *a2)
{
  *(_QWORD *)(a1 + 24) = a2;
}

__int64 __fastcall Java_com_acme_shell_NativeCore_process_1cmd(__int64 a1, __int64 a2, __int64 a3, int a4)
{
  const char *v6; // x20
  _BYTE ctx[64]; // [xsp+10h] [xbp-60h] BYREF

  v6 = (const char *)(*(__int64 (__fastcall **)(__int64, __int64, _QWORD))(*(_QWORD *)a1 + 1352LL))(a1, a3, 0LL);
  sub_1520((__int64)ctx, v6);
  return sub_1680((__int64)ctx);
}
""",
                encoding="utf-8",
            )

            res = run_preprocess(root, use_git_churn=False)
            by_sym = {n.symbol: n for n in res["nodes"]}
            self.assertIn("JsPortal.invokeBridge", by_sym)
            self.assertEqual(by_sym["JsPortal.invokeBridge"].logic_verdict["status"], "VIOLATED")
            self.assertIn(
                "ir_ssa_jni_native_taint_to_sink",
                by_sym["JsPortal.invokeBridge"].logic_verdict["explicit_violations"],
            )
            jni_links = res["theory"]["ir_ssa"]["jni_links"]
            self.assertEqual(len(jni_links), 1)
            self.assertEqual(jni_links[0]["binding_kind"], "static_mangled")
            self.assertEqual(jni_links[0]["native_func"], "Java_com_acme_shell_NativeCore_process_1cmd")

    def test_ida_register_natives_signedness_bypass_vs_dynamic_malloc_and_upper_bound(self) -> None:
        """Verify dynamic `JNI_OnLoad` stack-triple `RegisterNatives` links Jadx Java -> `sub_2200` -> `sub_2340`,
        catches signedness-only `if ((int)a4 < 0) return;` into fixed `char dest[128]`, and avoids false positives
        on `malloc(a4 + 1)` dynamically-sized buffers and `if ((unsigned int)a4 > 0x7F) return;` upper-bounded copies.
        """
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "AndroidManifest.xml").write_text(
                """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.acme.tunnel">
    <application>
        <activity android:name=".PacketActivity" android:exported="true" />
    </application>
</manifest>
""",
                encoding="utf-8",
            )
            jdir = root / "src" / "com" / "acme" / "tunnel"
            jdir.mkdir(parents=True)
            (jdir / "PacketActivity.java").write_text(
                """package com.acme.tunnel;
import android.app.Activity;
import android.content.Intent;

public class PacketActivity extends Activity {
    static {
        System.loadLibrary("tunnel");
    }

    private native void dispatchVuln(String frame, int frameLen);
    private native void dispatchDynamicSafe(String frame, int frameLen);
    private native void dispatchBoundedSafe(String frame, int frameLen);

    @Override
    protected void onNewIntent(Intent intent) {
        String data = intent.getStringExtra("frame");
        int n = intent.getIntExtra("len", 0);
        dispatchVuln(data, n);
        dispatchDynamicSafe(data, n);
        dispatchBoundedSafe(data, n);
    }
}
""",
                encoding="utf-8",
            )
            (root / "libtunnel_ida.c").write_text(
                """typedef long long __int64;
typedef unsigned long long _QWORD;
typedef unsigned int _DWORD;

void *malloc(unsigned long size);
void *qmemcpy(void *dst, const void *src, unsigned long n);

void __fastcall sub_2340(const char *a1, int a2)
{
  char dest[128]; // [xsp+0h] [xbp-90h] BYREF
  qmemcpy(dest, a1, a2);
}

void __fastcall sub_2200(__int64 a1, __int64 a2, __int64 a3, int a4)
{
  const char *v6;
  if ( a4 < 0 )
    return;
  v6 = (const char *)(*(__int64 (__fastcall **)(__int64, __int64, _QWORD))(*(_QWORD *)a1 + 1352LL))(a1, a3, 0LL);
  sub_2340(v6, a4);
}

void __fastcall sub_2500(__int64 a1, __int64 a2, __int64 a3, int a4)
{
  const char *v6;
  void *v7;
  if ( a4 <= 0 )
    return;
  v6 = (const char *)(*(__int64 (__fastcall **)(__int64, __int64, _QWORD))(*(_QWORD *)a1 + 1352LL))(a1, a3, 0LL);
  v7 = malloc(a4 + 1);
  if ( v7 )
    qmemcpy(v7, v6, a4);
}

void __fastcall sub_2600(__int64 a1, __int64 a2, __int64 a3, int a4)
{
  const char *v6;
  char dest[128]; // BYREF
  if ( (unsigned int)a4 > 0x7F )
    return;
  v6 = (const char *)(*(__int64 (__fastcall **)(__int64, __int64, _QWORD))(*(_QWORD *)a1 + 1352LL))(a1, a3, 0LL);
  qmemcpy(dest, v6, a4);
}

int __fastcall JNI_OnLoad(__int64 vm, void *reserved)
{
  __int64 env;
  __int64 cls;
  void *v5[9];
  cls = (*(__int64 (__fastcall **)(__int64, const char *))(*(_QWORD *)env + 48LL))(env, "com/acme/tunnel/PacketActivity");
  v5[0] = "dispatchVuln";
  v5[1] = "(Ljava/lang/String;I)V";
  v5[2] = sub_2200;
  v5[3] = "dispatchDynamicSafe";
  v5[4] = "(Ljava/lang/String;I)V";
  v5[5] = sub_2500;
  v5[6] = "dispatchBoundedSafe";
  v5[7] = "(Ljava/lang/String;I)V";
  v5[8] = sub_2600;
  (*(__int64 (__fastcall **)(__int64, __int64, void **, int))(*(_QWORD *)env + 1720LL))(env, cls, v5, 3);
  return 65542;
}
""",
                encoding="utf-8",
            )

            res = run_preprocess(root, use_git_churn=False)
            by_sym = {n.symbol: n for n in res["nodes"]}
            self.assertIn("libtunnel_ida::sub_2340", by_sym)
            self.assertEqual(by_sym["libtunnel_ida::sub_2340"].logic_verdict["status"], "VIOLATED")
            self.assertIn("PacketActivity.onNewIntent", by_sym)
            self.assertEqual(by_sym["PacketActivity.onNewIntent"].logic_verdict["status"], "VIOLATED")

            # Safe dynamically allocated `sub_2500` and upper-bounded `sub_2600` must NOT be VIOLATED!
            if "libtunnel_ida::sub_2500" in by_sym:
                self.assertNotEqual(by_sym["libtunnel_ida::sub_2500"].logic_verdict["status"], "VIOLATED")
            if "libtunnel_ida::sub_2600" in by_sym:
                self.assertNotEqual(by_sym["libtunnel_ida::sub_2600"].logic_verdict["status"], "VIOLATED")

    def test_ssa_variable_reuse_const_overwrite_disproof_and_partial_phi_guard_bypass(self) -> None:
        """Verify SSA distinguishes `r0 = taint(); r0 = "https://safe.constant"; loadUrl(r0)` (disproved!)
        from partial-branch guard `if (mode) { if (!u.equals("https://ok.org")) return; } loadUrl(u)` (Phi unguarded!).
        """
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "AndroidManifest.xml").write_text(
                """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.acme.ssa">
    <application>
        <activity android:name=".SsaPrecisionActivity" android:exported="true" />
    </application>
</manifest>
""",
                encoding="utf-8",
            )
            (root / "SsaPrecisionActivity.java").write_text(
                """package com.acme.ssa;
import android.app.Activity;
import android.util.Log;
import android.webkit.WebView;

public class SsaPrecisionActivity extends Activity {
    public void handleReusedRegisterSafe(WebView wv) {
        String r0 = getIntent().getStringExtra("debug_tag");
        Log.d("SSA", r0);
        r0 = "https://portal.acme.org/welcome";
        wv.loadUrl(r0);
    }

    public void handlePartialPhiBranchVuln(WebView wv, boolean strictMode) {
        String u = getIntent().getStringExtra("target_url");
        if (strictMode) {
            if (!u.equals("https://portal.acme.org")) {
                return;
            }
        }
        wv.loadUrl(u);
    }
}
""",
                encoding="utf-8",
            )

            res = run_preprocess(root, use_git_churn=False)
            by_sym = {n.symbol: n for n in res["nodes"]}
            # Variable `r0` overwritten by constant literal before `loadUrl(r0)` -> must be SATISFIED (not VIOLATED!)
            self.assertIn("SsaPrecisionActivity.handleReusedRegisterSafe", by_sym)
            self.assertEqual(
                by_sym["SsaPrecisionActivity.handleReusedRegisterSafe"].logic_verdict["status"],
                "SATISFIED",
            )
            # Partial branch Phi join leaves `else` path unguarded -> must be VIOLATED!
            self.assertIn("SsaPrecisionActivity.handlePartialPhiBranchVuln", by_sym)
            self.assertEqual(
                by_sym["SsaPrecisionActivity.handlePartialPhiBranchVuln"].logic_verdict["status"],
                "VIOLATED",
            )
            chains = res["theory"]["ir_ssa"]["witness_chains"]
            phi_chain = next(
                (c for c in chains if c["entry_symbol"] == "SsaPrecisionActivity.handlePartialPhiBranchVuln"),
                None,
            )
            self.assertIsNotNone(phi_chain)
            self.assertEqual(phi_chain["guard_note"], "partial_phi_branch_guard_bypass")

    def test_jadx_callback_constructor_field_capture_and_rust_python_parity(self) -> None:
        """Verify Jadx inner callback constructor capture (`new d(tainted)` -> `this.f1445b` -> `d.b()` -> `openLocal`)
        and confirm Native Rust vs `HNUHOUND_DISABLE_RUST=1` Pure-Python fallback parity.
        """
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "AndroidManifest.xml").write_text(
                """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.acme.cb">
    <application>
        <activity android:name=".CallbackCaptureActivity" android:exported="true" />
    </application>
</manifest>
""",
                encoding="utf-8",
            )
            (root / "CallbackCaptureActivity.java").write_text(
                """package com.acme.cb;
import android.app.Activity;
import android.os.Bundle;
import java.io.FileInputStream;

public class CallbackCaptureActivity extends Activity {
    public static final class d {
        final String f1445b;

        d(String str) {
            this.f1445b = str;
        }

        public void b() throws Exception {
            openLocal(this.f1445b);
        }

        private void openLocal(String path) throws Exception {
            FileInputStream fis = new FileInputStream(path);
            fis.close();
        }
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        String p = getIntent().getStringExtra("attachment");
        d cb = new d(p);
    }
}
""",
                encoding="utf-8",
            )

            res_rust = run_preprocess(root, use_git_churn=False)
            viols_rust = {
                n.symbol for n in res_rust["nodes"] if n.logic_verdict["status"] == "VIOLATED"
            }
            self.assertTrue(
                any(s.endswith(("d.b", "d.openLocal")) for s in viols_rust),
                f"Expected callback reader/sink in VIOLATED set, got {viols_rust}",
            )

            with mock.patch.dict(os.environ, {"HNUHOUND_DISABLE_RUST": "1"}):
                res_py = run_preprocess(root, use_git_churn=False)
                viols_py = {
                    n.symbol for n in res_py["nodes"] if n.logic_verdict["status"] == "VIOLATED"
                }
                self.assertTrue(
                    any(s.endswith(("d.b", "d.openLocal")) for s in viols_py),
                    f"Expected pure-Python fallback parity on callback capture, got {viols_py}",
                )

            info = get_rust_backend_info()
            if info and info.get("available"):
                self.assertIn(info.get("version"), ("2.8.0", "2.9.0", "2.10.0", "2.12.0", "2.13.0", "2.14.0", "2.15.0", "2.16.0", "2.17.0", "3.0.0-alpha.4"))
                self.assertTrue(info.get("ir_ssa"))


if __name__ == "__main__":
    unittest.main()
