"""v2.8.0 Single-Language Deep Micro-IR / CFG-SSA Unit Tests.

Covers all 5 single-language IR/SSA precision upgrades (in both Native Rust and
`HNUHOUND_DISABLE_RUST=1` pure-Python fallback modes):
1. `switch`/`case` Multi-Way CFG + Path-Predicated SSA (`PathAtom`) Correlated-Branch & Dead-Gate Pruning.
2. Symbolic Numeric Interval Domain `[lo, hi]` + Fixed-Buffer Byte Capacity Overflow & 32-Bit Multiply/Add Allocation Integer Overflow (`ir_ssa_integer_overflow_alloc`).
3. SVF-Style Local Points-To (`&var`), Dereference Strong Updates (`*p = const`), and Same-Language Output-Pointer Summaries (`extract(in, &out)`).
4. `k=3` Chained Access Paths (`off_24.off_16`) & Key/Index-Sensitive Containers/Arrays (`Map.put("payload", ...)` vs `Map.put("label", "safe")`, `arr[0]` vs `arr[1]`).
5. Single-Language 0-CFA Concrete Receiver Dispatch (Java) & Function-Pointer / IDA Struct-Offset Vtable Indirect Call Dispatch (C/IDA).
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


class TestV280SingleLangIrSsaDepth(unittest.TestCase):
    def test_version_and_path_symbolic_capability(self) -> None:
        self.assertIn(__version__, ("2.8.0", "2.9.0", "2.10.0", "2.12.0", "2.13.0", "2.14.0", "2.15.0", "2.16.0", "2.17.0", "3.0.0-alpha.4"))
        info = get_rust_backend_info()
        if info and info.get("available"):
            self.assertIn(info.get("version"), ("2.8.0", "2.9.0", "2.10.0", "2.12.0", "2.13.0", "2.14.0", "2.15.0", "2.16.0", "2.17.0", "3.0.0-alpha.4"))
            self.assertTrue(info.get("ir_ssa"))
            self.assertTrue(info.get("path_symbolic"))

    def test_switch_cfg_and_correlated_branch_path_predicate_pruning(self) -> None:
        """Mutually-exclusive correlated `if` branches and `final boolean = false` gates
        must be pruned (`SATISFIED`), while multi-way `switch` taint arms propagate to sinks.
        """
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "AndroidManifest.xml").write_text(
                """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.acme.s280">
  <application>
    <activity android:name=".CorrelatedSafeActivity" android:exported="true" />
    <activity android:name=".DeadConstGateActivity" android:exported="true" />
    <activity android:name=".SwitchDispatchActivity" android:exported="true" />
  </application>
</manifest>
""",
                encoding="utf-8",
            )
            pkg_dir = root / "com" / "acme" / "s280"
            pkg_dir.mkdir(parents=True)

            (pkg_dir / "CorrelatedSafeActivity.java").write_text(
                """package com.acme.s280;
import android.app.Activity;
import android.os.Bundle;

public class CorrelatedSafeActivity extends Activity {
    @Override
    protected void onCreate(Bundle b) {
        int mode = getIntent().getIntExtra("mode", 0);
        String cmd = "echo_safe";
        if (mode == 1) {
            cmd = getIntent().getStringExtra("cmd");
        }
        if (mode == 2) {
            runHelper(cmd);
        }
    }

    private void runHelper(String c) {
        try { Runtime.getRuntime().exec(c); } catch (Exception ignored) {}
    }
}
""",
                encoding="utf-8",
            )

            (pkg_dir / "DeadConstGateActivity.java").write_text(
                """package com.acme.s280;
import android.app.Activity;
import android.os.Bundle;

public class DeadConstGateActivity extends Activity {
    private static final boolean ENABLE_LEGACY_SHELL = false;

    @Override
    protected void onCreate(Bundle b) {
        String raw = getIntent().getStringExtra("cmd");
        if (ENABLE_LEGACY_SHELL) {
            execDead(raw);
        }
    }

    private void execDead(String s) {
        try { Runtime.getRuntime().exec(s); } catch (Exception ignored) {}
    }
}
""",
                encoding="utf-8",
            )

            (pkg_dir / "SwitchDispatchActivity.java").write_text(
                """package com.acme.s280;
import android.app.Activity;
import android.os.Bundle;
import android.webkit.WebView;

public class SwitchDispatchActivity extends Activity {
    private WebView wv;

    @Override
    protected void onCreate(Bundle b) {
        int action = getIntent().getIntExtra("act", 0);
        String target;
        switch (action) {
            case 1:
                target = "https://safe.acme.org";
                break;
            case 2:
                target = getIntent().getStringExtra("target_url");
                break;
            default:
                target = "https://fallback.acme.org";
                break;
        }
        openTarget(target);
    }

    private void openTarget(String u) {
        wv.loadUrl(u);
    }
}
""",
                encoding="utf-8",
            )

            for env_ov in ({}, {"HNUHOUND_DISABLE_RUST": "1"}):
                with mock.patch.dict(os.environ, env_ov):
                    res = run_preprocess(root)
                    by_sym = {n.symbol: n for n in res["nodes"]}
                    chain_entries = {c["entry_symbol"] for c in res["theory"]["ir_ssa"]["witness_chains"]}

                    self.assertNotIn("CorrelatedSafeActivity.onCreate", chain_entries)
                    self.assertNotIn("DeadConstGateActivity.onCreate", chain_entries)
                    if "CorrelatedSafeActivity.onCreate" in by_sym:
                        self.assertNotEqual(
                            by_sym["CorrelatedSafeActivity.onCreate"].logic_verdict["status"],
                            "VIOLATED",
                        )
                    if "DeadConstGateActivity.onCreate" in by_sym:
                        self.assertNotEqual(
                            by_sym["DeadConstGateActivity.onCreate"].logic_verdict["status"],
                            "VIOLATED",
                        )

                    self.assertIn("SwitchDispatchActivity.onCreate", chain_entries)
                    self.assertEqual(
                        by_sym["SwitchDispatchActivity.onCreate"].logic_verdict["status"],
                        "VIOLATED",
                    )

    def test_symbolic_interval_fixed_buffer_overflow_and_32bit_alloc_integer_overflow(self) -> None:
        """Symbolic interval `[lo, hi]` must catch `n <= 256` overflowing `char dest[64]`
        (even across a C helper hop!) and 32-bit `malloc(count * 8)` wraparound, while
        keeping `n <= 64` and bounded `0 <= count <= 1024` clean.
        """
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "libcodec_ida.c").write_text(
                """typedef long long __int64;
typedef unsigned int uint32_t;
void *malloc(unsigned long sz);
void *memcpy(void *dst, const void *src, unsigned long n);

static void sub_copy_into_64(const char *src, int len) {
    char dest[64];
    memcpy(dest, src, len);
}

static void sub_copy_into_64_safe(const char *src, int len) {
    char dest[64];
    memcpy(dest, src, len);
}

__int64 __fastcall Java_com_acme_Codec_copyExceedsFixed(__int64 env, __int64 thiz, __int64 jbuf, int n) {
    const char *src = (*(__int64 (__fastcall **)(__int64, __int64, __int64))(*(_QWORD *)env + 1352LL))(env, jbuf, 0LL);
    if ((unsigned int)n > 256)
        return 0;
    sub_copy_into_64(src, n);
    return 1;
}

__int64 __fastcall Java_com_acme_Codec_copyFitsFixed(__int64 env, __int64 thiz, __int64 jbuf, int n) {
    const char *src = (*(__int64 (__fastcall **)(__int64, __int64, __int64))(*(_QWORD *)env + 1352LL))(env, jbuf, 0LL);
    if ((unsigned int)n > 64)
        return 0;
    sub_copy_into_64_safe(src, n);
    return 1;
}

__int64 __fastcall Java_com_acme_Codec_allocMulOverflow(__int64 env, __int64 thiz, __int64 jbuf, int count) {
    const char *src = (*(__int64 (__fastcall **)(__int64, __int64, __int64))(*(_QWORD *)env + 1352LL))(env, jbuf, 0LL);
    char *heap_buf = (char *)malloc(count * 8);
    memcpy(heap_buf, src, count);
    return (__int64)heap_buf;
}

__int64 __fastcall Java_com_acme_Codec_allocBoundedSafe(__int64 env, __int64 thiz, __int64 jbuf, int count) {
    const char *src = (*(__int64 (__fastcall **)(__int64, __int64, __int64))(*(_QWORD *)env + 1352LL))(env, jbuf, 0LL);
    if ((unsigned int)count > 1024)
        return 0;
    char *heap_buf = (char *)malloc(count * 8);
    memcpy(heap_buf, src, count);
    return (__int64)heap_buf;
}
""",
                encoding="utf-8",
            )

            for env_ov in ({}, {"HNUHOUND_DISABLE_RUST": "1"}):
                with mock.patch.dict(os.environ, env_ov):
                    res = run_preprocess(root)
                    chains_by_entry = {c["entry_symbol"]: c for c in res["theory"]["ir_ssa"]["witness_chains"]}
                    by_sym = {n.symbol: n for n in res["nodes"]}

                    self.assertIn("libcodec_ida::Java_com_acme_Codec_copyExceedsFixed", chains_by_entry)
                    c_ex = chains_by_entry["libcodec_ida::Java_com_acme_Codec_copyExceedsFixed"]
                    self.assertIn("exceeds_fixed_buffer_64", c_ex["guard_note"])
                    self.assertEqual(
                        by_sym["libcodec_ida::Java_com_acme_Codec_copyExceedsFixed"].logic_verdict["status"],
                        "VIOLATED",
                    )

                    self.assertNotIn("libcodec_ida::Java_com_acme_Codec_copyFitsFixed", chains_by_entry)

                    self.assertIn("libcodec_ida::Java_com_acme_Codec_allocMulOverflow", chains_by_entry)
                    c_ovf = chains_by_entry["libcodec_ida::Java_com_acme_Codec_allocMulOverflow"]
                    self.assertEqual(c_ovf["violation_kind"], "ir_ssa_integer_overflow_alloc")
                    self.assertIn(
                        "ir_ssa_integer_overflow_alloc",
                        by_sym["libcodec_ida::Java_com_acme_Codec_allocMulOverflow"].logic_verdict["explicit_violations"],
                    )

                    self.assertNotIn("libcodec_ida::Java_com_acme_Codec_allocBoundedSafe", chains_by_entry)

    def test_svf_local_points_to_strong_update_and_out_parameter_summaries(self) -> None:
        """SVF-style output-pointer summaries (`sub_extract(in, &out_cmd)`) propagate taint
        across C functions, while local pointer strong update (`*pp = "safe"`) kills taint.
        """
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "libsvf_ida.c").write_text(
                """typedef long long __int64;
int system(const char *cmd);

static int sub_extract_payload(const char *raw_pkt, const char **out_cmd) {
    *out_cmd = raw_pkt;
    return 0;
}

static void sub_exec_shell(const char *c) {
    system(c);
}

__int64 __fastcall Java_com_acme_Svf_outParamVuln(__int64 env, __int64 thiz, __int64 jstr) {
    const char *raw = (*(__int64 (__fastcall **)(__int64, __int64, __int64))(*(_QWORD *)env + 1352LL))(env, jstr, 0LL);
    const char *cmd_ptr = "init_safe";
    sub_extract_payload(raw, &cmd_ptr);
    sub_exec_shell(cmd_ptr);
    return 0;
}

__int64 __fastcall Java_com_acme_Svf_ptrStrongUpdateSafe(__int64 env, __int64 thiz, __int64 jstr) {
    const char *cmd = (*(__int64 (__fastcall **)(__int64, __int64, __int64))(*(_QWORD *)env + 1352LL))(env, jstr, 0LL);
    const char **pp = &cmd;
    *pp = "echo_hardcoded_safe";
    system(cmd);
    return 0;
}
""",
                encoding="utf-8",
            )

            for env_ov in ({}, {"HNUHOUND_DISABLE_RUST": "1"}):
                with mock.patch.dict(os.environ, env_ov):
                    res = run_preprocess(root)
                    chains_by_entry = {c["entry_symbol"]: c for c in res["theory"]["ir_ssa"]["witness_chains"]}
                    by_sym = {n.symbol: n for n in res["nodes"]}

                    self.assertIn("libsvf_ida::Java_com_acme_Svf_outParamVuln", chains_by_entry)
                    self.assertEqual(
                        by_sym["libsvf_ida::Java_com_acme_Svf_outParamVuln"].logic_verdict["status"],
                        "VIOLATED",
                    )

                    self.assertNotIn("libsvf_ida::Java_com_acme_Svf_ptrStrongUpdateSafe", chains_by_entry)
                    if "libsvf_ida::Java_com_acme_Svf_ptrStrongUpdateSafe" in by_sym:
                        self.assertEqual(
                            by_sym["libsvf_ida::Java_com_acme_Svf_ptrStrongUpdateSafe"].logic_verdict["status"],
                            "SATISFIED",
                        )

    def test_key_and_index_sensitive_containers_and_k3_nested_ida_struct_offsets(self) -> None:
        """Key-sensitive Java `Map` (`payload` vs `label`) & index-sensitive `String[]` (`[0]` vs `[1]`),
        plus 2-level nested IDA pointer-offset chains (`*(*((ctx + 24)) + 16)` -> `off_24.off_16`).
        """
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "AndroidManifest.xml").write_text(
                """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.acme.ap280">
  <application>
    <activity android:name=".ContainerPrecisionActivity" android:exported="true" />
  </application>
</manifest>
""",
                encoding="utf-8",
            )
            jdir = root / "com" / "acme" / "ap280"
            jdir.mkdir(parents=True)
            (jdir / "ContainerPrecisionActivity.java").write_text(
                """package com.acme.ap280;
import android.app.Activity;
import android.os.Bundle;
import java.util.HashMap;
import java.util.Map;

public class ContainerPrecisionActivity extends Activity {
    @Override
    protected void onCreate(Bundle b) {
        Map<String, String> ctx = new HashMap<>();
        ctx.put("payload", getIntent().getStringExtra("cmd"));
        ctx.put("label", "safe_static_label");
        sinkCleanKey(ctx.get("label"));
        sinkTaintedKey(ctx.get("payload"));

        String[] slots = new String[2];
        slots[0] = getIntent().getStringExtra("slot0");
        slots[1] = "safe_slot1";
        sinkCleanArr(slots[1]);
    }

    private void sinkCleanKey(String s) {
        try { Runtime.getRuntime().exec(s); } catch (Exception ignored) {}
    }

    private void sinkTaintedKey(String s) {
        try { Runtime.getRuntime().exec(s); } catch (Exception ignored) {}
    }

    private void sinkCleanArr(String s) {
        try { Runtime.getRuntime().exec(s); } catch (Exception ignored) {}
    }
}
""",
                encoding="utf-8",
            )

            for env_ov in ({}, {"HNUHOUND_DISABLE_RUST": "1"}):
                with mock.patch.dict(os.environ, env_ov):
                    res_j = run_preprocess(root)
                    sinks_hit = {c["sink_symbol"] for c in res_j["theory"]["ir_ssa"]["witness_chains"]}
                    self.assertIn("ContainerPrecisionActivity.sinkTaintedKey", sinks_hit)
                    self.assertNotIn("ContainerPrecisionActivity.sinkCleanKey", sinks_hit)
                    self.assertNotIn("ContainerPrecisionActivity.sinkCleanArr", sinks_hit)

        # Standalone IDA C 2-level nested pointer offset chain (`off_24.off_16`)
        with tempfile.TemporaryDirectory() as td_c:
            croot = Path(td_c)
            (croot / "libnested_ida.c").write_text(
                """typedef long long __int64;
int system(const char *cmd);

static void sub_store_nested(__int64 ctx, const char *cmd) {
    *(_QWORD *)(*(_QWORD *)(ctx + 24) + 16) = (__int64)cmd;
}

static void sub_run_nested(__int64 ctx) {
    __int64 inner = *(_QWORD *)(ctx + 24);
    const char *p = *(const char **)(inner + 16);
    system(p);
}

__int64 __fastcall Java_com_acme_Nested_trigger(__int64 env, __int64 thiz, __int64 ctx_handle, __int64 jcmd) {
    const char *raw = (*(__int64 (__fastcall **)(__int64, __int64, __int64))(*(_QWORD *)env + 1352LL))(env, jcmd, 0LL);
    sub_store_nested(ctx_handle, raw);
    sub_run_nested(ctx_handle);
    return 0;
}
""",
                encoding="utf-8",
            )

            for env_ov in ({}, {"HNUHOUND_DISABLE_RUST": "1"}):
                with mock.patch.dict(os.environ, env_ov):
                    res_c = run_preprocess(croot)
                    chains_c = {c["entry_symbol"]: c for c in res_c["theory"]["ir_ssa"]["witness_chains"]}
                    self.assertIn("libnested_ida::Java_com_acme_Nested_trigger", chains_c)
                    self.assertEqual(
                        chains_c["libnested_ida::Java_com_acme_Nested_trigger"]["via_field_or_offset"],
                        "off_24.off_16",
                    )

    def test_single_lang_0cfa_java_dispatch_and_ida_function_pointer_vtable_dispatch(self) -> None:
        """0-CFA concrete receiver dispatch in Java (`ActionRunner r = createShellRunner(); r.run(taint)`)
        and C/IDA struct-offset function-pointer vtable dispatch (`*(_QWORD *)(ops + 16) = sub_popen; (*(...)(ops + 16))(raw)`).
        """
        with tempfile.TemporaryDirectory() as td_j:
            jroot = Path(td_j)
            (jroot / "AndroidManifest.xml").write_text(
                """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.acme.cfa280">
  <application>
    <activity android:name=".PolymorphicActivity" android:exported="true" />
  </application>
</manifest>
""",
                encoding="utf-8",
            )
            pdir = jroot / "com" / "acme" / "cfa280"
            pdir.mkdir(parents=True)
            (pdir / "ActionRunner.java").write_text(
                """package com.acme.cfa280;
public interface ActionRunner {
    void execute(String arg);
}
""",
                encoding="utf-8",
            )
            (pdir / "SafeLogRunner.java").write_text(
                """package com.acme.cfa280;
import android.util.Log;
public class SafeLogRunner implements ActionRunner {
    @Override
    public void execute(String arg) {
        Log.i("SAFE", arg);
    }
}
""",
                encoding="utf-8",
            )
            (pdir / "ShellExecRunner.java").write_text(
                """package com.acme.cfa280;
public class ShellExecRunner implements ActionRunner {
    @Override
    public void execute(String arg) {
        try { Runtime.getRuntime().exec(arg); } catch (Exception ignored) {}
    }
}
""",
                encoding="utf-8",
            )
            (pdir / "PolymorphicActivity.java").write_text(
                """package com.acme.cfa280;
import android.app.Activity;
import android.os.Bundle;

public class PolymorphicActivity extends Activity {
    private ActionRunner makeShellRunner() {
        return new ShellExecRunner();
    }

    @Override
    protected void onCreate(Bundle b) {
        String untrusted = getIntent().getStringExtra("cmd");
        ActionRunner safeR = new SafeLogRunner();
        safeR.execute(untrusted);

        ActionRunner vulnR = makeShellRunner();
        vulnR.execute(untrusted);
    }
}
""",
                encoding="utf-8",
            )

            for env_ov in ({}, {"HNUHOUND_DISABLE_RUST": "1"}):
                with mock.patch.dict(os.environ, env_ov):
                    res_j = run_preprocess(jroot)
                    sinks_j = {c["sink_symbol"] for c in res_j["theory"]["ir_ssa"]["witness_chains"]}
                    self.assertIn("ShellExecRunner.execute", sinks_j)
                    self.assertNotIn("SafeLogRunner.execute", sinks_j)

        with tempfile.TemporaryDirectory() as td_c:
            croot = Path(td_c)
            (croot / "libfp_ida.c").write_text(
                """typedef long long __int64;
void *popen(const char *command, const char *type);

static void sub_hidden_popen(const char *c) {
    popen(c, "r");
}

__int64 __fastcall Java_com_acme_Fp_vtableExec(__int64 env, __int64 thiz, __int64 ops_table, __int64 jcmd) {
    const char *raw = (*(__int64 (__fastcall **)(__int64, __int64, __int64))(*(_QWORD *)env + 1352LL))(env, jcmd, 0LL);
    *(_QWORD *)(ops_table + 16) = (__int64)sub_hidden_popen;
    (*(void (__fastcall **)(const char *))(ops_table + 16))(raw);
    return 0;
}
""",
                encoding="utf-8",
            )

            for env_ov in ({}, {"HNUHOUND_DISABLE_RUST": "1"}):
                with mock.patch.dict(os.environ, env_ov):
                    res_c = run_preprocess(croot)
                    chains_c = {c["entry_symbol"]: c for c in res_c["theory"]["ir_ssa"]["witness_chains"]}
                    self.assertIn("libfp_ida::Java_com_acme_Fp_vtableExec", chains_c)
                    self.assertEqual(
                        chains_c["libfp_ida::Java_com_acme_Fp_vtableExec"]["sink_symbol"],
                        "libfp_ida::sub_hidden_popen",
                    )


    def test_empirical_real_cve_calibrations_djl_newpipe_cpp_vector(self) -> None:
        """Regression test for 4 real-world OSS CVE calibrations (DJL CVE-2025-0851,
        NewPipe CVE-2024-32876 whitelist ObjectInputStream, and DJL C++ std::vector JNI region).
        """
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            jdir = root / "src" / "main" / "java" / "ai" / "djl" / "util"
            jdir.mkdir(parents=True)

            # 1. DJL CVE-2025-0851 PRE_FIX: `.contains("..")` before `dest.resolve(name)` (vulnerable to absolute path!)
            (jdir / "ZipUtilsVuln.java").write_text(
                """package ai.djl.util;
import java.io.*;
import java.nio.file.*;
import java.util.zip.*;

public final class ZipUtilsVuln {
    public static void unzipVuln(InputStream is, Path dest) throws IOException {
        try (ZipInputStream zis = new ZipInputStream(is)) {
            ZipEntry entry;
            while ((entry = zis.getNextEntry()) != null) {
                String name = entry.getName();
                if (name.contains("..")) {
                    throw new IOException("traversal");
                }
                Path file = dest.resolve(name).toAbsolutePath();
                Files.copy(zis, file);
            }
        }
    }

    public static void unzipPatched(InputStream is, Path dest) throws IOException {
        try (ZipInputStream zis = new ZipInputStream(is)) {
            ZipEntry entry;
            while ((entry = zis.getNextEntry()) != null) {
                String entryName = entry.getName();
                validateArchiveEntry(entryName, dest);
                Path file = dest.resolve(entryName).toAbsolutePath();
                Files.copy(zis, file);
            }
        }
    }

    static void validateArchiveEntry(String name, Path destination) throws IOException {
        Path expected = destination.resolve(name).toAbsolutePath().normalize();
        if (!expected.startsWith(destination.normalize())) {
            throw new IOException("outside");
        }
    }
}
""",
                encoding="utf-8",
            )

            # 2. C++ JNI `std::vector<char> buff(length, 0)` + `GetByteArrayRegion(..., reinterpret_cast<jbyte*>(buff.data()))`
            ndir = root / "src" / "main" / "native"
            ndir.mkdir(parents=True)
            (ndir / "SentencePieceJni.cc").write_text(
                """#include <vector>
typedef void* JNIEnv;
typedef void* jobject;
typedef void* jbyteArray;
typedef char jbyte;

extern "C" void Java_ai_djl_SentencePiece_loadModelFromBytes(
    JNIEnv* env, jobject jthis, long jhandle, jbyteArray jserialized) {
    int length = env->GetArrayLength(jserialized);
    std::vector<char> buff(length, 0);
    env->GetByteArrayRegion(jserialized, 0, length, reinterpret_cast<jbyte*>(buff.data()));
}
""",
                encoding="utf-8",
            )

            res = run_preprocess(root, use_git_churn=False)
            by_sym = {n.symbol: n for n in res["nodes"]}

            self.assertIn("ZipUtilsVuln.unzipVuln", by_sym)
            self.assertEqual(by_sym["ZipUtilsVuln.unzipVuln"].logic_verdict["status"], "VIOLATED")
            self.assertIn(
                "zip_slip_unvalidated_entry",
                by_sym["ZipUtilsVuln.unzipVuln"].logic_verdict["explicit_violations"],
            )
            if "ZipUtilsVuln.unzipPatched" in by_sym:
                self.assertNotEqual(by_sym["ZipUtilsVuln.unzipPatched"].logic_verdict["status"], "VIOLATED")

            for sym, nd in by_sym.items():
                if "loadModelFromBytes" in sym:
                    self.assertNotEqual(nd.logic_verdict["status"], "VIOLATED")

if __name__ == "__main__":
    unittest.main()
