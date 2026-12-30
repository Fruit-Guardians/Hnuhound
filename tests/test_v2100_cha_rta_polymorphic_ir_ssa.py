"""v2.10.0 Java/Kotlin Class Hierarchy Analysis (CHA), Rapid Type Analysis (RTA) & XTA Polymorphic IR/SSA Tests.

Verifies in both Native Rust (`rust_ir_ssa`) and pure-Python fallback (`HNUHOUND_DISABLE_RUST=1`):
1. Multi-layer interface inheritance (`IJadxSecurity extends IJadxZipSecurity`), interface member fields
   (`private final IJadxZipSecurity zipSecurity`), 3-hop chained getters (`holder.getArgs().getSecurity()`),
   and `Disabled*` no-op stub filtering during Must-Guard intersection.
2. Polymorphic Must-Guard bypass detection (`SafeImpl` + live `WeakImpl` -> unguarded `VIOLATED`),
   RTA dead-code pruning (uninstantiated `DeadWeakImpl` pruned -> guarded), and 0-CFA/XTA concrete narrowing.
3. R8-obfuscated 1-char cross-package interface fields (`import com.acme.p2.a; private final a f10b;`)
   with exact FQCN resolution and zero cross-package `a` collisions.
4. Abstract base class template-method upward + downward polymorphic taint dispatch (`AbstractBase.executeTemplate -> Sub.runStep`).
5. Anonymous inner class (`new PayloadHandler() { ... }`) polymorphic taint dispatch.
"""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from hnuhound import __version__
from hnuhound.cli import run_preprocess
from hnuhound.rust_bridge import get_rust_backend_info


def _iter_modes():
    yield ("rust", {})
    yield ("python_fallback", {"HNUHOUND_DISABLE_RUST": "1"})


class TestV2100ChaRtaPolymorphicIrSsa(unittest.TestCase):
    def test_version_2_10_0(self) -> None:
        self.assertIn(__version__, ("2.10.0", "2.12.0", "2.13.0", "2.14.0", "2.15.0", "2.16.0", "2.17.0", "3.0.0-alpha.4"))
        info = get_rust_backend_info()
        if info and info.get("available"):
            self.assertIn(info.get("version"), ("2.10.0", "2.12.0", "2.13.0", "2.14.0", "2.15.0", "2.16.0", "2.17.0", "3.0.0-alpha.4"))

    def test_jadx_style_multilayer_interface_field_and_chained_getter_guard_propagation(self) -> None:
        for label, env_ov in _iter_modes():
            with patch.dict(os.environ, env_ov, clear=False), tempfile.TemporaryDirectory() as td:
                root = Path(td)
                p_zip = root / "com" / "acme" / "zip"
                p_api = root / "com" / "acme" / "api"
                p_impl = p_api / "impl"
                p_vis = root / "com" / "acme" / "visitors"
                for d in (p_zip, p_api, p_impl, p_vis):
                    d.mkdir(parents=True, exist_ok=True)

                (p_zip / "IJadxZipSecurity.java").write_text(
                    """package com.acme.zip;
public interface IJadxZipSecurity {
    boolean isValidEntryName(String entryName);
}
""",
                    encoding="utf-8",
                )
                (p_zip / "DisabledZipSecurity.java").write_text(
                    """package com.acme.zip;
public class DisabledZipSecurity implements IJadxZipSecurity {
    public static final DisabledZipSecurity INSTANCE = new DisabledZipSecurity();
    @Override
    public boolean isValidEntryName(String entryName) {
        return true;
    }
}
""",
                    encoding="utf-8",
                )
                (p_zip / "JadxZipSecurity.java").write_text(
                    """package com.acme.zip;
import java.nio.file.Path;
import java.nio.file.Paths;

public class JadxZipSecurity implements IJadxZipSecurity {
    private static final Path CWD = Paths.get(".").toAbsolutePath().normalize();

    @Override
    public boolean isValidEntryName(String entryName) {
        Path part = Paths.get(entryName).normalize();
        if (part.startsWith(CWD) || part.isAbsolute()) {
            return false;
        }
        Path resolved = CWD.resolve(part).normalize();
        if (resolved.startsWith(CWD)) {
            return true;
        }
        return false;
    }
}
""",
                    encoding="utf-8",
                )
                (p_api / "IJadxSecurity.java").write_text(
                    """package com.acme.api;
import com.acme.zip.IJadxZipSecurity;

public interface IJadxSecurity extends IJadxZipSecurity {
}
""",
                    encoding="utf-8",
                )
                (p_impl / "JadxSecurity.java").write_text(
                    """package com.acme.api.impl;
import com.acme.api.IJadxSecurity;
import com.acme.zip.DisabledZipSecurity;
import com.acme.zip.IJadxZipSecurity;
import com.acme.zip.JadxZipSecurity;

public class JadxSecurity implements IJadxSecurity {
    private final IJadxZipSecurity zipSecurity;

    public JadxSecurity(boolean secure) {
        this.zipSecurity = secure ? new JadxZipSecurity() : DisabledZipSecurity.INSTANCE;
    }

    @Override
    public boolean isValidEntryName(String entryName) {
        return zipSecurity.isValidEntryName(entryName);
    }
}
""",
                    encoding="utf-8",
                )
                (p_api / "JadxArgs.java").write_text(
                    """package com.acme.api;
import com.acme.api.impl.JadxSecurity;

public class JadxArgs {
    private IJadxSecurity security = new JadxSecurity(true);

    public IJadxSecurity getSecurity() {
        return security;
    }

    public void setSecurity(IJadxSecurity custom) {
        this.security = custom;
    }
}
""",
                    encoding="utf-8",
                )
                (p_api / "RootHolder.java").write_text(
                    """package com.acme.api;
public class RootHolder {
    private final JadxArgs args = new JadxArgs();

    public JadxArgs getArgs() {
        return args;
    }
}
""",
                    encoding="utf-8",
                )
                (p_vis / "SaveCodeVisitor.java").write_text(
                    """package com.acme.visitors;
import com.acme.api.RootHolder;
import java.io.File;
import java.io.FileOutputStream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

public class SaveCodeVisitor {
    private final RootHolder holder = new RootHolder();

    public void saveGuardedViaChainedGetters(ZipInputStream zis, File outDir) throws Exception {
        ZipEntry entry = zis.getNextEntry();
        String fileName = entry.getName();
        if (!holder.getArgs().getSecurity().isValidEntryName(fileName)) {
            return;
        }
        try (FileOutputStream fos = new FileOutputStream(new File(outDir, fileName))) {
            fos.write(1);
        }
    }

    public void saveUnguardedControl(ZipInputStream zis, File outDir) throws Exception {
        ZipEntry entry = zis.getNextEntry();
        String fileName = entry.getName();
        try (FileOutputStream fos = new FileOutputStream(new File(outDir, fileName))) {
            fos.write(1);
        }
    }
}
""",
                    encoding="utf-8",
                )

                res = run_preprocess(root, use_git_churn=False)
                ir_stats = ((res.get("theory") or {}).get("ir_ssa") or {}).get("stats") or {}
                self.assertGreaterEqual(ir_stats.get("polymorphic_types_indexed", 0), 2, msg=label)
                self.assertGreaterEqual(ir_stats.get("cha_rta_call_edges", 0), 2, msg=label)

                by_sym = {f"{n.class_name}.{n.method_name}": n for n in res["nodes"]}
                guarded = by_sym["SaveCodeVisitor.saveGuardedViaChainedGetters"]
                unguarded = by_sym["SaveCodeVisitor.saveUnguardedControl"]

                self.assertIn("path", guarded.context.get("ir_ssa_verified_guards", []), msg=label)
                self.assertNotEqual(guarded.logic_verdict["status"], "VIOLATED", msg=label)
                self.assertEqual(unguarded.logic_verdict["status"], "VIOLATED", msg=label)
                self.assertGreater(unguarded.priority_score, guarded.priority_score + 20.0, msg=label)

    def test_polymorphic_must_guard_bypass_vs_rta_dead_pruning_vs_0cfa_safe(self) -> None:
        for label, env_ov in _iter_modes():
            with patch.dict(os.environ, env_ov, clear=False), tempfile.TemporaryDirectory() as td:
                root = Path(td)
                pkg = root / "com" / "acme" / "poly"
                pkg.mkdir(parents=True, exist_ok=True)

                # Case A: Both SafePolicy and WeakPolicy are instantiated (`new`) -> Must-Guard intersection is empty!
                (pkg / "LiveBypassSuite.java").write_text(
                    """package com.acme.poly;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

interface ArchiveGuard {
    void verifyPath(File baseDir, File candidate) throws IOException;
}

class CanonicalArchiveGuard implements ArchiveGuard {
    @Override
    public void verifyPath(File baseDir, File candidate) throws IOException {
        String canonBase = baseDir.getCanonicalPath() + File.separator;
        String canonCand = candidate.getCanonicalPath();
        if (!canonCand.startsWith(canonBase)) {
            throw new IOException("traversal");
        }
    }
}

class PermissiveArchiveGuard implements ArchiveGuard {
    @Override
    public void verifyPath(File baseDir, File candidate) throws IOException {
        if (candidate.getName().isEmpty()) {
            throw new IOException("empty");
        }
    }
}

public class LiveBypassSuite {
    private ArchiveGuard injectedGuard;

    public void initBoth(boolean fastMode) {
        this.injectedGuard = fastMode ? new PermissiveArchiveGuard() : new CanonicalArchiveGuard();
    }

    public void extractPolymorphicBypassable(ZipInputStream zis, File destDir) throws Exception {
        ZipEntry e = zis.getNextEntry();
        File target = new File(destDir, e.getName());
        injectedGuard.verifyPath(destDir, target);
        try (FileOutputStream fos = new FileOutputStream(target)) {
            fos.write(0);
        }
    }

    public void extractConcrete0CfaSafe(ZipInputStream zis, File destDir) throws Exception {
        ZipEntry e = zis.getNextEntry();
        File target = new File(destDir, e.getName());
        ArchiveGuard localSafe = new CanonicalArchiveGuard();
        localSafe.verifyPath(destDir, target);
        try (FileOutputStream fos = new FileOutputStream(target)) {
            fos.write(0);
        }
    }
}
""",
                    encoding="utf-8",
                )

                res_bypass = run_preprocess(root, use_git_churn=False)
                by_sym = {f"{n.class_name}.{n.method_name}": n for n in res_bypass["nodes"]}
                poly_node = by_sym["LiveBypassSuite.extractPolymorphicBypassable"]
                cfa_safe_node = by_sym["LiveBypassSuite.extractConcrete0CfaSafe"]

                self.assertNotIn("path", poly_node.context.get("ir_ssa_verified_guards", []), msg=label)
                self.assertEqual(poly_node.logic_verdict["status"], "VIOLATED", msg=label)
                self.assertIn("path", cfa_safe_node.context.get("ir_ssa_verified_guards", []), msg=label)
                self.assertNotEqual(cfa_safe_node.logic_verdict["status"], "VIOLATED", msg=label)

            # Case B: Weak implementation exists in repo as dead uninstantiated code; only Safe impl is `new`-ed -> RTA prunes dead impl!
            with patch.dict(os.environ, env_ov, clear=False), tempfile.TemporaryDirectory() as td2:
                root2 = Path(td2)
                pkg2 = root2 / "com" / "acme" / "rta"
                pkg2.mkdir(parents=True, exist_ok=True)
                (pkg2 / "RtaPrunedSuite.java").write_text(
                    """package com.acme.rta;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

interface PathChecker {
    void check(File dir, File out) throws IOException;
}

class RealCanonicalChecker implements PathChecker {
    @Override
    public void check(File dir, File out) throws IOException {
        if (!out.getCanonicalPath().startsWith(dir.getCanonicalPath() + File.separator)) {
            throw new IOException("zip slip");
        }
    }
}

class DeadLegacyUninstantiatedChecker implements PathChecker {
    @Override
    public void check(File dir, File out) throws IOException {
        // Never instantiated anywhere in the codebase!
    }
}

public class RtaPrunedSuite {
    private PathChecker checker;

    public void wireProduction() {
        this.checker = new RealCanonicalChecker();
    }

    public void setCustom(PathChecker c) {
        this.checker = c;
    }

    public void extractRtaGuarded(ZipInputStream zis, File destDir) throws Exception {
        ZipEntry e = zis.getNextEntry();
        File out = new File(destDir, e.getName());
        checker.check(destDir, out);
        try (FileOutputStream fos = new FileOutputStream(out)) {
            fos.write(1);
        }
    }
}
""",
                    encoding="utf-8",
                )
                res_rta = run_preprocess(root2, use_git_churn=False)
                by_sym2 = {f"{n.class_name}.{n.method_name}": n for n in res_rta["nodes"]}
                rta_node = by_sym2["RtaPrunedSuite.extractRtaGuarded"]
                self.assertIn("path", rta_node.context.get("ir_ssa_verified_guards", []), msg=label)
                self.assertNotEqual(rta_node.logic_verdict["status"], "VIOLATED", msg=label)

    def test_r8_obfuscated_1char_cross_package_interface_field_taint_dispatch_without_collision(self) -> None:
        for label, env_ov in _iter_modes():
            with patch.dict(os.environ, env_ov, clear=False), tempfile.TemporaryDirectory() as td:
                root = Path(td)
                p1 = root / "com" / "acme" / "p1"
                p2 = root / "com" / "acme" / "p2"
                p9 = root / "com" / "acme" / "p9"
                for d in (p1, p2, p9):
                    d.mkdir(parents=True, exist_ok=True)

                # Package p2: vulnerable 1-char interface `a` and implementation `c` executing Runtime.exec
                (p2 / "a.java").write_text(
                    """package com.acme.p2;
public interface a {
    void m(String s) throws Exception;
}
""",
                    encoding="utf-8",
                )
                (p2 / "c.java").write_text(
                    """package com.acme.p2;
public class c implements a {
    @Override
    public void m(String s) throws Exception {
        Runtime.getRuntime().exec(s);
    }
}
""",
                    encoding="utf-8",
                )

                # Package p9: colliding 1-char interface `a` and completely benign implementation `z`
                (p9 / "a.java").write_text(
                    """package com.acme.p9;
public interface a {
    void m(String s);
}
""",
                    encoding="utf-8",
                )
                (p9 / "z.java").write_text(
                    """package com.acme.p9;
public class z implements a {
    @Override
    public void m(String s) {
        int len = s.length();
    }
}
""",
                    encoding="utf-8",
                )

                (p1 / "VulnBridgeActivity.java").write_text(
                    """package com.acme.p1;
import android.app.Activity;
import com.acme.p2.a;
import com.acme.p2.c;

public class VulnBridgeActivity extends Activity {
    private final a f10b = new c();

    public void onCreate() throws Exception {
        String cmd = getIntent().getStringExtra("cmd");
        this.f10b.m(cmd);
    }
}
""",
                    encoding="utf-8",
                )
                (p1 / "SafeBridgeActivity.java").write_text(
                    """package com.acme.p1;
import android.app.Activity;
import com.acme.p9.a;
import com.acme.p9.z;

public class SafeBridgeActivity extends Activity {
    private final a f10b = new z();

    public void onCreate() {
        String note = getIntent().getStringExtra("note");
        this.f10b.m(note);
    }
}
""",
                    encoding="utf-8",
                )

                res = run_preprocess(root, use_git_churn=False)
                by_sym = {f"{n.class_name}.{n.method_name}": n for n in res["nodes"]}
                self.assertIn("VulnBridgeActivity.onCreate", by_sym, msg=label)
                vuln_n = by_sym["VulnBridgeActivity.onCreate"]
                self.assertEqual(vuln_n.logic_verdict["status"], "VIOLATED", msg=label)
                self.assertIn(
                    "ir_ssa_multihop_taint_to_sink",
                    vuln_n.context.get("ir_ssa_explicit_violations", []),
                    msg=label,
                )
                if "SafeBridgeActivity.onCreate" in by_sym:
                    self.assertNotEqual(
                        by_sym["SafeBridgeActivity.onCreate"].logic_verdict["status"],
                        "VIOLATED",
                        msg=label,
                    )

    def test_abstract_template_method_and_anonymous_inner_class_taint_dispatch(self) -> None:
        for label, env_ov in _iter_modes():
            with patch.dict(os.environ, env_ov, clear=False), tempfile.TemporaryDirectory() as td:
                root = Path(td)
                pkg = root / "com" / "acme" / "tmpl"
                pkg.mkdir(parents=True, exist_ok=True)

                (pkg / "AbstractJobProcessor.java").write_text(
                    """package com.acme.tmpl;
public abstract class AbstractJobProcessor {
    protected abstract void executeStep(String payload) throws Exception;

    public void runTemplate(String input) throws Exception {
        executeStep(input);
    }
}
""",
                    encoding="utf-8",
                )
                (pkg / "ShellJobProcessor.java").write_text(
                    """package com.acme.tmpl;
public class ShellJobProcessor extends AbstractJobProcessor {
    @Override
    protected void executeStep(String payload) throws Exception {
        Runtime.getRuntime().exec(payload);
    }
}
""",
                    encoding="utf-8",
                )
                (pkg / "PayloadCallback.java").write_text(
                    """package com.acme.tmpl;
public interface PayloadCallback {
    void onPayload(String data) throws Exception;
}
""",
                    encoding="utf-8",
                )
                (pkg / "DispatchActivity.java").write_text(
                    """package com.acme.tmpl;
import android.app.Activity;

public class DispatchActivity extends Activity {
    private final AbstractJobProcessor processor = new ShellJobProcessor();

    public void onCreate() throws Exception {
        String raw = getIntent().getStringExtra("job");
        processor.runTemplate(raw);
    }

    public void onNewIntent() throws Exception {
        String dyn = getIntent().getStringExtra("dyn");
        PayloadCallback cb = new PayloadCallback() {
            @Override
            public void onPayload(String data) throws Exception {
                Runtime.getRuntime().exec(data);
            }
        };
        cb.onPayload(dyn);
    }
}
""",
                    encoding="utf-8",
                )

                res = run_preprocess(root, use_git_churn=False)
                by_sym = {f"{n.class_name}.{n.method_name}": n for n in res["nodes"]}
                self.assertEqual(by_sym["DispatchActivity.onCreate"].logic_verdict["status"], "VIOLATED", msg=label)
                self.assertEqual(by_sym["DispatchActivity.onNewIntent"].logic_verdict["status"], "VIOLATED", msg=label)


if __name__ == "__main__":
    unittest.main()
