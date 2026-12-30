from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import hnuhound
from hnuhound.cli import run_preprocess
from hnuhound.rust_bridge import get_rust_backend_info


class TestV2110IrV3StrTaintClosures(unittest.TestCase):
    """v2.12.0 IR v3 verification: StrAbstractVal, TaintProfile selective masking, and MakeClosure/CallbackEffect."""

    def _run_both_backends(self, root: Path) -> tuple[dict, dict]:
        res_rust = run_preprocess(root)
        with patch.dict(os.environ, {"HNUHOUND_DISABLE_RUST": "1"}):
            res_py = run_preprocess(root)
        return res_rust, res_py

    def test_version_is_2_11_0(self) -> None:
        self.assertIn(hnuhound.__version__, ("2.12.0", "2.13.0", "2.14.0", "2.15.0", "2.16.0", "2.17.0", "3.0.0-alpha.4"))
        info = get_rust_backend_info()
        if info and info.get("available"):
            self.assertIn(info.get("version"), ("2.12.0", "2.13.0", "2.14.0", "2.15.0", "2.16.0", "2.17.0", "3.0.0-alpha.4"))

    def test_str_abstract_val_url_host_lock_vs_subdomain_hijack_and_js_eval(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pkg_dir = root / "app" / "src" / "main" / "java" / "com" / "acme" / "web"
            pkg_dir.mkdir(parents=True)
            (root / "app" / "src" / "main" / "AndroidManifest.xml").write_text(
                """<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.acme.web">
  <application>
    <activity android:name=".LockedUrlActivity" android:exported="true" />
    <activity android:name=".HijackablePrefixActivity" android:exported="true" />
    <activity android:name=".JsEvalActivity" android:exported="true" />
  </application>
</manifest>
""",
                encoding="utf-8",
            )
            (pkg_dir / "WebLoader.java").write_text(
                """package com.acme.web;
import android.webkit.WebView;

public class WebLoader {
    public static void nav(WebView wv, String targetUrl) {
        wv.loadUrl(targetUrl);
    }
    public static void evalJs(WebView wv, String script) {
        wv.evaluateJavascript(script, null);
    }
}
""",
                encoding="utf-8",
            )
            # 1) Authority-closed HTTPS prefix `"https://api.acme.com/v1/" + itemId` locks host -> safe for loadUrl
            (pkg_dir / "LockedUrlActivity.java").write_text(
                """package com.acme.web;
import android.app.Activity;
import android.os.Bundle;
import android.webkit.WebView;

public class LockedUrlActivity extends Activity {
    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        String itemId = getIntent().getStringExtra("id");
        String url = "https://api.acme.com/v1/" + itemId;
        WebLoader.nav(new WebView(this), url);
    }
}
""",
                encoding="utf-8",
            )
            # 2) Missing trailing slash `"https://api.acme.com" + suffix` allows `.evil.com` / `@evil.com` hijack -> VIOLATED
            (pkg_dir / "HijackablePrefixActivity.java").write_text(
                """package com.acme.web;
import android.app.Activity;
import android.os.Bundle;
import android.webkit.WebView;

public class HijackablePrefixActivity extends Activity {
    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        String suffix = getIntent().getStringExtra("suffix");
        String url = "https://api.acme.com" + suffix;
        WebLoader.nav(new WebView(this), url);
    }
}
""",
                encoding="utf-8",
            )
            # 3) Even with locked URL prefix, evaluateJavascript is JS execution (not URL navigation) -> VIOLATED
            (pkg_dir / "JsEvalActivity.java").write_text(
                """package com.acme.web;
import android.app.Activity;
import android.os.Bundle;
import android.webkit.WebView;

public class JsEvalActivity extends Activity {
    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        String payload = getIntent().getStringExtra("p");
        String code = "https://api.acme.com/v1/" + payload;
        WebLoader.evalJs(new WebView(this), code);
    }
}
""",
                encoding="utf-8",
            )

            for label, res in zip(("rust", "python"), self._run_both_backends(root)):
                by_sym = {n.symbol: n for n in res["nodes"]}
                self.assertNotEqual(
                    by_sym["LockedUrlActivity.onCreate"].logic_verdict["status"],
                    "VIOLATED",
                    f"[{label}] Authority-locked https://api.acme.com/v1/ prefix must block loadUrl taint alert",
                )
                self.assertEqual(
                    by_sym["HijackablePrefixActivity.onCreate"].logic_verdict["status"],
                    "VIOLATED",
                    f"[{label}] Unclosed https://api.acme.com prefix without '/' must remain VIOLATED",
                )
                self.assertEqual(
                    by_sym["JsEvalActivity.onCreate"].logic_verdict["status"],
                    "VIOLATED",
                    f"[{label}] url_host_locked must never suppress evaluateJavascript",
                )

    def test_str_abstract_val_explicit_intent_component_lock_vs_uri_grant_and_dynamic_redirect(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pkg_dir = root / "app" / "src" / "main" / "java" / "com" / "acme" / "nav"
            pkg_dir.mkdir(parents=True)
            (root / "app" / "src" / "main" / "AndroidManifest.xml").write_text(
                """<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.acme.nav">
  <application>
    <activity android:name=".SearchRouterActivity" android:exported="true" />
    <activity android:name=".UriGrantRedirectActivity" android:exported="true" />
    <activity android:name=".DynamicRedirectActivity" android:exported="true" />
    <activity android:name=".MainActivity" android:exported="false" />
  </application>
</manifest>
""",
                encoding="utf-8",
            )
            (pkg_dir / "MainActivity.java").write_text(
                """package com.acme.nav;
import android.app.Activity;
public class MainActivity extends Activity {}
""",
                encoding="utf-8",
            )
            (pkg_dir / "NavigationHelper.java").write_text(
                """package com.acme.nav;
import android.content.Context;
import android.content.Intent;

public class NavigationHelper {
    public static void openSearch(Context ctx, int serviceId, String searchString) {
        Intent mIntent = new Intent(ctx, MainActivity.class);
        mIntent.putExtra("key_service_id", serviceId);
        mIntent.putExtra("key_search_string", searchString);
        ctx.startActivity(mIntent);
    }

    public static void launchTarget(Context ctx, Intent next) {
        ctx.startActivity(next);
    }
}
""",
                encoding="utf-8",
            )
            # 1) Explicit `new Intent(ctx, MainActivity.class)` + `putExtra` -> safe from Intent Redirection!
            (pkg_dir / "SearchRouterActivity.java").write_text(
                """package com.acme.nav;
import android.app.Activity;
import android.os.Bundle;

public class SearchRouterActivity extends Activity {
    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        int sid = getIntent().getIntExtra("sid", 0);
        String q = getIntent().getStringExtra("q");
        NavigationHelper.openSearch(this, sid, q);
    }
}
""",
                encoding="utf-8",
            )
            # 2) Explicit class + `FLAG_GRANT_READ_URI_PERMISSION` + untrusted URI -> VIOLATED!
            (pkg_dir / "UriGrantRedirectActivity.java").write_text(
                """package com.acme.nav;
import android.app.Activity;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;

public class UriGrantRedirectActivity extends Activity {
    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        Uri u = getIntent().getData();
        Intent next = new Intent(this, MainActivity.class);
        next.setData(u);
        next.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
        NavigationHelper.launchTarget(this, next);
    }
}
""",
                encoding="utf-8",
            )
            # 3) Dynamic `setClassName(pkg, untrustedCls)` unlocks explicit component -> VIOLATED!
            (pkg_dir / "DynamicRedirectActivity.java").write_text(
                """package com.acme.nav;
import android.app.Activity;
import android.content.Intent;
import android.os.Bundle;

public class DynamicRedirectActivity extends Activity {
    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        String targetCls = getIntent().getStringExtra("cls");
        Intent next = new Intent(this, MainActivity.class);
        next.setClassName("com.acme.nav", targetCls);
        NavigationHelper.launchTarget(this, next);
    }
}
""",
                encoding="utf-8",
            )

            for label, res in zip(("rust", "python"), self._run_both_backends(root)):
                by_sym = {n.symbol: n for n in res["nodes"]}
                if "SearchRouterActivity.onCreate" in by_sym:
                    self.assertNotEqual(
                        by_sym["SearchRouterActivity.onCreate"].logic_verdict["status"],
                        "VIOLATED",
                        f"[{label}] Explicit MainActivity.class Intent must not trigger Intent Redirection FP",
                    )
                if "NavigationHelper.openSearch" in by_sym:
                    self.assertNotEqual(
                        by_sym["NavigationHelper.openSearch"].logic_verdict["status"],
                        "VIOLATED",
                        f"[{label}] NavigationHelper.openSearch must not be marked VIOLATED",
                    )
                self.assertEqual(
                    by_sym["UriGrantRedirectActivity.onCreate"].logic_verdict["status"],
                    "VIOLATED",
                    f"[{label}] FLAG_GRANT_READ_URI_PERMISSION must override component lock",
                )
                self.assertEqual(
                    by_sym["DynamicRedirectActivity.onCreate"].logic_verdict["status"],
                    "VIOLATED",
                    f"[{label}] Non-constant setClassName must unlock component lock",
                )

    def test_taint_profile_throwing_coercion_vs_truncating_atoi_and_selective_encoders(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pkg_dir = root / "app" / "src" / "main" / "java" / "com" / "acme" / "profile"
            cpp_dir = root / "app" / "src" / "main" / "cpp"
            pkg_dir.mkdir(parents=True)
            cpp_dir.mkdir(parents=True)
            (root / "app" / "src" / "main" / "AndroidManifest.xml").write_text(
                """<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.acme.profile">
  <application>
    <activity android:name=".NumericCoercedFileActivity" android:exported="true" />
    <activity android:name=".HtmlEscapedWebActivity" android:exported="true" />
    <activity android:name=".HtmlEscapedUrlBugActivity" android:exported="true" />
    <activity android:name=".StrictRegexFileActivity" android:exported="true" />
  </application>
</manifest>
""",
                encoding="utf-8",
            )
            (pkg_dir / "FileSinkHelper.java").write_text(
                """package com.acme.profile;
import java.io.FileInputStream;
import android.webkit.WebView;

public class FileSinkHelper {
    public static void openPath(String p) throws Exception {
        new FileInputStream(p);
    }
    public static void renderHtml(WebView wv, String html) {
        wv.loadData(html, "text/html", "UTF-8");
    }
    public static void navUrl(WebView wv, String u) {
        wv.loadUrl(u);
    }
}
""",
                encoding="utf-8",
            )
            # 1) `Integer.parseInt(rawId)` throws on any non-digit -> dominated `rawId` has CHAR_DANGER_NONE
            (pkg_dir / "NumericCoercedFileActivity.java").write_text(
                """package com.acme.profile;
import android.app.Activity;
import android.os.Bundle;

public class NumericCoercedFileActivity extends Activity {
    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        String rawId = getIntent().getStringExtra("id");
        int parsed = Integer.parseInt(rawId);
        try {
            FileSinkHelper.openPath("/data/records/" + rawId + "_" + parsed);
        } catch (Exception ignored) {}
    }
}
""",
                encoding="utf-8",
            )
            # 2) `Html.escapeHtml(x)` clears CHAR_DANGER_HTML_JS -> safe for `loadData`, STILL unsafe for `loadUrl`!
            (pkg_dir / "HtmlEscapedWebActivity.java").write_text(
                """package com.acme.profile;
import android.app.Activity;
import android.os.Bundle;
import android.text.Html;
import android.webkit.WebView;

public class HtmlEscapedWebActivity extends Activity {
    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        String raw = getIntent().getStringExtra("msg");
        String safeHtml = Html.escapeHtml(raw);
        FileSinkHelper.renderHtml(new WebView(this), safeHtml);
    }
}
""",
                encoding="utf-8",
            )
            (pkg_dir / "HtmlEscapedUrlBugActivity.java").write_text(
                """package com.acme.profile;
import android.app.Activity;
import android.os.Bundle;
import android.text.Html;
import android.webkit.WebView;

public class HtmlEscapedUrlBugActivity extends Activity {
    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        String rawUrl = getIntent().getStringExtra("u");
        String stillBadUrl = Html.escapeHtml(rawUrl);
        FileSinkHelper.navUrl(new WebView(this), stillBadUrl);
    }
}
""",
                encoding="utf-8",
            )
            # 3) Strict regex allowlist `^[A-Za-z0-9_-]+$` blocks path traversal
            (pkg_dir / "StrictRegexFileActivity.java").write_text(
                """package com.acme.profile;
import android.app.Activity;
import android.os.Bundle;

public class StrictRegexFileActivity extends Activity {
    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        String slug = getIntent().getStringExtra("slug");
        if (!slug.matches("^[A-Za-z0-9_-]+$")) {
            return;
        }
        try {
            FileSinkHelper.openPath("/data/items/" + slug);
        } catch (Exception ignored) {}
    }
}
""",
                encoding="utf-8",
            )

            for label, res in zip(("rust", "python"), self._run_both_backends(root)):
                by_sym = {n.symbol: n for n in res["nodes"]}
                self.assertNotEqual(
                    by_sym["NumericCoercedFileActivity.onCreate"].logic_verdict["status"],
                    "VIOLATED",
                    f"[{label}] Integer.parseInt must refine dominated rawId against PathFileIo",
                )
                self.assertNotEqual(
                    by_sym["HtmlEscapedWebActivity.onCreate"].logic_verdict["status"],
                    "VIOLATED",
                    f"[{label}] Html.escapeHtml must clear CHAR_DANGER_HTML_JS for loadData",
                )
                self.assertEqual(
                    by_sym["HtmlEscapedUrlBugActivity.onCreate"].logic_verdict["status"],
                    "VIOLATED",
                    f"[{label}] Html.escapeHtml must NOT clear CHAR_DANGER_URL_SCHEME_HOST for loadUrl",
                )
                self.assertNotEqual(
                    by_sym["StrictRegexFileActivity.onCreate"].logic_verdict["status"],
                    "VIOLATED",
                    f"[{label}] Strict ^[A-Za-z0-9_-]+$ regex guard must clear path injection taint",
                )

        # Standalone C test: non-throwing `atoi(raw)` must NOT sanitize `raw` for `system(raw)`,
        # while numeric `atoi(len_s)` STILL preserves `VULN_MASK_NUMERIC_ONLY` for 32-bit `malloc` overflow!
        with tempfile.TemporaryDirectory() as ctd:
            croot = Path(ctd)
            (croot / "native_atoi.c").write_text(
                """#include <stdlib.h>
#include <string.h>
#include <stdint.h>

void exec_helper(const char *s) {
    system(s);
}

int Java_com_acme_Native_truncatingAtoiCmd(void *env, void *thiz) {
    char *raw = getenv("UNTRUSTED_CMD");
    int prefix_num = atoi(raw);
    if (prefix_num > 0) {
        exec_helper(raw);
    }
    return prefix_num;
}

int Java_com_acme_Native_numericAtoiAllocOverflow(void *env, void *thiz, const char *src) {
    char *raw_n = getenv("UNTRUSTED_COUNT");
    uint32_t n = (uint32_t)atoi(raw_n);
    char *buf = (char *)malloc(n * 8);
    memcpy(buf, src, n * 8);
    return 0;
}
""",
                encoding="utf-8",
            )
            for label, res_c in zip(("rust", "python"), self._run_both_backends(croot)):
                by_sym_c = {n.symbol: n for n in res_c["nodes"]}
                self.assertEqual(
                    by_sym_c["native_atoi::Java_com_acme_Native_truncatingAtoiCmd"].logic_verdict["status"],
                    "VIOLATED",
                    f"[{label}] Non-throwing atoi(raw) must NEVER sanitize original string `raw`",
                )
                ovf_node = by_sym_c["native_atoi::Java_com_acme_Native_numericAtoiAllocOverflow"]
                self.assertEqual(
                    ovf_node.logic_verdict["status"],
                    "VIOLATED",
                    f"[{label}] Numeric-only mask from atoi must still trigger 32-bit malloc/memcpy overflow",
                )
                self.assertIn(
                    "ir_ssa_integer_overflow_alloc",
                    ovf_node.logic_verdict["explicit_violations"],
                )

    def test_make_closure_upvalue_capture_dead_lambda_and_method_ref_hof_callbacks(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pkg_dir = root / "app" / "src" / "main" / "java" / "com" / "acme" / "closures"
            pkg_dir.mkdir(parents=True)
            (root / "app" / "src" / "main" / "AndroidManifest.xml").write_text(
                """<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.acme.closures">
  <application>
    <activity android:name=".AsyncLambdaExecActivity" android:exported="true" />
    <activity android:name=".DeadLambdaSafeActivity" android:exported="true" />
    <activity android:name=".MethodRefStreamSinkActivity" android:exported="true" />
    <activity android:name=".UserHofVulnerableActivity" android:exported="true" />
    <activity android:name=".UserHofSanitizedActivity" android:exported="true" />
  </application>
</manifest>
""",
                encoding="utf-8",
            )
            (pkg_dir / "ShellRunner.java").write_text(
                """package com.acme.closures;
import java.io.File;
import java.io.FileInputStream;
import java.util.function.Consumer;
import java.util.function.Function;

public class ShellRunner {
    public static void runCmd(String c) throws Exception {
        Runtime.getRuntime().exec(c);
    }

    public static void readPath(String p) throws Exception {
        new FileInputStream(p);
    }

    public static String canonicalizeInDir(String untrusted) throws Exception {
        File f = new File("/data/safe", untrusted);
        String canon = f.getCanonicalPath();
        if (!canon.startsWith("/data/safe/")) {
            throw new SecurityException("outside root");
        }
        return canon;
    }

    public static void applyAction(String payload, Consumer<String> action) {
        action.accept(payload);
    }

    public static String transformInput(String payload, Function<String, String> mapper) {
        return mapper.apply(payload);
    }
}
""",
                encoding="utf-8",
            )
            # 1) Async Executor Lambda capturing tainted upvalue `cmd` -> VIOLATED
            (pkg_dir / "AsyncLambdaExecActivity.java").write_text(
                """package com.acme.closures;
import android.app.Activity;
import android.os.Bundle;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public class AsyncLambdaExecActivity extends Activity {
    private final ExecutorService pool = Executors.newSingleThreadExecutor();

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        String cmd = getIntent().getStringExtra("cmd");
        pool.submit(() -> {
            try {
                ShellRunner.runCmd(cmd);
            } catch (Exception ignored) {}
        });
    }
}
""",
                encoding="utf-8",
            )
            # 2) Unused dead Lambda assigned to local variable but never invoked -> NOT VIOLATED
            (pkg_dir / "DeadLambdaSafeActivity.java").write_text(
                """package com.acme.closures;
import android.app.Activity;
import android.os.Bundle;

public class DeadLambdaSafeActivity extends Activity {
    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        String cmd = getIntent().getStringExtra("cmd");
        Runnable neverRun = () -> {
            try {
                ShellRunner.runCmd(cmd);
            } catch (Exception ignored) {}
        };
    }
}
""",
                encoding="utf-8",
            )
            # 3) Method Reference passed to `forEach(this::dispatchCmd)` -> VIOLATED
            (pkg_dir / "MethodRefStreamSinkActivity.java").write_text(
                """package com.acme.closures;
import android.app.Activity;
import android.os.Bundle;
import java.util.Optional;

public class MethodRefStreamSinkActivity extends Activity {
    private void dispatchCmd(String c) {
        try {
            ShellRunner.runCmd(c);
        } catch (Exception ignored) {}
    }

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        String raw = getIntent().getStringExtra("cmd");
        Optional.ofNullable(raw).ifPresent(this::dispatchCmd);
    }
}
""",
                encoding="utf-8",
            )
            # 4) User-defined HOF `ShellRunner.applyAction(raw, x -> ShellRunner.runCmd(x))` -> VIOLATED
            (pkg_dir / "UserHofVulnerableActivity.java").write_text(
                """package com.acme.closures;
import android.app.Activity;
import android.os.Bundle;

public class UserHofVulnerableActivity extends Activity {
    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        String raw = getIntent().getStringExtra("cmd");
        ShellRunner.applyAction(raw, x -> {
            try {
                ShellRunner.runCmd(x);
            } catch (Exception ignored) {}
        });
    }
}
""",
                encoding="utf-8",
            )
            # 5) User-defined HOF `ShellRunner.transformInput(rawPath, ShellRunner::canonicalizeInDir)` -> GUARDED!
            (pkg_dir / "UserHofSanitizedActivity.java").write_text(
                """package com.acme.closures;
import android.app.Activity;
import android.os.Bundle;

public class UserHofSanitizedActivity extends Activity {
    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        String rawPath = getIntent().getStringExtra("path");
        String safePath = ShellRunner.transformInput(rawPath, p -> {
            try {
                return ShellRunner.canonicalizeInDir(p);
            } catch (Exception e) {
                throw new RuntimeException(e);
            }
        });
        try {
            ShellRunner.readPath(safePath);
        } catch (Exception ignored) {}
    }
}
""",
                encoding="utf-8",
            )

            for label, res in zip(("rust", "python"), self._run_both_backends(root)):
                stats = ((res.get("theory") or {}).get("ir_ssa") or {}).get("stats") or {}
                if stats:
                    self.assertGreaterEqual(stats.get("closures_lowered", 0), 4, f"[{label}] Expected >=4 lowered closures")
                    self.assertGreaterEqual(stats.get("callback_summaries_inferred", 0), 2, f"[{label}] Expected >=2 inferred HOF callback summaries")
                by_sym = {n.symbol: n for n in res["nodes"]}
                self.assertEqual(
                    by_sym["AsyncLambdaExecActivity.onCreate"].logic_verdict["status"],
                    "VIOLATED",
                    f"[{label}] Async executor lambda capturing tainted upvalue must fire VIOLATED",
                )
                if "DeadLambdaSafeActivity.onCreate" in by_sym:
                    self.assertNotEqual(
                        by_sym["DeadLambdaSafeActivity.onCreate"].logic_verdict["status"],
                        "VIOLATED",
                        f"[{label}] Uninvoked dead lambda must NOT fire false positive",
                    )
                self.assertEqual(
                    by_sym["MethodRefStreamSinkActivity.onCreate"].logic_verdict["status"],
                    "VIOLATED",
                    f"[{label}] Optional.ifPresent(this::dispatchCmd) method reference must fire VIOLATED",
                )
                self.assertEqual(
                    by_sym["UserHofVulnerableActivity.onCreate"].logic_verdict["status"],
                    "VIOLATED",
                    f"[{label}] User-defined HOF callback sink must fire VIOLATED",
                )
                self.assertNotEqual(
                    by_sym["UserHofSanitizedActivity.onCreate"].logic_verdict["status"],
                    "VIOLATED",
                    f"[{label}] User-defined HOF callback sanitizer must propagate canonical path guard",
                )


if __name__ == "__main__":
    unittest.main()
