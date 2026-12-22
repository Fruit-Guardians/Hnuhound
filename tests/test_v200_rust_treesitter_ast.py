"""Unit tests for Hnuhound v2.0.0 Native Rust + Tree-sitter AST Engine.

Verifies genuine AST parsing capabilities across Java, C, C++, JS/TS, and PHP
that defeat regex/brace-stack chunkers, while keeping pure-Python fallback green.
"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from hnuhound.cli import run_preprocess
from hnuhound.rust_bridge import get_rust_backend_info, rust_ast_extract_files, rust_scan_callsites
from hnuhound.symbol_table import build_repo_symbol_table


class TestV200RustTreeSitterAst(unittest.TestCase):
    def _require_rust_ast(self) -> dict:
        info = get_rust_backend_info()
        if info is None or info.get("ast") != "tree-sitter":
            self.skipTest("v2.0.0 Rust tree-sitter native library not active (HNUHOUND_DISABLE_RUST=1 or unbuilt)")
        return info

    def test_cpp_raw_strings_comments_and_multiline_templates(self) -> None:
        self._require_rust_ast()
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp)
            (src / "archive_mgr.cpp").write_text(
                """
/*
void FakeCommentedFunc(const char *p) {
    system(p);
    memcpy(dst, p, 128);
}
*/
const char *kUsageDoc = R"(
void FakeRawStringFunc(const char *p) {
    system(p);
    open(p, 0);
}
)";

void CleanFunctionWithCommentedSink(const char *p) {
    // system(p);
    /* memcpy(buf, p, len); */
    const char *doc = R"(system(p);)";
    (void)doc;
    (void)p;
}

template <typename T>
std::map<std::string, std::vector<T>>
ArchiveMgr::ExtractTemplate(const std::string &path) {
    // Fake commented call
    open(path.c_str(), O_RDWR);
    return {};
}
""",
                encoding="utf-8",
            )
            res = run_preprocess(src, languages="cpp", use_git_churn=False, cegar_rounds=1)
            self.assertEqual(res["theory"]["parser_backend"], "rust_tree_sitter(java,c,cpp,js,ts,php)")
            self.assertTrue(res["theory"]["symbol_table"]["engine"].startswith("rust-tree-sitter-rayon("))
            self.assertGreaterEqual(res["theory"]["symbol_table"]["tree_sitter_files"], 1)

            syms = {n.symbol for n in res["nodes"]}
            self.assertIn("ArchiveMgr::ExtractTemplate", syms)
            self.assertNotIn("FakeCommentedFunc", {n.method_name for n in res["nodes"]})
            self.assertNotIn("FakeRawStringFunc", {n.method_name for n in res["nodes"]})
            self.assertNotIn("CleanFunctionWithCommentedSink", {n.method_name for n in res["nodes"]})

    def test_cpp_crtp_ipc_inheritance_and_ast_callgraph_ignores_comments(self) -> None:
        self._require_rust_ast()
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp)
            (src / "istorage.h").write_text(
                """
class IStorageService {
public:
    virtual int32_t ExtractPayload(const std::string &p) = 0;
};
class StorageServiceHost : public IRemoteStub<IStorageService> {
public:
    int32_t ExtractPayload(const std::string &p) override;
};
class StorageServiceProxy : public IRemoteProxy<IStorageService> {
public:
    int32_t ExtractPayload(const std::string &p) override;
};
""",
                encoding="utf-8",
            )
            (src / "storage_host.cpp").write_text(
                """
int32_t StorageServiceHost::ExtractPayload(const std::string &p) {
    return open(p.c_str(), O_RDWR);
}
int32_t StorageServiceHost::UnrelatedEntry(MessageParcel &data) {
    std::string x = data.ReadString();
    // ExtractPayload(x);  <-- commented out, must NOT create call edge!
    const char *s = "ExtractPayload(x)";
    (void)s;
    return 0;
}
""",
                encoding="utf-8",
            )
            st = build_repo_symbol_table(src, ["istorage.h", "storage_host.cpp"])
            self.assertTrue(st.engine.startswith("rust-tree-sitter-rayon("))
            self.assertIn("IStorageService", st.class_subclasses)
            self.assertIn("StorageServiceHost", st.class_subclasses["IStorageService"])
            concretes = st.resolve_concrete_implementations("IStorageService", exclude_proxies=True)
            self.assertIn("StorageServiceHost", concretes)
            self.assertNotIn("StorageServiceProxy", concretes)

            res = run_preprocess(src, languages="cpp", use_git_churn=False, cegar_rounds=1)
            by_sym = {n.symbol: n for n in res["nodes"]}
            unrel = by_sym["StorageServiceHost::UnrelatedEntry"]
            callees = [c["symbol"] for c in (unrel.context.get("call_graph") or {}).get("risky_callees", [])]
            self.assertNotIn(
                "StorageServiceHost::ExtractPayload",
                callees,
                f"Commented/string call must NOT create call-graph edge: {callees}",
            )

    def test_java_anonymous_class_field_lambda_static_init_and_ast_const_callsites(self) -> None:
        self._require_rust_ast()
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp)
            pkg = src / "com" / "acme" / "web"
            pkg.mkdir(parents=True)
            (pkg / "PortalActivity.java").write_text(
                """package com.acme.web;

public class PortalActivity {
    static {
        Runtime.getRuntime().exec("init_probe");
    }

    private final java.util.function.Consumer<String> loader = url -> {
        webView.loadUrl(url);
    };

    @SuppressWarnings({"unchecked", "rawtypes"})
    @GetMapping("/portal")
    public void openPortal(String url) {
        webView.setWebViewClient(new android.webkit.WebViewClient() {
            @Override
            public void onReceivedSslError(WebView v, SslErrorHandler h, SslError e) {
                h.proceed();
            }
        });
    }

    public void constOnlyHelper(String domain) {
        // constOnlyHelper(userInput);
        String fake = "constOnlyHelper(userInput)";
        db.rawQuery("SELECT * FROM t WHERE host = '" + domain + "'", null);
    }

    public void safeCaller() {
        constOnlyHelper("api.acme.internal");
    }

    public void cleanCommentedMethod(String x) {
        // Runtime.getRuntime().exec(x);
    }
}
""",
                encoding="utf-8",
            )
            res = run_preprocess(src, languages="java", use_git_churn=False, cegar_rounds=1)
            by_sym = {n.symbol: n for n in res["nodes"]}
            self.assertIn("PortalActivity.<clinit>", by_sym)
            self.assertIn("PortalActivity.loader$lambda", by_sym)
            self.assertIn("PortalActivity$WebViewClient.onReceivedSslError", by_sym)
            self.assertNotIn("PortalActivity.cleanCommentedMethod", by_sym)

            portal = by_sym["PortalActivity.openPortal"]
            self.assertIn("GetMapping", portal.context.get("annotations", []))

            # AST call-site scan must ignore commented/string fake calls and see 1 const call, 0 non-const!
            scan = rust_scan_callsites(
                src,
                ["com/acme/web/PortalActivity.java"],
                cegar_methods=["constOnlyHelper"],
                const_methods=["constOnlyHelper"],
            )
            self.assertIsNotNone(scan)
            assert scan is not None
            st = scan["const_stats"].get("constOnlyHelper") or {}
            self.assertEqual(st.get("const_calls"), 1, f"Expected exactly 1 real const call, got {st}")
            self.assertEqual(st.get("non_const_calls"), 0, f"Comment/string call must not count as non-const: {st}")

    def test_js_ts_and_php_ast_extraction_and_comment_masking(self) -> None:
        self._require_rust_ast()
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp)
            (src / "routes.ts").write_text(
                """
class AdminController {
    handlePreview(req: any, res: any): void {
        // eval(req.query.x);
        res.send("ok");
    }
    execDiag(cmd: string): string {
        return execSync(cmd).toString();
    }
}
router.post("/upload", async (req: any, res: any) => {
    const data = fs.readFileSync(req.body.path, "utf8");
    res.send(data);
});
""",
                encoding="utf-8",
            )
            (src / "service.php").write_text(
                """<?php
class FileService extends BaseService {
    private DbConn $db;
    public function safeCommented($x) {
        // system($x);
        return "ok";
    }
    public function runReport($raw) {
        return $this->db->query($raw);
    }
}
""",
                encoding="utf-8",
            )
            ast_js = rust_ast_extract_files(src, ["routes.ts"], "js")
            self.assertIsNotNone(ast_js)
            assert ast_js is not None
            self.assertEqual(ast_js["ast_parsed_files"], 1)

            res = run_preprocess(src, languages="js,php", use_git_churn=False, cegar_rounds=1)
            syms = {n.symbol for n in res["nodes"]}
            self.assertIn("AdminController.execDiag", syms)
            self.assertIn("routes.route_POST_/upload", syms)
            self.assertIn("FileService::runReport", syms)
            self.assertNotIn("AdminController.handlePreview", syms)
            self.assertNotIn("FileService::safeCommented", syms)


if __name__ == "__main__":
    unittest.main()
