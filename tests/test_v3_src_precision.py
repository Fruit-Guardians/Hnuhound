"""Unit tests for the 6 systemic precision fixes exposed by large modern SRC repos.

Covers:
1. Minified JS content heuristic (without `.min.js` suffix) + `scripts/` & `src/main/resources/static/` filtering.
2. JS/TS `RegExp.exec()` exclusion from IR/SSA `command_exec` (preserving real `child_process.exec`).
3. Go parser precision: HTTP client `(req *http.Request)` not misclassified as server handler,
   relative-path `http.NewRequestWithContext(..., "/v1/...", ...)` not flagged as SSRF,
   and `filepath.Base(x) != x` / `strings.ContainsAny(x, "/\\")` recognized as path-traversal guards.
4. Java `jadx_stringbuilder_command_exec` excluding post-`ProcessBuilder` stdout `StringBuilder` + `readLine()`.
5. JS/TS CWE-1321 Pattern B scoping to local loop windows and actual nested/recursive merges
   (avoiding `<top-level>` cross-function false positives while preserving real recursive merge CVEs).
6. C Z3 `smt_bv_alloc_overflow` suppressing `MultiByteToWideChar` / `WideCharToMultiByte` length allocations.
"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from hnuhound.cli import run_preprocess
from hnuhound.fs_walk import index_sources
from hnuhound.go_parser import parse_go_file
from hnuhound.polyglot.js_rules import detect_js_prototype_pollution
from hnuhound.smt.verifiers import verify_bv_alloc_overflow_z3


class TestV3SrcPrecisionFixes(unittest.TestCase):
    def test_fs_walk_filters_minified_content_and_non_prod_dirs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # Compiled static bundle without `.min.js` suffix
            static_dir = root / "console" / "src" / "main" / "resources" / "static" / "next" / "js"
            static_dir.mkdir(parents=True)
            (static_dir / "vendor-ui.js").write_text("var a=1;" * 300, encoding="utf-8")

            # Standalone minified JS outside static dir (no .min.js suffix, single long line)
            web_dir = root / "web" / "assets"
            web_dir.mkdir(parents=True)
            (web_dir / "scroll-area-CIumfzdQ.js").write_text("function f(x){return x+1;}" * 120, encoding="utf-8")

            # Normal unminified JS
            (web_dir / "app.js").write_text("export function run(x) {\n  return x + 1;\n}\n", encoding="utf-8")

            # Dev scripts directory
            scripts_dir = root / "web" / "scripts"
            scripts_dir.mkdir(parents=True)
            (scripts_dir / "analyze-i18n-diff.ts").write_text("import vm from 'vm';\nvm.runInNewContext(code);\n", encoding="utf-8")

            idx = index_sources(root, languages="js,ts")
            rel_files = {p.relative_to(root).as_posix() for p in idx.js_ts_files}
            self.assertEqual(rel_files, {"web/assets/app.js"})
            self.assertGreaterEqual(idx.skipped_minified_files, 1)

    def test_js_regexp_exec_not_command_exec_while_cp_exec_preserved(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "route-preloads.ts").write_text(
                """
const ROUTE_PRELOADS_RE = new RegExp(`<script type="x">(.*?)</script>`, 's');
export function parseTemplate(source: string) {
  const match = ROUTE_PRELOADS_RE.exec(source);
  if (!match) return { source, html: source };
  return { source, html: source.replace(match[0], '') };
}
""",
                encoding="utf-8",
            )
            (root / "shell-runner.ts").write_text(
                """
import { execSync } from 'child_process';
export function runCmd(userArg: string) {
  return execSync('ls ' + userArg);
}
""",
                encoding="utf-8",
            )
            res = run_preprocess(root, languages="js,ts", top_k=20)
            by_name = {n.method_name: n for n in res["nodes"]}
            if "parseTemplate" in by_name:
                lv = by_name["parseTemplate"].logic_verdict or {}
                self.assertNotEqual(lv.get("status"), "VIOLATED")
                self.assertNotIn("ir_ssa_multihop_taint_to_sink", lv.get("explicit_violations") or ())
            self.assertIn("runCmd", by_name)
            self.assertIn("command_exec", by_name["runCmd"].signals)

    def test_go_parser_client_vs_handler_relative_ssrf_and_filepath_base_guard(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            go_file = root / "service.go"
            go_file.write_text(
                """package app

import (
    "net/http"
    "os"
    "path/filepath"
    "strings"
    "github.com/gin-gonic/gin"
)

type oneDriveClient struct{ httpClient *http.Client }

func (c *oneDriveClient) do(req *http.Request) (*http.Response, error) {
    return c.httpClient.Do(req)
}

func runLocalCompaction(c *gin.Context) {
    req, _ := http.NewRequestWithContext(c.Request.Context(), http.MethodPost, "/v1/responses", nil)
    _ = req
}

func StopChunkUpload(c *gin.Context) {
    uploadID := strings.TrimSpace(c.Query("key"))
    if uploadID == "" || filepath.Base(uploadID) != uploadID || strings.ContainsAny(uploadID, "/\\\\") {
        return
    }
    _ = os.RemoveAll(filepath.Join("/tmp", "upload", uploadID))
}

func RealSSRF(w http.ResponseWriter, r *http.Request) {
    target := r.URL.Query().Get("url")
    http.Get(target)
}
""",
                encoding="utf-8",
            )
            nodes = parse_go_file(go_file, root)
            by_name = {n.method_name: n for n in nodes}

            # 1. HTTP client helper taking only `*http.Request` must NOT be VIOLATED as server handler SSRF
            if "do" in by_name:
                self.assertNotIn("http_route_handler", by_name["do"].signals)
                self.assertNotEqual((by_name["do"].logic_verdict or {}).get("status"), "VIOLATED")

            # 2. Hardcoded relative-path `http.NewRequestWithContext(..., "/v1/responses", ...)` must NOT emit go_ssrf
            if "runLocalCompaction" in by_name:
                self.assertNotIn("go_ssrf", by_name["runLocalCompaction"].signals)

            # 3. `filepath.Base(uploadID) != uploadID` must satisfy path traversal guard
            self.assertIn("StopChunkUpload", by_name)
            self.assertEqual((by_name["StopChunkUpload"].logic_verdict or {}).get("status"), "SATISFIED")

            # 4. Real server handler with dynamic `http.Get(target)` must remain VIOLATED
            self.assertIn("RealSSRF", by_name)
            self.assertEqual((by_name["RealSSRF"].logic_verdict or {}).get("status"), "VIOLATED")
            self.assertIn("go_ast_direct_http_to_go_ssrf", (by_name["RealSSRF"].logic_verdict or {}).get("explicit_violations") or ())

    def test_java_processbuilder_stdout_stringbuilder_not_command_exec_violation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            java_dir = root / "com" / "acme"
            java_dir.mkdir(parents=True)
            (java_dir / "SkillScanner.java").write_text(
                """package com.acme;
import java.io.*;
import java.util.*;

public class SkillScanner {
    public String execute(List<String> command) throws Exception {
        ProcessBuilder pb = new ProcessBuilder(command);
        pb.redirectErrorStream(true);
        Process process = pb.start();
        StringBuilder output = new StringBuilder();
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(process.getInputStream()))) {
            String line;
            while ((line = reader.readLine()) != null) {
                output.append(line).append("\\n");
            }
        }
        return output.toString();
    }
}
""",
                encoding="utf-8",
            )
            res = run_preprocess(root, languages="java", top_k=20)
            by_name = {n.method_name: n for n in res["nodes"]}
            if "execute" in by_name:
                lv = by_name["execute"].logic_verdict or {}
                self.assertNotIn("jadx_stringbuilder_command_exec", lv.get("explicit_violations") or ())

    def test_js_prototype_pollution_scoping_avoids_store_fp_keeps_deep_merge_tp(self) -> None:
        # Benign React store module `<top-level>` with distant `for (const key of keys)` and `kept[key] = value`
        benign_store = (
            "const kept: Record<string, any> = {};\n"
            "function readKept(key: string) { return kept[key]; }\n"
            "function writeKept(key: string, value: any) { kept[key] = value; }\n"
            + ("// filler line\n" * 120)
            + "const keys = ['ollama', 'apps'];\n"
            + "for (const key of keys) { console.log(key); }\n"
        )
        res_fp = detect_js_prototype_pollution(benign_store, method_name="<top-level>")
        self.assertFalse(res_fp["detected"])

        # True positive recursive deepMerge
        vuln_merge = """
function deepMerge(target, src) {
    for (const k in src) {
        if (typeof src[k] === 'object') {
            target[k] = target[k] || {};
            deepMerge(target[k], src[k]);
        } else {
            target[k] = src[k];
        }
    }
    return target;
}
"""
        res_tp = detect_js_prototype_pollution(vuln_merge, method_name="deepMerge")
        self.assertTrue(res_tp["detected"])

    def test_c_multibyte_to_widechar_alloc_suppressed(self) -> None:
        code = """
static void* open_library(const char* path) {
    int length = MultiByteToWideChar(CP_UTF8, 0, path, -1, NULL, 0);
    if (length <= 0) return NULL;
    wchar_t* wide_path = (wchar_t*)malloc((size_t)length * sizeof(wchar_t));
    return wide_path;
}
"""
        res = verify_bv_alloc_overflow_z3(code)
        self.assertTrue(res is None or res.get("status") != "SAT")


    def test_fs_walk_java_default_pkg_excludes_scoped_to_android_and_skips_deps(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # Non-Android multi-module Java repo with both org/apache/* and io/openmessaging/*
            java_repo = root / "rocketmq_like"
            (java_repo / "broker" / "src" / "main" / "java" / "org" / "apache" / "rocketmq").mkdir(parents=True)
            (java_repo / "broker" / "src" / "main" / "java" / "org" / "apache" / "rocketmq" / "Broker.java").write_text(
                "package org.apache.rocketmq; public class Broker { void run() {} }\n", encoding="utf-8"
            )
            (java_repo / "openmessaging" / "src" / "main" / "java" / "io" / "openmessaging").mkdir(parents=True)
            (java_repo / "openmessaging" / "src" / "main" / "java" / "io" / "openmessaging" / "Msg.java").write_text(
                "package io.openmessaging; public class Msg {}\n", encoding="utf-8"
            )
            idx_java = index_sources(java_repo, languages="java")
            java_names = {p.name for p in idx_java.java_files}
            self.assertEqual(java_names, {"Broker.java", "Msg.java"})

            # Android tree WITH AndroidManifest.xml must still prune bundled third-party SDKs (org/apache, androidx)
            apk_tree = root / "apk_jadx"
            apk_tree.mkdir(parents=True)
            (apk_tree / "AndroidManifest.xml").write_text("<manifest package='com.demo.app'/>", encoding="utf-8")
            (apk_tree / "com" / "demo" / "app").mkdir(parents=True)
            (apk_tree / "com" / "demo" / "app" / "Main.java").write_text("package com.demo.app; class Main {}", encoding="utf-8")
            (apk_tree / "org" / "apache" / "http").mkdir(parents=True)
            (apk_tree / "org" / "apache" / "http" / "Client.java").write_text("package org.apache.http; class Client {}", encoding="utf-8")
            idx_apk = index_sources(apk_tree, languages="java")
            self.assertEqual({p.name for p in idx_apk.java_files}, {"Main.java"})

            # C repo with embedded `deps/` third-party folder should skip `deps/` by default
            c_repo = root / "redis_like"
            (c_repo / "src").mkdir(parents=True)
            (c_repo / "src" / "server.c").write_text("int main(void) { return 0; }\n", encoding="utf-8")
            (c_repo / "deps" / "linenoise").mkdir(parents=True)
            (c_repo / "deps" / "linenoise" / "linenoise.c").write_text("void linenoise(void) {}\n", encoding="utf-8")
            idx_c = index_sources(c_repo, languages="cpp")
            self.assertEqual({p.name for p in idx_c.c_files}, {"server.c"})


    def test_c_partial_null_guard_deref_ignores_out_param_realloc_and_static(self) -> None:
        from hnuhound.math_core.logic_k3 import _has_c_partial_null_guard_deref

        # 1. Output double-pointer `*child == NULL` + `memcpy(..., s, len)` must NOT trigger
        out_param_code = """
        Node *compress_node(Node *n, unsigned char *s, size_t len, Node **child) {
            *child = alloc_node();
            if (*child == NULL) return NULL;
            Node *newn = realloc_node(n, len);
            if (newn == NULL) return NULL;
            n = newn;
            memcpy(n->data, s, len);
            return n;
        }
        """
        self.assertFalse(_has_c_partial_null_guard_deref(out_param_code))

        # 2. Optional out-param `if (update) *update = 0;` + reassigned `zm = resize(zm, ...)` must NOT trigger
        opt_out_code = """
        unsigned char *map_set(unsigned char *zm, unsigned char *key, unsigned int klen, int *update) {
            if (update) *update = 0;
            zm = resize_map(zm, klen);
            memcpy(zm, key, klen);
            return zm;
        }
        """
        self.assertFalse(_has_c_partial_null_guard_deref(opt_out_code))

        # 3. Real public API partial NULL guard asymmetry (cJSON CVE style) MUST still trigger
        real_vuln = """
        char *set_value(Item *obj, const char *val) {
            if (obj == NULL) {
                return NULL;
            }
            if (strlen(val) < 16) {
                strcpy(obj->buf, val);
            }
            return obj->buf;
        }
        """
        self.assertTrue(_has_c_partial_null_guard_deref(real_vuln))


if __name__ == "__main__":
    unittest.main()
