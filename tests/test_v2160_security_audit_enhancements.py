"""Unit tests for v2.16.0 Anthropic & OpenAI security audit enhancements."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from hnuhound.cli import run_preprocess
from hnuhound.security_audit_v216 import (
    detect_cold_path_loop_overflow,
    generate_default_threat_model,
    triage_sarif_findings,
    verify_patch_counterfactual,
)


class TestV2160SecurityAuditEnhancements(unittest.TestCase):
    def test_cold_path_loop_overflow_edk2_pattern_and_fix(self) -> None:
        vuln_c = """
void CopyIcmpError(uint8_t *dst, const uint8_t *src, size_t *chunks, int count) {
    size_t total = 0;
    for (int i = 0; i < count; i++) {
        size_t chunk = chunks[i];
        total += chunk;
        if (total > 504) {
            size_t copy = total - 504;
            memcpy(dst, src, copy);
            dst += total;
        }
    }
}
"""
        fixed_c = """
void CopyIcmpErrorFixed(uint8_t *dst, const uint8_t *src, size_t *chunks, int count) {
    size_t total = 0;
    for (int i = 0; i < count; i++) {
        size_t chunk = chunks[i];
        size_t remain = (total < 504) ? (504 - total) : 0;
        size_t copy = (chunk < remain) ? chunk : remain;
        memcpy(dst, src, copy);
        dst += copy;
        total += copy;
    }
}
"""
        res_v = detect_cold_path_loop_overflow(vuln_c)
        self.assertTrue(res_v["detected"])
        self.assertGreaterEqual(len(res_v["reasons"]), 2)

        res_f = detect_cold_path_loop_overflow(fixed_c)
        self.assertFalse(res_f["detected"])

        # End-to-end C scan verifies K3 VIOLATED on vulnerable loop vs non-VIOLATED on fixed loop
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "pxe_icmp.c").write_text(vuln_c + "\n" + fixed_c, encoding="utf-8")
            out = run_preprocess(root, languages="c", use_git_churn=False)
            by_sym = {n.method_name: n for n in out["nodes"]}
            self.assertIn("CopyIcmpError", by_sym)
            self.assertEqual(by_sym["CopyIcmpError"].logic_verdict["status"], "VIOLATED")
            self.assertIn("cold_path_loop_overflow", by_sym["CopyIcmpError"].logic_verdict["explicit_violations"])
            if "CopyIcmpErrorFixed" in by_sym:
                self.assertNotIn(
                    "cold_path_loop_overflow",
                    by_sym["CopyIcmpErrorFixed"].logic_verdict.get("explicit_violations", []),
                )

    def test_early_reachability_config_conflicts_and_three_axis_quorum(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "AndroidManifest.xml").write_text(
                """
<manifest package="com.demo.app" xmlns:android="http://schemas.android.com/apk/res/android">
  <application android:usesCleartextTraffic="true" android:allowBackup="true" android:debuggable="true">
    <activity android:name=".OpenParserActivity" android:exported="true" />
  </application>
</manifest>
""",
                encoding="utf-8",
            )
            (root / "network_security_config.xml").write_text(
                """
<network-security-config>
  <base-config cleartextTrafficPermitted="true">
    <trust-anchors><certificates src="user"/></trust-anchors>
  </base-config>
</network-security-config>
""",
                encoding="utf-8",
            )
            (root / "sshd_config").write_text("UseDNS no\nDenyHosts *.evil.example\n", encoding="utf-8")
            (root / "OpenParserActivity.java").write_text(
                """
package com.demo.app;
import java.io.*;
import android.app.Activity;
import android.os.Bundle;
public class OpenParserActivity extends Activity {
    public void onCreate(Bundle b) throws Exception {
        byte[] raw = getIntent().getByteArrayExtra("blob");
        ObjectInputStream ois = new ObjectInputStream(new ByteArrayInputStream(raw));
        ois.readObject();
    }
}
""",
                encoding="utf-8",
            )
            res = run_preprocess(root, languages="java", use_git_churn=False)
            th = res["theory"]
            asr = th["attack_surface_reduction"]
            self.assertGreaterEqual(asr["early_reachability_count"], 1)
            conflict_ids = {c["id"] for c in asr["config_conflicts"]}
            self.assertIn("android_backup_debuggable_pair", conflict_ids)
            self.assertIn("android_nsc_cleartext_plus_user_ca", conflict_ids)
            self.assertIn("hostname_deny_rule_with_dns_lookup_off", conflict_ids)

            quorum = th["three_axis_quorum"]
            self.assertTrue(quorum["enabled"])
            by_sym = {n.symbol: n for n in res["nodes"]}
            node = by_sym["OpenParserActivity.onCreate"]
            self.assertTrue(node.context.get("early_reachability_pre_auth", {}).get("exposed"))
            self.assertEqual(node.context["three_axis_quorum"]["quorum_tier"], "HIGH")
            self.assertEqual(node.context["three_axis_quorum"]["votes"], 3)

    def test_variant_expansion_threat_model_sarif_triage_and_patch_verifier(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "XmlService.java").write_text(
                """
package com.demo.xml;
import java.io.InputStream;
import javax.xml.parsers.DocumentBuilderFactory;
import org.w3c.dom.Document;
public class XmlService {
    public Document parseUnsafe(InputStream in) throws Exception {
        DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();
        return f.newDocumentBuilder().parse(in);
    }
    public Document parseSafe(InputStream in) throws Exception {
        DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();
        f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        return f.newDocumentBuilder().parse(in);
    }
}
""",
                encoding="utf-8",
            )
            pre = run_preprocess(root, languages="java", use_git_churn=False)
            tm = generate_default_threat_model(pre["nodes"], project_name="demo-xml")
            tm["high_value_paths"] = ["*XmlService.java"]
            tm["signal_llr_overrides"] = {"xxe_xml_parser": 0.25}

            sarif = {
                "version": "2.1.0",
                "runs": [
                    {
                        "tool": {"driver": {"name": "Semgrep"}},
                        "results": [
                            {
                                "ruleId": "java.xxe",
                                "message": {"text": "Potential XXE"},
                                "locations": [{"physicalLocation": {"artifactLocation": {"uri": "XmlService.java"}, "region": {"startLine": 8}}}],
                            },
                            {
                                "ruleId": "java.unmapped",
                                "message": {"text": "External unmapped finding"},
                                "locations": [{"physicalLocation": {"artifactLocation": {"uri": "MissingFile.java"}, "region": {"startLine": 10}}}],
                            },
                        ],
                    }
                ],
            }

            with_tm = run_preprocess(
                root,
                languages="java",
                use_git_churn=False,
                threat_model=tm,
                sarif_payload=sarif,
            )
            self.assertTrue(with_tm["theory"]["threat_model"]["enabled"])
            triage = with_tm["sarif_triage"]
            self.assertEqual(triage["verdict_counts"].get("confirmed"), 1)
            # Missing context must become needs_review, never suppressed as not_actionable
            self.assertEqual(triage["verdict_counts"].get("needs_review"), 1)

            # Patch counterfactual verifier: fix parseUnsafe and verify PASS
            baseline_dicts = [n.to_dict() for n in pre["nodes"]]
            (root / "XmlService.java").write_text(
                """
package com.demo.xml;
import java.io.InputStream;
import javax.xml.parsers.DocumentBuilderFactory;
import org.w3c.dom.Document;
public class XmlService {
    public Document parseUnsafe(InputStream in) throws Exception {
        DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();
        f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        return f.newDocumentBuilder().parse(in);
    }
    public Document parseSafe(InputStream in) throws Exception {
        DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();
        f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        return f.newDocumentBuilder().parse(in);
    }
}
""",
                encoding="utf-8",
            )
            post = run_preprocess(
                root,
                languages="java",
                use_git_churn=False,
                baseline_nodes=baseline_dicts,
            )
            pv = post["patch_verification"]
            self.assertEqual(pv["verdict"], "PASS")
            self.assertIn("XmlService.parseUnsafe", pv["resolved_violations"])
            self.assertEqual(pv["remaining_violations"], [])
            self.assertEqual(pv["new_violations"], [])


    def test_v2161_blind_bench_fp_fixes_php_const_callback_c_null_and_segmented_memcpy(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # 1. PHP constant literal call_user_func_array([$this, 'catchWarning'], ...) vs dynamic call_user_func($cb, ...)
            (root / "Mail.php").write_text(
                """<?php
class Mail {
    public function safeDispatch($host) {
        set_error_handler(function () {
            call_user_func_array([$this, 'catchWarning'], func_get_args());
        });
        return $host;
    }
    public function dynamicDispatch($html, $cb) {
        if (is_callable($cb)) {
            return call_user_func($cb, $html);
        }
        return $html;
    }
}
""",
                encoding="utf-8",
            )
            # 2. C safe local-malloc NULL check + assert(line) & bounded two-pass segmented memcpy
            (root / "proxy.c").write_text(
                """#include <assert.h>
#include <stdlib.h>
#include <string.h>
#define MAX_BUF 4096
char *copy_arg(const char *line, int *match) {
    char *p;
    assert(line);
    p = (char *)safemalloc(16);
    if (!p) return NULL;
    memcpy(p, line, 15);
    p[15] = '\0';
    return p;
}
int read_seg(int fd, char **out) {
    size_t whole_len = 0;
    size_t seg_len = 32;
    for (int i = 0; i < 4; i++) {
        whole_len += seg_len;
        if (whole_len > MAX_BUF) {
            return -1;
        }
    }
    *out = (char *)safemalloc(whole_len + 1);
    if (!*out) return -1;
    whole_len = 0;
    for (int i = 0; i < 4; i++) {
        memcpy(*out + whole_len, "abc", seg_len);
        whole_len += seg_len;
    }
    return (int)whole_len;
}
""",
                encoding="utf-8",
            )
            out = run_preprocess(root, languages="all", use_git_churn=False)
            by_name = {n.method_name: n for n in out["nodes"]}
            if "safeDispatch" in by_name:
                self.assertNotIn("code_eval", by_name["safeDispatch"].signals)
            self.assertIn("dynamicDispatch", by_name)
            self.assertIn("code_eval", by_name["dynamicDispatch"].signals)
            if "copy_arg" in by_name:
                self.assertNotIn("partial_null_guard_deref", by_name["copy_arg"].logic_verdict.get("explicit_violations", []))
            if "read_seg" in by_name:
                self.assertNotIn("ir_ssa_ida_unbounded_memcpy", by_name["read_seg"].logic_verdict.get("explicit_violations", []))

if __name__ == "__main__":
    unittest.main()
