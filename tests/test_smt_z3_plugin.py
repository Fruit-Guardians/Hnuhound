"""Unit tests for optional Z3 SMT plugin (`pip install hnuhound[smt]`).

Tests both active Z3 verification (QF_BV allocation overflow, relational
multi-variable buffer bounds, contradictory path infeasibility, SARIF ledger)
and graceful zero-dependency degradation (`HNUHOUND_NO_Z3=1` / `--no-smt`).
"""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from hnuhound.cli import main as cli_main, run_preprocess
from hnuhound.smt_z3 import (
    is_z3_available,
    verify_buffer_bounds_z3,
    verify_bv_alloc_overflow_z3,
    verify_path_feasibility_z3,
    verify_signed_int_accum_overflow_z3,
)


class TestSmtZ3Plugin(unittest.TestCase):
    def test_graceful_degradation_when_z3_disabled(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "alloc.c").write_text(
                """
#include <stdlib.h>
void* alloc_items(unsigned int count) {
    return malloc(count * 16 + 8);
}
""".strip()
                + "\n",
                encoding="utf-8",
            )
            with mock.patch.dict(os.environ, {"HNUHOUND_NO_Z3": "1"}):
                self.assertFalse(is_z3_available())
                res = run_preprocess(root, languages="c", use_git_churn=False)
                self.assertFalse(res["theory"]["smt_z3"]["enabled"])

            # Also test explicit use_smt=False even if z3 is installed
            res2 = run_preprocess(root, languages="c", use_git_churn=False, use_smt=False)
            self.assertFalse(res2["theory"]["smt_z3"]["enabled"])

    @unittest.skipUnless(is_z3_available(), "z3-solver not installed")
    def test_z3_bv32_alloc_overflow_sat_witness_vs_unsat_proof(self) -> None:
        vuln_code = """
void* alloc_vuln(unsigned int count) {
    return malloc(count * 16 + 8);
}
"""
        r_vuln = verify_bv_alloc_overflow_z3(vuln_code)
        self.assertIsNotNone(r_vuln)
        assert r_vuln is not None
        self.assertEqual(r_vuln["result"], "SAT")
        self.assertEqual(r_vuln["verdict"], "VIOLATED")
        witness_count = r_vuln["witness"]["count"]
        self.assertGreater(witness_count * 16 + 8, 0xFFFFFFFF)

        safe_code = """
void* alloc_safe(unsigned int count) {
    if (count > 1000) return NULL;
    return malloc(count * 16 + 8);
}
"""
        r_safe = verify_bv_alloc_overflow_z3(safe_code)
        self.assertIsNotNone(r_safe)
        assert r_safe is not None
        self.assertEqual(r_safe["result"], "UNSAT")
        self.assertEqual(r_safe["verdict"], "SATISFIED")

    @unittest.skipUnless(is_z3_available(), "z3-solver not installed")
    def test_z3_relational_multivar_buffer_bounds_sat_vs_unsat(self) -> None:
        # Classic relational bug: individual bounds `off <= 64` and `len <= 64`
        # still allow `off + len > 64`!
        vuln_code = """
void copy_slice_vuln(const char* src, int off, int len) {
    char buf[64];
    if (off < 0 || len < 0 || off > 64 || len > 64) return;
    memcpy(buf + off, src, len);
}
"""
        r_vuln = verify_buffer_bounds_z3(vuln_code)
        self.assertIsNotNone(r_vuln)
        assert r_vuln is not None
        self.assertEqual(r_vuln["result"], "SAT")
        self.assertEqual(r_vuln["verdict"], "VIOLATED")
        w = r_vuln["witness"]
        self.assertGreater(w["off"] + w["len"], 64)

        safe_code = """
void copy_slice_safe(const char* src, int off, int len) {
    char buf[64];
    if (off < 0 || len < 0 || off + len > 64) return;
    memcpy(buf + off, src, len);
}
"""
        r_safe = verify_buffer_bounds_z3(safe_code)
        self.assertIsNotNone(r_safe)
        assert r_safe is not None
        self.assertEqual(r_safe["result"], "UNSAT")
        self.assertEqual(r_safe["verdict"], "SATISFIED")

    @unittest.skipUnless(is_z3_available(), "z3-solver not installed")
    def test_z3_contradictory_nested_path_unsat(self) -> None:
        dead_code = """
void dead_sink(int x, const char* src, int n) {
    char buf[32];
    if (x > 10) {
        if (x < 5) {
            memcpy(buf, src, n);
        }
    }
}
"""
        r_dead = verify_path_feasibility_z3(dead_code)
        self.assertIsNotNone(r_dead)
        assert r_dead is not None
        self.assertEqual(r_dead["result"], "UNSAT")
        self.assertEqual(r_dead["verdict"], "SATISFIED")

    @unittest.skipUnless(is_z3_available(), "z3-solver not installed")
    def test_end_to_end_pipeline_and_sarif_ledger_with_z3(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "src"
            out = Path(tmp) / "out"
            root.mkdir()
            (root / "slice.c").write_text(
                """
#include <string.h>

void copy_slice_vuln(const char* src, int off, int len) {
    char buf[64];
    if (off < 0 || len < 0 || off > 64 || len > 64) return;
    memcpy(buf + off, src, len);
}

void copy_slice_safe(const char* src, int off, int len) {
    char buf[64];
    if (off < 0 || len < 0 || off + len > 64) return;
    memcpy(buf + off, src, len);
}
""".strip()
                + "\n",
                encoding="utf-8",
            )
            rc = cli_main(
                [
                    "--sources",
                    str(root),
                    "--languages",
                    "c",
                    "--out-dir",
                    str(out),
                    "--no-git-churn",
                    "--export-sarif",
                ]
            )
            self.assertEqual(rc, 0)
            summary = json.loads((out / "summary.json").read_text(encoding="utf-8"))
            smt_meta = summary["theory"]["smt_z3"]
            self.assertTrue(smt_meta["enabled"])
            self.assertGreaterEqual(smt_meta["sat_violations"], 1)
            self.assertGreaterEqual(smt_meta["unsat_proofs"], 1)

            nodes = json.loads((out / "nodes.json").read_text(encoding="utf-8"))
            by_name = {n["method_name"]: n for n in nodes}
            self.assertEqual(by_name["copy_slice_vuln"]["logic_verdict"]["status"], "VIOLATED")
            self.assertEqual(by_name["copy_slice_vuln"]["logic_verdict"].get("smt_proven"), "SAT_COUNTEREXAMPLE")
            self.assertEqual(by_name["copy_slice_safe"]["logic_verdict"]["status"], "SATISFIED")
            self.assertEqual(by_name["copy_slice_safe"]["logic_verdict"].get("smt_proven"), "UNSAT_PROOF")

            sarif = json.loads((out / "report.sarif.json").read_text(encoding="utf-8"))
            vulns = [
                r for r in sarif["runs"][0]["results"]
                if r["properties"]["hnuhound_ledger"]["symbol"].endswith("copy_slice_vuln")
            ]
            self.assertTrue(vulns)
            self.assertTrue(vulns[0]["properties"]["hnuhound_ledger"]["smt_z3"])



    @unittest.skipUnless(is_z3_available(), "z3-solver not installed")
    def test_z3_signed_int_accum_overflow_expat_cve_2022_23852_and_strlen_filter(self) -> None:
        expat_pre = """
void* xml_get_buffer(int len, int keep) {
    int neededSize = len;
    if (neededSize < 0) {
        return NULL;
    }
    neededSize += keep;
    return MALLOC(parser, neededSize);
}
"""
        r_pre = verify_signed_int_accum_overflow_z3(expat_pre)
        self.assertIsNotNone(r_pre)
        assert r_pre is not None
        self.assertEqual(r_pre["result"], "SAT")
        self.assertEqual(r_pre["verdict"], "VIOLATED")

        expat_post = """
void* xml_get_buffer(int len, int keep) {
    int neededSize = len;
    if (neededSize < 0) {
        return NULL;
    }
    if (keep > INT_MAX - neededSize) {
        err = 1;
        return NULL;
    }
    neededSize += keep;
    return MALLOC(parser, neededSize);
}
"""
        r_post = verify_signed_int_accum_overflow_z3(expat_post)
        self.assertIsNotNone(r_post)
        assert r_post is not None
        self.assertEqual(r_post["result"], "UNSAT")
        self.assertEqual(r_post["verdict"], "SATISFIED")

        # 64-bit `size_t len = strlen(s); malloc(len + 1);` must NOT trigger 32-bit wrap FP
        strlen_code = """
char* dup_path(const char* s) {
    size_t len = strlen(s);
    if (len == 0) return NULL;
    return (char*)malloc(len + 1);
}
"""
        self.assertIsNone(verify_bv_alloc_overflow_z3(strlen_code))


if __name__ == "__main__":
    unittest.main()
