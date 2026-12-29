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


    @unittest.skipUnless(is_z3_available(), "z3-solver not installed")
    def test_interproc_custom_alloc_wrappers_and_cross_function_validators(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "src"
            out = Path(tmp) / "out"
            root.mkdir()
            (root / "mem_wrap.h").write_text(
                """
#include <stdint.h>
typedef struct Arena Arena;
void* arena_alloc(Arena* a, uint32_t bytes);
void* safe_array_alloc(uint32_t n, uint32_t sz);
int check_packet_dims(uint32_t count, uint32_t stride);
int validate_copy_range(int off, int len, int cap);
void require_accum_headroom(int cur, int delta);
#define PACKET_NEW_ARRAY(T, cnt) ((T*)malloc((cnt) * sizeof(T)))
""".strip()
                + "\n",
                encoding="utf-8",
            )
            (root / "mem_wrap.c").write_text(
                """
#include <stdlib.h>
#include <stdint.h>
#include "mem_wrap.h"

void* arena_alloc(Arena* a, uint32_t bytes) {
    (void)a;
    return malloc(bytes + 16);
}

void* safe_array_alloc(uint32_t n, uint32_t sz) {
    if (sz == 0 || n > UINT32_MAX / sz) {
        return NULL;
    }
    return malloc(n * sz);
}

int check_packet_dims(uint32_t count, uint32_t stride) {
    if (count == 0 || count > 1024 || stride == 0 || stride > 2048) {
        return 0;
    }
    return 1;
}

int validate_copy_range(int off, int len, int cap) {
    if (off < 0 || len < 0 || off + len > cap) {
        return -1;
    }
    return 0;
}

void require_accum_headroom(int cur, int delta) {
    if (cur < 0 || delta < 0 || delta > 10000 || cur > 100000) {
        abort();
    }
}
""".strip()
                + "\n",
                encoding="utf-8",
            )
            (root / "handlers.c").write_text(
                """
#include <stdlib.h>
#include <string.h>
#include "mem_wrap.h"

void* parse_records_vuln(Arena* a, uint32_t count) {
    uint32_t total = count * 24;
    return arena_alloc(a, total);
}

void* parse_records_guarded_by_validator(Arena* a, uint32_t count, uint32_t stride) {
    if (!check_packet_dims(count, stride)) {
        return NULL;
    }
    return arena_alloc(a, count * stride);
}

void* parse_with_safe_wrapper(uint32_t count) {
    return safe_array_alloc(count, 32);
}

void* parse_macro_array_vuln(uint32_t cnt) {
    return PACKET_NEW_ARRAY(int, cnt + 4);
}

void copy_into_custom_buf_safe(Arena* a, const char* src, int cap, int off, int len) {
    if (cap <= 0 || cap > 4096) return;
    if (validate_copy_range(off, len, cap) != 0) return;
    char* buf = (char*)arena_alloc(a, cap);
    if (!buf) return;
    memcpy(buf + off, src, len);
}

void copy_into_custom_buf_vuln(Arena* a, const char* src, int cap, int off, int len) {
    if (cap <= 0 || cap > 4096) return;
    if (off < 0 || len < 0 || off > cap || len > cap) return;
    char* buf = (char*)arena_alloc(a, cap);
    if (!buf) return;
    memcpy(buf + off, src, len);
}

void* grow_signed_guarded_by_void_validator(Arena* a, int len, int extra) {
    int needed = len;
    require_accum_headroom(needed, extra);
    needed += extra;
    return arena_alloc(a, needed);
}
""".strip()
                + "\n",
                encoding="utf-8",
            )

            rc = cli_main(
                ["--sources", str(root), "--languages", "c", "--out-dir", str(out), "--no-git-churn"]
            )
            self.assertEqual(rc, 0)
            summary = json.loads((out / "summary.json").read_text(encoding="utf-8"))
            smt_meta = summary["theory"]["smt_z3"]
            self.assertTrue(smt_meta["enabled"])
            self.assertIn("arena_alloc", smt_meta["alloc_wrappers"])
            self.assertIn("PACKET_NEW_ARRAY", smt_meta["alloc_wrappers"])
            self.assertIn("check_packet_dims", smt_meta["validator_summaries"])
            self.assertIn("validate_copy_range", smt_meta["validator_summaries"])
            self.assertIn("require_accum_headroom", smt_meta["validator_summaries"])
            self.assertGreaterEqual(smt_meta["interproc_proofs"], 5)

            nodes = json.loads((out / "nodes.json").read_text(encoding="utf-8"))
            by_name = {n["method_name"]: n for n in nodes}

            # Unguarded callers of custom function & macro wrappers -> VIOLATED (SAT)
            self.assertEqual(by_name["parse_records_vuln"]["logic_verdict"]["status"], "VIOLATED")
            self.assertEqual(by_name["parse_records_vuln"]["context"]["smt_z3"][0]["alloc_wrapper"], "arena_alloc")
            self.assertEqual(by_name["parse_macro_array_vuln"]["logic_verdict"]["status"], "VIOLATED")
            self.assertEqual(by_name["parse_macro_array_vuln"]["context"]["smt_z3"][0]["alloc_wrapper"], "PACKET_NEW_ARRAY")
            self.assertEqual(by_name["copy_into_custom_buf_vuln"]["logic_verdict"]["status"], "VIOLATED")

            # Cross-function validators & internally-guarded wrappers -> SATISFIED (UNSAT)
            self.assertEqual(by_name["parse_records_guarded_by_validator"]["logic_verdict"]["status"], "SATISFIED")
            self.assertIn(
                "check_packet_dims",
                by_name["parse_records_guarded_by_validator"]["context"]["smt_z3"][0]["interproc_validators_applied"],
            )
            self.assertEqual(by_name["parse_with_safe_wrapper"]["logic_verdict"]["status"], "SATISFIED")
            self.assertEqual(by_name["safe_array_alloc"]["logic_verdict"]["status"], "SATISFIED")
            self.assertEqual(by_name["copy_into_custom_buf_safe"]["logic_verdict"]["status"], "SATISFIED")
            self.assertEqual(by_name["grow_signed_guarded_by_void_validator"]["logic_verdict"]["status"], "SATISFIED")

    @unittest.skipUnless(is_z3_available(), "z3-solver not installed")
    def test_upstream_caller_disjunction_closed_world_vs_leaky_and_fnptr_escape(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "src"
            out = Path(tmp) / "out"
            root.mkdir()
            (root / "callers.c").write_text(
                """
#include <stdlib.h>
#include <stdint.h>

typedef void* (*alloc_cb_t)(uint32_t);

static void* alloc_all_callers_bounded(uint32_t n) {
    return malloc(n * 64);
}

static void* alloc_one_caller_unbounded(uint32_t n) {
    return malloc(n * 64);
}

static void* alloc_escaped_via_fnptr(uint32_t n) {
    return malloc(n * 64);
}

void* api_bounded_1(uint32_t x) {
    if (x > 200) return NULL;
    return alloc_all_callers_bounded(x + 1);
}

void* api_bounded_2(void) {
    return alloc_all_callers_bounded(16);
}

void* api_leaky_1(uint32_t x) {
    if (x > 50) return NULL;
    return alloc_one_caller_unbounded(x);
}

void* api_leaky_2(uint32_t raw_n) {
    return alloc_one_caller_unbounded(raw_n);
}

alloc_cb_t api_get_escaped_cb(void) {
    alloc_cb_t cb = alloc_escaped_via_fnptr;
    (void)alloc_escaped_via_fnptr(8);
    return cb;
}
""".strip()
                + "\n",
                encoding="utf-8",
            )

            rc = cli_main(
                ["--sources", str(root), "--languages", "c", "--out-dir", str(out), "--no-git-churn"]
            )
            self.assertEqual(rc, 0)
            nodes = json.loads((out / "nodes.json").read_text(encoding="utf-8"))
            by_name = {n["method_name"]: n for n in nodes}

            # All callers bounded -> UNSAT / SATISFIED
            self.assertEqual(by_name["alloc_all_callers_bounded"]["logic_verdict"]["status"], "SATISFIED")
            self.assertEqual(by_name["alloc_all_callers_bounded"]["context"]["smt_z3"][0]["caller_sites_modeled"], 2)

            # One caller unbounded -> SAT / VIOLATED
            self.assertEqual(by_name["alloc_one_caller_unbounded"]["logic_verdict"]["status"], "VIOLATED")

            # Function pointer escaped -> closed-world assumption soundly disabled -> SAT / VIOLATED
            self.assertEqual(by_name["alloc_escaped_via_fnptr"]["logic_verdict"]["status"], "VIOLATED")

if __name__ == "__main__":
    unittest.main()
