"""Unit tests for Python & JS/TS multi-hop IR/SSA taint, guard, sanitizer & Auto-EIG summaries."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from hnuhound.cli import main as cli_main, run_preprocess


class TestPyJsMultihopIrSsa(unittest.TestCase):
    def test_python_3hop_cross_file_taint_guards_and_const_overwrite(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "py_app"
            out = Path(td) / "out"
            (root / "security").mkdir(parents=True)
            (root / "services").mkdir(parents=True)
            (root / "routes").mkdir(parents=True)

            (root / "security" / "guards.py").write_text(
                """
import os
import re
import shlex

SAFE_RE = re.compile(r"^[A-Za-z0-9_.-]+$")

def assert_safe_target(target: str) -> None:
    if not SAFE_RE.fullmatch(target):
        raise ValueError("Invalid target")

def quote_shell_token(tok: str) -> str:
    return shlex.quote(tok)

def ensure_under_dir(base_dir: str, rel_path: str) -> None:
    real = os.path.realpath(os.path.join(base_dir, rel_path))
    if not real.startswith(base_dir):
        raise PermissionError("Traversal blocked")
""".strip()
                + "\n",
                encoding="utf-8",
            )

            (root / "services" / "runner.py").write_text(
                """
import subprocess

def _exec_safe_only(cmd: str) -> bytes:
    return subprocess.check_output(cmd, shell=True)

def exec_raw_shell(cmd: str) -> bytes:
    return subprocess.check_output(cmd, shell=True)

def normalize_target(raw: str) -> str:
    return raw.strip()
""".strip()
                + "\n",
                encoding="utf-8",
            )

            (root / "services" / "report_svc.py").write_text(
                """
from security.guards import assert_safe_target, quote_shell_token
from services.runner import _exec_safe_only, exec_raw_shell, normalize_target

class ReportService:
    def generate_unguarded(self, target: str) -> bytes:
        norm = normalize_target(target)
        return exec_raw_shell(f"report-cli --target {norm}")

    def generate_guarded(self, target: str) -> bytes:
        assert_safe_target(target)
        safe_t = quote_shell_token(target)
        return _exec_safe_only(f"report-cli --target {safe_t}")
""".strip()
                + "\n",
                encoding="utf-8",
            )

            (root / "routes" / "api.py").write_text(
                """
import os
from services.report_svc import ReportService
from security.guards import ensure_under_dir

@app.post("/api/report/vuln")
def export_vuln_endpoint(target: str):
    svc = ReportService()
    return svc.generate_unguarded(target)

@app.post("/api/report/safe")
def export_safe_endpoint(target: str):
    svc = ReportService()
    return svc.generate_guarded(target)

@app.get("/api/download/safe")
def download_guarded_file(filename: str):
    ensure_under_dir("/var/reports", filename)
    return open(filename, "rb").read()

@app.get("/api/const_overwritten")
def const_overwritten_route(cmd: str):
    c = cmd
    c = "echo healthcheck"
    return os.system(c)
""".strip()
                + "\n",
                encoding="utf-8",
            )

            rc = cli_main(["--sources", str(root), "--out-dir", str(out), "--no-git-churn"])
            self.assertEqual(rc, 0)

            nodes = json.loads((out / "nodes.json").read_text(encoding="utf-8"))
            summary_doc = json.loads((out / "summary.json").read_text(encoding="utf-8"))
            ssa_chains = summary_doc["theory"]["ir_ssa"]["witness_chains"]
            by_name = {n["method_name"]: n for n in nodes}

            # 3-hop unguarded route -> ReportService.generate_unguarded -> exec_raw_shell
            self.assertIn("export_vuln_endpoint", by_name)
            self.assertEqual(by_name["export_vuln_endpoint"]["logic_verdict"]["status"], "VIOLATED")
            self.assertIn(
                "ir_ssa_multihop_taint_to_sink",
                by_name["export_vuln_endpoint"]["logic_verdict"]["explicit_violations"],
            )
            self.assertEqual(by_name["exec_raw_shell"]["logic_verdict"]["status"], "VIOLATED")

            # Counterfactual guarded route & internal helper -> SATISFIED
            self.assertNotIn("export_safe_endpoint", by_name)
            self.assertEqual(by_name["_exec_safe_only"]["logic_verdict"]["status"], "SATISFIED")
            self.assertIn("escape", by_name["_exec_safe_only"]["context"]["ir_ssa_verified_guards"])
            self.assertGreater(
                by_name["exec_raw_shell"]["priority_score"],
                by_name["_exec_safe_only"]["priority_score"] + 50.0,
            )

            # Cross-file throwing path validator & SSA constant-overwrite disproof -> SATISFIED
            self.assertEqual(by_name["download_guarded_file"]["logic_verdict"]["status"], "SATISFIED")
            self.assertIn("path", by_name["download_guarded_file"]["context"]["ir_ssa_verified_guards"])
            self.assertEqual(by_name["const_overwritten_route"]["logic_verdict"]["status"], "SATISFIED")

            self.assertTrue(
                any(
                    c["entry_symbol"].endswith("export_vuln_endpoint")
                    and c["sink_symbol"].endswith("exec_raw_shell")
                    and c["hop_count"] >= 2
                    for c in ssa_chains
                )
            )

    def test_js_ts_express_and_electron_ipc_multihop_chains_and_guards(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "ts_app"
            out = Path(td) / "out"
            root.mkdir(parents=True)

            (root / "validators.ts").write_text(
                """
import * as path from 'path';

export function assertPathInside(baseDir: string, userFile: string): void {
    const resolved = path.resolve(baseDir, userFile);
    if (!resolved.startsWith(baseDir)) {
        throw new Error('Traversal blocked');
    }
}

export const trimInput = (s: string): string => s.trim();
""".strip()
                + "\n",
                encoding="utf-8",
            )

            (root / "workers.ts").write_text(
                """
import * as fs from 'fs';
import { execSync } from 'child_process';

export function readReportDisk(targetPath: string): string {
    return fs.readFileSync(targetPath, 'utf8');
}

export function runShellJob(commandStr: string): Buffer {
    return execSync(commandStr);
}
""".strip()
                + "\n",
                encoding="utf-8",
            )

            (root / "server.ts").write_text(
                """
import { assertPathInside, trimInput } from './validators';
import { readReportDisk, runShellJob } from './workers';

app.get('/js/read-vuln', (req, res) => {
    const rawFile = req.query.file;
    const cleaned = trimInput(rawFile);
    res.send(readReportDisk(cleaned));
});

app.get('/js/read-safe', (req, res) => {
    const rawFile = req.query.file;
    assertPathInside('/srv/data', rawFile);
    res.send(readReportDisk(rawFile));
});

ipcMain.handle('run-task', async (event, payload) => {
    const norm = trimInput(payload);
    return runShellJob(norm);
});
""".strip()
                + "\n",
                encoding="utf-8",
            )

            rc = cli_main(["--sources", str(root), "--out-dir", str(out), "--no-git-churn"])
            self.assertEqual(rc, 0)

            nodes = json.loads((out / "nodes.json").read_text(encoding="utf-8"))
            by_sym = {n["symbol"]: n for n in nodes}

            vuln_route = next(n for s, n in by_sym.items() if "read-vuln" in s or "read_vuln" in s)
            safe_route = next(n for s, n in by_sym.items() if "read-safe" in s or "read_safe" in s)
            ipc_node = next(n for s, n in by_sym.items() if "run_task" in s or "run-task" in s or "ipcMain" in n.get("snippet", ""))

            self.assertEqual(vuln_route["logic_verdict"]["status"], "VIOLATED")
            self.assertIn("ir_ssa_multihop_taint_to_sink", vuln_route["logic_verdict"]["explicit_violations"])
            self.assertNotEqual(safe_route["logic_verdict"]["status"], "VIOLATED")
            self.assertIn("path", safe_route["context"]["ir_ssa_verified_guards"])
            self.assertGreater(vuln_route["priority_score"], safe_route["priority_score"] + 35.0)

            self.assertEqual(ipc_node["logic_verdict"]["status"], "VIOLATED")
            self.assertEqual(by_sym["workers.runShellJob"]["logic_verdict"]["status"], "VIOLATED")

    def test_two_pass_auto_eig_external_sanitizer_ablation_python(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "eig_app"
            root.mkdir(parents=True)

            (root / "storage.py").write_text(
                """
def read_uploaded_template(rel_name: str) -> bytes:
    return open(rel_name, "rb").read()
""".strip()
                + "\n",
                encoding="utf-8",
            )

            (root / "views.py").write_text(
                """
from storage import read_uploaded_template

@app.get("/template")
def get_template_view(name: str):
    clean = external_pkg.secure_filename(name)
    return read_uploaded_template(clean)
""".strip()
                + "\n",
                encoding="utf-8",
            )

            # Pass 2 Auto-EIG enabled (default): `external_pkg.secure_filename` is verified by comparator_v1 -> 0 findings!
            res_eig = run_preprocess(root, use_git_churn=False, auto_eig_second_pass=True)
            ir_eig = res_eig["theory"]["ir_ssa"]
            self.assertIn("external_pkg.secure_filename", ir_eig["auto_verified_summaries"])
            self.assertEqual(ir_eig["comparator_kernel"]["summaries_accepted"], 1)
            by_name_eig = {n.method_name: n for n in res_eig["nodes"]}
            self.assertNotIn("get_template_view", by_name_eig)

            # Auto-EIG disabled (`auto_eig_second_pass=False`): unknown external call conservatively propagates taint -> VIOLATED!
            res_no_eig = run_preprocess(root, use_git_churn=False, auto_eig_second_pass=False)
            by_name_no = {n.method_name: n for n in res_no_eig["nodes"]}
            self.assertIn("get_template_view", by_name_no)
            self.assertEqual(by_name_no["get_template_view"].logic_verdict["status"], "VIOLATED")


if __name__ == "__main__":
    unittest.main()
