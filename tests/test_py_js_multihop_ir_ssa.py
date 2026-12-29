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


    def test_multiline_jinja2_ssti_sandbox_counterfactual_and_def_eval_no_fp(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "llama_like"
            root.mkdir(parents=True)

            (root / "model.py").write_text(
                """
import jinja2
from jinja2.sandbox import ImmutableSandboxedEnvironment

class GrammarParser:
    @classmethod
    def from_string(cls, gbnf: str):
        return gbnf

class ModelRunner:
    def eval(self, tokens):
        return len(tokens)

    def format_vuln(self, tokenizer_config: dict):
        assert "chat_template" in tokenizer_config
        chat_template = tokenizer_config["chat_template"]
        env = jinja2.Environment(
            loader=jinja2.BaseLoader(),
            trim_blocks=True,
        ).from_string(chat_template)
        return env.render()

    def format_patched(self, tokenizer_config: dict):
        chat_template = tokenizer_config["chat_template"]
        env = ImmutableSandboxedEnvironment(
            trim_blocks=True,
        ).from_string(chat_template)
        return env.render()

    def format_const_template_and_grammar(self, dynamic_gbnf: str):
        fixed_tpl = "{% for m in messages %}{{ m.content }}{% endfor %}"
        renderer = jinja2.Environment(
            loader=jinja2.BaseLoader(),
        ).from_string(fixed_tpl)
        g = GrammarParser.from_string(dynamic_gbnf)
        return renderer.render(), g
""".strip()
                + "\n",
                encoding="utf-8",
            )

            res = run_preprocess(root, use_git_churn=False)
            by_name = {n.method_name: n for n in res["nodes"]}

            # `def eval(self, tokens)` must NOT trigger code_eval
            self.assertNotIn("eval", by_name)

            # Unsandboxed multi-line jinja2.Environment(loader=BaseLoader()).from_string(chat_template) -> VIOLATED
            self.assertIn("format_vuln", by_name)
            self.assertEqual(by_name["format_vuln"].logic_verdict["status"], "VIOLATED")
            self.assertIn("python_ssti_template_injection", by_name["format_vuln"].logic_verdict["explicit_violations"])

            # ImmutableSandboxedEnvironment(...).from_string(chat_template) -> SATISFIED (counterfactual suppression)
            self.assertIn("format_patched", by_name)
            self.assertEqual(by_name["format_patched"].logic_verdict["status"], "SATISFIED")
            self.assertEqual(by_name["format_patched"].logic_verdict["explicit_violations"], [])
            self.assertGreater(
                by_name["format_vuln"].priority_score,
                by_name["format_patched"].priority_score + 40.0,
            )

            # Hardcoded local constant string + non-template `GrammarParser.from_string` -> NOT VIOLATED
            if "format_const_template_and_grammar" in by_name:
                self.assertNotEqual(
                    by_name["format_const_template_and_grammar"].logic_verdict["status"],
                    "VIOLATED",
                )

    def test_js_cursor_loop_prototype_pollution_counterfactual_and_strict_eq_no_fp(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            vuln_dir = Path(td) / "vuln_pkg"
            safe_dir = Path(td) / "safe_pkg"
            vuln_dir.mkdir(parents=True)
            safe_dir.mkdir(parents=True)

            # Vulnerable `.split('.')` cursor-walk CommonJS default export + `===` read helper
            (vuln_dir / "util.js").write_text(
                """
function findObjectByKey(array, key, value) {
  for (let i = 0; i < array.length; i++) {
    if (array[i][key] === value) {
      return i;
    }
  }
  return -1;
}
module.exports = { findObjectByKey };
""".strip()
                + "\n",
                encoding="utf-8",
            )
            (vuln_dir / "processNested.js").write_text(
                """
module.exports = function(data) {
  let d = {}, keys = Object.keys(data);
  for (let i = 0; i < keys.length; i++) {
    let key = keys[i], value = data[key], current = d, keyParts = key.split('.');
    for (let index = 0; index < keyParts.length; index++) {
      let k = keyParts[index];
      if (index >= keyParts.length - 1) {
        current[k] = value;
      } else {
        if (!current[k]) current[k] = {};
        current = current[k];
      }
    }
  }
  return d;
};
""".strip()
                + "\n",
                encoding="utf-8",
            )

            # Counterfactual patched version using cross-file prototype key validator + `continue` (no Object.create(null) needed!)
            (safe_dir / "utilities.js").write_text(
                """
const OBJECT_PROTOTYPE_KEYS = Object.getOwnPropertyNames(Object.prototype);
const isSafeFromPollution = (base, key) => {
  return !OBJECT_PROTOTYPE_KEYS.includes(key);
};
module.exports = { isSafeFromPollution };
""".strip()
                + "\n",
                encoding="utf-8",
            )
            (safe_dir / "processNested.js").write_text(
                """
const { isSafeFromPollution } = require("./utilities");
module.exports = function(data) {
  let d = {}, keys = Object.keys(data);
  for (let i = 0; i < keys.length; i++) {
    let key = keys[i], value = data[key], current = d, keyParts = key.split('.');
    for (let index = 0; index < keyParts.length; index++) {
      let k = keyParts[index];
      if (!isSafeFromPollution(current, k)) {
        continue;
      }
      if (index >= keyParts.length - 1) {
        current[k] = value;
      } else {
        if (!current[k]) current[k] = {};
        current = current[k];
      }
    }
  }
  return d;
};
""".strip()
                + "\n",
                encoding="utf-8",
            )

            res_vuln = run_preprocess(vuln_dir, use_git_churn=False)
            vuln_by_file = {n.file_path: n for n in res_vuln["nodes"]}
            self.assertNotIn("util.js", vuln_by_file)
            self.assertIn("processNested.js", vuln_by_file)
            self.assertEqual(vuln_by_file["processNested.js"].logic_verdict["status"], "VIOLATED")
            self.assertIn(
                "js_prototype_pollution_cwe1321",
                vuln_by_file["processNested.js"].logic_verdict["explicit_violations"],
            )

            res_safe = run_preprocess(safe_dir, use_git_churn=False)
            safe_by_file = {n.file_path: n for n in res_safe["nodes"]}
            self.assertIn("processNested.js", safe_by_file)
            self.assertEqual(safe_by_file["processNested.js"].logic_verdict["status"], "SATISFIED")
            self.assertEqual(safe_by_file["processNested.js"].logic_verdict["explicit_violations"], [])
            self.assertGreater(
                vuln_by_file["processNested.js"].priority_score,
                safe_by_file["processNested.js"].priority_score + 45.0,
            )

    def test_python_const_tuple_setattr_closed_world_param_and_class_field_sql(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "const_prop"
            root.mkdir(parents=True)

            (root / "queue_store.py").write_text(
                """
import os
import sqlite3

class PriorityQueue:
    def __init__(self, db_path=":memory:", table="scrapy_queue"):
        self.table = table
        self.conn = sqlite3.connect(db_path)

    def clear(self):
        self.conn.execute("delete from %s" % self.table)

    def unsafe_delete_where(self, raw_clause: str):
        self.conn.execute("delete from queue where " + raw_clause)

class QueueWrapper:
    def __init__(self, db_path, table="spider_queue"):
        self.q = PriorityQueue(db_path, table=table)

class ActorHelper:
    def load_defaults(self):
        for attr, evar in (("name", "GIT_AUTHOR_NAME"), ("email", "GIT_AUTHOR_EMAIL")):
            setattr(self, attr, os.environ.get(evar, ""))

    def _set_internal_slot(self, slot_name: str, proc):
        setattr(self, slot_name, proc)

    def init_slots(self):
        self._set_internal_slot("cat_file_header", object())
        self._set_internal_slot("cat_file_all", object())

    def apply_untrusted_dict(self, payload: dict):
        for k, v in payload.items():
            setattr(self, k, v)
""".strip()
                + "\n",
                encoding="utf-8",
            )

            res = run_preprocess(root, use_git_churn=False)
            by_name = {n.method_name: n for n in res["nodes"]}

            # Constant class field `self.table` -> SATISFIED (no SQL injection FP)
            self.assertEqual(by_name["clear"].logic_verdict["status"], "SATISFIED")
            self.assertEqual(by_name["clear"].logic_verdict["explicit_violations"], [])

            # Dynamic SQL string concatenation -> still VIOLATED
            self.assertEqual(by_name["unsafe_delete_where"].logic_verdict["status"], "VIOLATED")
            self.assertIn("python_sql_orm_injection", by_name["unsafe_delete_where"].logic_verdict["explicit_violations"])

            # Constant tuple-unpacking loop & closed-world constant-caller internal helper -> NOT VIOLATED
            self.assertNotEqual(by_name["load_defaults"].logic_verdict["status"], "VIOLATED")
            self.assertEqual(by_name["_set_internal_slot"].logic_verdict["status"], "SATISFIED")

            # Truly dynamic `for k, v in payload.items(): setattr(self, k, v)` -> VIOLATED
            self.assertEqual(by_name["apply_untrusted_dict"].logic_verdict["status"], "VIOLATED")
            self.assertIn("python_dynamic_attr_pollution", by_name["apply_untrusted_dict"].logic_verdict["explicit_violations"])


    def test_python_cwe88_argument_injection_delimiter_protocol_and_kwargs_bypass(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "py_cwe88"
            root.mkdir(parents=True)

            (root / "git_guard.py").write_text(
                """
import re

RE_PROTO = re.compile(r"(.+)::.+")

def verify_protocol(u: str) -> None:
    if RE_PROTO.match(u):
        raise ValueError("unsafe protocol")

def verify_opts(opts: list[str]) -> None:
    for o in opts:
        if o.startswith("--upload-pack") or o.lstrip("-") == "c":
            raise ValueError("unsafe option")
""".strip()
                + "\n",
                encoding="utf-8",
            )

            (root / "ops.py").write_text(
                """
import shlex
import subprocess
from git_guard import verify_opts, verify_protocol

def tar_extract_vuln(archive_name: str):
    return subprocess.run(["tar", "-xf", archive_name], check=True)

def tar_extract_safe(archive_name: str):
    if archive_name.startswith("-"):
        raise ValueError("leading dash")
    return subprocess.run(["tar", "-xf", "--", archive_name], check=True)

class RepoOps:
    def clone_unpatched(self, git, url: str, dest: str, multi_options=None, **kwargs):
        return git.clone(multi_options, url, dest, **kwargs)

    def clone_partial_kwargs_bypass(self, git, url: str, dest: str, multi_options=None, **kwargs):
        multi = shlex.split(" ".join(multi_options)) if multi_options else None
        verify_protocol(str(url))
        if multi_options:
            verify_opts(multi_options)
        return git.clone(multi, "--", str(url), dest, **kwargs)

    def clone_fully_guarded(self, git, url: str, dest: str, multi_options=None, **kwargs):
        multi = shlex.split(" ".join(multi_options)) if multi_options else None
        verify_protocol(str(url))
        verify_opts(list(kwargs.keys()))
        if multi_options:
            verify_opts(multi_options)
        return git.clone(multi, "--", str(url), dest, **kwargs)
""".strip()
                + "\n",
                encoding="utf-8",
            )

            res = run_preprocess(root, use_git_churn=False)
            by_name = {n.method_name: n for n in res["nodes"]}

            self.assertEqual(by_name["tar_extract_vuln"].logic_verdict["status"], "VIOLATED")
            self.assertIn("cwe88_argument_option_injection", by_name["tar_extract_vuln"].logic_verdict["explicit_violations"])
            self.assertEqual(by_name["tar_extract_safe"].logic_verdict["status"], "SATISFIED")

            # Unpatched & partial-kwargs-bypass (CVE-2023-40267 style) -> VIOLATED
            self.assertEqual(by_name["clone_unpatched"].logic_verdict["status"], "VIOLATED")
            self.assertEqual(by_name["clone_partial_kwargs_bypass"].logic_verdict["status"], "VIOLATED")
            self.assertIn(
                "cwe88_argument_option_injection",
                by_name["clone_partial_kwargs_bypass"].logic_verdict["explicit_violations"],
            )

            # Fully guarded (`"--"` + protocol validator + multi_options AND kwargs.keys() option validator) -> SATISFIED
            self.assertEqual(by_name["clone_fully_guarded"].logic_verdict["status"], "SATISFIED")
            self.assertEqual(by_name["clone_fully_guarded"].logic_verdict["explicit_violations"], [])

    def test_js_cwe88_git_task_partial_guard_vs_spawn_args_plugin_counterfactual(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            vuln_dir = Path(td) / "sg_314"
            safe_dir = Path(td) / "sg_316"
            vuln_dir.mkdir(parents=True)
            safe_dir.mkdir(parents=True)

            clone_ts = """
function disallowedCommand(command: string) {
  return /^--upload-pack(=|$)/.test(command);
}
export function cloneTask(repo: string, directory: string, customArgs: string[]) {
  const commands = ['clone', ...customArgs];
  if (repo) commands.push(repo);
  if (directory) commands.push(directory);
  if (commands.find(disallowedCommand)) {
    throw new Error('blocked');
  }
  return { commands };
}
""".strip() + "\n"

            runner_ts = """
import { spawn } from 'child_process';
export class Executor {
  run(task: any, plugins: any) {
    const args = plugins.exec('spawn.args', [...task.commands]);
    return spawn('git', args);
  }
}
""".strip() + "\n"

            (vuln_dir / "clone.ts").write_text(clone_ts, encoding="utf-8")
            (vuln_dir / "runner.ts").write_text(runner_ts, encoding="utf-8")

            (safe_dir / "clone.ts").write_text(clone_ts, encoding="utf-8")
            (safe_dir / "runner.ts").write_text(runner_ts, encoding="utf-8")
            (safe_dir / "block-plugin.ts").write_text(
                """
function preventProto(arg: string, next: string) {
  if (arg.trim().toLowerCase() === '-c' && /^\s*protocol(\.[a-z]+)?\.allow/.test(next)) {
    throw new Error('unsafe protocol.allow');
  }
}
function preventPack(arg: string) {
  if (/^\s*--(upload|receive)-pack/.test(arg)) {
    throw new Error('unsafe pack');
  }
}
export function blockUnsafePlugin() {
  return {
    type: 'spawn.args',
    action(args: string[]) {
      args.forEach((cur, i) => {
        preventProto(cur, args[i + 1] || '');
        preventPack(cur);
      });
      return args;
    }
  };
}
""".strip()
                + "\n",
                encoding="utf-8",
            )
            (safe_dir / "factory.ts").write_text(
                """
import { blockUnsafePlugin } from './block-plugin';
export function makeClient(plugins: any) {
  plugins.add(blockUnsafePlugin());
}
""".strip()
                + "\n",
                encoding="utf-8",
            )

            res_v = run_preprocess(vuln_dir, use_git_churn=False)
            v_by_name = {n.method_name: n for n in res_v["nodes"]}
            self.assertEqual(v_by_name["cloneTask"].logic_verdict["status"], "VIOLATED")
            self.assertIn("cwe88_argument_option_injection", v_by_name["cloneTask"].logic_verdict["explicit_violations"])

            res_s = run_preprocess(safe_dir, use_git_churn=False)
            s_by_name = {n.method_name: n for n in res_s["nodes"]}
            self.assertEqual(s_by_name["cloneTask"].logic_verdict["status"], "SATISFIED")
            self.assertEqual(s_by_name["cloneTask"].logic_verdict["explicit_violations"], [])
            self.assertGreater(
                v_by_name["cloneTask"].priority_score,
                s_by_name["cloneTask"].priority_score + 45.0,
            )


if __name__ == "__main__":
    unittest.main()
