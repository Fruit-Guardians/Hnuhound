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


    def test_python_cwe88_tar_rsync_curl_ssh_find_dangerous_flags(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "py_bins"
            root.mkdir(parents=True)

            (root / "cli_guards.py").write_text(
                """
def check_tar_partial(opts: list[str]) -> None:
    # Incomplete denylist: blocks --checkpoint-action only, misses --to-command / --use-compress-program
    for o in opts:
        if o.startswith("--checkpoint-action"):
            raise ValueError("blocked checkpoint")

def check_tar_complete(opts: list[str]) -> None:
    for o in opts:
        if (
            o.startswith("--checkpoint")
            or o.startswith("--to-command")
            or o.startswith("--use-compress-program")
            or o == "-I"
        ):
            raise ValueError("blocked tar exec flag")

def check_rsync_partial(opts: list[str]) -> None:
    # Incomplete denylist: blocks -e / --rsh only, misses --rsync-path
    for o in opts:
        if o == "-e" or o.startswith("--rsh"):
            raise ValueError("blocked rsh")

def check_rsync_complete(opts: list[str]) -> None:
    for o in opts:
        if o == "-e" or o.startswith("--rsh") or o.startswith("--rsync-path"):
            raise ValueError("blocked rsync exec flag")
""".strip()
                + "\n",
                encoding="utf-8",
            )

            (root / "runners.py").write_text(
                """
import asyncio
import os
import subprocess
from cli_guards import (
    check_rsync_complete,
    check_rsync_partial,
    check_tar_complete,
    check_tar_partial,
)

def tar_unseparated_member(out_tar: str, member: str):
    return subprocess.run(["tar", "-czf", out_tar, member], check=True)

def tar_partial_opts_bypass(opts: list[str], out_tar: str, member: str):
    check_tar_partial(opts)
    return subprocess.run(["tar", *opts, "-czf", out_tar, "--", member], check=True)

def tar_complete_safe(opts: list[str], out_tar: str, member: str):
    check_tar_complete(opts)
    return subprocess.run(["tar", *opts, "-czf", out_tar, "--", member], check=True)

def rsync_rsh_sink_vuln(user_rsh: str, src: str, dst: str):
    return subprocess.run(["rsync", "-av", "-e", user_rsh, "--", src, dst], check=True)

def rsync_partial_opts_bypass(opts: list[str], src: str, dst: str):
    check_rsync_partial(opts)
    return subprocess.run(["rsync", "-av", *opts, "--", src, dst], check=True)

def rsync_complete_safe(opts: list[str], src: str, dst: str):
    check_rsync_complete(opts)
    return subprocess.run(["rsync", "-av", *opts, "--", src, dst], check=True)

def curl_delim_only_proto_smuggle(url: str):
    return subprocess.run(["curl", "-s", "--", url], check=True)

def curl_config_flag_vuln(cfg_file: str, url: str):
    return subprocess.run(["curl", "-K", cfg_file, "--proto", "=https,http", "--", url], check=True)

def curl_proto_locked_safe(auth_hdr: str, url: str):
    return subprocess.run(["curl", "-H", auth_hdr, "--proto", "=https,http", "--", url], check=True)

def curl_https_allowlist_safe(url: str):
    if not url.startswith(("https://", "http://")):
        raise ValueError("https/http only")
    return subprocess.run(["curl", "-s", url], check=True)

async def ssh_async_unseparated_vuln(destination: str):
    args = ["-M", "-N"]
    return await asyncio.create_subprocess_exec(*("/usr/bin/ssh", *args, destination))

async def ssh_async_delim_safe(destination: str):
    args = ["-M", "-N"]
    return await asyncio.create_subprocess_exec(*("ssh", *args, "--", destination))

def find_delim_bypass_vuln(user_dir: str):
    # GNU find still evaluates `-exec` / `-delete` predicates AFTER `--`!
    return subprocess.run(["find", "--", user_dir, "-type", "f"], check=True)

def find_exec_cmd_vuln(user_cmd: str):
    return subprocess.run(["find", ".", "-exec", user_cmd, "{}", ";"], check=True)

def find_anchored_and_name_bound_safe(user_dir: str, pattern: str):
    return subprocess.run(["find", os.path.abspath(user_dir), "-name", pattern], check=True)
""".strip()
                + "\n",
                encoding="utf-8",
            )

            res = run_preprocess(root, use_git_churn=False)
            by_name = {n.method_name: n for n in res["nodes"]}

            for vuln_fn in (
                "tar_unseparated_member",
                "tar_partial_opts_bypass",
                "rsync_rsh_sink_vuln",
                "rsync_partial_opts_bypass",
                "curl_delim_only_proto_smuggle",
                "curl_config_flag_vuln",
                "ssh_async_unseparated_vuln",
                "find_delim_bypass_vuln",
                "find_exec_cmd_vuln",
            ):
                self.assertEqual(by_name[vuln_fn].logic_verdict["status"], "VIOLATED", msg=vuln_fn)
                self.assertIn(
                    "cwe88_argument_option_injection",
                    by_name[vuln_fn].logic_verdict["explicit_violations"],
                    msg=vuln_fn,
                )

            for safe_fn in (
                "tar_complete_safe",
                "rsync_complete_safe",
                "curl_proto_locked_safe",
                "curl_https_allowlist_safe",
                "ssh_async_delim_safe",
                "find_anchored_and_name_bound_safe",
            ):
                self.assertEqual(by_name[safe_fn].logic_verdict["status"], "SATISFIED", msg=safe_fn)
                self.assertEqual(by_name[safe_fn].logic_verdict["explicit_violations"], [], msg=safe_fn)

    def test_js_ts_cwe88_ssh_scp_tar_rsync_curl_find_multihop(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "ts_bins"
            root.mkdir(parents=True)

            (root / "validators.ts").write_text(
                """
export function assertSafeHost(host: string): void {
  if (!/^[A-Za-z0-9_.@:][A-Za-z0-9._@:-]*$/.test(host)) {
    throw new Error('unsafe host');
  }
}

export function assertLocalScpPath(localPath: string): void {
  const colon = localPath.indexOf(':');
  if (colon === -1) return;
  const sep = localPath.indexOf('/');
  if (sep !== -1 && sep < colon) return;
  throw new Error('remote scp spec rejected');
}

export function assertSafeFindPreds(preds: string[]): void {
  for (const p of preds) {
    if (p.startsWith('-exec') || p === '-delete' || p.startsWith('-ok')) {
      throw new Error('unsafe find predicate');
    }
  }
}
""".strip()
                + "\n",
                encoding="utf-8",
            )

            (root / "client.ts").write_text(
                """
import { spawn, execFile } from 'child_process';
import * as path from 'path';
import { assertSafeHost, assertLocalScpPath, assertSafeFindPreds } from './validators';

const SSH_BIN = 'ssh';
const SCP_BIN = 'scp';
const STRICT_OPTS = ['-o', 'StrictHostKeyChecking=accept-new'];

export class SysClient {
  sshProxyCmdVuln(hostAlias: string, cmd: string) {
    return spawn(SSH_BIN, [...STRICT_OPTS, hostAlias, cmd]);
  }

  sshDelimSafe(hostAlias: string, cmd: string) {
    assertSafeHost(hostAlias);
    return spawn(SSH_BIN, [...STRICT_OPTS, '--', hostAlias, cmd]);
  }

  scpRemoteSpecBypassVuln(hostAlias: string, localPath: string, remotePath: string) {
    assertSafeHost(hostAlias);
    return execFile(SCP_BIN, [...STRICT_OPTS, '--', localPath, `${hostAlias}:${remotePath}`]);
  }

  scpFullSafe(hostAlias: string, localPath: string, remotePath: string) {
    assertSafeHost(hostAlias);
    assertLocalScpPath(localPath);
    return execFile(SCP_BIN, [...STRICT_OPTS, '--', localPath, `${hostAlias}:${remotePath}`]);
  }

  findDelimBypassVuln(dir: string) {
    return spawn('find', ['--', dir, '-type', 'f']);
  }

  findAnchoredAndGuardedSafe(dir: string, pat: string, extraPreds: string[]) {
    assertSafeFindPreds(extraPreds);
    return spawn('find', [path.resolve(dir), '-name', pat, ...extraPreds]);
  }

  curlUnseparatedVuln(url: string) {
    return execFile('curl', ['-s', url]);
  }

  curlProtoLockedSafe(headerVal: string, url: string) {
    return execFile('curl', ['-H', headerVal, '--proto', '=https,http', '--', url]);
  }
}
""".strip()
                + "\n",
                encoding="utf-8",
            )

            res = run_preprocess(root, use_git_churn=False)
            by_name = {n.method_name: n for n in res["nodes"]}

            for vuln_m in (
                "sshProxyCmdVuln",
                "scpRemoteSpecBypassVuln",
                "findDelimBypassVuln",
                "curlUnseparatedVuln",
            ):
                self.assertEqual(by_name[vuln_m].logic_verdict["status"], "VIOLATED", msg=vuln_m)
                self.assertIn(
                    "cwe88_argument_option_injection",
                    by_name[vuln_m].logic_verdict["explicit_violations"],
                    msg=vuln_m,
                )

            for safe_m in (
                "sshDelimSafe",
                "scpFullSafe",
                "findAnchoredAndGuardedSafe",
                "curlProtoLockedSafe",
            ):
                self.assertEqual(by_name[safe_m].logic_verdict["status"], "SATISFIED", msg=safe_m)
                self.assertEqual(by_name[safe_m].logic_verdict["explicit_violations"], [], msg=safe_m)



    def test_k4_manifest_vs_latent_dunder_all_and_pure_slots_disproof(self) -> None:
        """Verify K4 MANIFEST_VIOLATED vs LATENT_VIOLATED stratification (__all__ / ESM export) & pure-__slots__ disproof."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "k4_repo"
            out = Path(td) / "out"
            root.mkdir(parents=True)

            (root / "git_cmd.py").write_text(
                """
import subprocess

__all__ = ("PublicGitService",)


def dict_to_slots_helper(self, state_map, excluded=()):
    for k, v in state_map.items():
        setattr(self, k, v)
    for k in excluded:
        setattr(self, k, None)


def unexported_latent_eval(raw_expr: str):
    return eval(raw_expr)


def _private_reachable_clone(repo_url: str):
    return subprocess.Popen(["git", "clone", repo_url])


class PublicGitService:
    __slots__ = ("_working_dir", "_git_options")

    def __setstate__(self, d):
        dict_to_slots_helper(self, d, excluded=("_git_options",))

    def clone_from_public(self, url: str):
        return _private_reachable_clone(url)
""".strip()
                + "\n",
                encoding="utf-8",
            )

            (root / "esm_mod.ts").write_text(
                """
import { execSync } from 'child_process';

function _deadInternalExec(cmd: string) {
  return execSync(`sh -c ${cmd}`);
}

export function publicRun(cmd: string) {
  return _reachableInternalExec(cmd);
}

function _reachableInternalExec(c: string) {
  return execSync(`sh -c ${c}`);
}
""".strip()
                + "\n",
                encoding="utf-8",
            )

            rc = cli_main(["--sources", str(root), "--out-dir", str(out), "--export-sarif", "--no-git-churn"])
            self.assertEqual(rc, 0)

            nodes = json.loads((out / "nodes.json").read_text(encoding="utf-8"))
            summary = json.loads((out / "summary.json").read_text(encoding="utf-8"))
            sarif = json.loads((out / "report.sarif.json").read_text(encoding="utf-8"))
            by_name = {n["method_name"]: n for n in nodes}

            # 1. Closed-world pure-`__slots__` + `__setstate__` helper excluded from `__all__` -> SATISFIED (`slot_safe`)
            self.assertEqual(by_name["dict_to_slots_helper"]["logic_verdict"]["status"], "SATISFIED")
            self.assertEqual(by_name["dict_to_slots_helper"]["logic_verdict"]["k4_status"], "SATISFIED")
            self.assertIn("slot_safe", by_name["dict_to_slots_helper"]["context"]["ir_ssa_verified_guards"])

            # 2. Private helpers transitively reachable from public `__all__` / `export` APIs -> MANIFEST_VIOLATED
            self.assertEqual(by_name["_private_reachable_clone"]["logic_verdict"]["status"], "VIOLATED")
            self.assertEqual(by_name["_private_reachable_clone"]["logic_verdict"]["k4_status"], "MANIFEST_VIOLATED")
            self.assertEqual(by_name["_reachableInternalExec"]["logic_verdict"]["status"], "VIOLATED")
            self.assertEqual(by_name["_reachableInternalExec"]["logic_verdict"]["k4_status"], "MANIFEST_VIOLATED")

            # 3. Unexported helpers NOT reachable from any public API -> LATENT_VIOLATED (K3 projects to UNPROVEN)
            self.assertEqual(by_name["unexported_latent_eval"]["logic_verdict"]["status"], "UNPROVEN")
            self.assertEqual(by_name["unexported_latent_eval"]["logic_verdict"]["k4_status"], "LATENT_VIOLATED")
            self.assertIn("python_code_eval", by_name["unexported_latent_eval"]["logic_verdict"]["latent_violations"])
            self.assertEqual(by_name["unexported_latent_eval"]["logic_verdict"]["explicit_violations"], [])

            self.assertEqual(by_name["_deadInternalExec"]["logic_verdict"]["status"], "UNPROVEN")
            self.assertEqual(by_name["_deadInternalExec"]["logic_verdict"]["k4_status"], "LATENT_VIOLATED")

            # 4. Ranking calibration: MANIFEST_VIOLATED > LATENT_VIOLATED > SATISFIED
            self.assertGreater(
                by_name["_private_reachable_clone"]["priority_score"],
                by_name["unexported_latent_eval"]["priority_score"] + 10.0,
            )
            self.assertGreater(
                by_name["unexported_latent_eval"]["priority_score"],
                by_name["dict_to_slots_helper"]["priority_score"] + 15.0,
            )

            # 5. Summary K4 distribution & SARIF ledger export
            k4_dist = summary["theory"]["logic_k4_distribution"]
            self.assertGreaterEqual(k4_dist.get("MANIFEST_VIOLATED", 0), 2)
            self.assertGreaterEqual(k4_dist.get("LATENT_VIOLATED", 0), 2)
            sarif_by_sym = {
                r["properties"]["hnuhound_ledger"]["symbol"]: r["properties"]["hnuhound_ledger"]
                for r in sarif["runs"][0]["results"]
            }
            self.assertEqual(sarif_by_sym["git_cmd::unexported_latent_eval"]["k4_status"], "LATENT_VIOLATED")
            self.assertIn("python_code_eval", sarif_by_sym["git_cmd::unexported_latent_eval"]["latent_violations"])

    def test_k4_pure_slots_rejects_inherited_dict_base_class(self) -> None:
        """Soundness check: subclass with `__slots__` inheriting from a non-slot repo base class still has `__dict__`."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "inh_slots"
            root.mkdir(parents=True)

            (root / "models.py").write_text(
                """
__all__ = ("ChildWithInheritedDict",)


def apply_state(self, state):
    for k, v in state.items():
        setattr(self, k, v)


class BaseWithDict:
    def helper(self):
        return 1


class ChildWithInheritedDict(BaseWithDict):
    __slots__ = ("only_slot",)

    def __setstate__(self, state):
        apply_state(self, state)
""".strip()
                + "\n",
                encoding="utf-8",
            )

            res = run_preprocess(root, use_git_churn=False)
            by_name = {n.method_name: n for n in res["nodes"]}
            # Must NOT receive `slot_safe` because `BaseWithDict` has no `__slots__`!
            self.assertNotEqual(by_name["apply_state"].logic_verdict["status"], "SATISFIED")
            self.assertEqual(by_name["apply_state"].logic_verdict["k4_status"], "LATENT_VIOLATED")

    def test_pinpoint_atomic_path_constraints_python_and_js(self) -> None:
        """Verify flow-sensitive Pinpoint P(C) ∩ N(C) != ∅ dead-branch pruning & reassignment invalidation."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "pinpoint_repo"
            root.mkdir(parents=True)

            (root / "py_paths.py").write_text(
                """
import os


def correlated_bool_alias_infeasible(role: str, expr: str):
    is_guest = (role == "guest")
    if is_guest:
        return None
    if role == "guest":
        return eval(expr)
    return "ok"


def numeric_bound_infeasible(count: int, cmd: str):
    if count >= 10:
        raise ValueError("too large")
    if count > 20:
        return os.system(cmd)
    return 0


def dominated_eq_collapses_to_const(subcmd: str):
    if subcmd != "status":
        return 1
    return os.system(subcmd)


def reassigned_var_stays_manifest_violated(mode: str, untrusted: str):
    if mode != "safe":
        return None
    mode = untrusted
    if mode != "safe":
        return eval(mode)
    return None
""".strip()
                + "\n",
                encoding="utf-8",
            )

            (root / "js_paths.js").write_text(
                """
const { execSync } = require("child_process");

function jsCorrelatedDeadBranch(role, cmd) {
  const isUntrusted = role === "guest";
  if (isUntrusted) return null;
  if (role === "guest") {
    return execSync(`run ${cmd}`);
  }
  return "safe";
}

function jsReassignedLiveBranch(role, nextRole, cmd) {
  if (role === "guest") return null;
  role = nextRole;
  if (role === "guest") {
    return execSync(`run ${cmd}`);
  }
  return "done";
}

module.exports = { jsCorrelatedDeadBranch, jsReassignedLiveBranch };
""".strip()
                + "\n",
                encoding="utf-8",
            )

            res = run_preprocess(root, use_git_churn=False)
            by_name = {n.method_name: n for n in res["nodes"]}

            for safe_fn in (
                "correlated_bool_alias_infeasible",
                "numeric_bound_infeasible",
                "dominated_eq_collapses_to_const",
                "jsCorrelatedDeadBranch",
            ):
                self.assertEqual(by_name[safe_fn].logic_verdict["status"], "SATISFIED", msg=safe_fn)
                self.assertEqual(by_name[safe_fn].logic_verdict["k4_status"], "SATISFIED", msg=safe_fn)

            for vuln_fn in (
                "reassigned_var_stays_manifest_violated",
                "jsReassignedLiveBranch",
            ):
                self.assertEqual(by_name[vuln_fn].logic_verdict["status"], "VIOLATED", msg=vuln_fn)
                self.assertEqual(by_name[vuln_fn].logic_verdict["k4_status"], "MANIFEST_VIOLATED", msg=vuln_fn)

    def test_python_intraprocedural_phi_join_weak_update_and_ternary_guard_intersection(self) -> None:
        """Verify structured _BranchStmt phi-join prevents partial-branch const/guard leaks while proving exhaustive branches."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "py_phi"
            root.mkdir(parents=True)

            (root / "phi_cases.py").write_text(
                """
import os
import shlex

def assert_safe_relpath(p: str) -> None:
    if not p.startswith("/srv/allowed/"):
        raise ValueError("outside allowed root")

def partial_const_overwrite_vuln(user_cmd: str, use_safe: bool):
    cmd = user_cmd
    if use_safe:
        cmd = "echo safe"
    return os.system(cmd)

def partial_branch_guard_leak_vuln(user_path: str, strict_mode: bool):
    if strict_mode:
        assert_safe_relpath(user_path)
    return open(user_path, "rb")

@app.get('/read')
def api_read_file(user_path: str, strict_mode: bool):
    return partial_branch_guard_leak_vuln(user_path, strict_mode)

def exhaustive_branches_satisfied(user_cmd: str, mode: str):
    if mode == "ping":
        cmd = "echo pong"
    elif mode == "quoted":
        cmd = f"echo {shlex.quote(user_cmd)}"
    else:
        raise ValueError("unsupported mode")
    return os.system(cmd)

def ternary_partial_quote_vuln(user_cmd: str, quote_it: bool):
    cmd = shlex.quote(user_cmd) if quote_it else user_cmd
    return os.system(f"echo {cmd}")

def ternary_safe_fallback_and_devnull_satisfied(user_cmd: str, quote_it: bool):
    cmd = shlex.quote(user_cmd) if quote_it else "noop"
    with open(os.devnull, "wb") as sink_null:
        sink_null.write(b"ok")
    return os.system(f"echo {cmd}")
""".strip()
                + "\n",
                encoding="utf-8",
            )

            res = run_preprocess(root, use_git_churn=False)
            by_name = {n.method_name: n for n in res["nodes"]}

            for vuln_fn in (
                "partial_const_overwrite_vuln",
                "partial_branch_guard_leak_vuln",
                "ternary_partial_quote_vuln",
            ):
                self.assertEqual(by_name[vuln_fn].logic_verdict["k4_status"], "MANIFEST_VIOLATED", msg=vuln_fn)

            for safe_fn in (
                "exhaustive_branches_satisfied",
                "ternary_safe_fallback_and_devnull_satisfied",
            ):
                self.assertEqual(by_name[safe_fn].logic_verdict["k4_status"], "SATISFIED", msg=safe_fn)

    def test_python_key_sensitive_dict_literals_spread_update_and_dynamic_weak_update(self) -> None:
        """Verify per-key dictionary tracking (`d['k']`, `d.get('k')`, `{**d, 'k': 'lit'}`, and dynamic `d[dyn_k]` weak updates)."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "py_dict_slots"
            root.mkdir(parents=True)

            (root / "dict_flows.py").write_text(
                """
import os
import shlex

def dict_safe_and_escaped_keys_satisfied(raw_input: str):
    cfg = {
        "static_cmd": "uname -s",
        "escaped_cmd": shlex.quote(raw_input),
        "raw_cmd": raw_input,
    }
    os.system(cfg["static_cmd"])
    return os.system(f"echo {cfg.get('escaped_cmd', 'default')}")

def dict_tainted_sibling_key_violated(raw_input: str):
    cfg = {
        "static_cmd": "uname -s",
        "raw_cmd": raw_input,
    }
    return os.system(cfg["raw_cmd"])

def dict_spread_override_disproves_tainted_key(raw_input: str):
    base = {"cmd": raw_input, "label": "job"}
    overridden = {**base, "cmd": "echo fixed"}
    return os.system(overridden["cmd"])

def dict_dynamic_key_weak_update_taints_tracked_slot(dyn_k: str, raw_input: str):
    cfg = {"cmd": "echo clean"}
    cfg[dyn_k] = raw_input
    return os.system(cfg["cmd"])
""".strip()
                + "\n",
                encoding="utf-8",
            )

            res = run_preprocess(root, use_git_churn=False)
            by_name = {n.method_name: n for n in res["nodes"]}

            self.assertEqual(by_name["dict_safe_and_escaped_keys_satisfied"].logic_verdict["k4_status"], "SATISFIED")
            self.assertEqual(by_name["dict_spread_override_disproves_tainted_key"].logic_verdict["k4_status"], "SATISFIED")
            self.assertEqual(by_name["dict_tainted_sibling_key_violated"].logic_verdict["k4_status"], "MANIFEST_VIOLATED")
            self.assertEqual(by_name["dict_dynamic_key_weak_update_taints_tracked_slot"].logic_verdict["k4_status"], "MANIFEST_VIOLATED")

    def test_js_phi_join_multiline_object_destructuring_es5_proto_eval_and_provenance_latent(self) -> None:
        """Verify JS phi-joins, multi-line object literals/destructuring, ES5 prototype options eval (CVE-2022-29078), and provenance-guided latent stratification."""
        with tempfile.TemporaryDirectory() as td:
            vuln_dir = Path(td) / "js_step2_vuln"
            safe_dir = Path(td) / "js_step2_safe"
            vuln_dir.mkdir(parents=True)
            safe_dir.mkdir(parents=True)

            (vuln_dir / "flows.js").write_text(
                """
const { execSync } = require('child_process');

function partialIfConstOverwriteVuln(userCmd, flag) {
  let cmd = `sh -c ${userCmd}`;
  if (flag) {
    cmd = 'ls -la';
  }
  return execSync(cmd);
}

function exhaustiveIfElseSatisfied(userCmd, flag) {
  let cmd;
  if (flag) {
    cmd = 'ls -la';
  } else {
    cmd = shellEscape(userCmd);
  }
  return execSync(cmd);
}

function destructuredSafeAndSpreadSatisfied(raw) {
  const cfg = {
    safeCmd: 'whoami',
    cleanCmd: shellEscape(raw),
    badCmd: raw
  };
  const { safeCmd, cleanCmd } = cfg;
  const fixed = { ...cfg, badCmd: 'id' };
  execSync(safeCmd);
  execSync(fixed.badCmd);
  return execSync(cleanCmd);
}

function destructuredTaintedAliasVuln(raw) {
  const cfg = {
    safeCmd: 'whoami',
    badCmd: `sh -c ${raw}`
  };
  const { badCmd: aliasedDanger } = cfg;
  return execSync(aliasedDanger);
}

function internalIwHelper(iface) {
  return execSync(`iw dev ${iface} scan`);
}

function listWifiNetworks(callback) {
  const probedIface = getLocalAdapterName();
  const out = internalIwHelper(probedIface);
  return callback ? callback(out) : out;
}

app.post('/exec', (req, res) => {
  partialIfConstOverwriteVuln(req.body.cmd, req.body.flag);
  exhaustiveIfElseSatisfied(req.body.cmd, req.body.flag);
  destructuredSafeAndSpreadSatisfied(req.body.raw);
  destructuredTaintedAliasVuln(req.body.raw);
});

module.exports = {
  partialIfConstOverwriteVuln,
  exhaustiveIfElseSatisfied,
  destructuredSafeAndSpreadSatisfied,
  destructuredTaintedAliasVuln,
  listWifiNetworks
};
""".strip()
                + "\n",
                encoding="utf-8",
            )

            # CVE-2022-29078 style ES5 prototype compiler: unpatched (guards outputFunctionName only, forgets localsName) vs patched
            es5_common_head = """
var _JS_IDENTIFIER = /^[a-zA-Z_$][0-9a-zA-Z_$]*$/;

function MiniTemplate(text, opts) {
  this.templateText = text;
  this.source = '';
  var options = {};
  options.outputFunctionName = opts.outputFunctionName;
  options.localsName = opts.localsName || 'locals';
  options.filename = opts.filename;
  options.async = opts.async;
  this.opts = options;
}
"""
            (vuln_dir / "compiler.js").write_text(
                (
                    es5_common_head
                    + """
MiniTemplate.prototype = {
  compile: function () {
    var opts = this.opts;
    var prepended = '';
    var ctor;
    var sanitizedFilename = opts.filename ? JSON.stringify(opts.filename) : 'undefined';
    if (!this.source) {
      if (opts.outputFunctionName) {
        prepended += '  var ' + opts.outputFunctionName + ' = __append;\\n';
      }
      this.source = prepended + this.source;
    }
    var src = 'var __f = ' + sanitizedFilename + ';\\n' + this.source;
    if (opts.async) {
      ctor = (new Function('return (async function(){}).constructor;'))();
    } else {
      ctor = Function;
    }
    return new ctor(opts.localsName + ', escapeFn', src);
  }
};
exports.MiniTemplate = MiniTemplate;
"""
                ).strip()
                + "\n",
                encoding="utf-8",
            )

            (safe_dir / "compiler.js").write_text(
                (
                    es5_common_head
                    + """
MiniTemplate.prototype = {
  compile: function () {
    var opts = this.opts;
    var prepended = '';
    var ctor;
    var sanitizedFilename = opts.filename ? JSON.stringify(opts.filename) : 'undefined';
    if (!this.source) {
      if (opts.outputFunctionName) {
        if (!_JS_IDENTIFIER.test(opts.outputFunctionName)) {
          throw new Error('outputFunctionName is not a valid JS identifier.');
        }
        prepended += '  var ' + opts.outputFunctionName + ' = __append;\\n';
      }
      if (opts.localsName && !_JS_IDENTIFIER.test(opts.localsName)) {
        throw new Error('localsName is not a valid JS identifier.');
      }
      this.source = prepended + this.source;
    }
    var src = 'var __f = ' + sanitizedFilename + ';\\n' + this.source;
    if (opts.async) {
      ctor = (new Function('return (async function(){}).constructor;'))();
    } else {
      ctor = Function;
    }
    return new ctor(opts.localsName + ', escapeFn', src);
  }
};
exports.MiniTemplate = MiniTemplate;
"""
                ).strip()
                + "\n",
                encoding="utf-8",
            )

            res_v = run_preprocess(vuln_dir, use_git_churn=False)
            by_v = {f"{n.class_name}::{n.method_name}": n for n in res_v["nodes"]}

            self.assertEqual(by_v["flows::partialIfConstOverwriteVuln"].logic_verdict["k4_status"], "MANIFEST_VIOLATED")
            self.assertEqual(by_v["flows::exhaustiveIfElseSatisfied"].logic_verdict["k4_status"], "SATISFIED")
            self.assertEqual(by_v["flows::destructuredSafeAndSpreadSatisfied"].logic_verdict["k4_status"], "SATISFIED")
            self.assertEqual(by_v["flows::destructuredTaintedAliasVuln"].logic_verdict["k4_status"], "MANIFEST_VIOLATED")
            # Unexported helper called only with zero-provenance local adapter variable stays LATENT_VIOLATED
            self.assertEqual(by_v["flows::internalIwHelper"].logic_verdict["k4_status"], "LATENT_VIOLATED")
            # Unpatched ES5 prototype compile -> MANIFEST_VIOLATED (js_code_eval)
            self.assertEqual(by_v["MiniTemplate::compile"].logic_verdict["k4_status"], "MANIFEST_VIOLATED")
            self.assertIn("js_code_eval", by_v["MiniTemplate::compile"].logic_verdict["explicit_violations"])

            res_s = run_preprocess(safe_dir, use_git_churn=False)
            by_s = {f"{n.class_name}::{n.method_name}": n for n in res_s["nodes"]}
            self.assertEqual(by_s["MiniTemplate::compile"].logic_verdict["k4_status"], "SATISFIED")
            self.assertEqual(by_s["MiniTemplate::compile"].logic_verdict["explicit_violations"], [])


if __name__ == "__main__":

    unittest.main()
