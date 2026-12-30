"""Unit tests for v2.17.0 polyglot evolution:
1. First-class buildless Python frontend (stdlib ast + pre-healer + K3 rules)
2. JS/TS 3-label Prototype Pollution automaton + POIV gadget pairing + Electron weak origin
3. Universal cross-language / cross-process BoundaryContract linker (Electron IPC, PyExt, WebView)
4. Enhanced SARIF v2.1.0 exporter (--export-sarif -> report.sarif.json)
"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

import hnuhound
from hnuhound.cli import main as cli_main, run_preprocess


class TestV2170PolyglotEvolution(unittest.TestCase):
    def test_version_2170(self) -> None:
        self.assertIn(hnuhound.__version__, ("2.17.0", "3.0.0-alpha.4"))

    def test_buildless_python_frontend_k3_vulns_vs_safe_and_prehealer(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # 1) Vulnerable Flask/FastAPI + AI tool endpoints
            (root / "app.py").write_text(
                """
import os
import pickle
import subprocess
import yaml
import torch
from flask import Flask, request, render_template_string, render_template

app = Flask(__name__)

@app.route("/unpickle", methods=["POST"])
def load_session():
    raw = request.data
    return pickle.loads(raw)

@app.route("/yaml_bad", methods=["POST"])
def parse_yaml_bad():
    body = request.get_data(as_text=True)
    return yaml.load(body, Loader=yaml.UnsafeLoader)

@app.route("/yaml_safe", methods=["POST"])
def parse_yaml_safe():
    body = request.get_data(as_text=True)
    return yaml.safe_load(body)

@app.route("/torch_bad")
def load_model_bad():
    model_path = request.args.get("p")
    return torch.load(model_path)

@app.route("/torch_safe")
def load_model_safe():
    model_path = request.args.get("p")
    return torch.load(model_path, weights_only=True)

@app.route("/ssti_bad")
def greet_ssti():
    name = request.args.get("name")
    return render_template_string("<h1>Hello " + name + "</h1>")

@app.route("/ssti_safe")
def greet_safe():
    name = request.args.get("name")
    return render_template("hello.html", name=name)

@app.route("/cmd_bad")
def run_diag_bad():
    host = request.args.get("host")
    return subprocess.run(f"ping -c 1 {host}", shell=True, capture_output=True)

@app.route("/cmd_safe")
def run_diag_safe():
    host = request.args.get("host")
    return subprocess.run(["ping", "-c", "1", host], shell=False, capture_output=True)

@app.route("/attr_pollute", methods=["POST"])
def update_profile():
    key = request.json.get("k")
    val = request.json.get("v")
    setattr(app, key, val)
    return "ok"
""".strip()
                + "\n",
                encoding="utf-8",
            )
            # 2) Syntax-broken / decompiled Python file to test fault-tolerant pre-healer
            (root / "decompiled_broken.py").write_text(
                """
import os
def broken_exec(user_cmd):
    x = (1 + 2   # unclosed syntax artifact from decompiler
    os.system(user_cmd)
""".strip()
                + "\n",
                encoding="utf-8",
            )

            res = run_preprocess(root, languages="python", use_git_churn=False)
            self.assertEqual(res["stats"]["python_files_scanned"], 2)
            by_name = {n.method_name: n for n in res["nodes"]}

            # Vulnerable endpoints must be K3 VIOLATED
            for vuln_fn in (
                "load_session",
                "parse_yaml_bad",
                "load_model_bad",
                "greet_ssti",
                "run_diag_bad",
                "update_profile",
            ):
                self.assertIn(vuln_fn, by_name, f"Missing vulnerable Python node {vuln_fn}")
                self.assertEqual(
                    by_name[vuln_fn].logic_verdict.get("status"),
                    "VIOLATED",
                    f"Expected {vuln_fn} to be VIOLATED, got {by_name[vuln_fn].logic_verdict}",
                )

            # Safe counterparts must NOT be VIOLATED
            for safe_fn in ("parse_yaml_safe", "load_model_safe", "greet_safe", "run_diag_safe"):
                if safe_fn in by_name:
                    self.assertNotEqual(
                        by_name[safe_fn].logic_verdict.get("status"),
                        "VIOLATED",
                        f"Safe function {safe_fn} should not be VIOLATED: {by_name[safe_fn].logic_verdict}",
                    )

            # Pre-healer must recover broken_exec from decompiled_broken.py
            self.assertIn("broken_exec", by_name)
            self.assertEqual(by_name["broken_exec"].logic_verdict.get("status"), "VIOLATED")

    def test_js_prototype_pollution_3label_poiv_gadgets_and_electron_weak_origin(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "merge.js").write_text(
                """
const cp = require("child_process");

function deepMergeVuln(target, source) {
    for (const k in source) {
        if (typeof source[k] === "object" && source[k] !== null) {
            if (!target[k]) target[k] = {};
            deepMergeVuln(target[k], source[k]);
        } else {
            target[k] = source[k];
        }
    }
    return target;
}

function deepMergeSafe(target, source) {
    for (const k of Object.keys(source)) {
        if (k === "__proto__" || k === "constructor" || k === "prototype") continue;
        if (!Object.hasOwn(source, k)) continue;
        target[k] = source[k];
    }
    return target;
}

function spawnHelper(args) {
    return cp.spawn("git", args);
}

function handlePostMessageWeak(event) {
    if (event.origin.indexOf("trusted.example.com") !== -1) {
        eval(event.data.script);
    }
}

function handlePostMessageStrict(event) {
    if (event.origin === "https://trusted.example.com") {
        return event.data.id;
    }
}
""".strip()
                + "\n",
                encoding="utf-8",
            )

            res = run_preprocess(root, languages="js", use_git_churn=False)
            by_name = {n.method_name: n for n in res["nodes"]}

            # 1) Prototype pollution: pseudo-guard typeof===object still VIOLATED, real guard NOT VIOLATED
            self.assertIn("deepMergeVuln", by_name)
            self.assertEqual(by_name["deepMergeVuln"].logic_verdict.get("status"), "VIOLATED")
            if "deepMergeSafe" in by_name:
                self.assertNotEqual(by_name["deepMergeSafe"].logic_verdict.get("status"), "VIOLATED")

            # 2) POIV gadget pairing: spawnHelper in repo paired with deepMergeVuln
            poiv = res["theory"].get("poiv_gadgets") or {}
            self.assertGreaterEqual(poiv.get("gadgets_found", 0), 1)
            self.assertGreaterEqual(len(poiv.get("poiv_pairs") or []), 1)
            self.assertTrue(by_name["deepMergeVuln"].context.get("poiv_rce_gadgets"))

            # 3) Electron weak origin check VIOLATED vs strict origin check safe
            self.assertIn("handlePostMessageWeak", by_name)
            self.assertEqual(by_name["handlePostMessageWeak"].logic_verdict.get("status"), "VIOLATED")
            if "handlePostMessageStrict" in by_name:
                self.assertNotEqual(by_name["handlePostMessageStrict"].logic_verdict.get("status"), "VIOLATED")

    def test_universal_boundary_contract_linker_electron_pyext_webview(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Electron Renderer <-> Main IPC
            (root / "renderer.js").write_text(
                """
const { ipcRenderer } = require("electron");
function triggerRun(userCmd) {
    return ipcRenderer.invoke("exec-shell", userCmd);
}
""".strip()
                + "\n",
                encoding="utf-8",
            )
            (root / "main.js").write_text(
                """
const { ipcMain } = require("electron");
const { exec } = require("child_process");
function registerIpc() {
    ipcMain.handle("exec-shell", (event, cmd) => {
        return exec(cmd);
    });
}
""".strip()
                + "\n",
                encoding="utf-8",
            )

            # Python <-> C Extension (PyMethodDef)
            (root / "native_ext.c").write_text(
                """
#include <Python.h>
#include <stdlib.h>

static PyObject* c_fast_exec(PyObject* self, PyObject* args) {
    const char* cmd = NULL;
    if (!PyArg_ParseTuple(args, "s", &cmd)) return NULL;
    system(cmd);
    Py_RETURN_NONE;
}

static PyMethodDef NativeMethods[] = {
    {"fast_exec", c_fast_exec, METH_VARARGS, "Run native command"},
    {NULL, NULL, 0, NULL}
};
""".strip()
                + "\n",
                encoding="utf-8",
            )
            (root / "wrapper.py").write_text(
                """
import native_ext
from flask import request

def py_route():
    cmd = request.args.get("c")
    return native_ext.fast_exec(cmd)
""".strip()
                + "\n",
                encoding="utf-8",
            )

            # JS <-> Android WebView @JavascriptInterface
            (root / "page.js").write_text(
                """
function callAndroid(u) {
    window.AppBridge.openNativeUrl(u);
}
""".strip()
                + "\n",
                encoding="utf-8",
            )
            (root / "AppBridge.java").write_text(
                """
package com.example;
import android.webkit.JavascriptInterface;
public class AppBridge {
    @JavascriptInterface
    public void openNativeUrl(String url) {
        Runtime.getRuntime().exec(url);
    }
}
""".strip()
                + "\n",
                encoding="utf-8",
            )

            res = run_preprocess(root, languages="all", use_git_churn=False)
            bl = res["theory"].get("boundary_linker") or {}
            links = bl.get("linked_contracts") or []
            schemes = {lk.get("protocol") for lk in links}
            self.assertIn("electron-ipc", schemes, f"Missing electron-ipc link in {links}")
            self.assertIn("pyext", schemes, f"Missing pyext link in {links}")
            self.assertIn("webview-js", schemes, f"Missing webview-js link in {links}")

            # Verify Electron +1 event offset contract
            ipc_links = [lk for lk in links if lk.get("protocol") == "electron-ipc"]
            self.assertTrue(any(lk.get("param_offset") == 1 for lk in ipc_links))

    def test_cli_export_sarif_v210_with_ledger(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "src"
            out = Path(tmp) / "out"
            root.mkdir()
            (root / "vuln.py").write_text(
                """
import pickle
from flask import Flask, request
app = Flask(__name__)

@app.route("/load", methods=["POST"])
def load_obj():
    return pickle.loads(request.data)
""".strip()
                + "\n",
                encoding="utf-8",
            )
            rc = cli_main(
                [
                    "--sources",
                    str(root),
                    "--out-dir",
                    str(out),
                    "--no-git-churn",
                    "--export-sarif",
                ]
            )
            self.assertEqual(rc, 0)
            sarif_path = out / "report.sarif.json"
            self.assertTrue(sarif_path.is_file())
            sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
            self.assertEqual(sarif.get("version"), "2.1.0")
            self.assertEqual(sarif["runs"][0]["tool"]["driver"]["name"], "Hnuhound")
            results = sarif["runs"][0]["results"]
            self.assertGreaterEqual(len(results), 1)
            first = results[0]
            self.assertEqual(first["level"], "error")
            ledger = first["properties"]["hnuhound_ledger"]
            self.assertEqual(ledger["k3_status"], "VIOLATED")
            self.assertIn("three_axis_quorum", ledger)
            self.assertIn("evidence_balance", ledger)
            self.assertIn("codeFlows", first)


if __name__ == "__main__":
    unittest.main()
