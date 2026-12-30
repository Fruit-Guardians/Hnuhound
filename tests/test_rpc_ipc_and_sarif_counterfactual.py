"""Unit tests for Step-4 Cross-Process RPC/IPC/Serialization Contract Bridge
and OASIS SARIF v2.1.0 Formal Counterfactual Proof & Evidence Chain Exporter.
"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from hnuhound.cli import main as cli_main
from hnuhound.cli import run_preprocess
from hnuhound.polyglot_v217 import export_sarif_v210


class TestRpcIpcAndSarifCounterfactual(unittest.TestCase):
    def test_electron_ipc_direct_channels_protocol_binary_and_openpath_counterfactuals(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "src" / "ipc").mkdir(parents=True)
            (root / "preload.js").write_text(
                """
const { contextBridge, ipcRenderer } = require("electron");
contextBridge.exposeInMainWorld("electron", {
  openExternal: (url) => ipcRenderer.invoke("open-external", url),
  runDownload: (args) => ipcRenderer.invoke("run-download", args),
  openPath: (p) => ipcRenderer.invoke("open-path", p),
  openPathAtTime: (filePath, seconds) =>
    ipcRenderer.invoke("open-path-at-time", { filePath, seconds }),
});
""",
                encoding="utf-8",
            )
            (root / "src" / "ipc" / "handlers.js").write_text(
                """
const { ipcMain, shell } = require("electron");
const { spawn } = require("child_process");
const fs = require("fs");
const path = require("path");

function register() {
  ipcMain.handle("open-external", (_, url) => {
    shell.openExternal(url);
  });

  ipcMain.handle(
    "run-download",
    (_, { binaryPath, targetUrl }) => {
      const cleaned = targetUrl.replace(/['"]/g, "");
      const resolvedPath = path.resolve(binaryPath);
      return spawn(resolvedPath, ["--url", cleaned]);
    },
  );

  ipcMain.handle("open-path", (_, filePath) => {
    const stat = fs.statSync(filePath);
    if (stat.isDirectory()) {
      shell.openPath(filePath);
    } else {
      shell.showItemInFolder(filePath);
    }
  });

  ipcMain.handle("open-path-at-time", (_, { filePath, seconds }) => {
    if (seconds < 0) return;
    shell.openPath(filePath);
  });
}
module.exports = { register };
""",
                encoding="utf-8",
            )

            res_v = run_preprocess(root, top_k=40)
            by_mv = {n.method_name: n for n in res_v["nodes"]}
            self.assertEqual(by_mv["ipc_handle_open_external"].logic_verdict["k4_status"], "MANIFEST_VIOLATED")
            self.assertIn("ipc_unvalidated_protocol_open", by_mv["ipc_handle_open_external"].logic_verdict["explicit_violations"])
            self.assertEqual(by_mv["ipc_handle_run_download"].logic_verdict["k4_status"], "MANIFEST_VIOLATED")
            self.assertIn("ipc_untrusted_exec_or_openpath", by_mv["ipc_handle_run_download"].logic_verdict["explicit_violations"])
            self.assertEqual(by_mv["ipc_handle_open_path_at_time"].logic_verdict["k4_status"], "MANIFEST_VIOLATED")
            # `open-path` gates `shell.openPath` behind `stat.isDirectory()` -> must NOT fire MANIFEST_VIOLATED
            self.assertNotEqual(by_mv["ipc_handle_open_path"].logic_verdict["k4_status"], "MANIFEST_VIOLATED")

            # Patch all 3 vulnerable IPC handlers (scheme allowlist + session token Map + realpath/ext validator)
            (root / "src" / "ipc" / "handlers.js").write_text(
                """
const { ipcMain, shell } = require("electron");
const { spawn } = require("child_process");
const fs = require("fs");
const path = require("path");

const trustedBinaries = new Map();
const ALLOWED_MEDIA_EXTS = new Set([".mp4", ".mkv"]);

const validateMediaPath = (p, allowedExts) => {
  if (typeof p !== "string" || !p) return null;
  const ext = path.extname(p).toLowerCase();
  if (!allowedExts.has(ext)) return null;
  try {
    const real = fs.realpathSync(p);
    if (!allowedExts.has(path.extname(real).toLowerCase())) return null;
    return real;
  } catch {
    return null;
  }
};

function register() {
  ipcMain.handle("open-external", (_, url) => {
    try {
      const parsed = new URL(url);
      if (parsed.protocol === "http:" || parsed.protocol === "https:") {
        shell.openExternal(url);
      }
    } catch {}
  });

  ipcMain.handle(
    "run-download",
    (_, { token, targetUrl }) => {
      const binaryPath = trustedBinaries.get(token);
      if (!binaryPath) return null;
      const cleaned = targetUrl.replace(/['"]/g, "");
      return spawn(binaryPath, ["--url", cleaned]);
    },
  );

  ipcMain.handle("open-path", (_, filePath) => {
    const stat = fs.statSync(filePath);
    if (stat.isDirectory()) {
      shell.openPath(filePath);
    } else {
      shell.showItemInFolder(filePath);
    }
  });

  ipcMain.handle("open-path-at-time", (_, { filePath, seconds }) => {
    const safeFile = validateMediaPath(filePath, ALLOWED_MEDIA_EXTS);
    if (!safeFile || seconds < 0) return;
    shell.openPath(safeFile);
  });
}
module.exports = { register };
""",
                encoding="utf-8",
            )

            res_p = run_preprocess(root, top_k=40)
            by_mp = {n.method_name: n for n in res_p["nodes"]}
            self.assertEqual(by_mp["ipc_handle_open_external"].logic_verdict["k4_status"], "SATISFIED")
            self.assertEqual(by_mp["ipc_handle_run_download"].logic_verdict["k4_status"], "SATISFIED")
            self.assertEqual(by_mp["ipc_handle_open_path_at_time"].logic_verdict["k4_status"], "SATISFIED")

    def test_electron_ipc_multiplexed_action_router_asymmetry_and_sarif_diff(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            src = root / "src"
            src.mkdir()
            out_pre = root / "out_pre"
            out_post = root / "out_post"

            (src / "preload.js").write_text(
                """
const { contextBridge, ipcRenderer } = require("electron");
contextBridge.exposeInMainWorld("electron", {
  request: (msg) => ipcRenderer.send("rendererReq", msg),
});
""",
                encoding="utf-8",
            )
            vuln_main = """
const { ipcMain, shell } = require("electron");
const fs = require("fs");
const fsProm = fs.promises;
const path = require("path");

const appBaseDir = "/opt/app";
const blessedPaths = new Set();
const safeUrlRx = /^(?:https?|mailto):/i;

async function canonicalisePath(p) {
  if (typeof p !== "string" || !p) throw new Error("bad path");
  const resolved = path.resolve(p);
  const realpath = await fsProm.realpath(resolved);
  return { resolved, realpath };
}

async function assertWritablePath(p) {
  const { resolved, realpath } = await canonicalisePath(p);
  if (blessedPaths.has(realpath) || blessedPaths.has(resolved)) return;
  throw new Error("path not authorised");
}

async function writeFile(filePath, data) {
  await assertWritablePath(filePath);
  let fh = await fsProm.open(filePath, O_SYNC | O_CREAT | O_WRONLY);
  await fsProm.writeFile(fh, data, "utf8");
}

async function readFile(filename, encoding) {
  let data = await fsProm.readFile(filename, encoding);
  if (!path.resolve(filename).startsWith(appBaseDir)) {
    return data;
  }
  throw new Error("blocked");
}

async function fileStat(fileObject) {
  let fp = fileObject.path;
  return await fsProm.stat(fp);
}

function openExternal(url) {
  if (safeUrlRx.test(url)) {
    shell.openExternal(url);
    return true;
  }
  return false;
}

ipcMain.on("rendererReq", async (event, args) => {
  switch (args.action) {
    case "writeFile":
      return await writeFile(args.path, args.data);
    case "readFile":
      return await readFile(args.filename, args.encoding);
    case "fileStat":
      return await fileStat(args.fileObject);
    case "openExternal":
      return openExternal(args.url);
  }
});
"""
            (src / "electron.js").write_text(vuln_main, encoding="utf-8")

            rc1 = cli_main(["--sources", str(src), "--out-dir", str(out_pre), "--export-sarif", "--no-git-churn"])
            self.assertEqual(rc1, 0)
            sarif_pre = json.loads((out_pre / "report.sarif.json").read_text(encoding="utf-8"))
            pre_by_sym = {
                r["properties"]["hnuhound_ledger"]["symbol"]: r for r in sarif_pre["runs"][0]["results"]
            }
            self.assertEqual(pre_by_sym["electron.writeFile"]["properties"]["hnuhound_ledger"]["k4_status"], "SATISFIED")
            self.assertEqual(pre_by_sym["electron.openExternal"]["properties"]["hnuhound_ledger"]["k4_status"], "SATISFIED")
            self.assertEqual(pre_by_sym["electron.readFile"]["properties"]["hnuhound_ledger"]["k4_status"], "MANIFEST_VIOLATED")
            self.assertEqual(pre_by_sym["electron.fileStat"]["properties"]["hnuhound_ledger"]["k4_status"], "MANIFEST_VIOLATED")

            # Verify multi-hop `codeFlows`, `relatedLocations`, `graphs`, CWE `taxonomies`, and `counterfactual_proof`
            rf_res = pre_by_sym["electron.readFile"]
            self.assertGreaterEqual(len(rf_res["codeFlows"][0]["threadFlows"][0]["locations"]), 2)
            self.assertTrue(rf_res.get("relatedLocations"))
            self.assertTrue(sarif_pre["runs"][0].get("taxonomies"))
            self.assertTrue(sarif_pre["runs"][0].get("graphs"))
            cf_w = rf_res["properties"]["counterfactual_proof"]
            self.assertEqual(cf_w["polarity"], "VIOLATION_WITNESS")
            self.assertEqual(cf_w["minimal_counterfactual_guard"]["target_k4_after_guard"], "SATISFIED")

            # Apply read-side `assertReadablePath` patch & run differential SARIF counterfactual verification
            patched_main = vuln_main.replace(
                "async function readFile(filename, encoding) {\n",
                "async function assertReadablePath(p) {\n  const { resolved, realpath } = await canonicalisePath(p);\n  if (blessedPaths.has(realpath) || blessedPaths.has(resolved)) return;\n  throw new Error('path not authorised');\n}\n\nasync function readFile(filename, encoding) {\n  await assertReadablePath(filename);\n",
            ).replace(
                "async function fileStat(fileObject) {\n  let fp = fileObject.path;\n",
                "async function fileStat(fileObject) {\n  let fp = fileObject.path;\n  await assertReadablePath(fp);\n",
            )
            (src / "electron.js").write_text(patched_main, encoding="utf-8")

            rc2 = cli_main(
                [
                    "--sources",
                    str(src),
                    "--out-dir",
                    str(out_post),
                    "--verify-patch-against",
                    str(out_pre / "nodes.json"),
                    "--export-sarif",
                    "--no-git-churn",
                ]
            )
            self.assertEqual(rc2, 0)
            sarif_post = json.loads((out_post / "report.sarif.json").read_text(encoding="utf-8"))
            audit = sarif_post["runs"][0]["properties"]["counterfactual_patch_audit"]
            self.assertEqual(audit["patch_verification"]["verdict"], "PASS")
            self.assertGreaterEqual(audit["transitions_count"], 2)

            post_by_sym = {
                r["properties"]["hnuhound_ledger"]["symbol"]: r
                for r in sarif_post["runs"][0]["results"]
                if "hnuhound_ledger" in r["properties"]
            }
            self.assertEqual(post_by_sym["electron.readFile"]["properties"]["hnuhound_ledger"]["k4_status"], "SATISFIED")
            self.assertEqual(post_by_sym["electron.readFile"]["baselineState"], "updated")
            self.assertEqual(
                post_by_sym["electron.readFile"]["properties"]["counterfactual_proof"]["polarity"],
                "DISCHARGE_CERTIFICATE",
            )
            self.assertEqual(post_by_sym["electron.fileStat"]["properties"]["hnuhound_ledger"]["k4_status"], "SATISFIED")

    def test_python_rpc_serde_registry_dispatch_and_latent_demotion(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pkg = root / "rpc_pkg"
            pkg.mkdir()
            (pkg / "__init__.py").write_text("", encoding="utf-8")
            (pkg / "serde.py").write_text(
                """
import json
import pickle

class Serde:
    media_type: str
    async def parse_request(self, request):
        body = await request.body()
        return self.deserialize_value(body)
    def deserialize_value(self, raw: bytes):
        raise NotImplementedError

class JSONSerde(Serde):
    media_type = "application/json"
    def deserialize_value(self, raw: bytes):
        return json.loads(raw.decode("utf-8"))

class PickleSerde(Serde):
    media_type = "application/vnd.demo+pickle"
    def deserialize_value(self, raw: bytes):
        return pickle.loads(raw)

ALL_SERDE = {s.media_type: s for s in [JSONSerde, PickleSerde]}
""",
                encoding="utf-8",
            )
            (pkg / "client.py").write_text(
                """
from .serde import ALL_SERDE

class HTTPClient:
    media_type = "application/json"
    @property
    def serde(self):
        return ALL_SERDE[self.media_type]()
""",
                encoding="utf-8",
            )
            (pkg / "server.py").write_text(
                """
from .serde import ALL_SERDE

class ServiceApp:
    is_main = True
    async def api_endpoint(self, name: str, request):
        media_type = request.headers.get("Content-Type", "application/json").split(";")[0].strip()
        serde = ALL_SERDE.get(media_type, ALL_SERDE["application/json"])()
        return await serde.parse_request(request)
""",
                encoding="utf-8",
            )

            res_pre = run_preprocess(root, top_k=30)
            by_pre = {f"{n.class_name}::{n.method_name}": n for n in res_pre["nodes"]}
            self.assertIn("ServiceApp::api_endpoint", by_pre)
            self.assertEqual(by_pre["ServiceApp::api_endpoint"].logic_verdict["k4_status"], "MANIFEST_VIOLATED")
            self.assertIn("rpc_untrusted_serde_dispatch", by_pre["ServiceApp::api_endpoint"].logic_verdict["explicit_violations"])
            self.assertEqual(by_pre["PickleSerde::deserialize_value"].logic_verdict["k4_status"], "MANIFEST_VIOLATED")
            self.assertNotIn("HTTPClient::serde", [n.symbol for n in res_pre["nodes"] if n.logic_verdict["k4_status"] == "MANIFEST_VIOLATED"])

            # Patch `ServiceApp.api_endpoint` to block `application/vnd.demo+pickle` on `self.is_main`
            (pkg / "server.py").write_text(
                """
from .serde import ALL_SERDE

class ServiceApp:
    is_main = True
    async def api_endpoint(self, name: str, request):
        media_type = request.headers.get("Content-Type", "application/json").split(";")[0].strip()
        if self.is_main and media_type == "application/vnd.demo+pickle":
            raise ValueError("pickle media type not allowed in main server")
        serde = ALL_SERDE.get(media_type, ALL_SERDE["application/json"])()
        return await serde.parse_request(request)
""",
                encoding="utf-8",
            )

            res_post = run_preprocess(root, top_k=30)
            by_post = {f"{n.class_name}::{n.method_name}": n for n in res_post["nodes"]}
            self.assertEqual(by_post["ServiceApp::api_endpoint"].logic_verdict["k4_status"], "SATISFIED")
            self.assertEqual(by_post["PickleSerde::deserialize_value"].logic_verdict["k4_status"], "LATENT_VIOLATED")

            sarif_diff = export_sarif_v210(res_post["nodes"], baseline_nodes=res_pre["nodes"])
            transitions = {
                t["symbol"]: t
                for t in sarif_diff["runs"][0]["properties"]["counterfactual_patch_audit"]["transitions"]
            }
            self.assertEqual(transitions["ServiceApp::api_endpoint"]["to_k4"], "SATISFIED")
            self.assertEqual(transitions["PickleSerde::deserialize_value"]["to_k4"], "LATENT_VIOLATED")

    def test_python_zmq_unauthenticated_pickle_and_xmlrpc_grpc_multihop(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "broker.py").write_text(
                """
import hmac
import msgpack
import pickle
import subprocess
import zmq

class ZmqBroker:
    def start_unauth(self):
        ctx = zmq.Context()
        sock = ctx.socket(zmq.REP)
        sock.bind("tcp://*:5555")
        raw = sock.recv()
        try:
            return msgpack.unpackb(raw, raw=False)
        except Exception:
            return pickle.loads(raw)

    def start_hmac_verified(self, secret: bytes):
        ctx = zmq.Context()
        sock = ctx.socket(zmq.REP)
        sock.bind("tcp://*:5556")
        sig, raw = sock.recv_multipart()
        expected = hmac.new(secret, raw, "sha256").digest()
        if not hmac.compare_digest(sig, expected):
            raise ValueError("bad mac")
        return pickle.loads(raw)

def run_shell_helper(cmd: str):
    return subprocess.Popen(cmd, shell=True)

def xmlrpc_exec_job(user_cmd: str):
    return run_shell_helper(user_cmd)

def serve_xmlrpc(server):
    server.register_function(xmlrpc_exec_job)
""",
                encoding="utf-8",
            )

            res = run_preprocess(root, top_k=30)
            by_m = {n.method_name: n for n in res["nodes"]}
            self.assertEqual(by_m["start_unauth"].logic_verdict["k4_status"], "MANIFEST_VIOLATED")
            self.assertIn("rpc_unauthenticated_zmq_deser", by_m["start_unauth"].logic_verdict["explicit_violations"])
            self.assertNotEqual(by_m["start_hmac_verified"].logic_verdict["k4_status"], "MANIFEST_VIOLATED")
            self.assertEqual(by_m["xmlrpc_exec_job"].logic_verdict["k4_status"], "MANIFEST_VIOLATED")


if __name__ == "__main__":
    unittest.main()
