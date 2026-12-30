"""Unit tests for per-step scored vulnerability chains, terminal printer & report.md rendering."""

from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from hnuhound.cli import main as cli_main


class TestScoredChainExplain(unittest.TestCase):
    def test_terminal_print_report_md_and_chains_json_step_scores(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            src = root / "src"
            src.mkdir()
            out_dir = root / "out"

            (src / "preload.js").write_text(
                """
const { contextBridge, ipcRenderer } = require("electron");
contextBridge.exposeInMainWorld("electron", {
  request: (msg) => ipcRenderer.send("rendererReq", msg),
});
""",
                encoding="utf-8",
            )
            (src / "electron.js").write_text(
                """
const { ipcMain } = require("electron");
const fs = require("fs");
const fsProm = fs.promises;
const path = require("path");

const blessedPaths = new Set();

async function canonicalisePath(p) {
  const resolved = path.resolve(p);
  const realpath = await fsProm.realpath(resolved);
  return { resolved, realpath };
}

async function assertWritablePath(p) {
  const { resolved, realpath } = await canonicalisePath(p);
  if (blessedPaths.has(realpath) || blessedPaths.has(resolved)) return;
  throw new Error("not allowed");
}

async function writeFile(filePath, data) {
  await assertWritablePath(filePath);
  await fsProm.writeFile(filePath, data, "utf8");
}

async function readFile(filename, encoding) {
  return await fsProm.readFile(filename, encoding);
}

ipcMain.on("rendererReq", async (event, args) => {
  switch (args.action) {
    case "writeFile":
      return await writeFile(args.path, args.data);
    case "readFile":
      return await readFile(args.filename, args.encoding);
  }
});
""",
                encoding="utf-8",
            )

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli_main(
                    [
                        "--sources",
                        str(src),
                        "--out-dir",
                        str(out_dir),
                        "--no-git-churn",
                        "--print-chains-top",
                        "5",
                    ]
                )
            self.assertEqual(rc, 0)
            stdout_text = buf.getvalue()

            # 1. Terminal stdout includes vulnerability chains, per-step scores, code lines & counterfactual fix
            self.assertIn("=== Vulnerability Chains & Per-Step Risk Breakdown", stdout_text)
            self.assertIn("electron.readFile", stdout_text)
            self.assertIn("Step 1", stdout_text)
            self.assertIn("Step 2", stdout_text)
            self.assertIn("Step 3", stdout_text)
            self.assertIn("Chain=", stdout_text)
            self.assertIn("Code:", stdout_text)
            self.assertIn("Fix/Proof:", stdout_text)

            # 2. chains.json contains enriched per-step `scored_chains` whose deltas sum exactly to final_score
            chains_data = json.loads((out_dir / "chains.json").read_text(encoding="utf-8"))
            rf_bundles = [b for b in chains_data if b["target"]["symbol"] == "electron.readFile"]
            self.assertTrue(rf_bundles)
            sc_list = rf_bundles[0].get("scored_chains") or []
            self.assertTrue(sc_list)
            sc0 = sc_list[0]
            self.assertEqual(sc0["k4_status"], "MANIFEST_VIOLATED")
            self.assertGreaterEqual(len(sc0["steps"]), 2)
            delta_sum = round(sum(st["score_delta"] for st in sc0["steps"]), 2)
            self.assertAlmostEqual(delta_sum, sc0["final_score"], places=2)
            self.assertAlmostEqual(sc0["steps"][-1]["cumulative_score"], sc0["final_score"], places=2)
            self.assertTrue(any(st.get("code_line") for st in sc0["steps"]))

            # 3. report.md embeds the Markdown per-step breakdown table
            report_md = (out_dir / "report.md").read_text(encoding="utf-8")
            self.assertIn("## Vulnerability Chains & Per-Step Risk Breakdown", report_md)
            self.assertIn("| Step | Role | Symbol & Location | Node Score | Chain Score (Δ) | Code & Evidence |", report_md)

            # 4. --no-print-chains suppresses terminal chain printout
            buf_quiet = io.StringIO()
            with contextlib.redirect_stdout(buf_quiet):
                rc_q = cli_main(
                    [
                        "--sources",
                        str(src),
                        "--out-dir",
                        str(out_dir),
                        "--no-git-churn",
                        "--no-print-chains",
                    ]
                )
            self.assertEqual(rc_q, 0)
            self.assertNotIn("=== Vulnerability Chains & Per-Step Risk Breakdown", buf_quiet.getvalue())


if __name__ == "__main__":
    unittest.main()
