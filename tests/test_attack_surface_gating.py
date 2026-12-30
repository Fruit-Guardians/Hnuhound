from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from hnuhound.js_parser import parse_js_file
from hnuhound.math_theory import CausalReport, evaluate_hoare_k3_logic
from hnuhound.ranking import rank_and_enrich_nodes


def _dummy_causal() -> CausalReport:
    return CausalReport(
        source_vars=["x"],
        sink_vars=["x"],
        causal_path_linked=True,
        mediator_blocked=False,
        constant_sink_only=False,
        ace=0.6,
    )


class TestAttackSurfaceGating(unittest.TestCase):
    def test_js_template_exec_provably_safe_numeric_and_literal_ternary(self) -> None:
        code = """
import { exec } from 'node:child_process'
import { platform } from 'node:os'
const env = process.env
const port = parseInt(env.PORT || '38401')
const url = `http://localhost:${port}`
const cmd = platform() === 'darwin' ? 'open' : platform() === 'win32' ? 'start ""' : 'xdg-open'
exec(`${cmd} "${url}"`, (err) => {
  if (err) console.error(err.message)
})
"""
        lv = evaluate_hoare_k3_logic(
            code=code,
            signals=["command_exec"],
            causal=_dummy_causal(),
            method_name="<module>",
            context={},
        )
        self.assertNotIn("js_template_cmd_injection", lv.explicit_violations)
        self.assertNotEqual(lv.k4_status, "MANIFEST_VIOLATED")

    def test_js_template_exec_preserves_recall_on_untrusted_arg(self) -> None:
        code = """
function openTarget(userUrl) {
  const cmd = platform() === 'darwin' ? 'open' : 'xdg-open'
  exec(`${cmd} "${userUrl}"`, (err) => {})
}
"""
        lv = evaluate_hoare_k3_logic(
            code=code,
            signals=["command_exec"],
            causal=_dummy_causal(),
            method_name="openTarget",
            context={},
        )
        self.assertIn("js_template_cmd_injection", lv.explicit_violations)
        self.assertEqual(lv.k4_status, "MANIFEST_VIOLATED")

    def test_js_template_exec_preserves_recall_on_reassigned_var(self) -> None:
        code = """
function launch(req) {
  let port = parseInt(process.env.PORT || '8080')
  port = req.query.port
  exec(`open "http://localhost:${port}"`)
}
"""
        lv = evaluate_hoare_k3_logic(
            code=code,
            signals=["command_exec"],
            causal=_dummy_causal(),
            method_name="launch",
            context={},
        )
        self.assertIn("js_template_cmd_injection", lv.explicit_violations)
        self.assertEqual(lv.k4_status, "MANIFEST_VIOLATED")

    def test_opt_in_config_gated_tool_demotes_to_latent_without_hiding(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "tools.ts").write_text(
                """
tools.set('execute_javascript', tool({
  description: 'Run JS',
  execute: async function (input, { signal }) {
    return await this.pageController.executeJavascript(input.script, signal)
  },
}))
""",
                encoding="utf-8",
            )
            (root / "PageController.ts").write_text(
                """
export class PageController {
  async executeJavascript(script: string, signal?: AbortSignal) {
    const fn = eval(`(async (signal) => { ${script} })`)
    return await fn(signal)
  }
}
""",
                encoding="utf-8",
            )
            (root / "Core.ts").write_text(
                """
export class PageAgentCore {
  constructor(config: any) {
    if (!this.config.experimentalScriptExecutionTool) {
      this.tools.delete('execute_javascript')
    }
  }
}
""",
                encoding="utf-8",
            )

            rel_files = ["tools.ts", "PageController.ts", "Core.ts"]
            nodes = []
            for rf in rel_files:
                nodes.extend(parse_js_file(root / rf, root))

            ranked, _, _ = rank_and_enrich_nodes(
                source_root=root,
                rel_files=rel_files,
                nodes=nodes,
            )
            exec_nodes = [n for n in ranked if "executeJavascript" in n.symbol]
            self.assertTrue(exec_nodes, "PageController.executeJavascript must remain visible")
            n = exec_nodes[0]
            self.assertEqual(n.logic_verdict.get("k4_status"), "LATENT_VIOLATED")
            self.assertIn("js_code_eval", n.logic_verdict.get("latent_violations") or [])
            self.assertIn("opt_in_config_gated", n.context)
            self.assertGreaterEqual(n.priority_score, 35.0)
            self.assertLess(n.priority_score, 80.0)

    def test_ungated_tool_stays_manifest_violated_high_score(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "tools.ts").write_text(
                """
tools.set('execute_javascript', tool({
  description: 'Run JS',
  execute: async function (input, { signal }) {
    return await this.pageController.executeJavascript(input.script, signal)
  },
}))
""",
                encoding="utf-8",
            )
            (root / "PageController.ts").write_text(
                """
export class PageController {
  async executeJavascript(script: string, signal?: AbortSignal) {
    const fn = eval(`(async (signal) => { ${script} })`)
    return await fn(signal)
  }
}
""",
                encoding="utf-8",
            )

            rel_files = ["tools.ts", "PageController.ts"]
            nodes = []
            for rf in rel_files:
                nodes.extend(parse_js_file(root / rf, root))

            ranked, _, _ = rank_and_enrich_nodes(
                source_root=root,
                rel_files=rel_files,
                nodes=nodes,
            )
            exec_nodes = [n for n in ranked if "executeJavascript" in n.symbol]
            self.assertTrue(exec_nodes)
            n = exec_nodes[0]
            self.assertEqual(n.logic_verdict.get("k4_status"), "MANIFEST_VIOLATED")
            self.assertNotIn("opt_in_config_gated", n.context)
            self.assertGreaterEqual(n.priority_score, 85.0)


if __name__ == "__main__":
    unittest.main()
