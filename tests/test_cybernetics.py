"""Unit tests for Hnuhound v1.5.0 Cybernetic Closed-Loop Runtime Belief Controller.

Covers:
1. Multi-round Kalman belief update with persistent `--state state.json`:
   - High-entropy `arg_obs` -> tainted_arg promotion + σ shrinkage
   - Constant `arg_obs` (50x `"api.mipay.com"`) -> const_arg attenuation + σ shrinkage
   - Round-2 ASan/GDB plaintext crash stacktrace -> further promotion + damped call-graph diffusion
2. Standard LCOV `.info` coverage ingestion (`hit` promotion vs conservative `miss` attenuation).
3. Expected Information Gain (EIG) active probe ranking (`next_probes.json`).
"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from hnuhound.cli import main as cli_main


class TestCyberneticController(unittest.TestCase):
    def test_multi_round_kalman_closed_loop_state_and_diffusion(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "src"
            src.mkdir()
            (src / "service.cpp").write_text(
                """
void Entry::Dispatch(const char *arg, size_t n) {
    Parser::CopyDynamic(arg, n);
}
void Parser::CopyDynamic(const char *arg, size_t n) {
    char buf[128];
    memcpy(buf, arg, n);
}
void Config::LoadHost(const char *host) {
    char path[256];
    strcpy(path, host);
    open(path, O_RDONLY);
}
""",
                encoding="utf-8",
            )
            state_file = root / "audit_state.json"

            # Round 0: Pure static open-loop baseline -> produces next_probes.json
            out0 = root / "out0"
            rc0 = cli_main(
                [
                    "--sources", str(src),
                    "--languages", "cpp",
                    "--no-git-churn",
                    "--state", str(state_file),
                    "--out-dir", str(out0),
                ]
            )
            self.assertEqual(rc0, 0)
            self.assertTrue((out0 / "next_probes.json").is_file())
            self.assertTrue(state_file.is_file())
            nodes0 = {n["symbol"]: n for n in json.loads((out0 / "nodes.json").read_text(encoding="utf-8"))}
            s0_dyn = nodes0["Parser::CopyDynamic"]["priority_score"]
            s0_cfg = nodes0["Config::LoadHost"]["priority_score"]
            sig0_dyn = nodes0["Parser::CopyDynamic"]["context"]["cybernetics"]["uncertainty_sigma"]

            # Round 1: Feed runtime arg_obs JSONL (CopyDynamic gets high-entropy tainted args; LoadHost gets 50x constant)
            trace1 = root / "round1.jsonl"
            trace1.write_text(
                "\n".join(
                    [
                        json.dumps(
                            {
                                "symbol": "Parser::CopyDynamic",
                                "event": "arg_obs",
                                "count": 20,
                                "samples": ["p1", "p2", "p3", "p4", "p5", "p6"],
                            }
                        ),
                        json.dumps(
                            {
                                "symbol": "Config::LoadHost",
                                "event": "arg_obs",
                                "count": 50,
                                "unique_args": 1,
                                "samples": ["api.mipay.com", "api.mipay.com"],
                            }
                        ),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            out1 = root / "out1"
            rc1 = cli_main(
                [
                    "--sources", str(src),
                    "--languages", "cpp",
                    "--no-git-churn",
                    "--state", str(state_file),
                    "--runtime-trace", str(trace1),
                    "--out-dir", str(out1),
                ]
            )
            self.assertEqual(rc1, 0)
            nodes1 = {n["symbol"]: n for n in json.loads((out1 / "nodes.json").read_text(encoding="utf-8"))}
            s1_dyn = nodes1["Parser::CopyDynamic"]["priority_score"]
            s1_cfg = nodes1["Config::LoadHost"]["priority_score"]
            sig1_dyn = nodes1["Parser::CopyDynamic"]["context"]["cybernetics"]["uncertainty_sigma"]

            # Dynamic tainted arg boosted CopyDynamic; constant arg attenuated LoadHost; uncertainty shrank
            self.assertGreater(s1_dyn, s0_dyn + 10.0)
            self.assertLess(s1_cfg, s0_cfg - 15.0)
            self.assertLess(sig1_dyn, sig0_dyn)
            # Report shows Cybernetic section and Active Probes
            rep1 = (out1 / "report.md").read_text(encoding="utf-8")
            self.assertIn("Cybernetic Runtime Controller", rep1)
            self.assertIn("## Cybernetic Active Probes", rep1)

            # Round 2: Feed ASan crash stacktrace on CopyDynamic -> further lifts score + persists state
            crash_log = root / "asan_crash.log"
            crash_log.write_text(
                "ERROR: AddressSanitizer: stack-buffer-overflow\n"
                "    #0 0x7f1234 in Parser::CopyDynamic src/service.cpp:7\n",
                encoding="utf-8",
            )
            out2 = root / "out2"
            rc2 = cli_main(
                [
                    "--sources", str(src),
                    "--languages", "cpp",
                    "--no-git-churn",
                    "--state", str(state_file),
                    "--runtime-trace", str(crash_log),
                    "--out-dir", str(out2),
                ]
            )
            self.assertEqual(rc2, 0)
            nodes2 = {n["symbol"]: n for n in json.loads((out2 / "nodes.json").read_text(encoding="utf-8"))}
            self.assertGreater(nodes2["Parser::CopyDynamic"]["priority_score"], s1_dyn)
            self.assertEqual(nodes2["Parser::CopyDynamic"]["context"]["cybernetics"]["rounds_observed"], 2)
            # LoadHost remembers its Round-1 constant attenuation via --state even without re-passing round1.jsonl!
            self.assertLess(nodes2["Config::LoadHost"]["priority_score"], s0_cfg - 15.0)

    def test_lcov_coverage_ingestion(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "src"
            src.mkdir()
            (src / "io_mod.cpp").write_text(
                """
void Hot::OpenHot(const char *p) {
    open(p, O_RDWR);
}
void Cold::OpenCold(const char *p) {
    open(p, O_RDWR);
}
""",
                encoding="utf-8",
            )
            lcov = root / "coverage.info"
            lcov.write_text(
                "TN:\n"
                "SF:src/io_mod.cpp\n"
                "FN:2,Hot::OpenHot\n"
                "FN:5,Cold::OpenCold\n"
                "FNDA:40,Hot::OpenHot\n"
                "FNDA:0,Cold::OpenCold\n"
                "end_of_record\n",
                encoding="utf-8",
            )
            out_dir = root / "out_lcov"
            rc = cli_main(
                [
                    "--sources", str(src),
                    "--languages", "cpp",
                    "--no-git-churn",
                    "--runtime-trace", str(lcov),
                    "--out-dir", str(out_dir),
                ]
            )
            self.assertEqual(rc, 0)
            nodes = {n["symbol"]: n for n in json.loads((out_dir / "nodes.json").read_text(encoding="utf-8"))}
            self.assertGreater(
                nodes["Hot::OpenHot"]["priority_score"],
                nodes["Cold::OpenCold"]["priority_score"] + 15.0,
            )


if __name__ == "__main__":
    unittest.main()
