"""Unit tests for Hnuhound v1.4.0 Symmetric Disproof Engine & FP Root-Cause Diagnosis.

Covers:
1. Sound universal-quantifier Caller-Dominated Guard Propagation (all callers guarded -> attenuate;
   one unguarded caller -> DO NOT attenuate; K3=VIOLATED -> NEVER attenuate).
2. Generalized multi-sink constant-only caller disproof (WebView/Path/Command/SQL).
3. Read-only / outbound Marshalling / safe-C11 framework idiom disproof & Evidence Balance ledger.
4. Supervised FP root-cause attribution & `fp_diagnosis.json` CLI export.
"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from hnuhound.cli import main as cli_main, run_preprocess
from hnuhound.disproof import propagate_caller_guards
from hnuhound.models import SurfaceNode


def _mk(
    nid: str,
    sym: str,
    snippet: str,
    signals: list[str],
    k3_status: str = "UNPROVEN",
) -> SurfaceNode:
    cls, meth = sym.split("::", 1) if "::" in sym else ("", sym)
    return SurfaceNode(
        node_id=nid,
        language="cpp",
        file_path=f"src/{cls.lower() or 'mod'}.cpp",
        module_name="src",
        class_name=cls,
        method_name=meth,
        start_line=1,
        end_line=20,
        line_count=20,
        signals=list(signals),
        logic_verdict={"status": k3_status, "explicit_violations": ["unbounded_archive_inflate_loop"] if k3_status == "VIOLATED" else []},
        snippet=snippet,
    )


class TestDisproofEngine(unittest.TestCase):
    def test_caller_guard_propagation_sound_intersection_and_violated_immunity(self) -> None:
        caller_a = _mk(
            "cA",
            "Host::EntryA",
            "int Host::EntryA(std::string p) { if (!VerifyCallingPermission(PERM) || !PathToRealPath(p, rp)) return -1; return InnerSafe(rp); }",
            ["ipc_deserialization"],
        )
        caller_b = _mk(
            "cB",
            "Host::EntryB",
            "int Host::EntryB(std::string p) { if (!IsSystemApp() || !CanonicalizePath(p)) return -1; return InnerSafe(p); }",
            ["ipc_deserialization"],
        )
        caller_unguarded = _mk(
            "cU",
            "Host::EntryUnsafe",
            "int Host::EntryUnsafe(std::string p) { return InnerMixed(p); }",
            ["ipc_deserialization"],
        )
        callee_all_guarded = _mk(
            "v1",
            "Worker::InnerSafe",
            "int Worker::InnerSafe(const std::string &p) { return open(p.c_str(), O_RDWR); }",
            ["file_path_toctou"],
        )
        callee_mixed = _mk(
            "v2",
            "Worker::InnerMixed",
            "int Worker::InnerMixed(const std::string &p) { return open(p.c_str(), O_RDWR); }",
            ["file_path_toctou"],
        )
        callee_violated = _mk(
            "v3",
            "Worker::InnerViolated",
            "int Worker::InnerViolated(FILE *fp) { while (true) { unzReadCurrentFile(fp, buf, 4096); fwrite(buf, 1, 4096, out); } }",
            ["unbounded_loop_growth", "stream_archive_decode"],
            k3_status="VIOLATED",
        )

        nodes = [caller_a, caller_b, caller_unguarded, callee_all_guarded, callee_mixed, callee_violated]
        edges = [
            ("cA", "v1"),
            ("cB", "v1"),
            ("cA", "v2"),
            ("cU", "v2"),
            ("cA", "v3"),
        ]
        entries = {"cA", "cB", "cU"}

        llrs, meta = propagate_caller_guards(nodes, edges, entries)
        # v1 has ALL callers holding both auth & path -> attenuated!
        self.assertIn("v1", llrs)
        self.assertLess(llrs["v1"], -0.8)
        self.assertIn("path", callee_all_guarded.context["caller_guarded"]["discharged_guards"])
        self.assertIn("auth", callee_all_guarded.context["caller_guarded"]["discharged_guards"])
        # v2 has one unguarded caller (cU) -> NOT attenuated (sound intersection!)
        self.assertNotIn("v2", llrs)
        # v3 is K3=VIOLATED -> NEVER attenuated!
        self.assertNotIn("v3", llrs)
        self.assertEqual(meta["caller_guarded_nodes"], 1)

    def test_generalized_constant_caller_readonly_idiom_and_evidence_balance(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pkg = root / "com" / "demo"
            pkg.mkdir(parents=True)
            (pkg / "WebHelper.java").write_text(
                """package com.demo;
public class WebHelper {
    public void openHelpPage(String url) {
        webView.setJavaScriptEnabled(true);
        webView.loadUrl(url);
    }
    public void showFaq() {
        openHelpPage("https://help.example.com/faq");
    }
    public void openDynamicPage(Intent intent) {
        String target = intent.getStringExtra("url");
        webView.setJavaScriptEnabled(true);
        webView.loadUrl(target);
    }
    public String toString(File f) {
        return new File(base + f.getName()).getName();
    }
}
""",
                encoding="utf-8",
            )
            res = run_preprocess(root, languages="java", use_git_churn=False)
            by_sym = {n.symbol: n for n in res["nodes"]}

            help_node = by_sym["WebHelper.openHelpPage"]
            dyn_node = by_sym["WebHelper.openDynamicPage"]
            self.assertIn("all_callers_constant_args", help_node.context)
            self.assertIn("all_callers_constant_args", help_node.context["disproofs"])
            self.assertLess(help_node.context["evidence_balance"]["negative_llr"], 0.0)
            self.assertGreater(dyn_node.priority_score, help_node.priority_score + 15.0)

    def test_supervised_fp_diagnosis_and_cli_export(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "src"
            src.mkdir()
            (src / "service_proxy.cpp").write_text(
                """
int32_t MediaServiceProxy::Marshalling(MessageParcel &data) {
    uint32_t sz = data.ReadUint32();
    char *buf = (char *)malloc(sz);
    return 0;
}
int32_t MediaServiceStub::OnRemoteRequest(uint32_t code, MessageParcel &data) {
    if (!VerifyCallingPermission(PERM)) {
        return -1;
    }
    return OpenInternal(data.ReadString());
}
int32_t MediaServiceStub::OpenInternal(const std::string &path) {
    return open(path.c_str(), O_RDWR);
}
""",
                encoding="utf-8",
            )
            fb_file = root / "fb.json"
            fb_file.write_text(
                json.dumps({"tp": [], "fp": ["MediaServiceProxy::Marshalling", "MediaServiceStub::OpenInternal"]}),
                encoding="utf-8",
            )
            out_dir = root / "out"
            rc = cli_main(
                [
                    "--sources", str(src),
                    "--languages", "cpp",
                    "--no-git-churn",
                    "--feedback", str(fb_file),
                    "--diagnose-fp",
                    "--out-dir", str(out_dir),
                ]
            )
            self.assertEqual(rc, 0)
            fp_json = out_dir / "fp_diagnosis.json"
            self.assertTrue(fp_json.is_file())
            fpd = json.loads(fp_json.read_text(encoding="utf-8"))
            self.assertEqual(fpd["supervised_fp_count"], 2)
            self.assertTrue(fpd["fp_root_causes"])
            self.assertTrue(fpd["recommendations"])
            report_md = (out_dir / "report.md").read_text(encoding="utf-8")
            self.assertIn("## Disproof & False-Positive Analysis", report_md)


if __name__ == "__main__":
    unittest.main()
