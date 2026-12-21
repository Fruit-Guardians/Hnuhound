"""Unit tests for Hnuhound v1.7.0 Mini-CEGAR Deep Refiner & Non-Code Security Metadata Injector."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from hnuhound.cli import main as cli_main, run_preprocess


class TestCegarAndMetadata(unittest.TestCase):
    def test_openharmony_idl_sa_cfg_and_android_xml_metadata_injection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # OpenHarmony IDL + SA profile + service .cfg
            (root / "sa_profile").mkdir()
            (root / "sa_profile" / "401.json").write_text(
                json.dumps(
                    {
                        "process": "foundation",
                        "systemability": [{"name": 401, "distributed": True, "libpath": "libsvc.z.so"}],
                    }
                ),
                encoding="utf-8",
            )
            (root / "svc.cfg").write_text(
                json.dumps(
                    {
                        "services": [
                            {
                                "name": "demo_svc",
                                "uid": "root",
                                "caps": ["CAP_DAC_OVERRIDE", "CAP_CHOWN"],
                                "permission": ["ohos.permission.MANAGE_SETTINGS"],
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            (root / "IDemo.idl").write_text(
                "interface OHOS.Demo.IDemo { [ipccode 0] void InstallRemotePkg([in] String path); }",
                encoding="utf-8",
            )
            (root / "src").mkdir()
            (root / "src" / "demo_host.cpp").write_text(
                """
int32_t DemoHost::InstallRemotePkg(const std::string &path) {
    return open(path.c_str(), O_RDWR);
}
int32_t DemoHost::InternalHelper(const std::string &path) {
    return open(path.c_str(), O_RDWR);
}
""",
                encoding="utf-8",
            )
            res = run_preprocess(root, languages="cpp", use_git_churn=False, cegar_rounds=0)
            sm = res["theory"]["security_metadata"]
            self.assertEqual(sm["idl_methods_found"], 1)
            self.assertEqual(sm["sa_profiles_found"], 1)
            self.assertEqual(sm["service_cfgs_found"], 1)
            self.assertTrue(sm["has_distributed_sa"])
            self.assertTrue(sm["has_high_priv_service"])
            by_sym = {n.symbol: n for n in res["nodes"]}
            self.assertTrue(by_sym["DemoHost::InstallRemotePkg"].context.get("metadata_idl_exposed"))
            self.assertGreater(
                by_sym["DemoHost::InstallRemotePkg"].priority_score,
                by_sym["DemoHost::InternalHelper"].priority_score + 10.0,
            )

        # Android broad FileProvider file_paths.xml + weak network_security_config.xml
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            xml_dir = root / "res" / "xml"
            xml_dir.mkdir(parents=True)
            (xml_dir / "file_paths.xml").write_text(
                '<paths><root-path name="all" path="" /></paths>', encoding="utf-8"
            )
            (xml_dir / "network_security_config.xml").write_text(
                '<network-security-config><base-config cleartextTrafficPermitted="true" /></network-security-config>',
                encoding="utf-8",
            )
            src = root / "com" / "app"
            src.mkdir(parents=True)
            (src / "DocProvider.java").write_text(
                """package com.app;
public class DocProvider {
    public ParcelFileDescriptor openFile(Uri uri, String mode) {
        return ParcelFileDescriptor.open(new File(base + uri.getPath()), 0);
    }
}
""",
                encoding="utf-8",
            )
            res_a = run_preprocess(root, languages="java", use_git_churn=False, cegar_rounds=0)
            sm_a = res_a["theory"]["security_metadata"]
            self.assertEqual(sm_a["android_broad_fileproviders"], 1)
            self.assertEqual(sm_a["android_weak_netsec"], 1)
            self.assertTrue(res_a["nodes"][0].context.get("metadata_fileprovider_broad"))

    def test_mini_cegar_caller_taint_vs_const_and_callee_validator(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "src"
            src.mkdir()
            (src / "worker.cpp").write_text(
                """
static bool CheckSafeTarget(const std::string &p) {
    std::string real;
    if (!PathToRealPath(p, real)) {
        return false;
    }
    return true;
}
int32_t Host::OnRemoteRequest(uint32_t code, MessageParcel &data) {
    std::string untrusted = data.ReadString();
    return Worker::OpenTainted(untrusted);
}
int32_t Host::InitDefault() {
    const std::string cfg = "/etc/default.conf";
    return Worker::OpenConst(cfg);
}
int32_t Worker::OpenTainted(const std::string &path) {
    return open(path.c_str(), O_RDWR);
}
int32_t Worker::OpenConst(const std::string &path) {
    return open(path.c_str(), O_RDWR);
}
int32_t Worker::OpenValidated(const std::string &path) {
    if (!CheckSafeTarget(path)) {
        return -1;
    }
    return open(path.c_str(), O_RDWR);
}
""",
                encoding="utf-8",
            )
            out_dir = root / "out"
            rc = cli_main(
                [
                    "--sources", str(src),
                    "--languages", "cpp",
                    "--no-git-churn",
                    "--cegar-rounds", "2",
                    "--cegar-probes", "10",
                    "--out-dir", str(out_dir),
                ]
            )
            self.assertEqual(rc, 0)
            summary = json.loads((out_dir / "summary.json").read_text(encoding="utf-8"))
            nodes = {n["symbol"]: n for n in json.loads((out_dir / "nodes.json").read_text(encoding="utf-8"))}

            cegar = summary["theory"]["mini_cegar"]
            self.assertTrue(cegar["enabled"])
            self.assertGreater(cegar["total_new_observations"], 0)
            # OpenTainted received tainted arg from OnRemoteRequest -> promoted far above OpenConst and OpenValidated!
            self.assertIn("caller_tainted_arg", nodes["Worker::OpenTainted"]["context"].get("cegar_refinement", []))
            self.assertIn("caller_const_origin", nodes["Worker::OpenConst"]["context"].get("cegar_refinement", []))
            self.assertTrue(
                any(
                    s.startswith("callee_validator:")
                    for s in nodes["Worker::OpenValidated"]["context"].get("cegar_refinement", [])
                )
            )
            self.assertGreater(
                nodes["Worker::OpenTainted"]["priority_score"],
                nodes["Worker::OpenConst"]["priority_score"] + 25.0,
            )
            self.assertGreater(
                nodes["Worker::OpenTainted"]["priority_score"],
                nodes["Worker::OpenValidated"]["priority_score"] + 15.0,
            )

    def test_v180_cross_file_cegar_enriched_chains_2hop_ib_and_deep_preset(self) -> None:
        from hnuhound.ranking import compress_code_slice

        # 1. Verify 2-hop IB backward variable dependency slicing retains root source -> mid -> sink
        filler = "\n".join(f'    LOGI("noise line {i}");' for i in range(60))
        long_fn = (
            "int32_t Svc::Handle(MessageParcel &data) {\n"
            "    std::string rawInput = data.ReadString();\n"
            f"{filler}\n"
            "    std::string normalized = rawInput;\n"
            f"{filler}\n"
            "    return open(normalized.c_str(), O_RDWR);\n"
            "}\n"
        )
        sliced = compress_code_slice(long_fn, 1, language="cpp", max_lines=30)
        self.assertIn("rawInput = data.ReadString()", sliced)
        self.assertIn("normalized = rawInput", sliced)
        self.assertIn("open(normalized.c_str()", sliced)

        # 2. Verify cross-file untagged caller + cross-file validator body + enriched chains.json + --deep
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "src"
            src.mkdir()
            # Separate validator utility file (not a high-risk SurfaceNode itself)
            (src / "util_validator.cpp").write_text(
                """
bool CheckSafeRemotePath(const std::string &p) {
    std::string real;
    if (!PathToRealPath(p, real)) {
        return false;
    }
    return true;
}
""",
                encoding="utf-8",
            )
            # Separate caller file with untagged benign init caller + IPC tainted caller
            (src / "caller_entry.cpp").write_text(
                """
int32_t Entry::OnRemoteRequest(uint32_t code, MessageParcel &data) {
    std::string remotePath = data.ReadString();
    return Target::OpenCrossTainted(remotePath);
}
void Boot::InitStaticConfig() {
    const std::string fixed = "/system/etc/app.cfg";
    Target::OpenCrossConst(fixed);
}
""",
                encoding="utf-8",
            )
            # Target file defining the 3 sinks + a client proxy that must NOT be promoted by CEGAR
            (src / "target_worker.cpp").write_text(
                """
int32_t Target::OpenCrossTainted(const std::string &path) {
    return open(path.c_str(), O_RDWR);
}
int32_t Target::OpenCrossConst(const std::string &path) {
    return open(path.c_str(), O_RDWR);
}
int32_t Target::OpenCrossValidated(const std::string &path) {
    if (!CheckSafeRemotePath(path)) {
        return -1;
    }
    return open(path.c_str(), O_RDWR);
}
int32_t DemoServiceProxy::OpenCrossTainted(const std::string &path) {
    MessageParcel data;
    data.WriteString(path);
    return Remote()->SendRequest(1, data, reply, option);
}
""",
                encoding="utf-8",
            )
            out_dir = root / "out"
            rc = cli_main(
                [
                    "--sources", str(src),
                    "--languages", "cpp",
                    "--no-git-churn",
                    "--deep",
                    "--out-dir", str(out_dir),
                ]
            )
            self.assertEqual(rc, 0)
            nodes = {n["symbol"]: n for n in json.loads((out_dir / "nodes.json").read_text(encoding="utf-8"))}
            chains = json.loads((out_dir / "chains.json").read_text(encoding="utf-8"))
            summary = json.loads((out_dir / "summary.json").read_text(encoding="utf-8"))

            self.assertGreaterEqual(summary["theory"]["mini_cegar"]["rounds_executed"], 1)
            # Cross-file tainted caller promoted
            tainted_ctx = nodes["Target::OpenCrossTainted"]["context"]
            self.assertIn("caller_tainted_arg", tainted_ctx.get("cegar_refinement", []))
            self.assertTrue(tainted_ctx.get("cegar_call_sites"))
            # Cross-file untagged constant caller attenuated
            const_ctx = nodes["Target::OpenCrossConst"]["context"]
            self.assertIn("caller_const_origin", const_ctx.get("cegar_refinement", []))
            # Cross-file validator body discovered
            val_ctx = nodes["Target::OpenCrossValidated"]["context"]
            self.assertTrue(
                any(s.startswith("callee_validator:CheckSafeRemotePath") for s in val_ctx.get("cegar_refinement", []))
            )
            self.assertGreater(
                nodes["Target::OpenCrossTainted"]["priority_score"],
                nodes["Target::OpenCrossConst"]["priority_score"] + 25.0,
            )
            self.assertGreater(
                nodes["Target::OpenCrossTainted"]["priority_score"],
                nodes["Target::OpenCrossValidated"]["priority_score"] + 15.0,
            )
            # Client proxy must NOT be falsely promoted by cross-file caller_tainted_arg
            if "DemoServiceProxy::OpenCrossTainted" in nodes:
                self.assertNotIn(
                    "caller_tainted_arg",
                    nodes["DemoServiceProxy::OpenCrossTainted"]["context"].get("cegar_refinement", []),
                )

            # Enriched chains.json carries deep_context & upstream snippet_excerpt
            tainted_chain = next(
                (c for c in chains if c["target"]["symbol"] == "Target::OpenCrossTainted"), None
            )
            self.assertIsNotNone(tainted_chain)
            assert tainted_chain is not None
            self.assertIn("cegar_call_sites", tainted_chain.get("deep_context", {}))
            self.assertTrue(tainted_chain.get("upstream_callers"))
            self.assertIn("snippet_excerpt", tainted_chain["upstream_callers"][0])


if __name__ == "__main__":
    unittest.main()
