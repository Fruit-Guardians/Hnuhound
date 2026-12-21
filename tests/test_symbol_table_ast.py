"""Unit tests for Hnuhound v1.9.0 Dual-Mode AST Symbol Table, Type Resolution & 4-Hop Taint Chains."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from hnuhound.cli import main as cli_main, run_preprocess
from hnuhound.symbol_table import build_repo_symbol_table


class TestSymbolTableAndTypedCallgraph(unittest.TestCase):
    def test_cpp_interface_dispatch_field_type_and_proxy_exclusion(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "src"
            src.mkdir()
            (src / "istorage.h").write_text(
                """
class IStorageMgr {
public:
    virtual int32_t ExtractArchive(const std::string &path) = 0;
};
class StorageMgrImpl : public IStorageMgr {
public:
    int32_t ExtractArchive(const std::string &path) override;
};
class StorageMgrProxy : public IStorageMgr {
public:
    int32_t ExtractArchive(const std::string &path) override;
};
class ServiceController {
private:
    sptr<IStorageMgr> storageMgr_;
public:
    int32_t OnRemoteRequest(uint32_t code, MessageParcel &data);
};
""",
                encoding="utf-8",
            )
            (src / "storage_impl.cpp").write_text(
                """
int32_t StorageMgrImpl::ExtractArchive(const std::string &path) {
    return open(path.c_str(), O_RDWR);
}
int32_t StorageMgrProxy::ExtractArchive(const std::string &path) {
    MessageParcel data;
    data.WriteString(path);
    return Remote()->SendRequest(1, data, reply, option);
}
int32_t ServiceController::OnRemoteRequest(uint32_t code, MessageParcel &data) {
    std::string p = data.ReadString();
    return storageMgr_->ExtractArchive(p);
}
""",
                encoding="utf-8",
            )
            rel_files = ["istorage.h", "storage_impl.cpp"]
            st = build_repo_symbol_table(src, rel_files)
            self.assertIn("IStorageMgr", st.class_subclasses)
            self.assertIn("StorageMgrImpl", st.class_subclasses["IStorageMgr"])
            self.assertEqual(st.lookup_field_type("ServiceController", "storageMgr_"), "IStorageMgr")
            # Concrete resolution excludes client proxy when real impl exists
            concretes = st.resolve_concrete_implementations("IStorageMgr", exclude_proxies=True)
            self.assertIn("StorageMgrImpl", concretes)
            self.assertNotIn("StorageMgrProxy", concretes)

            res = run_preprocess(src, languages="cpp", use_git_churn=False, cegar_rounds=2)
            cg = res["theory"]["call_graph"]
            self.assertGreaterEqual(cg.get("typed_edges_resolved", 0), 1)
            self.assertGreaterEqual(cg.get("interface_dispatches_resolved", 0), 1)
            by_sym = {n.symbol: n for n in res["nodes"]}
            # ServiceController::OnRemoteRequest -> StorageMgrImpl::ExtractArchive via interface field!
            callees = [
                c["symbol"]
                for c in (by_sym["ServiceController::OnRemoteRequest"].context.get("call_graph") or {}).get("risky_callees", [])
            ]
            self.assertIn("StorageMgrImpl::ExtractArchive", callees)
            self.assertNotIn("StorageMgrProxy::ExtractArchive", callees)

    def test_3hop_struct_field_taint_chain_across_untagged_glue_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "src"
            src.mkdir()
            # File 1: IPC Entry populates a struct field from ReadString and passes to benign glue Manager
            (src / "entry_stub.cpp").write_text(
                """
struct InstallParam {
    std::string targetPath;
};
int32_t EntryStub::OnRemoteRequest(uint32_t code, MessageParcel &data) {
    InstallParam param;
    param.targetPath = data.ReadString();
    return manager_->HandleInstallParam(param);
}
""",
                encoding="utf-8",
            )
            # File 2: Benign intermediate glue wrappers (no dangerous sinks themselves!)
            (src / "glue_manager.cpp").write_text(
                """
class GlueManager {
    ArchiveHelper *helper_;
};
int32_t GlueManager::HandleInstallParam(const InstallParam &param) {
    return helper_->ForwardArchivePath(param.targetPath);
}
int32_t ArchiveHelper::ForwardArchivePath(const std::string &bundlePath) {
    return ZipWorker::WriteTargetArchive(bundlePath);
}
""",
                encoding="utf-8",
            )
            # File 3: Deep sink + isolated uncalled sibling
            (src / "zip_worker.cpp").write_text(
                """
int32_t ZipWorker::WriteTargetArchive(const std::string &path) {
    return open(path.c_str(), O_RDWR);
}
int32_t ZipWorker::UnusedSiblingOpen(const std::string &path) {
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
                    "--cegar-probes", "20",
                    "--out-dir", str(out_dir),
                ]
            )
            self.assertEqual(rc, 0)
            nodes = {n["symbol"]: n for n in json.loads((out_dir / "nodes.json").read_text(encoding="utf-8"))}
            chains = json.loads((out_dir / "chains.json").read_text(encoding="utf-8"))
            summary = json.loads((out_dir / "summary.json").read_text(encoding="utf-8"))

            self.assertGreaterEqual(summary["theory"]["symbol_table"]["methods_indexed"], 5)
            target_node = nodes["ZipWorker::WriteTargetArchive"]
            taint_chains = target_node["context"].get("cegar_taint_chains") or []
            self.assertTrue(taint_chains, f"Expected 3-hop taint chain, got context={target_node['context']}")
            self.assertTrue(
                any("EntryStub::OnRemoteRequest" in ch and "ZipWorker::WriteTargetArchive" in ch for ch in taint_chains),
                f"Unexpected taint chains: {taint_chains}",
            )
            self.assertGreater(
                target_node["priority_score"],
                nodes["ZipWorker::UnusedSiblingOpen"]["priority_score"] + 20.0,
            )
            # Enriched chains.json carries cegar_taint_chains
            target_bundle = next(
                (c for c in chains if c["target"]["symbol"] == "ZipWorker::WriteTargetArchive"), None
            )
            self.assertIsNotNone(target_bundle)
            assert target_bundle is not None
            self.assertTrue(target_bundle["deep_context"].get("cegar_taint_chains"))

    def test_rust_bridge_parity_with_pure_python_fallback(self) -> None:
        from hnuhound.rust_bridge import get_rust_backend_info, rust_cluster_skeletons, rust_index_repo

        info = get_rust_backend_info()
        if info is None:
            self.skipTest("Optional Rust native core (hnuhound_core) not built in this environment")
        self.assertGreaterEqual(int(info.get("threads", 0)), 1)

        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp)
            (src / "demo.cpp").write_text(
                """
class IBase { virtual void HandlePath(const std::string &p) = 0; };
class Impl : public IBase {
    void HandlePath(const std::string &p) { open(p.c_str(), O_RDWR); }
};
""",
                encoding="utf-8",
            )
            r = rust_index_repo(src, ["demo.cpp"])
            self.assertIsNotNone(r)
            assert r is not None
            self.assertIn("Impl", r["class_parents"])
            self.assertIn("IBase", r["class_parents"]["Impl"])
            self.assertGreaterEqual(len(r["methods"]), 1)

            cl = rust_cluster_skeletons(
                [
                    {"node_id": "a", "language": "cpp", "priority_score": 80.0, "signals": ["path_traversal"], "snippet": "int f(char *p){ return open(p, 0); }"},
                    {"node_id": "b", "language": "cpp", "priority_score": 70.0, "signals": ["path_traversal"], "snippet": "int g(char *q){ return open(q, 0); }"},
                ]
            )
            self.assertIsNotNone(cl)
            assert cl is not None
            self.assertEqual(len(cl), 1)
            self.assertEqual(len(cl[0]["members"]), 2)


if __name__ == "__main__":
    unittest.main()
