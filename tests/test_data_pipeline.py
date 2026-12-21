"""Unit tests for Hnuhound v1.0.0 data processing pipeline:

1. Structural Shingle Deduplication & Root-Cause Clustering
2. PrimeVul-style Clean Paired Dataset Builder & Pairwise Win-Rate Evaluator
3. Chronological Pairwise Learning-to-Rank (L2 Logistic Calibration)
4. Interactive Feedback-Driven Re-Ranker & Variant Hunter (Z-Ranking)
5. End-to-end CLI `--feedback` & `clusters.json` output
"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from hnuhound.cli import main as cli_main
from hnuhound.data_pipeline import (
    PairedSample,
    apply_feedback_rerank,
    cluster_root_causes,
    evaluate_pairwise_win_rate,
    filter_excluded_nodes,
    load_exclude_patterns,
    normalize_code_skeleton,
    train_pairwise_ltr,
)
from hnuhound.models import SurfaceNode


def _make_node(
    node_id: str,
    symbol: str,
    method_name: str,
    file_path: str,
    snippet: str,
    signals: list[str],
    score: float,
    prior: float = 0.55,
    language: str = "cpp",
) -> SurfaceNode:
    cls_name = symbol.split("::", 1)[0] if "::" in symbol else ""
    return SurfaceNode(
        node_id=node_id,
        language=language,
        file_path=file_path,
        module_name="src",
        class_name=cls_name,
        method_name=method_name,
        start_line=10,
        end_line=40,
        line_count=31,
        priority_score=score,
        prior_probability=prior,
        posterior_probability=score / 100.0,
        signals=list(signals),
        snippet=snippet,
        context={"llr_breakdown": {"hoare_k3": 0.0}},
    )


class TestDataPipeline(unittest.TestCase):
    def test_structural_shingle_clustering_collapses_identical_stubs(self) -> None:
        stub_template = """
int32_t {cls}::OnRemoteRequest(uint32_t code, MessageParcel &data, MessageParcel &reply) {{
    auto token = data.ReadInterfaceToken();
    if (token != GetDescriptor()) {{
        return -1;
    }}
    uint32_t {var} = data.ReadUint32();
    return HandleInner({var}, reply);
}}
"""
        nodes = [
            _make_node(
                f"n{i}",
                f"Listener{i}Stub::OnRemoteRequest",
                "OnRemoteRequest",
                f"src/listener_{i}_stub.cpp",
                stub_template.format(cls=f"Listener{i}Stub", var=f"val{i}"),
                ["ipc_deserialization"],
                score=72.0 - i,
            )
            for i in range(4)
        ]
        # Distinct real defect node
        nodes.append(
            _make_node(
                "n_unzip",
                "ArchiveMgr::InflateEntry",
                "InflateEntry",
                "src/archive_mgr.cpp",
                """
bool ArchiveMgr::InflateEntry(FILE *fp, uint8_t *buf) {
    while (true) {
        int r = unzReadCurrentFile(fp, buf, 4096);
        if (r <= 0) break;
        fwrite(buf, 1, r, out);
    }
    return true;
}
""",
                ["unbounded_loop_growth"],
                score=94.5,
            )
        )

        clusters, meta = cluster_root_causes(nodes)
        self.assertEqual(meta["total_nodes"], 5)
        self.assertEqual(meta["clusters_count"], 2)
        self.assertGreaterEqual(meta["compression_ratio"], 2.0)
        self.assertEqual(clusters[0]["representative"]["symbol"], "ArchiveMgr::InflateEntry")
        self.assertEqual(clusters[1]["cluster_size"], 4)
        # All 4 stubs share the same cluster_id
        stub_cids = {n.context.get("cluster_id") for n in nodes[:4]}
        self.assertEqual(len(stub_cids), 1)
        # Skeleton normalization strips identifiers & comments
        toks = normalize_code_skeleton("10: // comment\nint foo = 42; memcpy(dst, src, len);")
        self.assertIn("memcpy", toks)
        self.assertIn("NUM", toks)
        self.assertNotIn("foo", toks)

    def test_pairwise_win_rate_and_chronological_ltr(self) -> None:
        pairs: list[PairedSample] = []
        templates = [
            (
                "void f(char *dst, char *src, size_t n) { memcpy(dst, src, n); }",
                "void f(char *dst, char *src, size_t n) { if (dst == nullptr || n > MAX_BUF) return; memcpy_s(dst, MAX_BUF, src, n); }",
            ),
            (
                "int g(std::vector<int> &v) { return v.front(); }",
                "int g(std::vector<int> &v) { if (v.empty()) return -1; return v.front(); }",
            ),
            (
                "void h(Obj *p) { p->Run(); }",
                "void h(Obj *p) { if (p == nullptr) return; p->Run(); }",
            ),
            (
                "bool k(std::map<int, int> &m, int id) { auto it = m.find(id); return it->second > 0; }",
                "bool k(std::map<int, int> &m, int id) { std::lock_guard<std::mutex> lk(mtx_); auto it = m.find(id); if (it == m.end()) return false; return it->second > 0; }",
            ),
        ]
        for idx in range(16):
            pre, post = templates[idx % len(templates)]
            pairs.append(
                PairedSample(
                    sample_id=f"s{idx:02d}",
                    commit_hash=f"deadbeef{idx:04d}",
                    timestamp=1700000000 + idx * 3600,
                    subject="fix null/bounds check",
                    file_path=f"src/mod_{idx}.cpp",
                    pre_code=pre,
                    post_code=post,
                    added_lines=2,
                    removed_lines=1,
                )
            )

        heur = evaluate_pairwise_win_rate(pairs)
        self.assertGreaterEqual(heur["win_rate"], 0.75)

        ltr = train_pairwise_ltr(pairs, train_ratio=0.70, epochs=120)
        self.assertTrue(ltr["enabled"])
        self.assertEqual(ltr["train_pairs"] + ltr["test_pairs"], 16)
        self.assertGreaterEqual(ltr["ltr_chronological_test"]["win_rate"], 0.75)
        self.assertIn("null_guard_cnt", ltr["learned_weights"])

    def test_feedback_rerank_promotes_tp_variant_and_suppresses_fp_family(self) -> None:
        unzip_code_a = """
bool ZipFile::UnzipWithInflated(FILE *fp, uint8_t *buf) {
    while (true) {
        int n = unzReadCurrentFile(fp, buf, 4096);
        if (n <= 0) break;
        fwrite(buf, 1, n, out);
    }
    return true;
}
"""
        unzip_code_b = """
bool BundleUtil::WriteUnzippedData(FILE *inFp, uint8_t *chunk) {
    while (true) {
        int readLen = unzReadCurrentFile(inFp, chunk, 8192);
        if (readLen <= 0) break;
        fwrite(chunk, 1, readLen, dest);
    }
    return true;
}
"""
        fp_code_a = """
int32_t HostA::HandleGetList(MessageParcel &data, MessageParcel &reply) {
    uint32_t cnt = data.ReadUint32();
    reply.WriteInt32(cnt);
    return 0;
}
"""
        fp_code_b = """
int32_t HostB::HandleGetNames(MessageParcel &data, MessageParcel &reply) {
    uint32_t num = data.ReadUint32();
    reply.WriteInt32(num);
    return 0;
}
"""
        tp_node = _make_node("tp1", "ZipFile::UnzipWithInflated", "UnzipWithInflated", "a.cpp", unzip_code_a, ["unbounded_loop_growth"], 93.0, 0.75)
        variant_node = _make_node("var1", "BundleUtil::WriteUnzippedData", "WriteUnzippedData", "b.cpp", unzip_code_b, ["unbounded_loop_growth"], 68.0, 0.55)
        fp_node = _make_node("fp1", "HostA::HandleGetList", "HandleGetList", "c.cpp", fp_code_a, ["ipc_deserialization"], 76.0, 0.55)
        fp_sib = _make_node("fp2", "HostB::HandleGetNames", "HandleGetNames", "d.cpp", fp_code_b, ["ipc_deserialization"], 74.0, 0.55)

        nodes = [tp_node, fp_node, fp_sib, variant_node]
        cluster_root_causes(nodes)
        reranked, meta = apply_feedback_rerank(
            nodes,
            {"tp": ["ZipFile::UnzipWithInflated"], "fp": ["HostA::HandleGetList"]},
        )

        self.assertTrue(meta["enabled"])
        self.assertEqual(meta["confirmed_tp_matched"], ["ZipFile::UnzipWithInflated"])
        self.assertEqual(meta["confirmed_fp_matched"], ["HostA::HandleGetList"])
        self.assertGreaterEqual(meta["variants_promoted"], 1)
        self.assertGreaterEqual(meta["nodes_suppressed"], 2)

        # Variant should now outrank both FP node and its structural sibling
        order = [n.symbol for n in reranked]
        self.assertLess(order.index("BundleUtil::WriteUnzippedData"), order.index("HostB::HandleGetNames"))
        self.assertLess(order.index("BundleUtil::WriteUnzippedData"), order.index("HostA::HandleGetList"))
        self.assertEqual(variant_node.context["feedback_rerank"]["variant_of"], "ZipFile::UnzipWithInflated")
        self.assertEqual(fp_node.context["feedback_status"], "confirmed_fp")

    def test_cli_feedback_and_clusters_json_output(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "src"
            src.mkdir()
            (src / "sample.cpp").write_text(
                """
int32_t StubA::OnRemoteRequest(uint32_t code, MessageParcel &data, MessageParcel &reply) {
    uint32_t sz = data.ReadUint32();
    char *buf = (char *)malloc(sz);
    memcpy(buf, data.ReadRawData(sz), sz);
    return 0;
}
int32_t StubB::OnRemoteRequest(uint32_t code, MessageParcel &data, MessageParcel &reply) {
    uint32_t len = data.ReadUint32();
    char *ptr = (char *)malloc(len);
    memcpy(ptr, data.ReadRawData(len), len);
    return 0;
}
""",
                encoding="utf-8",
            )
            fb_file = root / "feedback.json"
            fb_file.write_text(json.dumps({"tp": ["StubA::OnRemoteRequest"], "fp": []}), encoding="utf-8")
            out_dir = root / "out"

            rc = cli_main(
                [
                    "--sources", str(src),
                    "--languages", "cpp",
                    "--no-git-churn",
                    "--feedback", str(fb_file),
                    "--out-dir", str(out_dir),
                ]
            )
            self.assertEqual(rc, 0)
            self.assertTrue((out_dir / "clusters.json").is_file())
            clusters = json.loads((out_dir / "clusters.json").read_text(encoding="utf-8"))
            self.assertEqual(len(clusters), 1)
            self.assertEqual(clusters[0]["cluster_size"], 2)
            summary = json.loads((out_dir / "summary.json").read_text(encoding="utf-8"))
            self.assertTrue(summary["theory"]["feedback_rerank"]["enabled"])
            self.assertEqual(summary["theory"]["root_cause_clustering"]["redundant_nodes_collapsed"], 1)

    def test_exclude_nodes_baseline_file_and_exclude_feedback_cli(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "src"
            src.mkdir()
            (src / "zip_mod.cpp").write_text(
                """
bool ZipA::UnzipBug(FILE *fp, uint8_t *buf) {
    while (true) {
        int r = unzReadCurrentFile(fp, buf, 4096);
        if (r <= 0) break;
        fwrite(buf, 1, r, out);
    }
    return true;
}
bool ZipB::UnzipVariant(FILE *fp, uint8_t *buf) {
    while (true) {
        int n = unzReadCurrentFile(fp, buf, 8192);
        if (n <= 0) break;
        fwrite(buf, 1, n, dst);
    }
    return true;
}
void Other::CopyRaw(char *dst, char *src, size_t n) {
    char *p = (char *)malloc(n);
    memcpy(p, src, n);
}
""",
                encoding="utf-8",
            )
            # 1. Test --feedback + --exclude-feedback: ZipA::UnzipBug promotes ZipB::UnzipVariant and then hides ZipA::UnzipBug!
            fb_file = root / "fb.json"
            fb_file.write_text(json.dumps({"tp": ["ZipA::UnzipBug"], "fp": []}), encoding="utf-8")
            out1 = root / "out1"
            rc1 = cli_main(
                [
                    "--sources", str(src),
                    "--languages", "cpp",
                    "--no-git-churn",
                    "--feedback", str(fb_file),
                    "--exclude-feedback",
                    "--out-dir", str(out1),
                ]
            )
            self.assertEqual(rc1, 0)
            nodes1 = json.loads((out1 / "nodes.json").read_text(encoding="utf-8"))
            syms1 = [n["symbol"] for n in nodes1]
            self.assertNotIn("ZipA::UnzipBug", syms1)
            self.assertEqual(syms1[0], "ZipB::UnzipVariant")
            self.assertEqual(nodes1[0]["context"]["feedback_rerank"]["variant_of"], "ZipA::UnzipBug")

            # 2. Test --exclude-file using plain .txt + --exclude-nodes inline glob
            ign_txt = root / "audited.txt"
            ign_txt.write_text("# Already reported\nZipB::UnzipVariant\n", encoding="utf-8")
            out2 = root / "out2"
            rc2 = cli_main(
                [
                    "--sources", str(src),
                    "--languages", "cpp",
                    "--no-git-churn",
                    "--exclude-file", str(ign_txt),
                    "--exclude-nodes", "ZipA::*",
                    "--out-dir", str(out2),
                ]
            )
            self.assertEqual(rc2, 0)
            nodes2 = json.loads((out2 / "nodes.json").read_text(encoding="utf-8"))
            self.assertEqual([n["symbol"] for n in nodes2], ["Other::CopyRaw"])

            # 3. Test using previous nodes.json directly as baseline --exclude-file
            pats = load_exclude_patterns(exclude_file=out2 / "nodes.json")
            self.assertEqual(len(pats), 1)
            out3 = root / "out3"
            rc3 = cli_main(
                [
                    "--sources", str(src),
                    "--languages", "cpp",
                    "--no-git-churn",
                    "--exclude-file", str(out2 / "nodes.json"),
                    "--out-dir", str(out3),
                ]
            )
            self.assertEqual(rc3, 0)
            nodes3 = json.loads((out3 / "nodes.json").read_text(encoding="utf-8"))
            self.assertNotIn("Other::CopyRaw", [n["symbol"] for n in nodes3])
            self.assertEqual(len(nodes3), 2)


if __name__ == "__main__":
    unittest.main()
