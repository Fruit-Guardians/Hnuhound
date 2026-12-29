"""Unit tests for Forman-Ricci curvature, H1 call cycles, 3rd-order CP-ALS tensor, IRIS miner, and call chains."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from hnuhound.cli import main
from hnuhound.geometry_tensor import (
    build_call_chain_bundles,
    compute_cp_tensor_anomalies,
    compute_forman_ricci_curvature,
    compute_matrix_effective_rank,
    compute_sheaf_h1_obstructions,
    compute_source_sink_restriction_ranks,
    cp_als_3d_decompose,
    find_h1_call_cycles,
    mine_repo_private_guards,
)
from hnuhound.math_theory import solve_stackelberg_allocation
from hnuhound.models import SurfaceNode


class TestGeometryTensorAndIris(unittest.TestCase):
    def test_forman_ricci_bridge_vs_clique(self) -> None:
        # Two dense 4-cliques joined by a single bridge hub `hub` -> negative curvature at `hub`
        edges: list[tuple[str, str]] = []
        # Left clique K4: a0..a3
        for i in range(4):
            for j in range(i + 1, 4):
                edges.append((f"a{i}", f"a{j}"))
        # Right clique K4: b0..b3
        for i in range(4):
            for j in range(i + 1, 4):
                edges.append((f"b{i}", f"b{j}"))
        # Star bridge connecting unrelated leaves to `hub` (no triangles!)
        for k in range(8):
            edges.append(("hub", f"leaf{k}"))
        edges.append(("hub", "a0"))
        edges.append(("hub", "b0"))

        rep = compute_forman_ricci_curvature(edges)
        # Interior clique node (a1) has positive augmented Forman curvature: F#(e) = 4 - 3 - 3 + 3*2 = +4
        self.assertGreater(rep.node_curvature["a1"], 0.0)
        # Bridge hub has strongly negative curvature and is detected as a choke point
        self.assertLess(rep.node_curvature["hub"], -5.0)
        self.assertIn("hub", rep.choke_point_ids)

    def test_tarjan_h1_call_cycles(self) -> None:
        edges = [
            ("n1", "n2"),
            ("n2", "n3"),
            ("n3", "n1"),  # 3-cycle
            ("n3", "dag_leaf"),
            ("dag_root", "dag_leaf"),
        ]
        cycles = find_h1_call_cycles(edges)
        self.assertEqual(set(cycles.keys()), {"n1", "n2", "n3"})
        self.assertEqual(cycles["n1"], ["n1", "n2", "n3"])
        self.assertNotIn("dag_root", cycles)
        self.assertNotIn("dag_leaf", cycles)

    def test_cp_als_3d_exact_rank1_and_anomaly_detection(self) -> None:
        # 1. Exact rank-1 tensor X[i,j,k] = u[i] * v[j] * w[k] -> near-zero reconstruction error
        u = [1.0, 2.0, 3.0]
        v = [1.5, 0.5, 2.5]
        w = [1.0, 2.0]
        entries = {
            (i, j, k): u[i] * v[j] * w[k]
            for i in range(3)
            for j in range(3)
            for k in range(2)
        }
        _, _, _, rel_err = cp_als_3d_decompose(entries, (3, 3, 2), rank=1, n_iter=25)
        self.assertLess(rel_err, 0.05)

        # 2. Planted 3-way anomaly cell in a uniform background of (Shard x Signal x State)
        nodes: list[SurfaceNode] = []
        idx = 0
        for s in ("sh0", "sh1", "sh2", "sh3"):
            for sig in ("alloc_lifecycle", "concurrency_sync", "raw_pointer_cast"):
                for _ in range(3):
                    nodes.append(
                        SurfaceNode(
                            node_id=f"bg_{idx}", language="cpp", file_path=f"{s}/f.cpp",
                            module_name=s, class_name="C", method_name=f"m{idx}",
                            start_line=idx * 5, end_line=idx * 5 + 3, line_count=4,
                            signals=[sig], has_guard_check=True, priority_score=40.0,
                            shard_id=s, logic_verdict={"status": "SATISFIED"},
                        )
                    )
                    idx += 1
        # Plant a strong anomalous burst of UNPROVEN_UNBLOCKED `command_process` only in shard `sh2`
        for k in range(6):
            nodes.append(
                SurfaceNode(
                    node_id=f"anom_{k}", language="cpp", file_path="sh2/bad.cpp",
                    module_name="sh2", class_name="Bad", method_name=f"exec{k}",
                    start_line=100 + k * 5, end_line=103 + k * 5, line_count=4,
                    signals=["command_process"], has_guard_check=False, priority_score=80.0,
                    shard_id="sh2", logic_verdict={"status": "UNPROVEN"},
                    causal_analysis={"mediator_blocked": False},
                )
            )
        llrs, meta = compute_cp_tensor_anomalies(nodes, rank=2, z_threshold=1.2)
        self.assertTrue(meta["enabled"])
        self.assertGreater(len(llrs), 0)
        self.assertIn("anom_0", llrs)

    def test_iris_private_guard_miner_and_chains_export(self) -> None:
        nodes = [
            SurfaceNode(
                node_id=f"g{i}", language="cpp", file_path="svc/a.cpp", module_name="svc",
                class_name="Svc", method_name=f"api{i}", start_line=i * 10, end_line=i * 10 + 6,
                line_count=7, signals=["file_path_toctou"], priority_score=60.0,
                snippet="bool api() {\n    if (!CheckProprietaryPath(p)) {\n        return false;\n    }\n    return true;\n}",
            )
            for i in range(4)
        ]
        mined = mine_repo_private_guards(nodes, min_occurrences=3)
        self.assertIn("CheckProprietaryPath", mined)
        self.assertEqual(mined["CheckProprietaryPath"], 4)

        # Call-chain bundle packaging + CLI chains.json generation
        bundles = build_call_chain_bundles(nodes[:1], nodes, [("g1", "g0"), ("g0", "g2")])
        self.assertEqual(len(bundles), 1)
        self.assertEqual(bundles[0]["upstream_callers"][0]["node_id"], "g1")
        self.assertEqual(bundles[0]["downstream_callees"][0]["node_id"], "g2")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "src"
            out = root / "out"
            src.mkdir()
            (src / "demo.cpp").write_text(
                "void innerSink(char *a, char *b) {\n    memcpy(a, b, 32);\n}\n"
                "void outerEntry(char *a, char *b) {\n    innerSink(a, b);\n    system(a);\n}\n",
                encoding="utf-8",
            )
            rc = main(["--sources", str(src), "--out-dir", str(out), "--no-git-churn"])
            self.assertEqual(rc, 0)
            self.assertTrue((out / "chains.json").is_file())
            chains = json.loads((out / "chains.json").read_text(encoding="utf-8"))
            self.assertGreaterEqual(len(chains), 1)


    def test_matrix_effective_rank_rank1_vs_full_rank(self) -> None:
        # Rank-1 outer product matrix: all rows proportional -> r_eff == 1.0
        rank1 = [
            [1.0, 2.0, 3.0, 4.0],
            [2.0, 4.0, 6.0, 8.0],
            [0.5, 1.0, 1.5, 2.0],
        ]
        r1, sig1, u1 = compute_matrix_effective_rank(rank1)
        self.assertAlmostEqual(r1, 1.0, places=4)
        self.assertEqual(len(sig1), 1)
        self.assertEqual(len(u1), 1)

        # Full-rank 4x4 diagonal matrix with equal singular values -> r_eff == 4.0
        diag4 = [[1.0 if i == j else 0.0 for j in range(4)] for i in range(4)]
        r4, sig4, u4 = compute_matrix_effective_rank(diag4)
        self.assertAlmostEqual(r4, 4.0, places=4)
        self.assertEqual(len(sig4), 4)
        self.assertEqual(len(u4), 4)

    def test_joint_restriction_rank_and_stackelberg_linkage(self) -> None:
        # Shard A ("shared_root"): 4 risky sinks all driven by 1 single upstream caller -> Rank-1
        # Shard B ("independent_surface"): 4 risky sinks driven by 4 disjoint callers -> Rank-4
        nodes: list[SurfaceNode] = []
        edges: list[tuple[str, str]] = []

        # Single shared root caller for shard_a
        nodes.append(
            SurfaceNode(
                node_id="a_root", language="java", file_path="a/Entry.java",
                module_name="a", class_name="Entry", method_name="onIntent",
                start_line=1, end_line=10, line_count=10,
                signals=["intent_ipc"], has_guard_check=False, priority_score=50.0,
                shard_id="shard_a", logic_verdict={"status": "SATISFIED"},
            )
        )
        for k in range(4):
            nid = f"a_sink_{k}"
            nodes.append(
                SurfaceNode(
                    node_id=nid, language="java", file_path="a/Sinks.java",
                    module_name="a", class_name="Sinks", method_name=f"exec{k}",
                    start_line=20 + k * 10, end_line=28 + k * 10, line_count=9,
                    signals=["command_process"], has_guard_check=False, priority_score=80.0,
                    shard_id="shard_a", logic_verdict={"status": "VIOLATED"},
                )
            )
            edges.append(("a_root", nid))

        # 4 independent callers for shard_b (same risk mass & file count as shard_a)
        for k in range(4):
            cid = f"b_src_{k}"
            sid = f"b_sink_{k}"
            nodes.append(
                SurfaceNode(
                    node_id=cid, language="java", file_path="b/Entries.java",
                    module_name="b", class_name="Entries", method_name=f"api{k}",
                    start_line=1 + k * 5, end_line=4 + k * 5, line_count=4,
                    signals=["intent_ipc"], has_guard_check=False, priority_score=50.0,
                    shard_id="shard_b", logic_verdict={"status": "SATISFIED"},
                )
            )
            nodes.append(
                SurfaceNode(
                    node_id=sid, language="java", file_path="b/Sinks.java",
                    module_name="b", class_name="Sinks", method_name=f"exec{k}",
                    start_line=30 + k * 10, end_line=38 + k * 10, line_count=9,
                    signals=["command_process"], has_guard_check=False, priority_score=80.0,
                    shard_id="shard_b", logic_verdict={"status": "VIOLATED"},
                )
            )
            edges.append((cid, sid))

        reports, meta = compute_source_sink_restriction_ranks(nodes, edges)
        self.assertTrue(meta["enabled"])
        rep_a = reports["shard_a"]
        rep_b = reports["shard_b"]

        # Shard A collapses to effective rank 1.0; Shard B has full effective rank 4.0
        self.assertAlmostEqual(rep_a.effective_rank, 1.0, places=3)
        self.assertAlmostEqual(rep_b.effective_rank, 4.0, places=3)
        self.assertGreater(rep_b.stackelberg_multiplier, rep_a.stackelberg_multiplier)
        # Back-transported dominant source in shard_a must identify Entry.onIntent with fanout 4
        self.assertEqual(len(rep_a.dominant_sources), 1)
        self.assertIn("onIntent", rep_a.dominant_sources[0]["source"])
        self.assertEqual(rep_a.dominant_sources[0]["sink_fanout"], 4)

        # Feed equal base payoff modulated by rank_multiplier into Stackelberg allocation
        base_r = 100.0
        payoffs = {
            "shard_a": (base_r * rep_a.stackelberg_multiplier, 5.0),
            "shard_b": (base_r * rep_b.stackelberg_multiplier, 5.0),
        }
        allocs = solve_stackelberg_allocation(payoffs, total_budget=0.9, total_slots=100)
        self.assertGreater(allocs["shard_b"].defense_coverage, allocs["shard_a"].defense_coverage)
        self.assertGreater(allocs["shard_b"].recommended_slots, allocs["shard_a"].recommended_slots)

    def test_sheaf_h1_local_to_global_obstruction_vs_global_section(self) -> None:
        # Path 1 (Consistent Global Section): caller supplies `path` guard -> callee requires `path` -> h1 == 0
        c_good = SurfaceNode(
            node_id="c_good", language="java", file_path="a/GoodCaller.java",
            module_name="a", class_name="GoodCaller", method_name="handle",
            start_line=1, end_line=15, line_count=15, signals=["path_file_zip"],
            has_guard_check=True, priority_score=30.0, shard_id="sh_entry",
            logic_verdict={"status": "SATISFIED"},
            context={"ir_ssa_verified_guards": ["path"]},
        )
        s_good = SurfaceNode(
            node_id="s_good", language="java", file_path="b/GoodSink.java",
            module_name="b", class_name="GoodSink", method_name="extract",
            start_line=1, end_line=15, line_count=15, signals=["path_file_zip"],
            has_guard_check=False, priority_score=65.0, shard_id="sh_io",
            logic_verdict={"status": "UNPROVEN"},
        )

        # Path 2 (Local-to-Global Obstruction / Domain Mismatch):
        # Caller is locally guarded in `auth` (looks safe locally!), but calls cross-shard `path` sink
        # without any `path` guard -> irreducible H^1 obstruction > 1.0 & positive bounded LLR boost!
        c_mismatch = SurfaceNode(
            node_id="c_mis", language="java", file_path="a/AuthCaller.java",
            module_name="a", class_name="AuthCaller", method_name="onIpc",
            start_line=1, end_line=15, line_count=15, signals=["ipc_deserialization"],
            has_guard_check=True, priority_score=35.0, shard_id="sh_entry",
            logic_verdict={"status": "SATISFIED"},
            context={"ir_ssa_verified_guards": ["auth"], "exported": True},
        )
        s_mismatch = SurfaceNode(
            node_id="s_mis", language="java", file_path="b/BadSink.java",
            module_name="b", class_name="BadSink", method_name="writeZip",
            start_line=20, end_line=35, line_count=16, signals=["path_file_zip"],
            has_guard_check=False, priority_score=65.0, shard_id="sh_io",
            logic_verdict={"status": "UNPROVEN"},
        )

        llrs, meta = compute_sheaf_h1_obstructions(
            [c_good, s_good, c_mismatch, s_mismatch],
            [("c_good", "s_good"), ("c_mis", "s_mis")],
        )
        self.assertTrue(meta["enabled"])
        self.assertNotIn("s_good", llrs)
        self.assertIn("s_mis", llrs)
        self.assertGreater(llrs["s_mis"], 0.15)
        self.assertLessEqual(llrs["s_mis"], 0.32)
        obs_info = s_mismatch.context["sheaf_h1_obstruction"]
        self.assertEqual(obs_info["mismatched_domains"], ["path"])
        self.assertTrue(obs_info["cross_shard_mismatch"])
        self.assertTrue(obs_info["caller_other_domain_guarded"])

if __name__ == "__main__":
    unittest.main()
