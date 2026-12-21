"""Unit tests verifying mathematical invariants of the six-pillar theory engine."""

from __future__ import annotations

import itertools
import tempfile
import unittest
from pathlib import Path

from hnuhound.math_theory import (
    analyze_intra_procedural_causality,
    celf_submodular_select,
    compute_radon_nikodym_density,
    compute_structural_entropy_couplings,
    delta_2d_structural_entropy,
    empirical_bayes_guard_inconsistency,
    estimate_empirical_bayes_guard_prior,
    evaluate_hoare_k3_logic,
    exact_noisy_or_shapley,
    noisy_or_probability,
    solve_stackelberg_allocation,
)
from hnuhound.models import SurfaceNode
from hnuhound.ranking import compress_code_slice


class TestMathTheoryInvariants(unittest.TestCase):
    # ------------------------------------------------------------------
    # 1. Information Theory
    # ------------------------------------------------------------------
    def test_2d_structural_entropy_and_cross_shard_coupling(self) -> None:
        dh = delta_2d_structural_entropy(
            vol_a=12.0, cut_a=6.0, vol_b=12.0, cut_b=6.0, w_ab=5.0, total_vol=100.0
        )
        self.assertLess(dh, 0.0)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for mod in ("mod_a", "mod_b", "mod_c", "mod_d", "mod_e"):
                (root / mod).mkdir()
            (root / "mod_b" / "helper.h").write_text("void h();\n", encoding="utf-8")
            (root / "mod_a" / "a1.cpp").write_text('#include "helper.h"\n', encoding="utf-8")
            (root / "mod_a" / "a2.cpp").write_text('#include "helper.h"\n', encoding="utf-8")
            (root / "mod_a" / "a3.cpp").write_text('#include "helper.h"\n', encoding="utf-8")
            # Background shards with internal structure so total_vol reflects a real multi-module repo
            for mod in ("mod_c", "mod_d", "mod_e"):
                (root / mod / f"{mod}_core.h").write_text("void f();\n", encoding="utf-8")
                for i in range(4):
                    (root / mod / f"{mod}_{i}.cpp").write_text(f'#include "{mod}_core.h"\n', encoding="utf-8")

            shard_files = {
                "mod_a": ["mod_a/a1.cpp", "mod_a/a2.cpp", "mod_a/a3.cpp"],
                "mod_b": ["mod_b/helper.h"],
            }
            for mod in ("mod_c", "mod_d", "mod_e"):
                shard_files[mod] = [f"{mod}/{mod}_core.h"] + [f"{mod}/{mod}_{i}.cpp" for i in range(4)]

            couplings = compute_structural_entropy_couplings(root, shard_files)
            self.assertIn("mod_a", couplings)
            self.assertEqual(couplings["mod_a"][0].partner_shard, "mod_b")
            self.assertLess(couplings["mod_a"][0].delta_h, 0.0)

    def test_ib_slice_preserves_1hop_backward_dependency(self) -> None:
        lines = ["public void loadPage(Bundle b) {"]
        lines.append("    String customTarget = buildEndpoint(b);")
        for i in range(95):
            lines.append(f'    Log.d("TAG", "trace {i}");')
        lines.append("    webView.loadUrl(customTarget);")
        lines.append("}")
        comp = compress_code_slice("\n".join(lines), start_line=1, language="java", max_lines=30)
        # Line 2 defines `customTarget` which flows into line 98 `loadUrl(customTarget)`
        self.assertIn("2:     String customTarget = buildEndpoint(b);", comp)
        self.assertIn("98:     webView.loadUrl(customTarget);", comp)

    # ------------------------------------------------------------------
    # 2. Probability Theory
    # ------------------------------------------------------------------
    def test_noisy_or_and_empirical_bayes_shrinkage(self) -> None:
        p1 = noisy_or_probability({"a": 0.4})
        p2 = noisy_or_probability({"a": 0.4, "b": 0.5})
        self.assertAlmostEqual(p1, 0.4, places=6)
        self.assertAlmostEqual(p2, 0.7, places=6)

        alpha0, beta0 = estimate_empirical_bayes_guard_prior([(4, 5), (5, 6), (8, 10), (1, 5)])
        self.assertGreater(alpha0, 0.0)
        self.assertGreater(beta0, 0.0)

        # Larger sample with high guard rate gets higher posterior & stronger surprise than small sample
        bonus_small, _, post_small = empirical_bayes_guard_inconsistency(
            guarded_siblings=2, total_siblings=3, alpha0=alpha0, beta0=beta0
        )
        bonus_large, _, post_large = empirical_bayes_guard_inconsistency(
            guarded_siblings=14, total_siblings=15, alpha0=alpha0, beta0=beta0
        )
        self.assertGreater(post_large, post_small)
        self.assertGreater(bonus_large, bonus_small)

    # ------------------------------------------------------------------
    # 3. Measure Theory
    # ------------------------------------------------------------------
    def test_radon_nikodym_and_celf_submodular_diversity(self) -> None:
        rn = compute_radon_nikodym_density(
            shard_risk_mass={"hot": 80.0, "cold": 20.0},
            shard_code_mass={"hot": 10.0, "cold": 90.0},
        )
        self.assertGreater(rn["hot"], 1.0)
        self.assertLess(rn["cold"], 1.0)

        # Create 5 nearly-identical high-score nodes in file A and 2 strong nodes in files B/C
        nodes = [
            SurfaceNode(
                node_id=f"a{i}", language="java", file_path="a/A.java", module_name="a",
                class_name="A", method_name=f"m{i}", start_line=i * 10, end_line=i * 10 + 5,
                line_count=6, signals=["webview_config"], priority_score=70.0, shard_id="a",
            )
            for i in range(5)
        ] + [
            SurfaceNode(
                node_id="b0", language="java", file_path="b/B.java", module_name="b",
                class_name="B", method_name="m0", start_line=10, end_line=15,
                line_count=6, signals=["sql_provider"], priority_score=68.0, shard_id="b",
            ),
            SurfaceNode(
                node_id="c0", language="cpp", file_path="c/C.cpp", module_name="c",
                class_name="C", method_name="m0", start_line=10, end_line=15,
                line_count=6, signals=["unsafe_mem_copy"], priority_score=67.0, shard_id="c",
            ),
        ]
        chosen = celf_submodular_select(nodes, k=3)
        chosen_shards = {n.shard_id for n in chosen}
        # Submodular coverage must pull from all 3 shards rather than picking 3 duplicates from shard `a`
        self.assertEqual(chosen_shards, {"a", "b", "c"})

    # ------------------------------------------------------------------
    # 4. Causal Inference
    # ------------------------------------------------------------------
    def test_causal_scm_linked_vs_constant_vs_blocked(self) -> None:
        unblocked = """
        void handle() {
            String raw = getIntent().getStringExtra("u");
            String target = raw.trim();
            webView.loadUrl(target);
        }
        """
        rep_unblocked = analyze_intra_procedural_causality(unblocked, has_external_entry=True)
        self.assertTrue(rep_unblocked.causal_path_linked)
        self.assertFalse(rep_unblocked.mediator_blocked)
        self.assertFalse(rep_unblocked.constant_sink_only)
        self.assertGreater(rep_unblocked.ace, 0.2)

        const_only = """
        void loadStatic() {
            webView.loadUrl("https://static.example.com/help");
        }
        """
        rep_const = analyze_intra_procedural_causality(const_only)
        self.assertTrue(rep_const.constant_sink_only)
        self.assertLess(rep_const.ace, 0.0)

        blocked = """
        void handleSafe() {
            String raw = getIntent().getStringExtra("u");
            if (Uri.parse(raw).getHost().equalsIgnoreCase("trusted.example.com")) {
                webView.loadUrl(raw);
            }
        }
        """
        rep_blocked = analyze_intra_procedural_causality(blocked, has_external_entry=True)
        self.assertTrue(rep_blocked.causal_path_linked)
        self.assertTrue(rep_blocked.mediator_blocked)
        self.assertLess(rep_blocked.ace, rep_unblocked.ace)

    # ------------------------------------------------------------------
    # 5. Game Theory
    # ------------------------------------------------------------------
    def test_exact_shapley_matches_brute_force_and_efficiency_axiom(self) -> None:
        feats = {"sig_a": 0.55, "sig_b": 0.42, "sig_c": 0.30, "sig_d": 0.18}
        fast_phi = exact_noisy_or_shapley(feats)
        v_grand = noisy_or_probability(feats)

        # Efficiency axiom: sum(phi_i) == v(S)
        self.assertAlmostEqual(sum(fast_phi.values()), v_grand, places=5)

        # Verify against brute-force permutation Shapley definition
        keys = list(feats.keys())
        brute = {k: 0.0 for k in keys}
        perms = list(itertools.permutations(keys))
        for perm in perms:
            coalition: dict[str, float] = {}
            prev_v = 0.0
            for k in perm:
                coalition[k] = feats[k]
                cur_v = noisy_or_probability(coalition)
                brute[k] += (cur_v - prev_v) / len(perms)
                prev_v = cur_v
        for k in keys:
            self.assertAlmostEqual(fast_phi[k], brute[k], places=5)

    def test_stackelberg_equilibrium_minimax_allocation(self) -> None:
        payoffs = {
            "critical_auth": (100.0, 10.0),
            "medium_api": (60.0, 15.0),
            "low_util": (15.0, 20.0),
        }
        allocs = solve_stackelberg_allocation(payoffs, total_budget=1.2, total_slots=100)
        total_cov = sum(a.defense_coverage for a in allocs.values())
        self.assertLessEqual(total_cov, 1.2 + 1e-3)
        self.assertGreater(allocs["critical_auth"].defense_coverage, allocs["medium_api"].defense_coverage)
        self.assertGreaterEqual(allocs["medium_api"].defense_coverage, allocs["low_util"].defense_coverage)
        # Actively defended targets equalize attacker residual utility at Strong Stackelberg Equilibrium
        self.assertAlmostEqual(
            allocs["critical_auth"].residual_attacker_utility,
            allocs["medium_api"].residual_attacker_utility,
            places=1,
        )

    # ------------------------------------------------------------------
    # 6. Formal Logic (Hoare + Kleene K3)
    # ------------------------------------------------------------------
    def test_hoare_kleene_k3_verdicts(self) -> None:
        violated_code = """
        void setup(WebView w) {
            w.getSettings().setAllowUniversalAccessFromFileURLs(true);
            w.loadUrl(url);
        }
        """
        c_v = analyze_intra_procedural_causality(violated_code)
        v_viol = evaluate_hoare_k3_logic(violated_code, ["webview_config"], c_v)
        self.assertEqual(v_viol.status, "VIOLATED")
        self.assertIn("webview_universal_file_access", v_viol.explicit_violations)

        satisfied_code = """
        File openSafe(File base, String name) throws Exception {
            File f = new File(base, name);
            if (!f.getCanonicalPath().startsWith(base.getCanonicalPath())) {
                throw new SecurityException("outside");
            }
            return f;
        }
        """
        c_s = analyze_intra_procedural_causality(satisfied_code)
        v_sat = evaluate_hoare_k3_logic(satisfied_code, ["path_file_zip"], c_s)
        self.assertEqual(v_sat.status, "SATISFIED")

        unproven_code = """
        void openRaw(String target) {
            webView.loadUrl(target);
        }
        """
        c_u = analyze_intra_procedural_causality(unproven_code, has_external_entry=True)
        v_unk = evaluate_hoare_k3_logic(unproven_code, ["webview_config"], c_u, is_exposed_entry=True)
        self.assertEqual(v_unk.status, "UNPROVEN")
        self.assertTrue(any("HighPriorityObligation" in r for r in v_unk.horn_rules_fired))


if __name__ == "__main__":
    unittest.main()
