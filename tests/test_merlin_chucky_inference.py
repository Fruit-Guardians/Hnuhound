"""Tests for Merlin/Seldon Belief Propagation and Chucky Missing-Check Anomaly Detection."""
from __future__ import annotations

import unittest

from hnuhound.merlin_chucky_inference import run_merlin_chucky_inference
from hnuhound.models import SurfaceNode


def _mk_node(
    nid: str,
    symbol_cls: str,
    method: str,
    snippet: str,
    *,
    lang: str = "py",
    signals: list[str] | None = None,
    has_guard: bool = False,
    k4_status: str = "UNPROVEN",
) -> SurfaceNode:
    return SurfaceNode(
        node_id=nid,
        language=lang,
        file_path=f"{symbol_cls}.{lang}",
        module_name=symbol_cls,
        class_name=symbol_cls,
        method_name=method,
        start_line=1,
        end_line=max(1, snippet.count("\n") + 1),
        line_count=max(1, snippet.count("\n") + 1),
        signals=list(signals or ()),
        has_guard_check=has_guard,
        snippet=snippet,
        logic_verdict={"status": k4_status if k4_status in {"SATISFIED", "VIOLATED"} else "UNPROVEN", "k4_status": k4_status},
    )


class TestMerlinChuckyInference(unittest.TestCase):
    def test_merlin_infers_custom_unnamed_sanitizer_and_rejects_passthrough_wrapper(self) -> None:
        # Three HTTP handlers call an obscurely named helper `frob_x` (which actually filters)
        # and a pure pass-through `id_wrap` (no guard structure) before calling `exec_sink`.
        h1 = _mk_node("h1", "api", "ep1", "x = frob_x(req.arg); exec_sink(id_wrap(x))", signals=["http_route_entry"])
        h2 = _mk_node("h2", "api", "ep2", "x = frob_x(req.arg); exec_sink(id_wrap(x))", signals=["http_route_entry"])
        h3 = _mk_node("h3", "api", "ep3", "x = frob_x(req.arg); exec_sink(id_wrap(x))", signals=["http_route_entry"])

        # Obscurely named custom sanitizer with real filtering/validation structure
        custom_san = _mk_node(
            "san",
            "util",
            "frob_x",
            "def frob_x(s):\n    if len(s) > 64:\n        raise ValueError('too long')\n    return s.replace(';', '')\n",
        )
        # Pure pass-through wrapper with NO validation structure (must NOT be inferred as sanitizer)
        passthrough = _mk_node(
            "pass",
            "util",
            "id_wrap",
            "def id_wrap(s):\n    return s\n",
        )
        sink = _mk_node(
            "snk",
            "runner",
            "exec_sink",
            "def exec_sink(cmd):\n    return subprocess.run(cmd, shell=True)\n",
            signals=["command_exec"],
        )

        nodes = [h1, h2, h3, custom_san, passthrough, sink]
        edges = [
            ("h1", "san"), ("h1", "pass"), ("h1", "snk"),
            ("h2", "san"), ("h2", "pass"), ("h2", "snk"),
            ("h3", "san"), ("h3", "pass"), ("h3", "snk"),
        ]
        llr_by_node: dict[str, dict[str, float]] = {n.node_id: {} for n in nodes}

        meta = run_merlin_chucky_inference(nodes, edges, llr_by_node)
        bp = meta["merlin_belief_propagation"]
        self.assertIn("util::frob_x", bp["sanitizer_symbols"])
        self.assertNotIn("util::id_wrap", bp["sanitizer_symbols"])
        self.assertGreaterEqual(bp["nodes_attenuated_by_inferred_sanitizer"], 3)
        self.assertLess(llr_by_node["h1"]["merlin_inferred_sanitizer"], 0.0)

    def test_merlin_propagates_sink_wrapper_upstream(self) -> None:
        wrapper = _mk_node("w", "jobs", "dispatch_job", "def dispatch_job(c):\n    return low_exec(c)\n")
        sink = _mk_node("s", "jobs", "low_exec", "def low_exec(c):\n    os.system(c)\n", signals=["command_exec"])
        llr_by_node = {"w": {}, "s": {}}

        meta = run_merlin_chucky_inference([wrapper, sink], [("w", "s")], llr_by_node)
        bp = meta["merlin_belief_propagation"]
        self.assertIn("jobs::dispatch_job", bp["sink_wrapper_symbols"])
        self.assertGreater(llr_by_node["w"].get("merlin_sink_wrapper", 0.0), 0.0)

    def test_chucky_exposes_missing_bounds_check_across_memcpy_neighbors(self) -> None:
        # 3 C functions perform bounds check before memcpy; 1 outlier omits it.
        f1 = _mk_node(
            "f1", "buf", "copy_a",
            "void copy_a(char *dst, const char *src, size_t len) {\n  if (len > MAX_SZ) return;\n  memcpy(dst, src, len);\n}",
            lang="c", signals=["unsafe_mem_copy"],
        )
        f2 = _mk_node(
            "f2", "buf", "copy_b",
            "void copy_b(char *dst, const char *src, size_t len) {\n  if (len >= sizeof(buf)) return;\n  memcpy(dst, src, len);\n}",
            lang="c", signals=["unsafe_mem_copy"],
        )
        f3 = _mk_node(
            "f3", "buf", "copy_c",
            "void copy_c(char *dst, const char *src, size_t n) {\n  if (n > MAX_LEN) return;\n  memcpy(dst, src, n);\n}",
            lang="c", signals=["unsafe_mem_copy"],
        )
        outlier = _mk_node(
            "f4", "buf", "copy_unchecked",
            "void copy_unchecked(char *dst, const char *src, size_t n) {\n  memcpy(dst, src, n);\n}",
            lang="c", signals=["unsafe_mem_copy"],
        )
        # Formally SATISFIED node must NEVER be flagged even if it lacks the syntactic pattern
        sat_node = _mk_node(
            "f5", "buf", "copy_const_safe",
            "void copy_const_safe(char *dst) {\n  memcpy(dst, \"ok\", 2);\n}",
            lang="c", signals=["unsafe_mem_copy"], k4_status="SATISFIED",
        )

        nodes = [f1, f2, f3, outlier, sat_node]
        llr_by_node = {n.node_id: {} for n in nodes}

        meta = run_merlin_chucky_inference(nodes, [], llr_by_node)
        ch = meta["chucky_missing_check"]
        self.assertEqual(ch["anomalies_found"], 1)
        self.assertEqual(ch["findings"][0]["symbol"], "buf::copy_unchecked")
        self.assertIn("cond:bounds_len_check", ch["findings"][0]["missing_checks"])
        self.assertGreater(llr_by_node["f4"].get("chucky_missing_check", 0.0), 0.5)
        self.assertNotIn("chucky_missing_check", llr_by_node["f5"])


    def test_error_callback_and_auth_helper_not_misclassified(self) -> None:
        # Chucky must not flag missing generic `if (err)` callback error handling (P4 guard)
        n1 = _mk_node("q1", "routes", "a", "function a(db, x) { db.query(x, (err, r) => { if (err) return err; }); }", signals=["sql_query"])
        n2 = _mk_node("q2", "routes", "b", "function b(db, x) { db.query(x, (err, r) => { if (err) return err; }); }", signals=["sql_query"])
        n3 = _mk_node("q3", "routes", "c", "function c(db, x) { return db.query(x); }", signals=["sql_query"])
        # Merlin must not mislabel an auth helper calling a sink-like helper as a sink wrapper
        auth_h = _mk_node("auth1", "helpers", "is_authenticated", "def is_authenticated():\n  return check_session()", lang="python", signals=["access_control_gate"])
        sink_h = _mk_node("snk1", "db", "check_session", "def check_session():\n  return open('/var/run/sess').read()", lang="python", signals=["path_fs_io"])
        nodes = [n1, n2, n3, auth_h, sink_h]
        llr_by_node = {n.node_id: {} for n in nodes}
        meta = run_merlin_chucky_inference(nodes, [("auth1", "snk1")], llr_by_node)
        self.assertEqual(meta["chucky_missing_check"]["anomalies_found"], 0)
        self.assertNotIn("helpers::is_authenticated", meta["merlin_belief_propagation"]["sink_wrapper_symbols"])


    def test_chucky_strips_comments_and_isolates_c_mem_copy_language(self) -> None:
        # C comment mentioning "system-call" must NOT match cmd_exec
        c_node = _mk_node(
            "c1", "iso", "wb_write_to_temp",
            "/* use system-call to reduce copy */\nint wb_write_to_temp(int x) { return x + 1; }",
            lang="c", signals=["path_fs_io"],
        )
        # JS/TS function calling read() must NOT match C mem_copy family
        js_node = _mk_node(
            "j1", "lint", "validateFile",
            "function validateFile(s) { return s.read(); }",
            lang="js", signals=["path_fs_io"],
        )
        meta = run_merlin_chucky_inference([c_node, js_node], [], {"c1": {}, "j1": {}})
        self.assertEqual(meta["chucky_missing_check"]["families_analyzed"], 0)


if __name__ == "__main__":
    unittest.main()
