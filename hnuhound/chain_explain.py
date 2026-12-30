"""Per-step scored vulnerability chain builder and human-readable renderers.

Constructs unified, auditable source-to-sink vulnerability chains from:
  1. Multi-hop / cross-language / cross-process `ir_ssa_chains` (Python/JS IR/SSA, FFI, Electron IPC, Python RPC),
  2. Mini-CEGAR `cegar_taint_chains` and Android cross-method flows (`field_taint_flow`, `shared_state_flows`),
  3. `boundary_links` + call-graph upstream callers / downstream callees, and
  4. Intra-procedural sink fallback for single-function explicit violations.

Each step is enriched with:
  - Matched `SurfaceNode` intrinsic score (`node_score`, `node_k4`) when available,
  - Causal per-step score contribution (`score_delta`) and monotonic `cumulative_score` summing exactly to `target.priority_score`,
  - Single-line source preview (`code_line`) so auditors can inspect the chain without opening full files,
  - Concise explanation (`detail`), Shapley top drivers, and formal counterfactual fix / discharge summary.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from .models import SurfaceNode
from .polyglot_v217 import _SARIF_RULE_CWE_MAP, build_counterfactual_proof_certificate

_ROLE_BASE_WEIGHT: dict[str, float] = {
    "entry": 0.26,
    "caller": 0.26,
    "ipc_caller": 0.26,
    "ffi_caller": 0.26,
    "rpc_serde_dispatch": 0.28,
    "zmq_rpc_entry": 0.28,
    "ipc_router": 0.24,
    "ffi_bridge": 0.24,
    "bridge": 0.24,
    "marshal": 0.22,
    "dispatch": 0.22,
    "call": 0.18,
    "hop": 0.18,
    "step": 0.18,
    "field_flow": 0.18,
    "sink": 0.38,
    "violation": 0.38,
}

_K4_ORDER: dict[str, int] = {
    "MANIFEST_VIOLATED": 0,
    "LATENT_VIOLATED": 1,
    "UNPROVEN": 2,
    "SATISFIED": 3,
}

_SNIPPET_LINE_RE = re.compile(r"^\s*(\d+)\s*[:|]\s?(.*)$")


def _norm_rel(path_str: str) -> str:
    return (path_str or "").replace("\\", "/").lstrip("./")


def _trim_code(line_text: str, max_len: int = 108) -> str:
    cleaned = " ".join((line_text or "").strip().split())
    if len(cleaned) <= max_len:
        return cleaned
    return cleaned[: max_len - 3].rstrip() + "..."


class _SourceLineReader:
    """Lightweight per-file line cache for single-line step previews."""

    def __init__(self, source_roots: list[Path] | None = None) -> None:
        self._roots: list[Path] = []
        for r in source_roots or []:
            try:
                p = Path(r)
                if p.is_file():
                    self._roots.append(p.parent)
                elif p.is_dir():
                    self._roots.append(p)
            except OSError:
                continue
        self._cache: dict[str, list[str] | None] = {}

    def get_line(self, rel_path: str, line_no: int, matched_node: SurfaceNode | None = None) -> str:
        ln = max(1, int(line_no or 1))
        norm = _norm_rel(rel_path)

        # 1. Try disk read from source roots
        if norm and self._roots:
            if norm not in self._cache:
                loaded: list[str] | None = None
                for root in self._roots:
                    cand = root / norm
                    if not cand.is_file():
                        # Also handle when rel_path starts with root.name
                        parts = norm.split("/", 1)
                        if len(parts) == 2 and parts[0] == root.name:
                            cand = root / parts[1]
                    if cand.is_file():
                        try:
                            if cand.stat().st_size <= 2_000_000:
                                loaded = cand.read_text(encoding="utf-8", errors="ignore").splitlines()
                                break
                        except OSError:
                            continue
                self._cache[norm] = loaded
            lines = self._cache.get(norm)
            if lines and 1 <= ln <= len(lines):
                txt = _trim_code(lines[ln - 1])
                if txt:
                    return txt

        # 2. Fallback to matched_node.snippet gutter (` 202: ...`)
        if matched_node is not None and matched_node.snippet:
            snip_lines = matched_node.snippet.splitlines()
            for raw_l in snip_lines:
                m = _SNIPPET_LINE_RE.match(raw_l)
                if m and int(m.group(1)) == ln:
                    txt = _trim_code(m.group(2))
                    if txt:
                        return txt
            # Positional fallback if no gutter numbers
            rel_idx = ln - int(matched_node.start_line or 1)
            if 0 <= rel_idx < len(snip_lines):
                raw_l = snip_lines[rel_idx]
                m = _SNIPPET_LINE_RE.match(raw_l)
                txt = _trim_code(m.group(2) if m else raw_l)
                if txt:
                    return txt
        return ""


_SINK_LINE_PATTERNS: list[tuple[frozenset[str], re.Pattern[str]]] = [
    (
        frozenset({"python_unsafe_deserialization", "rpc_unauthenticated_zmq_deser", "rpc_untrusted_serde_dispatch", "deserialization_reflect"}),
        re.compile(r"\b(?:pickle|cPickle|dill|cloudpickle|shelve|marshal)\.(?:loads?|Unpickler)\s*\(|\byaml\.(?:unsafe_load|full_load|load)\s*\(|\btorch\.load\s*\(|\brecv_pyobj\s*\(|\bObjectInputStream\b|\breadObject\s*\(|\bunserialize\s*\("),
    ),
    (
        frozenset({"python_dynamic_attr_pollution", "dynamic_attr_pollution"}),
        re.compile(r"\bsetattr\s*\(|__setattr__\s*\(|__dict__\s*\["),
    ),
    (
        frozenset({"cold_path_loop_overflow", "unsafe_mem_copy", "c_unsafe_memory_api", "smt_ffi_buffer_bounds", "smt_napi_utf16_unit_overflow", "c_format_string"}),
        re.compile(r"\b(?:std::)?(?:memcpy|memmove|strcpy|strncpy|strcat|strncat|sprintf|snprintf|vsprintf|gets|scanf|sscanf|napi_get_value_string_utf16|PyArg_ParseTuple\w*)\s*\("),
    ),
    (
        frozenset({"smt_jni_arg_int_overflow", "smt_jni_truncated_array_alloc", "integer_arith_alloc"}),
        re.compile(r"\b(?:malloc|calloc|realloc|alloca|New(?:Byte|Int|Long|Short|Float|Double)Array)\s*\(|\bnew\s+[A-Za-z_][\w:<>]*\s*\["),
    ),
    (
        frozenset({"python_command_injection", "js_command_injection", "cwe88_arg_injection", "command_exec", "php_command_injection"}),
        re.compile(r"\b(?:subprocess\.(?:Popen|run|call|check_call|check_output)|os\.(?:system|popen|exec\w*|spawn\w*)|create_subprocess_(?:shell|exec)|execSync|execFile(?:Sync)?|spawn(?:Sync)?|shell_exec|passthru|proc_open|ProcessBuilder)\s*\(|Runtime\.getRuntime\(\)\.exec\s*\("),
    ),
    (
        frozenset({"python_eval_exec", "js_eval_injection", "dynamic_code_exec", "php_code_injection"}),
        re.compile(r"\b(?:eval|exec|compile|__import__|importlib\.import_module|vm\.runIn\w+)\s*\(|\bnew\s+Function\s*\("),
    ),
    (
        frozenset({"python_ssti", "js_template_injection", "template_ssti"}),
        re.compile(r"\b(?:render_template_string|from_string|Template|ejs\.render|pug\.render|handlebars\.compile)\s*\("),
    ),
    (
        frozenset({"python_sql_injection", "js_sql_injection", "sql_injection", "php_sql_injection"}),
        re.compile(r"(?:\.|->)\s*(?:execute|executemany|rawQuery|execSQL|query)\s*\(|\bmysqli_query\s*\("),
    ),
    (
        frozenset({"ipc_unvalidated_protocol_open"}),
        re.compile(r"\bshell\s*\.\s*openExternal\s*\("),
    ),
    (
        frozenset({"ipc_untrusted_exec_or_openpath"}),
        re.compile(r"\b(?:shell\s*\.\s*openPath|spawn(?:Sync)?|execFile(?:Sync)?|exec(?:Sync)?)\s*\("),
    ),
    (
        frozenset({"ipc_unconfined_file_access", "path_file_zip", "zip_slip_path_traversal"}),
        re.compile(r"\b(?:fsProm|fs)\s*\.\s*(?:readFile|writeFile|open|stat|mkdirSync|writeFileSync|unlink|rm|watch)\s*\(|\b(?:extractall|unpack_archive|ZipFile|FileOutputStream)\s*\("),
    ),
    (
        frozenset({"js_prototype_pollution", "prototype_pollution"}),
        re.compile(r"\b(?:Object\.assign|merge|extend|defaultsDeep)\s*\(|\[\s*[A-Za-z_$][\w$]*\s*\]\s*="),
    ),
    (
        frozenset({"web_view_load", "intent_redirection", "pending_intent_mutable"}),
        re.compile(r"\b(?:loadUrl|addJavascriptInterface|startActivity|sendBroadcast|PendingIntent\.get\w+)\s*\("),
    ),
]


def _iter_node_lines(node: SurfaceNode, reader: _SourceLineReader) -> list[tuple[int, str]]:
    """Return `(line_no, raw_line)` pairs covering `[node.start_line, node.end_line]`."""
    s_ln = max(1, int(node.start_line or 1))
    e_ln = max(s_ln, int(node.end_line or s_ln))
    norm = _norm_rel(node.file_path)
    # Trigger reader cache via start_line
    _ = reader.get_line(norm, s_ln, node)
    disk_lines = reader._cache.get(norm)
    if disk_lines:
        lo = max(1, s_ln)
        hi = min(len(disk_lines), e_ln)
        return [(ln, disk_lines[ln - 1]) for ln in range(lo, hi + 1)]

    # Fallback: parse snippet with gutter line numbers
    out: list[tuple[int, str]] = []
    if node.snippet:
        for idx, raw_l in enumerate(node.snippet.splitlines()):
            m = _SNIPPET_LINE_RE.match(raw_l)
            if m:
                out.append((int(m.group(1)), m.group(2)))
            else:
                out.append((s_ln + idx, raw_l))
    return out


def _is_comment_or_header_line(stripped: str) -> bool:
    if not stripped:
        return True
    if stripped.startswith(("#", "//", "/*", "*", "<!--", "@")):
        return True
    return False


def _find_violation_sink_line(
    node: SurfaceNode,
    violation_kind: str,
    reader: _SourceLineReader,
) -> int:
    """Locate the exact line inside `node` that triggers `violation_kind` (or its primary signals)."""
    s_ln = max(1, int(node.start_line or 1))
    e_ln = max(s_ln, int(node.end_line or s_ln))

    # 1. Prefer explicit line reported in `smt_z3` records if present within function span
    for rec in (node.context or {}).get("smt_z3") or ():
        if isinstance(rec, dict):
            rln = int(rec.get("line", 0) or 0)
            if s_ln <= rln <= e_ln:
                return rln

    # 2. Match targeted statement regexes for `violation_kind`, then fallback to `node.signals`
    keys_ordered: list[str] = []
    if violation_kind:
        keys_ordered.append(violation_kind)
    for sig in node.signals or ():
        if sig not in keys_ordered:
            keys_ordered.append(sig)

    node_lines = _iter_node_lines(node, reader)
    if not node_lines:
        return s_ln

    for key in keys_ordered:
        for key_set, pat in _SINK_LINE_PATTERNS:
            if key not in key_set:
                continue
            for ln, raw in node_lines:
                st = raw.strip()
                if _is_comment_or_header_line(st):
                    continue
                if pat.search(st):
                    return ln

    # 3. For `@decorator` or module-level `__module_init__`, avoid pointing at `from __future__` / `@classmethod`
    for ln, raw in node_lines:
        st = raw.strip()
        if not _is_comment_or_header_line(st) and not st.startswith(("from ", "import ")):
            return ln
    return s_ln


def _find_callsite_line(
    caller_node: SurfaceNode,
    callee_method: str,
    reader: _SourceLineReader,
) -> int:
    """Locate the exact line inside `caller_node` where `callee_method(...)` is invoked."""
    s_ln = max(1, int(caller_node.start_line or 1))
    bare = (callee_method or "").rsplit("::", 1)[-1].rsplit(".", 1)[-1]
    if not bare or bare.startswith("__"):
        return s_ln
    pat = re.compile(rf"\b{re.escape(bare)}\s*\(")
    for ln, raw in _iter_node_lines(caller_node, reader):
        st = raw.strip()
        if _is_comment_or_header_line(st):
            continue
        if st.startswith(("def ", "async def ", "function ", "class ")):
            continue
        if pat.search(st):
            return ln
    return s_ln


def _build_node_index(
    all_nodes: list[SurfaceNode],
) -> tuple[
    dict[str, SurfaceNode],
    dict[tuple[str, str], SurfaceNode],
    dict[str, list[SurfaceNode]],
]:
    by_sym: dict[str, SurfaceNode] = {}
    by_file_meth: dict[tuple[str, str], SurfaceNode] = {}
    by_file: dict[str, list[SurfaceNode]] = {}
    for n in all_nodes:
        prev = by_sym.get(n.symbol)
        if prev is None or n.priority_score > prev.priority_score:
            by_sym[n.symbol] = n
        nf = _norm_rel(n.file_path)
        if nf and n.method_name:
            k = (nf, n.method_name)
            prev_fm = by_file_meth.get(k)
            if prev_fm is None or n.priority_score > prev_fm.priority_score:
                by_file_meth[k] = n
        if nf:
            by_file.setdefault(nf, []).append(n)
    return by_sym, by_file_meth, by_file


def _match_step_node(
    symbol: str,
    rel_path: str,
    line: int,
    by_sym: dict[str, SurfaceNode],
    by_file_meth: dict[tuple[str, str], SurfaceNode],
    by_file: dict[str, list[SurfaceNode]],
) -> SurfaceNode | None:
    if symbol in by_sym:
        return by_sym[symbol]
    # Try normalizing `::` vs `.`
    if "::" in symbol:
        alt = symbol.replace("::", ".")
        if alt in by_sym:
            return by_sym[alt]
    elif "." in symbol:
        alt = symbol.replace(".", "::", 1)
        if alt in by_sym:
            return by_sym[alt]

    nf = _norm_rel(rel_path)
    bare_m = symbol.rsplit("::", 1)[-1].rsplit(".", 1)[-1]
    if nf and bare_m and (nf, bare_m) in by_file_meth:
        return by_file_meth[(nf, bare_m)]

    # Match enclosing function by file + line span (smallest enclosing span wins)
    if nf and line > 0 and nf in by_file:
        cands = [n for n in by_file[nf] if int(n.start_line) <= line <= int(n.end_line)]
        if cands:
            cands.sort(key=lambda n: (int(n.end_line) - int(n.start_line), -n.priority_score))
            return cands[0]
    return None


def _score_steps(
    raw_steps: list[dict[str, Any]],
    target: SurfaceNode,
    by_sym: dict[str, SurfaceNode],
    by_file_meth: dict[tuple[str, str], SurfaceNode],
    by_file: dict[str, list[SurfaceNode]],
    reader: _SourceLineReader,
) -> list[dict[str, Any]]:
    """Attach intrinsic node scores, causal step score deltas, cumulative chain scores & code previews."""
    if not raw_steps:
        return []

    target_score = round(float(target.priority_score), 2)
    matched_nodes: list[SurfaceNode | None] = []
    weights: list[float] = []

    for idx, st in enumerate(raw_steps):
        sym = str(st.get("symbol") or target.symbol)
        rel = _norm_rel(str(st.get("rel_path") or target.file_path))
        ln = max(1, int(st.get("line", target.start_line) or target.start_line))
        role = str(st.get("role") or ("sink" if idx == len(raw_steps) - 1 else "step"))
        mnode = _match_step_node(sym, rel, ln, by_sym, by_file_meth, by_file)
        if mnode is None and idx == len(raw_steps) - 1 and sym == target.symbol:
            mnode = target
        matched_nodes.append(mnode)

        base_w = _ROLE_BASE_WEIGHT.get(role, 0.20)
        if mnode is not None:
            # Blend matched node's intrinsic risk into step weight (deterministic, bounded [0.5, 1.0])
            node_factor = 0.5 + 0.5 * max(0.0, min(1.0, float(mnode.priority_score) / 100.0))
            base_w *= node_factor
        weights.append(max(0.05, base_w))

    w_sum = sum(weights) or 1.0
    deltas: list[float] = []
    running = 0.0
    for idx, w in enumerate(weights):
        if idx == len(weights) - 1:
            d = round(target_score - running, 2)
        else:
            d = round(target_score * (w / w_sum), 2)
        deltas.append(d)
        running = round(running + d, 2)

    scored: list[dict[str, Any]] = []
    cum = 0.0
    for idx, (st, mnode, delta) in enumerate(zip(raw_steps, matched_nodes, deltas), start=1):
        cum = round(cum + delta, 2)
        sym = str(st.get("symbol") or target.symbol)
        rel = _norm_rel(str(st.get("rel_path") or target.file_path))
        ln = max(1, int(st.get("line", target.start_line) or target.start_line))
        role = str(st.get("role") or ("sink" if idx == len(raw_steps) else "step"))
        detail = str(st.get("detail") or "")
        code_line = reader.get_line(rel, ln, mnode)

        node_score: float | None = round(float(mnode.priority_score), 2) if mnode is not None else None
        node_k4: str | None = None
        step_guards: list[str] = []
        if mnode is not None:
            mlv = mnode.logic_verdict or {}
            mk3 = str(mlv.get("status", "UNPROVEN"))
            node_k4 = str(mlv.get("k4_status") or ("MANIFEST_VIOLATED" if mk3 == "VIOLATED" else mk3))
            step_guards = list((mnode.context or {}).get("ir_ssa_verified_guards") or ())[:4]

        scored.append(
            {
                "step_index": idx,
                "role": role,
                "symbol": sym,
                "file_path": rel,
                "line": ln,
                "node_score": node_score,
                "node_k4": node_k4,
                "score_delta": delta,
                "cumulative_score": cum,
                "code_line": code_line,
                "detail": detail,
                "guards": step_guards,
            }
        )
    return scored


def _extract_raw_chains_for_node(
    node: SurfaceNode,
    callers_of: dict[str, list[str]],
    callees_of: dict[str, list[str]],
    by_id: dict[str, SurfaceNode],
    reader: _SourceLineReader,
) -> list[dict[str, Any]]:
    """Return 1..2 best raw chain specifications for `node`."""
    ctx = node.context or {}
    lv = node.logic_verdict or {}
    viols = list(lv.get("explicit_violations") or ())
    latent_viols = list(lv.get("latent_violations") or ())
    default_rule = (
        viols[0]
        if viols
        else (latent_viols[0] if latent_viols else (node.signals[0] if node.signals else "surface_finding"))
    )

    extracted: list[dict[str, Any]] = []
    seen_sigs: set[tuple[tuple[str, str, int], ...]] = set()

    # 1. Highest-fidelity source: `ir_ssa_chains` (multi-hop IR/SSA, FFI, Electron IPC, Python RPC)
    ir_chains = list(ctx.get("ir_ssa_chains") or ())
    # Prefer longer chains & chains matching an explicit violation
    ir_chains.sort(
        key=lambda c: (
            0 if str(c.get("violation_kind") or "") in viols else 1,
            -len(c.get("steps") or ()),
        )
    )
    for ch in ir_chains:
        steps = list(ch.get("steps") or ())
        if not steps:
            continue
        sig = tuple(
            (str(s.get("symbol") or ""), _norm_rel(str(s.get("rel_path") or "")), int(s.get("line", 1) or 1))
            for s in steps
        )
        if sig in seen_sigs:
            continue
        seen_sigs.add(sig)
        extracted.append(
            {
                "violation_kind": str(ch.get("violation_kind") or default_rule),
                "sink_kind": str(ch.get("sink_kind") or ""),
                "guard_note": str(ch.get("guard_note") or ""),
                "provenance": str(ch.get("comparator_provenance") or "ir_ssa_multihop"),
                "steps": steps,
            }
        )
        if len(extracted) >= 2:
            return extracted

    if extracted:
        return extracted

    # 2. Mini-CEGAR taint chains
    cegar_chains = list(ctx.get("cegar_taint_chains") or ())
    for cch in cegar_chains[:2]:
        if isinstance(cch, dict) and cch.get("steps"):
            extracted.append(
                {
                    "violation_kind": str(cch.get("violation_kind") or default_rule),
                    "sink_kind": str(cch.get("sink_kind") or ""),
                    "guard_note": str(cch.get("note") or ""),
                    "provenance": "mini_cegar_taint",
                    "steps": list(cch["steps"]),
                }
            )
    if extracted:
        return extracted

    # 3. Cross-boundary `boundary_links` or call-graph upstream caller -> target -> downstream callee
    steps_cg: list[dict[str, Any]] = []
    b_links = [bl for bl in (ctx.get("boundary_links") or ()) if isinstance(bl, dict)]
    if b_links:
        bl0 = b_links[0]
        c_sym = str(bl0.get("caller_symbol") or "")
        c_file = _norm_rel(str(bl0.get("caller_file") or node.file_path))
        b_uri = str(bl0.get("uri") or "")
        marsh = str(bl0.get("marshalling") or "direct")
        if c_sym and c_sym != node.symbol:
            steps_cg.append(
                {
                    "symbol": c_sym,
                    "rel_path": c_file,
                    "line": 1,
                    "role": "bridge",
                    "detail": f"cross-boundary `{b_uri}` (marshalling={marsh})",
                }
            )
    if not steps_cg:
        up_nodes = sorted(
            [by_id[cid] for cid in set(callers_of.get(node.node_id, ())) if cid in by_id],
            key=lambda x: -x.priority_score,
        )
        if up_nodes:
            u = up_nodes[0]
            u_call_ln = _find_callsite_line(u, node.method_name, reader)
            steps_cg.append(
                {
                    "symbol": u.symbol,
                    "rel_path": u.file_path,
                    "line": u_call_ln,
                    "role": "caller",
                    "detail": f"calls `{node.symbol}` (signals={','.join(u.signals[:2]) or 'entry'})",
                }
            )

    # Target node step: pinpoint exact violating statement line inside `node`
    smt_recs = list(ctx.get("smt_z3") or ())
    sink_detail_parts: list[str] = []
    if viols:
        sink_detail_parts.append(f"violates {', '.join(viols[:2])}")
    elif latent_viols:
        sink_detail_parts.append(f"latent {', '.join(latent_viols[:2])}")
    elif node.signals:
        sink_detail_parts.append(f"signals={','.join(node.signals[:3])}")
    if smt_recs:
        r0 = smt_recs[0]
        sink_detail_parts.append(f"SMT {r0.get('check')}: {r0.get('result')} ({r0.get('expr', '')})")
    sib_anom = ctx.get("sibling_guard_anomaly")
    if isinstance(sib_anom, dict) and sib_anom.get("detail"):
        sink_detail_parts.append(str(sib_anom["detail"]))
    chucky_anom = ctx.get("chucky_missing_check")
    if isinstance(chucky_anom, dict) and chucky_anom.get("detail"):
        sink_detail_parts.append(str(chucky_anom["detail"]))
    opt_gate = ctx.get("opt_in_config_gated")
    if isinstance(opt_gate, dict) and opt_gate.get("guard"):
        sink_detail_parts.append(f"opt-in gated ({opt_gate['guard']})")

    target_sink_ln = _find_violation_sink_line(node, default_rule, reader)
    down_nodes = sorted(
        [by_id[cid] for cid in set(callees_of.get(node.node_id, ())) if cid in by_id and cid != node.node_id],
        key=lambda x: -x.priority_score,
    )

    if not steps_cg and not down_nodes and target_sink_ln > int(node.start_line):
        # Pure intra-procedural finding: show function entry -> exact sink statement line
        steps_cg.append(
            {
                "symbol": node.symbol,
                "rel_path": node.file_path,
                "line": int(node.start_line),
                "role": "entry",
                "detail": f"enters `{node.symbol}`",
            }
        )

    steps_cg.append(
        {
            "symbol": node.symbol,
            "rel_path": node.file_path,
            "line": target_sink_ln,
            "role": "sink",
            "detail": "; ".join(sink_detail_parts) or "target security surface",
        }
    )

    if down_nodes and len(steps_cg) == 1:
        d = down_nodes[0]
        dlv = d.logic_verdict or {}
        d_viols = list(dlv.get("explicit_violations") or ())
        d_rule = d_viols[0] if d_viols else (d.signals[0] if d.signals else "")
        d_sink_ln = _find_violation_sink_line(d, d_rule, reader)
        steps_cg[0]["role"] = "entry"
        steps_cg.append(
            {
                "symbol": d.symbol,
                "rel_path": d.file_path,
                "line": d_sink_ln,
                "role": "sink",
                "detail": f"downstream sink `{d.symbol}` (signals={','.join(d.signals[:2]) or 'callee'})",
            }
        )

    extracted.append(
        {
            "violation_kind": default_rule,
            "sink_kind": node.signals[0] if node.signals else "",
            "guard_note": "",
            "provenance": "boundary_or_callgraph" if len(steps_cg) > 1 else "intraprocedural_node",
            "steps": steps_cg,
        }
    )
    return extracted


def build_scored_vulnerability_chains(
    ranked_nodes: list[SurfaceNode],
    all_nodes: list[SurfaceNode],
    directed_edges: list[tuple[str, str]],
    *,
    source_roots: list[Path] | None = None,
    max_chains: int = 20,
    include_satisfied: bool = False,
) -> list[dict[str, Any]]:
    """Build prioritized vulnerability chains with per-step scores, code previews, and counterfactual fixes."""
    by_id = {n.node_id: n for n in all_nodes}
    by_sym, by_file_meth, by_file = _build_node_index(all_nodes)
    callers_of: dict[str, list[str]] = {}
    callees_of: dict[str, list[str]] = {}
    for u, v in directed_edges:
        callees_of.setdefault(u, []).append(v)
        callers_of.setdefault(v, []).append(u)

    reader = _SourceLineReader(source_roots)

    # Order candidates: MANIFEST_VIOLATED -> LATENT_VIOLATED -> UNPROVEN (-> SATISFIED if requested),
    # breaking ties by priority_score descending.
    def _k4_of(n: SurfaceNode) -> str:
        lv = n.logic_verdict or {}
        k3 = str(lv.get("status", "UNPROVEN"))
        return str(lv.get("k4_status") or ("MANIFEST_VIOLATED" if k3 == "VIOLATED" else k3))

    cands = [n for n in ranked_nodes if include_satisfied or _k4_of(n) != "SATISFIED"]
    cands.sort(key=lambda n: (_K4_ORDER.get(_k4_of(n), 9), -float(n.priority_score), -float(n.risk_score)))

    scored_chains: list[dict[str, Any]] = []
    for n in cands:
        if len(scored_chains) >= max_chains:
            break
        k4 = _k4_of(n)
        raw_list = _extract_raw_chains_for_node(n, callers_of, callees_of, by_id, reader)
        if not raw_list:
            continue

        cf_proof = build_counterfactual_proof_certificate(n)
        top_shapley = [
            {"driver": k, "weight": round(float(v), 3)}
            for k, v in sorted((n.shapley_attribution or {}).items(), key=lambda kv: -kv[1])[:3]
        ]

        for raw_ch in raw_list:
            if len(scored_chains) >= max_chains:
                break
            vkind = raw_ch["violation_kind"]
            cwe_pair = _SARIF_RULE_CWE_MAP.get(vkind)
            cwe_id = cwe_pair[0] if cwe_pair else ""
            scored_steps = _score_steps(raw_ch["steps"], n, by_sym, by_file_meth, by_file, reader)
            if not scored_steps:
                continue

            fix_summary = ""
            if cf_proof.get("polarity") == "VIOLATION_WITNESS":
                mcg = cf_proof.get("minimal_counterfactual_guard") or {}
                fix_summary = (
                    f"{mcg.get('predicate_schema', '')} -> {mcg.get('target_k4_after_guard', 'SATISFIED')} "
                    f"(est. score ~{mcg.get('estimated_post_guard_score', 18.0)}, drop -{mcg.get('estimated_score_drop', 0.0)})"
                )
            elif cf_proof.get("polarity") == "DISCHARGE_CERTIFICATE":
                fix_summary = (
                    f"Discharged via {cf_proof.get('proof_mechanism', 'guard')} "
                    f"(guards={cf_proof.get('verified_guards', [])})"
                )

            scored_chains.append(
                {
                    "rank": len(scored_chains) + 1,
                    "node_id": n.node_id,
                    "target_symbol": n.symbol,
                    "file_path": _norm_rel(n.file_path),
                    "lines": f"{n.start_line}-{n.end_line}",
                    "language": n.language,
                    "k4_status": k4,
                    "final_score": round(float(n.priority_score), 2),
                    "impact_score": round(float(n.impact_score), 1),
                    "risk_score": round(float(n.risk_score), 1),
                    "violation_kind": vkind,
                    "cwe": cwe_id,
                    "hop_count": len(scored_steps),
                    "provenance": raw_ch["provenance"],
                    "guard_note": raw_ch["guard_note"],
                    "top_shapley_drivers": top_shapley,
                    "counterfactual_summary": fix_summary,
                    "counterfactual_proof": cf_proof,
                    "steps": scored_steps,
                }
            )
    return scored_chains


def format_scored_chains_terminal(
    scored_chains: list[dict[str, Any]],
    *,
    max_display: int = 8,
    k4_distribution: dict[str, int] | None = None,
) -> str:
    """Format top vulnerability chains with per-step scores & code lines for terminal stdout."""
    if not scored_chains:
        return ""
    shown = scored_chains[: max(1, max_display)]
    k4_note = f" | K4={k4_distribution}" if k4_distribution else ""
    out: list[str] = [
        f"=== Vulnerability Chains & Per-Step Risk Breakdown (showing {len(shown)}/{len(scored_chains)}{k4_note}) ==="
    ]
    for idx, ch in enumerate(shown, start=1):
        cwe_part = f" | {ch['cwe']}" if ch.get("cwe") else ""
        out.append(
            f"[#{idx}] [{ch['k4_status']}] {ch['target_symbol']} | "
            f"Score={ch['final_score']:.2f} | Impact={ch['impact_score']:.1f} | Risk={ch['risk_score']:.1f}"
            f"{cwe_part} ({ch['violation_kind']}, {ch['hop_count']} step{'s' if ch['hop_count'] != 1 else ''})"
        )
        drivers = ch.get("top_shapley_drivers") or []
        if drivers:
            d_str = ", ".join(f"{d['driver']}={d['weight']:.2f}" for d in drivers)
            out.append(f"     Drivers : {d_str}")
        if ch.get("counterfactual_summary"):
            out.append(f"     Fix/Proof: {ch['counterfactual_summary']}")
        for st in ch.get("steps") or []:
            n_sc = f"Node={st['node_score']:.1f}" if st.get("node_score") is not None else "Node=n/a"
            out.append(
                f"     Step {st['step_index']} [{st['role']:<12}] {st['symbol']} ({st['file_path']}:{st['line']}) | "
                f"{n_sc} | Chain={st['cumulative_score']:.2f} ({st['score_delta']:+.2f})"
            )
            if st.get("code_line"):
                out.append(f"            Code: {st['code_line']}")
            if st.get("detail"):
                out.append(f"            Why : {st['detail']}")
    return "\n".join(out)


def render_scored_chains_markdown(
    scored_chains: list[dict[str, Any]],
    *,
    max_display: int = 15,
) -> str:
    """Render scored vulnerability chains with per-step scores & code previews for `report.md`."""
    if not scored_chains:
        return ""
    shown = scored_chains[: max(1, max_display)]
    lines: list[str] = [
        "## Vulnerability Chains & Per-Step Risk Breakdown",
        "> Each chain decomposes the target's final `Score(P)` across its source-to-sink steps (`Chain Score (Δ)` sums to `Score(P)`), alongside each matched function's intrinsic `Node Score`, single-line source preview, and minimal counterfactual guard.",
        "",
    ]
    for idx, ch in enumerate(shown, start=1):
        cwe_badge = f" `{ch['cwe']}`" if ch.get("cwe") else ""
        lines.append(
            f"### #{idx} `{ch['k4_status']}` `{ch['target_symbol']}` "
            f"(Score `{ch['final_score']:.2f}`, Impact `{ch['impact_score']:.1f}`, Risk `{ch['risk_score']:.1f}`{cwe_badge}, `{ch['violation_kind']}`)"
        )
        drivers = ch.get("top_shapley_drivers") or []
        meta_parts: list[str] = [f"Location: `{ch['file_path']}:{ch['lines']}`"]
        if drivers:
            meta_parts.append("Drivers: " + ", ".join(f"`{d['driver']}`={d['weight']:.2f}" for d in drivers))
        lines.append("- " + " | ".join(meta_parts))
        if ch.get("counterfactual_summary"):
            lines.append(f"- **Counterfactual Fix / Proof**: `{ch['counterfactual_summary']}`")
        lines.append("")
        lines.append("| Step | Role | Symbol & Location | Node Score | Chain Score (Δ) | Code & Evidence |")
        lines.append("| ---: | :---: | --- | ---: | ---: | --- |")
        for st in ch.get("steps") or []:
            n_sc = f"{st['node_score']:.1f}" if st.get("node_score") is not None else "-"
            raw_code = (st.get("code_line") or "").replace("|", "\\|")
            code_part = f"`{raw_code}`" if raw_code else ""
            why_part = (st.get("detail") or "").replace("|", "\\|")
            ev = f"{code_part} — {why_part}" if (code_part and why_part) else (code_part or why_part or "-")
            lines.append(
                f"| {st['step_index']} | `{st['role']}` | `{st['symbol']}` (`{st['file_path']}:{st['line']}`) | "
                f"{n_sc} | {st['cumulative_score']:.2f} ({st['score_delta']:+.2f}) | {ev} |"
            )
        lines.append("")
    return "\n".join(lines)
