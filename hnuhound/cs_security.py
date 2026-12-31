"""Computer Science & Software Security analysis primitives for Hnuhound.

Zero-dependency implementations grounded in classic CS & Security papers:

1. McCabe (1976), IEEE TSE — *A Complexity Measure*:
   Cyclomatic complexity V(G) = 1 + decision_points and maximum brace nesting depth.

2. Halstead (1977) — *Elements of Software Science*:
   Operator/operand vocabulary (n1, n2), length (N1, N2), volume V, difficulty D,
   and Halstead estimated defect prior B = V / 3000.

3. Yamaguchi et al. (2014), IEEE S&P (Test of Time) — *Modeling and Discovering
   Vulnerabilities with Code Property Graphs* & Reps, Horwitz & Sagiv (1995) IFDS:
   - Lightweight CPG-style loop-growth & integer-arithmetic-before-alloc/copy detectors.
   - Fast 1-hop inter-procedural call-graph propagation (entries calling risky callees).

4. Nagappan & Ball (2005), ICSE & Shin et al. (2011), IEEE TSE — *Relative Code
   Churn & Complexity Indicators of Software Vulnerabilities*:
   Optional bounded-time Git churn & bugfix-density prior when scanning a Git repo.
"""

from __future__ import annotations

import math
import re
import subprocess
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .models import SurfaceNode
from .rust_bridge import rust_extract_typed_calls, rust_scan_callsites

# ---------------------------------------------------------------------------
# 1. McCabe (1976) Cyclomatic Complexity & Nesting Depth
# ---------------------------------------------------------------------------

_DECISION_TOKEN_RE = re.compile(
    r"\b(?:if|else\s+if|elseif|for|foreach|while|case|catch)\b|&&|\|\||\?(?!\s*:|\.)"
)


def compute_mccabe_complexity(code: str) -> tuple[int, int]:
    """Compute McCabe cyclomatic complexity V(G) and max brace nesting depth.

    Returns `(cyclomatic_complexity, max_nesting_depth)`.
    """
    if not code:
        return 1, 0
    decisions = len(_DECISION_TOKEN_RE.findall(code))
    v_g = 1 + decisions

    depth = 0
    max_depth = 0
    in_str = ""
    i = 0
    n = len(code)
    while i < n:
        ch = code[i]
        if in_str:
            if ch == "\\":
                i += 2
                continue
            if ch == in_str:
                in_str = ""
        else:
            if ch in ("'", '"', "`"):
                in_str = ch
            elif ch == "{":
                depth += 1
                if depth > max_depth:
                    max_depth = depth
            elif ch == "}":
                depth = max(0, depth - 1)
        i += 1
    # Subtract 1 for the outer function body brace itself
    return v_g, max(0, max_depth - 1)


# ---------------------------------------------------------------------------
# 2. Halstead (1977) Software Science Metrics
# ---------------------------------------------------------------------------

_HALSTEAD_OPERATOR_RE = re.compile(
    r"===|!==|==|!=|<=|>=|&&|\|\||<<|>>|->|::|\+=|-=|\*=|/=|%=|\+\+|--|"
    r"[+\-*/%&|^~!<>?:=]|"
    r"\b(?:if|else|elseif|for|foreach|while|switch|case|return|try|catch|throw|new|delete|sizeof|await|yield)\b"
)
_HALSTEAD_OPERAND_RE = re.compile(
    r"\b(?:0x[0-9a-fA-F]+|\d+(?:\.\d+)?)\b|\$?[A-Za-z_]\w*"
)
_HALSTEAD_KEYWORDS = frozenset(
    {
        "if", "else", "elseif", "for", "foreach", "while", "switch", "case", "return",
        "try", "catch", "throw", "new", "delete", "sizeof", "await", "yield", "break",
        "continue", "public", "private", "protected", "static", "final", "const", "void",
        "class", "struct", "namespace", "function", "async", "export", "default",
    }
)


@dataclass(slots=True)
class HalsteadMetrics:
    """Halstead (1977) Software Science metrics."""

    unique_operators: int
    unique_operands: int
    total_operators: int
    total_operands: int
    volume: float
    difficulty: float
    effort: float
    estimated_bugs: float  # V / 3000

    def to_dict(self) -> dict[str, Any]:
        return {
            "n1": self.unique_operators,
            "n2": self.unique_operands,
            "N1": self.total_operators,
            "N2": self.total_operands,
            "volume": self.volume,
            "difficulty": self.difficulty,
            "effort": self.effort,
            "estimated_bugs": self.estimated_bugs,
        }


def compute_halstead_metrics(code: str) -> HalsteadMetrics:
    """Compute Halstead Volume V, Difficulty D, Effort E, and Defect Prior B = V/3000."""
    ops = _HALSTEAD_OPERATOR_RE.findall(code)
    raw_operands = _HALSTEAD_OPERAND_RE.findall(code)
    operands = [t for t in raw_operands if t not in _HALSTEAD_KEYWORDS]

    n1 = len(set(ops))
    n2 = len(set(operands))
    cap_n1 = len(ops)
    cap_n2 = len(operands)
    vocab = max(2, n1 + n2)
    length = cap_n1 + cap_n2
    volume = length * math.log2(vocab) if length > 0 else 0.0
    difficulty = (n1 / 2.0) * (cap_n2 / float(max(1, n2))) if n1 > 0 else 0.0
    effort = volume * difficulty
    est_bugs = volume / 3000.0

    return HalsteadMetrics(
        unique_operators=n1,
        unique_operands=n2,
        total_operators=cap_n1,
        total_operands=cap_n2,
        volume=round(volume, 2),
        difficulty=round(difficulty, 2),
        effort=round(effort, 2),
        estimated_bugs=round(est_bugs, 4),
    )


# ---------------------------------------------------------------------------
# 3. Yamaguchi (2014) CPG-Style Structural Defect Patterns
# ---------------------------------------------------------------------------

_LOOP_HEADER_RE = re.compile(r"\b(?:while|for)\s*\([^;\n]{1,160}\)\s*\{")
_RANGE_FOR_HEADER_RE = re.compile(r"^\s*for\s*\([^;:\n]{1,120}:(?!:)[^;\n]{1,80}\)\s*\{")
_LOOP_GROWTH_OP_RE = re.compile(
    r"\b(?:inflate|unzReadCurrentFile|write|fwrite|push_back|emplace_back|append|"
    r"realloc|malloc|calloc|memcpy|memmove|ReadBuffer|ReadRawData|insert|putNextEntry)\s*\("
)
_LOOP_STRONG_IO_OR_ALLOC_RE = re.compile(
    r"\b(?:inflate|unzReadCurrentFile|write|fwrite|realloc|malloc|calloc|"
    r"memcpy|memmove|ReadBuffer|ReadRawData|putNextEntry)\s*\("
)
_HASH_DIGEST_CONTEXT_RE = re.compile(
    r"\b(?:MessageDigest|DigestInputStream|CRC32|Adler32|toHexString|HEX_DIGITS|HEX_CHARS|"
    r"encodeHex|bytesToHex|byte2hex|digest\s*\(|md5|sha1|sha256|sha512|checksum)\b",
    re.IGNORECASE,
)
_LOOP_OUTPUT_CAP_RE = re.compile(
    r"\b(?:max[A-Z]\w*|MAX_[A-Z0-9_]+|limit|totalWritten|totalOut|outputLimit|"
    r"maxBytes|maxSize|remainingCapacity|remainCapacity|remainingBytes|bytesRemaining)\b"
)

_INT_ARITH_ALLOC_RE = re.compile(
    r"(?:\b(?:malloc|calloc|realloc|alloca|memcpy|memmove|new\s+[A-Za-z_]\w*\s*\[)\s*"
    r"\(?[^;\n]{0,80}(?:\*|<<|\+)|\bresize\s*\([^;\n]{0,80}(?:\*|<<))"
)


def analyze_cpg_structural_patterns(code: str, *, method_name: str = "") -> dict[str, Any]:
    """Detect Yamaguchi-CPG-inspired loop-unbounded-growth & integer-arithmetic-alloc patterns.

    Suppresses:
    - Fixed-space streaming hash/digest & hex-encoding loops (`md5`, `fileMD5`, `MessageDigest`).
    - Pure in-memory C++ range-based `for (const auto &x : container)` STL copy/transform loops
      that lack any external stream/IO/raw-allocation growth operation.
    """
    is_hash_helper = bool(
        _HASH_DIGEST_CONTEXT_RE.search(code)
        or (method_name and re.search(r"(?:md5|sha\d*|hash|digest|checksum|tohex|encodehex)", method_name, re.I))
    )
    has_unbounded_loop_growth = False
    for m in _LOOP_HEADER_RE.finditer(code):
        # Inspect window up to 40 lines / 1800 chars after loop header
        window = code[m.start() : min(len(code), m.start() + 1800)]
        if _LOOP_OUTPUT_CAP_RE.search(window):
            continue
        if is_hash_helper and not _LOOP_STRONG_IO_OR_ALLOC_RE.search(window):
            continue
        if _RANGE_FOR_HEADER_RE.match(m.group(0)) and not _LOOP_STRONG_IO_OR_ALLOC_RE.search(window):
            continue
        if _LOOP_GROWTH_OP_RE.search(window):
            has_unbounded_loop_growth = True
            break

    has_int_arith_alloc = bool(_INT_ARITH_ALLOC_RE.search(code))
    return {
        "unbounded_loop_growth": has_unbounded_loop_growth,
        "int_arith_before_alloc_or_copy": has_int_arith_alloc,
    }


# ---------------------------------------------------------------------------
# 4. Lightweight 1-Hop Inter-Procedural Call Graph (IFDS / Taint Proximity)
# ---------------------------------------------------------------------------

_CALL_INVOCATION_RE = re.compile(r"\b([A-Za-z_]\w{2,})\s*\(")
_CALL_IGNORE = frozenset(
    {
        "if", "for", "while", "switch", "catch", "return", "sizeof", "typeof", "new",
        "static_cast", "reinterpret_cast", "const_cast", "dynamic_cast", "std",
        "get", "set", "add", "put", "run", "log", "str", "len", "size", "empty",
        "clear", "close", "open", "read", "write", "begin", "end", "find", "push_back",
        "emplace_back", "toString", "equals", "valueOf", "format", "print", "println",
        "printf", "snprintf", "HILOG_INFO", "HILOG_ERROR", "HILOG_WARN", "HILOG_DEBUG",
        "APP_LOGI", "APP_LOGE", "APP_LOGW", "APP_LOGD",
    }
)


_LIGHTWEIGHT_FN_HEADER_RE = re.compile(
    r"^[ \t]*(?:(?:public|protected|private|static|inline|virtual|async|export|function)\s+)*"
    r"(?:[\w:<>&*,$.\[\]]+[ \t]+)?"
    r"(?:[A-Za-z_]\w*::)?([A-Za-z_]\w{3,})[ \t]*\([^;{}]{0,300}\)[^{;]{0,60}\{",
    re.MULTILINE,
)


_CONSTANT_ARG_TOKEN_RE = re.compile(
    r"""^\s*(?:"""
    r"""(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')"""
    r"""|(?:-?\d+(?:\.\d+)?[uUlLfF]?)"""
    r"""|(?:0x[0-9a-fA-F]+[uUlL]?)"""
    r"""|(?:true|false|null|nullptr|NULL|this)"""
    r"""|(?:(?:[A-Za-z_]\w*\.)*[A-Z][A-Z0-9_]{2,})"""
    r""")\s*$"""
)
_GENERIC_METHOD_SKIP = frozenset(
    {
        "query", "exec", "open", "get", "set", "run", "call", "init", "create",
        "onCreate", "onReceive", "onBind", "onStart", "onResume", "handle",
        "process", "load", "save", "read", "write", "parse", "format",
    }
)


def _is_constant_arg_list(arg_str: str) -> bool:
    s = arg_str.strip()
    if not s:
        return True
    # Split top-level commas outside quotes
    parts: list[str] = []
    cur: list[str] = []
    in_q = ""
    depth = 0
    for ch in s:
        if in_q:
            cur.append(ch)
            if ch == in_q:
                in_q = ""
            continue
        if ch in ('"', "'"):
            in_q = ch
            cur.append(ch)
        elif ch in "([":
            depth += 1
            cur.append(ch)
        elif ch in ")]":
            depth = max(0, depth - 1)
            cur.append(ch)
        elif ch == "," and depth == 0:
            parts.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    if cur:
        parts.append("".join(cur).strip())
    return all(bool(_CONSTANT_ARG_TOKEN_RE.match(p)) for p in parts if p)


def detect_constant_only_callers(
    source_root: Path,
    rel_files: list[str],
    target_nodes: list[SurfaceNode],
    *,
    max_files_scan: int = 100_000,
    file_texts: dict[str, str] | None = None,
) -> dict[str, dict[str, Any]]:
    """Inter-procedural constant-argument propagation for high-severity candidate sinks.

    Checks all call sites of targeted methods across the scanned codebase; if a method
    is called at >= 1 call site and EVERY observed call site passes only compile-time
    constants (e.g. `getCookieSetting("api.mipay.com")`), returns that node's evidence
    so callers can attenuate false-positive `sql_string_concat` / constant-argument alerts.
    """
    candidates = [
        n for n in target_nodes
        if len(n.method_name) >= 5 and n.method_name not in _GENERIC_METHOD_SKIP
    ]
    if not candidates or not rel_files:
        return {}

    by_name: dict[str, list[SurfaceNode]] = {}
    for n in candidates:
        by_name.setdefault(n.method_name, []).append(n)

    pat = re.compile(
        r"\b(" + "|".join(re.escape(m) for m in sorted(by_name)) + r")\s*\(([^)\n]{0,220})\)"
    )
    def_prefix_re = re.compile(
        r"(?:public|protected|private|static|final|synchronized|void|boolean|int|long|String|Cursor|List|Map|Object)\s+$"
    )

    stats: dict[str, dict[str, Any]] = {
        m: {"const_calls": 0, "non_const_calls": 0, "samples": []}
        for m in by_name
    }
    # Fast path: parallel multi-core Rust scan
    r_scan = rust_scan_callsites(
        source_root,
        rel_files[:max_files_scan],
        const_methods=sorted(by_name),
    )
    if r_scan is not None and "const_stats" in r_scan:
        for mname, st_r in (r_scan.get("const_stats") or {}).items():
            if mname in stats:
                stats[mname]["const_calls"] = int(st_r.get("const_calls", 0))
                stats[mname]["non_const_calls"] = int(st_r.get("non_const_calls", 0))
                stats[mname]["samples"] = list(st_r.get("samples") or [])[:3]
    else:
        root = source_root.resolve()
        cached = file_texts or {}
        for rel in rel_files[:max_files_scan]:
            if rel in cached:
                text = cached[rel]
            else:
                fpath = root / rel
                try:
                    if fpath.stat().st_size > 512_000:
                        continue
                    text = fpath.read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    continue
            for m in pat.finditer(text):
                mname = m.group(1)
                # Skip method declaration headers (`public String getCookieSetting(String domain) {`)
                after_idx = m.end()
                after_chunk = text[after_idx : after_idx + 40].lstrip()
                if after_chunk.startswith("{") or after_chunk.startswith("throws "):
                    continue
                before_chunk = text[max(0, m.start() - 60) : m.start()]
                if def_prefix_re.search(before_chunk):
                    continue
                args = m.group(2)
                st = stats[mname]
                if _is_constant_arg_list(args):
                    st["const_calls"] += 1
                    if len(st["samples"]) < 3:
                        st["samples"].append(args.strip()[:80])
                else:
                    st["non_const_calls"] += 1

    out: dict[str, dict[str, Any]] = {}
    for mname, st in stats.items():
        if st["const_calls"] >= 1 and st["non_const_calls"] == 0:
            for n in by_name[mname]:
                out[n.node_id] = {
                    "call_sites": st["const_calls"],
                    "sample_args": st["samples"],
                }
    return out


def build_glue_symbol_reachability(
    source_root: Path,
    rel_files: list[str],
    nodes: list[SurfaceNode],
    entry_node_ids: set[str],
    *,
    max_hops: int = 4,
    max_read_bytes: int = 180_000,
    file_texts: dict[str, str] | None = None,
    precomputed_glue_callees: dict[str, set[str]] | None = None,
) -> dict[str, int]:
    """Lightweight 4-hop forward BFS over ALL functions (including non-risky glue wrappers).

    Bridges entry points to deep sink functions (e.g. IPC -> Parser -> Extractor -> Unzip)
    even when intermediate glue methods carry no risk signals of their own.
    """
    if not entry_node_ids or not nodes:
        return {}

    node_by_bare: dict[str, list[str]] = {}
    entry_bare_names: set[str] = set()
    for n in nodes:
        bare = n.method_name.rsplit("::", 1)[-1]
        if len(bare) >= 4 and bare not in _CALL_IGNORE and not bare.startswith("<"):
            node_by_bare.setdefault(bare, []).append(n.node_id)
            if n.node_id in entry_node_ids:
                entry_bare_names.add(bare)

    # Build lightweight bare_name -> called_bare_names adjacency across all indexed files
    if precomputed_glue_callees:
        sym_callees: dict[str, set[str]] = precomputed_glue_callees
    else:
        sym_callees = {}
        cached = file_texts or {}
        for rel in rel_files:
            if rel in cached:
                text = cached[rel]
                if len(text) > max_read_bytes:
                    continue
            else:
                fpath = source_root / rel
                try:
                    if not fpath.is_file() or fpath.stat().st_size > max_read_bytes:
                        continue
                    text = fpath.read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    continue
            matches = list(_LIGHTWEIGHT_FN_HEADER_RE.finditer(text))
            for idx, m in enumerate(matches):
                fname = m.group(1)
                if fname in _CALL_IGNORE:
                    continue
                seg_end = matches[idx + 1].start() if idx + 1 < len(matches) else min(len(text), m.end() + 4000)
                body = text[m.end() : min(seg_end, m.end() + 4000)]
                called = {c for c in _CALL_INVOCATION_RE.findall(body) if len(c) >= 4 and c not in _CALL_IGNORE and c != fname}
                if called:
                    sym_callees.setdefault(fname, set()).update(called)

    # 4-hop BFS over symbol names from exposed entry symbols
    sym_dist: dict[str, int] = {s: 0 for s in entry_bare_names}
    frontier = list(entry_bare_names)
    for hop in range(1, max_hops + 1):
        nxt: list[str] = []
        for s in frontier:
            for callee in sym_callees.get(s, ()):
                if callee not in sym_dist:
                    sym_dist[callee] = hop
                    nxt.append(callee)
        frontier = nxt
        if not frontier:
            break

    reached_nodes: dict[str, int] = {}
    for bare, nids in node_by_bare.items():
        d = sym_dist.get(bare)
        if d is not None and d > 0:
            for nid in nids:
                if nid not in entry_node_ids:
                    reached_nodes[nid] = d
    return reached_nodes


def enrich_interprocedural_callgraph(
    nodes: list[SurfaceNode],
    *,
    entry_node_ids: set[str] | None = None,
    coupled_shards_map: dict[str, set[str]] | None = None,
    glue_reachable_dist: dict[str, int] | None = None,
    symbol_table: Any | None = None,
    extra_directed_edges: list[tuple[str, str]] | None = None,
    apply_direct_score_boost: bool = True,
    return_edges: bool = False,
) -> dict[str, Any]:
    """Build a type- & topology-disambiguated bidirectional call graph over extracted nodes.

    1. When `symbol_table` is supplied, resolves typed receiver expressions (local vars,
       params, class member fields, factory returns) and expands interface/base-class
       dispatches to concrete subclasses (`sptr<IFoo>->Bar()` -> `FooImpl::Bar`).
    2. Falls back to topology disambiguation (same-file > same-shard > 2D-entropy-coupled
       shard > global unique symbol) when receiver type is unavailable.
    3. Forward 2-hop BFS from exposed entry nodes marks downstream sinks with
       `entry_reachable` & `entry_distance` (IFDS reachability approximation).
    4. Backward propagation lifts callers invoking high-risk callees.
    """
    if len(nodes) < 2:
        out = {
            "edges": 0,
            "typed_edges_resolved": 0,
            "interface_dispatches_resolved": 0,
            "propagated_callers": 0,
            "entry_reachable_nodes": 0,
        }
        if return_edges:
            out["directed_edges"] = []
        return out

    name_to_nodes: dict[str, list[SurfaceNode]] = {}
    typed_only_short_nodes: dict[str, list[SurfaceNode]] = {}
    node_by_id: dict[str, SurfaceNode] = {}
    for n in nodes:
        node_by_id[n.node_id] = n
        bare = n.method_name.rsplit("::", 1)[-1]
        if not bare or bare in _CALL_IGNORE or bare.startswith("<"):
            continue
        if len(bare) >= 4:
            name_to_nodes.setdefault(bare, []).append(n)
        else:
            typed_only_short_nodes.setdefault(bare, []).append(n)

    caller_counts: Counter[str] = Counter()
    callee_links: dict[str, list[SurfaceNode]] = {}
    directed_edges: list[tuple[str, str]] = []
    seen_edges: set[tuple[str, str]] = set()
    total_edges = 0
    typed_edges_resolved = 0
    interface_dispatches_resolved = 0
    coupled = coupled_shards_map or {}

    # Batch-extract typed calls in parallel Rust (with true Tree-sitter AST when v2.0.0 DLL is loaded)
    from .rust_bridge import get_rust_backend_info
    rust_info = get_rust_backend_info()
    rust_ast_active = bool(rust_info and rust_info.get("ast") == "tree-sitter")
    rust_typed_calls_by_node: dict[str, dict[str, list[str]]] | None = None
    if symbol_table is not None:
        rust_typed_calls_by_node = rust_extract_typed_calls(
            [
                {
                    "node_id": n.node_id,
                    "class_name": n.class_name,
                    "snippet": n.snippet,
                    "language": "kotlin" if n.context.get("is_kotlin") else n.language,
                }
                for n in nodes
            ],
            symbol_table.class_parents,
            symbol_table.class_fields,
            symbol_table.method_return_types,
            list(symbol_table.methods_by_class.keys()),
        )

    for caller in nodes:
        bare_self = caller.method_name.rsplit("::", 1)[-1]
        linked: list[SurfaceNode] = []
        caller_coupled = coupled.get(caller.shard_id, set())

        # Collect call targets with optional receiver types from RepoSymbolTable
        typed_calls_map: dict[str, set[str]] = {}
        used_rust_ast_calls = False
        if rust_typed_calls_by_node is not None and caller.node_id in rust_typed_calls_by_node:
            for mname, rtypes in (rust_typed_calls_by_node.get(caller.node_id) or {}).items():
                if mname != bare_self:
                    typed_calls_map[mname] = set(rtypes)
            if rust_ast_active and not caller.context.get("is_kotlin") and caller.language in {"java", "c", "cpp", "js", "ts", "php"}:
                used_rust_ast_calls = True
        elif symbol_table is not None:
            for mname, rtypes, _op in symbol_table.extract_typed_calls_from_code(
                caller.snippet, caller.class_name
            ):
                if mname == bare_self or mname in _CALL_IGNORE:
                    continue
                if len(mname) < 4 and not rtypes:
                    continue
                typed_calls_map.setdefault(mname, set()).update(rtypes)

        if used_rust_ast_calls:
            all_call_syms = set(typed_calls_map.keys())
        else:
            raw_calls = set(_CALL_INVOCATION_RE.findall(caller.snippet))
            raw_calls.discard(bare_self)
            all_call_syms = raw_calls | set(typed_calls_map.keys())

        for sym in all_call_syms:
            is_short_sym = len(sym) < 4
            pool = typed_only_short_nodes.get(sym, ()) if is_short_sym else name_to_nodes.get(sym, ())
            cands = [t for t in pool if t.node_id != caller.node_id]
            if not cands:
                continue

            chosen: list[SurfaceNode] = []
            resolved_by_type = False
            resolved_via_iface = False
            rtypes = typed_calls_map.get(sym)
            if rtypes:
                type_matched = [t for t in cands if t.class_name and t.class_name in rtypes]
                if type_matched:
                    # Prefer non-proxy concrete implementations when available
                    non_proxy = [
                        t for t in type_matched
                        if not t.context.get("is_client_proxy") and not t.class_name.endswith("Proxy")
                    ]
                    chosen = (non_proxy or type_matched)[:3]
                    resolved_by_type = True
                    if symbol_table is not None:
                        for t in chosen:
                            if any(
                                anc != t.class_name and anc in rtypes
                                for anc in symbol_table.get_ancestors(t.class_name)
                            ):
                                resolved_via_iface = True
                                break

            if not chosen and is_short_sym:
                continue
            if not chosen:
                # Topology-aware disambiguation: same file > same shard > coupled shard > unique global
                same_file = [t for t in cands if t.file_path == caller.file_path]
                if same_file:
                    chosen = same_file[:2]
                else:
                    same_shard = [t for t in cands if t.shard_id == caller.shard_id]
                    if same_shard:
                        chosen = same_shard[:2]
                    else:
                        in_coupled = [t for t in cands if t.shard_id in caller_coupled]
                        if in_coupled:
                            chosen = in_coupled[:2]
                        elif len(cands) <= 2:
                            chosen = cands
                        else:
                            continue  # Ambiguous common name across unrelated shards -> skip false edge

            for tgt in chosen:
                ek = (caller.node_id, tgt.node_id)
                if ek in seen_edges:
                    continue
                seen_edges.add(ek)
                linked.append(tgt)
                caller_counts[tgt.node_id] += 1
                directed_edges.append(ek)
                total_edges += 1
                if resolved_by_type:
                    typed_edges_resolved += 1
                if resolved_via_iface:
                    interface_dispatches_resolved += 1

        if linked:
            callee_links[caller.node_id] = linked

    # Auto-connect exported Android/component lifecycle entries to same-file & inner-class handler methods
    # (e.g., exported MiotStoreMainActivity -> inner WebViewClient / handleIntent / loadUrl handlers)
    by_file_nodes: dict[str, list[SurfaceNode]] = {}
    for n in nodes:
        by_file_nodes.setdefault(n.file_path, []).append(n)
    for caller in nodes:
        if not caller.context.get("exported"):
            continue
        siblings = by_file_nodes.get(caller.file_path, [])
        if caller.class_name:
            inner_prefix = caller.class_name + "$"
            siblings = list(siblings) + [
                cand for cand in nodes
                if cand.file_path != caller.file_path and cand.class_name.startswith(inner_prefix)
            ]
        for sib in siblings:
            if sib.node_id == caller.node_id:
                continue
            ek = (caller.node_id, sib.node_id)
            if ek in seen_edges:
                continue
            seen_edges.add(ek)
            callee_links.setdefault(caller.node_id, []).append(sib)
            caller_counts[sib.node_id] += 1
            directed_edges.append(ek)
            total_edges += 1

    # Merge optional cross-method member-field taint edges (`onCreate` writes `this.mUrl` -> `initWebView` reads `mUrl`)
    for u_id, v_id in extra_directed_edges or ():
        if u_id == v_id or u_id not in node_by_id or v_id not in node_by_id:
            continue
        ek = (u_id, v_id)
        if ek in seen_edges:
            continue
        seen_edges.add(ek)
        callee_links.setdefault(u_id, []).append(node_by_id[v_id])
        caller_counts[v_id] += 1
        directed_edges.append(ek)
        total_edges += 1

    # Forward 2-hop BFS from exposed entry nodes (Entry -> Callee -> Callee)
    entry_ids = set(entry_node_ids or ())
    entry_dist: dict[str, int] = {eid: 0 for eid in entry_ids if eid in node_by_id}
    frontier = list(entry_dist.keys())
    for hop in (1, 2):
        next_frontier: list[str] = []
        for cid in frontier:
            for tgt in callee_links.get(cid, ()):
                if tgt.node_id not in entry_dist:
                    entry_dist[tgt.node_id] = hop
                    next_frontier.append(tgt.node_id)
        frontier = next_frontier

    # Merge 4-hop glue-bridged reachability for nodes not reached in 2-hop candidate-only graph
    if glue_reachable_dist:
        for nid, gdist in glue_reachable_dist.items():
            if nid in node_by_id and (nid not in entry_dist or gdist < entry_dist[nid]):
                entry_dist[nid] = gdist

    multi_file = len({n.file_path for n in nodes}) > 1
    propagated = 0
    reachable_downstream = 0

    for n in nodes:
        fan_in = caller_counts.get(n.node_id, 0)
        callees = callee_links.get(n.node_id, [])
        risky_callees = sorted(callees, key=lambda c: -c.priority_score)[:4]
        dist = entry_dist.get(n.node_id)
        is_entry_point = dist == 0
        is_entry_reachable = dist is not None
        if dist is not None and dist > 0:
            reachable_downstream += 1

        # Compute calibrated Log-Likelihood Ratio (LLR) contribution for Bayesian update
        llr = 0.0
        if dist == 1:
            llr += 0.42
        elif dist == 2:
            llr += 0.28
        elif dist == 3:
            llr += 0.18
        elif dist is not None and dist >= 4:
            llr += 0.12
        has_repo_entries = bool(entry_ids)
        if risky_callees and (is_entry_reachable or not has_repo_entries):
            max_callee = risky_callees[0].priority_score
            # Only entry-reachable callers (or pure library repos without entry points)
            # inherit risky-callee LLR; unreachable nodes in entry-bearing repos never get +LLR.
            callee_cap = 0.45 if is_entry_reachable else 0.15
            callee_llr = min(callee_cap, max(0.0, (max_callee / 100.0) * callee_cap))
            llr += callee_llr
            propagated += 1
        elif multi_file and fan_in == 0 and dist is None:
            # Mild dead-code / unreferenced helper attenuation
            llr -= 0.18

        cg_info: dict[str, Any] = {
            "fan_in": fan_in,
            "fan_out": len(callees),
            "is_entry_point": is_entry_point,
            "entry_reachable": is_entry_reachable,
            "has_repo_entries": has_repo_entries,
            "entry_distance": dist,
            "call_graph_llr": round(llr, 4),
            "risky_callees": [
                {"symbol": c.symbol, "file_path": c.file_path, "score": c.priority_score}
                for c in risky_callees
            ],
        }
        n.context["call_graph"] = cg_info

        if apply_direct_score_boost and risky_callees:
            max_callee_score = risky_callees[0].priority_score
            boost = round(min(10.0, max_callee_score * 0.12), 2)
            if boost > 0.0:
                n.priority_score = round(n.priority_score + boost, 2)
                n.context["call_graph"]["propagated_boost"] = boost

    res: dict[str, Any] = {
        "edges": total_edges,
        "typed_edges_resolved": typed_edges_resolved,
        "interface_dispatches_resolved": interface_dispatches_resolved,
        "propagated_callers": propagated,
        "entry_reachable_nodes": reachable_downstream,
    }
    if return_edges:
        res["directed_edges"] = directed_edges
    return res


# ---------------------------------------------------------------------------
# 5. Nagappan & Ball (2005) / Shin et al. (2011) Git Churn & Bugfix Prior
# ---------------------------------------------------------------------------

_FIX_SUBJECT_RE = re.compile(
    r"\b(?:fix|bug|cve|crash|overflow|oob|uaf|null|nullptr|leak|race|deadlock|dos|security|vuln|sanitiz|check)\b",
    re.IGNORECASE,
)


def compute_git_churn_prior(
    source_root: Path,
    *,
    max_commits: int = 800,
    timeout_sec: float = 2.5,
) -> dict[str, dict[str, Any]]:
    """Compute per-file Nagappan-Ball relative churn & bugfix-commit density (optional, bounded time).

    Silently returns `{}` if `source_root` is not inside a Git repository or if git times out.
    """
    git_dir = source_root if source_root.is_dir() else source_root.parent
    try:
        top = subprocess.run(
            ["git", "-C", str(git_dir), "rev-parse", "--show-toplevel"],
            capture_output=True,
            text=True,
            timeout=1.5,
            check=False,
        )
        if top.returncode != 0:
            return {}
        repo_top = Path(top.stdout.strip()).resolve()
        proc = subprocess.run(
            [
                "git",
                "-C",
                str(repo_top),
                "log",
                f"-n{max_commits}",
                "--no-renames",
                "--format=@@@%s",
                "--name-only",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="ignore",
            timeout=timeout_sec,
            check=False,
        )
        if proc.returncode != 0 or not proc.stdout:
            return {}
    except (OSError, subprocess.SubprocessError):
        return {}

    resolved_src = (source_root if source_root.is_dir() else source_root.parent).resolve()
    try:
        prefix = resolved_src.relative_to(repo_top).as_posix()
        if prefix == ".":
            prefix = ""
    except ValueError:
        prefix = ""

    touch_counts: Counter[str] = Counter()
    fix_counts: Counter[str] = Counter()
    cur_is_fix = False
    total_commits = 0

    for line in proc.stdout.splitlines():
        if line.startswith("@@@"):
            total_commits += 1
            cur_is_fix = bool(_FIX_SUBJECT_RE.search(line[3:]))
            continue
        fp = line.strip().replace("\\", "/")
        if not fp:
            continue
        if prefix:
            if not fp.startswith(prefix + "/"):
                continue
            rel = fp[len(prefix) + 1 :]
        else:
            rel = fp
        touch_counts[rel] += 1
        if cur_is_fix:
            fix_counts[rel] += 1

    # Shallow clones (--depth 1) or single-commit repos carry zero churn discrimination
    if total_commits <= 1 or not touch_counts:
        return {}

    max_touches = max(touch_counts.values())
    out: dict[str, dict[str, Any]] = {}
    for rel, touches in touch_counts.items():
        fixes = fix_counts.get(rel, 0)
        rel_churn = touches / float(max(1, max_touches))
        fix_density = fixes / float(touches)
        # Smooth log-scaled churn bonus in [0, 8.0]
        bonus = round(min(8.0, 2.5 * math.log1p(touches) * (0.5 + 0.5 * fix_density)), 2)
        out[rel] = {
            "commits": touches,
            "fix_commits": fixes,
            "relative_churn": round(rel_churn, 4),
            "fix_density": round(fix_density, 3),
            "churn_bonus": bonus,
        }
    return out
