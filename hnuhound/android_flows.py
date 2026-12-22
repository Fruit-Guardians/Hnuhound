"""Cross-Method Android Indirect JS Bridge & SharedPreferences State-Flow Analyzer (v2.1.0).

Addresses two high-value inter-procedural blind spots in large Android/Java codebases:
1. **Indirect `addJavascriptInterface` Wrapper Tracking**:
   Discovers 1-hop and 2-hop wrapper methods (e.g. `WebManager.registerBridge(wv, bridge, name)`
   forwarding `bridge` into `wv.addJavascriptInterface(bridge, name)`), traces all callers back
   to the concrete registered bridge class (e.g. `MiFiJsBridge`), promotes real bridges with
   `webview_js_bridge` + call-graph edges, and flags empty/no-op bridge classes (e.g.
   `IntroduceFragment` empty stubs) for disproof attenuation.
2. **Cross-Component SharedPreferences / MMKV Key-Value State Flow**:
   Links literal preference keys written in one class/lifecycle (`putString`/`putBoolean`/`encode`)
   and read in another class/lifecycle (`getString`/`getBoolean`/`decode`), bridging cross-component
   state chains (such as `closeset` -> `discovery` or init flag -> consumer) into the call graph
   and `chains.json`.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from .models import SurfaceNode
from .symbol_table import RepoSymbolTable, _parse_params, _split_args, _strip_comments_preserve_lines

# ---------------------------------------------------------------------------
# Empty / No-op Java Method Body Detector
# ---------------------------------------------------------------------------

_JAVA_LOG_STMT_RE = re.compile(
    r"\b(?:Log|Slog|XLog|Timber|HiLog|MiLog|MifiLog|Logger|AppLog|LogUtils?)\s*\.\s*[a-zA-Z_]\w*\s*\([^;]*?\)\s*;"
    r"|\bSystem\.(?:out|err)\.print(?:ln)?\s*\([^;]*?\)\s*;",
    re.DOTALL,
)
_JAVA_TRIVIAL_RETURN_RE = re.compile(
    r"\breturn(?:\s+(?:null|true|false|0|0L|0\.0f?|\"[^\"]*\"|''))?\s*;"
)


def is_empty_or_noop_java_method(body: str) -> bool:
    """Return True iff a Java method snippet has an empty or log/constant-return-only body."""
    open_idx = body.find("{")
    close_idx = body.rfind("}")
    if open_idx == -1 or close_idx <= open_idx:
        return False
    inner = body[open_idx + 1 : close_idx]
    inner = _strip_comments_preserve_lines(inner)
    inner = _JAVA_LOG_STMT_RE.sub("", inner)
    inner = _JAVA_TRIVIAL_RETURN_RE.sub("", inner)
    inner = re.sub(r"[\s;{}]+", "", inner)
    return len(inner) == 0


# ---------------------------------------------------------------------------
# 1. Cross-Method `addJavascriptInterface` Wrapper & Bridge Implementation Analysis
# ---------------------------------------------------------------------------

_ADD_JS_IFACE_CALL_RE = re.compile(
    r"\baddJavascriptInterface\s*\(([^;{}]{1,220})\)"
)
_JS_IFACE_ANN_METHOD_RE = re.compile(
    r"@(?:[\w.]+\.)?JavascriptInterface\b[\s\S]{0,200}?\b([A-Za-z_$][\w$]*)\s*\([^;{}]{0,300}\)[^{;]{0,60}\{",
)
_JAVA_CLASS_DEF_RE = re.compile(
    r"\b(?:class|interface|enum)\s+([A-Za-z_$][\w$]*)\b[^{;]{0,200}\{"
)
_JAVA_METHOD_HDR_RE = re.compile(
    r"^[ \t]*(?:(?:public|protected|private|static|final|synchronized|default)\s+)*"
    r"(?:<[^<>;{}\r\n]{1,80}>\s+)?"
    r"(?:[\w$.]+(?:\s*<[^<>;{}\r\n]{1,80}>)?(?:\s*\[\s*\])*\s+)?"
    r"([A-Za-z_$][\w$]*)\s*\(([^;{}]{0,400})\)[^{;]{0,80}\{",
    re.MULTILINE,
)
_NEW_OBJ_EXPR_RE = re.compile(r"\bnew\s+(?:[\w.]+\.)?([A-Za-z_$][\w$]*)\s*(?:<[^>]{0,60}>)?\s*\(")
_IDENT_EXPR_RE = re.compile(r"^(?:this\s*\.\s*)?([A-Za-z_$][\w$]*)$")
_DUMMY_BRIDGE_NAMES: frozenset[str] = frozenset({"Object", "java.lang.Object", "null"})


def _find_brace_end(text: str, open_idx: int, max_scan: int = 24_000) -> int:
    limit = min(len(text), open_idx + max_scan)
    depth = 0
    in_q = ""
    esc = False
    for i in range(open_idx, limit):
        ch = text[i]
        if in_q:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == in_q:
                in_q = ""
            continue
        if ch in ('"', "'"):
            in_q = ch
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return i
    return -1


def _resolve_bridge_class_from_expr(
    expr: str,
    caller_class: str,
    context_text: str,
    symbol_table: RepoSymbolTable,
) -> str:
    """Resolve the concrete Java class name of an argument passed as JS bridge object."""
    s = expr.strip()
    if not s or s == "null":
        return ""
    if s == "this":
        return caller_class.split("$", 1)[0] if caller_class else ""
    nm = _NEW_OBJ_EXPR_RE.search(s)
    if nm:
        cname = nm.group(1)
        return "" if cname in _DUMMY_BRIDGE_NAMES else cname
    im = _IDENT_EXPR_RE.match(s)
    if im:
        var = im.group(1)
        # 1. Local variable declaration or assignment in caller context
        m_decl = re.search(
            rf"\b([A-Z][A-Za-z0-9_$]*)(?:<[^>;\n]{{1,40}}>)?\s+{re.escape(var)}\b",
            context_text,
        )
        if m_decl and m_decl.group(1) not in _DUMMY_BRIDGE_NAMES:
            return m_decl.group(1)
        m_new = re.search(
            rf"\b{re.escape(var)}\s*=\s*new\s+(?:[\w.]+\.)?([A-Z][A-Za-z0-9_$]*)\s*\(",
            context_text,
        )
        if m_new and m_new.group(1) not in _DUMMY_BRIDGE_NAMES:
            return m_new.group(1)
        # 2. Class member field in symbol_table
        if caller_class:
            ft = symbol_table.lookup_field_type(caller_class, var)
            if not ft and "$" in caller_class:
                ft = symbol_table.lookup_field_type(caller_class.split("$", 1)[0], var)
            if ft and ft not in _DUMMY_BRIDGE_NAMES:
                return ft
    return ""


def _read_java_file_cached(
    root: Path,
    rel: str,
    file_texts: dict[str, str],
    max_bytes: int = 512_000,
) -> str | None:
    cached = file_texts.get(rel)
    if cached is not None:
        return cached
    fp = root / rel
    try:
        if not fp.is_file() or fp.stat().st_size > max_bytes:
            return None
        return fp.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return None


def analyze_indirect_js_bridges(
    source_root: Path,
    rel_files: list[str],
    nodes: list[SurfaceNode],
    symbol_table: RepoSymbolTable,
    *,
    max_files_scan: int = 100_000,
) -> tuple[list[tuple[str, str]], dict[str, float], dict[str, Any]]:
    """Trace indirect `addJavascriptInterface` wrappers (1-2 hops) & classify bridge classes.

    Returns:
    - `extra_edges`: `[(caller_node_id, bridge_node_id), ...]`
    - `llr_adjustments`: `{node_id: delta_llr}` (positive for real indirect bridges; empty bridges handled in disproof)
    - `meta`: summary statistics dict
    """
    java_rels = [r for r in rel_files[:max_files_scan] if r.endswith((".java", ".kt"))]
    if not java_rels:
        return [], {}, {"wrappers_found": 0, "indirect_registrations": 0, "empty_bridge_nodes": 0}

    root = source_root.resolve() if source_root.is_dir() else source_root.parent.resolve()
    ftexts = symbol_table.file_texts

    # Pass 1: Index all `@JavascriptInterface` methods (real vs empty) per class,
    # and discover direct `addJavascriptInterface` calls + 1-hop wrapper methods.
    # bridge_impls[class_name] = {"non_empty": [...], "empty": [...], "file": rel}
    bridge_impls: dict[str, dict[str, Any]] = {}
    # wrappers[method_name] = list of (owner_class, bridge_param_idx, wrapper_symbol)
    wrappers: dict[str, list[tuple[str, int, str]]] = {}
    # direct_regs: list of (rel, enclosing_class, method_name, bridge_class, call_line)
    direct_regs: list[tuple[str, str, str, str, int]] = []
    # Also record class declarations to know if a bridge class exists in repo even with 0 @JavascriptInterface methods
    known_repo_classes: set[str] = set(symbol_table.methods_by_class.keys())

    for rel in java_rels:
        text = _read_java_file_cached(root, rel, ftexts)
        if not text:
            continue
        has_add_js = "addJavascriptInterface" in text
        has_ann_js = "JavascriptInterface" in text
        if not has_add_js and not has_ann_js:
            continue

        clean = _strip_comments_preserve_lines(text)
        # Collect class spans in this file
        cls_spans: list[tuple[int, int, str]] = []
        for cm in _JAVA_CLASS_DEF_RE.finditer(clean):
            ob = cm.end() - 1
            cb = _find_brace_end(clean, ob)
            if cb != -1:
                cname = cm.group(1)
                known_repo_classes.add(cname)
                cls_spans.append((ob, cb, cname))
        file_cls = cls_spans[0][2] if cls_spans else Path(rel).stem

        def _enclosing_cls(pos: int) -> str:
            inner = file_cls
            best_len = 10**9
            for ob, cb, cn in cls_spans:
                if ob < pos < cb and (cb - ob) < best_len:
                    best_len = cb - ob
                    inner = cn
            return inner

        # 1a. Collect @JavascriptInterface method implementations (non-empty vs empty)
        if has_ann_js:
            for jm in _JS_IFACE_ANN_METHOD_RE.finditer(text):
                mname = jm.group(1)
                ob = jm.end() - 1
                cb = _find_brace_end(text, ob, max_scan=12_000)
                if cb == -1:
                    continue
                mbody = text[jm.start() : cb + 1]
                cname = _enclosing_cls(jm.start())
                rec = bridge_impls.setdefault(cname, {"non_empty": [], "empty": [], "file": rel})
                if is_empty_or_noop_java_method(mbody):
                    if mname not in rec["empty"]:
                        rec["empty"].append(mname)
                else:
                    if mname not in rec["non_empty"]:
                        rec["non_empty"].append(mname)

        # 1b. Inspect every method containing `addJavascriptInterface(...)`
        if has_add_js:
            for mm in _JAVA_METHOD_HDR_RE.finditer(clean):
                mname = mm.group(1)
                if mname in {"if", "for", "while", "switch", "catch", "synchronized"}:
                    continue
                ob = mm.end() - 1
                cb = _find_brace_end(clean, ob, max_scan=16_000)
                if cb == -1:
                    continue
                mbody = clean[mm.start() : cb + 1]
                if "addJavascriptInterface" not in mbody:
                    continue
                owner_cls = _enclosing_cls(mm.start())
                params = _parse_params(mm.group(2) or "")
                param_names = [pn for _, pn in params]

                for am in _ADD_JS_IFACE_CALL_RE.finditer(mbody):
                    args = _split_args(am.group(1))
                    if not args:
                        continue
                    bridge_arg = args[0].strip()
                    if bridge_arg in {"null", "new Object()", "new java.lang.Object()"}:
                        continue
                    # Is bridge_arg one of the wrapper method's parameters?
                    matched_pidx = -1
                    for pidx, pn in enumerate(param_names):
                        if bridge_arg == pn:
                            matched_pidx = pidx
                            break
                    if matched_pidx >= 0 and len(mname) >= 3:
                        wsym = f"{owner_cls}.{mname}" if owner_cls else mname
                        lst = wrappers.setdefault(mname, [])
                        if not any(w[2] == wsym and w[1] == matched_pidx for w in lst):
                            lst.append((owner_cls, matched_pidx, wsym))
                    else:
                        bcls = _resolve_bridge_class_from_expr(bridge_arg, owner_cls, mbody, symbol_table)
                        if bcls:
                            call_line = clean.count("\n", 0, mm.start() + am.start()) + 1
                            direct_regs.append((rel, owner_cls, mname, bcls, call_line))

    # Pass 2: 2-hop wrapper expansion (WrapperB calls WrapperA forwarding its own param)
    if wrappers:
        hop1_names = list(wrappers.keys())
        hop1_re = re.compile(r"\b(" + "|".join(re.escape(w) for w in hop1_names) + r")\s*\(([^;{}]{1,220})\)")
        for rel in java_rels:
            text = _read_java_file_cached(root, rel, ftexts)
            if not text or not hop1_re.search(text):
                continue
            clean = _strip_comments_preserve_lines(text)
            cls_spans = []
            for cm in _JAVA_CLASS_DEF_RE.finditer(clean):
                ob = cm.end() - 1
                cb = _find_brace_end(clean, ob)
                if cb != -1:
                    cls_spans.append((ob, cb, cm.group(1)))
            file_cls = cls_spans[0][2] if cls_spans else Path(rel).stem

            def _enc2(pos: int) -> str:
                inner = file_cls
                best = 10**9
                for ob, cb, cn in cls_spans:
                    if ob < pos < cb and (cb - ob) < best:
                        best = cb - ob
                        inner = cn
                return inner

            for mm in _JAVA_METHOD_HDR_RE.finditer(clean):
                mname = mm.group(1)
                if mname in wrappers or mname in {"if", "for", "while", "switch", "catch"}:
                    continue
                ob = mm.end() - 1
                cb = _find_brace_end(clean, ob, max_scan=16_000)
                if cb == -1:
                    continue
                mbody = clean[mm.start() : cb + 1]
                if not hop1_re.search(mbody):
                    continue
                params = _parse_params(mm.group(2) or "")
                pnames = [pn for _, pn in params]
                owner_cls = _enc2(mm.start())
                for hm in hop1_re.finditer(mbody):
                    wname = hm.group(1)
                    hargs = _split_args(hm.group(2))
                    for _wcls, b_idx, _wsym in wrappers.get(wname, ()):
                        if 0 <= b_idx < len(hargs):
                            arg_tok = hargs[b_idx].strip()
                            for pidx, pn in enumerate(pnames):
                                if arg_tok == pn and len(mname) >= 3:
                                    wsym = f"{owner_cls}.{mname}" if owner_cls else mname
                                    lst = wrappers.setdefault(mname, [])
                                    if not any(w[2] == wsym and w[1] == pidx for w in lst):
                                        lst.append((owner_cls, pidx, wsym))

    # Helper: check bridge class implementation status across class + ancestors
    def _inspect_bridge_class(bcls: str) -> tuple[list[str], list[str], bool]:
        """Return `(non_empty_methods, empty_methods, provably_empty_bridge)`."""
        non_empty: list[str] = []
        empty: list[str] = []
        ancs = symbol_table.get_ancestors(bcls) | {bcls}
        # Also match inner class suffix (`Outer$Bridge` vs `Bridge`)
        for cname, info in bridge_impls.items():
            short = cname.rsplit("$", 1)[-1]
            if cname in ancs or short == bcls:
                for m in info["non_empty"]:
                    if m not in non_empty:
                        non_empty.append(m)
                for m in info["empty"]:
                    if m not in empty:
                        empty.append(m)
        # Provably empty iff:
        # (a) class defines >=1 @JavascriptInterface method and ALL of them are empty/noop, OR
        # (b) class is defined in repo (`known_repo_classes`) with ZERO methods at all.
        has_any_repo_method = bool(
            symbol_table.methods_by_class.get(bcls)
            or any(symbol_table.methods_by_class.get(a) for a in ancs)
        )
        provably_empty = bool(
            not non_empty
            and (bool(empty) or (bcls in known_repo_classes and not has_any_repo_method))
        )
        return non_empty, empty, provably_empty

    # Index SurfaceNodes for fast lookup by (file, method) and by class_name
    nodes_by_cls: dict[str, list[SurfaceNode]] = {}
    nodes_by_file_method: dict[tuple[str, str], list[SurfaceNode]] = {}
    nodes_by_sym: dict[str, list[SurfaceNode]] = {}
    for n in nodes:
        if n.language != "java":
            continue
        nodes_by_file_method.setdefault((n.file_path, n.method_name), []).append(n)
        nodes_by_sym.setdefault(n.symbol, []).append(n)
        if n.class_name:
            nodes_by_cls.setdefault(n.class_name, []).append(n)
            short_c = n.class_name.rsplit("$", 1)[-1]
            if short_c != n.class_name:
                nodes_by_cls.setdefault(short_c, []).append(n)

    extra_edges: list[tuple[str, str]] = []
    seen_edges: set[tuple[str, str]] = set()
    llr_adj: dict[str, float] = {}
    indirect_regs_count = 0
    empty_bridge_nodes_count = 0

    def _add_edge(u_id: str, v_id: str) -> None:
        if u_id != v_id and (u_id, v_id) not in seen_edges:
            seen_edges.add((u_id, v_id))
            extra_edges.append((u_id, v_id))

    # Pass 3: Flag direct registrations whose target bridge class is provably empty (0 non-empty @JavascriptInterface)
    for rel, owner_cls, mname, bcls, _line in direct_regs:
        non_empty, empty, known = _inspect_bridge_class(bcls)
        if known and not non_empty:
            for cnode in nodes_by_file_method.get((rel, mname), ()):
                cnode.context["empty_js_bridge_impl"] = {
                    "bridge_class": bcls,
                    "empty_methods": empty[:6],
                }
                empty_bridge_nodes_count += 1
        elif non_empty:
            # Connect direct registrar node -> bridge class SurfaceNodes
            for cnode in nodes_by_file_method.get((rel, mname), ()):
                for bnode in nodes_by_cls.get(bcls, ()):
                    _add_edge(cnode.node_id, bnode.node_id)

    # Pass 4: Resolve all call sites to discovered `addJavascriptInterface` wrappers!
    if wrappers:
        rev_callsites = symbol_table.build_reverse_typed_callsite_index()
        for wname, wspecs in wrappers.items():
            sites = rev_callsites.get(wname, ())
            for site in sites:
                # Skip wrapper calling another wrapper internally (keep leaf callers)
                if site.caller_symbol.rsplit("::", 1)[-1] in wrappers:
                    continue
                # Check owner class compatibility if receiver type was resolved
                matched_spec = None
                for wcls, b_idx, wsym in wspecs:
                    if 0 <= b_idx < len(site.args):
                        if not site.resolved_types or not wcls or wcls in site.resolved_types:
                            matched_spec = (wcls, b_idx, wsym)
                            break
                if matched_spec is None:
                    continue
                _wcls, b_idx, wsym = matched_spec
                bridge_arg = site.args[b_idx]
                bcls = _resolve_bridge_class_from_expr(
                    bridge_arg, site.caller_class, site.prefix, symbol_table
                )
                if not bcls:
                    continue

                non_empty, empty, known = _inspect_bridge_class(bcls)
                caller_mname = site.caller_symbol.rsplit("::", 1)[-1]
                caller_nodes = list(nodes_by_file_method.get((site.file_path, caller_mname), ()))
                bridge_nodes = list(nodes_by_cls.get(bcls, ()))

                if known and not non_empty:
                    # Indirect registration of an empty/no-op bridge class
                    for cn in caller_nodes:
                        cn.context["empty_js_bridge_impl"] = {
                            "bridge_class": bcls,
                            "wrapper": wsym,
                            "empty_methods": empty[:6],
                        }
                        empty_bridge_nodes_count += 1
                    continue

                indirect_regs_count += 1
                reg_meta = {
                    "wrapper": wsym,
                    "bridge_class": bcls,
                    "registered_by": site.caller_symbol,
                    "call_location": f"{site.file_path}:{site.line}",
                    "non_empty_methods": non_empty[:6],
                }

                # Promote caller nodes with `webview_js_bridge` signal & context
                for cn in caller_nodes:
                    if "webview_js_bridge" not in cn.signals:
                        cn.signals.append("webview_js_bridge")
                    cn.context.setdefault("indirect_js_bridge", []).append(reg_meta)
                    llr_adj[cn.node_id] = max(llr_adj.get(cn.node_id, 0.0), 1.15)
                    for bn in bridge_nodes:
                        _add_edge(cn.node_id, bn.node_id)

                # Promote bridge class nodes themselves (e.g. MiFiJsBridge methods!)
                for bn in bridge_nodes:
                    if bn.context.get("empty_js_bridge_method"):
                        continue
                    if "webview_js_bridge" not in bn.signals:
                        bn.signals.append("webview_js_bridge")
                    bn.context.setdefault("indirect_js_bridge", []).append(reg_meta)
                    llr_adj[bn.node_id] = max(llr_adj.get(bn.node_id, 0.0), 1.05)

    meta = {
        "wrappers_found": sum(len(v) for v in wrappers.values()),
        "wrapper_names": sorted(wrappers.keys())[:12],
        "indirect_registrations": indirect_regs_count,
        "empty_bridge_nodes": empty_bridge_nodes_count,
        "bridge_edges_added": len(extra_edges),
    }
    return extra_edges, llr_adj, meta


# ---------------------------------------------------------------------------
# 2. Cross-Component SharedPreferences / MMKV State-Flow Tracker
# ---------------------------------------------------------------------------

_PREFS_FILE_HINT_RE = re.compile(
    r"\b(?:SharedPreferences|getSharedPreferences|PreferenceManager|MMKV|SpUtil|PrefsUtil|SPUtils|"
    r"putString|putBoolean|putInt|putLong|putFloat|getString|getBoolean|getInt|getLong|decodeString|decodeBool)\b"
)
_PREFS_CONST_STR_RE = re.compile(
    r"""\b(?:static\s+)?(?:final\s+)?String\s+([A-Za-z_]\w*)\s*=\s*"([A-Za-z0-9_.:/-]{4,80})"\s*;"""
)
_PREFS_WRITE_RE = re.compile(
    r"""\b(?:putString|putBoolean|putInt|putLong|putFloat|putStringSet|encode|put)\s*\(\s*"""
    r"""(?:"([A-Za-z0-9_.:/-]{4,80})"|([A-Z][A-Z0-9_]{3,60}))\s*,\s*([^)\n;]{1,120})\)"""
)
_PREFS_READ_RE = re.compile(
    r"""\b(?:getString|getBoolean|getInt|getLong|getFloat|getStringSet|decodeString|decodeBool|decodeInt)\s*\(\s*"""
    r"""(?:"([A-Za-z0-9_.:/-]{4,80})"|([A-Z][A-Z0-9_]{3,60}))\s*(?:,|\))"""
)
_PREFS_NOISE_KEYS: frozenset[str] = frozenset(
    {
        "version", "app_version", "version_code", "version_name", "first_launch",
        "is_first", "last_time", "timestamp", "update_time", "device_id", "android_id",
        "channel", "language", "locale", "theme", "night_mode", "dark_mode",
    }
)
_PREFS_DYNAMIC_RHS_RE = re.compile(
    r"""^\s*(?:true|false|-?\d+(?:\.\d+)?[lLfF]?|"[^"]*"|null)\s*$"""
)
_PREFS_UNTRUSTED_WRITER_RE = re.compile(
    r"\b(?:getIntent|getData|getStringExtra|getQueryParameter|getBooleanExtra|getIntExtra|"
    r"parseUri|onReceive|onCreate|onNewIntent|JavascriptInterface|req\.|request)\b"
)
_PREFS_SENSITIVE_READER_SIGNALS: frozenset[str] = frozenset(
    {
        "webview_config",
        "webview_js_bridge",
        "path_file_zip",
        "sql_provider",
        "ssrf_network",
        "deserialization_reflect",
        "xxe_xml_parser",
        "intent_redirection",
        "tls_crypto_config",
        "storage_logging",
    }
)


def analyze_shared_preferences_flows(
    source_root: Path,
    rel_files: list[str],
    nodes: list[SurfaceNode],
    entry_node_ids: set[str],
    symbol_table: RepoSymbolTable,
    *,
    max_files_scan: int = 100_000,
) -> tuple[list[tuple[str, str]], dict[str, float], dict[str, Any]]:
    """Link cross-class SharedPreferences / MMKV literal-key writes to reads across lifecycles.

    Returns `(extra_edges, llr_adjustments, meta)`.
    """
    java_rels = [r for r in rel_files[:max_files_scan] if r.endswith((".java", ".kt"))]
    if not java_rels or not nodes:
        return [], {}, {"shared_keys_linked": 0, "flows_linked": 0}

    root = source_root.resolve() if source_root.is_dir() else source_root.parent.resolve()
    ftexts = symbol_table.file_texts

    # Index nodes by file_path for line-range attribution
    nodes_by_file: dict[str, list[SurfaceNode]] = {}
    for n in nodes:
        if n.language == "java":
            nodes_by_file.setdefault(n.file_path, []).append(n)

    # writers_by_key[key] = list of (class_name, symbol, file_path, line, node_or_None, rhs_dynamic, writer_exported)
    writers_by_key: dict[str, list[dict[str, Any]]] = {}
    readers_by_key: dict[str, list[dict[str, Any]]] = {}

    # Global map of static final String CONST = "key" across touched files
    const_str_map: dict[str, str] = {}
    candidate_files: list[tuple[str, str]] = []
    for rel in java_rels:
        text = _read_java_file_cached(root, rel, ftexts)
        if not text or not _PREFS_FILE_HINT_RE.search(text):
            continue
        candidate_files.append((rel, text))
        for cm in _PREFS_CONST_STR_RE.finditer(text):
            const_str_map[cm.group(1)] = cm.group(2)

    for rel, text in candidate_files:
        clean = _strip_comments_preserve_lines(text)
        file_nodes = nodes_by_file.get(rel, [])
        file_cls = file_nodes[0].class_name.split("$", 1)[0] if file_nodes else Path(rel).stem
        file_has_prefs_api = bool(
            re.search(r"\b(?:SharedPreferences|getSharedPreferences|PreferenceManager|MMKV|SpUtil|PrefsUtil|SPUtils)\b", clean)
        )
        if not file_has_prefs_api:
            continue

        def _find_enclosing_node(line_no: int) -> SurfaceNode | None:
            for fn in file_nodes:
                if fn.start_line <= line_no <= fn.end_line:
                    return fn
            return None

        for wm in _PREFS_WRITE_RE.finditer(clean):
            key = wm.group(1) or const_str_map.get(wm.group(2) or "", "")
            if not key or len(key) < 4 or key.lower() in _PREFS_NOISE_KEYS:
                continue
            rhs = (wm.group(3) or "").strip()
            line_no = clean.count("\n", 0, wm.start()) + 1
            enode = _find_enclosing_node(line_no)
            w_cls = enode.class_name.split("$", 1)[0] if enode and enode.class_name else file_cls
            w_sym = enode.symbol if enode else f"{w_cls}.<L{line_no}>"
            w_exported = bool(enode and (enode.node_id in entry_node_ids or enode.context.get("exported")))
            win_start = max(0, wm.start() - 320)
            rhs_dynamic = not bool(_PREFS_DYNAMIC_RHS_RE.match(rhs))
            rhs_tainted = bool(
                rhs_dynamic
                and (
                    w_exported
                    or _PREFS_UNTRUSTED_WRITER_RE.search(clean[win_start : wm.end()])
                )
            )
            writers_by_key.setdefault(key, []).append(
                {
                    "class": w_cls,
                    "symbol": w_sym,
                    "file": rel,
                    "line": line_no,
                    "node": enode,
                    "rhs_dynamic": rhs_dynamic,
                    "writer_tainted": rhs_tainted,
                    "writer_exported": w_exported,
                }
            )

        for rm in _PREFS_READ_RE.finditer(clean):
            key = rm.group(1) or const_str_map.get(rm.group(2) or "", "")
            if not key or len(key) < 4 or key.lower() in _PREFS_NOISE_KEYS:
                continue
            line_no = clean.count("\n", 0, rm.start()) + 1
            enode = _find_enclosing_node(line_no)
            if enode is None:
                continue
            r_cls = enode.class_name.split("$", 1)[0] if enode.class_name else file_cls
            readers_by_key.setdefault(key, []).append(
                {
                    "class": r_cls,
                    "symbol": enode.symbol,
                    "file": rel,
                    "line": line_no,
                    "node": enode,
                }
            )

    extra_edges: list[tuple[str, str]] = []
    seen_edges: set[tuple[str, str]] = set()
    llr_adj: dict[str, float] = {}
    linked_keys: list[str] = []
    flows_linked = 0

    for key, rlist in readers_by_key.items():
        wlist = writers_by_key.get(key)
        if not wlist:
            continue
        # Prune ultra-common global config keys touched across >8 distinct classes
        distinct_classes = {x["class"] for x in wlist} | {x["class"] for x in rlist}
        if len(distinct_classes) < 2 or len(distinct_classes) > 8:
            continue

        key_linked = False
        for rinfo in rlist:
            rnode: SurfaceNode = rinfo["node"]
            for winfo in wlist:
                if winfo["class"] == rinfo["class"]:
                    continue
                key_linked = True
                flows_linked += 1
                flow_entry = {
                    "storage": "SharedPreferences",
                    "key": key,
                    "writer": winfo["symbol"],
                    "writer_location": f"{winfo['file']}:{winfo['line']}",
                    "writer_exported": winfo["writer_exported"],
                    "writer_tainted": winfo["writer_tainted"],
                }
                existing = rnode.context.setdefault("shared_state_flows", [])
                if len(existing) < 6 and not any(
                    e["key"] == key and e["writer"] == winfo["symbol"] for e in existing
                ):
                    existing.append(flow_entry)

                wnode: SurfaceNode | None = winfo["node"]
                if wnode is not None and wnode.node_id != rnode.node_id:
                    w_existing = wnode.context.setdefault("shared_state_writes", [])
                    if len(w_existing) < 6 and not any(
                        e["key"] == key and e["reader"] == rnode.symbol for e in w_existing
                    ):
                        w_existing.append(
                            {
                                "storage": "SharedPreferences",
                                "key": key,
                                "reader": rnode.symbol,
                                "reader_location": f"{rinfo['file']}:{rinfo['line']}",
                            }
                        )
                    ek = (wnode.node_id, rnode.node_id)
                    if ek not in seen_edges:
                        seen_edges.add(ek)
                        extra_edges.append(ek)

                # Promote reader when writer is exported/tainted and reader feeds a sensitive sink
                if (winfo["writer_tainted"] or winfo["writer_exported"]) and (
                    set(rnode.signals) & _PREFS_SENSITIVE_READER_SIGNALS
                ):
                    llr_adj[rnode.node_id] = max(llr_adj.get(rnode.node_id, 0.0), 0.75)

        if key_linked:
            linked_keys.append(key)

    meta = {
        "shared_keys_linked": len(linked_keys),
        "sample_keys": sorted(linked_keys)[:10],
        "flows_linked": flows_linked,
        "state_edges_added": len(extra_edges),
    }
    return extra_edges, llr_adj, meta
