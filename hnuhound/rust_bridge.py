"""Zero-dependency `ctypes` bridge to Hnuhound's optional multi-core Rust (`rayon`) acceleration kernel.

If `hnuhound_core.dll` / `libhnuhound_core.so` / `libhnuhound_core.dylib` is built
(under `hnuhound/_native/` or `rust_core/target/release/`), Hnuhound automatically
offloads repo-wide symbol/type indexing, reverse call-site indexing, typed call
extraction, cross-file call-site/constant-caller scanning, and 3-gram skeleton
clustering to native multi-core Rust.

When the native binary is absent (or `HNUHOUND_DISABLE_RUST=1` is set), every function
returns `None` and Hnuhound falls back transparently to pure Python.
"""

from __future__ import annotations

import ctypes
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

_LIB_CACHE: Any | None = None
_LIB_LOADED: bool = False
_INFO_CACHE: dict[str, Any] | None = None


def _native_lib_filename() -> str:
    if sys.platform == "win32":
        return "hnuhound_core.dll"
    if sys.platform == "darwin":
        return "libhnuhound_core.dylib"
    return "libhnuhound_core.so"


def _candidate_lib_paths() -> list[Path]:
    env_p = os.environ.get("HNUHOUND_NATIVE_LIB", "").strip()
    cands: list[Path] = []
    if env_p:
        cands.append(Path(env_p))
    pkg_dir = Path(__file__).resolve().parent
    repo_dir = pkg_dir.parent
    fname = _native_lib_filename()
    cands.extend(
        [
            pkg_dir / "_native" / fname,
            repo_dir / "rust_core" / "target" / "release" / fname,
            repo_dir / "rust_core" / "target" / "debug" / fname,
        ]
    )
    return cands


def _load_lib() -> Any | None:
    global _LIB_CACHE, _LIB_LOADED, _INFO_CACHE
    if (
        os.environ.get("HNUHOUND_DISABLE_RUST", "").strip().lower() in {"1", "true", "yes"}
        or os.environ.get("HNUHOUND_NO_RUST", "").strip().lower() in {"1", "true", "yes"}
    ):
        return None
    if _LIB_LOADED:
        return _LIB_CACHE
    _LIB_LOADED = True

    for path in _candidate_lib_paths():
        if not path.is_file():
            continue
        try:
            lib = ctypes.CDLL(str(path))
            lib.hnuhound_free_str.argtypes = [ctypes.c_void_p]
            lib.hnuhound_free_str.restype = None

            lib.hnuhound_version.argtypes = []
            lib.hnuhound_version.restype = ctypes.c_void_p

            for fn_name in (
                "hnuhound_index_repo_json",
                "hnuhound_extract_typed_calls_json",
                "hnuhound_scan_callsites_json",
                "hnuhound_cluster_skeletons_json",
                "hnuhound_prefilter_c_style_json",
            ):
                fn = getattr(lib, fn_name)
                fn.argtypes = [ctypes.c_char_p]
                fn.restype = ctypes.c_void_p

            # Optional v2.0.0+ / v2.5.0 multi-core acceleration endpoints
            for opt_name in (
                "hnuhound_ast_extract_files_json",
                "hnuhound_batch_metrics_json",
                "hnuhound_compress_slices_json",
                "hnuhound_trace_taint_chains_json",
                "hnuhound_scan_derived_sinks_json",
                "hnuhound_analyze_android_flows_json",
                "hnuhound_scan_smali_files_json",
                "hnuhound_analyze_ir_ssa_json",
                "hnuhound_effective_ranks_batch_json",
                "hnuhound_cp_als_3d_json",
                "hnuhound_batch_causality_json",
                "hnuhound_prefilter_python_files_json",
                "hnuhound_batch_k3_prescreen_json",
            ):
                opt_fn = getattr(lib, opt_name, None)
                if opt_fn is not None:
                    opt_fn.argtypes = [ctypes.c_char_p]
                    opt_fn.restype = ctypes.c_void_p

            # Smoke test version call
            vptr = lib.hnuhound_version()
            if not vptr:
                continue
            try:
                raw = ctypes.cast(vptr, ctypes.c_char_p).value
                info = json.loads(raw.decode("utf-8")) if raw else {}
            finally:
                lib.hnuhound_free_str(vptr)
            info["library_path"] = str(path)
            _INFO_CACHE = info
            _LIB_CACHE = lib
            return lib
        except Exception:
            continue
    return None


def get_rust_backend_info() -> dict[str, Any] | None:
    """Return metadata dict (`name`, `version`, `threads`, `library_path`) if Rust core is active."""
    if _load_lib() is None:
        return None
    return dict(_INFO_CACHE) if _INFO_CACHE else None


def _call_json_ffi(fn_name: str, payload: dict[str, Any]) -> Any | None:
    lib = _load_lib()
    if lib is None:
        return None
    raw_in = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    fn = getattr(lib, fn_name)
    out_ptr = fn(raw_in)
    if not out_ptr:
        return None
    try:
        raw_out = ctypes.cast(out_ptr, ctypes.c_char_p).value
        if not raw_out:
            return None
        parsed = json.loads(raw_out.decode("utf-8"))
    finally:
        lib.hnuhound_free_str(out_ptr)
    if isinstance(parsed, dict) and "error" in parsed and len(parsed) == 1:
        return None
    return parsed


def rust_index_repo(
    source_root: Path,
    rel_files: list[str],
    *,
    max_file_bytes: int = 512_000,
    build_reverse_callsites: bool = True,
) -> dict[str, Any] | None:
    """Run 32-core Rayon repo symbol table + glue graph + validators + reverse callsites in Rust."""
    return _call_json_ffi(
        "hnuhound_index_repo_json",
        {
            "source_root": str(source_root.resolve() if source_root.is_dir() else source_root.parent.resolve()),
            "rel_files": list(rel_files),
            "max_file_bytes": max_file_bytes,
            "build_reverse_callsites": build_reverse_callsites,
        },
    )


def rust_extract_typed_calls(
    nodes: list[dict[str, str]],
    class_parents: dict[str, list[str]],
    class_fields: dict[str, dict[str, str]],
    method_return_types: dict[str, str],
    known_classes: list[str],
) -> dict[str, dict[str, list[str]]] | None:
    """Run parallel typed call extraction across all SurfaceNodes in Rust."""
    return _call_json_ffi(
        "hnuhound_extract_typed_calls_json",
        {
            "nodes": nodes,
            "class_parents": class_parents,
            "class_fields": class_fields,
            "method_return_types": method_return_types,
            "known_classes": known_classes,
        },
    )


def rust_scan_callsites(
    source_root: Path,
    rel_files: list[str],
    *,
    cegar_methods: list[str] | None = None,
    const_methods: list[str] | None = None,
) -> dict[str, Any] | None:
    """Run parallel cross-file CEGAR call-site & constant-caller scan in Rust."""
    return _call_json_ffi(
        "hnuhound_scan_callsites_json",
        {
            "source_root": str(source_root.resolve() if source_root.is_dir() else source_root.parent.resolve()),
            "rel_files": list(rel_files),
            "cegar_methods": list(cegar_methods or ()),
            "const_methods": list(const_methods or ()),
        },
    )


def rust_cluster_skeletons(
    nodes: list[dict[str, Any]],
    *,
    jaccard_threshold: float = 0.58,
) -> list[dict[str, Any]] | None:
    """Run parallel skeleton normalization, FNV-1a hashing & 3-gram Jaccard clustering in Rust."""
    return _call_json_ffi(
        "hnuhound_cluster_skeletons_json",
        {
            "nodes": nodes,
            "jaccard_threshold": jaccard_threshold,
        },
    )


def rust_prefilter_c_style(
    source_root: Path,
    rel_files: list[str],
    language: str,
    *,
    force_keep_files: list[str] | None = None,
    max_file_bytes: int = 512_000,
) -> dict[str, dict[int, int]] | None:
    """32-core Rust prefilter skipping clean files + O(N) char-index brace-pair map for kept files."""
    if not rel_files:
        return {}
    res = _call_json_ffi(
        "hnuhound_prefilter_c_style_json",
        {
            "source_root": str(source_root.resolve() if source_root.is_dir() else source_root.parent.resolve()),
            "rel_files": list(rel_files),
            "language": language,
            "force_keep_files": list(force_keep_files or ()),
            "max_file_bytes": max_file_bytes,
        },
    )
    if not isinstance(res, dict) or "kept_brace_maps" not in res:
        return None
    out: dict[str, dict[int, int]] = {}
    for rel, pairs in (res.get("kept_brace_maps") or {}).items():
        out[rel] = {int(o): int(c) for o, c in pairs}
    return out


def rust_ast_extract_files(
    source_root: Path,
    rel_files: list[str],
    language: str,
    *,
    force_keep_files: list[str] | None = None,
    max_file_bytes: int = 512_000,
) -> dict[str, Any] | None:
    """32-core Rust + Tree-sitter AST file extractor returning exact method/class/route spans.

    Returns `{"ast_spans": {rel: [...]}, "brace_maps": {rel: {o: c}}, "ast_parsed_files": int}`
    or `None` when the v2.0.0 native library is unavailable.
    """
    if not rel_files:
        return {"ast_spans": {}, "brace_maps": {}, "ast_parsed_files": 0}
    lib = _load_lib()
    if lib is None or getattr(lib, "hnuhound_ast_extract_files_json", None) is None:
        return None
    res = _call_json_ffi(
        "hnuhound_ast_extract_files_json",
        {
            "source_root": str(source_root.resolve() if source_root.is_dir() else source_root.parent.resolve()),
            "rel_files": list(rel_files),
            "language": language,
            "force_keep_files": list(force_keep_files or ()),
            "max_file_bytes": max_file_bytes,
        },
    )
    if not isinstance(res, dict) or "kept_ast_spans" not in res:
        return None
    bmaps: dict[str, dict[int, int]] = {}
    for rel, pairs in (res.get("kept_brace_maps") or {}).items():
        bmaps[rel] = {int(o): int(c) for o, c in pairs}
    return {
        "ast_spans": res.get("kept_ast_spans") or {},
        "brace_maps": bmaps,
        "ast_parsed_files": int(res.get("ast_parsed_files", 0)),
        "skipped_clean_files": int(res.get("skipped_clean_files", 0)),
    }


def rust_batch_metrics(nodes: list[dict[str, str]]) -> dict[str, dict[str, Any]] | None:
    """Parallel Rayon McCabe + Halstead + CPG patterns + Structural Entropy across all nodes."""
    if not nodes:
        return {}
    lib = _load_lib()
    if lib is None or getattr(lib, "hnuhound_batch_metrics_json", None) is None:
        return None
    res = _call_json_ffi("hnuhound_batch_metrics_json", {"nodes": nodes})
    if not isinstance(res, dict) or "metrics" not in res:
        return None
    return res["metrics"]


def rust_compress_slices(items: list[dict[str, Any]]) -> dict[str, str] | None:
    """Parallel Rayon 2-hop Information-Bottleneck backward data-dependency slice compression."""
    if not items:
        return {}
    lib = _load_lib()
    if lib is None or getattr(lib, "hnuhound_compress_slices_json", None) is None:
        return None
    res = _call_json_ffi("hnuhound_compress_slices_json", {"items": items})
    if not isinstance(res, dict) or "slices" not in res:
        return None
    return res["slices"]


def rust_trace_taint_chains(
    methods: list[dict[str, Any]],
    reverse_callsites: dict[str, list[dict[str, Any]]],
    class_parents: dict[str, list[str]],
    non_exported_classes: list[str],
    targets: list[dict[str, str]],
    *,
    max_hops: int = 4,
    graph_token: int = 0,
    use_cached_graph: bool = False,
) -> dict[str, list[list[str]]] | None:
    """Parallel Rayon 4-hop typed inter-procedural backward taint-chain BFS."""
    if not targets:
        return {}
    lib = _load_lib()
    if lib is None or getattr(lib, "hnuhound_trace_taint_chains_json", None) is None:
        return None
    res = _call_json_ffi(
        "hnuhound_trace_taint_chains_json",
        {
            "methods": methods,
            "reverse_callsites": reverse_callsites,
            "class_parents": class_parents,
            "non_exported_classes": non_exported_classes,
            "targets": targets,
            "max_hops": max_hops,
            "graph_token": graph_token,
            "use_cached_graph": use_cached_graph,
        },
    )
    if not isinstance(res, dict) or "chains" not in res:
        return None
    return res["chains"]


def rust_scan_derived_sinks(
    source_root: Path,
    rel_files: list[str],
    wrappers: dict[str, dict[str, Any]],
    *,
    max_file_bytes: int = 512_000,
) -> list[dict[str, Any]] | None:
    """Parallel Rayon 1-hop derived sink-wrapper caller scanner across repository files."""
    if not wrappers or not rel_files:
        return []
    lib = _load_lib()
    if lib is None or getattr(lib, "hnuhound_scan_derived_sinks_json", None) is None:
        return None
    serializable_wrappers = {
        k: {
            "signal": v["signal"],
            "param_indices": sorted(int(i) for i in v.get("param_indices", ())),
        }
        for k, v in wrappers.items()
    }
    res = _call_json_ffi(
        "hnuhound_scan_derived_sinks_json",
        {
            "source_root": str(source_root.resolve() if source_root.is_dir() else source_root.parent.resolve()),
            "rel_files": list(rel_files),
            "wrappers": serializable_wrappers,
            "max_file_bytes": max_file_bytes,
        },
    )
    if not isinstance(res, dict) or "hits" not in res:
        return None
    return res["hits"]


def rust_batch_metrics(nodes: list[dict[str, str]]) -> dict[str, dict[str, Any]] | None:
    """Parallel Rayon McCabe + Halstead + CPG patterns + Structural Entropy across all nodes."""
    if not nodes:
        return {}
    lib = _load_lib()
    if lib is None or getattr(lib, "hnuhound_batch_metrics_json", None) is None:
        return None
    res = _call_json_ffi("hnuhound_batch_metrics_json", {"nodes": nodes})
    if not isinstance(res, dict) or "metrics" not in res:
        return None
    return res["metrics"]


def rust_compress_slices(items: list[dict[str, Any]]) -> dict[str, str] | None:
    """Parallel Rayon 2-hop Information-Bottleneck backward data-dependency slice compression."""
    if not items:
        return {}
    lib = _load_lib()
    if lib is None or getattr(lib, "hnuhound_compress_slices_json", None) is None:
        return None
    res = _call_json_ffi("hnuhound_compress_slices_json", {"items": items})
    if not isinstance(res, dict) or "slices" not in res:
        return None
    return res["slices"]


def rust_trace_taint_chains(
    methods: list[dict[str, Any]],
    reverse_callsites: dict[str, list[dict[str, Any]]],
    class_parents: dict[str, list[str]],
    non_exported_classes: list[str],
    targets: list[dict[str, str]],
    *,
    max_hops: int = 4,
    graph_token: int = 0,
    use_cached_graph: bool = False,
) -> dict[str, list[list[str]]] | None:
    """Parallel Rayon 4-hop typed inter-procedural backward taint-chain BFS."""
    if not targets:
        return {}
    lib = _load_lib()
    if lib is None or getattr(lib, "hnuhound_trace_taint_chains_json", None) is None:
        return None
    res = _call_json_ffi(
        "hnuhound_trace_taint_chains_json",
        {
            "methods": methods,
            "reverse_callsites": reverse_callsites,
            "class_parents": class_parents,
            "non_exported_classes": non_exported_classes,
            "targets": targets,
            "max_hops": max_hops,
            "graph_token": graph_token,
            "use_cached_graph": use_cached_graph,
        },
    )
    if not isinstance(res, dict) or "chains" not in res:
        return None
    return res["chains"]


def rust_scan_derived_sinks(
    source_root: Path,
    rel_files: list[str],
    wrappers: dict[str, dict[str, Any]],
    *,
    max_file_bytes: int = 512_000,
) -> list[dict[str, Any]] | None:
    """Parallel Rayon 1-hop derived sink-wrapper caller scanner across repository files."""
    if not wrappers or not rel_files:
        return []
    lib = _load_lib()
    if lib is None or getattr(lib, "hnuhound_scan_derived_sinks_json", None) is None:
        return None
    serializable_wrappers = {
        k: {
            "signal": v["signal"],
            "param_indices": sorted(int(i) for i in v.get("param_indices", ())),
        }
        for k, v in wrappers.items()
    }
    res = _call_json_ffi(
        "hnuhound_scan_derived_sinks_json",
        {
            "source_root": str(source_root.resolve() if source_root.is_dir() else source_root.parent.resolve()),
            "rel_files": list(rel_files),
            "wrappers": serializable_wrappers,
            "max_file_bytes": max_file_bytes,
        },
    )
    if not isinstance(res, dict) or "hits" not in res:
        return None
    return res["hits"]



def rust_analyze_android_flows(
    source_root: Path,
    rel_files: list[str],
    *,
    max_file_bytes: int = 512_000,
) -> dict[str, Any] | None:
    """Parallel Rayon single-pass Android cross-component Intent/DeepLink, JSBridge & SharedPreferences scanner."""
    lib = _load_lib()
    if lib is None or getattr(lib, "hnuhound_analyze_android_flows_json", None) is None:
        return None
    res = _call_json_ffi(
        "hnuhound_analyze_android_flows_json",
        {
            "source_root": str(source_root.resolve() if source_root.is_dir() else source_root.parent.resolve()),
            "rel_files": list(rel_files),
            "max_file_bytes": max_file_bytes,
        },
    )
    if not isinstance(res, dict) or "error" in res:
        return None
    return res


def rust_scan_smali_files(
    source_root: Path,
    rel_files: list[str],
    *,
    max_file_bytes: int = 512_000,
) -> list[dict[str, Any]] | None:
    """Parallel Rayon Dalvik `.smali` bytecode method & register-taint scanner."""
    if not rel_files:
        return []
    lib = _load_lib()
    if lib is None or getattr(lib, "hnuhound_scan_smali_files_json", None) is None:
        return None
    res = _call_json_ffi(
        "hnuhound_scan_smali_files_json",
        {
            "source_root": str(source_root.resolve() if source_root.is_dir() else source_root.parent.resolve()),
            "rel_files": list(rel_files),
            "max_file_bytes": max_file_bytes,
        },
    )
    if not isinstance(res, dict) or "methods" not in res:
        return None
    return res["methods"]



def rust_analyze_ir_ssa(
    source_root: Path,
    rel_files: list[str],
    *,
    app_package: str = "",
    exported_classes: list[str] | None = None,
    unexported_classes: list[str] | None = None,
    max_file_bytes: int = 512_000,
    max_hops: int = 12,
    external_summaries: dict[str, dict[str, Any]] | None = None,
    auto_eig_second_pass: bool = True,
) -> dict[str, Any] | None:
    """Parallel Rayon Micro-IR, CFG/SSA & Tarjan SCC N-hop interprocedural summary + JNI analyzer."""
    if not rel_files:
        return None
    lib = _load_lib()
    if lib is None or getattr(lib, "hnuhound_analyze_ir_ssa_json", None) is None:
        return None
    res = _call_json_ffi(
        "hnuhound_analyze_ir_ssa_json",
        {
            "source_root": str(source_root.resolve() if source_root.is_dir() else source_root.parent.resolve()),
            "rel_files": list(rel_files),
            "app_package": app_package,
            "exported_classes": list(exported_classes or ()),
            "unexported_classes": list(unexported_classes or ()),
            "max_file_bytes": max_file_bytes,
            "max_hops": max_hops,
            "external_summaries": dict(external_summaries or {}),
            "auto_eig_second_pass": bool(auto_eig_second_pass),
        },
    )
    if not isinstance(res, dict) or "error" in res:
        return None
    return res



def rust_effective_ranks_batch(
    shards: list[dict[str, Any]],
    *,
    eps: float = 1e-9,
) -> dict[str, tuple[float, list[float], list[list[float]]]] | None:
    """Rayon-parallel Gram + Cyclic Jacobi SVD + Roy-Vetterli effective rank across shards."""
    if not shards:
        return {}
    lib = _load_lib()
    if lib is None or getattr(lib, "hnuhound_effective_ranks_batch_json", None) is None:
        return None
    res = _call_json_ffi(
        "hnuhound_effective_ranks_batch_json",
        {"shards": shards, "eps": float(eps)},
    )
    if not isinstance(res, dict) or "ranks" not in res:
        return None
    out: dict[str, tuple[float, list[float], list[list[float]]]] = {}
    for sid, item in (res.get("ranks") or {}).items():
        if isinstance(item, dict):
            out[sid] = (
                float(item.get("effective_rank", 0.0)),
                [float(x) for x in (item.get("sigmas") or [])],
                [[float(v) for v in row] for row in (item.get("left_singular_vectors") or [])],
            )
    return out


def rust_cp_als_3d(
    entries: dict[tuple[int, int, int], float],
    shape: tuple[int, int, int],
    *,
    rank: int = 2,
    n_iter: int = 18,
    reg: float = 1e-3,
) -> tuple[list[list[float]], list[list[float]], list[list[float]], float] | None:
    """Native Rust sparse 3rd-order CP-ALS tensor decomposition."""
    if not entries:
        return None
    lib = _load_lib()
    if lib is None or getattr(lib, "hnuhound_cp_als_3d_json", None) is None:
        return None
    payload_entries = [
        {"i": int(i), "j": int(j), "k": int(k), "val": float(v)}
        for (i, j, k), v in entries.items()
    ]
    res = _call_json_ffi(
        "hnuhound_cp_als_3d_json",
        {
            "entries": payload_entries,
            "shape": [int(shape[0]), int(shape[1]), int(shape[2])],
            "rank": int(rank),
            "n_iter": int(n_iter),
            "reg": float(reg),
        },
    )
    if not isinstance(res, dict) or "a" not in res or "b" not in res or "c" not in res:
        return None
    return (
        res["a"],
        res["b"],
        res["c"],
        float(res.get("rel_err", 0.0)),
    )


def rust_batch_causality(
    nodes: list[dict[str, Any]],
) -> dict[str, dict[str, Any]] | None:
    """Rayon-parallel field-sensitive 2-hop intraprocedural causal SCM attribution."""
    if not nodes:
        return {}
    lib = _load_lib()
    if lib is None or getattr(lib, "hnuhound_batch_causality_json", None) is None:
        return None
    res = _call_json_ffi(
        "hnuhound_batch_causality_json",
        {"nodes": nodes},
    )
    if not isinstance(res, dict) or "reports" not in res:
        return None
    return res["reports"]


def rust_prefilter_python_files(
    source_root: Path,
    rel_files: list[str],
    *,
    max_file_bytes: int = 512_000,
) -> dict[str, int] | None:
    """Rayon RegexSet prefilter skipping clean .py files + returning 9-bit signal mask for kept files."""
    if not rel_files:
        return {}
    lib = _load_lib()
    if lib is None or getattr(lib, "hnuhound_prefilter_python_files_json", None) is None:
        return None
    res = _call_json_ffi(
        "hnuhound_prefilter_python_files_json",
        {
            "source_root": str(source_root.resolve() if source_root.is_dir() else source_root.parent.resolve()),
            "rel_files": list(rel_files),
            "max_file_bytes": int(max_file_bytes),
        },
    )
    if not isinstance(res, dict) or "kept_masks" not in res:
        return None
    return {str(k): int(v) for k, v in (res.get("kept_masks") or {}).items()}


def rust_batch_k3_prescreen(
    nodes: list[dict[str, str]],
) -> dict[str, int] | None:
    """Rayon RegexSet single-pass DFA pre-screener returning 27-bit K3 trigger mask per node."""
    if not nodes:
        return {}
    lib = _load_lib()
    if lib is None or getattr(lib, "hnuhound_batch_k3_prescreen_json", None) is None:
        return None
    res = _call_json_ffi(
        "hnuhound_batch_k3_prescreen_json",
        {"nodes": nodes},
    )
    if not isinstance(res, dict) or "masks" not in res:
        return None
    return {str(k): int(v) for k, v in (res.get("masks") or {}).items()}

def build_rust_core(*, release: bool = True) -> Path:
    """Compile `rust_core` with Cargo and install the shared library into `hnuhound/_native/`."""
    pkg_dir = Path(__file__).resolve().parent
    rust_dir = pkg_dir.parent / "rust_core"
    if not (rust_dir / "Cargo.toml").is_file():
        raise FileNotFoundError(f"rust_core/Cargo.toml not found at {rust_dir}")
    cmd = ["cargo", "build"] + (["--release"] if release else [])
    subprocess.run(cmd, cwd=str(rust_dir), check=True)
    fname = _native_lib_filename()
    built = rust_dir / "target" / ("release" if release else "debug") / fname
    if not built.is_file():
        raise FileNotFoundError(f"Expected built library not found: {built}")
    dest_dir = pkg_dir / "_native"
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest = dest_dir / fname
    shutil.copy2(built, dest)
    return dest


if __name__ == "__main__":
    if "--build" in sys.argv:
        out = build_rust_core(release=True)
        print(f"[OK] Built and installed native Rust core: {out}")
    info = get_rust_backend_info()
    print(json.dumps(info or {"status": "unavailable"}, indent=2))
