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
    if os.environ.get("HNUHOUND_DISABLE_RUST", "").strip().lower() in {"1", "true", "yes"}:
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

            # Optional v2.0.0 Tree-sitter AST file extractor (gracefully absent on older DLLs)
            ast_fn = getattr(lib, "hnuhound_ast_extract_files_json", None)
            if ast_fn is not None:
                ast_fn.argtypes = [ctypes.c_char_p]
                ast_fn.restype = ctypes.c_void_p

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
