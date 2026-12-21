"""Fast, directory-pruned file walker for Java/Kotlin, C/C++, JS/TS, and PHP repositories.

Extracted from ArkHound's `fs_walk.py` and extended with multi-language indexing,
third-party SDK/vendor pruning, and minified bundle filtering.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

JAVA_EXTS: frozenset[str] = frozenset({".java", ".kt"})
C_SRC_EXTS: frozenset[str] = frozenset({".c"})
CPP_SRC_EXTS: frozenset[str] = frozenset({".cc", ".cpp", ".cxx"})
HEADER_EXTS: frozenset[str] = frozenset({".h", ".hpp", ".hh", ".hxx"})
ALL_C_CPP_EXTS: frozenset[str] = C_SRC_EXTS | CPP_SRC_EXTS | HEADER_EXTS
JS_TS_EXTS: frozenset[str] = frozenset({".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".ets"})
PHP_EXTS: frozenset[str] = frozenset({".php", ".phtml", ".inc"})

ALWAYS_SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".repo",
        ".gradle",
        ".idea",
        ".vscode",
        "__pycache__",
        ".venv",
        "venv",
        "node_modules",
        "bower_components",
        "vendor",
        "dist",
        "build",
        "out",
        "target",
        ".next",
        ".nuxt",
        "coverage",
        "cmake-build-debug",
        "cmake-build-release",
    }
)

TEST_SKIP_DIRS: frozenset[str] = frozenset(
    {
        "test",
        "tests",
        "__tests__",
        "spec",
        "specs",
        "androidtest",
        "unittest",
        "unittests",
        "fuzztest",
        "fuzztests",
        "moduletest",
        "systemtest",
        "mock",
        "mocks",
        "benchmark",
        "benchmarks",
        "testdata",
        "example",
        "examples",
    }
)

# Common third-party Android/Java SDK package prefixes (relative POSIX paths)
DEFAULT_EXCLUDE_PACKAGE_PREFIXES: tuple[str, ...] = (
    "android/support",
    "androidx",
    "com/google",
    "com/android",
    "com/bumptech",
    "com/squareup",
    "com/facebook",
    "com/airbnb",
    "com/fasterxml",
    "com/alibaba/fastjson",
    "com/tencent",
    "com/alipay",
    "com/bytedance",
    "com/umeng",
    "com/huawei/hms",
    "com/heytap",
    "com/vivo",
    "com/meizu",
    "com/samsung",
    "dagger",
    "io/reactivex",
    "io/netty",
    "io/grpc",
    "io/flutter",
    "java",
    "javax",
    "kotlin",
    "kotlinx",
    "okhttp3",
    "okio",
    "org/apache",
    "org/bouncycastle",
    "org/chromium",
    "org/codehaus",
    "org/greenrobot",
    "org/intellij",
    "org/jetbrains",
    "org/json",
    "org/junit",
    "org/mockito",
    "org/mozilla",
    "org/objectweb",
    "org/reactivestreams",
    "org/slf4j",
    "org/w3c",
    "org/xml",
    "retrofit2",
    "rx",
)


def normalize_package_prefix(pkg: str) -> str:
    """Convert `com.example.app` or `com/example/app/` into `com/example/app`."""
    return pkg.strip().replace("\\", "/").replace(".", "/").strip("/")


def _matches_any_prefix(rel_dir: str, prefixes: tuple[str, ...]) -> bool:
    if not rel_dir or not prefixes:
        return False
    for pref in prefixes:
        if rel_dir == pref or rel_dir.startswith(pref + "/"):
            return True
    return False


def _could_lead_to_included_prefix(rel_dir: str, include_prefixes: tuple[str, ...]) -> bool:
    if not include_prefixes or not rel_dir:
        return True
    for pref in include_prefixes:
        if rel_dir == pref or rel_dir.startswith(pref + "/") or pref.startswith(rel_dir + "/"):
            return True
    return False


def parse_language_selection(languages: str) -> set[str]:
    """Parse `all`, `auto`, or comma-separated tokens into canonical `{java, cpp, js, php}`."""
    raw = (languages or "all").lower().strip()
    if raw in {"", "all", "auto"}:
        return {"java", "cpp", "js", "php"}
    selected: set[str] = set()
    aliases = {
        "java": "java",
        "kt": "java",
        "kotlin": "java",
        "android": "java",
        "c": "cpp",
        "cpp": "cpp",
        "c++": "cpp",
        "cxx": "cpp",
        "js": "js",
        "ts": "js",
        "javascript": "js",
        "typescript": "js",
        "ets": "js",
        "php": "php",
    }
    for part in raw.split(","):
        tok = part.strip()
        if tok in {"all", "auto"}:
            return {"java", "cpp", "js", "php"}
        if tok in aliases:
            selected.add(aliases[tok])
    return selected or {"java", "cpp", "js", "php"}


def _is_minified_js(filename: str) -> bool:
    low = filename.lower()
    return low.endswith((".min.js", ".min.mjs", ".min.cjs", ".bundle.js", ".d.ts"))


@dataclass(slots=True)
class MultiLangRepoIndex:
    """Categorized single-pass inventory of Java/Kotlin, C/C++, JS/TS, and PHP files."""

    source_root: Path
    is_single_file: bool = False
    single_file_path: Path | None = None
    java_files: list[Path] = field(default_factory=list)
    kotlin_files: list[Path] = field(default_factory=list)
    c_files: list[Path] = field(default_factory=list)
    cpp_files: list[Path] = field(default_factory=list)
    header_files: list[Path] = field(default_factory=list)
    js_ts_files: list[Path] = field(default_factory=list)
    php_files: list[Path] = field(default_factory=list)
    skipped_third_party_dirs: int = 0
    skipped_minified_files: int = 0
    manifest_path: Path | None = None

    @property
    def all_c_cpp_files(self) -> list[Path]:
        return [*self.c_files, *self.cpp_files, *self.header_files]

    @property
    def all_source_files(self) -> list[Path]:
        return [
            *self.java_files,
            *self.kotlin_files,
            *self.all_c_cpp_files,
            *self.js_ts_files,
            *self.php_files,
        ]


def discover_manifest(source_root: Path, explicit_manifest: Path | None = None) -> Path | None:
    """Locate AndroidManifest.xml either explicitly or in standard sibling/child locations."""
    if explicit_manifest is not None:
        return explicit_manifest if explicit_manifest.is_file() else None

    candidates = [
        source_root / "AndroidManifest.xml",
        source_root.parent / "resources" / "AndroidManifest.xml",
        source_root.parent / "AndroidManifest.xml",
        source_root / "src" / "main" / "AndroidManifest.xml",
    ]
    for cand in candidates:
        if cand.is_file():
            return cand
    return None


def index_sources(
    source_root: Path,
    *,
    languages: str = "all",
    include_packages: list[str] | tuple[str, ...] | None = None,
    exclude_packages: list[str] | tuple[str, ...] | None = None,
    use_default_excludes: bool = True,
    include_tests: bool = False,
    include_headers: bool = True,
    include_minified: bool = False,
    max_files: int | None = None,
    explicit_manifest: Path | None = None,
) -> MultiLangRepoIndex:
    """Walk a directory OR index a single source file for Java, C/C++, JS/TS, and PHP."""
    resolved = source_root.resolve()
    langs = parse_language_selection(languages)
    want_java = "java" in langs
    want_cpp = "cpp" in langs
    want_js = "js" in langs
    want_php = "php" in langs

    if not resolved.exists():
        return MultiLangRepoIndex(source_root=resolved)

    # First-class single-file mode
    if resolved.is_file():
        parent_dir = resolved.parent
        idx = MultiLangRepoIndex(
            source_root=parent_dir,
            is_single_file=True,
            single_file_path=resolved,
            manifest_path=discover_manifest(parent_dir, explicit_manifest) if want_java else None,
        )
        ext = resolved.suffix.lower()
        if want_java and ext == ".java":
            idx.java_files.append(resolved)
        elif want_java and ext == ".kt":
            idx.kotlin_files.append(resolved)
        elif want_cpp and ext in C_SRC_EXTS:
            idx.c_files.append(resolved)
        elif want_cpp and ext in CPP_SRC_EXTS:
            idx.cpp_files.append(resolved)
        elif want_cpp and ext in HEADER_EXTS:
            idx.header_files.append(resolved)
        elif want_js and ext in JS_TS_EXTS:
            idx.js_ts_files.append(resolved)
        elif want_php and ext in PHP_EXTS:
            idx.php_files.append(resolved)
        return idx

    resolved_root = resolved
    idx = MultiLangRepoIndex(
        source_root=resolved_root,
        manifest_path=discover_manifest(resolved_root, explicit_manifest) if want_java else None,
    )

    skip_names = set(ALWAYS_SKIP_DIRS)
    if not include_tests:
        skip_names.update(TEST_SKIP_DIRS)

    inc_prefixes = tuple(
        p for p in (normalize_package_prefix(x) for x in (include_packages or ())) if p
    )
    exc_set: list[str] = []
    if use_default_excludes:
        exc_set.extend(DEFAULT_EXCLUDE_PACKAGE_PREFIXES)
    if exclude_packages:
        exc_set.extend(normalize_package_prefix(x) for x in exclude_packages if x.strip())
    exc_prefixes = tuple(sorted(set(p for p in exc_set if p)))

    total = 0
    for dirpath, dirnames, filenames in os.walk(resolved_root):
        cur_path = Path(dirpath)
        try:
            rel_dir = cur_path.relative_to(resolved_root).as_posix()
        except ValueError:
            rel_dir = ""
        if rel_dir == ".":
            rel_dir = ""

        kept_dirs: list[str] = []
        for d in sorted(dirnames):
            if d.lower() in skip_names:
                if d.lower() in {"node_modules", "vendor", "bower_components"}:
                    idx.skipped_third_party_dirs += 1
                continue
            child_rel = f"{rel_dir}/{d}" if rel_dir else d
            if inc_prefixes and not _could_lead_to_included_prefix(child_rel, inc_prefixes):
                continue
            if not inc_prefixes and _matches_any_prefix(child_rel, exc_prefixes):
                idx.skipped_third_party_dirs += 1
                continue
            if inc_prefixes and _matches_any_prefix(child_rel, exc_prefixes):
                if not any(child_rel == p or child_rel.startswith(p + "/") for p in inc_prefixes):
                    idx.skipped_third_party_dirs += 1
                    continue
            kept_dirs.append(d)
        dirnames[:] = kept_dirs

        if inc_prefixes and not _matches_any_prefix(rel_dir, inc_prefixes):
            continue

        for fname in sorted(filenames):
            dot = fname.rfind(".")
            if dot == -1:
                continue
            ext = fname[dot:].lower()
            fpath = cur_path / fname

            if want_java and ext == ".java":
                idx.java_files.append(fpath)
            elif want_java and ext == ".kt":
                idx.kotlin_files.append(fpath)
            elif want_cpp and ext in C_SRC_EXTS:
                idx.c_files.append(fpath)
            elif want_cpp and ext in CPP_SRC_EXTS:
                idx.cpp_files.append(fpath)
            elif want_cpp and include_headers and ext in HEADER_EXTS:
                idx.header_files.append(fpath)
            elif want_js and ext in JS_TS_EXTS:
                if not include_minified and _is_minified_js(fname):
                    idx.skipped_minified_files += 1
                    continue
                idx.js_ts_files.append(fpath)
            elif want_php and ext in PHP_EXTS:
                idx.php_files.append(fpath)
            else:
                continue

            total += 1
            if max_files is not None and total >= max_files:
                return idx

    return idx
