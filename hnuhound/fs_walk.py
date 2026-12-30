"""Fast, directory-pruned file walker for Java/Kotlin, C/C++, JS/TS, and PHP repositories.

Extracted from ArkHound's `fs_walk.py` and extended with multi-language indexing,
third-party SDK/vendor pruning, and minified bundle filtering.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

JAVA_EXTS: frozenset[str] = frozenset({".java", ".kt"})
SMALI_EXTS: frozenset[str] = frozenset({".smali"})
C_SRC_EXTS: frozenset[str] = frozenset({".c"})
CPP_SRC_EXTS: frozenset[str] = frozenset({".cc", ".cpp", ".cxx"})
HEADER_EXTS: frozenset[str] = frozenset({".h", ".hpp", ".hh", ".hxx"})
ALL_C_CPP_EXTS: frozenset[str] = C_SRC_EXTS | CPP_SRC_EXTS | HEADER_EXTS
JS_BUNDLE_EXTS: frozenset[str] = frozenset({".bundle", ".jsbundle"})
JS_TS_EXTS: frozenset[str] = frozenset({".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".ets", ".bundle", ".jsbundle"})
PHP_EXTS: frozenset[str] = frozenset({".php", ".phtml", ".inc"})
PYTHON_EXTS: frozenset[str] = frozenset({".py"})
GO_EXTS: frozenset[str] = frozenset({".go"})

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
        "docs",
        "doc",
        "docs-util",
        "doxygen",
        "fuzz",
        "fuzzing",
        "fuzzer",
        "fuzzers",
        "third_party",
        "thirdparty",
        "3rdparty",
        "deps",
    }
)

# Relative path prefixes for bundled frontend libraries & release helper scripts
NON_PROD_REL_PREFIXES: tuple[str, ...] = (
    "public/libs",
    "static/libs",
    "extra/release",
    "src/main/resources/static",
    "console-ui/js",
    "scripts",
)

# Common third-party Android/Java SDK package prefixes (matched at root OR nested module paths)
DEFAULT_EXCLUDE_PACKAGE_PREFIXES: tuple[str, ...] = (
    "android/app",
    "android/content",
    "android/net",
    "android/os",
    "android/support",
    "android/view",
    "android/webkit",
    "android/widget",
    "androidx",
    "anet",
    "anetwork",
    "com/airbnb",
    "com/alibaba",
    "com/alipay",
    "com/amap",
    "com/android",
    "com/autonavi",
    "com/baidu",
    "com/bumptech",
    "com/bun",
    "com/bytedance",
    "com/facebook",
    "com/fasterxml",
    "com/google",
    "com/heytap",
    "com/huawei",
    "com/hw",
    "com/meizu",
    "com/miui/system",
    "com/oppo",
    "com/samsung",
    "com/sensorsdata",
    "com/sina",
    "com/squareup",
    "com/sun",
    "com/ta",
    "com/taobao",
    "com/tencent",
    "com/umeng",
    "com/unionpay",
    "com/ut",
    "com/vivo",
    "com/xiaomi/analytics",
    "com/xiaomi/channel",
    "com/xiaomi/infra",
    "com/xiaomi/market/sdk",
    "com/xiaomi/mipush",
    "com/xiaomi/mistatistic",
    "com/xiaomi/onetrack",
    "com/xiaomi/push",
    "com/xiaomi/stat",
    "butterknife",
    "dagger",
    "dalvik",
    "miui/os",
    "miui/util",
    "miui/view",
    "miui/widget",
    "net/sqlcipher",
    "io/flutter",
    "io/grpc",
    "io/netty",
    "io/reactivex",
    "java/io",
    "java/lang",
    "java/math",
    "java/net",
    "java/nio",
    "java/security",
    "java/sql",
    "java/text",
    "java/time",
    "java/util",
    "javax",
    "kotlin",
    "kotlinx",
    "mtopsdk",
    "okhttp3",
    "okio",
    "org/apache",
    "org/bouncycastle",
    "org/chromium",
    "org/codehaus",
    "org/eclipse",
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
    "org/webrtc",
    "org/xml",
    "org/xmlpull",
    "retrofit2",
    "rx",
)

_PACKAGE_TLD_SEGMENTS: frozenset[str] = frozenset(
    {"com", "org", "net", "io", "cn", "me", "tv", "co", "de", "jp", "uk", "android", "androidx", "java", "javax", "kotlin", "kotlinx"}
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


_SOURCE_CONTAINER_SEGMENTS: frozenset[str] = frozenset(
    {"src", "main", "java", "kotlin", "sources", "smali", "full", "debug", "release", "fdroid", "play", "prod", "dev"}
)


def _strip_source_container_prefix(rel_dir: str) -> str:
    """Strip leading Gradle/Maven/Jadx/Apktool source-set container dirs before matching package prefixes.

    Prevents `"java/io"` (intended for `java.io.*`) from pruning `src/main/java/io/<company>`
    and `"kotlin"` (intended for `kotlin.*` stdlib) from pruning `src/main/kotlin/<company>`.
    """
    parts = [p for p in rel_dir.split("/") if p]
    idx = 0
    while idx < len(parts):
        low = parts[idx].lower()
        if low in _SOURCE_CONTAINER_SEGMENTS or low.startswith("smali_classes"):
            # Wait: if `parts[idx]` is `java` followed by `lang`/`util`/`net`/`nio`/`security`/`sql`/`math`/`text`/`time`,
            # or `java/io` AFTER we already stripped a container (`java/java/io` or `sources/java/io`), keep `java/io`!
            if low == "java" and idx > 0 and parts[idx - 1].lower() in {"java", "kotlin", "sources", "smali"}:
                break
            if low == "kotlin" and idx > 0 and parts[idx - 1].lower() in {"java", "kotlin", "sources", "smali"}:
                break
            if low in {"java", "kotlin"} and idx == 0:
                # At root (`rel_dir` inside `src/main` is `java/io/homeassistant` vs inside `jadx_out/sources` is `kotlin/...`):
                # `sources/` was NOT stripped if user passed `--source jadx_out/sources`, wait: if `idx == 0` and `parts == ["kotlin", ...]`
                # check if next segment looks like stdlib (`jvm`, `collections`, `coroutines`, `reflect`, `io`, `text`, `ranges`, `sequences`, `internal`)
                if low == "kotlin" and (len(parts) == 1 or parts[1].lower() in {"jvm", "collections", "coroutines", "reflect", "text", "ranges", "sequences", "internal", "comparisons", "contracts", "math", "properties", "random", "time"}):
                    # Note: `src/main/kotlin` has `len(parts)==1` when walking `src/main`! So do NOT treat bare `kotlin` at depth 1 as stdlib!
                    if len(parts) >= 2:
                        break
                if low == "java" and len(parts) >= 2 and parts[1].lower() in {"lang", "util", "net", "nio", "security", "sql", "math", "text", "time"}:
                    break
            idx += 1
            if low in {"java", "kotlin", "sources", "smali"} or low.startswith("smali_classes"):
                break
        elif idx + 1 < len(parts) and parts[idx + 1].lower() in {"src", "sources", "smali"}:
            # Module folder before `src/` or `sources/` (e.g. `app/src/main/kotlin/...` or `pluginA/sources/kotlin/...`)
            idx += 1
        else:
            break
    return "/".join(parts[idx:])


def _matches_package_anywhere(rel_dir: str, prefixes: tuple[str, ...]) -> bool:
    """Match package path at root OR nested under module/plugin roots without pruning `src/main/kotlin` or `java/io/<app>`."""
    if not rel_dir or not prefixes:
        return False
    pkg_rel = _strip_source_container_prefix(rel_dir)
    if not pkg_rel:
        return False
    for pref in prefixes:
        if pkg_rel == pref or pkg_rel.startswith(pref + "/"):
            return True
    return False


def _could_lead_to_included_prefix(rel_dir: str, include_prefixes: tuple[str, ...]) -> bool:
    if not include_prefixes or not rel_dir:
        return True
    if _matches_package_anywhere(rel_dir, include_prefixes):
        return True
    parts = rel_dir.split("/")
    for pref in include_prefixes:
        if pref.startswith(rel_dir + "/"):
            return True
        # Support nested module roots like `pluginA/sources/com/...` leading to `com/example/app`
        for idx in range(1, len(parts)):
            tail = "/".join(parts[idx:])
            if pref.startswith(tail + "/"):
                return True
    # Only prune early once we are already inside a package root TLD that cannot match any include prefix
    first_seg = parts[0].lower()
    if first_seg in _PACKAGE_TLD_SEGMENTS:
        return False
    # If a nested TLD segment appeared and didn't match above, prune that package branch
    for idx, seg in enumerate(parts):
        if seg.lower() in _PACKAGE_TLD_SEGMENTS:
            tail = "/".join(parts[idx:])
            if not any(
                tail == p or tail.startswith(p + "/") or p.startswith(tail + "/")
                for p in include_prefixes
            ):
                return False
    return True


def parse_language_selection(languages: str) -> set[str]:
    """Parse `all`, `auto`, or comma-separated tokens into canonical `{java, cpp, js, php}`."""
    raw = (languages or "all").lower().strip()
    if raw in {"", "all", "auto"}:
        return {"java", "cpp", "js", "php", "python", "go"}
    selected: set[str] = set()
    aliases = {
        "java": "java",
        "kt": "java",
        "kotlin": "java",
        "android": "java",
        "smali": "java",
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
        "py": "python",
        "go": "go",
        "golang": "go",
        "python": "python",
    }
    for part in raw.split(","):
        tok = part.strip()
        if tok in {"all", "auto"}:
            return {"java", "cpp", "js", "php", "python", "go"}
        if tok in aliases:
            selected.add(aliases[tok])
    return selected or {"java", "cpp", "js", "php"}


def _is_minified_js(filename: str) -> bool:
    low = filename.lower()
    return low.endswith(
        (".min.js", ".min.mjs", ".min.cjs", ".bundle.js", ".iife.js", ".umd.js", ".esm.js", ".prod.js", ".d.ts")
    )


def _is_minified_js_content(fpath: Path) -> bool:
    """Detect compiled/minified JS bundles lacking a `.min.js` suffix via line-length heuristics."""
    try:
        with fpath.open("rb") as fh:
            chunk = fh.read(8192)
    except OSError:
        return False
    if len(chunk) < 1024:
        return False
    lines = [ln for ln in chunk.splitlines() if ln.strip()]
    if not lines:
        return False
    max_len = max(len(ln) for ln in lines)
    avg_len = len(chunk) / len(lines)
    return max_len >= 1500 or avg_len >= 300


def _is_rn_bundle_js_name(filename: str) -> bool:
    low = filename.lower()
    return low.endswith((".bundle", ".jsbundle", ".bundle.js"))


@dataclass(slots=True)
class MultiLangRepoIndex:
    """Categorized single-pass inventory of Java/Kotlin, C/C++, JS/TS, and PHP files."""

    source_root: Path
    is_single_file: bool = False
    single_file_path: Path | None = None
    java_files: list[Path] = field(default_factory=list)
    kotlin_files: list[Path] = field(default_factory=list)
    smali_files: list[Path] = field(default_factory=list)
    c_files: list[Path] = field(default_factory=list)
    cpp_files: list[Path] = field(default_factory=list)
    header_files: list[Path] = field(default_factory=list)
    js_ts_files: list[Path] = field(default_factory=list)
    php_files: list[Path] = field(default_factory=list)
    python_files: list[Path] = field(default_factory=list)
    go_files: list[Path] = field(default_factory=list)
    skipped_third_party_dirs: int = 0
    skipped_minified_files: int = 0
    manifest_path: Path | None = None
    manifest_scope: str = "none"  # explicit | in_root | multi_module_in_root | parent_jadx_sibling | none
    module_manifests: dict[Path, Path] = field(default_factory=dict)

    @property
    def all_c_cpp_files(self) -> list[Path]:
        return [*self.c_files, *self.cpp_files, *self.header_files]

    @property
    def all_source_files(self) -> list[Path]:
        return [
            *self.java_files,
            *self.kotlin_files,
            *self.smali_files,
            *self.all_c_cpp_files,
            *self.js_ts_files,
            *self.php_files,
            *self.python_files,
            *self.go_files,
        ]


_JADX_SOURCE_DIR_NAMES: frozenset[str] = frozenset({"sources", "java", "src"})


def discover_manifest_with_scope(
    source_root: Path, explicit_manifest: Path | None = None
) -> tuple[Path | None, str]:
    """Locate AndroidManifest.xml with strict scoping so sub-module scans don't inherit host manifests.

    Only falls back to `source_root.parent` when `source_root` itself is a standard JADX/Gradle
    source folder (`sources/`, `java/`, `src/`). Multi-plugin roots such as `plugins/` or `sdk/`
    never accidentally inherit an unrelated parent host `AndroidManifest.xml`.
    """
    if explicit_manifest is not None:
        return (explicit_manifest, "explicit") if explicit_manifest.is_file() else (None, "none")

    in_root_candidates = [
        source_root / "AndroidManifest.xml",
        source_root / "src" / "main" / "AndroidManifest.xml",
        source_root / "resources" / "AndroidManifest.xml",
    ]
    for cand in in_root_candidates:
        if cand.is_file():
            return cand, "in_root"

    if source_root.name.lower() in _JADX_SOURCE_DIR_NAMES:
        parent_candidates = [
            source_root.parent / "resources" / "AndroidManifest.xml",
            source_root.parent / "AndroidManifest.xml",
        ]
        for cand in parent_candidates:
            if cand.is_file():
                return cand, "parent_jadx_sibling"

    return None, "none"


def discover_manifest(source_root: Path, explicit_manifest: Path | None = None) -> Path | None:
    """Locate AndroidManifest.xml either explicitly or in scoped standard locations."""
    path, _ = discover_manifest_with_scope(source_root, explicit_manifest)
    return path


def discover_module_manifests(source_root: Path, *, max_depth: int = 3) -> dict[Path, Path]:
    """Discover per-module/per-plugin `AndroidManifest.xml` files inside a multi-module root.

    Maps each module base directory (e.g. `plugins/pluginA`) to its manifest path
    (e.g. `plugins/pluginA/resources/AndroidManifest.xml` or `plugins/pluginA/AndroidManifest.xml`).
    """
    found: dict[Path, Path] = {}
    root = source_root.resolve()
    if not root.is_dir():
        return found

    base_depth = len(root.parts)
    for dirpath, dirnames, filenames in os.walk(root):
        cur = Path(dirpath)
        rel_depth = len(cur.parts) - base_depth
        dirnames[:] = [d for d in sorted(dirnames) if d.lower() not in ALWAYS_SKIP_DIRS]
        if rel_depth >= max_depth:
            dirnames[:] = []
        if "AndroidManifest.xml" in filenames and cur != root:
            mf_path = cur / "AndroidManifest.xml"
            # Anchor manifest to module root: `mod/resources/AndroidManifest.xml` -> `mod`,
            # `mod/src/main/AndroidManifest.xml` -> `mod`, `mod/AndroidManifest.xml` -> `mod`.
            module_root = cur
            if cur.name.lower() == "resources" and cur.parent != root:
                module_root = cur.parent
            elif cur.name.lower() == "main" and cur.parent.name.lower() == "src" and cur.parent.parent != root:
                module_root = cur.parent.parent
            found.setdefault(module_root, mf_path)
    return found


def index_sources(
    source_root: Path,
    *,
    languages: str = "all",
    include_packages: list[str] | tuple[str, ...] | None = None,
    exclude_packages: list[str] | tuple[str, ...] | None = None,
    use_default_excludes: bool = True,
    include_tests: bool = False,
    _skip_default_java_pkg_excludes: bool = False,
    include_headers: bool = True,
    include_minified: bool = False,
    include_bundles: bool = False,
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
    want_python = "python" in langs
    want_go = "go" in langs

    if not resolved.exists():
        return MultiLangRepoIndex(source_root=resolved)

    # First-class single-file mode
    if resolved.is_file():
        parent_dir = resolved.parent
        mf_path, mf_scope = (
            discover_manifest_with_scope(parent_dir, explicit_manifest) if want_java else (None, "none")
        )
        idx = MultiLangRepoIndex(
            source_root=parent_dir,
            is_single_file=True,
            single_file_path=resolved,
            manifest_path=mf_path,
            manifest_scope=mf_scope,
        )
        ext = resolved.suffix.lower()
        if want_java and ext == ".java":
            idx.java_files.append(resolved)
        elif want_java and ext == ".kt":
            idx.kotlin_files.append(resolved)
        elif want_java and ext in SMALI_EXTS:
            idx.smali_files.append(resolved)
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
        elif want_python and ext in PYTHON_EXTS:
            idx.python_files.append(resolved)
        elif want_go and ext in GO_EXTS and not resolved.name.endswith("_test.go"):
            idx.go_files.append(resolved)
        return idx

    resolved_root = resolved
    mf_path, mf_scope = (
        discover_manifest_with_scope(resolved_root, explicit_manifest) if want_java else (None, "none")
    )
    mod_manifests = (
        discover_module_manifests(resolved_root)
        if want_java
        else {}
    )
    if explicit_manifest is not None and mod_manifests:
        exp_res = explicit_manifest.resolve()
        mod_manifests = {k: v for k, v in mod_manifests.items() if v.resolve() != exp_res}
    if mf_path is None and mod_manifests:
        mf_scope = "multi_module_in_root"

    idx = MultiLangRepoIndex(
        source_root=resolved_root,
        manifest_path=mf_path,
        manifest_scope=mf_scope,
        module_manifests=mod_manifests,
    )

    skip_names = set(ALWAYS_SKIP_DIRS)
    if not include_tests:
        skip_names.update(TEST_SKIP_DIRS)

    inc_prefixes = tuple(
        p for p in (normalize_package_prefix(x) for x in (include_packages or ())) if p
    )
    _is_android_or_jadx_tree = bool(
        mf_path is not None
        or mod_manifests
        or resolved_root.name.lower() in {"sources", "smali"}
        or (resolved_root / "sources").is_dir()
        or (resolved_root / "smali").is_dir()
    )
    exc_set: list[str] = []
    if use_default_excludes and not _skip_default_java_pkg_excludes and _is_android_or_jadx_tree:
        exc_set.extend(DEFAULT_EXCLUDE_PACKAGE_PREFIXES)
    if exclude_packages:
        exc_set.extend(normalize_package_prefix(x) for x in exclude_packages if x.strip())
    exc_prefixes = tuple(sorted(set(p for p in exc_set if p)))

    total = 0
    skipped_default_pkg_dirs = 0
    has_unminified_js = False
    deferred_bundle_js: list[Path] = []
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
            child_low = child_rel.lower()
            if not include_tests and use_default_excludes and any(
                child_low == np or child_low.startswith(np + "/") or ("/" + np + "/") in ("/" + child_low + "/")
                for np in NON_PROD_REL_PREFIXES
            ):
                idx.skipped_third_party_dirs += 1
                continue
            if inc_prefixes and not _could_lead_to_included_prefix(child_rel, inc_prefixes):
                continue
            if not inc_prefixes and _matches_package_anywhere(child_rel, exc_prefixes):
                idx.skipped_third_party_dirs += 1
                skipped_default_pkg_dirs += 1
                continue
            if inc_prefixes and _matches_package_anywhere(child_rel, exc_prefixes):
                if not _matches_package_anywhere(child_rel, inc_prefixes):
                    idx.skipped_third_party_dirs += 1
                    continue
            kept_dirs.append(d)
        dirnames[:] = kept_dirs

        if inc_prefixes and not _matches_package_anywhere(rel_dir, inc_prefixes):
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
            elif want_java and ext in SMALI_EXTS:
                idx.smali_files.append(fpath)
            elif want_cpp and ext in C_SRC_EXTS:
                idx.c_files.append(fpath)
            elif want_cpp and ext in CPP_SRC_EXTS:
                idx.cpp_files.append(fpath)
            elif want_cpp and include_headers and ext in HEADER_EXTS:
                idx.header_files.append(fpath)
            elif want_js and ext in JS_TS_EXTS:
                # Always keep `.bundle` / `.jsbundle` (React Native bundles); recover `*.bundle.js` if explicitly requested or directory is bundle-only
                if ext in JS_BUNDLE_EXTS:
                    idx.js_ts_files.append(fpath)
                elif not include_minified and (
                    _is_minified_js(fname)
                    or (ext in {".js", ".mjs", ".cjs"} and _is_minified_js_content(fpath))
                ):
                    if _is_rn_bundle_js_name(fname):
                        if include_bundles:
                            idx.js_ts_files.append(fpath)
                        else:
                            deferred_bundle_js.append(fpath)
                            idx.skipped_minified_files += 1
                            continue
                    else:
                        idx.skipped_minified_files += 1
                        continue
                else:
                    has_unminified_js = True
                    idx.js_ts_files.append(fpath)
            elif want_php and ext in PHP_EXTS:
                idx.php_files.append(fpath)
            elif want_python and ext in PYTHON_EXTS:
                idx.python_files.append(fpath)
            elif want_go and ext in GO_EXTS and not fpath.name.endswith("_test.go"):
                idx.go_files.append(fpath)
            else:
                continue

            total += 1
            if max_files is not None and total >= max_files:
                return idx

    # Auto-recover `*.bundle.js` when a target directory contains ONLY RN/Webpack bundles (no normal JS sources)
    if want_js and not has_unminified_js and deferred_bundle_js:
        idx.js_ts_files.extend(deferred_bundle_js)
        idx.skipped_minified_files = max(0, idx.skipped_minified_files - len(deferred_bundle_js))

    # Auto-recover when scanning a library whose own root namespace is in DEFAULT_EXCLUDE_PACKAGE_PREFIXES
    # (e.g. apache/commons-io under org/apache/, google/guava under com/google/, square/okhttp under okhttp3/).
    if (
        want_java
        and use_default_excludes
        and not _skip_default_java_pkg_excludes
        and not inc_prefixes
        and not (idx.java_files or idx.kotlin_files or idx.smali_files)
        and skipped_default_pkg_dirs > 0
        and mf_path is None
    ):
        return index_sources(
            source_root,
            languages=languages,
            include_packages=include_packages,
            exclude_packages=exclude_packages,
            use_default_excludes=use_default_excludes,
            include_tests=include_tests,
            include_headers=include_headers,
            include_minified=include_minified,
            include_bundles=include_bundles,
            max_files=max_files,
            explicit_manifest=explicit_manifest,
            _skip_default_java_pkg_excludes=True,
        )

    return idx
