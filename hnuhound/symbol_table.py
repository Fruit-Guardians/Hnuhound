"""Dual-mode AST / Structural Symbol Table, Type Resolution & Multi-Hop Taint Engine (v1.9.0).

Uses `tree-sitter` AST parsing when installed and transparently falls back to a
comment/string-aware structural parser with zero third-party dependencies.

Provides:
1. Class / Struct / Interface inheritance hierarchy (`class_parents`, transitive `subclasses`)
   for resolving polymorphic / virtual / interface dispatches (e.g. `sptr<IFoo>->Bar()`).
2. Class member field type table (`class_fields[Class][field] -> Type`), unwrapping
   smart pointers (`sptr<T>`, `shared_ptr<T>`, `unique_ptr<T>`) and generic wrappers.
3. Repo-wide function signature & body index (including non-risky glue wrappers), capturing
   parameter `(type, name)` lists, return types, and exact call sites with receiver expressions.
4. Intra-function local variable type resolution (params + local decls + `new Type()` +
   factory return types + enclosing class fields).
5. Typed call resolution (`resolve_call_targets`) and up-to-4-hop backward caller taint
   chain tracing with struct-field propagation (`param.field = data.ReadString()`).
"""

from __future__ import annotations

import re
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .ast_backend import _unwrap_type_name, extract_ast_file_summary
from .rust_bridge import get_rust_backend_info, rust_index_repo, rust_trace_taint_chains

# ---------------------------------------------------------------------------
# Comment/String Stripping & Language Detection
# ---------------------------------------------------------------------------

_COMMENT_RE = re.compile(
    r"//[^\n]*|/\*[\s\S]*?\*/",
)

_EXT_TO_LANG: dict[str, str] = {
    ".java": "java",
    ".kt": "java",
    ".c": "c",
    ".cc": "cpp",
    ".cpp": "cpp",
    ".cxx": "cpp",
    ".h": "cpp",
    ".hpp": "cpp",
    ".hh": "cpp",
    ".js": "js",
    ".mjs": "js",
    ".cjs": "js",
    ".jsx": "js",
    ".ts": "ts",
    ".tsx": "ts",
    ".ets": "ts",
    ".php": "php",
}

_PRIMITIVE_TYPES: frozenset[str] = frozenset(
    {
        "void", "bool", "boolean", "int", "int8_t", "int16_t", "int32_t", "int64_t",
        "uint8_t", "uint16_t", "uint32_t", "uint64_t", "size_t", "ssize_t", "long",
        "short", "char", "byte", "float", "double", "auto", "var", "let", "const",
        "string", "String", "number", "any", "unknown", "array", "mixed", "object",
        "Object", "ErrCode", "status_t", "return", "else", "if", "for", "while",
        "switch", "case", "new", "delete", "throw", "sizeof", "typedef", "using",
        "static", "public", "private", "protected", "virtual", "inline", "final",
        "override", "constexpr", "extern", "template", "typename", "namespace",
    }
)

_UNTRUSTED_SOURCE_RE = re.compile(
    r"(?:\b(?:ReadString|ReadUint32|ReadInt32|ReadInt64|ReadUint64|ReadBuffer|ReadRawData|"
    r"ReadParcelable|ReadFileDescriptor|ReadCString|Unmarshalling|getIntent|getData|"
    r"getDataString|getStringExtra|getParcelableExtra|getQueryParameter|napi_get_value_\w+|"
    r"GetStringUTFChars|copy_from_user|recv|recvfrom|fread|getenv)\s*\(|"
    r"\$_(?:GET|POST|REQUEST|COOKIE|FILES)\b|\b(?:req|ctx)\.(?:query|body|params)\b)"
)

# ---------------------------------------------------------------------------
# Structural Extraction Patterns (Zero-Dep Fallback)
# ---------------------------------------------------------------------------

# C++ / Java / JS / TS / PHP class & interface headers
_CLASS_HEADER_RE = re.compile(
    r"^[ \t]*(?:(?:public|private|protected|abstract|final|export|default|static|readonly)\s+)*"
    r"(?:class|struct|interface|trait)\s+([A-Za-z_]\w*)"
    r"(?:\s*<[^>{;]{1,80}>)?"
    r"(?:\s*(?::|extends|implements)\s*([^{\n;]{1,240}))?\s*\{",
    re.MULTILINE,
)

# Member field declarations inside class/struct bodies (C++, Java, TS, PHP)
_CPP_JAVA_FIELD_RE = re.compile(
    r"^[ \t]*(?:(?:private|protected|public|static|final|const|mutable|readonly|volatile)\s+)*"
    r"((?:[A-Za-z_]\w*::)*[A-Za-z_]\w*(?:\s*<[^;{}()=\n]{1,60}>)?\s*[*&\[\]]*)\s+"
    r"\$?([A-Za-z_]\w*)\s*(?:=|;|\{)",
    re.MULTILINE,
)
_TS_FIELD_RE = re.compile(
    r"^[ \t]*(?:(?:private|protected|public|readonly|static)\s+)+"
    r"([A-Za-z_]\w*)\s*\??\s*:\s*([A-Za-z_]\w*(?:<[^;=\n]{1,40}>)?)",
    re.MULTILINE,
)

# Function / method definitions across all 4 languages (supports 1-3 char obfuscated ProGuard/R8 names)
_FUNC_DEF_RE = re.compile(
    r"^[ \t]*(?:(?:public|protected|private|static|inline|virtual|final|synchronized|async|export|override|constexpr|explicit|function)\s+)*"
    r"(?:((?:const\s+)?(?:[A-Za-z_]\w*::)*[A-Za-z_]\w*(?:\s*<[^;{}()\n]{1,50}>)?\s*[*&\[\]]*)\s+)?"
    r"(?:([A-Za-z_]\w*)::)?([A-Za-z_]\w*)\s*\(([^;{}]{0,360})\)"
    r"(?:\s*:\s*([A-Za-z_]\w*(?:<[^;{\n]{1,40}>)?))?"
    r"[^{;]{0,60}\{",
    re.MULTILINE,
)

# Local variable declarations (C++, Java, TS, JS/PHP `new Type()`, `auto x = Factory()`)
_LOCAL_TYPED_DECL_RE = re.compile(
    r"(?:^|[;\n{])[ \t]*(?:(?:const|final|static|auto|var|let)\s+)*"
    r"((?:[A-Za-z_]\w*::)*[A-Za-z_]\w*(?:\s*<[^;{}()=\n]{1,50}>)?\s*[*&]*)\s+"
    r"([A-Za-z_]\w*)\s*(?:=|;|\()"
)
_LOCAL_NEW_ASSIGN_RE = re.compile(
    r"\$?([A-Za-z_]\w*)\s*=\s*(?:new\s+|std::make_shared<|std::make_unique<|sptr<|DelayedSingleton<)"
    r"((?:[A-Za-z_]\w*::)*[A-Za-z_]\w*)"
)
_LOCAL_TS_DECL_RE = re.compile(
    r"\b(?:const|let|var)\s+([A-Za-z_]\w*)\s*:\s*([A-Za-z_]\w*)"
)
_LOCAL_CALL_ASSIGN_RE = re.compile(
    r"(?:^|[;\n{])[ \t]*(?:(?:const|auto|var|let|final)\s+)*\$?([A-Za-z_]\w*)\s*=\s*"
    r"(?:[A-Za-z_]\w*(?:::|->|\.))?([A-Za-z_]\w{3,})\s*\("
)

# Qualified call expression: captures optional receiver + operator + method + args (supports 1-3 char obfuscated methods)
_QUALIFIED_CALL_RE = re.compile(
    r"(?:(\$?[A-Za-z_]\w*(?:\(\))?)\s*(->|\.|::)\s*)?\b([A-Za-z_]\w*)\s*\(([^)\n]{0,220})\)"
)

_NON_CALL_KEYWORDS: frozenset[str] = frozenset(
    {
        "if", "for", "while", "switch", "catch", "return", "sizeof", "typeof", "new",
        "delete", "throw", "static_cast", "reinterpret_cast", "const_cast", "dynamic_cast",
        "get", "set", "add", "put", "run", "log", "str", "len", "map", "max", "min",
        "HILOG_INFO", "HILOG_ERROR", "HILOG_WARN", "HILOG_DEBUG",
        "APP_LOGI", "APP_LOGE", "APP_LOGW", "APP_LOGD", "LOGI", "LOGE", "LOGW", "LOGD",
        "MEDIA_LOGI", "MEDIA_LOGE", "MEDIA_LOGW", "MEDIA_LOGD", "CHECK_AND_RETURN_RET_LOG",
    }
)
_FIELD_WRITE_RE = re.compile(
    r"(?:(?:this\s*(?:\.|->)\s*)([A-Za-z_]\w*)|\b(m[A-Z][A-Za-z0-9_]*|[a-z][A-Za-z0-9_]+_)\b)\s*=\s*([^\n;]+)"
)
_PREFIX_ASSIGN_RE = re.compile(
    r"(?:(?:final\s+)?(?:const|let|var|auto|[\w:<>*&\s\[\]]+?)\s+)?"
    r"\$?([A-Za-z_]\w*)\s*=\s*([^\n;]+)"
)


def _strip_comments_preserve_lines(text: str) -> str:
    """Replace // and /* */ comments with spaces/newlines while keeping exact line numbers."""
    def _repl(m: re.Match[str]) -> str:
        s = m.group(0)
        return "\n" * s.count("\n")

    return _COMMENT_RE.sub(_repl, text)


def _find_matching_brace(text: str, open_idx: int, max_scan: int = 16000) -> int:
    """Find closing `}` for the `{` at `open_idx`, ignoring quoted strings."""
    depth = 0
    in_q = ""
    esc = False
    limit = min(len(text), open_idx + max_scan)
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
        if ch in ('"', "'", "`"):
            in_q = ch
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return i
    return limit


def _parse_parent_types(clause: str, self_name: str) -> list[str]:
    parents: list[str] = []
    if not clause:
        return parents
    cleaned = re.sub(r"\b(?:public|private|protected|virtual|extends|implements)\b", ",", clause)
    for part in cleaned.split(","):
        cand = _unwrap_type_name(part)
        if cand and cand != self_name and cand not in _PRIMITIVE_TYPES and cand not in parents:
            parents.append(cand)
    return parents


def _parse_params(param_str: str) -> list[tuple[str, str]]:
    """Parse parameter list into `[(unwrapped_type, param_name), ...]`."""
    out: list[tuple[str, str]] = []
    s = param_str.strip()
    if not s or s == "void":
        return out
    parts: list[str] = []
    cur: list[str] = []
    depth = 0
    for ch in s:
        if ch in "<([":
            depth += 1
            cur.append(ch)
        elif ch in ">)]":
            depth = max(0, depth - 1)
            cur.append(ch)
        elif ch == "," and depth == 0:
            parts.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    if cur:
        parts.append("".join(cur).strip())

    for p in parts:
        p = p.split("=")[0].strip()
        if not p:
            continue
        # TypeScript style: `name: Type`
        if ":" in p and "::" not in p:
            lhs, rhs = p.split(":", 1)
            pname = lhs.strip().rstrip("?").lstrip(".")
            ptype = _unwrap_type_name(rhs)
            if pname:
                out.append((ptype, pname))
            continue
        # C++ / Java / PHP style: `const std::string &path` or `AuthSvc $auth`
        tokens = p.replace("*", " * ").replace("&", " & ").split()
        if not tokens:
            continue
        pname = tokens[-1].lstrip("$*&")
        ptype_raw = " ".join(tokens[:-1])
        ptype = _unwrap_type_name(ptype_raw)
        if pname and re.match(r"^[A-Za-z_]\w*$", pname):
            out.append((ptype, pname))
    return out


def _split_args(arg_str: str) -> list[str]:
    parts: list[str] = []
    cur: list[str] = []
    in_q = ""
    depth = 0
    for ch in arg_str:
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
    return [x for x in parts if x]


# ---------------------------------------------------------------------------
# Symbol Table Data Structures
# ---------------------------------------------------------------------------

@dataclass(slots=True)
class MethodEntry:
    symbol: str
    class_name: str
    method_name: str
    file_path: str
    start_line: int
    end_line: int
    return_type: str
    params: list[tuple[str, str]]  # (type_name, param_name)
    body: str


@dataclass(slots=True)
class TypedCallSite:
    caller_symbol: str
    caller_class: str
    file_path: str
    line: int
    receiver: str
    op: str
    resolved_types: list[str]
    method_name: str
    arg_str: str
    args: list[str]
    prefix: str


@dataclass
class RepoSymbolTable:
    """Repo-wide AST/structural symbol, inheritance, field-type & call-site table."""

    engine: str = "structural-fallback"
    tree_sitter_files: int = 0
    total_files_indexed: int = 0
    files_truncated: int = 0
    class_parents: dict[str, list[str]] = field(default_factory=dict)
    class_subclasses: dict[str, set[str]] = field(default_factory=dict)
    class_fields: dict[str, dict[str, str]] = field(default_factory=dict)
    methods_by_name: dict[str, list[MethodEntry]] = field(default_factory=dict)
    methods_by_class: dict[str, dict[str, list[MethodEntry]]] = field(default_factory=dict)
    method_return_types: dict[str, str] = field(default_factory=dict)
    glue_callees: dict[str, set[str]] = field(default_factory=dict)
    validator_names: set[str] = field(default_factory=set)
    file_texts: dict[str, str] = field(default_factory=dict)
    _lower_class_map: dict[str, str] = field(default_factory=dict)
    _concrete_cache: dict[str, set[str]] = field(default_factory=dict)
    _ancestors_cache: dict[str, set[str]] = field(default_factory=dict)
    _callers_of_method: dict[str, list[TypedCallSite]] | None = None
    _by_symbol_cache: dict[str, MethodEntry] | None = field(default=None, repr=False)
    _rust_raw_methods: list[dict[str, Any]] | None = field(default=None, repr=False)
    _rust_raw_rev_sites: dict[str, list[dict[str, Any]]] | None = field(default=None, repr=False)
    _rust_taint_token: int = field(default=0, repr=False)
    _rust_taint_cached_token: int = field(default=0, repr=False)
    _rust_android_flows_cache: dict[str, Any] | None = field(default=None, repr=False)

    def get_ancestors(self, class_name: str) -> set[str]:
        """Return transitive superclasses/interfaces of `class_name` (including itself)."""
        if not class_name:
            return set()
        if class_name in self._ancestors_cache:
            return self._ancestors_cache[class_name]
        visited: set[str] = {class_name}
        q = deque([class_name])
        while q:
            cur = q.popleft()
            for p in self.class_parents.get(cur, ()):
                if p not in visited:
                    visited.add(p)
                    q.append(p)
        self._ancestors_cache[class_name] = visited
        return visited

    def resolve_concrete_implementations(
        self,
        type_name: str,
        *,
        exclude_proxies: bool = True,
    ) -> set[str]:
        """Return `type_name` plus all transitive subclasses/implementations."""
        if not type_name:
            return set()
        if type_name not in self._concrete_cache:
            visited: set[str] = {type_name}
            q = deque([type_name])
            while q:
                cur = q.popleft()
                for sub in self.class_subclasses.get(cur, ()):
                    if sub not in visited:
                        visited.add(sub)
                        q.append(sub)
            self._concrete_cache[type_name] = visited
        all_types = self._concrete_cache[type_name]
        if exclude_proxies:
            non_proxies = {t for t in all_types if not t.endswith("Proxy")}
            if non_proxies:
                return non_proxies
        return set(all_types)

    def lookup_field_type(self, class_name: str, field_name: str) -> str:
        """Resolve member field type across `class_name` and its ancestors."""
        if not class_name or not field_name:
            return ""
        for anc in self.get_ancestors(class_name):
            ft = self.class_fields.get(anc, {}).get(field_name)
            if ft:
                return ft
        return ""

    def infer_local_var_types(
        self,
        code: str,
        enclosing_class: str = "",
        params: list[tuple[str, str]] | None = None,
    ) -> dict[str, str]:
        """Infer variable -> unwrapped type mapping within a function snippet."""
        vtypes: dict[str, str] = {}
        if enclosing_class:
            vtypes["this"] = enclosing_class
            vtypes["self"] = enclosing_class

        # 1. Parameter types (from explicit list or parsed from function header line)
        if params:
            for pt, pn in params:
                if pt and pt not in _PRIMITIVE_TYPES:
                    vtypes[pn] = pt
        else:
            first_brace = code.find("{")
            header = code[:first_brace] if first_brace > 0 else code[:260]
            pm = re.search(r"\(([^()]{1,300})\)", header)
            if pm:
                for pt, pn in _parse_params(pm.group(1)):
                    if pt and pt not in _PRIMITIVE_TYPES:
                        vtypes[pn] = pt

        # 2. Explicit typed local declarations (`ZipFile zip;`, `sptr<IBundleMgr> mgr = ...`)
        for m in _LOCAL_TYPED_DECL_RE.finditer(code):
            t = _unwrap_type_name(m.group(1))
            vn = m.group(2)
            if t and t not in _PRIMITIVE_TYPES and vn not in _PRIMITIVE_TYPES:
                vtypes[vn] = t

        # 3. `new Type(...)` / `make_shared<Type>` / `DelayedSingleton<Type>`
        for m in _LOCAL_NEW_ASSIGN_RE.finditer(code):
            vn = m.group(1)
            t = _unwrap_type_name(m.group(2))
            if t and t not in _PRIMITIVE_TYPES:
                vtypes[vn] = t

        # 4. TypeScript local type annotations (`const svc: AuthService = ...`)
        for m in _LOCAL_TS_DECL_RE.finditer(code):
            vn = m.group(1)
            t = _unwrap_type_name(m.group(2))
            if t and t not in _PRIMITIVE_TYPES:
                vtypes[vn] = t

        # 5. Factory return types (`auto mgr = GetDataMgr();`)
        for m in _LOCAL_CALL_ASSIGN_RE.finditer(code):
            vn = m.group(1)
            fn = m.group(2)
            if vn not in vtypes:
                rt = self.method_return_types.get(fn, "")
                if rt and rt not in _PRIMITIVE_TYPES:
                    vtypes[vn] = rt

        return vtypes

    def resolve_receiver_types(
        self,
        receiver: str,
        op: str,
        enclosing_class: str,
        local_vars: dict[str, str],
        *,
        exclude_proxies: bool = True,
    ) -> list[str]:
        """Resolve a call receiver expression to concrete candidate class names."""
        recv = receiver.strip().lstrip("$")
        if not recv:
            # Bare call inside a class -> enclosing class + ancestors + concrete subclasses
            if enclosing_class:
                cands = self.get_ancestors(enclosing_class) | self.resolve_concrete_implementations(
                    enclosing_class, exclude_proxies=exclude_proxies
                )
                return sorted(cands)
            return []

        # Static/scope qualifier (`ZipFile::Unzip`, `BundleUtil.write`)
        if op == "::" or (recv[0].isupper() and recv in self.methods_by_class):
            base_t = _unwrap_type_name(recv)
            if base_t in self.class_subclasses or base_t in self.class_parents or base_t in self.methods_by_class:
                return sorted(self.resolve_concrete_implementations(base_t, exclude_proxies=exclude_proxies))
            return [base_t] if base_t else []

        # `this->foo()` / `self::foo()`
        if recv in {"this", "self", "super"} and enclosing_class:
            cands = self.get_ancestors(enclosing_class) | self.resolve_concrete_implementations(
                enclosing_class, exclude_proxies=exclude_proxies
            )
            return sorted(cands)

        # Method-call receiver like `GetDataMgr()->Install(...)`
        if recv.endswith("()"):
            fn_name = recv[:-2]
            rt = self.method_return_types.get(fn_name, "")
            if rt and rt not in _PRIMITIVE_TYPES:
                return sorted(self.resolve_concrete_implementations(rt, exclude_proxies=exclude_proxies))
            return []

        # Local var or param type
        vtype = local_vars.get(recv, "")
        if not vtype and enclosing_class:
            # Member field on enclosing class or superclass
            vtype = self.lookup_field_type(enclosing_class, recv)
        if not vtype:
            # O(1) case-insensitive match of receiver stem (`zipFile_` -> `ZipFile`) against known classes
            stem = recv.rstrip("_").lstrip("m_")
            if len(stem) >= 4:
                if not self._lower_class_map and self.methods_by_class:
                    self._lower_class_map = {k.lower(): k for k in self.methods_by_class}
                vtype = self._lower_class_map.get(stem.lower(), "")

        if vtype and vtype not in _PRIMITIVE_TYPES:
            return sorted(self.resolve_concrete_implementations(vtype, exclude_proxies=exclude_proxies))
        return []

    def extract_typed_calls_from_code(
        self,
        code: str,
        enclosing_class: str = "",
        params: list[tuple[str, str]] | None = None,
    ) -> list[tuple[str, list[str], str]]:
        """Return `[(method_name, resolved_class_candidates, op), ...]` for calls inside `code`."""
        local_vars = self.infer_local_var_types(code, enclosing_class, params)
        calls: list[tuple[str, list[str], str]] = []
        seen: set[tuple[str, tuple[str, ...]]] = set()
        for m in _QUALIFIED_CALL_RE.finditer(code):
            recv = m.group(1) or ""
            op = m.group(2) or ""
            mname = m.group(3)
            if mname in _NON_CALL_KEYWORDS or mname in _PRIMITIVE_TYPES:
                continue
            rtypes = self.resolve_receiver_types(recv, op, enclosing_class, local_vars)
            # Short obfuscated names (1-3 chars like `a()`, `b()`) require an explicit resolved receiver type
            if len(mname) < 4 and (not rtypes or (not recv and not any(mname in self.methods_by_class.get(rt, {}) for rt in rtypes))):
                continue
            key = (mname, tuple(rtypes[:6]))
            if key not in seen:
                seen.add(key)
                calls.append((mname, rtypes, op))
        return calls

    def build_reverse_typed_callsite_index(self) -> dict[str, list[TypedCallSite]]:
        """Lazily build `callee_method_name -> [TypedCallSite, ...]` across all repo methods."""
        if self._callers_of_method is not None:
            return self._callers_of_method

        rev: dict[str, list[TypedCallSite]] = {}
        for mlist in self.methods_by_name.values():
            for meth in mlist:
                # Skip client proxies as taint-forwarding server callers
                if meth.class_name.endswith("Proxy"):
                    continue
                body = meth.body
                if not body:
                    continue
                local_vars = self.infer_local_var_types(body, meth.class_name, meth.params)
                lines = body.splitlines()
                for idx, line in enumerate(lines):
                    for cm in _QUALIFIED_CALL_RE.finditer(line):
                        mname = cm.group(3)
                        if mname in _NON_CALL_KEYWORDS or mname in _PRIMITIVE_TYPES:
                            continue
                        if mname == meth.method_name and (cm.group(1) or "") in {"", "this", "self"}:
                            continue
                        if mname not in self.methods_by_name:
                            continue
                        recv = cm.group(1) or ""
                        op = cm.group(2) or ""
                        rtypes = self.resolve_receiver_types(recv, op, meth.class_name, local_vars)
                        if len(mname) < 4 and (not rtypes or (not recv and not any(mname in self.methods_by_class.get(rt, {}) for rt in rtypes))):
                            continue
                        bucket = rev.setdefault(mname, [])
                        if len(bucket) >= 24:
                            continue
                        win_start = max(0, idx - 14)
                        prefix = "\n".join(lines[win_start:idx]) + "\n" + line[: cm.start()]
                        bucket.append(
                            TypedCallSite(
                                caller_symbol=meth.symbol,
                                caller_class=meth.class_name,
                                file_path=meth.file_path,
                                line=meth.start_line + idx,
                                receiver=recv,
                                op=op,
                                resolved_types=rtypes,
                                method_name=mname,
                                arg_str=cm.group(4),
                                args=_split_args(cm.group(4)),
                                prefix=prefix,
                            )
                        )
        self._callers_of_method = rev
        return rev

    def trace_multihop_taint_chains(
        self,
        target_class: str,
        target_method: str,
        *,
        max_hops: int = 4,
        non_exported_classes: set[str] | None = None,
    ) -> list[list[str]]:
        """Trace up to `max_hops` backward caller chains from untrusted sources into `target`.

        Handles both direct parameter forwarding (`f(x) -> g(x)`) and struct/object field
        propagation (`param.path = data.ReadString(); Handle(param); -> Open(param.path)`).
        Returns concrete chains like `[["Entry::OnRemoteRequest", "Mgr::Handle", "Worker::Open"]]`.
        """
        rev = self.build_reverse_typed_callsite_index()
        if self._by_symbol_cache is None:
            bs: dict[str, MethodEntry] = {}
            for mlist in self.methods_by_name.values():
                for me in mlist:
                    bs.setdefault(me.symbol, me)
            self._by_symbol_cache = bs
        by_symbol = self._by_symbol_cache

        target_sym = f"{target_class}::{target_method}" if target_class else target_method
        found_chains: list[list[str]] = []
        # BFS state: (current_class, current_method, tainted_param_indices_or_None, path_from_target_backwards)
        # None means any argument at hop 1 is considered relevant.
        queue: deque[tuple[str, str, set[int] | None, list[str]]] = deque(
            [(target_class, target_method, None, [target_sym])]
        )
        visited_states: set[tuple[str, str]] = {(target_class, target_method)}

        while queue and len(found_chains) < 3:
            cur_cls, cur_meth, needed_pidxs, path = queue.popleft()
            if len(path) - 1 >= max_hops:
                continue

            sites = rev.get(cur_meth, [])
            is_short_meth = len(cur_meth) < 4
            for site in sites:
                # Type compatibility check: required strictly for short obfuscated names, and always enforced when resolved
                if is_short_meth and not site.resolved_types:
                    continue
                if site.resolved_types and cur_cls:
                    allowed = set(site.resolved_types)
                    ancs = self.get_ancestors(cur_cls)
                    if not (allowed & ancs) and cur_cls not in allowed:
                        continue
                if site.caller_symbol in path:
                    continue

                caller_entry = by_symbol.get(site.caller_symbol)
                if caller_entry is None:
                    continue
                # Skip explicitly unexported / debug-gated Android components as external taint origins
                non_exp = non_exported_classes or set()
                caller_outer = caller_entry.class_name.split("$", 1)[0] if caller_entry.class_name else ""
                caller_is_unexported = bool(
                    non_exp
                    and (
                        caller_entry.class_name in non_exp
                        or caller_outer in non_exp
                    )
                )

                # Determine which passed arguments correspond to needed_pidxs
                if needed_pidxs is None:
                    checked_args = site.args
                else:
                    checked_args = [
                        site.args[i] for i in needed_pidxs if 0 <= i < len(site.args)
                    ]
                if not checked_args:
                    continue

                caller_param_names = {pn: idx for idx, (_, pn) in enumerate(caller_entry.params)}
                # Forward local taint & return-value helper propagation within the call-site prefix
                # (e.g., `Intent it = getIntent(); String u = Helper.extractUrl(it); sink(u);`)
                prefix_tainted_vars: set[str] = set()
                prefix_param_sources: dict[str, set[int]] = {}
                for pam in _PREFIX_ASSIGN_RE.finditer(site.prefix):
                    lhs_v = pam.group(1)
                    rhs_v = pam.group(2)
                    if lhs_v in _PRIMITIVE_TYPES:
                        continue
                    if not caller_is_unexported and (
                        _UNTRUSTED_SOURCE_RE.search(rhs_v)
                        or any(re.search(rf"\b{re.escape(tv)}\b", rhs_v) for tv in prefix_tainted_vars)
                    ):
                        prefix_tainted_vars.add(lhs_v)
                    else:
                        derived_pidxs: set[int] = set()
                        for pn, pidx in caller_param_names.items():
                            if re.search(rf"\b{re.escape(pn)}\b", rhs_v):
                                derived_pidxs.add(pidx)
                        for lv, lpidxs in prefix_param_sources.items():
                            if re.search(rf"\b{re.escape(lv)}\b", rhs_v):
                                derived_pidxs.update(lpidxs)
                        if derived_pidxs:
                            prefix_param_sources[lhs_v] = derived_pidxs

                next_param_idxs: set[int] = set()
                direct_taint_hit = False

                for arg in checked_args:
                    if not caller_is_unexported and _UNTRUSTED_SOURCE_RE.search(arg):
                        direct_taint_hit = True
                        break
                    # Extract base identifier (handles `path`, `&path`, `param.path`, `info->bundleName`, `path.c_str()`)
                    bm = re.match(r"^(?:&|\*)?\$?([A-Za-z_]\w*)", arg.strip())
                    if not bm:
                        continue
                    base_var = bm.group(1)
                    if not caller_is_unexported and base_var in prefix_tainted_vars:
                        direct_taint_hit = True
                        break
                    if base_var in prefix_param_sources:
                        next_param_idxs.update(prefix_param_sources[base_var])
                    # Check if `base_var` or `base_var.field` / `base_var->field` was assigned from an untrusted source in caller
                    assign_pat = re.compile(
                        rf"\b{re.escape(base_var)}(?:(?:\.|->)[A-Za-z_]\w*)?\s*=\s*([^\n;]+)"
                    )
                    for rhs in assign_pat.findall(site.prefix):
                        if not caller_is_unexported and (
                            _UNTRUSTED_SOURCE_RE.search(rhs)
                            or any(re.search(rf"\b{re.escape(tv)}\b", rhs) for tv in prefix_tainted_vars)
                        ):
                            direct_taint_hit = True
                            break
                        # Also propagate through 1 local alias (`auto x = param.field;` -> base `param`)
                        rm = re.match(r"^(?:&|\*)?\$?([A-Za-z_]\w*)", rhs.strip())
                        if rm and rm.group(1) in caller_param_names:
                            next_param_idxs.add(caller_param_names[rm.group(1)])
                    if direct_taint_hit:
                        break
                    # Check if `base_var` was populated via out-param read (`data.ReadString(base_var)`)
                    if not caller_is_unexported and re.search(
                        rf"\b(?:ReadString|ReadUint32|ReadInt32|ReadParcelable|Unmarshalling)\s*\([^)\n]*\b{re.escape(base_var)}\b",
                        site.prefix,
                    ):
                        direct_taint_hit = True
                        break
                    # Check if `base_var` is a parameter of caller -> continue backward hop!
                    if base_var in caller_param_names:
                        next_param_idxs.add(caller_param_names[base_var])

                new_path = path + [site.caller_symbol]
                if direct_taint_hit:
                    found_chains.append(list(reversed(new_path)))
                    if len(found_chains) >= 3:
                        break
                elif next_param_idxs:
                    st_key = (caller_entry.class_name, caller_entry.method_name)
                    if st_key not in visited_states:
                        visited_states.add(st_key)
                        queue.append(
                            (caller_entry.class_name, caller_entry.method_name, next_param_idxs, new_path)
                        )

        return found_chains

    def batch_trace_multihop_taint_chains(
        self,
        targets: list[tuple[str, str]],
        *,
        max_hops: int = 4,
        non_exported_classes: set[str] | None = None,
    ) -> dict[tuple[str, str], list[list[str]]]:
        """Batch multi-hop taint tracing offloaded to multi-core Rust when active."""
        if not targets:
            return {}
        dedup_targets = list(dict.fromkeys(targets))
        if self._rust_raw_methods is not None and self._rust_raw_rev_sites is not None:
            req_targets = [
                {"key": f"{cls}::{meth}", "target_class": cls, "target_method": meth}
                for cls, meth in dedup_targets
            ]
            if not self._rust_taint_token:
                self._rust_taint_token = ((id(self) ^ (len(self._rust_raw_methods) << 16)) & 0x7FFFFFFFFFFFFFFF) or 1
            use_cached = (self._rust_taint_cached_token == self._rust_taint_token)
            r_chains = rust_trace_taint_chains(
                [] if use_cached else self._rust_raw_methods,
                {} if use_cached else self._rust_raw_rev_sites,
                {} if use_cached else self.class_parents,
                sorted(non_exported_classes or ()),
                req_targets,
                max_hops=max_hops,
                graph_token=self._rust_taint_token,
                use_cached_graph=use_cached,
            )
            if r_chains is not None:
                self._rust_taint_cached_token = self._rust_taint_token
            if r_chains is not None:
                out: dict[tuple[str, str], list[list[str]]] = {}
                for cls, meth in dedup_targets:
                    hit = r_chains.get(f"{cls}::{meth}")
                    if hit:
                        out[(cls, meth)] = hit
                return out

        return {
            (cls, meth): self.trace_multihop_taint_chains(
                cls, meth, max_hops=max_hops, non_exported_classes=non_exported_classes
            )
            for cls, meth in dedup_targets
        }

    def find_class_field_taint_links(
        self,
        nodes: list[Any],
        entry_node_ids: set[str],
        non_exported_classes: set[str] | None = None,
    ) -> list[tuple[Any, Any, str]]:
        """Detect cross-method member-field taint flows within the same class or subclass.

        Example: `MainActivity.onCreate` writes `this.mUrl = getIntent().getStringExtra("url")`,
        and sibling lifecycle method `MainActivity.initWebView` passes `mUrl` to `loadUrl(mUrl)`.
        Returns `[(writer_node, reader_node, field_name), ...]`.
        """
        non_exp = non_exported_classes or set()
        by_outer_class: dict[str, list[Any]] = {}
        for n in nodes:
            if not n.class_name:
                continue
            outer = n.class_name.split("$", 1)[0]
            by_outer_class.setdefault(outer, []).append(n)

        links: list[tuple[Any, Any, str]] = []
        seen_links: set[tuple[str, str, str]] = set()
        for outer_cls, grp in by_outer_class.items():
            if len(grp) < 2 or outer_cls in non_exp or outer_cls.endswith("Proxy"):
                continue
            known_fields = set(self.class_fields.get(outer_cls, {}).keys())
            tainted_field_writers: dict[str, list[Any]] = {}

            for w in grp:
                if w.node_id not in entry_node_ids:
                    continue
                if w.context.get("debug_only_gate") or w.context.get("is_client_proxy"):
                    continue
                # Find local tainted vars in writer first (1-hop)
                w_tainted: set[str] = set()
                for pam in _PREFIX_ASSIGN_RE.finditer(w.snippet):
                    if _UNTRUSTED_SOURCE_RE.search(pam.group(2)):
                        w_tainted.add(pam.group(1))
                for fwm in _FIELD_WRITE_RE.finditer(w.snippet):
                    fname = fwm.group(1) or fwm.group(2) or ""
                    rhs = fwm.group(3) or ""
                    if not fname or len(fname) < 2 or fname in _PRIMITIVE_TYPES:
                        continue
                    # Accept `this.field = ...`, known class fields, or `mField`/`field_` naming conventions
                    is_explicit_this = fwm.group(1) is not None
                    if not is_explicit_this and fname not in known_fields and not (fname.startswith("m") and len(fname) >= 3 and fname[1].isupper()) and not fname.endswith("_"):
                        continue
                    if _UNTRUSTED_SOURCE_RE.search(rhs) or (
                        w_tainted and bool(set(re.findall(r"\b[A-Za-z_]\w*\b", rhs)) & w_tainted)
                    ):
                        tainted_field_writers.setdefault(fname, []).append(w)

            if not tainted_field_writers:
                continue

            field_read_res = {
                fname: re.compile(rf"\b(?:this\s*(?:\.|->)\s*)?{re.escape(fname)}\b(?!\s*=[^=])")
                for fname in tainted_field_writers
            }
            for r in grp:
                if r.context.get("debug_only_gate") or r.context.get("is_client_proxy"):
                    continue
                r_sink_vars = set((r.causal_analysis or {}).get("sink_vars") or [])
                r_snip = r.snippet
                for fname, writers in tainted_field_writers.items():
                    # Check if reader consumes `fname` (as a sink arg or read expression)
                    if fname in r_sink_vars or (fname in r_snip and field_read_res[fname].search(r_snip)):
                        for w in writers:
                            if w.node_id == r.node_id:
                                continue
                            lk = (w.node_id, r.node_id, fname)
                            if lk not in seen_links:
                                seen_links.add(lk)
                                links.append((w, r, fname))
        return links

    def summary_dict(self) -> dict[str, Any]:
        ifaces_with_impls = sum(1 for subs in self.class_subclasses.values() if subs)
        total_fields = sum(len(f) for f in self.class_fields.values())
        total_methods = sum(len(m) for m in self.methods_by_name.values())
        return {
            "engine": self.engine,
            "tree_sitter_files": self.tree_sitter_files,
            "files_indexed": self.total_files_indexed,
            "files_truncated": self.files_truncated,
            "classes_indexed": len(set(self.class_parents) | set(self.class_fields) | set(self.methods_by_class)),
            "interfaces_or_bases_with_subclasses": ifaces_with_impls,
            "typed_fields_indexed": total_fields,
            "methods_indexed": total_methods,
        }


# ---------------------------------------------------------------------------
# Single-Pass Repo Symbol Table Builder
# ---------------------------------------------------------------------------

def build_repo_symbol_table(
    source_root: Path,
    rel_files: list[str],
    *,
    max_files_scan: int = 100_000,
    max_file_bytes: int = 512_000,
) -> RepoSymbolTable:
    """Build `RepoSymbolTable` in one single pass over repository files.

    Uses `tree-sitter` AST extraction whenever the grammar for a file's language is
    installed; otherwise uses the comment-stripped zero-dependency structural parser.
    Also caches read file texts inside `table.file_texts` so downstream passes (CEGAR,
    constant-caller disproof) avoid redundant disk I/O.
    """
    table = RepoSymbolTable()
    if not rel_files:
        return table
    if len(rel_files) > max_files_scan:
        table.files_truncated = len(rel_files) - max_files_scan

    # Fast path: 32-core Rayon native Rust parallel indexer (if hnuhound_core library is compiled)
    rust_info = get_rust_backend_info()
    if rust_info is not None:
        r_data = rust_index_repo(
            source_root,
            rel_files[:max_files_scan],
            max_file_bytes=max_file_bytes,
            build_reverse_callsites=True,
        )
        if r_data is not None and "methods" in r_data:
            threads = rust_info.get("threads", 1)
            table.tree_sitter_files = int(r_data.get("tree_sitter_files", 0))
            if rust_info.get("ast") == "tree-sitter" or table.tree_sitter_files > 0:
                table.engine = f"rust-tree-sitter-rayon({threads}t)"
            else:
                table.engine = f"rust-rayon({threads}t)"
            table.total_files_indexed = int(r_data.get("files_indexed", 0))
            for cname, ps in (r_data.get("class_parents") or {}).items():
                table.class_parents[cname] = list(ps)
                for p in ps:
                    table.class_subclasses.setdefault(p, set()).add(cname)
            for cname, fdict in (r_data.get("class_fields") or {}).items():
                table.class_fields[cname] = dict(fdict)
            table.method_return_types = dict(r_data.get("method_return_types") or {})
            for fn_k, callees in (r_data.get("glue_callees") or {}).items():
                table.glue_callees[fn_k] = set(callees)
            table.validator_names = set(r_data.get("validator_names") or [])
            table._rust_raw_methods = r_data.get("methods") or []
            table._rust_raw_rev_sites = r_data.get("reverse_callsites") or {}
            for m in r_data.get("methods") or []:
                entry = MethodEntry(
                    symbol=m["symbol"],
                    class_name=m["class_name"],
                    method_name=m["method_name"],
                    file_path=m["file_path"],
                    start_line=int(m["start_line"]),
                    end_line=int(m["end_line"]),
                    return_type=m.get("return_type", ""),
                    params=[(p[0], p[1]) for p in (m.get("params") or [])],
                    body="",
                )
                table.methods_by_name.setdefault(entry.method_name, []).append(entry)
                table.methods_by_class.setdefault(entry.class_name, {}).setdefault(entry.method_name, []).append(entry)
            table._lower_class_map = {k.lower(): k for k in table.methods_by_class}

            rev_map: dict[str, list[TypedCallSite]] = {}
            for callee_m, slist in (r_data.get("reverse_callsites") or {}).items():
                rev_map[callee_m] = [
                    TypedCallSite(
                        caller_symbol=s["caller_symbol"],
                        caller_class=s["caller_class"],
                        file_path=s["file_path"],
                        line=int(s["line"]),
                        receiver=s["receiver"],
                        op=s["op"],
                        resolved_types=list(s.get("resolved_types") or []),
                        method_name=s["method_name"],
                        arg_str=s["arg_str"],
                        args=list(s.get("args") or []),
                        prefix=s["prefix"],
                    )
                    for s in slist
                ]
            table._callers_of_method = rev_map
            return table

    root = source_root.resolve() if source_root.is_dir() else source_root.parent.resolve()
    ts_used_any = False

    for rel in rel_files[:max_files_scan]:
        fpath = root / rel
        lang = _EXT_TO_LANG.get(fpath.suffix.lower(), "")
        if not lang:
            continue
        try:
            if not fpath.is_file() or fpath.stat().st_size > max_file_bytes:
                continue
            raw_text = fpath.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

        table.total_files_indexed += 1
        table.file_texts[rel] = raw_text
        clean_text = _strip_comments_preserve_lines(raw_text)

        # 1. Try tree-sitter AST first if grammar is installed for this language
        ts_summary = extract_ast_file_summary(raw_text, lang)
        class_spans: list[tuple[int, int, str]] = []  # (start_line, end_line, class_name)

        if ts_summary is not None:
            ts_used_any = True
            table.tree_sitter_files += 1
            for ci in ts_summary.classes:
                class_spans.append((ci.start_line, ci.end_line, ci.name))
                if ci.parents:
                    existing = table.class_parents.setdefault(ci.name, [])
                    for p in ci.parents:
                        if p not in existing:
                            existing.append(p)
                        table.class_subclasses.setdefault(p, set()).add(ci.name)
                if ci.fields:
                    table.class_fields.setdefault(ci.name, {}).update(ci.fields)
        else:
            # Structural zero-dependency class, inheritance & member field extraction
            for cm in _CLASS_HEADER_RE.finditer(clean_text):
                cname = cm.group(1)
                if cname in _PRIMITIVE_TYPES:
                    continue
                open_brace = cm.end() - 1
                close_brace = _find_matching_brace(clean_text, open_brace, max_scan=20000)
                s_line = clean_text.count("\n", 0, cm.start()) + 1
                e_line = clean_text.count("\n", 0, close_brace) + 1
                class_spans.append((s_line, e_line, cname))

                parents = _parse_parent_types(cm.group(2) or "", cname)
                if parents:
                    existing = table.class_parents.setdefault(cname, [])
                    for p in parents:
                        if p not in existing:
                            existing.append(p)
                        table.class_subclasses.setdefault(p, set()).add(cname)

                cls_body = clean_text[open_brace + 1 : close_brace]
                fdict = table.class_fields.setdefault(cname, {})
                for fm in _CPP_JAVA_FIELD_RE.finditer(cls_body):
                    ftype = _unwrap_type_name(fm.group(1))
                    fname = fm.group(2)
                    if ftype and ftype not in _PRIMITIVE_TYPES and fname not in _PRIMITIVE_TYPES:
                        fdict[fname] = ftype
                if lang in {"ts", "js"}:
                    for fm in _TS_FIELD_RE.finditer(cls_body):
                        fname = fm.group(1)
                        ftype = _unwrap_type_name(fm.group(2))
                        if ftype and ftype not in _PRIMITIVE_TYPES:
                            fdict[fname] = ftype

        # 2. Extract all function/method definitions (with signatures, return types & bodies)
        for fm in _FUNC_DEF_RE.finditer(clean_text):
            mname = fm.group(3)
            if mname in _NON_CALL_KEYWORDS or mname in _PRIMITIVE_TYPES:
                continue
            open_brace = fm.end() - 1
            close_brace = _find_matching_brace(clean_text, open_brace, max_scan=8000)
            s_line = clean_text.count("\n", 0, fm.start()) + 1
            e_line = clean_text.count("\n", 0, close_brace) + 1

            explicit_cls = fm.group(2) or ""
            enclosing_cls = explicit_cls
            if not enclosing_cls and class_spans:
                # Pick innermost enclosing class span
                for cs, ce, cn in class_spans:
                    if cs <= s_line <= ce:
                        enclosing_cls = cn
            if not enclosing_cls:
                enclosing_cls = Path(rel).stem

            ret_raw = fm.group(1) or fm.group(5) or ""
            ret_type = _unwrap_type_name(ret_raw)
            if ret_type in _PRIMITIVE_TYPES:
                ret_type = ""
            params = _parse_params(fm.group(4) or "")
            body_text = clean_text[fm.start() : min(close_brace + 1, fm.start() + 6000)]

            sym = f"{enclosing_cls}::{mname}" if enclosing_cls else mname
            entry = MethodEntry(
                symbol=sym,
                class_name=enclosing_cls,
                method_name=mname,
                file_path=rel,
                start_line=s_line,
                end_line=e_line,
                return_type=ret_type,
                params=params,
                body=body_text,
            )
            table.methods_by_name.setdefault(mname, []).append(entry)
            table.methods_by_class.setdefault(enclosing_cls, {}).setdefault(mname, []).append(entry)
            if ret_type and mname not in table.method_return_types:
                table.method_return_types[mname] = ret_type

    if ts_used_any:
        table.engine = "tree-sitter" if table.tree_sitter_files == table.total_files_indexed else "hybrid-tree-sitter"
    return table
