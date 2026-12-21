"""Optional tree-sitter AST backend with transparent zero-dependency fallback.

If `tree_sitter` and a language grammar package (e.g. `tree_sitter_cpp`,
`tree_sitter_java`, `tree_sitter_javascript`, `tree_sitter_php`) are installed,
Hnuhound uses exact AST function/method byte spans. Otherwise it falls back
silently to the built-in zero-dependency brace-matching chunker.
"""

from __future__ import annotations

import importlib
from dataclasses import dataclass
from typing import Any

_GRAMMAR_MODULES: dict[str, tuple[str, tuple[str, ...]]] = {
    "cpp": ("tree_sitter_cpp", ("function_definition",)),
    "c": ("tree_sitter_c", ("function_definition",)),
    "java": ("tree_sitter_java", ("method_declaration", "constructor_declaration")),
    "js": ("tree_sitter_javascript", ("function_declaration", "method_definition", "arrow_function")),
    "ts": ("tree_sitter_typescript", ("function_declaration", "method_definition", "arrow_function")),
    "php": ("tree_sitter_php", ("function_definition", "method_declaration")),
}

_PARSER_CACHE: dict[str, Any] = {}


@dataclass(slots=True)
class AstFunctionSpan:
    name: str
    start_byte: int
    end_byte: int
    start_line: int
    end_line: int


@dataclass(slots=True)
class AstClassInfo:
    name: str
    parents: list[str]
    fields: dict[str, str]
    start_line: int
    end_line: int


@dataclass(slots=True)
class AstFileSummary:
    language: str
    classes: list[AstClassInfo]
    functions: list[AstFunctionSpan]
    engine: str = "tree-sitter"


def get_available_ast_languages() -> list[str]:
    """Return list of languages for which optional tree-sitter grammars are installed."""
    avail: list[str] = []
    try:
        importlib.import_module("tree_sitter")
    except ImportError:
        return avail

    for lang, (mod_name, _) in _GRAMMAR_MODULES.items():
        try:
            importlib.import_module(mod_name)
            avail.append(lang)
        except ImportError:
            continue
    return avail


def _get_ts_parser(language: str) -> tuple[Any, tuple[str, ...]] | None:
    if language in _PARSER_CACHE:
        return _PARSER_CACHE[language]

    spec = _GRAMMAR_MODULES.get(language)
    if spec is None:
        _PARSER_CACHE[language] = None
        return None
    mod_name, node_types = spec
    try:
        ts = importlib.import_module("tree_sitter")
        gram = importlib.import_module(mod_name)
        lang_fn = getattr(gram, "language", None) or getattr(gram, "language_typescript", None)
        if lang_fn is None:
            _PARSER_CACHE[language] = None
            return None
        ts_lang = ts.Language(lang_fn())
        parser = ts.Parser(ts_lang)
        _PARSER_CACHE[language] = (parser, node_types)
        return parser, node_types
    except Exception:
        _PARSER_CACHE[language] = None
        return None


def extract_ast_function_spans(text: str, language: str) -> list[AstFunctionSpan] | None:
    """Extract exact function spans via tree-sitter if installed; return None to trigger fallback."""
    entry = _get_ts_parser(language)
    if entry is None:
        return None
    parser, target_types = entry
    raw = text.encode("utf-8", errors="ignore")
    tree = parser.parse(raw)
    spans: list[AstFunctionSpan] = []

    stack = [tree.root_node]
    while stack:
        node = stack.pop()
        if node.type in target_types:
            name_node = node.child_by_field_name("name") or node.child_by_field_name("declarator")
            name = raw[name_node.start_byte : name_node.end_byte].decode("utf-8", errors="ignore").strip() if name_node else ""
            if name:
                spans.append(
                    AstFunctionSpan(
                        name=name.split("(")[0].strip(),
                        start_byte=node.start_byte,
                        end_byte=node.end_byte,
                        start_line=node.start_point[0] + 1,
                        end_line=node.end_point[0] + 1,
                    )
                )
        for child in reversed(node.children):
            stack.append(child)

    spans.sort(key=lambda s: s.start_byte)
    return spans


_CLASS_NODE_TYPES: dict[str, tuple[str, ...]] = {
    "cpp": ("class_specifier", "struct_specifier"),
    "c": ("struct_specifier",),
    "java": ("class_declaration", "interface_declaration", "enum_declaration"),
    "js": ("class_declaration",),
    "ts": ("class_declaration", "interface_declaration"),
    "php": ("class_declaration", "interface_declaration", "trait_declaration"),
}

_FIELD_NODE_TYPES: frozenset[str] = frozenset(
    {
        "field_declaration",
        "property_declaration",
        "public_field_definition",
        "property_signature",
    }
)


def _node_text(raw: bytes, node: Any) -> str:
    return raw[node.start_byte : node.end_byte].decode("utf-8", errors="ignore").strip()


def _unwrap_type_name(raw_type: str) -> str:
    """Unwrap wrappers like `sptr<IFoo>`, `std::shared_ptr<Bar>`, `const Foo *` -> `IFoo`/`Bar`/`Foo`."""
    t = raw_type.strip()
    if not t:
        return ""
    # Strip qualifiers
    for q in ("const ", "volatile ", "static ", "final ", "private ", "protected ", "public ", "readonly ", "struct ", "class "):
        if t.startswith(q):
            t = t[len(q) :].strip()
    # Unwrap smart pointers / generic containers
    if "<" in t and ">" in t:
        outer = t[: t.find("<")].rsplit("::", 1)[-1].strip()
        if outer in {
            "sptr", "wptr", "shared_ptr", "unique_ptr", "weak_ptr", "RefPtr",
            "Optional", "WeakReference", "SoftReference", "AtomicReference",
            "List", "ArrayList", "Set", "Vector", "vector", "list", "set", "deque",
        }:
            inner = t[t.find("<") + 1 : t.rfind(">")].split(",")[0].strip()
            t = inner
        else:
            t = t[: t.find("<")].strip()
    t = t.replace("*", "").replace("&", "").replace("[]", "").replace("?", "").strip()
    t = t.rsplit("::", 1)[-1].rsplit(".", 1)[-1].strip()
    return t


def extract_ast_file_summary(text: str, language: str) -> AstFileSummary | None:
    """Extract classes, inheritance bases, typed fields, and function spans via tree-sitter.

    Returns `None` when the optional tree-sitter grammar is unavailable so `symbol_table.py`
    falls back cleanly to the zero-dependency structural parser.
    """
    entry = _get_ts_parser(language)
    if entry is None:
        return None
    parser, fn_types = entry
    cls_types = _CLASS_NODE_TYPES.get(language, ())
    raw = text.encode("utf-8", errors="ignore")
    tree = parser.parse(raw)

    classes: list[AstClassInfo] = []
    functions: list[AstFunctionSpan] = []

    stack = [tree.root_node]
    while stack:
        node = stack.pop()
        ntype = node.type
        if ntype in cls_types:
            name_n = node.child_by_field_name("name")
            cname = _node_text(raw, name_n) if name_n is not None else ""
            if cname:
                parents: list[str] = []
                fields: dict[str, str] = {}
                for ch in node.children:
                    ct = ch.type
                    if ct in {
                        "base_class_clause", "superclass", "super_interfaces",
                        "extends_interfaces", "class_heritage", "base_clause", "class_interface_clause",
                    }:
                        for sub in ch.children:
                            if sub.type in {"type_identifier", "identifier", "qualified_name", "name", "type_list"}:
                                cand = _unwrap_type_name(_node_text(raw, sub))
                                if cand and cand != cname and cand not in parents:
                                    parents.append(cand)
                    elif ct in {"field_declaration_list", "class_body", "declaration_list", "interface_body"}:
                        for mem in ch.children:
                            if mem.type in _FIELD_NODE_TYPES:
                                tnode = mem.child_by_field_name("type")
                                dnode = mem.child_by_field_name("declarator") or mem.child_by_field_name("name")
                                if tnode is not None and dnode is not None:
                                    ftype = _unwrap_type_name(_node_text(raw, tnode))
                                    fname = _node_text(raw, dnode).split("=")[0].replace("*", "").replace("&", "").lstrip("$").strip()
                                    if ftype and fname and "(" not in fname:
                                        fields[fname] = ftype
                classes.append(
                    AstClassInfo(
                        name=cname,
                        parents=parents,
                        fields=fields,
                        start_line=node.start_point[0] + 1,
                        end_line=node.end_point[0] + 1,
                    )
                )
        elif ntype in fn_types:
            name_node = node.child_by_field_name("name") or node.child_by_field_name("declarator")
            name = _node_text(raw, name_node) if name_node is not None else ""
            if name:
                functions.append(
                    AstFunctionSpan(
                        name=name.split("(")[0].strip(),
                        start_byte=node.start_byte,
                        end_byte=node.end_byte,
                        start_line=node.start_point[0] + 1,
                        end_line=node.end_point[0] + 1,
                    )
                )
        for child in reversed(node.children):
            stack.append(child)

    functions.sort(key=lambda s: s.start_byte)
    return AstFileSummary(language=language, classes=classes, functions=functions, engine="tree-sitter")
