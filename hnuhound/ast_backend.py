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
