"""Pluggable language parser registry for Hnuhound v3.0 frontends.

Allows adding new language frontends (e.g., Go, Rust, C#, Ruby) by registering a
single parser entry without modifying `cli.py` or core pipeline orchestration.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from ..models import SurfaceNode

ParserCallable = Callable[..., list[SurfaceNode]]


@dataclass(frozen=True, slots=True)
class RegisteredParser:
    language: str
    extensions: frozenset[str]
    parser_fn: ParserCallable
    uses_treesitter: bool = True
    description: str = ""


class ParserRegistry:
    """Registry mapping language keys and file extensions to frontend parsers."""

    def __init__(self) -> None:
        self._by_lang: dict[str, RegisteredParser] = {}
        self._by_ext: dict[str, str] = {}

    def register(
        self,
        language: str,
        extensions: set[str] | frozenset[str] | tuple[str, ...],
        parser_fn: ParserCallable,
        *,
        uses_treesitter: bool = True,
        description: str = "",
    ) -> None:
        key = language.strip().lower()
        exts = frozenset(e.lower() if e.startswith(".") else f".{e.lower()}" for e in extensions)
        entry = RegisteredParser(
            language=key,
            extensions=exts,
            parser_fn=parser_fn,
            uses_treesitter=uses_treesitter,
            description=description,
        )
        self._by_lang[key] = entry
        for ext in exts:
            self._by_ext[ext] = key

    def get(self, language: str) -> RegisteredParser | None:
        return self._by_lang.get(language.strip().lower())

    def resolve_extension(self, ext: str) -> RegisteredParser | None:
        lang = self._by_ext.get(ext.lower())
        return self._by_lang.get(lang) if lang else None

    def languages(self) -> list[str]:
        return sorted(self._by_lang.keys())

    def describe(self) -> list[dict[str, Any]]:
        return [
            {
                "language": p.language,
                "extensions": sorted(p.extensions),
                "uses_treesitter": p.uses_treesitter,
                "description": p.description,
            }
            for _, p in sorted(self._by_lang.items())
        ]


_DEFAULT_REGISTRY: ParserRegistry | None = None


def get_default_parser_registry() -> ParserRegistry:
    """Return lazily initialized default registry of all built-in language frontends."""
    global _DEFAULT_REGISTRY
    if _DEFAULT_REGISTRY is not None:
        return _DEFAULT_REGISTRY

    from ..cpp_parser import parse_cpp_file
    from ..fs_walk import ALL_C_CPP_EXTS, GO_EXTS, JAVA_EXTS, JS_TS_EXTS, PHP_EXTS, PYTHON_EXTS, SMALI_EXTS
    from ..go_parser import parse_go_file
    from ..java_parser import parse_java_file
    from ..js_parser import parse_js_file
    from ..php_parser import parse_php_file
    from ..python_parser import parse_python_file
    from ..smali_parser import parse_smali_batch

    reg = ParserRegistry()
    reg.register("java", JAVA_EXTS, parse_java_file, uses_treesitter=True, description="Java/Kotlin parser")
    reg.register("cpp", ALL_C_CPP_EXTS, parse_cpp_file, uses_treesitter=True, description="C/C++ & header parser")
    reg.register("js", JS_TS_EXTS, parse_js_file, uses_treesitter=True, description="JS/TS/TSX/RN bundle parser")
    reg.register("php", PHP_EXTS, parse_php_file, uses_treesitter=True, description="PHP parser")
    reg.register("python", PYTHON_EXTS, parse_python_file, uses_treesitter=True, description="Python AST parser")
    reg.register("go", GO_EXTS, parse_go_file, uses_treesitter=True, description="Tree-sitter Go parser")
    reg.register("smali", SMALI_EXTS, parse_smali_batch, uses_treesitter=False, description="Android Smali batch parser")

    _DEFAULT_REGISTRY = reg
    return reg
