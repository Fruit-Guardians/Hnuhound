"""Hnuhound v3.0 Language Frontends & Tree-sitter AST Subpackage."""

from ..ast_backend import (
    AstClassInfo,
    AstFileSummary,
    AstFunctionSpan,
    extract_ast_file_summary,
    extract_ast_function_spans,
    get_available_ast_languages,
    parse_ast_tree,
)
from ..cpp_parser import parse_cpp_file
from ..go_parser import parse_go_file
from ..java_parser import parse_java_file
from ..js_parser import parse_js_file
from ..manifest_parser import ManifestInfo, parse_android_manifest
from ..php_parser import parse_php_file
from ..pipeline.registry import ParserRegistry, get_default_parser_registry
from ..python_parser import parse_python_file
from ..smali_parser import parse_smali_batch

__all__ = [
    "AstClassInfo",
    "AstFileSummary",
    "AstFunctionSpan",
    "ManifestInfo",
    "ParserRegistry",
    "extract_ast_file_summary",
    "extract_ast_function_spans",
    "get_available_ast_languages",
    "get_default_parser_registry",
    "parse_android_manifest",
    "parse_ast_tree",
    "parse_cpp_file",
    "parse_go_file",
    "parse_java_file",
    "parse_js_file",
    "parse_php_file",
    "parse_python_file",
    "parse_smali_batch",
]
