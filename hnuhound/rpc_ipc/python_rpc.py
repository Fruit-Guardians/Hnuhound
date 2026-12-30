"""Python unsafe deserialization sink tables and serializer strategy AST records."""

from __future__ import annotations

import ast
from dataclasses import dataclass, field

# ---------------------------------------------------------------------------
# 2. Python Cross-Process RPC & Dynamic Serializer Registry Engine
# ---------------------------------------------------------------------------

_PY_UNSAFE_DESER_CALLS: frozenset[str] = frozenset(
    {
        "pickle.loads",
        "pickle.load",
        "_pickle.loads",
        "_pickle.load",
        "cPickle.loads",
        "cPickle.load",
        "dill.loads",
        "dill.load",
        "cloudpickle.loads",
        "cloudpickle.load",
        "marshal.loads",
        "marshal.load",
        "yaml.unsafe_load",
        "jsonpickle.decode",
    }
)


def _py_dotted(node: ast.AST | None) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        lhs = _py_dotted(node.value)
        return f"{lhs}.{node.attr}" if lhs else node.attr
    if isinstance(node, ast.Call):
        return _py_dotted(node.func)
    return ""


@dataclass(slots=True)
class _PyUnsafeSerdeClass:
    class_name: str
    media_type: str
    rel_path: str
    deser_method: str
    deser_start_line: int
    deser_end_line: int
    sink_api: str
    sink_line: int
    registry_names: set[str] = field(default_factory=set)


# ---------------------------------------------------------------------------
