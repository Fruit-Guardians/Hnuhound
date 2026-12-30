"""Backward-compatible facade for the modular `hnuhound.polyglot` package.

The polyglot rules, boundary linker, and SARIF exporter have been decomposed into `hnuhound/polyglot/`:
- `hnuhound/polyglot/js_rules.py`
- `hnuhound/polyglot/py_rules.py`
- `hnuhound/polyglot/boundary_linker.py`
- `hnuhound/polyglot/sarif_export.py`
"""

from __future__ import annotations

from .polyglot import (
    _SARIF_RULE_CWE_MAP,
    build_counterfactual_proof_certificate,
    detect_electron_weak_postmessage,
    detect_js_code_eval,
    detect_js_cwe88_argument_injection,
    detect_js_prototype_pollution,
    detect_python_k3_violations,
    export_sarif_v210,
    link_polyglot_boundaries,
    pair_poiv_gadgets,
)

__all__ = [
    "_SARIF_RULE_CWE_MAP",
    "build_counterfactual_proof_certificate",
    "detect_electron_weak_postmessage",
    "detect_js_code_eval",
    "detect_js_cwe88_argument_injection",
    "detect_js_prototype_pollution",
    "detect_python_k3_violations",
    "export_sarif_v210",
    "link_polyglot_boundaries",
    "pair_poiv_gadgets",
]
