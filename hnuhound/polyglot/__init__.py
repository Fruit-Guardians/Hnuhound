"""Modular polyglot security rules, boundary linker, and SARIF exporter (`hnuhound.polyglot`).

Decomposed from the legacy `hnuhound/polyglot_v217.py` monolith into four independent modules:
- `js_rules`: JS/TS prototype pollution automaton, POIV gadget pairing, CWE-88, Electron postMessage.
- `py_rules`: Python AST-grounded high-SNR K3 violation detectors.
- `boundary_linker`: Cross-language and cross-process BoundaryContract linker.
- `sarif_export`: SARIF v2.1.0 exporter and counterfactual proof certificate generator.
"""

from __future__ import annotations

from .boundary_linker import link_polyglot_boundaries
from .js_rules import (
    detect_electron_weak_postmessage,
    detect_js_code_eval,
    detect_js_cwe88_argument_injection,
    detect_js_prototype_pollution,
    pair_poiv_gadgets,
)
from .py_rules import detect_python_k3_violations
from .sarif_export import (
    _SARIF_RULE_CWE_MAP,
    build_counterfactual_proof_certificate,
    export_sarif_v210,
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
