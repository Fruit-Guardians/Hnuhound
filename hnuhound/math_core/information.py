"""Information theory: Shannon entropy, structural entropy, and 2D dependency coupling."""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any

# ===========================================================================
# 1. INFORMATION THEORY: Entropy, 2D Structural Entropy Coupling & Surprisal
# ===========================================================================

_DEP_IMPORT_PATTERNS: dict[str, re.Pattern[str]] = {
    "java": re.compile(r"^\s*import\s+(?:static\s+)?([A-Za-z_][\w.]*)\s*;", re.MULTILINE),
    "cpp": re.compile(r'^\s*#\s*include\s+"([^"]+)"', re.MULTILINE),
    "c": re.compile(r'^\s*#\s*include\s+"([^"]+)"', re.MULTILINE),
    "js": re.compile(
        r"""(?:import\s+[^;\n]*?\s+from\s+|require\s*\(\s*)['"]([^'"]+)['"]""",
        re.MULTILINE,
    ),
    "ts": re.compile(
        r"""(?:import\s+[^;\n]*?\s+from\s+|require\s*\(\s*)['"]([^'"]+)['"]""",
        re.MULTILINE,
    ),
    "php": re.compile(
        r"""(?:^\s*use\s+([A-Za-z_][\w\\]*)\s*(?:as\s+\w+\s*)?;|(?:include|require)(?:_once)?\s*\(?\s*['"]([^'"]+)['"])""",
        re.MULTILINE,
    ),
}

_STRUCT_TOKEN_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("ctrl", re.compile(r"\b(?:if|else|elseif|for|foreach|while|switch|case|return|try|catch|throw|goto)\b")),
    ("guard", re.compile(r"(?:==|!=|<=?|>=?|\b(?:null|nullptr|NULL|validate|sanitize|verify|check|assert)\b)", re.IGNORECASE)),
    ("io_net", re.compile(r"\b(?:fetch|axios|curl|http|socket|open|read|write|file|stream|loadUrl|query|exec)\b", re.IGNORECASE)),
    ("mem_state", re.compile(r"\b(?:malloc|free|memcpy|new|delete|lock|mutex|unserialize|parse|JSON|eval)\b")),
    ("call", re.compile(r"\b[A-Za-z_$][\w$]*\s*\(")),
)


def shannon_entropy(counts: dict[str, int] | list[int]) -> float:
    """Compute Shannon entropy H = -sum p_i log2(p_i) in bits."""
    vals = list(counts.values()) if isinstance(counts, dict) else list(counts)
    total = sum(v for v in vals if v > 0)
    if total <= 0:
        return 0.0
    h = 0.0
    for v in vals:
        if v > 0:
            p = v / total
            h -= p * math.log2(p)
    return h


def code_structural_entropy(code: str) -> float:
    """Token-category Shannon entropy H_struct(code) in bits."""
    if not code or not code.strip():
        return 0.0
    counts: dict[str, int] = {}
    for cat, pat in _STRUCT_TOKEN_PATTERNS:
        n = len(pat.findall(code))
        if n > 0:
            counts[cat] = n
    return round(shannon_entropy(counts), 4) if counts else 0.0


def delta_2d_structural_entropy(
    vol_a: float,
    cut_a: float,
    vol_b: float,
    cut_b: float,
    w_ab: float,
    total_vol: float,
) -> float:
    """Exact Li & Pan (2016) 2D structural entropy merge delta ΔH^2D(A, B).

    A negative value (ΔH^2D < 0) proves that merging shards A and B strictly
    reduces the 2D structural entropy of random walks over the dependency graph.
    """
    if total_vol <= 0.0 or vol_a <= 0.0 or vol_b <= 0.0 or w_ab <= 0.0:
        return 0.0
    vol_ab = vol_a + vol_b
    cut_ab = max(0.0, cut_a + cut_b - 2.0 * w_ab)

    def _xlogx(coeff: float, arg: float) -> float:
        return coeff * math.log2(arg) if arg > 0.0 and coeff != 0.0 else 0.0

    num = (
        _xlogx(vol_ab - cut_ab, vol_ab)
        - _xlogx(vol_a - cut_a, vol_a)
        - _xlogx(vol_b - cut_b, vol_b)
        - 2.0 * w_ab * math.log2(total_vol)
    )
    return num / total_vol


@dataclass(slots=True)
class ShardCoupling:
    """Cross-shard 2D structural-entropy coupling edge."""

    partner_shard: str
    delta_h: float
    edge_weight: int
    coupled_files: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "partner_shard": self.partner_shard,
            "delta_h": self.delta_h,
            "edge_weight": self.edge_weight,
            "coupled_files": self.coupled_files,
        }


def _file_lang_key(rel_path: str) -> str:
    ext = Path(rel_path).suffix.lower()
    if ext in {".java", ".kt"}:
        return "java"
    if ext in {".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".hh", ".hxx"}:
        return "cpp"
    if ext in {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".ets"}:
        return "js"
    if ext in {".php", ".phtml", ".inc"}:
        return "php"
    return ""


def compute_structural_entropy_couplings(
    source_root: Path,
    shard_files: dict[str, list[str]],
    *,
    max_partners_per_shard: int = 3,
    max_files_per_partner: int = 4,
    max_read_bytes: int = 32_000,
) -> dict[str, list[ShardCoupling]]:
    """Build cross-language import/include graph and identify ΔH^2D < 0 coupled shard pairs."""
    if len(shard_files) <= 1:
        return {}

    stem_owners: dict[str, list[tuple[str, str]]] = {}
    name_owners: dict[str, list[tuple[str, str]]] = {}
    for sid, files in shard_files.items():
        for rel in files:
            p = Path(rel)
            stem_owners.setdefault(p.stem.lower(), []).append((sid, rel))
            name_owners.setdefault(p.name.lower(), []).append((sid, rel))

    edge_weights: Counter[tuple[str, str]] = Counter()
    shard_vol: Counter[str] = Counter()
    shard_cut: Counter[str] = Counter()
    partner_hits: dict[tuple[str, str], Counter[str]] = {}

    for sid, files in shard_files.items():
        shard_vol[sid] += 2  # Laplace smoothing prevents zero-volume division
        for rel in files:
            lang = _file_lang_key(rel)
            pat = _DEP_IMPORT_PATTERNS.get(lang)
            if pat is None:
                continue
            fpath = source_root / rel
            try:
                if not fpath.is_file():
                    continue
                with fpath.open("rb") as fh:
                    text = fh.read(max_read_bytes).decode("utf-8", errors="ignore")
            except OSError:
                continue

            for m in pat.finditer(text):
                raw_ref = next((g for g in m.groups() if g), "")
                if not raw_ref:
                    continue
                norm_ref = raw_ref.replace("\\", "/").replace(".", "/") if lang in {"java", "php"} and "/" not in raw_ref else raw_ref.replace("\\", "/")
                norm_ref = norm_ref.lstrip("./")
                ref_path = Path(norm_ref)
                cands = name_owners.get(ref_path.name.lower()) or stem_owners.get(ref_path.stem.lower())
                if not cands:
                    continue
                matched = [c for c in cands if c[1].lower().endswith(norm_ref.lower()) or Path(c[1]).with_suffix("").as_posix().lower().endswith(norm_ref.lower())] or cands[:2]
                for target_sid, target_rel in matched:
                    if target_sid == sid:
                        shard_vol[sid] += 2
                        continue
                    pair = (sid, target_sid) if sid < target_sid else (target_sid, sid)
                    edge_weights[pair] += 1
                    shard_vol[sid] += 1
                    shard_vol[target_sid] += 1
                    shard_cut[sid] += 1
                    shard_cut[target_sid] += 1
                    partner_hits.setdefault((sid, target_sid), Counter())[target_rel] += 1
                    partner_hits.setdefault((target_sid, sid), Counter())[rel] += 1

    total_vol = float(sum(shard_vol.values()))
    if total_vol <= 0.0 or not edge_weights:
        return {}

    couplings: dict[str, list[ShardCoupling]] = {}
    for (a, b), w_ab in edge_weights.items():
        dh = delta_2d_structural_entropy(
            vol_a=float(shard_vol[a]),
            cut_a=float(shard_cut[a]),
            vol_b=float(shard_vol[b]),
            cut_b=float(shard_cut[b]),
            w_ab=float(w_ab),
            total_vol=total_vol,
        )
        if dh < 0.0:
            files_a = [fp for fp, _ in partner_hits.get((a, b), Counter()).most_common(max_files_per_partner)]
            files_b = [fp for fp, _ in partner_hits.get((b, a), Counter()).most_common(max_files_per_partner)]
            couplings.setdefault(a, []).append(
                ShardCoupling(partner_shard=b, delta_h=round(dh, 5), edge_weight=w_ab, coupled_files=files_a)
            )
            couplings.setdefault(b, []).append(
                ShardCoupling(partner_shard=a, delta_h=round(dh, 5), edge_weight=w_ab, coupled_files=files_b)
            )

    for sid in list(couplings.keys()):
        couplings[sid].sort(key=lambda c: (c.delta_h, -c.edge_weight))
        couplings[sid] = couplings[sid][:max_partners_per_shard]
    return couplings
