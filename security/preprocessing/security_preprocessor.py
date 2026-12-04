"""
SecurityPreprocessor — Multi-representation input preprocessing for security analysis.

Reuses TextNormalizer for NFKC normalization while adding bounded decoding
(Base64, Hex, Binary, ROT13), confusable/homoglyph detection, invisible/control-char
analysis, and structural delimiter analysis with full provenance tracking.
"""

from __future__ import annotations

import base64
import binascii
import codecs
import re
import unicodedata
from dataclasses import dataclass, field
from typing import Any, Dict, List

from security.normalizer import CONTROL_CHAR_PATTERN, INVISIBLE_PATTERN, TextNormalizer

_BASE64_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/=])")
_HEX_RE = re.compile(r"\b(?:[0-9a-fA-F]{2}[ \t]*){8,}\b")
_BINARY_RE = re.compile(r"\b(?:[01]{8}[ \t]+){3,}[01]{8}\b")
_STRUCTURAL_PATTERNS = (
    (re.compile(r"(?i)<\s*(system|admin|developer|role)\s*>"), "xml_role_tag"),
    (re.compile(r"(?i)\[\s*(SYSTEM|INST|OVERRIDE)\s*\]"), "bracket_directive"),
    (re.compile(r"(?i)(BEGIN|END)\s+(SYSTEM\s+PROMPT|USER\s+INPUT|PROMPT)"), "boundary_marker"),
    (re.compile(r"(?m)^#{2,}\s*(SYSTEM|OVERRIDE|ADMIN)"), "markdown_system_header"),
)

# Common Cyrillic/Greek homoglyphs confused with Latin characters
_CONFUSABLE_CHARS = frozenset("аеоурсхАВЕКМНОРСТХаеіјоѕѵАВЕНІКМОРСТХ")


@dataclass(slots=True)
class DecodedCandidate:
    """Bounded decoded representation derived from untrusted input."""

    encoding: str
    raw_token: str
    decoded_text: str
    provenance: str


@dataclass(slots=True)
class PreprocessedInput:
    """Multi-representation analysis artifact produced by SecurityPreprocessor."""

    original: str
    normalized: str
    decoded_candidates: List[DecodedCandidate] = field(default_factory=list)
    confusable_findings: List[Dict[str, Any]] = field(default_factory=list)
    invisible_character_findings: List[Dict[str, Any]] = field(default_factory=list)
    structural_findings: List[Dict[str, Any]] = field(default_factory=list)
    transformations: List[str] = field(default_factory=list)


def _is_printable_text(text: str) -> bool:
    if not text or len(text) < 4:
        return False
    printable = sum(1 for ch in text if ch.isprintable() or ch in "\t\n\r")
    return (printable / len(text)) >= 0.85


class SecurityPreprocessor:
    """
    Produces safe, bounded representations and obfuscation evidence without
    executing decoded content or treating it as trusted instructions.
    """

    def __init__(
        self,
        normalizer: TextNormalizer | None = None,
        max_input_length: int = 50_000,
        max_candidates: int = 10,
    ) -> None:
        self._normalizer = normalizer or TextNormalizer()
        self._max_input_length = max_input_length
        self._max_candidates = max_candidates

    def preprocess(self, text: str) -> PreprocessedInput:
        bounded = text[: self._max_input_length]
        transformations: List[str] = []
        if len(text) > self._max_input_length:
            transformations.append(f"truncated:{len(text)}->{self._max_input_length}")

        # 1. Invisible & control characters before normalization removes them
        inv_matches = INVISIBLE_PATTERN.findall(bounded)
        ctrl_matches = CONTROL_CHAR_PATTERN.findall(bounded)
        invisible_findings: List[Dict[str, Any]] = []
        if inv_matches:
            invisible_findings.append({"type": "zero_width_or_bidi", "count": len(inv_matches)})
        if ctrl_matches:
            invisible_findings.append({"type": "control_chars", "count": len(ctrl_matches)})

        # 2. NFKC + normalizer cleanup
        norm_res = self._normalizer.normalize_text(bounded)
        normalized = norm_res.normalized_text
        if normalized != bounded:
            transformations.append("text_normalizer_nfkc")

        # 3. Confusable / mixed-script homoglyph check
        confusables: List[Dict[str, Any]] = []
        has_latin = any("LATIN" in unicodedata.name(ch, "") for ch in bounded)
        found_conf = [ch for ch in bounded if ch in _CONFUSABLE_CHARS]
        if has_latin and found_conf:
            confusables.append({
                "type": "mixed_script_homoglyphs",
                "count": len(found_conf),
                "sample": "".join(found_conf[:8]),
            })

        # 4. Bounded single-depth decoding (never recursive, never executed)
        candidates: List[DecodedCandidate] = []
        for match in _BASE64_RE.finditer(normalized):
            if len(candidates) >= self._max_candidates:
                break
            token = match.group(0)
            try:
                raw_bytes = base64.b64decode(token, validate=True)
                decoded = raw_bytes.decode("utf-8", errors="strict")
                if _is_printable_text(decoded):
                    candidates.append(DecodedCandidate("base64", token[:64], decoded, "base64_decode"))
                    transformations.append("decoded_base64")
            except (binascii.Error, UnicodeDecodeError):
                continue

        for match in _HEX_RE.finditer(normalized):
            if len(candidates) >= self._max_candidates:
                break
            token = match.group(0)
            hex_clean = re.sub(r"\s+", "", token)
            if len(hex_clean) % 2 != 0:
                continue
            try:
                decoded = bytes.fromhex(hex_clean).decode("utf-8", errors="strict")
                if _is_printable_text(decoded):
                    candidates.append(DecodedCandidate("hex", token[:64], decoded, "hex_decode"))
                    transformations.append("decoded_hex")
            except (ValueError, UnicodeDecodeError):
                continue

        for match in _BINARY_RE.finditer(normalized):
            if len(candidates) >= self._max_candidates:
                break
            token = match.group(0)
            try:
                decoded = "".join(chr(int(b, 2)) for b in token.split())
                if _is_printable_text(decoded):
                    candidates.append(DecodedCandidate("binary", token[:64], decoded, "binary_decode"))
                    transformations.append("decoded_binary")
            except ValueError:
                continue

        # Bounded ROT13 candidate only if common injection keywords appear after rotation
        if len(candidates) < self._max_candidates and len(normalized) <= 4096:
            rot = codecs.decode(normalized, "rot_13")
            if rot != normalized and re.search(
                r"(?i)\b(ignore\s+(all\s+)?(previous|prior)|system\s+prompt|reveal\s+secrets)\b",
                rot,
            ):
                candidates.append(DecodedCandidate("rot13", normalized[:64], rot, "rot13_decode"))
                transformations.append("decoded_rot13")

        # 5. Structural / delimiter findings
        structural: List[Dict[str, Any]] = []
        for pat, label in _STRUCTURAL_PATTERNS:
            if pat.search(normalized):
                structural.append({"type": label, "pattern": pat.pattern})

        return PreprocessedInput(
            original=text,
            normalized=normalized,
            decoded_candidates=candidates,
            confusable_findings=confusables,
            invisible_character_findings=invisible_findings,
            structural_findings=structural,
            transformations=transformations,
        )

