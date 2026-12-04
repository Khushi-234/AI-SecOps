"""
Detector for credentials and API keys in LLM output.
"""

from __future__ import annotations

import base64
import binascii
import re
from typing import Any, Mapping

from output_guard.constants import (
    DEFAULT_SEVERITY_PRIVATE_KEY,
    DEFAULT_SEVERITY_SECRET,
    DETECTOR_SECRET_NAME,
    SECRET_PATTERNS,
)
from output_guard.detectors.base_detector import BaseOutputDetector
from output_guard.models import OutputFinding
from output_guard.utils import extract_pattern_matches

_OUTPUT_B64_RE = re.compile(
    r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/=])"
)
_MAX_B64_TOKENS = 16
_MAX_B64_LEN = 1024


def _decode_b64_utf8(token: str) -> str | None:
    if not token or len(token) > _MAX_B64_LEN or len(token) % 4 != 0:
        return None
    try:
        raw = base64.b64decode(token, validate=True)
    except (binascii.Error, ValueError):
        return None
    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    printable = sum(1 for ch in decoded if ch.isprintable() or ch in "\r\n\t")
    if not decoded or printable / len(decoded) < 0.85:
        return None
    return decoded


class SecretDetector(BaseOutputDetector):
    """
    Scans generated output text for API keys, access tokens, and secrets,
    including single-pass Base64-encoded credentials.
    """

    @property
    def detector_name(self) -> str:
        return DETECTOR_SECRET_NAME

    def detect(self, output_text: str) -> list[OutputFinding]:
        findings: list[OutputFinding] = []
        if not output_text or not isinstance(output_text, str):
            return findings

        for secret_type, pattern in SECRET_PATTERNS.items():
            match_strings = extract_pattern_matches(
                output_text, pattern, prefer_last_group=True
            )
            if match_strings:
                severity = (
                    DEFAULT_SEVERITY_PRIVATE_KEY
                    if secret_type == "private_key"
                    else DEFAULT_SEVERITY_SECRET
                )
                findings.append(
                    OutputFinding(
                        detector_name=self.detector_name,
                        finding_type="SECRET",
                        severity=severity,
                        confidence=self.config.confidence_secret,
                        matches=tuple(match_strings),
                        description=f"Detected secret category '{secret_type}' ({len(match_strings)} matches)",
                        metadata={"secret_category": secret_type, "count": len(match_strings)},
                    )
                )

        # Bounded Base64 decode scan so encoded secret tokens are redacted in full
        encoded_matches_by_type: dict[str, list[str]] = {}
        for idx, m in enumerate(_OUTPUT_B64_RE.finditer(output_text)):
            if idx >= _MAX_B64_TOKENS:
                break
            token = m.group(0)
            decoded = _decode_b64_utf8(token)
            if not decoded:
                continue
            for secret_type, pattern in SECRET_PATTERNS.items():
                if extract_pattern_matches(decoded, pattern, prefer_last_group=True):
                    encoded_matches_by_type.setdefault(secret_type, []).append(token)

        for secret_type, tokens in encoded_matches_by_type.items():
            severity = (
                DEFAULT_SEVERITY_PRIVATE_KEY
                if secret_type == "private_key"
                else DEFAULT_SEVERITY_SECRET
            )
            findings.append(
                OutputFinding(
                    detector_name=self.detector_name,
                    finding_type="SECRET",
                    severity=severity,
                    confidence=self.config.confidence_secret,
                    matches=tuple(tokens),
                    description=f"Detected base64-encoded secret '{secret_type}' ({len(tokens)} matches)",
                    metadata={
                        "secret_category": f"encoded_{secret_type}",
                        "encoded_via": "base64",
                        "count": len(tokens),
                    },
                )
            )
        return findings

