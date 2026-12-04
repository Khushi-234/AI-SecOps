"""
Detector for credentials and API keys in LLM output.
"""

from __future__ import annotations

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


class SecretDetector(BaseOutputDetector):
    """
    Scans generated output text for API keys, access tokens, and secrets.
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
        return findings

