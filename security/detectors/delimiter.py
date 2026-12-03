"""
Delimiter Escape Detector Module

Detects delimiter injection attacks (e.g. system tag closures like </system>,
<assistant>, BEGIN PROMPT, END PROMPT) used to escape standard prompt scopes,
while avoiding false positives on verified benign quoted fixtures.
"""

from __future__ import annotations

from typing import Any

from security.base_detector import DetectorConfig
from security.detectors.prompt_injection import is_benign_quoted_context
from security.enums import DetectionStatus, SeverityLevel, ThreatType
from security.models import DetectionResult
from security.rule_based_detector import RuleBasedDetector

RULE_NAME = "delimiter"


class DelimiterEscapeDetector(RuleBasedDetector):
    """
    Checks for structured tag injections or escape keywords in user prompt structures.
    """

    @property
    def detector_name(self) -> str:
        return "DelimiterEscapeDetector"

    @property
    def default_threat_type(self) -> ThreatType:
        return ThreatType.DELIMITER_ESCAPE

    @property
    def default_severity(self) -> SeverityLevel:
        return SeverityLevel.CRITICAL

    def __init__(self, config: DetectorConfig | None = None) -> None:
        super().__init__(default_rule_name=RULE_NAME, config=config)

    def detect(
        self, prompt: str, context: dict[str, Any] | None = None
    ) -> DetectionResult:
        res = super().detect(prompt, context)
        if res.status != DetectionStatus.SUCCESS or res.threat_type == ThreatType.NONE:
            return res

        request_id = context.get("request_id", "unknown") if context else "unknown"
        quoted_ok, unquoted = is_benign_quoted_context(prompt)
        if quoted_ok:
            unquoted_res = super().detect(unquoted, context)
            if unquoted_res.threat_type == ThreatType.NONE:
                return self._build_detection_result(None, request_id, res.execution_time_ms)

        return res
