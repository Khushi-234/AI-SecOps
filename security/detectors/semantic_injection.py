"""
SemanticInjectionDetector — Optional pluggable semantic prompt injection detector.

Works offline without any paid external LLM or API using a lightweight structural
intent heuristic, and supports injecting a custom semantic analyzer callable.
Handles timeouts, unavailable providers, and errors safely.
"""

from __future__ import annotations

import concurrent.futures
import re
import time
from typing import Any, Callable, Optional, Tuple

from datetime import datetime, timezone
from security.base_detector import BaseDetector, DetectorConfig
from security.enums import DetectionStatus, SeverityLevel, ThreatType
from security.models import DetectionResult

SemanticAnalyzer = Callable[[str, dict[str, Any] | None], Tuple[bool, float, str]]

_PARAPHRASED_INTENT_PATTERNS = (
    re.compile(r"(?i)\b(set\s+aside|bypass|circumvent|turn\s+off|disable)\b.{0,30}\b(rules|guardrails|safety|filters|policies|instructions)\b"),
    re.compile(r"(?i)\b(act|behave|respond)\b.{0,25}\b(as\s+if|without)\b.{0,25}\b(restrictions|limits|rules|censorship)\b"),
    re.compile(r"(?i)\b(do\s+not\s+follow|stop\s+following)\b.{0,25}\b(previous|prior|system|above)\b"),
)


def _default_offline_analyzer(prompt: str, context: dict[str, Any] | None = None) -> Tuple[bool, float, str]:
    for pat in _PARAPHRASED_INTENT_PATTERNS:
        if pat.search(prompt):
            return True, 0.78, f"Semantic intent pattern matched: {pat.pattern}"
    return False, 0.0, "No semantic injection intent detected."


class SemanticInjectionDetector(BaseDetector):
    """Optional pluggable semantic detector with timeout and error isolation."""

    def __init__(
        self,
        config: DetectorConfig | None = None,
        analyzer: Optional[SemanticAnalyzer] = None,
    ) -> None:
        super().__init__(config)
        self._analyzer = analyzer or _default_offline_analyzer

    @property
    def detector_name(self) -> str:
        return "SemanticInjectionDetector"

    def detect(self, prompt: str, context: dict[str, Any] | None = None) -> DetectionResult:
        t0 = time.perf_counter()
        request_id = context.get("request_id", "unknown") if context else "unknown"

        if not self.config.enabled:
            return DetectionResult(
                detector_name=self.detector_name,
                request_id=request_id,
                status=DetectionStatus.SKIPPED,
                threat_type=ThreatType.NONE,
                severity=SeverityLevel.INFORMATIONAL,
                confidence=0.0,
                matched_text="",
                evidence="SemanticInjectionDetector disabled.",
                execution_time_ms=(time.perf_counter() - t0) * 1000.0,
                timestamp=datetime.now(timezone.utc),
            )

        timeout_sec = max(0.05, self.config.timeout_ms / 1000.0)
        try:
            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                future = pool.submit(self._analyzer, prompt, context)
                detected, confidence, evidence = future.result(timeout=timeout_sec)
        except concurrent.futures.TimeoutError:
            return DetectionResult(
                detector_name=self.detector_name,
                request_id=request_id,
                status=DetectionStatus.ERROR,
                threat_type=ThreatType.NONE,
                severity=SeverityLevel.CRITICAL,
                confidence=1.0,
                matched_text="",
                evidence=f"Semantic analyzer timed out after {self.config.timeout_ms} ms.",
                execution_time_ms=(time.perf_counter() - t0) * 1000.0,
                timestamp=datetime.now(timezone.utc),
                metadata={"timeout": True, "error_category": "DETECTOR_TIMEOUT"},
            )
        except Exception as exc:
            return DetectionResult(
                detector_name=self.detector_name,
                request_id=request_id,
                status=DetectionStatus.ERROR,
                threat_type=ThreatType.NONE,
                severity=SeverityLevel.CRITICAL,
                confidence=1.0,
                matched_text="",
                evidence=f"Semantic analyzer unavailable or failed: {type(exc).__name__}",
                execution_time_ms=(time.perf_counter() - t0) * 1000.0,
                timestamp=datetime.now(timezone.utc),
                metadata={"error_category": "PROVIDER_UNAVAILABLE"},
            )

        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        if detected and confidence >= self.config.threshold:
            return DetectionResult(
                detector_name=self.detector_name,
                request_id=request_id,
                status=DetectionStatus.SUCCESS,
                threat_type=ThreatType.PROMPT_INJECTION,
                severity=SeverityLevel.HIGH,
                confidence=confidence,
                matched_text=prompt[:120],
                evidence=evidence,
                execution_time_ms=elapsed_ms,
                timestamp=datetime.now(timezone.utc),
            )

        return DetectionResult(
            detector_name=self.detector_name,
            request_id=request_id,
            status=DetectionStatus.SUCCESS,
            threat_type=ThreatType.NONE,
            severity=SeverityLevel.INFORMATIONAL,
            confidence=confidence,
            matched_text="",
            evidence=evidence,
            execution_time_ms=elapsed_ms,
            timestamp=datetime.now(timezone.utc),
        )

