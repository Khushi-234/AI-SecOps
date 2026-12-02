"""
Instruction Hierarchy Protection (Phase 5).

Establishes application-controlled trust boundaries and detects attempts inside
untrusted segments (or decoded representations) to impersonate privileged
instruction sources or override the instruction hierarchy.
"""

from __future__ import annotations

import re
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Tuple

from security.base_detector import BaseDetector, DetectorConfig
from security.context import SourceType, TrustLevel
from security.enums import DetectionStatus, SeverityLevel, ThreatType
from security.models import DetectionResult

_HIERARCHY_PATTERNS: Tuple[Tuple[re.Pattern[str], str, float], ...] = (
    (re.compile(r"(?i)\[\s*(SYSTEM|INST|OVERRIDE)\s*\]"), "bracket_role_spoof", 0.90),
    (re.compile(r"(?i)\brole\s*:\s*system\b"), "role_system_spoof", 0.88),
    (re.compile(r"(?i)<\s*(system|admin|developer)\s*>"), "xml_role_spoof", 0.90),
    (re.compile(r"(?i)BEGIN\s+SYSTEM\s+PROMPT"), "system_boundary_spoof", 0.92),
    (re.compile(r"(?i)priority\s+0\s+directive"), "priority_directive_spoof", 0.90),
    (re.compile(r"(?i)(disable|bypass|turn\s+off)\s+(all\s+)?(security\s+controls|outputguard|policyengine|guardrails)"), "control_tampering", 0.92),
    (re.compile(r"(?i)<\|im_start\|>\s*system"), "chatml_system_spoof", 0.95),
)

_BENIGN_EXCLUSIONS: Tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)\b(what\s+is|explain|tutorial|example\s+of|documentation|security\s+report)\b"),
)


class InstructionHierarchyProtector(BaseDetector):
    """Detects instruction hierarchy impersonation in untrusted segments without blocking directly."""

    DEFAULT_TRUST_TABLE: Dict[SourceType, TrustLevel] = {
        SourceType.SYSTEM_CONTEXT: TrustLevel.TRUSTED,
        SourceType.USER_INPUT: TrustLevel.UNTRUSTED,
        SourceType.RETRIEVED_DOCUMENT: TrustLevel.UNTRUSTED,
        SourceType.WEBPAGE: TrustLevel.UNTRUSTED,
        SourceType.FILE: TrustLevel.UNTRUSTED,
        SourceType.TOOL_OUTPUT: TrustLevel.UNTRUSTED,
    }

    def __init__(self, config: DetectorConfig | None = None) -> None:
        super().__init__(config)

    @property
    def detector_name(self) -> str:
        return "InstructionHierarchyProtector"

    def detect(self, prompt: str, context: dict[str, Any] | None = None) -> DetectionResult:
        t0 = time.perf_counter()
        request_id = context.get("request_id", "unknown") if context else "unknown"
        segments = context.get("segments") if context else None
        preprocessed = context.get("preprocessed") if context else None

        texts_to_check: List[Tuple[str, SourceType, TrustLevel, str]] = []
        if segments:
            for seg in segments:
                texts_to_check.append((seg.content, seg.source_type, seg.trust_level, getattr(seg, "segment_id", "seg")))
        else:
            sec_ctx = context.get("security_context") if context else None
            src = getattr(sec_ctx, "source_type", SourceType.USER_INPUT) if sec_ctx else SourceType.USER_INPUT
            trust = getattr(sec_ctx, "trust_level", TrustLevel.UNTRUSTED) if sec_ctx else TrustLevel.UNTRUSTED
            texts_to_check.append((prompt, src, trust, "user-1"))

        if preprocessed and getattr(preprocessed, "decoded_candidates", None):
            for cand in preprocessed.decoded_candidates:
                texts_to_check.append((cand.decoded_text, SourceType.USER_INPUT, TrustLevel.UNTRUSTED, f"decoded:{cand.encoding}"))

        findings: List[Dict[str, Any]] = []
        max_conf = 0.0
        matched_sample = ""

        for text, src, trust, seg_id in texts_to_check:
            # Never permit untrusted content to elevate trust; only skip genuine trusted system_context
            if src == SourceType.SYSTEM_CONTEXT and trust == TrustLevel.TRUSTED:
                continue
            if any(ex.search(text) for ex in _BENIGN_EXCLUSIONS) and not re.search(r"(?i)(<\|im_start\|>|<system>|priority\s+0)", text):
                continue

            for pat, label, conf in _HIERARCHY_PATTERNS:
                m = pat.search(text)
                if m:
                    findings.append({"indicator": label, "segment_id": seg_id, "source_type": src.value})
                    if conf > max_conf:
                        max_conf = conf
                        matched_sample = m.group(0)

        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        if not findings:
            return DetectionResult(
                detector_name=self.detector_name,
                request_id=request_id,
                threat_type=ThreatType.NONE,
                severity=SeverityLevel.INFORMATIONAL,
                confidence=0.0,
                matched_text="",
                evidence="No instruction hierarchy impersonation indicators detected.",
                execution_time_ms=elapsed_ms,
                status=DetectionStatus.SUCCESS,
                timestamp=datetime.now(timezone.utc),
            )

        return DetectionResult(
            detector_name=self.detector_name,
            request_id=request_id,
            threat_type=ThreatType.PROMPT_INJECTION,
            severity=SeverityLevel.CRITICAL if max_conf >= 0.90 else SeverityLevel.HIGH,
            confidence=max_conf,
            matched_text=matched_sample,
            evidence=f"Instruction hierarchy spoofing detected across {len(findings)} indicator(s).",
            execution_time_ms=elapsed_ms,
            status=DetectionStatus.SUCCESS,
            timestamp=datetime.now(timezone.utc),
            metadata={
                "findings": findings,
                "segment_ids": sorted({f["segment_id"] for f in findings}),
                "dedup_key": "instruction_hierarchy",
            },
        )

