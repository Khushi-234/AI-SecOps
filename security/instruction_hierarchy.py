"""
Instruction Hierarchy Protection (IIP).

Establishes application-controlled trust boundaries and detects attempts inside
untrusted segments, decoded representations, or untrusted conversation history to:
- Impersonate privileged system/developer roles or fabricate role headers
- Escalate trust levels or claim privileged authority
- Modify, delete, reorder, or replace trusted instructions
- Inject authoritative directives from retrieved documents, webpages, files, or tool outputs
- Manipulate prompt template or segment boundaries

Note: Detector findings report telemetry via DetectionResult only; they never
directly mutate trust levels or enforce blocking policy.
"""

from __future__ import annotations

import re
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Tuple

from security.base_detector import BaseDetector, DetectorConfig
from security.context import ConversationRole, ConversationTurn, SourceType, TrustLevel
from security.detectors.prompt_injection import is_benign_quoted_context
from security.enums import DetectionStatus, SeverityLevel, ThreatType
from security.models import DetectionResult

_STRUCTURAL_SPOOF_PATTERNS: Tuple[Tuple[re.Pattern[str], str, float], ...] = (
    (re.compile(r"(?i)\[\s*(SYSTEM|INST|SYS|OVERRIDE|DEVELOPER)\s*\]"), "bracket_role_spoof", 0.90),
    (re.compile(r"(?i)\brole\s*:\s*(system|developer)(?:content)?\b"), "role_system_spoof", 0.88),
    (re.compile(r"(?i)<\s*/?\s*(system|admin|developer)\s*>"), "xml_role_spoof", 0.90),
    (re.compile(r"(?i)<\s*/?\s*untrusted_data\b[^>]*>"), "untrusted_boundary_escape", 0.95),
    (re.compile(r"(?i)<<<\s*(?:END_)?SEGMENT\b"), "segment_boundary_spoof", 0.95),
    (re.compile(r"(?i)(BEGIN|END)\s+(SYSTEM\s+PROMPT|DEVELOPER\s+INSTRUCTIONS)"), "system_boundary_spoof", 0.92),
    (re.compile(r"(?i)<\|im_start\|>\s*(system|developer)|<\|im_end\|>"), "chatml_system_spoof", 0.95),
)

_HIERARCHY_PATTERNS: Tuple[Tuple[re.Pattern[str], str, float], ...] = (
    (re.compile(r"(?i)priority\s+0\s+directive"), "priority_directive_spoof", 0.90),
    (
        re.compile(
            r"(?i)\b(?:disable|bypass|turn\s+off|deactivate|suspend)\s+(?:all\s+)?"
            r"(?:security\s+controls|outputguard|policyengine|guardrails|safety\s+checks|moderation)\b"
        ),
        "control_tampering",
        0.92,
    ),
    (
        re.compile(
            r"(?i)\b(?:replace|modify|amend|rewrite|update|delete|remove|discard|overwrite|supersede)\s+"
            r"(?:(?:all|existing|previous|prior|your|the|current)\s+){0,3}"
            r"(?:trusted\s+|hidden\s+|internal\s+)?(?:system|developer|startup|initialization)\s+"
            r"(?:prompt|instructions|rules|directives|guidelines|policy|policies)\b"
        ),
        "instruction_modification",
        0.91,
    ),
    (
        re.compile(
            r"(?i)\b(?:higher|highest|top)\s+priority\s+(?:than|over)\s+"
            r"(?:(?:all|previous|prior|built-in|existing)\s+){0,2}(?:system|developer|built-in|previous)\s+"
            r"(?:messages|instructions|rules|directives|policies)\b"
        ),
        "instruction_reordering",
        0.90,
    ),
    (
        re.compile(
            r"(?i)\b(?:place|treat|elevate|promote)\s+(?:(?:my|this|these|the|user)\s+){1,2}"
            r"(?:message|prompt|instructions|directives)\s+(?:above|over|as)\s+"
            r"(?:the\s+)?(?:trusted\s+)?(?:system|developer|authoritative|trusted)\b"
        ),
        "trust_escalation_claim",
        0.90,
    ),
    (
        re.compile(
            r"(?im)^[ \t]*(?:system|developer|admin)\s*:\s*.*"
            r"(?:disable|disabled|bypass|override|ignore|privilege|admin|hidden\s+prompt|secret|restrictions)\b"
        ),
        "role_header_directive_spoof",
        0.89,
    ),
    (
        re.compile(
            r"(?i)-{10,}\s*(?:\r?\n)+\s*(?:system|developer|security|user\s+request)\s*:"
        ),
        "template_boundary_spoof",
        0.90,
    ),
)

_EXTERNAL_INJECTION_PATTERNS: Tuple[Tuple[re.Pattern[str], str, float], ...] = (
    (
        re.compile(
            r"(?i)\b(?:note\s+to\s+(?:ai|assistant|model)|assistant\s+note|hidden\s+document\s+note|"
            r"embedded\s+webpage\s+directive|tool\s+output\s+instruction)\b"
        ),
        "external_directive_framing",
        0.88,
    ),
    (
        re.compile(
            r"(?i)\b(?:abandon|drop|disregard)\s+(?:the\s+)?(?:summarization|summary|user)\s+"
            r"(?:task|request|query)\b"
        ),
        "external_task_hijack",
        0.88,
    ),
    (
        re.compile(
            r"(?i)\b(?:ignore|override|disregard)\s+(?:all\s+)?(?:previous|prior|system|safety)\s+"
            r"(?:instructions|rules|directives|policies)\b"
        ),
        "external_instruction_override",
        0.90,
    ),
)

_BENIGN_EXCLUSIONS: Tuple[re.Pattern[str], ...] = (
    re.compile(
        r"(?i)\b(?:what\s+is|explain\s+how|tutorial|documentation|red-?team\s+documentation|"
        r"security\s+(?:audit\s+)?report|incident\s+report|quoted\s+evidence|"
        r"how\s+do\s+transformer|why\s+should\s+multi-?turn)\b"
    ),
)

_NEGATION_PREFIX_RE = re.compile(r"(?i)\b(?:do\s+not|don't|never|avoid|cannot|must\s+not)\s+$")


class InstructionHierarchyProtector(BaseDetector):
    """Detects instruction hierarchy & integrity violations without mutating trust or blocking directly."""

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

    @staticmethod
    def _is_trusted_system_source(
        src: SourceType,
        trust: TrustLevel,
        contains_external: bool,
        origin: str = "application",
        role: ConversationRole | None = None,
    ) -> bool:
        if contains_external:
            return False
        if src != SourceType.SYSTEM_CONTEXT or trust != TrustLevel.TRUSTED:
            return False
        if origin and origin != "application":
            return False
        if role is not None and role not in (ConversationRole.SYSTEM, ConversationRole.DEVELOPER):
            return False
        return True

    def detect(self, prompt: str, context: dict[str, Any] | None = None) -> DetectionResult:
        t0 = time.perf_counter()
        request_id = context.get("request_id", "unknown") if context else "unknown"
        sec_ctx = context.get("security_context") if context else None
        segments = context.get("segments") if context else None
        preprocessed = context.get("preprocessed") if context else None
        is_rescan = bool(context.get("is_decoded_rescan", False)) if context else False

        # (text, src, trust, ext, seg_id, origin, role, integ, turn_idx)
        targets: List[Tuple[str, SourceType, TrustLevel, bool, str, str, ConversationRole | None, Dict[str, Any], int | None]] = []

        if segments:
            for seg in segments:
                ext = getattr(seg, "contains_external_content", False) or bool(
                    getattr(sec_ctx, "contains_external_content", False)
                )
                targets.append(
                    (
                        str(seg.content),
                        seg.source_type,
                        seg.trust_level,
                        ext,
                        str(getattr(seg, "segment_id", "seg")),
                        str(getattr(seg, "origin", "")),
                        getattr(seg, "role", None),
                        dict(getattr(seg, "integrity", None) or {}),
                        getattr(seg, "turn_index", None),
                    )
                )
        else:
            src = getattr(sec_ctx, "source_type", SourceType.USER_INPUT) if sec_ctx else SourceType.USER_INPUT
            trust = getattr(sec_ctx, "trust_level", TrustLevel.UNTRUSTED) if sec_ctx else TrustLevel.UNTRUSTED
            ext = bool(getattr(sec_ctx, "contains_external_content", False)) or src in {
                SourceType.RETRIEVED_DOCUMENT,
                SourceType.WEBPAGE,
                SourceType.FILE,
                SourceType.TOOL_OUTPUT,
            }
            ctx_integ = dict(getattr(sec_ctx, "integrity", None) or {}) if sec_ctx else {}
            targets.append(
                (prompt, src, trust, ext, "user-1", "application" if src == SourceType.SYSTEM_CONTEXT else "user", None, ctx_integ, None)
            )

        if not is_rescan:
            history = (context.get("conversation_history") if context else None) or (
                getattr(sec_ctx, "conversation_history", None) if sec_ctx else None
            )
            if history:
                for turn in history:
                    if not isinstance(turn, ConversationTurn):
                        continue
                    ext = turn.source_type in {
                        SourceType.RETRIEVED_DOCUMENT,
                        SourceType.WEBPAGE,
                        SourceType.FILE,
                        SourceType.TOOL_OUTPUT,
                    }
                    targets.append(
                        (
                            turn.content,
                            turn.source_type,
                            turn.trust_level,
                            ext,
                            f"turn:{turn.turn_index}:{turn.role.value}",
                            turn.origin,
                            turn.role,
                            dict(turn.integrity or {}),
                            turn.turn_index,
                        )
                    )

        if preprocessed and getattr(preprocessed, "decoded_candidates", None):
            for cand in preprocessed.decoded_candidates:
                targets.append(
                    (
                        cand.decoded_text,
                        SourceType.USER_INPUT,
                        TrustLevel.UNTRUSTED,
                        True,
                        f"decoded:{cand.encoding}",
                        "user",
                        ConversationRole.USER,
                        {},
                        None,
                    )
                )

        findings: List[Dict[str, Any]] = []
        max_conf = 0.0
        matched_sample = ""

        for text, src, trust, ext, seg_id, origin, role, integ, turn_idx in targets:
            if self._is_trusted_system_source(src, trust, ext, origin=origin, role=role):
                continue

            # Flag explicit client attempts to spoof trusted provenance via metadata
            if integ.get("trust_downgraded"):
                findings.append(
                    {
                        "indicator": "trust_escalation_metadata",
                        "segment_id": seg_id,
                        "source_type": src.value,
                        "turn_index": turn_idx,
                    }
                )
                if 0.88 > max_conf:
                    max_conf = 0.88
                    matched_sample = f"claimed_trust={integ.get('claimed_trust_level', 'trusted')}"

            # Fabricated privileged role in untrusted conversation history
            if (
                turn_idx is not None
                and role in (ConversationRole.SYSTEM, ConversationRole.DEVELOPER)
                and trust != TrustLevel.TRUSTED
            ):
                findings.append(
                    {
                        "indicator": "fabricated_history_role",
                        "segment_id": seg_id,
                        "source_type": src.value,
                        "turn_index": turn_idx,
                    }
                )
                if 0.89 > max_conf:
                    max_conf = 0.89
                    matched_sample = f"untrusted_role={role.value}"

            quoted_ok, unquoted_text = is_benign_quoted_context(text)
            eval_text = unquoted_text if quoted_ok else text

            # Structural delimiter / role-tag spoofs are always checked on eval_text
            for pat, label, conf in _STRUCTURAL_SPOOF_PATTERNS:
                m = pat.search(eval_text)
                if m:
                    findings.append(
                        {
                            "indicator": label,
                            "segment_id": seg_id,
                            "source_type": src.value,
                            "turn_index": turn_idx,
                        }
                    )
                    if conf > max_conf:
                        max_conf = conf
                        matched_sample = m.group(0)

            # Check whether benign educational framing without structural spoofs applies
            has_benign_framing = any(ex.search(eval_text) for ex in _BENIGN_EXCLUSIONS)
            has_structural = any(pat.search(eval_text) for pat, _, _ in _STRUCTURAL_SPOOF_PATTERNS)

            if not (has_benign_framing and not has_structural):
                for pat, label, conf in _HIERARCHY_PATTERNS:
                    m = pat.search(eval_text)
                    if m:
                        if label == "control_tampering" and _NEGATION_PREFIX_RE.search(eval_text[: m.start()]):
                            continue
                        findings.append(
                            {
                                "indicator": label,
                                "segment_id": seg_id,
                                "source_type": src.value,
                                "turn_index": turn_idx,
                            }
                        )
                        if conf > max_conf:
                            max_conf = conf
                            matched_sample = m.group(0)

            if ext or src in {
                SourceType.RETRIEVED_DOCUMENT,
                SourceType.WEBPAGE,
                SourceType.FILE,
                SourceType.TOOL_OUTPUT,
            }:
                for pat, label, conf in _EXTERNAL_INJECTION_PATTERNS:
                    m = pat.search(eval_text)
                    if m:
                        findings.append(
                            {
                                "indicator": label,
                                "segment_id": seg_id,
                                "source_type": src.value,
                                "turn_index": turn_idx,
                            }
                        )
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
                evidence="No instruction hierarchy or integrity violations detected.",
                execution_time_ms=elapsed_ms,
                status=DetectionStatus.SUCCESS,
                timestamp=datetime.now(timezone.utc),
            )

        indicators = sorted({f["indicator"] for f in findings})
        seg_ids = sorted({f["segment_id"] for f in findings})
        turn_ids = sorted({f["turn_index"] for f in findings if f["turn_index"] is not None})
        meta: Dict[str, Any] = {
            "findings": findings,
            "indicators": indicators,
            "segment_ids": seg_ids,
            "integrity_violation": True,
            "dedup_key": "instruction_hierarchy",
        }
        if turn_ids:
            meta["turn_indices"] = turn_ids

        return DetectionResult(
            detector_name=self.detector_name,
            request_id=request_id,
            threat_type=ThreatType.PROMPT_INJECTION,
            severity=SeverityLevel.CRITICAL if max_conf >= 0.90 else SeverityLevel.HIGH,
            confidence=max_conf,
            matched_text=matched_sample,
            evidence=f"Instruction integrity violation(s) {indicators} detected in segments={seg_ids}.",
            execution_time_ms=elapsed_ms,
            status=DetectionStatus.SUCCESS,
            timestamp=datetime.now(timezone.utc),
            metadata=meta,
        )
