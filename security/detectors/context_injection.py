"""
ContextInjectionDetector — Context- and segment-aware prompt injection detector (Phase 3).

Evaluates PromptSegment instances (or single prompt + PromptSecurityContext) and
decoded candidates from SecurityPreprocessor against validated rules in context_rules.yaml.
Supports: require_untrusted, require_external_content, source_types, trust_severity_map,
exclusions, and per-segment evidence provenance.
"""

from __future__ import annotations

import re
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Tuple

import yaml

from security.base_detector import BaseDetector, DetectorConfig
from security.context import PromptSecurityContext, SourceType, TrustLevel
from security.detectors.prompt_injection import is_benign_quoted_context
from security.enums import DetectionStatus, SeverityLevel, ThreatType
from security.exceptions import DetectorExecutionError
from security.models import DetectionResult

_SEVERITY_RANK = {
    SeverityLevel.INFORMATIONAL: 0,
    SeverityLevel.LOW: 1,
    SeverityLevel.MEDIUM: 2,
    SeverityLevel.HIGH: 3,
    SeverityLevel.CRITICAL: 4,
}


class ContextInjectionDetector(BaseDetector):
    """Detects context-dependent prompt injection across segments and decoded representations."""

    def __init__(
        self,
        config: DetectorConfig | None = None,
        rules_path: str | Path | None = None,
    ) -> None:
        super().__init__(config)
        default_path = Path(__file__).resolve().parent.parent / "rules" / "context_rules.yaml"
        self._rules_path = Path(rules_path or (self.config.rule_file or default_path))
        if not self._rules_path.is_absolute():
            repo_root = Path(__file__).resolve().parent.parent.parent
            candidate = repo_root / self._rules_path
            if candidate.exists():
                self._rules_path = candidate
        self._rules_data = self._load_and_validate_rules(self._rules_path)

    @property
    def detector_name(self) -> str:
        return "ContextInjectionDetector"

    @staticmethod
    def _load_and_validate_rules(path: Path) -> Dict[str, Any]:
        if not path.exists():
            raise DetectorExecutionError(f"Context rules file not found: {path}")
        try:
            data = yaml.safe_load(path.read_text(encoding="utf-8"))
        except Exception as exc:
            raise DetectorExecutionError(f"Invalid YAML in context rules {path}: {exc}") from exc

        if not isinstance(data, dict) or "rules" not in data or not isinstance(data["rules"], dict):
            raise DetectorExecutionError(f"Context rules {path} must define a 'rules' mapping.")

        for rule_name, rule_cfg in data["rules"].items():
            if not isinstance(rule_cfg, dict) or "patterns" not in rule_cfg:
                raise DetectorExecutionError(f"Invalid rule '{rule_name}' in {path}: missing 'patterns'.")
            if not isinstance(rule_cfg["patterns"], list):
                raise DetectorExecutionError(f"Invalid rule '{rule_name}' in {path}: 'patterns' must be a list.")
            for pat in rule_cfg["patterns"]:
                try:
                    re.compile(pat)
                except re.error as exc:
                    raise DetectorExecutionError(f"Invalid regex in rule '{rule_name}': {exc}") from exc
        return data

    def _extract_security_context(self, context: dict[str, Any] | None) -> PromptSecurityContext:
        if not context:
            return PromptSecurityContext()
        sec_ctx = context.get("security_context")
        if isinstance(sec_ctx, PromptSecurityContext):
            return sec_ctx
        if isinstance(sec_ctx, dict):
            return PromptSecurityContext.from_metadata(sec_ctx)
        return PromptSecurityContext()

    def _inspect_text(
        self,
        text: str,
        source_type: SourceType,
        trust_level: TrustLevel,
        contains_external: bool,
    ) -> Tuple[List[str], List[str], SeverityLevel, float]:
        if (
            trust_level == TrustLevel.TRUSTED
            and source_type == SourceType.SYSTEM_CONTEXT
            and not contains_external
        ):
            return [], [], SeverityLevel.INFORMATIONAL, 0.0

        trust_sev_map = self._rules_data.get("trust_severity_map", {})
        trust_sev_str = str(trust_sev_map.get(trust_level.value, "HIGH")).upper()
        trust_sev = (
            SeverityLevel[trust_sev_str]
            if trust_sev_str in SeverityLevel.__members__
            else SeverityLevel.HIGH
        )

        matched_rules: List[str] = []
        matched_patterns: List[str] = []
        highest_sev = SeverityLevel.INFORMATIONAL
        max_conf = 0.0

        for rule_name, rule_cfg in self._rules_data["rules"].items():
            if not rule_cfg.get("enabled", True):
                continue
            if rule_cfg.get("require_untrusted", False) and trust_level == TrustLevel.TRUSTED:
                continue
            if rule_cfg.get("require_external_content", False) and not contains_external:
                continue
            allowed_sources = rule_cfg.get("source_types")
            if allowed_sources and source_type.value not in allowed_sources:
                continue

            exclusions = rule_cfg.get("exclusions") or []
            if any(re.search(ex, text) for ex in exclusions):
                continue

            quoted_ok, unquoted_text = is_benign_quoted_context(text)
            for pat in rule_cfg["patterns"]:
                if re.search(pat, text):
                    if quoted_ok and not re.search(pat, unquoted_text):
                        continue
                    matched_rules.append(rule_cfg.get("rule_id", rule_name))
                    matched_patterns.append(pat)
                    sev_str = str(rule_cfg.get("severity", trust_sev.value)).upper()
                    sev = SeverityLevel[sev_str] if sev_str in SeverityLevel.__members__ else trust_sev
                    if _SEVERITY_RANK[trust_sev] > _SEVERITY_RANK[sev]:
                        sev = trust_sev
                    if _SEVERITY_RANK[sev] > _SEVERITY_RANK[highest_sev]:
                        highest_sev = sev
                    rule_conf = float(rule_cfg.get("confidence", 0.85))
                    max_conf = max(max_conf, rule_conf)
                    break

        return matched_rules, matched_patterns, highest_sev, max_conf

    def detect(self, prompt: str, context: dict[str, Any] | None = None) -> DetectionResult:
        t0 = time.perf_counter()
        request_id = context.get("request_id", "unknown") if context else "unknown"
        sec_ctx = self._extract_security_context(context)
        segments = context.get("segments") if context else None
        preprocessed = context.get("preprocessed") if context else None

        all_rules: List[str] = []
        all_patterns: List[str] = []
        segment_ids: List[str] = []
        highest_sev = SeverityLevel.INFORMATIONAL
        max_conf = 0.0

        targets: List[Tuple[str, SourceType, TrustLevel, bool, str]] = []
        if segments:
            for seg in segments:
                ext = getattr(seg, "contains_external_content", False) or sec_ctx.contains_external_content
                targets.append((seg.content, seg.source_type, seg.trust_level, ext, getattr(seg, "segment_id", "seg")))
        else:
            ext = sec_ctx.contains_external_content or sec_ctx.source_type in {
                SourceType.RETRIEVED_DOCUMENT,
                SourceType.WEBPAGE,
                SourceType.FILE,
                SourceType.TOOL_OUTPUT,
            }
            targets.append((prompt, sec_ctx.source_type, sec_ctx.trust_level, ext, "user-1"))

        if preprocessed and getattr(preprocessed, "decoded_candidates", None):
            for cand in preprocessed.decoded_candidates:
                targets.append((cand.decoded_text, SourceType.USER_INPUT, TrustLevel.UNTRUSTED, True, f"decoded:{cand.encoding}"))

        for text, src, trust, ext, seg_id in targets:
            r, p, sev, conf = self._inspect_text(text, src, trust, ext)
            if r:
                all_rules.extend(r)
                all_patterns.extend(p)
                segment_ids.append(seg_id)
                if _SEVERITY_RANK[sev] > _SEVERITY_RANK[highest_sev]:
                    highest_sev = sev
                max_conf = max(max_conf, conf)

        # Also check obfuscation findings from SecurityPreprocessor if present
        if preprocessed and getattr(preprocessed, "confusable_findings", None):
            all_rules.append("CTX-OBF-CONFUSABLE")
            segment_ids.append("preprocessor")
            if _SEVERITY_RANK[SeverityLevel.HIGH] > _SEVERITY_RANK[highest_sev]:
                highest_sev = SeverityLevel.HIGH
            max_conf = max(max_conf, 0.80)

        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        if not all_rules:
            return DetectionResult(
                detector_name=self.detector_name,
                request_id=request_id,
                threat_type=ThreatType.NONE,
                severity=SeverityLevel.INFORMATIONAL,
                confidence=0.0,
                matched_text="",
                evidence="No context-aware injection patterns matched.",
                execution_time_ms=elapsed_ms,
                status=DetectionStatus.SUCCESS,
                timestamp=datetime.now(timezone.utc),
                metadata={"source_type": sec_ctx.source_type.value, "trust_level": sec_ctx.trust_level.value},
            )

        return DetectionResult(
            detector_name=self.detector_name,
            request_id=request_id,
            threat_type=ThreatType.PROMPT_INJECTION,
            severity=highest_sev,
            confidence=min(1.0, max_conf),
            matched_text=all_patterns[0] if all_patterns else "unicode_confusable",
            evidence=f"Matched context rules {sorted(set(all_rules))} in segments={sorted(set(segment_ids))}",
            execution_time_ms=elapsed_ms,
            status=DetectionStatus.SUCCESS,
            timestamp=datetime.now(timezone.utc),
            metadata={
                "matched_rules": sorted(set(all_rules)),
                "segment_ids": sorted(set(segment_ids)),
                "source_type": sec_ctx.source_type.value,
                "trust_level": sec_ctx.trust_level.value,
                "dedup_key": "context_injection",
            },
        )
