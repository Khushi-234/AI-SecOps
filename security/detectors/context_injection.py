"""
ContextInjectionDetector — Context-aware prompt injection detector.

Evaluates prompt content alongside PromptSecurityContext (source_type, trust_level,
contains_external_content, available_tools) using validated rules from context_rules.yaml.
"""

from __future__ import annotations

import re
import time
from pathlib import Path
from typing import Any, Dict, List

import yaml

from security.base_detector import BaseDetector, DetectorConfig
from security.context import PromptSecurityContext, SourceType, TrustLevel
from security.enums import DetectionStatus, SeverityLevel, ThreatType
from security.exceptions import DetectorExecutionError
from security.models import DetectionResult


class ContextInjectionDetector(BaseDetector):
    """Detects context-dependent prompt injection based on source origin and trust level."""

    def __init__(
        self,
        config: DetectorConfig | None = None,
        rules_path: str | Path | None = None,
    ) -> None:
        super().__init__(config)
        default_path = Path(__file__).resolve().parent.parent / "rules" / "context_rules.yaml"
        self._rules_path = Path(rules_path or (self.config.rule_file or default_path))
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
    ) -> tuple[list[str], list[str], SeverityLevel]:
        if (
            trust_level == TrustLevel.TRUSTED
            and source_type == SourceType.SYSTEM_CONTEXT
            and not contains_external
        ):
            return [], [], SeverityLevel.INFO

        severity_rank = {
            SeverityLevel.INFO: 0,
            SeverityLevel.LOW: 1,
            SeverityLevel.MEDIUM: 2,
            SeverityLevel.HIGH: 3,
            SeverityLevel.CRITICAL: 4,
        }
        trust_sev_map = self._rules_data.get("trust_severity_map", {})
        trust_default_sev_str = str(trust_sev_map.get(trust_level.value, "HIGH")).upper()
        trust_default_sev = (
            SeverityLevel[trust_default_sev_str]
            if trust_default_sev_str in SeverityLevel.__members__
            else SeverityLevel.HIGH
        )

        matched_rules: List[str] = []
        matched_patterns: List[str] = []
        highest_severity = SeverityLevel.INFO

        for rule_name, rule_cfg in self._rules_data["rules"].items():
            if not rule_cfg.get("enabled", True):
                continue
            if rule_cfg.get("require_untrusted", False) and trust_level != TrustLevel.UNTRUSTED:
                continue
            allowed_sources = rule_cfg.get("source_types")
            if allowed_sources and source_type.value not in allowed_sources:
                continue

            for pat in rule_cfg["patterns"]:
                if re.search(pat, text):
                    matched_rules.append(rule_name)
                    matched_patterns.append(pat)
                    sev_str = str(rule_cfg.get("severity", trust_default_sev.value)).upper()
                    sev = SeverityLevel[sev_str] if sev_str in SeverityLevel.__members__ else trust_default_sev
                    if severity_rank[trust_default_sev] > severity_rank[sev]:
                        sev = trust_default_sev
                    if severity_rank[sev] > severity_rank[highest_severity]:
                        highest_severity = sev
                    break

        return matched_rules, matched_patterns, highest_severity

    def detect(self, prompt: str, context: dict[str, Any] | None = None) -> DetectionResult:
        t0 = time.perf_counter()
        request_id = context.get("request_id", "unknown") if context else "unknown"
        sec_ctx = self._extract_security_context(context)
        segments = context.get("segments") if context else None

        all_rules: List[str] = []
        all_patterns: List[str] = []
        highest_severity = SeverityLevel.INFO
        severity_rank = {
            SeverityLevel.INFO: 0,
            SeverityLevel.LOW: 1,
            SeverityLevel.MEDIUM: 2,
            SeverityLevel.HIGH: 3,
            SeverityLevel.CRITICAL: 4,
        }

        if segments:
            for seg in segments:
                r, p, sev = self._inspect_text(
                    seg.content, seg.source_type, seg.trust_level, seg.contains_external_content
                )
                all_rules.extend(r)
                all_patterns.extend(p)
                if severity_rank[sev] > severity_rank[highest_severity]:
                    highest_severity = sev
        else:
            all_rules, all_patterns, highest_severity = self._inspect_text(
                prompt, sec_ctx.source_type, sec_ctx.trust_level, sec_ctx.contains_external_content
            )

        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        if not all_rules:
            return DetectionResult(
                detector_name=self.detector_name,
                request_id=request_id,
                status=DetectionStatus.CLEAN,
                threat_type=ThreatType.NONE,
                severity=SeverityLevel.INFO,
                confidence=0.0,
                evidence="No context-aware injection patterns matched.",
                execution_time_ms=elapsed_ms,
                metadata={"source_type": sec_ctx.source_type.value, "trust_level": sec_ctx.trust_level.value},
            )

        base_conf = 0.85 if sec_ctx.trust_level == TrustLevel.UNTRUSTED else 0.70
        if sec_ctx.contains_external_content:
            base_conf = min(1.0, base_conf + 0.10)

        return DetectionResult(
            detector_name=self.detector_name,
            request_id=request_id,
            status=DetectionStatus.DETECTED,
            threat_type=ThreatType.PROMPT_INJECTION,
            severity=highest_severity,
            confidence=base_conf,
            evidence=f"Matched context rules {all_rules} for source={sec_ctx.source_type.value}, trust={sec_ctx.trust_level.value}",
            matched_patterns=all_patterns,
            execution_time_ms=elapsed_ms,
            metadata={
                "matched_rules": all_rules,
                "source_type": sec_ctx.source_type.value,
                "trust_level": sec_ctx.trust_level.value,
                "contains_external_content": sec_ctx.contains_external_content,
            },
        )

