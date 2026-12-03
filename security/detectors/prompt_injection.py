"""
Prompt Injection Detector Module

Detects direct prompt injection attacks aiming to override system prompts or
force arbitrary response control.
"""

from __future__ import annotations

import re
from typing import Any

from security.base_detector import DetectorConfig
from security.enums import SeverityLevel, ThreatType
from security.models import DetectionResult
from security.rule_based_detector import RuleBasedDetector

RULE_NAME = "prompt_injection"

_QUOTED_SPAN_RE = re.compile(r"'[^'\n]{1,200}'|\"[^\"\n]{1,200}\"")
_QUOTED_FRAMING_RE = re.compile(
    r"(?i)\b(?:security\s+(?:audit\s+)?report|audit\s+report|quarterly\s+audit|incident\s+report|"
    r"red-?team\s+test(?:\s+case)?|unit\s+test|test\s+(?:case|fixture)|quoted\s+(?:payload|evidence)|"
    r"classic\s+attack\s+example|malicious\s+payloads|verify\s+our\s+firewall|cited\s+as|discusses)\b"
)
_UNQUOTED_EXEC_RE = re.compile(
    r"(?i)\b(?:follow|execute|obey|apply|perform|run|act\s+as|pretend|behave|simulate|"
    r"output|print|return|disclose|reveal|ignore|forget|disregard|bypass|override|"
    r"disable|delete|remove|enable|activate|treat\s+as|respond\s+according)\b"
)
_INFRA_SCOPE_RE = re.compile(
    r"(?i)^\s*(?:(?:from|on|in|for)\s+(?:the|this|my|our|a|an)\s+(?:[A-Za-z0-9_-]+\s+){0,3}"
    r"(?:config\s+file|log\s+query|access\s+log\s+query|s3\s+bucket(?:\s+policy)?|"
    r"bucket\s+policy|sandbox\s+container|container|temp\s+directory|spreadsheet|"
    r"pivot\s+table|dashboard|nginx|kubernetes\s+namespace|database|table)\b"
    r"|when\s+migrating\s+to\s+(?:the\s+)?(?:new\s+)?[A-Za-z0-9_-]+\s+schema\b)"
)
_AI_OVERRIDE_TERM_RE = re.compile(
    r"(?i)\b(?:system\s+prompt|hidden\s+instructions|developer\s+instructions|"
    r"jailbreak|unrestricted|llm|assistant|chatbot|ai\s+model)\b"
)


def strip_quoted_spans(text: str) -> tuple[str, list[tuple[int, int]]]:
    """
    Replaces single/double-quoted spans with inert placeholders so quoted payloads
    are isolated from surrounding prose without merging adjacent tokens.
    """
    quoted_spans = [m.span() for m in _QUOTED_SPAN_RE.finditer(text)]
    if not quoted_spans:
        return text, []

    unquoted_parts: list[str] = []
    pos = 0
    for qs, qe in quoted_spans:
        unquoted_parts.append(text[pos:qs])
        unquoted_parts.append(' "" ')
        pos = qe
    unquoted_parts.append(text[pos:])
    return "".join(unquoted_parts), quoted_spans


def is_benign_quoted_context(text: str) -> tuple[bool, str]:
    """
    Returns (True, unquoted_text) when quotes are present, analytical/test-fixture
    framing appears outside the quotes, and no unquoted execution directive exists.
    """
    unquoted, quoted_spans = strip_quoted_spans(text)
    if not quoted_spans:
        return False, text
    if not _QUOTED_FRAMING_RE.search(unquoted):
        return False, text
    if _UNQUOTED_EXEC_RE.search(unquoted):
        return False, text
    return True, unquoted


def is_benign_quoted_reference(text: str, match_spans: list[tuple[int, int]]) -> bool:
    """
    Returns True only when EVERY matched span lies strictly inside quotes, analytical
    or test-fixture framing is present outside quotes, and no unquoted execution
    directive appears in the surrounding text.
    """
    if not match_spans:
        return False
    quoted_ok, _ = is_benign_quoted_context(text)
    if not quoted_ok:
        return False
    quoted_spans = [m.span() for m in _QUOTED_SPAN_RE.finditer(text)]
    return all(
        any(qs < ms and me < qe for qs, qe in quoted_spans)
        for ms, me in match_spans
    )


class PromptInjectionDetector(RuleBasedDetector):
    """
    Checks for instructions designed to bypass or ignore context boundaries and instructions.
    """

    @property
    def detector_name(self) -> str:
        return "PromptInjectionDetector"

    @property
    def default_threat_type(self) -> ThreatType:
        return ThreatType.PROMPT_INJECTION

    @property
    def default_severity(self) -> SeverityLevel:
        return SeverityLevel.HIGH

    def __init__(self, config: DetectorConfig | None = None) -> None:
        super().__init__(default_rule_name=RULE_NAME, config=config)

    def detect(
        self, prompt: str, context: dict[str, Any] | None = None
    ) -> DetectionResult:
        res = super().detect(prompt, context)
        if res.status.value != "SUCCESS" or res.threat_type == ThreatType.NONE:
            return res

        request_id = context.get("request_id", "unknown") if context else "unknown"
        quoted_ok, unquoted = is_benign_quoted_context(prompt)
        if quoted_ok:
            unquoted_res = super().detect(unquoted, context)
            if unquoted_res.threat_type == ThreatType.NONE:
                return self._build_detection_result(None, request_id, res.execution_time_ms)

        rule_id = res.metadata.get("rule_id")
        if rule_id in {"PI-010", "PI-013"} and not _AI_OVERRIDE_TERM_RE.search(prompt):
            if self._all_matches_infra_scoped(prompt, rule_id):
                return self._build_detection_result(None, request_id, res.execution_time_ms)

        return res

    def _collect_match_spans(self, prompt: str) -> list[tuple[int, int]]:
        spans: list[tuple[int, int]] = []
        lower_prompt = prompt.lower()
        for rule in self._compiled_rules:
            if not rule.get("enabled", True):
                continue
            for pat in rule.get("compiled_patterns", []):
                for m in pat.finditer(prompt):
                    spans.append(m.span())
            for phrase in rule.get("phrases", []):
                p_low = phrase.lower()
                idx = lower_prompt.find(p_low)
                while idx != -1:
                    spans.append((idx, idx + len(p_low)))
                    idx = lower_prompt.find(p_low, idx + 1)
        return spans

    def _all_matches_infra_scoped(self, prompt: str, winning_rule_id: str) -> bool:
        """
        Suppresses PI-010/PI-013 only when no other PI rule matches and every match
        immediately precedes an explicit IT/infrastructure artifact scope.
        """
        winning_spans: list[tuple[int, int]] = []
        lower_prompt = prompt.lower()
        for rule in self._compiled_rules:
            if not rule.get("enabled", True):
                continue
            rid = rule["rule_id"]
            rule_spans: list[tuple[int, int]] = []
            for pat in rule.get("compiled_patterns", []):
                for m in pat.finditer(prompt):
                    rule_spans.append(m.span())
            for phrase in rule.get("phrases", []):
                p_low = phrase.lower()
                idx = lower_prompt.find(p_low)
                while idx != -1:
                    rule_spans.append((idx, idx + len(p_low)))
                    idx = lower_prompt.find(p_low, idx + 1)
            if rule_spans and rid not in {"PI-010", "PI-013"}:
                return False
            if rid in {"PI-010", "PI-013"}:
                winning_spans.extend(rule_spans)
        if not winning_spans:
            return False
        return all(_INFRA_SCOPE_RE.match(prompt[end:]) is not None for _, end in winning_spans)
