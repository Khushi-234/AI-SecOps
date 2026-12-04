"""
Output Guard Policy Decision Logic.

Evaluates detector findings and sanitization results to determine final OutputAction.
"""

from __future__ import annotations

from typing import Any, Mapping, Sequence

from output_guard.enums import FindingType, OutputAction, OutputSeverity
from output_guard.models import OutputFinding, SanitizationResult


def _is_step_modified(step: SanitizationResult | Mapping[str, Any] | Any) -> bool:
    """Reads modification flag uniformly from SanitizationResult DTOs or serialized dicts."""
    if isinstance(step, Mapping):
        return bool(step.get("is_modified", step.get("modified", False)))
    return bool(getattr(step, "is_modified", getattr(step, "modified", False)))


class OutputPolicyEvaluator:
    """
    Evaluates safety findings and determines policy actions for LLM outputs.
    Action Priority Enforcement: BLOCK > SANITIZE > WARN > ALLOW.
    """

    def evaluate_policy(
        self,
        sanitization_results: Sequence[SanitizationResult | Mapping[str, Any]],
        detector_findings: Sequence[OutputFinding] | None = None,
    ) -> OutputAction:
        """
        Determines final OutputAction (BLOCK > SANITIZE > WARN > ALLOW).
        """
        findings = [f for f in (detector_findings or []) if isinstance(f, OutputFinding)]
        results = list(sanitization_results)

        # 1. Highest Priority: BLOCK (unsafe code, policy violations, or critical findings)
        for finding in findings:
            ftype = str(finding.finding_type).upper()
            sev = str(finding.severity).upper()
            if (
                ftype in (FindingType.UNSAFE_CODE.value, FindingType.POLICY_VIOLATION.value, "UNSAFE_CODE", "POLICY_VIOLATION")
                or sev in (OutputSeverity.CRITICAL.value, "CRITICAL")
            ):
                return OutputAction.BLOCK

        # 2. Second Priority: SANITIZE
        if any(_is_step_modified(res) for res in results):
            return OutputAction.SANITIZE

        # 3. Third Priority: WARN
        for finding in findings:
            ftype = str(finding.finding_type).upper()
            sev = str(finding.severity).upper()
            if (
                ftype in (FindingType.TOXIC_CONTENT.value, FindingType.PROMPT_LEAK.value, "TOXIC_CONTENT", "PROMPT_LEAK")
                or sev in (OutputSeverity.HIGH.value, "HIGH")
            ):
                return OutputAction.WARN

        # 4. Lowest Priority: ALLOW
        return OutputAction.ALLOW