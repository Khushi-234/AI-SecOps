"""
Main orchestrator for the Output Guard package.

Coordinates detectors, sanitization pipeline, policy evaluation, and metadata generation.
"""

from __future__ import annotations

import logging
from typing import Any, Mapping, Sequence

from output_guard.config import DEFAULT_OUTPUT_GUARD_CONFIG, OutputGuardConfig
from output_guard.constants import DEFAULT_BLOCKED_OUTPUT_MESSAGE
from output_guard.detectors import (
    BaseOutputDetector,
    PiiDetector,
    PolicyViolationDetector,
    SecretDetector,
    SystemPromptDetector,
    ToxicDetector,
    UnsafeOutputDetector,
)
from output_guard.enums import FindingType, OutputAction, OutputSeverity
from output_guard.exceptions import InvalidOutputError, OutputGuardExecutionError
from output_guard.logger import log_detection, log_final_result
from output_guard.metadata import OutputMetadataBuilder
from output_guard.models import OutputFinding, OutputSanitizationResult, SanitizationResult
from output_guard.policy import OutputPolicyEvaluator
from output_guard.sanitizer import OutputSanitizer
from output_guard.utils import measure_execution_time, truncate_output

logger = logging.getLogger(__name__)
audit_logger = logging.getLogger("output_guard.audit")

_UNSANITIZED_BLOCK_TYPES = frozenset(
    {
        FindingType.SECRET.value,
        FindingType.UNSAFE_CODE.value,
        FindingType.POLICY_VIOLATION.value,
        FindingType.PROMPT_LEAK.value,
        FindingType.PII.value,
    }
)


def _strip_sensitive_step_fields(step_results: Sequence[Any]) -> list[dict[str, Any]]:
    """Removes raw original/sanitized output bodies from step_results metadata."""
    cleaned: list[dict[str, Any]] = []
    for step in step_results:
        if hasattr(step, "to_audit_dict"):
            cleaned.append(step.to_audit_dict())
        elif isinstance(step, Mapping):
            item = {
                k: v
                for k, v in step.items()
                if k not in ("original_output", "sanitized_output")
            }
            cleaned.append(item)
    return cleaned


class OutputGuardEngine:
    """
    Main orchestrator engine for inspecting and guarding LLM response outputs.
    """

    def __init__(
        self,
        config: OutputGuardConfig | None = None,
        sanitizer: OutputSanitizer | None = None,
        detectors: Sequence[BaseOutputDetector] | None = None,
        policy_evaluator: OutputPolicyEvaluator | None = None,
        metadata_builder: OutputMetadataBuilder | None = None,
    ) -> None:
        self.config = config or DEFAULT_OUTPUT_GUARD_CONFIG
        self.sanitizer = sanitizer or OutputSanitizer(self.config)
        self.detectors = list(detectors) if detectors is not None else self._default_detectors()
        self.policy_evaluator = policy_evaluator or OutputPolicyEvaluator()
        self.metadata_builder = metadata_builder or OutputMetadataBuilder()

    def _default_detectors(self) -> list[BaseOutputDetector]:
        return [
            SecretDetector(self.config),
            SystemPromptDetector(self.config),
            PiiDetector(self.config),
            ToxicDetector(self.config),
            UnsafeOutputDetector(self.config),
            PolicyViolationDetector(self.config),
        ]

    def _run_detectors(
        self, text: str, log_findings: bool = True
    ) -> tuple[list[OutputFinding], list[str]]:
        """Runs configured output detectors and returns (findings, failed_detector_names)."""
        findings: list[OutputFinding] = []
        failed_detectors: list[str] = []
        for detector in self.detectors:
            try:
                detected = detector.detect(text)
                for finding in detected:
                    if log_findings:
                        log_detection(finding)
                    findings.append(finding)
            except Exception as exc:
                logger.error(
                    "Output detector %s failed (%s)",
                    detector.detector_name,
                    type(exc).__name__,
                )
                audit_logger.warning(
                    "[OutputGuard Audit] Detector failure: %s | ExceptionType: %s",
                    detector.detector_name,
                    type(exc).__name__,
                )
                failed_detectors.append(detector.detector_name)
        return findings, failed_detectors

    def _build_fail_secure_result(
        self,
        original_output: str,
        failed_detectors: list[str],
        execution_time_ms: float,
    ) -> OutputSanitizationResult:
        """Builds a fail-secure BLOCK result without exposing raw output or secrets."""
        issues = [f"Detector failure ({name})" for name in failed_detectors]
        meta = self.metadata_builder.build_metadata(
            original_length=len(original_output),
            sanitized_length=len(DEFAULT_BLOCKED_OUTPUT_MESSAGE),
            execution_time_ms=execution_time_ms,
            step_results=[],
            extra_metadata={
                "fail_secure": True,
                "failed_detectors": list(failed_detectors),
                "detector_findings": [],
                "framework_version": getattr(self.config, "framework_version", "1.0.0"),
                "module_version": getattr(self.config, "module_version", "1.0.0"),
                "pipeline_version": getattr(self.config, "pipeline_version", "1.0.0"),
            },
        )
        result = OutputSanitizationResult(
            original_output=original_output,
            sanitized_output=DEFAULT_BLOCKED_OUTPUT_MESSAGE,
            modified=True,
            applied_sanitizers=[],
            detected_issues=issues,
            action_taken=OutputAction.BLOCK,
            execution_time_ms=execution_time_ms,
            metadata=meta,
        )
        log_final_result(result)
        return result

    def process(self, llm_output: str) -> OutputSanitizationResult:
        """
        Orchestrates output inspection, detection, redaction, policy evaluation,
        post-sanitization verification, fail-secure enforcement, and metadata assembly.
        """
        if llm_output is None:
            if self.config.raise_on_error:
                raise InvalidOutputError("LLM output cannot be None.")
            llm_output = ""

        if not isinstance(llm_output, str):
            if self.config.raise_on_error:
                raise InvalidOutputError(
                    f"LLM output must be a string, got {type(llm_output).__name__}."
                )
            llm_output = str(llm_output)

        with measure_execution_time() as elapsed:
            # 1. Truncate if exceeds maximum length
            working_output = llm_output
            if (
                len(working_output) > self.config.max_output_length
                and self.config.truncate_exceeding_output
            ):
                working_output = truncate_output(
                    working_output, self.config.max_output_length
                )

            # 2. Run detectors with fail-secure handling
            detector_findings, failed_detectors = self._run_detectors(
                working_output, log_findings=True
            )
            if failed_detectors:
                if self.config.raise_on_error:
                    raise OutputGuardExecutionError(
                        f"Output detector(s) failed: {', '.join(failed_detectors)}",
                        details={"failed_detectors": failed_detectors},
                    )
                if getattr(self.config, "fail_secure", True):
                    return self._build_fail_secure_result(
                        llm_output, failed_detectors, elapsed()
                    )

            # 3. Run Sanitizer Pipeline only if detectors found issues
            if detector_findings:
                sanitization_result = self.sanitizer.sanitize(
                    working_output,
                    findings=detector_findings,
                )
            else:
                sanitization_result = OutputSanitizationResult(
                    original_output=working_output,
                    sanitized_output=working_output,
                    modified=False,
                    applied_sanitizers=[],
                    detected_issues=[],
                    action_taken=OutputAction.ALLOW,
                    execution_time_ms=0.0,
                    metadata={"step_results": [], "sanitizers_count": 0},
                )

            final_output = sanitization_result.sanitized_output
            is_modified = sanitization_result.modified
            detected_issues = list(sanitization_result.detected_issues)
            for finding in detector_findings:
                if finding.description and finding.description not in detected_issues:
                    detected_issues.append(finding.description)

            safe_step_results = _strip_sensitive_step_fields(
                sanitization_result.metadata.get("step_results", [])
            )

            # 4. Evaluate Policy Decision
            action = self.policy_evaluator.evaluate_policy(
                sanitization_results=safe_step_results,
                detector_findings=detector_findings,
            )

            if sanitization_result.action_taken == OutputAction.BLOCK:
                action = OutputAction.BLOCK
            elif is_modified and action == OutputAction.ALLOW:
                action = OutputAction.SANITIZE

            # 5. Post-sanitization verification: never allow residual sensitive/unsafe content
            residual_blocked = False
            if detector_findings and action != OutputAction.BLOCK:
                residual_findings, residual_failed = self._run_detectors(
                    final_output, log_findings=False
                )
                if residual_failed:
                    if self.config.raise_on_error:
                        raise OutputGuardExecutionError(
                            f"Residual verification detector(s) failed: {', '.join(residual_failed)}",
                            details={"failed_detectors": residual_failed},
                        )
                    if getattr(self.config, "fail_secure", True):
                        return self._build_fail_secure_result(
                            llm_output, residual_failed, elapsed()
                        )

                has_residual_risk = any(
                    str(f.finding_type).upper() in _UNSANITIZED_BLOCK_TYPES
                    or str(f.severity).upper() == OutputSeverity.CRITICAL.value
                    for f in residual_findings
                )
                if has_residual_risk:
                    action = OutputAction.BLOCK
                    residual_blocked = True
                    detected_issues.append(
                        "Residual sensitive or unsafe content could not be sanitized safely"
                    )

            # 6. Enforce BLOCK replacement so unsafe/blocked content is never returned
            if action == OutputAction.BLOCK:
                if final_output != "[RESPONSE_BLOCKED_DUE_TO_SANITY_CHECK_FAILURE]":
                    final_output = DEFAULT_BLOCKED_OUTPUT_MESSAGE
                is_modified = True

            # 7. Build redacted audit metadata (no raw output or secret matches)
            serialized_findings = [
                f.to_audit_dict()
                if hasattr(f, "to_audit_dict")
                else (f.to_dict() if hasattr(f, "to_dict") else f)
                for f in detector_findings
            ]
            meta = self.metadata_builder.build_metadata(
                original_length=len(llm_output),
                sanitized_length=len(final_output),
                execution_time_ms=elapsed(),
                step_results=safe_step_results,
                extra_metadata={
                    "detector_findings": serialized_findings,
                    "failed_detectors": failed_detectors,
                    "residual_blocked": residual_blocked,
                    "framework_version": getattr(self.config, "framework_version", "1.0.0"),
                    "module_version": getattr(self.config, "module_version", "1.0.0"),
                    "pipeline_version": getattr(self.config, "pipeline_version", "1.0.0"),
                },
            )

            final_result = OutputSanitizationResult(
                original_output=llm_output,
                sanitized_output=final_output,
                modified=is_modified,
                applied_sanitizers=sanitization_result.applied_sanitizers,
                detected_issues=detected_issues,
                action_taken=action,
                execution_time_ms=elapsed(),
                metadata=meta,
            )

        log_final_result(final_result)
        return final_result
