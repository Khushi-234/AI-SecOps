from __future__ import annotations

import time
from datetime import datetime, timezone
from typing import Any

from security.audit_logger import AuditLogger
from security.base_detector import BaseDetector
from security.enums import DetectionStatus, SeverityLevel, ThreatType
from security.exceptions import (
    DetectorExecutionError,
    FirewallError,
    NormalizationError,
    ValidationError,
)
from security.models import DetectionResult, FirewallResponse
from security.normalizer import TextNormalizer
from security.preprocessing import SecurityPreprocessor
from security.prompt_segments import PromptSegmentManager


class PromptFirewall:
    """
    Main gateway security orchestrator that coordinates the prompt validation pipeline.

    Purpose:
    --------
    Acts as the entry point for prompt validation. It normalizes inputs, executes
    a suite of registered security detectors, aggregates findings, and logs
    telemetry without executing threat evaluation or request blocking themselves.

    Pipeline Steps:
    ---------------
    1. Input Validation: Verifies that the prompt is a non-null string instance.
    2. Timing: Starts a high-resolution timer.
    3. Normalization: Invokes TextNormalizer.normalize_text() to strip evasions.
    4. Execution: Runs all configured detectors sequentially (fail_fast is inactiv/.;e).
    5. Isolation: Intercepts detector execution exceptions under fail_secure conditions.
    6. Logging: Invokes AuditLogger.log_event() exactly once.
    7. Response: Packages results into a FirewallResponse DTO.

    Responsibilities:
    -----------------
    - Client prompt reception and validation.
    - Delegation of string cleaning to TextNormalizer.
    - Dynamic dispatch of inspection checks to BaseDetector subclasses.
    - Integration-level error mapping and timing calculations.
    - Routing audit events exactly once to AuditLogger.

    Responsibilities NOT Included:
    ------------------------------
    - Does NOT contain regex matching logic or rule databases.
    - Does NOT calculate composite/overall risk scores (delegated to Risk Engine).
    - Does NOT enforce compliance routing or block requests (delegated to Policy Engine).
    - Does NOT communicate directly with databases or invoke external LLMs.

    Dependency Inversion Principle (SOLID):
    ---------------------------------------
    PromptFirewall depends entirely on abstract base classes (BaseDetector, AuditLogger)
    rather than concrete implementations. This decouples orchestration from specific
    scanning rules or storage drivers, allowing other teams to register new detectors
    or loggers dynamically.

    OWASP Alignment:
    ----------------
    Serves as the framework's primary gateway defense layer, ensuring that incoming prompts
    are preprocessed and validated against OWASP LLM01 (Prompt Injection) threat patterns
    prior to model execution.

    Time Complexity:
    ----------------
    O(M * N) linear time, where M is the number of active pipeline detectors and N is
    the character size of the prompt.

    Space Complexity:
    -----------------
    O(N) memory to hold intermediate text copies and aggregated DetectionResult objects.

    Future Integrations:
    --------------------
    - Risk Engine (Sprint 7): Consumes the flat list of DetectionResult objects inside
      FirewallResponse to compute a unified framework risk index.
      (e.g., RiskEngine.evaluate_risk(firewall_response.results)).
    - Policy Engine (Sprint 8): Evaluates the compiled scan metrics against compliance
      policies to make final routing, filtering, or request-blocking decisions.
      (e.g., PolicyEngine.enforce_policy(firewall_response)).
    - Output Guard (Sprint 9): Executes post-generation guardrails on LLM completions.
    """

    def __init__(
        self,
        detectors: list[BaseDetector],
        audit_logger: AuditLogger,
        normalizer: TextNormalizer,
        fail_secure: bool = True,
    ) -> None:
        """
        Initializes the PromptFirewall.

        Args:
            detectors: Sequential pipeline of detectors implementing BaseDetector.
            audit_logger: A logging interface implementing AuditLogger.
            normalizer: A text normalizer class instance.
            fail_secure: If True, detector runtime errors default to security violations.
        """
        self._detectors = detectors
        self._audit_logger = audit_logger
        self._normalizer = normalizer
        self._fail_secure = fail_secure
        self._preprocessor = SecurityPreprocessor(normalizer=normalizer)
        self._segment_manager = PromptSegmentManager()

    def inspect_prompt(
        self,
        prompt: str,
        context: dict[str, Any] | None = None,
        security_context: Any | None = None,
    ) -> FirewallResponse:
        """
        Inspects a prompt string by executing the full validation pipeline.

        Args:
            prompt: The raw user prompt.
            context: Correlation and session metadata.

        Returns:
            FirewallResponse: Compiled results and timing statistics.

        Raises:
            ValidationError: If input validation constraints are violated.
            NormalizationError: If validation constraints inside normalizer are violated.
            FirewallError: If core pipeline or normalizer components fail.
        """
        if prompt is None:
            raise ValidationError("Prompt cannot be None")
        if not isinstance(prompt, str):
            raise ValidationError("Prompt must be a string instance")

        start_time = time.perf_counter()

        # Normalize & preprocess prompt (allowing ValidationError and NormalizationError to propagate naturally)
        try:
            norm_result = self._normalizer.normalize_text(prompt)
            normalized_prompt = norm_result.normalized_text
            norm_metadata = norm_result.metadata
            preprocessed = self._preprocessor.preprocess(prompt)
        except (ValidationError, NormalizationError):
            raise
        except Exception as e:
            raise FirewallError(f"Normalizer failed unexpectedly: {e}") from e

        request_id = context.get("request_id", "unknown") if context else "unknown"
        detector_context: dict[str, Any] = dict(context) if context else {}
        detector_context["preprocessed"] = preprocessed
        if security_context is not None:
            detector_context["security_context"] = security_context
            history = getattr(security_context, "conversation_history", None)
            if history:
                norm_history = []
                for turn in history:
                    # Preserve trusted application system/developer turns untouched; normalize non-trusted turns
                    if (
                        getattr(getattr(turn, "role", None), "value", None) in ("system", "developer")
                        and getattr(turn, "source_type", None) is not None
                        and getattr(turn, "trust_level", None) is not None
                        and turn.source_type.value == "system_context"
                        and turn.trust_level.value == "trusted"
                        and getattr(turn, "origin", "application") == "application"
                    ):
                        norm_history.append(turn)
                    else:
                        turn_norm = self._normalizer.normalize_text(turn.content).normalized_text
                        if turn_norm != turn.content and hasattr(turn, "with_sanitized_content"):
                            norm_history.append(turn.with_sanitized_content(turn_norm, reason="text_normalizer"))
                        elif hasattr(turn, "model_copy") and turn_norm != turn.content:
                            norm_history.append(turn.model_copy(update={"content": turn_norm}))
                        else:
                            norm_history.append(turn)
                detector_context["conversation_history"] = norm_history
            segs = getattr(security_context, "segments", None)
            if segs:
                norm_segs = []
                for seg in segs:
                    is_trusted_app_seg = (
                        getattr(seg, "source_type", None) is not None
                        and getattr(seg, "trust_level", None) is not None
                        and seg.source_type.value == "system_context"
                        and seg.trust_level.value == "trusted"
                        and getattr(seg, "origin", "application") == "application"
                        and not getattr(seg, "contains_external_content", False)
                    )
                    if is_trusted_app_seg:
                        norm_segs.append(seg)
                        continue
                    seg_norm = self._normalizer.normalize_text(seg.content).normalized_text
                    if seg_norm != seg.content and hasattr(seg, "with_sanitized_content"):
                        norm_segs.append(seg.with_sanitized_content(seg_norm, reason="text_normalizer"))
                    elif hasattr(seg, "model_copy") and seg_norm != seg.content:
                        norm_segs.append(seg.model_copy(update={"content": seg_norm}))
                    elif seg_norm == seg.content:
                        norm_segs.append(seg)
                    else:
                        norm_segs.append(
                            self._segment_manager.create_segment(
                                content=seg_norm,
                                source_type=seg.source_type,
                                trust_level=seg.trust_level,
                                segment_id=getattr(seg, "segment_id", None),
                                metadata=getattr(seg, "metadata", None),
                                role=getattr(seg, "role", None),
                                origin=getattr(seg, "origin", None),
                                turn_index=getattr(seg, "turn_index", None),
                                integrity=getattr(seg, "integrity", None),
                            )
                        )
                # Ensure a non-empty untrusted user prompt is always represented in segments
                # alongside application/external segments unless already present.
                sec_src = getattr(security_context, "source_type", None)
                sec_trust = getattr(security_context, "trust_level", None)
                sec_integ = dict(getattr(security_context, "integrity", None) or {})
                is_pure_app_ctx = (
                    sec_src is not None
                    and sec_src.value == "system_context"
                    and sec_trust is not None
                    and sec_trust.value == "trusted"
                    and sec_integ.get("metadata_origin") != "client_untrusted"
                    and not getattr(security_context, "contains_external_content", False)
                )
                has_user_seg = any(
                    getattr(getattr(s, "source_type", None), "value", "") == "user_input"
                    for s in norm_segs
                )
                if normalized_prompt.strip() and not is_pure_app_ctx and not has_user_seg:
                    norm_segs.append(
                        self._segment_manager.create_segment(
                            content=normalized_prompt,
                            source_type=sec_src if (sec_src and sec_src.value != "system_context") else "user_input",
                            trust_level=sec_trust if (sec_trust and sec_trust.value != "trusted") else "untrusted",
                            segment_id="user-1",
                            integrity=sec_integ,
                        )
                    )
                detector_context["segments"] = norm_segs
            else:
                sec_src = getattr(security_context, "source_type", None)
                sec_trust = getattr(security_context, "trust_level", None)
                sec_integ = dict(getattr(security_context, "integrity", None) or {})
                is_app_ctx = (
                    sec_src is not None
                    and sec_src.value == "system_context"
                    and sec_trust is not None
                    and sec_trust.value == "trusted"
                    and sec_integ.get("metadata_origin") != "client_untrusted"
                    and not getattr(security_context, "contains_external_content", False)
                )
                if is_app_ctx:
                    detector_context["segments"] = [
                        self._segment_manager.from_application(
                            content=normalized_prompt,
                            segment_id="app-1",
                        )
                    ]
                elif sec_src is not None and sec_src.value != "system_context":
                    detector_context["segments"] = [
                        self._segment_manager.create_segment(
                            content=normalized_prompt,
                            source_type=sec_src,
                            trust_level=sec_trust,
                            segment_id="user-1",
                            integrity=sec_integ,
                        )
                    ]
                else:
                    detector_context["segments"] = self._segment_manager.from_raw_prompt(normalized_prompt)
        else:
            detector_context["segments"] = self._segment_manager.from_raw_prompt(normalized_prompt)
        results: list[DetectionResult] = []

        # Execute every detector sequentially
        for detector in self._detectors:
            detector_start = time.perf_counter()
            try:
                result = detector.detect(normalized_prompt, detector_context)
                results.append(result)
            except DetectorExecutionError as dee:
                if self._fail_secure:
                    detector_elapsed = (time.perf_counter() - detector_start) * 1000.0
                    error_result = self._build_error_result(
                        detector, request_id, detector_elapsed, dee
                    )
                    results.append(error_result)
                else:
                    raise
            except Exception as e:
                wrapped_error = DetectorExecutionError(
                    f"Unexpected detector execution crash: {e}"
                )
                if self._fail_secure:
                    detector_elapsed = (time.perf_counter() - detector_start) * 1000.0
                    error_result = self._build_error_result(
                        detector, request_id, detector_elapsed, e
                    )
                    results.append(error_result)
                else:
                    raise wrapped_error from e

        # Execute bounded decode-and-rescan for encoding detectors exposing extract_decoded_views
        for detector in self._detectors:
            if not hasattr(detector, "extract_decoded_views") or not detector.config.enabled:
                continue
            rescan_start = time.perf_counter()
            budget_ms = float(getattr(detector, "decode_budget_ms", 250.0))
            deadline = rescan_start + (budget_ms / 1000.0)
            limit_emitted = False

            def _emit_limit_once(reason: str) -> None:
                nonlocal limit_emitted
                if not limit_emitted:
                    limit_emitted = True
                    results.append(
                        self._build_encoding_limit_result(
                            detector,
                            request_id,
                            (time.perf_counter() - rescan_start) * 1000.0,
                            reason,
                        )
                    )

            try:
                views_result = detector.extract_decoded_views(prompt, deadline=deadline)
                if views_result.limit_exceeded:
                    _emit_limit_once(views_result.limit_reason)

                for view in views_result.views:
                    if time.perf_counter() > deadline:
                        _emit_limit_once("time_budget")
                        break

                    decoded_norm = self._normalizer.normalize_text(view.text).normalized_text
                    rescan_context = dict(detector_context)
                    rescan_context.pop("conversation_history", None)
                    rescan_context["is_decoded_rescan"] = True
                    rescan_context["segments"] = self._segment_manager.from_raw_prompt(decoded_norm)
                    view_had_hit = False
                    for other in self._detectors:
                        if other is detector:
                            continue
                        if time.perf_counter() > deadline:
                            _emit_limit_once("time_budget")
                            break
                        other_start = time.perf_counter()
                        try:
                            other_res = other.detect(decoded_norm, rescan_context)
                        except DetectorExecutionError as dee:
                            if self._fail_secure:
                                other_elapsed = (time.perf_counter() - other_start) * 1000.0
                                err_res = self._build_error_result(
                                    other, request_id, other_elapsed, dee
                                )
                                results.append(
                                    self._with_rescan_provenance(
                                        err_res, view, {"error_during_rescan": True}
                                    )
                                )
                                continue
                            raise
                        except Exception as e:
                            wrapped_other_error = DetectorExecutionError(
                                f"Unexpected detector execution crash during decoded-view rescan: {e}"
                            )
                            if self._fail_secure:
                                other_elapsed = (time.perf_counter() - other_start) * 1000.0
                                err_res = self._build_error_result(
                                    other, request_id, other_elapsed, e
                                )
                                results.append(
                                    self._with_rescan_provenance(
                                        err_res, view, {"error_during_rescan": True}
                                    )
                                )
                                continue
                            raise wrapped_other_error from e

                        if other_res.status == DetectionStatus.ERROR:
                            results.append(
                                self._with_rescan_provenance(
                                    other_res, view, {"error_during_rescan": True}
                                )
                            )
                        elif (
                            other_res.threat_type != ThreatType.NONE
                            or other_res.severity != SeverityLevel.INFORMATIONAL
                        ):
                            view_had_hit = True
                            results.append(self._with_rescan_provenance(other_res, view))

                    if time.perf_counter() > deadline:
                        _emit_limit_once("time_budget")
                        break

                    if not view_had_hit and hasattr(detector, "match_directive_lexicon"):
                        dir_res = detector.match_directive_lexicon(
                            decoded_norm, view, request_id
                        )
                        if dir_res is not None:
                            results.append(dir_res)
            except DetectorExecutionError as dee:
                if self._fail_secure:
                    elapsed_ms = (time.perf_counter() - rescan_start) * 1000.0
                    results.append(
                        self._build_error_result(detector, request_id, elapsed_ms, dee)
                    )
                else:
                    raise
            except Exception as e:
                wrapped_error = DetectorExecutionError(
                    f"Unexpected detector execution crash during decode-and-rescan: {e}"
                )
                if self._fail_secure:
                    elapsed_ms = (time.perf_counter() - rescan_start) * 1000.0
                    results.append(
                        self._build_error_result(detector, request_id, elapsed_ms, e)
                    )
                else:
                    raise wrapped_error from e

        # Calculate total latency
        total_time_ms = (time.perf_counter() - start_time) * 1000.0

        # Create response DTO
        response = FirewallResponse(
            request_id=request_id,
            normalized_prompt=normalized_prompt,
            results=results,
            execution_time_ms=total_time_ms,
        )

        # Call log_event exactly once (safeguarded to prevent logging failures from blocking responses)
        details = {
            "request_id": request_id,
            "normalized_prompt": normalized_prompt,
            "execution_time_ms": total_time_ms,
            "detector_count": len(self._detectors),
            "results": [r.to_dict() for r in results],
            "normalization_metadata": norm_metadata.to_dict(),
        }

        try:
            self._audit_logger.log_event("PROMPT_AUDIT", request_id, details)
        except Exception as logger_error:
            # TODO: Implement logging resilience handling (e.g. local queuing database, log rotation file fallback,
            # or alerts dashboard) to prevent audit pipeline downtime from blocking the main request loop.
            pass

        return response

    def _build_error_result(
        self,
        detector: BaseDetector,
        request_id: str,
        elapsed_time_ms: float,
        error: Exception,
    ) -> DetectionResult:
        """
        Constructs a standard ERROR-flagged DetectionResult representing a detector execution failure.
        """
        return DetectionResult(
            request_id=request_id,
            detector_name=detector.detector_name,
            threat_type=ThreatType.NONE,
            severity=SeverityLevel.CRITICAL,
            confidence=1.0,
            matched_text="",
            evidence=f"Detector error occurred during execution: {error}",
            execution_time_ms=elapsed_time_ms,
            status=DetectionStatus.ERROR,
            timestamp=datetime.now(timezone.utc),
            metadata={"error_type": error.__class__.__name__, "message": str(error)},
        )

    def _with_rescan_provenance(
        self,
        result: DetectionResult,
        view: Any,
        extra_metadata: dict[str, Any] | None = None,
    ) -> DetectionResult:
        """Copies a DetectionResult while attaching decoded-view provenance metadata."""
        tagged_meta = dict(result.metadata)
        tagged_meta["decoded_via"] = view.chain
        tagged_meta["decode_depth"] = view.depth
        if extra_metadata:
            tagged_meta.update(extra_metadata)
        return DetectionResult(
            request_id=result.request_id,
            detector_name=result.detector_name,
            threat_type=result.threat_type,
            severity=result.severity,
            confidence=result.confidence,
            matched_text=result.matched_text,
            evidence=result.evidence,
            execution_time_ms=result.execution_time_ms,
            status=result.status,
            timestamp=result.timestamp,
            metadata=tagged_meta,
        )

    def _build_encoding_limit_result(
        self,
        detector: BaseDetector,
        request_id: str,
        elapsed_time_ms: float,
        reason: str,
    ) -> DetectionResult:
        """
        Constructs a visible ENC-LIMIT finding when decode/rescan bounds are breached.
        Under fail_secure=True, emits DetectionStatus.ERROR with MEDIUM severity (0.65)
        so incomplete mandatory inspection halts pipeline execution before LLM invocation
        while keeping threat classification separate from policy enforcement.
        """
        severity = SeverityLevel.MEDIUM if self._fail_secure else SeverityLevel.LOW
        confidence = 0.65 if self._fail_secure else 0.30
        status = DetectionStatus.ERROR if self._fail_secure else DetectionStatus.SUCCESS
        return DetectionResult(
            request_id=request_id,
            detector_name=detector.detector_name,
            threat_type=ThreatType.UNICODE_OBFUSCATION,
            severity=severity,
            confidence=confidence,
            matched_text="",
            evidence=f"Encoding decode/rescan limit exceeded: {reason or 'bound_reached'}.",
            execution_time_ms=elapsed_time_ms,
            status=status,
            timestamp=datetime.now(timezone.utc),
            metadata={
                "rule_id": "ENC-LIMIT",
                "rule_name": "Encoding Limit Exceeded",
                "category": "encoding_limit_exceeded",
                "matched_rule": "ENC-LIMIT: Encoding Limit Exceeded",
                "reason": reason or "bound_reached",
                "incomplete_inspection": True,
                "fail_secure": self._fail_secure,
            },
        )
