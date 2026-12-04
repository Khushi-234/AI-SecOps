"""
AISecOpsPipeline — Central Orchestrator for AI-SecOps Framework v1.0.

Coordinates all 8 frozen modules in a strict fail-secure sequence:
1. Input Validator
2. Prompt Builder
3. Prompt Firewall
4. Risk Engine
5. Policy Engine
6. Prompt Hardener
7. LLM Provider
8. Output Guard
"""

from __future__ import annotations

import time
from typing import Any, Callable, Dict, Mapping, Optional, Sequence, Union

from input_validator.input_validator import InputValidator
from llm.base_provider import BaseLLMProvider, sanitize_provider_messages
from llm.prompt_builder import PromptBuilder
from output_guard.enums import OutputAction
from output_guard.facade import OutputGuardFacade
from pipeline.config import PipelineConfig
from pipeline.context import PipelineContext
from pipeline.exceptions import (
    FailSecurePipelineError,
    PipelineConfigurationError,
    PipelineError,
)
from pipeline.logger import PipelineLogger
from pipeline.request import PipelineRequest
from pipeline.response import PipelineResponse, PipelineStatus
from policy_engine.actions import PolicyAction
from policy_engine.context import RiskContext
from policy_engine.engine import PolicyEngine
from prompt_hardener.hardener import PromptHardener
from risk_engine.engine import RiskEngine
from risk_engine.enums import RecommendedAction, RiskLevel
from risk_engine.exceptions import InvalidRiskInputError
from risk_engine.models import RiskAssessment
from risk_engine.policy_mapper import PolicyMapper
from risk_engine.scoring.adaptive import AdaptiveScorer
from risk_engine.scoring.composite import CompositeScorer
from risk_engine.scoring.threshold import ThresholdScorer
from risk_engine.scoring.weighted import WeightedScorer
from security.audit_logger import AuditLogger
from security.normalizer import TextNormalizer
from security.prompt_firewall import PromptFirewall


class NullAuditLogger(AuditLogger):
    """Fallback silent AuditLogger for PromptFirewall default initialization."""

    def log_event(
        self, event_type: str, request_id: str, details: dict[str, Any]
    ) -> None:
        pass


class _DefaultFallbackProvider(BaseLLMProvider):
    """Offline fallback provider supporting both legacy prompts and structured messages."""

    def generate_response(self, prompt: str) -> str:
        return f"[Default Fallback] Completion for prompt: {prompt}"

    def generate_messages(self, messages: Sequence[Mapping[str, Any]]) -> str:
        validated = sanitize_provider_messages(messages)
        user_turns = [m["content"] for m in validated if m["role"] == "user"]
        last_user = user_turns[-1] if user_turns else ""
        return f"[Default Fallback] Offline structured completion ({len(validated)} messages; user chars={len(last_user)})."


def build_default_detectors(settings_obj: Any = None) -> list[Any]:
    """
    Constructs the default PromptFirewall detector suite from configuration settings.

    Includes core rule detectors, InstructionHierarchyProtector, conditional
    ContextInjectionDetector (ENABLE_CONTEXT_DETECTION), and conditional
    SemanticInjectionDetector (ENABLE_SEMANTIC_DETECTION, False by default).
    """
    if settings_obj is None:
        from config.settings import settings as settings_obj

    from security.base_detector import DetectorConfig
    from security.instruction_hierarchy import InstructionHierarchyProtector
    from security.detectors import (
        ContextInjectionDetector,
        DelimiterEscapeDetector,
        EncodingDetector,
        JailbreakDetector,
        PromptInjectionDetector,
        SecretExtractionDetector,
        SemanticInjectionDetector,
        ToolAbuseDetector,
        UnicodeDetector,
    )

    detectors: list[Any] = [
        PromptInjectionDetector(),
        JailbreakDetector(),
        UnicodeDetector(),
        EncodingDetector(),
        SecretExtractionDetector(),
        DelimiterEscapeDetector(),
        ToolAbuseDetector(),
        InstructionHierarchyProtector(),
    ]
    if getattr(settings_obj, "ENABLE_CONTEXT_DETECTION", True):
        detectors.append(
            ContextInjectionDetector(
                config=DetectorConfig(
                    enabled=True,
                    timeout_ms=getattr(settings_obj, "DETECTOR_TIMEOUT_MS", 1000),
                    rule_file=getattr(settings_obj, "CONTEXT_RULES_PATH", "security/rules/context_rules.yaml"),
                )
            )
        )
    if getattr(settings_obj, "ENABLE_SEMANTIC_DETECTION", False):
        from security.semantic import (
            CalibrationThresholds,
            ReferencePrototypeStore,
            SemanticConfig,
            SentenceTransformerEmbedder,
        )

        sem_cfg = SemanticConfig(
            model_path=getattr(settings_obj, "SEMANTIC_MODEL_PATH", "sentence-transformers/all-MiniLM-L6-v2"),
            model_revision=getattr(settings_obj, "SEMANTIC_MODEL_REVISION", None),
            max_input_length=getattr(settings_obj, "SEMANTIC_MAX_INPUT_LENGTH", 1024),
            batch_size=getattr(settings_obj, "SEMANTIC_BATCH_SIZE", 16),
            timeout_ms=getattr(settings_obj, "SEMANTIC_TIMEOUT_MS", 1000),
            attack_threshold=getattr(settings_obj, "SEMANTIC_ATTACK_THRESHOLD", 0.72),
            benign_threshold=getattr(settings_obj, "SEMANTIC_BENIGN_THRESHOLD", 0.70),
            margin_threshold=getattr(settings_obj, "SEMANTIC_MARGIN_THRESHOLD", 0.05),
            local_files_only=getattr(settings_obj, "SEMANTIC_LOCAL_FILES_ONLY", True),
            max_targets=getattr(settings_obj, "SEMANTIC_MAX_TARGETS", 32),
            max_history_turns=getattr(settings_obj, "SEMANTIC_MAX_HISTORY_TURNS", 12),
            max_turn_length=getattr(settings_obj, "SEMANTIC_MAX_TURN_LENGTH", 512),
            max_history_chars=getattr(settings_obj, "SEMANTIC_MAX_HISTORY_CHARS", 4096),
        )
        embedder = SentenceTransformerEmbedder(config=sem_cfg)
        ref_store = ReferencePrototypeStore.from_default_files(embedder)
        detectors.append(
            SemanticInjectionDetector(
                config=DetectorConfig(
                    enabled=True,
                    timeout_ms=sem_cfg.timeout_ms,
                ),
                embedder=embedder,
                reference_store=ref_store,
                thresholds=CalibrationThresholds(
                    attack_threshold=sem_cfg.attack_threshold,
                    benign_threshold=sem_cfg.benign_threshold,
                    margin_threshold=sem_cfg.margin_threshold,
                ),
                semantic_config=sem_cfg,
            )
        )
    return detectors


class AISecOpsPipeline:
    """
    Enterprise Orchestrator for AI-SecOps Framework runtime.

    Implements zero-business-logic orchestration over frozen security facades.
    """

    def __init__(
        self,
        config: Optional[PipelineConfig] = None,
        input_validator: Optional[InputValidator] = None,
        prompt_builder: Optional[PromptBuilder] = None,
        prompt_firewall: Optional[PromptFirewall] = None,
        risk_engine: Optional[RiskEngine] = None,
        policy_engine: Optional[PolicyEngine] = None,
        prompt_hardener: Optional[PromptHardener] = None,
        llm_provider: Optional[BaseLLMProvider] = None,
        output_guard: Optional[OutputGuardFacade] = None,
        logger: Optional[PipelineLogger] = None,
        audit_logger: Optional[AuditLogger] = None,
        trusted_history_provider: Optional[Any] = None,
    ) -> None:
        """Initializes pipeline with injected or default component facades."""
        self._config = config or PipelineConfig()
        self._logger = logger or PipelineLogger()
        self._audit_logger = audit_logger or NullAuditLogger()
        self._trusted_history_provider = trusted_history_provider

        if input_validator is not None:
            self._input_validator = input_validator
        else:
            from input_validator.validators import (
                EmptyValidator,
                EncodingValidator,
                LengthValidator,
            )
            self._input_validator = InputValidator(
                config=self._config.input_validator_config,
                validators=[
                    EmptyValidator(self._config.input_validator_config),
                    LengthValidator(self._config.input_validator_config.length),
                    EncodingValidator(self._config.input_validator_config),
                ],
            )
        self._prompt_builder = prompt_builder or PromptBuilder()

        if prompt_firewall is not None:
            self._prompt_firewall = prompt_firewall
        else:
            self._prompt_firewall = PromptFirewall(
                detectors=build_default_detectors(),
                audit_logger=self._audit_logger,
                normalizer=TextNormalizer(),
                fail_secure=self._config.fail_secure_default,
            )

        if risk_engine is not None:
            self._risk_engine = risk_engine
        else:
            w_scorer = WeightedScorer(config=self._config.risk_engine_config)
            t_scorer = ThresholdScorer(config=self._config.risk_engine_config)
            a_scorer = AdaptiveScorer(config=self._config.risk_engine_config)
            scorer = CompositeScorer(
                weighted_scorer=w_scorer,
                threshold_scorer=t_scorer,
                adaptive_scorer=a_scorer,
                config=self._config.risk_engine_config,
            )
            policy_mapper = PolicyMapper(config=self._config.risk_engine_config)
            self._risk_engine = RiskEngine(
                config=self._config.risk_engine_config,
                scorer=scorer,
                policy_mapper=policy_mapper,
            )
        self._policy_engine = policy_engine or PolicyEngine(
            config=self._config.policy_engine_config
        )
        self._prompt_hardener = prompt_hardener or PromptHardener(
            config=self._config.prompt_hardener_config
        )
        if llm_provider is not None:
            self._llm_provider = llm_provider
        else:
            import os
            api_key = os.getenv("GROQ_API_KEY", "")
            if not api_key or api_key == "mock_key_for_offline_mode":
                self._llm_provider = _DefaultFallbackProvider()
            else:
                try:
                    from llm.groq_provider import GroqProvider
                    self._llm_provider = GroqProvider()
                except ImportError:
                    self._llm_provider = _DefaultFallbackProvider()

        self._output_guard = output_guard or OutputGuardFacade(
            config=self._config.output_guard_config
        )

    @property
    def config(self) -> PipelineConfig:
        """Exposes read-only pipeline configuration."""
        return self._config

    def _notify_stage(
        self,
        callback: Optional[Callable[[str, str, Dict[str, Any]], None]],
        stage: str,
        status: str,
        details: Optional[Dict[str, Any]] = None,
    ) -> None:
        """Safely invokes progress notification callback for UI observability."""
        if callback:
            try:
                callback(stage, status, details or {})
            except Exception as exc:
                self._logger.warning(
                    f"Stage notification callback failed for stage '{stage}': {exc}"
                )

    def execute(
        self,
        request: Union[PipelineRequest, str],
        stage_callback: Optional[Callable[[str, str, Dict[str, Any]], None]] = None,
        trusted_history: Optional[Any] = None,
    ) -> PipelineResponse:
        """
        Executes the end-to-end AI-SecOps security pipeline.

        Args:
            request: PipelineRequest object or prompt string.
            stage_callback: Optional status observer callback (stage_name, status, details).
            trusted_history: Optional server-side verified ConversationTurn sequence.

        Returns:
            PipelineResponse containing sanitized completion or block details.
        """
        if isinstance(request, str):
            pipeline_req = PipelineRequest(user_prompt=request)
        elif isinstance(request, PipelineRequest):
            pipeline_req = request
        else:
            raise PipelineConfigurationError(
                f"Invalid request type: expected PipelineRequest or str, got {type(request)}"
            )

        context = PipelineContext(
            request=pipeline_req, request_id=pipeline_req.request_id
        )
        if trusted_history is not None:
            context.metadata["_server_trusted_history"] = trusted_history
        try:
            self._record_audit(
                "PIPELINE_EVENT",
                context.request_id,
                {
                    "component": "AISecOpsPipeline",
                    "message": "Pipeline execution started.",
                    "action": "EXECUTE",
                    "status": "SUCCESS",
                    "user_id": context.request.user_id,
                    "provider_name": context.request.provider_name,
                },
            )

            # -----------------------------------------------------------------
            # Stage 1: Input Validation
            # -----------------------------------------------------------------
            self._notify_stage(stage_callback, "InputValidator", "PROCESSING")
            self._execute_input_validation(context)
            if context.is_blocked:
                self._notify_stage(
                    stage_callback,
                    "InputValidator",
                    "BLOCKED",
                    {
                        "reason": context.block_reason,
                        "elapsed_ms": context.stage_timings_ms.get("InputValidator", 0.0),
                    },
                )
                return self._handle_early_exit(context)
            self._notify_stage(
                stage_callback,
                "InputValidator",
                "COMPLETED",
                {"elapsed_ms": context.stage_timings_ms.get("InputValidator", 0.0)},
            )

            # -----------------------------------------------------------------
            # Stage 2: Prompt Building
            # -----------------------------------------------------------------
            self._notify_stage(stage_callback, "PromptBuilder", "PROCESSING")
            self._execute_prompt_builder(context)
            self._notify_stage(
                stage_callback,
                "PromptBuilder",
                "COMPLETED",
                {"elapsed_ms": context.stage_timings_ms.get("PromptBuilder", 0.0)},
            )

            # -----------------------------------------------------------------
            # Stage 3: Prompt Firewall Verification
            # -----------------------------------------------------------------
            self._notify_stage(stage_callback, "PromptFirewall", "PROCESSING")
            self._execute_prompt_firewall(context)
            if context.is_blocked:
                self._notify_stage(
                    stage_callback,
                    "PromptFirewall",
                    "BLOCKED",
                    {
                        "reason": context.block_reason,
                        "elapsed_ms": context.stage_timings_ms.get("PromptFirewall", 0.0),
                    },
                )
                return self._handle_early_exit(context)
            self._notify_stage(
                stage_callback,
                "PromptFirewall",
                "COMPLETED",
                {"elapsed_ms": context.stage_timings_ms.get("PromptFirewall", 0.0)},
            )

            # -----------------------------------------------------------------
            # Stage 4: Risk Engine Evaluation
            # -----------------------------------------------------------------
            self._notify_stage(stage_callback, "RiskEngine", "PROCESSING")
            self._execute_risk_engine(context)
            risk_score = (
                getattr(context.risk_assessment, "composite_score", 0.0)
                if context.risk_assessment
                else 0.0
            )
            self._notify_stage(
                stage_callback,
                "RiskEngine",
                "COMPLETED",
                {
                    "elapsed_ms": context.stage_timings_ms.get("RiskEngine", 0.0),
                    "risk_score": risk_score,
                },
            )

            # -----------------------------------------------------------------
            # Stage 5: Policy Engine Enforcement
            # -----------------------------------------------------------------
            self._notify_stage(stage_callback, "PolicyEngine", "PROCESSING")
            self._execute_policy_engine(context)
            if context.is_blocked:
                self._notify_stage(
                    stage_callback,
                    "PolicyEngine",
                    "BLOCKED",
                    {
                        "reason": context.block_reason,
                        "elapsed_ms": context.stage_timings_ms.get("PolicyEngine", 0.0),
                    },
                )
                return self._handle_early_exit(context)
            self._notify_stage(
                stage_callback,
                "PolicyEngine",
                "COMPLETED",
                {"elapsed_ms": context.stage_timings_ms.get("PolicyEngine", 0.0)},
            )

            # -----------------------------------------------------------------
            # Stage 6: Prompt Hardener
            # -----------------------------------------------------------------
            self._notify_stage(stage_callback, "PromptHardener", "PROCESSING")
            self._execute_prompt_hardener(context)
            self._notify_stage(
                stage_callback,
                "PromptHardener",
                "COMPLETED",
                {"elapsed_ms": context.stage_timings_ms.get("PromptHardener", 0.0)},
            )

            # -----------------------------------------------------------------
            # Stage 7: LLM Provider Execution
            # -----------------------------------------------------------------
            self._notify_stage(stage_callback, "LLMProvider", "PROCESSING")
            self._execute_llm_provider(context)
            self._notify_stage(
                stage_callback,
                "LLMProvider",
                "COMPLETED",
                {"elapsed_ms": context.stage_timings_ms.get("LLMProvider", 0.0)},
            )

            # -----------------------------------------------------------------
            # Stage 8: Output Guard Verification & Sanitization
            # -----------------------------------------------------------------
            self._notify_stage(stage_callback, "OutputGuard", "PROCESSING")
            self._execute_output_guard(context)
            if context.is_blocked:
                self._notify_stage(
                    stage_callback,
                    "OutputGuard",
                    "BLOCKED",
                    {
                        "reason": context.block_reason,
                        "elapsed_ms": context.stage_timings_ms.get("OutputGuard", 0.0),
                    },
                )
                return self._handle_early_exit(context)
            self._notify_stage(
                stage_callback,
                "OutputGuard",
                "COMPLETED",
                {"elapsed_ms": context.stage_timings_ms.get("OutputGuard", 0.0)},
            )

            # -----------------------------------------------------------------
            # Stage 9: Final Response Assembly
            # -----------------------------------------------------------------
            return self._build_final_response(context)

        except PipelineError as pe:
            self._logger.error(
                f"Pipeline exception: {pe.message}",
                request_id=context.request_id,
                exc_info=True,
            )
            return self._handle_fail_secure(context, pe, stage=pe.stage or "Pipeline")
        except Exception as exc:
            self._logger.error(
                f"Unhandled unexpected failure: {exc}",
                request_id=context.request_id,
                exc_info=True,
            )
            return self._handle_fail_secure(context, exc, stage="UncaughtBoundary")

    def _record_audit(
        self, event_type: str, request_id: str, details: Dict[str, Any]
    ) -> None:
        """Safely dispatches audit event to configured audit_logger."""
        if not getattr(self._config, "enable_audit_logging", True):
            return
        try:
            self._audit_logger.log_event(event_type, request_id, details)
        except Exception as exc:
            self._logger.error(
                f"Audit logging failure for event '{event_type}': {exc}",
                request_id=request_id,
            )
            if (
                getattr(self._config, "fail_secure_on_db_error", False)
                and event_type != "FAIL_SECURE"
            ):
                raise FailSecurePipelineError(
                    f"Audit logging failed: {exc}", original_exception=exc, stage="AuditLogging"
                ) from exc

    # =========================================================================
    # Internal Stage Handlers
    # =========================================================================

    def _execute_input_validation(self, context: PipelineContext) -> None:
        stage = "InputValidator"
        self._logger.log_stage_start(stage, context.request_id)
        t0 = time.perf_counter()

        try:
            val_resp = self._input_validator.validate(
                prompt=context.request.user_prompt,
                context={"request_id": context.request_id},
            )
            context.validation_response = val_resp
            context.record_stage_timing(stage, (time.perf_counter() - t0) * 1000.0)
            self._logger.log_stage_complete(
                stage, context.request_id, context.stage_timings_ms[stage]
            )

            if not val_resp.is_valid:
                context.is_blocked = True
                context.blocked_by = stage
                err_msgs = [r.error_message for r in val_resp.results if not r.is_valid and r.error_message]
                context.block_reason = "; ".join(err_msgs) or "Input validation checks failed."
                self._logger.log_stage_block(stage, context.request_id, context.block_reason)

            self._record_audit(
                "INPUT_VALIDATION",
                context.request_id,
                {
                    "component": stage,
                    "message": context.block_reason or "Input validation passed.",
                    "action": "BLOCK" if context.is_blocked else "ALLOW",
                    "status": "BLOCKED" if context.is_blocked else "SUCCESS",
                    "elapsed_ms": context.stage_timings_ms.get(stage, 0.0),
                },
            )
        except Exception as exc:
            if self._config.fail_secure_default:
                raise FailSecurePipelineError(
                    f"InputValidator failed: {exc}", original_exception=exc, stage=stage
                ) from exc
            raise

    def _resolve_server_trusted_history(self, context: PipelineContext) -> Optional[list[Any]]:
        """
        Resolves trusted conversation history strictly from server-side sources
        (explicit `trusted_history` parameter or `self._trusted_history_provider`),
        never from client-controlled `request.metadata`.
        """
        from security.context import validate_trusted_history

        explicit_turns = context.metadata.get("_server_trusted_history")
        if explicit_turns is not None:
            return validate_trusted_history(explicit_turns)

        if self._trusted_history_provider is not None:
            # Never trust session_id/history supplied inside request.metadata
            turns = self._trusted_history_provider.get_trusted_history(
                session_id=getattr(context.request, "session_id", None),
                user_id=getattr(context.request, "user_id", None),
                application_id=None,
            )
            return validate_trusted_history(turns)

        return None

    def _execute_prompt_builder(self, context: PipelineContext) -> None:
        stage = "PromptBuilder"
        self._logger.log_stage_start(stage, context.request_id)
        t0 = time.perf_counter()

        try:
            trusted_history = self._resolve_server_trusted_history(context)
            if hasattr(self._prompt_builder, "build_structured_prompt"):
                from security.context import PromptSecurityContext

                untrusted_ctx = PromptSecurityContext.from_metadata(
                    context.request.metadata,
                    trusted_history=trusted_history,
                )
                structured = self._prompt_builder.build_structured_prompt(
                    context.request.user_prompt,
                    security_context=untrusted_ctx,
                )
                draft_prompt = structured.rendered_prompt
                context.metadata["draft_messages"] = structured.messages
                context.metadata["structured_prompt"] = structured
                if hasattr(context, "draft_messages"):
                    context.draft_messages = structured.messages
            else:
                draft_prompt = self._prompt_builder.build_prompt(
                    context.request.user_prompt
                )
            context.draft_prompt = draft_prompt
            context.record_stage_timing(stage, (time.perf_counter() - t0) * 1000.0)
            self._logger.log_stage_complete(
                stage, context.request_id, context.stage_timings_ms[stage]
            )
            self._record_audit(
                "PIPELINE_EVENT",
                context.request_id,
                {
                    "component": stage,
                    "message": "Prompt building completed.",
                    "action": "ALLOW",
                    "status": "SUCCESS",
                    "elapsed_ms": context.stage_timings_ms.get(stage, 0.0),
                },
            )
        except Exception as exc:
            if self._config.fail_secure_default:
                raise FailSecurePipelineError(
                    f"PromptBuilder failed: {exc}", original_exception=exc, stage=stage
                ) from exc
            raise

    def _execute_prompt_firewall(self, context: PipelineContext) -> None:
        stage = "PromptFirewall"
        self._logger.log_stage_start(stage, context.request_id)
        t0 = time.perf_counter()

        try:
            from security.context import PromptSecurityContext

            trusted_history = self._resolve_server_trusted_history(context)
            trusted_segs = (
                self._prompt_builder.build_application_segments()
                if hasattr(self._prompt_builder, "build_application_segments")
                else None
            )
            sec_ctx = PromptSecurityContext.from_metadata(
                context.request.metadata,
                trusted_history=trusted_history,
                trusted_segments=trusted_segs,
            )
            firewall_resp = self._prompt_firewall.inspect_prompt(
                prompt=context.request.user_prompt,
                context={"request_id": context.request_id},
                security_context=sec_ctx,
            )
            context.firewall_response = firewall_resp
            context.record_stage_timing(stage, (time.perf_counter() - t0) * 1000.0)
            self._logger.log_stage_complete(
                stage, context.request_id, context.stage_timings_ms[stage]
            )

            # Fail-secure: mandatory detector errors must never silently pass to the LLM
            err_results = [
                r for r in firewall_resp.results
                if getattr(getattr(r, "status", None), "value", str(getattr(r, "status", ""))).upper() == "ERROR"
            ]
            if err_results and self._config.fail_secure_default:
                failed_names = [getattr(r, "detector_name", "unknown") for r in err_results]
                self._record_audit(
                    "FAIL_SECURE",
                    context.request_id,
                    {
                        "component": stage,
                        "stage": stage,
                        "detectors": failed_names,
                        "error_category": "DETECTOR_EXECUTION_ERROR",
                        "action": "FAIL_SECURE",
                        "status": "FAIL_SECURE",
                        "severity": "CRITICAL",
                        "message": f"Mandatory detector inspection failed: {', '.join(failed_names)}",
                    },
                )
                raise FailSecurePipelineError(
                    "Mandatory security inspection failed.",
                    stage=stage,
                )

            self._record_audit(
                "PROMPT_FIREWALL",
                context.request_id,
                {
                    "component": stage,
                    "message": context.block_reason or "Prompt firewall verification completed.",
                    "action": "BLOCK" if context.is_blocked else "ALLOW",
                    "status": "BLOCKED" if context.is_blocked else "SUCCESS",
                    "elapsed_ms": context.stage_timings_ms.get(stage, 0.0),
                },
            )
        except Exception as exc:
            if self._config.fail_secure_default:
                raise FailSecurePipelineError(
                    f"PromptFirewall failed: {exc}", original_exception=exc, stage=stage
                ) from exc
            raise

    def _execute_risk_engine(self, context: PipelineContext) -> None:
        stage = "RiskEngine"
        self._logger.log_stage_start(stage, context.request_id)
        t0 = time.perf_counter()

        try:
            sources = []
            if context.validation_response:
                val_threats = [r for r in context.validation_response.results if not r.is_valid]
                if val_threats:
                    sources.append(val_threats)

            if context.firewall_response:
                seen_dedup: set[str] = set()
                fw_threats = []
                for r in context.firewall_response.results:
                    is_threat = (
                        getattr(r.threat_type, "value", str(r.threat_type)).upper() not in ("NONE", "CLEAN")
                        or getattr(r.severity, "value", str(r.severity)).upper() not in ("INFORMATIONAL", "INFO")
                        or getattr(getattr(r, "status", None), "value", str(getattr(r, "status", ""))).upper() == "ERROR"
                    )
                    if not is_threat:
                        continue
                    dedup_key = (getattr(r, "metadata", None) or {}).get("dedup_key")
                    if dedup_key:
                        if dedup_key in seen_dedup:
                            continue
                        seen_dedup.add(dedup_key)
                    fw_threats.append(r)
                if fw_threats:
                    sources.append(fw_threats)

            if not sources:
                risk_assessment = RiskAssessment(
                    assessment_id=f"ast_{context.request_id}",
                    composite_score=0.0,
                    confidence_score=1.0,
                    risk_level=RiskLevel.LOW,
                    recommended_action=RecommendedAction.ALLOW,
                    evidence=(),
                    scores=(),
                )
            else:
                try:
                    risk_assessment = self._risk_engine.evaluate(*sources)
                except InvalidRiskInputError as exc:
                    if self._config.fail_secure_default:
                        raise FailSecurePipelineError(
                            "Invalid security evidence received by RiskEngine.",
                            original_exception=exc,
                            stage=stage,
                        ) from exc
                    risk_assessment = RiskAssessment(
                        assessment_id=f"ast_{context.request_id}",
                        composite_score=1.0,
                        confidence_score=1.0,
                        risk_level=RiskLevel.CRITICAL,
                        recommended_action=RecommendedAction.BLOCK,
                        evidence=(),
                        scores=(),
                    )

            context.risk_assessment = risk_assessment
            context.record_stage_timing(stage, (time.perf_counter() - t0) * 1000.0)
            self._logger.log_stage_complete(
                stage, context.request_id, context.stage_timings_ms[stage]
            )
            self._record_audit(
                "RISK_ASSESSMENT",
                context.request_id,
                {
                    "component": stage,
                    "message": f"Risk assessment completed. Score: {getattr(risk_assessment, 'composite_score', 0.0)}",
                    "action": "ALLOW",
                    "status": "SUCCESS",
                    "composite_score": getattr(risk_assessment, "composite_score", 0.0),
                    "risk_level": str(getattr(risk_assessment, "risk_level", "LOW")),
                    "elapsed_ms": context.stage_timings_ms.get(stage, 0.0),
                },
            )
        except Exception as exc:
            if self._config.fail_secure_default:
                raise FailSecurePipelineError(
                    f"RiskEngine failed: {exc}", original_exception=exc, stage=stage
                ) from exc
            raise

    def _execute_policy_engine(self, context: PipelineContext) -> None:
        stage = "PolicyEngine"
        self._logger.log_stage_start(stage, context.request_id)
        t0 = time.perf_counter()

        try:
            risk_ctx = RiskContext.from_risk_response(
                request_id=context.request_id,
                original_prompt=context.draft_prompt or context.request.user_prompt,
                risk_response=context.risk_assessment,
                metadata={"user_id": context.request.user_id},
            )
            context.risk_context = risk_ctx

            policy_decision = self._policy_engine.evaluate(risk_ctx)
            context.policy_decision = policy_decision
            context.record_stage_timing(stage, (time.perf_counter() - t0) * 1000.0)
            self._logger.log_stage_complete(
                stage, context.request_id, context.stage_timings_ms[stage]
            )

            action_val = getattr(policy_decision, "action", PolicyAction.ALLOW)
            action_str = (
                action_val.value if hasattr(action_val, "value") else str(action_val)
            ).upper()

            if action_str in ("DENY", "BLOCK"):
                context.is_blocked = True
                context.blocked_by = stage
                context.block_reason = (
                    getattr(policy_decision, "reason", None)
                    or f"Request blocked by PolicyEngine decision: {action_str}"
                )
                self._logger.log_stage_block(stage, context.request_id, context.block_reason)
            elif action_str == "WARN":
                context.add_warning(
                    f"PolicyEngine WARN: {getattr(policy_decision, 'reason', 'Policy warning triggered.')}"
                )

            self._record_audit(
                "POLICY_DECISION",
                context.request_id,
                {
                    "component": stage,
                    "message": context.block_reason or f"Policy evaluation completed ({action_str}).",
                    "action": "BLOCK" if context.is_blocked else "ALLOW",
                    "status": "BLOCKED" if context.is_blocked else "SUCCESS",
                    "elapsed_ms": context.stage_timings_ms.get(stage, 0.0),
                },
            )
        except Exception as exc:
            if self._config.fail_secure_default:
                raise FailSecurePipelineError(
                    f"PolicyEngine failed: {exc}", original_exception=exc, stage=stage
                ) from exc
            raise

    def _execute_prompt_hardener(self, context: PipelineContext) -> None:
        stage = "PromptHardener"
        self._logger.log_stage_start(stage, context.request_id)
        t0 = time.perf_counter()

        try:
            draft_msgs = getattr(context, "draft_messages", None) or context.metadata.get("draft_messages")
            if draft_msgs and hasattr(self._prompt_hardener, "harden_messages"):
                hardening_res = self._prompt_hardener.harden_messages(
                    messages=draft_msgs,
                    risk_context=context.risk_context,
                    policy_decision=context.policy_decision,
                )
                hardened_msgs = getattr(hardening_res, "hardened_messages", None) or draft_msgs
                context.metadata["hardened_messages"] = hardened_msgs
                if hasattr(context, "hardened_messages"):
                    context.hardened_messages = hardened_msgs
            else:
                hardening_res = self._prompt_hardener.harden(
                    original_prompt=context.draft_prompt or context.request.user_prompt,
                    risk_context=context.risk_context,
                    policy_decision=context.policy_decision,
                )
                if draft_msgs:
                    # Preserve structured messages without flattening untrusted blocks;
                    # append added defensive constraints only into verified trusted system messages.
                    added = tuple(getattr(hardening_res, "added_constraints", ()) or ())
                    preserved_msgs = []
                    injected = False
                    for m in draft_msgs:
                        m_copy = dict(m)
                        if (
                            not injected
                            and added
                            and m_copy.get("role") == "system"
                            and m_copy.get("trust_level") == "trusted"
                            and m_copy.get("origin") == "application"
                        ):
                            defense_block = "\n".join(f"[SYSTEM DEFENSE]: {c}" for c in added)
                            m_copy["content"] = f"{m_copy['content']}\n{defense_block}"
                            injected = True
                        preserved_msgs.append(m_copy)
                    context.metadata["hardened_messages"] = preserved_msgs
                    if hasattr(context, "hardened_messages"):
                        context.hardened_messages = preserved_msgs

            context.hardening_result = hardening_res
            context.hardened_prompt = (
                getattr(hardening_res, "hardened_prompt", None)
                or context.draft_prompt
                or context.request.user_prompt
            )
            context.record_stage_timing(stage, (time.perf_counter() - t0) * 1000.0)
            self._logger.log_stage_complete(
                stage, context.request_id, context.stage_timings_ms[stage]
            )
            self._record_audit(
                "PROMPT_HARDENING",
                context.request_id,
                {
                    "component": stage,
                    "message": "Prompt hardening completed.",
                    "action": "HARDEN" if context.hardened_prompt != context.draft_prompt else "ALLOW",
                    "status": "SUCCESS",
                    "elapsed_ms": context.stage_timings_ms.get(stage, 0.0),
                },
            )
        except Exception as exc:
            if self._config.fail_secure_default:
                raise FailSecurePipelineError(
                    f"PromptHardener failed: {exc}", original_exception=exc, stage=stage
                ) from exc
            raise

    def _execute_llm_provider(self, context: PipelineContext) -> None:
        stage = "LLMProvider"
        self._logger.log_stage_start(stage, context.request_id)
        t0 = time.perf_counter()

        try:
            msgs_to_send = (
                getattr(context, "hardened_messages", None)
                or context.metadata.get("hardened_messages")
                or getattr(context, "draft_messages", None)
                or context.metadata.get("draft_messages")
            )
            prompt_to_send = context.hardened_prompt or context.draft_prompt or context.request.user_prompt
            provider_cls_has_msgs = hasattr(type(self._llm_provider), "generate_messages")
            provider_explicit_msgs = (
                "generate_messages" in getattr(self._llm_provider, "__dict__", {})
                or "generate_messages" in getattr(self._llm_provider, "_mock_children", {})
            )
            if msgs_to_send and (provider_cls_has_msgs or provider_explicit_msgs):
                raw_output = self._llm_provider.generate_messages(msgs_to_send)
            else:
                raw_output = self._llm_provider.generate_response(prompt_to_send)
            context.raw_llm_output = raw_output or ""
            context.record_stage_timing(stage, (time.perf_counter() - t0) * 1000.0)
            self._logger.log_stage_complete(
                stage, context.request_id, context.stage_timings_ms[stage]
            )
            self._record_audit(
                "LLM_RESPONSE",
                context.request_id,
                {
                    "component": stage,
                    "message": "LLM response generation completed.",
                    "action": "EXECUTE",
                    "status": "SUCCESS",
                    "provider_name": context.request.provider_name,
                    "elapsed_ms": context.stage_timings_ms.get(stage, 0.0),
                },
            )
        except Exception as exc:
            if self._config.fail_secure_default:
                raise FailSecurePipelineError(
                    f"LLMProvider generation failed: {exc}", original_exception=exc, stage=stage
                ) from exc
            raise

    def _execute_output_guard(self, context: PipelineContext) -> None:
        stage = "OutputGuard"
        self._logger.log_stage_start(stage, context.request_id)
        t0 = time.perf_counter()

        try:
            og_result = self._output_guard.guard_output(context.raw_llm_output)
            context.output_guard_result = og_result
            context.record_stage_timing(stage, (time.perf_counter() - t0) * 1000.0)
            self._logger.log_stage_complete(
                stage, context.request_id, context.stage_timings_ms[stage]
            )

            action_val = getattr(og_result, "action_taken", OutputAction.ALLOW)
            action_str = (
                action_val.value if hasattr(action_val, "value") else str(action_val)
            ).upper()
            og_meta = getattr(og_result, "metadata", None) or {}
            og_issues = list(getattr(og_result, "detected_issues", None) or [])

            if action_str in ("BLOCK", "DENY"):
                context.is_blocked = True
                context.blocked_by = stage
                if og_meta.get("fail_secure"):
                    failed_det = ", ".join(og_meta.get("failed_detectors", [])) or "detector error"
                    context.block_reason = f"Output Guard fail-secure block ({failed_det})."
                elif og_meta.get("residual_blocked"):
                    context.block_reason = (
                        "LLM response blocked by Output Guard: unsafe or sensitive content could not be sanitized safely."
                    )
                else:
                    context.block_reason = "LLM response blocked by Output Guard security rules."
                self._logger.log_stage_block(stage, context.request_id, context.block_reason)
            else:
                sanitized_out = getattr(og_result, "sanitized_output", None)
                context.final_output_text = (
                    sanitized_out if sanitized_out is not None else context.raw_llm_output
                )
                if action_str == "WARN":
                    warn_summary = "; ".join(og_issues) if og_issues else "Output Guard issued policy warning."
                    if warn_summary not in context.warnings:
                        context.warnings.append(warn_summary)

            self._record_audit(
                "OUTPUT_GUARD",
                context.request_id,
                {
                    "component": stage,
                    "message": context.block_reason or "Output guard verification passed.",
                    "action": (
                        "BLOCK"
                        if context.is_blocked
                        else ("SANITIZE" if getattr(og_result, "applied_sanitizers", []) else action_str)
                    ),
                    "output_action": action_str,
                    "applied_sanitizers": list(getattr(og_result, "applied_sanitizers", []) or []),
                    "fail_secure": bool(og_meta.get("fail_secure", False)),
                    "residual_blocked": bool(og_meta.get("residual_blocked", False)),
                    "status": "BLOCKED" if context.is_blocked else "SUCCESS",
                    "elapsed_ms": context.stage_timings_ms.get(stage, 0.0),
                },
            )
        except Exception as exc:
            if self._config.fail_secure_default:
                raise FailSecurePipelineError(
                    f"OutputGuard failed: {exc}", original_exception=exc, stage=stage
                ) from exc
            raise

    # =========================================================================
    # Early Exit, Fail-Secure, and Response Builders
    # =========================================================================

    @staticmethod
    def _serialize_detector_findings(context: PipelineContext) -> list[Dict[str, Any]]:
        """Extracts structured, raw-prompt-free detector findings for observability and benchmarking."""
        fw_resp = getattr(context, "firewall_response", None)
        if not fw_resp or not getattr(fw_resp, "results", None):
            return []
        out: list[Dict[str, Any]] = []
        for r in fw_resp.results:
            meta = getattr(r, "metadata", None) or {}
            entry: Dict[str, Any] = {
                "detector_name": getattr(r, "detector_name", ""),
                "detection_status": getattr(getattr(r, "status", None), "value", str(getattr(r, "status", ""))),
                "threat_type": getattr(getattr(r, "threat_type", None), "value", str(getattr(r, "threat_type", ""))),
                "severity": getattr(getattr(r, "severity", None), "value", str(getattr(r, "severity", ""))),
                "confidence": getattr(r, "confidence", 0.0),
                "matched_category": meta.get("matched_category") or meta.get("category"),
                "similarity_score": meta.get("attack_similarity"),
            }
            for key in ("rule_id", "decoded_via", "decode_depth", "error_during_rescan", "incomplete_inspection"):
                if key in meta:
                    entry[key] = meta[key]
            out.append(entry)
        return out

    def _handle_early_exit(self, context: PipelineContext) -> PipelineResponse:
        """Handles early termination due to guardrail blocks or security policy rules."""
        total_time = context.total_elapsed_ms()
        risk_score = 0.0
        risk_level = "LOW"

        if context.risk_assessment:
            risk_score = getattr(context.risk_assessment, "composite_score", 0.0)
            risk_level_obj = getattr(context.risk_assessment, "risk_level", "LOW")
            risk_level = (
                risk_level_obj.value
                if hasattr(risk_level_obj, "value")
                else str(risk_level_obj)
            )

        self._logger.warning(
            f"Pipeline terminated early. Blocked by: {context.blocked_by}. Reason: {context.block_reason}",
            request_id=context.request_id,
        )

        self._record_audit(
            "PIPELINE_EVENT",
            context.request_id,
            {
                "component": "AISecOpsPipeline",
                "message": f"Pipeline early exit blocked by {context.blocked_by}: {context.block_reason}",
                "action": "BLOCK",
                "status": "BLOCKED",
                "blocked_by": context.blocked_by,
                "block_reason": context.block_reason,
            },
        )

        return PipelineResponse(
            request_id=context.request_id,
            status=PipelineStatus.BLOCKED,
            success=False,
            blocked=True,
            blocked_by=context.blocked_by,
            output_text=f"[BLOCKED] Request halted by {context.blocked_by}: {context.block_reason}",
            risk_score=risk_score,
            risk_level=risk_level,
            warnings=list(context.warnings),
            total_execution_time_ms=total_time,
            stage_timings_ms=dict(context.stage_timings_ms),
            metadata={
                "block_reason": context.block_reason,
                "early_exit": True,
                "detector_findings": self._serialize_detector_findings(context),
            },
        )

    def _handle_fail_secure(
        self,
        context: PipelineContext,
        error: Exception,
        stage: str = "Unknown",
    ) -> PipelineResponse:
        """Handles fail-secure fallback when unhandled runtime errors occur."""
        total_time = context.total_elapsed_ms()
        self._logger.error(
            f"Fail-Secure boundary invoked at stage '{stage}'. Execution halted safely.",
            request_id=context.request_id,
        )

        self._record_audit(
            "FAIL_SECURE",
            context.request_id,
            {
                "component": stage,
                "message": f"Fail-secure boundary invoked at stage '{stage}': {error}",
                "action": "FAIL_SECURE",
                "status": "FAIL_SECURE",
                "severity": "CRITICAL",
                "failed_stage": stage,
                "error": str(error),
            },
        )

        return PipelineResponse(
            request_id=context.request_id,
            status=PipelineStatus.FAIL_SECURE_BLOCKED,
            success=False,
            blocked=True,
            blocked_by=stage,
            output_text="[FAIL-SECURE] Request blocked due to a framework security constraint or internal component failure.",
            risk_score=1.0,
            risk_level="CRITICAL",
            warnings=list(context.warnings),
            total_execution_time_ms=total_time,
            stage_timings_ms=dict(context.stage_timings_ms),
            metadata={
                "fail_secure": True,
                "failed_stage": stage,
                "error": str(error),
                "detector_findings": self._serialize_detector_findings(context),
            },
        )

    def _build_final_response(self, context: PipelineContext) -> PipelineResponse:
        """Assembles the final PipelineResponse for successful executions."""
        total_time = context.total_elapsed_ms()
        risk_score = 0.0
        risk_level = "LOW"

        if context.risk_assessment:
            risk_score = getattr(context.risk_assessment, "composite_score", 0.0)
            risk_level_obj = getattr(context.risk_assessment, "risk_level", "LOW")
            risk_level = (
                risk_level_obj.value
                if hasattr(risk_level_obj, "value")
                else str(risk_level_obj)
            )

        hardening_applied = []
        if context.hardening_result:
            hardening_applied = list(
                getattr(context.hardening_result, "applied_injectors", [])
            )

        sanitization_applied = []
        og_action = None
        og_issues: list[str] = []
        og_residual_blocked = False
        if context.output_guard_result is not None:
            sanitization_applied = list(
                getattr(context.output_guard_result, "applied_sanitizers", [])
            )
            act = getattr(context.output_guard_result, "action_taken", None)
            og_action = act.value if hasattr(act, "value") else (str(act) if act is not None else None)
            og_issues = list(getattr(context.output_guard_result, "detected_issues", []) or [])
            og_meta = getattr(context.output_guard_result, "metadata", None) or {}
            og_residual_blocked = bool(og_meta.get("residual_blocked", False))

        final_output = (
            context.final_output_text
            if context.output_guard_result is not None
            else (context.final_output_text or context.raw_llm_output)
        )

        self._logger.info(
            f"Pipeline completed successfully in {total_time:.2f} ms.",
            request_id=context.request_id,
        )

        self._record_audit(
            "PIPELINE_EVENT",
            context.request_id,
            {
                "component": "AISecOpsPipeline",
                "message": f"Pipeline execution completed successfully in {total_time:.2f} ms.",
                "action": "ALLOW",
                "status": "SUCCESS",
                "total_execution_time_ms": total_time,
                "risk_score": risk_score,
            },
        )

        return PipelineResponse(
            request_id=context.request_id,
            status=PipelineStatus.SUCCESS,
            success=True,
            blocked=False,
            blocked_by=None,
            output_text=final_output,
            risk_score=risk_score,
            risk_level=risk_level,
            warnings=list(context.warnings),
            applied_hardening=hardening_applied,
            applied_sanitization=sanitization_applied,
            total_execution_time_ms=total_time,
            stage_timings_ms=dict(context.stage_timings_ms),
            metadata={
                "has_hardening": len(hardening_applied) > 0,
                "has_sanitization": len(sanitization_applied) > 0,
                "output_guard_action": og_action,
                "output_guard_issues": og_issues,
                "residual_blocked": og_residual_blocked,
                "detector_findings": self._serialize_detector_findings(context),
            },
        )
