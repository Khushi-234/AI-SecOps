# AI-SecOps Framework API Reference

## 1. Pipeline Orchestration (`pipeline/`)

`AISecOpsPipeline` executes the 8-stage security lifecycle in strict order:
`InputValidator -> PromptBuilder -> PromptFirewall -> RiskEngine -> PolicyEngine -> PromptHardener -> LLMProvider -> OutputGuard`

### Key Types
- **`PipelineRequest`** (`pipeline/request.py`):
  - `user_prompt: str`
  - `request_id: str` (auto-generated if omitted)
  - `user_id: Optional[str]`
  - `session_id: Optional[str]`
  - `provider_name: str = "groq"`
  - `metadata: Dict[str, Any]` (strictly untrusted client metadata)
- **`PipelineResponse`** (`pipeline/response.py`):
  - `request_id`, `status` (`SUCCESS`, `BLOCKED`, `FAIL_SECURE_BLOCKED`, `ERROR`), `success`, `blocked`, `blocked_by`, `output_text`, `risk_score`, `risk_level`, `warnings`, `applied_hardening`, `applied_sanitization`, `total_execution_time_ms`, `stage_timings_ms`, `metadata`.
- **`AISecOpsPipelineBuilder`** (`pipeline/builder.py`):
  - Fluent dependency injection: `.with_config(...)`, `.with_input_validator(...)`, `.with_prompt_builder(...)`, `.with_prompt_firewall(...)`, `.with_risk_engine(...)`, `.with_policy_engine(...)`, `.with_prompt_hardener(...)`, `.with_llm_provider(...)`, `.with_output_guard(...)`, `.with_logger(...)`, `.with_audit_logger(...)`, `.with_trusted_history_provider(...)`, `.build()`.
- **`AISecOpsPipeline.execute(request_or_prompt, trusted_history=None, stage_callback=None)`**:
  - Executes the full 8-stage pipeline with fail-secure early exit on blocking decisions or component exceptions.

---

## 2. Prompt Construction & Provenance (`llm/`, `security/context.py`)

- **`PromptSecurityContext.from_metadata(metadata, trusted_segments=None, trusted_history=None)`**:
  - Client-provided metadata can never establish `TRUSTED` provenance or `SYSTEM_CONTEXT` source types.
- **`InMemoryTrustedHistoryProvider`** / **`TrustedHistoryProvider`** (`security/context.py`):
  - Server-side interface and in-memory signed turn provider returning verified `ConversationTurn` sequences.
- **`PromptBuilder`** (`llm/prompt_builder.py`):
  - `build_structured_prompt(user_prompt, security_context=None, segments=None, conversation_history=None)` returns `StructuredPromptResult` containing boundary-isolated `messages`, `segments`, `rendered_prompt`, and provenance flags.
- **`GroqProvider`** / **`BaseLLMProvider`** (`llm/groq_provider.py`, `llm/base_provider.py`):
  - `generate_messages(messages)` validates messages via `sanitize_provider_messages()`, preventing untrusted/unverified entries from assuming `system` or `developer` roles.

---

## 3. Prompt Firewall (`security/`)

- **`build_default_detectors(settings_obj=None)`** (`pipeline/pipeline.py`):
  - Registers core rule detectors, `InstructionHierarchyProtector`, conditional `ContextInjectionDetector` (`ENABLE_CONTEXT_DETECTION`), and conditional `SemanticInjectionDetector` (`ENABLE_SEMANTIC_DETECTION`, `False` by default).
- **`PromptFirewall.inspect_prompt(prompt, context=None, security_context=None)`**:
  - Detection-only stage combining `TextNormalizer`, `SecurityPreprocessor` (bounded Base64/Hex/Binary/ROT13 decoding & confusable inspection), and registered detectors.

---

## 4. Prompt Hardener (`prompt_hardener/`)

- **`PromptHardener.harden(original_prompt, risk_context=None, policy_decision=None)`**
- **`PromptHardener.harden_messages(messages, risk_context=None, policy_decision=None)`**:
  - Preserves structured multi-role separation and injects defensive directives strictly into verified `trusted` `application` `system` messages without promoting or flattening untrusted messages.

---

## 5. Output Guard (`output_guard/`)

- **`OutputGuardFacade.guard_output(llm_output)`** (`output_guard/facade.py`)
- **`OutputPolicyEvaluator.evaluate_policy(sanitization_results, detector_findings)`** (`output_guard/policy.py`)
- Returns `OutputSanitizationResult` (`ALLOW`, `SANITIZE`, `WARN`, `BLOCK`), enforcing post-sanitization residual verification, `DEFAULT_BLOCKED_OUTPUT_MESSAGE` replacement on `BLOCK`, fail-secure detector error blocking, and `to_audit_dict()` secret-free audit serialization.

---

## 6. CLI, Dashboard, and Benchmark Entrypoints

- **CLI Runner**: `python main.py`
- **Dashboard UI**: `streamlit run dashboard.py` (`DashboardService` in `dashboard/services/dashboard_service.py`)
- **Database Schema Migration**: `python -m database.migrations.migrate`
- **Offline Security Benchmark**: `python -m evaluation.run_benchmark --datasets attacks/ evaluation/benign_eval.jsonl evaluation/iip_held_out_eval.jsonl --stub-llm`

