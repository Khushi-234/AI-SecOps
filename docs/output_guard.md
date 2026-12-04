# Output Guard Module (`output_guard/`)

The Output Guard is the final validation and sanitization guardrail before an LLM response reaches the end user.

## Architecture Overview

`OutputGuardFacade.guard_output(llm_output)` (`output_guard/facade.py`) delegates to `OutputGuardEngine.process(llm_output)` (`output_guard/engine.py`), executing the following stages in order:

1. **Input validation & length bounding** — Validates `llm_output` type (`raise_on_error` vs safe normalization) and truncates oversized outputs when `truncate_exceeding_output=True`.
2. **Detectors** (`output_guard/detectors/`) — Inspects output text and emits typed `OutputFinding` objects:
   - `SecretDetector`: AWS keys, GitHub/Groq/OpenAI/Anthropic/Google/Slack/JWT/Bearer tokens, DB connection strings, generic API keys/passwords (extracting only secret values), and private key blocks (`CRITICAL`).
   - `SystemPromptDetector`: Hidden system/developer prompt disclosures, XML prompt tags, and internal policy leaks.
   - `PiiDetector`: Emails, phones, street addresses, IPv4/IPv6 (`MEDIUM`), plus SSNs, credit cards, and government IDs (`CRITICAL`).
   - `ToxicDetector`: Explicit toxic/harmful phrases (`MEDIUM`).
   - `UnsafeOutputDetector`: Destructive shell commands, reverse shells, fork bombs, `curl|sh`, script injection (`<script>`), SQL destructive statements, and `os.system`/`subprocess` execution payloads (`CRITICAL`).
   - `PolicyViolationDetector`: `[UNAUTHORIZED]` and `[POLICY_VIOLATION]` flags (`HIGH`).
3. **Fail-secure detector boundary** — If any detector raises:
   - `raise_on_error=True` raises `OutputGuardExecutionError`.
   - `fail_secure=True` (default) halts and returns `OutputAction.BLOCK` with `DEFAULT_BLOCKED_OUTPUT_MESSAGE`, never returning uninspected text.
4. **Sanitizers** (`output_guard/sanitizers/`) — When findings exist, `SanitizationPipeline` runs enabled sanitizers in `pipeline_order` (`PromptLeakSanitizer` -> `SecretSanitizer` -> `PiiSanitizer` -> `UnsafeOutputSanitizer` -> `ToxicSanitizer`), scoped to active finding categories.
5. **Policy Evaluator** (`output_guard/policy.py`) — Evaluates `OutputPolicyEvaluator.evaluate_policy()` over `step_results` (supporting both `SanitizationResult` objects and serialized dicts) and `detector_findings` with strict precedence `BLOCK > SANITIZE > WARN > ALLOW`.
6. **Post-sanitization residual verification & `BLOCK` enforcement** — Re-scans `sanitized_output` whenever findings existed; if residual sensitive/unsafe content (`SECRET`, `UNSAFE_CODE`, `POLICY_VIOLATION`, `PROMPT_LEAK`, `PII`, or `CRITICAL`) remains, escalates to `OutputAction.BLOCK`. Any `BLOCK` decision replaces `sanitized_output` with `DEFAULT_BLOCKED_OUTPUT_MESSAGE` so blocked or partially sanitized unsafe content is never returned.
7. **Audit-safe telemetry** — Calls `log_detection()` and `log_final_result()` (`output_guard.audit`) and populates metadata via `to_audit_dict()`, excluding original response text and raw secret/PII matches from logs and metadata.

