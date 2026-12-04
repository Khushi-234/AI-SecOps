# AI-SecOps Security Architecture & OWASP LLM Top 10 Review

## 1. Core Security Invariants

1. **Detection vs. Policy Separation**: `PromptFirewall` detects signals only; `RiskEngine` aggregates weighted risk scores; `PolicyEngine` enforces `ALLOW` / `WARN` / `SANITIZE` / `BLOCK`; `PromptHardener` strengthens only verified trusted system directives.
2. **Instruction Integrity & Provenance Isolation**: Client metadata (`PromptSecurityContext.from_metadata()`) is unconditionally treated as untrusted. `PromptBuilder.build_structured_prompt()` and `sanitize_provider_messages()` prevent untrusted content from assuming `system` or `developer` roles and escape boundary tags inside `<untrusted_data>`.
3. **No Structured-Message Flattening**: `PromptHardener.harden_messages()` and `GroqProvider.generate_messages()` maintain role-separated dispatch for native chat APIs.
4. **Fail-Secure Execution**: Detector exceptions, invalid risk/policy contexts, tampered `ConversationTurn` integrity hashes, and post-sanitization residual leaks fail closed (`BLOCK` / `FAIL_SECURE_BLOCKED`) before downstream execution or user response.
5. **Audit Log Hygiene**: `OutputGuard` emits `to_audit_dict()` summaries without raw LLM output or secret matches, and `DatabaseAuditLogger` / `AuditEvent` scrubs credential keys and bearer/API token patterns before persisting to PostgreSQL.

---

## 2. OWASP Top 10 for LLM Applications Review

| OWASP Risk | Control Implemented | Verification & Residual Gaps |
| :--- | :--- | :--- |
| **LLM01: Prompt Injection** | `TextNormalizer`, `SecurityPreprocessor` (Base64/Hex/Binary/ROT13/homoglyphs), `PromptInjectionDetector`, `JailbreakDetector`, `DelimiterEscapeDetector`, `ContextInjectionDetector`, `InstructionHierarchyProtector`, `<untrusted_data>` boundary isolation, `PromptHardener.harden_messages`. | Verified by adversarial, encoding-rescan, IIP, and benchmark suites. Paraphrased semantic coverage awaits local `sentence-transformers` + `all-MiniLM-L6-v2` installation (`ENABLE_SEMANTIC_DETECTION` currently `False`). |
| **LLM02: Insecure Output Handling** | `OutputGuardFacade` (`SecretDetector`, `SystemPromptDetector`, `PiiDetector`, `UnsafeOutputDetector`, `ToxicDetector`, `PolicyViolationDetector`), `OutputPolicyEvaluator`, post-sanitization residual verification, `BLOCK` replacement (`DEFAULT_BLOCKED_OUTPUT_MESSAGE`), empty-string safe handling in `AISecOpsPipeline`. | Verified across 44 `tests/output_guard/` tests and real-pipeline integration tests. Non-regex arbitrary harmful semantics remain out of scope for rule-only detectors. |
| **LLM03 / LLM05: Supply Chain & Model Dependencies** | `SentenceTransformerEmbedder` defaults to `local_files_only=True` and explicit model path/revision configuration; fails cleanly offline instead of silently downloading external weights. | Verify pinned `SEMANTIC_MODEL_REVISION` before enabling neural embeddings in production. |
| **LLM06: Sensitive Information Disclosure** | `SecretExtractionDetector` on inputs; `SecretDetector` (keys, tokens, passwords, DB URLs, PKCS#8/RSA/PGP private keys, Base64-encoded secrets), `PiiDetector` (email, phone, address, SSN, credit cards, gov IDs), `SystemPromptDetector` + `PromptLeakSanitizer` on outputs; `AuditEvent` + `to_audit_dict()` redaction. | Verified zero raw secret/output leakage in `output_guard.audit` logs and `AISecOpsPipeline` `OUTPUT_GUARD` audit records. |
| **LLM07 / LLM08: Insecure Plugin / Tool Design & Excessive Agency** | `ToolAbuseDetector` (`PromptFirewall`), untrusted `tool_output` provenance enforcement (`PromptSegment`, `ConversationTurn`), and `OutputPolicyEvaluator` `BLOCK` enforcement for unsafe shell/SQL/XSS payloads. | Tool execution sandboxing inside downstream tools remains the host application's responsibility. |
| **LLM09 / LLM10: Overreliance & Unbounded Consumption** | `InputValidator` length/encoding bounds, bounded decode recursion/chunk/time budgets in `SecurityPreprocessor`, `OutputGuardConfig.max_output_length` truncation, fail-secure timeouts. | Live production load/rate-limiting should be enforced at the API gateway/reverse proxy layer. |

---

## 3. Production Hardening Checklist

- Keep `GROQ_API_KEY` and `DB_PASSWORD` in environment/secret storage (never committed to `.env`).
- Run `python -m database.migrations.migrate` before starting services against PostgreSQL.
- Keep `ENABLE_SEMANTIC_DETECTION=false` until `sentence-transformers` and `all-MiniLM-L6-v2` are installed, pinned, and benchmarked in the target environment.
- Back `DashboardService(..., trusted_history_provider=...)` with a persistent server-side store if multi-turn conversational state spans requests/processes.

