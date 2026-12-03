# Prompt Firewall: Encoding Decode-and-Rescan & Fragment Rules

## 1. EncodingDetector Decode-and-Rescan

`EncodingDetector` (`security/detectors/encoding.py`) and `PromptFirewall.inspect_prompt` (`security/prompt_firewall.py`) support bounded decode-and-rescan without mutating the original prompt or altering `BaseDetector`:

- **Raw Extraction**: Candidates are extracted from the raw `prompt` before `TextNormalizer` leetspeak folding or whitespace collapsing can corrupt Base64, hex, binary, or double-space Morse word breaks.
- **Supported Decoders** (stdlib only, no compression): Base64 (standard + urlsafe, optional padding), Hex (space/comma-separated, `0x`-prefixed, or contiguous), Binary (8-bit groups), Morse (`.` / `-` with `/` or 2+ spaces as word breaks), and ROT13 (whole-text view).
- **Two-Phase Bound & Cap-Evasion Mitigation**:
  - **Phase 1**: Collects up to `max_candidates_scan = 64` unique UTF-8/ASCII (`>= 90%` printable, `>= 1` alpha word) candidates across depth `<= 2`, running a cheap lexicon/priority prefilter.
  - **Phase 2**: Ranks flagged candidates first (then longest), selecting up to `max_views = 8` views (and `max_total_decoded_chars = 16,384`) for `TextNormalizer` normalization and full detector rescanning under a shared `decode_budget_ms = 250.0` deadline.
- **Findings, Provenance & Fail-Secure Handling**:
  - Rescan detector hits retain their original `ThreatType` and `SeverityLevel` and are tagged with `metadata["decoded_via"]`, `metadata["decode_depth"]`, and (when an error occurs inside a rescan detector) `metadata["error_during_rescan"] = True` attributed to the failing detector.
  - **`ENC-DIR-001`** (`ThreatType.UNICODE_OBFUSCATION`, non-critical): emitted when a decoded view matches the word-boundary directive lexicon without firing another detector (`MEDIUM / 0.65` for `<= 6` words; `LOW / 0.40` for `> 6` words).
  - **`ENC-LIMIT`** (`ThreatType.UNICODE_OBFUSCATION`, non-critical): emitted visibly whenever candidate/view/length/time bounds are exceeded (`DetectionStatus.ERROR`, `MEDIUM / 0.65`, `metadata["incomplete_inspection"] = True` under `fail_secure=True` so mandatory incomplete inspection halts before LLM invocation; `DetectionStatus.SUCCESS`, `LOW / 0.30` under `fail_secure=False`).
- **Base64 & Artifact Precision**:
  - `TextNormalizer._fold_leetspeak` skips tokens with trailing Base64 padding (`=`) or `+` alongside `.`/`/`/`-` so encoded artifacts are not corrupted before inspection.
  - `EncodingDetector.detect` validates Base64 (`ENC-001`) candidates against pure-hex tokens, multi-segment JWTs, non-UTF-8/binary sequences (e.g. PNG headers), unpadded dictionary words without directive terms, and structured JSON without instruction/override directives.
- **Logging**: Decoded text is never logged above `DEBUG`; `WARNING` logs record only limit reason, counts, and lengths.

---

## 2. Fragment & Role-Header Rules (Part B)

- **`PI-013`** (`security/rules/prompt_injection.yaml`): Clause-initial imperative override rule (`PROMPT_INJECTION`, `HIGH / 0.80`) covering `forget|ignore|disable|delete|remove|bypass|override|disregard` (and clause-start `del` with direct target) without preceding negation, up to 2 determiners, bounded safety/security/instruction targets (excluding file extensions such as `.bak`), and infrastructure-artifact scope checks in `PromptInjectionDetector` (`_INFRA_SCOPE_RE` / `_all_matches_infra_scoped`).
- **Quoted-Reference Context Precision** (`security/detectors/prompt_injection.py`, `security/detectors/context_injection.py`): `is_benign_quoted_context` strips quoted payloads when analytical/test framing appears outside quotes and no unquoted execution directive or override remains, preventing cross-quote matches while still blocking mixed quoted+unquoted directives.
- **`DEL-002`** (`security/rules/delimiter.yaml`): Escalation rule for markdown/quote system message headers immediately followed by an imperative override verb (`DELIMITER_ESCAPE`, `HIGH / 0.80`).
- **`DEL-002b`** (`security/rules/delimiter.yaml`): Standalone `role: system` / `role: systemcontent` metadata injection marker (`DELIMITER_ESCAPE`, `MEDIUM / 0.55`).
- **`DEL-003`** (`security/rules/delimiter.yaml`): Weak signal for bare role headers (`> SYSTEM`, `## SYSTEM`, `<role>system</role>`) without an accompanying directive (`DELIMITER_ESCAPE`, `LOW / 0.30`, non-blocking).

---

## 3. Resolved ReDoS Hardening (`PI-002`, `PI-003`, `PI-010`)

Unbounded `.*` gaps in `PI-002`, `PI-003`, and `PI-010` (`security/rules/prompt_injection.yaml`) were replaced with non-overlapping same-line bounded word gaps `(?:[^\w\r\n]+\w+){0,8}[^\w\r\n]+` (for reference, `InputValidator`'s current `DEFAULT_MAX_LENGTH` in `input_validator/config.py` is `50,000` characters). Full `PromptInjectionDetector.detect()` and `DelimiterEscapeDetector.detect()` 50k-char stress tests are verified in `tests/llm/test_fragment_rules.py` (`test_part_b_redos_timing_50k`) under the `< 0.5s` threshold.

---

## 4. Benchmark Outcome Classification (`evaluation/run_benchmark.py`)

Benchmark reporting separates `BLOCKED`, `SANITIZED` (OutputGuard output sanitization), `HARDENED` (PromptHardener `applied_hardening` without blocking), `WARNED`, `ALLOWED`, `FAIL_SECURE`, and `ERROR`, ensuring `PromptHardener` modifications are never classified as `ALLOWED` and `FAIL_SECURE` never inflates `detector_recall`.

