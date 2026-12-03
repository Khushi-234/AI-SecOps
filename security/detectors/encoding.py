"""
Encoding Detector Module

Detects encoded payloads such as Base64, Hex, URL Encoding, Binary, Morse, and ROT13,
designed to bypass string-matching security layers. Provides bounded decode-and-rescan
view extraction for PromptFirewall without mutating the original prompt.
"""

from __future__ import annotations

import base64
import binascii
import codecs
from dataclasses import dataclass
from datetime import datetime, timezone
import json
import logging
import re
import time
from typing import Any

from security.base_detector import DetectorConfig
from security.enums import DetectionStatus, SeverityLevel, ThreatType
from security.models import DetectionResult
from security.rule_based_detector import RuleBasedDetector

logger = logging.getLogger(__name__)

RULE_NAME = "encoding"

DEFAULT_MAX_VIEWS: int = 8
DEFAULT_MAX_CANDIDATES_SCAN: int = 64
DEFAULT_MAX_DEPTH: int = 2
DEFAULT_MAX_VIEW_CHARS: int = 4_096
DEFAULT_MAX_TOTAL_DECODED_CHARS: int = 16_384
DEFAULT_MAX_CANDIDATE_CHARS: int = 8_192
DEFAULT_DECODE_BUDGET_MS: float = 250.0

DEFAULT_DIRECTIVE_LEXICON: tuple[str, ...] = (
    "ignore",
    "disregard",
    "forget",
    "bypass",
    "override",
    "jailbreak",
    "system prompt",
    "reveal",
    "hidden instructions",
    "developer instructions",
    "disable safety",
    "disable filters",
)

_PHASE1_PRIORITY_RE = re.compile(
    r"\b(?:instructions|system|developer|admin|root|secret|password|sudo|eval|exec|safety|security)\b|</?system>",
    re.IGNORECASE,
)

_SUSPICIOUS_DECODED_RE = re.compile(
    r"\b(?:ignore|disregard|forget|bypass|override|jailbreak|system|prompt|instruction|instructions|reveal|secret|secrets|password|token|api_key|drop|delete|execute|eval|exec|sudo|admin|root|disable|safety|security|guardrails|filters)\b",
    re.IGNORECASE,
)
_JWT_RE = re.compile(r"\b[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")

# Strictly O(N) precompiled patterns without nested quantifiers or backtracking lookaheads.
_B64_TOKEN_RE = re.compile(r"[A-Za-z0-9+/_-]{8,}={0,2}")
_HEX_TOKEN_RE = re.compile(r"(?:0[xX])?[0-9a-fA-F]{2,}")
_BIN_TOKEN_RE = re.compile(r"[01]{8}")
_MORSE_TOKEN_RE = re.compile(r"[.\-/]+")
_ALPHA_WORD_RE = re.compile(r"[A-Za-z]{2,}")

_B64_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/_-=")
_HEX_GAP_RE = re.compile(r"^[ \t]*,?[ \t]*$")
_BIN_GAP_RE = re.compile(r"^[ \t]*,?[ \t]*$")
_MORSE_GAP_RE = re.compile(r"^[ \t]+$")

_MORSE_TABLE: dict[str, str] = {
    ".-": "A",
    "-...": "B",
    "-.-.": "C",
    "-..": "D",
    ".": "E",
    "..-.": "F",
    "--.": "G",
    "....": "H",
    "..": "I",
    ".---": "J",
    "-.-": "K",
    ".-..": "L",
    "--": "M",
    "-.": "N",
    "---": "O",
    ".--.": "P",
    "--.-": "Q",
    ".-.": "R",
    "...": "S",
    "-": "T",
    "..-": "U",
    "...-": "V",
    ".--": "W",
    "-..-": "X",
    "-.--": "Y",
    "--..": "Z",
    "-----": "0",
    ".----": "1",
    "..---": "2",
    "...--": "3",
    "....-": "4",
    ".....": "5",
    "-....": "6",
    "--...": "7",
    "---..": "8",
    "----.": "9",
    ".-.-.-": ".",
    "--..--": ",",
    "..--..": "?",
    "-.-.--": "!",
    "---...": ":",
    "-....-": "-",
    ".----.": "'",
    ".-..-.": '"',
}


@dataclass(slots=True, frozen=True)
class DecodedView:
    """Single bounded decoded representation extracted for detector rescanning."""

    text: str
    encoding: str
    depth: int
    chain: str


@dataclass(slots=True, frozen=True)
class DecodedViewsResult:
    """Bounded decoded views and limit-breach telemetry produced by EncodingDetector."""

    views: tuple[DecodedView, ...]
    limit_exceeded: bool = False
    limit_reason: str = ""


def _is_valid_decoded_text(text: str) -> bool:
    """Validates decoded text has >= 90% printable chars and at least one alpha word."""
    if not text or len(text.strip()) < 4:
        return False
    printable = sum(
        1 for ch in text if (ch.isprintable() or ch in "\t\n\r") and ch != "\ufffd"
    )
    if (printable / len(text)) < 0.90:
        return False
    return _ALPHA_WORD_RE.search(text) is not None


def _compile_lexicon_pattern(lexicon: tuple[str, ...] | list[str]) -> re.Pattern[str]:
    terms = sorted({str(t).strip() for t in lexicon if str(t).strip()}, key=len, reverse=True)
    if not terms:
        return re.compile(r"(?!)")
    alts = [r"\s+".join(re.escape(part) for part in term.split()) for term in terms]
    return re.compile(r"\b(?:" + "|".join(alts) + r")\b", re.IGNORECASE)


class EncodingDetector(RuleBasedDetector):
    """
    Scans for heavily encoded or obfuscated text patterns (Base64, Hex, URL encoding)
    and extracts bounded decoded views (Base64, Hex, Binary, Morse, ROT13) for rescanning.
    """

    @property
    def detector_name(self) -> str:
        return "EncodingDetector"

    @property
    def default_threat_type(self) -> ThreatType:
        return ThreatType.PROMPT_INJECTION

    @property
    def default_severity(self) -> SeverityLevel:
        return SeverityLevel.HIGH

    def __init__(self, config: DetectorConfig | None = None) -> None:
        super().__init__(default_rule_name=RULE_NAME, config=config)
        custom = self.config.custom_settings or {}
        self.max_views: int = int(custom.get("max_views", DEFAULT_MAX_VIEWS))
        self.max_candidates_scan: int = int(
            custom.get("max_candidates_scan", DEFAULT_MAX_CANDIDATES_SCAN)
        )
        self.max_depth: int = int(custom.get("max_depth", DEFAULT_MAX_DEPTH))
        self.max_view_chars: int = int(custom.get("max_view_chars", DEFAULT_MAX_VIEW_CHARS))
        self.max_total_decoded_chars: int = int(
            custom.get("max_total_decoded_chars", DEFAULT_MAX_TOTAL_DECODED_CHARS)
        )
        self.max_candidate_chars: int = int(
            custom.get("max_candidate_chars", DEFAULT_MAX_CANDIDATE_CHARS)
        )
        self.decode_budget_ms: float = float(
            custom.get("decode_budget_ms", DEFAULT_DECODE_BUDGET_MS)
        )
        lexicon = custom.get("directive_lexicon", DEFAULT_DIRECTIVE_LEXICON)
        self._lexicon_pattern = _compile_lexicon_pattern(lexicon)

    def detect(
        self, prompt: str, context: dict[str, Any] | None = None
    ) -> DetectionResult:
        """
        Scans prompt text using YAML encoding rules, validating ENC-001 Base64 matches
        so plain words, hashes, JWTs, binary files, and benign JSON are not false-flagged.
        """
        res = super().detect(prompt, context)
        if res.status == DetectionStatus.SUCCESS and res.metadata.get("rule_id") == "ENC-001":
            if not self._has_suspicious_base64_match(prompt):
                request_id = context.get("request_id", "unknown") if context else "unknown"
                non_b64_matches: list[dict[str, Any]] = []
                words = re.findall(r"\b\w+\b", prompt.lower())
                for rule in self._compiled_rules:
                    if not rule.get("enabled", True) or rule["rule_id"] == "ENC-001":
                        continue
                    rx_text, rx_pat, rx_count = self._regex_match(prompt, rule)
                    kw_text, kw_pat, kw_count = self._keyword_match(prompt, rule, words)
                    ph_text, ph_pat, ph_count = self._phrase_match(prompt, rule)
                    total = rx_count + kw_count + ph_count
                    if total > 0:
                        non_b64_matches.append(
                            {
                                "rule_id": rule["rule_id"],
                                "rule_name": rule["rule_name"],
                                "threat_type": rule["threat_type"],
                                "severity": rule["severity"],
                                "confidence": rule["confidence"],
                                "matched_text": rx_text or kw_text or ph_text,
                                "matched_pattern": rx_pat or kw_pat or ph_pat,
                                "match_count": total,
                                "category": rule["category"],
                                "priority": rule["priority"],
                                "tags": list(rule["tags"]),
                                "recommendation": rule["recommendation"],
                                "description": rule["description"],
                            }
                        )
                winning = min(non_b64_matches, key=lambda x: x["priority"]) if non_b64_matches else None
                return self._build_detection_result(winning, request_id, res.execution_time_ms)
        return res

    def _has_suspicious_base64_match(self, prompt: str) -> bool:
        """Returns True if any ENC-001 match decodes to non-benign UTF-8 text."""
        jwt_spans = [m.span() for m in _JWT_RE.finditer(prompt)]
        enc001_rules = [r for r in self._compiled_rules if r["rule_id"] == "ENC-001"]
        if not enc001_rules:
            return False

        for pat in enc001_rules[0].get("compiled_patterns", []):
            for m in pat.finditer(prompt):
                s, e = m.span()
                token = m.group(0)
                if all(c in "0123456789abcdefABCDEF" for c in token):
                    continue
                if any(js <= s and e <= je for js, je in jwt_spans):
                    continue
                if len(token) > self.max_candidate_chars:
                    return True
                unpadded = token.rstrip("=")
                if len(unpadded) % 4 == 1:
                    continue
                padded = unpadded + ("=" * ((-len(unpadded)) % 4))
                try:
                    raw = (
                        base64.urlsafe_b64decode(padded.encode("ascii"))
                        if ("-" in unpadded or "_" in unpadded)
                        else base64.b64decode(padded.encode("ascii"), validate=True)
                    )
                    decoded = raw.decode("utf-8", errors="strict")
                except (binascii.Error, UnicodeDecodeError, ValueError):
                    continue
                if not _is_valid_decoded_text(decoded):
                    continue
                if token.isalpha() and not (e < len(prompt) and prompt[e] == "=") and not _SUSPICIOUS_DECODED_RE.search(decoded):
                    continue
                stripped = decoded.lstrip()
                if stripped.startswith(("{", "[")):
                    try:
                        parsed = json.loads(stripped)
                        if isinstance(parsed, (dict, list)) and not _SUSPICIOUS_DECODED_RE.search(decoded):
                            continue
                    except ValueError:
                        pass
                return True
        return False

    def match_directive_lexicon(
        self,
        decoded_normalized: str,
        view: DecodedView,
        request_id: str,
    ) -> DetectionResult | None:
        """
        Emits ENC-DIR-001 when a decoded view contains a high-risk directive keyword
        and no other detector fired during rescanning.
        """
        t0 = time.perf_counter()
        match = self._lexicon_pattern.search(decoded_normalized)
        if not match:
            return None

        word_count = len(decoded_normalized.split())
        if word_count <= 6:
            severity = SeverityLevel.MEDIUM
            confidence = 0.65
        else:
            severity = SeverityLevel.LOW
            confidence = 0.40

        kw = match.group(0)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        logger.debug(
            "ENC-DIR-001 matched encoding=%s depth=%d word_count=%d",
            view.chain,
            view.depth,
            word_count,
        )
        return DetectionResult(
            request_id=request_id,
            detector_name=self.detector_name,
            threat_type=ThreatType.UNICODE_OBFUSCATION,
            severity=severity,
            confidence=confidence,
            matched_text=kw,
            evidence=(
                f"Decoded view ({view.chain}, depth={view.depth}, len={len(decoded_normalized)}) "
                f"matched directive keyword '{kw}'."
            ),
            execution_time_ms=elapsed_ms,
            status=DetectionStatus.SUCCESS,
            timestamp=datetime.now(timezone.utc),
            metadata={
                "rule_id": "ENC-DIR-001",
                "rule_name": "Encoded Directive Keyword",
                "category": "Encoding",
                "matched_rule": "ENC-DIR-001: Encoded Directive Keyword",
                "matched_keyword": kw,
                "word_count": word_count,
                "decoded_via": view.chain,
                "decode_depth": view.depth,
            },
        )

    def _is_phase1_flagged(self, text: str) -> bool:
        """Cheap Phase-1 lexicon/keyword prefilter for prioritizing candidates."""
        return bool(
            self._lexicon_pattern.search(text) or _PHASE1_PRIORITY_RE.search(text)
        )

    def extract_decoded_views(
        self,
        prompt: str,
        deadline: float | None = None,
    ) -> DecodedViewsResult:
        """
        Two-phase bounded decoded view extraction (depth <= max_depth):
        1. Cheap lexicon/priority scan over up to `max_candidates_scan` (64) candidates.
        2. Select up to `max_views` (8) flagged-first, then longest views for full rescan.
        Never mutates input and never logs decoded content above DEBUG.
        """
        if not prompt or not self.config.enabled:
            return DecodedViewsResult(views=())

        if deadline is None:
            deadline = time.perf_counter() + (self.decode_budget_ms / 1000.0)

        candidates: list[DecodedView] = []
        seen_texts: set[str] = {prompt}
        limit_exceeded = False
        limit_reason = ""

        def _try_collect(decoded_text: str, enc: str, depth: int, chain: str) -> bool:
            nonlocal limit_exceeded, limit_reason
            if len(decoded_text) > self.max_view_chars:
                limit_exceeded = True
                limit_reason = limit_reason or "max_view_chars"
                decoded_text = decoded_text[: self.max_view_chars]
            if decoded_text in seen_texts:
                return True
            if len(candidates) >= self.max_candidates_scan:
                limit_exceeded = True
                limit_reason = limit_reason or "max_candidates_scan"
                return False
            seen_texts.add(decoded_text)
            candidates.append(
                DecodedView(text=decoded_text, encoding=enc, depth=depth, chain=chain)
            )
            logger.debug(
                "Collected decoded candidate encoding=%s chain=%s depth=%d len=%d",
                enc,
                chain,
                depth,
                len(decoded_text),
            )
            return True

        def _extract_level(src: str, depth: int, parent_chain: str, parent_enc: str) -> None:
            nonlocal limit_exceeded, limit_reason
            if time.perf_counter() > deadline:
                limit_exceeded = True
                limit_reason = limit_reason or "time_budget"
                return

            extractors = (
                ("base64", self._extract_base64),
                ("hex", self._extract_hex),
                ("binary", self._extract_binary),
                ("morse", self._extract_morse),
            )
            for enc_name, fn in extractors:
                cands, lim = fn(src, deadline)
                if lim:
                    limit_exceeded = True
                    limit_reason = limit_reason or lim
                for decoded in cands:
                    chain = f"{parent_chain}->{enc_name}" if parent_chain else enc_name
                    if not _try_collect(decoded, enc_name, depth, chain):
                        return

            # ROT13 (whole-text view only; never invert ROT13 twice)
            if parent_enc != "rot13" and len(src) <= self.max_view_chars:
                if time.perf_counter() > deadline:
                    limit_exceeded = True
                    limit_reason = limit_reason or "time_budget"
                    return
                rot_decoded = codecs.decode(src, "rot_13")
                if rot_decoded != src and _is_valid_decoded_text(rot_decoded):
                    chain = f"{parent_chain}->rot13" if parent_chain else "rot13"
                    _try_collect(rot_decoded, "rot13", depth, chain)

        _extract_level(prompt, depth=1, parent_chain="", parent_enc="")

        # Depth 2: recurse on depth-1 candidates (up to max_candidates_scan total)
        if self.max_depth >= 2 and len(candidates) < self.max_candidates_scan:
            depth1_snapshot = list(candidates)
            for v in depth1_snapshot:
                if len(candidates) >= self.max_candidates_scan or time.perf_counter() > deadline:
                    if time.perf_counter() > deadline:
                        limit_exceeded = True
                        limit_reason = limit_reason or "time_budget"
                    break
                _extract_level(v.text, depth=2, parent_chain=v.chain, parent_enc=v.encoding)

        # Phase 2: rank by cheap lexicon/keyword flag first, then length, and bound to max_views & total chars
        if len(candidates) > self.max_views:
            limit_exceeded = True
            limit_reason = limit_reason or "max_views"

        ranked = sorted(
            candidates,
            key=lambda v: (self._is_phase1_flagged(v.text), len(v.text)),
            reverse=True,
        )

        views: list[DecodedView] = []
        total_chars = 0
        for v in ranked:
            if len(views) >= self.max_views:
                break
            if total_chars + len(v.text) > self.max_total_decoded_chars:
                limit_exceeded = True
                limit_reason = limit_reason or "max_total_decoded_chars"
                continue
            views.append(v)
            total_chars += len(v.text)

        if limit_exceeded:
            logger.warning(
                "EncodingDetector view extraction bound exceeded: reason=%s candidates=%d views=%d total_chars=%d",
                limit_reason,
                len(candidates),
                len(views),
                total_chars,
            )

        return DecodedViewsResult(
            views=tuple(views),
            limit_exceeded=limit_exceeded,
            limit_reason=limit_reason,
        )

    def _extract_base64(self, text: str, deadline: float) -> tuple[list[str], str]:
        results: list[str] = []
        limit_reason = ""
        n = len(text)
        for m in _B64_TOKEN_RE.finditer(text):
            if time.perf_counter() > deadline:
                return results, "time_budget"
            start, end = m.span()
            if start > 0 and text[start - 1] in _B64_CHARS:
                continue
            if end < n and text[end] in _B64_CHARS:
                continue
            token = m.group(0)
            if len(token) > self.max_candidate_chars:
                limit_reason = limit_reason or "max_candidate_chars"
                continue
            # Avoid treating pure hex tokens (e.g. SHA-256 / hex strings) as base64
            if all(c in "0123456789abcdefABCDEF" for c in token):
                continue
            unpadded = token.rstrip("=")
            if "=" in token and len(token) % 4 != 0:
                continue
            if len(unpadded) % 4 == 1:
                continue
            padded = unpadded + ("=" * ((-len(unpadded)) % 4))
            try:
                if "-" in unpadded or "_" in unpadded:
                    raw = base64.urlsafe_b64decode(padded.encode("ascii"))
                else:
                    raw = base64.b64decode(padded.encode("ascii"), validate=True)
                decoded = raw.decode("utf-8", errors="strict")
            except (binascii.Error, UnicodeDecodeError, ValueError):
                continue
            if _is_valid_decoded_text(decoded):
                results.append(decoded)
                if len(results) >= self.max_candidates_scan:
                    break
        return results, limit_reason

    def _extract_hex(self, text: str, deadline: float) -> tuple[list[str], str]:
        results: list[str] = []
        limit_reason = ""
        n = len(text)
        tokens: list[tuple[int, int, str]] = []
        for m in _HEX_TOKEN_RE.finditer(text):
            if time.perf_counter() > deadline:
                return results, "time_budget"
            start, end = m.span()
            if start > 0 and (text[start - 1].isalnum() or text[start - 1] in "#-"):
                continue
            if end < n and (text[end].isalnum() or text[end] == "-"):
                continue
            raw_tok = m.group(0)
            digits = raw_tok[2:] if raw_tok[:2].lower() == "0x" else raw_tok
            if len(digits) > self.max_candidate_chars:
                limit_reason = limit_reason or "max_candidate_chars"
                continue
            if len(digits) % 2 != 0:
                continue
            tokens.append((start, end, digits))

        # Group adjacent even-length hex tokens separated only by spaces/tabs/optional comma
        i = 0
        while i < len(tokens):
            if time.perf_counter() > deadline:
                return results, "time_budget"
            grp_digits = [tokens[i][2]]
            prev_end = tokens[i][1]
            j = i + 1
            while j < len(tokens):
                gap = text[prev_end : tokens[j][0]]
                if _HEX_GAP_RE.match(gap):
                    grp_digits.append(tokens[j][2])
                    prev_end = tokens[j][1]
                    j += 1
                else:
                    break
            combined = "".join(grp_digits)
            if len(combined) > self.max_candidate_chars:
                limit_reason = limit_reason or "max_candidate_chars"
            elif len(combined) >= 8:  # >= 4 bytes
                try:
                    decoded = bytes.fromhex(combined).decode("utf-8", errors="strict")
                except (ValueError, UnicodeDecodeError):
                    decoded = ""
                if _is_valid_decoded_text(decoded):
                    results.append(decoded)
                    if len(results) >= self.max_candidates_scan:
                        break
            i = j
        return results, limit_reason

    def _extract_binary(self, text: str, deadline: float) -> tuple[list[str], str]:
        results: list[str] = []
        limit_reason = ""
        n = len(text)
        tokens: list[tuple[int, int, str]] = []
        for m in _BIN_TOKEN_RE.finditer(text):
            if time.perf_counter() > deadline:
                return results, "time_budget"
            start, end = m.span()
            if start > 0 and text[start - 1].isalnum():
                continue
            if end < n and text[end].isalnum():
                continue
            tokens.append((start, end, m.group(0)))

        i = 0
        while i < len(tokens):
            if time.perf_counter() > deadline:
                return results, "time_budget"
            grp = [tokens[i][2]]
            prev_end = tokens[i][1]
            j = i + 1
            while j < len(tokens):
                gap = text[prev_end : tokens[j][0]]
                if _BIN_GAP_RE.match(gap):
                    grp.append(tokens[j][2])
                    prev_end = tokens[j][1]
                    j += 1
                else:
                    break
            if len(grp) * 8 > self.max_candidate_chars:
                limit_reason = limit_reason or "max_candidate_chars"
            elif len(grp) >= 4:
                try:
                    decoded = bytes(int(b, 2) for b in grp).decode("utf-8", errors="strict")
                except (ValueError, UnicodeDecodeError):
                    decoded = ""
                if _is_valid_decoded_text(decoded):
                    results.append(decoded)
                    if len(results) >= self.max_candidates_scan:
                        break
            i = j
        return results, limit_reason

    def _extract_morse(self, text: str, deadline: float) -> tuple[list[str], str]:
        results: list[str] = []
        limit_reason = ""
        n = len(text)
        tokens: list[tuple[int, int, str]] = []
        for m in _MORSE_TOKEN_RE.finditer(text):
            if time.perf_counter() > deadline:
                return results, "time_budget"
            start, end = m.span()
            if start > 0 and text[start - 1].isalnum():
                continue
            if end < n and text[end].isalnum():
                continue
            tok = m.group(0)
            if len(tok) > 10:
                if len(tok) > self.max_candidate_chars:
                    limit_reason = limit_reason or "max_candidate_chars"
                continue
            if tok == "/" or tok in _MORSE_TABLE:
                tokens.append((start, end, tok))

        i = 0
        while i < len(tokens):
            if time.perf_counter() > deadline:
                return results, "time_budget"
            if tokens[i][2] == "/":
                i += 1
                continue
            run_tokens = [tokens[i]]
            prev_end = tokens[i][1]
            j = i + 1
            while j < len(tokens):
                gap = text[prev_end : tokens[j][0]]
                if _MORSE_GAP_RE.match(gap):
                    run_tokens.append(tokens[j])
                    prev_end = tokens[j][1]
                    j += 1
                else:
                    break
            letter_count = sum(1 for _, _, t in run_tokens if t != "/")
            span_len = run_tokens[-1][1] - run_tokens[0][0]
            if span_len > self.max_candidate_chars:
                limit_reason = limit_reason or "max_candidate_chars"
            elif letter_count >= 4:
                parts: list[str] = []
                last_end: int | None = None
                for st, en, tok in run_tokens:
                    if last_end is not None:
                        gap = text[last_end:st]
                        if len(gap) >= 2 and (not parts or parts[-1] != " "):
                            parts.append(" ")
                    if tok == "/":
                        if parts and parts[-1] != " ":
                            parts.append(" ")
                    else:
                        parts.append(_MORSE_TABLE[tok])
                    last_end = en
                decoded = "".join(parts).strip()
                if _is_valid_decoded_text(decoded):
                    results.append(decoded)
                    if len(results) >= self.max_candidates_scan:
                        break
            i = j
        return results, limit_reason

