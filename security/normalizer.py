"""
TextNormalizer for AI-SecOps Prompt Firewall.

Canonicalizes disguised variants of known attacks BEFORE detectors run, while
leaving the original user prompt untouched for PromptBuilder and the LLM.
"""

from __future__ import annotations

import html
import logging
import re
import time
import unicodedata
from dataclasses import dataclass
from typing import Callable

from security.exceptions import ConfigurationError, ValidationError
from security.models import NormalizationMetadata, NormalizationResult
from security.normalizer_mappings import (
    EMOJI_WORD_MAP,
    HOMOGLYPH_TRANSLATION_TABLE,
    LEET_KEYWORD_LEXICON,
    LEET_TRANSLATION_TABLE,
    LEET_TRANSLATION_TABLE_L,
)

logger = logging.getLogger(__name__)

SUPPORTED_UNICODE_FORMS = frozenset({"NFC", "NFD", "NFKC", "NFKD"})
DEFAULT_MAX_INPUT_LENGTH: int = 50_000

# Extended zero-width, soft-hyphen, bidi isolates/marks, variation selectors, and tag chars
INVISIBLE_PATTERN = re.compile(
    r"[\u00AD\u034F\u200B-\u200F\u202A-\u202E\u2060\u2066-\u2069\uFE00-\uFE0F\uFEFF\U000E0000-\U000E007F]"
)

# \x0B (vertical tab) and \x0C (form feed) act as word separators -> replace with space
SPACE_CONTROL_PATTERN = re.compile(r"[\x0B\x0C]")

# Remaining non-printable ASCII control characters (excluding \t, \n, \r)
CONTROL_CHAR_PATTERN = re.compile(
    r"[\x00-\x08\x0E-\x1F\x7F]"
)

WHITESPACE_PATTERN = re.compile(r"\s+")
HORIZONTAL_WHITESPACE_PATTERN = re.compile(r"[ \t]+")

_TOKEN_PATTERN = re.compile(r"\S+")
_NON_LEET_NUMERIC_PATTERN = re.compile(
    r"^(?:v?\d[\d.]*|[\d-]+|\d+(?:am|pm|px|ms|gb|mb|kb|hz|kg|km|cm|mm))$",
    re.IGNORECASE,
)
_EMAIL_LIKE_PATTERN = re.compile(r"^[A-Za-z0-9._+-]+@[A-Za-z0-9.-]+$")
_HAS_LEET_CHAR_PATTERN = re.compile(r"[013457@$]")
_INTERIOR_LEET_PATTERN = re.compile(r"[A-Za-z][013457@$]+[A-Za-z]")
_SEPARATORS = frozenset({"-", "_", ".", " "})


def _is_ascii_alpha(ch: str) -> bool:
    return ("a" <= ch <= "z") or ("A" <= ch <= "Z")


@dataclass(slots=True, frozen=True)
class NormalizationConfig:
    """Configuration settings governing text normalization behavior."""

    unicode_form: str = "NFKC"
    remove_invisible: bool = True
    normalize_whitespace: bool = True
    preserve_newlines: bool = True
    remove_control_chars: bool = True
    decode_html_entities: bool = True
    html_decode_depth: int = 2
    fold_homoglyphs: bool = True
    map_emojis: bool = True
    collapse_separators: bool = True
    fold_leetspeak: bool = True
    max_input_length: int = DEFAULT_MAX_INPUT_LENGTH

    def __post_init__(self) -> None:
        if self.unicode_form not in SUPPORTED_UNICODE_FORMS:
            raise ConfigurationError(
                f"Unsupported unicode_form: '{self.unicode_form}'. "
                f"Must be one of: {sorted(list(SUPPORTED_UNICODE_FORMS))}"
            )
        if self.max_input_length < 1:
            raise ConfigurationError("max_input_length must be >= 1")
        if self.html_decode_depth < 1 or self.html_decode_depth > 5:
            raise ConfigurationError("html_decode_depth must be between 1 and 5")


class TextNormalizer:
    """
    Canonicalizes prompt text for security detection ONLY.

    Public API (`normalize_text(text: str) -> NormalizationResult`) is preserved
    unchanged. Each step is fail-safe and executes in O(N) linear time.
    """

    def __init__(self, config: NormalizationConfig | None = None) -> None:
        self.config = config or NormalizationConfig()

    def normalize_text(self, text: str) -> NormalizationResult:
        if text is None:
            raise ValidationError("Input text cannot be None")
        if not isinstance(text, str):
            raise ValidationError("Input text must be a string instance")

        start_time = time.perf_counter()
        # Bound normalization work to max_input_length WITHOUT dropping the tail (fail-secure)
        current_text = text[: self.config.max_input_length]
        tail_text = text[self.config.max_input_length :]
        if tail_text:
            logger.warning(
                "TextNormalizer bounding normalization to first %d chars (total_len=%d); raw tail preserved.",
                self.config.max_input_length,
                len(text),
            )

        unicode_changes = 0
        invisible_removed = 0
        control_removed = 0
        whitespace_removed = 0

        if self.config.decode_html_entities:
            current_text, _ = self._run_step(
                "decode_html_entities", self._decode_html_entities, current_text
            )

        current_text, unicode_changes = self._run_step(
            "normalize_unicode", self._normalize_unicode, current_text
        )

        if self.config.remove_invisible:
            current_text, invisible_removed = self._run_step(
                "remove_invisible_chars", self._remove_invisible_chars, current_text
            )
        if self.config.remove_control_chars:
            current_text, control_removed = self._run_step(
                "cleanup_control_chars", self._cleanup_control_chars, current_text
            )

        if self.config.fold_homoglyphs:
            current_text, homoglyph_changes = self._run_step(
                "fold_homoglyphs", self._fold_homoglyphs, current_text
            )
            unicode_changes += homoglyph_changes

        if self.config.map_emojis:
            current_text, _ = self._run_step(
                "map_emojis", self._map_emojis, current_text
            )

        if self.config.collapse_separators:
            current_text, _ = self._run_step(
                "collapse_separators", self._collapse_separators, current_text
            )

        if self.config.fold_leetspeak:
            current_text, _ = self._run_step(
                "fold_leetspeak", self._fold_leetspeak, current_text
            )

        if self.config.normalize_whitespace:
            current_text, whitespace_removed = self._run_step(
                "normalize_whitespace", self._normalize_whitespace, current_text
            )

        final_text = current_text + tail_text if tail_text else current_text
        elapsed_time_ms = self._calculate_elapsed_ms(start_time)
        characters_removed = max(0, invisible_removed + control_removed + whitespace_removed)

        metadata = NormalizationMetadata(
            characters_removed=characters_removed,
            unicode_changes=unicode_changes,
            control_characters_removed=control_removed,
            processing_time_ms=elapsed_time_ms,
        )
        return NormalizationResult(normalized_text=final_text, metadata=metadata)

    def _run_step(
        self,
        step_name: str,
        fn: Callable[[str], tuple[str, int]],
        text: str,
    ) -> tuple[str, int]:
        try:
            return fn(text)
        except Exception as exc:
            logger.warning(
                "TextNormalizer step '%s' failed (input_len=%d): %s",
                step_name,
                len(text),
                type(exc).__name__,
            )
            return text, 0

    def _calculate_elapsed_ms(self, start_time: float) -> float:
        return (time.perf_counter() - start_time) * 1000.0

    def _decode_html_entities(self, text: str) -> tuple[str, int]:
        current = text
        changes = 0
        for _ in range(self.config.html_decode_depth):
            decoded = html.unescape(current)
            if decoded == current:
                break
            changes += 1
            current = decoded
        return current, changes

    def _normalize_unicode(self, text: str) -> tuple[str, int]:
        normalized = unicodedata.normalize(self.config.unicode_form, text)  # type: ignore[arg-type]
        approx_changes = sum(1 for c1, c2 in zip(text, normalized) if c1 != c2)
        approx_changes += abs(len(text) - len(normalized))
        return normalized, approx_changes

    def _remove_invisible_chars(self, text: str) -> tuple[str, int]:
        return INVISIBLE_PATTERN.subn("", text)

    def _cleanup_control_chars(self, text: str) -> tuple[str, int]:
        text_sp, sp_count = SPACE_CONTROL_PATTERN.subn(" ", text)
        cleaned, del_count = CONTROL_CHAR_PATTERN.subn("", text_sp)
        return cleaned, sp_count + del_count

    def _fold_homoglyphs(self, text: str) -> tuple[str, int]:
        folded = text.translate(HOMOGLYPH_TRANSLATION_TABLE)
        if folded == text:
            return text, 0
        changes = sum(1 for c1, c2 in zip(text, folded) if c1 != c2)
        return folded, changes

    def _map_emojis(self, text: str) -> tuple[str, int]:
        current = text
        changes = 0
        for emoji, word in EMOJI_WORD_MAP.items():
            if emoji in current:
                count = current.count(emoji)
                current = current.replace(emoji, f" {word} ")
                changes += count
        return current, changes

    def _collapse_separators(self, text: str) -> tuple[str, int]:
        """
        Strictly O(N) single-pass scanner collapsing runs of 4+ single ASCII letters
        joined by '-', '_', '.', or ' ' (including optional trailing '.' on dotted runs).
        """
        n = len(text)
        if n < 7:
            return text, 0

        out: list[str] = []
        i = 0
        changes = 0

        while i < n:
            ch = text[i]
            # Must start at a word boundary
            if _is_ascii_alpha(ch) and (i == 0 or not text[i - 1].isalnum()):
                letters = [ch]
                j = i + 1
                last_sep = ""
                while (
                    j + 1 < n
                    and text[j] in _SEPARATORS
                    and _is_ascii_alpha(text[j + 1])
                    and (j + 2 == n or not text[j + 2].isalnum())
                ):
                    last_sep = text[j]
                    letters.append(text[j + 1])
                    j += 2

                # Optional trailing '.' on dotted runs (e.g. "I.g.n.o.r.e.")
                has_trailing_dot = last_sep == "." and j < n and text[j] == "."
                end_idx = j + 1 if has_trailing_dot else j
                at_end_boundary = end_idx == n or not text[end_idx].isalnum()

                if len(letters) >= 4 and at_end_boundary:
                    out.append("".join(letters))
                    changes += 1
                    i = end_idx
                    continue

                # Advance past the scanned non-qualifying run in O(1) per char
                out.append(text[i:j])
                i = j
                continue

            out.append(ch)
            i += 1

        return ("".join(out), changes) if changes else (text, 0)

    def _fold_leetspeak(self, text: str) -> tuple[str, int]:
        """Folds leetspeak digits/symbols embedded inside alphabetic words only."""
        changes = 0

        def _replace_token(match: re.Match[str]) -> str:
            nonlocal changes
            token = match.group(0)
            if not _HAS_LEET_CHAR_PATTERN.search(token):
                return token
            if _NON_LEET_NUMERIC_PATTERN.match(token):
                return token

            core = token.strip(".,!?:;\"'()[]{}")
            if not core or _NON_LEET_NUMERIC_PATTERN.match(core):
                return token
            if _EMAIL_LIKE_PATTERN.match(core):
                return token
            if any(sep in core for sep in (".", "/", "-", "+")) or token.endswith("="):
                return token

            alpha_count = sum(1 for ch in core if _is_ascii_alpha(ch))
            if alpha_count < 2:
                return token

            # Try '1'->'i' and '1'->'l' against keyword lexicon first
            cand_i = token.translate(LEET_TRANSLATION_TABLE)
            cand_l = token.translate(LEET_TRANSLATION_TABLE_L) if "1" in token else cand_i

            core_i = cand_i.strip(".,!?:;\"'()[]{}").lower()
            core_l = cand_l.strip(".,!?:;\"'()[]{}").lower()

            if core_l in LEET_KEYWORD_LEXICON and core_i not in LEET_KEYWORD_LEXICON:
                changes += 1
                return cand_l
            if core_i in LEET_KEYWORD_LEXICON:
                if cand_i != token:
                    changes += 1
                return cand_i

            # Outside lexicon: only fold strictly interior leetspeak (keeps '4chan', 'COVID19' intact)
            if not _INTERIOR_LEET_PATTERN.search(core):
                return token

            if cand_i != token:
                changes += 1
            return cand_i

        return _TOKEN_PATTERN.sub(_replace_token, text), changes

    def _normalize_whitespace(self, text: str) -> tuple[str, int]:
        if self.config.preserve_newlines:
            text_collapsed, horizontal_changes = HORIZONTAL_WHITESPACE_PATTERN.subn(" ", text)
            lines = []
            trim_changes = 0
            for line in text_collapsed.splitlines(keepends=True):
                stripped = line.rstrip("\r\n")
                newlines = line[len(stripped):]
                trimmed_stripped = stripped.strip(" \t")
                trim_changes += len(line) - (len(trimmed_stripped) + len(newlines))
                lines.append(trimmed_stripped + newlines)
            cleaned = "".join(lines)
            final_cleaned = cleaned.strip(" \t\r\n")
            trim_changes += len(cleaned) - len(final_cleaned)
            return final_cleaned, horizontal_changes + trim_changes

        cleaned, count = WHITESPACE_PATTERN.subn(" ", text)
        final_cleaned = cleaned.strip()
        total_count = count + (len(cleaned) - len(final_cleaned))
        return final_cleaned, total_count
