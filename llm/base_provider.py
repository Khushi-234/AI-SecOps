from __future__ import annotations

import warnings
from abc import ABC, abstractmethod
from typing import Any, Dict, List, Mapping, Sequence

_PRIVILEGED_ROLES = frozenset({"system", "developer"})
_ALLOWED_PROVIDER_ROLES = frozenset({"system", "developer", "user", "assistant", "tool"})
_UNTRUSTED_SOURCES = frozenset({
    "user_input",
    "retrieved_document",
    "webpage",
    "file",
    "tool_output",
})


def sanitize_provider_messages(messages: Sequence[Mapping[str, Any]]) -> List[Dict[str, Any]]:
    """
    Validates structured LLM messages prior to provider dispatch.

    Security invariant:
    - Untrusted or unverified content can NEVER assume `system` or `developer` roles.
    - Privileged roles require explicit application-verified provenance
      (`trust_level == "trusted"`, `origin == "application"`, and non-external `source_type`).
    """
    if not messages:
        raise ValueError("messages must be a non-empty sequence.")

    sanitized: List[Dict[str, Any]] = []
    for idx, msg in enumerate(messages):
        if not isinstance(msg, Mapping):
            raise ValueError(f"Message at index {idx} must be a mapping.")
        role = str(msg.get("role") or "").strip().lower()
        if role not in _ALLOWED_PROVIDER_ROLES:
            raise ValueError(f"Unsupported message role '{role}' at index {idx}.")

        content = msg.get("content")
        if content is None:
            raise ValueError(f"Message content at index {idx} cannot be None.")

        trust_level = str(msg.get("trust_level") or "untrusted").strip().lower()
        origin = str(msg.get("origin") or "").strip().lower()
        source_type = str(msg.get("source_type") or "").strip().lower()

        if role in _PRIVILEGED_ROLES:
            is_verified_app = (
                trust_level == "trusted"
                and origin == "application"
                and source_type not in _UNTRUSTED_SOURCES
            )
            if not is_verified_app:
                raise ValueError(
                    f"Untrusted or unverified message at index {idx} cannot use privileged role '{role}'."
                )

        entry: Dict[str, Any] = {
            "role": role,
            "content": str(content),
            "trust_level": trust_level,
            "origin": origin or ("application" if role in _PRIVILEGED_ROLES else "user"),
        }
        if "source_type" in msg:
            entry["source_type"] = source_type
        if "segment_id" in msg:
            entry["segment_id"] = msg["segment_id"]
        if "turn_index" in msg:
            entry["turn_index"] = msg["turn_index"]
        if "tool_call_id" in msg and role == "tool":
            entry["tool_call_id"] = msg["tool_call_id"]
        sanitized.append(entry)

    return sanitized


def render_safe_legacy_fallback(messages: Sequence[Mapping[str, Any]]) -> str:
    """
    Explicit legacy single-string fallback for providers implementing only
    `generate_response(prompt: str)`. Preserves trust boundaries visually
    without promoting untrusted content; native role separation requires
    overriding `generate_messages()`.
    """
    validated = sanitize_provider_messages(messages)
    parts: List[str] = []
    for msg in validated:
        role = msg["role"]
        trust = msg["trust_level"]
        if role in _PRIVILEGED_ROLES and trust == "trusted":
            parts.append(f"[TRUSTED_APPLICATION:{role.upper()}]\n{msg['content']}")
        else:
            escaped = (
                msg["content"]
                .replace("<", "&lt;")
                .replace(">", "&gt;")
            )
            parts.append(
                f"[UNTRUSTED_DATA role={role} trust={trust}]\n{escaped}\n[/UNTRUSTED_DATA]"
            )
    return "\n\n".join(parts)


class BaseLLMProvider(ABC):
    """
    Abstract base class for all LLM providers.

    Every provider (Groq, OpenAI, Ollama, etc.) must implement `generate_response()`.
    Providers supporting native multi-role chat APIs should override `generate_messages()`.
    """

    @abstractmethod
    def generate_response(self, prompt: str) -> str:
        """
        Generate a response from the LLM from a flat prompt string.
        """
        pass

    def generate_messages(self, messages: Sequence[Mapping[str, Any]]) -> str:
        """
        Additive structured multi-role generation interface.

        Legacy providers that do not override this method fall back to
        `render_safe_legacy_fallback()` + `generate_response()`, which enforces
        trusted role invariants and boundary-escapes untrusted blocks, but cannot
        enforce native API-level role separation.
        """
        warnings.warn(
            f"{type(self).__name__} does not implement native generate_messages(); "
            "using explicit trust-labeled legacy fallback.",
            RuntimeWarning,
            stacklevel=2,
        )
        return self.generate_response(render_safe_legacy_fallback(messages))
