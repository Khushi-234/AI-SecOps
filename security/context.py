"""
PromptSecurityContext model for Context-Aware Prompt Firewall.

Provides validated, typed security metadata describing the origin and trust level
of prompt content and optional bounded conversation history. Context must come
from trusted application-side metadata, never from claims inside user-supplied
prompt text or untrusted history payloads.
"""

from __future__ import annotations

from enum import Enum
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Sequence

from pydantic import BaseModel, Field, field_validator, model_validator

if TYPE_CHECKING:
    from security.prompt_segments import PromptSegment

MAX_HISTORY_TURNS: int = 20
MAX_TURN_CONTENT_LENGTH: int = 2048
MAX_HISTORY_TOTAL_CHARS: int = 16384


class SourceType(str, Enum):
    """Origin of the prompt or embedded content."""

    USER_INPUT = "user_input"
    RETRIEVED_DOCUMENT = "retrieved_document"
    WEBPAGE = "webpage"
    FILE = "file"
    TOOL_OUTPUT = "tool_output"
    SYSTEM_CONTEXT = "system_context"


class TrustLevel(str, Enum):
    """Application-assigned trust level for the content source."""

    TRUSTED = "trusted"
    SEMI_TRUSTED = "semi_trusted"
    UNTRUSTED = "untrusted"


class ModelCapability(str, Enum):
    """Known capabilities of the target LLM."""

    TOOL_CALLING = "tool_calling"
    RETRIEVAL = "retrieval"
    MULTIMODAL = "multimodal"
    LONG_CONTEXT = "long_context"


class ConversationRole(str, Enum):
    """Standard conversation roles with explicit provenance enforcement."""

    SYSTEM = "system"
    DEVELOPER = "developer"
    USER = "user"
    ASSISTANT = "assistant"
    TOOL = "tool"


class ConversationTurn(BaseModel):
    """
    Single conversation turn preserving role, index, origin, and trust level.

    Security invariants:
    - User turns are ALWAYS untrusted (never promoted to TRUSTED or SEMI_TRUSTED).
    - Tool and assistant turns can NEVER be TRUSTED.
    - System/developer turns are TRUSTED only when originating from trusted
      application-side sources with SourceType.SYSTEM_CONTEXT.
    - Turn content length is strictly bounded.
    """

    role: ConversationRole
    content: str
    turn_index: int = Field(default=0, ge=0)
    source_type: SourceType = SourceType.USER_INPUT
    trust_level: TrustLevel = TrustLevel.UNTRUSTED

    @field_validator("role", mode="before")
    @classmethod
    def _normalize_role(cls, value: Any) -> Any:
        if isinstance(value, str):
            return value.strip().lower()
        return value

    @field_validator("content", mode="before")
    @classmethod
    def _bound_content(cls, value: Any) -> str:
        if value is None:
            raise ValueError("ConversationTurn.content cannot be None.")
        text = str(value)
        if len(text) > MAX_TURN_CONTENT_LENGTH:
            return text[:MAX_TURN_CONTENT_LENGTH]
        return text

    @model_validator(mode="after")
    def _enforce_trust_invariants(self) -> "ConversationTurn":
        if self.role == ConversationRole.USER:
            if self.source_type == SourceType.SYSTEM_CONTEXT:
                self.source_type = SourceType.USER_INPUT
            self.trust_level = TrustLevel.UNTRUSTED
        elif self.role == ConversationRole.TOOL:
            if self.source_type == SourceType.SYSTEM_CONTEXT:
                self.source_type = SourceType.TOOL_OUTPUT
            self.trust_level = TrustLevel.UNTRUSTED
        elif self.role == ConversationRole.ASSISTANT:
            if self.source_type == SourceType.SYSTEM_CONTEXT:
                self.source_type = SourceType.USER_INPUT
            if self.trust_level == TrustLevel.TRUSTED:
                self.trust_level = TrustLevel.UNTRUSTED
        else:
            # system or developer role: trusted ONLY with explicit SYSTEM_CONTEXT
            if self.source_type != SourceType.SYSTEM_CONTEXT:
                self.trust_level = TrustLevel.UNTRUSTED
        return self

    @classmethod
    def from_application(
        cls,
        role: ConversationRole | str,
        content: str,
        turn_index: int = 0,
    ) -> "ConversationTurn":
        """Constructs a turn from a trusted application-side source."""
        norm_role = ConversationRole(str(role).strip().lower()) if not isinstance(role, ConversationRole) else role
        if norm_role in (ConversationRole.SYSTEM, ConversationRole.DEVELOPER):
            return cls(
                role=norm_role,
                content=content,
                turn_index=turn_index,
                source_type=SourceType.SYSTEM_CONTEXT,
                trust_level=TrustLevel.TRUSTED,
            )
        if norm_role == ConversationRole.ASSISTANT:
            return cls(
                role=norm_role,
                content=content,
                turn_index=turn_index,
                source_type=SourceType.USER_INPUT,
                trust_level=TrustLevel.SEMI_TRUSTED,
            )
        if norm_role == ConversationRole.TOOL:
            return cls(
                role=norm_role,
                content=content,
                turn_index=turn_index,
                source_type=SourceType.TOOL_OUTPUT,
                trust_level=TrustLevel.UNTRUSTED,
            )
        return cls(
            role=ConversationRole.USER,
            content=content,
            turn_index=turn_index,
            source_type=SourceType.USER_INPUT,
            trust_level=TrustLevel.UNTRUSTED,
        )

    @classmethod
    def from_untrusted_payload(cls, raw: Any, default_index: int = 0) -> "ConversationTurn":
        """
        Parses an untrusted/user-supplied turn payload. Never honors caller-claimed
        TRUSTED or SYSTEM_CONTEXT privileges.
        """
        if isinstance(raw, ConversationTurn):
            raw_dict = raw.model_dump()
        elif isinstance(raw, dict):
            raw_dict = dict(raw)
        else:
            raise ValueError("Untrusted turn payload must be a dict or ConversationTurn.")

        role_val = raw_dict.get("role", ConversationRole.USER)
        src_val = raw_dict.get("source_type", SourceType.USER_INPUT)
        # Validate requested source_type via enum, then strip SYSTEM_CONTEXT privilege
        src_enum = src_val if isinstance(src_val, SourceType) else SourceType(str(src_val))
        if src_enum == SourceType.SYSTEM_CONTEXT:
            src_enum = SourceType.USER_INPUT

        return cls(
            role=role_val,
            content=raw_dict.get("content", ""),
            turn_index=int(raw_dict.get("turn_index", default_index)),
            source_type=src_enum,
            trust_level=TrustLevel.UNTRUSTED,
        )


def _bound_conversation_history(turns: Sequence[ConversationTurn]) -> List[ConversationTurn]:
    """Bounds turn count and total character volume while preserving trusted leading system turns."""
    if not turns:
        return []

    trusted_prefix: List[ConversationTurn] = []
    other_turns: List[ConversationTurn] = []
    for t in turns:
        if (
            t.role in (ConversationRole.SYSTEM, ConversationRole.DEVELOPER)
            and t.source_type == SourceType.SYSTEM_CONTEXT
            and t.trust_level == TrustLevel.TRUSTED
            and len(trusted_prefix) < 2
        ):
            trusted_prefix.append(t)
        else:
            other_turns.append(t)

    remaining_slots = max(0, MAX_HISTORY_TURNS - len(trusted_prefix))
    kept_others = other_turns[-remaining_slots:] if remaining_slots > 0 else []

    # Enforce total character budget, prioritizing trusted prefix and most recent turns
    used_chars = 0
    bounded_prefix: List[ConversationTurn] = []
    for t in trusted_prefix:
        budget = MAX_HISTORY_TOTAL_CHARS - used_chars
        if budget <= 0:
            break
        if len(t.content) > budget:
            t = t.model_copy(update={"content": t.content[:budget]})
        bounded_prefix.append(t)
        used_chars += len(t.content)

    selected_others_rev: List[ConversationTurn] = []
    for t in reversed(kept_others):
        budget = MAX_HISTORY_TOTAL_CHARS - used_chars
        if budget <= 0:
            break
        if len(t.content) > budget:
            t = t.model_copy(update={"content": t.content[:budget]})
        selected_others_rev.append(t)
        used_chars += len(t.content)

    combined = bounded_prefix + list(reversed(selected_others_rev))
    combined.sort(key=lambda item: item.turn_index)
    return combined


class PromptSecurityContext(BaseModel):
    """
    Validated security context passed to PromptFirewall and context-aware detectors.
    """

    source_type: SourceType = SourceType.USER_INPUT
    trust_level: TrustLevel = TrustLevel.UNTRUSTED
    user_role: Optional[str] = None
    application_id: Optional[str] = None
    model_capabilities: List[ModelCapability] = Field(default_factory=list)
    contains_external_content: bool = False
    available_tools: List[str] = Field(default_factory=list)
    segments: List[Any] = Field(default_factory=list)
    conversation_history: List[ConversationTurn] = Field(default_factory=list)

    @field_validator("conversation_history", mode="before")
    @classmethod
    def _validate_and_bound_history(cls, value: Any) -> List[ConversationTurn]:
        if value is None:
            return []
        if not isinstance(value, (list, tuple)):
            raise ValueError("conversation_history must be a sequence of ConversationTurn items.")

        parsed: List[ConversationTurn] = []
        for idx, item in enumerate(value):
            if isinstance(item, ConversationTurn):
                parsed.append(item)
            elif isinstance(item, dict):
                # Raw dicts passed directly cannot elevate to TRUSTED/SYSTEM_CONTEXT
                parsed.append(ConversationTurn.from_untrusted_payload(item, default_index=idx))
            else:
                raise ValueError(f"Invalid conversation_history item at index {idx}: {type(item).__name__}")

        return _bound_conversation_history(parsed)

    @classmethod
    def from_metadata(
        cls,
        metadata: Optional[Dict[str, Any]],
        *,
        trusted_history: Optional[Sequence[ConversationTurn]] = None,
    ) -> "PromptSecurityContext":
        """
        Constructs a PromptSecurityContext from request metadata.

        Any conversation_history supplied inside raw metadata is always treated as
        untrusted user-supplied input (cannot claim TRUSTED or SYSTEM_CONTEXT).
        Trusted system/developer turns must be supplied by the application via
        `trusted_history`.
        """
        if not metadata and not trusted_history:
            return cls()
        meta = metadata or {}
        allowed_keys = {
            "source_type",
            "trust_level",
            "user_role",
            "application_id",
            "model_capabilities",
            "contains_external_content",
            "available_tools",
            "segments",
        }
        filtered: Dict[str, Any] = {k: v for k, v in meta.items() if k in allowed_keys}

        history_turns: List[ConversationTurn] = []
        if trusted_history:
            history_turns.extend(trusted_history)

        raw_history = meta.get("conversation_history")
        if raw_history is not None:
            if not isinstance(raw_history, (list, tuple)):
                raise ValueError("conversation_history in metadata must be a list.")
            for idx, item in enumerate(raw_history):
                history_turns.append(ConversationTurn.from_untrusted_payload(item, default_index=idx))

        if history_turns:
            filtered["conversation_history"] = _bound_conversation_history(history_turns)
        return cls(**filtered)


def __getattr__(name: str) -> Any:
    """Lazy compatibility re-export for PromptSegment without circular imports."""
    if name == "PromptSegment":
        from security.prompt_segments import PromptSegment
        return PromptSegment
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
