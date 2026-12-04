"""
PromptSecurityContext and ConversationTurn provenance models.

Provides validated, typed security metadata describing the origin and trust level
of prompt content and optional bounded conversation history. Trust classification is
application-controlled: client-supplied metadata claims (source_type, trust_level,
role, segments, conversation_history) are NEVER trusted.
"""

from __future__ import annotations

import hashlib
from enum import Enum
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Protocol, Sequence

from pydantic import BaseModel, Field, field_validator, model_validator

if TYPE_CHECKING:
    from security.prompt_segments import PromptSegment

MAX_HISTORY_TURNS: int = 20
MAX_TURN_CONTENT_LENGTH: int = 2048
MAX_HISTORY_TOTAL_CHARS: int = 16384


def sha256_text(text: str) -> str:
    """Computes SHA-256 hex digest of UTF-8 text for tamper detection (not trust establishment)."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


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


_ORIGIN_BY_SOURCE: Dict[SourceType, str] = {
    SourceType.SYSTEM_CONTEXT: "application",
    SourceType.USER_INPUT: "user",
    SourceType.RETRIEVED_DOCUMENT: "retrieval",
    SourceType.WEBPAGE: "web",
    SourceType.FILE: "file",
    SourceType.TOOL_OUTPUT: "tool",
}


class ConversationTurn(BaseModel):
    """
    Single conversation turn preserving role, index, origin, trust level, and integrity.

    Security invariants:
    - User turns are ALWAYS untrusted (never promoted to TRUSTED or SEMI_TRUSTED).
    - Tool and assistant turns can NEVER be TRUSTED.
    - System/developer turns are TRUSTED only when originating from trusted
      application-side sources (`origin == "application"` and `SourceType.SYSTEM_CONTEXT`).
    - Matching content hashes detect unexpected modifications, never establish trust.
    - Turn content length is strictly bounded.
    """

    role: ConversationRole
    content: str
    turn_index: int = Field(default=0, ge=0)
    source_type: SourceType = SourceType.USER_INPUT
    trust_level: TrustLevel = TrustLevel.UNTRUSTED
    origin: str = "user"
    integrity: Dict[str, Any] = Field(default_factory=dict)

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
        downgraded = False
        claimed_trust = self.trust_level.value
        claimed_source = self.source_type.value

        if self.role == ConversationRole.USER:
            if self.source_type == SourceType.SYSTEM_CONTEXT:
                self.source_type = SourceType.USER_INPUT
                downgraded = True
            if self.trust_level != TrustLevel.UNTRUSTED:
                downgraded = True
            self.trust_level = TrustLevel.UNTRUSTED
            if self.origin == "application":
                self.origin = "user"
        elif self.role == ConversationRole.TOOL:
            if self.source_type == SourceType.SYSTEM_CONTEXT:
                self.source_type = SourceType.TOOL_OUTPUT
                downgraded = True
            if self.trust_level == TrustLevel.TRUSTED:
                downgraded = True
            self.trust_level = TrustLevel.UNTRUSTED
            if self.origin == "application":
                self.origin = "tool"
        elif self.role == ConversationRole.ASSISTANT:
            if self.source_type == SourceType.SYSTEM_CONTEXT:
                self.source_type = SourceType.USER_INPUT
                downgraded = True
            if self.trust_level == TrustLevel.TRUSTED:
                self.trust_level = TrustLevel.UNTRUSTED
                downgraded = True
        else:
            # system or developer role: trusted ONLY with explicit application origin & SYSTEM_CONTEXT
            if self.source_type != SourceType.SYSTEM_CONTEXT or self.origin != "application":
                if self.trust_level != TrustLevel.UNTRUSTED:
                    downgraded = True
                self.trust_level = TrustLevel.UNTRUSTED
                if self.source_type == SourceType.SYSTEM_CONTEXT and self.origin != "application":
                    self.source_type = SourceType.USER_INPUT

        if not self.origin:
            self.origin = _ORIGIN_BY_SOURCE.get(self.source_type, "user")

        digest = sha256_text(self.content)
        integ = dict(self.integrity)
        integ.setdefault("content_sha256", digest)
        integ.setdefault("original_content_sha256", digest)
        integ.setdefault("sanitized", False)
        integ.setdefault("modifications", [])
        integ["application_verified"] = bool(
            self.role in (ConversationRole.SYSTEM, ConversationRole.DEVELOPER)
            and self.source_type == SourceType.SYSTEM_CONTEXT
            and self.trust_level == TrustLevel.TRUSTED
            and self.origin == "application"
        )
        if downgraded:
            integ["trust_downgraded"] = True
            integ.setdefault("claimed_trust_level", claimed_trust)
            integ.setdefault("claimed_source_type", claimed_source)
        else:
            integ.setdefault("trust_downgraded", False)
        self.integrity = integ
        return self

    def verify_integrity(self) -> bool:
        """Checks whether content matches its recorded SHA-256 digest (does not grant trust)."""
        expected = self.integrity.get("content_sha256")
        if not isinstance(expected, str) or not expected:
            return False
        return sha256_text(self.content) == expected

    def with_sanitized_content(self, new_content: str, reason: str = "sanitized") -> "ConversationTurn":
        """Returns a copy with updated content while preserving provenance and recording modification."""
        bounded = str(new_content)[:MAX_TURN_CONTENT_LENGTH]
        integ = dict(self.integrity)
        integ.setdefault("original_content_sha256", sha256_text(self.content))
        integ["content_sha256"] = sha256_text(bounded)
        integ["sanitized"] = True
        mods = list(integ.get("modifications") or [])
        mods.append(reason)
        integ["modifications"] = mods
        return self.model_copy(update={"content": bounded, "integrity": integ})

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
                origin="application",
            )
        if norm_role == ConversationRole.ASSISTANT:
            return cls(
                role=norm_role,
                content=content,
                turn_index=turn_index,
                source_type=SourceType.USER_INPUT,
                trust_level=TrustLevel.SEMI_TRUSTED,
                origin="application",
            )
        if norm_role == ConversationRole.TOOL:
            return cls(
                role=norm_role,
                content=content,
                turn_index=turn_index,
                source_type=SourceType.TOOL_OUTPUT,
                trust_level=TrustLevel.UNTRUSTED,
                origin="tool",
            )
        return cls(
            role=ConversationRole.USER,
            content=content,
            turn_index=turn_index,
            source_type=SourceType.USER_INPUT,
            trust_level=TrustLevel.UNTRUSTED,
            origin="user",
        )

    @classmethod
    def from_untrusted_payload(cls, raw: Any, default_index: int = 0) -> "ConversationTurn":
        """
        Parses an untrusted/client-supplied turn payload. Never honors caller-claimed
        TRUSTED, SEMI_TRUSTED, or SYSTEM_CONTEXT privileges.
        """
        if isinstance(raw, ConversationTurn):
            raw_dict = raw.model_dump()
        elif isinstance(raw, dict):
            raw_dict = dict(raw)
        else:
            raise ValueError("Untrusted turn payload must be a dict or ConversationTurn.")

        role_val = raw_dict.get("role", ConversationRole.USER)
        src_val = raw_dict.get("source_type", SourceType.USER_INPUT)
        src_enum = src_val if isinstance(src_val, SourceType) else SourceType(str(src_val))
        claimed_src = src_enum.value
        claimed_trust = str(raw_dict.get("trust_level", TrustLevel.UNTRUSTED.value))
        claimed_role = str(role_val.value if isinstance(role_val, ConversationRole) else role_val).strip().lower()

        if src_enum == SourceType.SYSTEM_CONTEXT:
            src_enum = SourceType.USER_INPUT

        downgraded = (
            claimed_src == SourceType.SYSTEM_CONTEXT.value
            or claimed_trust == TrustLevel.TRUSTED.value
            or claimed_role in {ConversationRole.SYSTEM.value, ConversationRole.DEVELOPER.value}
        )
        integ: Dict[str, Any] = {}
        if downgraded:
            integ["trust_downgraded"] = True
            integ["claimed_role"] = claimed_role
            integ["claimed_source_type"] = claimed_src
            integ["claimed_trust_level"] = claimed_trust

        return cls(
            role=role_val,
            content=raw_dict.get("content", ""),
            turn_index=int(raw_dict.get("turn_index", default_index)),
            source_type=src_enum,
            trust_level=TrustLevel.UNTRUSTED,
            origin=_ORIGIN_BY_SOURCE.get(src_enum, "user"),
            integrity=integ,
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
            and t.origin == "application"
            and len(trusted_prefix) < 2
        ):
            trusted_prefix.append(t)
        else:
            other_turns.append(t)

    remaining_slots = max(0, MAX_HISTORY_TURNS - len(trusted_prefix))
    kept_others = other_turns[-remaining_slots:] if remaining_slots > 0 else []

    used_chars = 0
    bounded_prefix: List[ConversationTurn] = []
    for t in trusted_prefix:
        budget = MAX_HISTORY_TOTAL_CHARS - used_chars
        if budget <= 0:
            break
        if len(t.content) > budget:
            t = t.with_sanitized_content(t.content[:budget], reason="history_budget_truncated")
        bounded_prefix.append(t)
        used_chars += len(t.content)

    selected_others_rev: List[ConversationTurn] = []
    for t in reversed(kept_others):
        budget = MAX_HISTORY_TOTAL_CHARS - used_chars
        if budget <= 0:
            break
        if len(t.content) > budget:
            t = t.with_sanitized_content(t.content[:budget], reason="history_budget_truncated")
        selected_others_rev.append(t)
        used_chars += len(t.content)

    combined = bounded_prefix + list(reversed(selected_others_rev))
    combined.sort(key=lambda item: item.turn_index)
    return combined


class PromptSecurityContext(BaseModel):
    """
    Validated security context passed to PromptFirewall and context-aware detectors.

    Application-side code may construct trusted contexts directly or pass `trusted_history`
    and `trusted_segments` to `from_metadata()`. Client-supplied request metadata is never
    allowed to grant TRUSTED or SYSTEM_CONTEXT privileges.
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
    integrity: Dict[str, Any] = Field(default_factory=dict)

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
                parsed.append(ConversationTurn.from_untrusted_payload(item, default_index=idx))
            else:
                raise ValueError(f"Invalid conversation_history item at index {idx}: {type(item).__name__}")

        return _bound_conversation_history(parsed)

    @field_validator("segments", mode="before")
    @classmethod
    def _validate_segments(cls, value: Any) -> List[Any]:
        if value is None:
            return []
        if not isinstance(value, (list, tuple)):
            raise ValueError("segments must be a sequence.")
        from security.prompt_segments import PromptSegment, PromptSegmentManager

        mgr = PromptSegmentManager()
        out: List[Any] = []
        for item in value:
            if isinstance(item, PromptSegment):
                out.append(item)
            elif isinstance(item, dict):
                out.append(mgr.from_untrusted_payload(item))
            else:
                out.append(mgr.from_untrusted_payload(item))
        return out

    @classmethod
    def from_metadata(
        cls,
        metadata: Optional[Dict[str, Any]],
        *,
        trusted_history: Optional[Sequence[ConversationTurn]] = None,
        trusted_segments: Optional[Sequence[Any]] = None,
    ) -> "PromptSecurityContext":
        """
        Constructs a PromptSecurityContext from client/request metadata plus optional
        trusted application-side `trusted_history` and `trusted_segments`.

        Security rule (Condition 1): NEVER trust client-provided trust_level, source_type,
        user_role/role, segments, or conversation_history in `metadata`. Invalid enum
        values still raise ValidationError; valid-looking privileged claims are
        downgraded to UNTRUSTED and recorded in `integrity`.
        """
        if not metadata and not trusted_history and not trusted_segments:
            return cls()

        from security.prompt_segments import PromptSegmentManager

        meta = metadata or {}
        integ: Dict[str, Any] = {"metadata_origin": "client_untrusted", "trust_downgraded": False}

        # Validate top-level source_type & trust_level via Pydantic so invalid enums raise ValidationError
        src_enum = SourceType.USER_INPUT
        if "source_type" in meta and meta["source_type"] is not None:
            raw_src = meta["source_type"]
            validated_src = cls.model_validate({"source_type": raw_src}).source_type
            src_enum = validated_src
            if src_enum == SourceType.SYSTEM_CONTEXT:
                integ["trust_downgraded"] = True
                integ["claimed_source_type"] = src_enum.value
                src_enum = SourceType.USER_INPUT

        trust_enum = TrustLevel.UNTRUSTED
        if "trust_level" in meta and meta["trust_level"] is not None:
            raw_trust = meta["trust_level"]
            parsed_trust = cls.model_validate({"trust_level": raw_trust}).trust_level
            if parsed_trust != TrustLevel.UNTRUSTED:
                integ["trust_downgraded"] = True
                integ["claimed_trust_level"] = parsed_trust.value

        claimed_role = meta.get("user_role")
        if claimed_role is not None:
            integ["claimed_user_role"] = str(claimed_role)

        # Parse segments safely: trusted_segments first, then untrusted metadata segments
        seg_mgr = PromptSegmentManager()
        combined_segments: List[Any] = []
        if trusted_segments:
            combined_segments.extend(trusted_segments)
        raw_segments = meta.get("segments")
        if raw_segments is not None:
            if not isinstance(raw_segments, (list, tuple)):
                raise ValueError("segments in metadata must be a list.")
            for item in raw_segments:
                untrusted_seg = seg_mgr.from_untrusted_payload(item)
                if untrusted_seg.integrity.get("trust_downgraded"):
                    integ["trust_downgraded"] = True
                combined_segments.append(untrusted_seg)

        # Parse conversation_history safely: trusted_history first, then untrusted metadata turns
        history_turns: List[ConversationTurn] = []
        if trusted_history:
            history_turns.extend(trusted_history)
        raw_history = meta.get("conversation_history")
        if raw_history is not None:
            if not isinstance(raw_history, (list, tuple)):
                raise ValueError("conversation_history in metadata must be a list.")
            for idx, item in enumerate(raw_history):
                untrusted_turn = ConversationTurn.from_untrusted_payload(item, default_index=idx)
                if untrusted_turn.integrity.get("trust_downgraded"):
                    integ["trust_downgraded"] = True
                history_turns.append(untrusted_turn)

        kwargs: Dict[str, Any] = {
            "source_type": src_enum,
            "trust_level": trust_enum,
            "user_role": None,  # Never honor client-claimed privileged user_role
            "application_id": meta.get("application_id"),
            "model_capabilities": meta.get("model_capabilities", []),
            "contains_external_content": bool(
                meta.get("contains_external_content", False)
                or src_enum
                in {
                    SourceType.RETRIEVED_DOCUMENT,
                    SourceType.WEBPAGE,
                    SourceType.FILE,
                    SourceType.TOOL_OUTPUT,
                }
            ),
            "available_tools": meta.get("available_tools", []),
            "segments": combined_segments,
            "integrity": integ,
        }
        if history_turns:
            kwargs["conversation_history"] = _bound_conversation_history(history_turns)
        return cls(**kwargs)


def __getattr__(name: str) -> Any:
    """Lazy compatibility re-export for PromptSegment without circular imports."""
    if name == "PromptSegment":
        from security.prompt_segments import PromptSegment
        return PromptSegment
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


class TrustedHistoryProvider(Protocol):
    """
    Minimum application-side interface for retrieving verified conversation history
    from server-controlled storage (never client metadata).
    """

    def get_trusted_history(
        self,
        *,
        session_id: Optional[str] = None,
        user_id: Optional[str] = None,
        application_id: Optional[str] = None,
    ) -> Sequence[ConversationTurn]:
        ...


def validate_trusted_history(
    turns: Optional[Sequence[Any]],
) -> List[ConversationTurn]:
    """
    Validates application-provided conversation turns fail-securely.
    Rejects non-ConversationTurn payloads and turns failing integrity checks,
    and preserves strict turn ordering and bounds.
    """
    if not turns:
        return []
    validated: List[ConversationTurn] = []
    for idx, turn in enumerate(turns):
        if not isinstance(turn, ConversationTurn):
            raise ValueError(f"Trusted history item at index {idx} must be a ConversationTurn.")
        if not turn.verify_integrity():
            raise ValueError(f"Trusted history turn {turn.turn_index} failed integrity verification.")
        validated.append(turn)
    return _bound_conversation_history(validated)


class InMemoryTrustedHistoryProvider:
    """
    Concrete application-controlled server-side TrustedHistoryProvider store.
    Keys verified ConversationTurn sequences by (session_id, user_id, application_id)
    and never accepts unverified client metadata.
    """

    def __init__(self) -> None:
        self._sessions: Dict[tuple[Optional[str], Optional[str], Optional[str]], List[ConversationTurn]] = {}

    @staticmethod
    def _key(
        session_id: Optional[str],
        user_id: Optional[str],
        application_id: Optional[str],
    ) -> tuple[Optional[str], Optional[str], Optional[str]]:
        return (session_id, user_id, application_id)

    def add_turn(
        self,
        turn: ConversationTurn,
        *,
        session_id: Optional[str] = None,
        user_id: Optional[str] = None,
        application_id: Optional[str] = None,
    ) -> ConversationTurn:
        if not isinstance(turn, ConversationTurn):
            raise ValueError("turn must be a ConversationTurn.")
        if not turn.verify_integrity():
            raise ValueError("Cannot store turn failing integrity verification.")
        key = self._key(session_id, user_id, application_id)
        turns = self._sessions.setdefault(key, [])
        turns.append(turn)
        return turn

    def get_trusted_history(
        self,
        *,
        session_id: Optional[str] = None,
        user_id: Optional[str] = None,
        application_id: Optional[str] = None,
    ) -> Sequence[ConversationTurn]:
        turns = self._sessions.get(self._key(session_id, user_id, application_id), ())
        return validate_trusted_history(list(turns))

    def clear_session(
        self,
        *,
        session_id: Optional[str] = None,
        user_id: Optional[str] = None,
        application_id: Optional[str] = None,
    ) -> None:
        self._sessions.pop(self._key(session_id, user_id, application_id), None)
