"""
Prompt Segment Provenance & Manager.

Preserves individual provenance, role, origin, turn_index, trust_level, and
integrity metadata across prompt segments (application system/developer context,
user input, retrieved documents, webpages, files, tool outputs) so detectors
and prompt builders never lose instruction boundaries.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field, replace
from typing import Any, Dict, List, Optional, Sequence

from security.context import ConversationRole, SourceType, TrustLevel, sha256_text

_ORIGIN_BY_SOURCE: Dict[SourceType, str] = {
    SourceType.SYSTEM_CONTEXT: "application",
    SourceType.USER_INPUT: "user",
    SourceType.RETRIEVED_DOCUMENT: "retrieval",
    SourceType.WEBPAGE: "web",
    SourceType.FILE: "file",
    SourceType.TOOL_OUTPUT: "tool",
}


@dataclass(slots=True)
class PromptSegment:
    """
    Individual prompt segment carrying provenance and tamper-detection metadata.

    Security invariants:
    - Matching content_sha256 detects unexpected modification; it NEVER grants trust.
    - Non-application external/user sources cannot be promoted to TRUSTED.
    - Sanitization preserves original provenance (`segment_id`, `role`, `source_type`,
      `trust_level`, `origin`, `turn_index`) and records modifications in `integrity`.
    """

    content: str
    source_type: SourceType = SourceType.USER_INPUT
    trust_level: TrustLevel = TrustLevel.UNTRUSTED
    segment_id: str = field(default_factory=lambda: f"seg_{uuid.uuid4().hex[:8]}")
    metadata: Dict[str, Any] = field(default_factory=dict)
    role: Optional[ConversationRole] = None
    origin: str = ""
    turn_index: Optional[int] = None
    integrity: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if isinstance(self.role, str):
            self.role = ConversationRole(self.role.strip().lower())

        if not self.origin:
            self.origin = _ORIGIN_BY_SOURCE.get(self.source_type, "user")

        downgraded = False
        claimed_trust = self.trust_level.value
        claimed_src = self.source_type.value

        # Enforce strict trust classification rules:
        # Only application-originated SYSTEM_CONTEXT (and non-user/non-tool role) can be TRUSTED.
        if self.source_type != SourceType.SYSTEM_CONTEXT or self.origin != "application":
            if self.trust_level == TrustLevel.TRUSTED:
                self.trust_level = TrustLevel.UNTRUSTED
                downgraded = True
        if self.source_type == SourceType.USER_INPUT:
            if self.trust_level != TrustLevel.UNTRUSTED:
                downgraded = True
            self.trust_level = TrustLevel.UNTRUSTED
        elif self.source_type in {SourceType.WEBPAGE, SourceType.FILE}:
            if self.trust_level != TrustLevel.UNTRUSTED:
                downgraded = True
            self.trust_level = TrustLevel.UNTRUSTED
        if self.role == ConversationRole.USER:
            if self.source_type == SourceType.SYSTEM_CONTEXT:
                self.source_type = SourceType.USER_INPUT
                downgraded = True
            if self.trust_level != TrustLevel.UNTRUSTED:
                downgraded = True
            self.trust_level = TrustLevel.UNTRUSTED
        elif self.role == ConversationRole.TOOL:
            if self.source_type == SourceType.SYSTEM_CONTEXT:
                self.source_type = SourceType.TOOL_OUTPUT
                downgraded = True
            if self.trust_level == TrustLevel.TRUSTED:
                downgraded = True
            self.trust_level = TrustLevel.UNTRUSTED

        if self.role is None:
            if self.source_type == SourceType.SYSTEM_CONTEXT and self.trust_level == TrustLevel.TRUSTED:
                self.role = ConversationRole.SYSTEM
            elif self.source_type == SourceType.TOOL_OUTPUT:
                self.role = ConversationRole.TOOL
            else:
                self.role = ConversationRole.USER

        digest = sha256_text(str(self.content))
        integ = dict(self.integrity)
        integ.setdefault("content_sha256", digest)
        integ.setdefault("original_content_sha256", digest)
        integ.setdefault("sanitized", False)
        integ.setdefault("modifications", [])
        integ["application_verified"] = bool(
            self.source_type == SourceType.SYSTEM_CONTEXT
            and self.trust_level == TrustLevel.TRUSTED
            and self.origin == "application"
            and self.role in (ConversationRole.SYSTEM, ConversationRole.DEVELOPER)
        )
        if downgraded:
            integ["trust_downgraded"] = True
            integ.setdefault("claimed_trust_level", claimed_trust)
            integ.setdefault("claimed_source_type", claimed_src)
        else:
            integ.setdefault("trust_downgraded", False)
        self.integrity = integ

    @property
    def contains_external_content(self) -> bool:
        return self.source_type in {
            SourceType.RETRIEVED_DOCUMENT,
            SourceType.WEBPAGE,
            SourceType.FILE,
            SourceType.TOOL_OUTPUT,
        } or bool(self.metadata.get("contains_external_content", False))

    def verify_integrity(self) -> bool:
        """Checks whether content matches recorded SHA-256 digest (never grants trust)."""
        expected = self.integrity.get("content_sha256")
        if not isinstance(expected, str) or not expected:
            return False
        return sha256_text(str(self.content)) == expected

    def with_sanitized_content(self, new_content: str, reason: str = "sanitized") -> "PromptSegment":
        """
        Returns a copy with sanitized/normalized content while strictly preserving original
        provenance (`segment_id`, `role`, `source_type`, `trust_level`, `origin`, `turn_index`)
        and never promoting trust level.
        """
        new_text = str(new_content)
        integ = dict(self.integrity)
        integ.setdefault("original_content_sha256", sha256_text(str(self.content)))
        integ["content_sha256"] = sha256_text(new_text)
        integ["sanitized"] = True
        mods = list(integ.get("modifications") or [])
        mods.append(reason)
        integ["modifications"] = mods
        return replace(self, content=new_text, integrity=integ)


class PromptSegmentManager:
    """Creates, validates, and combines PromptSegment instances with explicit boundaries."""

    _DEFAULT_TRUST_BY_SOURCE: Dict[SourceType, TrustLevel] = {
        SourceType.SYSTEM_CONTEXT: TrustLevel.TRUSTED,
        SourceType.USER_INPUT: TrustLevel.UNTRUSTED,
        SourceType.RETRIEVED_DOCUMENT: TrustLevel.UNTRUSTED,
        SourceType.WEBPAGE: TrustLevel.UNTRUSTED,
        SourceType.FILE: TrustLevel.UNTRUSTED,
        SourceType.TOOL_OUTPUT: TrustLevel.UNTRUSTED,
    }

    def create_segment(
        self,
        content: str,
        source_type: SourceType | str = SourceType.USER_INPUT,
        trust_level: Optional[TrustLevel | str] = None,
        segment_id: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
        *,
        role: Optional[ConversationRole | str] = None,
        origin: Optional[str] = None,
        turn_index: Optional[int] = None,
        integrity: Optional[Dict[str, Any]] = None,
    ) -> PromptSegment:
        src = source_type if isinstance(source_type, SourceType) else SourceType(str(source_type))
        if trust_level is None:
            trust = self._DEFAULT_TRUST_BY_SOURCE.get(src, TrustLevel.UNTRUSTED)
        elif isinstance(trust_level, TrustLevel):
            trust = trust_level
        else:
            trust = TrustLevel(str(trust_level))

        resolved_origin = origin or _ORIGIN_BY_SOURCE.get(src, "user")
        if src != SourceType.SYSTEM_CONTEXT or resolved_origin != "application":
            if trust == TrustLevel.TRUSTED:
                trust = TrustLevel.UNTRUSTED

        parsed_role: Optional[ConversationRole] = None
        if role is not None:
            parsed_role = role if isinstance(role, ConversationRole) else ConversationRole(str(role).strip().lower())

        return PromptSegment(
            content=str(content),
            source_type=src,
            trust_level=trust,
            segment_id=segment_id or f"seg_{uuid.uuid4().hex[:8]}",
            metadata=dict(metadata or {}),
            role=parsed_role,
            origin=resolved_origin,
            turn_index=turn_index,
            integrity=dict(integrity or {}),
        )

    def from_application(
        self,
        content: str,
        role: ConversationRole | str = ConversationRole.SYSTEM,
        segment_id: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
        turn_index: Optional[int] = None,
    ) -> PromptSegment:
        """Creates a trusted application-controlled instruction segment (system/developer only)."""
        norm_role = role if isinstance(role, ConversationRole) else ConversationRole(str(role).strip().lower())
        if norm_role not in (ConversationRole.SYSTEM, ConversationRole.DEVELOPER):
            raise ValueError(f"Application trusted instruction role must be system or developer, got {norm_role.value}.")
        return PromptSegment(
            content=str(content),
            source_type=SourceType.SYSTEM_CONTEXT,
            trust_level=TrustLevel.TRUSTED,
            segment_id=segment_id or f"app_{norm_role.value}_{uuid.uuid4().hex[:6]}",
            metadata=dict(metadata or {}),
            role=norm_role,
            origin="application",
            turn_index=turn_index,
        )

    def from_untrusted_payload(self, item: Any) -> PromptSegment:
        """
        Parses a segment from untrusted/client-supplied metadata. Never honors client-claimed
        TRUSTED, SEMI_TRUSTED, or SYSTEM_CONTEXT privileges.
        """
        if isinstance(item, PromptSegment):
            content = item.content
            raw_src = item.source_type
            raw_trust = item.trust_level
            raw_role = item.role
            seg_id = item.segment_id
            meta = dict(item.metadata)
            turn_index = item.turn_index
        elif isinstance(item, dict):
            content = item.get("content", "")
            raw_src = item.get("source_type", SourceType.USER_INPUT)
            raw_trust = item.get("trust_level", TrustLevel.UNTRUSTED)
            raw_role = item.get("role", ConversationRole.USER)
            seg_id = item.get("segment_id")
            meta = dict(item.get("metadata") or {})
            turn_index = item.get("turn_index")
        elif hasattr(item, "content"):
            content = getattr(item, "content")
            raw_src = getattr(item, "source_type", SourceType.USER_INPUT)
            raw_trust = getattr(item, "trust_level", TrustLevel.UNTRUSTED)
            raw_role = getattr(item, "role", ConversationRole.USER)
            seg_id = getattr(item, "segment_id", None)
            meta = dict(getattr(item, "metadata", None) or {})
            turn_index = getattr(item, "turn_index", None)
        else:
            raise ValueError(f"Invalid untrusted segment payload: {type(item).__name__}")

        src_enum = raw_src if isinstance(raw_src, SourceType) else SourceType(str(raw_src))
        trust_enum = raw_trust if isinstance(raw_trust, TrustLevel) else TrustLevel(str(raw_trust))
        role_enum = (
            raw_role
            if isinstance(raw_role, ConversationRole)
            else ConversationRole(str(raw_role or "user").strip().lower())
        )

        claimed_src = src_enum.value
        claimed_trust = trust_enum.value
        claimed_role = role_enum.value
        if src_enum == SourceType.SYSTEM_CONTEXT:
            src_enum = SourceType.USER_INPUT

        downgraded = (
            claimed_src == SourceType.SYSTEM_CONTEXT.value
            or claimed_trust != TrustLevel.UNTRUSTED.value
            or claimed_role in {ConversationRole.SYSTEM.value, ConversationRole.DEVELOPER.value}
        )
        integ: Dict[str, Any] = {}
        if downgraded:
            integ["trust_downgraded"] = True
            integ["claimed_source_type"] = claimed_src
            integ["claimed_trust_level"] = claimed_trust
            integ["claimed_role"] = claimed_role

        resolved_origin = _ORIGIN_BY_SOURCE.get(src_enum, "user")
        return PromptSegment(
            content=str(content),
            source_type=src_enum,
            trust_level=TrustLevel.UNTRUSTED,
            segment_id=seg_id or f"seg_{uuid.uuid4().hex[:8]}",
            metadata=meta,
            role=role_enum,
            origin=resolved_origin,
            turn_index=turn_index,
            integrity=integ,
        )

    def from_raw_prompt(
        self,
        prompt: str,
        raw_segments: Optional[Sequence[Any]] = None,
    ) -> List[PromptSegment]:
        if raw_segments:
            out: List[PromptSegment] = []
            for item in raw_segments:
                if isinstance(item, PromptSegment):
                    out.append(item)
                else:
                    out.append(self.from_untrusted_payload(item))
            if out:
                return out
        return [
            PromptSegment(
                content=str(prompt),
                source_type=SourceType.USER_INPUT,
                trust_level=TrustLevel.UNTRUSTED,
                segment_id="user-1",
                role=ConversationRole.USER,
                origin="user",
            )
        ]

    def combine_segments(self, segments: Sequence[PromptSegment]) -> str:
        """Combines segments with explicit boundary markers preserving provenance."""
        parts: List[str] = []
        for seg in segments:
            role_val = seg.role.value if seg.role else "user"
            parts.append(
                f"<<<SEGMENT id={seg.segment_id} role={role_val} source={seg.source_type.value} "
                f"trust={seg.trust_level.value} origin={seg.origin}>>>\n"
                f"{seg.content}\n"
                f"<<<END_SEGMENT id={seg.segment_id}>>>"
            )
        return "\n".join(parts)
