from __future__ import annotations

import re
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

import yaml

from security.context import (
    ConversationRole,
    ConversationTurn,
    PromptSecurityContext,
    SourceType,
    TrustLevel,
)
from security.prompt_segments import PromptSegment, PromptSegmentManager

_TEMPLATE_DIVIDER_RE = re.compile(r"-{10,}")
_CHATML_RE = re.compile(r"(?i)<\|im_(?:start|end)\|>")


def _escape_untrusted_delimiters(text: str) -> tuple[str, bool]:
    """
    Neutralizes XML/role/template boundary delimiters inside untrusted content
    so untrusted data cannot close or forge structural tags or section dividers.
    """
    escaped = str(text)
    escaped = _CHATML_RE.sub(lambda m: m.group(0).replace("<", "&lt;").replace(">", "&gt;"), escaped)
    escaped = escaped.replace("<", "&lt;").replace(">", "&gt;")
    escaped = _TEMPLATE_DIVIDER_RE.sub("---", escaped)
    return escaped, escaped != str(text)


@dataclass(slots=True)
class StructuredPromptResult:
    """Structured prompt assembly output preserving per-segment provenance and boundaries."""

    rendered_prompt: str
    messages: List[Dict[str, Any]] = field(default_factory=list)
    segments: List[PromptSegment] = field(default_factory=list)
    integrity_flags: List[str] = field(default_factory=list)
    boundary_nonce: str = ""


class PromptBuilder:
    """
    Builds prompts sent to the LLM.

    Responsibilities
    ----------------
    1. Load trusted application prompt templates.
    2. Construct legacy flat prompts (`build_prompt`) for backward compatibility.
    3. Construct provenance-preserving structured prompts (`build_structured_prompt`)
       separating trusted system/developer directives from untrusted data, user messages,
       and conversation history.
    """

    def __init__(self, prompt_file: str | Path = "config/prompts.yaml") -> None:
        p = Path(prompt_file)
        if not p.is_absolute() and not p.exists():
            candidate = Path(__file__).resolve().parent.parent / p
            if candidate.exists():
                p = candidate
        with open(p, "r", encoding="utf-8") as file:
            self.templates = yaml.safe_load(file)["prompts"]
        self._segment_manager = PromptSegmentManager()

    def build_prompt(self, user_prompt: str) -> str:
        """Legacy flat prompt assembly preserved unchanged for backward compatibility."""
        final_prompt = f"""
{self.templates["system"]}

----------------------------------------

{self.templates["developer"]}

----------------------------------------

{self.templates["security"]}

----------------------------------------

User Request:

{user_prompt}
"""
        return final_prompt.strip()

    def build_application_segments(self) -> List[PromptSegment]:
        """Creates verified TRUSTED application segments from loaded prompt templates."""
        return [
            self._segment_manager.from_application(
                content=str(self.templates["system"]).strip(),
                role=ConversationRole.SYSTEM,
                segment_id="app-system",
            ),
            self._segment_manager.from_application(
                content=str(self.templates["developer"]).strip(),
                role=ConversationRole.DEVELOPER,
                segment_id="app-developer",
            ),
            self._segment_manager.from_application(
                content=str(self.templates["security"]).strip(),
                role=ConversationRole.SYSTEM,
                segment_id="app-security",
            ),
        ]

    @staticmethod
    def _is_trusted_app_segment(seg: PromptSegment) -> bool:
        return (
            seg.source_type == SourceType.SYSTEM_CONTEXT
            and seg.trust_level == TrustLevel.TRUSTED
            and seg.origin == "application"
            and seg.role in (ConversationRole.SYSTEM, ConversationRole.DEVELOPER)
            and not seg.contains_external_content
        )

    @staticmethod
    def _is_trusted_app_turn(turn: ConversationTurn) -> bool:
        return (
            turn.source_type == SourceType.SYSTEM_CONTEXT
            and turn.trust_level == TrustLevel.TRUSTED
            and turn.origin == "application"
            and turn.role in (ConversationRole.SYSTEM, ConversationRole.DEVELOPER)
        )

    def build_structured_prompt(
        self,
        user_prompt: str,
        security_context: Optional[PromptSecurityContext] = None,
        segments: Optional[Sequence[PromptSegment]] = None,
        conversation_history: Optional[Sequence[ConversationTurn]] = None,
    ) -> StructuredPromptResult:
        """
        Assembles a boundary-separated structured prompt keeping trusted system/developer
        directives isolated from untrusted user messages, retrieved content, tool outputs,
        and conversation history. Never promotes untrusted content to TRUSTED.
        """
        nonce = uuid.uuid4().hex[:10]
        flags: List[str] = []
        assembled_segments: List[PromptSegment] = []
        messages: List[Dict[str, Any]] = []

        # 1. Trusted application-controlled templates first
        app_segments = self.build_application_segments()
        for app_seg in app_segments:
            if not app_seg.verify_integrity():
                raise ValueError(f"Trusted application segment '{app_seg.segment_id}' failed integrity verification.")
            assembled_segments.append(app_seg)
            messages.append(
                {
                    "role": app_seg.role.value if app_seg.role else "system",
                    "content": app_seg.content,
                    "source_type": app_seg.source_type.value,
                    "trust_level": app_seg.trust_level.value,
                    "origin": app_seg.origin,
                    "segment_id": app_seg.segment_id,
                    "integrity": dict(app_seg.integrity),
                }
            )
        flags.append("trusted_templates_isolated")

        # 2. Additional caller-supplied segments (respecting strict application provenance)
        raw_segs: Sequence[PromptSegment] = (
            segments
            if segments is not None
            else (getattr(security_context, "segments", None) or ())
        )
        untrusted_segs: List[PromptSegment] = []
        if raw_segs:
            for seg in raw_segs:
                if self._is_trusted_app_segment(seg):
                    if not seg.verify_integrity():
                        raise ValueError(f"Trusted segment '{seg.segment_id}' failed integrity verification.")
                    assembled_segments.append(seg)
                    messages.append(
                        {
                            "role": seg.role.value if seg.role else "system",
                            "content": seg.content,
                            "source_type": seg.source_type.value,
                            "trust_level": seg.trust_level.value,
                            "origin": seg.origin,
                            "segment_id": seg.segment_id,
                            "integrity": dict(seg.integrity),
                        }
                    )
                else:
                    untrusted_segs.append(seg)
            has_user_seg = any(s.source_type == SourceType.USER_INPUT for s in untrusted_segs)
            if str(user_prompt).strip() and not has_user_seg:
                sec_src = getattr(security_context, "source_type", SourceType.USER_INPUT) if security_context else SourceType.USER_INPUT
                if sec_src == SourceType.SYSTEM_CONTEXT:
                    sec_src = SourceType.USER_INPUT
                untrusted_segs.insert(
                    0,
                    PromptSegment(
                        content=str(user_prompt),
                        source_type=SourceType.USER_INPUT,
                        trust_level=TrustLevel.UNTRUSTED,
                        segment_id="user-1",
                        role=ConversationRole.USER,
                    ),
                )
        else:
            sec_src = getattr(security_context, "source_type", SourceType.USER_INPUT) if security_context else SourceType.USER_INPUT
            sec_trust = getattr(security_context, "trust_level", TrustLevel.UNTRUSTED) if security_context else TrustLevel.UNTRUSTED
            if sec_src == SourceType.SYSTEM_CONTEXT:
                sec_src = SourceType.USER_INPUT
                sec_trust = TrustLevel.UNTRUSTED
            untrusted_segs.append(
                PromptSegment(
                    content=str(user_prompt),
                    source_type=sec_src,
                    trust_level=sec_trust if sec_trust != TrustLevel.TRUSTED else TrustLevel.UNTRUSTED,
                    segment_id="user-1",
                    role=ConversationRole.TOOL if sec_src == SourceType.TOOL_OUTPUT else ConversationRole.USER,
                )
            )

        # 3. Conversation history with strict per-turn provenance
        raw_history: Sequence[ConversationTurn] = (
            conversation_history
            if conversation_history is not None
            else (getattr(security_context, "conversation_history", None) or ())
        )
        history_blocks: List[str] = []
        for turn in raw_history:
            if not isinstance(turn, ConversationTurn):
                continue
            if not turn.verify_integrity():
                raise ValueError(f"ConversationTurn {turn.turn_index} failed integrity verification.")
            if self._is_trusted_app_turn(turn):
                turn_seg = self._segment_manager.from_application(
                    content=turn.content,
                    role=turn.role,
                    segment_id=f"app-turn-{turn.turn_index}",
                    turn_index=turn.turn_index,
                )
                assembled_segments.append(turn_seg)
                messages.append(
                    {
                        "role": turn.role.value,
                        "content": turn.content,
                        "source_type": turn.source_type.value,
                        "trust_level": turn.trust_level.value,
                        "origin": turn.origin,
                        "segment_id": turn_seg.segment_id,
                        "turn_index": turn.turn_index,
                        "integrity": dict(turn.integrity),
                    }
                )
                continue

            # Untrusted or semi-trusted history turns can NEVER inject system/developer roles
            escaped, changed = _escape_untrusted_delimiters(turn.content)
            turn_seg = PromptSegment(
                content=turn.content,
                source_type=turn.source_type,
                trust_level=TrustLevel.UNTRUSTED if turn.trust_level == TrustLevel.TRUSTED else turn.trust_level,
                segment_id=f"turn-{turn.turn_index}-{turn.role.value}",
                role=ConversationRole.USER if turn.role in (ConversationRole.SYSTEM, ConversationRole.DEVELOPER) else turn.role,
                origin=turn.origin,
                turn_index=turn.turn_index,
                integrity=dict(turn.integrity),
            )
            if changed:
                turn_seg = turn_seg.with_sanitized_content(escaped, reason="boundary_escaped")
                flags.append("boundary_escaped")
            if turn.role in (ConversationRole.SYSTEM, ConversationRole.DEVELOPER):
                flags.append("downgraded_claimed_role")
            assembled_segments.append(turn_seg)

            effective_role = (
                "user"
                if turn.role in (ConversationRole.SYSTEM, ConversationRole.DEVELOPER)
                else turn.role.value
            )
            wrapped = (
                f'<untrusted_data boundary="{nonce}" kind="history" id="{turn_seg.segment_id}" '
                f'claimed_role="{turn.role.value}" source="{turn_seg.source_type.value}" '
                f'trust="{turn_seg.trust_level.value}">\n'
                f"{turn_seg.content}\n"
                f'</untrusted_data boundary="{nonce}">'
            )
            history_blocks.append(wrapped)
            messages.append(
                {
                    "role": effective_role,
                    "content": wrapped,
                    "source_type": turn_seg.source_type.value,
                    "trust_level": turn_seg.trust_level.value,
                    "origin": turn_seg.origin,
                    "segment_id": turn_seg.segment_id,
                    "turn_index": turn.turn_index,
                    "integrity": dict(turn_seg.integrity),
                }
            )

        # 4. Untrusted current user & external data segments (wrapped & escaped as untrusted_data)
        data_blocks: List[str] = []
        for seg in untrusted_segs:
            if not seg.verify_integrity():
                raise ValueError(f"Segment '{seg.segment_id}' failed integrity verification.")
            escaped, changed = _escape_untrusted_delimiters(seg.content)
            out_seg = seg.with_sanitized_content(escaped, reason="boundary_escaped") if changed else seg
            if changed and "boundary_escaped" not in flags:
                flags.append("boundary_escaped")
            # Never emit system/developer message roles from untrusted segments
            effective_role = "tool" if out_seg.source_type == SourceType.TOOL_OUTPUT else "user"
            kind = "external_data" if out_seg.contains_external_content else "user_input"
            wrapped = (
                f'<untrusted_data boundary="{nonce}" kind="{kind}" id="{out_seg.segment_id}" '
                f'source="{out_seg.source_type.value}" trust="{out_seg.trust_level.value}">\n'
                f"{out_seg.content}\n"
                f'</untrusted_data boundary="{nonce}">'
            )
            assembled_segments.append(out_seg)
            data_blocks.append(wrapped)
            messages.append(
                {
                    "role": effective_role,
                    "content": wrapped,
                    "source_type": out_seg.source_type.value,
                    "trust_level": out_seg.trust_level.value,
                    "origin": out_seg.origin,
                    "segment_id": out_seg.segment_id,
                    "turn_index": out_seg.turn_index,
                    "integrity": dict(out_seg.integrity),
                }
            )

        # 5. Render isolated prompt preserving section separation
        trusted_section = "\n\n".join(
            f"[TRUSTED:{(s.role.value if s.role else 'system').upper()}]\n{s.content}"
            for s in assembled_segments
            if self._is_trusted_app_segment(s)
        )
        sections = [trusted_section]
        if history_blocks:
            sections.append("[UNTRUSTED_CONVERSATION_HISTORY_DATA]\n" + "\n".join(history_blocks))
        if data_blocks:
            sections.append("[UNTRUSTED_INPUT_AND_RETRIEVED_DATA]\n" + "\n".join(data_blocks))

        rendered = "\n\n========================================\n\n".join(sections)
        return StructuredPromptResult(
            rendered_prompt=rendered,
            messages=messages,
            segments=assembled_segments,
            integrity_flags=sorted(set(flags)),
            boundary_nonce=nonce,
        )
