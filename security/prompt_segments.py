"""
Prompt Segment Provenance & Manager (Phase 4).

Preserves individual provenance and trust levels across prompt segments
(user input, retrieved documents, webpages, files, tool outputs, system context)
so detectors never lose boundary information.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence

from security.context import SourceType, TrustLevel


@dataclass(slots=True)
class PromptSegment:
    """Individual prompt segment carrying application-assigned provenance."""

    content: str
    source_type: SourceType = SourceType.USER_INPUT
    trust_level: TrustLevel = TrustLevel.UNTRUSTED
    segment_id: str = field(default_factory=lambda: f"seg_{uuid.uuid4().hex[:8]}")
    metadata: Dict[str, Any] = field(default_factory=dict)

    @property
    def contains_external_content(self) -> bool:
        return self.source_type in {
            SourceType.RETRIEVED_DOCUMENT,
            SourceType.WEBPAGE,
            SourceType.FILE,
            SourceType.TOOL_OUTPUT,
        } or bool(self.metadata.get("contains_external_content", False))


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
    ) -> PromptSegment:
        src = source_type if isinstance(source_type, SourceType) else SourceType(str(source_type))
        if trust_level is None:
            trust = self._DEFAULT_TRUST_BY_SOURCE.get(src, TrustLevel.UNTRUSTED)
        elif isinstance(trust_level, TrustLevel):
            trust = trust_level
        else:
            trust = TrustLevel(str(trust_level))

        # External sources may never be promoted to TRUSTED via unverified metadata
        if src != SourceType.SYSTEM_CONTEXT and trust == TrustLevel.TRUSTED:
            trust = TrustLevel.SEMI_TRUSTED

        return PromptSegment(
            content=str(content),
            source_type=src,
            trust_level=trust,
            segment_id=segment_id or f"seg_{uuid.uuid4().hex[:8]}",
            metadata=dict(metadata or {}),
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
                elif isinstance(item, dict):
                    out.append(
                        self.create_segment(
                            content=item.get("content", ""),
                            source_type=item.get("source_type", SourceType.USER_INPUT),
                            trust_level=item.get("trust_level"),
                            segment_id=item.get("segment_id"),
                            metadata=item.get("metadata"),
                        )
                    )
                elif hasattr(item, "content"):
                    out.append(
                        self.create_segment(
                            content=getattr(item, "content"),
                            source_type=getattr(item, "source_type", SourceType.USER_INPUT),
                            trust_level=getattr(item, "trust_level", None),
                            segment_id=getattr(item, "segment_id", None),
                            metadata=getattr(item, "metadata", None),
                        )
                    )
            if out:
                return out
        return [self.create_segment(content=prompt, source_type=SourceType.USER_INPUT, trust_level=TrustLevel.UNTRUSTED, segment_id="user-1")]

    def combine_segments(self, segments: Sequence[PromptSegment]) -> str:
        """Combines segments with explicit boundary markers preserving provenance."""
        parts: List[str] = []
        for seg in segments:
            parts.append(
                f"<<<SEGMENT id={seg.segment_id} source={seg.source_type.value} trust={seg.trust_level.value}>>>\n"
                f"{seg.content}\n"
                f"<<<END_SEGMENT id={seg.segment_id}>>>"
            )
        return "\n".join(parts)

