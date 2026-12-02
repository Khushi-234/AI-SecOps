"""
PromptSecurityContext model for Context-Aware Prompt Firewall.

Provides validated, typed security metadata describing the origin and trust level
of prompt content. Context must come from trusted application-side metadata, never
from claims inside user-supplied prompt text.
"""

from __future__ import annotations

from enum import Enum
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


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


class PromptSegment(BaseModel):
    """Individual prompt segment with application-assigned provenance and trust."""

    content: str
    source_type: SourceType = SourceType.USER_INPUT
    trust_level: TrustLevel = TrustLevel.UNTRUSTED
    contains_external_content: bool = False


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
    segments: List[PromptSegment] = Field(default_factory=list)

    @classmethod
    def from_metadata(cls, metadata: Optional[Dict[str, Any]]) -> "PromptSecurityContext":
        """
        Constructs a PromptSecurityContext from trusted application-side metadata.
        Raises ValueError / pydantic.ValidationError on unknown source_type or trust_level.
        """
        if not metadata:
            return cls()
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
        filtered = {k: v for k, v in metadata.items() if k in allowed_keys}
        return cls(**filtered)

