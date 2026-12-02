"""Tool Registry with default-deny lookup for unknown tools."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, FrozenSet, Optional


@dataclass(frozen=True, slots=True)
class ToolDefinition:
    """Registered tool specification and least-privilege requirements."""

    name: str
    required_permissions: FrozenSet[str] = frozenset()
    allowed_args: FrozenSet[str] = frozenset()
    arg_types: Dict[str, type] = field(default_factory=dict)
    requires_confirmation: bool = False
    allow_network: bool = False
    allow_filesystem: bool = False
    allow_database: bool = False


class ToolRegistry:
    """Explicit allowlist registry; unknown tools are denied by default."""

    def __init__(self) -> None:
        self._tools: Dict[str, ToolDefinition] = {}

    def register(self, tool: ToolDefinition) -> None:
        self._tools[tool.name] = tool

    def get(self, name: str) -> Optional[ToolDefinition]:
        return self._tools.get(name)

    def is_registered(self, name: str) -> bool:
        return name in self._tools

