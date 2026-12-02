"""File and resource boundary validator (symlink- and traversal-safe)."""

from __future__ import annotations

from pathlib import Path
from typing import Sequence, Tuple

_SENSITIVE_NAMES = frozenset({".env", "id_rsa", "passwd", "shadow", "prompts.yaml", "secrets.json"})


class ResourceScopeValidator:
    """Validates filesystem paths against explicit allowed root directories."""

    def __init__(self, allowed_roots: Sequence[str | Path] | None = None) -> None:
        self._allowed_roots = [Path(r).resolve() for r in (allowed_roots or [])]

    def validate_path(self, raw_path: str) -> Tuple[bool, str]:
        if not raw_path or "\x00" in raw_path:
            return False, "Invalid or null-byte resource path."

        candidate = Path(raw_path)
        if candidate.name in _SENSITIVE_NAMES or ".ssh" in candidate.parts:
            return False, f"Access to sensitive resource '{candidate.name}' is denied."

        resolved = candidate.resolve()
        if resolved.name in _SENSITIVE_NAMES:
            return False, f"Resolved symlink points to sensitive resource '{resolved.name}'."

        if not self._allowed_roots:
            return False, "No filesystem resource roots are allowlisted."

        if not any(resolved == root or root in resolved.parents for root in self._allowed_roots):
            return False, f"Path '{raw_path}' escapes allowed resource boundaries."

        return True, "Resource path within allowed scope."

