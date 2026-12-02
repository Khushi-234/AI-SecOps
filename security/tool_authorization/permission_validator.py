"""Permission validator for user/application roles and tool-specific permissions."""

from __future__ import annotations

from typing import Collection, Tuple

from security.tool_authorization.tool_registry import ToolDefinition


class PermissionValidator:
    """Enforces least-privilege role and tool-specific permissions."""

    def validate(
        self,
        user_id: str,
        application_id: str,
        user_permissions: Collection[str],
        tool: ToolDefinition,
    ) -> Tuple[bool, str]:
        if not user_id or not application_id:
            return False, "Missing authenticated user_id or application_id."
        perms = set(user_permissions)
        missing = set(tool.required_permissions) - perms
        if missing:
            return False, f"Missing required permissions for '{tool.name}': {sorted(missing)}"
        return True, "Permissions verified."

