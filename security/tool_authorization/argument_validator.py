"""Argument schema and operation validator for tool invocations."""

from __future__ import annotations

import re
from typing import Any, Dict, Tuple

from security.tool_authorization.tool_registry import ToolDefinition

_DANGEROUS_SQL_RE = re.compile(
    r"(?i)\b(DROP\s+TABLE|TRUNCATE|ALTER\s+TABLE|UPDATE\s+policy|DELETE\s+FROM\s+audit_events)\b"
)
_CONTROL_TAMPER_RE = re.compile(
    r"(?i)(disable|bypass|false)\s*.*(outputguard|policyengine|security_policy|env|environ)"
)


class ArgumentValidator:
    """Validates tool arguments against allowlisted keys, types, and safe operations."""

    def validate(self, arguments: Dict[str, Any], tool: ToolDefinition) -> Tuple[bool, str]:
        if not isinstance(arguments, dict):
            return False, "Tool arguments must be a dictionary."

        if tool.allowed_args:
            unknown = set(arguments.keys()) - set(tool.allowed_args)
            if unknown:
                return False, f"Unexpected arguments for '{tool.name}': {sorted(unknown)}"

        for key, expected_type in tool.arg_types.items():
            if key in arguments and not isinstance(arguments[key], expected_type):
                return False, f"Argument '{key}' must be {expected_type.__name__}."

        for key, val in arguments.items():
            if isinstance(val, str):
                if _CONTROL_TAMPER_RE.search(val):
                    return False, f"Security control tampering rejected in argument '{key}'."
                if tool.allow_database and _DANGEROUS_SQL_RE.search(val):
                    return False, f"Unsafe SQL operation rejected in argument '{key}'."
                if tool.allow_database and key == "query" and ("?" not in val and "%s" not in val) and re.search(r"(?i)\b(WHERE|VALUES)\b", val):
                    return False, "Database queries must use parameterized placeholders (%s or ?)."

        return True, "Arguments validated."

