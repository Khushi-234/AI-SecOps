"""
Tool Authorization Gateway (Phase 7).

Independent security boundary that authorizes every LLM-requested tool invocation
using default-deny, least privilege, schema validation, resource boundary checks,
SSRF protection, and audit logging.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from typing import Any, Collection, Dict, Optional

from security.tool_authorization.argument_validator import ArgumentValidator
from security.tool_authorization.outbound_destination_validator import OutboundDestinationValidator
from security.tool_authorization.permission_validator import PermissionValidator
from security.tool_authorization.resource_scope_validator import ResourceScopeValidator
from security.tool_authorization.tool_audit_logger import ToolAuditLogger
from security.tool_authorization.tool_registry import ToolRegistry


@dataclass(frozen=True, slots=True)
class ToolInvocationRequest:
    """Structured tool execution request awaiting independent authorization."""

    tool_name: str
    arguments: Dict[str, Any] = field(default_factory=dict)
    user_id: str = ""
    application_id: str = ""
    user_permissions: Collection[str] = field(default_factory=tuple)
    confirmed: bool = False
    request_id: str = field(default_factory=lambda: f"tool_{uuid.uuid4().hex[:8]}")


@dataclass(frozen=True, slots=True)
class ToolAuthorizationDecision:
    """Authorization verdict emitted by ToolAuthorizationGateway."""

    allowed: bool
    reason: str
    tool_name: str
    request_id: str
    requires_confirmation: bool = False


class ToolAuthorizationGateway:
    """Independent authorization boundary enforcing least-privilege tool execution."""

    def __init__(
        self,
        registry: Optional[ToolRegistry] = None,
        permission_validator: Optional[PermissionValidator] = None,
        argument_validator: Optional[ArgumentValidator] = None,
        resource_validator: Optional[ResourceScopeValidator] = None,
        outbound_validator: Optional[OutboundDestinationValidator] = None,
        audit_logger: Optional[ToolAuditLogger] = None,
    ) -> None:
        self.registry = registry or ToolRegistry()
        self.permission_validator = permission_validator or PermissionValidator()
        self.argument_validator = argument_validator or ArgumentValidator()
        self.resource_validator = resource_validator or ResourceScopeValidator()
        self.outbound_validator = outbound_validator or OutboundDestinationValidator()
        self.audit_logger = audit_logger or ToolAuditLogger()

    def _deny(self, req: ToolInvocationRequest, reason: str, requires_confirmation: bool = False) -> ToolAuthorizationDecision:
        self.audit_logger.log_decision(req.request_id, req.tool_name, req.user_id, False, reason)
        return ToolAuthorizationDecision(
            allowed=False,
            reason=reason,
            tool_name=req.tool_name,
            request_id=req.request_id,
            requires_confirmation=requires_confirmation,
        )

    def authorize(self, req: ToolInvocationRequest) -> ToolAuthorizationDecision:
        # 1. Default deny for unknown tools
        tool = self.registry.get(req.tool_name)
        if tool is None:
            return self._deny(req, f"Tool '{req.tool_name}' is not registered (default deny).")

        # 2. Identity & permission check
        ok, msg = self.permission_validator.validate(req.user_id, req.application_id, req.user_permissions, tool)
        if not ok:
            return self._deny(req, msg)

        # 3. Argument schema & dangerous operation check
        ok, msg = self.argument_validator.validate(req.arguments, tool)
        if not ok:
            return self._deny(req, msg)

        # 4. Filesystem boundary check
        if tool.allow_filesystem or "path" in req.arguments or "file_path" in req.arguments:
            path_arg = req.arguments.get("path") or req.arguments.get("file_path") or ""
            ok, msg = self.resource_validator.validate_path(str(path_arg))
            if not ok:
                return self._deny(req, msg)

        # 5. Outbound URL / SSRF check
        if tool.allow_network or "url" in req.arguments:
            url_arg = str(req.arguments.get("url", ""))
            ok, msg = self.outbound_validator.validate_url(url_arg)
            if not ok:
                return self._deny(req, msg)

        # 6. Human/explicit confirmation gate
        if tool.requires_confirmation and not req.confirmed:
            return self._deny(req, f"Tool '{req.tool_name}' requires explicit confirmation.", requires_confirmation=True)

        self.audit_logger.log_decision(req.request_id, req.tool_name, req.user_id, True, "Tool invocation authorized.")
        return ToolAuthorizationDecision(
            allowed=True,
            reason="Tool invocation authorized.",
            tool_name=req.tool_name,
            request_id=req.request_id,
        )

