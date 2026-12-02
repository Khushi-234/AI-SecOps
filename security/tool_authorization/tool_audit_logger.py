"""Audit logger for Tool Authorization Gateway decisions."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from security.audit_logger import AuditLogger


class ToolAuditLogger:
    """Records tool authorization decisions without exposing sensitive argument values."""

    def __init__(self, audit_logger: Optional[AuditLogger] = None) -> None:
        self._audit_logger = audit_logger
        self.events: List[Dict[str, Any]] = []

    def log_decision(
        self,
        request_id: str,
        tool_name: str,
        user_id: str,
        allowed: bool,
        reason: str,
    ) -> None:
        record = {
            "component": "ToolAuthorizationGateway",
            "tool_name": tool_name,
            "user_id": user_id,
            "action": "ALLOW" if allowed else "BLOCK",
            "status": "SUCCESS" if allowed else "BLOCKED",
            "message": reason,
        }
        self.events.append({"request_id": request_id, **record})
        if self._audit_logger is not None:
            self._audit_logger.log_event("TOOL_AUTHORIZATION", request_id, record)

