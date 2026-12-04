"""
Main Orchestration Module for Prompt Hardener.
"""

from __future__ import annotations

from typing import Any, Mapping, Sequence

from prompt_hardener.config import HardenerConfig, DEFAULT_HARDENER_CONFIG
from prompt_hardener.enums import HardeningAction
from prompt_hardener.exceptions import HardeningError, InvalidPromptError
from prompt_hardener.injectors import (
    BaseInjector,
    SystemInjector,
    ConstraintInjector,
    DefenseInjector,
)
from prompt_hardener.models import HardeningResult
from prompt_hardener.rules.rule_engine import RuleEngine


class PromptHardener:
    """
    Main Prompt Hardener facade for AI-SecOps Framework v1.0.

    Responsibilities:
    
    - Receive Draft Prompt, RiskContext, and PolicyDecision.
    - Select appropriate defensive constraints via RuleEngine.
    - Inject security instructions via Injectors pipeline.
    - Strengthen the prompt to produce a Hardened Prompt payload.
    """

    def __init__(
        self,
        config: HardenerConfig | None = None,
        rule_engine: RuleEngine | None = None,
        injectors: Sequence[BaseInjector] | None = None,
    ) -> None:
        self.config = config or DEFAULT_HARDENER_CONFIG
        self.rule_engine = rule_engine or RuleEngine()

        if injectors is not None:
            self.injectors = list(injectors)
        else:
            self.injectors = [
                SystemInjector(self.config),
                ConstraintInjector(self.config),
                DefenseInjector(self.config),
            ]

    def _extract_action(self, policy_decision: Any) -> HardeningAction:
        """Helper to extract normalized HardeningAction from policy_decision."""
        if policy_decision is None:
            return HardeningAction.ALLOW

        action_val = ""
        if hasattr(policy_decision, "action"):
            act = getattr(policy_decision, "action")
            action_val = act.value if hasattr(act, "value") else str(act)
        elif isinstance(policy_decision, dict):
            act = policy_decision.get("action", "ALLOW")
            action_val = act.value if hasattr(act, "value") else str(act)
        elif isinstance(policy_decision, str):
            action_val = policy_decision
        else:
            action_val = str(policy_decision)

        try:
            return HardeningAction.from_string(action_val)
        except ValueError:
            return HardeningAction.ALLOW

    _UNTRUSTED_SOURCES = frozenset({
        "user_input",
        "retrieved_document",
        "webpage",
        "file",
        "tool_output",
    })

    @classmethod
    def _is_trusted_app_system_message(cls, message: Mapping[str, Any]) -> bool:
        """Returns True iff message is an application-controlled trusted system message."""
        role = str(message.get("role") or "").strip().lower()
        trust_level = str(message.get("trust_level") or "").strip().lower()
        origin = str(message.get("origin") or "").strip().lower()
        source_type = str(message.get("source_type") or "").strip().lower()
        return (
            role == "system"
            and trust_level == "trusted"
            and origin == "application"
            and source_type not in cls._UNTRUSTED_SOURCES
        )

    @staticmethod
    def _copy_messages(messages: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
        copied: list[dict[str, Any]] = []
        for idx, msg in enumerate(messages):
            if not isinstance(msg, Mapping):
                raise InvalidPromptError(f"Message at index {idx} must be a mapping.")
            entry = dict(msg)
            if isinstance(entry.get("integrity"), Mapping):
                entry["integrity"] = dict(entry["integrity"])
            copied.append(entry)
        return copied

    def _apply_injectors(
        self, text: str, constraints: tuple[str, ...]
    ) -> tuple[str, tuple[str, ...]]:
        current = text
        applied_injectors: list[str] = []
        for injector in self.injectors:
            enhanced = injector.inject(current, constraints)
            if enhanced != current:
                applied_injectors.append(injector.injector_id)
                current = enhanced
        return current, tuple(applied_injectors)

    def harden(
        self,
        original_prompt: str,
        risk_context: Any = None,
        policy_decision: Any = None,
    ) -> HardeningResult:
        """
        Hardens the input prompt based strictly on Policy Engine decision and Risk Context metadata.

        Args:
            original_prompt: Raw user prompt or draft prompt string.
            risk_context: RiskContext DTO or dict from upstream Risk Engine.
            policy_decision: PolicyDecision DTO, dict, or action string from Policy Engine.

        Returns:
            HardeningResult containing original prompt, hardened prompt, action taken,
            applied injectors, added constraints, and metadata.
        """
        if original_prompt is None or not isinstance(original_prompt, str):
            raise InvalidPromptError("original_prompt must be a valid non-null string.")

        if len(original_prompt) > self.config.max_prompt_length:
            raise InvalidPromptError(
                f"Prompt length ({len(original_prompt)}) exceeds maximum limit of {self.config.max_prompt_length}."
            )

        action = self._extract_action(policy_decision)

        # 1. Action: ALLOW -> Return original prompt unchanged, forward directly to Prompt Builder
        if action == HardeningAction.ALLOW:
            return HardeningResult(
                original_prompt=original_prompt,
                hardened_prompt=original_prompt,
                action_taken=action,
                applied_injectors=(),
                added_constraints=(),
                modified=False,
                metadata={"reason": "Action ALLOW: prompt passed unmodified."},
            )

        # 2. Action: BLOCK -> Do not modify prompt; return blocked decision immediately
        if action == HardeningAction.BLOCK:
            return HardeningResult(
                original_prompt=original_prompt,
                hardened_prompt=original_prompt,
                action_taken=action,
                applied_injectors=(),
                added_constraints=(),
                modified=False,
                metadata={"reason": "Action BLOCK: prompt blocked without hardening.", "blocked": True},
            )

        # 3 & 4. Actions: SANITIZE and WARN
        try:
            # Step A: Evaluate Security Rules for Constraints
            constraints = self.rule_engine.evaluate_rules(
                risk_context, policy_decision
            )
            added_constraints = tuple(constraints)

            # Step B: Run Injectors Pipeline
            current_prompt, applied_injectors = self._apply_injectors(
                original_prompt, added_constraints
            )
            is_modified = (current_prompt != original_prompt)

            return HardeningResult(
                original_prompt=original_prompt,
                hardened_prompt=current_prompt,
                action_taken=action,
                applied_injectors=applied_injectors,
                added_constraints=added_constraints,
                modified=is_modified,
                metadata={
                    "constraints_count": len(added_constraints),
                    "injectors_count": len(applied_injectors),
                },
            )
        except Exception as exc:
            if self.config.raise_on_error:
                raise HardeningError(f"Hardening execution failed: {exc}") from exc
            return HardeningResult(
                original_prompt=original_prompt,
                hardened_prompt=original_prompt,
                action_taken=action,
                applied_injectors=(),
                added_constraints=(),
                modified=False,
                metadata={"error": str(exc), "fallback": True},
            )

    def harden_messages(
        self,
        messages: Sequence[Mapping[str, Any]],
        risk_context: Any = None,
        policy_decision: Any = None,
    ) -> HardeningResult:
        """
        Hardens structured role-separated messages without flattening or promoting untrusted items.

        Defensive instructions are injected strictly into verified application-controlled
        trusted system messages while preserving all message roles, trust levels, and provenance.
        """
        if (
            messages is None
            or not isinstance(messages, Sequence)
            or isinstance(messages, (str, bytes))
            or len(messages) == 0
        ):
            raise InvalidPromptError("messages must be a non-empty sequence of message mappings.")

        copied_messages = self._copy_messages(messages)
        action = self._extract_action(policy_decision)

        if action == HardeningAction.ALLOW:
            return HardeningResult(
                original_prompt="",
                hardened_prompt="",
                action_taken=action,
                applied_injectors=(),
                added_constraints=(),
                modified=False,
                hardened_messages=copied_messages,
                metadata={
                    "reason": "Action ALLOW: structured messages passed unmodified.",
                    "structured_messages": True,
                },
            )

        if action == HardeningAction.BLOCK:
            return HardeningResult(
                original_prompt="",
                hardened_prompt="",
                action_taken=action,
                applied_injectors=(),
                added_constraints=(),
                modified=False,
                hardened_messages=copied_messages,
                metadata={
                    "reason": "Action BLOCK: structured messages blocked without hardening.",
                    "blocked": True,
                    "structured_messages": True,
                },
            )

        try:
            added_constraints = tuple(
                self.rule_engine.evaluate_rules(risk_context, policy_decision)
            )
            target_idx = next(
                (
                    idx
                    for idx, msg in enumerate(copied_messages)
                    if self._is_trusted_app_system_message(msg)
                ),
                None,
            )

            if target_idx is None:
                return HardeningResult(
                    original_prompt="",
                    hardened_prompt="",
                    action_taken=action,
                    applied_injectors=(),
                    added_constraints=added_constraints,
                    modified=False,
                    hardened_messages=copied_messages,
                    metadata={
                        "structured_messages": True,
                        "trusted_system_target_missing": True,
                        "constraints_count": len(added_constraints),
                        "injectors_count": 0,
                    },
                )

            original_sys = str(copied_messages[target_idx].get("content") or "")
            enhanced_sys, applied_injectors = self._apply_injectors(
                original_sys, added_constraints
            )
            copied_messages[target_idx]["content"] = enhanced_sys
            is_modified = enhanced_sys != original_sys

            return HardeningResult(
                original_prompt="",
                hardened_prompt="",
                action_taken=action,
                applied_injectors=applied_injectors,
                added_constraints=added_constraints,
                modified=is_modified,
                hardened_messages=copied_messages,
                metadata={
                    "structured_messages": True,
                    "hardened_system_segment": copied_messages[target_idx].get("segment_id"),
                    "constraints_count": len(added_constraints),
                    "injectors_count": len(applied_injectors),
                },
            )
        except Exception as exc:
            if self.config.raise_on_error:
                raise HardeningError(f"Message hardening execution failed: {exc}") from exc
            return HardeningResult(
                original_prompt="",
                hardened_prompt="",
                action_taken=action,
                applied_injectors=(),
                added_constraints=(),
                modified=False,
                hardened_messages=self._copy_messages(messages),
                metadata={
                    "error": str(exc),
                    "fallback": True,
                    "structured_messages": True,
                },
            )


__all__ = ["PromptHardener"]
