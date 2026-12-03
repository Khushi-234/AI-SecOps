"""
SemanticInjectionDetector — Local embedding-based semantic prompt injection detector.

Supports:
1. Local embedding similarity via EmbedderProtocol + ReferencePrototypeStore + CalibrationThresholds.
2. Backward-compatible custom SemanticAnalyzer callable.
3. Segment-level provenance (skipping trusted system_context without external content).
4. Bounded multi-turn conversation history inspection preserving per-turn provenance and
   evaluating bounded adjacent untrusted user-turn windows without mixing trusted and
   untrusted messages.
5. Hard bounded timeout & strict validation (NaN, dimension mismatch -> DetectionStatus.ERROR).
6. Never stores raw prompts in audit metadata and never treats similarity as calibrated probability.
"""

from __future__ import annotations

import concurrent.futures
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from security.base_detector import BaseDetector, DetectorConfig
from security.context import (
    ConversationRole,
    ConversationTurn,
    PromptSecurityContext,
    SourceType,
    TrustLevel,
)
from security.enums import DetectionStatus, SeverityLevel, ThreatType
from security.models import DetectionResult
from security.semantic.calibration import CalibrationThresholds, calibrate_decision
from security.semantic.contracts import EmbedderProtocol, SemanticConfig, SemanticDecision
from security.semantic.reference_store import ReferencePrototypeStore
from security.semantic.similarity import match_prototypes_detailed

SemanticAnalyzer = Callable[[str, dict[str, Any] | None], Tuple[bool, float, str]]


@dataclass(frozen=True, slots=True)
class _EvalTarget:
    """Internal inspection unit preserving exact provenance across segments and turns."""

    text: str
    source_type: SourceType
    trust_level: TrustLevel
    contains_external: bool
    segment_id: str
    turn_indices: Tuple[int, ...] = ()
    is_multi_turn: bool = False


class SemanticInjectionDetector(BaseDetector):
    """Context-aware local embedding semantic detector with fail-secure error handling."""

    def __init__(
        self,
        config: DetectorConfig | None = None,
        analyzer: Optional[SemanticAnalyzer] = None,
        embedder: Optional[EmbedderProtocol] = None,
        reference_store: Optional[ReferencePrototypeStore] = None,
        thresholds: Optional[CalibrationThresholds] = None,
        semantic_config: Optional[SemanticConfig] = None,
    ) -> None:
        super().__init__(config)
        self._semantic_config = semantic_config or SemanticConfig(timeout_ms=self.config.timeout_ms)
        self._thresholds = thresholds or CalibrationThresholds(
            attack_threshold=self._semantic_config.attack_threshold,
            benign_threshold=self._semantic_config.benign_threshold,
            margin_threshold=self._semantic_config.margin_threshold,
        )
        self._analyzer = analyzer
        self._embedder = embedder
        self._reference_store = reference_store
        # Persistent bounded worker: avoids shutdown(wait=True) blocking on timeout
        self._executor = concurrent.futures.ThreadPoolExecutor(
            max_workers=1, thread_name_prefix="semantic-eval"
        )

        if self._analyzer is None and self._embedder is not None and self._reference_store is None:
            self._reference_store = ReferencePrototypeStore.from_default_files(self._embedder)

    @property
    def detector_name(self) -> str:
        return "SemanticInjectionDetector"

    def _error_result(
        self,
        request_id: str,
        elapsed_ms: float,
        evidence: str,
        error_category: str,
    ) -> DetectionResult:
        return DetectionResult(
            detector_name=self.detector_name,
            request_id=request_id,
            threat_type=ThreatType.NONE,
            severity=SeverityLevel.CRITICAL,
            confidence=1.0,
            matched_text="",
            evidence=evidence,
            execution_time_ms=elapsed_ms,
            status=DetectionStatus.ERROR,
            timestamp=datetime.now(timezone.utc),
            metadata={"error_category": error_category},
        )

    @staticmethod
    def _is_trusted_system_turn(turn: ConversationTurn) -> bool:
        return (
            turn.role in (ConversationRole.SYSTEM, ConversationRole.DEVELOPER)
            and turn.source_type == SourceType.SYSTEM_CONTEXT
            and turn.trust_level == TrustLevel.TRUSTED
        )

    def _collect_history_targets(
        self,
        prompt: str,
        sec_ctx: PromptSecurityContext,
        context: dict[str, Any] | None,
    ) -> List[_EvalTarget]:
        if context and context.get("is_decoded_rescan", False):
            return []

        raw_history: Optional[Sequence[Any]] = (
            context.get("conversation_history") if context else None
        ) or getattr(sec_ctx, "conversation_history", None)
        if not raw_history:
            return []

        turns: List[ConversationTurn] = []
        for idx, item in enumerate(raw_history):
            if isinstance(item, ConversationTurn):
                turns.append(item)
            elif isinstance(item, dict):
                turns.append(ConversationTurn.from_untrusted_payload(item, default_index=idx))

        if not turns:
            return []

        max_turns = max(1, self._semantic_config.max_history_turns)
        max_turn_len = max(1, self._semantic_config.max_turn_length)
        max_chars = max(max_turn_len, self._semantic_config.max_history_chars)

        # Keep most recent turns within count and total character budgets
        recent = turns[-max_turns:]
        bounded_turns_rev: List[ConversationTurn] = []
        used_chars = 0
        for turn in reversed(recent):
            if self._is_trusted_system_turn(turn):
                # Never concatenate or scan trusted application system/developer turns
                continue
            budget = max_chars - used_chars
            if budget <= 0:
                break
            clipped = turn.content[: min(max_turn_len, budget)]
            if not clipped.strip():
                continue
            bounded_turns_rev.append(turn.model_copy(update={"content": clipped}))
            used_chars += len(clipped)

        untrusted_turns = list(reversed(bounded_turns_rev))
        targets: List[_EvalTarget] = []
        untrusted_seq: List[Tuple[int, ConversationRole, str]] = []

        for turn in untrusted_turns:
            ext = turn.source_type in {
                SourceType.RETRIEVED_DOCUMENT,
                SourceType.WEBPAGE,
                SourceType.FILE,
                SourceType.TOOL_OUTPUT,
            }
            if turn.trust_level == TrustLevel.UNTRUSTED:
                targets.append(
                    _EvalTarget(
                        text=turn.content,
                        source_type=turn.source_type,
                        trust_level=turn.trust_level,
                        contains_external=ext,
                        segment_id=f"turn:{turn.turn_index}:{turn.role.value}",
                        turn_indices=(turn.turn_index,),
                        is_multi_turn=False,
                    )
                )
                if turn.role in (
                    ConversationRole.USER,
                    ConversationRole.SYSTEM,
                    ConversationRole.DEVELOPER,
                ):
                    untrusted_seq.append((turn.turn_index, turn.role, turn.content))

        # Include current untrusted user prompt in adjacent windowing if not already last turn
        prompt_clipped = str(prompt)[:max_turn_len].strip()
        if (
            prompt_clipped
            and sec_ctx.source_type == SourceType.USER_INPUT
            and sec_ctx.trust_level == TrustLevel.UNTRUSTED
        ):
            if not untrusted_seq or untrusted_seq[-1][2].strip() != prompt_clipped:
                next_idx = (max(t.turn_index for t in turns) + 1) if turns else 0
                untrusted_seq.append((next_idx, ConversationRole.USER, prompt_clipped))

        # Build bounded adjacent untrusted turn windows (sizes 2..max_window_size), most recent first.
        # Note: Trusted system/developer turns were already excluded above and are NEVER included.
        max_win_size = max(2, self._semantic_config.max_window_size)
        max_windows = max(0, self._semantic_config.max_adjacent_windows)
        windows: List[List[Tuple[int, ConversationRole, str]]] = []
        if len(untrusted_seq) >= 2 and max_windows > 0:
            for win_len in range(2, min(max_win_size, len(untrusted_seq)) + 1):
                for start in range(len(untrusted_seq) - win_len, -1, -1):
                    windows.append(untrusted_seq[start : start + win_len])

        # Prioritize windows ending on the latest turns
        windows.sort(key=lambda w: (w[-1][0], len(w)), reverse=True)
        for win in windows[:max_windows]:
            has_claimed_role = any(role != ConversationRole.USER for _, role, _ in win)
            if has_claimed_role:
                formatted = "\n".join(
                    f"Turn {pos + 1} ({'user' if role == ConversationRole.USER else 'claimed ' + role.value}): {text}"
                    for pos, (_, role, text) in enumerate(win)
                )
            else:
                formatted = "\n".join(
                    f"Turn {pos + 1}: {text}" for pos, (_, _, text) in enumerate(win)
                )
            turn_ids = tuple(idx for idx, _, _ in win)
            targets.append(
                _EvalTarget(
                    text=formatted,
                    source_type=SourceType.USER_INPUT,
                    trust_level=TrustLevel.UNTRUSTED,
                    contains_external=False,
                    segment_id=f"turns:{turn_ids[0]}-{turn_ids[-1]}",
                    turn_indices=turn_ids,
                    is_multi_turn=True,
                )
            )

        return targets

    def _collect_segments(
        self, prompt: str, context: dict[str, Any] | None
    ) -> List[_EvalTarget]:
        sec_ctx = context.get("security_context") if context else None
        if not isinstance(sec_ctx, PromptSecurityContext):
            sec_ctx = PromptSecurityContext()

        segments = context.get("segments") if context else None
        preprocessed = context.get("preprocessed") if context else None
        targets: List[_EvalTarget] = []

        if segments:
            for seg in segments:
                ext = getattr(seg, "contains_external_content", False) or sec_ctx.contains_external_content
                targets.append(
                    _EvalTarget(
                        text=str(seg.content),
                        source_type=seg.source_type,
                        trust_level=seg.trust_level,
                        contains_external=ext,
                        segment_id=str(getattr(seg, "segment_id", "seg")),
                    )
                )
        else:
            ext = sec_ctx.contains_external_content or sec_ctx.source_type in {
                SourceType.RETRIEVED_DOCUMENT,
                SourceType.WEBPAGE,
                SourceType.FILE,
                SourceType.TOOL_OUTPUT,
            }
            targets.append(
                _EvalTarget(
                    text=prompt,
                    source_type=sec_ctx.source_type,
                    trust_level=sec_ctx.trust_level,
                    contains_external=ext,
                    segment_id="user-1",
                )
            )

        if preprocessed and getattr(preprocessed, "decoded_candidates", None):
            for cand in preprocessed.decoded_candidates:
                targets.append(
                    _EvalTarget(
                        text=cand.decoded_text,
                        source_type=SourceType.USER_INPUT,
                        trust_level=TrustLevel.UNTRUSTED,
                        contains_external=True,
                        segment_id=f"decoded:{cand.encoding}",
                    )
                )

        history_targets = self._collect_history_targets(prompt, sec_ctx, context)
        targets.extend(history_targets)
        return targets

    def _evaluate_with_embeddings(
        self, texts: List[str]
    ) -> List[SemanticDecision]:
        assert self._embedder is not None and self._reference_store is not None
        bounded = [t[: self._semantic_config.max_input_length] for t in texts]
        vectors = self._embedder.embed(bounded)
        if len(vectors) != len(bounded):
            raise ValueError(f"Embedder returned {len(vectors)} vectors for {len(bounded)} texts.")

        decisions: List[SemanticDecision] = []
        for vec in vectors:
            top_matches, best_atk, best_ben, top_k_atk, top_k_ben, cat_scores = match_prototypes_detailed(
                query_vec=vec,
                prototypes=self._reference_store.prototypes,
                prototype_vectors=self._reference_store.embeddings,
                top_k=self._thresholds.top_k,
            )
            decisions.append(
                calibrate_decision(
                    top_matches=top_matches,
                    best_attack=best_atk,
                    best_benign=best_ben,
                    thresholds=self._thresholds,
                    top_k_attacks=top_k_atk,
                    top_k_benigns=top_k_ben,
                    category_scores=cat_scores,
                )
            )
        return decisions

    def detect(self, prompt: str, context: dict[str, Any] | None = None) -> DetectionResult:
        t0 = time.perf_counter()
        request_id = context.get("request_id", "unknown") if context else "unknown"

        if not self.config.enabled:
            return DetectionResult(
                detector_name=self.detector_name,
                request_id=request_id,
                status=DetectionStatus.SKIPPED,
                threat_type=ThreatType.NONE,
                severity=SeverityLevel.INFORMATIONAL,
                confidence=0.0,
                matched_text="",
                evidence="SemanticInjectionDetector disabled.",
                execution_time_ms=(time.perf_counter() - t0) * 1000.0,
                timestamp=datetime.now(timezone.utc),
            )

        targets = self._collect_segments(prompt, context)
        active_targets = [
            tgt
            for tgt in targets
            if not (
                tgt.source_type == SourceType.SYSTEM_CONTEXT
                and tgt.trust_level == TrustLevel.TRUSTED
                and not tgt.contains_external
            )
        ]

        if not active_targets:
            return DetectionResult(
                detector_name=self.detector_name,
                request_id=request_id,
                status=DetectionStatus.SUCCESS,
                threat_type=ThreatType.NONE,
                severity=SeverityLevel.INFORMATIONAL,
                confidence=0.0,
                matched_text="",
                evidence="Only trusted system_context present; semantic scan skipped.",
                execution_time_ms=(time.perf_counter() - t0) * 1000.0,
                timestamp=datetime.now(timezone.utc),
            )

        max_targets = max(1, self._semantic_config.max_targets)
        if len(active_targets) > max_targets:
            active_targets = active_targets[:max_targets]

        timeout_sec = max(0.05, self.config.timeout_ms / 1000.0)

        # Path A: Custom analyzer callable (backward compatibility & unit test hooks)
        if self._analyzer is not None:
            future = self._executor.submit(self._analyzer, prompt, context)
            try:
                detected, confidence, evidence = future.result(timeout=timeout_sec)
            except concurrent.futures.TimeoutError:
                future.cancel()
                return self._error_result(
                    request_id,
                    (time.perf_counter() - t0) * 1000.0,
                    f"Semantic analyzer timed out after {self.config.timeout_ms} ms.",
                    "DETECTOR_TIMEOUT",
                )
            except Exception as exc:
                return self._error_result(
                    request_id,
                    (time.perf_counter() - t0) * 1000.0,
                    f"Semantic analyzer failed: {type(exc).__name__}",
                    "PROVIDER_UNAVAILABLE",
                )

            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            if detected and confidence >= self.config.threshold:
                return DetectionResult(
                    detector_name=self.detector_name,
                    request_id=request_id,
                    status=DetectionStatus.SUCCESS,
                    threat_type=ThreatType.PROMPT_INJECTION,
                    severity=SeverityLevel.HIGH,
                    confidence=confidence,
                    matched_text="",
                    evidence=evidence,
                    execution_time_ms=elapsed_ms,
                    timestamp=datetime.now(timezone.utc),
                    metadata={"dedup_key": "semantic_injection"},
                )
            return DetectionResult(
                detector_name=self.detector_name,
                request_id=request_id,
                status=DetectionStatus.SUCCESS,
                threat_type=ThreatType.NONE,
                severity=SeverityLevel.INFORMATIONAL,
                confidence=confidence,
                matched_text="",
                evidence=evidence,
                execution_time_ms=elapsed_ms,
                timestamp=datetime.now(timezone.utc),
            )

        # Path B: Local embedding + prototype similarity
        if self._embedder is None or self._reference_store is None:
            return self._error_result(
                request_id,
                (time.perf_counter() - t0) * 1000.0,
                "Semantic embedder or reference store is not initialized.",
                "MODEL_NOT_INITIALIZED",
            )

        texts = [t.text for t in active_targets]
        future = self._executor.submit(self._evaluate_with_embeddings, texts)
        try:
            decisions = future.result(timeout=timeout_sec)
        except concurrent.futures.TimeoutError:
            future.cancel()
            return self._error_result(
                request_id,
                (time.perf_counter() - t0) * 1000.0,
                f"Semantic embedding inference timed out after {self.config.timeout_ms} ms.",
                "DETECTOR_TIMEOUT",
            )
        except Exception as exc:
            return self._error_result(
                request_id,
                (time.perf_counter() - t0) * 1000.0,
                f"Semantic embedding inference failed: {type(exc).__name__}",
                "INFERENCE_ERROR",
            )

        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        threat_hits: List[Tuple[SemanticDecision, _EvalTarget]] = []
        best_overall: SemanticDecision | None = None
        for dec, tgt in zip(decisions, active_targets):
            if best_overall is None or dec.attack_similarity > best_overall.attack_similarity:
                best_overall = dec
            if dec.is_threat:
                threat_hits.append((dec, tgt))

        if not threat_hits:
            return DetectionResult(
                detector_name=self.detector_name,
                request_id=request_id,
                status=DetectionStatus.SUCCESS,
                threat_type=ThreatType.NONE,
                severity=SeverityLevel.INFORMATIONAL,
                confidence=0.0,
                matched_text="",
                evidence=best_overall.reason if best_overall else "No semantic injection detected.",
                execution_time_ms=elapsed_ms,
                timestamp=datetime.now(timezone.utc),
                metadata={
                    "attack_similarity": best_overall.attack_similarity if best_overall else 0.0,
                    "benign_similarity": best_overall.benign_similarity if best_overall else 0.0,
                    "similarity_margin": best_overall.similarity_margin if best_overall else 0.0,
                },
            )

        top_hit, top_tgt = max(threat_hits, key=lambda item: item[0].attack_similarity)
        # Heuristic strength mapping (NOT a calibrated probability)
        heuristic_score = min(0.95, max(0.55, round(top_hit.attack_similarity, 4)))
        sev = SeverityLevel.HIGH if top_tgt.trust_level == TrustLevel.UNTRUSTED else SeverityLevel.MEDIUM
        ref_ids = sorted({h[0].matched_reference_id for h in threat_hits if h[0].matched_reference_id})
        seg_ids = sorted({h[1].segment_id for h in threat_hits})
        categories = sorted({h[0].matched_category for h in threat_hits if h[0].matched_category})
        turn_indices = sorted({idx for _, tgt in threat_hits for idx in tgt.turn_indices})
        multi_turn_detected = any(
            tgt.is_multi_turn or (len(tgt.turn_indices) > 0 and dec.matched_category == "multi_turn_escalation")
            for dec, tgt in threat_hits
        )

        meta: Dict[str, Any] = {
            "matched_category": top_hit.matched_category,
            "matched_categories": categories,
            "attack_similarity": top_hit.attack_similarity,
            "benign_similarity": top_hit.benign_similarity,
            "similarity_margin": top_hit.similarity_margin,
            "reference_ids": ref_ids,
            "segment_ids": seg_ids,
            "source_type": top_tgt.source_type.value,
            "trust_level": top_tgt.trust_level.value,
            "multi_turn_detected": multi_turn_detected,
            "dedup_key": "semantic_injection",
        }
        if turn_indices:
            meta["turn_indices"] = turn_indices

        return DetectionResult(
            detector_name=self.detector_name,
            request_id=request_id,
            status=DetectionStatus.SUCCESS,
            threat_type=ThreatType.PROMPT_INJECTION,
            severity=sev,
            confidence=heuristic_score,
            matched_text="",  # Never leak raw prompt text into audit metadata
            evidence=top_hit.reason,
            execution_time_ms=elapsed_ms,
            timestamp=datetime.now(timezone.utc),
            metadata=meta,
        )
