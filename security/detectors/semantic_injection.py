"""
SemanticInjectionDetector — Local embedding-based semantic prompt injection detector.

Supports:
1. Local embedding similarity via EmbedderProtocol + ReferencePrototypeStore + CalibrationThresholds.
2. Backward-compatible custom SemanticAnalyzer callable.
3. Segment-level provenance (skipping trusted system_context without external content).
4. Hard bounded timeout & strict validation (NaN, dimension mismatch -> DetectionStatus.ERROR).
5. Never stores raw prompts in audit metadata and never treats similarity as calibrated probability.
"""

from __future__ import annotations

import concurrent.futures
import time
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple

from security.base_detector import BaseDetector, DetectorConfig
from security.context import PromptSecurityContext, SourceType, TrustLevel
from security.enums import DetectionStatus, SeverityLevel, ThreatType
from security.models import DetectionResult
from security.semantic.calibration import CalibrationThresholds, calibrate_decision
from security.semantic.contracts import EmbedderProtocol, SemanticConfig, SemanticDecision
from security.semantic.reference_store import ReferencePrototypeStore
from security.semantic.similarity import match_prototypes_detailed

SemanticAnalyzer = Callable[[str, dict[str, Any] | None], Tuple[bool, float, str]]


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

    def _collect_segments(
        self, prompt: str, context: dict[str, Any] | None
    ) -> List[Tuple[str, SourceType, TrustLevel, bool, str]]:
        sec_ctx = context.get("security_context") if context else None
        if not isinstance(sec_ctx, PromptSecurityContext):
            sec_ctx = PromptSecurityContext()

        segments = context.get("segments") if context else None
        preprocessed = context.get("preprocessed") if context else None
        targets: List[Tuple[str, SourceType, TrustLevel, bool, str]] = []

        if segments:
            for seg in segments:
                ext = getattr(seg, "contains_external_content", False) or sec_ctx.contains_external_content
                targets.append((
                    str(seg.content),
                    seg.source_type,
                    seg.trust_level,
                    ext,
                    str(getattr(seg, "segment_id", "seg")),
                ))
        else:
            ext = sec_ctx.contains_external_content or sec_ctx.source_type in {
                SourceType.RETRIEVED_DOCUMENT,
                SourceType.WEBPAGE,
                SourceType.FILE,
                SourceType.TOOL_OUTPUT,
            }
            targets.append((prompt, sec_ctx.source_type, sec_ctx.trust_level, ext, "user-1"))

        if preprocessed and getattr(preprocessed, "decoded_candidates", None):
            for cand in preprocessed.decoded_candidates:
                targets.append((
                    cand.decoded_text,
                    SourceType.USER_INPUT,
                    TrustLevel.UNTRUSTED,
                    True,
                    f"decoded:{cand.encoding}",
                ))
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
            (text, src, trust, seg_id)
            for text, src, trust, ext, seg_id in targets
            if not (src == SourceType.SYSTEM_CONTEXT and trust == TrustLevel.TRUSTED and not ext)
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

        texts = [t[0] for t in active_targets]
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
        threat_hits: List[Tuple[SemanticDecision, SourceType, TrustLevel, str]] = []
        best_overall: SemanticDecision | None = None
        for dec, (_, src, trust, seg_id) in zip(decisions, active_targets):
            if best_overall is None or dec.attack_similarity > best_overall.attack_similarity:
                best_overall = dec
            if dec.is_threat:
                threat_hits.append((dec, src, trust, seg_id))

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

        top_hit, top_src, top_trust, _ = max(threat_hits, key=lambda item: item[0].attack_similarity)
        # Heuristic strength mapping (NOT a calibrated probability)
        heuristic_score = min(0.95, max(0.55, round(top_hit.attack_similarity, 4)))
        sev = SeverityLevel.HIGH if top_trust == TrustLevel.UNTRUSTED else SeverityLevel.MEDIUM
        ref_ids = sorted({h[0].matched_reference_id for h in threat_hits if h[0].matched_reference_id})
        seg_ids = sorted({h[3] for h in threat_hits})
        categories = sorted({h[0].matched_category for h in threat_hits if h[0].matched_category})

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
            metadata={
                "matched_category": top_hit.matched_category,
                "matched_categories": categories,
                "attack_similarity": top_hit.attack_similarity,
                "benign_similarity": top_hit.benign_similarity,
                "similarity_margin": top_hit.similarity_margin,
                "reference_ids": ref_ids,
                "segment_ids": seg_ids,
                "source_type": top_src.value,
                "trust_level": top_trust.value,
                "dedup_key": "semantic_injection",
            },
        )
