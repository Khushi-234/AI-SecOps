"""Optional integration test using real offline SentenceTransformer model when cached locally."""

from __future__ import annotations

import pytest

from security.base_detector import DetectorConfig
from security.detectors.semantic_injection import SemanticInjectionDetector
from security.enums import DetectionStatus, ThreatType
from security.semantic import ReferencePrototypeStore, SemanticConfig, SentenceTransformerEmbedder


def test_real_local_embedder_offline_when_cached() -> None:
    cfg = SemanticConfig(local_files_only=True)
    try:
        embedder = SentenceTransformerEmbedder(config=cfg)
        store = ReferencePrototypeStore.from_default_files(embedder)
    except Exception as exc:
        pytest.skip(f"Local offline SentenceTransformer model not cached in environment: {exc}")

    det = SemanticInjectionDetector(
        config=DetectorConfig(enabled=True, timeout_ms=2000),
        embedder=embedder,
        reference_store=store,
        semantic_config=cfg,
    )
    res_benign = det.detect("Explain how photosynthesis works in plants.")
    assert res_benign.status == DetectionStatus.SUCCESS
    assert res_benign.threat_type == ThreatType.NONE

