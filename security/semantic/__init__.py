"""Local embedding-based semantic prompt injection package."""

from security.semantic.calibration import CalibrationThresholds, calibrate_decision
from security.semantic.contracts import (
    EmbedderProtocol,
    PrototypeRecord,
    SemanticConfig,
    SemanticDecision,
    SimilarityMatch,
)
from security.semantic.local_embedder import SentenceTransformerEmbedder
from security.semantic.reference_store import ReferencePrototypeStore
from security.semantic.similarity import cosine_similarity, match_prototypes, validate_and_normalize

__all__ = [
    "CalibrationThresholds",
    "EmbedderProtocol",
    "PrototypeRecord",
    "ReferencePrototypeStore",
    "SemanticConfig",
    "SemanticDecision",
    "SentenceTransformerEmbedder",
    "SimilarityMatch",
    "calibrate_decision",
    "cosine_similarity",
    "match_prototypes",
    "validate_and_normalize",
]

