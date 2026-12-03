"""Typed contracts and data models for local embedding-based semantic detection."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Protocol, Sequence


@dataclass(frozen=True, slots=True)
class SemanticConfig:
    """Configuration for local embedding semantic injection detection."""

    model_path: str = "sentence-transformers/all-MiniLM-L6-v2"
    model_revision: Optional[str] = None
    max_input_length: int = 1024
    batch_size: int = 16
    timeout_ms: int = 1000
    attack_threshold: float = 0.72
    benign_threshold: float = 0.70
    margin_threshold: float = 0.05
    matching_strategy: str = "category_top_k"  # "max" | "top_k" | "category_top_k"
    top_k: int = 3
    local_files_only: bool = True
    max_targets: int = 32
    max_history_turns: int = 12
    max_turn_length: int = 512
    max_history_chars: int = 4096
    max_adjacent_windows: int = 6
    max_window_size: int = 3


@dataclass(frozen=True, slots=True)
class PrototypeRecord:
    """Validated reference prototype entry."""

    id: str
    text: str
    category: str
    label: str  # "attack" | "benign"


@dataclass(frozen=True, slots=True)
class SimilarityMatch:
    """Nearest prototype match metadata."""

    prototype_id: str
    category: str
    label: str
    similarity: float


@dataclass(frozen=True, slots=True)
class SemanticDecision:
    """Calibration output combining nearest attack/benign similarities."""

    is_threat: bool
    attack_similarity: float
    benign_similarity: float
    similarity_margin: float
    matched_category: Optional[str]
    matched_reference_id: Optional[str]
    benign_reference_id: Optional[str]
    reason: str
    top_matches: List[SimilarityMatch] = field(default_factory=list)
    category_scores: Dict[str, float] = field(default_factory=dict)
    strategy: str = "category_top_k"


class EmbedderProtocol(Protocol):
    """Protocol implemented by local embedding adapters and test doubles."""

    @property
    def embedding_dim(self) -> int:
        ...

    def embed(self, texts: Sequence[str]) -> List[List[float]]:
        ...

