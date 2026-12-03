"""Local-only SentenceTransformer embedding adapter (offline, no runtime downloads)."""

from __future__ import annotations

import os
from typing import List, Sequence

from security.semantic.contracts import SemanticConfig
from security.semantic.similarity import validate_and_normalize


class SentenceTransformerEmbedder:
    """
    Wraps sentence_transformers.SentenceTransformer in strict offline mode.
    Models are loaded once at initialization; never downloaded during requests.
    """

    def __init__(self, config: SemanticConfig | None = None) -> None:
        self.config = config or SemanticConfig()
        if not self.config.model_path or not str(self.config.model_path).strip():
            raise ValueError("SemanticConfig.model_path must be a non-empty local path or model identifier.")
        if self.config.local_files_only:
            os.environ["HF_HUB_OFFLINE"] = "1"
            os.environ["TRANSFORMERS_OFFLINE"] = "1"

        try:
            from sentence_transformers import SentenceTransformer
        except ImportError as exc:
            raise RuntimeError(
                "sentence-transformers is required for local semantic detection."
            ) from exc

        kwargs: dict[str, object] = {"local_files_only": self.config.local_files_only}
        if self.config.model_revision:
            kwargs["revision"] = self.config.model_revision

        self._model = SentenceTransformer(self.config.model_path, **kwargs)
        dim = self._model.get_sentence_embedding_dimension()
        if not isinstance(dim, int) or dim <= 0:
            raise ValueError(f"Invalid embedding dimension reported by model: {dim}")
        self._embedding_dim = dim

    @property
    def embedding_dim(self) -> int:
        return self._embedding_dim

    def embed(self, texts: Sequence[str]) -> List[List[float]]:
        if not texts:
            return []
        bounded = [str(t)[: self.config.max_input_length] for t in texts]
        vectors = self._model.encode(
            bounded,
            batch_size=self.config.batch_size,
            normalize_embeddings=True,
            show_progress_bar=False,
        )
        return [
            validate_and_normalize(list(map(float, vec)), expected_dim=self._embedding_dim)
            for vec in vectors
        ]

