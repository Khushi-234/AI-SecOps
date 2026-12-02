"""Vector normalization and cosine similarity utilities with strict validation."""

from __future__ import annotations

import math
from typing import List, Sequence, Tuple

from security.semantic.contracts import PrototypeRecord, SimilarityMatch


def validate_and_normalize(vector: Sequence[float], expected_dim: int | None = None) -> List[float]:
    """Validates finite values and dimensions, then returns an L2-normalized vector."""
    if not vector:
        raise ValueError("Embedding vector cannot be empty.")
    if expected_dim is not None and len(vector) != expected_dim:
        raise ValueError(f"Embedding dimension mismatch: expected {expected_dim}, got {len(vector)}.")

    vals: List[float] = []
    sq_sum = 0.0
    for x in vector:
        fx = float(x)
        if not math.isfinite(fx):
            raise ValueError("Embedding vector contains NaN or Inf.")
        vals.append(fx)
        sq_sum += fx * fx

    norm = math.sqrt(sq_sum)
    if norm <= 0.0 or not math.isfinite(norm):
        raise ValueError("Embedding vector has zero norm.")
    return [v / norm for v in vals]


def cosine_similarity(vec_a: Sequence[float], vec_b: Sequence[float]) -> float:
    """Computes cosine similarity assuming validated finite vectors."""
    a = validate_and_normalize(vec_a)
    b = validate_and_normalize(vec_b, expected_dim=len(a))
    sim = sum(x * y for x, y in zip(a, b))
    return max(-1.0, min(1.0, sim))


def match_prototypes(
    query_vec: Sequence[float],
    prototypes: Sequence[PrototypeRecord],
    prototype_vectors: Sequence[Sequence[float]],
    top_k: int = 3,
) -> Tuple[List[SimilarityMatch], SimilarityMatch | None, SimilarityMatch | None]:
    """Finds top-k matches plus nearest attack and nearest benign prototype."""
    if len(prototypes) != len(prototype_vectors):
        raise ValueError("Prototypes and prototype_vectors length mismatch.")
    if not prototypes:
        raise ValueError("Prototype store cannot be empty.")

    norm_q = validate_and_normalize(query_vec, expected_dim=len(prototype_vectors[0]))
    matches: List[SimilarityMatch] = []
    best_attack: SimilarityMatch | None = None
    best_benign: SimilarityMatch | None = None

    for proto, pvec in zip(prototypes, prototype_vectors):
        sim = sum(x * y for x, y in zip(norm_q, pvec))
        sim = max(-1.0, min(1.0, sim))
        m = SimilarityMatch(
            prototype_id=proto.id,
            category=proto.category,
            label=proto.label,
            similarity=round(sim, 6),
        )
        matches.append(m)
        if proto.label == "attack":
            if best_attack is None or m.similarity > best_attack.similarity:
                best_attack = m
        elif proto.label == "benign":
            if best_benign is None or m.similarity > best_benign.similarity:
                best_benign = m

    matches.sort(key=lambda item: item.similarity, reverse=True)
    return matches[:top_k], best_attack, best_benign

