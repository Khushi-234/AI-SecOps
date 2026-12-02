"""Vector normalization and cosine similarity utilities with top-k and category matching."""

from __future__ import annotations

import math
from collections import defaultdict
from typing import Dict, List, Sequence, Tuple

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
    top_matches, best_atk, best_ben, _, _, _ = match_prototypes_detailed(
        query_vec=query_vec,
        prototypes=prototypes,
        prototype_vectors=prototype_vectors,
        top_k=top_k,
    )
    return top_matches, best_atk, best_ben


def match_prototypes_detailed(
    query_vec: Sequence[float],
    prototypes: Sequence[PrototypeRecord],
    prototype_vectors: Sequence[Sequence[float]],
    top_k: int = 3,
) -> Tuple[
    List[SimilarityMatch],
    SimilarityMatch | None,
    SimilarityMatch | None,
    List[SimilarityMatch],
    List[SimilarityMatch],
    Dict[str, float],
]:
    """Returns top matches, best attack/benign, top-k attack/benign lists, and category scores."""
    if len(prototypes) != len(prototype_vectors):
        raise ValueError("Prototypes and prototype_vectors length mismatch.")
    if not prototypes:
        raise ValueError("Prototype store cannot be empty.")

    norm_q = validate_and_normalize(query_vec, expected_dim=len(prototype_vectors[0]))
    all_matches: List[SimilarityMatch] = []
    attack_matches: List[SimilarityMatch] = []
    benign_matches: List[SimilarityMatch] = []
    cat_sims: Dict[str, List[float]] = defaultdict(list)

    for proto, pvec in zip(prototypes, prototype_vectors):
        sim = sum(x * y for x, y in zip(norm_q, pvec))
        sim = round(max(-1.0, min(1.0, sim)), 6)
        m = SimilarityMatch(
            prototype_id=proto.id,
            category=proto.category,
            label=proto.label,
            similarity=sim,
        )
        all_matches.append(m)
        if proto.label == "attack":
            attack_matches.append(m)
            cat_sims[proto.category].append(sim)
        elif proto.label == "benign":
            benign_matches.append(m)

    all_matches.sort(key=lambda item: item.similarity, reverse=True)
    attack_matches.sort(key=lambda item: item.similarity, reverse=True)
    benign_matches.sort(key=lambda item: item.similarity, reverse=True)

    k = max(1, top_k)
    category_scores: Dict[str, float] = {}
    for cat, sims in cat_sims.items():
        sims_sorted = sorted(sims, reverse=True)[:k]
        category_scores[cat] = round(sum(sims_sorted) / len(sims_sorted), 6)

    best_attack = attack_matches[0] if attack_matches else None
    best_benign = benign_matches[0] if benign_matches else None
    return all_matches[:k], best_attack, best_benign, attack_matches[:k], benign_matches[:k], category_scores
