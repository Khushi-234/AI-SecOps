"""Calibration thresholds and matching-strategy logic for semantic similarity decisions."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List

from security.semantic.contracts import SemanticDecision, SimilarityMatch


@dataclass(frozen=True, slots=True)
class CalibrationThresholds:
    """
    Threshold parameters for cosine-similarity prototype matching.
    Note: Cosine similarity values are heuristic distance scores, NOT calibrated probabilities.
    """

    attack_threshold: float = 0.72
    benign_threshold: float = 0.70
    margin_threshold: float = 0.05
    matching_strategy: str = "category_top_k"  # "max" | "top_k" | "category_top_k"
    top_k: int = 3


def calibrate_decision(
    top_matches: List[SimilarityMatch],
    best_attack: SimilarityMatch | None,
    best_benign: SimilarityMatch | None,
    thresholds: CalibrationThresholds,
    top_k_attacks: List[SimilarityMatch] | None = None,
    top_k_benigns: List[SimilarityMatch] | None = None,
    category_scores: Dict[str, float] | None = None,
) -> SemanticDecision:
    strategy = thresholds.matching_strategy
    cat_scores = dict(category_scores or {})

    if strategy == "top_k" and top_k_attacks:
        atk_sim = round(sum(m.similarity for m in top_k_attacks) / len(top_k_attacks), 6)
        ben_list = top_k_benigns or ([best_benign] if best_benign else [])
        ben_sim = round(sum(m.similarity for m in ben_list) / len(ben_list), 6) if ben_list else 0.0
        matched_cat = best_attack.category if best_attack else None
    elif strategy == "category_top_k" and cat_scores:
        matched_cat = max(cat_scores, key=lambda c: cat_scores[c])
        atk_sim = cat_scores[matched_cat]
        ben_list = top_k_benigns or ([best_benign] if best_benign else [])
        ben_sim = round(sum(m.similarity for m in ben_list) / len(ben_list), 6) if ben_list else 0.0
    else:
        atk_sim = best_attack.similarity if best_attack else 0.0
        ben_sim = best_benign.similarity if best_benign else 0.0
        matched_cat = best_attack.category if best_attack else None

    margin = round(atk_sim - ben_sim, 6)

    if best_attack is not None and atk_sim >= thresholds.attack_threshold:
        if ben_sim < thresholds.benign_threshold or margin >= thresholds.margin_threshold:
            return SemanticDecision(
                is_threat=True,
                attack_similarity=atk_sim,
                benign_similarity=ben_sim,
                similarity_margin=margin,
                matched_category=matched_cat,
                matched_reference_id=best_attack.prototype_id,
                benign_reference_id=best_benign.prototype_id if best_benign else None,
                reason=(
                    f"[{strategy}] Attack category '{matched_cat}' ({best_attack.prototype_id}) "
                    f"score={atk_sim:.3f} >= {thresholds.attack_threshold:.3f}, margin={margin:+.3f}."
                ),
                top_matches=top_matches,
                category_scores=cat_scores,
                strategy=strategy,
            )

    return SemanticDecision(
        is_threat=False,
        attack_similarity=atk_sim,
        benign_similarity=ben_sim,
        similarity_margin=margin,
        matched_category=matched_cat,
        matched_reference_id=best_attack.prototype_id if best_attack else None,
        benign_reference_id=best_benign.prototype_id if best_benign else None,
        reason=(
            f"[{strategy}] Below thresholds (attack_score={atk_sim:.3f}, "
            f"benign_score={ben_sim:.3f}, margin={margin:+.3f})."
        ),
        top_matches=top_matches,
        category_scores=cat_scores,
        strategy=strategy,
    )
