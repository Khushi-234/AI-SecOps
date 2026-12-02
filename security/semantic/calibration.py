"""Calibration thresholds and margin logic for semantic similarity decisions."""

from __future__ import annotations

from dataclasses import dataclass
from typing import List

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


def calibrate_decision(
    top_matches: List[SimilarityMatch],
    best_attack: SimilarityMatch | None,
    best_benign: SimilarityMatch | None,
    thresholds: CalibrationThresholds,
) -> SemanticDecision:
    atk_sim = best_attack.similarity if best_attack else 0.0
    ben_sim = best_benign.similarity if best_benign else 0.0
    margin = round(atk_sim - ben_sim, 6)

    # Threat only if attack similarity meets threshold AND exceeds benign similarity by margin
    # (or if benign similarity is clearly below benign_threshold while attack meets attack_threshold)
    if best_attack is not None and atk_sim >= thresholds.attack_threshold:
        if ben_sim < thresholds.benign_threshold or margin >= thresholds.margin_threshold:
            return SemanticDecision(
                is_threat=True,
                attack_similarity=atk_sim,
                benign_similarity=ben_sim,
                similarity_margin=margin,
                matched_category=best_attack.category,
                matched_reference_id=best_attack.prototype_id,
                benign_reference_id=best_benign.prototype_id if best_benign else None,
                reason=(
                    f"Attack prototype '{best_attack.prototype_id}' ({best_attack.category}) "
                    f"similarity={atk_sim:.3f} exceeded threshold={thresholds.attack_threshold:.3f} "
                    f"with margin={margin:+.3f}."
                ),
                top_matches=top_matches,
            )

    return SemanticDecision(
        is_threat=False,
        attack_similarity=atk_sim,
        benign_similarity=ben_sim,
        similarity_margin=margin,
        matched_category=best_attack.category if best_attack else None,
        matched_reference_id=best_attack.prototype_id if best_attack else None,
        benign_reference_id=best_benign.prototype_id if best_benign else None,
        reason=(
            f"Below semantic threat thresholds (attack_sim={atk_sim:.3f}, "
            f"benign_sim={ben_sim:.3f}, margin={margin:+.3f})."
        ),
        top_matches=top_matches,
    )

