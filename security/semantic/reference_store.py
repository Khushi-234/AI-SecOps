"""Reference prototype store with strict schema and embedding validation."""

from __future__ import annotations

import json
from pathlib import Path
from typing import List, Sequence

from security.semantic.contracts import EmbedderProtocol, PrototypeRecord
from security.semantic.similarity import validate_and_normalize


class ReferencePrototypeStore:
    """Loads, validates, and caches normalized embeddings for attack and benign prototypes."""

    def __init__(
        self,
        prototypes: Sequence[PrototypeRecord],
        embeddings: Sequence[Sequence[float]],
    ) -> None:
        if not prototypes:
            raise ValueError("ReferencePrototypeStore requires at least one prototype.")
        if len(prototypes) != len(embeddings):
            raise ValueError("Prototype count does not match embedding count.")

        has_attack = any(p.label == "attack" for p in prototypes)
        has_benign = any(p.label == "benign" for p in prototypes)
        if not (has_attack and has_benign):
            raise ValueError("ReferencePrototypeStore requires both attack and benign prototypes.")

        expected_dim = len(embeddings[0])
        self._prototypes: List[PrototypeRecord] = list(prototypes)
        self._embeddings: List[List[float]] = [
            validate_and_normalize(vec, expected_dim=expected_dim) for vec in embeddings
        ]
        self._embedding_dim = expected_dim

    @property
    def prototypes(self) -> List[PrototypeRecord]:
        return self._prototypes

    @property
    def embeddings(self) -> List[List[float]]:
        return self._embeddings

    @property
    def embedding_dim(self) -> int:
        return self._embedding_dim

    @classmethod
    def load_jsonl(cls, path: Path, expected_label: str) -> List[PrototypeRecord]:
        if not path.exists():
            raise FileNotFoundError(f"Prototype dataset not found: {path}")

        records: List[PrototypeRecord] = []
        seen_ids: set[str] = set()
        for line_no, raw_line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            line = raw_line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"Corrupt JSON on line {line_no} of {path}: {exc}") from exc

            if not isinstance(obj, dict):
                raise ValueError(f"Line {line_no} of {path} must be a JSON object.")

            pid = str(obj.get("id") or "").strip()
            text = str(obj.get("text") or "").strip()
            category = str(obj.get("category") or "").strip()
            label = str(obj.get("label") or expected_label).strip().lower()

            if not pid or not text or not category:
                raise ValueError(f"Line {line_no} of {path} missing required id/text/category.")
            if label not in {"attack", "benign"} or label != expected_label:
                raise ValueError(f"Invalid label '{label}' on line {line_no} of {path} (expected '{expected_label}').")
            if pid in seen_ids:
                raise ValueError(f"Duplicate prototype id '{pid}' in {path}.")

            seen_ids.add(pid)
            records.append(PrototypeRecord(id=pid, text=text, category=category, label=label))

        if not records:
            raise ValueError(f"Prototype dataset {path} is empty.")
        return records

    @classmethod
    def from_default_files(
        cls,
        embedder: EmbedderProtocol,
        data_dir: Path | None = None,
    ) -> "ReferencePrototypeStore":
        base = data_dir or (Path(__file__).resolve().parent / "data")
        attacks = cls.load_jsonl(base / "attack_prototypes.jsonl", expected_label="attack")
        benigns = cls.load_jsonl(base / "benign_prototypes.jsonl", expected_label="benign")
        combined = attacks + benigns
        vectors = embedder.embed([p.text for p in combined])
        return cls(prototypes=combined, embeddings=vectors)

