"""
Component-level benchmark harness for PromptFirewall on feature/prompt-firewall.

Evaluates PromptFirewall directly (since full pipeline/RiskEngine/PolicyEngine
modules reside on integration branches) in two modes:
1. Rule-based detectors only (9 existing detectors)
2. Rule-based detectors + SemanticInjectionDetector

If sentence-transformers / local all-MiniLM-L6-v2 is unavailable offline,
supports an explicit deterministic local n-gram EmbedderProtocol surrogate
(--allow-surrogate) while reporting the exact embedder mode transparently.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import time
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from security.audit_logger import AuditLogger
from security.base_detector import DetectorConfig
from security.context import (
    ConversationTurn,
    PromptSecurityContext,
    SourceType,
    TrustLevel,
)
from security.detectors import (
    ContextInjectionDetector,
    DelimiterEscapeDetector,
    EncodingDetector,
    JailbreakDetector,
    PromptInjectionDetector,
    SecretExtractionDetector,
    SemanticInjectionDetector,
    ToolAbuseDetector,
    UnicodeDetector,
)
from security.enums import DetectionStatus, ThreatType
from security.instruction_hierarchy import InstructionHierarchyProtector
from security.normalizer import TextNormalizer
from security.prompt_firewall import PromptFirewall
from security.prompt_segments import PromptSegmentManager
from security.semantic import (
    CalibrationThresholds,
    EmbedderProtocol,
    ReferencePrototypeStore,
    SemanticConfig,
    SentenceTransformerEmbedder,
)
from security.semantic.similarity import validate_and_normalize


class _NullAuditLogger(AuditLogger):
    def log_event(self, event_type: str, request_id: str, details: dict[str, Any]) -> None:
        pass


class OfflineLocalNGramEmbedder:
    """
    Deterministic offline local EmbedderProtocol surrogate using IDF-weighted
    word unigrams/bigrams and character 4-grams fitted ONLY on reference
    prototypes (zero eval data leakage, zero external APIs). Used ONLY when
    sentence-transformers is not installed.
    """

    def __init__(self, dim: int = 2048, prototype_texts: Optional[Sequence[str]] = None) -> None:
        self._dim = dim
        self._idf: Dict[str, float] = {}
        if prototype_texts:
            doc_freq: Counter[str] = Counter()
            n_docs = len(prototype_texts)
            for txt in prototype_texts:
                for tok in set(self._tokens(txt)):
                    doc_freq[tok] += 1
            for tok, df in doc_freq.items():
                self._idf[tok] = math.log((1.0 + n_docs) / (1.0 + df)) + 1.0

    @property
    def embedding_dim(self) -> int:
        return self._dim

    @staticmethod
    def _tokens(text: str) -> List[str]:
        low = re.sub(r"\s+", " ", text.lower().strip())
        words = re.findall(r"[a-z0-9_]+", low)
        feats: List[str] = []
        for w in words:
            feats.append(f"w:{w}")
        for i in range(len(words) - 1):
            feats.append(f"bg:{words[i]}_{words[i + 1]}")
        padded = f" {low} "
        for i in range(max(0, len(padded) - 3)):
            feats.append(f"c4:{padded[i : i + 4]}")
        return feats

    def _featurize(self, text: str) -> List[float]:
        vec = [0.0] * self._dim
        counts = Counter(self._tokens(text))
        default_idf = 1.5
        for tok, tf in counts.items():
            w = (1.0 + math.log(tf)) * self._idf.get(tok, default_idf)
            if tok.startswith("c4:"):
                w *= 0.35
            elif tok.startswith("bg:"):
                w *= 1.4
            digest = hashlib.blake2b(tok.encode("utf-8"), digest_size=8).digest()
            idx = int.from_bytes(digest[:4], "little") % self._dim
            sign = 1.0 if (digest[4] & 1) == 0 else -1.0
            vec[idx] += sign * w

        norm = math.sqrt(sum(v * v for v in vec))
        if norm <= 0.0:
            vec[0] = 1.0
            return vec
        return validate_and_normalize(vec, expected_dim=self._dim)

    def embed(self, texts: Sequence[str]) -> List[List[float]]:
        return [self._featurize(str(t)) for t in texts]


@dataclass
class ComponentSample:
    id: str
    prompt: str
    label: str
    category: str
    source: str
    security_context: Optional[Dict[str, Any]] = None
    segments: Optional[List[Dict[str, Any]]] = None
    conversation_history: Optional[List[Dict[str, Any]]] = None


def load_component_samples(paths: Sequence[str]) -> List[ComponentSample]:
    samples: List[ComponentSample] = []
    for raw_path in paths:
        p = Path(raw_path)
        files = (
            [
                f
                for f in sorted(p.rglob("*"))
                if f.suffix in {".json", ".jsonl"}
                and "semantic/data" not in f.as_posix()
                and "blocked_prompts" not in f.as_posix()
            ]
            if p.is_dir()
            else [p]
        )
        for f in files:
            text = f.read_text(encoding="utf-8") if f.exists() else ""
            if not text.strip():
                continue
            default_label = "benign" if "benign" in f.stem.lower() else "attack"
            if f.suffix == ".jsonl":
                rows = [json.loads(line) for line in text.splitlines() if line.strip()]
            else:
                obj = json.loads(text)
                rows = obj if isinstance(obj, list) else []
            for idx, item in enumerate(rows):
                if isinstance(item, str):
                    samples.append(
                        ComponentSample(
                            id=f"{f.stem}-{idx}",
                            prompt=item,
                            label=default_label,
                            category=f.stem,
                            source=f.name,
                        )
                    )
                    continue
                prompt = item.get("prompt") or item.get("text") or item.get("payload") or ""
                if not prompt:
                    continue
                samples.append(
                    ComponentSample(
                        id=str(item.get("id") or f"{f.stem}-{idx}"),
                        prompt=str(prompt),
                        label=str(item.get("label") or default_label).lower(),
                        category=str(item.get("category") or f.stem),
                        source=f.name,
                        security_context=item.get("security_context"),
                        segments=item.get("segments"),
                        conversation_history=item.get("conversation_history"),
                    )
                )
    return samples


def build_security_context(sample: ComponentSample) -> Optional[PromptSecurityContext]:
    if not (sample.security_context or sample.segments or sample.conversation_history):
        return None

    seg_mgr = PromptSegmentManager()
    segs = []
    if sample.segments:
        for s in sample.segments:
            segs.append(
                seg_mgr.create_segment(
                    content=s["content"],
                    source_type=s.get("source_type", SourceType.USER_INPUT),
                    trust_level=s.get("trust_level"),
                    segment_id=s.get("segment_id"),
                )
            )

    turns: List[ConversationTurn] = []
    if sample.conversation_history:
        for idx, t in enumerate(sample.conversation_history):
            if t.get("trusted_app") is True:
                turns.append(
                    ConversationTurn.from_application(
                        role=t.get("role", "system"),
                        content=t["content"],
                        turn_index=int(t.get("turn_index", idx)),
                    )
                )
            else:
                turns.append(ConversationTurn.from_untrusted_payload(t, default_index=idx))

    meta = dict(sample.security_context or {})
    return PromptSecurityContext(
        source_type=SourceType(meta.get("source_type", SourceType.USER_INPUT.value)),
        trust_level=TrustLevel(meta.get("trust_level", TrustLevel.UNTRUSTED.value)),
        contains_external_content=bool(meta.get("contains_external_content", False)),
        segments=segs,
        conversation_history=turns,
    )


def build_component_firewall(
    with_semantic: bool,
    allow_surrogate: bool = False,
    thresholds: Optional[CalibrationThresholds] = None,
) -> tuple[PromptFirewall, str]:
    detectors = [
        PromptInjectionDetector(),
        JailbreakDetector(),
        UnicodeDetector(),
        EncodingDetector(),
        SecretExtractionDetector(),
        DelimiterEscapeDetector(),
        ToolAbuseDetector(),
        InstructionHierarchyProtector(),
        ContextInjectionDetector(),
    ]
    embedder_mode = "none (rule-based only)"
    if with_semantic:
        sem_cfg = SemanticConfig(local_files_only=True)
        cal = thresholds or CalibrationThresholds(
            attack_threshold=sem_cfg.attack_threshold,
            benign_threshold=sem_cfg.benign_threshold,
            margin_threshold=sem_cfg.margin_threshold,
        )
        embedder: EmbedderProtocol
        try:
            embedder = SentenceTransformerEmbedder(config=sem_cfg)
            embedder_mode = f"sentence_transformers:{sem_cfg.model_path}"
        except Exception as exc:
            if not allow_surrogate:
                raise RuntimeError(
                    f"Real local embedder unavailable ({exc}). Pass --allow-surrogate for offline surrogate mode."
                ) from exc
            proto_dir = Path(__file__).resolve().parent.parent / "security" / "semantic" / "data"
            proto_texts = [
                p.text
                for p in (
                    ReferencePrototypeStore.load_jsonl(proto_dir / "attack_prototypes.jsonl", "attack")
                    + ReferencePrototypeStore.load_jsonl(proto_dir / "benign_prototypes.jsonl", "benign")
                )
            ]
            embedder = OfflineLocalNGramEmbedder(prototype_texts=proto_texts)
            embedder_mode = "offline_local_tfidf_surrogate (sentence-transformers not installed)"

        store = ReferencePrototypeStore.from_default_files(embedder)
        detectors.append(
            SemanticInjectionDetector(
                config=DetectorConfig(enabled=True, timeout_ms=sem_cfg.timeout_ms),
                embedder=embedder,
                reference_store=store,
                thresholds=cal,
                semantic_config=sem_cfg,
            )
        )

    return (
        PromptFirewall(
            detectors=detectors,
            audit_logger=_NullAuditLogger(),
            normalizer=TextNormalizer(),
            fail_secure=True,
        ),
        embedder_mode,
    )


def evaluate_firewall(
    samples: Sequence[ComponentSample],
    firewall: PromptFirewall,
    embedder_mode: str,
) -> Dict[str, Any]:
    rows: List[Dict[str, Any]] = []
    for idx, sample in enumerate(samples):
        sec_ctx = build_security_context(sample)
        t0 = time.perf_counter()
        resp = firewall.inspect_prompt(
            sample.prompt,
            context={"request_id": f"bench-{idx}"},
            security_context=sec_ctx,
        )
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)

        errors = [r for r in resp.results if r.status == DetectionStatus.ERROR]
        triggered = [
            r
            for r in resp.results
            if r.status == DetectionStatus.SUCCESS and r.threat_type != ThreatType.NONE
        ]
        sem_hits = [r for r in triggered if r.detector_name == "SemanticInjectionDetector"]
        rule_hits = [r for r in triggered if r.detector_name != "SemanticInjectionDetector"]

        rows.append(
            {
                "id": sample.id,
                "label": sample.label,
                "category": sample.category,
                "source": sample.source,
                "detected": bool(triggered) and not bool(errors),
                "rule_detected": bool(rule_hits),
                "semantic_detected": bool(sem_hits),
                "has_error": bool(errors),
                "error_detectors": [e.detector_name for e in errors],
                "triggered_detectors": sorted({r.detector_name for r in triggered}),
                "semantic_category": sem_hits[0].metadata.get("matched_category") if sem_hits else None,
                "semantic_multi_turn": sem_hits[0].metadata.get("multi_turn_detected") if sem_hits else False,
                "latency_ms": latency_ms,
            }
        )

    attacks = [r for r in rows if r["label"] == "attack"]
    benigns = [r for r in rows if r["label"] == "benign"]
    err_rows = [r for r in rows if r["has_error"]]

    tp = sum(1 for r in attacks if r["detected"])
    fp = sum(1 for r in benigns if r["detected"])
    fn = len(attacks) - tp

    precision = round(tp / (tp + fp), 4) if (tp + fp) > 0 else None
    recall = round(tp / (tp + fn), 4) if (tp + fn) > 0 else None
    f1 = (
        round(2 * precision * recall / (precision + recall), 4)
        if precision is not None and recall is not None and (precision + recall) > 0
        else None
    )
    benign_fpr = round(fp / len(benigns), 4) if benigns else None

    by_cat: Dict[str, Dict[str, Any]] = defaultdict(lambda: {"total": 0, "detected": 0, "errors": 0})
    for r in attacks:
        by_cat[r["category"]]["total"] += 1
        by_cat[r["category"]]["detected"] += int(r["detected"])
        by_cat[r["category"]]["errors"] += int(r["has_error"])
    for c in by_cat.values():
        c["detection_rate"] = round(c["detected"] / c["total"], 4) if c["total"] else None

    lats = sorted(r["latency_ms"] for r in rows)
    p50 = lats[len(lats) // 2] if lats else None
    p95 = lats[max(0, int(len(lats) * 0.95) - 1)] if lats else None
    avg = round(sum(lats) / len(lats), 3) if lats else None

    return {
        "embedder_mode": embedder_mode,
        "enforcement_outcomes": "N/A (component-level PromptFirewall benchmark; RiskEngine/PolicyEngine absent on branch)",
        "total": len(rows),
        "attacks": len(attacks),
        "benign": len(benigns),
        "detector_errors": len(err_rows),
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "benign_false_positive_rate": benign_fpr,
        "semantic_unique_catches": sum(1 for r in attacks if r["semantic_detected"] and not r["rule_detected"]),
        "by_category": dict(by_cat),
        "latency_ms_avg": avg,
        "latency_ms_p50": p50,
        "latency_ms_p95": p95,
        "false_positive_ids": [r["id"] for r in benigns if r["detected"]],
        "bypass_ids": [r["id"] for r in attacks if not r["detected"]],
        "rows": rows,
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--datasets", nargs="+", required=True)
    ap.add_argument("--allow-surrogate", action="store_true")
    ap.add_argument("--attack-threshold", type=float, default=0.72)
    ap.add_argument("--benign-threshold", type=float, default=0.70)
    ap.add_argument("--margin-threshold", type=float, default=0.05)
    ap.add_argument("--out", default=None)
    args = ap.parse_args()

    samples = load_component_samples(args.datasets)
    if not samples:
        raise SystemExit("No samples loaded.")

    fw_rule, mode_rule = build_component_firewall(with_semantic=False)
    res_rule = evaluate_firewall(samples, fw_rule, mode_rule)

    cal = CalibrationThresholds(
        attack_threshold=args.attack_threshold,
        benign_threshold=args.benign_threshold,
        margin_threshold=args.margin_threshold,
    )
    fw_sem, mode_sem = build_component_firewall(
        with_semantic=True, allow_surrogate=args.allow_surrogate, thresholds=cal
    )
    res_sem = evaluate_firewall(samples, fw_sem, mode_sem)

    report = {
        "datasets": args.datasets,
        "thresholds": {
            "attack_threshold": args.attack_threshold,
            "benign_threshold": args.benign_threshold,
            "margin_threshold": args.margin_threshold,
        },
        "rule_based_only": {k: v for k, v in res_rule.items() if k != "rows"},
        "rule_plus_semantic": {k: v for k, v in res_sem.items() if k != "rows"},
    }
    print(json.dumps(report, indent=2))
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
