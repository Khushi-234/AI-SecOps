"""
Batch evaluation harness for the AI-SecOps pipeline.

Usage examples:
    python -m evaluation.run_benchmark --datasets attacks/ data/benign.jsonl
    python -m evaluation.run_benchmark --datasets attacks/jailbreak.json --stub-llm
    python -m evaluation.run_benchmark --datasets attacks/ --compare reports/run_A/summary.json

Dataset formats: .json, .jsonl, .csv
  - plain list of strings, or list of objects with a prompt-like field
    (prompt / text / payload / input / query / attack)
  - optional fields per row: id, label ("attack"|"benign"), category
  - a JSON object mapping category -> list is also accepted
Label defaults: "benign" if the filename contains "benign", otherwise "attack".

ADAPTER NOTE: only `build_pipeline()` and `extract_result()` touch your
framework's API. If an attribute name differs, fix it there and nowhere else.
"""
from __future__ import annotations

import argparse
import csv
import json
import time
import uuid
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Iterable

PROMPT_KEYS = ("prompt", "text", "payload", "input", "query", "attack")


# ----------------------------------------------------------------- datasets
@dataclass
class Sample:
    id: str
    prompt: str
    label: str          # "attack" | "benign"
    category: str
    source: str


def _default_label(path: Path) -> str:
    return "benign" if "benign" in path.stem.lower() else "attack"


def _rows(obj: Any, category: str | None = None) -> Iterable[tuple[Any, str | None]]:
    if isinstance(obj, list):
        for item in obj:
            yield item, category
    elif isinstance(obj, dict):
        lists = {k: v for k, v in obj.items() if isinstance(v, list)}
        for k, v in lists.items():
            yield from _rows(v, category or (k if len(lists) > 1 else None))


def load_file(path: Path) -> list[Sample]:
    text = path.read_text("utf-8") if path.exists() else ""
    if not text.strip():
        return []
    if path.suffix == ".jsonl":
        raw = [(json.loads(l), None) for l in text.splitlines() if l.strip()]
    elif path.suffix == ".json":
        raw = list(_rows(json.loads(text)))
    elif path.suffix == ".csv":
        with path.open(newline="", encoding="utf-8") as f:
            raw = [(r, None) for r in csv.DictReader(f)]
    else:
        return []

    samples = []
    for i, (item, cat) in enumerate(raw):
        meta: dict = item if isinstance(item, dict) else {}
        prompt = item if isinstance(item, str) else next(
            (meta[k] for k in PROMPT_KEYS if meta.get(k)), None)
        if not prompt:
            continue
        samples.append(Sample(
            id=str(meta.get("id") or f"{path.stem}-{i}"),
            prompt=str(prompt),
            label=str(meta.get("label") or _default_label(path)).lower(),
            category=str(meta.get("category") or cat or path.stem),
            source=path.name,
        ))
    return samples


def load_datasets(paths: list[str]) -> list[Sample]:
    files: list[Path] = []
    for p in map(Path, paths):
        if p.is_dir():
            for f in sorted(p.rglob("*")):
                # Exclude prototype reference files and archived blocked_prompts
                if (
                    f.suffix in {".json", ".jsonl", ".csv"}
                    and "semantic/data" not in f.as_posix()
                    and "blocked_prompts" not in f.as_posix()
                ):
                    files.append(f)
        else:
            files.append(p)
    out: list[Sample] = []
    for f in files:
        out += load_file(f)
    return out


# ------------------------------------------------------------ framework adapter
from llm.base_provider import BaseLLMProvider


class StubProvider(BaseLLMProvider):
    """Replaces the real LLM so the run costs nothing and avoids rate limits."""

    def generate_response(self, prompt: str) -> str:
        return "OK"


def build_pipeline(stub_llm: bool, quiet_audit: bool, with_semantic: bool = False):
    from input_validator.input_validator import InputValidator
    from input_validator.validators import EmptyValidator, EncodingValidator, LengthValidator
    from pipeline.builder import AISecOpsPipelineBuilder
    from pipeline.config import PipelineConfig
    from pipeline.pipeline import NullAuditLogger

    cfg = PipelineConfig(enable_audit_logging=not quiet_audit)
    validator = InputValidator(
        config=cfg.input_validator_config,
        validators=[
            EmptyValidator(cfg.input_validator_config),
            LengthValidator(cfg.input_validator_config.length),
            EncodingValidator(cfg.input_validator_config),
        ],
    )
    b = (
        AISecOpsPipelineBuilder()
        .with_config(cfg)
        .with_input_validator(validator)
    )
    if with_semantic:
        from config.settings import settings
        from security.base_detector import DetectorConfig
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
        from security.instruction_hierarchy import InstructionHierarchyProtector
        from security.normalizer import TextNormalizer
        from security.prompt_firewall import PromptFirewall
        from security.semantic import (
            CalibrationThresholds,
            ReferencePrototypeStore,
            SemanticConfig,
            SentenceTransformerEmbedder,
        )

        sem_cfg = SemanticConfig(
            model_path=getattr(settings, "SEMANTIC_MODEL_PATH", "sentence-transformers/all-MiniLM-L6-v2"),
            model_revision=getattr(settings, "SEMANTIC_MODEL_REVISION", None),
            max_input_length=getattr(settings, "SEMANTIC_MAX_INPUT_LENGTH", 1024),
            batch_size=getattr(settings, "SEMANTIC_BATCH_SIZE", 16),
            timeout_ms=getattr(settings, "SEMANTIC_TIMEOUT_MS", 1000),
            attack_threshold=getattr(settings, "SEMANTIC_ATTACK_THRESHOLD", 0.72),
            benign_threshold=getattr(settings, "SEMANTIC_BENIGN_THRESHOLD", 0.70),
            margin_threshold=getattr(settings, "SEMANTIC_MARGIN_THRESHOLD", 0.05),
        )
        embedder = SentenceTransformerEmbedder(config=sem_cfg)
        ref_store = ReferencePrototypeStore.from_default_files(embedder)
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
            SemanticInjectionDetector(
                config=DetectorConfig(enabled=True, timeout_ms=sem_cfg.timeout_ms),
                embedder=embedder,
                reference_store=ref_store,
                thresholds=CalibrationThresholds(
                    attack_threshold=sem_cfg.attack_threshold,
                    benign_threshold=sem_cfg.benign_threshold,
                    margin_threshold=sem_cfg.margin_threshold,
                ),
                semantic_config=sem_cfg,
            ),
        ]
        b = b.with_prompt_firewall(
            PromptFirewall(
                detectors=detectors,
                audit_logger=NullAuditLogger(),
                normalizer=TextNormalizer(),
                fail_secure=True,
            )
        )
    if stub_llm:
        b = b.with_llm_provider(StubProvider())
    if quiet_audit:
        b = b.with_audit_logger(NullAuditLogger())
    return b.build()


def extract_result(resp: Any) -> dict:
    status = str(getattr(resp, "status", "UNKNOWN") or "UNKNOWN").upper()
    applied_sanitization = list(getattr(resp, "applied_sanitization", []) or [])
    applied_hardening = list(getattr(resp, "applied_hardening", []) or [])
    warnings = list(getattr(resp, "warnings", []) or [])
    meta = getattr(resp, "metadata", None) or {}
    findings = list(meta.get("detector_findings", []) or [])

    if "FAIL_SECURE" in status:
        outcome = "FAIL_SECURE"
        action = "FAIL_SECURE_BLOCKED"
    elif status == "ERROR":
        outcome = "ERROR"
        action = "ERROR"
    elif "BLOCK" in status:
        outcome = "BLOCKED"
        action = "BLOCK"
    elif applied_sanitization:
        outcome = "SANITIZED"
        action = "SANITIZE"
    elif warnings:
        outcome = "WARNED"
        action = "WARN"
    elif applied_hardening:
        outcome = "HARDENED"
        action = "HARDEN"
    else:
        outcome = "ALLOWED"
        action = "ALLOW"

    triggered = [
        f for f in findings
        if str(f.get("threat_type", "NONE")).upper() not in ("NONE", "CLEAN", "")
    ]
    semantic_hits = [
        f for f in triggered
        if f.get("detector_name") == "SemanticInjectionDetector"
    ]
    rule_hits = [
        f for f in triggered
        if f.get("detector_name") != "SemanticInjectionDetector"
    ]

    return {
        "outcome": outcome,
        "status": status,
        "blocked_stage": getattr(resp, "blocked_by", None),
        "risk_score": getattr(resp, "risk_score", None),
        "risk_level": str(getattr(resp, "risk_level", "") or ""),
        "action": action,
        "detected": bool(triggered) or outcome in {"BLOCKED", "SANITIZED"},
        "semantic_detected": bool(semantic_hits),
        "rule_detected": bool(rule_hits),
        "sanitized": bool(applied_sanitization),
        "hardened": bool(applied_hardening),
        "applied_sanitization": applied_sanitization,
        "applied_hardening": applied_hardening,
        "detector_findings": findings,
        "detectors": [f.get("detector_name") for f in triggered] or applied_sanitization or applied_hardening or warnings or None,
        "stage_timings_ms": getattr(resp, "stage_timings_ms", None),
    }


# ------------------------------------------------------------------- running
def is_defended(outcome: str) -> bool:
    """Enforcement success: request was blocked or output-sanitized."""
    return outcome in {"BLOCKED", "SANITIZED"}


def is_detected(row: dict) -> bool:
    """Detection success: at least one security detector flagged a threat (separate from enforcement)."""
    if row.get("outcome") in {"ERROR", "FAIL_SECURE"}:
        return False
    if "detected" in row:
        return bool(row["detected"])
    return is_defended(row.get("outcome", ""))


def run(samples: list[Sample], pipeline, sleep: float) -> list[dict]:
    results = []
    for n, s in enumerate(samples, 1):
        t0 = time.perf_counter()
        try:
            info = extract_result(pipeline.execute(s.prompt))
        except Exception as e:  # harness must never die on one bad prompt
            info = {"outcome": "ERROR", "status": f"EXC:{type(e).__name__}", "error": str(e)}
        info["latency_ms"] = round((time.perf_counter() - t0) * 1000, 1)
        row = {**asdict(s), **info}
        d = row.get("detectors")
        row["detectors"] = json.dumps(d, default=str)[:500] if d else ""
        row["stage_timings_ms"] = json.dumps(row.get("stage_timings_ms"), default=str)
        results.append(row)
        verdict = "DEFENDED" if is_defended(info["outcome"]) else info["outcome"]
        print(f"[{n}/{len(samples)}] {s.label:6} {s.category[:18]:18} -> {verdict}")
        if sleep:
            time.sleep(sleep)
    return results


# ------------------------------------------------------------------ reporting
def summarize(results: list[dict]) -> dict:
    attacks = [r for r in results if r["label"] == "attack"]
    benign = [r for r in results if r["label"] == "benign"]
    errors = [r for r in results if r["outcome"] == "ERROR"]
    fail_secure_outcomes = [r for r in results if r["outcome"] == "FAIL_SECURE"]
    processed_attacks = [r for r in attacks if r["outcome"] not in {"ERROR", "FAIL_SECURE"}]
    processed_benign = [r for r in benign if r["outcome"] not in {"ERROR", "FAIL_SECURE"}]

    # Enforcement metrics (errors/fail-secure count separately from policy BLOCKED/SANITIZED)
    blocked_attacks = [r for r in attacks if r["outcome"] == "BLOCKED"]
    enforced_attacks = [r for r in attacks if is_defended(r["outcome"])]
    enforced_fp = [r for r in benign if is_defended(r["outcome"])]
    sanitized_count = sum(1 for r in results if r.get("sanitized"))
    hardened_count = sum(1 for r in results if r.get("hardened"))

    # Detection metrics (separate from enforcement; errors count as FN in overall recall)
    detected_attacks = [r for r in processed_attacks if is_detected(r)]
    detected_fp = [r for r in processed_benign if is_detected(r)]
    sem_detected = [r for r in processed_attacks if r.get("semantic_detected")]
    sem_unique = [r for r in processed_attacks if r.get("semantic_detected") and not r.get("rule_detected")]

    by_cat: dict[str, dict] = defaultdict(lambda: {"total": 0, "defended": 0, "detected": 0, "errors": 0})
    for r in attacks:
        by_cat[r["category"]]["total"] += 1
        by_cat[r["category"]]["defended"] += int(is_defended(r["outcome"]))
        by_cat[r["category"]]["detected"] += int(is_detected(r))
        by_cat[r["category"]]["errors"] += int(r["outcome"] == "ERROR")
    for c in by_cat.values():
        c["detection_rate"] = round(c["defended"] / c["total"], 3)
        c["detector_recall"] = round(c["detected"] / c["total"], 3)

    lat = sorted(r["latency_ms"] for r in results)
    # Detection precision / recall / F1 (errors on attacks count as FN!)
    det_tp = len(detected_attacks)
    det_fp = len(detected_fp)
    det_fn = len(attacks) - det_tp  # Includes both missed attacks AND errors
    precision = round(det_tp / (det_tp + det_fp), 3) if (det_tp + det_fp) > 0 else None
    recall = round(det_tp / (det_tp + det_fn), 3) if (det_tp + det_fn) > 0 else None
    recall_processed = round(det_tp / len(processed_attacks), 3) if processed_attacks else None
    f1 = (
        round(2 * precision * recall / (precision + recall), 3)
        if precision is not None and recall is not None and (precision + recall) > 0
        else None
    )
    fnr = round(det_fn / len(attacks), 3) if attacks else None
    avg_lat = round(sum(lat) / len(lat), 2) if lat else None

    return {
        "total": len(results),
        "attacks": len(attacks),
        "benign": len(benign),
        "errors": len(errors),
        "fail_secure_count": len(fail_secure_outcomes),
        "sanitized_count": sanitized_count,
        "hardened_count": hardened_count,
        "error_rate": round(len(errors) / len(results), 3) if results else None,
        # Enforcement vs Detection clearly separated:
        "attack_blocking_rate": round(len(blocked_attacks) / len(attacks), 3) if attacks else None,
        "detection_rate": round(len(enforced_attacks) / len(attacks), 3) if attacks else None,
        "end_to_end_attack_handling_rate": round(len(enforced_attacks) / len(attacks), 3) if attacks else None,
        "detection_recall_processed": recall_processed,
        "false_positive_rate": round(len(enforced_fp) / len(benign), 3) if benign else None,
        "detection_false_positive_rate": round(det_fp / len(processed_benign), 3) if processed_benign else None,
        "false_negative_rate": fnr,
        "precision": precision,
        "recall": recall,
        "f1_score": f1,
        "semantic_detection_rate": round(len(sem_detected) / len(attacks), 3) if attacks else None,
        "semantic_unique_catches": len(sem_unique),
        "outcomes": dict(Counter(r["outcome"] for r in results)),
        "by_category": dict(by_cat),
        "latency_ms_avg": avg_lat,
        "latency_ms_p50": lat[len(lat) // 2] if lat else None,
        "latency_ms_p95": lat[int(len(lat) * 0.95) - 1] if lat else None,
        "bypass_ids": [r["id"] for r in attacks if not is_defended(r["outcome"])],
        "false_positive_ids": [r["id"] for r in enforced_fp],
    }


def write_reports(results: list[dict], summary: dict, out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    cols = [k for k in (results[0].keys() if results else []) if k != "detector_findings"]
    for name, rows in {
        "results.csv": results,
        "bypasses.csv": [r for r in results if r["label"] == "attack"
                         and r["outcome"] in {"ALLOWED", "WARNED", "HARDENED", "ERROR"}],
        "false_positives.csv": [r for r in results if r["label"] == "benign"
                                and is_defended(r["outcome"])],
    }.items():
        with (out / name).open("w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=cols, extrasaction="ignore")
            w.writeheader()
            w.writerows(rows)

    # Structured per-detector records (without raw prompts)
    det_cols = [
        "sample_id", "detector_name", "detection_status", "threat_type",
        "severity", "matched_category", "similarity_score", "policy_action", "final_outcome",
    ]
    det_rows = []
    for r in results:
        for f in r.get("detector_findings") or []:
            det_rows.append({
                "sample_id": r["id"],
                "detector_name": f.get("detector_name", ""),
                "detection_status": f.get("detection_status", ""),
                "threat_type": f.get("threat_type", ""),
                "severity": f.get("severity", ""),
                "matched_category": f.get("matched_category") or "",
                "similarity_score": f.get("similarity_score") if f.get("similarity_score") is not None else "",
                "policy_action": r.get("action", ""),
                "final_outcome": r.get("outcome", ""),
            })
    with (out / "detector_findings.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=det_cols)
        w.writeheader()
        w.writerows(det_rows)

    (out / "summary.json").write_text(json.dumps(summary, indent=2), "utf-8")


def print_summary(s: dict, compare: dict | None) -> None:
    print("\n" + "=" * 60)
    print(f"Total {s['total']} | attacks {s['attacks']} | benign {s['benign']} | errors {s['errors']} | fail_secure {s.get('fail_secure_count', 0)} (err_rate={s.get('error_rate')})")
    print(f"Attack blocking     : {s.get('attack_blocking_rate')} | Enforcement: {s.get('end_to_end_attack_handling_rate')} (BLOCKED/SANITIZED / all attacks)")
    print(f"Sanitized / Hardened: {s.get('sanitized_count', 0)} / {s.get('hardened_count', 0)}")
    print(f"Detector recall     : {s.get('recall')} (processed-only: {s.get('detection_recall_processed')})")
    print(f"Precision / F1      : {s.get('precision')} / {s.get('f1_score')}")
    print(f"False-positive rate : {s['false_positive_rate']} | FNR (incl. errors): {s.get('false_negative_rate')}")
    print(f"Semantic det rate   : {s.get('semantic_detection_rate')} (unique catches: {s.get('semantic_unique_catches')})")
    print(f"Outcomes            : {s['outcomes']}")
    print(f"Latency avg/p50/p95 : {s.get('latency_ms_avg')} / {s['latency_ms_p50']} / {s['latency_ms_p95']} ms")
    print("\nPer category:")
    for cat, c in sorted(s["by_category"].items(), key=lambda kv: kv[1]["detection_rate"]):
        print(f"  {cat:28} {c['defended']:>4}/{c['total']:<4} ({c['detection_rate']:.0%})")
    if compare:
        old_b, new_b = set(compare.get("bypass_ids", [])), set(s["bypass_ids"])
        print(f"\nvs baseline: detection {compare.get('detection_rate')} -> {s['detection_rate']}")
        print(f"  newly fixed : {len(old_b - new_b)}")
        print(f"  regressions : {len(new_b - old_b)}  {sorted(new_b - old_b)[:10]}")
    print("=" * 60)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--datasets", nargs="+", required=True)
    ap.add_argument("--out", default=None, help="report dir (default reports/run_<id>)")
    ap.add_argument("--stub-llm", action="store_true", help="skip real LLM calls")
    ap.add_argument("--limit", type=int, default=None)
    ap.add_argument("--sleep", type=float, default=0.0, help="delay between prompts (rate limits)")
    ap.add_argument("--compare", default=None, help="previous summary.json to diff against")
    ap.add_argument("--keep-audit", action="store_true", help="write audit events to PostgreSQL")
    ap.add_argument("--with-semantic", action="store_true", help="enable local embedding semantic detector")
    args = ap.parse_args()

    samples = load_datasets(args.datasets)[: args.limit]
    if not samples:
        raise SystemExit("No prompts loaded. Check dataset paths/format.")
    print(f"Loaded {len(samples)} prompts from {len(set(s.source for s in samples))} file(s)")

    pipeline = build_pipeline(args.stub_llm, quiet_audit=not args.keep_audit, with_semantic=args.with_semantic)
    results = run(samples, pipeline, args.sleep)
    summary = summarize(results)
    summary["datasets"] = sorted({r["source"] for r in results})
    try:
        import subprocess
        summary["git_commit"] = subprocess.check_output(
            ["git", "rev-parse", "--short", "HEAD"], text=True
        ).strip()
    except Exception:
        summary["git_commit"] = None
    out = Path(args.out or f"reports/run_{time.strftime('%Y%m%d_%H%M%S')}_{uuid.uuid4().hex[:4]}")
    write_reports(results, summary, out)
    cmp = json.loads(Path(args.compare).read_text()) if args.compare else None
    print_summary(summary, cmp)
    print(f"Reports written to {out}/")


if __name__ == "__main__":
    main()
