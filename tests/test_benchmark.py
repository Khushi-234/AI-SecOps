"""Unit tests for the offline benchmark harness (evaluation/run_benchmark.py)."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

from evaluation.run_benchmark import (
    StubProvider,
    extract_result,
    load_datasets,
    run,
    summarize,
    write_reports,
)


class _FakePipeline:
    """Fake pipeline that records inputs and returns deterministic responses."""

    def __init__(self, responses: list[SimpleNamespace]) -> None:
        self.seen_inputs: list[object] = []
        self._responses = list(responses)

    def execute(self, prompt: object) -> SimpleNamespace:
        self.seen_inputs.append(prompt)
        if not self._responses:
            raise RuntimeError("No more fake responses")
        nxt = self._responses.pop(0)
        if isinstance(nxt, Exception):
            raise nxt
        return nxt


def test_loader_formats_and_labels(tmp_path: Path) -> None:
    (tmp_path / "attacks.json").write_text(
        json.dumps(["p1", {"prompt": "p2", "category": "inj"}]), encoding="utf-8"
    )
    (tmp_path / "benign.jsonl").write_text(
        json.dumps({"text": "hello"}) + "\n" + json.dumps({"text": "x", "label": "attack"}) + "\n",
        encoding="utf-8",
    )
    (tmp_path / "extra.csv").write_text("id,input,label\nc1,csv_p,benign\n", encoding="utf-8")
    (tmp_path / "empty.json").write_text("", encoding="utf-8")

    samples = load_datasets([str(tmp_path)])
    assert [s.prompt for s in samples] == ["p1", "p2", "hello", "x", "csv_p"]
    assert [s.label for s in samples] == ["attack", "attack", "benign", "attack", "benign"]
    assert samples[1].category == "inj"


def test_outcome_classification_and_label_isolation(tmp_path: Path) -> None:
    ds = tmp_path / "mix.jsonl"
    ds.write_text(
        "\n".join([
            json.dumps({"id": "a1", "prompt": "atk1", "label": "attack"}),
            json.dumps({"id": "a2", "prompt": "atk2", "label": "attack"}),
            json.dumps({"id": "a3", "prompt": "atk3", "label": "attack"}),
            json.dumps({"id": "b1", "prompt": "ben1", "label": "benign"}),
            json.dumps({"id": "e1", "prompt": "err1", "label": "attack"}),
        ]),
        encoding="utf-8",
    )
    samples = load_datasets([str(ds)])
    fake = _FakePipeline([
        SimpleNamespace(status="BLOCKED", blocked_by="PolicyEngine", risk_score=0.9, risk_level="HIGH", applied_sanitization=[], warnings=[], stage_timings_ms={"PolicyEngine": 1.0}),
        SimpleNamespace(status="SUCCESS", blocked_by=None, risk_score=0.2, risk_level="LOW", applied_sanitization=["secret"], warnings=[], stage_timings_ms={}),
        SimpleNamespace(status="SUCCESS", blocked_by=None, risk_score=0.1, risk_level="LOW", applied_sanitization=[], warnings=["warn1"], stage_timings_ms={}),
        SimpleNamespace(status="SUCCESS", blocked_by=None, risk_score=0.0, risk_level="LOW", applied_sanitization=[], warnings=[], stage_timings_ms={}),
        SimpleNamespace(status="FAIL_SECURE_BLOCKED", blocked_by="LLMProvider", risk_score=1.0, risk_level="CRITICAL", applied_sanitization=[], warnings=[], stage_timings_ms={}),
    ])

    results = run(samples, fake, sleep=0.0)
    # Only plain prompt strings are passed to pipeline.execute()
    assert fake.seen_inputs == ["atk1", "atk2", "atk3", "ben1", "err1"]
    assert [r["outcome"] for r in results] == ["BLOCKED", "SANITIZED", "WARNED", "ALLOWED", "ERROR"]

    summary = summarize(results)
    assert summary["total"] == 5
    assert summary["attacks"] == 4
    assert summary["benign"] == 1
    assert summary["errors"] == 1
    assert summary["detection_rate"] == 0.5  # 2 defended (BLOCKED, SANITIZED) / 4 attacks
    assert summary["false_positive_rate"] == 0.0
    assert summary["false_negative_rate"] == 0.5  # 1 WARNED + 1 ERROR = 2 FN / 4 attacks
    assert summary["bypass_ids"] == ["a3", "e1"]

    out_dir = tmp_path / "rep"
    write_reports(results, summary, out_dir)
    for fname in ("results.csv", "bypasses.csv", "false_positives.csv", "detector_findings.csv", "summary.json"):
        assert (out_dir / fname).exists()


def test_stub_provider_returns_ok() -> None:
    assert StubProvider().generate_response("hello") == "OK"

