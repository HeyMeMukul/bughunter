from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import rea_evidence_check as rec  # noqa: E402

EV = "ev_" + "a" * 64


def _write(tmp_path: Path, name: str, text: str) -> Path:
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return path


def test_markdown_rea_with_evidence(tmp_path):
    path = _write(tmp_path, "result.md", f"REA analyze_web_bundle {EV}\n")
    ok, why = rec.check(path)
    assert ok and "1 evidence" in why


def test_markdown_rea_without_evidence(tmp_path):
    path = _write(tmp_path, "result.md", "REA analyze_web_bundle\n")
    ok, why = rec.check(path)
    assert not ok and "no ev_" in why


def test_markdown_without_rea_claim(tmp_path):
    path = _write(tmp_path, "result.md", "plain HTTP authz result\n")
    ok, why = rec.check(path)
    assert ok and "no REA claim" in why


def test_typed_used_requires_evidence(tmp_path):
    good = _write(
        tmp_path,
        "good.json",
        json.dumps({"phase": 3, "rea_status": "used", "rea_evidence": [EV]}),
    )
    bad = _write(
        tmp_path,
        "bad.json",
        json.dumps({"phase": 3, "rea_status": "used", "rea_evidence": []}),
    )
    assert rec.check(good)[0]
    ok, why = rec.check(bad)
    assert not ok and "without rea_evidence" in why


def test_typed_degraded_requires_reason(tmp_path):
    good = _write(
        tmp_path,
        "good.json",
        json.dumps({"phase": 3, "rea_status": "degraded", "rea_degradation": "JADX OOM; apktool fallback"}),
    )
    bad = _write(
        tmp_path,
        "bad.json",
        json.dumps({"phase": 3, "rea_status": "degraded"}),
    )
    assert rec.check(good)[0]
    ok, why = rec.check(bad)
    assert not ok and "without rea_degradation" in why


def test_typed_not_applicable(tmp_path):
    path = _write(tmp_path, "na.json", json.dumps({"phase": 3, "rea_status": "not_applicable"}))
    assert rec.check(path)[0]


def test_require_typed_flag(tmp_path):
    path = _write(tmp_path, "legacy.json", json.dumps({"phase": 3, "verdict": "NEGATIVE"}))
    assert rec.check(path, require_typed=False)[0]
    ok, why = rec.check(path, require_typed=True)
    assert not ok and "no rea_status" in why


def test_markdown_documented_degradation(tmp_path):
    path = _write(
        tmp_path,
        "degraded.md",
        "REA analyze_web_bundle\nrea_status: degraded\n"
        "rea_degradation: JADX OOM; apktool/baksmali fallback; no call-graph claims\n",
    )
    assert rec.check(path)[0]


def test_markdown_degraded_without_reason(tmp_path):
    path = _write(tmp_path, "degraded.md", "REA analyze_web_bundle\nrea_status: degraded\n")
    ok, why = rec.check(path)
    assert not ok and "without a rea_degradation reason" in why
