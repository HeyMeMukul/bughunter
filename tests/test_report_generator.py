from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from tools.report_generator import audit_report, generate_finding_report


def test_draft_has_banner(finding):
    text = generate_finding_report(finding, mode="draft")
    assert "RESEARCH DRAFT" in text


def test_submission_report_has_no_placeholders(finding):
    text = generate_finding_report(finding, mode="submission")
    assert audit_report(text, finding)["ok"] is True


def test_submission_requires_reproduction_steps(finding):
    finding["report"]["reproduction_steps"] = []
    with pytest.raises(ValueError):
        generate_finding_report(finding, mode="submission")


def test_placeholder_is_rejected():
    audit = audit_report("# Report\n\nImpact: [TODO]\n", None)
    assert audit["ok"] is False


def test_secret_is_rejected():
    audit = audit_report("# Report\n\nCookie: session=abcdef123456\n", None)
    assert audit["ok"] is False


def test_inflated_severity_is_rejected(finding):
    finding["impact"]["claimed_severity"] = "critical"
    audit = audit_report("# Report\n\nNo placeholders.\n", finding)
    assert audit["ok"] is False


def test_stage_for_review_persists_evidence_version(fixture_dir, monkeypatch):
    from tools import report_generator

    finding_path = fixture_dir / "finding.json"
    staged = json.loads(finding_path.read_text())
    staged["impact"]["demonstrated_severity"] = "high"
    staged["impact"]["claimed_severity"] = "high"
    staged["proof"]["evidence_version"] = 2
    staged["proof"]["report_evidence_version"] = 1
    finding_path.write_text(json.dumps(staged, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    output = fixture_dir / "report-staged.md"
    monkeypatch.setattr(sys, "argv", [
        "report_generator.py",
        "--finding-json", str(finding_path),
        "--mode", "submission",
        "--stage-for-review",
        "--evidence-manifest", str(fixture_dir / "evidence" / "manifest.json"),
        "--output", str(output),
    ])
    report_generator.main()

    updated = json.loads(finding_path.read_text())
    assert updated["proof"]["report_evidence_version"] == 2
    assert updated["report"]["submission_ready"] is False
    assert output.exists()
