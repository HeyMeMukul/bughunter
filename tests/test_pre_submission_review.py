from __future__ import annotations

import json
from pathlib import Path

import pytest

import tools.pre_submission_review as review


def _verdicts(*, eligibility: bool = True, impact: bool = True, reproduction: bool = True) -> str:
    values = {
        "eligibility": eligibility,
        "poc_remote": True,
        "reproduction": reproduction,
        "impact_measured": impact,
        "consolidation": True,
        "version_current": True,
        "ban_risk": True,
    }
    return json.dumps([
        {
            "check": check,
            "pass": values[check],
            "rule": f"rule for {check}",
            "reason": f"reason for {check}",
            "fix": "" if values[check] else f"fix {check}",
        }
        for check in review.CHECKS
    ])


def fake_reviewer(user: str) -> str:
    if "Username enumeration" in user:
        return _verdicts(eligibility=False)
    if "The application is vulnerable to IDOR" in user and "POST /search" not in user:
        return _verdicts(impact=False)
    return _verdicts()


def strict_reviewer(user: str) -> str:
    if "Username enumeration" in user:
        return _verdicts(eligibility=False)
    if "The application is vulnerable to IDOR" in user and "POST /search" not in user:
        return _verdicts(impact=False)
    return _verdicts(reproduction=False)


def always_pass(user: str) -> str:
    return _verdicts()


def _rules() -> dict:
    return json.loads(Path("tests/fixtures/pre_submission/review_rules.json").read_text())


def test_valid_rules():
    assert review.validate_rules(_rules()) == []


def test_missing_accepted_classes():
    rules = _rules()
    rules["accepted_classes"] = []
    errors = review.validate_rules(rules)
    assert any("accepted_classes" in error for error in errors)


def test_parse_verdicts_rejects_missing_check():
    payload = json.dumps([
        {"check": "eligibility", "pass": True, "rule": "r", "reason": "x"}
    ])
    with pytest.raises(review.ReviewError, match="missing checks"):
        review.parse_verdicts(payload)


def test_parse_verdicts_rejects_non_boolean():
    payload = _verdicts().replace('"pass": true', '"pass": "yes"', 1)
    with pytest.raises(review.ReviewError, match="boolean"):
        review.parse_verdicts(payload)


def test_battery_accepts_a_reviewer_that_fails_the_wrong_reports():
    review.battery(fake_reviewer, _rules())


def test_battery_rejects_an_always_pass_reviewer():
    with pytest.raises(review.ReviewError, match="battery FAILED"):
        review.battery(always_pass, _rules())


def test_self_review_is_refused():
    with pytest.raises(review.ReviewError, match="refusing"):
        review.review(
            "# SQL injection\n\nPOST /search with q=' OR 1=1-- returns rows.",
            _rules(),
            reviewer_model="same-model",
            reviewer=fake_reviewer,
            subject_model="same-model",
        )


def test_review_ready():
    report_text = Path("tests/fixtures/bola_confirmed/report.md").read_text()
    document = review.review(report_text, _rules(), "reviewer", fake_reviewer)
    assert document["submit_ready"] is True
    assert document["failed_checks"] == []
    assert len(document["verdicts"]) == len(review.CHECKS)
    assert document["report_hash"] == review.report_hash(report_text)


def test_review_reports_gaps():
    report_text = Path("tests/fixtures/bola_confirmed/report.md").read_text()
    document = review.review(report_text, _rules(), "reviewer", strict_reviewer)
    assert document["submit_ready"] is False
    assert [item["check"] for item in document["failed_checks"]] == ["reproduction"]


def test_dry_run_cli(tmp_path):
    rules_path = tmp_path / "rules.json"
    rules_path.write_text(json.dumps(_rules()))
    report_path = tmp_path / "report.md"
    report_path.write_text("# Report\n\nPOST /search with q=' OR 1=1-- returns rows.\n")
    code = review.main(["--report", str(report_path), "--rules", str(rules_path), "--dry-run"])
    assert code == 0


def test_missing_reviewer_configuration_fails_closed(tmp_path, monkeypatch):
    rules_path = tmp_path / "rules.json"
    rules_path.write_text(json.dumps(_rules()))
    report_path = tmp_path / "report.md"
    report_path.write_text("# Report\n\nPOST /search with q=' OR 1=1-- returns rows.\n")
    for name in ("REVIEW_API", "REVIEW_MODEL", "PRE_SUBMISSION_REVIEW_API", "PRE_SUBMISSION_REVIEW_MODEL"):
        monkeypatch.delenv(name, raising=False)
    code = review.main(["--report", str(report_path), "--rules", str(rules_path)])
    assert code == 3


def test_cli_writes_verdict(tmp_path, monkeypatch):
    rules_path = tmp_path / "rules.json"
    rules_path.write_text(json.dumps(_rules()))
    report_path = tmp_path / "report.md"
    report_path.write_text(Path("tests/fixtures/bola_confirmed/report.md").read_text())
    out_path = tmp_path / "review.json"
    monkeypatch.setattr(review, "_reviewer_from_env", lambda timeout: fake_reviewer)
    monkeypatch.setenv("REVIEW_MODEL", "reviewer")
    code = review.main([
        "--report", str(report_path),
        "--rules", str(rules_path),
        "--out", str(out_path),
    ])
    assert code == 0
    document = json.loads(out_path.read_text())
    assert document["submit_ready"] is True
    assert document["report_hash"] == review.report_hash(report_path.read_text())
