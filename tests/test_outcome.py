from __future__ import annotations

import json
from pathlib import Path

from tools import outcome


def _finding(path: Path, finding_id: str, *, state: str, severity: str = "high",
             program: str = "example", false_positive: bool = False) -> None:
    data = json.loads(Path("tests/fixtures/bola_confirmed/finding.json").read_text())
    data["finding_id"] = finding_id
    data["lifecycle"]["state"] = state
    data["impact"]["demonstrated_severity"] = severity
    data["impact"]["claimed_severity"] = severity
    data["program"] = program
    if false_positive:
        data["proof"]["verification_status"] = "false_positive"
    (path / f"{finding_id}.json").write_text(json.dumps(data))


def _result(path: Path, result_id: str, *, task_id: str, verdict: str, finding_id: str = "") -> None:
    data = {
        "result_id": result_id,
        "task_id": task_id,
        "hypothesis_id": "HYP-007",
        "phase": 3,
        "target_asset": "https://api.example.com/v1/invoices/8842",
        "scope_hash": "sha256:fixture",
        "session_checked": True,
        "request_count": 3,
        "request_cap": 30,
        "security_property": "object ownership",
        "proof_oracle": "bola_cross_account_data_match",
        "oracle_result": {"passed": verdict == "CONFIRMED"},
        "verdict": verdict,
        "evidence_refs": ["evidence/response-001.raw"] if verdict == "CONFIRMED" else [],
        "coverage_entries": [{
            "surface": "https://api.example.com/v1/invoices/8842",
            "risk_area": "bola",
            "outcome": "reported" if verdict == "CONFIRMED" else "no_issue_found",
            "evidence": result_id,
        }],
    }
    if finding_id:
        data["finding_id"] = finding_id
    (path / f"{result_id}.json").write_text(json.dumps(data))


def test_build_counts_findings_results_coverage_and_requests(tmp_path):
    findings = tmp_path / "findings"
    results = tmp_path / "results"
    ledger = tmp_path / "requests"
    metrics = tmp_path / "metrics"
    findings.mkdir()
    results.mkdir()
    ledger.mkdir()
    metrics.mkdir()

    _finding(findings, "FIND-001", state="CLEAN_REPLAY_PASSED", severity="high")
    _finding(findings, "FIND-002", state="NEGATIVE", severity="low")
    _finding(findings, "FIND-003", state="CAPABILITY_CONFIRMED", severity="high", false_positive=True)

    _result(results, "RESULT-001", task_id="TASK-001", verdict="CONFIRMED", finding_id="FIND-001")
    _result(results, "RESULT-002", task_id="TASK-001", verdict="NEGATIVE")

    coverage = {
        "program": "example",
        "entries": [
            {"surface": "https://api.example.com/items", "risk_area": "idor",
             "outcome": "no_issue_found", "evidence": "RESULT-002"}
        ],
        "completeness": {"complete": False, "state": "in_progress", "caveat": "incomplete"},
    }
    (tmp_path / "coverage.json").write_text(json.dumps(coverage))

    (ledger / "TASK-001.ndjson").write_text("\n".join([
        json.dumps({"task_id": "TASK-001", "url": "https://api.example.com/a", "status": 200, "cached": False}),
        json.dumps({"task_id": "TASK-001", "url": "https://api.example.com/b", "status": 404, "cached": False}),
        json.dumps({"task_id": "TASK-001", "url": "https://api.example.com/a", "status": 200, "cached": True}),
    ]) + "\n")

    timeclock = {
        "program": "example",
        "days": {"2026-11-24": {"hours": 2.5}},
        "sessions": [
            {"task_id": "TASK-001", "start": "2026-11-24T10:00:00Z", "end": "2026-11-24T11:00:00Z"},
        ],
    }
    (tmp_path / "timeclock.json").write_text(json.dumps(timeclock))

    (metrics / "skill_misses.ndjson").write_text(
        json.dumps({"skill": "graphql-batching", "found": False}) + "\n" +
        json.dumps({"skill": "graphql-batching", "found": False}) + "\n" +
        json.dumps({"skill": "idor", "found": True}) + "\n"
    )

    card = outcome.build(
        "example",
        findings_dir=findings,
        results_dir=results,
        coverage_file=tmp_path / "coverage.json",
        timeclock_file=tmp_path / "timeclock.json",
        ledger_dir=ledger,
        skill_misses_file=metrics / "skill_misses.ndjson",
    )
    assert card["findings"]["total"] == 3
    assert card["findings"]["confirmed"] == 1
    assert card["findings"]["negative"] == 1
    assert card["findings"]["false_positive"] == 1
    assert card["findings"]["by_severity"]["high"] == 1
    assert card["results"]["total"] == 2
    assert card["results"]["verdicts"] == {"CONFIRMED": 1, "NEGATIVE": 1, "INCONCLUSIVE": 0}
    assert card["coverage"]["entries"] == 1
    assert card["coverage"]["state"] == "in_progress"
    assert card["requests"]["total"] == 3
    assert card["requests"]["cached"] == 1
    assert card["hours"] == 2.5
    assert card["skill_misses"]["total"] == 2
    assert card["skill_misses"]["by_skill"]["graphql-batching"] == 2


def test_task_filter_uses_results_and_ledger(tmp_path):
    findings = tmp_path / "findings"
    results = tmp_path / "results"
    ledger = tmp_path / "requests"
    findings.mkdir()
    results.mkdir()
    ledger.mkdir()
    _finding(findings, "FIND-001", state="CLEAN_REPLAY_PASSED")
    _result(results, "RESULT-001", task_id="TASK-001", verdict="CONFIRMED", finding_id="FIND-001")
    _result(results, "RESULT-002", task_id="TASK-002", verdict="CONFIRMED", finding_id="FIND-001")
    (ledger / "TASK-001.ndjson").write_text(json.dumps({"status": 200, "cached": False}) + "\n")
    (ledger / "TASK-002.ndjson").write_text(json.dumps({"status": 200, "cached": False}) + "\n")

    card = outcome.build(
        "example",
        findings_dir=findings,
        results_dir=results,
        coverage_file=tmp_path / "missing.json",
        timeclock_file=tmp_path / "missing-timeclock.json",
        ledger_dir=ledger,
        skill_misses_file=tmp_path / "missing.ndjson",
        task_id="TASK-001",
    )
    assert card["task_id"] == "TASK-001"
    assert card["results"]["total"] == 1
    assert card["requests"]["total"] == 1
    assert card["findings"]["total"] == 1


def test_missing_sources_are_zero_not_crash(tmp_path):
    card = outcome.build(
        "example",
        findings_dir=tmp_path / "nope",
        results_dir=tmp_path / "nope",
        coverage_file=tmp_path / "nope.json",
        timeclock_file=tmp_path / "nope.json",
        ledger_dir=tmp_path / "nope",
        skill_misses_file=tmp_path / "nope.ndjson",
    )
    assert card["findings"]["total"] == 0
    assert card["results"]["total"] == 0
    assert card["requests"]["total"] == 0


def test_write_card_appends_outcomes(tmp_path):
    card = outcome.build("example", findings_dir=tmp_path / "nope", results_dir=tmp_path / "nope",
                         coverage_file=tmp_path / "nope.json", timeclock_file=tmp_path / "nope.json",
                         ledger_dir=tmp_path / "nope", skill_misses_file=tmp_path / "nope.ndjson")
    metrics = tmp_path / "metrics"
    result = outcome._write_card(card, None, metrics)
    assert Path(result["output"]).exists()
    assert (metrics / "outcomes.ndjson").read_text().strip()


def test_cli_accepts_program_after_subcommand(tmp_path, capsys):
    code = outcome.main([
        "--findings-dir", str(tmp_path / "nope"),
        "--results-dir", str(tmp_path / "nope"),
        "--coverage-file", str(tmp_path / "nope.json"),
        "--timeclock-file", str(tmp_path / "nope.json"),
        "--ledger-dir", str(tmp_path / "nope"),
        "--skill-misses-file", str(tmp_path / "nope.ndjson"),
        "status", "--program", "example",
    ])
    assert code == 0
    data = json.loads(capsys.readouterr().out)
    assert data["program"] == "example"


def test_retest_counts(tmp_path):
    retests = tmp_path / "retests"
    retests.mkdir()
    (retests / "FIND-001.ndjson").write_text(
        json.dumps({"finding_id": "FIND-001", "verdict": "reproduced"}) + "\n" +
        json.dumps({"finding_id": "FIND-001", "verdict": "fixed"}) + "\n" +
        json.dumps({"finding_id": "FIND-002", "verdict": "inconclusive"}) + "\n"
    )
    card = outcome.build(
        "example",
        findings_dir=tmp_path / "nope",
        results_dir=tmp_path / "nope",
        coverage_file=tmp_path / "nope.json",
        timeclock_file=tmp_path / "nope.json",
        ledger_dir=tmp_path / "nope",
        skill_misses_file=tmp_path / "nope.ndjson",
        retests_dir=retests,
    )
    assert card["retests"]["total"] == 3
    assert card["retests"]["by_verdict"] == {"reproduced": 1, "fixed": 1, "inconclusive": 1}
