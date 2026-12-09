from __future__ import annotations

import json
from pathlib import Path

import tools.result_quality_gate as rq


def _setup_state(tmp_path: Path) -> None:
    (tmp_path / "engagement" / "mapping").mkdir(parents=True)
    (tmp_path / "state.json").write_text(json.dumps({
        "testing": {"tested_hypothesis_ids": ["HYP-007"]},
        "findings": [],
    }))
    rq.STATE_FILE = tmp_path / "state.json"
    rq.ENGAGEMENT_DIR = tmp_path / "engagement"


def test_valid_typed_result_passes(tmp_path):
    _setup_state(tmp_path)
    gate = rq.check_typed_result(Path("tests/fixtures/typed_result/test-result.json"))
    assert gate.passed is True, gate.errors


def test_confirmed_requires_oracle(tmp_path):
    _setup_state(tmp_path)
    result = json.loads(Path("tests/fixtures/typed_result/test-result.json").read_text())
    result["oracle_result"]["passed"] = False
    path = tmp_path / "result-test.json"
    path.write_text(json.dumps(result))
    gate = rq.check_typed_result(path)
    assert gate.passed is False
    assert any("oracle_result.passed" in error for error in gate.errors)


def test_inconclusive_requires_reason(tmp_path):
    _setup_state(tmp_path)
    result = json.loads(Path("tests/fixtures/typed_result/test-result.json").read_text())
    result["verdict"] = "INCONCLUSIVE"
    result.pop("inconclusive_reason", None)
    path = tmp_path / "result-test.json"
    path.write_text(json.dumps(result))
    gate = rq.check_typed_result(path)
    assert gate.passed is False


def test_inconclusive_cannot_update_findings(tmp_path):
    _setup_state(tmp_path)
    state = json.loads((tmp_path / "state.json").read_text())
    state["findings"] = [{"id": "FIND-001", "hypothesis_id": "HYP-007"}]
    (tmp_path / "state.json").write_text(json.dumps(state))
    result = json.loads(Path("tests/fixtures/typed_result/test-result.json").read_text())
    result["verdict"] = "INCONCLUSIVE"
    result["inconclusive_reason"] = "session expired"
    result["finding_id"] = "FIND-001"
    path = tmp_path / "result-test.json"
    path.write_text(json.dumps(result))
    gate = rq.check_typed_result(path)
    assert gate.passed is False
    assert any("must not update" in error for error in gate.errors)


def test_negative_requires_coverage(tmp_path):
    _setup_state(tmp_path)
    result = json.loads(Path("tests/fixtures/typed_result/test-result.json").read_text())
    result["verdict"] = "NEGATIVE"
    result["negative_criteria"] = ["ownership check", "nonexistent control"]
    result.pop("coverage_entries", None)
    path = tmp_path / "result-negative.json"
    path.write_text(json.dumps(result))
    gate = rq.check_typed_result(path)
    assert gate.passed is False
    assert any("no_issue_found" in error for error in gate.errors)


def test_negative_with_coverage_passes(tmp_path):
    _setup_state(tmp_path)
    result = json.loads(Path("tests/fixtures/typed_result/test-result.json").read_text())
    result["verdict"] = "NEGATIVE"
    result["negative_criteria"] = ["ownership check", "nonexistent control"]
    result["coverage_entries"] = [{
        "surface": "https://api.example.com/v1/invoices/8842",
        "risk_area": "bola",
        "outcome": "no_issue_found",
        "evidence": "RESULT-002",
    }]
    path = tmp_path / "result-negative.json"
    path.write_text(json.dumps(result))
    gate = rq.check_typed_result(path)
    assert gate.passed is True, gate.errors


def test_request_ledger_is_authoritative(tmp_path, monkeypatch):
    _setup_state(tmp_path)
    monkeypatch.setattr(rq, "FRAMEWORK_ROOT", tmp_path)
    ledger = tmp_path / "engagement" / "traces" / "requests" / "TASK-001.ndjson"
    ledger.parent.mkdir(parents=True)
    ledger.write_text("\n".join(["{}"] * 5) + "\n", encoding="utf-8")
    result = json.loads(Path("tests/fixtures/typed_result/test-result.json").read_text())
    result["request_count"] = 3
    path = tmp_path / "result-ledger.json"
    path.write_text(json.dumps(result))
    gate = rq.check_typed_result(path)
    assert gate.passed is False
    assert any("ledger count" in error for error in gate.errors)


def test_rea_used_requires_evidence(tmp_path):
    _setup_state(tmp_path)
    result = json.loads(Path("tests/fixtures/typed_result/test-result.json").read_text())
    result["rea_status"] = "used"
    result["rea_evidence"] = []
    path = tmp_path / "result-rea.json"
    path.write_text(json.dumps(result))
    gate = rq.check_typed_result(path)
    assert gate.passed is False
    assert any("rea_status=used" in error for error in gate.errors)


def test_rea_degraded_requires_reason(tmp_path):
    _setup_state(tmp_path)
    result = json.loads(Path("tests/fixtures/typed_result/test-result.json").read_text())
    result["rea_status"] = "degraded"
    result.pop("rea_degradation", None)
    path = tmp_path / "result-rea.json"
    path.write_text(json.dumps(result))
    gate = rq.check_typed_result(path)
    assert gate.passed is False
    assert any("rea_degradation" in error for error in gate.errors)


def test_rea_not_applicable_passes(tmp_path):
    _setup_state(tmp_path)
    result = json.loads(Path("tests/fixtures/typed_result/test-result.json").read_text())
    result["rea_status"] = "not_applicable"
    path = tmp_path / "result-rea.json"
    path.write_text(json.dumps(result))
    gate = rq.check_typed_result(path)
    assert gate.passed is True, gate.errors
