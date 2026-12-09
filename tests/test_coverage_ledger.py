from __future__ import annotations

import json
from pathlib import Path

import tools.coverage_ledger as cl


def _seed(tmp_path: Path) -> tuple[Path, dict]:
    path = tmp_path / "coverage.json"
    ledger = cl.skeleton()
    ledger["program"] = "test"
    cl.save_ledger(ledger, path)
    return path, ledger


def test_record_no_issue_found_with_evidence_has_no_gap(tmp_path):
    path, _ = _seed(tmp_path)
    result = cl.record_entry({
        "surface": "https://app.example.com/api/items/{id}",
        "risk_area": "idor",
        "outcome": "no_issue_found",
        "evidence": "RESULT-012",
    }, path)
    assert result["ok"] is True
    assert result["gaps"] == []
    assert result["counts"]["no_issue_found"] == 1


def test_no_issue_found_requires_evidence(tmp_path):
    path, _ = _seed(tmp_path)
    result = cl.record_entry({
        "surface": "https://app.example.com/api/items/{id}",
        "risk_area": "idor",
        "outcome": "no_issue_found",
    }, path)
    assert result["ok"] is False
    assert any("evidence" in error for error in result["errors"])


def test_ruled_out_requires_reason(tmp_path):
    path, _ = seed_with_entries(tmp_path, [{
        "surface": "https://app.example.com/api/items/{id}",
        "risk_area": "idor",
        "outcome": "ruled_out",
    }])
    ledger = cl.load_ledger(path)
    built = cl.build_ledger(ledger)
    assert any(gap["kind"] == "missing_reason" for gap in built["gaps"])


def seed_with_entries(tmp_path: Path, entries: list[dict]) -> tuple[Path, dict]:
    path, ledger = _seed(tmp_path)
    ledger["entries"] = entries
    cl.save_ledger(ledger, path)
    return path, ledger


def test_needs_follow_up_is_a_gap(tmp_path):
    path, _ = seed_with_entries(tmp_path, [{
        "surface": "https://app.example.com/api/items/{id}",
        "risk_area": "authz",
        "outcome": "needs_follow_up",
        "reason": "needs a second principal",
    }])
    built = cl.build_ledger(cl.load_ledger(path))
    assert any(gap["kind"] == "needs_follow_up" for gap in built["gaps"])


def test_mandatory_class_is_unexamined(tmp_path):
    path, ledger = _seed(tmp_path)
    ledger["mandatory_risk_classes"] = ["xss"]
    cl.save_ledger(ledger, path)
    built = cl.build_ledger(cl.load_ledger(path))
    assert "xss" in built["unexamined"]
    assert any(gap["kind"] == "unrecorded_risk_class" and gap["risk_area"] == "xss" for gap in built["gaps"])


def test_asset_specific_class_needs_a_matching_asset_entry(tmp_path):
    path, ledger = _seed(tmp_path)
    ledger["assets"] = [{"id": "A1", "asset": "app.example.com", "risk_classes": ["idor"]}]
    ledger["entries"] = [{
        "surface": "https://other.example.com/api",
        "risk_area": "idor",
        "outcome": "no_issue_found",
        "evidence": "RESULT-001",
    }]
    cl.save_ledger(ledger, path)
    built = cl.build_ledger(cl.load_ledger(path))
    assert "A1:idor" in built["unexamined"]


def test_update_dedupes_and_keeps_history(tmp_path):
    path, _ = _seed(tmp_path)
    entry = {
        "surface": "https://app.example.com/api/items/{id}",
        "risk_area": "idor",
        "outcome": "needs_follow_up",
        "reason": "first pass",
    }
    assert cl.record_entry(entry, path)["ok"] is True
    updated = cl.record_entry({
        **entry,
        "outcome": "no_issue_found",
        "evidence": "RESULT-012",
    }, path)
    assert updated["ok"] is True
    assert updated["updated"] is True
    ledger = cl.load_ledger(path)
    assert len(ledger["entries"]) == 1
    assert ledger["entries"][0]["history"][0]["outcome"] == "needs_follow_up"


def test_entry_cap_blocks_new_keys(tmp_path, monkeypatch):
    monkeypatch.setattr(cl, "MAX_ENTRIES", 2)
    path, _ = _seed(tmp_path)
    for index in range(2):
        result = cl.record_entry({
            "surface": f"https://app.example.com/api/{index}",
            "risk_area": "idor",
            "outcome": "no_issue_found",
            "evidence": f"RESULT-{index:03d}",
        }, path)
        assert result["ok"] is True
    third = cl.record_entry({
        "surface": "https://app.example.com/api/third",
        "risk_area": "idor",
        "outcome": "no_issue_found",
        "evidence": "RESULT-003",
    }, path)
    assert third["ok"] is False
    assert "full" in third["errors"][0]


def test_render_is_idempotent(tmp_path):
    path, ledger = _seed(tmp_path)
    markdown = tmp_path / "COVERAGE.md"
    markdown.write_text("# Coverage\n\nExisting.\n", encoding="utf-8")
    cl.record_entry({
        "surface": "https://app.example.com/api/items/{id}",
        "risk_area": "idor",
        "outcome": "no_issue_found",
        "evidence": "RESULT-012",
    }, path, markdown)
    first = markdown.read_text(encoding="utf-8")
    cl.update_markdown(markdown, cl.load_ledger(path))
    second = markdown.read_text(encoding="utf-8")
    assert first == second
    assert first.count(cl.MD_BEGIN) == 1
    assert "risk-class coverage" in first.lower()


def test_long_field_is_rejected(tmp_path):
    path, _ = _seed(tmp_path)
    result = cl.record_entry({
        "surface": "https://app.example.com/" + "a" * 300,
        "risk_area": "idor",
        "outcome": "no_issue_found",
        "evidence": "RESULT-012",
    }, path)
    assert result["ok"] is False
    assert any("200" in error for error in result["errors"])


def test_missing_file_loads_skeleton(tmp_path):
    ledger = cl.load_ledger(tmp_path / "missing.json")
    assert ledger["entries"] == []
    assert ledger["completeness"]["state"] == "in_progress"


def test_status_reports_completeness(tmp_path, capsys):
    path, ledger = _seed(tmp_path)
    ledger["completeness"] = {"complete": False, "state": "timeout", "caveat": ""}
    cl.save_ledger(ledger, path)
    code = cl.main(["--coverage-file", str(path), "status", "--json"])
    assert code == 0
    output = json.loads(capsys.readouterr().out)
    assert output["completeness"]["state"] == "timeout"
    assert "absence of a finding" in output["completeness"]["caveat"]
