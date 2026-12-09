from __future__ import annotations

from tools.operator_gate import approve, check, create


def test_approval_lifecycle(tmp_path):
    created = create(
        "FIND-001", "submit_report", "quality gate review",
        "submit one report", "stop on mismatch", "withdraw on gate failure",
        directory=tmp_path,
    )
    path = tmp_path / f"{created['approval_id']}.json"
    assert check(path, "FIND-001", "submit_report") == (False, "approval is not approved")
    approve(path, "operator", "reviewed evidence")
    ok, reason = check(path, "FIND-001", "submit_report")
    assert ok is True and reason == ""


def test_approval_rejects_wrong_finding(tmp_path):
    created = create(
        "FIND-001", "submit_report", "quality gate review",
        "submit one report", "stop on mismatch", "withdraw on gate failure",
        directory=tmp_path,
    )
    path = tmp_path / f"{created['approval_id']}.json"
    approve(path, "operator", "reviewed evidence")
    ok, _ = check(path, "FIND-002", "submit_report")
    assert ok is False
