from __future__ import annotations

import json

from tools.novelty_review import review


def _prepare(tmp_path, finding):
    findings = tmp_path / "findings"
    findings.mkdir()
    (findings / "FIND-001.json").write_text(json.dumps(finding))
    known = tmp_path / "known.md"
    known.write_text("Searched known issues; no invoice object authorization report.\n")
    hack = tmp_path / "hacktivity.md"
    hack.write_text("Searched hacktivity; no same root cause.\n")
    return findings, known, hack


def test_unresolved_without_attestation(tmp_path, finding, profile):
    findings, known, hack = _prepare(tmp_path, finding)
    result = review(finding, profile, findings, tmp_path / "novelty", str(known), str(hack))
    assert result["status"] == "unresolved"


def test_passed_with_reviewer_and_searches(tmp_path, finding, profile):
    findings, known, hack = _prepare(tmp_path, finding)
    result = review(finding, profile, findings, tmp_path / "novelty", str(known), str(hack), "alice", True)
    assert result["status"] == "passed"
    assert (tmp_path / "novelty" / "FIND-001" / "novelty-decision.md").exists()


def test_same_root_cause_is_duplicate(tmp_path, finding, profile):
    findings, known, hack = _prepare(tmp_path, finding)
    duplicate = json.loads(json.dumps(finding))
    duplicate["finding_id"] = "FIND-002"
    (findings / "FIND-002.json").write_text(json.dumps(duplicate))
    result = review(finding, profile, findings, tmp_path / "novelty", str(known), str(hack), "alice", True)
    assert result["status"] == "duplicate"
    assert result["candidates"]
