from __future__ import annotations

import hashlib
import json
from pathlib import Path

from tools.submission_firewall import evaluate_finding


def _evaluate(fixture_dir: Path, finding: dict, report: str, **kwargs):
    return evaluate_finding(
        finding,
        report_text=report,
        evidence_manifest=str(fixture_dir / "evidence" / "manifest.json"),
        base_dir=fixture_dir,
        **kwargs,
    )


def test_valid_finding_passes(fixture_dir, finding, report):
    result = _evaluate(fixture_dir, finding, report)
    assert result["passed"] is True, result["blocks"]
    assert result["status"] == "PASS"


def test_missing_oracle_blocks(fixture_dir, finding, report):
    finding["evidence"]["proof_oracle"] = ""
    result = _evaluate(fixture_dir, finding, report)
    assert result["passed"] is False
    assert any("oracle" in block["code"] for block in result["blocks"])


def test_failed_oracle_blocks(fixture_dir, finding, report):
    oracle = json.loads((fixture_dir / "oracle-result.json").read_text())
    oracle["passed"] = False
    (fixture_dir / "oracle-result.json").write_text(json.dumps(oracle))
    result = _evaluate(fixture_dir, finding, report)
    assert result["passed"] is False


def test_missing_impact_blocks(fixture_dir, finding, report):
    finding["impact"]["impact_proven"] = False
    result = _evaluate(fixture_dir, finding, report)
    assert result["passed"] is False
    assert any("impact" in block["code"] for block in result["blocks"])


def test_unresolved_novelty_blocks(fixture_dir, finding, report):
    finding["novelty_review"]["status"] = "unresolved"
    result = _evaluate(fixture_dir, finding, report)
    assert result["passed"] is False
    assert any("novelty" in block["code"] for block in result["blocks"])


def test_clean_replay_required(fixture_dir, finding, report):
    finding["evidence"]["clean_replay_passed"] = False
    result = _evaluate(fixture_dir, finding, report)
    assert result["passed"] is False
    assert any("replay" in block["code"] for block in result["blocks"])


def test_missing_scope_blocks(fixture_dir, finding, report):
    finding["scope_review"]["in_scope"] = False
    result = _evaluate(fixture_dir, finding, report)
    assert result["passed"] is False
    assert any("scope" in block["code"] for block in result["blocks"])


def test_placeholder_blocks(fixture_dir, finding, report):
    report = report.replace("Demonstrated scope: one controlled victim invoice.", "[TODO: describe impact]")
    result = _evaluate(fixture_dir, finding, report)
    assert result["passed"] is False
    assert any("placeholder" in block["code"] or "report" in block["code"] for block in result["blocks"])


def test_secret_in_report_blocks(fixture_dir, finding, report):
    report = report + "\nAuthorization: Bearer abcdefghijklmnopqrstuvwxyz\n"
    result = _evaluate(fixture_dir, finding, report)
    assert result["passed"] is False
    assert any("unredacted" in block["code"] for block in result["blocks"])


def test_inflated_severity_blocks(fixture_dir, finding, report):
    finding["impact"]["claimed_severity"] = "critical"
    result = _evaluate(fixture_dir, finding, report)
    assert result["passed"] is False
    assert any("severity" in block["code"] for block in result["blocks"])


def test_multiple_root_causes_block(fixture_dir, finding, report):
    finding["classification"]["root_cause_ids"] = ["root-a", "root-b"]
    result = _evaluate(fixture_dir, finding, report)
    assert result["passed"] is False
    assert any("root causes" in block["code"] for block in result["blocks"])


def test_invalid_override_does_not_pass(fixture_dir, finding, report):
    result = _evaluate(fixture_dir, finding, report, override={"operator_approved": True})
    assert result["passed"] is False
    assert any("override" in block["code"] for block in result["blocks"])


def test_valid_override_is_auditable(fixture_dir, finding, report):
    finding["novelty_review"]["status"] = "unresolved"
    override = {
        "operator_approved": True,
        "finding_id": "FIND-001",
        "reason": "Emergency submission approved after manual duplicate search",
        "timestamp": "2026-11-06T00:00:00Z",
        "reviewer": "operator",
    }
    result = _evaluate(fixture_dir, finding, report, override=override)
    assert result["passed"] is True
    assert result["override"]["reviewer"] == "operator"


def test_override_cannot_bypass_oracle(fixture_dir, finding, report):
    finding["evidence"]["proof_oracle"] = ""
    override = {
        "operator_approved": True,
        "finding_id": "FIND-001",
        "reason": "attempted bypass",
        "timestamp": "2026-11-06T00:00:00Z",
        "reviewer": "operator",
    }
    result = _evaluate(fixture_dir, finding, report, override=override)
    assert result["passed"] is False


def test_missing_operator_approval_blocks(fixture_dir, finding, report):
    finding["report"].pop("operator_approval_path", None)
    result = _evaluate(fixture_dir, finding, report)
    assert result["passed"] is False
    assert any("operator approval" in block["code"] for block in result["blocks"])


def test_unapproved_operator_artifact_blocks(fixture_dir, finding, report):
    path = fixture_dir / "operator-approval.json"
    approval = json.loads(path.read_text())
    approval["status"] = "pending"
    path.write_text(json.dumps(approval))
    result = _evaluate(fixture_dir, finding, report)
    assert result["passed"] is False
    assert any("operator approval" in block["code"] for block in result["blocks"])


def test_missing_proof_blocks(fixture_dir, finding, report):
    finding.pop("proof", None)
    result = _evaluate(fixture_dir, finding, report)
    assert result["passed"] is False
    assert any("proof" in block["code"] for block in result["blocks"])


def test_paraphrased_quote_blocks(fixture_dir, finding, report):
    finding["proof"]["quotes"][0]["text"] = "the invoice belonged to the victim tenant"
    result = _evaluate(fixture_dir, finding, report)
    assert result["passed"] is False
    assert any("quote" in block["code"] for block in result["blocks"])


def test_short_quote_blocks(fixture_dir, finding, report):
    finding["proof"]["quotes"][0]["text"] = "victim"
    result = _evaluate(fixture_dir, finding, report)
    assert result["passed"] is False
    assert any("quote" in block["code"] for block in result["blocks"])


def test_low_poe_blocks(fixture_dir, finding, report):
    finding["proof"]["poe_level"] = 1
    result = _evaluate(fixture_dir, finding, report)
    assert result["passed"] is False
    assert any("proof strength" in block["code"] for block in result["blocks"])


def test_unverified_finding_blocks(fixture_dir, finding, report):
    finding["proof"]["verification_status"] = "unverified"
    result = _evaluate(fixture_dir, finding, report)
    assert result["passed"] is False
    assert any("not verified" in block["code"] for block in result["blocks"])


def test_stale_report_blocks(fixture_dir, finding, report):
    finding["proof"]["report_evidence_version"] = 0
    result = _evaluate(fixture_dir, finding, report)
    assert result["passed"] is False
    assert any("stale" in block["code"] for block in result["blocks"])


def test_quote_check_is_not_overrideable(fixture_dir, finding, report):
    finding["proof"]["quotes"][0]["text"] = "a paraphrase"
    override = {
        "operator_approved": True,
        "finding_id": "FIND-001",
        "reason": "attempted proof override",
        "timestamp": "2026-11-06T00:00:00Z",
        "reviewer": "operator",
    }
    result = _evaluate(fixture_dir, finding, report, override=override)
    assert result["passed"] is False
    assert any("quote" in block["code"] for block in result["blocks"])


def _review_document(report: str, *, ready: bool = True, digest: str | None = None) -> dict:
    return {
        "review_version": "framework-review-v1",
        "reviewer_model": "reviewer-model",
        "subject_model": "author-model",
        "rules_file": "review_rules.json",
        "report_hash": digest if digest is not None else hashlib.sha256(report.encode()).hexdigest(),
        "submit_ready": ready,
        "failed_checks": [] if ready else [{"check": "impact_measured"}],
        "reviewed_at": "2026-11-06T00:00:00Z",
    }


def test_high_severity_requires_review(fixture_dir, finding, report):
    finding["impact"]["demonstrated_severity"] = "high"
    finding["impact"]["claimed_severity"] = "high"
    result = _evaluate(fixture_dir, finding, report)
    assert result["passed"] is False
    assert any("pre-submission review missing" in block["code"] for block in result["blocks"])


def test_passing_review_passes(fixture_dir, finding, report):
    finding["impact"]["demonstrated_severity"] = "high"
    finding["impact"]["claimed_severity"] = "high"
    review_path = fixture_dir / "review.json"
    review_path.write_text(json.dumps(_review_document(report)))
    result = _evaluate(fixture_dir, finding, report, review_path=str(review_path))
    assert result["passed"] is True, result["blocks"]
    assert result["pre_submission_review"]["submit_ready"] is True


def test_stale_review_blocks(fixture_dir, finding, report):
    finding["impact"]["demonstrated_severity"] = "high"
    finding["impact"]["claimed_severity"] = "high"
    review_path = fixture_dir / "review.json"
    review_path.write_text(json.dumps(_review_document(report, digest="0" * 64)))
    result = _evaluate(fixture_dir, finding, report, review_path=str(review_path))
    assert result["passed"] is False
    assert any("review" in block["code"] for block in result["blocks"])


def test_failed_review_blocks(fixture_dir, finding, report):
    finding["impact"]["demonstrated_severity"] = "high"
    finding["impact"]["claimed_severity"] = "high"
    review_path = fixture_dir / "review.json"
    review_path.write_text(json.dumps(_review_document(report, ready=False)))
    result = _evaluate(fixture_dir, finding, report, review_path=str(review_path))
    assert result["passed"] is False
    assert any("pre-submission review failed" in block["code"] for block in result["blocks"])


def test_missing_review_artifact_blocks(fixture_dir, finding, report):
    finding["impact"]["demonstrated_severity"] = "medium"
    finding["impact"]["claimed_severity"] = "medium"
    result = _evaluate(fixture_dir, finding, report, review_path=str(fixture_dir / "missing.json"))
    assert result["passed"] is False
    assert any("pre-submission review missing" in block["code"] for block in result["blocks"])
