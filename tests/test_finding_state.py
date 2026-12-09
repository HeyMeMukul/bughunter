from __future__ import annotations

from tools.finding_state import transition, validate_finding


def test_valid_fixture_schema(finding):
    assert validate_finding(finding) == []


def test_allowed_transition(finding):
    finding["lifecycle"]["state"] = "HYPOTHESIS"
    moved, errors = transition(finding, "VULNERABILITY_PROOF_REQUIRED", "test")
    assert errors == []
    assert moved["lifecycle"]["state"] == "VULNERABILITY_PROOF_REQUIRED"


def test_skip_state_is_blocked(finding):
    finding["lifecycle"]["state"] = "HYPOTHESIS"
    _, errors = transition(finding, "IMPACT_DEMONSTRATED", "test")
    assert errors and "not allowed" in errors[0]


def test_capability_requires_proof(finding):
    finding["lifecycle"]["state"] = "VULNERABILITY_PROOF_REQUIRED"
    finding["capability"]["capability_proven"] = False
    _, errors = transition(finding, "CAPABILITY_CONFIRMED", "test")
    assert any("capability_proven" in error for error in errors)


def test_impact_requires_demonstrated_severity(finding):
    finding["lifecycle"]["state"] = "CAPABILITY_CONFIRMED"
    finding["impact"]["demonstrated_severity"] = ""
    _, errors = transition(finding, "IMPACT_DEMONSTRATED", "test")
    assert any("demonstrated_severity" in error for error in errors)


def test_inconclusive_cannot_reach_reporting(finding):
    finding["lifecycle"]["state"] = "INCONCLUSIVE"
    for target in ("IMPACT_DEMONSTRATED", "SUBMISSION_READY"):
        _, errors = transition(finding, target, "test")
        assert errors


def test_submission_ready_requires_report_metadata(finding):
    finding["lifecycle"]["state"] = "CLEAN_REPLAY_PASSED"
    finding["report"]["placeholder_free"] = False
    _, errors = transition(finding, "SUBMISSION_READY", "test")
    assert any("placeholder_free" in error for error in errors)


def test_capability_requires_quote_check(finding):
    finding["lifecycle"]["state"] = "VULNERABILITY_PROOF_REQUIRED"
    finding["proof"]["quote_check"]["passed"] = False
    _, errors = transition(finding, "CAPABILITY_CONFIRMED", "test")
    assert any("quote_check" in error for error in errors)


def test_clean_replay_requires_poe_three(finding):
    finding["lifecycle"]["state"] = "NOVELTY_REVIEWED"
    finding["proof"]["poe_level"] = 2
    _, errors = transition(finding, "CLEAN_REPLAY_PASSED", "test")
    assert any("poe_level" in error for error in errors)


def test_submission_ready_requires_verified_proof(finding):
    finding["lifecycle"]["state"] = "CLEAN_REPLAY_PASSED"
    finding["proof"]["verification_status"] = "unverified"
    _, errors = transition(finding, "SUBMISSION_READY", "test")
    assert any("verification" in error for error in errors)


def test_submission_ready_requires_current_report_version(finding):
    finding["lifecycle"]["state"] = "CLEAN_REPLAY_PASSED"
    finding["proof"]["report_evidence_version"] = 0
    _, errors = transition(finding, "SUBMISSION_READY", "test")
    assert any("evidence version" in error for error in errors)


def test_malformed_proof_does_not_crash(finding):
    finding["lifecycle"]["state"] = "VULNERABILITY_PROOF_REQUIRED"
    finding["proof"]["quote_check"]["matched"] = "many"
    _, errors = transition(finding, "CAPABILITY_CONFIRMED", "test")
    assert errors


def test_non_dict_proof_does_not_crash(finding):
    finding["lifecycle"]["state"] = "VULNERABILITY_PROOF_REQUIRED"
    finding["proof"] = "not an object"
    _, errors = transition(finding, "CAPABILITY_CONFIRMED", "test")
    assert errors


def test_template_has_proof_defaults():
    from tools.finding_state import template

    finding = template("FIND-002", "HYP-008", "example", "https://api.example.com/v1/items/1",
                       "BOLA", "authz.object.item.read.missing_tenant_check")
    assert finding["proof"]["poe_level"] == 0
    assert finding["proof"]["verification_status"] == "not_assessed"
    assert finding["proof"]["quotes"] == []
