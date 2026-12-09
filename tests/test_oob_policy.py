from __future__ import annotations

import hashlib
import json
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from tools import oob_policy as oob

ROOT = Path(__file__).resolve().parents[1]
LAUNCHER = ROOT / "tools" / "interactsh_launcher.sh"
PROFILE = {
    "program": "Acme",
    "program_handle": "acme",
    "policy_fetched_at": "2026-11-23T00:00:00Z",
    "in_scope": ["https://app.example.com"],
    "out_of_scope": [],
}


def test_scan_classifies_restriction():
    matches = oob.scan_policy("Do not use out-of-band callbacks.\nUse test accounts only.")
    assert len(matches) == 1
    assert matches[0]["classification"] == "restriction"
    assert "out-of-band" in matches[0]["keywords"]


def test_scan_classifies_no_restriction_wording():
    matches = oob.scan_policy("No out-of-band testing is permitted.")
    assert matches[0]["classification"] == "restriction"


def test_scan_classifies_allowance():
    matches = oob.scan_policy("Out-of-band interaction testing is allowed for this program.")
    assert matches[0]["classification"] == "allowance"


def test_scan_keeps_neutral_callback_mention():
    matches = oob.scan_policy("The API supports callbacks for event delivery.")
    assert matches[0]["classification"] == "mention"


def test_scan_ignores_unrelated_policy_text():
    assert oob.scan_policy("Use test accounts only. No denial-of-service testing.") == []


def test_restriction_denies_even_with_explicit_allow():
    decision = oob.evaluate(
        "Do not use out-of-band callbacks.", allow_oob=True, policy_source="test"
    )
    assert decision["allowed"] is False
    assert decision["decision"] == "restricted"
    assert any("does not override" in reason for reason in decision["reasons"])


def test_restriction_denies_with_operator_artifact():
    artifact = {
        "status": "approved",
        "reviewer": "alice",
        "approved_at": "2026-11-23T00:00:00Z",
        "action": "oob_callback",
    }
    decision = oob.evaluate(
        "OOB callbacks are prohibited.", artifact=artifact, policy_source="test"
    )
    assert decision["allowed"] is False
    assert decision["decision"] == "restricted"


def test_allowance_still_requires_explicit_approval():
    decision = oob.evaluate("Out-of-band testing is allowed.", policy_source="test")
    assert decision["allowed"] is False
    assert any("explicit OOB approval" in reason for reason in decision["reasons"])


def test_allowance_with_explicit_allow_is_permitted():
    decision = oob.evaluate(
        "Out-of-band testing is allowed.", allow_oob=True, policy_source="test"
    )
    assert decision["allowed"] is True
    assert decision["decision"] == "reviewed_no_restriction"


def test_neutral_policy_requires_explicit_approval():
    decision = oob.evaluate("Use test accounts only.", policy_source="test")
    assert decision["allowed"] is False
    assert any("explicit OOB approval" in reason for reason in decision["reasons"])


def test_missing_policy_requires_explicit_approval():
    decision = oob.evaluate(None, allow_oob=True, policy_source="missing")
    assert decision["allowed"] is True
    assert decision["decision"] == "policy_unavailable"
    assert any("cannot be inferred" in reason for reason in decision["reasons"])


def _artifact(**overrides):
    payload = {
        "approval_id": "APR-test",
        "status": "approved",
        "reviewer": "alice",
        "approved_at": "2026-11-23T00:00:00Z",
        "action": "oob_callback",
    }
    payload.update(overrides)
    return payload


def test_approved_oob_artifact_is_accepted():
    decision = oob.evaluate("Use test accounts only.", artifact=_artifact(), policy_source="test")
    assert decision["allowed"] is True
    assert decision["explicit_approval"]["operator_artifact"]["approval_id"] == "APR-test"


@pytest.mark.parametrize("status", ["pending", "rejected", ""])
def test_unapproved_artifact_is_refused(status):
    decision = oob.evaluate(
        "Use test accounts only.", artifact=_artifact(status=status), policy_source="test"
    )
    assert decision["allowed"] is False
    assert any("not approved" in reason for reason in decision["reasons"])


def test_artifact_must_cover_oob():
    decision = oob.evaluate(
        "Use test accounts only.",
        artifact=_artifact(action="submit_report"),
        policy_source="test",
    )
    assert decision["allowed"] is False
    assert any("does not cover OOB" in reason for reason in decision["reasons"])


def test_artifact_expiry_is_enforced():
    expired = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat().replace("+00:00", "Z")
    decision = oob.evaluate(
        "Use test accounts only.",
        artifact=_artifact(expires_at=expired),
        policy_source="test",
    )
    assert decision["allowed"] is False
    assert any("expired" in reason for reason in decision["reasons"])


def test_artifact_profile_hash_binding():
    decision = oob.evaluate(
        "Use test accounts only.",
        artifact=_artifact(profile_sha256="not-the-profile"),
        policy_source="test",
        profile_sha256="abc123",
    )
    assert decision["allowed"] is False
    assert any("profile_sha256" in reason for reason in decision["reasons"])


def test_custom_oob_marker_artifact():
    artifact = {
        "status": "approved",
        "reviewer": "alice",
        "approved_at": "2026-11-23T00:00:00Z",
        "oob_approved": True,
    }
    decision = oob.evaluate("Use test accounts only.", artifact=artifact, policy_source="test")
    assert decision["allowed"] is True


def test_artifact_requires_approval_timestamp():
    artifact = {
        "status": "approved",
        "reviewer": "alice",
        "action": "oob_callback",
    }
    decision = oob.evaluate("Use test accounts only.", artifact=artifact, policy_source="test")
    assert decision["allowed"] is False
    assert any("approved_at" in reason for reason in decision["reasons"])


def test_negated_prohibition_is_classified_as_allowance():
    matches = oob.scan_policy("Out-of-band callbacks are not prohibited by this program.")
    assert matches[0]["classification"] == "allowance"


def test_load_policy_from_bundle_json(tmp_path):
    bundle = {"program": {"policy": "OOB is prohibited."}}
    path = tmp_path / "bundle.json"
    path.write_text(json.dumps(bundle), encoding="utf-8")
    text, source = oob.load_policy_text(path)
    assert text == "OOB is prohibited."
    assert source == str(path)


def test_policy_from_profile_direct_text(tmp_path):
    profile = dict(PROFILE, policy_text="Callbacks must not leave the test tenant.")
    path = tmp_path / "profile.json"
    path.write_text(json.dumps(profile), encoding="utf-8")
    text, source = oob.policy_from_profile(path)
    assert "Callbacks" in text
    assert "policy_text" in source


def test_policy_from_profile_source_bundle_and_hash(tmp_path):
    bundle_path = tmp_path / "acme.bundle.json"
    bundle_path.write_text(
        json.dumps({"program": {"policy": "Do not use OOB callbacks."}}), encoding="utf-8"
    )
    digest = hashlib.sha256(bundle_path.read_bytes()).hexdigest()
    profile = dict(PROFILE, source_bundle=str(bundle_path), source_bundle_sha256=digest)
    profile_path = tmp_path / "acme.json"
    profile_path.write_text(json.dumps(profile), encoding="utf-8")
    text, source = oob.policy_from_profile(profile_path)
    assert "Do not use OOB" in text
    assert source == str(bundle_path)

    profile["source_bundle_sha256"] = "0" * 64
    profile_path.write_text(json.dumps(profile), encoding="utf-8")
    with pytest.raises(oob.OobPolicyError, match="SHA-256 mismatch"):
        oob.policy_from_profile(profile_path)


def test_policy_from_profile_without_source_fails(tmp_path):
    path = tmp_path / "profile.json"
    path.write_text(json.dumps(PROFILE), encoding="utf-8")
    with pytest.raises(oob.OobPolicyError, match="no policy text"):
        oob.policy_from_profile(path)


def test_cli_denies_restricted_policy_even_with_allow(tmp_path, capsys):
    policy = tmp_path / "policy.txt"
    policy.write_text("Do not use out-of-band callbacks.", encoding="utf-8")
    code = oob.main(["check", "--policy", str(policy), "--allow-oob", "--json"])
    assert code == 1
    decision = json.loads(capsys.readouterr().out)
    assert decision["allowed"] is False
    assert decision["restriction_count"] == 1


def test_cli_allows_neutral_policy_with_explicit_flag(tmp_path, capsys):
    policy = tmp_path / "policy.txt"
    policy.write_text("Use test accounts only.", encoding="utf-8")
    code = oob.main(["check", "--policy", str(policy), "--allow-oob", "--json"])
    assert code == 0
    decision = json.loads(capsys.readouterr().out)
    assert decision["allowed"] is True


def test_cli_requires_policy_source(capsys):
    assert oob.main(["check", "--json"]) == 2
    assert "--profile or --policy" in capsys.readouterr().err


def test_cli_writes_decision(tmp_path, capsys):
    policy = tmp_path / "policy.txt"
    policy.write_text("Use test accounts only.", encoding="utf-8")
    output = tmp_path / "decision.json"
    code = oob.main(
        ["check", "--policy", str(policy), "--allow-oob", "--json", "--write", str(output)]
    )
    assert code == 0
    decision = json.loads(output.read_text(encoding="utf-8"))
    assert decision["allowed"] is True
    assert decision["policy_sha256"]


@pytest.mark.parametrize("mode", ["start", "generate"])
def test_launcher_refuses_without_policy_decision(tmp_path, mode):
    output_dir = tmp_path / "oob"
    completed = subprocess.run(
        ["bash", str(LAUNCHER), mode, "--output-dir", str(output_dir)],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert completed.returncode == 3
    assert "OOB REFUSED" in completed.stderr
    assert not (output_dir / "interactsh.pid").exists()
    assert not (output_dir / "oob_url.txt").exists()


def test_launcher_help_documents_the_gate():
    completed = subprocess.run(
        ["bash", str(LAUNCHER), "--help"], capture_output=True, text=True, timeout=30
    )
    assert completed.returncode == 0
    assert "--allow-oob" in completed.stdout
    assert "OOB POLICY GATE" in completed.stdout
