from __future__ import annotations

import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from tools import scope_attest


PROFILE = {
    "program": "Acme",
    "program_handle": "acme",
    "policy_fetched_at": "2026-11-23T00:00:00Z",
    "in_scope": ["https://app.example.com"],
    "out_of_scope": [],
    "known_issue_urls": [],
    "known_patterns": [],
    "accepted_patterns": [],
    "rejected_patterns": [],
    "triage_preferences": [],
    "rate_limits": {},
    "required_headers": [],
}


def _profile_file(tmp_path: Path) -> Path:
    path = tmp_path / "acme.json"
    path.write_text(json.dumps(PROFILE, indent=2), encoding="utf-8")
    return path


def _key_file(tmp_path: Path) -> Path:
    path = tmp_path / ".scope_attest.key"
    scope_attest.generate_key(path)
    return path


def test_keygen_creates_0600_key_and_metadata(tmp_path):
    key_path = tmp_path / "keys" / "scope.key"
    metadata = scope_attest.generate_key(key_path)
    assert metadata["ok"] is True
    assert metadata["key_path"] == str(key_path)
    assert metadata["mode"] == "0600"
    assert metadata["key_id"]
    assert (key_path.stat().st_mode & 0o777) == 0o600
    assert len(key_path.read_text(encoding="utf-8").strip()) == 64

    with pytest.raises(scope_attest.AttestError, match="already exists"):
        scope_attest.generate_key(key_path)


def test_sign_and_verify_round_trip(tmp_path):
    profile_path = _profile_file(tmp_path)
    key_path = _key_file(tmp_path)
    signed = scope_attest.sign_profile(
        profile_path, "alice", key_file=key_path, env={}, expires_hours=24
    )
    attestation_path = Path(signed["attestation"])
    assert attestation_path == tmp_path / "acme.attestation.json"
    payload = json.loads(attestation_path.read_text(encoding="utf-8"))
    assert payload["profile_sha256"] == signed["profile_sha256"]
    assert payload["operator"] == "alice"
    assert payload["key_id"] == signed["key_id"]
    assert payload["schema_version"] == scope_attest.SCHEMA_VERSION

    result = scope_attest.verify_attestation(profile_path, key_file=key_path, env={})
    assert result["valid"] is True
    assert result["reasons"] == []
    assert result["profile_sha256"] == signed["profile_sha256"]


def test_verify_fails_when_profile_changed_after_signing(tmp_path):
    profile_path = _profile_file(tmp_path)
    key_path = _key_file(tmp_path)
    scope_attest.sign_profile(profile_path, "alice", key_file=key_path, env={})
    profile = json.loads(profile_path.read_text(encoding="utf-8"))
    profile["in_scope"].append("https://evil.example.net")
    profile_path.write_text(json.dumps(profile), encoding="utf-8")

    result = scope_attest.verify_attestation(profile_path, key_file=key_path, env={})
    assert result["valid"] is False
    assert any("SHA-256 mismatch" in reason for reason in result["reasons"])


def test_verify_fails_when_attestation_payload_is_tampered(tmp_path):
    profile_path = _profile_file(tmp_path)
    key_path = _key_file(tmp_path)
    signed = scope_attest.sign_profile(profile_path, "alice", key_file=key_path, env={})
    attestation_path = Path(signed["attestation"])
    payload = json.loads(attestation_path.read_text(encoding="utf-8"))
    payload["operator"] = "mallory"
    attestation_path.write_text(json.dumps(payload), encoding="utf-8")

    result = scope_attest.verify_attestation(profile_path, key_file=key_path, env={})
    assert result["valid"] is False
    assert any("HMAC mismatch" in reason for reason in result["reasons"])


def test_verify_fails_when_hmac_is_tampered(tmp_path):
    profile_path = _profile_file(tmp_path)
    key_path = _key_file(tmp_path)
    signed = scope_attest.sign_profile(profile_path, "alice", key_file=key_path, env={})
    attestation_path = Path(signed["attestation"])
    payload = json.loads(attestation_path.read_text(encoding="utf-8"))
    payload["hmac"] = "0" * 64
    attestation_path.write_text(json.dumps(payload), encoding="utf-8")

    result = scope_attest.verify_attestation(profile_path, key_file=key_path, env={})
    assert result["valid"] is False
    assert any("HMAC mismatch" in reason for reason in result["reasons"])


def test_verify_fails_when_attestation_expired(tmp_path):
    profile_path = _profile_file(tmp_path)
    key_path = _key_file(tmp_path)
    signed_at = datetime(2026, 11, 23, 12, 0, tzinfo=timezone.utc)
    scope_attest.sign_profile(
        profile_path,
        "alice",
        key_file=key_path,
        env={},
        expires_hours=1,
        now=signed_at,
    )
    result = scope_attest.verify_attestation(
        profile_path,
        key_file=key_path,
        env={},
        now=signed_at + timedelta(hours=2),
    )
    assert result["valid"] is False
    assert any("expired" in reason for reason in result["reasons"])


def test_verify_fails_with_wrong_key(tmp_path):
    profile_path = _profile_file(tmp_path)
    signing_key = _key_file(tmp_path)
    scope_attest.sign_profile(profile_path, "alice", key_file=signing_key, env={})
    other_key = tmp_path / "other.key"
    scope_attest.generate_key(other_key)

    result = scope_attest.verify_attestation(profile_path, key_file=other_key, env={})
    assert result["valid"] is False
    assert any("fingerprint mismatch" in reason for reason in result["reasons"])


def test_key_file_with_group_or_world_bits_is_refused(tmp_path):
    key_path = _key_file(tmp_path)
    os.chmod(key_path, 0o644)
    with pytest.raises(scope_attest.AttestError, match="0600"):
        scope_attest.load_key(key_path, env={})


def test_missing_key_fails_closed(tmp_path):
    with pytest.raises(scope_attest.AttestError, match="key not found"):
        scope_attest.load_key(tmp_path / "missing.key", env={})


def test_environment_key_is_supported(tmp_path):
    profile_path = _profile_file(tmp_path)
    env = {"SCOPE_ATTEST_KEY": "hex:" + "ab" * 32}
    scope_attest.sign_profile(profile_path, "alice", env=env)
    result = scope_attest.verify_attestation(profile_path, env=env)
    assert result["valid"] is True


def test_cli_sign_and_verify(tmp_path, capsys):
    profile_path = _profile_file(tmp_path)
    key_path = _key_file(tmp_path)
    code = scope_attest.main(
        [
            "sign",
            "--profile",
            str(profile_path),
            "--operator",
            "alice",
            "--key-file",
            str(key_path),
            "--json",
        ]
    )
    assert code == 0
    signed = json.loads(capsys.readouterr().out)
    assert signed["ok"] is True
    assert Path(signed["attestation"]).exists()

    code = scope_attest.main(
        [
            "verify",
            "--profile",
            str(profile_path),
            "--key-file",
            str(key_path),
            "--json",
        ]
    )
    assert code == 0
    result = json.loads(capsys.readouterr().out)
    assert result["valid"] is True


def test_cli_verify_returns_one_for_tampered_profile(tmp_path, capsys):
    profile_path = _profile_file(tmp_path)
    key_path = _key_file(tmp_path)
    scope_attest.sign_profile(profile_path, "alice", key_file=key_path, env={})
    profile_path.write_text("{}", encoding="utf-8")
    code = scope_attest.main(
        ["verify", "--profile", str(profile_path), "--key-file", str(key_path), "--json"]
    )
    assert code == 1
    result = json.loads(capsys.readouterr().out)
    assert result["valid"] is False


def test_sign_requires_operator(tmp_path):
    profile_path = _profile_file(tmp_path)
    key_path = _key_file(tmp_path)
    with pytest.raises(scope_attest.AttestError, match="operator"):
        scope_attest.sign_profile(profile_path, "  ", key_file=key_path, env={})


def test_default_attestation_path():
    assert (
        scope_attest.default_attestation_path(Path("engagement/programs/acme.json"))
        == Path("engagement/programs/acme.attestation.json")
    )
