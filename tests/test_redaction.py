from __future__ import annotations

from tools.evidence.hash_manifest import verify_manifest
from tools.evidence.redact import redact, scan
from tools.evidence.validate import validate_bundle


def test_redacts_cookie_authorization_key_and_email():
    text = (
        "Cookie: session=abcdef1234567890\n"
        "Authorization: Bearer abcdefghijklmnop\n"
        "api_key=AKIAABCDEFGHIJKLMNOP\n"
        "contact: victim@example.com\n"
    )
    result = redact(text)
    assert result.status == "redacted"
    assert "abcdef1234567890" not in result.text
    assert "victim@example.com" not in result.text
    assert scan(result.text) == []


def test_redacts_jwt_and_private_key():
    text = "token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnop\n" \
           "-----BEGIN PRIVATE KEY-----\nsecret\n-----END PRIVATE KEY-----"
    result = redact(text)
    assert result.status == "redacted"
    assert "PRIVATE KEY" not in result.text or "REDACTED" in result.text
    assert scan(result.text) == []


def test_valid_bundle_passes(fixture_dir):
    result = validate_bundle(fixture_dir / "evidence")
    assert result["ok"] is True, result["errors"]


def test_tampered_bundle_fails(fixture_dir):
    path = fixture_dir / "evidence" / "request-001.raw"
    path.write_text(path.read_text() + "\ntampered\n")
    result = validate_bundle(fixture_dir / "evidence")
    assert result["ok"] is False
    assert any("hash mismatch" in error for error in result["errors"])


def test_manifest_verification(fixture_dir):
    assert verify_manifest(fixture_dir / "evidence")["ok"] is True
