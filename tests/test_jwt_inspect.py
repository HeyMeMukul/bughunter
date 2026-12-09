from __future__ import annotations

import base64
import importlib.util
import json
import os
import socket
import stat
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "tools"
MODULE_PATH = TOOLS / "jwt_inspect.py"
NOW = 1_900_000_000


def _load():
    if str(TOOLS) not in sys.path:
        sys.path.insert(0, str(TOOLS))
    spec = importlib.util.spec_from_file_location("jwt_inspect", MODULE_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


jw = _load()


def _b64(value) -> str:
    if isinstance(value, (dict, list)):
        raw = json.dumps(value, separators=(",", ":")).encode("utf-8")
    elif isinstance(value, bytes):
        raw = value
    else:
        raw = str(value).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _token(header: dict, payload: dict, signature: bytes = b"signature") -> str:
    return f"{_b64(header)}.{_b64(payload)}.{_b64(signature)}"


def _codes(document: dict) -> set[str]:
    return {observation["code"] for observation in document["observations"]}


def _mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


def test_valid_token_reports_claims_and_never_raw_token(capsys):
    signature = b"UNIQUE-SIGNATURE-MARKER-123"
    token = _token(
        {"alg": "RS256", "typ": "JWT", "kid": "key-1"},
        {
            "iss": "https://issuer.example",
            "aud": ["api", "web"],
            "exp": NOW + 1800,
            "iat": NOW - 300,
            "scope": "read write",
            "roles": ["admin", "user"],
            "permissions": ["invoice:read", "invoice:write"],
            "tenant_id": "acme",
            "email_verified": True,
        },
        signature,
    )
    document = jw.inspect_token(token, now_epoch=NOW, skew_seconds=60)

    assert document["ok"] is True
    assert document["header"]["alg"] == "RS256"
    assert document["header"]["alg_family"] == "RS"
    assert document["header"]["typ"] == "JWT"
    assert document["header"]["kid"] == "key-1"
    assert document["header"]["signature_present"] is True
    assert document["claims"]["iss"] == "https://issuer.example"
    assert document["claims"]["aud"]["type"] == "list"
    assert document["claims"]["aud"]["count"] == 2
    assert document["claims"]["aud"]["values"] == ["api", "web"]
    assert document["claims"]["exp"]["status"] == "valid"
    assert document["claims"]["iat"]["status"] == "valid"
    assert document["claims"]["scope"]["values"] == ["read", "write"]
    assert document["claims"]["roles"]["values"] == ["admin", "user"]
    assert document["claims"]["permissions"]["values"] == ["invoice:read", "invoice:write"]
    assert document["claims"]["tenant"] == "acme"
    assert document["claims"]["tenant_claim"] == "tenant_id"
    assert document["claims"]["email_verified"] is True
    assert document["token_profile"]["kind"] == "access"
    assert document["promotion"] == "blocked"
    assert document["limits"]["signature_verification"] == "not_performed"
    assert document["limits"]["network_access"] == "none"
    assert token not in json.dumps(document)
    assert token.split(".")[2] not in json.dumps(document)
    assert signature.decode() not in json.dumps(document)

    assert jw.main([token, "--json"]) == 0
    captured = capsys.readouterr()
    printed = json.loads(captured.out)
    assert printed["header"]["alg"] == "RS256"
    assert token not in captured.out
    assert token.split(".")[2] not in captured.out
    assert signature.decode() not in captured.out


def test_bearer_and_at_path_inputs(tmp_path, capsys):
    token = _token(
        {"alg": "HS256", "typ": "JWT"},
        {"aud": "api", "exp": NOW + 600, "iat": NOW},
    )
    assert jw.main([f"Bearer {token}", "--json"]) == 0
    bearer = json.loads(capsys.readouterr().out)
    assert bearer["input"]["format"] == "bearer"
    assert bearer["claims"]["aud"]["type"] == "string"

    token_file = tmp_path / "token.txt"
    token_file.write_text(token + "\n", encoding="utf-8")
    assert jw.main([f"@{token_file}", "--json"]) == 0
    from_file = json.loads(capsys.readouterr().out)
    assert from_file["input"]["container"] == "file"
    assert from_file["input"]["format"] == "raw"

    header_file = tmp_path / "authorization.txt"
    header_file.write_text(f"Authorization: Bearer {token}\n", encoding="utf-8")
    assert jw.main([f"@{header_file}", "--json"]) == 0
    from_header = json.loads(capsys.readouterr().out)
    assert from_header["input"]["container"] == "file"
    assert from_header["input"]["format"] == "bearer"


@pytest.mark.parametrize(
    "bad",
    [
        "not-a-jwt",
        "a.b",
        "a.b.c.d",
        "!!.@@.###",
        "a.b.c",
    ],
)
def test_malformed_input_fails_closed(bad, capsys):
    assert jw.main([bad]) == 2
    captured = capsys.readouterr()
    assert "error:" in captured.err
    assert "Traceback" not in captured.err
    assert bad not in captured.err


def test_non_object_json_segment_fails_closed(capsys):
    header = _b64({"alg": "HS256"})
    payload = _b64([1, 2, 3])
    token = f"{header}.{payload}.{_b64(b'sig')}"
    assert jw.main([token]) == 2
    captured = capsys.readouterr()
    assert "payload segment is not a JSON object" in captured.err


def test_padded_base64url_is_rejected(capsys):
    token = _token({"alg": "HS256"}, {"exp": NOW + 60}) + "="
    assert jw.main([token]) == 2
    assert "three-segment" in capsys.readouterr().err


def test_alg_none_flags_unsigned_token():
    token = _token(
        {"alg": "none", "typ": "JWT"},
        {"exp": NOW + 600, "iat": NOW},
        signature=b"",
    )
    document = jw.inspect_token(token, now_epoch=NOW)
    assert document["header"]["alg_family"] == "none"
    assert document["header"]["signature_present"] is False
    assert "alg_none" in _codes(document)
    assert document["observations"][0]["promotion"] == "blocked"
    assert document["observations"][0]["requires_oracle"] is True


def test_alg_none_with_signature_is_flagged():
    token = _token(
        {"alg": "none"},
        {"exp": NOW + 600},
        signature=b"ignored",
    )
    document = jw.inspect_token(token, now_epoch=NOW)
    assert "signature_present_with_none" in _codes(document)


@pytest.mark.parametrize(
    "alg,family,code",
    [
        ("HS256", "HS", "alg_symmetric"),
        ("RS256", "RS", "alg_asymmetric"),
        ("ES256", "ES", "alg_asymmetric"),
        ("PS256", "PS", "alg_asymmetric"),
        ("XX999", "other", "alg_unknown"),
        (None, "missing", "alg_missing"),
    ],
)
def test_algorithm_families_are_flagged(alg, family, code):
    header = {"typ": "JWT"} if alg is None else {"alg": alg, "typ": "JWT"}
    token = _token(header, {"exp": NOW + 600})
    document = jw.inspect_token(token, now_epoch=NOW)
    assert document["header"]["alg_family"] == family
    assert code in _codes(document)


def test_expired_token_and_clock_skew():
    expired = _token({"alg": "HS256"}, {"exp": NOW - 120, "iat": NOW - 600})
    document = jw.inspect_token(expired, now_epoch=NOW, skew_seconds=60)
    assert document["claims"]["exp"]["status"] == "expired"
    assert "expired" in _codes(document)

    inside_skew = _token({"alg": "HS256"}, {"exp": NOW - 30, "iat": NOW - 600})
    document = jw.inspect_token(inside_skew, now_epoch=NOW, skew_seconds=60)
    assert document["claims"]["exp"]["status"] == "expires_within_skew"
    assert "expires_within_skew" in _codes(document)

    document = jw.inspect_token(inside_skew, now_epoch=NOW, skew_seconds=0)
    assert document["claims"]["exp"]["status"] == "expired"


def test_nbf_and_iat_future_are_flagged():
    token = _token(
        {"alg": "HS256"},
        {"exp": NOW + 3600, "nbf": NOW + 3600, "iat": NOW + 3600},
    )
    document = jw.inspect_token(token, now_epoch=NOW, skew_seconds=60)
    assert document["claims"]["nbf"]["status"] == "not_yet_valid"
    assert document["claims"]["iat"]["status"] == "in_future"
    assert {"nbf_in_future", "iat_in_future"} <= _codes(document)


def test_audience_string_and_list():
    string_token = _token({"alg": "HS256"}, {"aud": "api", "exp": NOW + 600})
    string_document = jw.inspect_token(string_token, now_epoch=NOW)
    assert string_document["claims"]["aud"] == {
        "present": True,
        "claim": "aud",
        "type": "string",
        "count": 1,
        "values": ["api"],
        "truncated": False,
    }

    list_token = _token(
        {"alg": "HS256"},
        {"aud": ["api", "web", "admin"], "exp": NOW + 600},
    )
    list_document = jw.inspect_token(list_token, now_epoch=NOW)
    assert list_document["claims"]["aud"]["type"] == "list"
    assert list_document["claims"]["aud"]["count"] == 3
    assert list_document["claims"]["aud"]["values"] == ["api", "web", "admin"]


def test_scope_scp_roles_and_permissions():
    token = _token(
        {"alg": "HS256"},
        {
            "exp": NOW + 600,
            "scope": "read write",
            "scp": ["openid", "profile"],
            "roles": "admin,user",
            "permissions": ["a", "b", "c"],
        },
    )
    document = jw.inspect_token(token, now_epoch=NOW)
    assert document["claims"]["scope"]["values"] == ["read", "write"]
    assert document["claims"]["scp"]["values"] == ["openid", "profile"]
    assert document["claims"]["roles"]["values"] == ["admin", "user"]
    assert document["claims"]["permissions"]["values"] == ["a", "b", "c"]


def test_long_lived_access_and_refresh_tokens():
    access = _token(
        {"alg": "HS256", "typ": "JWT"},
        {"iat": NOW - 10 * 86400, "exp": NOW + 10 * 86400},
    )
    access_document = jw.inspect_token(access, now_epoch=NOW)
    assert access_document["token_profile"]["kind"] == "access"
    assert access_document["token_profile"]["lifetime_seconds"] == 20 * 86400
    assert access_document["token_profile"]["long_lived"] is True
    assert "long_lived_access" in _codes(access_document)

    refresh = _token(
        {"alg": "HS256", "typ": "refresh+jwt"},
        {"iat": NOW - 20 * 86400, "exp": NOW + 20 * 86400},
    )
    refresh_document = jw.inspect_token(refresh, now_epoch=NOW)
    assert refresh_document["token_profile"]["kind"] == "refresh"
    assert refresh_document["token_profile"]["long_lived"] is True
    assert "long_lived_refresh" in _codes(refresh_document)

    short_refresh = _token(
        {"alg": "HS256", "typ": "refresh+jwt"},
        {"iat": NOW - 10 * 86400, "exp": NOW + 10 * 86400},
    )
    short_document = jw.inspect_token(short_refresh, now_epoch=NOW)
    assert short_document["token_profile"]["long_lived"] is False
    assert "long_lived_refresh" not in _codes(short_document)

    boundary_access = _token(
        {"alg": "HS256"},
        {"iat": NOW, "exp": NOW + 3600},
    )
    boundary_document = jw.inspect_token(boundary_access, now_epoch=NOW)
    assert boundary_document["token_profile"]["long_lived"] is False


def test_missing_exp_warns_but_still_decodes():
    token = _token({"alg": "HS256"}, {"iat": NOW - 60, "aud": "api"})
    document = jw.inspect_token(token, now_epoch=NOW)
    assert document["claims"]["exp"]["status"] == "missing"
    assert "exp_missing" in _codes(document)
    assert document["token_profile"]["lifetime_seconds"] is None


def test_kid_and_external_key_headers_are_observations():
    token = _token(
        {
            "alg": "RS256",
            "kid": "../../etc/passwd",
            "jku": "https://keys.example/jwks.json",
        },
        {"exp": NOW + 600},
    )
    document = jw.inspect_token(token, now_epoch=NOW)
    assert "kid_suspicious" in _codes(document)
    assert "external_key_reference" in _codes(document)
    assert document["header"]["jku"] == "https://keys.example/jwks.json"


def test_out_file_is_json_and_mode_0600(tmp_path, capsys):
    token = _token(
        {"alg": "HS256", "typ": "JWT"},
        {"exp": NOW + 600, "iat": NOW, "roles": ["admin"]},
        signature=b"OUT-FILE-SIGNATURE",
    )
    out = tmp_path / "nested" / "jwt.json"
    assert jw.main([token, "--json", "--out", str(out)]) == 0
    captured = capsys.readouterr()
    assert token not in captured.out
    assert _mode(out) == 0o600
    document = json.loads(out.read_text(encoding="utf-8"))
    assert document["promotion"] == "blocked"
    assert "caveat" in document
    assert document["observations"]
    assert token not in out.read_text(encoding="utf-8")
    assert token.split(".")[2] not in out.read_text(encoding="utf-8")
    assert "OUT-FILE-SIGNATURE" not in out.read_text(encoding="utf-8")


def test_out_symlink_is_refused(tmp_path, capsys):
    token = _token({"alg": "HS256"}, {"exp": NOW + 600})
    target = tmp_path / "target.json"
    target.write_text("do not overwrite", encoding="utf-8")
    link = tmp_path / "link.json"
    link.symlink_to(target)
    assert jw.main([token, "--out", str(link)]) == 2
    assert "symlink" in capsys.readouterr().err
    assert target.read_text(encoding="utf-8") == "do not overwrite"


def test_no_network_is_attempted(monkeypatch, capsys):
    token = _token({"alg": "HS256"}, {"exp": NOW + 600, "iat": NOW})

    def _no_network(*args, **kwargs):
        raise AssertionError("jwt_inspect attempted network access")

    monkeypatch.setattr(socket, "socket", _no_network)
    assert jw.main([token, "--json"]) == 0
    assert "Traceback" not in capsys.readouterr().err


def test_source_has_no_network_client():
    source = MODULE_PATH.read_text(encoding="utf-8")
    for marker in ("import urllib", "import requests", "import http.client", "import socket"):
        assert marker not in source


def test_tool_matrix_detects_jwt_inspector():
    completed = subprocess.run(
        [sys.executable, str(TOOLS / "tool_matrix.py"), "--json"],
        capture_output=True,
        text=True,
        timeout=60,
        env={key: value for key, value in os.environ.items() if key != "PYTHONPATH"},
    )
    assert completed.returncode == 0, completed.stderr
    matrix = json.loads(completed.stdout)
    first_party = {entry["name"]: entry for entry in matrix["first_party"]}
    assert "tools/jwt_inspect.py" in first_party
    assert first_party["tools/jwt_inspect.py"]["category"] == "analysis"
