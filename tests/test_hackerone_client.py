from __future__ import annotations

import base64
import hashlib
import io
import json
import stat
import sys
import urllib.error
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import hackerone_client as h1  # noqa: E402
import scope_guard  # noqa: E402

FIXTURE = ROOT / "tests" / "fixtures" / "hackerone" / "program_bundle.json"
ENV = {"H1_API_USERNAME": "alice", "H1_API_TOKEN": "s3cret-token"}


class FakeResponse:
    def __init__(self, payload):
        if isinstance(payload, bytes):
            self.raw = payload
        else:
            self.raw = json.dumps(payload).encode("utf-8")

    def read(self, size: int = -1) -> bytes:
        return self.raw if size is None or size < 0 else self.raw[:size]

    def __enter__(self):
        return self

    def __exit__(self, *exc_info):
        return False


class Recorder:
    def __init__(self, responses):
        self.responses = list(responses)
        self.requests = []

    def __call__(self, request, timeout=None):
        self.requests.append({"request": request, "timeout": timeout})
        item = self.responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return FakeResponse(item)


@pytest.fixture
def bundle() -> dict:
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


def test_credentials_from_environment():
    assert h1.credentials(env=ENV) == ("alice", "s3cret-token")


def test_credentials_file_is_parsed_not_executed(tmp_path):
    creds = tmp_path / "creds.sh"
    creds.write_text(
        "# comment\n"
        'export H1_API_USERNAME="bob"\n'
        "H1_API_TOKEN='file-token'\n"
        "export UNRELATED=$(touch /tmp/should-not-exist)\n",
        encoding="utf-8",
    )
    env = {"H1_CREDS_FILE": str(creds)}
    assert h1.credentials(env=env) == ("bob", "file-token")
    assert h1.credential_source(env=env) == str(creds)
    assert not Path("/tmp/should-not-exist").exists()


def test_environment_wins_over_credentials_file(tmp_path):
    creds = tmp_path / "creds.sh"
    creds.write_text("H1_API_USERNAME=file-user\nH1_API_TOKEN=file-token\n", encoding="utf-8")
    env = {"H1_CREDS_FILE": str(creds), "H1_API_USERNAME": "env-user", "H1_API_TOKEN": "env-token"}
    assert h1.credentials(env=env) == ("env-user", "env-token")


def test_shell_expansion_in_credentials_is_rejected(tmp_path):
    creds = tmp_path / "creds.sh"
    creds.write_text("H1_API_USERNAME=$H1_HANDLE\nH1_API_TOKEN=tok\n", encoding="utf-8")
    with pytest.raises(h1.HackerOneError, match="shell expansion"):
        h1.credentials(env={"H1_CREDS_FILE": str(creds)})


def test_missing_credentials_fails_closed(tmp_path):
    env = {"H1_CREDS_FILE": str(tmp_path / "missing.sh")}
    with pytest.raises(h1.HackerOneError, match="credentials missing"):
        h1.credentials(env=env)


def test_auth_header_is_basic_and_does_not_leak():
    header = h1.auth_header("alice", "s3cret-token")
    assert header == "Basic " + base64.b64encode(b"alice:s3cret-token").decode("ascii")
    assert "s3cret-token" not in header


def test_request_is_get_with_auth_and_encoded_params():
    recorder = Recorder([{"data": []}])
    payload = h1.request_json(
        "/hackers/programs", {"page[size]": 1}, env=ENV, opener=recorder, throttle=False
    )
    assert payload == {"data": []}
    request = recorder.requests[0]["request"]
    assert request.get_method() == "GET"
    assert (
        request.full_url
        == "https://api.hackerone.com/v1/hackers/programs?page%5Bsize%5D=1"
    )
    assert request.get_header("Authorization") == h1.auth_header("alice", "s3cret-token")
    assert request.get_header("Accept") == "application/json"
    assert recorder.requests[0]["timeout"] == h1.TIMEOUT_SECONDS


@pytest.mark.parametrize(
    "path",
    ["hackers/programs", "//evil.example/x", "https://evil.example/x", "/x\\y", "/../x"],
)
def test_request_rejects_non_api_paths(path):
    with pytest.raises(h1.HackerOneError, match="invalid API path"):
        h1.request_json(path, env=ENV, opener=Recorder([{}]), throttle=False)


def test_check_credentials_uses_env(monkeypatch):
    monkeypatch.setattr(
        h1,
        "request_json",
        lambda path, params=None, **kwargs: {"data": [{"id": 1, "attributes": {}}], "links": {}},
    )
    result = h1.check_credentials(env=ENV)
    assert result["ok"] is True
    assert result["api_user"] == "alice"
    assert result["programs_visible"] == 1


def test_redirects_are_refused():
    handler = h1._NoRedirectHandler()
    assert handler.redirect_request(None, None, 302, "", {}, "https://evil.example") is None


def test_http_error_is_token_free():
    body = io.BytesIO(b'{"errors":[{"title":"Not Found","detail":"no such program"}]}')
    error = urllib.error.HTTPError(
        "https://api.hackerone.com/v1/hackers/programs/nope", 404, "Not Found", {}, body
    )
    with pytest.raises(h1.HackerOneError) as excinfo:
        h1.request_json(
            "/hackers/programs/nope",
            env=ENV,
            opener=Recorder([error]),
            throttle=False,
            retries=0,
        )
    message = str(excinfo.value)
    assert "HTTP 404" in message
    assert "Not Found" in message
    assert "s3cret-token" not in message


def test_retries_transient_http_error(monkeypatch):
    monkeypatch.setattr(h1.time, "sleep", lambda _seconds: None)
    body = io.BytesIO(b'{"errors":[{"title":"busy"}]}')
    error = urllib.error.HTTPError("https://api.hackerone.com", 503, "busy", {}, body)
    recorder = Recorder([error, {"data": []}])
    payload = h1.request_json(
        "/hackers/programs", env=ENV, opener=recorder, throttle=False, retries=1
    )
    assert payload == {"data": []}
    assert len(recorder.requests) == 2


def test_oversized_response_is_rejected():
    recorder = Recorder([b"x" * (h1.MAX_RESPONSE_BYTES + 2)])
    with pytest.raises(h1.HackerOneError, match="exceeded"):
        h1.request_json("/hackers/programs", env=ENV, opener=recorder, throttle=False)


def test_invalid_json_is_rejected():
    recorder = Recorder([b"not-json"])
    with pytest.raises(h1.HackerOneError, match="invalid JSON"):
        h1.request_json("/hackers/programs", env=ENV, opener=recorder, throttle=False)


def test_handle_validation():
    assert h1.validate_handle("acme-1") == "acme-1"
    for bad in ("../etc", "a" * 65, "", "acme/other", "*"):
        with pytest.raises(h1.HackerOneError):
            h1.validate_handle(bad)


def test_get_program_accepts_envelope_and_bare_resource(monkeypatch):
    attributes = {"handle": "acme", "name": "Acme", "policy": "# Policy", "state": "public_mode"}
    item = {"id": "42", "type": "program", "attributes": attributes}

    monkeypatch.setattr(h1, "request_json", lambda path, params=None, **kwargs: {"data": item})
    assert h1.get_program("acme")["program"]["policy"] == "# Policy"

    # The live API returns the program resource without the JSON:API envelope.
    monkeypatch.setattr(h1, "request_json", lambda path, params=None, **kwargs: dict(item))
    program = h1.get_program("acme")["program"]
    assert program["handle"] == "acme"
    assert program["id"] == "42"

    monkeypatch.setattr(h1, "request_json", lambda path, params=None, **kwargs: {"errors": []})
    with pytest.raises(h1.HackerOneError, match="no program for handle"):
        h1.get_program("acme")


def test_scope_pagination_and_truncation(monkeypatch):
    calls = []

    def fake_request(path, params=None, **kwargs):
        calls.append(dict(params))
        page = params["page[number]"]
        if page == 1:
            data = [
                {
                    "id": index,
                    "attributes": {
                        "asset_identifier": f"https://host{index}.example.com",
                        "eligible_for_submission": True,
                    },
                }
                for index in range(100)
            ]
            return {"data": data, "links": {"next": "ignored"}}
        return {
            "data": [{"id": 100, "attributes": {"asset_identifier": "https://last.example.com"}}],
            "links": {},
        }

    monkeypatch.setattr(h1, "request_json", fake_request)
    result = h1.get_structured_scopes("acme", page_size=100, max_pages=2)
    assert result["count"] == 101
    assert result["pages_fetched"] == 2
    assert result["truncated"] is False
    assert [call["page[number]"] for call in calls] == [1, 2]

    result = h1.get_structured_scopes("acme", page_size=100, max_pages=1)
    assert result["truncated"] is True


def test_fetch_program_bundle_writes_hashed_artifact(tmp_path, bundle, monkeypatch):
    monkeypatch.setattr(h1, "get_program", lambda handle, **kwargs: {"program": bundle["program"]})
    monkeypatch.setattr(
        h1,
        "get_structured_scopes",
        lambda handle, **kwargs: {
            "structured_scopes": bundle["structured_scopes"],
            "pages_fetched": 1,
            "has_next": False,
            "truncated": False,
        },
    )
    monkeypatch.setattr(
        h1,
        "get_scope_exclusions",
        lambda handle, **kwargs: {"scope_exclusions": bundle["scope_exclusions"]},
    )
    summary = h1.fetch_program_bundle("acme", output_dir=tmp_path)
    artifact = Path(summary["path"])
    raw = artifact.read_bytes()
    assert artifact.exists()
    assert hashlib.sha256(raw).hexdigest() == summary["sha256"]
    assert stat.S_IMODE(artifact.stat().st_mode) == 0o600
    assert summary["counts"]["structured_scopes"] == len(bundle["structured_scopes"])
    assert any("eligible_for_submission=false" in warning for warning in summary["warnings"])
    written = json.loads(raw)
    assert written["program_handle"] == "acme"
    assert written["fetched_at"] == summary["fetched_at"]


def test_profile_from_bundle_is_schema_valid_and_scope_guard_compatible(bundle):
    profile = h1.program_profile_from_bundle(
        bundle, source_path=str(FIXTURE), source_sha256="deadbeef"
    )
    assert profile["in_scope"] == [
        "https://app.example.com",
        "*.partner.example.net",
        "com.example.app",
    ]
    assert profile["out_of_scope"] == ["https://api.example.com"]
    assert profile["rejected_patterns"] == ["Self-XSS", "Clickjacking"]
    assert profile["program"] == "Acme"
    assert profile["source_bundle_sha256"] == "deadbeef"

    import jsonschema

    schema = json.loads(
        (ROOT / "schemas" / "program-profile.schema.json").read_text(encoding="utf-8")
    )
    jsonschema.validate(profile, schema)

    assert scope_guard.evaluate(
        profile, "https://app.example.com/login", check_policy_age=False
    )["in_scope"]
    assert scope_guard.evaluate(
        profile, "https://sub.partner.example.net/login", check_policy_age=False
    )["in_scope"]
    assert not scope_guard.evaluate(
        profile, "https://api.example.com/login", check_policy_age=False
    )["in_scope"]
    assert not scope_guard.evaluate(
        profile, "https://app.example.com.evil.test/login", check_policy_age=False
    )["in_scope"]


def test_profile_refuses_bundle_with_no_eligible_scope(bundle):
    for scope in bundle["structured_scopes"]:
        scope["eligible_for_submission"] = False
    with pytest.raises(h1.HackerOneError, match="eligible_for_submission=true"):
        h1.program_profile_from_bundle(bundle)


def test_profile_rejects_mismatched_handle(bundle):
    bundle["program"]["handle"] = "other"
    with pytest.raises(h1.HackerOneError):
        h1.program_profile_from_bundle(bundle)
