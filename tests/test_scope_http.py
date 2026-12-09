from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from tools.scope_http import ScopeHTTPError, check_url, fetch, is_denied_ip


def _profile() -> dict:
    return {
        "program": "test",
        "policy_fetched_at": "2026-11-25T00:00:00Z",
        "in_scope": ["127.0.0.1", "http://127.0.0.1/*"],
        "out_of_scope": [],
        "path_exclusions": [],
        "api_version_exclusions": [],
        "excluded_vulnerability_types": [],
        "third_party_assets": [],
        "minimum_severity": "low",
        "known_issue_urls": [],
        "known_patterns": [],
        "accepted_patterns": [],
        "rejected_patterns": [],
        "triage_preferences": [],
        "rate_limits": {"requests_per_second": 2},
        "required_headers": [],
        "outcomes": [],
    }


class Handler(BaseHTTPRequestHandler):
    hosts: list[str] = []

    def do_GET(self):  # noqa: N802
        type(self).hosts.append(self.headers.get("Host", ""))
        if self.path == "/start":
            self.send_response(302)
            self.send_header("Location", "/final")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if self.path == "/redirect-evil":
            self.send_response(302)
            self.send_header("Location", "http://10.0.0.1/")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        body = b"final-body" if self.path == "/final" else b"ok"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):  # noqa: N802
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length)
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        return


@pytest.fixture
def server():
    Handler.hosts = []
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}"
    httpd.shutdown()
    httpd.server_close()
    thread.join(timeout=2)


def test_denied_addresses():
    assert is_denied_ip("127.0.0.1") is True
    assert is_denied_ip("10.0.0.1") is True
    assert is_denied_ip("169.254.169.254") is True
    assert is_denied_ip("100.64.0.1") is True
    assert is_denied_ip("::1") is True
    assert is_denied_ip("8.8.8.8") is False


def test_private_address_denied_unless_allowed():
    result = check_url("http://127.0.0.1/", _profile(), check_policy_age=False)
    assert result["allowed"] is False
    assert any("address denied" in reason for reason in result["reasons"])

    allowed = check_url("http://127.0.0.1/", _profile(), allow_private=True, check_policy_age=False)
    assert allowed["allowed"] is True
    assert "127.0.0.1" in allowed["ips"]


def test_out_of_scope_host_is_denied():
    result = check_url("http://example.invalid/", _profile(), allow_private=True, check_policy_age=False)
    assert result["allowed"] is False


def test_invalid_scheme_and_userinfo():
    assert check_url("ftp://127.0.0.1/x", _profile(), allow_private=True, check_policy_age=False)["allowed"] is False
    assert check_url("http://user:pass@127.0.0.1/x", _profile(), allow_private=True, check_policy_age=False)["allowed"] is False


def test_fetch_pins_address_and_sends_host(server):
    response = fetch(server + "/", _profile(), allow_private=True, check_policy_age=False)
    assert response["status"] == 200
    assert response["body"] == b"ok"
    assert response["ip"] == "127.0.0.1"
    assert Handler.hosts[-1].startswith("127.0.0.1:")


def test_redirect_is_rechecked_and_followed(server):
    response = fetch(server + "/start", _profile(), allow_private=True, check_policy_age=False)
    assert response["status"] == 200
    assert response["body"] == b"final-body"
    assert response["history"] == [server + "/start"]


def test_redirect_to_out_of_scope_host_is_rejected(server):
    profile = _profile()
    with pytest.raises(ScopeHTTPError):
        fetch(server + "/redirect-evil", profile, allow_private=True, check_policy_age=False)


def test_post_body_is_sent(server):
    response = fetch(server + "/echo", _profile(), method="POST", data=b"payload",
                     allow_private=True, check_policy_age=False)
    assert response["status"] == 200
    assert response["body"] == b"payload"


def test_cli_check(server, tmp_path, capsys):
    import json
    profile_path = tmp_path / "profile.json"
    profile_path.write_text(json.dumps(_profile()))
    from tools import scope_http
    code = scope_http.main([
        "check", "--url", server + "/", "--profile", str(profile_path), "--allow-private",
    ])
    assert code == 0
    data = json.loads(capsys.readouterr().out)
    assert data["allowed"] is True
