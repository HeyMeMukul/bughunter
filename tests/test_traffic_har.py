from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from tools.evidence.hash_manifest import build_manifest
from tools.replay_capture import replay
from tools.traffic_har import build_har


class Handler(BaseHTTPRequestHandler):
    body = b"hello-replay"
    auth: list[str] = []

    def do_GET(self):  # noqa: N802
        type(self).auth.append(self.headers.get("Authorization", ""))
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(type(self).body)))
        self.end_headers()
        self.wfile.write(type(self).body)

    def log_message(self, *args):
        return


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


def _bundle(tmp_path: Path, base_url: str, response_body: str) -> Path:
    bundle = tmp_path / "bundle"
    bundle.mkdir()
    (bundle / "request-001.raw").write_text(
        f"GET / HTTP/1.1\nHost: 127.0.0.1\nAuthorization: Bearer test\n\n"
    )
    (bundle / "response-001.raw").write_text(
        f"HTTP/1.1 200 OK\nContent-Type: text/plain\n\n{response_body}"
    )
    build_manifest(
        bundle,
        finding_id="FIND-001",
        target=base_url + "/",
        program="test",
        policy_version="2026-11-25T00:00:00Z",
        account_roles=["attacker"],
    )
    return bundle


def test_har_export_from_fixture():
    har = build_har(Path("tests/fixtures/bola_confirmed/evidence"))
    assert har["log"]["version"] == "1.2"
    assert len(har["log"]["entries"]) == 1
    entry = har["log"]["entries"][0]
    assert entry["request"]["method"] == "GET"
    assert entry["request"]["url"] == "https://api.example.com/api/invoices/8842"
    assert entry["response"]["status"] == 200
    assert "victim-invoice-8842" in entry["response"]["content"]["text"]


def test_replay_matches(tmp_path):
    Handler.body = b"hello-replay"
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{httpd.server_address[1]}"
    try:
        bundle = _bundle(tmp_path, base, "hello-replay")
        result = replay(bundle, _profile(), allow_private=True)
        assert result["ok"] is True
        assert result["match"] is True
        assert result["status_match"] is True
        assert result["body_match"] is True
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=2)


def test_replay_detects_body_mismatch(tmp_path):
    Handler.body = b"hello-replay"
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{httpd.server_address[1]}"
    try:
        bundle = _bundle(tmp_path, base, "a different body")
        result = replay(bundle, _profile(), allow_private=True)
        assert result["ok"] is True
        assert result["match"] is False
        assert result["body_match"] is False
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=2)


def test_replay_fails_closed_on_private_without_flag(tmp_path):
    Handler.body = b"hello-replay"
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{httpd.server_address[1]}"
    try:
        bundle = _bundle(tmp_path, base, "hello-replay")
        result = replay(bundle, _profile(), allow_private=False)
        assert result["ok"] is False
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=2)
