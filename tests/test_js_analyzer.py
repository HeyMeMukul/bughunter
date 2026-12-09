from __future__ import annotations

import importlib.util
import json
import stat
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "tools"
MODULE_PATH = TOOLS / "js_analyzer.py"

FAKE_GOOGLE_KEY_A = "AIza" + "A" * 35
FAKE_GOOGLE_KEY_B = "AIza" + "B" * 35
FAKE_GITHUB_TOKEN = "ghp_" + "A" * 36


def _load():
    import sys

    if str(TOOLS) not in sys.path:
        sys.path.insert(0, str(TOOLS))
    spec = importlib.util.spec_from_file_location("js_analyzer", MODULE_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


js = _load()


def _profile(tmp_path: Path, patterns: list[str]) -> Path:
    from datetime import datetime, timezone

    profile = {
        "program": "test",
        "policy_fetched_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "in_scope": patterns,
        "out_of_scope": [],
        "known_issue_urls": [],
        "known_patterns": [],
        "accepted_patterns": [],
        "rejected_patterns": [],
        "triage_preferences": [],
        "rate_limits": {},
        "required_headers": [],
    }
    path = tmp_path / "profile.json"
    path.write_text(json.dumps(profile), encoding="utf-8")
    return path


@pytest.fixture
def artifacts(tmp_path: Path) -> Path:
    root = tmp_path / "artifacts"
    root.mkdir()
    (root / "app.js").write_text(
        'const API = "/api/v1/users";\n'
        'fetch("/api/v1/orders?user_id=123&limit=10");\n'
        'document.location = "/login?redirect=" + redirect + "&method=oauth";\n'
        'axios.post("/api/v1/upload", {file: f, account_id: 1, csrf_token: "abc"});\n'
        'const cfg = {api_key: "' + FAKE_GOOGLE_KEY_A + '", '
        'token: "' + FAKE_GITHUB_TOKEN + '"};\n',
        encoding="utf-8",
    )
    (root / "page.html").write_text(
        '<form action="/account/update"><input name="email"><input name="display_name"></form>\n'
        '<script src="/static/app.js"></script>\n',
        encoding="utf-8",
    )
    (root / "app.js.map").write_text(
        json.dumps(
            {
                "version": 3,
                "sources": ["src/secret.ts"],
                "sourcesContent": [
                    "fetch('/api/map-endpoint?map_param=1'); "
                    "const k='" + FAKE_GOOGLE_KEY_B + "';"
                ],
            }
        ),
        encoding="utf-8",
    )
    return root


def test_extracts_endpoints_params_and_masks_secrets(tmp_path, artifacts, capsys):
    out = tmp_path / "out"
    assert js.main(["--input", str(artifacts), "--base-url", "https://app.example.com", "--output-dir", str(out), "--json"]) == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["counts"]["endpoints"] >= 5
    assert summary["counts"]["params"] >= 6
    assert summary["counts"]["secrets"] >= 3

    endpoints = (out / "endpoints.txt").read_text(encoding="utf-8")
    assert "https://app.example.com/api/v1/users" in endpoints
    assert "https://app.example.com/api/v1/orders?user_id=123&limit=10" in endpoints
    assert "https://app.example.com/login?redirect=EXPR&method=oauth" in endpoints
    assert "https://app.example.com/api/v1/upload" in endpoints
    assert "/static/app.js" not in endpoints

    params = (out / "params.txt").read_text(encoding="utf-8").splitlines()
    for expected in ("user_id", "limit", "redirect", "method", "email", "account_id", "csrf_token", "map_param"):
        assert expected in params

    analysis = json.loads((out / "js_analysis.json").read_text(encoding="utf-8"))
    types = {item["type"] for item in analysis["secrets"]}
    assert {"github_token", "google_api_key"} <= types
    assert "raw" not in json.dumps(analysis)
    assert FAKE_GITHUB_TOKEN not in json.dumps(analysis)
    assert FAKE_GOOGLE_KEY_A not in json.dumps(analysis)


def test_write_raw_secrets_is_private_and_explicit(tmp_path, artifacts, capsys):
    out = tmp_path / "out"
    assert js.main(["--input", str(artifacts), "--output-dir", str(out), "--write-raw-secrets", "--allow-raw-secrets", "--json"]) == 0
    capsys.readouterr()
    raw_path = out / "secrets.local.jsonl"
    assert raw_path.exists()
    assert stat.S_IMODE(raw_path.stat().st_mode) == 0o600
    raw_text = raw_path.read_text(encoding="utf-8")
    assert "ghp_" in raw_text
    assert FAKE_GITHUB_TOKEN not in (out / "secrets_masked.json").read_text(encoding="utf-8")
    assert FAKE_GITHUB_TOKEN not in (out / "js_analysis.json").read_text(encoding="utf-8")


def test_url_mode_requires_in_scope_profile(tmp_path):
    profile = _profile(tmp_path, ["https://allowed.example/*"])
    with pytest.raises(SystemExit, match="scope_guard denied"):
        js.main(
            [
                "--url",
                "https://denied.example/app.js",
                "--profile",
                str(profile),
                "--output-dir",
                str(tmp_path / "out"),
            ]
        )


def test_url_mode_fetches_when_in_scope(tmp_path):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            body = b'fetch("/api/live?account_id=1");'
            self.send_response(200)
            self.send_header("Content-Type", "application/javascript")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        url = f"http://127.0.0.1:{server.server_port}/app.js"
        profile = _profile(tmp_path, [f"http://127.0.0.1:{server.server_port}/*"])
        out = tmp_path / "out"
        assert js.main(["--url", url, "--profile", str(profile), "--output-dir", str(out), "--json"]) == 0
        endpoints = (out / "endpoints.txt").read_text(encoding="utf-8")
        assert f"{url}/api/live?account_id=1" in endpoints or "/api/live?account_id=1" in endpoints
    finally:
        server.shutdown()
        thread.join(timeout=5)


def test_url_mode_does_not_follow_redirects(tmp_path):
    calls = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            calls.append(self.path)
            if self.path == "/app.js":
                self.send_response(302)
                self.send_header("Location", "/evil.js")
                self.end_headers()
            else:
                body = b'fetch("/api/evil");'
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        url = f"http://127.0.0.1:{server.server_port}/app.js"
        profile = _profile(tmp_path, [f"http://127.0.0.1:{server.server_port}/*"])
        with pytest.raises(SystemExit, match="fetch failed"):
            js.main(["--url", url, "--profile", str(profile), "--output-dir", str(tmp_path / "out")])
        assert calls == ["/app.js"]
    finally:
        server.shutdown()
        thread.join(timeout=5)


def test_concatenation_and_static_assets():
    joined = js._join_concatenated('document.location = "/login?redirect=" + redirect + "&method=oauth"')
    assert joined == "/login?redirect=EXPR&method=oauth"
    assert js._normalize_endpoint("/static/app.js") is None
    assert js._normalize_endpoint("/api/v1/users") == "/api/v1/users"


def test_sensitive_query_values_are_redacted():
    result = js.scan_text('fetch("/api/cb?access_token=supersecret&id=1");', "app.js", "https://app.example.com")
    assert result["endpoints"][0]["url"] == "https://app.example.com/api/cb?access_token=REDACTED&id=1"
    assert "supersecret" not in result["endpoints"][0]["context"]


def test_file_size_cap_produces_warning(tmp_path, capsys):
    root = tmp_path / "in"
    root.mkdir()
    (root / "big.js").write_text("fetch('/api/secret');" + "A" * 200, encoding="utf-8")
    out = tmp_path / "out"
    assert js.main(["--input", str(root), "--output-dir", str(out), "--max-file-bytes", "50", "--json"]) == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["warnings"]
    assert not (out / "endpoints.txt").read_text(encoding="utf-8").strip()


def test_security_patterns_detect_and_do_not_echo():
    import security_patterns as sp

    found = sp.detect("token = " + FAKE_GITHUB_TOKEN)
    assert found is not None
    pattern, secret = found
    assert pattern.provider == "github"
    assert sp.mask(secret) != secret
    assert sp.looks_like_secret("A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6")
    assert not sp.looks_like_secret("aaaaaaaaaaaaaaaaaaaaaaaa")


def test_line_cap_truncates_before_regex_and_warns(tmp_path, capsys):
    root = tmp_path / "in"
    root.mkdir()
    (root / "long.js").write_text(
        'fetch("/api/v1/first");' + ("A" * 400) + 'fetch("/api/v1/hidden");',
        encoding="utf-8",
    )
    out = tmp_path / "out"
    assert js.main([
        "--input", str(root), "--output-dir", str(out),
        "--max-line-chars", "200", "--json",
    ]) == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["max_line_chars"] == 200
    assert any("exceeded --max-line-chars" in warning for warning in summary["warnings"])
    endpoints = (out / "endpoints.txt").read_text(encoding="utf-8")
    assert "/api/v1/first" in endpoints
    assert "/api/v1/hidden" not in endpoints


def test_simple_template_literals_become_expr():
    result = js.scan_text(
        "const url = `/api/v1/users/${userId}/orders?account_id=${acct.id}`;",
        "app.js",
        "https://app.example.com",
    )
    urls = {entry["url"] for entry in result["endpoints"]}
    assert "https://app.example.com/api/v1/users/EXPR/orders?account_id=EXPR" in urls
    assert result["truncated_lines"] == 0


def test_use_jsluice_missing_binary_is_a_warning(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(js.shutil, "which", lambda name: None)
    root = tmp_path / "in"
    root.mkdir()
    (root / "app.js").write_text('fetch("/api/builtin");', encoding="utf-8")
    out = tmp_path / "out"
    assert js.main([
        "--input", str(root), "--output-dir", str(out), "--use-jsluice", "--json",
    ]) == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["jsluice"] is False
    assert any("not installed" in warning for warning in summary["warnings"])


def test_use_jsluice_merges_and_masks_output(tmp_path, monkeypatch, capsys):
    from types import SimpleNamespace

    raw_secret = "AKIA" + "A" * 16

    def fake_run(command, **kwargs):
        if command[1] == "urls":
            stdout = json.dumps({"url": "/api/jsluice?token=supersecret", "method": "POST"}) + "\n"
        else:
            stdout = json.dumps({"kind": "AWSAccessKey", "data": {"value": raw_secret}}) + "\n"
        return SimpleNamespace(returncode=0, stdout=stdout, stderr="")

    monkeypatch.setattr(js.shutil, "which", lambda name: "/usr/local/bin/jsluice")
    monkeypatch.setattr(js.subprocess, "run", fake_run)
    root = tmp_path / "in"
    root.mkdir()
    (root / "app.js").write_text('fetch("/api/builtin");', encoding="utf-8")
    out = tmp_path / "out"
    assert js.main([
        "--input", str(root), "--output-dir", str(out), "--use-jsluice", "--json",
    ]) == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["jsluice"] is True
    endpoints = (out / "endpoints.txt").read_text(encoding="utf-8")
    assert "/api/jsluice?token=REDACTED" in endpoints
    masked = (out / "secrets_masked.json").read_text(encoding="utf-8")
    assert "jsluice_AWSAccessKey" in masked
    assert raw_secret not in masked
    assert "supersecret" not in masked
