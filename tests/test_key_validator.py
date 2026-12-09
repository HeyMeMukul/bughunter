from __future__ import annotations

import base64
import importlib.util
import json
import stat
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "tools"
MODULE_PATH = TOOLS / "key_validator.py"

GITHUB_TOKEN = "ghp_" + "A" * 36


def _load():
    import sys

    if str(TOOLS) not in sys.path:
        sys.path.insert(0, str(TOOLS))
    spec = importlib.util.spec_from_file_location("key_validator", MODULE_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


kv = _load()
import operator_gate  # noqa: E402


def _approval(tmp_path: Path, action: str = "credential_validation") -> Path:
    directory = tmp_path / "gate"
    created = operator_gate.create(
        "KEY-VALIDATION",
        action,
        "validate an owned test key",
        "read-only identity request to the provider",
        "stop on any invalid or inconclusive result",
        "revoke the key if it was exposed",
        directory,
    )
    operator_gate.approve(Path(created["path"]), "operator", "approved for test")
    return Path(created["path"])


def _candidates(tmp_path: Path, items: list[dict]) -> Path:
    path = tmp_path / "candidates.json"
    path.write_text(json.dumps(items), encoding="utf-8")
    return path


def _server(payloads: dict[str, tuple[int, dict]], calls: list[dict], auth_header: str | None = None):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            calls.append({"path": self.path, "authorization": self.headers.get("Authorization")})
            status, body = payloads.get(self.path, (404, {"error": "not found"}))
            raw = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread


def test_dry_run_never_contacts_a_provider(tmp_path, monkeypatch, capsys):
    def fail(*args, **kwargs):
        raise AssertionError("network request in dry-run")

    monkeypatch.setattr(kv, "_request", fail)
    path = _candidates(tmp_path, [{"provider": "github", "secret": GITHUB_TOKEN, "source": "js"}])
    assert kv.main(["--input", str(path), "--output-dir", str(tmp_path / "out"), "--json"]) == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["live"] is False
    assert summary["requests_made"] == 0
    record = json.loads((tmp_path / "out" / "key_validation.jsonl").read_text().splitlines()[0])
    assert record["status"] == "planned"
    assert record["masked"] != GITHUB_TOKEN
    assert GITHUB_TOKEN not in (tmp_path / "out" / "key_validation.jsonl").read_text()


def test_live_valid_key_returns_principal_and_audit(tmp_path, monkeypatch, capsys):
    calls: list[dict] = []
    server, thread = _server({"/user": (200, {"login": "alice"})}, calls)
    try:
        monkeypatch.setitem(kv.PROVIDERS["github"], "url", f"http://127.0.0.1:{server.server_port}/user")
        path = _candidates(tmp_path, [{"provider": "github", "secret": GITHUB_TOKEN, "source": "js"}])
        out = tmp_path / "out"
        approvals = tmp_path / "approvals"
        assert kv.main([
            "--input", str(path), "--allow-live", "--acknowledge-provider-sharing", "--approval", str(_approval(tmp_path)), "--approval-note", "authorized test of our own key",
            "--output-dir", str(out), "--approvals-dir", str(approvals), "--json",
        ]) == 0
        summary = json.loads(capsys.readouterr().out)
        assert summary["counts"]["valid"] == 1
        record = json.loads((out / "key_validation.jsonl").read_text().splitlines()[0])
        assert record["status"] == "valid"
        assert record["principal"] == "login=alice"
        assert calls[0]["authorization"] == f"token {GITHUB_TOKEN}"
        audit = next(approvals.glob("key-validation-*.json"))
        assert stat.S_IMODE(audit.stat().st_mode) == 0o600
        audit_text = audit.read_text(encoding="utf-8")
        assert GITHUB_TOKEN not in audit_text
        assert "authorized test" in audit_text
    finally:
        server.shutdown()
        thread.join(timeout=5)


def test_live_rejects_bad_key(tmp_path, monkeypatch, capsys):
    calls: list[dict] = []
    server, thread = _server({"/user": (401, {"message": "Bad credentials"})}, calls)
    try:
        monkeypatch.setitem(kv.PROVIDERS["github"], "url", f"http://127.0.0.1:{server.server_port}/user")
        path = _candidates(tmp_path, [{"provider": "github", "secret": GITHUB_TOKEN}])
        assert kv.main([
            "--input", str(path), "--allow-live", "--acknowledge-provider-sharing", "--approval", str(_approval(tmp_path)), "--approval-note", "authorized test of our own key",
            "--output-dir", str(tmp_path / "out"), "--approvals-dir", str(tmp_path / "approvals"), "--json",
        ]) == 0
        capsys.readouterr()
        record = json.loads((tmp_path / "out" / "key_validation.jsonl").read_text().splitlines()[0])
        assert record["status"] == "invalid"
    finally:
        server.shutdown()
        thread.join(timeout=5)


def test_live_requires_approval_artifact(tmp_path):
    path = _candidates(tmp_path, [{"provider": "github", "secret": GITHUB_TOKEN}])
    assert kv.main([
        "--input", str(path), "--allow-live", "--acknowledge-provider-sharing",
        "--output-dir", str(tmp_path / "out"),
    ]) == 2


def test_live_rejects_wrong_approval_action(tmp_path):
    path = _candidates(tmp_path, [{"provider": "github", "secret": GITHUB_TOKEN}])
    approval = _approval(tmp_path, action="sensitive_data_handling")
    assert kv.main([
        "--input", str(path), "--allow-live", "--acknowledge-provider-sharing", "--approval", str(approval),
        "--output-dir", str(tmp_path / "out"), "--approvals-dir", str(tmp_path / "approvals"),
    ]) == 1


def test_twilio_pair_and_missing_pair_field(tmp_path, monkeypatch, capsys):
    calls: list[dict] = []
    sid = "AC" + "a" * 32
    token = "b" * 32
    server, thread = _server({f"/Accounts/{sid}.json": (200, {"sid": sid})}, calls)
    try:
        monkeypatch.setitem(
            kv.PROVIDERS["twilio"], "url",
            f"http://127.0.0.1:{server.server_port}/Accounts/{{account_sid}}.json",
        )
        path = _candidates(tmp_path, [
            {"provider": "twilio", "secret": token},
            {"provider": "twilio", "secret": token, "account_sid": sid},
        ])
        assert kv.main([
            "--input", str(path), "--allow-live", "--acknowledge-provider-sharing", "--approval", str(_approval(tmp_path)), "--approval-note", "authorized test of our own key",
            "--output-dir", str(tmp_path / "out"), "--approvals-dir", str(tmp_path / "approvals"), "--json",
        ]) == 0
        capsys.readouterr()
        records = [json.loads(line) for line in (tmp_path / "out" / "key_validation.jsonl").read_text().splitlines()]
        assert records[0]["status"] == "manual"
        assert records[1]["status"] == "valid"
        expected = "Basic " + base64.b64encode(f"{sid}:{token}".encode()).decode()
        assert calls[-1]["authorization"] == expected
    finally:
        server.shutdown()
        thread.join(timeout=5)


def test_trufflehog_input_and_unknown_provider(tmp_path, capsys):
    path = tmp_path / "truffle.jsonl"
    path.write_text(
        json.dumps({"Raw": GITHUB_TOKEN, "DetectorName": "Github"}) + "\n"
        + json.dumps({"Raw": "some-unclassified-value", "DetectorName": "Custom"}) + "\n",
        encoding="utf-8",
    )
    assert kv.main(["--trufflehog", str(path), "--output-dir", str(tmp_path / "out"), "--json"]) == 0
    capsys.readouterr()
    records = [json.loads(line) for line in (tmp_path / "out" / "key_validation.jsonl").read_text().splitlines()]
    assert records[0]["provider"] == "github"
    assert records[0]["status"] == "planned"
    assert records[1]["status"] == "refused"


def test_manual_provider_is_not_sent(tmp_path, monkeypatch, capsys):
    def fail(*args, **kwargs):
        raise AssertionError("manual provider must not be contacted")

    monkeypatch.setattr(kv, "_request", fail)
    path = _candidates(tmp_path, [{"provider": "manual", "secret": "some-unknown-secret-value"}])
    assert kv.main(["--input", str(path), "--output-dir", str(tmp_path / "out"), "--json"]) == 0
    capsys.readouterr()
    record = json.loads((tmp_path / "out" / "key_validation.jsonl").read_text().splitlines()[0])
    assert record["status"] == "refused"


def test_live_requires_provider_sharing_acknowledgment(tmp_path, capsys):
    path = _candidates(tmp_path, [{"provider": "github", "secret": GITHUB_TOKEN}])
    assert kv.main([
        "--input", str(path), "--allow-live", "--approval", str(_approval(tmp_path)),
        "--output-dir", str(tmp_path / "out"), "--approvals-dir", str(tmp_path / "approvals"),
    ]) == 2
    assert "acknowledge-provider-sharing" in capsys.readouterr().err


def test_manual_and_unknown_providers_are_refused(tmp_path, monkeypatch, capsys):
    def fail(*args, **kwargs):
        raise AssertionError("refused provider must not be contacted")

    monkeypatch.setattr(kv, "_request", fail)
    path = _candidates(tmp_path, [
        {"provider": "manual", "secret": "unknown-secret-value"},
        {"provider": "made-up-provider", "secret": "another-unknown-secret"},
    ])
    assert kv.main(["--input", str(path), "--output-dir", str(tmp_path / "out"), "--json"]) == 0
    capsys.readouterr()
    records = [json.loads(line) for line in (tmp_path / "out" / "key_validation.jsonl").read_text().splitlines()]
    assert [record["status"] for record in records] == ["refused", "refused"]
    assert all("not contacted" in record["detail"] for record in records)


def test_acknowledgment_is_recorded_in_summary_and_audit(tmp_path, monkeypatch, capsys):
    calls: list[dict] = []
    server, thread = _server({"/user": (200, {"login": "alice"})}, calls)
    try:
        monkeypatch.setitem(kv.PROVIDERS["github"], "url", f"http://127.0.0.1:{server.server_port}/user")
        path = _candidates(tmp_path, [{"provider": "github", "secret": GITHUB_TOKEN}])
        out = tmp_path / "out"
        approvals = tmp_path / "approvals"
        assert kv.main([
            "--input", str(path), "--allow-live", "--acknowledge-provider-sharing",
            "--approval", str(_approval(tmp_path)), "--approval-note", "authorized test",
            "--output-dir", str(out), "--approvals-dir", str(approvals), "--json",
        ]) == 0
        summary = json.loads(capsys.readouterr().out)
        assert summary["provider_sharing_acknowledged"] is True
        audit = json.loads(next(approvals.glob("key-validation-*.json")).read_text(encoding="utf-8"))
        assert audit["provider_sharing_acknowledged"] is True
        assert GITHUB_TOKEN not in json.dumps(audit)
    finally:
        server.shutdown()
        thread.join(timeout=5)
