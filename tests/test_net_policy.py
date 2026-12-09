from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from tools.net_policy import (
    BlockedByStop,
    Governor,
    Profile,
    RequestCapExceeded,
    RequestLedger,
    resolve_profile,
)


class _Server:
    def __init__(self, handler):
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    @property
    def base_url(self) -> str:
        host, port = self.httpd.server_address
        return f"http://{host}:{port}"

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=2)


def _profile(**kwargs) -> Profile:
    defaults = dict(name="test", rps=0, burst=0, max_per_host=0, max_global=0,
                    jitter=0, cache_ttl=0, max_retries=0, base_delay=0, max_delay=0)
    defaults.update(kwargs)
    return Profile(**defaults)


class CountingHandler(BaseHTTPRequestHandler):
    count = 0

    def do_GET(self):  # noqa: N802
        type(self).count += 1
        body = b'{"ok":true}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):  # noqa: D401
        return


class RetryHandler(BaseHTTPRequestHandler):
    count = 0

    def do_GET(self):  # noqa: N802
        type(self).count += 1
        if type(self).count == 1:
            self.send_response(429)
            self.send_header("Retry-After", "0")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        body = b"recovered"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):  # noqa: D401
        return


@pytest.fixture
def counting_server():
    CountingHandler.count = 0
    server = _Server(CountingHandler)
    yield server
    server.close()


@pytest.fixture
def retry_server():
    RetryHandler.count = 0
    server = _Server(RetryHandler)
    yield server
    server.close()


def test_resolve_profile(monkeypatch):
    assert resolve_profile("quiet").rps == 2
    assert resolve_profile("balanced").rps == 5
    assert resolve_profile("aggressive").rps == 20
    assert resolve_profile("off").rps == 0
    monkeypatch.setenv("NET_RATE_PROFILE", "quiet")
    assert resolve_profile(None).name == "quiet"
    assert resolve_profile("balanced").name == "balanced"


def test_token_bucket_waits_for_refill():
    now = [100.0]
    sleeps: list[float] = []

    def clock():
        return now[0]

    def sleeper(seconds):
        sleeps.append(seconds)
        now[0] += seconds

    governor = Governor(_profile(rps=2, burst=1), clock=clock, sleeper=sleeper)
    governor._take_token("example.com")
    governor._take_token("example.com")
    assert sleeps and sleeps[0] == pytest.approx(0.5, abs=0.01)


def test_cache_serves_second_get(counting_server, tmp_path):
    governor = Governor(
        _profile(cache_ttl=60),
        task_id="TASK-001",
        ledger_path=tmp_path / "ledger.ndjson",
    )
    first = governor.request("GET", counting_server.base_url + "/")
    second = governor.request("GET", counting_server.base_url + "/")
    assert first.status == 200
    assert second.from_cache is True
    assert CountingHandler.count == 1
    assert governor.ledger.count() == 2


def test_retry_on_429(retry_server, tmp_path):
    governor = Governor(
        _profile(max_retries=1, base_delay=0, max_delay=0),
        task_id="TASK-002",
        ledger_path=tmp_path / "ledger.ndjson",
    )
    response = governor.request("GET", retry_server.base_url + "/")
    assert response.status == 200
    assert response.attempts == 2
    assert response.body == b"recovered"
    assert governor.ledger.count() == 2


def test_request_cap_stops_and_writes_artifact(counting_server, tmp_path):
    stop = tmp_path / "TASK.stop"
    governor = Governor(
        _profile(),
        task_id="TASK-003",
        ledger_path=tmp_path / "ledger.ndjson",
        request_cap=1,
        stop_file=stop,
    )
    assert governor.request("GET", counting_server.base_url + "/").status == 200
    with pytest.raises(RequestCapExceeded):
        governor.request("GET", counting_server.base_url + "/")
    assert stop.exists()


def test_existing_stop_artifact_blocks(counting_server, tmp_path):
    stop = tmp_path / "TASK.stop"
    stop.write_text("stop\n")
    governor = Governor(_profile(), task_id="TASK-004", ledger_path=tmp_path / "ledger.ndjson", stop_file=stop)
    with pytest.raises(BlockedByStop):
        governor.request("GET", counting_server.base_url + "/")


def test_ledger_redacts_query_and_userinfo(tmp_path):
    ledger = RequestLedger(tmp_path / "ledger.ndjson", "TASK-005")
    governor = Governor(_profile(), task_id="TASK-005", ledger_path=tmp_path / "ledger.ndjson")
    row = governor._row("GET", "https://user:pass@example.com/path?token=secret", 200, 10, 1, 1, False, "")
    ledger.append(row)
    stored = ledger.rows()[0]
    assert "secret" not in stored["url"]
    assert "user:pass" not in stored["url"]
    assert stored["url"].endswith("/path?REDACTED")


def test_off_profile_is_passthrough(counting_server, tmp_path):
    governor = Governor(resolve_profile("off"), task_id="TASK-006", ledger_path=tmp_path / "ledger.ndjson")
    response = governor.request("GET", counting_server.base_url + "/")
    assert response.status == 200
    assert response.attempts == 1
    assert governor.profile.cache_ttl == 0
