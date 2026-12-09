#!/usr/bin/env python3
"""Dependency-free local lab for the Point 4 pipeline tests.

The server binds to ``127.0.0.1`` on an ephemeral port (``port=0``), serves only
synthetic accounts, and never touches the network. It exposes two controlled,
intentionally vulnerable surfaces plus their safe controls:

* ``/api/users/<id>`` — BOLA/IDOR: any authenticated caller can read any user.
* ``/api/secure/users/<id>`` — enforces ownership; the negative control.
* ``/search?q=`` — reflects the query without escaping (XSS surface).
* ``/safe-search?q=`` — HTML-escapes the query; the safe baseline.

Run manually with ``python3 tests/lab/server.py``; it prints the chosen origin.
"""
from __future__ import annotations

import html
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

# Synthetic data only. Addresses use the reserved .invalid TLD.
USERS = {
    "attacker-1": {
        "id": "attacker-1",
        "owner_id": "attacker-1",
        "email": "attacker@lab.invalid",
        "marker": "LAB-ATTACKER-MARKER",
    },
    "victim-1": {
        "id": "victim-1",
        "owner_id": "victim-1",
        "email": "victim@lab.invalid",
        "marker": "LAB-VICTIM-MARKER",
    },
}
TOKENS = {
    "lab-attacker-token": "attacker-1",
    "lab-victim-token": "victim-1",
}


class LabHandler(BaseHTTPRequestHandler):
    """Minimal deterministic HTTP handler for offline pipeline tests."""

    server_version = "FrameworkLab/1.0"
    sys_version = ""

    def log_message(self, fmt: str, *args) -> None:  # noqa: A002 - stdlib signature
        """Keep test output quiet; this lab is intentionally not production code."""
        return

    def do_GET(self) -> None:  # noqa: N802 - stdlib naming
        parsed = urlsplit(self.path)
        path = parsed.path.rstrip("/") or "/"

        if path in {"/", "/health"}:
            self._json(200, {"status": "ok", "lab": "pipeline", "synthetic": True})
            return

        if path == "/search":
            query = parse_qs(parsed.query, keep_blank_values=True)
            value = (query.get("q") or [""])[0]
            # Intentionally unescaped: the XSS surface under test.
            body = (
                "<!doctype html><html><body>"
                f"<p>You searched for: {value}</p>"
                "</body></html>"
            )
            self._send(200, body, "text/html; charset=utf-8")
            return

        if path == "/safe-search":
            query = parse_qs(parsed.query, keep_blank_values=True)
            value = (query.get("q") or [""])[0]
            body = (
                "<!doctype html><html><body>"
                f"<p>You searched for: {html.escape(value)}</p>"
                "</body></html>"
            )
            self._send(200, body, "text/html; charset=utf-8")
            return

        if path.startswith("/api/secure/users/"):
            self._user_record(path.rsplit("/", 1)[-1], enforce_owner=True)
            return

        if path.startswith("/api/users/"):
            self._user_record(path.rsplit("/", 1)[-1], enforce_owner=False)
            return

        self._json(404, {"error": "not_found"})

    def _caller(self) -> str | None:
        header = self.headers.get("Authorization", "")
        scheme, _, token = header.partition(" ")
        if scheme.lower() != "bearer":
            return None
        return TOKENS.get(token.strip())

    def _user_record(self, user_id: str, *, enforce_owner: bool) -> None:
        caller = self._caller()
        if caller is None:
            self._json(401, {"error": "unauthorized"})
            return
        user = USERS.get(user_id)
        if user is None:
            self._json(404, {"error": "not_found"})
            return
        if enforce_owner and user["owner_id"] != caller:
            self._json(403, {"error": "forbidden"})
            return
        self._json(200, user)

    def _json(self, status: int, payload: dict) -> None:
        self._send(status, json.dumps(payload), "application/json; charset=utf-8")

    def _send(self, status: int, body: str, content_type: str) -> None:
        encoded = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(encoded)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Lab", "synthetic-only")
        self.end_headers()
        self.wfile.write(encoded)


class RunningLab:
    """Start/stop wrapper used by pytest fixtures."""

    def __init__(self) -> None:
        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), LabHandler)
        self._thread = threading.Thread(
            target=self._httpd.serve_forever,
            name="framework-lab",
            daemon=True,
        )

    def start(self) -> "RunningLab":
        self._thread.start()
        return self

    @property
    def bound_address(self) -> tuple[str, int]:
        host, port = self._httpd.server_address[:2]
        return str(host), int(port)

    @property
    def origin(self) -> str:
        host, port = self.bound_address
        return f"http://{host}:{port}"

    def stop(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join(timeout=5)

    def __enter__(self) -> "RunningLab":
        return self.start()

    def __exit__(self, *exc_info) -> None:
        self.stop()


def start_lab() -> RunningLab:
    """Bind ``127.0.0.1:0`` and start serving in a daemon thread."""
    return RunningLab().start()


def main() -> int:
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), LabHandler)
    host, port = httpd.server_address[:2]
    print(f"lab listening on http://{host}:{port} (synthetic data only)")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
