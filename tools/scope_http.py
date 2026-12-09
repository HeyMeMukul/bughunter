#!/usr/bin/env python3
"""Scope-pinned HTTP client.

The URL gate checks a name; DNS can answer differently a moment later. This
client resolves the name, checks every address against the program scope's
deny ranges, and connects to the checked address while sending the original
Host header and TLS SNI. Redirects are re-checked at every hop.

This is for platform-owned requests. It is deliberately strict:
  - private, loopback, link-local, multicast, reserved, CGNAT and metadata
    addresses are denied unless --allow-private is set for a lab;
  - only http and https are supported;
  - a failed scope decision or DNS failure sends no request.

Usage:
    python3 tools/scope_http.py check --url https://api.example.com/x --profile profile.json
    python3 tools/scope_http.py fetch --url https://api.example.com/x --profile profile.json
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import argparse
import http.client
import ipaddress
import json
import socket
import ssl
import urllib.parse

from tools import scope_guard

DENY_NETWORKS = (
    ipaddress.ip_network("100.64.0.0/10"),      # CGNAT
    ipaddress.ip_network("169.254.169.254/32"),  # cloud metadata
    ipaddress.ip_network("fd00:ec2::254/128"),   # AWS IPv6 metadata
)


class ScopeHTTPError(RuntimeError):
    def __init__(self, message: str, reasons: list[str] | None = None):
        super().__init__(message)
        self.reasons = reasons or []


def is_denied_ip(value: str) -> bool:
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return True
    if (
        address.is_private or address.is_loopback or address.is_link_local
        or address.is_multicast or address.is_reserved or address.is_unspecified
    ):
        return True
    return any(address in network for network in DENY_NETWORKS if network.version == address.version)


def check_url(
    url: str,
    profile: dict,
    *,
    allow_private: bool = False,
    check_policy_age: bool = True,
    max_policy_age_days: int = 30,
) -> dict:
    parsed = urllib.parse.urlsplit(url)
    reasons: list[str] = []
    if parsed.scheme not in {"http", "https"}:
        reasons.append(f"unsupported scheme: {parsed.scheme or '(none)'}")
    if not parsed.hostname:
        reasons.append("URL has no hostname")
    if parsed.username or parsed.password:
        reasons.append("URL userinfo is not allowed")
    if reasons:
        return {"allowed": False, "url": url, "ips": [], "reasons": reasons, "scope": None}

    decision = scope_guard.evaluate(
        profile, url,
        max_policy_age_days=max_policy_age_days,
        check_policy_age=check_policy_age,
    )
    if not decision.get("in_scope"):
        return {
            "allowed": False, "url": url, "ips": [],
            "reasons": decision.get("reasons", ["scope decision denied"]),
            "scope": decision,
        }

    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    try:
        infos = socket.getaddrinfo(parsed.hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        return {"allowed": False, "url": url, "ips": [], "reasons": [f"DNS resolution failed: {exc}"], "scope": decision}

    ips: list[str] = []
    for info in infos:
        address = info[4][0]
        if address not in ips:
            ips.append(address)
    denied = [address for address in ips if is_denied_ip(address)]
    if denied and not allow_private:
        return {
            "allowed": False, "url": url, "ips": ips,
            "reasons": [f"address denied (private/reserved/metadata): {address}" for address in denied],
            "scope": decision,
        }
    if not ips:
        return {"allowed": False, "url": url, "ips": [], "reasons": ["DNS returned no addresses"], "scope": decision}
    return {"allowed": True, "url": url, "ips": ips, "reasons": [], "scope": decision, "port": port}


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, host: str, ip: str, port: int, timeout: float):
        super().__init__(host, port, timeout=timeout)
        self._ip = ip

    def connect(self):  # noqa: D401
        self.sock = socket.create_connection((self._ip, self.port), self.timeout, self.source_address)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host: str, ip: str, port: int, timeout: float, context: ssl.SSLContext):
        super().__init__(host, port, timeout=timeout, context=context)
        self._ip = ip

    def connect(self):  # noqa: D401
        sock = socket.create_connection((self._ip, self.port), self.timeout, self.source_address)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


def fetch(
    url: str,
    profile: dict,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    data: bytes | str | None = None,
    timeout: float = 20.0,
    max_redirects: int = 3,
    max_bytes: int = 5 * 1024 * 1024,
    allow_private: bool = False,
    check_policy_age: bool = True,
    max_policy_age_days: int = 30,
) -> dict:
    method = method.upper()
    if isinstance(data, str):
        data = data.encode("utf-8")
    current = url
    history: list[str] = []
    for _ in range(max_redirects + 1):
        check = check_url(
            current, profile,
            allow_private=allow_private,
            check_policy_age=check_policy_age,
            max_policy_age_days=max_policy_age_days,
        )
        if not check["allowed"]:
            raise ScopeHTTPError("; ".join(check["reasons"]), check["reasons"])
        parsed = urllib.parse.urlsplit(current)
        port = check.get("port") or (443 if parsed.scheme == "https" else 80)
        path = urllib.parse.urlunsplit(("", "", parsed.path or "/", parsed.query, ""))
        default_port = 443 if parsed.scheme == "https" else 80
        host_header = parsed.hostname if port == default_port else f"{parsed.hostname}:{port}"

        last_error: Exception | None = None
        response = None
        for ip in check["ips"]:
            try:
                if parsed.scheme == "https":
                    context = ssl.create_default_context()
                    connection = _PinnedHTTPSConnection(parsed.hostname, ip, port, timeout, context)
                else:
                    connection = _PinnedHTTPConnection(parsed.hostname, ip, port, timeout)
                connection.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
                connection.putheader("Host", host_header)
                for key, value in (headers or {}).items():
                    connection.putheader(key, value)
                if data is not None and method not in {"GET", "HEAD"}:
                    connection.putheader("Content-Length", str(len(data)))
                connection.endheaders(data)
                raw = connection.getresponse()
                body = raw.read(max_bytes + 1)
                response = {
                    "status": raw.status,
                    "reason": raw.reason,
                    "headers": {key: value for key, value in raw.getheaders()},
                    "body": body[:max_bytes],
                    "url": current,
                    "ip": ip,
                    "history": history,
                }
                break
            except Exception as exc:  # noqa: BLE001
                last_error = exc
                continue
        if response is None:
            raise ScopeHTTPError(f"connection failed: {last_error}")

        location = response["headers"].get("Location") or response["headers"].get("location")
        if response["status"] in {301, 302, 303, 307, 308} and location:
            history.append(current)
            current = urllib.parse.urljoin(current, location)
            if response["status"] == 303 or (response["status"] in {301, 302} and method == "POST"):
                method = "GET"
                data = None
            continue
        return response
    raise ScopeHTTPError(f"redirect limit exceeded ({max_redirects})")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Scope-pinned HTTP client")
    sub = parser.add_subparsers(dest="command", required=True)

    check = sub.add_parser("check")
    check.add_argument("--url", required=True)
    check.add_argument("--profile", required=True)
    check.add_argument("--allow-private", action="store_true")

    fetch_cmd = sub.add_parser("fetch")
    fetch_cmd.add_argument("--url", required=True)
    fetch_cmd.add_argument("--profile", required=True)
    fetch_cmd.add_argument("--method", default="GET")
    fetch_cmd.add_argument("--header", action="append", default=[])
    fetch_cmd.add_argument("--data")
    fetch_cmd.add_argument("--output")
    fetch_cmd.add_argument("--timeout", type=float, default=20)
    fetch_cmd.add_argument("--max-redirects", type=int, default=3)
    fetch_cmd.add_argument("--allow-private", action="store_true")

    args = parser.parse_args(argv)
    profile = scope_guard.load_profile(Path(args.profile))

    if args.command == "check":
        result = check_url(args.url, profile, allow_private=args.allow_private)
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0 if result["allowed"] else 1

    headers: dict[str, str] = {}
    for item in args.header:
        if ":" not in item:
            print(f"invalid header (want Name: Value): {item}", file=sys.stderr)
            return 2
        name, value = item.split(":", 1)
        headers[name.strip()] = value.strip()
    try:
        response = fetch(
            args.url, profile,
            method=args.method, headers=headers, data=args.data,
            timeout=args.timeout, max_redirects=args.max_redirects,
            allow_private=args.allow_private,
        )
    except ScopeHTTPError as exc:
        print(json.dumps({"ok": False, "error": str(exc), "reasons": exc.reasons}, indent=2))
        return 1
    if args.output:
        Path(args.output).parent.mkdir(parents=True, exist_ok=True)
        Path(args.output).write_bytes(response["body"])
    print(json.dumps({
        "ok": True,
        "status": response["status"],
        "url": response["url"],
        "ip": response["ip"],
        "bytes": len(response["body"]),
        "redirects": response["history"],
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
