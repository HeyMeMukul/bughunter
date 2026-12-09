#!/usr/bin/env python3
"""Replay a captured evidence exchange and compare the response.

The request is sent through the scope-pinned HTTP client, so a redirect or a
DNS change cannot escape the program profile. A redacted bundle is not a
credential store: pass fresh auth headers with --header when the target needs
them.

Usage:
    python3 tools/replay_capture.py --bundle engagement/evidence/FIND-001 \\
        --profile engagement/programs/example.json --entry 0 \\
        --header "Authorization: Bearer <fresh>" --output replay.json
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import argparse
import json
import re

from tools.scope_http import ScopeHTTPError, fetch
from tools.scope_guard import load_profile
from tools.traffic_har import build_har

SKIP_HEADERS = {"host", "content-length", "connection", "transfer-encoding", "accept-encoding"}


def _normalise(text: str) -> str:
    return " ".join((text or "").replace("\r\n", "\n").split())


def replay(
    bundle: Path,
    profile: dict,
    *,
    entry_index: int = 0,
    headers: dict[str, str] | None = None,
    data: bytes | str | None = None,
    timeout: float = 20.0,
    allow_private: bool = False,
) -> dict:
    har = build_har(Path(bundle))
    entries = har["log"]["entries"]
    if not entries:
        raise ValueError("bundle has no request/response entry")
    if entry_index < 0 or entry_index >= len(entries):
        raise ValueError(f"entry index out of range: {entry_index}")
    entry = entries[entry_index]
    request = entry["request"]
    expected = entry["response"]

    request_headers = {
        item["name"]: item["value"] for item in request.get("headers", [])
        if item.get("name", "").lower() not in SKIP_HEADERS
    }
    request_headers.update(headers or {})
    body = data
    if body is None and request.get("postData"):
        body = request["postData"].get("text", "")

    try:
        response = fetch(
            request["url"], profile,
            method=request.get("method", "GET"),
            headers=request_headers,
            data=body,
            timeout=timeout,
            allow_private=allow_private,
        )
    except ScopeHTTPError as exc:
        return {
            "ok": False,
            "match": False,
            "error": str(exc),
            "reasons": exc.reasons,
            "expected_url": request["url"],
        }

    actual_text = response["body"].decode("utf-8", errors="replace")
    expected_text = (expected.get("content") or {}).get("text", "")
    status_match = int(response["status"]) == int(expected.get("status", 0))
    body_match = _normalise(actual_text) == _normalise(expected_text)
    return {
        "ok": True,
        "match": status_match and body_match,
        "status_match": status_match,
        "body_match": body_match,
        "status_expected": expected.get("status", 0),
        "status_actual": response["status"],
        "request_url": request["url"],
        "final_url": response["url"],
        "ip": response["ip"],
        "redirects": response["history"],
        "expected_bytes": len(expected_text.encode("utf-8")),
        "actual_bytes": len(response["body"]),
        "actual_body_preview": actual_text[:500],
        "expected_body_preview": expected_text[:500],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Replay a captured evidence exchange")
    parser.add_argument("--bundle", required=True)
    parser.add_argument("--profile", required=True)
    parser.add_argument("--entry", type=int, default=0)
    parser.add_argument("--header", action="append", default=[])
    parser.add_argument("--data")
    parser.add_argument("--timeout", type=float, default=20)
    parser.add_argument("--allow-private", action="store_true")
    parser.add_argument("--output")
    args = parser.parse_args(argv)

    headers: dict[str, str] = {}
    for item in args.header:
        if ":" not in item:
            print(f"invalid header (want Name: Value): {item}", file=sys.stderr)
            return 2
        name, value = item.split(":", 1)
        headers[name.strip()] = value.strip()

    profile = load_profile(Path(args.profile))
    try:
        result = replay(
            Path(args.bundle), profile,
            entry_index=args.entry,
            headers=headers,
            data=args.data,
            timeout=args.timeout,
            allow_private=args.allow_private,
        )
    except ValueError as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
        return 2
    if args.output:
        Path(args.output).parent.mkdir(parents=True, exist_ok=True)
        Path(args.output).write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result.get("match") else 1


if __name__ == "__main__":
    raise SystemExit(main())
