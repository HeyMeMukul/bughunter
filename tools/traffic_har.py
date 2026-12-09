#!/usr/bin/env python3
"""Export an evidence bundle as HAR 1.2.

The bundle is the redacted request/response set produced by
``tools/evidence/capture.py``. HAR is the standard interchange format for
traffic, so an analyst or a reviewer can open the exchange without our tooling.

Usage:
    python3 tools/traffic_har.py export --bundle engagement/evidence/FIND-001 \\
        --output engagement/reports/FIND-001.har
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import argparse
import json
import urllib.parse
from datetime import datetime, timezone

HAR_VERSION = "1.2"


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _split_http(text: str) -> tuple[str, list[tuple[str, str]], str]:
    """Split a raw HTTP message into start line, headers, and body."""
    normalized = text.replace("\r\n", "\n")
    head, _, body = normalized.partition("\n\n")
    lines = head.split("\n")
    start = lines[0] if lines else ""
    headers: list[tuple[str, str]] = []
    for line in lines[1:]:
        if ":" in line:
            name, value = line.split(":", 1)
            headers.append((name.strip(), value.strip()))
    return start, headers, body


def _header_value(headers: list[tuple[str, str]], name: str) -> str:
    for key, value in headers:
        if key.lower() == name.lower():
            return value
    return ""


def _cookies(headers: list[tuple[str, str]]) -> list[dict]:
    raw = _header_value(headers, "Cookie")
    out = []
    for part in raw.split(";"):
        if "=" in part:
            name, value = part.split("=", 1)
            out.append({"name": name.strip(), "value": value.strip()})
    return out


def _query(url: str) -> list[dict]:
    parsed = urllib.parse.urlsplit(url)
    return [{"name": key, "value": value} for key, value in urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)]


def _request_entry(raw: str, *, target: str, manifest: dict) -> dict:
    start, headers, body = _split_http(raw)
    parts = start.split()
    method = parts[0] if parts else "GET"
    path = parts[1] if len(parts) > 1 else "/"
    version = parts[2] if len(parts) > 2 else "HTTP/1.1"
    host = _header_value(headers, "Host")
    split_path = urllib.parse.urlsplit(path)
    if target:
        parsed = urllib.parse.urlsplit(target)
        url = urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, split_path.path, split_path.query, ""))
    elif host:
        url = urllib.parse.urlunsplit(("https", host, split_path.path, split_path.query, ""))
    else:
        url = path
    mime = _header_value(headers, "Content-Type")
    return {
        "method": method,
        "url": url,
        "httpVersion": version,
        "headers": [{"name": key, "value": value} for key, value in headers],
        "queryString": _query(url),
        "cookies": _cookies(headers),
        "headersSize": -1,
        "bodySize": len(body.encode("utf-8")),
        **({"postData": {"mimeType": mime, "text": body}} if body else {}),
    }


def _response_entry(raw: str) -> dict:
    start, headers, body = _split_http(raw)
    parts = start.split(None, 2)
    version = parts[0] if parts else "HTTP/1.1"
    try:
        status = int(parts[1]) if len(parts) > 1 else 0
    except ValueError:
        status = 0
    status_text = parts[2] if len(parts) > 2 else ""
    mime = _header_value(headers, "Content-Type") or "application/octet-stream"
    return {
        "status": status,
        "statusText": status_text,
        "httpVersion": version,
        "headers": [{"name": key, "value": value} for key, value in headers],
        "cookies": _cookies(headers),
        "content": {
            "size": len(body.encode("utf-8")),
            "mimeType": mime,
            "text": body,
        },
        "redirectURL": _header_value(headers, "Location"),
        "headersSize": -1,
        "bodySize": len(body.encode("utf-8")),
    }


def build_har(bundle_dir: Path) -> dict:
    bundle_dir = Path(bundle_dir)
    manifest_path = bundle_dir / "manifest.json"
    if not manifest_path.exists():
        raise ValueError(f"manifest.json missing in {bundle_dir}")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    target = str(manifest.get("target", ""))
    entries = []
    started = str(manifest.get("created_at", "")) or _now()

    requests = [entry for entry in manifest.get("entries", []) if entry.get("type") == "request"]
    responses = {entry.get("file", ""): entry for entry in manifest.get("entries", []) if entry.get("type") == "response"}
    for index, request_entry in enumerate(requests):
        request_path = bundle_dir / request_entry.get("file", "")
        if not request_path.exists():
            continue
        response_entry = responses.get(request_entry.get("file", "").replace("request-", "response-"))
        if response_entry is None:
            # Pair by ordinal when the names do not follow request-/response-.
            response_list = [entry for entry in manifest.get("entries", []) if entry.get("type") == "response"]
            response_entry = response_list[index] if index < len(response_list) else None
        response_text = ""
        if response_entry:
            response_path = bundle_dir / response_entry.get("file", "")
            if response_path.exists():
                response_text = response_path.read_text(encoding="utf-8", errors="replace")
        request_text = request_path.read_text(encoding="utf-8", errors="replace")
        entries.append({
            "startedDateTime": started,
            "time": 0,
            "request": _request_entry(request_text, target=target, manifest=manifest),
            "response": _response_entry(response_text) if response_text else {
                "status": 0, "statusText": "", "httpVersion": "HTTP/1.1",
                "headers": [], "cookies": [], "content": {"size": 0, "mimeType": "", "text": ""},
                "redirectURL": "", "headersSize": -1, "bodySize": 0,
            },
            "cache": {},
            "timings": {"send": 0, "wait": 0, "receive": 0},
        })

    return {
        "log": {
            "version": HAR_VERSION,
            "creator": {"name": "bugbounty-framework", "version": "1.0.0"},
            "entries": entries,
        }
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Export an evidence bundle as HAR 1.2")
    sub = parser.add_subparsers(dest="command", required=True)
    export = sub.add_parser("export")
    export.add_argument("--bundle", required=True)
    export.add_argument("--output")
    args = parser.parse_args(argv)
    try:
        har = build_har(Path(args.bundle))
    except ValueError as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
        return 2
    text = json.dumps(har, indent=2, sort_keys=True) + "\n"
    if args.output:
        Path(args.output).parent.mkdir(parents=True, exist_ok=True)
        Path(args.output).write_text(text, encoding="utf-8")
    print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
