#!/usr/bin/env python3
"""Mask secrets in trufflehog JSONL output and optionally keep a 0600 raw copy.

Trufflehog's `Raw` field contains the live secret. The scanner should not leave
that at rest in a 0644 artifact. This helper replaces `Raw` with `[REDACTED]`,
adds `masked` and `sha256`, and writes the result as mode 0600.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path


def mask(value: str) -> str:
    if len(value) < 8:
        return "***"
    return f"{value[:6]}…{value[-4:]}"


def _write_private(path: Path, text: str) -> None:
    """Write ``text`` so the file is 0600 from creation, not after a chmod race."""
    path = Path(path)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            fd = -1
            handle.write(text)
    finally:
        if fd != -1:
            os.close(fd)
    # A pre-existing file keeps its old mode on open; tighten it after the write.
    os.chmod(path, 0o600)


def process(path: Path, raw_out: Path | None = None) -> dict:
    path = Path(path)
    if not path.exists():
        return {"ok": False, "error": "input not found", "findings": 0}
    masked_lines = []
    raw_lines = []
    findings = 0
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if not line.strip():
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            masked_lines.append(line)
            continue
        if not isinstance(item, dict):
            masked_lines.append(json.dumps(item))
            continue
        raw_lines.append(line)
        secret = item.get("Raw") or item.get("raw")
        if isinstance(secret, str) and secret:
            findings += 1
            item["masked"] = mask(secret)
            item["sha256"] = hashlib.sha256(secret.encode("utf-8")).hexdigest()
            item["Raw"] = "[REDACTED]"
            item.pop("raw", None)
        masked_lines.append(json.dumps(item, sort_keys=True))
    if raw_out:
        raw_out = Path(raw_out)
        raw_out.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        _write_private(raw_out, "\n".join(raw_lines) + "\n")
    _write_private(path, "\n".join(masked_lines) + "\n")
    return {
        "ok": True,
        "findings": findings,
        "masked_path": str(path),
        "raw_path": str(raw_out) if raw_out else None,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", required=True, help="trufflehog JSONL file")
    parser.add_argument("--raw-out", help="optional 0600 raw JSONL copy")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    result = process(Path(args.input), Path(args.raw_out) if args.raw_out else None)
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"masked findings: {result.get('findings', 0)}")
        print(f"output: {result.get('masked_path')}")
        if result.get("raw_path"):
            print(f"raw (0600): {result['raw_path']}")
    return 0 if result.get("ok") else 2


if __name__ == "__main__":
    raise SystemExit(main())
