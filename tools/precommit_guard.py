#!/usr/bin/env python3
"""Block engagement data and credentials from entering the public repository.

Run manually:
    python3 tools/precommit_guard.py

Enable as a git hook:
    git config core.hooksPath .githooks

This is a local safety net, not a substitute for review. If a secret has ever
been committed, rotate it and rewrite history; deleting it in a later commit is
not enough.
"""
from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

PATH_RULES = [
    (re.compile(r"(^|/)engagement/"), "engagement data"),
    (re.compile(r"(^|/)engagements/"), "engagement archive"),
    (re.compile(r"(^|/)results/"), "worker result artifacts"),
    (re.compile(r"(^|/)tasks/task-\d"), "task files"),
    (re.compile(r"^state\.json(\.bak)?$"), "engagement state"),
    (re.compile(r"^target_prompt.*\.md$"), "target prompt"),
    (re.compile(r"(^|/)\.creds\.sh$"), "credentials file"),
    (re.compile(r"(^|/)\.env(\..*)?$"), "environment file"),
    (re.compile(r"\.(pem|key|p12|pfx)$"), "private key material"),
    (re.compile(r"(^|/)\.playwright-mcp/"), "browser session state"),
    (re.compile(r"(^|/)\.cache/"), "cache"),
    (re.compile(r"(^|/)docs/SELL_READY/"), "internal sales docs"),
    (re.compile(r"(^|/)docs/_internal/"), "internal docs"),
    (re.compile(r"(^|/)LICENSE-COMMERCIAL\.md$"), "commercial license"),
]

SECRET_RULES = [
    ("GitHub classic token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b")),
    ("GitHub fine-grained token", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{40,}\b")),
    ("OpenAI-style key", re.compile(r"\bsk-[A-Za-z0-9]{32,}\b")),
    ("AWS access key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{20,}\b")),
    ("private key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    ("HackerOne token", re.compile(r"H1_API_TOKEN\s*=\s*[\"']?[A-Za-z0-9]{20,}")),
    ("Brave key", re.compile(r"BRAVE_API_KEY\s*=\s*[\"']?[A-Za-z0-9_-]{24,}")),
    ("Shodan key", re.compile(r"SHODAN_API_KEY\s*=\s*[\"']?[A-Za-z0-9]{20,}")),
    ("Twilio token", re.compile(r"TWILIO_AUTH_TOKEN\s*=\s*[\"']?[a-f0-9]{32}")),
]
KNOWN_FAKE = {"AKIAABCDEFGHIJKLMNOP"}
FIXTURE_PREFIXES = ("tests/", "knowledge/fixtures/")


def staged_files() -> list[str]:
    try:
        out = subprocess.run(
            ["git", "diff", "--cached", "--name-only", "-z"],
            cwd=ROOT,
            check=True,
            capture_output=True,
        ).stdout
    except (subprocess.CalledProcessError, FileNotFoundError):
        return []
    return [part for part in out.decode("utf-8", "replace").split("\0") if part]


def staged_text(rel: str) -> str:
    try:
        out = subprocess.run(
            ["git", "show", f":{rel}"],
            cwd=ROOT,
            check=True,
            capture_output=True,
        ).stdout
    except subprocess.CalledProcessError:
        return ""
    if b"\0" in out:
        return ""  # binary
    return out.decode("utf-8", "ignore")


def main() -> int:
    files = staged_files()
    if not files:
        return 0

    findings: list[tuple[str, str]] = []
    for rel in files:
        for pattern, reason in PATH_RULES:
            if pattern.search(rel):
                findings.append((rel, reason))
                break
        else:
            text = staged_text(rel)
            fixture = rel.startswith(FIXTURE_PREFIXES)
            for label, pattern in SECRET_RULES:
                for match in pattern.finditer(text):
                    value = match.group(0)
                    if any(fake in value for fake in KNOWN_FAKE):
                        continue
                    if label == "private key" and fixture:
                        continue
                    findings.append((rel, f"possible {label}"))
                    break

    if not findings:
        return 0

    print("Commit blocked: staged files look like engagement data or credentials.", file=sys.stderr)
    for rel, reason in findings:
        print(f"  ✗ {rel} — {reason}", file=sys.stderr)
    print(
        "\nUnstage them:\n"
        "  git restore --staged <file>\n"
        "Then keep engagement artifacts in a private workspace, not the public repo.\n"
        "If a real secret was ever committed, rotate it and rewrite history.",
        file=sys.stderr,
    )
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
