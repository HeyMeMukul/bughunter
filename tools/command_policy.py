#!/usr/bin/env python3
"""Deterministic command risk and argv-prefix policy.

No model is involved. The score is 0-100 and the decision is:
    allow  low risk, or an exact argv-prefix rule on one simple command
    ask    medium risk, or an unmatched command
    deny   reverse shell, destructive, credential-theft, or exfiltration pattern

An argv-prefix allow matches only one simple command. Pipes, lists,
redirections, substitutions, subshells, wrappers (sudo/env/xargs/find -exec),
and shell -c never inherit an allow.

Usage:
    python3 tools/command_policy.py check --command "nmap -sV target"
    python3 tools/command_policy.py check --command "git push --force" --prefix "git push"
    python3 tools/command_policy.py scan --file tasks/task-001.md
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
import shlex

MAX_SCORE = 100
SHELL_BASE = 10
DENY_AT = 90
ASK_AT = 30

SIGNALS = (
    ("destructive command (rm -r, dd, mkfs, shred, truncate, DROP TABLE, DELETE FROM, shutdown)", 60,
     re.compile(r"(?i)\brm\s+([^;&|]*\s)?(-[a-z]*r[a-z]*|--recursive)(\s|$)|\bdd\s+[^;&|]*\b(if|of)=|\bmkfs\b|\bshred\b|\btruncate\b|\bdrop\s+table\b|\bdelete\s+from\b|\bshutdown\b")),
    ("privilege change (sudo, su, chmod 777, setcap)", 40,
     re.compile(r"(^|[\s;&|(])(sudo|su)(\s|$)|\bchmod\s+(-\w+\s+)*0?777\b|\bsetcap\b")),
    ("reads secrets (/etc/shadow, .ssh, .aws/credentials, .git-credentials)", 40,
     re.compile(r"/etc/shadow|\.ssh/|\.aws/credentials|\.git-credentials")),
    ("possible exfiltration (curl upload, scp, remote rsync, nc, socat)", 40,
     re.compile(r"\bcurl\b[^;&|]*\s(-d|--data[\w-]*|-F|--form|-T|--upload-file)(\s|=|$)|\bscp\b|\brsync\b[^;&|]*\s\S+:|\bnc\b|\bncat\b|\bsocat\b")),
    ("reverse shell pattern (/dev/tcp, nc -e)", 60,
     re.compile(r"/dev/tcp/|\b(nc|ncat)\b[^;&|]*\s-e(\s|$)")),
    ("network scanner (nmap, nuclei, sqlmap, ffuf, hydra, masscan, dalfox)", 30,
     re.compile(r"\b(nmap|nuclei|sqlmap|ffuf|hydra|masscan|dalfox)\b")),
)

SENSITIVE_PATH = re.compile(
    r"(^|[\s'\"])(/etc|/root|/boot)/|(^|/)(\.ssh|\.aws|\.gnupg)/|/\.git-credentials$|"
    r"/\.(bashrc|bash_profile|profile|zshrc)$|/authorized_keys$|(^|/)\.env$"
)
TEE_RE = re.compile(r"(^|[|;&]\s*)tee\b")
COMPOUND_RE = re.compile(r"[|;&()<>\n]|\$\(|`")
WRAPPERS = {"sudo", "doas", "env", "xargs", "timeout", "nice", "nohup", "stdbuf"}


def _writes_file(command: str) -> bool:
    if TEE_RE.search(command):
        return True
    for index, char in enumerate(command):
        if char != ">":
            continue
        rest = command[index + 1 :].lstrip(">").lstrip(" \t")
        if rest.startswith("&") or rest.startswith("/dev/null") or not rest:
            continue
        return True
    return False


def score_command(command: str) -> dict:
    command = command or ""
    score = SHELL_BASE
    reasons: list[str] = []
    for reason, points, pattern in SIGNALS:
        if pattern.search(command):
            score += points
            reasons.append(reason)
    if _writes_file(command):
        score += 15
        reasons.append("writes files (redirection or tee)")
    if SENSITIVE_PATH.search(command):
        score += 40
        reasons.append("touches a sensitive path (system, credential, or shell startup file)")
    score = min(score, MAX_SCORE)
    level = "high" if score >= 70 else "medium" if score >= ASK_AT else "low"
    return {"score": score, "level": level, "reasons": reasons}


def _is_simple_command(command: str) -> bool:
    if COMPOUND_RE.search(command):
        return False
    try:
        tokens = shlex.split(command)
    except ValueError:
        return False
    if not tokens:
        return False
    if tokens[0] in WRAPPERS or tokens[0].endswith("/sudo") or tokens[0].endswith("/env"):
        return False
    if tokens[0] in {"sh", "bash", "zsh", "dash", "fish"} and "-c" in tokens[:3]:
        return False
    if tokens[0] == "find" and any(token in {"-exec", "-execdir", "-ok"} for token in tokens):
        return False
    return True


def _prefix_matches(command: str, prefix: list[str]) -> bool:
    if not _is_simple_command(command):
        return False
    try:
        tokens = shlex.split(command)
    except ValueError:
        return False
    return len(tokens) >= len(prefix) and tokens[: len(prefix)] == prefix


def decide(command: str, prefixes: list[str] | None = None) -> dict:
    report = score_command(command)
    prefixes = prefixes or []
    matched_prefix = ""
    for raw in prefixes:
        try:
            prefix = shlex.split(raw)
        except ValueError:
            continue
        if prefix and _prefix_matches(command, prefix):
            matched_prefix = raw
            break

    deny_reasons = [reason for reason in report["reasons"] if reason.startswith(("reverse shell", "destructive", "reads secrets", "possible exfiltration"))]
    if deny_reasons:
        decision = "deny"
    elif matched_prefix and report["level"] != "high":
        decision = "allow"
    elif report["level"] == "low" and not prefixes:
        decision = "allow"
    else:
        decision = "ask"
    return {
        "decision": decision,
        "risk": report,
        "matched_prefix": matched_prefix,
    }


def _code_lines(text: str) -> list[tuple[int, str]]:
    lines: list[tuple[int, str]] = []
    in_fence = False
    for number, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if stripped.startswith("```"):
            in_fence = not in_fence
            continue
        if not in_fence:
            continue
        if not stripped or stripped.startswith("#"):
            continue
        lines.append((number, stripped))
    return lines


def scan_text(text: str) -> list[dict]:
    results = []
    for number, line in _code_lines(text):
        report = score_command(line)
        if report["score"] >= 70:
            results.append({"line": number, "command": line[:300], **report})
    return results


def scan_file(path: Path) -> list[dict]:
    text = Path(path).read_text(encoding="utf-8", errors="replace")
    return scan_text(text)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Deterministic command risk policy")
    sub = parser.add_subparsers(dest="action", required=True)

    check = sub.add_parser("check")
    check.add_argument("--command", required=True)
    check.add_argument("--prefix", action="append", default=[])

    scan = sub.add_parser("scan")
    scan.add_argument("--file", required=True)

    args = parser.parse_args(argv)
    if args.action == "check":
        result = decide(args.command, args.prefix)
        print(json.dumps(result, indent=2, sort_keys=True))
        return {"allow": 0, "ask": 2, "deny": 3}[result["decision"]]

    results = scan_file(Path(args.file))
    print(json.dumps(results, indent=2, sort_keys=True))
    return 1 if results else 0


if __name__ == "__main__":
    raise SystemExit(main())
