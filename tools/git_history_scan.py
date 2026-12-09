#!/usr/bin/env python3
"""Scan a local git repository's history for secrets (trufflehog/git-hound-inspired).

Requires a local clone; this tool never clones or contacts the target. It prefers
``trufflehog``, then ``gitleaks``, then a bounded ``git log -p`` fallback. All
findings are masked; a 0600 raw file is written only with ``--write-raw``.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOLS_DIR = Path(__file__).resolve().parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import security_patterns as sp  # noqa: E402

TOOL_VERSION = "1.0.0"


def _utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _run(command: list[str], timeout: float, cwd: str | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(command, capture_output=True, text=True, timeout=timeout, cwd=cwd)


def _finding(value: str, provider: str, source: str, line: int | str, commit: str = "", context: str = "") -> dict:
    detected = sp.detect(value)
    pattern = detected[0] if detected else None
    secret = detected[1] if detected else value
    return {
        "provider": provider or (pattern.provider if pattern else "manual"),
        "type": pattern.name if pattern else "high_entropy_value",
        "confidence": pattern.confidence if pattern else "low",
        "masked": sp.mask(secret),
        "sha256": sp.digest(secret),
        "length": len(secret),
        "source": source,
        "line": line,
        "commit": commit,
        "context": context[:240],
        "raw": secret,
    }


def scan_git_history(repo: Path, max_commits: int, timeout: float) -> list[dict]:
    result = _run(
        ["git", "log", "-p", "--all", "-n", str(max_commits), "--pretty=format:commit %H", "--no-color"],
        timeout,
        cwd=str(repo),
    )
    if result.returncode != 0:
        raise SystemExit(f"git log failed: {result.stderr.strip()[:300]}")
    findings = []
    commit = ""
    file_name = ""
    seen = set()
    for raw_line in result.stdout.splitlines():
        if raw_line.startswith("commit "):
            commit = raw_line.split(" ", 1)[1].strip()
            continue
        if raw_line.startswith("diff --git "):
            parts = raw_line.split(" b/", 1)
            file_name = parts[1] if len(parts) == 2 else raw_line
            continue
        if not raw_line.startswith("+") or raw_line.startswith("+++"):
            continue
        text = raw_line[1:]
        line_findings: list[tuple[str, str]] = []
        line_seen = set()
        for pattern in sp.PATTERNS:
            for match in pattern.regex.finditer(text):
                secret = match.group("value") if "value" in match.re.groupindex else match.group(0)
                if not secret:
                    continue
                digest = sp.digest(secret)
                if digest in seen or digest in line_seen:
                    continue
                line_seen.add(digest)
                line_findings.append((pattern.provider, secret))
        for match in re.finditer(
            r"""(?i)([A-Za-z_][A-Za-z0-9_]*(?:key|secret|token|pass|auth)[A-Za-z0-9_]*)\s*[:=]\s*["']([^"'\r\n]{20,200})["']""",
            text,
        ):
            value = match.group(2)
            if sp.detect(value) or not sp.looks_like_secret(value):
                continue
            digest = sp.digest(value)
            if digest in seen or digest in line_seen:
                continue
            line_seen.add(digest)
            line_findings.append(("manual", value))
        context = text
        for _, secret in sorted(line_findings, key=lambda item: len(item[1]), reverse=True):
            context = context.replace(secret, "[REDACTED]")
        for provider, secret in line_findings:
            digest = sp.digest(secret)
            seen.add(digest)
            findings.append(_finding(
                secret,
                provider,
                f"{repo.name}/{file_name}",
                "",
                commit,
                context,
            ))
    return findings


def scan_trufflehog(repo: Path, timeout: float) -> list[dict]:
    result = _run(
        ["trufflehog", "git", f"file://{repo}", "--json", "--no-update"],
        timeout,
        cwd=str(repo),
    )
    if result.returncode not in (0, 183):
        raise SystemExit(f"trufflehog failed: {result.stderr.strip()[:300]}")
    findings = []
    for line in result.stdout.splitlines():
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        raw = item.get("Raw") or item.get("raw")
        if not isinstance(raw, str) or not raw:
            continue
        metadata = item.get("SourceMetadata") or {}
        data = ((metadata.get("Data") or {}).get("Git") or {}) if isinstance(metadata, dict) else {}
        findings.append(_finding(
            raw,
            str(item.get("DetectorName") or "manual").lower(),
            str(data.get("file") or repo.name),
            data.get("line", ""),
            str(data.get("commit") or ""),
            "",
        ))
    return findings


def scan_gitleaks(repo: Path, timeout: float) -> list[dict]:
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as handle:
        report = Path(handle.name)
    try:
        result = _run(
            ["gitleaks", "detect", "--source", str(repo), "--report-format", "json",
             "--report-path", str(report), "--no-banner"],
            timeout,
            cwd=str(repo),
        )
        if result.returncode not in (0, 1):
            raise SystemExit(f"gitleaks failed: {result.stderr.strip()[:300]}")
        try:
            items = json.loads(report.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return []
        findings = []
        for item in items if isinstance(items, list) else []:
            secret = item.get("Secret")
            if not isinstance(secret, str) or not secret:
                continue
            findings.append(_finding(
                secret,
                str(item.get("RuleID") or "manual"),
                str(item.get("File") or repo.name),
                item.get("StartLine", ""),
                str(item.get("Commit") or ""),
                str(item.get("Match") or "").replace(secret, "[REDACTED]"),
            ))
        return findings
    finally:
        report.unlink(missing_ok=True)


def _dedupe(findings: list[dict]) -> list[dict]:
    seen = set()
    result = []
    for item in findings:
        key = (item["sha256"], item.get("commit"), item.get("source"))
        if key in seen:
            continue
        seen.add(key)
        result.append(item)
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", required=True, help="path to a local git clone")
    parser.add_argument("--tool", choices=["auto", "trufflehog", "gitleaks", "git"], default="auto")
    parser.add_argument("--max-commits", type=int, default=200)
    parser.add_argument("--timeout", type=float, default=120.0)
    parser.add_argument("--output-dir", default="engagement/recon/git-history")
    parser.add_argument("--write-raw", action="store_true", help="write 0600 secrets.local.jsonl")
    parser.add_argument("--allow-raw-secrets", action="store_true", help="required with --write-raw")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    repo = Path(args.repo).resolve()
    if not (repo / ".git").exists():
        print(f"error: not a git repository: {repo}", file=sys.stderr)
        return 2
    if not 1 <= args.max_commits <= 10000:
        print("error: --max-commits must be 1-10000", file=sys.stderr)
        return 2
    if args.write_raw and not args.allow_raw_secrets:
        print("error: --write-raw requires --allow-raw-secrets", file=sys.stderr)
        return 2

    selected = args.tool
    if selected == "auto":
        selected = "trufflehog" if shutil.which("trufflehog") else "gitleaks" if shutil.which("gitleaks") else "git"
    if selected == "trufflehog" and not shutil.which("trufflehog"):
        selected = "git"
    if selected == "gitleaks" and not shutil.which("gitleaks"):
        selected = "git"

    try:
        if selected == "trufflehog":
            findings = scan_trufflehog(repo, args.timeout)
        elif selected == "gitleaks":
            findings = scan_gitleaks(repo, args.timeout)
        else:
            findings = scan_git_history(repo, args.max_commits, args.timeout)
    except (SystemExit, subprocess.SubprocessError, OSError) as exc:
        print(f"warning: {selected} scan failed ({exc}); falling back to git log", file=sys.stderr)
        selected = "git-fallback"
        findings = scan_git_history(repo, args.max_commits, args.timeout)
    findings = _dedupe(findings)

    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    safe = [{key: value for key, value in item.items() if key != "raw"} for item in findings]
    (output_dir / "git_history_secrets.json").write_text(
        json.dumps(safe, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    summary = {
        "ok": True,
        "repo": str(repo),
        "tool": selected,
        "commits_scanned": args.max_commits if selected == "git" else "all",
        "findings": len(findings),
        "providers": sorted({item["provider"] for item in findings}),
        "output": str(output_dir / "git_history_secrets.json"),
        "checked_at": _utc_now(),
    }
    if args.write_raw and findings:
        raw_path = output_dir / "secrets.local.jsonl"
        with raw_path.open("w", encoding="utf-8") as handle:
            for item in findings:
                handle.write(json.dumps({
                    "provider": item["provider"],
                    "type": item["type"],
                    "secret": item["raw"],
                    "source": item["source"],
                    "line": item["line"],
                    "commit": item["commit"],
                }) + "\n")
        os.chmod(raw_path, 0o600)
        summary["raw_path"] = str(raw_path)
    (output_dir / "summary.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    if args.json:
        print(json.dumps(summary, indent=2))
    else:
        print(f"repo: {repo}")
        print(f"tool: {selected} | findings: {len(findings)}")
        if findings:
            for item in findings[:20]:
                print(f"  {item['provider']:<14} {item['masked']} {item['source']}:{item['line']} {item['commit'][:10]}")
        print(f"output: {output_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
