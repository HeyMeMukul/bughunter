#!/usr/bin/env python3
"""Deterministic secret and PII redaction for evidence artifacts.

The scanner never returns the secret itself, only its type and location. Redaction
is intentionally conservative: an over-redacted request is safer than a leaked
cookie in a report.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

# Order matters: structured credential lines first, then free-form tokens.
SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----.*?-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----", re.S)),
    ("authorization", re.compile(r"(?im)^(\s*(?:proxy-)?authorization\s*:\s*)(?:bearer|basic)\s+[^\r\n]+")),
    ("cookie", re.compile(r"(?im)^(\s*(?:set-)?cookie\s*:\s*)[^\r\n]+")),
    ("api_key_header", re.compile(r"(?im)^(\s*(?:x-api-key|x-auth-token|api-key|apikey)\s*:\s*)[^\r\n]+")),
    ("api_key_param", re.compile(r"(?i)([?&](?:api[_-]?key|apikey|access[_-]?token|auth[_-]?token|token|secret|password|passwd|session|sig|signature)=)[^&\s\"'<>]+")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b")),
    ("generic_secret", re.compile(r"(?i)\b(?:secret|token|password|passwd)\s*[:=]\s*[\"']?[A-Za-z0-9._~+/=-]{12,}")),
    ("email", re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.I)),
    ("government_id", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("financial", re.compile(r"\b(?:\d[ -]*?){13,19}\b")),
]

# Placeholders that are already safe and should not be re-flagged as PII.
SAFE_EMAILS = {
    "user@example.com", "victim@example.com", "attacker@example.com",
    "test@example.com", "example@example.com", "redacted@example.invalid",
}


@dataclass
class RedactionResult:
    text: str
    findings: list[dict] = field(default_factory=list)
    status: str = "clean"

    @property
    def changed(self) -> bool:
        return bool(self.findings)


def scan(text: str) -> list[dict]:
    """Return redacted findings without echoing the sensitive value."""
    findings: list[dict] = []
    for kind, pattern in SECRET_PATTERNS:
        for match in pattern.finditer(text or ""):
            value = match.group(0)
            if "[REDACTED" in value:
                continue
            if kind == "email" and value.lower() in SAFE_EMAILS:
                continue
            if kind == "financial":
                digits = re.sub(r"\D", "", value)
                if len(digits) < 13 or len(digits) > 19:
                    continue
                if value.strip().startswith(("200", "201", "202", "203", "204", "205", "206")):
                    continue
            line = (text[: match.start()].count("\n") + 1)
            findings.append({"type": kind, "line": line})
    return findings


def redact(text: str) -> RedactionResult:
    """Redact credentials and PII, returning a conservative status."""
    original = text or ""
    findings = scan(original)
    if not findings:
        return RedactionResult(text=original, findings=[], status="clean")

    redacted = original
    redacted = SECRET_PATTERNS[0][1].sub("[REDACTED_PRIVATE_KEY]", redacted)
    redacted = SECRET_PATTERNS[1][1].sub(r"\1[REDACTED_AUTH]", redacted)
    redacted = SECRET_PATTERNS[2][1].sub(r"\1[REDACTED_COOKIE]", redacted)
    redacted = SECRET_PATTERNS[3][1].sub(r"\1[REDACTED_API_KEY]", redacted)
    redacted = SECRET_PATTERNS[4][1].sub(r"\1[REDACTED]", redacted)
    redacted = SECRET_PATTERNS[5][1].sub("[REDACTED_JWT]", redacted)
    redacted = SECRET_PATTERNS[6][1].sub("[REDACTED_AWS_KEY]", redacted)
    redacted = SECRET_PATTERNS[7][1].sub("[REDACTED_GITHUB_TOKEN]", redacted)
    redacted = SECRET_PATTERNS[8][1].sub("[REDACTED_SLACK_TOKEN]", redacted)
    redacted = SECRET_PATTERNS[9][1].sub("[REDACTED_GOOGLE_KEY]", redacted)
    redacted = SECRET_PATTERNS[10][1].sub("[REDACTED_SECRET]", redacted)
    redacted = SECRET_PATTERNS[11][1].sub("[REDACTED_EMAIL]", redacted)
    redacted = SECRET_PATTERNS[12][1].sub("[REDACTED_GOV_ID]", redacted)
    redacted = SECRET_PATTERNS[13][1].sub("[REDACTED_FINANCIAL]", redacted)

    remaining = scan(redacted)
    status = "redacted"
    if remaining:
        # A private key block or a pattern the redactor could not mask is a hard
        # failure; never write it to a shared evidence directory.
        status = "failed"
    return RedactionResult(text=redacted, findings=findings, status=status)


def redact_file(source: Path, destination: Path) -> RedactionResult:
    result = redact(source.read_text(encoding="utf-8", errors="replace"))
    if result.status == "failed":
        raise SystemExit(f"redaction failed for {source}; refusing to write evidence")
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(result.text, encoding="utf-8")
    return result


def main(argv: list[str] | None = None) -> int:
    import argparse
    import json

    parser = argparse.ArgumentParser(description="Scan or redact a text artifact")
    parser.add_argument("input")
    parser.add_argument("--output")
    parser.add_argument("--scan-only", action="store_true")
    args = parser.parse_args(argv)
    text = Path(args.input).read_text(encoding="utf-8", errors="replace")
    if args.scan_only:
        print(json.dumps({"findings": scan(text), "clean": not scan(text)}, indent=2))
        return 0
    result = redact(text)
    if args.output:
        Path(args.output).write_text(result.text, encoding="utf-8")
    print(json.dumps({"status": result.status, "findings": result.findings, "output": args.output}, indent=2))
    return 0 if result.status != "failed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
