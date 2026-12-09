#!/usr/bin/env python3
"""Shared high-confidence secret patterns used by JavaScript analysis and key validation.

Patterns are intentionally conservative. `generic_assignment` is a discovery lead,
not proof, and must not be auto-validated without an operator decision.
"""
from __future__ import annotations

import hashlib
import math
import re
from dataclasses import dataclass


@dataclass(frozen=True)
class SecretPattern:
    name: str
    provider: str
    regex: re.Pattern[str]
    confidence: str = "high"
    auto_validate: bool = True


PATTERNS: tuple[SecretPattern, ...] = (
    SecretPattern(
        "private_key",
        "manual",
        re.compile(r"(?P<value>-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----.*?-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)", re.S),
        "high",
        False,
    ),
    SecretPattern("aws_access_key", "aws", re.compile(r"(?P<value>\b(?:AKIA|ASIA)[0-9A-Z]{16}\b)"), "high", False),
    SecretPattern(
        "github_token",
        "github",
        re.compile(r"(?P<value>\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b)"),
    ),
    SecretPattern("gitlab_token", "gitlab", re.compile(r"(?P<value>\bglpat-[A-Za-z0-9_-]{20,}\b)")),
    SecretPattern("slack_token", "slack", re.compile(r"(?P<value>\bxox[baprs]-[A-Za-z0-9-]{10,}\b)")),
    SecretPattern(
        "slack_webhook",
        "slack_webhook",
        re.compile(r"(?P<value>https://hooks\.slack\.com/services/[A-Za-z0-9/_-]{20,})"),
        "high",
        False,
    ),
    SecretPattern("stripe_secret_key", "stripe", re.compile(r"(?P<value>\b[rs]k_live_[A-Za-z0-9]{20,}\b)")),
    SecretPattern(
        "sendgrid_key",
        "sendgrid",
        re.compile(r"(?P<value>\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b)"),
    ),
    SecretPattern("google_api_key", "google", re.compile(r"(?P<value>\bAIza[0-9A-Za-z_-]{35}\b)")),
    SecretPattern("npm_token", "npm", re.compile(r"(?P<value>\bnpm_[A-Za-z0-9]{36}\b)")),
    SecretPattern("digitalocean_token", "digitalocean", re.compile(r"(?P<value>\bdop_v1_[a-f0-9]{64}\b)")),
    SecretPattern("anthropic_key", "anthropic", re.compile(r"(?P<value>\bsk-ant-[A-Za-z0-9_-]{20,}\b)")),
    SecretPattern("openai_key", "openai", re.compile(r"(?P<value>\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}\b)")),
    SecretPattern("huggingface_token", "huggingface", re.compile(r"(?P<value>\bhf_[A-Za-z0-9]{30,}\b)")),
    SecretPattern("shopify_token", "shopify", re.compile(r"(?P<value>\bshp(?:at|ca|pa)_[a-f0-9]{32}\b)"), "high", False),
    SecretPattern("mailgun_key", "mailgun", re.compile(r"(?P<value>\bkey-[a-f0-9]{32}\b)")),
    SecretPattern("twilio_account_sid", "twilio", re.compile(r"(?P<value>\bAC[a-f0-9]{32}\b)"), "medium", False),
    SecretPattern(
        "jwt",
        "manual",
        re.compile(r"(?P<value>\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b)"),
        "medium",
        False,
    ),
)

PATTERNS_BY_NAME = {pattern.name: pattern for pattern in PATTERNS}
PATTERNS_BY_PROVIDER = {
    pattern.provider: pattern for pattern in PATTERNS if pattern.provider != "manual"
}

CAPITAL = re.compile(r"[A-Z]")
LOWER = re.compile(r"[a-z]")
DIGIT = re.compile(r"[0-9]")
SYMBOL = re.compile(r"[^A-Za-z0-9]")


def mask(value: str) -> str:
    value = value or ""
    if len(value) < 8:
        return "***"
    return f"{value[:6]}…{value[-4:]} (len {len(value)})"


def digest(value: str) -> str:
    return hashlib.sha256((value or "").encode("utf-8")).hexdigest()


def entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = {}
    for char in value:
        counts[char] = counts.get(char, 0) + 1
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def looks_like_secret(value: str) -> bool:
    """Heuristic for values that are not matched by a known provider pattern."""
    if not 20 <= len(value) <= 200:
        return False
    if value.lower().startswith(("http://", "https://", "/", "./", "../")):
        return False
    if not (CAPITAL.search(value) or SYMBOL.search(value)):
        return False
    if not (DIGIT.search(value) or SYMBOL.search(value)):
        return False
    return entropy(value) >= 3.5


def detect(value: str) -> tuple[SecretPattern, str] | None:
    text = value or ""
    for pattern in PATTERNS:
        match = pattern.regex.search(text)
        if not match:
            continue
        secret = match.group("value") if "value" in match.re.groupindex else match.group(0)
        if secret:
            return pattern, secret
    return None


def classify(value: str) -> dict:
    """Return a safe descriptor for a candidate value, never the raw value."""
    found = detect(value)
    if found:
        pattern, secret = found
        return {
            "type": pattern.name,
            "provider": pattern.provider,
            "confidence": pattern.confidence,
            "auto_validate": pattern.auto_validate,
            "masked": mask(secret),
            "sha256": digest(secret),
            "length": len(secret),
        }
    return {
        "type": "high_entropy_value",
        "provider": "manual",
        "confidence": "low",
        "auto_validate": False,
        "masked": mask(value),
        "sha256": digest(value),
        "length": len(value),
    }
