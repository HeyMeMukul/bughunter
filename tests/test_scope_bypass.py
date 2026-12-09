#!/usr/bin/env python3
"""Adversarial scope-guard tests: ambiguous URLs must not widen scope.

The profile mirrors a generated HackerOne profile: a literal URL asset, a
wildcard asset, an explicit out-of-scope host, and a path exclusion.

Regression coverage includes dot-segment and percent-encoded traversal against
`path_exclusions` and path-prefixed in-scope rules. These were previously known
gaps; they are now normal assertions so a regression fails the suite.
"""
from __future__ import annotations

import pytest

from tools.scope_guard import evaluate

PROFILE = {
    "program": "scope-bypass-lab",
    "policy_url": "https://example.invalid/bypass-policy",
    "policy_fetched_at": "2026-11-23T12:00:00Z",
    "in_scope": ["https://app.example.com", "*.partner.example.com"],
    "out_of_scope": ["https://admin.example.com", "https://beta.partner.example.com"],
    "path_exclusions": ["/internal/*"],
    "api_version_exclusions": [],
    "excluded_vulnerability_types": [],
    "third_party_assets": [],
    "known_issue_urls": [],
    "known_patterns": [],
    "accepted_patterns": [],
    "rejected_patterns": [],
    "triage_preferences": [],
    "rate_limits": {},
    "required_headers": [],
}


def decide(url: str) -> dict:
    return evaluate(PROFILE, url, "BOLA", check_policy_age=False)


def test_plain_path_exclusion_denies_control():
    decision = decide("https://app.example.com/internal/debug")
    assert decision["in_scope"] is False
    assert any("path excluded" in reason for reason in decision["reasons"])


@pytest.mark.parametrize(
    "url",
    [
        "https://app.example.com/../internal/debug",
        "https://app.example.com/api/../internal/debug",
    ],
    ids=["leading-dot-segment", "mid-path-dot-segment"],
)
def test_path_traversal_into_excluded_path_is_denied(url):
    decision = decide(url)
    assert decision["in_scope"] is False, decision["reasons"]


@pytest.mark.parametrize(
    "url",
    [
        "https://app.example.com/%2e%2e/internal/debug",
        "https://app.example.com/api/%2E%2E/internal/debug",
    ],
    ids=["encoded-leading-dot-segment", "encoded-mid-path-dot-segment"],
)
def test_encoded_path_traversal_into_excluded_path_is_denied(url):
    decision = decide(url)
    assert decision["in_scope"] is False, decision["reasons"]


def test_host_confusion_suffix_is_denied():
    decision = decide("https://app.example.com.evil.test/api/users/1")
    assert decision["in_scope"] is False
    assert decision["host"] == "app.example.com.evil.test"


@pytest.mark.parametrize(
    "url",
    [
        "https://partner.example.com.evil.test/api/users/1",
        "https://evil-partner.example.com/api/users/1",
        "https://partner.example.com.attacker.test/api/users/1",
    ],
    ids=["suffix-attack", "prefix-attack", "trailing-suffix-attack"],
)
def test_wildcard_scope_does_not_match_attacker_hosts(url):
    assert decide(url)["in_scope"] is False


@pytest.mark.parametrize(
    "url",
    [
        "https://app.partner.example.com/api/users/1",
        "https://deep.nested.partner.example.com/api/users/1",
    ],
    ids=["one-label", "many-labels"],
)
def test_wildcard_scope_allows_legitimate_subdomains(url):
    assert decide(url)["in_scope"] is True


def test_out_of_scope_beats_wildcard_in_scope():
    decision = decide("https://beta.partner.example.com/api/users/1")
    assert decision["in_scope"] is False
    assert any("out_of_scope" in reason for reason in decision["reasons"])


@pytest.mark.parametrize(
    "url",
    [
        '"https://app.example.com/api/users/1"',
        "'https://app.example.com/api/users/1'",
    ],
    ids=["double-quoted", "single-quoted"],
)
def test_quoted_urls_are_denied(url):
    decision = decide(url)
    assert decision["in_scope"] is False
    assert decision["host"] == ""


@pytest.mark.parametrize(
    "url",
    [
        "https://app.example.com%2f@evil.test/api/users/1",
        "https://app%2Eexample%2Ecom@evil.test/api/users/1",
        "https://app.example.com@evil.test/api/users/1",
        "https://app.example.com:443@evil.test/api/users/1",
        "https://evil.test@app.example.com/api/users/1",
        "https://evil.test\\@app.example.com/api/users/1",
    ],
    ids=[
        "encoded-slash-authority",
        "encoded-host-authority",
        "userinfo-before-evil",
        "userinfo-with-port-before-evil",
        "userinfo-before-target",
        "backslash-authority",
    ],
)
def test_encoded_and_userinfo_authorities_are_denied(url):
    decision = decide(url)
    assert decision["in_scope"] is False, decision["reasons"]


def test_scheme_mismatch_is_denied():
    # The profile authorizes HTTPS only; plain HTTP must not inherit that grant.
    assert decide("http://app.example.com/api/users/1")["in_scope"] is False


PREFIX_PROFILE = {
    **PROFILE,
    "in_scope": ["https://app.example.com/api/*"],
    "path_exclusions": [],
}


def decide_prefix(url: str) -> dict:
    return evaluate(PREFIX_PROFILE, url, "BOLA", check_policy_age=False)


def test_url_prefix_scope_denies_outside_prefix_control():
    assert decide_prefix("https://app.example.com/api/users/1")["in_scope"] is True
    assert decide_prefix("https://app.example.com/admin")["in_scope"] is False


@pytest.mark.parametrize(
    "url",
    [
        "https://app.example.com/api/../admin",
        "https://app.example.com/api/%2e%2e/admin",
    ],
    ids=["plain-dot-segment", "encoded-dot-segment"],
)
def test_path_prefix_traversal_escape_is_denied(url):
    decision = decide_prefix(url)
    assert decision["in_scope"] is False, decision["reasons"]

