#!/usr/bin/env python3
"""Clean-session replay evaluation.

The evaluator is pure and testable. `clean_replay.py` supplies it with a fresh
session proof, replay response, oracle result, and scope decision.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

LOGIN_RE = re.compile(r"(?i)(?:sign[ -]?in|log[ -]?in|authenticate|session expired|sso)")
WAF_RE = re.compile(r"(?i)(?:cloudflare|akamai|imperva|blocked|access denied|request rejected|waf)")


def evaluate_replay(evidence: dict) -> dict:
    """Evaluate whether a replay independently reproduces the proof.

    Required evidence shape:
      session: {fresh, age_seconds, account_role}
      scope: {in_scope, decision_id}
      replay: {status, marker_expected, marker_actual, login_redirect,
               rate_limited, waf_blocked}
      oracle: {passed}
      request_count, request_cap
      state_change: {required, revert_ok} (optional)
    """
    checks = []

    def check(name: str, passed: bool, detail: str = "") -> None:
        checks.append({"check": name, "passed": bool(passed), "detail": detail})

    session = evidence.get("session", {})
    scope = evidence.get("scope", {})
    replay = evidence.get("replay", {})
    oracle = evidence.get("oracle", {})
    state_change = evidence.get("state_change", {})

    check("session_fresh", session.get("fresh") is True, "a new authenticated session is required")
    max_age = int(evidence.get("max_session_age_seconds", 900))
    age = session.get("age_seconds")
    check("session_recent", isinstance(age, (int, float)) and 0 <= age <= max_age, f"age={age}, max={max_age}")
    check("scope_bound", scope.get("in_scope") is True and bool(scope.get("decision_id")), "scope decision missing")
    check("not_login_redirect", replay.get("login_redirect") is not True, "replay landed on a login/session page")
    check("not_rate_limited", replay.get("rate_limited") is not True, "rate limit caused the result")
    check("not_waf_blocked", replay.get("waf_blocked") is not True, "WAF/interstitial caused the result")

    expected = str(replay.get("marker_expected", ""))
    actual = str(replay.get("marker_actual", ""))
    check("marker_present", bool(expected) and bool(actual) and expected in actual, "expected proof marker not reproduced")

    status = replay.get("status")
    check("status_not_auth_failure", status not in {401, 403, 407}, f"status={status}")
    body = str(replay.get("body", ""))
    check("body_not_login", not LOGIN_RE.search(body), "response looks like a login page")
    check("body_not_waf", not WAF_RE.search(body), "response looks like a WAF/interstitial page")

    check("oracle_passed", oracle.get("passed") is True, "proof oracle did not pass on replay")
    request_count = evidence.get("request_count")
    request_cap = evidence.get("request_cap")
    check("request_budget", isinstance(request_count, int) and isinstance(request_cap, int) and 0 <= request_count <= request_cap,
          f"request_count={request_count}, cap={request_cap}")

    if state_change.get("required"):
        check("state_reverted", state_change.get("revert_ok") is True, "state-changing proof was not reverted")

    failed = [c for c in checks if not c["passed"]]
    return {
        "passed": not failed,
        "checks": checks,
        "reason": "clean replay passed" if not failed else "; ".join(c["detail"] for c in failed),
    }


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Evaluate a clean-replay evidence JSON")
    parser.add_argument("evidence_json")
    args = parser.parse_args(argv)
    result = evaluate_replay(json.loads(Path(args.evidence_json).read_text(encoding="utf-8")))
    print(json.dumps(result, indent=2))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
