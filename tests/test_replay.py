from __future__ import annotations

from tools.evidence.replay import evaluate_replay


def base_evidence(**overrides):
    evidence = {
        "session": {"fresh": True, "age_seconds": 20, "account_role": "attacker"},
        "scope": {"in_scope": True, "decision_id": "scope-abc"},
        "replay": {"status": 200, "marker_expected": "victim-marker",
                   "marker_actual": "body victim-marker", "login_redirect": False,
                   "rate_limited": False, "waf_blocked": False, "body": "victim-marker"},
        "oracle": {"passed": True},
        "request_count": 3,
        "request_cap": 30,
        "state_change": {"required": False, "revert_ok": True},
    }
    evidence.update(overrides)
    return evidence


def test_clean_replay_passes():
    assert evaluate_replay(base_evidence())["passed"] is True


def test_expired_session_fails():
    evidence = base_evidence(session={"fresh": True, "age_seconds": 5000})
    result = evaluate_replay(evidence)
    assert result["passed"] is False
    assert any("session_recent" == c["check"] and not c["passed"] for c in result["checks"])


def test_waf_substitution_fails():
    evidence = base_evidence(replay={"status": 200, "marker_expected": "x",
                                     "marker_actual": "x", "waf_blocked": True, "body": "Access Denied blocked by WAF"})
    assert evaluate_replay(evidence)["passed"] is False


def test_login_redirect_fails():
    evidence = base_evidence(replay={"status": 200, "marker_expected": "x",
                                     "marker_actual": "x", "login_redirect": True, "body": "Sign in"})
    assert evaluate_replay(evidence)["passed"] is False


def test_marker_mismatch_fails():
    evidence = base_evidence(replay={"status": 200, "marker_expected": "victim-marker",
                                     "marker_actual": "attacker-marker", "body": "attacker-marker"})
    assert evaluate_replay(evidence)["passed"] is False


def test_unreverted_state_fails():
    evidence = base_evidence(state_change={"required": True, "revert_ok": False})
    assert evaluate_replay(evidence)["passed"] is False
