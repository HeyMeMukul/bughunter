from __future__ import annotations

from tools.oracles.auth_bypass import AuthBypassOracle
from tools.oracles.bola import BolaOracle
from tools.oracles.csrf import CsrfOracle
from tools.oracles.file_access import FileAccessOracle
from tools.oracles.race_condition import RaceConditionOracle
from tools.oracles.sqli import SqliOracle
from tools.oracles.ssrf import SsrfOracle
from tools.oracles.xss import XssOracle


def bola_evidence(**overrides):
    evidence = {
        "attacker_session_valid": True,
        "victim": {"controlled": True, "owner_id": "victim-1", "marker": "victim-marker"},
        "own_object": {"status": 200, "owner_id": "attacker-1", "marker": "attacker-marker"},
        "victim_object": {"status": 200, "owner_id": "victim-1", "body": "victim-marker"},
        "nonexistent_object": {"status": 404},
        "data_minimized": True,
    }
    evidence.update(overrides)
    return evidence


def test_bola_requires_cross_account_marker():
    assert BolaOracle().evaluate(bola_evidence()).passed is True


def test_bola_status_only_is_not_proof():
    evidence = bola_evidence(victim_object={"status": 200, "owner_id": "victim-1", "body": ""})
    result = BolaOracle().evaluate(evidence)
    assert result.passed is False
    assert result.capability_proven is False


def test_bola_sequential_id_without_ownership_is_not_proof():
    evidence = bola_evidence(victim_object={"status": 200, "body": "victim-marker"})
    result = BolaOracle().evaluate(evidence)
    assert result.passed is False


def test_xss_reflection_only_is_not_proof():
    result = XssOracle().evaluate({
        "sink_context": "html", "canary": "canary", "reflection": True,
        "execution_proven": False, "harmless": True,
    })
    assert result.passed is False
    assert result.classification == "REFLECTION_ONLY"


def test_xss_execution_proof():
    result = XssOracle().evaluate({
        "sink_context": "html", "canary": "canary", "reflection": True,
        "execution_proven": True, "harmless": True,
    })
    assert result.passed is True
    assert result.capability_proven is True


def test_xss_stored_requires_second_account():
    result = XssOracle().evaluate({
        "sink_context": "html", "canary": "canary", "reflection": True,
        "execution_proven": True, "harmless": True, "stored": True,
        "second_account_execution": False,
    })
    assert result.passed is False


def test_xss_self_xss_needs_chain():
    result = XssOracle().evaluate({
        "sink_context": "html", "canary": "canary", "reflection": True,
        "execution_proven": True, "harmless": True, "self_xss": True,
    })
    assert result.passed is False


def test_ssrf_dns_only_is_partial():
    result = SsrfOracle().evaluate({
        "oob": {"token": "t", "callback_received": True, "dns_only": True,
                "http_callback": False, "callback_correlated": True},
        "origin": "server_side",
    })
    assert result.passed is False
    assert result.partial is True
    assert result.classification == "SERVER_SIDE_DNS_INTERACTION"


def test_ssrf_http_callback_passes():
    result = SsrfOracle().evaluate({
        "oob": {"token": "t", "callback_received": True, "dns_only": False,
                "http_callback": True, "callback_correlated": True},
        "origin": "server_side",
    })
    assert result.passed is True


def test_ssrf_uncorrelated_callback_fails():
    result = SsrfOracle().evaluate({
        "oob": {"token": "t", "callback_received": True, "dns_only": False,
                "http_callback": True, "callback_correlated": False},
        "origin": "server_side",
    })
    assert result.passed is False


def test_sqli_error_only_is_not_proof():
    result = SqliOracle().evaluate({"error_only": True})
    assert result.passed is False
    assert result.classification == "ERROR_ONLY"


def test_sqli_boolean_proof():
    result = SqliOracle().evaluate({
        "boolean": {"stable": True, "repeats": 3, "true_status": 200, "false_status": 500},
        "extraction": {"limited": True, "sensitive": False, "marker": "synthetic-marker"},
    })
    assert result.passed is True
    assert result.impact_proven is True


def test_csrf_missing_token_only_is_not_proof():
    result = CsrfOracle().evaluate({
        "state_changing": False, "victim_session": True, "cross_origin_delivery": True,
        "state_before": "a", "state_after": "a", "csrf_token_absent": True,
        "reversible": True,
    })
    assert result.passed is False


def test_csrf_state_change_proof():
    result = CsrfOracle().evaluate({
        "state_changing": True, "victim_session": True, "cross_origin_delivery": True,
        "state_before": "pending", "state_after": "approved", "csrf_token_absent": True,
        "reversible": True,
    })
    assert result.passed is True


def test_auth_bypass_200_alone_fails():
    result = AuthBypassOracle().evaluate({
        "lower_privilege": True, "control": {"status": 403}, "probe": {"status": 200, "body": ""},
        "protected_marker": "admin-data",
    })
    assert result.passed is False


def test_auth_bypass_with_control_and_marker_passes():
    result = AuthBypassOracle().evaluate({
        "lower_privilege": True, "control": {"status": 403},
        "probe": {"status": 200, "body": "admin-data"}, "protected_marker": "admin-data",
    })
    assert result.passed is True


def test_race_condition_needs_state_divergence():
    result = RaceConditionOracle().evaluate({
        "parallel_requests": 5, "expected_limit": 1, "observed_successes": 2,
        "controlled": True, "reversible": True, "state_before": "0", "state_after": "2",
    })
    assert result.passed is True


def test_file_access_requires_controlled_marker():
    result = FileAccessOracle().evaluate({
        "controlled_marker": "marker-123", "response_body": "marker-123",
        "outside_intended_root": True,
    })
    assert result.passed is True
