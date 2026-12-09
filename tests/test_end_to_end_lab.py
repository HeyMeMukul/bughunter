#!/usr/bin/env python3
"""End-to-end proof: HTTP lab -> structured evidence -> BOLA oracle.

The lab is started on an ephemeral loopback port, the scope profile allows only
that origin, and real HTTP responses are turned into oracle evidence. The
positive control is the vulnerable BOLA route; the negative controls are the
ownership-enforcing route and a same-account read.
"""
from __future__ import annotations

import html
import importlib.util
import json
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

import pytest

from tools.oracles import evaluate as evaluate_oracle
from tools.oracles.bola import BolaOracle
from tools.scope_guard import evaluate

ROOT = Path(__file__).resolve().parents[1]
LAB_PATH = ROOT / "tests" / "lab" / "server.py"
ATTACKER_TOKEN = "lab-attacker-token"
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _load_lab():
    """Load tests/lab/server.py by path (``tests`` is not an importable package)."""
    spec = importlib.util.spec_from_file_location("framework_point4_lab", LAB_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


lab = _load_lab()


@pytest.fixture()
def lab_server():
    server = lab.start_lab()
    try:
        yield server
    finally:
        server.stop()


def fetch(origin: str, path: str, token: str | None = None) -> dict:
    headers = {"Accept": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(origin + path, headers=headers, method="GET")
    try:
        with OPENER.open(request, timeout=5) as response:
            body = response.read().decode("utf-8", "replace")
            return {"status": response.status, "body": body, "headers": dict(response.headers)}
    except urllib.error.HTTPError as exc:
        return {
            "status": exc.code,
            "body": exc.read().decode("utf-8", "replace"),
            "headers": dict(exc.headers),
        }


def _json_body(response: dict) -> dict:
    if response["status"] != 200:
        return {}
    try:
        parsed = json.loads(response["body"])
    except json.JSONDecodeError:
        return {}
    return parsed if isinstance(parsed, dict) else {}


def lab_profile(origin: str) -> dict:
    """Scope profile that authorizes exactly one local origin."""
    fetched_at = (
        datetime.now(timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )
    return {
        "program": "framework-local-lab",
        "policy_url": "https://example.invalid/lab-policy",
        "policy_fetched_at": fetched_at,
        "in_scope": [origin],
        "out_of_scope": [],
        "path_exclusions": [],
        "api_version_exclusions": [],
        "excluded_vulnerability_types": [],
        "third_party_assets": [],
        "known_issue_urls": [],
        "known_patterns": [],
        "accepted_patterns": [],
        "rejected_patterns": [],
        "triage_preferences": [],
        "rate_limits": {"requests_per_second": 10},
        "required_headers": [],
    }


def collect_bola_evidence(
    origin: str,
    *,
    route: str,
    target_id: str,
    victim_id: str,
    victim_marker: str,
) -> dict:
    """Turn real lab responses into BOLA oracle evidence."""
    own = fetch(origin, f"{route}/attacker-1", ATTACKER_TOKEN)
    target = fetch(origin, f"{route}/{target_id}", ATTACKER_TOKEN)
    missing = fetch(origin, f"{route}/lab-does-not-exist", ATTACKER_TOKEN)
    own_body = _json_body(own)
    target_body = _json_body(target)
    return {
        "attacker_session_valid": own["status"] == 200,
        "victim": {
            "controlled": True,
            "owner_id": victim_id,
            "marker": victim_marker,
        },
        "own_object": {
            "status": own["status"],
            "owner_id": own_body.get("owner_id"),
            "marker": own_body.get("marker"),
        },
        "victim_object": {
            "status": target["status"],
            "owner_id": target_body.get("owner_id"),
            "body": target["body"],
        },
        "nonexistent_object": {"status": missing["status"]},
        "data_minimized": True,
        "real_user_data_seen": False,
    }


def test_end_to_end_bola_confirmed_only_for_cross_account(lab_server):
    origin = lab_server.origin
    profile = lab_profile(origin)
    assert profile["in_scope"] == [origin]

    # Scope is a machine-checked decision before any traffic.
    decision = evaluate(profile, f"{origin}/api/users/victim-1", "BOLA")
    assert decision["in_scope"] is True, decision["reasons"]
    assert evaluate(profile, "http://localhost/api/users/victim-1", "BOLA")["in_scope"] is False
    assert evaluate(profile, "http://127.0.0.1:1/api/users/victim-1", "BOLA")["in_scope"] is False

    vulnerable_evidence = collect_bola_evidence(
        origin,
        route="/api/users",
        target_id="victim-1",
        victim_id="victim-1",
        victim_marker=lab.USERS["victim-1"]["marker"],
    )
    secure_evidence = collect_bola_evidence(
        origin,
        route="/api/secure/users",
        target_id="victim-1",
        victim_id="victim-1",
        victim_marker=lab.USERS["victim-1"]["marker"],
    )
    same_account_evidence = collect_bola_evidence(
        origin,
        route="/api/users",
        target_id="attacker-1",
        victim_id="attacker-1",
        victim_marker=lab.USERS["attacker-1"]["marker"],
    )

    # Evidence comes from real HTTP responses, not mocks.
    assert vulnerable_evidence["own_object"]["status"] == 200
    assert vulnerable_evidence["victim_object"]["status"] == 200
    assert lab.USERS["victim-1"]["marker"] in vulnerable_evidence["victim_object"]["body"]
    assert secure_evidence["victim_object"]["status"] == 403
    assert lab.USERS["victim-1"]["marker"] not in secure_evidence["victim_object"]["body"]
    assert same_account_evidence["victim_object"]["status"] == 200

    oracle = BolaOracle()
    vulnerable = oracle.evaluate(vulnerable_evidence)
    secure = oracle.evaluate(secure_evidence)
    same_account = oracle.evaluate(same_account_evidence)

    assert vulnerable.passed is True
    assert vulnerable.capability_proven is True
    assert vulnerable.impact_proven is True
    assert secure.passed is False
    assert same_account.passed is False

    secure_failed = {check["check"] for check in secure.checks if not check["passed"]}
    assert "victim_object_accessible" in secure_failed
    assert "owner_mismatch" in secure_failed
    same_account_failed = {
        check["check"] for check in same_account.checks if not check["passed"]
    }
    assert "owner_mismatch" in same_account_failed

    confirmed = [
        name
        for name, result in {
            "cross_account": vulnerable,
            "secure_endpoint": secure,
            "same_account": same_account,
        }.items()
        if result.passed
    ]
    assert confirmed == ["cross_account"]

    # The registry path used by the CLI returns the same verdict.
    registry_result = evaluate_oracle("bola", vulnerable_evidence)
    assert registry_result is not None
    assert registry_result["passed"] is True
    assert registry_result["classification"] == "CROSS_ACCOUNT_OBJECT_READ"


def test_lab_xss_reflection_and_safe_baseline(lab_server):
    payload = "<script>alert('lab-canary')</script>"
    query = urllib.parse.quote(payload, safe="")
    reflected = fetch(lab_server.origin, f"/search?q={query}")
    escaped = fetch(lab_server.origin, f"/safe-search?q={query}")

    assert reflected["status"] == 200
    assert escaped["status"] == 200
    assert payload in reflected["body"]
    assert payload not in escaped["body"]
    assert html.escape(payload) in escaped["body"]


def test_lab_auth_and_not_found_controls(lab_server):
    assert fetch(lab_server.origin, "/api/users/victim-1")["status"] == 401
    assert fetch(lab_server.origin, "/api/users/lab-does-not-exist", ATTACKER_TOKEN)["status"] == 404
    assert fetch(lab_server.origin, "/health")["status"] == 200


def test_lab_binds_loopback_ephemeral_port(lab_server):
    host, port = lab_server.bound_address
    assert host == "127.0.0.1"
    assert port > 0
    assert lab_server.origin == f"http://127.0.0.1:{port}"
