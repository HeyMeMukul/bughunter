#!/usr/bin/env python3
"""BOLA/IDOR proof oracle: cross-account object access with controls."""
from __future__ import annotations

import sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


from tools.oracles.base import OracleResult, ProofOracle


class BolaOracle(ProofOracle):
    name = "bola_cross_account_data_match"
    aliases = ("bola", "idor", "object-authorization", "broken-object-level-authorization")

    def evaluate(self, evidence: dict) -> OracleResult:
        result = self._result()
        victim = evidence.get("victim", {})
        own = evidence.get("own_object", {})
        target = evidence.get("victim_object", {})
        nonexistent = evidence.get("nonexistent_object", {})

        result.check("attacker_session_valid", evidence.get("attacker_session_valid") is True, "valid attacker session required")
        result.check("victim_controlled", victim.get("controlled") is True, "victim object must be a controlled test account")
        result.check("own_object_accessible", own.get("status") == 200 and bool(own.get("marker")), "attacker must prove the API works for their own object")

        target_status = target.get("status")
        target_body = str(target.get("body", ""))
        target_marker = str(victim.get("marker", ""))
        result.check("victim_object_accessible", target_status == 200, f"status={target_status}")
        result.check("victim_marker_present", bool(target_marker) and target_marker in target_body, "victim-specific marker missing from response")
        result.check("owner_mismatch", bool(target.get("owner_id")) and target.get("owner_id") == victim.get("owner_id") and target.get("owner_id") != own.get("owner_id"),
                     "object ownership was not established")
        result.check("nonexistent_control", nonexistent.get("status") in {401, 403, 404} or bool(nonexistent.get("marker")) is False,
                     "nonexistent-object control missing")
        result.check("data_minimized", evidence.get("data_minimized") is True, "only one controlled victim record may be read")
        result.check("no_real_user_data", evidence.get("real_user_data_seen") is not True, "real-user data must stop the test")

        core = ["attacker_session_valid", "victim_controlled", "own_object_accessible",
                "victim_object_accessible", "victim_marker_present", "owner_mismatch",
                "nonexistent_control", "data_minimized", "no_real_user_data"]
        passed = all(c["passed"] for c in result.checks if c["check"] in core)
        result.passed = passed
        result.capability_proven = passed
        result.impact_proven = passed
        result.classification = "CROSS_ACCOUNT_OBJECT_READ"
        result.reason = "cross-account object access proven with ownership and non-existent controls" if passed else "cross-account object access not proven"
        result.invalid_patterns = ["HTTP 200 alone", "sequential IDs alone", "different response length alone"]
        result.stop_conditions = [
            "Stop after one controlled victim record is read.",
            "Stop immediately on real-user data, credentials, or financial/medical data.",
            "Do not enumerate identifiers to estimate scale.",
        ]
        return result
