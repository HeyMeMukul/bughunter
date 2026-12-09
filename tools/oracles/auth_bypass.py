#!/usr/bin/env python3
"""Authentication/authorization bypass oracle."""
from __future__ import annotations

import sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


from tools.oracles.base import OracleResult, ProofOracle


class AuthBypassOracle(ProofOracle):
    name = "auth_bypass_control_comparison"
    aliases = ("auth-bypass", "authentication-bypass", "authorization-bypass", "access-control", "privilege-escalation")

    def evaluate(self, evidence: dict) -> OracleResult:
        result = self._result()
        control = evidence.get("control", {})
        probe = evidence.get("probe", {})
        marker = str(evidence.get("protected_marker", ""))
        body = str(probe.get("body", ""))
        result.check("lower_privilege_actor", evidence.get("lower_privilege") is True, "actor must lack the required privilege")
        result.check("control_denied", control.get("status") in {401, 403}, f"control status={control.get('status')}")
        result.check("probe_allowed", probe.get("status") == 200, f"probe status={probe.get('status')}")
        result.check("protected_marker", bool(marker) and marker in body, "protected data/action marker missing")
        result.check("no_real_user_data", evidence.get("real_user_data_seen") is not True, "stop on real-user data")
        result.check("state_minimal", evidence.get("state_changing") is not True or evidence.get("reversible") is True,
                     "state-changing bypass must be reversible")

        core = ["lower_privilege_actor", "control_denied", "probe_allowed", "protected_marker", "no_real_user_data", "state_minimal"]
        passed = all(c["passed"] for c in result.checks if c["check"] in core)
        result.passed = passed
        result.capability_proven = passed
        result.impact_proven = passed
        result.classification = "PRIVILEGE_BOUNDARY_BYPASS" if passed else "NO_BYPASS_PROOF"
        result.reason = "privilege boundary bypass proven with a denied control" if passed else "authorization bypass not proven"
        result.invalid_patterns = ["HTTP 200 alone", "missing security header", "UI-only control", "logout page with 200"]
        result.stop_conditions = ["Stop at one protected marker.", "Do not access other users' data.", "Revert any state change."]
        return result
