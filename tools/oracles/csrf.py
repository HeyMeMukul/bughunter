#!/usr/bin/env python3
"""CSRF proof oracle: state change through cross-origin delivery."""
from __future__ import annotations

import sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


from tools.oracles.base import OracleResult, ProofOracle


class CsrfOracle(ProofOracle):
    name = "csrf_cross_origin_state_change"
    aliases = ("csrf", "cross-site-request-forgery")

    def evaluate(self, evidence: dict) -> OracleResult:
        result = self._result()
        result.check("state_changing_action", evidence.get("state_changing") is True, "action must change state")
        result.check("victim_session", evidence.get("victim_session") is True, "victim session is required")
        result.check("cross_origin_delivery", evidence.get("cross_origin_delivery") is True, "request must be deliverable cross-origin")
        result.check("state_changed", evidence.get("state_before") != evidence.get("state_after"), "state change was not observed")
        result.check("no_browser_security_disabled", evidence.get("browser_security_disabled") is not True, "cannot disable victim browser protections")
        result.check("reversible", evidence.get("reversible") is True, "use a reversible test object")
        result.check("token_absence_not_enough", evidence.get("csrf_token_absent") is not True or evidence.get("state_changed") is True,
                     "missing token alone is not proof")

        core = ["state_changing_action", "victim_session", "cross_origin_delivery", "state_changed",
                "no_browser_security_disabled", "reversible"]
        passed = all(c["passed"] for c in result.checks if c["check"] in core)
        result.passed = passed
        result.capability_proven = passed
        result.impact_proven = passed
        result.classification = "CROSS_ORIGIN_STATE_CHANGE" if passed else "NO_STATE_CHANGE_PROOF"
        result.reason = "cross-origin state change proven" if passed else "CSRF not proven"
        result.invalid_patterns = ["missing token only", "same-origin request", "no state change", "browser protections disabled"]
        result.stop_conditions = ["Use one reversible test object.", "Restore state and record the revert.", "Do not target real users."]
        return result
