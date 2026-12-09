#!/usr/bin/env python3
"""Race-condition proof oracle: inconsistent state under controlled parallel requests."""
from __future__ import annotations

import sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


from tools.oracles.base import OracleResult, ProofOracle


class RaceConditionOracle(ProofOracle):
    name = "race_condition_state_divergence"
    aliases = ("race-condition", "race", "toctou")

    def evaluate(self, evidence: dict) -> OracleResult:
        result = self._result()
        parallel = int(evidence.get("parallel_requests", 0))
        limit = int(evidence.get("expected_limit", 0))
        successes = int(evidence.get("observed_successes", 0))
        result.check("parallel_requests", parallel >= 2, f"parallel={parallel}")
        result.check("expected_limit", limit > 0, f"limit={limit}")
        result.check("over_limit", successes > limit, f"successes={successes}, limit={limit}")
        result.check("controlled_resource", evidence.get("controlled") is True, "use a controlled test object")
        result.check("reversible", evidence.get("reversible") is True, "state must be reversible")
        result.check("state_observed", evidence.get("state_before") != evidence.get("state_after"), "no state divergence observed")
        result.check("no_real_funds", evidence.get("real_funds") is not True, "never test real money or irreversible value")

        core = ["parallel_requests", "expected_limit", "over_limit", "controlled_resource", "reversible", "state_observed", "no_real_funds"]
        passed = all(c["passed"] for c in result.checks if c["check"] in core)
        result.passed = passed
        result.capability_proven = passed
        result.impact_proven = passed
        result.classification = "STATE_LIMIT_BYPASS" if passed else "NO_RACE_PROOF"
        result.reason = "parallel state divergence proven" if passed else "race condition not proven"
        result.invalid_patterns = ["single request", "timing variance only", "non-reversible value"]
        result.stop_conditions = ["Use test credits, not real funds.", "Revert the state.", "Stop after one divergence."]
        return result
