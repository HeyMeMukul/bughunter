#!/usr/bin/env python3
"""SQLi/NoSQLi proof oracle: error-only is an anomaly; behavior is the proof."""
from __future__ import annotations

import sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


from tools.oracles.base import OracleResult, ProofOracle


class SqliOracle(ProofOracle):
    name = "sqli_behavioral_proof"
    aliases = ("sqli", "sql-injection", "nosqli", "nosql-injection", "blind-sqli")

    def evaluate(self, evidence: dict) -> OracleResult:
        result = self._result()
        error_only = evidence.get("error_only") is True
        boolean = evidence.get("boolean", {})
        timing = evidence.get("time", {})
        extraction = evidence.get("extraction", {})

        bool_ok = (
            boolean.get("stable") is True
            and int(boolean.get("repeats", 0)) >= 3
            and boolean.get("true_status") != boolean.get("false_status")
        )
        time_ok = (
            timing.get("stable") is True
            and int(timing.get("repeats", 0)) >= 3
            and float(timing.get("true_delay", 0)) - float(timing.get("false_delay", 0)) >= float(timing.get("threshold", 1.0))
        )
        extract_ok = (
            extraction.get("limited") is True
            and extraction.get("sensitive") is not True
            and bool(extraction.get("marker"))
        )

        result.check("not_error_only", not error_only, "SQL-looking errors and 500s are anomalies only")
        result.check("boolean_behavior", bool_ok, "stable repeated boolean difference required")
        result.check("timing_behavior", time_ok, "stable repeated timing difference required")
        result.check("controlled_extraction", extract_ok, "only a non-sensitive marker may be extracted")
        result.check("no_sensitive_data", evidence.get("sensitive_data_seen") is not True, "stop on real user data")

        behavior = bool_ok or time_ok
        result.passed = behavior and not error_only
        result.capability_proven = result.passed
        result.impact_proven = result.passed and extract_ok
        result.classification = "QUERY_BEHAVIOR_CONTROL" if result.passed else ("ERROR_ONLY" if error_only else "NO_BEHAVIORAL_PROOF")
        result.reason = "controlled query behavior proven" if result.passed else "query manipulation not proven"
        result.invalid_patterns = ["SQL error text", "generic 500", "single time sample", "WAF page"]
        result.stop_conditions = ["Extract only a synthetic marker.", "Never dump tables or real user data.", "Respect the request cap."]
        return result
