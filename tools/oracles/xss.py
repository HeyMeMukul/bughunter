#!/usr/bin/env python3
"""XSS proof oracle: reflection is an anomaly; execution is the proof."""
from __future__ import annotations

import sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


from tools.oracles.base import OracleResult, ProofOracle


class XssOracle(ProofOracle):
    name = "xss_execution_proof"
    aliases = ("xss", "cross-site-scripting", "stored-xss", "reflected-xss", "dom-xss")

    def evaluate(self, evidence: dict) -> OracleResult:
        result = self._result()
        sink = str(evidence.get("sink_context", "")).lower()
        canary = str(evidence.get("canary", ""))
        reflection = evidence.get("reflection") is True
        execution = evidence.get("execution_proven") is True
        stored = evidence.get("stored") is True
        second_account = evidence.get("second_account_execution") is True
        harmless = evidence.get("harmless") is True
        self_xss = evidence.get("self_xss") is True

        result.check("browser_relevant_sink", sink in {"html", "attribute", "script", "dom", "event-handler"}, f"sink={sink or 'unknown'}")
        result.check("canary_present", bool(canary), "controlled canary required")
        result.check("reflection_observed", reflection, "reflection is only an anomaly")
        result.check("execution_proven", execution, "script execution in the victim context is required")
        result.check("harmless_proof", harmless, "proof payload must be harmless and must not exfiltrate sessions")
        if stored:
            result.check("second_account_execution", second_account, "stored XSS must execute for a second controlled account")
        if self_xss:
            result.check("self_xss_chain", evidence.get("attacker_model_changed") is True, "self-XSS needs an independently proven attacker-model change")

        core = {"browser_relevant_sink", "canary_present", "reflection_observed", "execution_proven",
                "harmless_proof"}
        if stored:
            core.add("second_account_execution")
        if self_xss:
            core.add("self_xss_chain")
        passed = all(c["passed"] for c in result.checks if c["check"] in core)
        result.passed = passed
        result.capability_proven = passed
        result.impact_proven = passed and (second_account or (not stored and not self_xss))
        result.classification = "SCRIPT_EXECUTION" if passed else ("REFLECTION_ONLY" if reflection else "NO_EXECUTION")
        result.reason = "script execution proven in the intended context" if passed else "execution not proven; reflection alone is not XSS"
        result.invalid_patterns = ["HTML reflection", "encoded payload reflected", "alert-only screenshot without sink context", "self-XSS without chain"]
        result.stop_conditions = ["Never exfiltrate cookies or session tokens.", "Stop after a harmless execution marker.", "Do not test real users."]
        return result
