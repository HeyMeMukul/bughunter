#!/usr/bin/env python3
"""SSRF proof oracle: correlated OOB HTTP interaction; DNS-only is partial."""
from __future__ import annotations

import sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


from tools.oracles.base import OracleResult, ProofOracle


class SsrfOracle(ProofOracle):
    name = "ssrf_oob_http_correlation"
    aliases = ("ssrf", "server-side-request-forgery", "blind-ssrf")

    def evaluate(self, evidence: dict) -> OracleResult:
        result = self._result()
        oob = evidence.get("oob", {})
        dns_only = oob.get("dns_only") is True
        http_callback = oob.get("http_callback") is True
        correlated = oob.get("callback_correlated") is True
        token = str(oob.get("token", ""))
        server_side = evidence.get("origin") == "server_side" or evidence.get("origin_server_side") is True
        internal_marker = str(evidence.get("internal_marker", ""))
        internal_body = str(evidence.get("internal_response_body", ""))
        internal_access = evidence.get("internal_access") is True

        result.check("oob_token", bool(token), "unique callback token required")
        result.check("callback_received", oob.get("callback_received") is True, "no callback observed")
        result.check("http_callback", http_callback, "DNS-only interaction is not full SSRF")
        result.check("callback_correlated", correlated, "callback must correlate to the exact request")
        result.check("server_side_origin", server_side, "callback must originate server-side, not from the tester browser")
        result.check("not_dns_only", not dns_only, "DNS resolution alone is only SERVER_SIDE_DNS_INTERACTION")
        result.check("no_sensitive_data", evidence.get("sensitive_credentials_seen") is not True, "stop on credentials or privileged internal data")
        if internal_access:
            result.check("internal_marker", bool(internal_marker) and internal_marker in internal_body, "internal read needs a controlled marker")

        core = {"oob_token", "callback_received", "http_callback", "callback_correlated", "server_side_origin", "not_dns_only"}
        passed = all(c["passed"] for c in result.checks if c["check"] in core)
        result.passed = passed
        result.capability_proven = passed
        result.impact_proven = passed and internal_access and all(
            c["passed"] for c in result.checks if c["check"] == "internal_marker"
        )
        result.partial = dns_only and oob.get("callback_received") is True
        result.classification = (
            "SERVER_SIDE_HTTP_REQUEST" if passed else
            "SERVER_SIDE_DNS_INTERACTION" if dns_only else "NO_SERVER_SIDE_INTERACTION"
        )
        result.reason = "server-side HTTP interaction proven" if passed else (
            "DNS-only interaction is partial, not full SSRF" if dns_only else "server-side request not proven"
        )
        result.invalid_patterns = ["DNS resolution only", "uncorrelated callback", "client-side browser request", "generic error page"]
        result.stop_conditions = [
            "Stop immediately after the callback is correlated.",
            "Do not retrieve credentials, metadata secrets, or privileged internal data.",
            "Do not scan internal ranges.",
        ]
        return result
