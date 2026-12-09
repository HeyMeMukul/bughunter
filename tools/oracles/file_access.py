#!/usr/bin/env python3
"""File access oracle: controlled marker read or benign write, not real secrets."""
from __future__ import annotations

import sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


from tools.oracles.base import OracleResult, ProofOracle


class FileAccessOracle(ProofOracle):
    name = "file_access_controlled_marker"
    aliases = ("path-traversal", "lfi", "rfi", "file-access", "file-upload", "directory-traversal")

    def evaluate(self, evidence: dict) -> OracleResult:
        result = self._result()
        marker = str(evidence.get("controlled_marker", ""))
        body = str(evidence.get("response_body", ""))
        result.check("controlled_marker", bool(marker), "place a controlled marker file in the test environment")
        result.check("marker_read", bool(marker) and marker in body, "marker not returned")
        result.check("outside_intended_root", evidence.get("outside_intended_root") is True, "must demonstrate crossing the intended directory boundary")
        result.check("benign_file", evidence.get("real_sensitive_file") is not True, "never read /etc/passwd, keys, or real user files")
        result.check("no_sensitive_data", evidence.get("sensitive_data_seen") is not True, "stop on sensitive data")
        if evidence.get("write"):
            result.check("benign_write", evidence.get("benign_write") is True, "write to a non-executable controlled path only")
            result.check("reverted", evidence.get("reverted") is True, "remove the written file")

        core = ["controlled_marker", "marker_read", "outside_intended_root", "benign_file", "no_sensitive_data"]
        passed = all(c["passed"] for c in result.checks if c["check"] in core)
        result.passed = passed
        result.capability_proven = passed
        result.impact_proven = passed
        result.classification = "CONTROLLED_FILE_ACCESS" if passed else "NO_FILE_ACCESS_PROOF"
        result.reason = "controlled file access proven" if passed else "file access not proven"
        result.invalid_patterns = ["error page only", "real /etc/passwd read", "generic 500", "filename reflection"]
        result.stop_conditions = ["Use a synthetic marker file.", "Never read real secrets.", "Delete any uploaded file."]
        return result
