#!/usr/bin/env python3
"""Proof-oracle contract.

An oracle evaluates structured evidence, never prose. It must state what passed,
what did not, whether capability is proven, whether impact is demonstrated, and
when the tester must stop.
"""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class OracleResult:
    oracle: str
    passed: bool
    reason: str
    checks: list[dict] = field(default_factory=list)
    capability_proven: bool = False
    impact_proven: bool = False
    partial: bool = False
    classification: str = ""
    evidence_refs: list[str] = field(default_factory=list)
    stop_conditions: list[str] = field(default_factory=list)
    invalid_patterns: list[str] = field(default_factory=list)
    details: dict = field(default_factory=dict)

    def check(self, name: str, passed: bool, detail: str = "") -> None:
        self.checks.append({"check": name, "passed": bool(passed), "detail": detail})

    def to_dict(self) -> dict:
        return {
            "oracle": self.oracle,
            "version": "1.0.0",
            "passed": self.passed,
            "reason": self.reason,
            "classification": self.classification,
            "capability_proven": self.capability_proven,
            "impact_proven": self.impact_proven,
            "partial": self.partial,
            "checks": self.checks,
            "evidence_refs": self.evidence_refs,
            "stop_conditions": self.stop_conditions,
            "invalid_patterns": self.invalid_patterns,
            "details": self.details,
        }


class ProofOracle:
    name = "base"
    aliases: tuple[str, ...] = ()
    required: tuple[str, ...] = ()

    def evaluate(self, evidence: dict) -> OracleResult:  # pragma: no cover - interface
        raise NotImplementedError

    def _result(self, reason: str = "") -> OracleResult:
        return OracleResult(
            oracle=self.name,
            passed=False,
            reason=reason or "not evaluated",
            stop_conditions=["Stop at the first sensitive credential, real-user datum, or out-of-scope asset."],
            invalid_patterns=["status code alone", "response length alone", "model confidence"],
        )
