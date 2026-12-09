#!/usr/bin/env python3
"""Chain lifecycle rules.

A chain is not reportable because two weaknesses are theoretically compatible.
Every essential component must be observed or explicitly labelled as an untested
prerequisite; the final impact must be demonstrated end-to-end; the chain needs
one attacker story and one remediation story.
"""
from __future__ import annotations

import json
from pathlib import Path

CHAIN_STATES = [
    "CHAIN_HYPOTHESIS",
    "CHAIN_PREREQUISITE_PARTIAL",
    "CHAIN_CAPABILITY_CONFIRMED",
    "CHAIN_IMPACT_DEMONSTRATED",
    "CHAIN_REPORTABLE",
]

SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def evaluate_chain(chain: dict) -> dict:
    components = chain.get("components", [])
    reasons = []
    if not components:
        return {"state": "CHAIN_HYPOTHESIS", "reportable": False, "reasons": ["no components"]}

    out_of_scope = [c.get("id") for c in components if c.get("out_of_scope") is True]
    if out_of_scope:
        return {"state": "CHAIN_HYPOTHESIS", "reportable": False,
                "reasons": [f"out-of-scope component: {item}" for item in out_of_scope]}

    observed = [c for c in components if c.get("observed") is True and c.get("proof")]
    partial = [c for c in components if c.get("observed") is not True]
    if partial:
        reasons.append("untested prerequisite: " + ", ".join(c.get("id", "?") for c in partial))
        return {"state": "CHAIN_PREREQUISITE_PARTIAL", "reportable": False, "reasons": reasons}

    if not chain.get("single_attacker_story", True):
        reasons.append("components do not form one attacker story")
    if not chain.get("single_remediation"):
        reasons.append("no single remediation story")

    if chain.get("final_impact_demonstrated") is not True:
        claimed = str(chain.get("claimed_severity", "")).lower()
        if SEVERITY_RANK.get(claimed, 0) >= SEVERITY_RANK["high"]:
            reasons.append("high/critical chain claimed without end-to-end impact")
        return {"state": "CHAIN_CAPABILITY_CONFIRMED", "reportable": False, "reasons": reasons}

    state = "CHAIN_IMPACT_DEMONSTRATED"
    reportable = not reasons
    if reportable:
        state = "CHAIN_REPORTABLE"
    return {"state": state, "reportable": reportable, "reasons": reasons or ["end-to-end impact demonstrated"]}


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Evaluate a chain lifecycle")
    parser.add_argument("chain_json")
    args = parser.parse_args(argv)
    chain = json.loads(Path(args.chain_json).read_text(encoding="utf-8"))
    result = evaluate_chain(chain)
    print(json.dumps(result, indent=2))
    return 0 if result["reportable"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
