#!/usr/bin/env python3
"""Expected-value prioritization.

The score chooses what to test next. It never upgrades severity or substitutes for
proof. Impact ceiling is intentionally excluded; only the floor enters the score.
"""
from __future__ import annotations

IMPACT = {"critical": 4.0, "high": 3.0, "medium": 2.0, "low": 1.0, "info": 0.0, "unknown": 1.0}
EVIDENCE = {
    "observed_anomaly": 0.25,
    "hypothesis_supported": 0.50,
    "capability_confirmed": 0.75,
    "impact_demonstrated": 1.00,
}
NOVELTY = {
    "known_common": 0.25,
    "common_target_specific": 0.50,
    "new_feature": 0.75,
    "unique_root_cause": 1.00,
}


def expected_value(
    impact_floor: str,
    evidence_confidence: str = "hypothesis_supported",
    target_relevance: float = 1.0,
    novelty_likelihood: str = "common_target_specific",
    business_workflow_value: float = 1.0,
    estimated_test_cost: float = 1.0,
) -> dict:
    impact = IMPACT.get(str(impact_floor).lower(), 1.0)
    evidence = EVIDENCE.get(evidence_confidence, 0.50)
    novelty = NOVELTY.get(novelty_likelihood, 0.50)
    cost = max(float(estimated_test_cost), 0.1)
    score = impact * evidence * max(0.0, float(target_relevance)) * novelty * max(0.0, float(business_workflow_value)) / cost
    return {
        "score": round(score, 3),
        "components": {
            "impact_floor": impact,
            "evidence_confidence": evidence,
            "target_relevance": target_relevance,
            "novelty_likelihood": novelty,
            "business_workflow_value": business_workflow_value,
            "estimated_test_cost": cost,
        },
        "note": "Priority only; this score cannot upgrade severity or replace a proof oracle.",
    }


def main(argv: list[str] | None = None) -> int:
    import argparse
    import json

    parser = argparse.ArgumentParser(description="Expected-value hypothesis prioritization")
    parser.add_argument("--impact-floor", default="medium")
    parser.add_argument("--evidence-confidence", default="hypothesis_supported",
                        choices=sorted(EVIDENCE))
    parser.add_argument("--target-relevance", type=float, default=1.0)
    parser.add_argument("--novelty", default="common_target_specific", choices=sorted(NOVELTY))
    parser.add_argument("--business-value", type=float, default=1.0)
    parser.add_argument("--test-cost", type=float, default=1.0)
    args = parser.parse_args(argv)
    print(json.dumps(expected_value(
        args.impact_floor, args.evidence_confidence, args.target_relevance,
        args.novelty, args.business_value, args.test_cost,
    ), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
