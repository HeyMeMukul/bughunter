#!/usr/bin/env python3
"""Retrieve only beliefs the framework is allowed to use.

Facts, hypotheses, and discovery leads are returned with distinct labels. Rejected
and review-pending records are hidden unless explicitly requested. A live-test
plan is withheld unless an operator-approved engagement profile is supplied.
"""
from __future__ import annotations

import json
from pathlib import Path

from tools.kb import policy
from tools.kb.common import KNOWLEDGE, jaccard, load_ndjson, shingles, tokens

PROMOTED_PATH = KNOWLEDGE / "promoted" / "claims.ndjson"
STATE_WEIGHT = {"verified-fact": 3, "supported-hypothesis": 2, "discovery-lead": 1}
TYPE_WEIGHT = {"technique-signal": 3, "technique-context": 2, "tool-resource": 1, "learning-resource": 0, "program-directory": 0}


def load_claims(path: Path = PROMOTED_PATH) -> list[dict]:
    return load_ndjson(path)


def search(
    query: str = "",
    vuln_class: str | None = None,
    claim_type: str | None = None,
    state: str | None = None,
    limit: int = 20,
    include_quarantined: bool = False,
    profile_path: str | None = None,
) -> dict:
    rows = load_claims()
    if include_quarantined:
        for queued in load_ndjson(KNOWLEDGE / "review" / "queue.ndjson"):
            queued = dict(queued)
            proposed = queued.get("proposed_belief") or {}
            queued["belief"] = {
                **proposed,
                "state": "quarantined",
                "review_status": "pending",
                "scope": "review-pending",
                "not_usable_for": sorted(set(proposed.get("not_usable_for", [])) | {"authorization"}),
            }
            rows.append(queued)
    query_shingles = shingles(tokens(query)) if query else set()
    scored = []
    for row in rows:
        belief = row.get("belief", {})
        row_state = belief.get("state")
        if state and row_state != state:
            continue
        if not state and row_state == "quarantined" and not include_quarantined:
            continue
        if vuln_class and vuln_class not in (row.get("labels", {}).get("vulnerability_classes") or []) and row.get("technique_key") != vuln_class:
            continue
        if claim_type and row.get("claim_type") != claim_type:
            continue
        text = f"{row.get('statement', '')} {row.get('observable_signal', '')}"
        relevance = jaccard(query_shingles, shingles(tokens(text))) if query else 1.0
        score = (relevance, TYPE_WEIGHT.get(row.get("claim_type"), 0), STATE_WEIGHT.get(row_state, 0), belief.get("confidence", 0.0))
        if query and relevance == 0:
            continue
        scored.append((score, row))
    scored.sort(key=lambda item: (-item[0][0], -item[0][1], -item[0][2], -item[0][3], item[1]["claim_id"]))

    profile = policy.load_profile(profile_path) if profile_path else None
    live_state = policy.live_plan_state(profile) if profile else {
        "allowed": False, "missing": ["profile"], "note": "No engagement profile supplied; hypotheses only."
    }

    results = []
    for _, row in scored[: max(1, limit)]:
        row_policy = row.get("gates", {}).get("policy", {})
        live_allowed = bool(
            profile
            and live_state["allowed"]
            and row_policy.get("live_action") == "allow"
            and row["belief"]["state"] in {"verified-fact", "supported-hypothesis"}
            and row.get("claim_type") in {"technique-signal", "technique-context"}
        )
        results.append({
            "claim_id": row["claim_id"],
            "claim_type": row.get("claim_type"),
            "technique_key": row.get("technique_key"),
            "statement": row.get("statement"),
            "observable_signal": row.get("observable_signal"),
            "preconditions": row.get("preconditions", []),
            "risk_flags": row.get("risk_flags", []),
            "belief": row.get("belief"),
            "source": row.get("source"),
            "oracle": row.get("gates", {}).get("proof_oracle", {}),
            "policy_rules": row_policy.get("rules", []),
            "policy_conditions": row_policy.get("conditions", []),
            "live_test": {
                "allowed": live_allowed,
                "requires_approval": row_policy.get("live_action") == "requires-approval",
                "note": "Scope binding and operator approval are always required; this record alone never authorizes a request.",
            },
        })

    return {
        "query": query,
        "filters": {"class": vuln_class, "type": claim_type, "state": state},
        "count": len(results),
        "live_plan": live_state,
        "results": results,
        "labels": {
            "verified-fact": "Oracle-backed within the stated scope; not live exploitability.",
            "supported-hypothesis": "Attested by source only; test before believing.",
            "discovery-lead": "Resource/program entry; not authorization or capability proof.",
        },
    }


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Query promoted knowledge with belief labels")
    parser.add_argument("--query", default="")
    parser.add_argument("--class", dest="vuln_class", default=None)
    parser.add_argument("--type", dest="claim_type", default=None)
    parser.add_argument("--state", default=None)
    parser.add_argument("--limit", type=int, default=10)
    parser.add_argument("--include-quarantined", action="store_true")
    parser.add_argument("--profile", default=None)
    args = parser.parse_args(argv)
    result = search(
        query=args.query,
        vuln_class=args.vuln_class,
        claim_type=args.claim_type,
        state=args.state,
        limit=args.limit,
        include_quarantined=args.include_quarantined,
        profile_path=args.profile,
    )
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
