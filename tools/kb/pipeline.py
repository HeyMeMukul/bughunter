#!/usr/bin/env python3
"""Gate orchestration and promotion.

Every candidate is evaluated in a fixed order: provenance/policy, proof oracle,
novelty, then a deterministic belief decision. Only ``verified-fact`` records may
be presented as facts. ``supported-hypothesis`` and ``discovery-lead`` records
must remain labelled as such at retrieval time.
"""
from __future__ import annotations

import json
from tools.kb import oracles, policy
from tools.kb.common import (
    GATE_VERSIONS,
    KNOWLEDGE,
    canonical_json,
    load_json,
    load_ndjson,
    sha256_text,
    utc_now,
    write_json,
    write_ndjson,
)
from tools.kb.extract import extract_all
from tools.kb.novelty import build_index
from tools.kb.sources import load_registry, verify_manifest

CANDIDATES_PATH = KNOWLEDGE / "candidates" / "claims.json"
PROMOTED_PATH = KNOWLEDGE / "promoted" / "claims.ndjson"
EVALUATIONS_PATH = KNOWLEDGE / "candidates" / "evaluations.ndjson"
REVIEW_PATH = KNOWLEDGE / "review" / "queue.ndjson"
REVIEW_DECISIONS_PATH = KNOWLEDGE / "review" / "decisions.ndjson"
REJECTED_PATH = KNOWLEDGE / "quarantine" / "rejected.ndjson"
INDEX_PATH = KNOWLEDGE / "promoted" / "INDEX.json"

TYPE_PRIORITY = {"technique-context": 0, "technique-signal": 1, "tool-resource": 2, "learning-resource": 3, "program-directory": 4}
HIGH_IMPACT = {
    "rce", "command-injection", "auth-bypass", "request-smuggling", "deserialization",
    "file-upload", "ssrf", "xxe", "sqli", "subdomain-takeover",
}


def _usable_for(claim: dict, state: str) -> list[str]:
    if claim.get("claim_type") == "program-directory":
        usable = ["program-discovery", "triage"]
    elif claim.get("claim_type") in {"tool-resource", "learning-resource"}:
        usable = ["tool-selection", "learning", "triage"]
    else:
        usable = ["hypothesis-generation", "retrieval", "triage"]
    if state == "verified-fact":
        usable.append("retrieval")
    return sorted(set(usable))


def _not_usable_for(claim: dict, state: str) -> list[str]:
    blocked = {"authorization", "scope-proof", "severity", "program-status"}
    if claim.get("claim_type") in {"technique-signal", "technique-context"}:
        blocked |= {"exploitability-proof", "live-test-authorization"}
    if claim.get("claim_type") == "program-directory":
        blocked |= {"program-status", "capability-proof"}
    if claim.get("claim_type") in {"tool-resource", "learning-resource"}:
        blocked |= {"capability-proof", "safety"}
    return sorted(blocked)


def decide_claim(claim: dict, policy_result: dict, oracle_result: dict, novelty_result: dict, review_decision: str | None = None) -> dict:
    """Pure decision function used by promotion and regression fixtures."""
    reasons: list[str] = []
    review_reasons: list[str] = []
    policy_decision = policy_result.get("decision", "deny")
    oracle_decision = oracle_result.get("decision", "skip")
    novelty_decision = novelty_result.get("decision", "new")
    claim_type = claim.get("claim_type")
    technique = claim.get("technique_key")

    if policy_decision == "deny":
        reasons.extend(rule["id"] for rule in policy_result.get("rules", []) if rule["effect"] == "deny")
        proposed = {"state": "rejected", "scope": "none", "confidence": 0.0}
    elif oracle_decision == "fail":
        reasons.append(oracle_result.get("reason", "ORACLE-FAIL"))
        proposed = {"state": "rejected", "scope": "none", "confidence": 0.0}
    elif novelty_decision == "duplicate":
        reasons.append(novelty_result.get("reason", "NOVELTY-DUPLICATE"))
        proposed = {"state": "rejected", "scope": "none", "confidence": 0.0}
    elif novelty_decision == "contradiction":
        review_reasons.append("NOVELTY-CONTRADICTION")
        reasons.append(novelty_result.get("reason", "NOVELTY-CONTRADICTION"))
        proposed = {"state": "supported-hypothesis", "scope": "reviewed-resolution", "confidence": 0.5}
    else:
        if claim_type == "program-directory":
            proposed = {"state": "discovery-lead", "scope": "directory-listing", "confidence": 0.3}
        elif claim_type in {"tool-resource", "learning-resource"}:
            if oracle_decision == "pass":
                proposed = {"state": "verified-fact", "scope": "resource-existence", "confidence": 0.9}
            else:
                proposed = {"state": "discovery-lead", "scope": "directory-listing", "confidence": 0.35}
        elif claim_type == "technique-context":
            proposed = {"state": "supported-hypothesis", "scope": "single-source-attestation", "confidence": 0.3}
        elif oracle_decision == "pass":
            proposed = {"state": "verified-fact", "scope": oracle_result.get("scope", "synthetic-replay"), "confidence": 0.85}
            if technique in HIGH_IMPACT:
                review_reasons.append("HIGH-IMPACT-FACT-REVIEW")
        else:
            proposed = {"state": "supported-hypothesis", "scope": "single-source-attestation", "confidence": 0.35}
        if novelty_decision == "refinement":
            proposed["confidence"] = min(0.95, proposed["confidence"] + 0.05)
        reasons.extend(
            rule["id"] for rule in policy_result.get("rules", [])
            if rule["effect"] in {"deny-live", "requires-approval"}
        )
        if oracle_decision == "pass":
            reasons.append(oracle_result.get("reason", "ORACLE-PASS"))
        elif oracle_decision == "skip":
            reasons.append(oracle_result.get("reason", "ORACLE-SKIP"))
        reasons.append(novelty_result.get("reason", "NOVELTY-NEW"))

    reasons.extend(review_reasons)
    if review_reasons and review_decision == "approved":
        state, scope, confidence = proposed["state"], proposed["scope"], proposed["confidence"]
        review_status = "approved"
        reasons.append("REVIEW-APPROVED")
    elif review_reasons and review_decision == "rejected":
        state, scope, confidence = "rejected", "none", 0.0
        review_status = "rejected"
        reasons.append("REVIEW-REJECTED")
    elif review_reasons:
        state, scope, confidence = "quarantined", "review-pending", 0.0
        review_status = "pending"
    else:
        state, scope, confidence = proposed["state"], proposed["scope"], proposed["confidence"]
        review_status = "not-required"

    gate_block = {
        "proof_oracle": oracle_result,
        "policy": policy_result,
        "novelty": novelty_result,
        "review": {
            "required": bool(review_reasons),
            "status": review_status,
            "reasons": review_reasons,
            "proposed_belief": proposed if review_reasons else None,
            "decision": review_decision or ("pending" if review_reasons else "not-required"),
        },
    }
    belief = {
        "state": state,
        "scope": scope,
        "confidence": round(confidence, 3),
        "usable_for": _usable_for(claim, state),
        "not_usable_for": _not_usable_for(claim, state),
        "review_status": review_status,
        "decision_reasons": sorted(set(reasons)),
    }
    return {"belief": belief, "gates": gate_block}


def _apply_corroboration(rows: list[dict]) -> None:
    sources_by_technique: dict[str, set[str]] = {}
    for row in rows:
        if row.get("claim_type") not in {"technique-signal", "technique-context"}:
            continue
        if row["belief"]["state"] == "rejected":
            continue
        technique = row.get("technique_key")
        if technique:
            sources_by_technique.setdefault(technique, set()).add(row.get("source", {}).get("source_id", ""))
    for row in rows:
        if row.get("claim_type") not in {"technique-signal", "technique-context"} or row["belief"]["state"] == "rejected":
            continue
        sources = sources_by_technique.get(row.get("technique_key"), set()) - {""}
        row["belief"]["corroboration_sources"] = sorted(sources)
        if row["belief"]["scope"] == "single-source-attestation" and len(sources) >= 2:
            row["belief"]["scope"] = "multi-source-attestation"
            row["belief"]["confidence"] = max(row["belief"]["confidence"], 0.55)
            row["belief"]["decision_reasons"] = sorted(set(row["belief"]["decision_reasons"]) | {"CORROBORATION-MULTI-SOURCE"})


def _review_row(row: dict) -> dict:
    return {
        "claim_id": row["claim_id"],
        "claim_type": row.get("claim_type"),
        "technique_key": row.get("technique_key"),
        "statement": row.get("statement"),
        "proposed_belief": row["gates"]["review"].get("proposed_belief") or row["belief"],
        "review_reasons": row["gates"]["review"]["reasons"],
        "source": row.get("source"),
        "gates": row.get("gates"),
        "created_at": utc_now(),
    }


def promote(use_previous: bool = False, network: bool = False, max_network_checks: int = 400) -> dict:
    registry = load_registry()
    checks = [verify_manifest(source) for source in registry["sources"]]
    candidate_payload = extract_all()
    claims = candidate_payload["claims"]
    labs = oracles.load_labs()
    profile = policy.load_profile()
    review_decisions = {row.get("claim_id"): row.get("decision") for row in load_ndjson(REVIEW_DECISIONS_PATH)}

    resource_urls = sorted({c["resource_url"] for c in claims if c.get("resource_url") and c.get("claim_type") != "program-directory"})
    url_checks = oracles.check_urls(resource_urls[:max_network_checks], network=network)
    index, novelty_stats = build_index(include_promoted=use_previous)

    order = {source["id"]: pos for pos, source in enumerate(registry["sources"])}
    claims.sort(key=lambda c: (order.get(c.get("source", {}).get("source_id"), 99), TYPE_PRIORITY.get(c.get("claim_type"), 9), c["claim_id"]))

    rows = []
    for claim in claims:
        policy_result = policy.evaluate(claim, profile)
        oracle_result = oracles.evaluate(claim, labs=labs, url_checks=url_checks)
        novelty_result = index.compare(claim)
        decision = decide_claim(claim, policy_result, oracle_result, novelty_result, review_decision=review_decisions.get(claim["claim_id"]))
        row = dict(claim)
        row["belief"] = decision["belief"]
        row["gates"] = decision["gates"]
        row["provenance"] = {
            "extractor": "kb-extract/1.0.0",
            "gate_versions": GATE_VERSIONS,
            "source_commit": claim["source"]["commit"],
            "source_tree_sha256": load_json(KNOWLEDGE / "sources" / "manifests" / f"{claim['source']['source_id']}.json")["tree_sha256"],
            "input_claim_sha256": sha256_text(canonical_json(claim)),
        }
        rows.append(row)
        if row["belief"]["state"] == "verified-fact":
            index.add({
                "claim_id": row["claim_id"],
                "claim_type": row.get("claim_type"),
                "technique_key": row.get("technique_key"),
                "text": row.get("statement", "") + " " + row.get("observable_signal", ""),
                "resource_url": row.get("resource_url"),
                "belief_state": "verified-fact",
                "source_id": row.get("source", {}).get("source_id"),
            })
        elif row["belief"]["state"] in {"supported-hypothesis", "discovery-lead"}:
            index.add({
                "claim_id": row["claim_id"],
                "claim_type": row.get("claim_type"),
                "technique_key": row.get("technique_key"),
                "text": row.get("statement", "") + " " + row.get("observable_signal", ""),
                "resource_url": row.get("resource_url"),
                "belief_state": row["belief"]["state"],
                "source_id": row.get("source", {}).get("source_id"),
            })

    _apply_corroboration(rows)

    promoted = [r for r in rows if r["belief"]["state"] in {"verified-fact", "supported-hypothesis", "discovery-lead"}]
    review = [_review_row(r) for r in rows if r["belief"]["state"] == "quarantined"]
    rejected = [r for r in rows if r["belief"]["state"] == "rejected"]

    write_json(CANDIDATES_PATH, candidate_payload)
    write_ndjson(EVALUATIONS_PATH, rows)
    write_ndjson(PROMOTED_PATH, promoted)
    write_ndjson(REVIEW_PATH, review)
    write_ndjson(REJECTED_PATH, rejected)

    by_state: dict[str, int] = {}
    by_type: dict[str, int] = {}
    by_source: dict[str, int] = {}
    for row in rows:
        by_state[row["belief"]["state"]] = by_state.get(row["belief"]["state"], 0) + 1
        by_type[row["claim_type"]] = by_type.get(row["claim_type"], 0) + 1
        by_source[row["source"]["source_id"]] = by_source.get(row["source"]["source_id"], 0) + 1

    promoted_hash = sha256_text(PROMOTED_PATH.read_text(encoding="utf-8")) if PROMOTED_PATH.exists() else ""
    index_payload = {
        "schema_version": "1.0.0",
        "generated_at": utc_now(),
        "candidate_count": len(rows),
        "promoted_count": len(promoted),
        "review_count": len(review),
        "review_decisions": len(review_decisions),
        "rejected_count": len(rejected),
        "by_state": by_state,
        "by_type": by_type,
        "by_source": by_source,
        "gate_versions": GATE_VERSIONS,
        "source_pins": {source["id"]: source["commit"] for source in registry["sources"]},
        "source_manifests": checks,
        "source_manifest_sha256": candidate_payload.get("source_manifest_sha256"),
        "novelty_index": novelty_stats,
        "promoted_sha256": promoted_hash,
        "policy_profile": profile["profile_id"],
        "live_plan": policy.live_plan_state(profile),
        "belief_policy": {
            "verified-fact": "A deterministic oracle passed; scope is recorded and never implies live exploitability.",
            "supported-hypothesis": "Source-attested only; must be labelled and tested before belief.",
            "discovery-lead": "Directory or resource entry; never authorization, program status, or capability proof.",
        },
    }
    write_json(INDEX_PATH, index_payload)
    return index_payload


def load_evaluations() -> list[dict]:
    return load_ndjson(EVALUATIONS_PATH)


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Run proof, policy, and novelty gates and promote beliefs")
    parser.add_argument("--network", action="store_true", help="check cited resource URLs (bounded)")
    parser.add_argument("--max-network-checks", type=int, default=400)
    parser.add_argument("--use-previous", action="store_true", help="also score novelty against the current promoted store")
    args = parser.parse_args(argv)
    result = promote(use_previous=args.use_previous, network=args.network, max_network_checks=args.max_network_checks)
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
