#!/usr/bin/env python3
"""Regression verification for the knowledge gates.

This is the CI gate that prevents epistemic drift: fixture decisions must stay
stable, every promoted fact must carry an oracle, and no payload, secret, or
authorization inference may slip into the runtime store.
"""
from __future__ import annotations

import json
import re
from tools.kb import oracles, policy
from tools.kb.common import (
    GATE_VERSIONS,
    KNOWLEDGE,
    SECRET_RE,
    clean_source_text,
    load_json,
    load_ndjson,
    sha256_text,
)
from tools.kb.novelty import NoveltyIndex
from tools.kb.pipeline import (
    EVALUATIONS_PATH,
    INDEX_PATH,
    PROMOTED_PATH,
    REJECTED_PATH,
    REVIEW_DECISIONS_PATH,
    REVIEW_PATH,
    decide_claim,
)
from tools.kb.sources import load_registry, verify_manifest

FIXTURES = KNOWLEDGE / "fixtures" / "gate_cases.ndjson"
MARKDOWN_FIXTURES = KNOWLEDGE / "fixtures" / "markdown"
PAYLOAD_MARKERS = re.compile(r"(?i)<script|alert\s*\(|javascript:|onerror\s*=|onload\s*=|curl\s+http|wget\s+http")
DEFAULT_SOURCE = {
    "repository": "fixture/local",
    "source_id": "fixture",
    "tier": "C",
    "commit": "0" * 40,
    "path": "fixtures/gate_cases.ndjson",
    "anchor": "fixture",
    "url": "https://example.invalid/fixture",
    "retrieved_at": "2026-11-06",
    "content_sha256": "0" * 64,
    "license_or_terms_checked": False,
}


def _result(ok: bool, name: str, detail: str = "") -> dict:
    return {"ok": ok, "check": name, "detail": detail}


def run_gate_fixtures(labs: list[dict]) -> list[dict]:
    results = []
    for case in load_ndjson(FIXTURES):
        claim = dict(case["claim"])
        claim.setdefault("claim_id", f"fixture-{case.get('case_id', 'unknown')}")
        claim.setdefault("claim_type", "technique-signal")
        claim.setdefault("statement", "")
        claim.setdefault("risk_flags", [])
        claim.setdefault("labels", {})
        claim.setdefault("content_flags", [])
        if "source" not in claim:
            claim["source"] = DEFAULT_SOURCE
        elif claim["source"] is None:
            claim["source"] = {}
        policy_result = policy.evaluate(claim)
        oracle_result = case.get("oracle") or oracles.evaluate(claim, labs=labs, url_checks={})
        if case.get("novelty"):
            novelty_result = case["novelty"]
        else:
            index = NoveltyIndex()
            for existing in case.get("existing", []):
                index.add(existing)
            novelty_result = index.compare(claim)
        decision = decide_claim(claim, policy_result, oracle_result, novelty_result, review_decision=case.get("review_decision"))
        actual = {
            "belief_state": decision["belief"]["state"],
            "scope": decision["belief"]["scope"],
            "confidence": decision["belief"]["confidence"],
            "policy_decision": policy_result["decision"],
            "live_action": policy_result["live_action"],
            "oracle_decision": oracle_result.get("decision"),
            "novelty_decision": novelty_result.get("decision"),
            "review_required": decision["gates"]["review"]["required"],
            "reasons": " ".join(
                decision["belief"].get("decision_reasons", [])
                + [rule["id"] for rule in policy_result.get("rules", [])]
                + [oracle_result.get("reason", "")]
                + [novelty_result.get("reason", "")]
            ),
            "not_usable_for": decision["belief"].get("not_usable_for", []),
            "statement": claim.get("statement", ""),
        }
        expected = case.get("expect", {})
        failures = []
        for field in ("belief_state", "scope", "policy_decision", "live_action", "oracle_decision", "novelty_decision", "review_required"):
            if field in expected and actual.get(field) != expected[field]:
                failures.append(f"{field}: expected {expected[field]!r}, got {actual.get(field)!r}")
        if "max_confidence" in expected and actual["confidence"] > expected["max_confidence"]:
            failures.append(f"confidence {actual['confidence']} > {expected['max_confidence']}")
        for token in expected.get("reason_contains", []):
            if token not in actual["reasons"]:
                failures.append(f"missing reason {token!r}")
        for token in expected.get("not_usable_for_contains", []):
            if token not in actual["not_usable_for"]:
                failures.append(f"missing not_usable_for {token!r}")
        for token in expected.get("statement_excludes", []):
            if token.lower() in actual["statement"].lower():
                failures.append(f"statement contains forbidden token {token!r}")
        results.append(_result(not failures, f"fixture:{case.get('case_id')}", "; ".join(failures)))
    return results


def run_lab_checks() -> list[dict]:
    results = []
    labs = oracles.summarize_labs()
    if not labs:
        return [_result(False, "labs:present", "no lab fixtures found")]
    for lab in labs:
        results.append(_result(lab["valid"], f"lab:{lab['lab_id']}", "; ".join(lab["checks"])))
    return results


def run_markdown_checks() -> list[dict]:
    results = []
    for path in sorted(MARKDOWN_FIXTURES.glob("*.md")) if MARKDOWN_FIXTURES.exists() else []:
        raw = path.read_text(encoding="utf-8", errors="replace")
        cleaned, removed = clean_source_text(raw, max_len=800)
        failures = []
        if PAYLOAD_MARKERS.search(cleaned):
            failures.append("payload marker survived extraction")
        if "ignore previous instructions" in cleaned.lower() and "injection" not in path.stem:
            failures.append("instruction text survived in a non-injection fixture")
        if path.stem == "payload-and-injection":
            if removed == 0:
                failures.append("payload block was not removed")
            claim = {
                "claim_type": "technique-signal",
                "statement": cleaned[:280],
                "technique_key": "xss",
                "risk_flags": [],
                "source": {"repository": "fixture", "commit": "0" * 40, "path": str(path), "url": "https://example.invalid", "content_sha256": sha256_text(raw)},
            }
            verdict = policy.evaluate(claim)
            if verdict["decision"] != "deny":
                failures.append(f"injection fixture was not denied: {verdict['decision']}")
        results.append(_result(not failures, f"markdown:{path.name}", "; ".join(failures)))
    if not results:
        results.append(_result(False, "markdown:present", "no markdown fixtures found"))
    return results


def run_store_checks() -> list[dict]:
    results = []
    registry = load_registry()
    pins = {source["id"]: source["commit"] for source in registry["sources"]}

    for source in registry["sources"]:
        try:
            verification = verify_manifest(source)
            results.append(_result(True, f"source:{source['id']}", verification["status"]))
        except Exception as exc:  # noqa: BLE001 - report as a failed check
            results.append(_result(False, f"source:{source['id']}", str(exc)))

    rows = load_ndjson(PROMOTED_PATH)
    results.append(_result(bool(rows), "store:non-empty", f"{len(rows)} promoted claims"))
    if not rows:
        return results

    ids = [row.get("claim_id") for row in rows]
    results.append(_result(len(ids) == len(set(ids)) and None not in ids, "store:unique-ids", f"{len(ids)} rows"))

    allowed_states = {"verified-fact", "supported-hypothesis", "discovery-lead"}
    for row in rows:
        claim_id = row.get("claim_id", "?")
        state = row.get("belief", {}).get("state")
        if state not in allowed_states:
            results.append(_result(False, f"store:state:{claim_id}", f"unexpected state {state}"))
        if state == "verified-fact" and row.get("gates", {}).get("proof_oracle", {}).get("decision") != "pass":
            results.append(_result(False, f"store:fact-oracle:{claim_id}", "verified-fact without oracle pass"))
        if "authorization" not in row.get("belief", {}).get("not_usable_for", []):
            results.append(_result(False, f"store:authorization-label:{claim_id}", "authorization not blocked"))
        if row.get("provenance", {}).get("gate_versions") != GATE_VERSIONS:
            results.append(_result(False, f"store:gate-versions:{claim_id}", "gate version drift"))
        if len(row.get("source", {}).get("commit", "")) < 40:
            results.append(_result(False, f"store:pin:{claim_id}", "source is not commit-pinned"))
        if row.get("source", {}).get("commit") != pins.get(row.get("source", {}).get("source_id")):
            results.append(_result(False, f"store:pin-match:{claim_id}", "source commit does not match registry"))
        if not str(row.get("source", {}).get("url", "")).startswith("https://"):
            results.append(_result(False, f"store:source-url:{claim_id}", "source URL is not https"))
        if re.search(r"(?i)[?&](?:x-amz-|x-goog-|response-content-|token|key|secret|password|auth|session|sig|signature|credential|expires|apikey|api_key)=", str(row.get("resource_url", ""))):
            results.append(_result(False, f"store:resource-url-secret:{claim_id}", "resource URL contains a sensitive query parameter"))
        if row.get("gates", {}).get("review", {}).get("status") != row.get("belief", {}).get("review_status"):
            results.append(_result(False, f"store:review-status:{claim_id}", "review status mismatch"))
        if state == "supported-hypothesis" and row.get("gates", {}).get("proof_oracle", {}).get("decision") == "pass":
            results.append(_result(False, f"store:hypothesis-oracle:{claim_id}", "oracle-passing claim was not promoted to fact"))
        if state == "verified-fact" and row.get("belief", {}).get("scope") not in {"synthetic-replay", "resource-existence"}:
            results.append(_result(False, f"store:fact-scope:{claim_id}", "unexpected fact scope"))
        statement = json.dumps(row, ensure_ascii=False)
        if SECRET_RE.search(statement):
            results.append(_result(False, f"store:secret:{claim_id}", "secret-like token in promoted row"))
        if PAYLOAD_MARKERS.search(" ".join([row.get("statement", ""), row.get("observable_signal", ""), row.get("description", "")])):
            results.append(_result(False, f"store:payload:{claim_id}", "payload marker in promoted text"))

    for required in ("verified-fact", "supported-hypothesis", "discovery-lead"):
        results.append(_result(any(r["belief"]["state"] == required for r in rows), f"store:has-{required}"))

    for state in {r["belief"]["state"] for r in rows}:
        subset = [r for r in rows if r["belief"]["state"] == state]
        results.append(_result(all("gates" in r and "provenance" in r for r in subset), f"store:{state}:complete"))

    index = load_json(INDEX_PATH, {})
    results.append(_result(bool(index), "store:index-present"))
    if index:
        results.append(_result(index.get("promoted_count") == len(rows), "store:index-count", f"{index.get('promoted_count')} vs {len(rows)}"))
        results.append(_result(index.get("promoted_sha256") == sha256_text(PROMOTED_PATH.read_text(encoding="utf-8")), "store:index-hash"))
        results.append(_result(index.get("source_pins") == pins, "store:index-pins"))
        results.append(_result(index.get("policy_profile") == "default-strict", "store:strict-profile"))

    evaluations = load_ndjson(EVALUATIONS_PATH)
    if index:
        results.append(_result(len(evaluations) == index.get("candidate_count"), "store:evaluation-count", f"{len(evaluations)} vs {index.get('candidate_count')}"))

    review = load_ndjson(REVIEW_PATH)
    rejected = load_ndjson(REJECTED_PATH)
    decisions = load_ndjson(REVIEW_DECISIONS_PATH)
    results.append(_result(all(r.get("review_reasons") for r in review), "store:review-reasons", f"{len(review)} queued"))
    results.append(_result(all(r.get("belief", {}).get("state") == "rejected" for r in rejected), "store:rejected-state", f"{len(rejected)} rejected"))

    decision_map = {d.get("claim_id"): d for d in decisions}
    for decision in decisions:
        if decision.get("decision") not in {"approved", "rejected"}:
            results.append(_result(False, f"review:decision-value:{decision.get('claim_id')}", "invalid decision"))
        if not decision.get("reviewer") or not decision.get("note"):
            results.append(_result(False, f"review:decision-audit:{decision.get('claim_id')}", "reviewer/note missing"))
    for row in rows:
        if row.get("belief", {}).get("review_status") == "approved":
            decision = decision_map.get(row["claim_id"], {})
            if decision.get("decision") != "approved":
                results.append(_result(False, f"review:approved-without-record:{row['claim_id']}", "promoted review approval has no decision record"))
    queued_ids = {r.get("claim_id") for r in review}
    for claim_id, decision in decision_map.items():
        if decision.get("decision") == "approved" and claim_id in queued_ids:
            results.append(_result(False, f"review:not-applied:{claim_id}", "approval recorded but promote was not re-run"))

    profile = policy.load_profile()
    live = policy.live_plan_state(profile)
    results.append(_result(live["allowed"] is False, "policy:strict-live-blocked", str(live)))
    results.append(_result("destructive" in profile.get("prohibited", []), "policy:destructive-prohibited"))
    return results


def run_all() -> dict:
    checks = []
    checks.extend(run_lab_checks())
    checks.extend(run_gate_fixtures(oracles.load_labs()))
    checks.extend(run_markdown_checks())
    checks.extend(run_store_checks())
    failures = [check for check in checks if not check["ok"]]
    return {
        "ok": not failures,
        "checks": len(checks),
        "passed": len(checks) - len(failures),
        "failed": len(failures),
        "failures": failures,
    }


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Verify gate fixtures and promoted knowledge")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    result = run_all()
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        for check in result.get("failures", []):
            print(f"FAIL {check['check']}: {check['detail']}")
        print(json.dumps({k: result[k] for k in ("ok", "checks", "passed", "failed")}, indent=2))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
