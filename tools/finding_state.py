#!/usr/bin/env python3
"""Canonical finding lifecycle and validation.

JSON is the source of truth; Markdown is a rendering. A finding may only move
along the declared transitions, and each transition re-checks the evidence that
makes the state meaningful.
"""
from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCHEMA_PATH = ROOT / "schemas" / "finding.schema.json"

STATES = [
    "OBSERVED_ANOMALY",
    "HYPOTHESIS",
    "VULNERABILITY_PROOF_REQUIRED",
    "INCONCLUSIVE",
    "NEGATIVE",
    "CAPABILITY_CONFIRMED",
    "IMPACT_DEMONSTRATED",
    "SCOPE_VERIFIED",
    "NOVELTY_REVIEWED",
    "CLEAN_REPLAY_PASSED",
    "SUBMISSION_READY",
    "SUBMITTED",
]

TRANSITIONS = {
    "OBSERVED_ANOMALY": {"HYPOTHESIS"},
    "HYPOTHESIS": {"VULNERABILITY_PROOF_REQUIRED"},
    "VULNERABILITY_PROOF_REQUIRED": {"INCONCLUSIVE", "NEGATIVE", "CAPABILITY_CONFIRMED"},
    "CAPABILITY_CONFIRMED": {"IMPACT_DEMONSTRATED", "INCONCLUSIVE"},
    "IMPACT_DEMONSTRATED": {"SCOPE_VERIFIED"},
    "SCOPE_VERIFIED": {"NOVELTY_REVIEWED"},
    "NOVELTY_REVIEWED": {"CLEAN_REPLAY_PASSED"},
    "CLEAN_REPLAY_PASSED": {"SUBMISSION_READY"},
    "SUBMISSION_READY": {"SUBMITTED"},
    "INCONCLUSIVE": {"VULNERABILITY_PROOF_REQUIRED"},
    "NEGATIVE": set(),
    "SUBMITTED": set(),
}

BLOCKING_STATES = {"INCONCLUSIVE", "NEGATIVE"}
REPORTABLE_STATES = {"SUBMISSION_READY", "SUBMITTED"}

# PoE levels are defined in docs/ARTEX_ADOPTION.md and schemas/finding.schema.json.
PROOF_STATES = {
    "CAPABILITY_CONFIRMED",
    "IMPACT_DEMONSTRATED",
    "SCOPE_VERIFIED",
    "NOVELTY_REVIEWED",
    "CLEAN_REPLAY_PASSED",
    "SUBMISSION_READY",
    "SUBMITTED",
}
VERIFICATION_STATUSES = {"verified", "unverified", "blocked", "not_assessed", "false_positive"}
HTTP_ASSET_TYPES = {"web", "api", "mobile", "graphql", "websocket"}


def minimum_poe(finding: dict) -> int:
    """HTTP findings need capability proof; non-HTTP findings may close on observation."""
    asset_type = str(_get(finding, "asset.asset_type", "other")).lower()
    return 2 if asset_type in HTTP_ASSET_TYPES else 1


def now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _as_int(value, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _get(data: dict, dotted: str, default=None):
    cur = data
    for part in dotted.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return default
        cur = cur[part]
    return cur


def _validate_proof(finding: dict) -> list[str]:
    """Semantic checks the JSON schema cannot express."""
    errors: list[str] = []
    state = _get(finding, "lifecycle.state")
    proof = finding.get("proof")
    if proof is None:
        if state in PROOF_STATES:
            errors.append(f"proof is required at lifecycle state {state}")
        return errors
    if not isinstance(proof, dict):
        return ["proof must be an object"]

    poe = proof.get("poe_level")
    if not isinstance(poe, int) or isinstance(poe, bool) or not 0 <= poe <= 4:
        errors.append("proof.poe_level must be an integer 0..4")
    status = proof.get("verification_status")
    if status not in VERIFICATION_STATUSES:
        errors.append(f"proof.verification_status invalid: {status}")
    for key in ("evidence_version", "report_evidence_version"):
        value = proof.get(key, 0)
        if not isinstance(value, int) or isinstance(value, bool) or value < 0:
            errors.append(f"proof.{key} must be a non-negative integer")

    check = proof.get("quote_check")
    if check is not None:
        if not isinstance(check, dict):
            errors.append("proof.quote_check must be an object")
        elif check.get("passed") is True:
            matched = check.get("matched", 0)
            unmatched = check.get("unmatched") or []
            if not isinstance(matched, int) or isinstance(matched, bool) or matched < 1:
                errors.append("proof.quote_check passed without a matched quote")
            if unmatched:
                errors.append("proof.quote_check passed with unmatched quotes")

    quotes = proof.get("quotes")
    if quotes is not None:
        if not isinstance(quotes, list):
            errors.append("proof.quotes must be an array")
        else:
            if len(quotes) > 20:
                errors.append("proof.quotes exceeds 20 entries")
            for index, quote in enumerate(quotes):
                if not isinstance(quote, dict):
                    errors.append(f"proof.quotes[{index}] must be an object")
                    continue
                if len(str(quote.get("text", "")).strip()) < 12:
                    errors.append(f"proof.quotes[{index}].text is shorter than 12 characters")
                if not str(quote.get("source", "")).strip():
                    errors.append(f"proof.quotes[{index}].source is empty")
    return errors


def _proof_readiness(finding: dict, require_poe: int | None = None, require_report_version: bool = False) -> list[str]:
    """Errors that keep a finding from claiming proof it cannot support."""
    errors = _validate_proof(finding)
    proof_value = finding.get("proof")
    proof = proof_value if isinstance(proof_value, dict) else {}
    if not proof:
        return errors or ["proof is required"]
    poe = proof.get("poe_level", 0)
    floor = require_poe if require_poe is not None else minimum_poe(finding)
    if isinstance(poe, int) and poe < floor:
        errors.append(f"proof.poe_level {poe} is below the required {floor}")
    if proof.get("verification_status") != "verified":
        errors.append("proof.verification_status must be verified")
    check = proof.get("quote_check") or {}
    if check.get("passed") is not True:
        errors.append("proof.quote_check.passed must be true")
    if _as_int(check.get("matched", 0)) < 1:
        errors.append("proof.quote_check must have at least one matched quote")
    if require_report_version:
        evidence_version = _as_int(proof.get("evidence_version", 0))
        report_version = _as_int(proof.get("report_evidence_version", 0))
        if evidence_version != report_version:
            errors.append(
                f"report evidence version {report_version} does not match evidence version {evidence_version}"
            )
    return errors


def validate_finding(finding: dict) -> list[str]:
    errors: list[str] = []
    try:
        import jsonschema
        schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
        for error in sorted(jsonschema.Draft202012Validator(schema).iter_errors(finding), key=lambda e: list(e.path)):
            location = ".".join(str(p) for p in error.path) or "<root>"
            errors.append(f"{location}: {error.message}")
    except ImportError:
        pass
    except Exception as exc:  # noqa: BLE001
        errors.append(f"schema unavailable: {exc}")

    state = _get(finding, "lifecycle.state")
    if state not in STATES:
        errors.append(f"lifecycle.state invalid: {state}")
    errors.extend(_validate_proof(finding))
    if _get(finding, "asset.scope_match") is True and not _get(finding, "asset.scope_evidence"):
        errors.append("asset.scope_match is true but scope_evidence is empty")
    if _get(finding, "evidence.clean_replay_passed") is True and not _get(finding, "evidence.clean_replay_path"):
        errors.append("clean replay passed without a replay artifact")
    if _get(finding, "novelty_review.status") == "passed" and not _get(finding, "novelty_review.reviewer"):
        errors.append("novelty review passed without a reviewer")
    if _get(finding, "report.submission_ready") is True and state not in {"CLEAN_REPLAY_PASSED", "SUBMISSION_READY", "SUBMITTED"}:
        errors.append("report.submission_ready is true before clean replay")
    return errors



def _require_transition_evidence(finding: dict, target: str) -> list[str]:
    errors = []
    if target == "CAPABILITY_CONFIRMED":
        if _get(finding, "capability.capability_proven") is not True:
            errors.append("capability.capability_proven must be true")
        if not _get(finding, "evidence.proof_oracle"):
            errors.append("evidence.proof_oracle is required")
        errors.extend(_proof_readiness(finding, require_poe=2))
    elif target == "IMPACT_DEMONSTRATED":
        if _get(finding, "impact.impact_proven") is not True:
            errors.append("impact.impact_proven must be true")
        if not _get(finding, "impact.demonstrated_severity"):
            errors.append("impact.demonstrated_severity is required")
        if not _get(finding, "impact.affected_scope"):
            errors.append("impact.affected_scope is required")
        errors.extend(_proof_readiness(finding, require_poe=3))
    elif target == "SCOPE_VERIFIED":
        if _get(finding, "scope_review.in_scope") is not True:
            errors.append("scope_review.in_scope must be true")
        if not _get(finding, "scope_review.scope_decision_id"):
            errors.append("scope_decision_id is required")
    elif target == "NOVELTY_REVIEWED":
        if _get(finding, "novelty_review.status") != "passed":
            errors.append("novelty_review.status must be passed")
        if not _get(finding, "novelty_review.reviewer"):
            errors.append("novelty reviewer is required")
        if not _get(finding, "novelty_review.dossier_path"):
            errors.append("novelty dossier path is required")
    elif target == "CLEAN_REPLAY_PASSED":
        if _get(finding, "evidence.clean_replay_passed") is not True:
            errors.append("evidence.clean_replay_passed must be true")
        if not _get(finding, "evidence.clean_replay_path"):
            errors.append("clean replay artifact is required")
        errors.extend(_proof_readiness(finding, require_poe=3))
    elif target == "SUBMISSION_READY":
        if _get(finding, "report.submission_ready") is not True:
            errors.append("report.submission_ready must be true")
        for key in ("placeholder_free", "one_root_cause", "reproduction_complete"):
            if _get(finding, f"report.{key}") is not True:
                errors.append(f"report.{key} must be true")
        if not _get(finding, "report.report_path"):
            errors.append("report.report_path is required")
        errors.extend(_proof_readiness(finding, require_report_version=True))
    return errors


def transition(finding: dict, target: str, actor: str, reason: str = "", evidence: str = "") -> tuple[dict, list[str]]:
    current = _get(finding, "lifecycle.state")
    errors = []
    if target not in STATES:
        return finding, [f"unknown target state: {target}"]
    if target not in TRANSITIONS.get(current, set()):
        errors.append(f"transition not allowed: {current} -> {target}")
    errors.extend(_require_transition_evidence(finding, target))
    if errors:
        return finding, errors
    finding.setdefault("lifecycle", {})
    finding.setdefault("state_history", []).append({
        "from": current, "to": target, "at": now(), "actor": actor,
        "reason": reason, "evidence": evidence,
    })
    finding["lifecycle"]["state"] = target
    finding["lifecycle"]["updated_at"] = now()
    finding["lifecycle"]["state_reason"] = reason
    finding["lifecycle"].pop("blocked_reason", None)
    if target in {"SUBMISSION_READY", "SUBMITTED"}:
        finding.setdefault("report", {})["submission_ready"] = True
    if target in BLOCKING_STATES:
        finding.setdefault("report", {})["submission_ready"] = False
    return finding, []


def load_finding(path: Path) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def save_finding(finding: dict, path: Path) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(finding, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def list_findings(directory: Path) -> list[dict]:
    rows = []
    for path in sorted(Path(directory).glob("FIND-*.json")):
        try:
            finding = load_finding(path)
            rows.append({
                "finding_id": finding.get("finding_id"),
                "state": _get(finding, "lifecycle.state"),
                "type": _get(finding, "classification.primary_type"),
                "asset": _get(finding, "asset.url"),
                "claimed": _get(finding, "impact.claimed_severity"),
                "demonstrated": _get(finding, "impact.demonstrated_severity"),
                "path": str(path),
            })
        except Exception as exc:  # noqa: BLE001
            rows.append({"path": str(path), "error": str(exc)})
    return rows


def sync_state(state_path: Path, findings_dir: Path) -> dict:
    state = json.loads(Path(state_path).read_text(encoding="utf-8"))
    findings = []
    for row in list_findings(findings_dir):
        if "error" in row or row.get("state") in BLOCKING_STATES:
            continue
        if row.get("state") not in {"IMPACT_DEMONSTRATED", "SCOPE_VERIFIED", "NOVELTY_REVIEWED",
                                    "CLEAN_REPLAY_PASSED", "SUBMISSION_READY", "SUBMITTED"}:
            continue
        findings.append({
            "id": row["finding_id"],
            "type": row["type"],
            "endpoint": row["asset"],
            "severity": row["demonstrated"],
            "lifecycle_state": row["state"],
            "evidence_path": row["path"],
        })
    state["findings"] = findings
    Path(state_path).write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")
    return {"findings": len(findings)}


def template(finding_id: str, hypothesis_id: str, program: str, url: str, vuln_type: str,
             root_cause_id: str, floor: str = "medium", ceiling: str = "high") -> dict:
    now_value = now()
    return {
        "finding_id": finding_id,
        "hypothesis_id": hypothesis_id,
        "program": program,
        "program_policy_version": "UNSET",
        "asset": {
            "host": url.split("://", 1)[-1].split("/", 1)[0],
            "url": url,
            "asset_type": "api" if "/api" in url else "web",
            "scope_match": False,
            "scope_evidence": "",
        },
        "classification": {"primary_type": vuln_type, "cwe": "", "root_cause_id": root_cause_id},
        "lifecycle": {"state": "HYPOTHESIS", "created_at": now_value, "updated_at": now_value},
        "evidence": {"proof_oracle": "", "raw_files": [], "clean_replay_passed": False},
        "capability": {
            "attacker_prerequisites": [], "attacker_action": "",
            "victim_required": False, "victim_interaction": False, "capability_proven": False,
        },
        "impact": {
            "floor": floor, "ceiling": ceiling, "demonstrated_severity": "",
            "claimed_severity": "", "demonstrated_category": "", "affected_scope": "",
            "impact_proven": False, "extrapolation_basis": "", "not_claimed": [],
        },
        "proof": {
            "poe_level": 0,
            "verification_status": "not_assessed",
            "verification_note": "",
            "counterevidence": "",
            "confidence_rationale": "",
            "evidence_version": 0,
            "report_evidence_version": 0,
            "quotes": [],
            "quote_check": {"passed": False, "checked": 0, "matched": 0, "unmatched": []},
        },
        "scope_review": {"in_scope": False, "third_party_dependency": False},
        "novelty_review": {"status": "unresolved"},
        "report": {"placeholder_free": False, "one_root_cause": True,
                   "reproduction_complete": False, "submission_ready": False},
        "state_history": [],
    }


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Canonical finding lifecycle")
    sub = parser.add_subparsers(dest="command", required=True)

    init = sub.add_parser("init")
    init.add_argument("--finding", required=True)
    init.add_argument("--hypothesis", required=True)
    init.add_argument("--program", required=True)
    init.add_argument("--url", required=True)
    init.add_argument("--type", required=True)
    init.add_argument("--root-cause", required=True)
    init.add_argument("--floor", default="medium")
    init.add_argument("--ceiling", default="high")
    init.add_argument("--output-dir", default="engagement/findings")

    show = sub.add_parser("show")
    show.add_argument("finding_json")

    validate = sub.add_parser("validate")
    validate.add_argument("finding_json")

    move = sub.add_parser("transition")
    move.add_argument("finding_json")
    move.add_argument("--to", required=True)
    move.add_argument("--actor", required=True)
    move.add_argument("--reason", default="")
    move.add_argument("--evidence", default="")
    move.add_argument("--output")

    listing = sub.add_parser("list")
    listing.add_argument("--dir", default="engagement/findings")

    sync = sub.add_parser("sync-state")
    sync.add_argument("--state", default="state.json")
    sync.add_argument("--dir", default="engagement/findings")

    args = parser.parse_args(argv)
    if args.command == "init":
        finding = template(args.finding, args.hypothesis, args.program, args.url,
                           args.type, args.root_cause, args.floor, args.ceiling)
        path = Path(args.output_dir) / f"{args.finding}.json"
        save_finding(finding, path)
        print(json.dumps({"finding": str(path), "state": "HYPOTHESIS"}, indent=2))
        return 0
    if args.command == "show":
        print(json.dumps(load_finding(Path(args.finding_json)), indent=2))
        return 0
    if args.command == "validate":
        errors = validate_finding(load_finding(Path(args.finding_json)))
        print(json.dumps({"ok": not errors, "errors": errors}, indent=2))
        return 0 if not errors else 1
    if args.command == "transition":
        finding = load_finding(Path(args.finding_json))
        finding, errors = transition(finding, args.to, args.actor, args.reason, args.evidence)
        if errors:
            print(json.dumps({"ok": False, "errors": errors}, indent=2))
            return 1
        save_finding(finding, Path(args.output or args.finding_json))
        print(json.dumps({"ok": True, "state": finding["lifecycle"]["state"], "path": args.output or args.finding_json}, indent=2))
        return 0
    if args.command == "list":
        print(json.dumps(list_findings(Path(args.dir)), indent=2))
        return 0
    if args.command == "sync-state":
        print(json.dumps(sync_state(Path(args.state), Path(args.dir)), indent=2))
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
