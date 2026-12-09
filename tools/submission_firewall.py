#!/usr/bin/env python3
"""Submission firewall.

A finding may not become submission-ready because a model, worker, or operator
"feels" it is valid. The firewall re-checks the canonical finding, evidence
bundle, proof oracle, scope decision, novelty dossier, clean replay, and report
text. There is no normal --force switch.
"""
from __future__ import annotations

import sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

from tools.evidence.validate import validate_bundle
from tools.evidence.quote_check import check_finding as check_finding_quotes
from tools.finding_state import STATES, validate_finding, minimum_poe
from tools.report_generator import audit_report, DRAFT_BANNER

REQUIRED_STATES = {
    "IMPACT_DEMONSTRATED", "SCOPE_VERIFIED", "NOVELTY_REVIEWED",
    "CLEAN_REPLAY_PASSED", "SUBMISSION_READY",
}
REPORTABLE_STATES = {"CLEAN_REPLAY_PASSED", "SUBMISSION_READY"}


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _as_int(value) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def _exists(path: str | None, base: Path) -> bool:
    if not path:
        return False
    candidate = Path(path)
    return candidate.exists() or (base / candidate).exists()


def _resolve(path: str, base: Path) -> Path:
    candidate = Path(path)
    return candidate if candidate.exists() else base / candidate


def evaluate_finding(
    finding: dict,
    report_text: str | None = None,
    evidence_manifest: str | None = None,
    base_dir: Path = Path("."),
    override: dict | None = None,
    review_path: str | None = None,
) -> dict:
    base = Path(base_dir)
    checks: list[dict] = []
    blocks: list[dict] = []

    def check(name: str, passed: bool, message: str, code: str = "BLOCK") -> None:
        checks.append({"check": name, "passed": bool(passed), "message": message})
        if not passed:
            blocks.append({"code": code, "check": name, "message": message})

    schema_errors = validate_finding(finding)
    check("schema", not schema_errors, "; ".join(schema_errors), "BLOCK: invalid finding schema")

    state = finding.get("lifecycle", {}).get("state")
    check("lifecycle", state in REQUIRED_STATES, f"state={state}", "BLOCK: finding has not completed required state transitions")
    check("reportable_state", state in REPORTABLE_STATES, f"state={state}", "BLOCK: clean replay must pass before submission")

    check("capability_proven", finding.get("capability", {}).get("capability_proven") is True,
          f"capability_proven={finding.get('capability', {}).get('capability_proven')}", "BLOCK: vulnerability-specific oracle not satisfied")
    check("impact_proven", finding.get("impact", {}).get("impact_proven") is True,
          f"impact_proven={finding.get('impact', {}).get('impact_proven')}", "BLOCK: impact not demonstrated")
    demonstrated = str(finding.get("impact", {}).get("demonstrated_severity", "")).lower()
    claimed = str(finding.get("impact", {}).get("claimed_severity", "")).lower()
    rank = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
    check("severity_not_inflated", not claimed or rank.get(claimed, 99) <= rank.get(demonstrated, -1),
          f"claimed={claimed or 'none'}, demonstrated={demonstrated or 'none'}", "BLOCK: claimed severity exceeds demonstrated impact")

    oracle_path = finding.get("evidence", {}).get("oracle_result_path")
    oracle = None
    if oracle_path and _exists(oracle_path, base):
        try:
            oracle = json.loads(_resolve(oracle_path, base).read_text(encoding="utf-8"))
        except Exception as exc:  # noqa: BLE001
            check("oracle_readable", False, str(exc), "BLOCK: vulnerability-specific oracle not satisfied")
    check("proof_oracle_declared", bool(finding.get("evidence", {}).get("proof_oracle")),
          "no proof oracle named", "BLOCK: vulnerability-specific oracle not satisfied")
    check("proof_oracle_passed", bool(oracle and oracle.get("passed") is True),
          "oracle result missing or failed", "BLOCK: vulnerability-specific oracle not satisfied")
    check("oracle_capability", bool(oracle and oracle.get("capability_proven") is True),
          "oracle did not prove capability", "BLOCK: vulnerability-specific oracle not satisfied")

    raw_files = finding.get("evidence", {}).get("raw_files") or []
    check("raw_evidence", bool(raw_files) and all(_exists(path, base) for path in raw_files),
          f"{len(raw_files)} raw file(s)", "BLOCK: raw evidence is missing")

    manifest_path = evidence_manifest or finding.get("evidence", {}).get("manifest_path")
    bundle_ok = False
    bundle_hash = ""
    bundle = None
    if manifest_path and _exists(manifest_path, base):
        bundle = _resolve(manifest_path, base).parent
        validation = validate_bundle(bundle)
        bundle_ok = validation["ok"]
        bundle_hash = validation.get("evidence_hash", "")
        check("evidence_manifest", bundle_ok, "; ".join(validation["errors"]), "BLOCK: evidence bundle invalid or unredacted")
        manifest = validation.get("manifest") or {}
        check("controlled_data", manifest.get("controlled_data_only") is True,
              "evidence is not controlled-data-only", "BLOCK: evidence contains uncontrolled/real-user data")
        check("evidence_redaction", manifest.get("redaction_status") in {"clean", "redacted"},
              f"redaction={manifest.get('redaction_status')}", "BLOCK: evidence contains unredacted secrets or personal data")
    else:
        check("evidence_manifest", False, "manifest missing", "BLOCK: evidence bundle invalid or unredacted")

    # Proof strength and verbatim quote verification (P0-1). A finding may not
    # reach submission on a paraphrase: the declared quotes must appear in the
    # captured bytes, and the report must describe the current evidence version.
    proof_value = finding.get("proof")
    proof = proof_value if isinstance(proof_value, dict) else {}
    check("proof_present", bool(proof), "proof object missing", "BLOCK: proof strength insufficient")
    poe = proof.get("poe_level", 0)
    floor = minimum_poe(finding)
    check("proof_strength", isinstance(poe, int) and not isinstance(poe, bool) and poe >= floor,
          f"poe_level={poe}, required>={floor}", "BLOCK: proof strength insufficient")
    check("proof_verification", proof.get("verification_status") == "verified",
          f"verification={proof.get('verification_status')}", "BLOCK: finding is not verified")

    quotes = proof.get("quotes") or []
    quote_result: dict = {"passed": False, "checked": 0, "matched": 0, "errors": []}
    if bundle is not None and quotes:
        quote_result = check_finding_quotes(finding, bundle)
    elif bundle is None:
        quote_result["errors"] = ["evidence bundle unavailable for quote check"]
    else:
        quote_result["errors"] = ["no proof.quotes declared"]
    quote_detail = f"matched={quote_result.get('matched', 0)}/{quote_result.get('checked', 0)}"
    if quote_result.get("errors"):
        quote_detail += "; " + "; ".join(str(error) for error in quote_result["errors"])
    check("quote_check", quote_result.get("passed") is True, quote_detail, "BLOCK: proof quote check failed")

    evidence_version = _as_int(proof.get("evidence_version", 0))
    report_version = _as_int(proof.get("report_evidence_version", 0))
    check("report_not_stale", evidence_version == report_version,
          f"evidence_version={evidence_version}, report_evidence_version={report_version}",
          "BLOCK: report is stale against the evidence")

    replay = finding.get("evidence", {}).get("clean_replay_path")
    check("clean_replay", finding.get("evidence", {}).get("clean_replay_passed") is True and _exists(replay, base),
          f"clean_replay_passed={finding.get('evidence', {}).get('clean_replay_passed')}", "BLOCK: clean replay failed")

    scope = finding.get("scope_review", {})
    check("scope", scope.get("in_scope") is True and bool(scope.get("scope_decision_id")),
          f"in_scope={scope.get('in_scope')}, decision={scope.get('scope_decision_id')}", "BLOCK: missing scope proof")
    scope_path_value = scope.get("scope_evidence") or scope.get("scope_decision_id")
    scope_present = _exists(scope_path_value, base)
    check("scope_evidence", scope_present, "scope artifact missing", "BLOCK: missing scope proof")
    if scope_present:
        try:
            scope_artifact = json.loads(_resolve(scope_path_value, base).read_text(encoding="utf-8"))
            check("scope_artifact", scope_artifact.get("in_scope") is True
                  and scope_artifact.get("decision_id") == scope.get("scope_decision_id"),
                  "scope artifact does not match the finding", "BLOCK: missing scope proof")
        except Exception as exc:  # noqa: BLE001
            check("scope_artifact", False, str(exc), "BLOCK: missing scope proof")

    novelty = finding.get("novelty_review", {})
    check("novelty", novelty.get("status") == "passed" and bool(novelty.get("reviewer")),
          f"novelty={novelty.get('status')}", "BLOCK: novelty review incomplete")
    dossier = novelty.get("dossier_path")
    dossier_present = _exists(dossier, base)
    check("novelty_dossier", dossier_present, f"dossier={dossier}", "BLOCK: novelty review incomplete")
    if dossier_present:
        decision_file = _resolve(dossier, base) / "novelty-decision.md"
        check("novelty_decision_file", decision_file.exists(),
              "novelty-decision.md missing", "BLOCK: novelty review incomplete")

    report_meta = finding.get("report", {})
    check("reproduction", report_meta.get("reproduction_complete") is True,
          f"reproduction_complete={report_meta.get('reproduction_complete')}", "BLOCK: report reproduction incomplete")
    check("one_root_cause", report_meta.get("one_root_cause") is not False,
          f"one_root_cause={report_meta.get('one_root_cause')}", "BLOCK: multiple unrelated root causes in one report")

    if report_text is None and report_meta.get("report_path"):
        report_path = _resolve(report_meta["report_path"], base)
        if report_path.exists():
            report_text = report_path.read_text(encoding="utf-8", errors="replace")
    if report_text is None:
        check("report_present", False, "report text missing", "BLOCK: report contains placeholders")
        report_audit = {"ok": False, "errors": ["report missing"]}
    else:
        report_audit = audit_report(report_text, finding)
        check("report_present", True, "report supplied")
        check("report_audit", report_audit["ok"], "; ".join(report_audit["errors"]), "BLOCK: report contains placeholders")
        check("report_redaction", not any("unredacted" in error for error in report_audit["errors"]),
              "sensitive content remains", "BLOCK: report contains unredacted secrets or personal data")
        check("report_single_root_cause", not any("multiple unrelated root causes" in error for error in report_audit["errors"]),
              "multiple root causes remain", "BLOCK: multiple unrelated root causes in one report")
        check("report_not_draft", DRAFT_BANNER.split("\n")[0] not in report_text,
              "draft banner present", "BLOCK: report is a research draft")

    # Independent pre-submission review (P0-4). High/critical submissions must
    # carry a passing review whose report hash matches this exact report; lower
    # severities may include one but are not required to.
    review_meta = {"path": "", "required": False, "submit_ready": None, "reviewer_model": "", "failed_checks": []}
    review_path_value = review_path or report_meta.get("pre_submission_review_path")
    severity = str(finding.get("impact", {}).get("demonstrated_severity", "")).lower()
    requires_review = severity in {"high", "critical"}
    review_meta["required"] = requires_review
    report_digest = hashlib.sha256((report_text or "").encode()).hexdigest() if report_text else ""
    if review_path_value and _exists(review_path_value, base):
        review_doc = None
        try:
            review_doc = json.loads(_resolve(review_path_value, base).read_text(encoding="utf-8"))
        except Exception as exc:  # noqa: BLE001
            check("pre_submission_review", False, f"review unreadable: {exc}", "BLOCK: pre-submission review failed")
        if review_doc is not None:
            failed_checks = [str(item.get("check", "")) for item in (review_doc.get("failed_checks") or [])]
            review_hash = str(review_doc.get("report_hash", ""))
            review_meta = {
                "path": str(review_path_value),
                "submit_ready": review_doc.get("submit_ready") is True,
                "reviewer_model": str(review_doc.get("reviewer_model", "")),
                "failed_checks": failed_checks,
            }
            check("pre_submission_review",
                  review_doc.get("submit_ready") is True and not failed_checks,
                  f"submit_ready={review_doc.get('submit_ready')}, failed={failed_checks}",
                  "BLOCK: pre-submission review failed")
            check("review_report_hash", bool(review_hash) and review_hash == report_digest,
                  "review report hash does not match the current report",
                  "BLOCK: pre-submission review stale")
            check("review_reviewer", bool(review_doc.get("reviewer_model")),
                  "reviewer model missing", "BLOCK: pre-submission review failed")
    elif review_path_value:
        check("pre_submission_review", False,
              f"review artifact missing: {review_path_value}",
              "BLOCK: pre-submission review missing")
    elif requires_review:
        check("pre_submission_review", False,
              f"{severity} requires a passing independent review",
              "BLOCK: pre-submission review missing")
    else:
        check("pre_submission_review", True, f"not required for {severity or 'unrated'}")

    approval_path = report_meta.get("operator_approval_path")
    if approval_path:
        from tools.operator_gate import check as approval_check
        approved, approval_reason = approval_check(_resolve(approval_path, base), finding.get("finding_id", ""), "submit_report")
        check("operator_approval", approved, approval_reason, "BLOCK: operator approval required")
    else:
        check("operator_approval", False, "submit_report approval missing", "BLOCK: operator approval required")

    override_valid = False
    if override:
        override_valid = (
            override.get("operator_approved") is True
            and override.get("finding_id") == finding.get("finding_id")
            and bool(override.get("reason"))
            and bool(override.get("timestamp"))
            and bool(override.get("reviewer"))
        )
        check("override_artifact", override_valid, "override artifact incomplete", "BLOCK: override artifact invalid")

    hard = {
        "BLOCK: evidence bundle invalid or unredacted",
        "BLOCK: evidence contains unredacted secrets or personal data",
        "BLOCK: evidence contains uncontrolled/real-user data",
        "BLOCK: vulnerability-specific oracle not satisfied",
        # Proof integrity is not an operator preference: a paraphrase or a
        # missing proof cannot be overridden into a submission.
        "BLOCK: proof quote check failed",
        "BLOCK: proof strength insufficient",
    }
    blocking = [b for b in blocks if b["code"] in hard] if override_valid else blocks
    passed = not blocking
    result = {
        "passed": passed,
        "status": "PASS" if passed else "BLOCK",
        "finding_id": finding.get("finding_id"),
        "state": state,
        "poe_level": proof.get("poe_level", 0),
        "verification_status": proof.get("verification_status", ""),
        "quote_check": {
            "passed": quote_result.get("passed") is True,
            "checked": quote_result.get("checked", 0),
            "matched": quote_result.get("matched", 0),
            "unmatched": quote_result.get("unmatched", []),
        },
        "pre_submission_review": review_meta,
        "blocks": blocks,
        "checks": checks,
        "evidence_hash": bundle_hash,
        "report_hash": hashlib.sha256((report_text or "").encode()).hexdigest() if report_text else "",
        "evaluated_at": _now(),
        "override": override or None,
    }
    return result


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Fail-closed submission firewall")
    parser.add_argument("finding_json")
    parser.add_argument("--report")
    parser.add_argument("--evidence-manifest")
    parser.add_argument("--base-dir", default=".")
    parser.add_argument("--override", help="Emergency operator approval artifact (JSON)")
    parser.add_argument("--review", help="Pre-submission review verdict JSON")
    parser.add_argument("--mark-ready", action="store_true")
    parser.add_argument("--output")
    args = parser.parse_args(argv)
    path = Path(args.finding_json)
    finding = json.loads(path.read_text(encoding="utf-8"))
    report_text = Path(args.report).read_text(encoding="utf-8") if args.report else None
    override = json.loads(Path(args.override).read_text(encoding="utf-8")) if args.override else None
    result = evaluate_finding(finding, report_text, args.evidence_manifest, Path(args.base_dir), override, args.review)
    if result["passed"] and args.mark_ready:
        from tools.finding_state import transition
        finding.setdefault("report", {})["submission_ready"] = True
        finding["report"]["placeholder_free"] = True
        if args.report:
            finding["report"]["report_path"] = args.report
        finding, errors = transition(finding, "SUBMISSION_READY", "submission_firewall", "firewall PASS", args.evidence_manifest or "")
        if errors:
            result["passed"] = False
            result["status"] = "BLOCK"
            result["blocks"].extend({"code": "BLOCK: state transition", "check": "mark_ready", "message": e} for e in errors)
        else:
            path.write_text(json.dumps(finding, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if args.output:
        Path(args.output).write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
