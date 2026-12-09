#!/usr/bin/env python3
"""
report_generator.py — Auto-Generate Bug Bounty Reports
Reads validated findings (FIND-XXX.validated.md) and generates 80% complete
professional reports. Lead only needs to fill in impact narrative and PoC details.
"""

import json
import os
import sys
import argparse
import re
from pathlib import Path
from typing import Dict, Any, List, Optional
from datetime import datetime

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.evidence.redact import scan as redaction_scan

DRAFT_BANNER = "> **RESEARCH DRAFT — NOT SUBMISSION READY**\n>\n> This document contains unresolved fields and must not be submitted.\n"
PLACEHOLDER_RE = re.compile(r"\[(?!REDACTED)[^\]\n]{2,80}\]|\b(?:TBD|TODO|FIXME|PLACEHOLDER)\b|\bN/A\b")
SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def audit_report(text: str, finding: dict | None = None) -> dict:
    """Fail-closed report audit used by the submission firewall."""
    errors = []
    if not text or not text.strip():
        errors.append("report is empty")
    if DRAFT_BANNER.split("\n")[0] in text:
        errors.append("report is still marked as a research draft")
    for match in PLACEHOLDER_RE.finditer(text or ""):
        errors.append(f"placeholder remains: {match.group(0)[:60]}")
    findings = redaction_scan(text or "")
    if findings:
        errors.append(f"unredacted sensitive content: {sorted({f['type'] for f in findings})}")
    if finding:
        if finding.get("impact", {}).get("impact_proven") is not True:
            errors.append("impact is not demonstrated")
        demonstrated = str(finding.get("impact", {}).get("demonstrated_severity", "")).lower()
        claimed = str(finding.get("impact", {}).get("claimed_severity", "")).lower()
        if claimed and demonstrated and SEVERITY_RANK.get(claimed, 99) > SEVERITY_RANK.get(demonstrated, -1):
            errors.append(f"claimed severity {claimed} exceeds demonstrated {demonstrated}")
        root_ids = finding.get("classification", {}).get("root_cause_ids") or []
        if len(set(root_ids)) > 1:
            errors.append("multiple unrelated root causes in one report")
        proof = finding.get("proof")
        if isinstance(proof, dict) and proof:
            check = proof.get("quote_check") or {}
            if check.get("passed") is not True:
                errors.append("proof quote check has not passed")
            if proof.get("verification_status") != "verified":
                errors.append(
                    f"finding verification is {proof.get('verification_status') or 'not assessed'}, not verified"
                )
            if _safe_int(proof.get("evidence_version", 0)) != _safe_int(proof.get("report_evidence_version", 0)):
                errors.append("report is stale against the evidence version")
    return {"ok": not errors, "errors": errors}


def _section(label: str, body: str) -> str:
    return f"## {label}\n\n{body.strip()}\n"


VERIFICATION_LABELS = {
    "verified": "Verified",
    "unverified": "Unverified",
    "blocked": "Blocked",
    "not_assessed": "Not assessed",
    "false_positive": "False positive",
}


def _safe_int(value) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def _proof_bullets(finding: dict) -> str:
    """Proof strength in the same shape the firewall checks."""
    proof = finding.get("proof")
    if not isinstance(proof, dict) or not proof:
        return ""
    check = proof.get("quote_check") or {}
    lines = [
        f"- **PoE level**: {proof.get('poe_level', 0)}",
        f"- **Verification**: {VERIFICATION_LABELS.get(proof.get('verification_status'), proof.get('verification_status') or 'Not assessed')}",
    ]
    if check:
        lines.append(f"- **Evidence quotes**: {check.get('matched', 0)}/{check.get('checked', 0)} matched")
        unmatched = check.get("unmatched") or []
        if unmatched:
            lines.append(f"- **Unmatched quotes**: {len(unmatched)} (proof cannot be submitted)")
    if proof.get("verification_note"):
        lines.append(f"- **Verification note**: {proof['verification_note']}")
    if proof.get("confidence_rationale"):
        lines.append(f"- **Confidence rationale**: {proof['confidence_rationale']}")
    if proof.get("counterevidence"):
        lines.append(f"- **Counterevidence**: {proof['counterevidence']}")
    evidence_version = _safe_int(proof.get("evidence_version", 0))
    report_version = _safe_int(proof.get("report_evidence_version", 0))
    if evidence_version != report_version:
        lines.append("- **Evidence version**: report predates the current evidence and must be regenerated.")
    return "\n".join(lines)


def generate_finding_report(finding: dict, mode: str = "draft", evidence_bundle: str | None = None) -> str:
    """Render a report from the canonical finding JSON."""
    if mode not in {"draft", "submission"}:
        raise ValueError("mode must be draft or submission")
    if mode == "submission":
        audit = audit_report("placeholder-free", finding)
        if not audit["ok"]:
            raise ValueError("submission preconditions failed: " + "; ".join(audit["errors"]))

    classification = finding.get("classification", {})
    asset = finding.get("asset", {})
    capability = finding.get("capability", {})
    impact = finding.get("impact", {})
    scope = finding.get("scope_review", {})
    evidence = finding.get("evidence", {})
    report_meta = finding.get("report", {})
    steps = report_meta.get("reproduction_steps") or []
    lines = []
    if mode == "draft":
        lines.append(DRAFT_BANNER)
    lines.append(f"# {classification.get('primary_type', 'Finding')} on {asset.get('host', 'target')}")
    lines.append("")
    lines.append(f"**Finding ID:** {finding.get('finding_id', 'TBD')}  ")
    lines.append(f"**Program:** {finding.get('program', 'TBD')}  ")
    lines.append(f"**Asset:** `{asset.get('url', 'TBD')}`  ")
    lines.append(f"**Demonstrated severity:** {impact.get('demonstrated_severity', 'TBD')}  ")
    lines.append(f"**Root cause:** `{classification.get('root_cause_id', 'TBD')}`")
    lines.append("")
    lines.append(_section("Summary", (
        f"An attacker with {', '.join(capability.get('attacker_prerequisites', [])) or 'the stated prerequisites'} "
        f"can {capability.get('attacker_action', 'TBD')}. "
        f"Demonstrated scope: {impact.get('affected_scope', 'TBD')}."
    )))
    lines.append(_section("Attacker prerequisites", (
        "\n".join(f"- {item}" for item in capability.get("attacker_prerequisites", [])) or "- TBD"
    )))
    lines.append(_section("Reproduction steps", (
        "\n".join(f"{i}. {step}" for i, step in enumerate(steps, 1)) if steps else "TBD — no reproduction steps recorded."
    )))
    if evidence_bundle:
        bundle = Path(evidence_bundle)
        for entry in (evidence.get("manifest_entries") or []):
            if entry.get("type") in {"request", "response"}:
                path = bundle / entry.get("file", "")
                if path.exists():
                    lines.append(f"### {entry['type'].title()}: `{entry.get('file')}`")
                    lines.append("```http")
                    lines.append(path.read_text(encoding="utf-8", errors="replace")[:4000])
                    lines.append("```")
                    lines.append("")
    lines.append(_section("Expected vs actual", (
        f"- Expected: {impact.get('expected_behavior', 'TBD')}\n"
        f"- Actual: {impact.get('actual_behavior', 'TBD')}"
    )))
    lines.append(_section("Demonstrated impact", (
        f"- Category: {impact.get('demonstrated_category', 'TBD')}\n"
        f"- Affected scope: {impact.get('affected_scope', 'TBD')}\n"
        f"- Directly demonstrated: {impact.get('demonstrated_severity', 'TBD')}\n"
        f"- Extrapolation: {impact.get('extrapolation_basis', 'none')}\n"
        f"- Not claimed: {', '.join(impact.get('not_claimed', [])) or 'none'}"
    )))
    proof_body = _proof_bullets(finding)
    if proof_body:
        lines.append(_section("Proof strength", proof_body))
    lines.append(_section("Scope", (
        f"- In scope: {scope.get('in_scope')}\n"
        f"- Decision: `{scope.get('scope_decision_id', 'TBD')}`\n"
        f"- Policy version: {finding.get('program_policy_version', 'TBD')}"
    )))
    lines.append(_section("Remediation", classification.get("remediation", "TBD — remediation not recorded.")))
    refs = evidence.get("raw_files", [])
    lines.append(_section("Evidence", "\n".join(f"- `{ref}`" for ref in refs) or "TBD — no evidence references."))
    lines.append(_section("Disclosure and data handling", (
        "Testing used controlled accounts and synthetic markers only. "
        "Sensitive values were redacted; no real-user data is included."
    )))
    text = "\n".join(lines)
    audit = audit_report(text, finding if mode == "submission" else None)
    if mode == "submission" and not audit["ok"]:
        raise ValueError("submission report audit failed: " + "; ".join(audit["errors"]))
    return text



class ReportGenerator:
    """Generates bug bounty reports from validated findings."""

    def __init__(self, findings_dir: str = "engagement/findings", output_dir: str = "engagement/reports"):
        self.findings_dir = findings_dir
        self.output_dir = output_dir

    def parse_validated_finding(self, filepath: str) -> Dict[str, Any]:
        """Parse a FIND-XXX.validated.md file."""
        with open(filepath) as f:
            content = f.read()

        finding = {
            "id": "",
            "title": "",
            "cvss_score": "",
            "cvss_vector": "",
            "severity": "",
            "endpoint": "",
            "vulnerability_type": "",
            "reproduction_steps": [],
            "impact": "",
            "affected_endpoints": [],
            "chain_potential": "",
            "validation_status": "",
        }

        # Extract finding ID and title from first heading
        title_match = re.search(r"# Validated Finding:\s*(FIND-\d+)\s*—\s*(.+)", content)
        if title_match:
            finding["id"] = title_match.group(1)
            finding["title"] = title_match.group(2).strip()

        # Extract CVSS
        cvss_match = re.search(r"## CVSS:\s*(\d+\.?\d*)\s*/\s*Vector:\s*(CVSS:3\.[01]/[A-Za-z:/]+)", content)
        if cvss_match:
            finding["cvss_score"] = cvss_match.group(1)
            finding["cvss_vector"] = cvss_match.group(2)

        # Extract severity
        sev_match = re.search(r"Severity:\s*(Critical|High|Medium|Low|Informational)", content, re.IGNORECASE)
        if sev_match:
            finding["severity"] = sev_match.group(1)

        # Extract endpoint
        ep_match = re.search(r"(?:Endpoint|URL):\s*(https?://\S+)", content)
        if ep_match:
            finding["endpoint"] = ep_match.group(1)

        # Extract vulnerability type
        vuln_match = re.search(r"(?:Type|Vulnerability):\s*(\S.*?)(?:\n|$)", content)
        if vuln_match:
            finding["vulnerability_type"] = vuln_match.group(1).strip()

        # Extract reproduction steps
        repro_section = re.search(r"## Reproduction Steps(.*?)(?=##\s|\Z)", content, re.DOTALL)
        if repro_section:
            steps_text = repro_section.group(1)
            steps = re.findall(r"(\d+\.\s+.+?)(?=\d+\.\s+|\Z)", steps_text, re.DOTALL)
            finding["reproduction_steps"] = [s.strip()[:300] for s in steps]

        # Extract impact
        impact_section = re.search(r"## Impact Analysis(.*?)(?=##\s|\Z)", content, re.DOTALL)
        if impact_section:
            finding["impact"] = impact_section.group(1).strip()[:500]

        return finding

    def generate_report(self, finding: Dict[str, Any]) -> str:
        """Generate a research draft from a legacy validated finding."""

        lines = [DRAFT_BANNER]

        # Header
        lines.append(f"# Bug Bounty Report — {finding['title']}")
        lines.append("")
        lines.append(f"**Finding ID:** {finding['id']}")
        lines.append(f"**Date:** {datetime.now().strftime('%Y-%m-%d')}")
        lines.append(f"**Severity:** {finding.get('severity', 'TBD')}")
        lines.append(f"**CVSS Score:** {finding.get('cvss_score', 'TBD')}")
        lines.append(f"**CVSS Vector:** `{finding.get('cvss_vector', 'TBD')}`")
        lines.append(f"**Vulnerability Type:** {finding.get('vulnerability_type', 'TBD')}")
        lines.append(f"**Affected Endpoint:** `{finding.get('endpoint', 'TBD')}`")
        lines.append("")
        lines.append("---")
        lines.append("")

        # Summary
        lines.append("## Summary")
        lines.append("")
        lines.append(f"The application at `{finding.get('endpoint', '')}` is vulnerable to ")
        lines.append(f"{finding.get('vulnerability_type', '[VULNERABILITY TYPE]')}. ")
        lines.append("This vulnerability allows an attacker to [DESCRIBE WHAT ATTACKER CAN DO]. ")
        lines.append("")

        # Severity justification
        lines.append(f"The CVSS v3.1 score of {finding.get('cvss_score', 'N/A')} reflects ")
        lines.append(f"the {finding.get('severity', 'medium').upper()} severity of this finding. ")
        lines.append("")

        # Assets affected
        lines.append("## Assets Affected")
        lines.append("")
        lines.append(f"- **Endpoint:** `{finding.get('endpoint', 'TBD')}`")
        if finding.get("affected_endpoints"):
            for ep in finding["affected_endpoints"]:
                lines.append(f"- {ep}")
        lines.append("")

        # Technical Details
        lines.append("## Technical Details")
        lines.append("")
        lines.append("### How the Vulnerability Works")
        lines.append("")
        lines.append("[Explain the root cause: what the developer did wrong, what assumption failed, ")
        lines.append("what trust boundary was violated.]")
        lines.append("")

        # Reproduction
        if finding.get("reproduction_steps"):
            lines.append("### Reproduction Steps")
            lines.append("")
            for step in finding["reproduction_steps"]:
                lines.append(step)
                lines.append("")
        else:
            lines.append("### Reproduction Steps")
            lines.append("")
            lines.append("[STEP 1: Describe the setup — accounts, sessions, required headers]")
            lines.append("[STEP 2: Exact HTTP request]")
            lines.append("[STEP 3: Observe the response — compare to expected behavior]")
            lines.append("[STEP 4: Show the impact — what data is exposed/action is performed]")
            lines.append("")

        # Proof of Concept
        lines.append("### Proof of Concept")
        lines.append("")
        lines.append("```bash")
        lines.append("# Curl PoC")
        lines.append(f"# curl -X [METHOD] {finding.get('endpoint', 'URL')} \\")
        lines.append("#   -H 'Header: Value' \\")
        lines.append("#   -d '{payload}'")
        lines.append("```")
        lines.append("")
        lines.append("[Include actual request/response or reference PoC files]")
        lines.append("")

        # Impact
        lines.append("## Business Impact")
        lines.append("")
        if finding.get("impact"):
            lines.append(finding["impact"])
            lines.append("")
        else:
            lines.append("[Describe the REAL-WORLD impact. What can an attacker actually DO?")
            lines.append("How many users affected? What data is exposed? What's the financial impact?]")
            lines.append("")

        # Chaining potential
        if finding.get("chain_potential"):
            lines.append("## Attack Chain Potential")
            lines.append("")
            lines.append(finding["chain_potential"])
            lines.append("")

        # Remediation
        lines.append("## Recommended Remediation")
        lines.append("")
        lines.append("[Brief, professional remediation suggestion. Not 'how to code' but 'what to fix'.]")
        lines.append("For example:")
        lines.append("- Implement server-side authorization checks for all user-owned resources")
        lines.append("- Validate and sanitize all user-supplied input before processing")
        lines.append("- Apply the principle of least privilege to API endpoints")
        lines.append("")

        # References
        lines.append("## References")
        lines.append("")
        lines.append(f"- [OWASP: {finding.get('vulnerability_type', 'Vulnerability Type')}]")
        lines.append("- [CWE Reference]")
        lines.append("")

        # Evidence
        lines.append("## Evidence")
        lines.append("")
        lines.append("[Reference screenshots, PoC files, raw HTTP dumps in poc/ directory]")

        return "\n".join(lines)

    def generate_all(self) -> List[str]:
        """Generate reports for all validated findings."""
        os.makedirs(self.output_dir, exist_ok=True)
        generated = []

        if not os.path.isdir(self.findings_dir):
            print(f"[!] Findings directory not found: {self.findings_dir}")
            return generated

        for filename in sorted(os.listdir(self.findings_dir)):
            if not filename.startswith("FIND-") or not filename.endswith(".validated.md"):
                continue

            filepath = os.path.join(self.findings_dir, filename)
            finding = self.parse_validated_finding(filepath)

            if not finding["id"]:
                print(f"[!] Could not parse {filename}")
                continue

            report = self.generate_report(finding)
            report_name = finding["id"].replace("FIND-", "report-").lower() + ".md"
            report_path = os.path.join(self.output_dir, report_name)

            with open(report_path, "w") as f:
                f.write(report)

            print(f"[+] Generated: {report_path}")
            generated.append(report_path)

        return generated


def main():
    parser = argparse.ArgumentParser(description="Auto-generate bug bounty reports")
    parser.add_argument("--findings-dir", default="engagement/findings",
                       help="Directory with FIND-XXX.validated.md files")
    parser.add_argument("--output-dir", default="engagement/reports",
                       help="Output directory for generated reports")
    parser.add_argument("--finding", help="Generate a legacy draft for a specific finding ID")
    parser.add_argument("--finding-json", help="Canonical FIND-XXX.json source of truth")
    parser.add_argument("--mode", choices=["draft", "submission"], default="draft")
    parser.add_argument("--evidence-manifest", help="Evidence manifest for request/response rendering")
    parser.add_argument("--output", help="Output report path")
    parser.add_argument("--mark-ready", action="store_true", help="Mark the finding SUBMISSION_READY after a PASS")
    parser.add_argument("--review", help="Pre-submission review verdict JSON (required for high/critical)")
    parser.add_argument("--stage-for-review", action="store_true",
                        help="Write a submission-form report for independent review without running the firewall; never marks ready")
    parser.add_argument("--base-dir", default=".", help="Base directory for relative evidence/scope paths")
    args = parser.parse_args()

    if args.finding_json:
        finding = json.loads(Path(args.finding_json).read_text(encoding="utf-8"))
        bundle = None
        if args.evidence_manifest:
            manifest_path = Path(args.evidence_manifest)
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            finding.setdefault("evidence", {})
            finding["evidence"]["manifest_entries"] = manifest.get("entries", [])
            finding["evidence"]["manifest_path"] = str(manifest_path)
            bundle = str(manifest_path.parent)
        if args.mode == "submission":
            # The report is generated from the current evidence, so it covers
            # this evidence version. The firewall still rejects a caller that
            # supplies an older report.
            proof = finding.get("proof")
            if isinstance(proof, dict):
                proof["report_evidence_version"] = _safe_int(proof.get("evidence_version", 0))
        try:
            report = generate_finding_report(finding, mode=args.mode, evidence_bundle=bundle)
        except ValueError as exc:
            print(json.dumps({"ok": False, "blocks": [str(exc)]}, indent=2))
            sys.exit(1)

        if args.mode == "submission":
            if args.stage_for_review:
                if args.mark_ready:
                    print(json.dumps({"ok": False, "blocks": ["--stage-for-review cannot --mark-ready"]}, indent=2))
                    sys.exit(1)
                finding.setdefault("report", {})["submission_ready"] = False
            else:
                from tools.submission_firewall import evaluate_finding
                receipt = evaluate_finding(
                    finding,
                    report_text=report,
                    evidence_manifest=args.evidence_manifest,
                    base_dir=Path(args.base_dir),
                    review_path=args.review,
                )
                if not receipt["passed"]:
                    print(json.dumps(receipt, indent=2))
                    sys.exit(1)
                finding.setdefault("report", {})["submission_ready"] = True
                finding["report"]["placeholder_free"] = True
                finding["report"]["reproduction_complete"] = True
                if args.mark_ready:
                    from tools.finding_state import transition
                    finding, errors = transition(finding, "SUBMISSION_READY", "report_generator", "submission firewall passed", args.evidence_manifest or "")
                    if errors:
                        print(json.dumps({"ok": False, "blocks": errors}, indent=2))
                        sys.exit(1)
                    Path(args.finding_json).write_text(json.dumps(finding, indent=2, sort_keys=True) + "\n", encoding="utf-8")

        output = Path(args.output or Path(args.output_dir) / f"report-{finding.get('finding_id', 'unknown').lower()}.md")
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(report.rstrip() + "\n", encoding="utf-8")
        if args.mode == "submission" and args.stage_for_review:
            # The staged report was written from the current evidence, so the
            # finding now records that version. It is still not submission-ready.
            if isinstance(finding.get("proof"), dict):
                Path(args.finding_json).write_text(json.dumps(finding, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(json.dumps({
            "ok": True,
            "mode": args.mode,
            "report": str(output),
            "staged_for_review": bool(args.mode == "submission" and args.stage_for_review),
        }, indent=2))
        return

    if args.mode == "submission":
        print("[ERROR] --mode submission requires --finding-json")
        sys.exit(1)

    gen = ReportGenerator(args.findings_dir, args.output_dir)

    if args.finding:
        filepath = os.path.join(args.findings_dir, f"{args.finding}.validated.md")
        if not os.path.exists(filepath):
            print(f"[!] Finding not found: {filepath}")
            sys.exit(1)
        finding = gen.parse_validated_finding(filepath)
        report = gen.generate_report(finding)
        print(report)
    else:
        reports = gen.generate_all()
        print(f"\n[*] Generated {len(reports)} reports in {args.output_dir}")


if __name__ == "__main__":
    main()
