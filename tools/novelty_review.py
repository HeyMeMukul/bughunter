#!/usr/bin/env python3
"""Program-specific novelty review and dossier generation.

Novelty is unresolved by default. It becomes `passed` only when a human reviewer
attests that the known-issue and hacktivity searches were performed and no
same-root-cause candidate remains. A matching root-cause fingerprint is a
duplicate, not a stylistic difference.
"""
from __future__ import annotations

import sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


import json
from pathlib import Path

from tools.root_cause_fingerprint import fingerprint, root_cause_id, same_root_cause


def _read(path: str | None) -> str:
    return Path(path).read_text(encoding="utf-8", errors="replace") if path and Path(path).exists() else ""


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text.rstrip() + "\n", encoding="utf-8")


def _existing_findings(findings_dir: Path, own_id: str) -> list[dict]:
    rows = []
    for path in sorted(Path(findings_dir).glob("FIND-*.json")):
        try:
            finding = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            continue
        if finding.get("finding_id") != own_id:
            rows.append(finding)
    return rows


def review(
    finding: dict,
    profile: dict,
    findings_dir: Path = Path("engagement/findings"),
    output_dir: Path = Path("engagement/novelty"),
    known_issues_path: str | None = None,
    hacktivity_path: str | None = None,
    reviewer: str | None = None,
    attest_searches: bool = False,
) -> dict:
    finding_id = finding.get("finding_id", "FIND-UNKNOWN")
    dossier = Path(output_dir) / finding_id
    dossier.mkdir(parents=True, exist_ok=True)
    known_issues = _read(known_issues_path)
    hacktivity = _read(hacktivity_path)
    own_fingerprint = fingerprint(finding)
    own_root = root_cause_id(finding)
    candidates = []
    for other in _existing_findings(findings_dir, finding_id):
        if same_root_cause(finding, other):
            candidates.append({
                "finding_id": other.get("finding_id"),
                "root_cause_id": other.get("classification", {}).get("root_cause_id"),
                "reason": "same root-cause fingerprint",
            })

    known_patterns = profile.get("known_patterns", [])
    primary = str(finding.get("classification", {}).get("primary_type", "")).lower()
    for pattern in known_patterns:
        text = str(pattern).lower()
        if text and (text in primary or primary in text or text in own_root.lower()):
            candidates.append({"finding_id": "program-known-pattern", "pattern": pattern, "reason": "matches program known pattern"})

    for outcome in profile.get("outcomes", []):
        if outcome.get("root_cause_fingerprint") == own_fingerprint:
            candidates.append({
                "finding_id": "program-outcome",
                "outcome": outcome.get("outcome"),
                "reason": "same root cause previously submitted to this program",
            })
        elif outcome.get("outcome") in {"duplicate", "na", "informative"} and str(outcome.get("vulnerability_type", outcome.get("vuln_type", ""))).lower() == primary:
            candidates.append({
                "finding_id": "program-outcome",
                "outcome": outcome.get("outcome"),
                "reason": f"similar class previously closed as {outcome.get('outcome')}",
            })

    searches_attested = bool(reviewer and attest_searches and known_issues.strip() and hacktivity.strip())
    status = "duplicate" if candidates else ("passed" if searches_attested else "unresolved")

    policy_lines = [
        f"# Program policy snapshot — {finding_id}", "",
        f"- program: {profile.get('program', finding.get('program'))}",
        f"- policy_fetched_at: {profile.get('policy_fetched_at')}",
        f"- in_scope: {', '.join(profile.get('in_scope', [])) or 'NONE'}",
        f"- out_of_scope: {', '.join(profile.get('out_of_scope', [])) or 'NONE'}",
        f"- excluded vulnerability types: {', '.join(profile.get('excluded_vulnerability_types', [])) or 'NONE'}",
    ]
    _write(dossier / "program-policy.md", "\n".join(policy_lines))

    _write(dossier / "known-issues.md", "\n".join([
        f"# Known issues — {finding_id}", "",
        known_issues.strip() or "NOT PERFORMED — no known-issue evidence supplied.",
    ]))
    _write(dossier / "hacktivity-search.md", "\n".join([
        f"# Hacktivity search — {finding_id}", "",
        hacktivity.strip() or "NOT PERFORMED — no hacktivity search evidence supplied.",
    ]))
    candidate_lines = [f"# Duplicate candidates — {finding_id}", ""]
    if candidates:
        for candidate in candidates:
            candidate_lines.append(f"- {candidate}")
    else:
        candidate_lines.append("No same-root-cause candidate found in the supplied evidence.")
    _write(dossier / "duplicate-candidates.md", "\n".join(candidate_lines))

    _write(dossier / "root-cause-analysis.md", "\n".join([
        f"# Root-cause analysis — {finding_id}", "",
        f"- root_cause_id: `{own_root}`",
        f"- fingerprint: `{own_fingerprint}`",
        f"- primary type: {finding.get('classification', {}).get('primary_type')}",
        f"- attacker prerequisites: {finding.get('capability', {}).get('attacker_prerequisites')}",
        f"- affected scope: {finding.get('impact', {}).get('affected_scope')}",
        f"- remediation: {finding.get('classification', {}).get('remediation', 'not recorded')}",
    ]))

    decision = "\n".join([
        f"# Novelty decision — {finding_id}", "",
        f"- status: **{status.upper()}**",
        f"- reviewer: {reviewer or 'UNASSIGNED'}",
        f"- searches attested: {searches_attested}",
        f"- same root cause: {'YES' if candidates else 'NO'}",
        "",
        "## Answers",
        "1. Broken security property: " + str(finding.get("capability", {}).get("attacker_action") or "NOT RECORDED"),
        "2. Asset/feature: " + str(finding.get("asset", {}).get("url") or "NOT RECORDED"),
        "3. Known/accepted risk: " + ("YES — review candidate" if candidates else "No candidate supplied"),
        "4. Previous same-root-cause report: " + ("YES — see duplicate-candidates.md" if candidates else "None found in supplied evidence"),
        "5. Same remediation: " + ("YES" if candidates else "Not applicable"),
        "6. New impact/asset/privilege/systemic mapping: " + ("REQUIRES REVIEW" if not searches_attested else "Attested by reviewer"),
        "7. Why not duplicate: " + ("BLOCKED — duplicate candidate" if candidates else ("Attested by reviewer" if searches_attested else "UNRESOLVED")),
    ])
    _write(dossier / "novelty-decision.md", decision)

    finding.setdefault("novelty_review", {})
    finding["novelty_review"].update({
        "status": status,
        "dossier_path": str(dossier),
        "known_issue_search": str(dossier / "known-issues.md"),
        "hacktivity_search": str(dossier / "hacktivity-search.md"),
        "same_root_cause_check": "failed" if candidates else ("passed" if searches_attested else "unresolved"),
        "same_fix_check": "failed" if candidates else ("passed" if searches_attested else "unresolved"),
        "reviewer": reviewer or "",
        "reviewed_at": str(finding.get("lifecycle", {}).get("updated_at", "")),
        "rationale": "duplicate root cause" if candidates else ("human-attested searches" if searches_attested else "search evidence incomplete"),
    })
    return {
        "finding": finding,
        "status": status,
        "dossier": str(dossier),
        "candidates": candidates,
        "fingerprint": own_fingerprint,
    }


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Generate and decide a novelty dossier")
    parser.add_argument("finding_json")
    parser.add_argument("--profile", default="engagement/program_profile.json")
    parser.add_argument("--findings-dir", default="engagement/findings")
    parser.add_argument("--output-dir", default="engagement/novelty")
    parser.add_argument("--known-issues")
    parser.add_argument("--hacktivity")
    parser.add_argument("--reviewer")
    parser.add_argument("--attest-searches", action="store_true")
    parser.add_argument("--write-finding", action="store_true")
    args = parser.parse_args(argv)
    path = Path(args.finding_json)
    finding = json.loads(path.read_text(encoding="utf-8"))
    profile = json.loads(Path(args.profile).read_text(encoding="utf-8"))
    result = review(finding, profile, Path(args.findings_dir), Path(args.output_dir),
                    args.known_issues, args.hacktivity, args.reviewer, args.attest_searches)
    if args.write_finding:
        path.write_text(json.dumps(result["finding"], indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({k: v for k, v in result.items() if k != "finding"}, indent=2))
    return 0 if result["status"] in {"passed", "duplicate"} else 1


if __name__ == "__main__":
    raise SystemExit(main())
