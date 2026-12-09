#!/usr/bin/env python3
"""Root-cause fingerprinting.

Two endpoints are duplicates only when the same control failure, actor model,
object/action class, affected data/action, and remediation match. A shared
parameter name or vulnerability label is not enough.
"""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path


def _norm(value) -> str:
    if isinstance(value, (list, tuple)):
        value = "|".join(sorted(_norm(v) for v in value))
    elif isinstance(value, dict):
        value = json.dumps(value, sort_keys=True)
    text = str(value or "").strip().lower()
    text = re.sub(r"https?://\S+", "url", text)
    text = re.sub(r"\b\d+\b", "n", text)
    return re.sub(r"[^a-z0-9]+", "-", text).strip("-")


def derive_fields(finding: dict) -> dict:
    classification = finding.get("classification", {})
    asset = finding.get("asset", {})
    capability = finding.get("capability", {})
    impact = finding.get("impact", {})
    return {
        "authorization_boundary": classification.get("authorization_boundary")
        or f"{asset.get('asset_type', 'unknown')}:{asset.get('host', 'unknown')}",
        "object_or_action_class": classification.get("object_or_action_class")
        or f"{asset.get('asset_type', 'unknown')}:{classification.get('primary_type', 'unknown')}",
        "missing_or_broken_control": classification.get("missing_control")
        or classification.get("root_cause_hint")
        or classification.get("primary_type", "unknown"),
        "attacker_prerequisites": capability.get("attacker_prerequisites", []),
        "victim_prerequisites": {
            "required": capability.get("victim_required", False),
            "interaction": capability.get("victim_interaction", False),
        },
        "affected_data_or_action": {
            "category": impact.get("demonstrated_category", ""),
            "scope": impact.get("affected_scope", ""),
            "action": capability.get("attacker_action", ""),
        },
        "likely_remediation": classification.get("remediation", "")
        or impact.get("remediation", "")
        or "enforce server-side authorization and validation",
    }


def fingerprint_fields(fields: dict) -> str:
    canonical = {key: _norm(value) for key, value in sorted(derive_fields({"classification": {}, "asset": {}, "capability": {}, "impact": {}}).items())}
    canonical.update({key: _norm(value) for key, value in sorted(fields.items())})
    return hashlib.sha256(json.dumps(canonical, sort_keys=True).encode()).hexdigest()


def fingerprint(finding: dict) -> str:
    return fingerprint_fields(derive_fields(finding))


def root_cause_id(finding: dict) -> str:
    fields = derive_fields(finding)
    slug = "-".join(filter(None, [
        _norm(fields["object_or_action_class"]),
        _norm(fields["missing_or_broken_control"]),
    ]))
    return f"{slug[:80]}.{fingerprint_fields(fields)[:8]}"


def same_root_cause(left: dict, right: dict) -> bool:
    return fingerprint(left) == fingerprint(right)


def update_finding(finding: dict) -> dict:
    finding.setdefault("classification", {})["root_cause_id"] = root_cause_id(finding)
    return finding


def group_findings(findings: list[dict]) -> dict[str, list[str]]:
    groups: dict[str, list[str]] = {}
    for finding in findings:
        groups.setdefault(fingerprint(finding), []).append(finding.get("finding_id", "?"))
    return groups


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Compute or compare root-cause fingerprints")
    parser.add_argument("finding_json", nargs="?")
    parser.add_argument("--compare")
    parser.add_argument("--update", action="store_true")
    args = parser.parse_args(argv)
    if not args.finding_json:
        parser.error("finding_json is required")
    path = Path(args.finding_json)
    finding = json.loads(path.read_text(encoding="utf-8"))
    digest = fingerprint(finding)
    result = {"fingerprint": digest, "root_cause_id": root_cause_id(finding)}
    if args.compare:
        other = json.loads(Path(args.compare).read_text(encoding="utf-8"))
        result["same_root_cause"] = digest == fingerprint(other)
    if args.update:
        update_finding(finding)
        path.write_text(json.dumps(finding, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        result["updated"] = str(path)
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
