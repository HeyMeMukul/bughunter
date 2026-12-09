#!/usr/bin/env python3
"""Operator approval artifacts for high-impact or submission boundaries.

Approval is an explicit JSON artifact, not a chat message or model assertion. It
records the exact action, side effect, stop condition, reversal plan, reviewer, and
timestamp. The submission firewall verifies it before marking a finding ready.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

VALID_ACTIONS = {
    "victim_account_use",
    "state_changing_test",
    "payment_or_recovery_flow",
    "internal_service_probe",
    "sensitive_data_handling",
    "credential_validation",
    "oob_callback",
    "submit_report",
    "override_gate",
}


def now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def create(finding_id: str, action: str, reason: str, expected_side_effect: str,
           stop_condition: str, reversal_plan: str, directory: Path = Path("engagement/approvals")) -> dict:
    if action not in VALID_ACTIONS:
        raise ValueError(f"action must be one of {sorted(VALID_ACTIONS)}")
    if not all([reason, expected_side_effect, stop_condition, reversal_plan]):
        raise ValueError("reason, expected_side_effect, stop_condition, and reversal_plan are required")
    digest = hashlib.sha256(f"{finding_id}|{action}|{now()}".encode()).hexdigest()[:8]
    approval = {
        "approval_id": f"APR-{digest}",
        "finding_id": finding_id,
        "action": action,
        "status": "pending",
        "reason": reason,
        "expected_side_effect": expected_side_effect,
        "stop_condition": stop_condition,
        "reversal_plan": reversal_plan,
        "requested_at": now(),
        "reviewer": "",
        "approved_at": "",
        "note": "",
    }
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"{approval['approval_id']}.json"
    path.write_text(json.dumps(approval, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return {**approval, "path": str(path)}


def approve(path: Path, reviewer: str, note: str) -> dict:
    approval = json.loads(Path(path).read_text(encoding="utf-8"))
    if not reviewer.strip() or not note.strip():
        raise ValueError("reviewer and note are required")
    approval.update({"status": "approved", "reviewer": reviewer.strip(), "note": note.strip(), "approved_at": now()})
    Path(path).write_text(json.dumps(approval, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return approval


def check(path: Path, finding_id: str, action: str) -> tuple[bool, str]:
    try:
        approval = json.loads(Path(path).read_text(encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001
        return False, f"approval unreadable: {exc}"
    if approval.get("finding_id") != finding_id:
        return False, "approval finding_id mismatch"
    if approval.get("action") != action:
        return False, f"approval action is {approval.get('action')}, expected {action}"
    if approval.get("status") != "approved" or not approval.get("reviewer") or not approval.get("approved_at"):
        return False, "approval is not approved"
    return True, ""


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Create or approve operator-gate artifacts")
    sub = parser.add_subparsers(dest="command", required=True)
    p_create = sub.add_parser("request")
    p_create.add_argument("--finding", required=True)
    p_create.add_argument("--action", required=True, choices=sorted(VALID_ACTIONS))
    p_create.add_argument("--reason", required=True)
    p_create.add_argument("--expected-side-effect", required=True)
    p_create.add_argument("--stop-condition", required=True)
    p_create.add_argument("--reversal-plan", required=True)
    p_create.add_argument("--dir", default="engagement/approvals")
    p_approve = sub.add_parser("approve")
    p_approve.add_argument("approval_json")
    p_approve.add_argument("--reviewer", required=True)
    p_approve.add_argument("--note", required=True)
    p_check = sub.add_parser("check")
    p_check.add_argument("approval_json")
    p_check.add_argument("--finding", required=True)
    p_check.add_argument("--action", required=True)
    args = parser.parse_args(argv)
    if args.command == "request":
        print(json.dumps(create(args.finding, args.action, args.reason, args.expected_side_effect,
                                args.stop_condition, args.reversal_plan, Path(args.dir)), indent=2))
        return 0
    if args.command == "approve":
        print(json.dumps(approve(Path(args.approval_json), args.reviewer, args.note), indent=2))
        return 0
    ok, reason = check(Path(args.approval_json), args.finding, args.action)
    print(json.dumps({"approved": ok, "reason": reason}, indent=2))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
