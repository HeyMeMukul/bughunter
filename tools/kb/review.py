#!/usr/bin/env python3
"""Human review queue for claims that passed policy/oracle checks but need a
novelty or high-impact adjudication.

Review decisions are append-only audit records. They are applied on the next
``promote`` run, never at query time.
"""
from __future__ import annotations

import json
from pathlib import Path

from tools.kb.common import KNOWLEDGE, load_ndjson, utc_now, write_ndjson

QUEUE_PATH = KNOWLEDGE / "review" / "queue.ndjson"
DECISIONS_PATH = KNOWLEDGE / "review" / "decisions.ndjson"


def _queue() -> list[dict]:
    return load_ndjson(QUEUE_PATH)


def _find(claim_id: str) -> dict:
    for row in _queue():
        if row.get("claim_id") == claim_id:
            return row
    raise SystemExit(f"claim not in review queue: {claim_id}")


def list_queue(as_json: bool = False) -> int:
    rows = _queue()
    if as_json:
        print(json.dumps(rows, indent=2, sort_keys=True))
        return 0
    if not rows:
        print("review queue is empty")
        return 0
    for row in rows:
        print(f"{row['claim_id']}  {row.get('claim_type')}  {row.get('technique_key') or '-'}")
        print(f"  reasons: {', '.join(row.get('review_reasons', []))}")
        print(f"  proposed: {row.get('proposed_belief', {}).get('state')} ({row.get('proposed_belief', {}).get('scope')})")
        print(f"  {row.get('statement', '')[:180]}")
        print()
    return 0


def show(claim_id: str) -> int:
    print(json.dumps(_find(claim_id), indent=2, sort_keys=True))
    return 0


def decide(claim_id: str, decision: str, reviewer: str, note: str) -> int:
    if not reviewer.strip():
        raise SystemExit("--reviewer is required")
    if not note.strip():
        raise SystemExit("--note is required; record the evidence or rationale")
    row = _find(claim_id)
    record = {
        "claim_id": claim_id,
        "decision": decision,
        "reviewer": reviewer.strip(),
        "note": note.strip(),
        "decided_at": utc_now(),
        "proposed_belief": row.get("proposed_belief"),
        "review_reasons": row.get("review_reasons", []),
        "source": {
            "repository": row.get("source", {}).get("repository"),
            "commit": row.get("source", {}).get("commit"),
            "path": row.get("source", {}).get("path"),
            "url": row.get("source", {}).get("url"),
        },
    }
    rows = load_ndjson(DECISIONS_PATH)
    rows.append(record)
    write_ndjson(DECISIONS_PATH, rows)
    print(json.dumps({"recorded": record, "next": "python3 tools/kb/cli.py promote"}, indent=2, sort_keys=True))
    return 0


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Review quarantined knowledge claims")
    sub = parser.add_subparsers(dest="command", required=True)
    p_list = sub.add_parser("list")
    p_list.add_argument("--json", action="store_true")
    p_show = sub.add_parser("show")
    p_show.add_argument("claim_id")
    for name in ("approve", "reject"):
        p = sub.add_parser(name)
        p.add_argument("claim_id")
        p.add_argument("--reviewer", required=True)
        p.add_argument("--note", required=True)
    args = parser.parse_args(argv)
    if args.command == "list":
        return list_queue(as_json=args.json)
    if args.command == "show":
        return show(args.claim_id)
    return decide(args.claim_id, "approved" if args.command == "approve" else "rejected", args.reviewer, args.note)


if __name__ == "__main__":
    raise SystemExit(main())
