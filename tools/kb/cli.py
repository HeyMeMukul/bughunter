#!/usr/bin/env python3
"""Command-line dispatcher for the gated knowledge lane.

Usage:
  python3 tools/kb/cli.py snapshot [--force]
  python3 tools/kb/cli.py extract
  python3 tools/kb/cli.py promote [--network]
  python3 tools/kb/cli.py verify [--json]
  python3 tools/kb/cli.py query --class ssrf --profile <profile.json>
  python3 tools/kb/cli.py status
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.kb.common import KNOWLEDGE, load_json, load_ndjson, utc_now  # noqa: E402


def status() -> dict:
    from tools.kb.novelty import build_index
    from tools.kb.oracles import summarize_labs
    from tools.kb.sources import MANIFEST_DIR, load_registry

    sources = []
    for source in load_registry()["sources"]:
        manifest = load_json(MANIFEST_DIR / f"{source['id']}.json")
        sources.append({
            "id": source["id"],
            "repo": source["repo"],
            "commit": source["commit"],
            "manifest": bool(manifest),
            "file_count": manifest.get("file_count") if manifest else 0,
            "tree_sha256": manifest.get("tree_sha256") if manifest else None,
            "license_or_terms_checked": bool(source.get("license_or_terms_checked", False)),
        })
    index = load_json(KNOWLEDGE / "promoted" / "INDEX.json", {}) or {}
    review = load_ndjson(KNOWLEDGE / "review" / "queue.ndjson")
    decisions = load_ndjson(KNOWLEDGE / "review" / "decisions.ndjson")
    rejected = load_ndjson(KNOWLEDGE / "quarantine" / "rejected.ndjson")
    _, novelty = build_index(include_promoted=True)
    return {
        "generated_at": utc_now(),
        "sources": sources,
        "promoted": {k: index.get(k) for k in ("candidate_count", "promoted_count", "review_count", "rejected_count", "by_state", "by_type", "gate_versions", "policy_profile")},
        "review_queue": len(review),
        "review_decisions": len(decisions),
        "rejected": len(rejected),
        "lab_fixtures": len(summarize_labs()),
        "novelty_index": novelty,
        "index_present": bool(index),
    }


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] in {"-h", "--help", "help"}:
        print(__doc__)
        return 0
    command, rest = argv[0], argv[1:]
    if command == "status":
        print(json.dumps(status(), indent=2, sort_keys=True))
        return 0
    if command == "snapshot":
        from tools.kb.sources import main as entry
    elif command == "extract":
        from tools.kb.extract import main as entry
    elif command == "promote":
        from tools.kb.pipeline import main as entry
    elif command == "verify":
        from tools.kb.verify import main as entry
    elif command == "query":
        from tools.kb.query import main as entry
    elif command == "review":
        from tools.kb.review import main as entry
    else:
        print(f"unknown command: {command}\n{__doc__}", file=sys.stderr)
        return 2
    return entry(rest)


if __name__ == "__main__":
    raise SystemExit(main())
