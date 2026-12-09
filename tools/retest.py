#!/usr/bin/env python3
"""Finding retest ledger.

Records a later reproduction attempt without touching the original finding or
its evidence bundle. A retest is evidence about a claim at a point in time:
reproduced, fixed, or cannot confirm.

Usage:
    python3 tools/retest.py record --finding FIND-001 --verdict reproduced \\
        --oracle tools/oracles/bola.py --evidence engagement/evidence/FIND-001 \\
        --note "same cross-tenant row on the current build"
    python3 tools/retest.py latest --finding FIND-001
    python3 tools/retest.py list
    python3 tools/retest.py summary
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import argparse
import json
import re
from datetime import datetime, timezone

try:
    import fcntl
except ImportError:  # pragma: no cover - non-Unix fallback
    fcntl = None

try:
    from tools.trace_index import safe_text
except Exception:  # pragma: no cover - optional dependency
    def safe_text(value, limit=None):
        text = " ".join(("" if value is None else str(value)).split())
        return text[: limit - 1] + "…" if limit and len(text) > limit else text

RETEST_DIR = ROOT / "engagement" / "retests"
VERDICTS = ("reproduced", "fixed", "inconclusive")


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _valid_finding(value: str) -> bool:
    return bool(re.fullmatch(r"FIND-[0-9]{3,}", value or ""))


def _path(finding_id: str, root: Path = RETEST_DIR) -> Path:
    if not _valid_finding(finding_id):
        raise ValueError(f"invalid finding id: {finding_id!r}")
    return Path(root) / f"{finding_id}.ndjson"


def record(
    finding_id: str,
    verdict: str,
    *,
    oracle: str = "",
    evidence: str = "",
    note: str = "",
    operator: str = "",
    root: Path = RETEST_DIR,
) -> dict:
    if verdict not in VERDICTS:
        raise ValueError(f"verdict must be one of {', '.join(VERDICTS)}")
    path = _path(finding_id, root)
    path.parent.mkdir(parents=True, exist_ok=True)
    row = {
        "ts": _now(),
        "finding_id": finding_id,
        "verdict": verdict,
        "oracle": safe_text(oracle, 200),
        "evidence": safe_text(evidence, 300),
        "note": safe_text(note, 500),
        "operator": safe_text(operator, 80),
    }
    with path.open("a", encoding="utf-8") as handle:
        if fcntl is not None:
            fcntl.flock(handle, fcntl.LOCK_EX)
        try:
            handle.write(json.dumps(row, sort_keys=True) + "\n")
            handle.flush()
        finally:
            if fcntl is not None:
                fcntl.flock(handle, fcntl.LOCK_UN)
    return row


def _rows(path: Path) -> list[dict]:
    path = Path(path)
    if not path.exists():
        return []
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            out.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return out


def latest(finding_id: str, root: Path = RETEST_DIR) -> dict | None:
    rows = _rows(_path(finding_id, root))
    return rows[-1] if rows else None


def list_all(root: Path = RETEST_DIR) -> list[dict]:
    root = Path(root)
    if not root.exists():
        return []
    rows = []
    for path in sorted(root.glob("FIND-*.ndjson")):
        rows.extend(_rows(path))
    return rows


def summary(root: Path = RETEST_DIR) -> dict:
    rows = list_all(root)
    counts = {verdict: 0 for verdict in VERDICTS}
    findings = set()
    for row in rows:
        verdict = row.get("verdict")
        if verdict in counts:
            counts[verdict] += 1
        findings.add(row.get("finding_id", ""))
    return {"retests": len(rows), "findings": len(findings), "by_verdict": counts}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Finding retest ledger")
    parser.add_argument("--root", default=str(RETEST_DIR))
    sub = parser.add_subparsers(dest="command", required=True)

    record_cmd = sub.add_parser("record")
    record_cmd.add_argument("--finding", required=True)
    record_cmd.add_argument("--verdict", required=True, choices=VERDICTS)
    record_cmd.add_argument("--oracle", default="")
    record_cmd.add_argument("--evidence", default="")
    record_cmd.add_argument("--note", default="")
    record_cmd.add_argument("--operator", default="")

    latest_cmd = sub.add_parser("latest")
    latest_cmd.add_argument("--finding", required=True)

    sub.add_parser("list")
    sub.add_parser("summary")

    args = parser.parse_args(argv)
    root = Path(args.root)
    if args.command == "record":
        try:
            row = record(args.finding, args.verdict, oracle=args.oracle, evidence=args.evidence,
                         note=args.note, operator=args.operator, root=root)
        except ValueError as exc:
            print(json.dumps({"ok": False, "errors": [str(exc)]}, indent=2))
            return 2
        print(json.dumps({"ok": True, "retest": row}, indent=2, sort_keys=True))
        return 0
    if args.command == "latest":
        try:
            row = latest(args.finding, root)
        except ValueError as exc:
            print(json.dumps({"ok": False, "errors": [str(exc)]}, indent=2))
            return 2
        if row is None:
            print(json.dumps({"ok": False, "error": "no retests"}, indent=2))
            return 1
        print(json.dumps(row, indent=2, sort_keys=True))
        return 0
    if args.command == "list":
        print(json.dumps(list_all(root), indent=2, sort_keys=True))
        return 0
    print(json.dumps(summary(root), indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
