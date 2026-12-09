#!/usr/bin/env python3
"""Skill usage and miss ledger.

Records which skills Workers asked for and whether the framework provided
them. A miss is a capability backlog item, not a task failure.

Usage:
    python3 tools/skill_usage.py record --skill graphql-batching --miss \\
        --task TASK-042 --cue "batch multiple queries in one request"
    python3 tools/skill_usage.py record --skill idor --found --task TASK-042
    python3 tools/skill_usage.py gaps --limit 20
    python3 tools/skill_usage.py summary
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
except Exception:  # pragma: no cover - optional dependency path
    def safe_text(value, limit=None):
        text = "" if value is None else str(value)
        text = " ".join(text.split())
        return text[: limit - 1] + "…" if limit and len(text) > limit else text

METRICS_DIR = ROOT / "engagement" / "metrics"
USAGE_FILE = METRICS_DIR / "skill_usage.ndjson"
MISSES_FILE = METRICS_DIR / "skill_misses.ndjson"


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _valid_skill(name: str) -> bool:
    return bool(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", name or ""))


def _append(path: Path, row: dict) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        if fcntl is not None:
            fcntl.flock(handle, fcntl.LOCK_EX)
        try:
            handle.write(json.dumps(row, sort_keys=True) + "\n")
            handle.flush()
        finally:
            if fcntl is not None:
                fcntl.flock(handle, fcntl.LOCK_UN)


def record(
    skill: str,
    *,
    found: bool,
    task_id: str = "",
    cue: str = "",
    agent: str = "",
    usage_file: Path = USAGE_FILE,
    misses_file: Path = MISSES_FILE,
) -> dict:
    skill = safe_text(skill, 128)
    if not _valid_skill(skill):
        raise ValueError(f"invalid skill name: {skill!r}")
    row = {
        "ts": _now(),
        "skill": skill,
        "found": bool(found),
        "task_id": safe_text(task_id, 80),
        "agent": safe_text(agent, 40),
        "cue": safe_text(cue, 300),
    }
    _append(usage_file, row)
    if not found:
        _append(misses_file, row)
    return row


def _rows(path: Path) -> list[dict]:
    path = Path(path)
    if not path.exists():
        return []
    out: list[dict] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            out.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return out


def gaps(limit: int = 50, misses_file: Path = MISSES_FILE) -> list[dict]:
    aggregates: dict[str, dict] = {}
    for row in _rows(misses_file):
        if row.get("found") is not False:
            continue
        skill = str(row.get("skill", "unknown"))
        item = aggregates.setdefault(skill, {
            "skill": skill,
            "misses": 0,
            "first_cue": "",
            "last_cue": "",
            "tasks": set(),
        })
        item["misses"] += 1
        cue = str(row.get("cue", ""))
        if cue:
            if not item["first_cue"]:
                item["first_cue"] = cue
            item["last_cue"] = cue
        task = str(row.get("task_id", ""))
        if task:
            item["tasks"].add(task)
    result = []
    for item in aggregates.values():
        item["tasks"] = sorted(item["tasks"])
        result.append(item)
    result.sort(key=lambda item: (-item["misses"], item["skill"]))
    return result[: max(1, min(int(limit), 500))]


def summary(usage_file: Path = USAGE_FILE, misses_file: Path = MISSES_FILE) -> dict:
    rows = _rows(usage_file)
    misses = [row for row in rows if row.get("found") is False]
    by_skill: dict[str, int] = {}
    for row in misses:
        skill = str(row.get("skill", "unknown"))
        by_skill[skill] = by_skill.get(skill, 0) + 1
    return {
        "calls": len(rows),
        "found": len(rows) - len(misses),
        "misses": len(misses),
        "by_skill": dict(sorted(by_skill.items(), key=lambda item: (-item[1], item[0]))),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Skill usage and miss ledger")
    parser.add_argument("--usage-file", default=str(USAGE_FILE))
    parser.add_argument("--misses-file", default=str(MISSES_FILE))
    sub = parser.add_subparsers(dest="command", required=True)

    record_cmd = sub.add_parser("record")
    record_cmd.add_argument("--skill", required=True)
    group = record_cmd.add_mutually_exclusive_group(required=True)
    group.add_argument("--found", action="store_true")
    group.add_argument("--miss", action="store_true")
    record_cmd.add_argument("--task", default="")
    record_cmd.add_argument("--cue", default="")
    record_cmd.add_argument("--agent", default="")

    gaps_cmd = sub.add_parser("gaps")
    gaps_cmd.add_argument("--limit", type=int, default=50)

    sub.add_parser("summary")

    args = parser.parse_args(argv)
    usage_file = Path(args.usage_file)
    misses_file = Path(args.misses_file)

    if args.command == "record":
        try:
            row = record(
                args.skill,
                found=bool(args.found),
                task_id=args.task,
                cue=args.cue,
                agent=args.agent,
                usage_file=usage_file,
                misses_file=misses_file,
            )
        except ValueError as exc:
            print(json.dumps({"ok": False, "errors": [str(exc)]}, indent=2))
            return 2
        print(json.dumps({"ok": True, "row": row}, indent=2, sort_keys=True))
        return 0

    if args.command == "gaps":
        print(json.dumps(gaps(args.limit, misses_file), indent=2, sort_keys=True))
        return 0

    print(json.dumps(summary(usage_file, misses_file), indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
