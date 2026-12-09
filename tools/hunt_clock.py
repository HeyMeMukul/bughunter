#!/usr/bin/env python3
"""Hunt clock — calendar-day time accounting for a deep-hunt engagement.

A "day" is a calendar day in the operator's timezone (default Asia/Kolkata).
Sessions are recorded in UTC and aggregated into local days. Task result files
(`engagement/tasks/*/result.json`) can be imported so the clock reflects real
work instead of guesses.

Usage:
  python3 tools/hunt_clock.py start --program databricks [--start-at ISO]
  python3 tools/hunt_clock.py task-start --id task-110 --label "A6 matrix"
  python3 tools/hunt_clock.py task-end
  python3 tools/hunt_clock.py log --date 2026-11-24 --requests 152 --notes "..."
  python3 tools/hunt_clock.py import-results [--dir engagement/tasks]
  python3 tools/hunt_clock.py status [--json]
  python3 tools/hunt_clock.py report [--json]
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_FILE = ROOT / "engagement" / "timeclock.json"
DEFAULT_TZ = "Asia/Kolkata"


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _parse(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def load(path: Path) -> dict:
    if path.exists():
        return json.loads(path.read_text())
    return {"program": None, "timezone": DEFAULT_TZ, "started_at": None,
            "sessions": [], "days": {}, "current": None}


def save(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")


def day_key(dt: datetime, tz: ZoneInfo) -> str:
    return dt.astimezone(tz).date().isoformat()


def session_hours_for_day(session: dict, day: str, tz: ZoneInfo) -> float:
    start = _parse(session["start"])
    end = _parse(session["end"]) if session.get("end") else _now()
    if end <= start:
        return 0.0
    local_start = start.astimezone(tz)
    local_end = end.astimezone(tz)
    d0 = datetime.fromisoformat(day).replace(tzinfo=tz)
    d1 = d0 + timedelta(days=1)
    lo = max(local_start, d0)
    hi = min(local_end, d1)
    if hi <= lo:
        return 0.0
    return (hi - lo).total_seconds() / 3600.0


def day_totals(data: dict) -> dict[str, dict]:
    tz = ZoneInfo(data.get("timezone") or DEFAULT_TZ)
    totals: dict[str, dict] = {}
    for s in data.get("sessions", []):
        day = day_key(_parse(s["start"]), tz)
        # attribute the session to the day it started; cross-midnight splits are
        # reported separately by `report --split`.
        totals.setdefault(day, {"hours": 0.0, "tasks": 0, "requests": 0, "notes": []})
        totals[day]["hours"] += session_hours_for_day(s, day, tz)
        totals[day]["tasks"] += 1
    for day, extra in (data.get("days") or {}).items():
        row = totals.setdefault(day, {"hours": 0.0, "tasks": 0, "requests": 0, "notes": []})
        row["hours"] += float(extra.get("hours") or 0)
        row["requests"] += int(extra.get("requests") or 0)
        if extra.get("notes"):
            row["notes"].append(extra["notes"])
    return totals


def cmd_start(args) -> int:
    data = load(args.file)
    data["program"] = args.program or data.get("program")
    data["timezone"] = args.tz or data.get("timezone") or DEFAULT_TZ
    if args.start_at:
        data["started_at"] = _iso(_parse(args.start_at))
    elif not data.get("started_at"):
        data["started_at"] = _iso(_now())
    if not data.get("current"):
        data["current"] = {"task_id": None, "label": "engagement start", "start": _iso(_now())}
    save(args.file, data)
    print(f"started: {data['program']} at {data['started_at']} ({data['timezone']})")
    return 0


def cmd_task_start(args) -> int:
    data = load(args.file)
    now = _now()
    cur = data.get("current")
    if cur and cur.get("task_id"):
        cur["end"] = _iso(now)
        data.setdefault("sessions", []).append(cur)
    data["current"] = {"task_id": args.id, "label": args.label, "start": _iso(now)}
    save(args.file, data)
    print(f"task start: {args.id} {args.label or ''}".rstrip())
    return 0


def cmd_task_end(args) -> int:
    data = load(args.file)
    cur = data.get("current")
    if not cur or not cur.get("task_id"):
        print("no open task", file=sys.stderr)
        return 1
    cur["end"] = _iso(_now())
    data.setdefault("sessions", []).append(cur)
    data["current"] = None
    save(args.file, data)
    print(f"task end: {cur['task_id']} ({session_hours_for_day(cur, day_key(_parse(cur['start']), ZoneInfo(data['timezone'])), ZoneInfo(data['timezone'])):.2f}h)")
    return 0


def cmd_log(args) -> int:
    data = load(args.file)
    row = (data.setdefault("days", {})).setdefault(args.date, {})
    if args.hours is not None:
        row["hours"] = float(args.hours)
    if args.requests is not None:
        row["requests"] = int(args.requests)
    if args.notes:
        row["notes"] = args.notes
    save(args.file, data)
    print(f"logged day {args.date}")
    return 0


def cmd_import_results(args) -> int:
    data = load(args.file)
    tz = ZoneInfo(data.get("timezone") or DEFAULT_TZ)
    known = {(s.get("task_id"), s.get("start")) for s in data.get("sessions", [])}
    added = 0
    since = _parse(args.since) if getattr(args, "since", None) else None
    for result in sorted(Path(args.dir).glob("task-*/result.json")):
        try:
            r = json.loads(result.read_text())
        except Exception:
            continue
        start, end = (r.get("started_at") or r.get("created_at")), (r.get("finished_at") or r.get("completed_at"))
        if not start or not end:
            continue
        start_utc, end_utc = _iso(_parse(start)), _iso(_parse(end))
        if since is not None and _parse(start_utc) < since:
            continue
        if end_utc <= start_utc:
            continue
        key = (r.get("task_id"), start_utc)
        if key in known:
            continue
        data.setdefault("sessions", []).append({
            "task_id": r.get("task_id") or result.parent.name,
            "label": r.get("mode") or r.get("worker_role") or "",
            "start": start_utc, "end": end_utc,
        })
        added += 1
    save(args.file, data)
    print(f"imported {added} sessions")
    return 0


def cmd_status(args) -> int:
    data = load(args.file)
    tz = ZoneInfo(data.get("timezone") or DEFAULT_TZ)
    now = _now()
    today = now.astimezone(tz).date().isoformat()
    totals = day_totals(data)
    row = totals.get(today, {"hours": 0.0, "tasks": 0, "requests": 0, "notes": []})
    cur = data.get("current")
    open_hours = 0.0
    if cur and cur.get("task_id"):
        open_hours = (_now() - _parse(cur["start"])).total_seconds() / 3600.0
    out = {
        "program": data.get("program"),
        "date_local": today,
        "time_local": now.astimezone(tz).strftime("%H:%M"),
        "timezone": data.get("timezone"),
        "hours_today": round(row["hours"] + open_hours, 2),
        "tasks_today": row["tasks"],
        "requests_today": row["requests"],
        "open_task": (cur or {}).get("task_id"),
        "open_task_hours": round(open_hours, 2),
        "total_hours": round(sum(r["hours"] for r in totals.values()) + open_hours, 2),
    }
    if args.json:
        print(json.dumps(out, indent=2))
    else:
        print(f"program: {out['program']}  local: {out['date_local']} {out['time_local']} {out['timezone']}")
        print(f"hours today: {out['hours_today']}h  total: {out['total_hours']}h  requests: {out['requests_today']}")
        print(f"open task: {out['open_task'] or '-'} ({out['open_task_hours']}h)")
    return 0


def cmd_report(args) -> int:
    data = load(args.file)
    totals = day_totals(data)
    rows = [{"date": d, **v} for d, v in sorted(totals.items())]
    if args.json:
        print(json.dumps(rows, indent=2))
    else:
        print(f"{'date':12} {'hours':>6} {'tasks':>5} {'requests':>8}  notes")
        for r in rows:
            print(f"{r['date']:12} {r['hours']:6.2f} {r['tasks']:5d} {r['requests']:8d}  {'; '.join(r['notes'])[:60]}")
        print(f"{'TOTAL':12} {sum(r['hours'] for r in rows):6.2f}")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Calendar-day hunt clock")
    ap.add_argument("--file", type=Path, default=DEFAULT_FILE)
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("start"); s.add_argument("--program"); s.add_argument("--tz"); s.add_argument("--start-at"); s.set_defaults(func=cmd_start)
    s = sub.add_parser("task-start"); s.add_argument("--id", required=True); s.add_argument("--label"); s.set_defaults(func=cmd_task_start)
    s = sub.add_parser("task-end"); s.set_defaults(func=cmd_task_end)
    s = sub.add_parser("log"); s.add_argument("--date", required=True); s.add_argument("--hours", type=float); s.add_argument("--requests", type=int); s.add_argument("--notes"); s.set_defaults(func=cmd_log)
    s = sub.add_parser("import-results"); s.add_argument("--dir", default=str(ROOT / "engagement" / "tasks")); s.add_argument("--since"); s.set_defaults(func=cmd_import_results)
    s = sub.add_parser("status"); s.add_argument("--json", action="store_true"); s.set_defaults(func=cmd_status)
    s = sub.add_parser("report"); s.add_argument("--json", action="store_true"); s.set_defaults(func=cmd_report)

    args = ap.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
