#!/usr/bin/env python3
"""Outcome telemetry.

Consolidates what an engagement produced and what it cost so a framework or
method change can be judged against a number instead of an impression. This is
a measurement tool: it never changes finding state and never upgrades severity.

Sources:
  engagement/findings/FIND-*.json
  results/result-*.json
  engagement/coverage.json
  engagement/timeclock.json
  engagement/traces/requests/*.ndjson
  engagement/metrics/skill_misses.ndjson

Usage:
    python3 tools/outcome.py card --program example
    python3 tools/outcome.py card --program example --task TASK-042
    python3 tools/outcome.py status --program example --json
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import argparse
import json
from datetime import datetime, timezone

CONFIRMED_STATES = {
    "IMPACT_DEMONSTRATED", "SCOPE_VERIFIED", "NOVELTY_REVIEWED",
    "CLEAN_REPLAY_PASSED", "SUBMISSION_READY", "SUBMITTED",
}
OPEN_STATES = {
    "OBSERVED_ANOMALY", "HYPOTHESIS", "VULNERABILITY_PROOF_REQUIRED",
    "CAPABILITY_CONFIRMED", "INCONCLUSIVE",
}
SEVERITIES = ("critical", "high", "medium", "low", "info")
METHOD = "outcome-v1"


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _load_json(path: Path) -> dict:
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return {}


def _findings(findings_dir: Path) -> list[dict]:
    path = Path(findings_dir)
    if not path.exists():
        return []
    rows = []
    for item in sorted(path.glob("FIND-*.json")):
        data = _load_json(item)
        if data:
            data["_path"] = str(item)
            rows.append(data)
    return rows


def _results(results_dir: Path) -> list[dict]:
    path = Path(results_dir)
    if not path.exists():
        return []
    rows = []
    files = sorted(set(path.glob("result-*.json")) | set(path.glob("RESULT-*.json")))
    for item in files:
        data = _load_json(item)
        if data:
            data["_path"] = str(item)
            rows.append(data)
    return rows


def _ledger_rows(ledger_dir: Path, task_id: str = "") -> list[dict]:
    path = Path(ledger_dir)
    if not path.exists():
        return []
    if task_id:
        candidates = [
            path / f"{task_id}.ndjson",
            path / f"{task_id.upper()}.ndjson",
            path / f"{task_id.lower()}.ndjson",
        ]
        files = [next((item for item in candidates if item.exists()), candidates[0])]
    else:
        files = sorted(path.glob("*.ndjson"))
    rows: list[dict] = []
    for item in files:
        if not item.exists():
            continue
        for line in item.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return rows


def _retests(retests_dir: Path, task_id: str = "") -> list[dict]:
    path = Path(retests_dir)
    if not path.exists():
        return []
    rows: list[dict] = []
    for item in sorted(path.glob("FIND-*.ndjson")):
        for line in item.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            if task_id and str(row.get("task_id", "")).lower() not in {"", task_id.lower()}:
                continue
            rows.append(row)
    return rows


def _hours(timeclock: dict, task_id: str = "") -> float:
    total = 0.0
    if task_id:
        for session in timeclock.get("sessions", []):
            if str(session.get("task_id", "")).lower() != task_id.lower():
                continue
            try:
                start = datetime.fromisoformat(str(session["start"]).replace("Z", "+00:00"))
                end = datetime.fromisoformat(str(session["end"]).replace("Z", "+00:00"))
                total += max(0.0, (end - start).total_seconds() / 3600.0)
            except Exception:  # noqa: BLE001
                continue
        return round(total, 2)
    for day in timeclock.get("days", {}).values():
        try:
            total += float(day.get("hours") or 0)
        except (TypeError, ValueError):
            continue
    if total == 0.0:
        for session in timeclock.get("sessions", []):
            try:
                start = datetime.fromisoformat(str(session["start"]).replace("Z", "+00:00"))
                end = datetime.fromisoformat(str(session["end"]).replace("Z", "+00:00"))
                total += max(0.0, (end - start).total_seconds() / 3600.0)
            except Exception:  # noqa: BLE001
                continue
    return round(total, 2)


def _finding_bucket(finding: dict) -> str:
    state = str(finding.get("lifecycle", {}).get("state", ""))
    proof = finding.get("proof") or {}
    novelty = finding.get("novelty_review") or {}
    if proof.get("verification_status") == "false_positive":
        return "false_positive"
    if novelty.get("status") == "duplicate":
        return "duplicate"
    if state == "NEGATIVE":
        return "negative"
    if state in CONFIRMED_STATES:
        return "confirmed"
    if state in OPEN_STATES:
        return "open"
    return "other"


def build(
    program: str = "",
    *,
    findings_dir: Path = ROOT / "engagement" / "findings",
    results_dir: Path = ROOT / "results",
    coverage_file: Path = ROOT / "engagement" / "coverage.json",
    timeclock_file: Path = ROOT / "engagement" / "timeclock.json",
    ledger_dir: Path = ROOT / "engagement" / "traces" / "requests",
    skill_misses_file: Path = ROOT / "engagement" / "metrics" / "skill_misses.ndjson",
    retests_dir: Path = ROOT / "engagement" / "retests",
    task_id: str = "",
) -> dict:
    findings = _findings(findings_dir)
    results = _results(results_dir)
    findings_by_id = {str(item.get("finding_id", "")): item for item in findings}

    if task_id:
        task_results = [item for item in results if str(item.get("task_id", "")).lower() == task_id.lower()]
        referenced = {str(item.get("finding_id", "")) for item in task_results if item.get("finding_id")}
        findings = [findings_by_id[ref] for ref in referenced if ref in findings_by_id]
    else:
        task_results = results

    by_bucket = {"confirmed": 0, "open": 0, "false_positive": 0, "duplicate": 0, "negative": 0, "other": 0}
    severity = {name: 0 for name in SEVERITIES}
    for finding in findings:
        bucket = _finding_bucket(finding)
        by_bucket[bucket] = by_bucket.get(bucket, 0) + 1
        if bucket == "confirmed":
            value = str(finding.get("impact", {}).get("demonstrated_severity", "")).lower()
            if value in severity:
                severity[value] += 1

    coverage_built: dict = {}
    coverage_data = _load_json(coverage_file)
    if coverage_data:
        try:
            from tools.coverage_ledger import build_ledger
            coverage_built = build_ledger(coverage_data)
        except Exception:  # noqa: BLE001
            coverage_built = {}

    ledger = _ledger_rows(ledger_dir, task_id)
    by_status: dict[str, int] = {}
    by_host: dict[str, int] = {}
    from urllib.parse import urlsplit
    for row in ledger:
        status = str(row.get("status", 0))
        by_status[status] = by_status.get(status, 0) + 1
        host = urlsplit(str(row.get("url", ""))).hostname or ""
        by_host[host] = by_host.get(host, 0) + 1

    verdicts = {"CONFIRMED": 0, "NEGATIVE": 0, "INCONCLUSIVE": 0}
    coverage_entries = 0
    for result in task_results:
        verdict = str(result.get("verdict", ""))
        if verdict in verdicts:
            verdicts[verdict] += 1
        coverage_entries += len(result.get("coverage_entries") or [])

    skill_misses: dict[str, int] = {}
    if Path(skill_misses_file).exists():
        for line in Path(skill_misses_file).read_text(encoding="utf-8").splitlines():
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            if row.get("found") is False:
                skill = str(row.get("skill", "unknown"))
                skill_misses[skill] = skill_misses.get(skill, 0) + 1

    timeclock = _load_json(timeclock_file)
    retest_rows = _retests(retests_dir, task_id)
    retest_counts = {"reproduced": 0, "fixed": 0, "inconclusive": 0}
    for row in retest_rows:
        verdict = str(row.get("verdict", ""))
        if verdict in retest_counts:
            retest_counts[verdict] += 1
    card = {
        "method": METHOD,
        "generated_at": _now(),
        "program": program or str(timeclock.get("program", "")),
        "task_id": task_id,
        "findings": {
            "total": len(findings),
            **by_bucket,
            "by_severity": severity,
            "reports_ready": sum(
                1 for finding in findings
                if finding.get("report", {}).get("submission_ready") is True
            ),
        },
        "results": {
            "total": len(task_results),
            "verdicts": verdicts,
            "coverage_entries": coverage_entries,
        },
        "retests": {
            "total": len(retest_rows),
            "by_verdict": retest_counts,
        },
        "coverage": {
            "entries": len(coverage_built.get("entries", [])),
            "gaps": len(coverage_built.get("gaps", [])),
            "state": (coverage_built.get("completeness") or {}).get("state", ""),
        },
        "requests": {
            "total": len(ledger),
            "cached": sum(1 for row in ledger if row.get("cached") is True),
            "by_status": by_status,
            "by_host": by_host,
        },
        "hours": _hours(timeclock, task_id),
        "skill_misses": {
            "total": sum(skill_misses.values()),
            "by_skill": dict(sorted(skill_misses.items(), key=lambda item: (-item[1], item[0]))),
        },
    }
    return card


def _write_card(card: dict, output: Path | None, metrics_dir: Path) -> dict:
    metrics_dir = Path(metrics_dir)
    metrics_dir.mkdir(parents=True, exist_ok=True)
    if output is None:
        suffix = f"-{card['task_id']}" if card.get("task_id") else ""
        output = metrics_dir / f"{card.get('program') or 'program'}{suffix}-outcome.json"
    output = Path(output)
    output.write_text(json.dumps(card, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    with (metrics_dir / "outcomes.ndjson").open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(card, sort_keys=True) + "\n")
    return {"ok": True, "output": str(output), "card": card}


def _add_common(subparser) -> None:
    # Allow the documented `status --program ...` form without overwriting a
    # value supplied before the subcommand.
    subparser.add_argument("--program", default=argparse.SUPPRESS)
    subparser.add_argument("--task", default=argparse.SUPPRESS)
    subparser.add_argument("--output", default=argparse.SUPPRESS)
    subparser.add_argument("--metrics-dir", default=argparse.SUPPRESS)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Outcome telemetry")
    parser.add_argument("--findings-dir", default=str(ROOT / "engagement" / "findings"))
    parser.add_argument("--results-dir", default=str(ROOT / "results"))
    parser.add_argument("--coverage-file", default=str(ROOT / "engagement" / "coverage.json"))
    parser.add_argument("--timeclock-file", default=str(ROOT / "engagement" / "timeclock.json"))
    parser.add_argument("--ledger-dir", default=str(ROOT / "engagement" / "traces" / "requests"))
    parser.add_argument("--skill-misses-file", default=str(ROOT / "engagement" / "metrics" / "skill_misses.ndjson"))
    parser.add_argument("--retests-dir", default=str(ROOT / "engagement" / "retests"))
    parser.add_argument("--metrics-dir", default=str(ROOT / "engagement" / "metrics"))
    parser.add_argument("--program", default="")
    parser.add_argument("--task", default="")
    parser.add_argument("--output")
    parser.add_argument("--json", action="store_true")
    sub = parser.add_subparsers(dest="command")
    card = sub.add_parser("card")
    _add_common(card)
    status = sub.add_parser("status")
    _add_common(status)
    args = parser.parse_args(argv)

    card = build(
        args.program,
        findings_dir=Path(args.findings_dir),
        results_dir=Path(args.results_dir),
        coverage_file=Path(args.coverage_file),
        timeclock_file=Path(args.timeclock_file),
        ledger_dir=Path(args.ledger_dir),
        skill_misses_file=Path(args.skill_misses_file),
        retests_dir=Path(args.retests_dir),
        task_id=args.task,
    )
    if args.command == "card":
        result = _write_card(card, Path(args.output) if args.output else None, Path(args.metrics_dir))
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0
    print(json.dumps(card, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
