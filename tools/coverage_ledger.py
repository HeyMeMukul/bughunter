#!/usr/bin/env python3
"""Risk-class coverage ledger.

The asset table answers "which hosts did we touch". This ledger answers the
question that decides whether a negative is real: *which risk classes were
tested on which surface, with what outcome, and where is the evidence?*

Rules (from ARTEX's coverage ledger, reimplemented for this framework):
  - outcomes: reported, no_issue_found, ruled_out, not_applicable, needs_follow_up;
  - no_issue_found requires evidence; ruled_out/not_applicable require a reason;
  - needs_follow_up becomes a gap;
  - a mandatory risk class with no entry is unexamined, never "clean";
  - nothing here reads findings: an absent finding never closes a class;
  - an incomplete engagement carries an explicit caveat everywhere.

The existing ``engagement/coverage.json`` keeps its asset table; this module
adds ``entries``, ``risk_classes``, ``gaps``, and ``completeness`` to it.

Usage:
    python3 tools/coverage_ledger.py record --surface https://app/api/items/{id} \\
        --risk-area idor --outcome no_issue_found --evidence RESULT-012 --worker task-042
    python3 tools/coverage_ledger.py gaps --json
    python3 tools/coverage_ledger.py status --json
    python3 tools/coverage_ledger.py render
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import json
import os
import tempfile
from contextlib import contextmanager
from datetime import datetime, timezone

try:
    import fcntl
except ImportError:  # pragma: no cover - non-Unix fallback
    fcntl = None

DEFAULT_COVERAGE_FILE = ROOT / "engagement" / "coverage.json"
DEFAULT_MARKDOWN = ROOT / "engagement" / "COVERAGE.md"

OUTCOMES = ("reported", "no_issue_found", "ruled_out", "not_applicable", "needs_follow_up")
GAP_KINDS = ("unrecorded_risk_class", "needs_follow_up", "missing_evidence", "missing_reason")

MAX_ENTRIES = 2000
MAX_HISTORY = 50
LIMITS = {
    "surface": 200,
    "risk_area": 64,
    "evidence": 500,
    "reason": 500,
    "asset_id": 64,
    "worker": 80,
    "task_id": 80,
}

MD_BEGIN = "<!-- BEGIN RISK-CLASS COVERAGE (generated) -->"
MD_END = "<!-- END RISK-CLASS COVERAGE (generated) -->"

COMPLETENESS_CAVEATS = {
    "complete": "Run ended normally. Classes listed as unexamined were not tested and are not clean.",
    "in_progress": "Incomplete engagement (in_progress): absence of a finding does not mean the target is clean; unexamined classes and open gaps were not covered.",
    "paused": "Incomplete engagement (paused): absence of a finding does not mean the target is clean; unexamined classes and open gaps were not covered.",
    "timeout": "Incomplete engagement (timeout): absence of a finding does not mean the target is clean; unexamined classes and open gaps were not covered.",
    "budget": "Incomplete engagement (budget): absence of a finding does not mean the target is clean; unexamined classes and open gaps were not covered.",
    "aborted": "Incomplete engagement (aborted): absence of a finding does not mean the target is clean; unexamined classes and open gaps were not covered.",
}


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _normalise(value: object, limit: int | None = None) -> str:
    """One line, no control characters, optionally capped (refuse, do not truncate)."""
    text = "" if value is None else str(value)
    text = "".join(" " if (ord(ch) < 32 or ord(ch) == 127) else ch for ch in text)
    text = " ".join(text.split())
    if limit is not None and len(text) > limit:
        return text  # caller checks the length and refuses
    return text


def _too_long(value: str, limit: int) -> bool:
    return len(value) > limit


def skeleton() -> dict:
    return {
        "program": "",
        "assets": [],
        "entries": [],
        "risk_classes": {"default": []},
        "mandatory_risk_classes": [],
        "gaps": [],
        "unexamined": [],
        "completeness": {
            "complete": False,
            "state": "in_progress",
            "caveat": COMPLETENESS_CAVEATS["in_progress"],
        },
    }


def load_ledger(path: Path = DEFAULT_COVERAGE_FILE) -> dict:
    path = Path(path)
    if not path.exists():
        return skeleton()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"coverage file is not valid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError("coverage file root must be an object")
    data.setdefault("entries", [])
    data.setdefault("risk_classes", {"default": []})
    data.setdefault("mandatory_risk_classes", [])
    data.setdefault("gaps", [])
    data.setdefault("unexamined", [])
    data.setdefault("completeness", {
        "complete": False,
        "state": "in_progress",
        "caveat": COMPLETENESS_CAVEATS["in_progress"],
    })
    return data


@contextmanager
def _lock(path: Path):
    lock_path = Path(path).with_suffix(Path(path).suffix + ".lock")
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    if fcntl is None:
        yield
        return
    with lock_path.open("a+") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(handle, fcntl.LOCK_UN)


def _atomic_write(path: Path, text: str) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(prefix=path.name + ".", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_name, path)
    finally:
        if os.path.exists(temp_name):
            os.unlink(temp_name)


def save_ledger(ledger: dict, path: Path = DEFAULT_COVERAGE_FILE) -> None:
    _atomic_write(Path(path), json.dumps(ledger, indent=2, sort_keys=False) + "\n")


def normalise_entry(entry: dict) -> dict:
    return {
        "asset_id": _normalise(entry.get("asset_id", "")),
        "surface": _normalise(entry.get("surface", "")),
        "risk_area": _normalise(entry.get("risk_area", "")).lower(),
        "outcome": _normalise(entry.get("outcome", "")).lower(),
        "evidence": _normalise(entry.get("evidence", "")),
        "reason": _normalise(entry.get("reason", "")),
        "worker": _normalise(entry.get("worker", "")),
        "task_id": _normalise(entry.get("task_id", "")),
        "updated_at": entry.get("updated_at") or _now(),
    }


def validate_entry(entry: dict) -> list[str]:
    """Validate one coverage entry. Returns errors; an empty list means valid."""
    errors: list[str] = []
    if not isinstance(entry, dict):
        return ["coverage entry must be an object"]
    required = ("surface", "risk_area", "outcome")
    for key in required:
        if not str(entry.get(key, "")).strip():
            errors.append(f"{key} is required")
    for key, limit in LIMITS.items():
        value = _normalise(entry.get(key, ""))
        if _too_long(value, limit):
            errors.append(f"{key} exceeds {limit} characters")
    outcome = _normalise(entry.get("outcome", "")).lower()
    if outcome and outcome not in OUTCOMES:
        errors.append(f"outcome invalid: {outcome} (valid: {', '.join(OUTCOMES)})")
    evidence = _normalise(entry.get("evidence", ""))
    reason = _normalise(entry.get("reason", ""))
    if outcome == "no_issue_found" and not evidence:
        errors.append("no_issue_found requires evidence")
    if outcome == "reported" and not evidence:
        errors.append("reported requires evidence (a finding, result, or traffic id)")
    if outcome in {"ruled_out", "not_applicable"} and not reason:
        errors.append(f"{outcome} requires a reason")
    return errors


def _asset_risk_classes(ledger: dict) -> list[tuple[str, str, str]]:
    """Return (asset_id, surface, risk_class) for every explicitly mandatory class."""
    out: list[tuple[str, str, str]] = []
    for asset in ledger.get("assets", []):
        if not isinstance(asset, dict):
            continue
        classes = asset.get("risk_classes")
        if not isinstance(classes, list):
            continue
        asset_id = _normalise(asset.get("id", ""))
        surface = _normalise(asset.get("asset", "")) or asset_id
        for risk in classes:
            risk_value = _normalise(risk).lower()
            if risk_value:
                out.append((asset_id, surface, risk_value))
    return out


def build_ledger(ledger: dict) -> dict:
    """Derive gaps and completeness from the entries. Pure; never reads findings."""
    entries = [normalise_entry(entry) for entry in ledger.get("entries", []) if isinstance(entry, dict)]
    seen_global: set[str] = set()
    seen_by_asset: dict[str, set[str]] = {}
    gaps: list[dict] = []

    for entry in entries:
        risk = entry["risk_area"]
        seen_global.add(risk)
        if entry["asset_id"]:
            seen_by_asset.setdefault(entry["asset_id"], set()).add(risk)
        outcome = entry["outcome"]
        if outcome == "needs_follow_up":
            gaps.append({
                "kind": "needs_follow_up",
                "asset_id": entry["asset_id"],
                "surface": entry["surface"],
                "risk_area": risk,
            })
        elif outcome == "no_issue_found" and not entry["evidence"]:
            gaps.append({
                "kind": "missing_evidence",
                "asset_id": entry["asset_id"],
                "surface": entry["surface"],
                "risk_area": risk,
            })
        elif outcome in {"ruled_out", "not_applicable"} and not entry["reason"]:
            gaps.append({
                "kind": "missing_reason",
                "asset_id": entry["asset_id"],
                "surface": entry["surface"],
                "risk_area": risk,
            })

    unexamined: list[str] = []
    unrecorded: list[dict] = []
    queued: set[tuple[str, str]] = set()

    def add_unexamined(asset_id: str, surface: str, risk: str) -> None:
        key = (asset_id, risk)
        if key in queued:
            return
        queued.add(key)
        label = f"{asset_id}:{risk}" if asset_id else risk
        if label not in unexamined:
            unexamined.append(label)
        unrecorded.append({
            "kind": "unrecorded_risk_class",
            "asset_id": asset_id,
            "surface": surface,
            "risk_area": risk,
        })

    for risk in ledger.get("mandatory_risk_classes", []):
        risk_value = _normalise(risk).lower()
        if risk_value and risk_value not in seen_global:
            add_unexamined("", "", risk_value)

    for asset_id, surface, risk in _asset_risk_classes(ledger):
        if risk not in seen_by_asset.get(asset_id, set()):
            add_unexamined(asset_id, surface, risk)

    unexamined.sort()
    gaps = unrecorded + gaps
    counts = {outcome: 0 for outcome in OUTCOMES}
    for entry in entries:
        if entry["outcome"] in counts:
            counts[entry["outcome"]] += 1

    completeness_value = ledger.get("completeness") or {}
    state = str(completeness_value.get("state", "in_progress")).lower()
    if state not in COMPLETENESS_CAVEATS:
        state = "in_progress"
    completeness = {
        "complete": state == "complete",
        "state": state,
        "caveat": COMPLETENESS_CAVEATS[state],
    }

    return {
        "entries": entries,
        "gaps": gaps,
        "unexamined": unexamined,
        "counts": counts,
        "completeness": completeness,
    }


def _md_escape(value: str) -> str:
    return (value or "").replace("|", "\\|")


def render_markdown(ledger: dict) -> str:
    """Render the generated section. Deterministic; safe to replace in place."""
    built = build_ledger(ledger)
    lines = [MD_BEGIN, "## Risk-class coverage", ""]
    entries = built["entries"]
    if entries:
        lines.append("| Asset | Surface | Risk area | Outcome | Evidence | Reason |")
        lines.append("|---|---|---|---|---|---|")
        for entry in entries:
            lines.append(
                "| {asset} | `{surface}` | {risk} | {outcome} | {evidence} | {reason} |".format(
                    asset=_md_escape(entry["asset_id"]) or "—",
                    surface=_md_escape(entry["surface"]),
                    risk=_md_escape(entry["risk_area"]),
                    outcome=_md_escape(entry["outcome"]),
                    evidence=_md_escape(entry["evidence"]) or "—",
                    reason=_md_escape(entry["reason"]) or "—",
                )
            )
    else:
        lines.append("No risk-class entries recorded yet. Absence of a finding is not a clean result.")
    lines.append("")

    counts = built["counts"]
    lines.append("**Outcomes:** " + ", ".join(
        f"{outcome} {counts.get(outcome, 0)}" for outcome in OUTCOMES
    ))
    lines.append("")

    lines.append("### Coverage gaps")
    lines.append("")
    if built["gaps"]:
        for gap in built["gaps"]:
            location = gap.get("surface") or gap.get("asset_id") or "—"
            lines.append(f"- `{gap['kind']}` {location} / {gap['risk_area']}")
    else:
        lines.append("- none recorded")
    lines.append("")

    completeness = built["completeness"]
    lines.append("### Completeness")
    lines.append("")
    lines.append(f"- state: **{completeness['state']}**")
    lines.append(f"- {completeness['caveat']}")
    lines.append(MD_END)
    return "\n".join(lines)


def update_markdown(markdown_path: Path, ledger: dict) -> None:
    markdown_path = Path(markdown_path)
    existing = markdown_path.read_text(encoding="utf-8") if markdown_path.exists() else ""
    block = render_markdown(ledger)
    if MD_BEGIN in existing and MD_END in existing:
        before, rest = existing.split(MD_BEGIN, 1)
        _, after = rest.split(MD_END, 1)
        text = before + block + after
    else:
        text = existing.rstrip() + "\n\n" + block + "\n"
    _atomic_write(markdown_path, text)


def record_entry(
    entry: dict,
    coverage_path: Path = DEFAULT_COVERAGE_FILE,
    markdown_path: Path | None = None,
) -> dict:
    errors = validate_entry(entry)
    if errors:
        return {"ok": False, "errors": errors}
    normalised = normalise_entry(entry)
    coverage_path = Path(coverage_path)
    with _lock(coverage_path):
        ledger = load_ledger(coverage_path)
        entries = ledger.setdefault("entries", [])
        if not isinstance(entries, list):
            return {"ok": False, "errors": ["entries must be an array"]}

        existing = None
        for current in entries:
            if (
                _normalise(current.get("asset_id", "")) == normalised["asset_id"]
                and _normalise(current.get("surface", "")) == normalised["surface"]
                and _normalise(current.get("risk_area", "")).lower() == normalised["risk_area"]
            ):
                existing = current
                break

        if existing is None:
            if len(entries) >= MAX_ENTRIES:
                return {
                    "ok": False,
                    "errors": [f"coverage ledger full ({MAX_ENTRIES} entries); update an existing surface and risk area"],
                }
            entries.append(normalised)
        else:
            history = existing.setdefault("history", [])
            if isinstance(history, list):
                history.append({
                    "outcome": existing.get("outcome", ""),
                    "evidence": existing.get("evidence", ""),
                    "reason": existing.get("reason", ""),
                    "updated_at": existing.get("updated_at", ""),
                })
                del history[:-MAX_HISTORY]
            existing.update(normalised)

        built = build_ledger(ledger)
        ledger["gaps"] = built["gaps"]
        ledger["unexamined"] = built["unexamined"]
        ledger["completeness"] = built["completeness"]
        save_ledger(ledger, coverage_path)
        if markdown_path:
            update_markdown(markdown_path, ledger)

    return {
        "ok": True,
        "entry": normalised,
        "updated": existing is not None,
        "gaps": built["gaps"],
        "unexamined": built["unexamined"],
        "counts": built["counts"],
        "completeness": built["completeness"],
    }


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Risk-class coverage ledger")
    parser.add_argument("--coverage-file", default=str(DEFAULT_COVERAGE_FILE))
    parser.add_argument("--markdown", default=str(DEFAULT_MARKDOWN))
    sub = parser.add_subparsers(dest="command", required=True)

    record = sub.add_parser("record")
    record.add_argument("--surface", required=True)
    record.add_argument("--risk-area", required=True)
    record.add_argument("--outcome", required=True, choices=OUTCOMES)
    record.add_argument("--asset-id", default="")
    record.add_argument("--evidence", default="")
    record.add_argument("--reason", default="")
    record.add_argument("--worker", default="")
    record.add_argument("--task", default="")
    record.add_argument("--no-render", action="store_true")

    gaps = sub.add_parser("gaps")
    gaps.add_argument("--json", action="store_true")

    status = sub.add_parser("status")
    status.add_argument("--json", action="store_true")

    sub.add_parser("render")

    init = sub.add_parser("init")
    init.add_argument("--program", default="")

    args = parser.parse_args(argv)
    coverage_path = Path(args.coverage_file)
    markdown_path = Path(args.markdown)

    if args.command == "record":
        result = record_entry(
            {
                "surface": args.surface,
                "risk_area": args.risk_area,
                "outcome": args.outcome,
                "asset_id": args.asset_id,
                "evidence": args.evidence,
                "reason": args.reason,
                "worker": args.worker,
                "task_id": args.task,
            },
            coverage_path,
            None if args.no_render else markdown_path,
        )
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0 if result["ok"] else 2

    if args.command == "init":
        if coverage_path.exists():
            ledger = load_ledger(coverage_path)
        else:
            ledger = skeleton()
        if args.program:
            ledger["program"] = args.program
        built = build_ledger(ledger)
        ledger["gaps"] = built["gaps"]
        ledger["unexamined"] = built["unexamined"]
        ledger["completeness"] = built["completeness"]
        save_ledger(ledger, coverage_path)
        update_markdown(markdown_path, ledger)
        print(json.dumps({"ok": True, "coverage_file": str(coverage_path)}, indent=2))
        return 0

    try:
        ledger = load_ledger(coverage_path)
    except ValueError as exc:
        print(json.dumps({"ok": False, "errors": [str(exc)]}, indent=2))
        return 2
    built = build_ledger(ledger)

    if args.command == "render":
        update_markdown(markdown_path, ledger)
        print(json.dumps({"ok": True, "markdown": str(markdown_path), "gaps": len(built["gaps"])}, indent=2))
        return 0

    if args.command == "gaps":
        print(json.dumps({
            "gaps": built["gaps"],
            "unexamined": built["unexamined"],
            "completeness": built["completeness"],
        }, indent=2, sort_keys=True))
        return 0 if not built["gaps"] else 1

    print(json.dumps({
        "ok": True,
        "program": ledger.get("program", ""),
        "entries": len(built["entries"]),
        "counts": built["counts"],
        "gaps": built["gaps"],
        "unexamined": built["unexamined"],
        "completeness": built["completeness"],
    }, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
