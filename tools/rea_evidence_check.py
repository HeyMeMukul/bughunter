#!/usr/bin/env python3
"""Check REA evidence and typed `rea_status` fields in results.

Markdown results that claim REA work must cite at least one parent `ev_<64 hex>`.
Typed JSON results may carry `rea_status`, `rea_evidence`, and `rea_degradation`;
`used` requires evidence IDs, `degraded` requires a reason, and `--require-typed`
fails older/newer typed results that omit the status entirely.
"""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

EVIDENCE = re.compile(r"\bev_[0-9a-f]{64}\b")
REA_CLAIM = re.compile(
    r"\bREA\b|analyze_web_bundle|analyze_javascript_application|"
    r"inspect_web_network_capture|capture_browser_scenario|observe_web_execution|"
    r"inspect_android_package|open_binary|inspect_playwright_trace"
)
VALID_STATUS = {"used", "degraded", "not_applicable"}
STATUS_RE = re.compile(r"rea_status\s*:\s*(used|degraded|not_applicable)\b", re.I)
REASON_RE = re.compile(r"rea_degradation\s*:\s*(.+)", re.I)


def check_text(text: str) -> tuple[bool, str]:
    status = STATUS_RE.search(text)
    if status:
        state = status.group(1).lower()
        if state == "used":
            ids = sorted(set(EVIDENCE.findall(text)))
            if ids:
                return True, f"rea_status=used ({len(ids)} evidence id(s))"
            return False, "rea_status=used but no ev_ Evidence ID"
        reason = REASON_RE.search(text)
        if reason and len(reason.group(1).strip()) >= 8:
            return True, f"rea_status={state}"
        return False, f"rea_status={state} without a rea_degradation reason"
    if not REA_CLAIM.search(text):
        return True, "no REA claim"
    ids = sorted(set(EVIDENCE.findall(text)))
    if ids:
        return True, f"{len(ids)} evidence id(s)"
    return False, "claims REA but has no ev_ Evidence ID"


def check_json(path: Path, require_typed: bool = False) -> tuple[bool, str]:
    data = json.loads(path.read_text(encoding="utf-8"))
    status = data.get("rea_status")
    if status is None:
        if require_typed and data.get("phase") in (1, 2, 3, 4):
            return False, "typed result has no rea_status"
        return True, "no rea_status"
    if status not in VALID_STATUS:
        return False, f"invalid rea_status {status!r}"
    if status == "used":
        ids = [item for item in data.get("rea_evidence", []) if EVIDENCE.fullmatch(item)]
        if not ids:
            return False, "rea_status=used without rea_evidence ev_ IDs"
        return True, f"rea_status=used ({len(ids)} id(s))"
    if status == "degraded":
        if not str(data.get("rea_degradation") or "").strip():
            return False, "rea_status=degraded without rea_degradation"
        return True, "rea_status=degraded"
    return True, "rea_status=not_applicable"


def check(path: Path, require_typed: bool = False) -> tuple[bool, str]:
    if path.suffix.lower() == ".json":
        return check_json(path, require_typed)
    return check_text(path.read_text(errors="ignore"))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("paths", nargs="+")
    parser.add_argument(
        "--require-typed",
        action="store_true",
        help="fail Phase 1-4 typed results that omit rea_status",
    )
    args = parser.parse_args(argv)
    bad = 0
    for pattern in args.paths:
        wildcard = any(char in pattern for char in "*?[")
        paths = sorted(Path().glob(pattern)) if wildcard else [Path(pattern)]
        for path in paths:
            if not path.is_file():
                continue
            try:
                ok, why = check(path, args.require_typed)
            except Exception as exc:  # noqa: BLE001
                ok, why = False, f"unreadable: {exc}"
            print(("ok   " if ok else "FAIL ") + f"{path}: {why}")
            if not ok:
                bad += 1
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
