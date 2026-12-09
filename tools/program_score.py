#!/usr/bin/env python3
"""Deterministic triage score for bug bounty program selection.

Input is a JSON array of program records. Each record is either:

* a HackerOne MCP program bundle (``{"program": {...}, "structured_scopes": [...]}``),
* a bare program object from the HackerOne Hacker API, or
* a saved export wrapper ``{"programs": [...]}``.

Optional top-level volume fields on a record (``reports_received``,
``reports_received_last_90_days``, ``submissions_count``, ``disclosed_reports``,
``hacktivity_count``) feed the competition proxy. They are not in the public
Hacker API; when they are absent the proxy scores 0 and the record is flagged
``competition_unknown``.

The score ranks *research attention* only. It is not authorization, not scope,
not a severity estimate, and not evidence that a program pays. A record missing
a required signal (submission state, bounty signal, or scope) is not scored at
all: it is reported as ``insufficient_data`` and kept out of the shortlist.

Usage:

    python3 tools/program_score.py --input programs.json
    python3 tools/program_score.py --input programs.json --json --top 10
    cat programs.json | python3 tools/program_score.py --input -

Exit codes: 0 on success, 2 on unreadable/invalid input.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

SCHEMA = "program-shortlist/v1"
TOOL_VERSION = "1.0.0"

# Weights are fixed so the same export always produces the same ranking.
WEIGHTS = {
    "payout_signal": 0.25,
    "safe_harbor": 0.15,
    "triage": 0.10,
    "submission_state": 0.15,
    "scope_breadth": 0.20,
    "competition_proxy": 0.15,
}

SUBMISSION_SCORES = {
    "open": 1.0,
    "paused": 0.10,
    "closed": 0.0,
    "disabled": 0.0,
}

SCOPE_BRACKETS = (
    (50, 1.00),
    (10, 0.75),
    (3, 0.50),
    (1, 0.25),
)

COMPETITION_BRACKETS = (
    (201, 0.00),
    (51, 0.25),
    (11, 0.50),
    (1, 0.75),
    (0, 1.00),
)

DISCLAIMER = (
    "Scores rank research attention only. A score is not authorization, scope, "
    "payout evidence, or a finding. Confirm every asset through /target and "
    "tools/scope_guard.py before sending traffic."
)

VOLUME_FIELDS = (
    "reports_received_last_90_days",
    "reports_received",
    "submissions_count",
    "disclosed_reports_last_90_days",
    "disclosed_reports",
    "hacktivity_count",
)

SCOPE_OVERRIDE_FIELDS = ("in_scope_count", "scope_size", "scope_types")


def _as_bool(value) -> bool | None:
    if isinstance(value, bool):
        return value
    if value is None:
        return None
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return bool(value) if value in (0, 1) else None
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in {"true", "yes", "1"}:
            return True
        if lowered in {"false", "no", "0"}:
            return False
    return None


def _as_int(value) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value >= 0 else None
    if isinstance(value, float):
        return int(value) if value >= 0 and value.is_integer() else None
    if isinstance(value, str):
        try:
            number = int(value.strip(), 10)
        except ValueError:
            return None
        return number if number >= 0 else None
    return None


def _as_number(value) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value) if value >= 0 else None
    if isinstance(value, str):
        try:
            number = float(value.strip().replace(",", ""))
        except ValueError:
            return None
        return number if number >= 0 else None
    return None


def _slug(value: str) -> str:
    cleaned = [char.lower() if char.isalnum() else "-" for char in value.strip()]
    slug = "".join(cleaned)
    while "--" in slug:
        slug = slug.replace("--", "-")
    return slug.strip("-") or "unnamed-program"


def _split_record(record: dict) -> tuple[dict, list | None]:
    """Return the program dict and optional structured scopes for a record."""
    if not isinstance(record, dict):
        raise ValueError("each program record must be a JSON object")
    if isinstance(record.get("program"), dict):
        program = dict(record["program"])
        scopes = record.get("structured_scopes")
        for key in VOLUME_FIELDS + SCOPE_OVERRIDE_FIELDS:
            if key in record and key not in program:
                program[key] = record[key]
        if "program_handle" in record and "handle" not in program:
            program["handle"] = record["program_handle"]
        return program, scopes if isinstance(scopes, list) else None
    program = dict(record)
    scopes = program.pop("structured_scopes", None)
    return program, scopes if isinstance(scopes, list) else None


def _scope_stats(program: dict, scopes: list | None) -> dict:
    eligible = []
    if scopes:
        for scope in scopes:
            if not isinstance(scope, dict):
                continue
            if _as_bool(scope.get("eligible_for_submission")) is True:
                eligible.append(scope)
    override = None
    for field in ("in_scope_count", "scope_size"):
        override = _as_int(program.get(field))
        if override is not None:
            break

    types: list[str] = []
    for scope in eligible:
        asset_type = str(scope.get("asset_type") or "").strip().upper()
        if asset_type and asset_type not in types:
            types.append(asset_type)
    if not types:
        raw_types = program.get("scope_types")
        if isinstance(raw_types, list):
            types = sorted({str(item).strip().upper() for item in raw_types if str(item).strip()})

    wildcards = 0
    for scope in eligible:
        identifier = str(scope.get("asset_identifier") or "")
        if str(scope.get("asset_type") or "").strip().upper() == "WILDCARD" or identifier.startswith("*."):
            wildcards += 1

    count = len(eligible) if scopes else (override or 0)
    return {
        "in_scope_assets": count,
        "bounty_eligible_assets": sum(
            1 for scope in eligible if _as_bool(scope.get("eligible_for_bounty")) is True
        ),
        "asset_types": types,
        "wildcard_assets": wildcards,
        "scope_source": "structured_scopes" if scopes else ("override" if override else "missing"),
    }


def _payout_signal(program: dict) -> tuple[float, str, bool]:
    offers = _as_bool(program.get("offers_bounties"))
    if offers is True:
        max_bounty = _as_number(program.get("max_bounty"))
        if max_bounty is None:
            max_bounty = _as_number(program.get("bounty_max"))
        if max_bounty is None:
            return 0.50, "bounties offered; maximum amount not in export", True
        if max_bounty >= 10_000:
            return 1.0, f"bounties offered; maximum {max_bounty:g} USD", True
        if max_bounty >= 3_000:
            return 0.85, f"bounties offered; maximum {max_bounty:g} USD", True
        if max_bounty >= 1_000:
            return 0.70, f"bounties offered; maximum {max_bounty:g} USD", True
        if max_bounty > 0:
            return 0.60, f"bounties offered; maximum {max_bounty:g} USD", True
        return 0.40, "bounties offered; maximum recorded as zero", True
    if offers is False:
        return 0.0, "no bounty signal (offers_bounties is false)", True
    return 0.0, "offers_bounties missing", False


def _safe_harbor_signal(program: dict) -> tuple[float, str, bool]:
    value = _as_bool(program.get("gold_standard_safe_harbor"))
    if value is True:
        return 1.0, "gold-standard safe harbor reported", True
    if value is False:
        return 0.0, "no gold-standard safe harbor reported", True
    return 0.0, "safe harbor field missing; scored 0 (fail closed)", False


def _triage_signal(program: dict) -> tuple[float, str, bool]:
    value = _as_bool(program.get("triage_active"))
    if value is True:
        return 1.0, "triage reported active", True
    if value is False:
        return 0.25, "no active triage reported; slower review expected", True
    return 0.0, "triage field missing; scored 0 (fail closed)", False


def _submission_signal(program: dict) -> tuple[float, str, bool]:
    raw = program.get("submission_state")
    state = str(raw).strip().lower() if raw is not None else ""
    if state in SUBMISSION_SCORES:
        return SUBMISSION_SCORES[state], f"submission state: {state}", True
    return 0.0, "submission state missing or unrecognized; scored 0 (fail closed)", False


def _scope_signal(stats: dict) -> tuple[float, str, bool]:
    count = stats["in_scope_assets"]
    if count <= 0:
        return 0.0, "no in-scope submission assets in the export", True
    score = 0.0
    for lower_bound, bracket_score in SCOPE_BRACKETS:
        if count >= lower_bound:
            score = bracket_score
            break
    detail = f"{count} in-scope asset(s)"
    if len(stats["asset_types"]) >= 3:
        score = min(1.0, score + 0.10)
        detail += f" across {len(stats['asset_types'])} asset types"
    if stats["wildcard_assets"]:
        detail += f" (including {stats['wildcard_assets']} wildcard(s))"
    return score, detail, True


def _competition_signal(program: dict) -> tuple[float, str, bool]:
    volume = None
    used_field = None
    for field in VOLUME_FIELDS:
        value = _as_int(program.get(field))
        if value is not None:
            volume = value if volume is None else max(volume, value)
            used_field = used_field or field
    if volume is None:
        return 0.0, (
            "competition unmeasured: no hacktivity/submission volume in the export; "
            "scored 0 (fail closed, assume crowded until measured)"
        ), False
    for lower_bound, bracket_score in COMPETITION_BRACKETS:
        if volume >= lower_bound:
            return bracket_score, f"competition proxy from {used_field}: {volume} report(s)", True
    return 0.0, f"competition proxy from {used_field}: {volume} report(s)", True


def score_program(record: dict, index: int = 0, allow_private: bool = False) -> dict:
    """Score one program record. Never raises on malformed fields."""
    try:
        program, scopes = _split_record(record)
    except ValueError as exc:
        return {
            "handle": f"invalid-record-{index}",
            "name": f"invalid-record-{index}",
            "status": "invalid",
            "rankable": False,
            "score": None,
            "confidence": "none",
            "components": {},
            "flags": ["invalid_record"],
            "reasons": [str(exc)],
            "not_authorization": True,
        }

    raw_handle = program.get("handle") or program.get("program_handle")
    raw_name = program.get("name") or program.get("program")
    handle = str(raw_handle).strip() if raw_handle else _slug(str(raw_name or f"record-{index}"))
    name = str(raw_name).strip() if raw_name else handle

    stats = _scope_stats(program, scopes)
    payout, payout_reason, payout_known = _payout_signal(program)
    safe_harbor, safe_harbor_reason, safe_harbor_known = _safe_harbor_signal(program)
    triage, triage_reason, triage_known = _triage_signal(program)
    submission, submission_reason, submission_known = _submission_signal(program)
    scope, scope_reason, scope_known = _scope_signal(stats)
    competition, competition_reason, competition_known = _competition_signal(program)

    components = {
        "payout_signal": round(payout, 3),
        "safe_harbor": round(safe_harbor, 3),
        "triage": round(triage, 3),
        "submission_state": round(submission, 3),
        "scope_breadth": round(scope, 3),
        "competition_proxy": round(competition, 3),
    }
    reasons = {
        "payout_signal": payout_reason,
        "safe_harbor": safe_harbor_reason,
        "triage": triage_reason,
        "submission_state": submission_reason,
        "scope_breadth": scope_reason,
        "competition_proxy": competition_reason,
    }

    flags: list[str] = []
    missing: list[str] = []
    for key, known in (
        ("payout_signal", payout_known),
        ("safe_harbor", safe_harbor_known),
        ("triage", triage_known),
        ("submission_state", submission_known),
        ("scope_breadth", scope_known),
        ("competition_proxy", competition_known),
    ):
        if not known:
            missing.append(key)

    program_state = str(program.get("state") or "").strip().lower()
    if program_state in {"private_mode", "external_mode"}:
        flags.append("nonpublic_program_state")
    if stats["wildcard_assets"]:
        flags.append("wildcard_scope_requires_ack")
    if stats["scope_source"] == "missing":
        flags.append("scope_missing")
    if "competition_proxy" in missing:
        flags.append("competition_unknown")

    required_missing = []
    if not submission_known:
        required_missing.append("submission_state")
    if not payout_known:
        required_missing.append("offers_bounties")
    if stats["in_scope_assets"] <= 0:
        required_missing.append("in_scope_assets")

    if required_missing:
        status = "insufficient_data"
        rankable = False
        score = None
        confidence = "none"
        flags.append("insufficient_data")
        reasons["status"] = (
            "not scored: missing required signal(s): " + ", ".join(required_missing)
        )
    else:
        raw_score = sum(WEIGHTS[key] * components[key] for key in WEIGHTS) * 100
        score = round(raw_score, 1)
        status = "scored"
        nonpublic = program_state in {"private_mode", "external_mode"}
        rankable = components["submission_state"] >= 0.5 and (allow_private or not nonpublic)
        if not rankable:
            if components["submission_state"] < 0.5:
                reasons["status"] = (
                    "scored but not shortlisted: submission is not open "
                    f"({reasons['submission_state']})"
                )
            elif nonpublic:
                reasons["status"] = (
                    "scored but not shortlisted: non-public program state; pass "
                    "--include-private after confirming the invitation and scope, "
                    "or use authenticated program data"
                )
            else:
                reasons["status"] = "scored but not shortlisted by the configured threshold"
        else:
            reasons["status"] = "rankable: all required signals present"
        if not missing:
            confidence = "high"
        elif missing == ["competition_proxy"]:
            confidence = "medium"
        else:
            confidence = "low"

    return {
        "handle": handle,
        "name": name,
        "status": status,
        "rankable": rankable,
        "score": score,
        "confidence": confidence,
        "components": components,
        "component_reasons": reasons,
        "missing_signals": missing,
        "missing_required_fields": required_missing,
        "scope": stats,
        "flags": flags,
        "not_authorization": True,
    }


def rank_programs(
    records: list,
    top: int = 5,
    min_score: float = 0.0,
    allow_private: bool = False,
) -> dict:
    if isinstance(records, dict):
        records = records.get("programs")
    if not isinstance(records, list):
        raise ValueError("input must be a JSON array of program records")

    scored = [
        score_program(record, index, allow_private=allow_private)
        for index, record in enumerate(records)
    ]
    scored.sort(key=lambda item: (
        0 if item["rankable"] else 1,
        -(item["score"] if item["score"] is not None else -1.0),
        str(item["handle"]),
    ))

    shortlist = [
        item["handle"] for item in scored
        if item["rankable"] and item["score"] is not None and item["score"] >= min_score
    ]
    if top and top > 0:
        shortlist = shortlist[:top]

    return {
        "schema": SCHEMA,
        "tool": f"tools/program_score.py v{TOOL_VERSION}",
        "weights": dict(WEIGHTS),
        "count": len(scored),
        "scored": sum(1 for item in scored if item["status"] == "scored"),
        "rankable": sum(1 for item in scored if item["rankable"]),
        "shortlist": shortlist,
        "programs": scored,
        "disclaimer": DISCLAIMER,
        "not_authorization": True,
    }


def _load_records(path: str) -> list:
    if path == "-":
        text = sys.stdin.read()
    else:
        text = Path(path).read_text(encoding="utf-8")
    payload = json.loads(text)
    if isinstance(payload, dict):
        if isinstance(payload.get("programs"), list):
            payload = payload["programs"]
        elif isinstance(payload.get("program"), dict):
            payload = [payload]
    if not isinstance(payload, list):
        raise ValueError(
            "input must be a JSON array, a program bundle, or an object with a 'programs' array"
        )
    return payload


def _format_human(result: dict) -> str:
    lines = [
        f"programs={result['count']} scored={result['scored']} rankable={result['rankable']}",
        f"shortlist: {', '.join(result['shortlist']) if result['shortlist'] else '(none)'}",
    ]
    for item in result["programs"]:
        if item["status"] == "invalid":
            lines.append(f"INVALID  {item['handle']}: {item['reasons'][0]}")
            continue
        score = "n/a" if item["score"] is None else f"{item['score']:.1f}"
        if item["handle"] in result["shortlist"]:
            marker = "SHORTLIST"
        elif item["status"] == "insufficient_data" or not item["rankable"]:
            marker = "SKIPPED  "
        else:
            marker = "ranked   "
        lines.append(
            f"{score:>5}  {marker}  {item['handle']:<32} confidence={item['confidence']:<6} "
            f"{item['component_reasons'].get('status', '')}"
        )
    lines.append("note: " + DISCLAIMER)
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--input", required=True, help="program JSON array, export wrapper, or '-'")
    parser.add_argument("--top", type=int, default=5, help="shortlist size; 0 = all rankable")
    parser.add_argument("--min-score", type=float, default=0.0, help="minimum score to shortlist")
    parser.add_argument(
        "--include-private",
        action="store_true",
        help="allow private/non-public program states into the shortlist (operator-reviewed)",
    )
    parser.add_argument("--json", action="store_true", help="full machine-readable output")
    args = parser.parse_args(argv)

    try:
        records = _load_records(args.input)
        result = rank_programs(
            records, top=args.top, min_score=args.min_score, allow_private=args.include_private
        )
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(result, indent=2, sort_keys=False))
    else:
        print(_format_human(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
