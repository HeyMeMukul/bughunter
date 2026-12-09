#!/usr/bin/env python3
"""Build a ranked HackerOne program shortlist for the framework.

Uses the authenticated HackerOne Hacker API (through ``hackerone_client``) to
fetch programs, then fetches structured scopes for the most promising candidates
and ranks them with ``tools/program_score.py``.

The output is a research shortlist, **not authorization**. The operator must pick
a handle and confirm scope before ``/target`` or any recon runs.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOLS_DIR = Path(__file__).resolve().parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import hackerone_client as h1  # noqa: E402
import program_score  # noqa: E402

TOOL_VERSION = "1.0.0"
WEB_TYPES = {"api", "cidr", "domain", "ip_address", "url", "wildcard"}


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _slug(value: str) -> str:
    slug = re.sub(r"[^a-z0-9-]+", "-", value.lower()).strip("-")
    return slug or "program"


def _quick_priority(program: dict) -> tuple:
    return (
        1 if program.get("offers_bounties") is True else 0,
        1 if program.get("gold_standard_safe_harbor") is True else 0,
        1 if program.get("open_scope") is True else 0,
        1 if program.get("triage_active") is True else 0,
        1 if str(program.get("state") or "").lower() == "public_mode" else 0,
    )


def fetch_programs(pages: int, page_size: int) -> list[dict]:
    programs: list[dict] = []
    seen = set()
    for page in range(1, pages + 1):
        data = h1.list_programs(page=page, size=page_size)
        for program in data.get("programs") or []:
            handle = program.get("handle")
            if handle and handle not in seen:
                seen.add(handle)
                programs.append(program)
        if not data.get("has_next"):
            break
    return programs


def fetch_records(programs: list[dict], scope_top: int, scope_pages: int) -> list[dict]:
    ordered = sorted(programs, key=_quick_priority, reverse=True)
    records = []
    scopes_fetched = 0
    for program in ordered:
        scopes = []
        if scopes_fetched < scope_top:
            try:
                scopes = h1.get_structured_scopes(
                    program["handle"], page_size=100, max_pages=scope_pages
                ).get("structured_scopes", [])
            except h1.HackerOneError as exc:
                program = {**program, "_scope_error": str(exc)}
            scopes_fetched += 1
        records.append({"program": program, "structured_scopes": scopes})
    return records


def framework_fit(program: dict, scopes: list[dict]) -> dict:
    eligible = [
        scope for scope in scopes
        if isinstance(scope, dict) and scope.get("eligible_for_submission") is True
    ]
    web = [
        scope for scope in eligible
        if str(scope.get("asset_type") or "").strip().lower() in WEB_TYPES
    ]
    bounty_web = [scope for scope in web if scope.get("eligible_for_bounty") is True]
    wildcards = [
        scope for scope in web
        if str(scope.get("asset_type") or "").strip().lower() == "wildcard"
        or str(scope.get("asset_identifier") or "").startswith("*.")
    ]
    if len(web) >= 10 and bounty_web:
        score, reason = 100, "broad web/API scope with bounty-eligible assets"
    elif len(web) >= 3:
        score, reason = 80, "several web/API assets"
    elif web:
        score, reason = 60, "at least one web/API asset"
    elif eligible:
        score, reason = 25, "eligible assets are non-web (mobile/hardware/source)"
    else:
        score, reason = 0, "no eligible assets in the fetched scope"
    return {
        "score": score,
        "reason": reason,
        "web_assets": len(web),
        "bounty_web_assets": len(bounty_web),
        "wildcards": len(wildcards),
        "eligible_assets": len(eligible),
        "asset_types": sorted({
            str(scope.get("asset_type") or "").strip().upper()
            for scope in eligible if str(scope.get("asset_type") or "").strip()
        }),
    }


def render_markdown(result: dict, fits: dict[str, dict], fetched_at: str) -> str:
    lines = [
        "# HackerOne Program Shortlist",
        "",
        f"Generated: {fetched_at}",
        f"Programs seen: {result['count']} | scored: {result['scored']} | rankable: {result['rankable']}",
        "",
        "> Research ranking only. A score is not authorization, scope, payout evidence, or a finding.",
        "",
        "| # | Program | Score | Confidence | Web fit | In-scope | Bounty | Safe harbor | Flags |",
        "|---|---|---:|---|---:|---:|---|---|---|",
    ]
    ranked = [item for item in result["programs"] if item["rankable"]][:20]
    for index, item in enumerate(ranked, 1):
        fit = fits.get(item["handle"], {})
        scope = item.get("scope") or {}
        reasons = item.get("component_reasons") or {}
        lines.append(
            "| {n} | `{handle}` — {name} | {score} | {conf} | {fit} | {scope} | {bounty} | {safe} | {flags} |".format(
                n=index,
                handle=item["handle"],
                name=str(item["name"]).replace("|", "\\|"),
                score=item["score"],
                conf=item["confidence"],
                fit=fit.get("score", "?"),
                scope=scope.get("in_scope_assets", 0),
                bounty="yes" if "bounties offered" in reasons.get("payout_signal", "") else "no/unclear",
                safe="yes" if "gold-standard" in reasons.get("safe_harbor", "") else "no/unclear",
                flags=", ".join(item.get("flags") or []) or "—",
            )
        )
    lines += ["", "## Why each shortlisted program", ""]
    for item in ranked:
        fit = fits.get(item["handle"], {})
        reasons = item.get("component_reasons") or {}
        lines += [
            f"### `{item['handle']}` — {item['name']}",
            "",
            f"- Score: **{item['score']}** ({item['confidence']} confidence)",
            f"- Web fit: **{fit.get('score', '?')}** — {fit.get('reason', 'unknown')}",
            f"- Scope: {reasons.get('scope_breadth', 'unknown')}",
            f"- Payout: {reasons.get('payout_signal', 'unknown')}",
            f"- Safe harbor: {reasons.get('safe_harbor', 'unknown')}",
            f"- Triage: {reasons.get('triage', 'unknown')}",
            f"- Submission: {reasons.get('submission_state', 'unknown')}",
            f"- Competition: {reasons.get('competition_proxy', 'unknown')}",
            f"- Missing signals: {', '.join(item.get('missing_signals') or []) or 'none'}",
            "",
        ]
    lines += [
        "## Next step",
        "",
        "Pick one handle, then run `/target <handle>`. The target builder will show the",
        "exact scope and operator-confirmation items; no recon starts until you approve.",
        "",
    ]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pages", type=int, default=5, help="program pages to fetch (100 each)")
    parser.add_argument("--page-size", type=int, default=100)
    parser.add_argument("--scope-top", type=int, default=15, help="candidates to fetch scopes for")
    parser.add_argument("--scope-pages", type=int, default=2)
    parser.add_argument("--top", type=int, default=10)
    parser.add_argument("--include-private", action="store_true")
    parser.add_argument("--output-dir", default="engagement/programs")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    if not 1 <= args.pages <= 100:
        print("error: --pages must be 1-100", file=sys.stderr)
        return 2
    if not 1 <= args.scope_top <= 100:
        print("error: --scope-top must be 1-100", file=sys.stderr)
        return 2
    if not 1 <= args.scope_pages <= 20:
        print("error: --scope-pages must be 1-20", file=sys.stderr)
        return 2

    try:
        programs = fetch_programs(args.pages, args.page_size)
    except h1.HackerOneError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    if not programs:
        print("error: no HackerOne programs are visible to this account", file=sys.stderr)
        return 1

    records = fetch_records(programs, args.scope_top, args.scope_pages)
    result = program_score.rank_programs(
        records, top=args.top, allow_private=args.include_private
    )
    fits = {
        record["program"]["handle"]: framework_fit(record["program"], record["structured_scopes"])
        for record in records
        if record["program"].get("handle")
    }
    fetched_at = _now()
    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    payload = {
        "schema": "program-shortlist/v1",
        "tool": f"tools/program_discovery.py v{TOOL_VERSION}",
        "generated_at": fetched_at,
        "source": "HackerOne Hacker API",
        "count": result["count"],
        "ranked": result,
        "framework_fit": fits,
        "disclaimer": program_score.DISCLAIMER,
        "not_authorization": True,
    }
    json_path = output_dir / "shortlist.json"
    md_path = output_dir / "shortlist.md"
    json_path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    md_path.write_text(render_markdown(result, fits, fetched_at), encoding="utf-8")
    summary = {
        "ok": True,
        "generated_at": fetched_at,
        "programs_seen": result["count"],
        "scored": result["scored"],
        "rankable": result["rankable"],
        "shortlist": result["shortlist"],
        "json": str(json_path),
        "markdown": str(md_path),
        "top": [
            {
                "handle": item["handle"],
                "name": item["name"],
                "score": item["score"],
                "confidence": item["confidence"],
                "fit": fits.get(item["handle"], {}).get("score"),
                "flags": item["flags"],
            }
            for item in result["programs"] if item["rankable"]
        ][: args.top],
        "disclaimer": program_score.DISCLAIMER,
    }
    if args.json:
        print(json.dumps(summary, indent=2))
    else:
        print(f"programs seen: {result['count']} | scored: {result['scored']} | rankable: {result['rankable']}")
        for item in summary["top"]:
            print(f"  {item['score']:>5} fit={item['fit']!s:>3} {item['handle']:<24} {item['name']}")
        print(f"shortlist: {md_path}")
        print("pick one handle, then run /target <handle>; no recon starts before approval")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
