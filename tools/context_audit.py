#!/usr/bin/env python3
"""
Context Audit — report the static size of the framework's prompt and skill files.

This is a measurement tool, not a gate or a routing decision. It answers one
question: how much material does a Lead or Worker session pull in before it does
any work? Token counts are rough estimates (UTF-8 bytes / 4); they are useful for
comparing files and spotting an oversized reading list, not for billing.

Usage:
    python3 tools/context_audit.py
    python3 tools/context_audit.py --json
    python3 tools/context_audit.py --resume
    python3 tools/context_audit.py --check

Exit codes:
    0  report produced (and under the --check limit, when used)
    1  --check was used and the /resume reading list exceeds the limit
    2  usage or path error
"""

from __future__ import annotations

import argparse
import json
import math
import sys
from pathlib import Path

FRAMEWORK_ROOT = Path(__file__).resolve().parent.parent

# Files the current opencode.json /resume command asks the Lead to read.
RESUME_FILES = [
    "master_prompt.md",
    "lead_prompt.md",
    "target_prompt.md",
    "methodology.md",
    "bug_bounty_master_methodology_lean.md",
    "phases/PHASE_ARCHITECTURE.md",
    "state.json",
]

# Files the Lead needs for a normal planning turn.
LEAD_FILES = [
    "lead_prompt.md",
    "master_prompt.md",
    "target_prompt.md",
    "AGENTS.md",
    "state.json",
]

# Static framework documents tracked separately from prompt files.
FRAMEWORK_FILES = [
    "AGENTS.md",
    "README.md",
    "methodology.md",
]

# A conservative starting-context ceiling. This is not a model limit and is not
# enforced anywhere else; it only labels a reading list as too large to start with.
DEFAULT_RESUME_LIMIT_TOKENS = 32_000

COMPACT_RESUME_INSTRUCTION = (
    "Read state.json and the current phase index first. Read the active task file "
    "and ONE skill SUMMARY.md only after choosing the next task. Do not read "
    "lead_prompt.md, worker_prompt.md, methodology.md, the lean methodology, or "
    "every skill on resume; open a full SKILL.md only when its summary is not enough."
)


def estimate_tokens(text: str) -> int:
    """Rough token estimate: one token per four UTF-8 characters, rounded up."""
    if not text:
        return 0
    return max(1, math.ceil(len(text) / 4))


def measure_file(root: Path, rel_path: str) -> dict:
    path = root / rel_path
    entry = {"path": rel_path, "exists": path.is_file()}
    if not entry["exists"]:
        entry.update({"bytes": 0, "chars": 0, "estimated_tokens": 0})
        return entry
    try:
        data = path.read_bytes()
        text = data.decode("utf-8", errors="replace")
    except OSError as exc:
        entry.update({"exists": False, "error": str(exc), "bytes": 0, "chars": 0, "estimated_tokens": 0})
        return entry
    entry.update(
        {
            "bytes": len(data),
            "chars": len(text),
            "estimated_tokens": estimate_tokens(text),
        }
    )
    return entry


def _total(files: list[dict]) -> int:
    return sum(item.get("estimated_tokens", 0) for item in files)


def audit_skills(root: Path) -> dict:
    skills_dir = root / "skills"
    rows = []
    missing = []
    if not skills_dir.is_dir():
        return {
            "count": 0,
            "with_summary": 0,
            "missing_summary": [],
            "files": [],
            "estimated_tokens": 0,
            "summary_estimated_tokens": 0,
        }
    for skill_dir in sorted(p for p in skills_dir.iterdir() if p.is_dir()):
        skill_file = skill_dir / "SKILL.md"
        if not skill_file.is_file():
            continue
        summary_file = skill_dir / "SUMMARY.md"
        skill_size = skill_file.stat().st_size
        summary_size = summary_file.stat().st_size if summary_file.is_file() else 0
        row = {
            "name": skill_dir.name,
            "skill_bytes": skill_size,
            "skill_estimated_tokens": max(1, math.ceil(skill_size / 4)) if skill_size else 0,
            "has_summary": summary_file.is_file(),
            "summary_bytes": summary_size,
            "summary_estimated_tokens": max(1, math.ceil(summary_size / 4)) if summary_size else 0,
        }
        rows.append(row)
        if not row["has_summary"]:
            missing.append(skill_dir.name)
    rows.sort(key=lambda item: item["skill_estimated_tokens"], reverse=True)
    return {
        "count": len(rows),
        "with_summary": sum(1 for row in rows if row["has_summary"]),
        "missing_summary": missing,
        "files": rows,
        "estimated_tokens": sum(row["skill_estimated_tokens"] for row in rows),
        "summary_estimated_tokens": sum(row["summary_estimated_tokens"] for row in rows),
    }


def build_report(root: Path, resume_limit: int = DEFAULT_RESUME_LIMIT_TOKENS) -> dict:
    resume = [measure_file(root, rel) for rel in RESUME_FILES]
    resume_tokens = _total(resume)
    lead = [measure_file(root, rel) for rel in LEAD_FILES]
    framework = [measure_file(root, rel) for rel in FRAMEWORK_FILES]
    skills = audit_skills(root)
    return {
        "root": str(root),
        "method": "estimated_tokens = ceil(utf8_chars / 4); approximate only",
        "files": framework,
        "lead_startup": {
            "files": lead,
            "estimated_tokens": _total(lead),
        },
        "resume": {
            "files": resume,
            "estimated_tokens": resume_tokens,
            "limit_tokens": resume_limit,
            "over_limit": resume_tokens > resume_limit,
            "excess_tokens": max(0, resume_tokens - resume_limit),
            "compact_instruction": COMPACT_RESUME_INSTRUCTION,
        },
        "skills": skills,
    }


def _print_file_table(title: str, files: list[dict]) -> None:
    print(title)
    for item in files:
        if item["exists"]:
            print(
                f"  {item['path']:<48} {item['bytes']:>9,} B  ~{item['estimated_tokens']:>7,} tokens"
            )
        else:
            print(f"  {item['path']:<48} {'missing':>11}")


def print_human(report: dict) -> None:
    print("Context audit — static file size only; no traffic, no model calls")
    print(f"Root: {report['root']}")
    print()
    _print_file_table("Framework documents:", report["files"])
    print()
    _print_file_table("Lead startup (lead/master/target/AGENTS/state):", report["lead_startup"]["files"])
    print(f"  {'TOTAL':<48} {'':>11}   ~{report['lead_startup']['estimated_tokens']:>7,} tokens")
    print()
    print("Current /resume reading list:")
    _print_file_table("", report["resume"]["files"])
    resume = report["resume"]
    print(
        f"  {'TOTAL':<48} {'':>11}   ~{resume['estimated_tokens']:>7,} tokens"
        f"  (ceiling ~{resume['limit_tokens']:,})"
    )
    if resume["over_limit"]:
        print(
            f"  OVER LIMIT by ~{resume['excess_tokens']:,} tokens. "
            "Replace the reading list with the compact instruction below."
        )
        print(f"  Compact: {resume['compact_instruction']}")
    else:
        print("  Within the recommended starting-context ceiling.")
    print()
    skills = report["skills"]
    print(
        f"Skills: {skills['count']} SKILL.md files, "
        f"{skills['with_summary']} with SUMMARY.md, "
        f"{len(skills['missing_summary'])} missing a summary"
    )
    print(f"  All SKILL.md files:    ~{skills['estimated_tokens']:,} tokens")
    print(f"  Existing summaries:    ~{skills['summary_estimated_tokens']:,} tokens")
    if skills["missing_summary"]:
        print(f"  Missing summaries ({len(skills['missing_summary'])}): {', '.join(skills['missing_summary'])}")
    print()
    print("Context sizes are estimates, not usage measurements.")


def print_resume_instruction() -> None:
    print("Compact /resume replacement (paste into the Lead session):")
    print()
    print(COMPACT_RESUME_INSTRUCTION)
    print()
    print("Reading list: state.json, engagement/programs/<handle>.json (freshness check).")
    print("Then: the active task file and one skill SUMMARY.md for the selected task.")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Report static context sizes for framework prompt and skill files")
    parser.add_argument("--root", default=str(FRAMEWORK_ROOT), help="Framework root (default: repo root)")
    parser.add_argument("--json", action="store_true", help="Machine-readable output")
    parser.add_argument("--resume", action="store_true", help="Print the compact /resume instruction and exit")
    parser.add_argument(
        "--limit",
        type=int,
        default=DEFAULT_RESUME_LIMIT_TOKENS,
        help=f"Recommended starting-context ceiling in estimated tokens (default: {DEFAULT_RESUME_LIMIT_TOKENS})",
    )
    parser.add_argument("--check", action="store_true", help="Exit 1 when the /resume list exceeds --limit")
    args = parser.parse_args(argv)

    root = Path(args.root).expanduser()
    if not root.is_dir():
        print(f"[ERROR] root is not a directory: {root}", file=sys.stderr)
        return 2
    if args.limit <= 0:
        print("[ERROR] --limit must be positive", file=sys.stderr)
        return 2

    if args.resume:
        print_resume_instruction()
        return 0

    report = build_report(root.resolve(), resume_limit=args.limit)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print_human(report)

    if args.check and report["resume"]["over_limit"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
