#!/usr/bin/env python3
"""Filter a target list through scope_guard and emit an auditable report.

Used by nuclei_runner.sh so a multi-target scan cannot include an asset that the
program profile does not authorize.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOLS_DIR = Path(__file__).resolve().parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import scope_guard  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", required=True)
    parser.add_argument("--input", required=True, help="targets file, one URL per line")
    parser.add_argument("--output", required=True, help="in-scope targets file")
    parser.add_argument("--report", help="optional JSON report path")
    parser.add_argument("--max-policy-age-days", type=int, default=30)
    args = parser.parse_args(argv)

    profile = scope_guard.load_profile(Path(args.profile))
    input_path = Path(args.input)
    if not input_path.is_file():
        print(f"error: targets file not found: {input_path}", file=sys.stderr)
        return 2
    kept = []
    denied = []
    for line in input_path.read_text(encoding="utf-8", errors="replace").splitlines():
        url = line.strip()
        if not url or url.startswith("#"):
            continue
        decision = scope_guard.evaluate(
            profile, url, max_policy_age_days=args.max_policy_age_days
        )
        if decision["in_scope"]:
            kept.append(url)
        else:
            denied.append({"url": url, "reasons": decision["reasons"], "decision_id": decision["decision_id"]})
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text("\n".join(kept) + ("\n" if kept else ""), encoding="utf-8")
    report = {
        "ok": True,
        "profile": args.profile,
        "input": str(input_path),
        "in_scope": len(kept),
        "denied": len(denied),
        "denied_items": denied,
        "output": str(output),
    }
    if args.report:
        Path(args.report).write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0 if kept else 1


if __name__ == "__main__":
    raise SystemExit(main())
