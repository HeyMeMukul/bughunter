#!/usr/bin/env python3
"""Capture a redacted, hash-manifested evidence bundle from raw request/response files."""
from __future__ import annotations

import sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


import json
import shutil
from pathlib import Path

from tools.evidence.hash_manifest import build_manifest
from tools.evidence.redact import redact


def _next_index(bundle_dir: Path) -> int:
    existing = list(bundle_dir.glob("request-*.raw")) if bundle_dir.exists() else []
    return len(existing) + 1


def capture(
    bundle_dir: Path,
    finding_id: str,
    target: str,
    program: str,
    policy_version: str,
    account_roles: list[str],
    request_path: Path,
    response_path: Path,
    purpose: str,
    oracle_result_path: Path | None = None,
    replay_script_path: Path | None = None,
    controlled_data_only: bool = True,
) -> dict:
    bundle_dir = Path(bundle_dir)
    bundle_dir.mkdir(parents=True, exist_ok=True)
    index = _next_index(bundle_dir)
    request_name = f"request-{index:03d}.raw"
    response_name = f"response-{index:03d}.raw"
    request_result = redact(Path(request_path).read_text(encoding="utf-8", errors="replace"))
    response_result = redact(Path(response_path).read_text(encoding="utf-8", errors="replace"))
    if request_result.status == "failed" or response_result.status == "failed":
        raise SystemExit("redaction failed; refusing to write evidence")
    (bundle_dir / request_name).write_text(request_result.text, encoding="utf-8")
    (bundle_dir / response_name).write_text(response_result.text, encoding="utf-8")

    statuses = [request_result.status, response_result.status]
    if oracle_result_path:
        raw = Path(oracle_result_path).read_text(encoding="utf-8", errors="replace")
        result = redact(raw)
        if result.status == "failed":
            raise SystemExit("oracle result redaction failed")
        (bundle_dir / f"oracle-result-{index:03d}.json").write_text(result.text, encoding="utf-8")
        statuses.append(result.status)
    if replay_script_path:
        raw = Path(replay_script_path).read_text(encoding="utf-8", errors="replace")
        result = redact(raw)
        if result.status == "failed":
            raise SystemExit("replay script redaction failed")
        (bundle_dir / f"replay-{index:03d}.py").write_text(result.text, encoding="utf-8")
        statuses.append(result.status)

    note = (
        f"# Evidence note {index:03d}\n\n"
        f"- finding: {finding_id}\n- purpose: {purpose}\n"
        f"- accounts: {', '.join(account_roles)}\n"
        f"- controlled_data_only: {controlled_data_only}\n"
        f"- redaction_findings: request={len(request_result.findings)}, response={len(response_result.findings)}\n"
    )
    (bundle_dir / f"note-{index:03d}.md").write_text(note, encoding="utf-8")

    redaction_status = "redacted" if any(s != "clean" for s in statuses) else "clean"
    manifest = build_manifest(
        bundle_dir=bundle_dir,
        finding_id=finding_id,
        target=target,
        program=program,
        policy_version=policy_version,
        account_roles=account_roles,
        controlled_data_only=controlled_data_only,
        redaction_status=redaction_status,
        purposes={request_name: purpose, response_name: purpose},
    )
    return {"bundle": str(bundle_dir), "manifest": manifest}


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Capture a redacted evidence bundle")
    parser.add_argument("--bundle-dir", required=True)
    parser.add_argument("--finding", required=True)
    parser.add_argument("--target", required=True)
    parser.add_argument("--program", required=True)
    parser.add_argument("--policy-version", required=True)
    parser.add_argument("--account-role", action="append", default=[])
    parser.add_argument("--request", required=True)
    parser.add_argument("--response", required=True)
    parser.add_argument("--purpose", required=True)
    parser.add_argument("--oracle-result")
    parser.add_argument("--replay-script")
    parser.add_argument("--controlled-data-only", action="store_true", default=True)
    args = parser.parse_args(argv)
    result = capture(
        Path(args.bundle_dir), args.finding, args.target, args.program,
        args.policy_version, args.account_role, Path(args.request), Path(args.response),
        args.purpose,
        Path(args.oracle_result) if args.oracle_result else None,
        Path(args.replay_script) if args.replay_script else None,
        args.controlled_data_only,
    )
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
