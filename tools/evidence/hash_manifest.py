#!/usr/bin/env python3
"""Create and verify immutable evidence manifests."""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

TYPE_BY_PREFIX = {
    "request": "request",
    "response": "response",
    "browser-state": "browser-state",
    "screenshot": "screenshot",
    "oracle-result": "oracle-result",
    "replay": "replay",
    "note": "note",
}


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def _entry_type(path: Path) -> str:
    name = path.name.lower()
    for prefix, kind in TYPE_BY_PREFIX.items():
        if name.startswith(prefix):
            return kind
    return "other"


def _is_evidence_file(path: Path) -> bool:
    return path.is_file() and path.name != "manifest.json" and not path.name.startswith(".")


def build_manifest(
    bundle_dir: Path,
    finding_id: str,
    target: str,
    program: str,
    policy_version: str,
    account_roles: list[str],
    controlled_data_only: bool = True,
    redaction_status: str = "clean",
    purposes: dict[str, str] | None = None,
) -> dict:
    bundle_dir = Path(bundle_dir)
    bundle_dir.mkdir(parents=True, exist_ok=True)
    purposes = purposes or {}
    entries = []
    for path in sorted(bundle_dir.rglob("*")):
        if not _is_evidence_file(path):
            continue
        data = path.read_bytes()
        rel = str(path.relative_to(bundle_dir)).replace("\\", "/")
        entries.append({
            "file": rel,
            "sha256": sha256_bytes(data),
            "bytes": len(data),
            "type": _entry_type(path),
            "redaction_status": "clean" if redaction_status == "clean" else "redacted",
            "purpose": purposes.get(rel, ""),
        })
    if not entries:
        raise ValueError(f"no evidence files in {bundle_dir}")
    evidence_hash = sha256_bytes(
        json.dumps([(e["file"], e["sha256"]) for e in entries], sort_keys=True).encode()
    )
    manifest = {
        "schema_version": "1.0.0",
        "bundle_id": bundle_dir.name,
        "finding_id": finding_id,
        "created_at": utc_now(),
        "target": target,
        "program": program,
        "policy_version": policy_version,
        "account_roles": account_roles,
        "controlled_data_only": controlled_data_only,
        "redaction_status": redaction_status,
        "evidence_hash": evidence_hash,
        "entries": entries,
    }
    (bundle_dir / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return manifest


def verify_manifest(bundle_dir: Path) -> dict:
    bundle_dir = Path(bundle_dir)
    manifest_path = bundle_dir / "manifest.json"
    if not manifest_path.exists():
        return {"ok": False, "errors": ["manifest.json missing"], "manifest": None}
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    errors = []
    warnings = []
    listed = set()
    for entry in manifest.get("entries", []):
        rel = entry.get("file", "")
        listed.add(rel)
        path = bundle_dir / rel
        if not path.exists():
            errors.append(f"missing evidence file: {rel}")
            continue
        actual = sha256_file(path)
        if actual != entry.get("sha256"):
            errors.append(f"hash mismatch: {rel}")
    for path in bundle_dir.rglob("*"):
        if _is_evidence_file(path):
            rel = str(path.relative_to(bundle_dir)).replace("\\", "/")
            if rel not in listed:
                warnings.append(f"unlisted evidence file: {rel}")
    expected_hash = sha256_bytes(
        json.dumps([(e["file"], e["sha256"]) for e in manifest.get("entries", [])], sort_keys=True).encode()
    )
    if manifest.get("evidence_hash") != expected_hash:
        errors.append("manifest evidence_hash mismatch")
    return {"ok": not errors, "errors": errors, "warnings": warnings, "manifest": manifest}


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Build or verify an evidence manifest")
    sub = parser.add_subparsers(dest="command", required=True)
    build = sub.add_parser("build")
    build.add_argument("bundle_dir")
    build.add_argument("--finding", required=True)
    build.add_argument("--target", required=True)
    build.add_argument("--program", required=True)
    build.add_argument("--policy-version", required=True)
    build.add_argument("--account-role", action="append", default=[])
    build.add_argument("--controlled-data-only", action="store_true", default=True)
    verify = sub.add_parser("verify")
    verify.add_argument("bundle_dir")
    args = parser.parse_args(argv)
    if args.command == "build":
        print(json.dumps(build_manifest(
            Path(args.bundle_dir), args.finding, args.target, args.program,
            args.policy_version, args.account_role, args.controlled_data_only,
        ), indent=2))
        return 0
    result = verify_manifest(Path(args.bundle_dir))
    print(json.dumps(result, indent=2))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
