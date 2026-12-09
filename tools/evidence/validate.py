#!/usr/bin/env python3
"""Validate an evidence bundle: schema, hashes, redaction, and required artifacts."""
from __future__ import annotations

import sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


import json
from pathlib import Path

from tools.evidence.hash_manifest import verify_manifest
from tools.evidence.redact import scan

SCHEMA_PATH = Path(__file__).resolve().parents[2] / "schemas" / "evidence-manifest.schema.json"


def validate_bundle(bundle_dir: Path) -> dict:
    bundle_dir = Path(bundle_dir)
    errors: list[str] = []
    warnings: list[str] = []
    verification = verify_manifest(bundle_dir)
    errors.extend(verification["errors"])
    warnings.extend(verification["warnings"])
    manifest = verification.get("manifest")
    if not manifest:
        return {"ok": False, "errors": errors or ["manifest missing"], "warnings": warnings, "manifest": None}

    try:
        import jsonschema
        schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
        jsonschema.validate(manifest, schema)
    except ImportError:
        warnings.append("jsonschema not installed; schema validation skipped")
    except Exception as exc:  # noqa: BLE001
        errors.append(f"manifest schema invalid: {exc}")

    if not manifest.get("controlled_data_only"):
        errors.append("evidence was not marked controlled_data_only")
    if manifest.get("redaction_status") == "failed":
        errors.append("manifest redaction status is failed")

    entries = manifest.get("entries", [])
    kinds = {entry.get("type") for entry in entries}
    if "request" not in kinds:
        errors.append("no request artifact")
    if "response" not in kinds:
        errors.append("no response artifact")

    for entry in entries:
        path = bundle_dir / entry["file"]
        if not path.exists():
            continue
        if entry.get("type") in {"request", "response", "browser-state", "note", "replay", "oracle-result"}:
            text = path.read_text(encoding="utf-8", errors="replace")
            findings = scan(text)
            if findings:
                errors.append(f"unredacted sensitive content in {entry['file']}: {sorted({f['type'] for f in findings})}")

    return {
        "ok": not errors,
        "errors": sorted(set(errors)),
        "warnings": sorted(set(warnings)),
        "manifest": manifest,
        "evidence_hash": manifest.get("evidence_hash"),
    }


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Validate an evidence bundle")
    parser.add_argument("bundle_dir")
    args = parser.parse_args(argv)
    result = validate_bundle(Path(args.bundle_dir))
    print(json.dumps(result, indent=2))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
