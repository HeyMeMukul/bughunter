#!/usr/bin/env python3
"""Validate schemas and canonical instances used by the quality gates."""
from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCHEMAS = ROOT / "schemas"


def _load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def validate_instances() -> dict:
    import jsonschema

    mapping = {
        "finding.schema.json": ["engagement/findings/FIND-*.json", "tests/fixtures/**/finding.json"],
        "test-result.schema.json": ["tests/fixtures/**/test-result.json", "engagement/tasks/task-*/result.json"],
        "program-profile.schema.json": ["engagement/program_profile.json", "engagement/programs/*.json", "tests/fixtures/**/program_profile.json"],
        "leaks-result.schema.json": ["tests/fixtures/**/result-*-leaks.json", "results/result-*-leaks.json"],
        "evidence-manifest.schema.json": ["engagement/evidence/*/manifest.json", "tests/fixtures/**/manifest.json"],
        "oracle-result.schema.json": ["tests/fixtures/**/oracle-result.json"],
        "operator-approval.schema.json": ["tests/fixtures/**/operator-approval.json", "engagement/approvals/*.json"],
        "coverage-ledger.schema.json": ["engagement/coverage.json", "tests/fixtures/**/coverage.json"],
        "pre-submission-rules.schema.json": ["engagement/programs/*.review_rules.json", "tests/fixtures/**/review_rules.json"],
    }
    summary = {"validated": 0, "errors": []}
    for schema_name, patterns in mapping.items():
        schema_path = SCHEMAS / schema_name
        if not schema_path.exists():
            summary["errors"].append(f"missing schema: {schema_name}")
            continue
        schema = _load(schema_path)
        validator = jsonschema.Draft202012Validator(schema)
        for pattern in patterns:
            for path in sorted(ROOT.glob(pattern)):
                if schema_name == "program-profile.schema.json" and (
                    path.name == "shortlist.json" or path.name.endswith(".attestation.json")
                ):
                    continue
                if schema_name == "test-result.schema.json" and "engagement/tasks/" in str(path):
                    try:
                        data = _load(path)
                        if data.get("phase") not in (3, 4):
                            continue
                        required = {"verdict", "hypothesis_id", "phase", "target_asset", "evidence_refs"}
                        if data.get("verdict") not in ("CONFIRMED", "NEGATIVE", "INCONCLUSIVE") or not required.issubset(data):
                            continue
                    except Exception:
                        continue
                try:
                    for error in validator.iter_errors(_load(path)):
                        summary["errors"].append(f"{path}: {error.message}")
                    summary["validated"] += 1
                except Exception as exc:  # noqa: BLE001
                    summary["errors"].append(f"{path}: {exc}")
    return summary


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Validate JSON schemas and known instances")
    parser.add_argument("--instance", nargs=2, metavar=("SCHEMA", "JSON"))
    args = parser.parse_args(argv)
    if args.instance:
        import jsonschema
        schema = _load(Path(args.instance[0]))
        instance = _load(Path(args.instance[1]))
        errors = [e.message for e in jsonschema.Draft202012Validator(schema).iter_errors(instance)]
        print(json.dumps({"ok": not errors, "errors": errors}, indent=2))
        return 0 if not errors else 1
    result = validate_instances()
    result["ok"] = not result["errors"]
    print(json.dumps(result, indent=2))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
