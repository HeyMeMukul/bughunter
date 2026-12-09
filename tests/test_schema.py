from __future__ import annotations

import json
from pathlib import Path

import jsonschema
import pytest


ROOT = Path(__file__).resolve().parents[1]


def test_schemas_are_valid():
    for path in sorted((ROOT / "schemas").glob("*.json")):
        jsonschema.Draft202012Validator.check_schema(json.loads(path.read_text()))


def test_fixture_matches_finding_schema(finding):
    schema = json.loads((ROOT / "schemas" / "finding.schema.json").read_text())
    jsonschema.validate(finding, schema)


def test_fixture_manifest_matches_schema(fixture_dir):
    schema = json.loads((ROOT / "schemas" / "evidence-manifest.schema.json").read_text())
    manifest = json.loads((fixture_dir / "evidence" / "manifest.json").read_text())
    jsonschema.validate(manifest, schema)


def test_engagement_coverage_matches_schema():
    coverage_path = ROOT / "engagement" / "coverage.json"
    if not coverage_path.exists():
        pytest.skip("engagement/coverage.json not present (clean CI checkout)")
    schema = json.loads((ROOT / "schemas" / "coverage-ledger.schema.json").read_text())
    coverage = json.loads(coverage_path.read_text())
    jsonschema.validate(coverage, schema)
