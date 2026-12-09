from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "tools"
MODULE_PATH = TOOLS / "result_quality_gate.py"
FIXTURE = ROOT / "tests" / "fixtures" / "leaks_result" / "result-001-leaks.json"


def _load():
    import sys

    if str(TOOLS) not in sys.path:
        sys.path.insert(0, str(TOOLS))
    spec = importlib.util.spec_from_file_location("result_quality_gate", MODULE_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


rq = _load()


def test_leaks_fixture_passes_schema():
    gate = rq.check_typed_result(FIXTURE)
    assert gate.errors == []
    assert gate.passed is True


def test_leaks_artifact_hash_is_checked(tmp_path):
    artifact = tmp_path / "endpoints.txt"
    artifact.write_text("/api/v1/users\n", encoding="utf-8")
    payload = json.loads(FIXTURE.read_text(encoding="utf-8"))
    payload["artifacts"] = [{
        "path": str(artifact),
        "sha256": hashlib.sha256(artifact.read_bytes()).hexdigest(),
        "description": "endpoint list",
    }]
    result = tmp_path / "result-002-leaks.json"
    result.write_text(json.dumps(payload), encoding="utf-8")
    assert rq.check_typed_result(result).passed is True

    artifact.write_text("tampered\n", encoding="utf-8")
    gate = rq.check_typed_result(result)
    assert gate.passed is False
    assert any("hash mismatch" in error for error in gate.errors)


def test_leaks_result_rejects_unknown_lead_kind(tmp_path):
    payload = json.loads(FIXTURE.read_text(encoding="utf-8"))
    payload["leads"][0]["kind"] = "not-a-kind"
    result = tmp_path / "result-003-leaks.json"
    result.write_text(json.dumps(payload), encoding="utf-8")
    gate = rq.check_typed_result(result)
    assert gate.passed is False
    assert any("schema:" in error for error in gate.errors)
