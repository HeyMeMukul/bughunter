from __future__ import annotations

import importlib.util
import json
import os
import stat
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "tools"
MODULE_PATH = TOOLS / "secret_output.py"
TOKEN = "ghp_" + "A" * 36


def _load():
    import sys

    if str(TOOLS) not in sys.path:
        sys.path.insert(0, str(TOOLS))
    spec = importlib.util.spec_from_file_location("secret_output", MODULE_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


so = _load()


def test_masks_raw_and_writes_0600(tmp_path):
    source = tmp_path / "truffle.jsonl"
    source.write_text(
        json.dumps({"Raw": TOKEN, "DetectorName": "Github"}) + "\n"
        + "not-json diagnostic line\n",
        encoding="utf-8",
    )
    result = so.process(source)
    assert result["findings"] == 1
    assert stat.S_IMODE(source.stat().st_mode) == 0o600
    text = source.read_text(encoding="utf-8")
    assert "ghp_" in text
    assert TOKEN not in text
    assert "[REDACTED]" in text
    assert "not-json diagnostic line" in text
    item = json.loads(text.splitlines()[0])
    assert item["masked"] != TOKEN
    assert len(item["sha256"]) == 64


def test_optional_raw_copy_is_private(tmp_path):
    source = tmp_path / "truffle.jsonl"
    raw = tmp_path / "raw.jsonl"
    source.write_text(json.dumps({"Raw": TOKEN, "DetectorName": "Github"}) + "\n", encoding="utf-8")
    result = so.process(source, raw)
    assert result["raw_path"] == str(raw)
    assert stat.S_IMODE(raw.stat().st_mode) == 0o600
    assert TOKEN in raw.read_text(encoding="utf-8")
    assert TOKEN not in source.read_text(encoding="utf-8")


def test_missing_input_reports_error_without_writing(tmp_path):
    missing = tmp_path / "missing.jsonl"
    result = so.process(missing)
    assert result == {"ok": False, "error": "input not found", "findings": 0}
    assert not missing.exists()


def test_empty_input_branch_is_0600(tmp_path):
    source = tmp_path / "truffle.jsonl"
    source.write_text("", encoding="utf-8")
    os.chmod(source, 0o644)
    result = so.process(source)
    assert result["ok"] is True
    assert result["findings"] == 0
    assert stat.S_IMODE(source.stat().st_mode) == 0o600


def test_non_json_only_input_branch_is_0600(tmp_path):
    source = tmp_path / "truffle.jsonl"
    source.write_text("diagnostic without json\n", encoding="utf-8")
    os.chmod(source, 0o644)
    so.process(source)
    assert stat.S_IMODE(source.stat().st_mode) == 0o600
    assert "diagnostic without json" in source.read_text(encoding="utf-8")


def test_existing_loose_mode_is_tightened(tmp_path):
    source = tmp_path / "truffle.jsonl"
    source.write_text(json.dumps({"Raw": TOKEN}) + "\n", encoding="utf-8")
    os.chmod(source, 0o644)
    so.process(source)
    assert stat.S_IMODE(source.stat().st_mode) == 0o600


def test_raw_copy_in_new_directory_is_private(tmp_path):
    source = tmp_path / "truffle.jsonl"
    source.write_text(json.dumps({"Raw": TOKEN}) + "\n", encoding="utf-8")
    raw = tmp_path / "nested" / "raw.jsonl"
    so.process(source, raw)
    assert stat.S_IMODE(raw.stat().st_mode) == 0o600
    assert stat.S_IMODE(raw.parent.stat().st_mode) == 0o700


def test_scanner_locks_down_directory_and_every_output():
    script = (ROOT / "tools" / "secret_scanner.sh").read_text(encoding="utf-8")
    assert "umask 077" in script
    assert 'chmod 700 "$OUTPUT_DIR"' in script
    for artifact in (
        "$DORK_RESULTS",
        "$TRUFFLEHOG_RESULTS",
        "$GITLEAKS_RESULTS",
        "$OUTPUT_DIR/secrets_trufflehog_mask_summary.json",
        "$OUTPUT_DIR/secrets_trufflehog_raw.jsonl",
        "$OUTPUT_DIR/secrets_summary.txt",
    ):
        assert f"chmod 600" in script, "scanner must chmod secret artifacts 0600"
        assert artifact in script
    assert script.count("chmod 600") >= 6
