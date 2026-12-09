from __future__ import annotations

import importlib.util
import json
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "tools"
MODULE_PATH = TOOLS / "scope_filter.py"


def _load():
    import sys

    if str(TOOLS) not in sys.path:
        sys.path.insert(0, str(TOOLS))
    spec = importlib.util.spec_from_file_location("scope_filter", MODULE_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


sf = _load()


def _profile(tmp_path: Path) -> Path:
    profile = {
        "program": "test",
        "policy_fetched_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "in_scope": ["https://app.example.com/*"],
        "out_of_scope": ["https://admin.app.example.com/*"],
        "known_issue_urls": [],
        "known_patterns": [],
        "accepted_patterns": [],
        "rejected_patterns": [],
        "triage_preferences": [],
        "rate_limits": {},
        "required_headers": [],
    }
    path = tmp_path / "profile.json"
    path.write_text(json.dumps(profile), encoding="utf-8")
    return path


def test_filters_to_in_scope_targets(tmp_path, capsys):
    profile = _profile(tmp_path)
    targets = tmp_path / "targets.txt"
    targets.write_text(
        "https://app.example.com/api\n"
        "https://admin.app.example.com/\n"
        "https://other.example.net/\n"
        "# comment\n",
        encoding="utf-8",
    )
    out = tmp_path / "in-scope.txt"
    report = tmp_path / "report.json"
    assert sf.main([
        "--profile", str(profile), "--input", str(targets), "--output", str(out),
        "--report", str(report),
    ]) == 0
    assert out.read_text(encoding="utf-8").strip() == "https://app.example.com/api"
    payload = json.loads(report.read_text(encoding="utf-8"))
    assert payload["in_scope"] == 1
    assert payload["denied"] == 2
    assert "admin.app.example.com" in json.dumps(payload["denied_items"])


def test_all_denied_returns_nonzero(tmp_path):
    profile = _profile(tmp_path)
    targets = tmp_path / "targets.txt"
    targets.write_text("https://other.example.net/\n", encoding="utf-8")
    out = tmp_path / "in-scope.txt"
    assert sf.main(["--profile", str(profile), "--input", str(targets), "--output", str(out)]) == 1
    assert out.read_text(encoding="utf-8") == ""


def test_missing_targets_file_is_usage_error(tmp_path):
    profile = _profile(tmp_path)
    assert sf.main([
        "--profile", str(profile), "--input", str(tmp_path / "missing.txt"),
        "--output", str(tmp_path / "out.txt"),
    ]) == 2
