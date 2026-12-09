from __future__ import annotations

import importlib.util
import json
import os
import stat
from datetime import datetime, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "tools"
MODULE_PATH = TOOLS / "cdp_browser.py"


def _load():
    import sys

    if str(TOOLS) not in sys.path:
        sys.path.insert(0, str(TOOLS))
    spec = importlib.util.spec_from_file_location("cdp_browser", MODULE_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


cdp = _load()


def _profile(tmp_path: Path) -> Path:
    profile = {
        "program": "test",
        "policy_fetched_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "in_scope": ["https://app.example.com/*"],
        "out_of_scope": [],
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


def test_navigation_without_profile_fails_closed():
    with pytest.raises(SystemExit, match="--profile is required"):
        cdp.enforce_scope("https://app.example.com/", None, False)


def test_navigation_out_of_scope_fails(tmp_path):
    with pytest.raises(SystemExit, match="scope_guard denied"):
        cdp.enforce_scope("https://evil.example.net/", str(_profile(tmp_path)), False)


def test_navigation_in_scope_passes(tmp_path, capsys):
    cdp.enforce_scope("https://app.example.com/admin", str(_profile(tmp_path)), False)
    assert "SCOPE OK" in capsys.readouterr().out


def test_lab_opt_out_is_explicit():
    cdp.enforce_scope("https://lab.example.net/", None, True)


def test_cookie_artifact_is_written_0600(tmp_path):
    paths = tmp_path / "nested"
    paths.mkdir()
    existing = paths / "cookies.txt"
    existing.write_text("old", encoding="utf-8")
    os.chmod(existing, 0o644)

    cdp.write_private_text(existing, "# Netscape HTTP Cookie File\n")
    assert stat.S_IMODE(existing.stat().st_mode) == 0o600

    fresh = paths / "fresh.txt"
    cdp.write_private_text(fresh, "sid=secret\n")
    assert stat.S_IMODE(fresh.stat().st_mode) == 0o600
