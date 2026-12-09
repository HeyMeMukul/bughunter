from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "tools"
MODULE_PATH = TOOLS / "program_discovery.py"


def _load():
    if str(TOOLS) not in sys.path:
        sys.path.insert(0, str(TOOLS))
    spec = importlib.util.spec_from_file_location("program_discovery", MODULE_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


pd = _load()


def _program(handle, **overrides):
    data = {
        "handle": handle,
        "name": handle.title(),
        "state": "public_mode",
        "submission_state": "open",
        "offers_bounties": True,
        "open_scope": False,
        "gold_standard_safe_harbor": False,
        "triage_active": True,
        "currency": "usd",
    }
    data.update(overrides)
    return data


def _scope(asset, asset_type="URL", bounty=True):
    return {
        "asset_identifier": asset,
        "asset_type": asset_type,
        "eligible_for_submission": True,
        "eligible_for_bounty": bounty,
        "max_severity": "critical",
    }


def test_ranks_web_program_first(tmp_path, monkeypatch, capsys):
    programs = [
        _program("acme", open_scope=True, gold_standard_safe_harbor=True),
        _program("mobile"),
        _program("paused", submission_state="paused"),
    ]
    scopes = {
        "acme": [_scope("https://app.acme.test"), _scope("https://api.acme.test"), _scope("*.acme.test", "WILDCARD")],
        "mobile": [_scope("com.acme.app", "IOS"), _scope("com.acme.pro", "IOS")],
        "paused": [_scope("https://paused.test")],
    }
    monkeypatch.setattr(pd.h1, "list_programs", lambda page, size: {"programs": programs, "has_next": False})
    monkeypatch.setattr(
        pd.h1,
        "get_structured_scopes",
        lambda handle, page_size, max_pages: {"structured_scopes": scopes[handle]},
    )
    out = tmp_path / "out"
    assert pd.main([
        "--pages", "1", "--scope-top", "3", "--top", "5",
        "--output-dir", str(out), "--json",
    ]) == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["shortlist"][0] == "acme"
    assert summary["top"][0]["fit"] == 80
    assert summary["top"][0]["handle"] == "acme"
    payload = json.loads((out / "shortlist.json").read_text(encoding="utf-8"))
    assert payload["not_authorization"] is True
    assert payload["framework_fit"]["acme"]["web_assets"] == 3
    assert "acme" in (out / "shortlist.md").read_text(encoding="utf-8")


def test_scope_error_does_not_crash(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(
        pd.h1,
        "list_programs",
        lambda page, size: {"programs": [_program("broken")], "has_next": False},
    )

    def boom(handle, page_size, max_pages):
        raise pd.h1.HackerOneError("HTTP 403: no scope access")

    monkeypatch.setattr(pd.h1, "get_structured_scopes", boom)
    out = tmp_path / "out"
    assert pd.main(["--pages", "1", "--scope-top", "1", "--output-dir", str(out), "--json"]) == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["programs_seen"] == 1
    assert summary["rankable"] == 0
    assert (out / "shortlist.json").exists()


def test_no_programs_returns_error(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(pd.h1, "list_programs", lambda page, size: {"programs": [], "has_next": False})
    assert pd.main(["--pages", "1", "--output-dir", str(tmp_path)]) == 1
    assert "no HackerOne programs" in capsys.readouterr().err
