from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "tools"
MODULE_PATH = TOOLS / "preflight.py"
SETUP = ROOT / "setup.sh"


def _load():
    if str(TOOLS) not in sys.path:
        sys.path.insert(0, str(TOOLS))
    spec = importlib.util.spec_from_file_location("preflight", MODULE_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


pf = _load()


def _fake_root(tmp_path: Path, mcp: dict | None = None, state_mode: int = 0o644) -> Path:
    root = tmp_path / "root"
    (root / "engagement").mkdir(parents=True)
    (root / "opencode.json").write_text(json.dumps({"mcp": mcp or {}}), encoding="utf-8")
    state = root / "state.json"
    state.write_text("{}", encoding="utf-8")
    os.chmod(state, state_mode)
    creds = root / "engagement" / ".creds.sh"
    creds.write_text("H1_API_TOKEN=test\n", encoding="utf-8")
    os.chmod(creds, 0o600)
    return root


def _stub_environment(monkeypatch, root: Path) -> None:
    monkeypatch.setattr(pf, "ROOT", root)
    monkeypatch.setattr(pf.h1, "_resolve_credentials", lambda: ("alice", "tok", "environment"))
    monkeypatch.setattr(
        pf.shutil,
        "which",
        lambda name: f"/usr/bin/{name}" if name in pf.REQUIRED_COMMANDS else None,
    )


def test_parse_mcp_list():
    statuses = pf.parse_mcp_list(
        "✓ github               connected\n"
        "✗ burp                 failed: ECONNREFUSED\n"
        "! brave-search         warning\n"
    )
    assert statuses == {"github": "connected", "burp": "failed", "brave-search": "warning"}


def test_quick_preflight_passes_with_required_commands(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(pf.h1, "_resolve_credentials", lambda: ("alice", "tok", "environment"))
    monkeypatch.setattr(pf.shutil, "which", lambda name: f"/usr/bin/{name}" if name in pf.REQUIRED_COMMANDS else None)
    assert pf.main(["--quick", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True
    assert payload["credentials"]["hackerone_user"] == "alice"


def test_missing_required_command_fails(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(pf.h1, "_resolve_credentials", lambda: ("alice", "tok", "environment"))
    monkeypatch.setattr(pf.shutil, "which", lambda name: None if name == "git" else f"/usr/bin/{name}")
    assert pf.main(["--quick", "--json"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert any("required command missing: git" in error for error in payload["errors"])


def test_repository_mcp_commands_are_pinned():
    config = json.loads((ROOT / "opencode.json").read_text(encoding="utf-8"))
    errors, _ = pf.mcp_command_problems(config)
    assert errors == []
    launched = {
        entry["command"][0]
        for entry in config["mcp"].values()
        if isinstance(entry, dict) and isinstance(entry.get("command"), list) and entry["command"]
    }
    assert launched & pf.NPM_LAUNCHERS, "expected at least one pinned npx MCP server"


def test_unpinned_and_latest_mcp_commands_are_rejected():
    config = {
        "mcp": {
            "floating": {"command": ["npx", "-y", "@scope/server"]},
            "latest": {"command": ["npx", "-y", "@scope/server@latest"]},
            "ignored-python": {"command": ["python3", "tools/mcp/server.py"]},
        }
    }
    errors, _ = pf.mcp_command_problems(config)
    assert any("floating" in error and "unpinned" in error for error in errors)
    assert any("latest" in error and "@latest is not allowed" in error for error in errors)
    assert not any("ignored-python" in error for error in errors)


def test_unpinned_mcp_command_fails_preflight(tmp_path, monkeypatch, capsys):
    root = _fake_root(
        tmp_path,
        mcp={"demo": {"type": "local", "command": ["npx", "-y", "@scope/server@latest"]}},
    )
    _stub_environment(monkeypatch, root)
    assert pf.main(["--quick", "--json"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is False
    assert any("demo" in error and "@latest" in error for error in payload["errors"])


def test_group_writable_gate_file_warns_and_strict_fails(tmp_path, monkeypatch, capsys):
    root = _fake_root(tmp_path, state_mode=0o664)
    _stub_environment(monkeypatch, root)

    assert pf.main(["--quick", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True
    assert any("state.json" in warning and "group/world writable" in warning for warning in payload["warnings"])
    assert payload["gate_files"]["state.json"] == "0o664"

    assert pf.main(["--quick", "--json", "--strict"]) == 1
    strict_payload = json.loads(capsys.readouterr().out)
    assert strict_payload["ok"] is False
    assert strict_payload["strict_failed"] is True


def test_program_profile_gate_file_is_checked(tmp_path, monkeypatch, capsys):
    root = _fake_root(tmp_path)
    programs = root / "engagement" / "programs"
    programs.mkdir(parents=True)
    profile = programs / "demo.json"
    profile.write_text("{}", encoding="utf-8")
    os.chmod(profile, 0o666)
    _stub_environment(monkeypatch, root)

    assert pf.main(["--quick", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert any("engagement/programs/demo.json" in warning for warning in payload["warnings"])


def _secure_creds_snippet() -> str:
    text = SETUP.read_text(encoding="utf-8")
    start = text.index("secure_creds() {")
    end = text.index("\n}\n", start) + len("\n}\n")
    return text[start:end]


def test_setup_secure_creds_tightens_loose_creds_file(tmp_path):
    (tmp_path / "engagement").mkdir()
    creds = tmp_path / "engagement" / ".creds.sh"
    creds.write_text("H1_API_TOKEN=test\n", encoding="utf-8")
    os.chmod(creds, 0o644)

    script = _secure_creds_snippet() + "\nsecure_creds\n"
    result = subprocess.run(
        ["bash", "-c", script],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, result.stderr
    assert (creds.stat().st_mode & 0o777) == 0o600
    assert "is mode 600" in result.stdout


def test_setup_status_and_preflight_run_credential_check():
    text = SETUP.read_text(encoding="utf-8")
    status_body = text.split("show_engagement_status() {", 1)[1].split("\n}", 1)[0]
    assert "secure_creds" in status_body
    preflight_block = text.split('if [ "$MODE" = "preflight" ]; then', 1)[1].split("\nfi", 1)[0]
    assert "secure_creds" in preflight_block
    assert preflight_block.index("secure_creds") < preflight_block.index("tools/preflight.py")


def test_setup_state_template_has_no_model_budget_block():
    text = SETUP.read_text(encoding="utf-8")
    assert "_token_budget" not in text
    assert "session_budget_tokens" not in text
    assert "OmniRoute" not in text and "omniroute" not in text
    template = text.split("cat > state.json << STATEEOF", 1)[1].split("STATEEOF", 1)[0]
    json.loads(template)
