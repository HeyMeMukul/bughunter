from __future__ import annotations

import importlib.util
import json
import os
import stat
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "tools"
MODULE_PATH = TOOLS / "engagement_switch.py"


def _load():
    if str(TOOLS) not in sys.path:
        sys.path.insert(0, str(TOOLS))
    spec = importlib.util.spec_from_file_location("engagement_switch", MODULE_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


es = _load()


def _root(tmp_path: Path, program: str, handle: str, target: str, artifact: str) -> Path:
    root = tmp_path / "framework"
    (root / "engagement" / "recon").mkdir(parents=True)
    (root / "state.json").write_text(
        json.dumps({"engagement": {"program": program, "program_handle": handle, "target": target}}),
        encoding="utf-8",
    )
    (root / "target_prompt.md").write_text(f"target: {target}\n", encoding="utf-8")
    (root / "engagement" / "recon" / artifact).write_text(artifact, encoding="utf-8")
    (root / "tasks").mkdir(parents=True, exist_ok=True)
    (root / "results").mkdir(parents=True, exist_ok=True)
    (root / "tasks" / "task-001.md").write_text(f"{handle} task\n", encoding="utf-8")
    (root / "results" / "result-001.json").write_text(f'{{"program": "{handle}"}}\n', encoding="utf-8")
    creds = root / "engagement" / ".creds.sh"
    creds.write_text("export H1_API_TOKEN=not-a-real-token\n", encoding="utf-8")
    os.chmod(creds, 0o600)
    return root


def test_archive_copies_active_files_and_artifacts_not_creds(tmp_path):
    root = _root(tmp_path, "Acme", "acme", "https://app.acme.test", "acme.json")
    result = es.archive(root)
    archive = root / "engagements" / "acme"
    assert result["ok"] is True
    assert (archive / "state.json").is_file()
    assert (archive / "target_prompt.md").is_file()
    assert (archive / "artifacts" / "recon" / "acme.json").read_text(encoding="utf-8") == "acme.json"
    assert (archive / "work" / "tasks" / "task-001.md").read_text(encoding="utf-8").strip() == "acme task"
    assert (archive / "work" / "results" / "result-001.json").is_file()
    assert not (archive / ".creds.sh").exists()
    metadata = json.loads((archive / "metadata.json").read_text(encoding="utf-8"))
    assert metadata["handle"] == "acme"
    assert metadata["program"] == "Acme"


def test_switch_archives_current_and_restores_target(tmp_path):
    root = _root(tmp_path, "Acme", "acme", "https://app.acme.test", "acme.json")
    es.archive(root)
    (root / "state.json").write_text(
        json.dumps({"engagement": {"program": "Beta", "program_handle": "beta", "target": "https://beta.test"}}),
        encoding="utf-8",
    )
    (root / "target_prompt.md").write_text("target: https://beta.test\n", encoding="utf-8")
    for path in (root / "engagement" / "recon").glob("*"):
        path.unlink()
    (root / "engagement" / "recon" / "beta.json").write_text("beta", encoding="utf-8")
    (root / "tasks" / "task-001.md").write_text("beta task\n", encoding="utf-8")
    (root / "results" / "result-001.json").write_text('{"program": "beta"}\n', encoding="utf-8")

    result = es.switch(root, "acme")
    assert result["active"] == "acme"
    assert json.loads((root / "state.json").read_text(encoding="utf-8"))["engagement"]["program"] == "Acme"
    assert "app.acme.test" in (root / "target_prompt.md").read_text(encoding="utf-8")
    assert (root / "engagement" / "recon" / "acme.json").read_text(encoding="utf-8") == "acme.json"
    assert not (root / "engagement" / "recon" / "beta.json").exists()
    assert (root / "tasks" / "task-001.md").read_text(encoding="utf-8").strip() == "acme task"
    assert "acme" in (root / "results" / "result-001.json").read_text(encoding="utf-8")
    assert stat.S_IMODE((root / "engagement" / ".creds.sh").stat().st_mode) == 0o600
    archives = {item["handle"] for item in es.list_archives(root)}
    assert {"acme", "beta"} <= archives
    assert any(path.name.startswith(".backup-") for path in (root / "engagements").iterdir())


def test_archive_refuses_overwrite_without_force(tmp_path):
    root = _root(tmp_path, "Acme", "acme", "https://app.acme.test", "acme.json")
    es.archive(root)
    try:
        es.archive(root)
    except FileExistsError:
        pass
    else:
        raise AssertionError("expected FileExistsError")


def test_invalid_handle_rejected(tmp_path):
    root = _root(tmp_path, "Acme", "acme", "https://app.acme.test", "acme.json")
    try:
        es.archive(root, handle="../escape")
    except ValueError:
        pass
    else:
        raise AssertionError("expected ValueError")
