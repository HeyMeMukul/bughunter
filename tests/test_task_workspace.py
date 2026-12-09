from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "tools"


def _load(name: str):
    if str(TOOLS) not in sys.path:
        sys.path.insert(0, str(TOOLS))
    spec = importlib.util.spec_from_file_location(name, TOOLS / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


tw = _load("task_workspace")


# ─── task_workspace.py ────────────────────────────────────────────────────────

def test_create_workspace_layout_and_idempotence(tmp_path, monkeypatch):
    monkeypatch.setattr(tw, "FRAMEWORK_ROOT", tmp_path)
    root = tmp_path / "engagement" / "tasks"
    first = tw.create_workspace(root, "task-001", task_file="tasks/task-001-map.md")
    assert first["created"] is True
    assert first["result_created"] is True
    assert first["workspace_rel"] == "engagement/tasks/task-001"
    workspace = Path(first["workspace"])
    assert (workspace / "artifacts").is_dir()
    assert (workspace / "evidence").is_dir()
    result = json.loads((workspace / "result.json").read_text(encoding="utf-8"))
    assert result["task_id"] == "task-001"
    assert result["task_file"] == "tasks/task-001-map.md"
    assert result["status"] == "pending"
    assert oct((workspace / "result.json").stat().st_mode & 0o777) == "0o600"

    result["status"] = "complete"
    (workspace / "result.json").write_text(json.dumps(result), encoding="utf-8")
    second = tw.create_workspace(root, "task-001")
    assert second["created"] is False
    assert second["result_created"] is False
    preserved = json.loads((workspace / "result.json").read_text(encoding="utf-8"))
    assert preserved["status"] == "complete"


@pytest.mark.parametrize(
    "task_id",
    ["", ".", "..", "../escape", "a/b", "a\\b", "/abs", "bad id", "x" * 65],
)
def test_task_id_traversal_and_invalid_values_are_refused(tmp_path, task_id):
    with pytest.raises(tw.WorkspaceError):
        tw.create_workspace(tmp_path / "tasks", task_id)
    assert not (tmp_path / "tasks" / task_id).exists()


def test_symlinked_workspace_is_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(tw, "FRAMEWORK_ROOT", tmp_path)
    root = tmp_path / "tasks"
    root.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (root / "task-link").symlink_to(outside, target_is_directory=True)
    with pytest.raises(tw.WorkspaceError):
        tw.create_workspace(root, "task-link")
    assert list(outside.iterdir()) == []


def test_status_and_list_reports_files(tmp_path, monkeypatch):
    monkeypatch.setattr(tw, "FRAMEWORK_ROOT", tmp_path)
    root = tmp_path / "engagement" / "tasks"
    created = tw.create_workspace(root, "task-002")
    (Path(created["workspace"]) / "artifacts" / "notes.txt").write_text("ok", encoding="utf-8")
    status = tw.workspace_status(root, "task-002")
    assert status["result"]["task_id"] == "task-002"
    assert status["artifacts"][0]["path"] == "engagement/tasks/task-002/artifacts/notes.txt"
    listing = tw.list_workspaces(root)
    assert [item["task_id"] for item in listing] == ["task-002"]


def test_cli_json_create_and_path(tmp_path, capsys):
    root = tmp_path / "tasks"
    assert tw.main(["--root", str(root), "--json", "create", "--task-id", "task-003"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["task_id"] == "task-003"
    assert tw.main(["--root", str(root), "path", "--task-id", "task-003"]) == 0
    assert str(root / "task-003") in capsys.readouterr().out
    assert tw.main(["--root", str(root), "create", "--task-id", "../evil"]) == 1


# ─── state_manager.py workspace recording ────────────────────────────────────

def _state_manager(tmp_path, monkeypatch):
    sm = _load("state_manager")
    state_file = tmp_path / "state.json"
    state_file.write_text(
        json.dumps(
            {
                "engagement": {"program": "test", "target": "https://example.test"},
                "_concurrency": {"worker_active": False, "active_tasks": {}},
                "_settings": {"parallel_workers": 2, "worker_timeout_minutes": 90},
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(sm, "FRAMEWORK_ROOT", tmp_path)
    monkeypatch.setattr(sm, "STATE_FILE", state_file)
    monkeypatch.setattr(sm, "STATE_BACKUP", tmp_path / "state.json.bak")
    monkeypatch.setattr(sm, "STATE_LOCK_FILE", tmp_path / ".state.lock")
    (tmp_path / "engagement" / "tasks").mkdir(parents=True)
    return sm


def test_state_manager_records_workspace_by_task_stem(tmp_path, monkeypatch, capsys):
    sm = _state_manager(tmp_path, monkeypatch)
    monkeypatch.setattr(tw, "FRAMEWORK_ROOT", tmp_path)
    tw.create_workspace(tmp_path / "engagement" / "tasks", "task-010", task_file="tasks/task-010-map.md")

    assert sm.main(["lock-worker", "tasks/task-010-map.md"]) == 0
    state = json.loads(sm.STATE_FILE.read_text(encoding="utf-8"))
    entry = state["_concurrency"]["active_tasks"]["tasks/task-010-map.md"]
    assert entry["workspace"] == "engagement/tasks/task-010"
    assert "_token_budget" not in state

    assert sm.main(["unlock-worker", "tasks/task-010-map.md"]) == 0
    state = json.loads(sm.STATE_FILE.read_text(encoding="utf-8"))
    assert state["_concurrency"]["last_completed_workspace"] == "engagement/tasks/task-010"
    assert "workspace=engagement/tasks/task-010" in capsys.readouterr().out


def test_state_manager_rejects_workspace_outside_tasks_root(tmp_path, monkeypatch):
    sm = _state_manager(tmp_path, monkeypatch)
    outside = tmp_path / "outside"
    outside.mkdir()
    with pytest.raises(SystemExit) as exc:
        sm.main(["lock-worker", "tasks/task-011.md", "--workspace", str(outside)])
    assert exc.value.code == 2


def test_token_budget_cli_is_removed(tmp_path, monkeypatch):
    sm = _state_manager(tmp_path, monkeypatch)
    with pytest.raises(SystemExit) as exc:
        sm.main(["token-budget"])
    assert exc.value.code == 2


# ─── multi_target.py honesty ─────────────────────────────────────────────────

def _multi_target(tmp_path, monkeypatch):
    mt = _load("multi_target")
    state_file = tmp_path / "state.json"
    state_file.write_text(
        json.dumps(
            {
                "engagement": {"program": "test", "target": "https://example.test"},
                "targets": {},
                "_settings": {"parallel_workers": 2},
            }
        ),
        encoding="utf-8",
    )
    engagement = tmp_path / "engagement"
    monkeypatch.setattr(mt, "FRAMEWORK_ROOT", tmp_path)
    monkeypatch.setattr(mt, "STATE_FILE", state_file)
    monkeypatch.setattr(mt, "STATE_BACKUP", tmp_path / "state.json.bak")
    monkeypatch.setattr(mt, "ENGAGEMENT_DIR", engagement)
    monkeypatch.setattr(mt, "MAPPING_DIR", engagement / "mapping")
    monkeypatch.setattr(mt, "TARGETS_DIR", engagement / "targets")
    return mt


def test_multi_target_uses_distinct_workspaces_and_pointers(tmp_path, monkeypatch, capsys):
    mt = _multi_target(tmp_path, monkeypatch)
    argv = ["--json", "init", "--targets", "api.alpha.test,api.beta.test"]
    assert mt.main(argv) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["targets"] == ["api.alpha.test", "api.beta.test"]

    state = json.loads(mt.STATE_FILE.read_text(encoding="utf-8"))
    first = state["targets"]["api.alpha.test"]
    second = state["targets"]["api.beta.test"]
    assert first["label"] == second["label"] == "api"
    assert first["workspace"] != second["workspace"]
    assert (tmp_path / first["state_pointer"]).is_file()
    assert (tmp_path / second["state_pointer"]).is_file()
    assert first["credentials_shared"] == "unknown"
    assert (tmp_path / first["spider_output_dir"]).is_dir()


def test_multi_target_spider_commands_are_serial_and_scoped(tmp_path, monkeypatch, capsys):
    mt = _multi_target(tmp_path, monkeypatch)
    assert mt.main(["init", "--targets", "api.alpha.test,www.alpha.test"]) == 0
    capsys.readouterr()
    assert mt.main(["--json", "spider-all", "--profile", "engagement/programs/acme.json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["parallel_safe"] is False
    assert payload["execution"] == "print-only"
    assert len(payload["commands"]) == 2
    for command in payload["commands"]:
        assert "--profile engagement/programs/acme.json" in command
        assert "&" not in command
        assert "wait" not in command
    assert all("--sitemap" in handoff for handoff in payload["handoffs"])


def test_multi_target_refuses_traversal_and_bad_hosts(tmp_path, monkeypatch, capsys):
    mt = _multi_target(tmp_path, monkeypatch)
    assert mt.main(["init", "--targets", "../evil.test"]) == 1
    assert "target must be" in capsys.readouterr().err
    assert mt.main(["init", "--targets", "api.alpha.test/admin"]) == 1
    assert "not a URL with a path" in capsys.readouterr().err
    state = json.loads(mt.STATE_FILE.read_text(encoding="utf-8"))
    assert state["targets"] == {}
    assert not (tmp_path / "evil.test").exists()


def test_multi_target_correlate_is_labelled_heuristic(tmp_path, monkeypatch, capsys):
    mt = _multi_target(tmp_path, monkeypatch)
    assert mt.main(["init", "--targets", "api.alpha.test"]) == 0
    capsys.readouterr()
    assert mt.main(["--json", "correlate"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["method"] == "heuristic text scan; not proof"
    assert payload["correlations"] == []
