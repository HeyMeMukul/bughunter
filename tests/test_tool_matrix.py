from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "tools"
MODULE_PATH = TOOLS / "tool_matrix.py"


def _load():
    import sys

    if str(TOOLS) not in sys.path:
        sys.path.insert(0, str(TOOLS))
    spec = importlib.util.spec_from_file_location("tool_matrix", MODULE_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


tm = _load()


def test_build_matrix_marks_installed_and_missing(monkeypatch):
    def fake_which(name):
        return "/usr/local/bin/" + name if name in {"subfinder", "httpx", "nuclei", "gau"} else None

    monkeypatch.setattr(tm.shutil, "which", fake_which)
    monkeypatch.setattr(
        tm.subprocess,
        "run",
        lambda *args, **kwargs: SimpleNamespace(returncode=0, stdout="v1.2.3\n", stderr=""),
    )
    matrix = tm.build_matrix()
    assert {"subfinder", "httpx", "nuclei", "gau"} <= set(matrix["installed"])
    assert "bbot" in matrix["missing"]
    assert matrix["categories"]["recon"]["installed"] >= 2
    assert all(entry["version"] == "v1.2.3" for entry in matrix["external"] if entry["name"] in matrix["installed"])


def test_pipeline_uses_installed_tools(monkeypatch):
    matrix = {"installed": ["subfinder", "httpx", "nuclei"]}
    steps = tm.suggested_pipeline(matrix, "target.example")
    assert any("subfinder" in step and "target.example" in step for step in steps)
    assert any("nuclei_runner" in step for step in steps)
    assert any("passive_urls" in step for step in steps)


def test_cli_writes_matrix_to_requested_path(tmp_path, capsys):
    out = tmp_path / "tool_matrix.json"
    assert tm.main(["--json", "--write", "--output", str(out), "--pipeline", "--domain", "acme.test"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["written_to"] == str(out)
    assert payload["pipeline"]
    assert out.exists()
    written = json.loads(out.read_text(encoding="utf-8"))
    assert "external" in written and "first_party" in written
