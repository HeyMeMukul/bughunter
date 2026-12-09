from __future__ import annotations

import importlib.util
import json
import stat
import subprocess
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "tools"
MODULE_PATH = TOOLS / "git_history_scan.py"

TOKEN = "ghp_" + "A" * 36


def _load():
    import sys

    if str(TOOLS) not in sys.path:
        sys.path.insert(0, str(TOOLS))
    spec = importlib.util.spec_from_file_location("git_history_scan", MODULE_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


gh = _load()


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.email", "test@example.invalid"], cwd=repo, check=True)
    (repo / "app.js").write_text(f'const token = "{TOKEN}";\n', encoding="utf-8")
    subprocess.run(["git", "add", "app.js"], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-qm", "add config"], cwd=repo, check=True)
    return repo


def test_git_history_fallback_masks_secret(tmp_path, capsys):
    repo = _repo(tmp_path)
    out = tmp_path / "out"
    assert gh.main(["--repo", str(repo), "--tool", "git", "--output-dir", str(out), "--json"]) == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["findings"] >= 1
    text = (out / "git_history_secrets.json").read_text(encoding="utf-8")
    assert TOKEN not in text
    assert "ghp_" in text
    assert "raw" not in text


def test_git_history_write_raw_is_private(tmp_path, capsys):
    repo = _repo(tmp_path)
    out = tmp_path / "out"
    assert gh.main([
        "--repo", str(repo), "--tool", "git", "--output-dir", str(out),
        "--write-raw", "--allow-raw-secrets", "--json",
    ]) == 0
    capsys.readouterr()
    raw = out / "secrets.local.jsonl"
    assert raw.exists()
    assert stat.S_IMODE(raw.stat().st_mode) == 0o600
    assert TOKEN in raw.read_text(encoding="utf-8")


def test_trufflehog_parser(monkeypatch):
    payload = json.dumps({
        "Raw": TOKEN,
        "DetectorName": "Github",
        "SourceMetadata": {"Data": {"Git": {"file": "app.js", "line": 1, "commit": "a" * 40}}},
    }) + "\n"
    monkeypatch.setattr(gh, "_run", lambda *args, **kwargs: SimpleNamespace(returncode=0, stdout=payload, stderr=""))
    findings = gh.scan_trufflehog(Path("/tmp/repo"), 10)
    assert len(findings) == 1
    assert findings[0]["provider"] == "github"
    assert findings[0]["masked"] != TOKEN


def test_non_repo_is_rejected(tmp_path):
    assert gh.main(["--repo", str(tmp_path), "--tool", "git", "--output-dir", str(tmp_path / "out")]) == 2
