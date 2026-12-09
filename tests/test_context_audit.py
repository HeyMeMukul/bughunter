from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MODULE_PATH = ROOT / "tools" / "context_audit.py"


def _load():
    spec = importlib.util.spec_from_file_location("context_audit", MODULE_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ca = _load()


def _write(root: Path, rel: str, content: str) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _fixture_root(tmp_path: Path, resume_size: int = 2_000) -> Path:
    root = tmp_path / "framework"
    root.mkdir()
    _write(root, "AGENTS.md", "a" * 400)
    _write(root, "README.md", "r" * 400)
    _write(root, "methodology.md", "m" * 400)
    _write(root, "lead_prompt.md", "l" * 400)
    _write(root, "master_prompt.md", "x" * resume_size)
    _write(root, "worker_prompt.md", "w" * 400)
    _write(root, "target_prompt.md", "t" * 400)
    _write(root, "state.json", "{}\n")
    _write(root, "phases/PHASE_ARCHITECTURE.md", "p" * 400)
    _write(root, "bug_bounty_master_methodology_lean.md", "b" * 400)
    _write(root, "skills/alpha/SKILL.md", "s" * 800)
    _write(root, "skills/beta/SKILL.md", "s" * 400)
    _write(root, "skills/beta/SUMMARY.md", "q" * 200)
    return root


def test_report_measures_files_and_flags_oversized_resume(tmp_path):
    root = _fixture_root(tmp_path, resume_size=200_000)
    report = ca.build_report(root, resume_limit=1_000)
    assert report["resume"]["over_limit"] is True
    assert report["resume"]["excess_tokens"] > 0
    assert report["resume"]["estimated_tokens"] == sum(
        item["estimated_tokens"] for item in report["resume"]["files"]
    )
    assert report["skills"]["count"] == 2
    assert report["skills"]["with_summary"] == 1
    assert report["skills"]["missing_summary"] == ["alpha"]
    assert any(item["path"] == "AGENTS.md" and item["exists"] for item in report["files"])


def test_report_marks_missing_files(tmp_path):
    root = _fixture_root(tmp_path)
    (root / "target_prompt.md").unlink()
    report = ca.build_report(root, resume_limit=32_000)
    target = next(item for item in report["resume"]["files"] if item["path"] == "target_prompt.md")
    assert target["exists"] is False
    assert target["estimated_tokens"] == 0


def test_json_output_and_check_exit_codes(tmp_path, capsys):
    root = _fixture_root(tmp_path, resume_size=200_000)
    assert ca.main(["--root", str(root), "--json", "--limit", "1000"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["resume"]["over_limit"] is True
    assert payload["method"].startswith("estimated_tokens")

    assert ca.main(["--root", str(root), "--check", "--limit", "1000"]) == 1
    assert ca.main(["--root", str(root), "--check", "--limit", "1000000"]) == 0


def test_resume_instruction_avoids_full_stack(tmp_path, capsys):
    root = _fixture_root(tmp_path)
    assert ca.main(["--root", str(root), "--resume"]) == 0
    out = capsys.readouterr().out
    assert "state.json" in out
    assert "SUMMARY.md" in out
    assert "Do not read" in out


def test_usage_errors(tmp_path, capsys):
    missing = tmp_path / "missing"
    assert ca.main(["--root", str(missing)]) == 2
    assert "not a directory" in capsys.readouterr().err
    root = _fixture_root(tmp_path)
    assert ca.main(["--root", str(root), "--limit", "0"]) == 2
