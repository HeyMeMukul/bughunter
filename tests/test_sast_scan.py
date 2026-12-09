from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import shutil
import socket
import stat
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "tools"
MODULE_PATH = TOOLS / "sast_scan.py"
FIXTURE = ROOT / "tests" / "fixtures" / "sast"

MOCK_SEMGREP = '''#!/usr/bin/env python3
import json
import os
import sys
import time

args = sys.argv[1:]
if "--version" in args:
    print("1.188.0-mock")
    raise SystemExit(0)
if os.environ.get("MOCK_SLEEP"):
    time.sleep(float(os.environ["MOCK_SLEEP"]))
if os.environ.get("MOCK_BAD_JSON"):
    print("not json")
    raise SystemExit(0)
if os.environ.get("MOCK_ARGS_FILE"):
    with open(os.environ["MOCK_ARGS_FILE"], "w", encoding="utf-8") as handle:
        json.dump(args, handle)

results = []
for value in args:
    if not value.endswith(".py") or not os.path.isfile(value):
        continue
    text = open(value, encoding="utf-8").read()
    if "eval(" not in text:
        continue
    line = next(i for i, row in enumerate(text.splitlines(), 1) if "eval(" in row)
    results.append({
        "check_id": "framework.python.eval-sink",
        "path": value,
        "start": {"line": line, "col": 12},
        "end": {"line": line, "col": 20},
        "extra": {
            "message": "Dynamic code evaluation sink",
            "severity": "ERROR",
            "lines": "    return eval(user_input)",
            "metadata": {"category": "security", "confidence": "LOW"},
        },
    })
json.dump({"results": results, "errors": [], "paths": {"scanned": args}}, sys.stdout)
if os.environ.get("MOCK_EXIT_CODE"):
    raise SystemExit(int(os.environ["MOCK_EXIT_CODE"]))
'''


def _load():
    if str(TOOLS) not in sys.path:
        sys.path.insert(0, str(TOOLS))
    spec = importlib.util.spec_from_file_location("sast_scan", MODULE_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ss = _load()


def _copy_fixture(tmp_path: Path) -> Path:
    target = tmp_path / "source"
    shutil.copytree(FIXTURE, target)
    return target


def _mock_semgrep(tmp_path: Path, monkeypatch) -> Path:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    mock = bin_dir / "semgrep"
    mock.write_text(MOCK_SEMGREP, encoding="utf-8")
    mock.chmod(0o755)
    monkeypatch.setenv("MOCK_ARGS_FILE", str(tmp_path / "argv.json"))
    return mock


def _mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


def test_missing_semgrep_fails_closed(tmp_path, monkeypatch, capsys):
    source = _copy_fixture(tmp_path)
    monkeypatch.setenv("PATH", "")
    rc = ss.main([
        str(source), "--config", str(source / "rules.yml"),
        "--output-dir", str(tmp_path / "out"),
    ])
    captured = capsys.readouterr()
    assert rc == 3
    assert "semgrep" in captured.err.lower()
    assert "not installed" in captured.err.lower()
    assert not (tmp_path / "out").exists()


def test_explicit_missing_semgrep_fails_closed(tmp_path, capsys):
    source = _copy_fixture(tmp_path)
    rc = ss.main([
        str(source), "--config", str(source / "rules.yml"),
        "--semgrep", str(tmp_path / "no-such-semgrep"),
        "--output-dir", str(tmp_path / "out"),
    ])
    assert rc == 3
    assert "not executable" in capsys.readouterr().err.lower()


@pytest.mark.parametrize(
    "config",
    ["p/default", "r/python", "auto", "registry", "https://semgrep.dev/p/default"],
)
def test_registry_and_url_configs_are_rejected(tmp_path, config):
    source = _copy_fixture(tmp_path)
    rc = ss.main([
        str(source), "--config", config, "--output-dir", str(tmp_path / "out"),
    ])
    assert rc == 2


def test_url_target_is_rejected(tmp_path, capsys):
    rules = FIXTURE / "rules.yml"
    rc = ss.main([
        "https://example.invalid/repo", "--config", str(rules),
        "--output-dir", str(tmp_path / "out"),
    ])
    assert rc == 2
    assert "url" in capsys.readouterr().err.lower()


def test_url_option_does_not_exist(tmp_path):
    source = _copy_fixture(tmp_path)
    with pytest.raises(SystemExit) as exc:
        ss.main([
            str(source), "--config", str(source / "rules.yml"),
            "--url", "https://example.invalid",
        ])
    assert exc.value.code == 2


def test_scan_emits_hypotheses_and_private_output(tmp_path, monkeypatch, capsys):
    source = _copy_fixture(tmp_path)
    mock = _mock_semgrep(tmp_path, monkeypatch)
    out = tmp_path / "out"

    def _no_network(*args, **kwargs):
        raise AssertionError("adapter attempted network access")

    monkeypatch.setattr(socket, "socket", _no_network)

    rc = ss.main([
        str(source / "clean.py"), str(source / "vulnerable.py"),
        "--config", str(source / "rules.yml"),
        "--semgrep", str(mock), "--output-dir", str(out), "--json",
    ])
    captured = capsys.readouterr()
    assert rc == 0, captured.err
    summary = json.loads(captured.out)

    assert summary["ok"] is True
    assert summary["hypotheses"] == 1
    assert summary["files_selected"] == 2
    assert summary["promotion"] == "blocked"
    assert summary["network"] == "disabled"
    assert "findings" not in summary
    assert summary["config"]["sha256"] == hashlib.sha256(
        (source / "rules.yml").read_bytes()
    ).hexdigest()

    hypotheses_path = out / "sast_hypotheses.json"
    summary_path = out / "summary.json"
    assert _mode(hypotheses_path) == 0o600
    assert _mode(summary_path) == 0o600

    document = json.loads(hypotheses_path.read_text(encoding="utf-8"))
    assert document["promotion"] == "blocked"
    assert "findings" not in document
    hypotheses = document["hypotheses"]
    assert len(hypotheses) == 1
    finding = hypotheses[0]
    assert finding["status"] == "hypothesis"
    assert finding["promotion"] == "blocked"
    assert finding["requires_oracle"] is True
    assert finding["check_id"] == "framework.python.eval-sink"
    assert finding["start_line"] == 2

    text = hypotheses_path.read_text(encoding="utf-8")
    assert "FIND-" not in text
    assert "eval(user_input)" not in text

    argv = json.loads((tmp_path / "argv.json").read_text(encoding="utf-8"))
    assert "--metrics=off" in argv
    assert "--disable-version-check" in argv
    assert "--max-target-bytes" in argv
    assert str(source / "rules.yml") in argv
    assert not any(value.startswith(("http://", "https://")) for value in argv)


def test_max_files_cap_is_enforced(tmp_path, monkeypatch, capsys):
    source = _copy_fixture(tmp_path)
    mock = _mock_semgrep(tmp_path, monkeypatch)
    out = tmp_path / "out"
    rc = ss.main([
        str(source), "--config", str(source / "rules.yml"),
        "--semgrep", str(mock), "--output-dir", str(out), "--max-files", "1", "--json",
    ])
    captured = capsys.readouterr()
    assert rc == 0, captured.err
    summary = json.loads(captured.out)
    assert summary["files_selected"] == 1
    assert summary["truncated"] is True
    assert summary["hypotheses"] == 0


def test_file_size_cap_is_enforced(tmp_path, monkeypatch, capsys):
    source = _copy_fixture(tmp_path)
    mock = _mock_semgrep(tmp_path, monkeypatch)
    clean = source / "clean.py"
    vulnerable = source / "vulnerable.py"
    cap = clean.stat().st_size
    assert vulnerable.stat().st_size > cap
    out = tmp_path / "out"
    rc = ss.main([
        str(clean), str(vulnerable), "--config", str(source / "rules.yml"),
        "--semgrep", str(mock), "--output-dir", str(out),
        "--max-file-bytes", str(cap), "--json",
    ])
    captured = capsys.readouterr()
    assert rc == 0, captured.err
    summary = json.loads(captured.out)
    assert summary["files_selected"] == 1
    assert summary["files_skipped"]["too_large"] == 1
    assert summary["hypotheses"] == 0


def test_overall_timeout_is_enforced(tmp_path, monkeypatch, capsys):
    source = _copy_fixture(tmp_path)
    mock = _mock_semgrep(tmp_path, monkeypatch)
    monkeypatch.setenv("MOCK_SLEEP", "2")
    out = tmp_path / "out"
    rc = ss.main([
        str(source), "--config", str(source / "rules.yml"),
        "--semgrep", str(mock), "--output-dir", str(out), "--timeout", "0.2",
    ])
    assert rc == 4
    assert "timeout" in capsys.readouterr().err.lower()
    summary_path = out / "summary.json"
    assert _mode(summary_path) == 0o600
    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    assert summary["ok"] is False
    assert "timeout" in summary["error"].lower()


def test_invalid_semgrep_json_fails_closed(tmp_path, monkeypatch, capsys):
    source = _copy_fixture(tmp_path)
    mock = _mock_semgrep(tmp_path, monkeypatch)
    monkeypatch.setenv("MOCK_BAD_JSON", "1")
    out = tmp_path / "out"
    rc = ss.main([
        str(source), "--config", str(source / "rules.yml"),
        "--semgrep", str(mock), "--output-dir", str(out),
    ])
    assert rc == 5
    assert "valid json" in capsys.readouterr().err.lower()
    summary = json.loads((out / "summary.json").read_text(encoding="utf-8"))
    assert summary["ok"] is False


def test_semgrep_nonzero_exit_fails_closed(tmp_path, monkeypatch, capsys):
    source = _copy_fixture(tmp_path)
    mock = _mock_semgrep(tmp_path, monkeypatch)
    monkeypatch.setenv("MOCK_EXIT_CODE", "2")
    out = tmp_path / "out"
    rc = ss.main([
        str(source), "--config", str(source / "rules.yml"),
        "--semgrep", str(mock), "--output-dir", str(out),
    ])
    assert rc == 5
    assert "exited with code 2" in capsys.readouterr().err.lower()
    summary = json.loads((out / "summary.json").read_text(encoding="utf-8"))
    assert summary["ok"] is False


def test_duplicate_results_are_deduplicated():
    payload = {
        "results": [
            {"check_id": "rule", "path": "a.py", "start": {"line": 1}, "end": {"line": 1},
             "extra": {"message": "x", "severity": "ERROR"}},
            {"check_id": "rule", "path": "a.py", "start": {"line": 1}, "end": {"line": 1},
             "extra": {"message": "x", "severity": "ERROR"}},
        ]
    }
    results, errors = ss._parse_results(payload)
    hypotheses, truncated = ss._hypotheses(results, 10)
    assert len(hypotheses) == 1
    assert truncated is False
    assert errors == []


def test_adapter_source_has_no_network_client():
    source = MODULE_PATH.read_text(encoding="utf-8")
    for marker in ("import urllib", "import requests", "import http.client", "import socket"):
        assert marker not in source


def test_tool_matrix_detects_adapter():
    completed = subprocess.run(
        [sys.executable, str(TOOLS / "tool_matrix.py"), "--json"],
        capture_output=True,
        text=True,
        timeout=60,
        env={k: v for k, v in os.environ.items() if k != "PYTHONPATH"},
    )
    assert completed.returncode == 0, completed.stderr
    matrix = json.loads(completed.stdout)
    first_party = {entry["name"] for entry in matrix["first_party"]}
    external = {entry["name"] for entry in matrix["external"]}
    assert "tools/sast_scan.py" in first_party
    assert "semgrep" in external
