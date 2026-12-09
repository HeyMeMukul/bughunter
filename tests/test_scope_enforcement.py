from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def _run(script: str, args: list[str], timeout: int = 15) -> subprocess.CompletedProcess:
    return subprocess.run(
        [str(ROOT / script), *args],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


@pytest.mark.parametrize(
    "script,args",
    [
        ("tools/spider/spider.sh", ["https://example.com"]),
        ("tools/spider/spider_comprehension.sh", ["/tmp", "--target", "https://example.com"]),
        ("tools/path_fuzzer.sh", ["https://example.com", "--spider-dir", "/tmp"]),
        ("tools/param_discover.sh", ["https://example.com", "--endpoint", "/api"]),
        ("tools/waf_detect.sh", ["https://example.com"]),
        ("tools/sqlmap_runner.sh", ["--url", "https://example.com/?id=1", "--output-dir", "/tmp/sqlmap-test"]),
    ],
)
def test_network_tools_refuse_without_scope_profile(script, args):
    result = _run(script, args)
    assert result.returncode == 2
    combined = (result.stdout + result.stderr).lower()
    assert "--profile is required" in combined


def test_nuclei_runner_refuses_without_scope_profile(tmp_path):
    targets = tmp_path / "targets.txt"
    targets.write_text("https://example.com\n", encoding="utf-8")
    result = _run(
        "tools/nuclei_runner.sh",
        ["--targets", str(targets), "--output-dir", str(tmp_path / "out")],
    )
    assert result.returncode == 2
    assert "--profile is required" in (result.stdout + result.stderr).lower()


def test_sqlmap_os_shell_requires_explicit_flag(tmp_path):
    result = _run(
        "tools/sqlmap_runner.sh",
        [
            "--url", "https://example.com/?id=1",
            "--output-dir", str(tmp_path / "out"),
            "--mode", "os-shell",
            "--allow-unscoped",
        ],
    )
    assert result.returncode == 2
    assert "allow-os-shell" in (result.stdout + result.stderr).lower()
