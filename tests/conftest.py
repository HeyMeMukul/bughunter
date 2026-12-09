from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

FIXTURE = Path(__file__).parent / "fixtures" / "bola_confirmed"


@pytest.fixture
def fixture_dir(tmp_path: Path) -> Path:
    target = tmp_path / "bola_confirmed"
    shutil.copytree(FIXTURE, target)
    return target


@pytest.fixture
def finding(fixture_dir: Path) -> dict:
    return json.loads((fixture_dir / "finding.json").read_text(encoding="utf-8"))


@pytest.fixture
def report(fixture_dir: Path) -> str:
    return (fixture_dir / "report.md").read_text(encoding="utf-8")


@pytest.fixture
def profile(fixture_dir: Path) -> dict:
    return json.loads((fixture_dir / "program_profile.json").read_text(encoding="utf-8"))
