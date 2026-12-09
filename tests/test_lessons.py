from __future__ import annotations

import json
from pathlib import Path

import pytest

from tools import lessons


def _finding(tmp_path: Path, name: str, *, state: str, program: str = "example", asset_type: str = "api") -> Path:
    source = Path("tests/fixtures/bola_confirmed/finding.json")
    finding = json.loads(source.read_text())
    finding["finding_id"] = name
    finding["lifecycle"]["state"] = state
    finding["program"] = program
    finding["asset"]["asset_type"] = asset_type
    finding["asset"]["host"] = f"{name.lower()}.example.com"
    finding["asset"]["url"] = f"https://{name.lower()}.example.com/api/items/1"
    path = tmp_path / f"{name}.json"
    path.write_text(json.dumps(finding))
    return path


def test_add_requires_cue_action_and_evidence():
    data = lessons._skeleton()
    with pytest.raises(ValueError, match="cue"):
        lessons.add_lesson(data, kind="positive", cue="", action="do", evidence=["FIND-001"])
    with pytest.raises(ValueError, match="evidence"):
        lessons.add_lesson(data, kind="positive", cue="host", action="do", evidence=[])


def test_add_dedupes_and_counts_support():
    data = lessons._skeleton()
    first = lessons.add_lesson(data, kind="positive", cue="api/items", action="Confirmed BOLA", evidence=["FIND-001"])
    second = lessons.add_lesson(data, kind="positive", cue="api/items", action="Confirmed BOLA", evidence=["FIND-002"])
    assert first["id"] == second["id"]
    assert second["support"] == 2
    assert len(data["lessons"]) == 1


def test_extract_positive_and_negative(tmp_path):
    findings = tmp_path / "findings"
    findings.mkdir()
    _finding(findings, "FIND-001", state="CLEAN_REPLAY_PASSED")
    _finding(findings, "FIND-002", state="NEGATIVE")
    data = lessons._skeleton()
    counts = lessons.extract(findings, data)
    assert counts["positive"] == 1
    assert counts["negative"] == 1
    kinds = sorted(lesson["kind"] for lesson in data["lessons"])
    assert kinds == ["negative", "positive"]


def test_extract_retest_caution(tmp_path):
    findings = tmp_path / "findings"
    findings.mkdir()
    _finding(findings, "FIND-001", state="CLEAN_REPLAY_PASSED")
    retests = tmp_path / "retests"
    retests.mkdir()
    (retests / "FIND-001.ndjson").write_text(json.dumps({
        "finding_id": "FIND-001", "verdict": "fixed", "ts": "2026-11-25T00:00:00Z",
    }) + "\n")
    data = lessons._skeleton()
    counts = lessons.extract(findings, data, retests)
    assert counts["caution"] == 1
    assert any(lesson["kind"] == "caution" for lesson in data["lessons"])


def test_select_scopes_by_program_and_asset_class():
    data = lessons._skeleton()
    lessons.add_lesson(data, kind="positive", cue="generic", action="generic action", evidence=["FIND-001"])
    lessons.add_lesson(data, kind="positive", cue="other", action="other action", evidence=["FIND-002"],
                       program="other", asset_class="web")
    selected = lessons.select(data, program="example", asset_class="api")
    assert [lesson["cue"] for lesson in selected] == ["generic"]


def test_select_ranks_positive_before_negative():
    data = lessons._skeleton()
    lessons.add_lesson(data, kind="negative", cue="neg", action="negative action", evidence=["FIND-001"])
    lessons.add_lesson(data, kind="positive", cue="pos", action="positive action", evidence=["FIND-002"])
    selected = lessons.select(data, program="", asset_class="")
    assert selected[0]["cue"] == "pos"


def test_retired_is_not_selected():
    data = lessons._skeleton()
    lesson = lessons.add_lesson(data, kind="positive", cue="x", action="y", evidence=["FIND-001"])
    lesson["status"] = "retired"
    assert lessons.select(data, program="", asset_class="") == []


def test_render_is_bounded():
    data = lessons._skeleton()
    for index in range(20):
        lessons.add_lesson(data, kind="positive", cue=f"cue-{index}", action="action " * 20,
                           evidence=[f"FIND-{index:03d}"])
    selected = lessons.select(data, program="", asset_class="", limit=8)
    block = lessons.render(selected)
    assert len(block) <= lessons.MAX_BLOCK_CHARS + 100
    assert block.count("\n- ") <= 8


def test_inject_is_idempotent(tmp_path):
    data = lessons._skeleton()
    lessons.add_lesson(data, kind="positive", cue="api/items", action="Confirmed BOLA", evidence=["FIND-001"])
    block = lessons.render(lessons.select(data))
    task = tmp_path / "task.md"
    task.write_text("# Task\n\nExisting body.\n")
    lessons.inject_task(task, block)
    first = task.read_text()
    lessons.inject_task(task, block)
    assert task.read_text() == first
    assert first.count(lessons.MD_BEGIN) == 1
    assert "api/items" in first


def test_secrets_are_masked():
    data = lessons._skeleton()
    lesson = lessons.add_lesson(
        data, kind="negative", cue="Authorization: Bearer abcdefghijklmnopqrstuvwxyz",
        action="AKIAABCDEFGHIJKLMNOP was rejected", evidence=["FIND-001"],
    )
    assert "abcdefghijklmnopqrstuvwxyz" not in lesson["cue"]
    assert "AKIAABCDEFGHIJKLMNOP" not in lesson["action"]
