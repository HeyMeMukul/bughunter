from __future__ import annotations

from pathlib import Path

import pytest

from tools import skill_usage


def test_miss_writes_both_ledgers(tmp_path):
    usage = tmp_path / "usage.ndjson"
    misses = tmp_path / "misses.ndjson"
    row = skill_usage.record("graphql-batching", found=False, task_id="TASK-001",
                             cue="batch queries", usage_file=usage, misses_file=misses)
    assert row["found"] is False
    assert usage.exists() and misses.exists()
    assert len(skill_usage._rows(usage)) == 1
    assert len(skill_usage._rows(misses)) == 1


def test_found_does_not_write_a_miss(tmp_path):
    usage = tmp_path / "usage.ndjson"
    misses = tmp_path / "misses.ndjson"
    skill_usage.record("idor", found=True, usage_file=usage, misses_file=misses)
    assert usage.exists()
    assert not misses.exists()


def test_gaps_aggregate_and_sort(tmp_path):
    misses = tmp_path / "misses.ndjson"
    usage = tmp_path / "usage.ndjson"
    skill_usage.record("graphql-batching", found=False, task_id="TASK-001", cue="first",
                       usage_file=usage, misses_file=misses)
    skill_usage.record("graphql-batching", found=False, task_id="TASK-002", cue="second",
                       usage_file=usage, misses_file=misses)
    skill_usage.record("http-smuggling", found=False, task_id="TASK-003", cue="te cl",
                       usage_file=usage, misses_file=misses)
    result = skill_usage.gaps(10, misses)
    assert result[0]["skill"] == "graphql-batching"
    assert result[0]["misses"] == 2
    assert result[0]["tasks"] == ["TASK-001", "TASK-002"]
    assert result[0]["first_cue"] == "first"
    assert result[0]["last_cue"] == "second"


def test_summary(tmp_path):
    usage = tmp_path / "usage.ndjson"
    misses = tmp_path / "misses.ndjson"
    skill_usage.record("idor", found=True, usage_file=usage, misses_file=misses)
    skill_usage.record("idor", found=False, usage_file=usage, misses_file=misses)
    data = skill_usage.summary(usage, misses)
    assert data["calls"] == 2
    assert data["found"] == 1
    assert data["misses"] == 1
    assert data["by_skill"]["idor"] == 1


def test_invalid_skill_is_rejected(tmp_path):
    with pytest.raises(ValueError):
        skill_usage.record("../etc/passwd", found=True,
                           usage_file=tmp_path / "u.ndjson", misses_file=tmp_path / "m.ndjson")


def test_cue_is_sanitized(tmp_path):
    row = skill_usage.record(
        "idor", found=False, cue="Authorization: Bearer abcdefghijklmnopqrstuvwxyz\nnext",
        usage_file=tmp_path / "u.ndjson", misses_file=tmp_path / "m.ndjson",
    )
    assert "\n" not in row["cue"]
    assert "abcdefghijklmnopqrstuvwxyz" not in row["cue"]
