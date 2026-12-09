from __future__ import annotations

import json
from pathlib import Path

import pytest

from tools.trace_index import TraceIndex
from tools import trace_index


def test_append_and_get(tmp_path):
    index = TraceIndex(tmp_path)
    first = index.append("TASK-001", kind="tool", tool="curl", summary="GET /api/items/1 returned 200")
    second = index.append("TASK-001", kind="note", summary="worker noted a redirect")
    assert first["step_id"] == 1
    assert second["step_id"] == 2
    assert index.get("TASK-001", 1)["summary"].startswith("GET /api/items/1")
    assert index.get("TASK-001", 99) is None


def test_search_by_keyword_and_task(tmp_path):
    index = TraceIndex(tmp_path)
    index.append("TASK-001", kind="http", summary="cross-tenant row returned")
    index.append("TASK-001", kind="http", summary="redirect handling clean")
    index.append("TASK-002", kind="finding", summary="cross-tenant row on another task")
    hits = index.search("tenant")
    assert len(hits) == 2
    scoped = index.search("tenant", task_id="TASK-001")
    assert len(scoped) == 1
    assert scoped[0]["task_id"] == "TASK-001"


def test_search_with_punctuation_does_not_crash(tmp_path):
    index = TraceIndex(tmp_path)
    index.append("TASK-003", kind="note", summary="response contained foo(bar) and a+b")
    assert index.search("foo(bar)") or index.search("foo bar")


def test_secrets_are_masked(tmp_path):
    index = TraceIndex(tmp_path)
    row = index.append(
        "TASK-004",
        kind="http",
        summary="Authorization: Bearer abcdefghijklmnopqrstuvwxyz and AKIAABCDEFGHIJKLMNOP",
    )
    assert "abcdefghijklmnopqrstuvwxyz" not in row["summary"]
    assert "AKIAABCDEFGHIJKLMNOP" not in row["summary"]
    assert "[REDACTED]" in row["summary"] or "…" in row["summary"]


def test_detail_file_is_indexed_without_raw_secret(tmp_path):
    detail = tmp_path / "response.http"
    detail.write_text("HTTP/1.1 200 OK\n\nmarker-tenant-8842\nAuthorization: Bearer supersecrettoken123456\n")
    index = TraceIndex(tmp_path / "traces")
    row = index.append(
        "TASK-005",
        kind="http",
        summary="response captured",
        detail_path=str(detail),
    )
    assert "marker-tenant-8842" in row["detail_text"]
    assert "supersecrettoken123456" not in row["detail_text"]
    hits = index.search("marker-tenant-8842")
    assert hits and hits[0]["task_id"] == "TASK-005"


def test_rebuild_restores_search(tmp_path):
    index = TraceIndex(tmp_path)
    index.append("TASK-006", kind="note", summary="unique-rebuild-marker")
    index.index_db.unlink()
    rebuilt = index.rebuild()
    assert rebuilt["steps"] == 1
    assert index.search("unique-rebuild-marker")


def test_invalid_task_id_is_rejected(tmp_path):
    index = TraceIndex(tmp_path)
    with pytest.raises(ValueError):
        index.append("../../etc", kind="note", summary="bad")


def test_stats_and_list(tmp_path):
    index = TraceIndex(tmp_path)
    index.append("TASK-007", kind="note", summary="first")
    index.append("TASK-007", kind="note", summary="second")
    index.append("TASK-008", kind="note", summary="third")
    stats = index.stats()
    assert stats["tasks"] == 2
    assert stats["steps"] == 3
    assert len(index.list("TASK-007")) == 2


def test_cli_append_and_search(tmp_path, capsys):
    root = str(tmp_path)
    assert trace_index.main([
        "--root", root, "append", "--task", "TASK-009", "--kind", "note",
        "--summary", "cli-marker",
    ]) == 0
    capsys.readouterr()
    assert trace_index.main([
        "--root", root, "search", "--q", "cli-marker",
    ]) == 0
    output = json.loads(capsys.readouterr().out)
    assert output and output[0]["task_id"] == "TASK-009"
