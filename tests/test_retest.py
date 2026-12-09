from __future__ import annotations

import json

import pytest

from tools import retest


def test_record_and_latest(tmp_path):
    row = retest.record("FIND-001", "reproduced", oracle="bola", evidence="evidence/FIND-001",
                        note="same row", root=tmp_path)
    assert row["verdict"] == "reproduced"
    assert retest.latest("FIND-001", tmp_path)["note"] == "same row"


def test_latest_returns_last(tmp_path):
    retest.record("FIND-001", "reproduced", root=tmp_path)
    retest.record("FIND-001", "fixed", root=tmp_path)
    assert retest.latest("FIND-001", tmp_path)["verdict"] == "fixed"


def test_invalid_verdict_and_finding(tmp_path):
    with pytest.raises(ValueError, match="verdict"):
        retest.record("FIND-001", "maybe", root=tmp_path)
    with pytest.raises(ValueError, match="finding id"):
        retest.record("../etc", "fixed", root=tmp_path)


def test_summary_and_list(tmp_path):
    retest.record("FIND-001", "reproduced", root=tmp_path)
    retest.record("FIND-001", "fixed", root=tmp_path)
    retest.record("FIND-002", "inconclusive", root=tmp_path)
    data = retest.summary(tmp_path)
    assert data["retests"] == 3
    assert data["findings"] == 2
    assert data["by_verdict"] == {"reproduced": 1, "fixed": 1, "inconclusive": 1}
    assert len(retest.list_all(tmp_path)) == 3


def test_note_is_sanitized(tmp_path):
    row = retest.record("FIND-001", "fixed", note="Authorization: Bearer abcdefghijklmnopqrstuvwxyz\nnext",
                        root=tmp_path)
    assert "\n" not in row["note"]
    assert "abcdefghijklmnopqrstuvwxyz" not in row["note"]


def test_cli_record_and_latest(tmp_path, capsys):
    assert retest.main(["--root", str(tmp_path), "record", "--finding", "FIND-001",
                        "--verdict", "reproduced", "--note", "cli"]) == 0
    capsys.readouterr()
    assert retest.main(["--root", str(tmp_path), "latest", "--finding", "FIND-001"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["verdict"] == "reproduced"
