from __future__ import annotations

import pytest

from tools.fp_database import FPDatabase


def test_records_all_outcomes(tmp_path):
    db = FPDatabase(str(tmp_path / "fp.json"))
    db.record_outcome("duplicate", "example", "BOLA", "root-1", reason="same root cause",
                      preventive_gate="bola_cross_account")
    db.record_outcome("resolved", "example", "XSS", "root-2", reason="accepted")
    assert len(db.data["outcomes"]) == 2
    assert db.data["program_stats"]["example"]["total"] == 2
    assert db.data["root_cause_stats"]["root-1"]["by_outcome"]["duplicate"] == 1


def test_invalid_outcome_rejected(tmp_path):
    db = FPDatabase(str(tmp_path / "fp.json"))
    with pytest.raises(ValueError):
        db.record_outcome("confirmed", "example", "BOLA", reason="not a closed outcome")
