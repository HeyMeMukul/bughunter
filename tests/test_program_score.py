from __future__ import annotations

import json

import pytest

from tools.program_score import (
    DISCLAIMER,
    WEIGHTS,
    main,
    rank_programs,
    score_program,
)


def scope(identifier: str, asset_type: str = "URL", bounty: bool = True) -> dict:
    return {
        "asset_type": asset_type,
        "asset_identifier": identifier,
        "eligible_for_submission": True,
        "eligible_for_bounty": bounty,
    }


def program(handle: str = "acme", **overrides) -> dict:
    record = {
        "handle": handle,
        "name": handle.title(),
        "state": "public_mode",
        "submission_state": "open",
        "offers_bounties": True,
        "gold_standard_safe_harbor": True,
        "triage_active": True,
        "structured_scopes": [
            scope(f"https://{handle}.example.com"),
            scope(f"https://api.{handle}.example.com"),
            scope(f"https://admin.{handle}.example.com"),
        ],
    }
    record.update(overrides)
    return record


def weak_program(handle: str = "weak") -> dict:
    return {
        "handle": handle,
        "name": handle.title(),
        "state": "public_mode",
        "submission_state": "paused",
        "offers_bounties": False,
        "gold_standard_safe_harbor": False,
        "triage_active": False,
        "structured_scopes": [scope(f"https://{handle}.example.com", bounty=False)],
    }


def test_strong_program_outranks_weak_program():
    result = rank_programs([weak_program(), program()])
    assert result["shortlist"][0] == "acme"
    assert result["programs"][0]["score"] > result["programs"][1]["score"]


def test_missing_required_signals_fail_closed():
    result = rank_programs([{"handle": "empty", "name": "Empty"}])
    item = result["programs"][0]
    assert item["status"] == "insufficient_data"
    assert item["score"] is None
    assert item["rankable"] is False
    assert item["confidence"] == "none"
    assert "payout_signal" in item["missing_signals"]
    assert "offers_bounties" in item["missing_required_fields"]
    assert "in_scope_assets" in item["missing_required_fields"]
    assert "missing required signal" in item["component_reasons"]["status"]
    assert result["shortlist"] == []


def test_unrecognized_submission_state_is_not_assumed_open():
    item = score_program({**program(), "submission_state": "mystery"})
    assert item["status"] == "insufficient_data"
    assert item["score"] is None


def test_closed_submission_is_scored_but_not_shortlisted():
    item = score_program(program(submission_state="closed"))
    assert item["status"] == "scored"
    assert item["rankable"] is False
    assert item["score"] is not None
    assert "not open" in item["component_reasons"]["status"]


def test_zero_in_scope_assets_fail_closed():
    item = score_program(program(structured_scopes=[]))
    assert item["status"] == "insufficient_data"
    assert item["flags"].count("scope_missing") == 1


def test_private_state_is_flagged_and_excluded_by_default():
    private = program(state="private_mode")
    default = score_program(private)
    assert default["status"] == "scored"
    assert default["rankable"] is False
    assert "nonpublic_program_state" in default["flags"]
    opted_in = score_program(private, allow_private=True)
    assert opted_in["rankable"] is True


def test_missing_competition_scores_zero_and_flags():
    item = score_program(program())
    assert item["components"]["competition_proxy"] == 0.0
    assert "competition_unknown" in item["flags"]
    assert item["confidence"] == "medium"
    measured = score_program(program(reports_received=3))
    assert measured["components"]["competition_proxy"] > 0
    assert measured["confidence"] == "high"


def test_bounty_amount_raises_payout_signal():
    unknown = score_program(program())
    small = score_program(program(max_bounty=500))
    large = score_program(program(max_bounty=25_000))
    assert small["components"]["payout_signal"] > unknown["components"]["payout_signal"]
    assert large["components"]["payout_signal"] == 1.0
    assert large["score"] > small["score"]


def test_bundle_and_flat_shapes_agree():
    flat = program()
    bundle = {
        "program": {key: value for key, value in flat.items() if key != "structured_scopes"},
        "structured_scopes": flat["structured_scopes"],
    }
    assert score_program(flat)["score"] == score_program(bundle)["score"]


def test_ranking_is_deterministic_and_ties_break_on_handle():
    first = program("zeta")
    second = program("alpha")
    result = rank_programs([first, second])
    assert result["shortlist"] == ["alpha", "zeta"]
    assert rank_programs([first, second]) == result


def test_weights_are_normalized():
    assert abs(sum(WEIGHTS.values()) - 1.0) < 1e-9


def test_score_is_bounded_and_reasons_are_present():
    for record in (program(), weak_program(), {"handle": "x"}):
        item = score_program(record)
        assert item["not_authorization"] is True
        if item["score"] is not None:
            assert 0.0 <= item["score"] <= 100.0
        for key in item["components"]:
            assert item["component_reasons"][key]


def test_wildcard_scope_is_flagged():
    record = program()
    record["structured_scopes"].append(
        scope("*.wild.example.net", asset_type="WILDCARD", bounty=False)
    )
    item = score_program(record)
    assert "wildcard_scope_requires_ack" in item["flags"]
    assert "wildcard" in item["component_reasons"]["scope_breadth"]


def test_output_declares_not_authorization():
    result = rank_programs([program()])
    assert result["not_authorization"] is True
    assert result["disclaimer"] == DISCLAIMER
    assert "not authorization" in result["disclaimer"].lower()


def test_cli_reads_export_wrapper_and_emits_json(tmp_path, capsys):
    path = tmp_path / "programs.json"
    path.write_text(json.dumps({"programs": [program(), weak_program()]}), encoding="utf-8")
    assert main(["--input", str(path), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["count"] == 2
    assert payload["shortlist"] == ["acme"]


def test_cli_rejects_invalid_input(tmp_path, capsys):
    path = tmp_path / "bad.json"
    path.write_text(json.dumps({"not_programs": []}), encoding="utf-8")
    assert main(["--input", str(path)]) == 2
    assert "error:" in capsys.readouterr().err


def test_cli_text_output_marks_skipped(tmp_path, capsys):
    path = tmp_path / "programs.json"
    path.write_text(json.dumps([program(submission_state="closed")]), encoding="utf-8")
    assert main(["--input", str(path)]) == 0
    output = capsys.readouterr().out
    assert "SKIPPED" in output
    assert "shortlist: (none)" in output
