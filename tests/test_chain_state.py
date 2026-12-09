from __future__ import annotations

from tools.chain_state import evaluate_chain


def test_untested_amplifier_blocks_reporting():
    chain = {
        "components": [
            {"id": "open-redirect", "observed": True, "proof": "redirect"},
            {"id": "oauth-theft", "observed": False},
        ],
        "final_impact_demonstrated": False,
        "claimed_severity": "critical",
    }
    result = evaluate_chain(chain)
    assert result["state"] == "CHAIN_PREREQUISITE_PARTIAL"
    assert result["reportable"] is False


def test_out_of_scope_component_blocks_chain():
    chain = {"components": [{"id": "third-party", "observed": True, "proof": "x", "out_of_scope": True}]}
    assert evaluate_chain(chain)["reportable"] is False


def test_end_to_end_chain_is_reportable():
    chain = {
        "components": [
            {"id": "redirect", "observed": True, "proof": "a"},
            {"id": "token-leak", "observed": True, "proof": "b"},
        ],
        "final_impact_demonstrated": True,
        "single_attacker_story": True,
        "single_remediation": True,
        "claimed_severity": "high",
    }
    result = evaluate_chain(chain)
    assert result["state"] == "CHAIN_REPORTABLE"
    assert result["reportable"] is True
