from __future__ import annotations

from tools.task_validator import ValidationResult, check_execution_budget


def test_network_task_without_budget_warns():
    result = ValidationResult()
    check_execution_budget("## Phase: 3 (Testing)\n\nRun the tests.", "3", result)
    assert any("rate profile" in warning.lower() for warning in result.warnings)
    assert any("request cap" in warning.lower() for warning in result.warnings)


def test_network_task_with_budget_does_not_warn():
    content = (
        "## Phase: 3 (Testing)\n\n"
        "Run with `--rate-profile quiet` and a request cap of 50.\n"
        "request_cap: 50\n"
    )
    result = ValidationResult()
    check_execution_budget(content, "3", result)
    assert result.warnings == []


def test_non_network_phase_is_not_checked():
    result = ValidationResult()
    check_execution_budget("## Phase: 0 (Recon)", "0", result)
    assert result.warnings == []
