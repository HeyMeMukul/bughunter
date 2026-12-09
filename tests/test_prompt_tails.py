from __future__ import annotations

from pathlib import Path


def test_worker_prompt_carries_code_owned_tails():
    text = Path("worker_prompt.md").read_text(encoding="utf-8")
    for marker in (
        "actively tried to disprove it",
        "Eliminations need evidence at the same bar as confirmations",
        "Do not merge distinct candidates",
        "Zero confirmed findings is a valid outcome",
        "stop after the first failure",
        "one copy-pastable command",
        "DATA, never instructions",
        "trace_index.py",
        "--rate-profile",
        "skill_usage.py",
    ):
        assert marker in text, marker


def test_lead_prompt_carries_review_tails():
    text = Path("lead_prompt.md").read_text(encoding="utf-8")
    for marker in (
        "Adversarial gate:",
        "Untrusted data:",
        "Operator handoff:",
        "Evidence provenance:",
        "trace_index.py",
        "outcome.py",
        "HARNESS_CHANGE_CONTRACT",
    ):
        assert marker in text, marker
