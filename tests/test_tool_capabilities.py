from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REGISTRY = ROOT / "knowledge" / "tool_capabilities.json"
DOC = ROOT / "docs" / "TOOL_CAPABILITIES.md"

REQUIRED_KEYS = {
    "name",
    "repo",
    "category",
    "license",
    "decision",
    "gate",
    "install_pin",
    "adapter_path",
    "status",
    "when_to_use",
    "notes",
}
DECISIONS = {"implemented", "adapter", "defer", "study", "reject"}
GATES = {"none", "scope", "operator", "credentials", "never"}


def _load() -> dict:
    return json.loads(REGISTRY.read_text(encoding="utf-8"))


def _by_repo(document: dict) -> dict[str, dict]:
    entries = {}
    for entry in document["entries"]:
        repo = entry["repo"].removeprefix("https://github.com/")
        entries[repo.lower()] = entry
    return entries


def test_registry_header_and_shape():
    document = _load()
    assert document["schema_version"] == "1.0.0"
    assert document["generated_at"] == "2026-12-05"
    assert document["scope_note"] == "discovery/planning only; never authorization"
    assert isinstance(document["entries"], list) and document["entries"]
    assert set(document["decision_values"]) == DECISIONS
    assert set(document["gate_values"]) == GATES

    names = set()
    repos = set()
    for entry in document["entries"]:
        assert REQUIRED_KEYS <= set(entry), entry["name"]
        assert entry["decision"] in DECISIONS, entry["name"]
        assert entry["gate"] in GATES, entry["name"]
        assert entry["name"] not in names
        assert entry["repo"] not in repos
        names.add(entry["name"])
        repos.add(entry["repo"])


def test_review_decisions_are_reflected():
    entries = _by_repo(_load())

    semgrep = entries["semgrep/semgrep"]
    assert semgrep["decision"] == "adapter"
    assert semgrep["gate"] == "none"
    assert "tools/sast_scan.py" in semgrep["adapter_path"]

    for repo in ("streaak/keyhacks", "trufflesecurity/trufflehog"):
        assert entries[repo]["decision"] == "implemented"

    for repo in ("prowler-cloud/prowler", "carlospolop/purplepanda", "sa7mon/s3scanner", "nccgroup/scoutsuite"):
        assert entries[repo]["decision"] == "defer"
        assert entries[repo]["gate"] == "credentials"

    origin = entries["hakluke/hakoriginfinder"]
    assert origin["decision"] == "defer"
    assert origin["gate"] == "scope"
    assert "design-only" in origin["status"]

    for repo in ("lobuhi/byp4xx", "ticarpi/jwt_tool"):
        assert entries[repo]["decision"] == "defer"
        assert entries[repo]["gate"] == "operator"

    for repo in ("samet-g/tornado", "fullhunt/log4j-scan", "epinna/tplmap"):
        assert entries[repo]["decision"] == "reject"
        assert entries[repo]["gate"] == "never"

    nemesis = entries["machinexa2/nemesis"]
    assert nemesis["decision"] == "reject"
    assert nemesis["gate"] == "never"

    inventory = entries["trickest/inventory"]
    assert inventory["decision"] == "study"
    assert inventory["gate"] == "never"

    for repo in ("swisskyrepo/payloadsallthethings", "six2dez/onelistforall"):
        assert entries[repo]["decision"] == "study"
        entry = entries[repo]
        text = (entry["when_to_use"] + " " + entry["notes"]).lower()
        assert "auto-inject" in text or "vendor" in text

    assert entries["owasp/asvs"]["decision"] == "study"
    assert "docs/ASVS_MAPPING.md" in entries["owasp/asvs"]["adapter_path"]

    mobile_entries = {
        entry["name"]: entry
        for entry in _load()["entries"]
        if entry["category"] == "cheatsheets"
    }
    assert len(mobile_entries) == 2
    for entry in mobile_entries.values():
        assert entry["decision"] == "study"
        assert "skills/mobile/SKILL.md" in entry["adapter_path"]

    for repo in ("rahulkadavil/buggyapp", "nirajkharel/ad-pentesting-notes", "davidprowe/badblood"):
        assert entries[repo]["decision"] == "reject"


def test_markdown_documents_promotion_path():
    text = DOC.read_text(encoding="utf-8")
    assert "How to promote an entry" in text
    assert "knowledge/tool_capabilities.json" in text
    assert "never authorization" in text
