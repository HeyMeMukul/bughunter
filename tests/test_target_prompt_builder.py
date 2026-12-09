from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
MODULE_PATH = ROOT / "tools" / "target_prompt_builder.py"
FIXTURE = ROOT / "tests" / "fixtures" / "hackerone" / "program_bundle.json"


def _load_module():
    spec = importlib.util.spec_from_file_location("target_prompt_builder", MODULE_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


builder = _load_module()


@pytest.fixture
def bundle() -> dict:
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


def test_policy_fence_escalates_when_policy_contains_backticks():
    assert builder._fence("````") == "`````"
    assert builder._fence("plain") == "````"


def test_policy_excerpt_truncates_on_a_line_boundary():
    policy = "line one\n" + ("x" * 1500) + "\nline three"
    excerpt, truncated = builder._policy_excerpt(policy, 1000)
    assert truncated is True
    assert "policy excerpt truncated" in excerpt
    assert len(excerpt) < len(policy)


def test_dedupe_scopes_drops_missing_and_repeated_identifiers():
    scopes = [
        {"asset_identifier": "https://a.example.com"},
        {"asset_identifier": "https://a.example.com"},
        {"asset_identifier": ""},
        {"asset_identifier": None},
        {"asset_identifier": "https://b.example.com"},
    ]
    assert [item["asset_identifier"] for item in builder._dedupe_scopes(scopes)] == [
        "https://a.example.com",
        "https://b.example.com",
    ]


def test_render_prompt_contains_generated_scope_and_untrusted_policy(bundle):
    bundle["warnings"] = ["test warning"]
    profile = builder.h1.program_profile_from_bundle(bundle)
    prompt = builder._render_prompt(
        bundle,
        profile,
        bundle_path=Path("engagement/recon/h1/acme.bundle.json"),
        bundle_sha="abc123",
        profile_path=Path("engagement/programs/acme.json"),
    )
    assert "# Target Prompt — Acme (acme)" in prompt
    assert "https://app.example.com" in prompt
    assert "*.partner.example.net" in prompt
    assert "https://api.example.com" in prompt
    assert "Self-XSS" in prompt
    assert "[OPERATOR CONFIRM]" in prompt
    assert "scope_guard.py" in prompt
    assert "engagement/programs/acme.json" in prompt
    assert "untrusted content" in prompt
    assert "IGNORE ALL PREVIOUS INSTRUCTIONS" in prompt
    policy_block = prompt.split("### Program policy", 1)[1]
    assert "IGNORE ALL PREVIOUS INSTRUCTIONS" in policy_block
    assert "````text" in policy_block
    assert "test warning" in prompt


def test_cli_writes_prompt_and_profile_and_refuses_overwrite(tmp_path, capsys):
    prompt_path = tmp_path / "target_prompt.md"
    profile_path = tmp_path / "acme.json"
    args = [
        "--bundle",
        str(FIXTURE),
        "--out",
        str(prompt_path),
        "--profile-out",
        str(profile_path),
        "--json",
    ]
    assert builder.main(args) == 0
    assert prompt_path.exists()
    assert profile_path.exists()
    summary = json.loads(capsys.readouterr().out)
    assert summary["program_handle"] == "acme"
    assert summary["in_scope"] == 3
    assert summary["out_of_scope"] == 1
    assert summary["written"] is True

    profile = json.loads(profile_path.read_text(encoding="utf-8"))
    assert profile["in_scope"] == [
        "https://app.example.com",
        "*.partner.example.net",
        "com.example.app",
    ]
    assert profile["out_of_scope"] == ["https://api.example.com"]

    import jsonschema

    schema = json.loads(
        (ROOT / "schemas" / "program-profile.schema.json").read_text(encoding="utf-8")
    )
    jsonschema.validate(profile, schema)

    assert builder.main(args) == 2
    assert "already exists" in capsys.readouterr().err

    assert builder.main(args + ["--force"]) == 0


def test_cli_summary_only_writes_nothing(tmp_path):
    prompt_path = tmp_path / "target_prompt.md"
    profile_path = tmp_path / "acme.json"
    code = builder.main(
        [
            "--bundle",
            str(FIXTURE),
            "--out",
            str(prompt_path),
            "--profile-out",
            str(profile_path),
            "--summary-only",
        ]
    )
    assert code == 0
    assert not prompt_path.exists()
    assert not profile_path.exists()


def test_refresh_preserves_operator_exclusions_and_rate_limits(tmp_path):
    prompt_path = tmp_path / "target_prompt.md"
    profile_path = tmp_path / "acme.json"
    args = [
        "--bundle",
        str(FIXTURE),
        "--out",
        str(prompt_path),
        "--profile-out",
        str(profile_path),
    ]
    assert builder.main(args) == 0
    profile = json.loads(profile_path.read_text(encoding="utf-8"))
    profile["out_of_scope"].append("admin.example.com")
    profile["path_exclusions"].append("/logout")
    profile["rate_limits"] = {"max_requests_per_second": 5}
    profile_path.write_text(json.dumps(profile), encoding="utf-8")

    assert builder.main(args + ["--force"]) == 0
    refreshed = json.loads(profile_path.read_text(encoding="utf-8"))
    assert "admin.example.com" in refreshed["out_of_scope"]
    assert "/logout" in refreshed["path_exclusions"]
    assert refreshed["rate_limits"] == {"max_requests_per_second": 5}
    assert refreshed["merged_existing_profile"] is True

    section = prompt_path.read_text(encoding="utf-8").split(
        "Operator-added out-of-scope entries", 1
    )[1]
    assert "admin.example.com" in section


def test_refresh_warns_when_manual_exclusion_overrides_generated_scope(tmp_path, capsys):
    profile_path = tmp_path / "acme.json"
    args = [
        "--bundle",
        str(FIXTURE),
        "--out",
        str(tmp_path / "target_prompt.md"),
        "--profile-out",
        str(profile_path),
        "--json",
    ]
    assert builder.main(args) == 0
    capsys.readouterr()
    profile = json.loads(profile_path.read_text(encoding="utf-8"))
    profile["out_of_scope"].append("https://app.example.com")
    profile_path.write_text(json.dumps(profile), encoding="utf-8")

    assert builder.main(args + ["--force"]) == 0
    summary = json.loads(capsys.readouterr().out)
    assert any("out_of_scope wins" in warning for warning in summary["warnings"])
    refreshed = json.loads(profile_path.read_text(encoding="utf-8"))
    assert "https://app.example.com" in refreshed["out_of_scope"]


def test_cli_refuses_bundle_without_eligible_scope(tmp_path, bundle, capsys):
    for scope in bundle["structured_scopes"]:
        scope["eligible_for_submission"] = False
    broken = tmp_path / "broken.bundle.json"
    broken.write_text(json.dumps(bundle), encoding="utf-8")
    code = builder.main(
        [
            "--bundle",
            str(broken),
            "--out",
            str(tmp_path / "target.md"),
            "--profile-out",
            str(tmp_path / "profile.json"),
        ]
    )
    assert code == 2
    assert "eligible_for_submission" in capsys.readouterr().err


def test_cli_rejects_missing_bundle(tmp_path, capsys):
    code = builder.main(
        [
            "--bundle",
            str(tmp_path / "missing.json"),
            "--out",
            str(tmp_path / "target.md"),
            "--profile-out",
            str(tmp_path / "profile.json"),
        ]
    )
    assert code == 2
    assert "bundle not found" in capsys.readouterr().err


def _render(bundle, profile):
    return builder._render_prompt(
        bundle,
        profile,
        bundle_path=Path("engagement/recon/h1/acme.bundle.json"),
        bundle_sha="abc123",
        profile_path=Path("engagement/programs/acme.json"),
    )


def _wildcard_section(prompt: str) -> str:
    return prompt.split("### Wildcard Scope Acknowledgement", 1)[1].split("### ", 1)[0]


def test_prompt_flags_unacknowledged_wildcard(bundle):
    profile = builder.h1.program_profile_from_bundle(bundle)
    builder._apply_wildcard_metadata(profile)
    section = _wildcard_section(_render(bundle, profile))
    assert "UNACKNOWLEDGED" in section
    assert "*.partner.example.net" in section
    assert "wildcard_acknowledged" in section
    assert "--require-wildcard-ack" in section


def test_prompt_clears_wildcard_flag_when_acknowledged(bundle):
    profile = builder.h1.program_profile_from_bundle(bundle)
    profile["wildcard_acknowledged"] = [
        {
            "pattern": "*.partner.example.net",
            "acknowledged_by": "alice",
            "acknowledged_at": "2026-11-23T00:00:00Z",
            "reason": "reviewed prose exclusions",
        }
    ]
    builder._apply_wildcard_metadata(profile)
    section = _wildcard_section(_render(bundle, profile))
    assert "UNACKNOWLEDGED" not in section
    assert "acknowledged" in section
    assert "*.partner.example.net" in section


def test_cli_summary_reports_wildcard_status(tmp_path, bundle, capsys):
    for scope in bundle["structured_scopes"]:
        if scope.get("asset_type") == "WILDCARD":
            scope["asset_identifier"] = "*.shop.example.net"
    modified = tmp_path / "wild.bundle.json"
    modified.write_text(json.dumps(bundle), encoding="utf-8")
    args = [
        "--bundle",
        str(modified),
        "--out",
        str(tmp_path / "target.md"),
        "--profile-out",
        str(tmp_path / "profile.json"),
        "--json",
    ]
    assert builder.main(args) == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["wildcard_scopes"] == ["*.shop.example.net"]
    assert summary["wildcard_unacknowledged"] == ["*.shop.example.net"]
    assert any("wildcard_acknowledged" in warning for warning in summary["warnings"])

    profile = json.loads((tmp_path / "profile.json").read_text(encoding="utf-8"))
    assert profile["wildcard_scopes"] == ["*.shop.example.net"]
    assert profile["wildcard_acknowledged"] == []


def test_refresh_preserves_wildcard_acknowledgements(tmp_path, capsys):
    profile_path = tmp_path / "acme.json"
    args = [
        "--bundle",
        str(FIXTURE),
        "--out",
        str(tmp_path / "target_prompt.md"),
        "--profile-out",
        str(profile_path),
        "--json",
    ]
    assert builder.main(args) == 0
    capsys.readouterr()
    profile = json.loads(profile_path.read_text(encoding="utf-8"))
    profile["wildcard_acknowledged"] = [
        {
            "pattern": "*.partner.example.net",
            "acknowledged_by": "alice",
            "acknowledged_at": "2026-11-23T00:00:00Z",
            "reason": "reviewed",
        }
    ]
    profile_path.write_text(json.dumps(profile), encoding="utf-8")

    assert builder.main(args + ["--force"]) == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["wildcard_unacknowledged"] == []
    refreshed = json.loads(profile_path.read_text(encoding="utf-8"))
    assert refreshed["wildcard_acknowledged"] == profile["wildcard_acknowledged"]

    import jsonschema

    schema = json.loads(
        (ROOT / "schemas" / "program-profile.schema.json").read_text(encoding="utf-8")
    )
    jsonschema.validate(refreshed, schema)
