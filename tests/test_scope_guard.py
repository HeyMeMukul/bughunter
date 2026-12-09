from __future__ import annotations

from tools.scope_guard import evaluate


def test_in_scope(profile):
    result = evaluate(profile, "https://api.example.com/v1/invoices/8842", "BOLA", check_policy_age=False)
    assert result["in_scope"] is True
    assert result["decision_id"]


def test_out_of_scope(profile):
    result = evaluate(profile, "https://staging.example.com/v1/invoices/8842", "BOLA", check_policy_age=False)
    assert result["in_scope"] is False


def test_empty_scope_fails_closed(profile):
    profile["in_scope"] = []
    result = evaluate(profile, "https://api.example.com/v1/invoices/8842", "BOLA", check_policy_age=False)
    assert result["in_scope"] is False
    assert any("no in_scope" in reason for reason in result["reasons"])


def test_excluded_vulnerability_type(profile):
    profile["excluded_vulnerability_types"] = ["BOLA"]
    result = evaluate(profile, "https://api.example.com/v1/invoices/8842", "BOLA", check_policy_age=False)
    assert result["in_scope"] is False


def test_stale_policy_fails_closed(profile):
    profile["policy_fetched_at"] = "2020-01-01T00:00:00Z"
    result = evaluate(profile, "https://api.example.com/v1/invoices/8842", "BOLA", max_policy_age_days=30)
    assert result["in_scope"] is False
    assert any("older" in reason for reason in result["reasons"])


def test_path_exclusion(profile):
    profile["path_exclusions"] = ["/v1/internal/*"]
    result = evaluate(profile, "https://api.example.com/v1/internal/debug", "information-disclosure", check_policy_age=False)
    assert result["in_scope"] is False


def test_third_party_dependency(profile):
    profile["third_party_assets"] = ["cdn.example.com"]
    result = evaluate(profile, "https://cdn.example.com/app.js", "xss", check_policy_age=False)
    assert result["in_scope"] is False


def test_wildcard_scope_is_flagged_but_allowed_by_default(profile):
    profile["in_scope"] = ["*.example.com"]
    result = evaluate(profile, "https://sub.example.com/x", check_policy_age=False)
    assert result["in_scope"] is True
    assert result["wildcard_checks"]["in_scope_wildcards"] == ["*.example.com"]
    assert result["wildcard_checks"]["unacknowledged"] == ["*.example.com"]
    assert result["wildcard_checks"]["required"] is False


def test_require_wildcard_ack_denies_unacknowledged_wildcard(profile):
    profile["in_scope"] = ["*.example.com"]
    result = evaluate(
        profile,
        "https://sub.example.com/x",
        check_policy_age=False,
        require_wildcard_ack=True,
    )
    assert result["in_scope"] is False
    assert any("wildcard_acknowledged" in reason for reason in result["reasons"])


def test_require_wildcard_ack_allows_acknowledged_pattern_string(profile):
    profile["in_scope"] = ["*.example.com"]
    profile["wildcard_acknowledged"] = ["*.example.com"]
    result = evaluate(
        profile,
        "https://sub.example.com/x",
        check_policy_age=False,
        require_wildcard_ack=True,
    )
    assert result["in_scope"] is True
    assert result["wildcard_checks"]["unacknowledged"] == []


def test_require_wildcard_ack_allows_acknowledgement_object(profile):
    profile["in_scope"] = ["*.example.com"]
    profile["wildcard_acknowledged"] = [
        {
            "pattern": "*.example.com",
            "acknowledged_by": "alice",
            "acknowledged_at": "2026-11-23T00:00:00Z",
            "reason": "reviewed prose exclusions",
        }
    ]
    result = evaluate(
        profile,
        "https://sub.example.com/x",
        check_policy_age=False,
        require_wildcard_ack=True,
    )
    assert result["in_scope"] is True


def test_explicit_host_match_is_not_denied_by_an_unrelated_wildcard(profile):
    profile["in_scope"] = ["api.example.com", "*.example.com"]
    result = evaluate(
        profile,
        "https://api.example.com/v1/invoices",
        check_policy_age=False,
        require_wildcard_ack=True,
    )
    assert result["in_scope"] is True
    assert result["wildcard_checks"]["unacknowledged"] == ["*.example.com"]


def test_leading_dot_suffix_rule_is_treated_as_wildcard(profile):
    profile["in_scope"] = [".example.com"]
    result = evaluate(
        profile,
        "https://sub.example.com/x",
        check_policy_age=False,
        require_wildcard_ack=True,
    )
    assert result["in_scope"] is False
    assert result["wildcard_checks"]["in_scope_wildcards"] == [".example.com"]


def test_cli_require_wildcard_ack(tmp_path, capsys):
    import json

    from tools import scope_guard

    profile = {
        "program": "wild",
        "policy_fetched_at": "2026-11-23T00:00:00Z",
        "in_scope": ["*.example.com"],
        "out_of_scope": [],
    }
    path = tmp_path / "profile.json"
    path.write_text(json.dumps(profile), encoding="utf-8")
    code = scope_guard.main(
        [
            "--profile",
            str(path),
            "--url",
            "https://sub.example.com/x",
            "--require-wildcard-ack",
        ]
    )
    assert code == 1
    decision = json.loads(capsys.readouterr().out)
    assert decision["in_scope"] is False
    assert decision["wildcard_checks"]["required"] is True


def test_path_exclusion_survives_dot_segments(profile):
    profile["path_exclusions"] = ["/internal/*"]
    for url in (
        "https://api.example.com/../internal/debug",
        "https://api.example.com/api/../internal/debug",
        "https://api.example.com/%2e%2e/internal/debug",
        "https://api.example.com/api/%2E%2E/internal/debug",
        "https://api.example.com/api/%252e%252e/internal/debug",
    ):
        result = evaluate(profile, url, check_policy_age=False)
        assert result["in_scope"] is False, url
        assert result["path_has_dot_segments"] is True


def test_path_exclusion_matches_decoded_path(profile):
    profile["path_exclusions"] = ["/internal/*"]
    result = evaluate(profile, "https://api.example.com/internal%2Fdebug", check_policy_age=False)
    assert result["in_scope"] is False
    assert any("path excluded" in reason for reason in result["reasons"])


def test_url_prefix_scope_cannot_be_escaped_with_dot_segments(profile):
    profile["in_scope"] = ["https://api.example.com/api/*"]
    assert evaluate(
        profile, "https://api.example.com/api/users/1", check_policy_age=False
    )["in_scope"] is True
    for url in (
        "https://api.example.com/api/../admin",
        "https://api.example.com/api/%2e%2e/admin",
    ):
        result = evaluate(profile, url, check_policy_age=False)
        assert result["in_scope"] is False, url
        assert result["path_has_dot_segments"] is True


def test_normalized_path_is_reported(profile):
    result = evaluate(profile, "https://api.example.com/a//b/./c", check_policy_age=False)
    assert result["in_scope"] is False
    assert result["normalized_path"] == "/a/b/c"
    assert result["path_has_dot_segments"] is True
