from __future__ import annotations

from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
TEMPLATES = ROOT / "tools" / "nuclei_templates"
SEVERITIES = {"info", "low", "medium", "high", "critical"}


def _templates() -> list[tuple[Path, dict]]:
    return [(path, yaml.safe_load(path.read_text(encoding="utf-8"))) for path in sorted(TEMPLATES.glob("*.yaml"))]


def test_templates_are_well_formed():
    templates = _templates()
    assert templates, "no nuclei templates found"
    ids = set()
    for path, template in templates:
        assert isinstance(template, dict), path
        assert template.get("id"), path
        assert template["id"] not in ids, f"duplicate id: {template['id']}"
        ids.add(template["id"])
        info = template.get("info") or {}
        assert info.get("name") and info.get("author"), path
        assert info.get("severity") in SEVERITIES, path
        assert info.get("tags"), path
        requests = template.get("http") or template.get("requests")
        assert isinstance(requests, list) and requests, path
        for request in requests:
            assert request.get("method") in {"GET", "POST"}, path
            assert request.get("path"), path
            assert all("{{BaseURL}}" in item for item in request["path"]), path
            assert request.get("matchers"), path
            if request["method"] == "POST":
                assert request.get("body"), f"POST without body: {path}"
            for matcher in request["matchers"]:
                assert matcher.get("type") in {"status", "word", "regex", "dsl", "size", "header"}, path


def test_templates_do_not_mutate_state():
    forbidden = {"PUT", "DELETE", "PATCH"}
    for path, template in _templates():
        for request in template.get("http") or template.get("requests") or []:
            assert request.get("method") not in forbidden, path
            assert not request.get("payloads"), f"payload fuzzing not allowed in bundled templates: {path}"
            assert "attack" not in request, f"attack mode not allowed in bundled templates: {path}"


def test_high_value_checks_are_present():
    by_id = {template["id"]: template for _, template in _templates()}
    assert "exposed-git-config" in by_id
    assert "exposed-env-file" in by_id
    assert "graphql-introspection-enabled" in by_id
    assert "cors-reflect-origin-credentials" in by_id

    cors = by_id["cors-reflect-origin-credentials"]["http"][0]
    assert cors["headers"]["Origin"] == "https://example.invalid"
    graphql = by_id["graphql-introspection-enabled"]["http"][0]
    assert "__schema" in graphql["body"]


def test_runner_uses_bundled_templates():
    runner = (ROOT / "tools" / "nuclei_runner.sh").read_text(encoding="utf-8")
    assert 'CUSTOM_TEMPLATES="$SCRIPT_DIR/nuclei_templates"' in runner
    assert '"${TEMPLATE_ARGS[@]}"' in runner
    assert "--no-custom-templates" in runner


def test_readme_documents_false_positives_and_tag_selection():
    readme = (TEMPLATES / "README.md").read_text(encoding="utf-8")
    lowered = readme.lower()
    assert "false-positive" in lowered or "false positive" in lowered
    for token in ("soft 404", "verify", "--tags", "--exclude-tags", "not a confirmed finding"):
        assert token in lowered
    assert "destructive" in lowered


def test_templates_do_not_include_bruteforce_or_secret_capture():
    forbidden = ("bruteforce", "brute-force", "credential capture", "exfiltrat", "steal")
    for path, template in _templates():
        info = template.get("info") or {}
        text = (path.read_text(encoding="utf-8") + " " + str(info.get("description", ""))).lower()
        assert not any(token in text for token in forbidden), path
