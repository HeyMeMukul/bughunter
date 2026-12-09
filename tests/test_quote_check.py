from __future__ import annotations

import gzip
import json
from pathlib import Path

from tools.evidence.hash_manifest import build_manifest
from tools.evidence.quote_check import check_finding, check_quotes


def test_fixture_quote_passes(fixture_dir, finding):
    result = check_finding(finding, fixture_dir / "evidence")
    assert result["passed"] is True, result
    assert result["matched"] == 1
    assert result["checked"] == 1
    assert result["matches"][0]["file"] == "response-001.raw"


def test_paraphrase_fails(fixture_dir, finding):
    finding["proof"]["quotes"][0]["text"] = "the invoice belonged to the victim tenant"
    result = check_finding(finding, fixture_dir / "evidence")
    assert result["passed"] is False
    assert result["unmatched"]
    assert result["matched"] == 0


def test_short_quote_is_skipped(fixture_dir, finding):
    finding["proof"]["quotes"][0]["text"] = "victim"
    result = check_finding(finding, fixture_dir / "evidence")
    assert result["passed"] is False
    assert result["skipped"] == 1
    assert result["checked"] == 0


def test_missing_bundle_fails_closed(tmp_path, finding):
    result = check_finding(finding, tmp_path / "missing")
    assert result["passed"] is False
    assert result["errors"]


def test_gzip_body_is_decoded(tmp_path):
    bundle = tmp_path / "gzip-bundle"
    bundle.mkdir()
    body = gzip.compress(b'{"marker":"victim-invoice-8842"}')
    raw = b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\n" + body
    (bundle / "response-001.raw").write_bytes(raw)
    build_manifest(
        bundle,
        finding_id="FIND-001",
        target="https://api.example.com/v1/invoices/8842",
        program="example",
        policy_version="2026-11-06T00:00:00Z",
        account_roles=["attacker"],
    )
    result = check_quotes(
        [{"text": '"marker":"victim-invoice-8842"', "source": "response-001.raw"}],
        bundle,
    )
    assert result["passed"] is True, result


def test_empty_quotes_fail(tmp_path):
    result = check_quotes([], tmp_path)
    assert result["passed"] is False
    assert "no quotes supplied" in " ".join(result["errors"])


def test_cli_exit_codes(fixture_dir, finding, capsys):
    from tools.evidence import quote_check

    finding_path = fixture_dir / "finding.json"
    assert quote_check.main(["--finding", str(finding_path), "--bundle", str(fixture_dir / "evidence")]) == 0
    capsys.readouterr()

    finding["proof"]["quotes"][0]["text"] = "a paraphrase that is not in the capture"
    finding_path.write_text(json.dumps(finding), encoding="utf-8")
    assert quote_check.main(["--finding", str(finding_path), "--bundle", str(fixture_dir / "evidence")]) == 1


def test_manifest_path_escape_is_rejected(tmp_path):
    bundle = tmp_path / "bundle"
    bundle.mkdir()
    outside = tmp_path / "outside.raw"
    outside.write_text('{"marker":"victim-invoice-8842"}', encoding="utf-8")
    manifest = {
        "entries": [
            {"file": "../outside.raw", "type": "response", "sha256": "0" * 64}
        ]
    }
    (bundle / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    result = check_quotes(
        [{"text": '"marker":"victim-invoice-8842"', "source": "../outside.raw"}],
        bundle,
        verify_hashes=False,
    )
    assert result["passed"] is False
    assert any("escapes" in error for error in result["errors"])


def test_update_finding_writes_receipt(fixture_dir, finding):
    from tools.evidence import quote_check

    path = fixture_dir / "finding.json"
    finding["proof"]["quote_check"] = {}
    path.write_text(json.dumps(finding), encoding="utf-8")
    code = quote_check.main([
        "--finding", str(path),
        "--bundle", str(fixture_dir / "evidence"),
        "--update-finding",
    ])
    assert code == 0
    updated = json.loads(path.read_text(encoding="utf-8"))
    assert updated["proof"]["quote_check"]["passed"] is True
    assert updated["proof"]["quote_check"]["matched"] == 1
