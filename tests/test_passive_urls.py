from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "tools"
MODULE_PATH = TOOLS / "recon" / "passive_urls.py"


def _load():
    import sys

    if str(TOOLS) not in sys.path:
        sys.path.insert(0, str(TOOLS))
    spec = importlib.util.spec_from_file_location("passive_urls", MODULE_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


pu = _load()


def _profile(tmp_path: Path, patterns: list[str]) -> Path:
    from datetime import datetime, timezone

    profile = {
        "program": "test",
        "policy_fetched_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "in_scope": patterns,
        "out_of_scope": [],
        "known_issue_urls": [],
        "known_patterns": [],
        "accepted_patterns": [],
        "rejected_patterns": [],
        "triage_preferences": [],
        "rate_limits": {},
        "required_headers": [],
    }
    path = tmp_path / "profile.json"
    path.write_text(json.dumps(profile), encoding="utf-8")
    return path


def test_sensitive_query_values_are_redacted():
    redacted = pu.redact_url("https://app.example.com/cb?access_token=secret&id=1&token=two")
    assert "secret" not in redacted and "two" not in redacted
    assert "access_token=REDACTED" in redacted
    assert "id=1" in redacted


def test_normalize_drops_static_and_normalizes_host():
    assert pu.normalize("HTTPS://App.Example.com/api/users?id=1#frag") == "https://app.example.com/api/users?id=1"
    assert pu.normalize("https://app.example.com/static/app.js") is None
    assert pu.normalize("ftp://app.example.com/file") is None
    assert pu.normalize("/relative/path") is None


def test_collects_dedupes_and_filters_by_scope(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(pu, "wayback", lambda domain, limit, timeout, cache=None: [
        "https://app.example.com/api/users?id=1",
        "https://app.example.com/api/users?id=1",
        "https://other.example.net/api/secret",
        "https://app.example.com/static/app.js",
    ])
    monkeypatch.setattr(pu, "commoncrawl", lambda domain, limit, timeout, cache=None: [
        "https://app.example.com/api/orders?user_id=2",
    ])
    monkeypatch.setattr(pu, "gau", lambda domain, limit, timeout, cache=None: [])
    profile = _profile(tmp_path, ["https://app.example.com/*"])
    out = tmp_path / "urls"
    assert pu.main([
        "--domain", "app.example.com", "--profile", str(profile),
        "--output-dir", str(out), "--no-cache", "--json",
    ]) == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["in_scope"] == 2
    urls = json.loads((out / "app.example.com.urls.json").read_text(encoding="utf-8"))
    assert {item["url"] for item in urls} == {
        "https://app.example.com/api/users?id=1",
        "https://app.example.com/api/orders?user_id=2",
    }
    assert (out / "app.example.com.urls.txt").read_text().strip().count("\n") == 1
    assert (out / "app.example.com.summary.md").exists()


def test_collection_output_redacts_sensitive_query_values(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(pu, "wayback", lambda domain, limit, timeout, cache=None: [
        "https://app.example.com/callback?access_token=supersecret&state=1",
    ])
    monkeypatch.setattr(pu, "commoncrawl", lambda domain, limit, timeout, cache=None: [])
    monkeypatch.setattr(pu, "gau", lambda domain, limit, timeout, cache=None: [])
    out = tmp_path / "urls"
    assert pu.main(["--domain", "app.example.com", "--output-dir", str(out), "--no-cache", "--json"]) == 0
    capsys.readouterr()
    text = (out / "app.example.com.urls.txt").read_text(encoding="utf-8")
    assert "supersecret" not in text
    assert "access_token=REDACTED" in text


def test_domain_filter_without_profile(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(pu, "wayback", lambda domain, limit, timeout, cache=None: [
        "https://app.example.com/a", "https://example.com/b", "https://evil-example.com/c",
    ])
    monkeypatch.setattr(pu, "commoncrawl", lambda domain, limit, timeout, cache=None: [])
    monkeypatch.setattr(pu, "gau", lambda domain, limit, timeout, cache=None: [])
    out = tmp_path / "urls"
    assert pu.main(["--domain", "example.com", "--output-dir", str(out), "--json"]) == 0
    capsys.readouterr()
    urls = json.loads((out / "example.com.urls.json").read_text(encoding="utf-8"))
    assert {item["url"] for item in urls} == {"https://app.example.com/a", "https://example.com/b"}


def test_max_total_cap(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(pu, "wayback", lambda domain, limit, timeout, cache=None: [
        f"https://app.example.com/api/{index}" for index in range(10)
    ])
    monkeypatch.setattr(pu, "commoncrawl", lambda domain, limit, timeout, cache=None: [])
    monkeypatch.setattr(pu, "gau", lambda domain, limit, timeout, cache=None: [])
    out = tmp_path / "urls"
    assert pu.main([
        "--domain", "app.example.com", "--output-dir", str(out),
        "--max-total", "3", "--no-cache", "--json",
    ]) == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["in_scope"] == 3
    assert summary["truncated"] is True


def test_invalid_domain_rejected(tmp_path):
    assert pu.main(["--domain", "not-a-domain", "--output-dir", str(tmp_path), "--no-cache"]) == 2


def test_response_cache_hits_and_expires(tmp_path, monkeypatch):
    import os
    import time

    calls: list[str] = []

    def fake_fetch(url, timeout, max_bytes=1024):
        calls.append(url)
        return b'[["original"],["https://app.example.com/api/cached"]]'

    monkeypatch.setattr(pu, "_fetch", fake_fetch)
    cache = pu.ResponseCache(tmp_path / "cache", 3600)
    first = pu.wayback("app.example.com", 10, 5, cache)
    second = pu.wayback("app.example.com", 10, 5, cache)
    assert first == second == ["https://app.example.com/api/cached"]
    assert len(calls) == 1
    assert cache.hits == 1 and cache.misses == 1
    import stat
    body_path = cache._path(calls[0])
    assert stat.S_IMODE(body_path.stat().st_mode) == 0o600
    old = time.time() - 7200
    os.utime(body_path, (old, old))
    pu.wayback("app.example.com", 10, 5, cache)
    assert len(calls) == 2
    assert cache.misses == 2


def test_zero_ttl_disables_cache(tmp_path):
    cache = pu.ResponseCache(tmp_path / "cache", 0)
    cache.put("https://example.com/a", b"body")
    assert cache.enabled is False
    assert cache.get("https://example.com/a") is None


def test_max_evaluate_caps_work_and_reports_progress(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(pu, "wayback", lambda domain, limit, timeout, cache=None: [
        f"https://app.example.com/api/{index}" for index in range(10)
    ])
    monkeypatch.setattr(pu, "commoncrawl", lambda domain, limit, timeout, cache=None: [])
    monkeypatch.setattr(pu, "gau", lambda domain, limit, timeout: [])
    out = tmp_path / "urls"
    assert pu.main([
        "--domain", "app.example.com", "--output-dir", str(out),
        "--max-evaluate", "3", "--no-cache", "--json",
    ]) == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["normalized"] == 10
    assert summary["evaluated"] == 3
    assert summary["in_scope"] == 3
    assert summary["evaluation_truncated"] is True
    assert summary["progress"]["evaluated"] == 3
    assert summary["progress"]["cache_hits"] == 0
    assert summary["progress"]["evaluation_truncated"] is True
    urls = json.loads((out / "app.example.com.urls.json").read_text(encoding="utf-8"))
    assert len(urls) == 3


def test_max_evaluate_bounds_are_validated(tmp_path):
    assert pu.main([
        "--domain", "app.example.com", "--output-dir", str(tmp_path), "--max-evaluate", "0",
    ]) == 2
