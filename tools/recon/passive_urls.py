#!/usr/bin/env python3
"""Passive historical URL collection (gau/Wayback/Common Crawl inspired).

Collects URLs from public archives without crawling the target, normalizes and
deduplicates them, and filters them through ``scope_guard`` when a program
profile is supplied. Output is a Phase 1 seed list for katana/ffuf/mapping.

The tool never sends traffic to the target itself.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOLS_DIR = Path(__file__).resolve().parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

try:
    import scope_guard
except Exception:  # pragma: no cover
    scope_guard = None

TOOL_VERSION = "1.0.1"
USER_AGENT = "bugbounty-framework-passive-urls/1.0"
MAX_RESPONSE_BYTES = 20 * 1024 * 1024
DEFAULT_CACHE_TTL = 86400
DEFAULT_CACHE_DIR = "engagement/recon/.cache/passive_urls"
STATIC_EXTENSIONS = {
    "png", "jpg", "jpeg", "gif", "webp", "svg", "ico", "css", "woff", "woff2",
    "ttf", "otf", "eot", "mp4", "webm", "mp3", "wav", "pdf", "zip", "gz", "tar",
    "map", "js", "mjs", "cjs", "exe", "dmg", "apk", "ipa", "bin", "dat",
}
SOURCES = ("wayback", "commoncrawl", "gau")
SENSITIVE_PARAM = re.compile(
    r"(?i)^(access_token|auth|authorization|code|key|password|passwd|refresh_token|secret|session|sig|signature|token)$"
)


def _utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


class ResponseCache:
    """Small TTL cache for public archive responses (CDX/Common Crawl).

    Cache keys are URL hashes, values are raw response bodies with the file
    mtime as the fetch timestamp. Writes are atomic; no target traffic is cached.
    """

    def __init__(self, directory: Path | None, ttl: int):
        self.directory = directory
        self.ttl = ttl
        self.hits = 0
        self.misses = 0

    @property
    def enabled(self) -> bool:
        return self.directory is not None and self.ttl > 0

    def _path(self, url: str) -> Path:
        return self.directory / (hashlib.sha256(url.encode("utf-8")).hexdigest() + ".body")

    def get(self, url: str) -> bytes | None:
        if not self.enabled:
            return None
        path = self._path(url)
        try:
            stat = path.stat()
        except OSError:
            self.misses += 1
            return None
        if time.time() - stat.st_mtime > self.ttl:
            self.misses += 1
            return None
        try:
            body = path.read_bytes()
        except OSError:
            self.misses += 1
            return None
        self.hits += 1
        return body

    def put(self, url: str, body: bytes) -> None:
        if not self.enabled:
            return
        self.directory.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.directory, 0o700)
        except OSError:
            pass
        path = self._path(url)
        temporary = path.with_name(path.name + f".tmp.{os.getpid()}")
        temporary.write_bytes(body)
        try:
            os.chmod(temporary, 0o600)
        except OSError:
            pass
        os.replace(temporary, path)

    def stats(self) -> dict:
        return {
            "enabled": self.enabled,
            "ttl": self.ttl,
            "hits": self.hits,
            "misses": self.misses,
        }


def _fetch(url: str, timeout: float, max_bytes: int = MAX_RESPONSE_BYTES) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "*/*"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            raw = response.read(max_bytes + 1)
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise RuntimeError(str(exc)) from None
    if len(raw) > max_bytes:
        raise RuntimeError(f"response exceeds {max_bytes} bytes")
    return raw


def _fetch_cached(url: str, timeout: float, cache: ResponseCache | None = None) -> bytes:
    if cache is not None:
        cached = cache.get(url)
        if cached is not None:
            return cached
    raw = _fetch(url, timeout)
    if cache is not None:
        cache.put(url, raw)
    return raw


def _fetch_json(url: str, timeout: float, cache: ResponseCache | None = None):
    return json.loads(_fetch_cached(url, timeout, cache).decode("utf-8", errors="replace"))


def _fetch_text(url: str, timeout: float, cache: ResponseCache | None = None) -> str:
    return _fetch_cached(url, timeout, cache).decode("utf-8", errors="replace")


def wayback(domain: str, limit: int, timeout: float, cache: ResponseCache | None = None) -> list[str]:
    url = (
        "https://web.archive.org/cdx/search/cdx?"
        + urllib.parse.urlencode({
            "url": f"{domain}/*",
            "output": "json",
            "fl": "original",
            "collapse": "urlkey",
            "limit": limit,
        })
    )
    try:
        payload = _fetch_json(url, timeout, cache)
    except (RuntimeError, ValueError):
        return []
    if not isinstance(payload, list):
        return []
    rows = payload[1:] if payload and payload[0] == ["original"] else payload
    return [row[0] for row in rows if isinstance(row, list) and row and isinstance(row[0], str)]


def commoncrawl(domain: str, limit: int, timeout: float, cache: ResponseCache | None = None) -> list[str]:
    try:
        collections = _fetch_json("https://index.commoncrawl.org/collinfo.json", timeout, cache)
    except (RuntimeError, ValueError):
        return []
    if not isinstance(collections, list) or not collections:
        return []
    api = collections[0].get("cdx-api") if isinstance(collections[0], dict) else None
    if not api:
        return []
    url = (
        api
        + "?"
        + urllib.parse.urlencode({
            "url": f"{domain}/*",
            "output": "json",
            "fl": "url",
            "limit": limit,
        })
    )
    try:
        text = _fetch_text(url, timeout, cache)
    except RuntimeError:
        return []
    urls = []
    for line in text.splitlines():
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(item, dict) and isinstance(item.get("url"), str):
            urls.append(item["url"])
    return urls


def gau(domain: str, limit: int, timeout: float) -> list[str]:
    if not shutil.which("gau"):
        return []
    try:
        result = subprocess.run(
            ["gau", "--subs", domain],
            capture_output=True,
            text=True,
            timeout=min(timeout * 4, 300),
        )
    except (subprocess.SubprocessError, OSError):
        return []
    if result.returncode != 0:
        return []
    return [line.strip() for line in result.stdout.splitlines() if line.strip()][:limit]


def normalize(value: str) -> str | None:
    value = (value or "").strip()
    if not value or len(value) > 2000:
        return None
    if value.startswith("//"):
        value = "https:" + value
    try:
        parsed = urllib.parse.urlsplit(value)
    except ValueError:
        return None
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return None
    host = parsed.hostname.lower()
    if "." not in host and host != "localhost":
        return None
    path = parsed.path or "/"
    extension = path.rsplit(".", 1)[-1].lower() if "." in path.rsplit("/", 1)[-1] else ""
    if extension in STATIC_EXTENSIONS:
        return None
    netloc = host if not parsed.port else f"{host}:{parsed.port}"
    return urllib.parse.urlunsplit((parsed.scheme, netloc, path, parsed.query, ""))


def redact_url(value: str) -> str:
    parsed = urllib.parse.urlsplit(value)
    pairs = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
    redacted = [
        (key, "REDACTED" if SENSITIVE_PARAM.match(key) else item)
        for key, item in pairs
    ]
    return urllib.parse.urlunsplit(
        (parsed.scheme, parsed.netloc, parsed.path, urllib.parse.urlencode(redacted, doseq=True), "")
    )


def _host_in_domain(url: str, domain: str) -> bool:
    host = urllib.parse.urlsplit(url).hostname or ""
    return host == domain or host.endswith("." + domain)


def filter_urls(urls: list[str], domain: str, profile: dict | None) -> tuple[list[str], int]:
    kept = []
    dropped = 0
    for url in urls:
        if profile is not None:
            if scope_guard is None:
                raise RuntimeError("PyYAML is required for --profile scope filtering")
            decision = scope_guard.evaluate(profile, url, check_policy_age=False)
            allowed = bool(decision["in_scope"])
        else:
            allowed = _host_in_domain(url, domain)
        if allowed:
            kept.append(url)
        else:
            dropped += 1
    return kept, dropped


def _summary(meta: dict, sources: dict, urls: list[dict], dropped: int) -> str:
    lines = [
        f"# Passive historical URLs — {meta['domain']}",
        "",
        f"- Collected at: {meta['collected_at']}",
        f"- Sources: {', '.join(f'{name}={count}' for name, count in sources.items())}",
        f"- Normalized: {meta['normalized']} | evaluated: {meta['evaluated']}",
        f"- Unique in-scope URLs: {len(urls)}",
        f"- Dropped by scope/domain filter: {dropped}",
        f"- Cache: {meta['cache']['hits']} hit(s), {meta['cache']['misses']} miss(es), "
        f"ttl={meta['cache']['ttl']}s",
        f"- Evaluation truncated: {meta['evaluation_truncated']}",
        "",
        "## Sample",
        "",
        *[f"- {item['url']}" for item in urls[:30]],
        "",
        "Treat historical URLs as leads, not authorization. Re-check each asset with `scope_guard.py`.",
    ]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--domain", required=True, help="target domain, e.g. example.com")
    parser.add_argument("--profile", help="optional scope-guard profile for filtering")
    parser.add_argument("--output-dir", default="engagement/recon/urls")
    parser.add_argument("--source", action="append", choices=SOURCES, help="repeatable; default all")
    parser.add_argument("--limit-per-source", type=int, default=20000)
    parser.add_argument("--max-total", type=int, default=50000)
    parser.add_argument(
        "--max-evaluate", type=int, default=50000,
        help="maximum normalized URLs passed through scope evaluation (default 50000)",
    )
    parser.add_argument("--cache-dir", default=DEFAULT_CACHE_DIR)
    parser.add_argument("--cache-ttl", type=int, default=DEFAULT_CACHE_TTL, help="cache TTL seconds (0 disables)")
    parser.add_argument("--no-cache", action="store_true", help="disable the local archive-response cache")
    parser.add_argument("--timeout", type=float, default=30.0)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    raw = args.domain.strip()
    parsed = urllib.parse.urlsplit(raw if "://" in raw else f"https://{raw}")
    domain = (parsed.hostname or "").lower()
    if not domain or "." not in domain:
        print("error: --domain must contain a registrable domain", file=sys.stderr)
        return 2
    if not 1 <= args.limit_per_source <= 100000:
        print("error: --limit-per-source must be 1-100000", file=sys.stderr)
        return 2
    if not 1 <= args.max_total <= 200000:
        print("error: --max-total must be 1-200000", file=sys.stderr)
        return 2
    if not 1 <= args.max_evaluate <= 200000:
        print("error: --max-evaluate must be 1-200000", file=sys.stderr)
        return 2
    if args.cache_ttl < 0:
        print("error: --cache-ttl must be >= 0", file=sys.stderr)
        return 2

    profile = None
    if args.profile:
        profile = scope_guard.load_profile(Path(args.profile)) if scope_guard else None

    cache = None if args.no_cache else ResponseCache(Path(args.cache_dir), args.cache_ttl)
    selected = args.source or list(SOURCES)
    collected: dict[str, list[str]] = {}
    if "wayback" in selected:
        collected["wayback"] = wayback(domain, args.limit_per_source, args.timeout, cache)
    if "commoncrawl" in selected:
        collected["commoncrawl"] = commoncrawl(domain, args.limit_per_source, args.timeout, cache)
    if "gau" in selected:
        collected["gau"] = gau(domain, args.limit_per_source, args.timeout)

    seen: dict[str, str] = {}
    for source, values in collected.items():
        for value in values:
            url = normalize(value)
            if not url:
                continue
            seen.setdefault(redact_url(url), source)
    normalized = list(seen)
    evaluation_cap = min(args.max_total, args.max_evaluate)
    evaluated = normalized[:evaluation_cap]
    kept, dropped = filter_urls(evaluated, domain, profile)
    urls = [{"url": url, "source": seen[url]} for url in kept]
    cache_stats = cache.stats() if cache is not None else {
        "enabled": False, "ttl": args.cache_ttl, "hits": 0, "misses": 0,
    }

    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / f"{domain}.urls.txt").write_text(
        "\n".join(item["url"] for item in urls) + "\n", encoding="utf-8"
    )
    (output_dir / f"{domain}.urls.json").write_text(
        json.dumps(urls, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    meta = {
        "tool": "passive_urls.py",
        "version": TOOL_VERSION,
        "domain": domain,
        "collected_at": _utc_now(),
        "profile": args.profile,
        "sources": {name: len(values) for name, values in collected.items()},
        "normalized": len(normalized),
        "evaluated": len(evaluated),
        "in_scope": len(urls),
        "dropped": dropped,
        "cache": cache_stats,
        "truncated": len(normalized) > args.max_total,
        "evaluation_truncated": len(normalized) > args.max_evaluate,
    }
    meta["progress"] = {
        "sources": meta["sources"],
        "normalized": meta["normalized"],
        "evaluated": meta["evaluated"],
        "in_scope": meta["in_scope"],
        "dropped": dropped,
        "cache_hits": cache_stats["hits"],
        "cache_misses": cache_stats["misses"],
        "truncated": meta["truncated"],
        "evaluation_truncated": meta["evaluation_truncated"],
    }
    (output_dir / f"{domain}.summary.json").write_text(
        json.dumps(meta, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    (output_dir / f"{domain}.summary.md").write_text(
        _summary(meta, meta["sources"], urls, dropped), encoding="utf-8"
    )
    if args.json:
        print(json.dumps({"ok": True, "output_dir": str(output_dir), **meta}, indent=2))
    else:
        print(f"domain: {domain}")
        print(f"sources: {meta['sources']}")
        print(f"unique in-scope URLs: {len(urls)} | dropped: {dropped}")
        print(f"output: {output_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
