#!/usr/bin/env python3
"""Noise governor and request ledger.

Paces requests per host, caps a task's request count, backs off on 429/503, and
writes one redacted ledger row per attempt. The governor is a *pacing* layer,
not an authorization layer: callers must still run scope_guard before they
send a request.

Profiles (from ARTEX's proven defaults):

    quiet       2 req/s, burst 4,  1 in flight, 60 s GET cache
    balanced    5 req/s, burst 10, 2 in flight, 30 s GET cache
    aggressive 20 req/s, burst 40, 4 in flight, 10 s GET cache
    off         strict passthrough, no pacing and no cache

Usage:
    python3 tools/net_policy.py profiles
    python3 tools/net_policy.py fetch --url https://example.com/api --profile quiet --task TASK-001
    python3 tools/net_policy.py summary --task TASK-001

Library:
    from tools.net_policy import Governor, resolve_profile
    gov = Governor(resolve_profile("quiet"), task_id="TASK-001", request_cap=100)
    response = gov.request("GET", url)
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import argparse
import gzip
import hashlib
import json
import os
import random
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Callable

try:
    import fcntl
except ImportError:  # pragma: no cover - non-Unix fallback
    fcntl = None

DEFAULT_LEDGER_DIR = ROOT / "engagement" / "traces" / "requests"


class RequestCapExceeded(RuntimeError):
    """The task's request cap was reached; stop, do not retry."""


class BlockedByStop(RuntimeError):
    """A stop artifact exists; stop, do not retry."""


@dataclass(frozen=True)
class Profile:
    name: str
    rps: float = 0.0
    burst: int = 0
    max_per_host: int = 0
    max_global: int = 0
    jitter: float = 0.0
    cache_ttl: float = 0.0
    max_retries: int = 0
    base_delay: float = 1.0
    max_delay: float = 60.0
    user_agent: str = ""


PROFILES: dict[str, Profile] = {
    "off": Profile(name="off"),
    "quiet": Profile(
        name="quiet", rps=2, burst=4, max_per_host=1, max_global=8,
        jitter=0.5, cache_ttl=60, max_retries=3, base_delay=2, max_delay=60,
    ),
    "balanced": Profile(
        name="balanced", rps=5, burst=10, max_per_host=2, max_global=16,
        jitter=0.2, cache_ttl=30, max_retries=3, base_delay=1, max_delay=30,
    ),
    "aggressive": Profile(
        name="aggressive", rps=20, burst=40, max_per_host=4, max_global=32,
        jitter=0.1, cache_ttl=10, max_retries=2, base_delay=0.5, max_delay=10,
    ),
}


def resolve_profile(name: str | None = None) -> Profile:
    """Explicit name > NET_RATE_PROFILE/RATE_PROFILE > off."""
    value = (name or os.environ.get("NET_RATE_PROFILE") or os.environ.get("RATE_PROFILE") or "off").strip().lower()
    profile = PROFILES.get(value, PROFILES["off"])
    if value not in PROFILES:
        print(f"[net_policy] unknown profile {value!r}; using off", file=sys.stderr)
    if profile.name != "off" and not profile.user_agent:
        agent = os.environ.get("ARTEX_TARGET_USER_AGENT", "").strip()
        if agent:
            profile = Profile(**{**profile.__dict__, "user_agent": agent})
    return profile


def _utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _safe_url(url: str) -> str:
    """Keep host and path; drop userinfo and query values from the ledger."""
    parsed = urllib.parse.urlsplit(url)
    host = parsed.hostname or ""
    if parsed.port:
        host += f":{parsed.port}"
    path = parsed.path or "/"
    query = "?REDACTED" if parsed.query else ""
    return f"{parsed.scheme}://{host}{path}{query}"


def _header_key(headers: dict[str, str] | None) -> str:
    if not headers:
        return ""
    sensitive = {
        key.lower(): value for key, value in headers.items()
        if key.lower() in {"authorization", "cookie", "x-api-key", "x-auth-token"}
    }
    return hashlib.sha256(json.dumps(sensitive, sort_keys=True).encode()).hexdigest()[:16]


class RequestLedger:
    """Append-only redacted request ledger, one NDJSON file per task."""

    def __init__(self, path: Path | None = None, task_id: str = ""):
        self.task_id = task_id or "untasked"
        self.path = Path(path) if path else DEFAULT_LEDGER_DIR / f"{self.task_id}.ndjson"

    def append(self, row: dict) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(row, sort_keys=True) + "\n"
        with self.path.open("a", encoding="utf-8") as handle:
            if fcntl is not None:
                fcntl.flock(handle, fcntl.LOCK_EX)
            try:
                handle.write(payload)
                handle.flush()
            finally:
                if fcntl is not None:
                    fcntl.flock(handle, fcntl.LOCK_UN)

    def count(self) -> int:
        if not self.path.exists():
            return 0
        return sum(1 for line in self.path.read_text(encoding="utf-8").splitlines() if line.strip())

    def rows(self) -> list[dict]:
        if not self.path.exists():
            return []
        out: list[dict] = []
        for line in self.path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                continue
        return out


@dataclass
class GovernedResponse:
    status: int
    headers: dict[str, str]
    body: bytes
    url: str
    from_cache: bool = False
    attempts: int = 1
    duration_ms: int = 0

    def text(self, encoding: str = "utf-8") -> str:
        body = self.body
        content_encoding = next(
            (value for key, value in self.headers.items() if key.lower() == "content-encoding"),
            "",
        ).lower()
        if content_encoding == "gzip":
            try:
                body = gzip.decompress(body)
            except Exception:  # noqa: BLE001
                pass
        return body.decode(encoding, errors="replace")


@dataclass
class _Bucket:
    tokens: float = 0.0
    last: float = 0.0


class Governor:
    """Per-host pacing, concurrency caps, retries, cache, and a ledger."""

    def __init__(
        self,
        profile: Profile,
        *,
        task_id: str = "",
        ledger_path: Path | None = None,
        request_cap: int | None = None,
        stop_file: Path | None = None,
        clock: Callable[[], float] = time.monotonic,
        sleeper: Callable[[float], None] = time.sleep,
        rng: random.Random | None = None,
        opener: urllib.request.OpenerDirector | None = None,
    ):
        self.profile = profile
        self.task_id = task_id or "untasked"
        self.request_cap = request_cap
        self.stop_file = Path(stop_file) if stop_file else None
        self.ledger = RequestLedger(ledger_path, self.task_id)
        self._clock = clock
        self._sleep = sleeper
        self._rng = rng or random.Random()
        self._lock = threading.Lock()
        self._cond = threading.Condition(self._lock)
        self._buckets: dict[str, _Bucket] = {}
        self._inflight_host: dict[str, int] = {}
        self._inflight_global = 0
        self._count = 0
        self._cache: dict[str, tuple[float, GovernedResponse]] = {}
        handlers: list[urllib.request.BaseHandler] = [urllib.request.ProxyHandler({})]
        self._opener = opener or urllib.request.build_opener(*handlers)

    # ── pacing primitives ────────────────────────────────────────────────

    def _check_stop(self) -> None:
        if self.stop_file and self.stop_file.exists():
            raise BlockedByStop(f"stop artifact exists: {self.stop_file}")

    def _take_token(self, host: str) -> None:
        if self.profile.rps <= 0:
            return
        while True:
            with self._lock:
                now = self._clock()
                bucket = self._buckets.get(host)
                if bucket is None:
                    bucket = _Bucket(tokens=float(self.profile.burst), last=now)
                    self._buckets[host] = bucket
                bucket.tokens = min(
                    float(self.profile.burst),
                    bucket.tokens + max(0.0, now - bucket.last) * self.profile.rps,
                )
                bucket.last = now
                if bucket.tokens >= 1.0:
                    bucket.tokens -= 1.0
                    return
                wait = (1.0 - bucket.tokens) / self.profile.rps
            self._sleep(wait)

    def _acquire_inflight(self, host: str) -> None:
        if not self.profile.max_per_host and not self.profile.max_global:
            return
        with self._cond:
            while (
                (self.profile.max_per_host and self._inflight_host.get(host, 0) >= self.profile.max_per_host)
                or (self.profile.max_global and self._inflight_global >= self.profile.max_global)
            ):
                self._cond.wait(timeout=1.0)
            self._inflight_host[host] = self._inflight_host.get(host, 0) + 1
            self._inflight_global += 1

    def _release_inflight(self, host: str) -> None:
        if not self.profile.max_per_host and not self.profile.max_global:
            return
        with self._cond:
            self._inflight_host[host] = max(0, self._inflight_host.get(host, 0) - 1)
            self._inflight_global = max(0, self._inflight_global - 1)
            self._cond.notify_all()

    def _jitter(self) -> None:
        if self.profile.jitter <= 0 or self.profile.rps <= 0:
            return
        cap = min(self.profile.jitter / self.profile.rps, 0.25)
        if cap > 0:
            self._sleep(self._rng.uniform(0, cap))

    def _reserve_attempt(self) -> int:
        with self._lock:
            if self.request_cap is not None and self._count >= self.request_cap:
                if self.stop_file:
                    self.stop_file.parent.mkdir(parents=True, exist_ok=True)
                    self.stop_file.write_text(
                        f"request cap reached for {self.task_id}: {self.request_cap}\n", encoding="utf-8"
                    )
                raise RequestCapExceeded(
                    f"request cap reached for {self.task_id}: {self.request_cap}"
                )
            self._count += 1
            return self._count

    def _cache_get(self, key: str) -> GovernedResponse | None:
        if self.profile.cache_ttl <= 0:
            return None
        with self._lock:
            item = self._cache.get(key)
            if item is None:
                return None
            stored_at, response = item
            if self._clock() - stored_at > self.profile.cache_ttl:
                self._cache.pop(key, None)
                return None
            return GovernedResponse(
                status=response.status,
                headers=dict(response.headers),
                body=response.body,
                url=response.url,
                from_cache=True,
                attempts=response.attempts,
                duration_ms=0,
            )

    def _cache_put(self, key: str, response: GovernedResponse) -> None:
        if self.profile.cache_ttl <= 0 or response.status != 200 or len(response.body) > 1_000_000:
            return
        with self._lock:
            self._cache[key] = (self._clock(), response)
            if len(self._cache) > 256:
                oldest = min(self._cache, key=lambda item: self._cache[item][0])
                self._cache.pop(oldest, None)

    # ── request path ─────────────────────────────────────────────────────

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        data: bytes | str | None = None,
        timeout: float = 30.0,
    ) -> GovernedResponse:
        method = method.upper()
        host = urllib.parse.urlsplit(url).hostname or ""
        if not host:
            raise ValueError(f"URL has no host: {url}")
        self._check_stop()

        cache_key = ""
        if method in {"GET", "HEAD"} and self.profile.cache_ttl > 0:
            cache_key = f"{method} {url} {_header_key(headers)}"
            cached = self._cache_get(cache_key)
            if cached is not None:
                self.ledger.append(self._row(method, url, cached.status, len(cached.body), 0, 0, True, ""))
                return cached

        if isinstance(data, str):
            data = data.encode("utf-8")
        request_headers = dict(headers or {})
        if self.profile.user_agent and not any(key.lower() == "user-agent" for key in request_headers):
            request_headers["User-Agent"] = self.profile.user_agent

        attempt = 0
        while True:
            attempt += 1
            self._check_stop()
            self._reserve_attempt()
            self._take_token(host)
            self._jitter()
            self._acquire_inflight(host)
            started = self._clock()
            try:
                request = urllib.request.Request(url, data=data, headers=request_headers, method=method)
                with self._opener.open(request, timeout=timeout) as response:
                    body = response.read()
                    status = int(getattr(response, "status", 0) or 0)
                    response_headers = {key: value for key, value in response.headers.items()}
                duration_ms = int((self._clock() - started) * 1000)
                self.ledger.append(self._row(method, url, status, len(body), duration_ms, attempt, False, ""))
                governed = GovernedResponse(status, response_headers, body, url, False, attempt, duration_ms)
                if cache_key:
                    self._cache_put(cache_key, governed)
                return governed
            except urllib.error.HTTPError as exc:
                body = exc.read() if exc.fp else b""
                status = int(exc.code)
                response_headers = {key: value for key, value in exc.headers.items()}
                duration_ms = int((self._clock() - started) * 1000)
                self.ledger.append(self._row(method, url, status, len(body), duration_ms, attempt, False, ""))
                if (
                    status in {429, 503}
                    and attempt <= self.profile.max_retries
                    and method in {"GET", "HEAD", "OPTIONS"}
                ):
                    delay = self._retry_delay(response_headers, attempt)
                    if delay is not None:
                        self._sleep(delay)
                        continue
                return GovernedResponse(status, response_headers, body, url, False, attempt, duration_ms)
            except Exception as exc:  # noqa: BLE001
                duration_ms = int((self._clock() - started) * 1000)
                self.ledger.append(self._row(method, url, 0, 0, duration_ms, attempt, False, str(exc)[:200]))
                raise
            finally:
                self._release_inflight(host)

    def _retry_delay(self, headers: dict[str, str], attempt: int) -> float | None:
        retry_after = headers.get("Retry-After") or headers.get("retry-after")
        if retry_after:
            value = retry_after.strip()
            try:
                seconds = float(value)
            except ValueError:
                try:
                    seconds = (parsedate_to_datetime(value) - datetime.now(timezone.utc)).total_seconds()
                except Exception:  # noqa: BLE001
                    seconds = None
            if seconds is not None:
                if seconds > self.profile.max_delay:
                    return None
                return max(0.0, seconds)
        return min(self.profile.base_delay * (2 ** (attempt - 1)), self.profile.max_delay)

    def _row(
        self,
        method: str,
        url: str,
        status: int,
        size: int,
        duration_ms: int,
        attempt: int,
        cached: bool,
        error: str,
    ) -> dict:
        return {
            "ts": _utc_now(),
            "task_id": self.task_id,
            "profile": self.profile.name,
            "method": method,
            "url": _safe_url(url),
            "status": status,
            "bytes": size,
            "duration_ms": duration_ms,
            "attempt": attempt,
            "cached": cached,
            "error": error,
        }

    def count(self) -> int:
        with self._lock:
            return self._count


def fetch_text(
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    data: bytes | str | None = None,
    timeout: float = 30.0,
    profile: Profile | None = None,
    task_id: str = "",
    request_cap: int | None = None,
) -> str:
    governor = Governor(profile or resolve_profile(), task_id=task_id, request_cap=request_cap)
    return governor.request(method, url, headers=headers, data=data, timeout=timeout).text()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Noise governor and request ledger")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("profiles")

    fetch = sub.add_parser("fetch")
    fetch.add_argument("--url", required=True)
    fetch.add_argument("--method", default="GET")
    fetch.add_argument("--header", action="append", default=[])
    fetch.add_argument("--data", default=None)
    fetch.add_argument("--timeout", type=float, default=30)
    fetch.add_argument("--profile", default=None)
    fetch.add_argument("--task", default="")
    fetch.add_argument("--cap", type=int, default=None)
    fetch.add_argument("--output", help="Write the response body here")

    summary = sub.add_parser("summary")
    summary.add_argument("--task", required=True)
    summary.add_argument("--ledger", help="Ledger path (default: engagement/traces/requests/<task>.ndjson)")

    args = parser.parse_args(argv)
    if args.command == "profiles":
        print(json.dumps({name: profile.__dict__ for name, profile in PROFILES.items()}, indent=2))
        return 0

    if args.command == "summary":
        ledger = RequestLedger(Path(args.ledger) if args.ledger else None, args.task)
        rows = ledger.rows()
        by_status: dict[str, int] = {}
        by_host: dict[str, int] = {}
        for row in rows:
            by_status[str(row.get("status", 0))] = by_status.get(str(row.get("status", 0)), 0) + 1
            host = urllib.parse.urlsplit(str(row.get("url", ""))).hostname or ""
            by_host[host] = by_host.get(host, 0) + 1
        print(json.dumps({
            "task_id": args.task,
            "ledger": str(ledger.path),
            "requests": len(rows),
            "by_status": by_status,
            "by_host": by_host,
        }, indent=2, sort_keys=True))
        return 0

    headers: dict[str, str] = {}
    for item in args.header:
        if ":" not in item:
            print(f"invalid header (want Name: Value): {item}", file=sys.stderr)
            return 2
        name, value = item.split(":", 1)
        headers[name.strip()] = value.strip()

    governor = Governor(resolve_profile(args.profile), task_id=args.task, request_cap=args.cap)
    try:
        response = governor.request(args.method, args.url, headers=headers, data=args.data, timeout=args.timeout)
    except RequestCapExceeded as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
        return 2
    except BlockedByStop as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
        return 2
    if args.output:
        Path(args.output).parent.mkdir(parents=True, exist_ok=True)
        Path(args.output).write_bytes(response.body)
    print(json.dumps({
        "ok": True,
        "status": response.status,
        "bytes": len(response.body),
        "from_cache": response.from_cache,
        "attempts": response.attempts,
        "task_id": args.task,
        "ledger": str(governor.ledger.path),
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
