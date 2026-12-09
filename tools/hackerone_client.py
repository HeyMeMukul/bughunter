#!/usr/bin/env python3
"""Read-only HackerOne Hacker API client.

Used by the local ``hackerone`` MCP server (``tools/mcp/hackerone_mcp.py``) and
by ``tools/target_prompt_builder.py``. Only ``GET`` requests are implemented:
there is no code path that can submit, modify, or delete anything on HackerOne.

Credentials are resolved in this order:

1. ``H1_API_USERNAME`` / ``H1_API_TOKEN`` (``H1_USERNAME`` also accepted)
2. ``HACKERONE_API_USERNAME`` / ``HACKERONE_API_TOKEN``
3. simple ``export KEY=value`` lines in ``engagement/.creds.sh`` (the file is
   parsed, never executed)

The token is never logged, returned, or written to an artifact.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

API_BASE = "https://api.hackerone.com/v1"
USER_AGENT = "bugbounty-framework-h1-mcp/1.0"
TIMEOUT_SECONDS = 30
MAX_RESPONSE_BYTES = 8 * 1024 * 1024
MIN_INTERVAL_SECONDS = 0.2
MAX_PAGE_SIZE = 100
MAX_SCOPE_ITEMS = 10_000

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_CREDS_FILE = REPO_ROOT / "engagement" / ".creds.sh"
DEFAULT_BUNDLE_DIR = REPO_ROOT / "engagement" / "recon" / "h1"

HANDLE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
USERNAME_KEYS = ("H1_API_USERNAME", "H1_USERNAME", "HACKERONE_API_USERNAME")
TOKEN_KEYS = ("H1_API_TOKEN", "HACKERONE_API_TOKEN")
CREDS_KEYS = frozenset(USERNAME_KEYS + TOKEN_KEYS)
RETRY_STATUS = {429, 500, 502, 503, 504}
WEB_ASSET_TYPES = {"api", "cidr", "domain", "ip_address", "uri", "url", "wildcard"}

_LAST_CALL = [0.0]


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse redirects so the Authorization header never follows a new host."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_NO_REDIRECT_OPENER = urllib.request.build_opener(_NoRedirectHandler)


class HackerOneError(RuntimeError):
    """A safe, token-free error suitable for returning to the model."""


def _utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def validate_handle(handle: str) -> str:
    if not isinstance(handle, str):
        raise HackerOneError("program handle must be a string")
    handle = handle.strip()
    if not HANDLE_RE.fullmatch(handle):
        raise HackerOneError(
            "invalid program handle: expected 1-64 characters from [A-Za-z0-9_-], "
            "starting with an alphanumeric character"
        )
    return handle


def _read_creds_file(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    try:
        text = Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return values
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export "):].strip()
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        if key not in CREDS_KEYS:
            continue
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
            value = value[1:-1]
        if value:
            values[key] = value
    return values


def _resolve_credentials(env: dict[str, str] | None = None) -> tuple[str, str, str]:
    env = dict(os.environ) if env is None else dict(env)
    creds_path = Path(env.get("H1_CREDS_FILE", DEFAULT_CREDS_FILE))
    file_values = _read_creds_file(creds_path)
    used_file = False
    for key, value in file_values.items():
        if not env.get(key):
            env[key] = value
            used_file = True
    username = next((env[key] for key in USERNAME_KEYS if env.get(key)), "")
    token = next((env[key] for key in TOKEN_KEYS if env.get(key)), "")
    if not username or not token:
        raise HackerOneError(
            "HackerOne API credentials missing. Add export H1_API_USERNAME=<handle> and "
            "export H1_API_TOKEN=<token> to engagement/.creds.sh (the local MCP parses "
            "simple KEY=value lines), or export them before starting opencode. Create the "
            "token at https://hackerone.com/settings/api_token/edit."
        )
    if any(value.startswith("$") or "${" in value for value in (username, token)):
        raise HackerOneError(
            "HackerOne credential value uses shell expansion, which the local MCP does "
            "not evaluate. Use literal values in engagement/.creds.sh or export "
            "H1_API_USERNAME and H1_API_TOKEN before starting opencode."
        )
    return username.strip(), token.strip(), str(creds_path) if used_file else "environment"


def credentials(env: dict[str, str] | None = None) -> tuple[str, str]:
    username, token, _ = _resolve_credentials(env)
    return username, token


def credential_source(env: dict[str, str] | None = None) -> str:
    try:
        _, _, source = _resolve_credentials(env)
        return source
    except HackerOneError:
        return "missing"


def auth_header(username: str, token: str) -> str:
    raw = f"{username}:{token}".encode("utf-8")
    return "Basic " + base64.b64encode(raw).decode("ascii")


def _build_url(path: str, params: dict | None = None) -> str:
    if (
        not isinstance(path, str)
        or not path.startswith("/")
        or path.startswith("//")
        or "://" in path
        or "\\" in path
        or ".." in path
    ):
        raise HackerOneError(f"invalid API path: {path!r}")
    url = API_BASE + path
    if params:
        clean = {key: value for key, value in params.items() if value is not None}
        if clean:
            url += "?" + urllib.parse.urlencode(clean, doseq=True)
    return url


def _throttle(min_interval: float) -> None:
    now = time.monotonic()
    delta = now - _LAST_CALL[0]
    if delta < min_interval:
        time.sleep(min_interval - delta)
    _LAST_CALL[0] = time.monotonic()


def _error_detail(exc: urllib.error.HTTPError) -> str:
    try:
        raw = exc.read(4096)
    except Exception:  # pragma: no cover - defensive
        return exc.reason or "no response body"
    try:
        payload = json.loads(raw.decode("utf-8", errors="replace"))
    except (ValueError, UnicodeDecodeError):
        return raw.decode("utf-8", errors="replace").strip()[:300] or "empty response body"
    errors = payload.get("errors") if isinstance(payload, dict) else None
    if isinstance(errors, list) and errors:
        parts = []
        for item in errors[:3]:
            if isinstance(item, dict):
                text = item.get("title") or item.get("detail") or item.get("status")
                if text:
                    parts.append(str(text))
            elif item:
                parts.append(str(item))
        if parts:
            return "; ".join(parts)[:300]
    return json.dumps(payload, ensure_ascii=False)[:300]


def _retry_delay(exc: urllib.error.HTTPError, attempt: int) -> float:
    retry_after = exc.headers.get("Retry-After") if exc.headers else None
    if retry_after:
        try:
            return min(max(float(retry_after), 0.5), 10.0)
        except ValueError:
            pass
    return min(1.5 * (attempt + 1), 5.0)


def request_json(
    path: str,
    params: dict | None = None,
    *,
    env: dict[str, str] | None = None,
    opener=None,
    timeout: float = TIMEOUT_SECONDS,
    throttle: bool = True,
    retries: int = 1,
    min_interval: float = MIN_INTERVAL_SECONDS,
) -> dict:
    """GET a HackerOne API path and return decoded JSON. Never sends non-GET."""
    url = _build_url(path, params)
    username, token = credentials(env=env)
    headers = {
        "Accept": "application/json",
        "Authorization": auth_header(username, token),
        "User-Agent": USER_AGENT,
    }
    call = opener or _NO_REDIRECT_OPENER.open
    last_error = ""
    for attempt in range(retries + 1):
        if throttle:
            _throttle(min_interval)
        request = urllib.request.Request(url, headers=headers, method="GET")
        try:
            with call(request, timeout=timeout) as response:
                raw = response.read(MAX_RESPONSE_BYTES + 1)
        except urllib.error.HTTPError as exc:
            detail = _error_detail(exc)
            last_error = f"HackerOne API GET {path} failed: HTTP {exc.code}: {detail}"
            if exc.code in RETRY_STATUS and attempt < retries:
                time.sleep(_retry_delay(exc, attempt))
                continue
            raise HackerOneError(last_error) from None
        except urllib.error.URLError as exc:
            last_error = f"HackerOne API GET {path} failed: {exc.reason}"
            if attempt < retries:
                time.sleep(min(1.5 * (attempt + 1), 5.0))
                continue
            raise HackerOneError(last_error) from None
        except TimeoutError:
            last_error = f"HackerOne API GET {path} timed out after {timeout:.0f}s"
            if attempt < retries:
                time.sleep(min(1.5 * (attempt + 1), 5.0))
                continue
            raise HackerOneError(last_error) from None
        if len(raw) > MAX_RESPONSE_BYTES:
            raise HackerOneError(
                f"HackerOne API GET {path} response exceeded {MAX_RESPONSE_BYTES} bytes"
            )
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise HackerOneError(
                f"HackerOne API GET {path} returned invalid JSON"
            ) from None
        if not isinstance(payload, dict):
            raise HackerOneError(f"HackerOne API GET {path} returned an unexpected JSON shape")
        return payload
    raise HackerOneError(last_error or f"HackerOne API GET {path} failed")


def _page_number(page: int) -> int:
    if isinstance(page, bool) or not isinstance(page, int) or page < 1:
        raise HackerOneError("page must be an integer >= 1")
    return page


def _page_size(size: int) -> int:
    if isinstance(size, bool) or not isinstance(size, int) or not 1 <= size <= MAX_PAGE_SIZE:
        raise HackerOneError(f"page_size must be an integer between 1 and {MAX_PAGE_SIZE}")
    return size


def _compact(mapping: dict, keys: tuple[str, ...]) -> dict:
    result = {}
    for key in keys:
        value = mapping.get(key)
        if value is not None:
            result[key] = value
    return result


def _program_summary(item: dict) -> dict:
    attributes = item.get("attributes") or {}
    summary = {"id": item.get("id")}
    summary.update(
        _compact(
            attributes,
            (
                "handle",
                "name",
                "state",
                "submission_state",
                "offers_bounties",
                "open_scope",
                "gold_standard_safe_harbor",
                "triage_active",
                "started_accepting_at",
                "currency",
                "bounty_earned_for_user",
                "number_of_reports_for_user",
            ),
        )
    )
    return summary


def _scope_summary(item: dict) -> dict:
    attributes = item.get("attributes") or {}
    summary = {"id": item.get("id")}
    summary.update(
        _compact(
            attributes,
            (
                "asset_type",
                "asset_identifier",
                "eligible_for_submission",
                "eligible_for_bounty",
                "max_severity",
                "instruction",
                "reference",
                "confidentiality_requirement",
                "integrity_requirement",
                "availability_requirement",
            ),
        )
    )
    return summary


def list_programs(page: int = 1, size: int = 25, **kwargs) -> dict:
    page = _page_number(page)
    size = _page_size(size)
    data = request_json(
        "/hackers/programs",
        {"page[number]": page, "page[size]": size},
        **kwargs,
    )
    items = data.get("data") or []
    return {
        "page": page,
        "page_size": size,
        "count": len(items),
        "has_next": bool((data.get("links") or {}).get("next")),
        "programs": [_program_summary(item) for item in items if isinstance(item, dict)],
    }


def get_program(handle: str, **kwargs) -> dict:
    handle = validate_handle(handle)
    data = request_json(f"/hackers/programs/{urllib.parse.quote(handle, safe='')}", **kwargs)
    item = data.get("data")
    if not isinstance(item, dict) and data.get("type") == "program":
        # The live API returns this endpoint as a bare resource while the
        # list/scope endpoints use the JSON:API ``data`` envelope. Accept both
        # shapes; an error body has neither ``type=program`` nor ``attributes``.
        item = data
    if not isinstance(item, dict):
        raise HackerOneError(f"HackerOne returned no program for handle {handle}")
    attributes = item.get("attributes") or {}
    program = {"id": item.get("id")}
    program.update(
        _compact(
            attributes,
            (
                "handle",
                "name",
                "policy",
                "state",
                "submission_state",
                "offers_bounties",
                "open_scope",
                "gold_standard_safe_harbor",
                "triage_active",
                "started_accepting_at",
                "currency",
                "allows_bounty_splitting",
                "bounty_earned_for_user",
                "number_of_reports_for_user",
                "number_of_valid_reports_for_user",
            ),
        )
    )
    return {"program": program}


def get_structured_scopes(
    handle: str,
    page: int = 1,
    page_size: int = MAX_PAGE_SIZE,
    max_pages: int = 1,
    **kwargs,
) -> dict:
    handle = validate_handle(handle)
    page = _page_number(page)
    page_size = _page_size(page_size)
    if isinstance(max_pages, bool) or not isinstance(max_pages, int) or not 1 <= max_pages <= 100:
        raise HackerOneError("max_pages must be an integer between 1 and 100")
    scopes: list[dict] = []
    pages_fetched = 0
    has_next = False
    for offset in range(max_pages):
        current = page + offset
        data = request_json(
            f"/hackers/programs/{urllib.parse.quote(handle, safe='')}/structured_scopes",
            {"page[number]": current, "page[size]": page_size},
            **kwargs,
        )
        items = [item for item in (data.get("data") or []) if isinstance(item, dict)]
        has_next = bool((data.get("links") or {}).get("next"))
        pages_fetched += 1
        scopes.extend(_scope_summary(item) for item in items)
        if len(scopes) >= MAX_SCOPE_ITEMS or not has_next or not items:
            break
    truncated = bool(
        has_next and (len(scopes) >= MAX_SCOPE_ITEMS or pages_fetched >= max_pages)
    )
    return {
        "handle": handle,
        "count": len(scopes),
        "pages_fetched": pages_fetched,
        "has_next": has_next,
        "truncated": truncated,
        "structured_scopes": scopes[:MAX_SCOPE_ITEMS],
    }


def get_scope_exclusions(handle: str, **kwargs) -> dict:
    handle = validate_handle(handle)
    data = request_json(
        f"/hackers/programs/{urllib.parse.quote(handle, safe='')}/scope_exclusions",
        **kwargs,
    )
    exclusions = []
    for item in data.get("data") or []:
        if not isinstance(item, dict):
            continue
        attributes = item.get("attributes") or {}
        exclusions.append(
            {
                "id": item.get("id"),
                "category": attributes.get("category"),
                "details": attributes.get("details"),
            }
        )
    return {"handle": handle, "count": len(exclusions), "scope_exclusions": exclusions}


def list_my_reports(page: int = 1, size: int = 25, **kwargs) -> dict:
    page = _page_number(page)
    size = _page_size(size)
    data = request_json(
        "/hackers/me/reports",
        {"page[number]": page, "page[size]": size},
        **kwargs,
    )
    reports = []
    for item in data.get("data") or []:
        if not isinstance(item, dict):
            continue
        attributes = item.get("attributes") or {}
        relationships = item.get("relationships") or {}
        program = ((relationships.get("program") or {}).get("data") or {}).get("attributes") or {}
        weakness = ((relationships.get("weakness") or {}).get("data") or {}).get("attributes") or {}
        reports.append(
            {
                "id": item.get("id"),
                **_compact(
                    attributes,
                    (
                        "title",
                        "state",
                        "created_at",
                        "disclosed_at",
                        "bounty_awarded_at",
                    ),
                ),
                "program": program.get("handle"),
                "weakness": weakness.get("name"),
            }
        )
    return {
        "page": page,
        "page_size": size,
        "count": len(reports),
        "has_next": bool((data.get("links") or {}).get("next")),
        "reports": reports,
    }


def get_report(report_id: int, **kwargs) -> dict:
    if isinstance(report_id, bool) or not isinstance(report_id, int) or report_id < 1:
        raise HackerOneError("report_id must be a positive integer")
    data = request_json(f"/hackers/reports/{report_id}", **kwargs)
    item = data.get("data")
    if not isinstance(item, dict):
        raise HackerOneError(f"HackerOne returned no report for id {report_id}")
    attributes = item.get("attributes") or {}
    relationships = item.get("relationships") or {}
    program = ((relationships.get("program") or {}).get("data") or {}).get("attributes") or {}
    weakness = ((relationships.get("weakness") or {}).get("data") or {}).get("attributes") or {}
    severity = ((relationships.get("severity") or {}).get("data") or {}).get("attributes") or {}
    structured_scope = (
        (relationships.get("structured_scope") or {}).get("data") or {}
    ).get("attributes") or {}
    bounties = []
    for bounty in (relationships.get("bounties") or {}).get("data") or []:
        if not isinstance(bounty, dict):
            continue
        bounty_attributes = bounty.get("attributes") or {}
        bounties.append(
            _compact(
                bounty_attributes,
                ("amount", "bonus_amount", "awarded_amount", "awarded_currency", "created_at"),
            )
        )
    report = {"id": item.get("id")}
    report.update(
        _compact(
            attributes,
            (
                "title",
                "state",
                "created_at",
                "triaged_at",
                "closed_at",
                "disclosed_at",
                "vulnerability_information",
            ),
        )
    )
    report.update(
        {
            "program": program.get("handle"),
            "weakness": weakness.get("name"),
            "severity": severity.get("rating"),
            "structured_scope": structured_scope.get("asset_identifier"),
            "bounties": bounties,
        }
    )
    return {"report": report}


def search_hacktivity(
    query: str | None = None,
    page: int = 1,
    size: int = 25,
    sort: str = "-latest_disclosable_activity_at",
    **kwargs,
) -> dict:
    page = _page_number(page)
    size = _page_size(size)
    if query is not None and not isinstance(query, str):
        raise HackerOneError("query must be a string")
    allowed_sort = {
        "latest_disclosable_activity_at",
        "-latest_disclosable_activity_at",
        "disclosed_at",
        "-disclosed_at",
        "total_awarded_amount",
        "-total_awarded_amount",
        "votes",
        "-votes",
    }
    if sort not in allowed_sort:
        raise HackerOneError(f"sort must be one of: {', '.join(sorted(allowed_sort))}")
    params = {"sort": sort, "page[number]": page, "page[size]": size}
    if query and query.strip():
        params["queryString"] = query.strip()
    data = request_json("/hackers/hacktivity", params, **kwargs)
    items = []
    for item in data.get("data") or []:
        if not isinstance(item, dict):
            continue
        attributes = item.get("attributes") or {}
        relationships = item.get("relationships") or {}
        program = ((relationships.get("program") or {}).get("data") or {}).get("attributes") or {}
        items.append(
            {
                "id": item.get("id"),
                **_compact(
                    attributes,
                    (
                        "title",
                        "url",
                        "substate",
                        "severity_rating",
                        "cwe",
                        "total_awarded_amount",
                        "disclosed_at",
                    ),
                ),
                "program": program.get("handle"),
            }
        )
    return {
        "page": page,
        "page_size": size,
        "count": len(items),
        "has_next": bool((data.get("links") or {}).get("next")),
        "items": items,
    }


def check_credentials(*, env: dict[str, str] | None = None, **kwargs) -> dict:
    username, _, source = _resolve_credentials(env=env)
    data = request_json("/hackers/programs", {"page[size]": 1}, env=env, **kwargs)
    items = data.get("data") or []
    return {
        "ok": True,
        "api_user": username,
        "credential_source": source,
        "programs_visible": len(items),
        "has_more": bool((data.get("links") or {}).get("next")),
    }


def _bundle_warnings(program: dict, scopes: list[dict], truncated: bool) -> list[str]:
    warnings = [
        "Out-of-scope assets are only those with eligible_for_submission=false. "
        "The Hacker API does not expose prose asset exclusions; review the policy text "
        "and add any excluded hosts to the generated program profile before testing."
    ]
    if not program.get("policy"):
        warnings.append("The program returned no policy text; do not test until the policy is reviewed.")
    if not any(scope.get("eligible_for_submission") is True for scope in scopes):
        warnings.append("No structured scope is eligible_for_submission=true; do not test.")
    if truncated:
        warnings.append(
            "Structured-scope retrieval was truncated; re-run with a higher max_pages "
            "before trusting the scope list."
        )
    return warnings


def fetch_program_bundle(
    handle: str,
    *,
    output_dir: str | Path | None = None,
    max_pages: int = 100,
    env: dict[str, str] | None = None,
    opener=None,
    throttle: bool = True,
) -> dict:
    """Fetch program + scopes + exclusions and write an immutable input bundle."""
    handle = validate_handle(handle)
    if isinstance(max_pages, bool) or not isinstance(max_pages, int) or not 1 <= max_pages <= 100:
        raise HackerOneError("max_pages must be an integer between 1 and 100")
    fetched_at = _utc_now()
    kwargs = {"env": env, "opener": opener, "throttle": throttle}
    program = get_program(handle, **kwargs)["program"]
    scope_result = get_structured_scopes(
        handle, page_size=MAX_PAGE_SIZE, max_pages=max_pages, **kwargs
    )
    exclusions = get_scope_exclusions(handle, **kwargs)["scope_exclusions"]
    scopes = scope_result["structured_scopes"]
    warnings = _bundle_warnings(program, scopes, scope_result["truncated"])
    bundle = {
        "schema_version": "1.0.0",
        "source": f"{API_BASE}/hackers/programs/{handle}",
        "policy_url": f"https://hackerone.com/{handle}",
        "program_handle": handle,
        "fetched_at": fetched_at,
        "program": program,
        "structured_scopes": scopes,
        "scope_exclusions": exclusions,
        "scope_retrieval": {
            "pages_fetched": scope_result["pages_fetched"],
            "has_next": scope_result["has_next"],
            "truncated": scope_result["truncated"],
            "max_pages": max_pages,
        },
        "warnings": warnings,
    }
    payload = json.dumps(bundle, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()
    target_dir = Path(output_dir) if output_dir else DEFAULT_BUNDLE_DIR
    target_dir.mkdir(parents=True, exist_ok=True)
    target = target_dir / f"{handle}.bundle.json"
    temporary = target.with_name(f".{target.name}.tmp")
    temporary.write_text(payload, encoding="utf-8")
    os.chmod(temporary, 0o600)
    os.replace(temporary, target)
    eligible = [scope for scope in scopes if scope.get("eligible_for_submission") is True]
    return {
        "ok": True,
        "path": str(target),
        "sha256": digest,
        "bytes": len(payload.encode("utf-8")),
        "fetched_at": fetched_at,
        "policy_url": bundle["policy_url"],
        "program": {
            key: program.get(key)
            for key in (
                "handle",
                "name",
                "state",
                "submission_state",
                "offers_bounties",
                "open_scope",
                "gold_standard_safe_harbor",
            )
            if program.get(key) is not None
        },
        "counts": {
            "structured_scopes": len(scopes),
            "eligible_for_submission": len(eligible),
            "eligible_for_bounty": sum(
                1 for scope in scopes if scope.get("eligible_for_bounty") is True
            ),
            "scope_exclusions": len(exclusions),
            "policy_chars": len(program.get("policy") or ""),
        },
        "warnings": warnings,
    }


def _unique(values: list[str]) -> list[str]:
    seen = set()
    result = []
    for value in values:
        if value and value not in seen:
            seen.add(value)
            result.append(value)
    return result


def program_profile_from_bundle(
    bundle: dict,
    *,
    source_path: str | None = None,
    source_sha256: str | None = None,
) -> dict:
    """Build a schema-valid program profile from a fetched bundle (fail-closed)."""
    if not isinstance(bundle, dict):
        raise HackerOneError("bundle must be a JSON object")
    program = bundle.get("program")
    scopes = bundle.get("structured_scopes")
    if not isinstance(program, dict) or not isinstance(scopes, list):
        raise HackerOneError("bundle is missing program or structured_scopes")
    bundle_handle = bundle.get("program_handle")
    program_handle = program.get("handle")
    if bundle_handle and program_handle and bundle_handle != program_handle:
        raise HackerOneError("bundle.program_handle does not match bundle.program.handle")
    handle = validate_handle(str(bundle_handle or program_handle or ""))
    fetched_at = bundle.get("fetched_at")
    if not isinstance(fetched_at, str) or len(fetched_at) < 10:
        raise HackerOneError("bundle.fetched_at is missing or invalid")

    in_scope: list[str] = []
    out_of_scope: list[str] = []
    non_web_assets: list[dict] = []
    for scope in scopes:
        if not isinstance(scope, dict):
            continue
        identifier = scope.get("asset_identifier")
        if not isinstance(identifier, str) or not identifier.strip():
            continue
        identifier = identifier.strip()
        if scope.get("eligible_for_submission") is False:
            out_of_scope.append(identifier)
            continue
        if scope.get("eligible_for_submission") is True:
            in_scope.append(identifier)
            asset_type = str(scope.get("asset_type") or "").strip().lower()
            if asset_type and asset_type not in WEB_ASSET_TYPES:
                non_web_assets.append(
                    {
                        "asset_identifier": identifier,
                        "asset_type": scope.get("asset_type"),
                        "instruction": scope.get("instruction"),
                    }
                )

    exclusions = bundle.get("scope_exclusions") or []
    triage_preferences = []
    rejected_patterns = []
    for exclusion in exclusions:
        if not isinstance(exclusion, dict):
            continue
        category = str(exclusion.get("category") or "").strip()
        details = str(exclusion.get("details") or "").strip()
        if category:
            rejected_patterns.append(category)
        if category or details:
            triage_preferences.append(
                "API scope exclusion — " + " — ".join(part for part in (category, details) if part)
            )

    profile = {
        "program": str(program.get("name") or handle),
        "program_handle": handle,
        "policy_url": str(bundle.get("policy_url") or f"https://hackerone.com/{handle}"),
        "policy_fetched_at": fetched_at,
        "in_scope": _unique(in_scope),
        "out_of_scope": _unique(out_of_scope),
        "path_exclusions": [],
        "api_version_exclusions": [],
        "excluded_vulnerability_types": [],
        "third_party_assets": [],
        "known_issue_urls": [],
        "known_patterns": [],
        "accepted_patterns": [],
        "rejected_patterns": _unique(rejected_patterns),
        "triage_preferences": triage_preferences,
        "rate_limits": {},
        "required_headers": [],
        "scope_exclusions": exclusions,
        "non_web_assets": non_web_assets,
        "source_bundle": source_path,
        "source_bundle_sha256": source_sha256,
        "generated_at": _utc_now(),
    }
    if not profile["in_scope"]:
        raise HackerOneError(
            "No assets with eligible_for_submission=true were returned; refusing to build a "
            "program profile that would authorize nothing."
        )
    return profile
