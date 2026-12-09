#!/usr/bin/env python3
"""Validate discovered API keys against provider-owned identity endpoints.

This is the keyhacks idea with a fail-closed wrapper:

* dry-run by default — no network request is made without ``--allow-live``;
* every provider endpoint is a fixed, read-only identity/scope check;
* secrets are never printed, only masked values and SHA-256 identifiers;
* redirects are refused, responses are size-capped, and TLS verification is on;
* an approved operator-gate artifact, ``--acknowledge-provider-sharing``, and a
  request cap are required for live checks;
* ``manual``/unknown providers are refused and never contacted.

Live checks send the credential to the provider that issued it. That shares the
secret with a third party and can invalidate or burn it; the explicit
acknowledgment flag exists so that decision is never implicit.

Use only on credentials you are authorized to test. A valid key is evidence for
the owner; it is not permission to access their data.
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import re
import stat
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOLS_DIR = Path(__file__).resolve().parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import security_patterns as sp  # noqa: E402
import operator_gate  # noqa: E402

try:
    from evidence.redact import redact as redact_text
except Exception:  # pragma: no cover
    def redact_text(value: str):
        class _Result:
            text = value
        return _Result()

TOOL_VERSION = "1.0.0"
USER_AGENT = "bugbounty-framework-key-validator/1.0"
TIMEOUT_SECONDS = 10.0
MAX_RESPONSE_BYTES = 64 * 1024


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_OPENER = urllib.request.build_opener(_NoRedirectHandler)


def _utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _safe_json(raw: bytes) -> dict:
    try:
        payload = json.loads(raw.decode("utf-8", errors="replace"))
    except (ValueError, UnicodeDecodeError):
        return {}
    return payload if isinstance(payload, dict) else {}


def _redacted(value) -> str:
    return redact_text(str(value or "")).text[:200]


def _basic(username: str, password: str) -> str:
    return "Basic " + base64.b64encode(f"{username}:{password}".encode()).decode("ascii")


def _principal(body: dict) -> str:
    return ""


PROVIDERS: dict[str, dict] = {
    "github": {
        "url": "https://api.github.com/user",
        "headers": lambda secret, extra: {"Authorization": f"token {secret}"},
        "valid": lambda status, body, raw: status == 200 and bool(body.get("login")),
        "principal": lambda body: f"login={body.get('login')}",
        "revoke": "https://github.com/settings/tokens",
    },
    "gitlab": {
        "url": "https://gitlab.com/api/v4/user",
        "headers": lambda secret, extra: {"PRIVATE-TOKEN": secret},
        "valid": lambda status, body, raw: status == 200 and bool(body.get("username")),
        "principal": lambda body: f"username={body.get('username')}",
        "revoke": "https://gitlab.com/-/user_settings/personal_access_tokens",
    },
    "slack": {
        "url": "https://slack.com/api/auth.test",
        "headers": lambda secret, extra: {"Authorization": f"Bearer {secret}"},
        "valid": lambda status, body, raw: status == 200 and body.get("ok") is True,
        "invalid": lambda status, body, raw: status == 200 and body.get("ok") is False,
        "principal": lambda body: f"team={body.get('team')} user={body.get('user')}",
        "revoke": "https://api.slack.com/apps",
    },
    "sendgrid": {
        "url": "https://api.sendgrid.com/v3/scopes",
        "headers": lambda secret, extra: {"Authorization": f"Bearer {secret}"},
        "valid": lambda status, body, raw: status == 200 and isinstance(body.get("scopes"), list),
        "principal": lambda body: f"scopes={len(body.get('scopes') or [])}",
        "revoke": "https://app.sendgrid.com/settings/api_keys",
    },
    "stripe": {
        "url": "https://api.stripe.com/v1/account",
        "headers": lambda secret, extra: {"Authorization": f"Bearer {secret}"},
        "valid": lambda status, body, raw: status == 200 and bool(body.get("id")),
        "principal": lambda body: f"account={body.get('id')}",
        "revoke": "https://dashboard.stripe.com/apikeys",
    },
    "digitalocean": {
        "url": "https://api.digitalocean.com/v2/account",
        "headers": lambda secret, extra: {"Authorization": f"Bearer {secret}"},
        "valid": lambda status, body, raw: status == 200 and isinstance(body.get("account"), dict),
        "principal": lambda body: f"account={_redacted((body.get('account') or {}).get('email'))}",
        "revoke": "https://cloud.digitalocean.com/account/api/tokens",
    },
    "cloudflare": {
        "url": "https://api.cloudflare.com/client/v4/user/tokens/verify",
        "headers": lambda secret, extra: {"Authorization": f"Bearer {secret}"},
        "valid": lambda status, body, raw: status == 200
        and isinstance(body.get("result"), dict)
        and body["result"].get("status") == "active",
        "invalid": lambda status, body, raw: status == 200 and body.get("success") is False,
        "principal": lambda body: f"token_status={(body.get('result') or {}).get('status')}",
        "revoke": "https://dash.cloudflare.com/profile/api-tokens",
    },
    "npm": {
        "url": "https://registry.npmjs.org/-/whoami",
        "headers": lambda secret, extra: {"Authorization": f"Bearer {secret}"},
        "valid": lambda status, body, raw: status == 200 and bool(body.get("username")),
        "principal": lambda body: f"username={body.get('username')}",
        "revoke": "https://www.npmjs.com/settings/tokens",
    },
    "openai": {
        "url": "https://api.openai.com/v1/models",
        "headers": lambda secret, extra: {"Authorization": f"Bearer {secret}"},
        "valid": lambda status, body, raw: status == 200 and isinstance(body.get("data"), list),
        "principal": lambda body: f"models={len(body.get('data') or [])}",
        "revoke": "https://platform.openai.com/api-keys",
    },
    "anthropic": {
        "url": "https://api.anthropic.com/v1/models",
        "headers": lambda secret, extra: {
            "x-api-key": secret,
            "anthropic-version": "2023-06-01",
        },
        "valid": lambda status, body, raw: status == 200 and isinstance(body.get("data"), list),
        "principal": lambda body: f"models={len(body.get('data') or [])}",
        "revoke": "https://console.anthropic.com/settings/keys",
    },
    "huggingface": {
        "url": "https://huggingface.co/api/whoami-v2",
        "headers": lambda secret, extra: {"Authorization": f"Bearer {secret}"},
        "valid": lambda status, body, raw: status == 200 and bool(body.get("name")),
        "principal": lambda body: f"name={body.get('name')}",
        "revoke": "https://huggingface.co/settings/tokens",
    },
    "heroku": {
        "url": "https://api.heroku.com/account",
        "headers": lambda secret, extra: {
            "Authorization": f"Bearer {secret}",
            "Accept": "application/vnd.heroku+json; version=3",
        },
        "valid": lambda status, body, raw: status == 200 and bool(body.get("id") or body.get("email")),
        "principal": lambda body: f"email={_redacted(body.get('email'))}",
        "revoke": "https://dashboard.heroku.com/account/applications",
    },
    "pagerduty": {
        "url": "https://api.pagerduty.com/users/me",
        "headers": lambda secret, extra: {"Authorization": f"Token token={secret}"},
        "valid": lambda status, body, raw: status == 200 and isinstance(body.get("user"), dict),
        "principal": lambda body: f"user={(body.get('user') or {}).get('summary')}",
        "revoke": "https://support.pagerduty.com/docs/api-access-keys",
    },
    "datadog": {
        "url": "https://api.datadoghq.com/api/v1/validate",
        "headers": lambda secret, extra: {"DD-API-KEY": secret},
        "valid": lambda status, body, raw: status == 200 and body.get("valid") is True,
        "invalid": lambda status, body, raw: status == 200 and body.get("valid") is False,
        "principal": lambda body: "api_key_valid",
        "revoke": "https://app.datadoghq.com/organization-settings/api-keys",
    },
    "twilio": {
        "url": "https://api.twilio.com/2010-04-01/Accounts/{account_sid}.json",
        "requires": ("account_sid",),
        "headers": lambda secret, extra: {
            "Authorization": _basic(extra.get("account_sid", ""), secret)
        },
        "valid": lambda status, body, raw: status == 200 and bool(body.get("sid")),
        "principal": lambda body: f"account={body.get('sid')}",
        "revoke": "https://console.twilio.com/us1/account/keys",
    },
    "mailgun": {
        "url": "https://api.mailgun.net/v3/domains",
        "headers": lambda secret, extra: {"Authorization": _basic("api", secret)},
        "valid": lambda status, body, raw: status == 200 and isinstance(body.get("items"), list),
        "principal": lambda body: f"domains={len(body.get('items') or [])}",
        "revoke": "https://app.mailgun.com/settings/api_security",
    },
}

DETECTOR_MAP = {
    "github": "github", "gitlab": "gitlab", "slack": "slack", "sendgrid": "sendgrid",
    "stripe": "stripe", "digitalocean": "digitalocean", "cloudflare": "cloudflare",
    "npm": "npm", "openai": "openai", "anthropic": "anthropic", "huggingface": "huggingface",
    "heroku": "heroku", "pagerduty": "pagerduty", "datadog": "datadog", "twilio": "twilio",
    "mailgun": "mailgun",
}


def _request(provider: dict, secret: str, extra: dict, timeout: float) -> dict:
    url = provider["url"].format(**extra) if "{" in provider["url"] else provider["url"]
    headers = {
        "User-Agent": USER_AGENT,
        "Accept": "application/json",
        **provider["headers"](secret, extra),
    }
    request = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with _OPENER.open(request, timeout=timeout) as response:
            raw = response.read(MAX_RESPONSE_BYTES + 1)
            return {"status": response.status, "body": raw, "error": None}
    except urllib.error.HTTPError as exc:
        try:
            raw = exc.read(MAX_RESPONSE_BYTES + 1)
        except Exception:
            raw = b""
        return {"status": exc.code, "body": raw, "error": None}
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return {"status": 0, "body": b"", "error": str(exc)}


def _classify(provider_name: str, result: dict) -> dict:
    provider = PROVIDERS[provider_name]
    raw = result.get("body") or b""
    body = _safe_json(raw)
    status = int(result.get("status") or 0)
    if result.get("error"):
        return {"status": "error", "http_status": status, "detail": _redacted(result["error"])}
    if provider.get("valid") and provider["valid"](status, body, raw):
        principal = provider.get("principal", _principal)(body) if provider.get("principal") else ""
        return {
            "status": "valid",
            "http_status": status,
            "principal": _redacted(principal),
            "revoke": provider.get("revoke", ""),
        }
    if provider.get("invalid") and provider["invalid"](status, body, raw):
        return {"status": "invalid", "http_status": status, "detail": "provider rejected the credential"}
    if status in (401, 403):
        return {"status": "invalid", "http_status": status, "detail": "authentication rejected"}
    detail = ""
    if isinstance(body, dict):
        errors = body.get("errors") or body.get("error")
        if errors:
            detail = _redacted(json.dumps(errors)[:200])
    return {"status": "inconclusive", "http_status": status, "detail": detail or "unexpected response"}


def _load_candidates(args) -> list[dict]:
    candidates: list[dict] = []
    if args.input:
        path = Path(args.input)
        if not path.exists():
            raise SystemExit(f"input not found: {path}")
        text = path.read_text(encoding="utf-8", errors="replace")
        try:
            payload = json.loads(text)
        except json.JSONDecodeError:
            payload = [json.loads(line) for line in text.splitlines() if line.strip()]
        if isinstance(payload, dict):
            payload = payload.get("candidates") or payload.get("secrets") or [payload]
        for item in payload:
            if isinstance(item, dict) and isinstance(item.get("secret"), str):
                candidates.append(item)
    if args.trufflehog:
        path = Path(args.trufflehog)
        if not path.exists():
            raise SystemExit(f"trufflehog file not found: {path}")
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(item, dict):
                continue
            raw = item.get("Raw") or item.get("raw")
            detector = str(item.get("DetectorName") or item.get("detector") or "").lower()
            if not isinstance(raw, str) or not raw:
                continue
            provider = DETECTOR_MAP.get(detector)
            candidates.append({"secret": raw, "provider": provider, "source": "trufflehog"})
    return candidates


def _prepare(candidates: list[dict]) -> list[dict]:
    prepared = []
    for item in candidates:
        secret = item.get("secret")
        if not isinstance(secret, str) or not secret:
            continue
        provider = item.get("provider")
        if not provider:
            found = sp.detect(secret)
            if found:
                provider = found[0].provider
        provider = (provider or "manual").lower()
        if any(char in secret for char in "\r\n\x00"):
            continue
        if provider == "twilio":
            sid = str(item.get("account_sid") or "")
            if sid and not re.fullmatch(r"AC[0-9a-f]{32}", sid):
                item = {**item, "account_sid": ""}
        prepared.append({**item, "secret": secret, "provider": provider})
    return prepared


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--input", help="JSON array/object or NDJSON of candidates")
    source.add_argument("--trufflehog", help="trufflehog JSONL output")
    parser.add_argument("--allow-live", action="store_true")
    parser.add_argument(
        "--acknowledge-provider-sharing", action="store_true",
        help="required with --allow-live: accepts that the credential is sent to the provider",
    )
    parser.add_argument("--approval", help="operator_gate approval JSON (required with --allow-live)")
    parser.add_argument("--finding", default="KEY-VALIDATION", help="finding_id bound to the approval")
    parser.add_argument("--approval-note", default="", help="optional rationale recorded in the audit")
    parser.add_argument("--max-requests", type=int, default=10)
    parser.add_argument("--timeout", type=float, default=TIMEOUT_SECONDS)
    parser.add_argument("--output-dir", default="engagement/recon/secrets")
    parser.add_argument("--approvals-dir", default="engagement/approvals")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    if args.allow_live:
        if not args.acknowledge_provider_sharing:
            print(
                "error: --allow-live requires --acknowledge-provider-sharing "
                "(the credential is sent to the provider)",
                file=sys.stderr,
            )
            return 2
        if not args.approval:
            print("error: --allow-live requires --approval <operator_gate-json>", file=sys.stderr)
            return 2
        ok, reason = operator_gate.check(Path(args.approval), args.finding, "credential_validation")
        if not ok:
            print(f"error: operator approval rejected: {reason}", file=sys.stderr)
            return 1
    if not 1 <= args.max_requests <= 50:
        print("error: --max-requests must be 1-50", file=sys.stderr)
        return 2

    candidates = _prepare(_load_candidates(args))
    if not candidates:
        print("error: no candidates found", file=sys.stderr)
        return 2
    if args.input:
        mode = stat.S_IMODE(Path(args.input).stat().st_mode)
        if mode & 0o077:
            print(f"warning: {args.input} is mode {mode:o}; use chmod 600", file=sys.stderr)

    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    results = []
    requests_made = 0
    for item in candidates[: args.max_requests]:
        provider_name = item["provider"]
        masked = sp.mask(item["secret"])
        record = {
            "provider": provider_name,
            "type": (sp.detect(item["secret"])[0].name if sp.detect(item["secret"]) else "manual"),
            "masked": masked,
            "sha256": sp.digest(item["secret"]),
            "source": item.get("source", ""),
            "checked_at": _utc_now(),
        }
        if provider_name == "manual" or provider_name not in PROVIDERS:
            record.update({
                "status": "refused",
                "detail": "manual/unknown provider: no safe automated validator; not contacted",
            })
            results.append(record)
            continue
        provider = PROVIDERS[provider_name]
        missing = [field for field in provider.get("requires", ()) if not item.get(field)]
        if missing:
            record.update({"status": "manual", "detail": f"missing fields: {', '.join(missing)}"})
            results.append(record)
            continue
        if not args.allow_live:
            record.update({"status": "planned", "endpoint": provider["url"], "detail": "dry-run"})
            results.append(record)
            continue
        if requests_made >= args.max_requests:
            record.update({"status": "skipped", "detail": "request cap reached"})
            results.append(record)
            continue
        requests_made += 1
        outcome = _classify(provider_name, _request(provider, item["secret"], item, args.timeout))
        record.update(outcome)
        results.append(record)

    output_dir.mkdir(parents=True, exist_ok=True)
    jsonl_path = output_dir / "key_validation.jsonl"
    with jsonl_path.open("w", encoding="utf-8") as handle:
        for record in results:
            handle.write(json.dumps(record, sort_keys=True) + "\n")
    summary = {
        "ok": True,
        "live": bool(args.allow_live),
        "requests_made": requests_made,
        "candidates": len(candidates),
        "checked": len(results),
        "counts": {status: sum(1 for item in results if item["status"] == status)
                   for status in sorted({item["status"] for item in results})},
        "output": str(jsonl_path),
        "approval_note": (args.approval_note or None) if args.allow_live else None,
        "approval_path": args.approval if args.allow_live else None,
        "provider_sharing_acknowledged": bool(
            args.allow_live and args.acknowledge_provider_sharing
        ),
    }
    if args.allow_live:
        approvals = Path(args.approvals_dir)
        approvals.mkdir(parents=True, exist_ok=True)
        approval_payload = json.loads(Path(args.approval).read_text(encoding="utf-8"))
        audit_path = approvals / f"key-validation-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')}.json"
        audit = {
            "action": "external-key-validation",
            "approved_at": _utc_now(),
            "note": args.approval_note or approval_payload.get("note", ""),
            "approval_id": approval_payload.get("approval_id"),
            "approval_path": str(args.approval),
            "reviewer": approval_payload.get("reviewer"),
            "finding_id": args.finding,
            "provider_sharing_acknowledged": True,
            "requests_made": requests_made,
            "providers": sorted({item["provider"] for item in results}),
            "candidates": [{"provider": item["provider"], "sha256": item["sha256"]} for item in results],
            "results": results,
        }
        audit_path.write_text(json.dumps(audit, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        os.chmod(audit_path, 0o600)
        summary["audit_path"] = str(audit_path)
    (output_dir / "key_validation_summary.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    if args.json:
        print(json.dumps(summary, indent=2))
    else:
        print(f"live: {args.allow_live} | requests: {requests_made} | candidates: {len(candidates)}")
        for record in results:
            print(f"{record['provider']:<14} {record['status']:<12} {record['masked']} {record.get('principal', '')}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
