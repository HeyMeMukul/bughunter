#!/usr/bin/env python3
"""Offline JWT header and claim inspector.

This tool decodes the base64url header and payload of a compact JWT and reports
selected claims. It is deliberately *not* a JWT verifier:

* no signature verification;
* no JWKS or key discovery, and no network access of any kind;
* no secret cracking;
* no token replay or request to a target.

A decoded claim is unverified data. It becomes evidence only after the JWT
oracle validates the actual server boundary. The raw token and signature are
never printed or written; only a masked descriptor and a SHA-256 identifier are
retained.
"""
from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

TOOL_VERSION = "1.0.0"
DEFAULT_SKEW_SECONDS = 60
MAX_SKEW_SECONDS = 3600
MAX_INPUT_BYTES = 64 * 1024
MAX_DISPLAY_CHARS = 300
MAX_LIST_VALUES = 50

JWT_RE = re.compile(r"^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$")
KID_SUSPICIOUS_RE = re.compile(r"(\.\.|[/\\'\"\x00;]|--|://|%2e|%2f)", re.IGNORECASE)

KNOWN_ALG_FAMILIES = {"none", "HS", "RS", "ES", "PS"}
ACCESS_LIFETIME_LIMIT = 60 * 60
REFRESH_LIFETIME_LIMIT = 30 * 24 * 60 * 60


class JwtError(ValueError):
    """A typed, non-secret inspection failure."""


def _utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _safe_iso(epoch: float) -> str | None:
    try:
        return (
            datetime.fromtimestamp(epoch, tz=timezone.utc)
            .replace(microsecond=0)
            .isoformat()
            .replace("+00:00", "Z")
        )
    except (OverflowError, OSError, ValueError):
        return None


def _truncate(value: str, limit: int = MAX_DISPLAY_CHARS) -> str:
    if len(value) <= limit:
        return value
    return value[:limit] + "...[truncated]"


def _display(value: Any) -> Any:
    if isinstance(value, str):
        return _truncate(value)
    if isinstance(value, (bool, int, float)) or value is None:
        return value
    return f"<{type(value).__name__}>"


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _masked_token(token: str) -> str:
    return f"***.***.*** ({token.count('.') + 1} segments, {len(token)} chars)"


def _token_sha256(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _read_input(raw: str) -> tuple[str, dict]:
    """Normalize a raw token, ``Bearer <jwt>``, or ``@path`` input."""
    if not isinstance(raw, str):
        raise JwtError("token input must be a string")
    source = "argument"
    path: Path | None = None
    value = raw.strip()
    if not value:
        raise JwtError("no token supplied")

    if value.startswith("@"):
        source = "file"
        path_text = value[1:].strip()
        if not path_text:
            raise JwtError("@path requires a file path")
        path = Path(path_text).expanduser()
        try:
            if path.stat().st_size > MAX_INPUT_BYTES:
                raise JwtError(f"token file is larger than {MAX_INPUT_BYTES} bytes")
            value = path.read_text(encoding="utf-8", errors="strict").strip()
        except JwtError:
            raise
        except UnicodeDecodeError:
            raise JwtError("token file is not valid UTF-8") from None
        except OSError:
            raise JwtError(f"could not read token file: {path}") from None
        if not value:
            raise JwtError("token file is empty")

    fmt = "raw"
    if value.lower().startswith("authorization:"):
        value = value.split(":", 1)[1].strip()
        fmt = "authorization_header"
    if value.lower().startswith("bearer "):
        value = value[7:].strip()
        fmt = "bearer"
    if not value:
        raise JwtError("token input is empty after removing the Bearer prefix")
    if any(character.isspace() for character in value):
        raise JwtError("input must be exactly one compact JWT; use @path for a token file")

    meta = {
        "source": source,
        "format": fmt,
        "path": str(path) if path is not None else None,
    }
    return value, meta


def _b64url_decode(segment: str, label: str) -> bytes:
    if not segment:
        raise JwtError(f"{label} segment is empty")
    if "=" in segment:
        raise JwtError(f"{label} segment is padded; compact JWT uses unpadded base64url")
    try:
        raw = base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))
    except (binascii.Error, ValueError):
        raise JwtError(f"{label} segment is not valid base64url") from None
    if not raw:
        raise JwtError(f"{label} segment decodes to empty bytes")
    return raw


def _decode_object(segment: str, label: str) -> dict:
    raw = _b64url_decode(segment, label)
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        raise JwtError(f"{label} segment is not UTF-8 JSON") from None
    try:
        value = json.loads(text)
    except json.JSONDecodeError:
        raise JwtError(f"{label} segment is not valid JSON") from None
    if not isinstance(value, dict):
        raise JwtError(f"{label} segment is not a JSON object")
    return value


def _algorithm(header: dict) -> tuple[str | None, str, list[dict]]:
    observations: list[dict] = []
    alg = header.get("alg")
    if not isinstance(alg, str) or not alg.strip():
        observations.append(
            _observation(
                "alg_missing",
                "high",
                "Header has no usable alg value; treat the token as malformed until the server behavior is proven.",
            )
        )
        return None, "missing", observations

    normalized = alg.strip().lower()
    if normalized == "none":
        family = "none"
        observations.append(
            _observation(
                "alg_none",
                "high",
                "alg=none means the token is unsigned. Only the JWT oracle can prove whether an in-scope endpoint accepts it.",
            )
        )
    elif normalized.startswith("hs"):
        family = "HS"
        observations.append(
            _observation(
                "alg_symmetric",
                "info",
                "HS* uses a shared secret. This inspector does not test secret strength or cracking.",
            )
        )
    elif normalized.startswith("rs"):
        family = "RS"
        observations.append(
            _observation(
                "alg_asymmetric",
                "info",
                "RS* uses asymmetric keys. No JWKS was fetched and no key-confusion test was performed.",
            )
        )
    elif normalized.startswith("es"):
        family = "ES"
        observations.append(
            _observation(
                "alg_asymmetric",
                "info",
                "ES* uses asymmetric keys. No JWKS was fetched and no algorithm-confusion test was performed.",
            )
        )
    elif normalized.startswith("ps"):
        family = "PS"
        observations.append(
            _observation(
                "alg_asymmetric",
                "info",
                "PS* uses RSA-PSS. No JWKS was fetched and no algorithm-confusion test was performed.",
            )
        )
    else:
        family = "other"
        observations.append(
            _observation(
                "alg_unknown",
                "medium",
                f"alg={_truncate(alg, 80)} is outside the recognised none/HS/RS/ES/PS families; verify the implementation before trusting it.",
            )
        )
    return _truncate(alg, 80), family, observations


def _observation(code: str, severity: str, message: str) -> dict:
    return {
        "code": code,
        "severity": severity,
        "message": message,
        "promotion": "blocked",
        "requires_oracle": True,
    }


def _time_claim(payload: dict, name: str, now: float, skew: int) -> dict:
    if name not in payload:
        return {"present": False, "claim": name, "status": "missing"}
    value = payload.get(name)
    if not _is_number(value):
        return {
            "present": True,
            "claim": name,
            "status": "invalid_type",
            "value_type": type(value).__name__,
        }

    delta = float(value) - now
    if name == "exp":
        if delta < -skew:
            status = "expired"
        elif delta <= 0:
            status = "expires_within_skew"
        else:
            status = "valid"
    elif name == "nbf":
        if delta > skew:
            status = "not_yet_valid"
        elif delta > 0:
            status = "within_skew"
        else:
            status = "valid"
    else:  # iat
        if delta > skew:
            status = "in_future"
        elif delta > 0:
            status = "within_skew"
        else:
            status = "valid"

    return {
        "present": True,
        "claim": name,
        "epoch": value,
        "iso": _safe_iso(float(value)),
        "status": status,
        "delta_seconds": round(delta, 3),
        "skew_seconds": skew,
    }


def _audience(payload: dict) -> dict:
    if "aud" not in payload:
        return {"present": False, "claim": "aud", "type": "missing", "count": 0, "values": []}
    value = payload.get("aud")
    if isinstance(value, str):
        values = [_truncate(value)]
        kind = "string"
    elif isinstance(value, list):
        values = [_display(item) for item in value]
        kind = "list"
    else:
        values = []
        kind = type(value).__name__
    return {
        "present": True,
        "claim": "aud",
        "type": kind,
        "count": len(values),
        "values": values[:MAX_LIST_VALUES],
        "truncated": len(values) > MAX_LIST_VALUES,
    }


def _list_claim(payload: dict, name: str) -> dict:
    if name not in payload:
        return {"present": False, "claim": name, "type": "missing", "count": 0, "values": []}
    value = payload.get(name)
    if isinstance(value, str):
        values = [part for part in re.split(r"[\s,]+", value.strip()) if part]
        kind = "string"
    elif isinstance(value, list):
        values = [_display(item) for item in value]
        kind = "list"
    else:
        values = [_display(value)]
        kind = type(value).__name__
    return {
        "present": True,
        "claim": name,
        "type": kind,
        "count": len(values),
        "values": values[:MAX_LIST_VALUES],
        "truncated": len(values) > MAX_LIST_VALUES,
    }


def _tenant(payload: dict) -> tuple[Any, str | None]:
    for key in ("tenant", "tenant_id", "tid", "org_id", "org"):
        if key in payload:
            return _display(payload.get(key)), key
    return None, None


def _token_kind(header: dict, payload: dict) -> tuple[str, str]:
    candidates = (
        ("header.typ", header.get("typ")),
        ("claim.token_use", payload.get("token_use")),
        ("claim.token_type", payload.get("token_type")),
        ("claim.typ", payload.get("typ")),
    )
    for source, value in candidates:
        if not isinstance(value, str):
            continue
        lowered = value.strip().lower()
        if "refresh" in lowered:
            return "refresh", source
        if "access" in lowered or lowered in {"at+jwt", "bearer"}:
            return "access", source
        if lowered in {"id", "id_token", "id+jwt"} or lowered.startswith("id_"):
            return "id", source
    return "access", "default"


def _header_value(header: dict, name: str) -> Any:
    value = header.get(name)
    if value is None:
        return None
    return _display(value)


def inspect_token(token: str, now_epoch: float | None = None, skew_seconds: int = DEFAULT_SKEW_SECONDS) -> dict:
    """Decode one compact JWT and return a redacted, hypothesis-only report."""
    if not isinstance(token, str):
        raise JwtError("token input must be a string")
    token = token.strip()
    if not token:
        raise JwtError("no token supplied")
    if len(token) > MAX_INPUT_BYTES:
        raise JwtError(f"token is larger than {MAX_INPUT_BYTES} bytes")
    if not JWT_RE.fullmatch(token):
        raise JwtError(
            "input is not a compact three-segment JWT (expected unpadded base64url header.payload.signature)"
        )
    if not 0 <= skew_seconds <= MAX_SKEW_SECONDS:
        raise JwtError(f"skew must be between 0 and {MAX_SKEW_SECONDS} seconds")

    parts = token.split(".")
    header = _decode_object(parts[0], "header")
    payload = _decode_object(parts[1], "payload")
    signature_present = bool(parts[2])
    now = float(now_epoch) if now_epoch is not None else datetime.now(timezone.utc).timestamp()

    alg, alg_family, observations = _algorithm(header)
    if alg_family == "none" and signature_present:
        observations.append(
            _observation(
                "signature_present_with_none",
                "medium",
                "A non-empty signature is present with alg=none; this inspector ignores it and so may a broken verifier. Test the boundary.",
            )
        )
    elif alg_family not in {"none", "missing"} and not signature_present:
        observations.append(
            _observation(
                "signature_missing",
                "high",
                f"Algorithm {alg or '<unknown>'} normally requires a signature, but the third segment is empty.",
            )
        )

    exp = _time_claim(payload, "exp", now, skew_seconds)
    nbf = _time_claim(payload, "nbf", now, skew_seconds)
    iat = _time_claim(payload, "iat", now, skew_seconds)

    if not exp["present"]:
        observations.append(
            _observation(
                "exp_missing",
                "medium",
                "No exp claim: token lifetime cannot be bounded from the payload alone.",
            )
        )
    elif exp["status"] == "invalid_type":
        observations.append(
            _observation(
                "exp_invalid",
                "medium",
                "exp is not a NumericDate; expiry enforcement is unknown.",
            )
        )
    elif exp["status"] == "expired":
        observations.append(
            _observation(
                "expired",
                "low",
                "Token is expired at inspection time. This does not prove the server rejects it.",
            )
        )
    elif exp["status"] == "expires_within_skew":
        observations.append(
            _observation(
                "expires_within_skew",
                "low",
                "Token is expired or nearly expired within the configured clock skew; confirm time handling with the oracle.",
            )
        )

    if nbf["status"] == "not_yet_valid":
        observations.append(
            _observation(
                "nbf_in_future",
                "low",
                "nbf is in the future beyond the configured skew; acceptance before nbf is unknown.",
            )
        )
    if iat["status"] == "in_future":
        observations.append(
            _observation(
                "iat_in_future",
                "low",
                "iat is in the future beyond the configured skew; clock or issuance handling is suspicious.",
            )
        )
    if exp["present"] and iat["present"] and exp["status"] != "invalid_type" and iat["status"] != "invalid_type":
        if float(exp["epoch"]) <= float(iat["epoch"]):
            observations.append(
                _observation(
                    "exp_before_iat",
                    "medium",
                    "exp is not later than iat; the token has no positive lifetime.",
                )
            )

    audience = _audience(payload)
    if not audience["present"]:
        observations.append(
            _observation("aud_missing", "low", "No aud claim; audience binding is unknown.")
        )
    iss = payload.get("iss")
    if "iss" not in payload:
        observations.append(
            _observation("iss_missing", "low", "No iss claim; issuer binding is unknown.")
        )
    elif not isinstance(iss, str):
        observations.append(
            _observation("iss_invalid", "low", "iss is not a string; issuer binding is unknown.")
        )

    scope = _list_claim(payload, "scope")
    scp = _list_claim(payload, "scp")
    roles = _list_claim(payload, "roles")
    permissions = _list_claim(payload, "permissions")
    tenant_value, tenant_claim = _tenant(payload)

    email_verified = payload.get("email_verified") if "email_verified" in payload else None
    if isinstance(email_verified, bool) and email_verified is False:
        observations.append(
            _observation(
                "email_not_verified",
                "low",
                "email_verified is false; only relevant if the application trusts this claim for authorization.",
            )
        )

    kind, kind_source = _token_kind(header, payload)
    lifetime_seconds = None
    lifetime_source = None
    if exp["present"] and exp["status"] != "invalid_type":
        if iat["present"] and iat["status"] != "invalid_type":
            lifetime_seconds = round(float(exp["epoch"]) - float(iat["epoch"]), 3)
            lifetime_source = "iat"
        else:
            lifetime_seconds = round(float(exp["epoch"]) - now, 3)
            lifetime_source = "now"
    threshold = REFRESH_LIFETIME_LIMIT if kind == "refresh" else ACCESS_LIFETIME_LIMIT
    long_lived = lifetime_seconds is not None and lifetime_seconds > threshold
    if long_lived:
        label = "refresh" if kind == "refresh" else "access/id"
        observations.append(
            _observation(
                f"long_lived_{'refresh' if kind == 'refresh' else 'access'}",
                "medium",
                f"{label} token lifetime is {int(lifetime_seconds)}s, above the {threshold}s review threshold"
                f" (source: {lifetime_source}).",
            )
        )
    elif "exp" not in payload:
        observations.append(
            _observation(
                "lifetime_unknown",
                "low",
                "Lifetime cannot be calculated without exp.",
            )
        )

    kid = header.get("kid")
    if isinstance(kid, str) and KID_SUSPICIOUS_RE.search(kid):
        observations.append(
            _observation(
                "kid_suspicious",
                "medium",
                "kid contains path, quote, or URL metacharacters. This inspector performs no key lookup; test key resolution with the oracle.",
            )
        )

    external_key_headers = [name for name in ("jku", "x5u") if name in header]
    if external_key_headers:
        observations.append(
            _observation(
                "external_key_reference",
                "medium",
                "Header references an external key location (" + ", ".join(external_key_headers) + "); no fetch was performed.",
            )
        )

    for index, observation in enumerate(observations, 1):
        observation["id"] = f"JWT-OBS-{index:03d}"

    header_report = {
        "alg": alg,
        "alg_family": alg_family,
        "typ": _header_value(header, "typ"),
        "kid": _header_value(header, "kid"),
        "jku": _header_value(header, "jku"),
        "x5u": _header_value(header, "x5u"),
        "signature_present": signature_present,
    }

    claims_report = {
        "iss": _display(iss) if isinstance(iss, str) else None,
        "aud": audience,
        "exp": exp,
        "nbf": nbf,
        "iat": iat,
        "scope": scope,
        "scp": scp,
        "roles": roles,
        "permissions": permissions,
        "tenant": tenant_value,
        "tenant_claim": tenant_claim,
        "email_verified": email_verified if isinstance(email_verified, (bool, str, int, float)) else None,
    }

    return {
        "tool": "jwt_inspect.py",
        "version": TOOL_VERSION,
        "checked_at": _utc_now(),
        "ok": True,
        "promotion": "blocked",
        "caveat": (
            "Decoded header and claims are unverified data. They are evidence only after the JWT "
            "oracle validates the boundary against an in-scope endpoint; this tool never proves "
            "that a server accepts, rejects, or trusts any claim."
        ),
        "input": {
            "container": "argument",
            "format": "raw",
            "path": None,
            "masked": _masked_token(token),
            "segments": 3,
            "length": len(token),
            "sha256": _token_sha256(token),
        },
        "header": header_report,
        "claims": claims_report,
        "token_profile": {
            "kind": kind,
            "kind_source": kind_source,
            "lifetime_seconds": lifetime_seconds,
            "lifetime_source": lifetime_source,
            "threshold_seconds": threshold,
            "long_lived": long_lived,
        },
        "observations": observations,
        "limits": {
            "signature_verification": "not_performed",
            "jwks_fetch": "not_performed",
            "network_access": "none",
            "secret_cracking": "not_performed",
            "token_replay": "not_performed",
            "scope": "local_input_only",
        },
    }


def _write_private(path: Path, text: str) -> None:
    if path.is_symlink():
        raise JwtError(f"refusing to write through a symlink: {path}")
    if path.exists() and path.is_dir():
        raise JwtError(f"output path is a directory: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write(text)
    os.chmod(path, 0o600)


def _render_claim(name: str, claim: dict) -> str:
    if not claim.get("present"):
        return f"{name}: <missing>"
    values = ", ".join(str(value) for value in claim.get("values", [])[:10])
    suffix = " ..." if claim.get("truncated") else ""
    return f"{name}: {claim.get('type')}({claim.get('count')}): {values}{suffix}"


def _render_time(name: str, claim: dict) -> str:
    if not claim.get("present"):
        return f"{name}: <missing>"
    if claim.get("status") == "invalid_type":
        return f"{name}: invalid type ({claim.get('value_type')})"
    return (
        f"{name}: {claim.get('iso') or claim.get('epoch')} "
        f"({claim.get('status')}, delta {claim.get('delta_seconds')}s)"
    )


def render_text(document: dict) -> str:
    lines = [
        "JWT inspection (decode only; no signature verification)",
        f"token: {document['input']['masked']} sha256={document['input']['sha256'][:16]}...",
        (
            f"header: alg={document['header']['alg']} family={document['header']['alg_family']} "
            f"typ={document['header']['typ']} kid={document['header']['kid']} "
            f"signature_present={document['header']['signature_present']}"
        ),
        f"times: {_render_time('exp', document['claims']['exp'])} | "
        f"{_render_time('nbf', document['claims']['nbf'])} | "
        f"{_render_time('iat', document['claims']['iat'])}",
        f"iss: {document['claims']['iss']}",
        _render_claim("aud", document["claims"]["aud"]),
        _render_claim("scope", document["claims"]["scope"]),
        _render_claim("scp", document["claims"]["scp"]),
        _render_claim("roles", document["claims"]["roles"]),
        _render_claim("permissions", document["claims"]["permissions"]),
        f"tenant: {document['claims']['tenant']} (claim: {document['claims']['tenant_claim']})",
        f"email_verified: {document['claims']['email_verified']}",
        (
            f"profile: kind={document['token_profile']['kind']} "
            f"lifetime={document['token_profile']['lifetime_seconds']}s "
            f"source={document['token_profile']['lifetime_source']} "
            f"long_lived={document['token_profile']['long_lived']}"
        ),
    ]
    if document["observations"]:
        lines.append("observations:")
        for observation in document["observations"]:
            lines.append(f"  [{observation['severity']}] {observation['code']}: {observation['message']}")
    else:
        lines.append("observations: none")
    lines.extend(
        [
            "limits: signature verification=no; JWKS/network=no; cracking=no; replay=no",
            "promotion: blocked",
            f"caveat: {document['caveat']}",
        ]
    )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Offline JWT header/claim inspection; no verification, network, cracking, or replay."
    )
    parser.add_argument("token", help="raw JWT, 'Bearer <jwt>', or @path")
    parser.add_argument("--json", action="store_true", help="print the machine-readable report")
    parser.add_argument("--out", metavar="PATH", help="write the JSON report to a 0600 file")
    parser.add_argument(
        "--skew",
        type=int,
        default=DEFAULT_SKEW_SECONDS,
        help=f"clock skew in seconds (0-{MAX_SKEW_SECONDS}; default {DEFAULT_SKEW_SECONDS})",
    )
    args = parser.parse_args(argv)

    if not 0 <= args.skew <= MAX_SKEW_SECONDS:
        print(f"error: --skew must be between 0 and {MAX_SKEW_SECONDS}", file=sys.stderr)
        return 2

    try:
        token, input_meta = _read_input(args.token)
        document = inspect_token(token, skew_seconds=args.skew)
        document["input"].update(
            {
                "container": input_meta["source"],
                "format": input_meta["format"],
                "path": input_meta["path"],
            }
        )
        if args.out:
            _write_private(Path(args.out).expanduser(), json.dumps(document, indent=2, sort_keys=True) + "\n")
    except JwtError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"error: could not write output: {exc}", file=sys.stderr)
        return 2
    except Exception:
        print("error: failed to inspect input; expected a compact JWT", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(document, indent=2, sort_keys=True))
    else:
        print(render_text(document))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
