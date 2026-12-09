#!/usr/bin/env python3
"""Tamper-evident scope attestation.

An attestation is an HMAC-signed JSON record that binds a reviewed program
profile to its SHA-256, the operator who reviewed it, and a short expiry. It is
an integrity check over a local file, **not** authorization: the HackerOne
program policy and operator approval still decide whether testing may happen.

Key resolution order:

1. ``SCOPE_ATTEST_KEY`` environment variable (hex, ``hex:``, ``base64:``, or a
   raw secret of at least 16 bytes).
2. ``engagement/.scope_attest.key`` (must be mode 0600).

An attestation file contains no secret. The key is never printed, logged, or
written into an attestation.

Usage:

    python3 tools/scope_attest.py keygen
    python3 tools/scope_attest.py sign \
        --profile engagement/programs/acme.json --operator alice
    python3 tools/scope_attest.py verify \
        --profile engagement/programs/acme.json

Exit codes: 0 success/valid, 1 invalid attestation, 2 usage or key error.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import stat
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_KEY_PATH = REPO_ROOT / "engagement" / ".scope_attest.key"
KEY_ENV = "SCOPE_ATTEST_KEY"
SCHEMA_VERSION = "1.0.0"
DEFAULT_EXPIRES_HOURS = 24
MIN_KEY_BYTES = 16
MAX_CLOCK_SKEW_SECONDS = 300
HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")


class AttestError(RuntimeError):
    """A safe error message that never contains key material."""


def _utc_now() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def _iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _parse_time(value, field: str) -> datetime:
    if not isinstance(value, str) or not value.strip():
        raise AttestError(f"{field} is missing or not a string")
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        raise AttestError(f"{field} is not ISO-8601: {value}") from None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _decode_key(value: str, source: str) -> bytes:
    value = value.strip()
    if not value:
        raise AttestError(f"scope attestation key from {source} is empty")
    if value.startswith("hex:"):
        value = value[4:].strip()
        try:
            key = bytes.fromhex(value)
        except ValueError:
            raise AttestError(f"scope attestation key from {source} is not valid hex") from None
    elif value.startswith("base64:"):
        try:
            key = base64.b64decode(value[len("base64:"):].strip(), validate=True)
        except Exception:  # noqa: BLE001 - any decode failure is the same safe error
            raise AttestError(f"scope attestation key from {source} is not valid base64") from None
    elif HEX_RE.fullmatch(value):
        key = bytes.fromhex(value)
    else:
        key = value.encode("utf-8")
    if len(key) < MIN_KEY_BYTES:
        raise AttestError(
            f"scope attestation key from {source} is too short; use at least "
            f"{MIN_KEY_BYTES} bytes (keygen writes 32 random bytes)"
        )
    return key


def _key_id(key: bytes) -> str:
    return hashlib.sha256(key).hexdigest()[:16]


def key_fingerprint(key: bytes) -> str:
    """Non-secret key identifier stored in the attestation."""
    return _key_id(key)


def load_key(
    key_file: str | Path | None = None,
    *,
    env: dict[str, str] | None = None,
) -> tuple[bytes, str]:
    """Load and validate the HMAC key. Returns ``(key, source)``."""
    env = dict(os.environ) if env is None else dict(env)
    env_value = env.get(KEY_ENV, "")
    if env_value:
        return _decode_key(env_value, f"${KEY_ENV}"), f"${KEY_ENV}"

    path = Path(key_file) if key_file else DEFAULT_KEY_PATH
    try:
        info = path.stat()
    except OSError as exc:
        raise AttestError(
            f"scope attestation key not found at {path} and ${KEY_ENV} is unset; "
            "run: python3 tools/scope_attest.py keygen"
        ) from exc
    if not stat.S_ISREG(info.st_mode):
        raise AttestError(f"scope attestation key path is not a regular file: {path}")
    permissions = stat.S_IMODE(info.st_mode)
    if permissions & 0o077:
        raise AttestError(
            f"scope attestation key file {path} has mode {permissions:04o}; "
            "it must be 0600 (chmod 600) before use"
        )
    if hasattr(os, "getuid") and info.st_uid != os.getuid():
        raise AttestError(
            f"scope attestation key file {path} is not owned by the current user; "
            "use a 0600 key under your own account"
        )
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise AttestError(f"cannot read scope attestation key {path}: {exc}") from exc
    line = next((row.strip() for row in text.splitlines() if row.strip()), "")
    return _decode_key(line, str(path)), str(path)


def generate_key(path: str | Path | None = None, *, force: bool = False) -> dict:
    """Create a new 32-byte key at ``path`` with mode 0600. Returns metadata."""
    path = Path(path) if path else DEFAULT_KEY_PATH
    if path.exists() and not force:
        raise AttestError(f"key already exists: {path} (pass --force to replace it)")
    path.parent.mkdir(parents=True, exist_ok=True)
    key = secrets.token_hex(32)
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    descriptor = os.open(path, flags, 0o600)
    try:
        os.write(descriptor, (key + "\n").encode("utf-8"))
    finally:
        os.close(descriptor)
    os.chmod(path, 0o600)
    return {
        "ok": True,
        "key_path": str(path),
        "key_id": _key_id(bytes.fromhex(key)),
        "mode": "0600",
    }


def _profile_bytes(profile_path: Path) -> tuple[bytes, dict]:
    try:
        raw = profile_path.read_bytes()
    except OSError as exc:
        raise AttestError(f"cannot read profile {profile_path}: {exc}") from exc
    try:
        profile = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise AttestError(f"profile is not valid JSON: {profile_path}") from None
    if not isinstance(profile, dict):
        raise AttestError(f"profile is not a JSON object: {profile_path}")
    return raw, profile


def _canonical(payload: dict) -> bytes:
    return json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def _signature(payload: dict, key: bytes) -> str:
    unsigned = {name: value for name, value in payload.items() if name != "hmac"}
    return hmac.new(key, _canonical(unsigned), hashlib.sha256).hexdigest()


def default_attestation_path(profile_path: Path) -> Path:
    return Path(profile_path).with_suffix(".attestation.json")


def sign_profile(
    profile_path: str | Path,
    operator: str,
    *,
    expires_hours: float = DEFAULT_EXPIRES_HOURS,
    expires_at: str | None = None,
    out: str | Path | None = None,
    key_file: str | Path | None = None,
    env: dict[str, str] | None = None,
    now: datetime | None = None,
) -> dict:
    """Sign a profile and write the attestation next to it by default."""
    profile_path = Path(profile_path)
    operator = (operator or "").strip()
    if not operator:
        raise AttestError("operator is required")
    raw, profile = _profile_bytes(profile_path)
    key, source = load_key(key_file, env=env)
    current = now or _utc_now()
    if current.tzinfo is None:
        current = current.replace(tzinfo=timezone.utc)
    if expires_at:
        expiry = _parse_time(expires_at, "expires_at")
    else:
        try:
            hours = float(expires_hours)
        except (TypeError, ValueError):
            raise AttestError("expires_hours must be a number") from None
        if hours <= 0:
            raise AttestError("expires_hours must be greater than zero")
        expiry = current + timedelta(hours=hours)
    if expiry <= current:
        raise AttestError("expires_at must be in the future")
    payload = {
        "schema_version": SCHEMA_VERSION,
        "program": profile.get("program"),
        "program_handle": profile.get("program_handle"),
        "profile_path": str(profile_path),
        "profile_sha256": hashlib.sha256(raw).hexdigest(),
        "operator": operator,
        "signed_at": _iso(current),
        "expires_at": _iso(expiry),
        "key_id": _key_id(key),
    }
    payload["hmac"] = _signature(payload, key)
    target = Path(out) if out else default_attestation_path(profile_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    temporary = target.with_name(f".{target.name}.tmp")
    temporary.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.chmod(temporary, 0o644)
    os.replace(temporary, target)
    return {
        "ok": True,
        "attestation": str(target),
        "profile": str(profile_path),
        "profile_sha256": payload["profile_sha256"],
        "operator": operator,
        "signed_at": payload["signed_at"],
        "expires_at": payload["expires_at"],
        "key_id": payload["key_id"],
        "key_source": source,
    }


def verify_attestation(
    profile_path: str | Path,
    attestation_path: str | Path | None = None,
    *,
    key_file: str | Path | None = None,
    env: dict[str, str] | None = None,
    now: datetime | None = None,
) -> dict:
    """Verify signature, profile hash, and expiry. Never raises for invalid data."""
    profile_path = Path(profile_path)
    attestation_path = (
        Path(attestation_path) if attestation_path else default_attestation_path(profile_path)
    )
    reasons: list[str] = []
    result = {
        "valid": False,
        "profile": str(profile_path),
        "attestation": str(attestation_path),
        "operator": None,
        "expires_at": None,
        "profile_sha256": None,
        "key_id": None,
        "reasons": reasons,
        "checked_at": _iso(now or _utc_now()),
    }
    try:
        attestation = json.loads(attestation_path.read_text(encoding="utf-8"))
    except OSError as exc:
        reasons.append(f"attestation is unreadable: {exc}")
        return result
    except (UnicodeDecodeError, json.JSONDecodeError):
        reasons.append("attestation is not valid JSON")
        return result
    if not isinstance(attestation, dict):
        reasons.append("attestation is not a JSON object")
        return result

    result["operator"] = attestation.get("operator")
    result["expires_at"] = attestation.get("expires_at")
    result["profile_sha256"] = attestation.get("profile_sha256")
    result["key_id"] = attestation.get("key_id")

    required = (
        "schema_version",
        "profile_sha256",
        "operator",
        "signed_at",
        "expires_at",
        "key_id",
        "hmac",
    )
    missing = [field for field in required if not attestation.get(field)]
    if missing:
        reasons.append("attestation missing required field(s): " + ", ".join(missing))
    if attestation.get("schema_version") != SCHEMA_VERSION:
        reasons.append(
            f"unsupported attestation schema_version: {attestation.get('schema_version')!r}"
        )

    try:
        key, _ = load_key(key_file, env=env)
    except AttestError as exc:
        reasons.append(str(exc))
        return result
    if not hmac.compare_digest(str(attestation.get("key_id")), _key_id(key)):
        reasons.append("key fingerprint mismatch: attestation was signed with a different key")
    expected = _signature(attestation, key)
    if not hmac.compare_digest(str(attestation.get("hmac")), expected):
        reasons.append("HMAC mismatch: attestation was tampered with or the key changed")

    try:
        raw, profile = _profile_bytes(profile_path)
    except AttestError as exc:
        reasons.append(str(exc))
        raw, profile = b"", {}
    if raw and hashlib.sha256(raw).hexdigest() != attestation.get("profile_sha256"):
        reasons.append("profile SHA-256 mismatch: profile changed after signing")
    attested_handle = attestation.get("program_handle")
    profile_handle = profile.get("program_handle")
    if attested_handle and profile_handle and attested_handle != profile_handle:
        reasons.append(
            f"program_handle mismatch: attestation has {attested_handle}, profile has {profile_handle}"
        )

    current = now or _utc_now()
    if current.tzinfo is None:
        current = current.replace(tzinfo=timezone.utc)
    try:
        signed = _parse_time(attestation.get("signed_at"), "signed_at")
        if signed - current > timedelta(seconds=MAX_CLOCK_SKEW_SECONDS):
            reasons.append(f"signed_at is in the future: {attestation.get('signed_at')}")
        expiry = _parse_time(attestation.get("expires_at"), "expires_at")
        if expiry <= signed:
            reasons.append("expires_at is not after signed_at")
        if current >= expiry:
            reasons.append(f"attestation expired at {attestation.get('expires_at')}")
    except AttestError as exc:
        reasons.append(str(exc))

    result["valid"] = not reasons
    return result


def _print_result(payload: dict, as_json: bool) -> None:
    if as_json:
        print(json.dumps(payload, indent=2, sort_keys=True))
        return
    for key, value in payload.items():
        if key in {"reasons"}:
            continue
        print(f"{key}: {value}")
    for reason in payload.get("reasons") or []:
        print(f"reason: {reason}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="HMAC-signed program profile attestations")
    sub = parser.add_subparsers(dest="command", required=True)

    p_keygen = sub.add_parser("keygen", help="create a 0600 HMAC key")
    p_keygen.add_argument("--key-file", default=str(DEFAULT_KEY_PATH))
    p_keygen.add_argument("--force", action="store_true")
    p_keygen.add_argument("--json", action="store_true")

    p_sign = sub.add_parser("sign", help="sign a reviewed profile")
    p_sign.add_argument("--profile", required=True)
    p_sign.add_argument("--operator", required=True)
    p_sign.add_argument("--expires-hours", type=float, default=DEFAULT_EXPIRES_HOURS)
    p_sign.add_argument("--expires-at", help="explicit ISO-8601 expiry instead of --expires-hours")
    p_sign.add_argument("--out", help="attestation path (default: <profile>.attestation.json)")
    p_sign.add_argument("--key-file")
    p_sign.add_argument("--json", action="store_true")

    p_verify = sub.add_parser("verify", help="verify an attestation")
    p_verify.add_argument("--profile", required=True)
    p_verify.add_argument("--attestation", help="default: <profile>.attestation.json")
    p_verify.add_argument("--key-file")
    p_verify.add_argument("--json", action="store_true")

    args = parser.parse_args(argv)
    try:
        if args.command == "keygen":
            payload = generate_key(args.key_file, force=args.force)
            _print_result(payload, args.json)
            return 0
        if args.command == "sign":
            payload = sign_profile(
                args.profile,
                args.operator,
                expires_hours=args.expires_hours,
                expires_at=args.expires_at,
                out=args.out,
                key_file=args.key_file,
            )
            _print_result(payload, args.json)
            return 0
        payload = verify_attestation(
            args.profile,
            args.attestation,
            key_file=args.key_file,
        )
        _print_result(payload, args.json)
        return 0 if payload["valid"] else 1
    except AttestError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
