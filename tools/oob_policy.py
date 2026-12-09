#!/usr/bin/env python3
"""Fail-closed OOB/callback policy gate.

Interactsh callbacks leave the target and reach infrastructure the researcher
controls. This tool scans program policy text for OOB/callback restrictions and
requires an explicit operator decision before callbacks are used:

* ``--allow-oob`` asserts that the operator reviewed the policy and allows the
  out-of-band test, or
* ``--operator-artifact`` points at an approved JSON artifact (status
  ``approved``, reviewer, and an OOB-related action/gate).

A detected restriction always denies, even with an explicit flag: an operator
cannot override a program's policy. If no policy text is available, the result
remains denied unless an explicit flag/artifact is supplied.

The tool only reads local files; it never sends callbacks.

Usage:

    python3 tools/oob_policy.py check \
        --profile engagement/programs/acme.json --allow-oob --json

Exit codes: 0 allowed, 1 denied, 2 usage/input error.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SCHEMA_VERSION = "1.0.0"
OOB_ACTIONS = {"oob_callback", "oob", "interactsh", "override_gate"}

OOB_KEYWORD_RE = re.compile(
    r"(?i)\b("
    r"out[\s_-]?of[\s_-]?band|oob|oast|interactsh|collaborator|"
    r"call[\s_-]?backs?|dns[\s_-]+(?:exfil\w*|lookup|queries|resolution)|"
    r"ping[\s_-]?backs?|beacons?|call[\s_-]?home|exfiltrat\w*"
    r")\b"
)
DENY_CUES = re.compile(
    r"(?i)("
    r"\bnot\s+(?:allowed|permitted|authorized|acceptable|supported)\b|"
    r"\bprohibit\w*|\bforbidden\b|\bdisallow\w*|"
    r"\bmust\s+not\b|\bdo\s+not\b|\bdon't\b|\bnever\b|"
    r"\bno\s+(?:out[\s_-]?of[\s_-]?band|oob|oast|interactsh|call[\s_-]?backs?|external|third[\s_-]?party)\b|"
    r"\bwithout\s+(?:prior\s+)?(?:approval|authorization|permission)\b|"
    r"\b(?:requires?|subject\s+to)\s+(?:prior\s+)?(?:approval|authorization|permission)\b|"
    r"\bmust\s+only\b|\bonly\s+(?:with|after|if)\b|"
    r"\b(?:contact|notify|ask)\s+(?:us|the\s+program)\s+(?:before|prior)\b|"
    r"\brestricted\b"
    r")"
)
ALLOW_CUES = re.compile(
    r"(?i)("
    r"\ballowed\b|\bpermitted\b|\bauthorized\b|\bacceptable\b|"
    r"\bmay\s+(?:use|test|perform|send)\b|\bis\s+fine\b|\bapproved\b"
    r")"
)
NEGATED_DENY_CUES = re.compile(
    r"(?i)\bnot\s+(?:prohibited|forbidden|restricted|disallowed)\b"
)
SENTENCE_SPLIT_RE = re.compile(r"(?<=[.!?;])\s+|\n+")
MAX_EXCERPT = 400


class OobPolicyError(RuntimeError):
    """A safe, local error suitable for CLI output."""


def _utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _load_json(path: Path) -> dict:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise OobPolicyError(f"cannot read {path}: {exc}") from exc
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise OobPolicyError(f"not valid JSON: {path}") from None
    if not isinstance(payload, dict):
        raise OobPolicyError(f"JSON root is not an object: {path}")
    return payload


def _extract_policy(payload: dict, source: str) -> str:
    program = payload.get("program")
    if isinstance(program, dict) and isinstance(program.get("policy"), str):
        return program["policy"]
    for key in ("policy_text", "policy_excerpt", "policy"):
        value = payload.get(key)
        if isinstance(value, str) and value.strip():
            return value
    raise OobPolicyError(
        f"{source} has no policy text (expected bundle.program.policy or profile.policy_text)"
    )


def load_policy_text(path: str | Path) -> tuple[str, str]:
    """Return ``(policy_text, source)`` from a text file, bundle, or profile."""
    path = Path(path)
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise OobPolicyError(f"cannot read policy file {path}: {exc}") from exc
    stripped = raw.lstrip()
    if stripped.startswith("{"):
        try:
            payload = json.loads(raw)
        except json.JSONDecodeError:
            payload = None
        if isinstance(payload, dict):
            return _extract_policy(payload, str(path)), str(path)
    if not raw.strip():
        raise OobPolicyError(f"policy file is empty: {path}")
    return raw, str(path)


def policy_from_profile(profile_path: str | Path) -> tuple[str, str]:
    """Find policy text for a profile via embedded text or its source bundle."""
    profile_path = Path(profile_path)
    profile = _load_json(profile_path)
    for key in ("policy_text", "policy_excerpt", "policy"):
        value = profile.get(key)
        if isinstance(value, str) and value.strip():
            return value, f"{profile_path}:{key}"
    bundle_value = profile.get("source_bundle")
    if isinstance(bundle_value, str) and bundle_value.strip():
        bundle_path = Path(bundle_value)
        candidates = [bundle_path]
        if not bundle_path.is_absolute():
            candidates.extend([profile_path.parent / bundle_path, REPO_ROOT / bundle_path])
        for candidate in candidates:
            if candidate.is_file():
                try:
                    digest = hashlib.sha256(candidate.read_bytes()).hexdigest()
                except OSError as exc:
                    raise OobPolicyError(f"cannot read source bundle {candidate}: {exc}") from exc
                expected = profile.get("source_bundle_sha256")
                if expected and digest != expected:
                    raise OobPolicyError(
                        f"source bundle SHA-256 mismatch for {candidate}; refusing to use "
                        "policy text that changed after profile generation"
                    )
                return load_policy_text(candidate)
    raise OobPolicyError(
        f"no policy text available for {profile_path}; pass --policy <policy.txt|bundle.json>"
    )


def _excerpt(value: str) -> str:
    text = " ".join(value.split())
    if len(text) > MAX_EXCERPT:
        text = text[: MAX_EXCERPT - 1].rstrip() + "…"
    return text


def scan_policy(policy_text: str) -> list[dict]:
    """Classify policy sentences that mention OOB/callback activity."""
    matches: list[dict] = []
    for sentence in SENTENCE_SPLIT_RE.split(policy_text):
        sentence = sentence.strip()
        if not sentence:
            continue
        keywords = sorted({match.group(0).lower() for match in OOB_KEYWORD_RE.finditer(sentence)})
        if not keywords:
            continue
        if NEGATED_DENY_CUES.search(sentence):
            classification = "allowance"
        elif DENY_CUES.search(sentence):
            classification = "restriction"
        elif ALLOW_CUES.search(sentence):
            classification = "allowance"
        else:
            classification = "mention"
        matches.append(
            {
                "classification": classification,
                "keywords": keywords,
                "excerpt": _excerpt(sentence),
            }
        )
    return matches


def _parse_time(value, field: str) -> datetime:
    if not isinstance(value, str) or not value.strip():
        raise OobPolicyError(f"{field} is missing or not a string")
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        raise OobPolicyError(f"{field} is not ISO-8601: {value}") from None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def check_operator_artifact(
    artifact: str | Path | dict,
    *,
    profile_sha256: str | None = None,
    now: datetime | None = None,
) -> tuple[bool, list[str], dict]:
    """Validate an approved operator artifact for OOB/callback use."""
    reasons: list[str] = []
    if isinstance(artifact, dict):
        payload = artifact
        source = "<dict>"
    else:
        source = str(artifact)
        try:
            payload = _load_json(Path(artifact))
        except OobPolicyError as exc:
            return False, [str(exc)], {"source": source}
    approved = payload.get("status") == "approved" or payload.get("approved") is True
    reviewer = payload.get("reviewer") or payload.get("approved_by") or payload.get("operator")
    approved_at = payload.get("approved_at") or payload.get("signed_at")
    action = str(payload.get("action") or payload.get("gate") or payload.get("scope") or "").lower()
    oob_marked = payload.get("oob_approved") is True
    if not approved:
        reasons.append("operator artifact is not approved")
    if not isinstance(reviewer, str) or not reviewer.strip():
        reasons.append("operator artifact has no reviewer")
    if not approved_at:
        reasons.append("operator artifact has no approved_at timestamp")
    if not (oob_marked or action in OOB_ACTIONS):
        reasons.append(
            "operator artifact does not cover OOB/callback use "
            f"(action/gate must be one of {sorted(OOB_ACTIONS)} or set oob_approved=true)"
        )
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None:
        current = current.replace(tzinfo=timezone.utc)
    if payload.get("expires_at"):
        try:
            if current >= _parse_time(payload["expires_at"], "artifact.expires_at"):
                reasons.append(f"operator artifact expired at {payload['expires_at']}")
        except OobPolicyError as exc:
            reasons.append(str(exc))
    bound_hash = payload.get("profile_sha256")
    if bound_hash and profile_sha256 and bound_hash != profile_sha256:
        reasons.append("operator artifact profile_sha256 does not match the current profile")
    return not reasons, reasons, {
        "source": source,
        "approval_id": payload.get("approval_id"),
        "reviewer": reviewer,
        "action": action,
    }


def evaluate(
    policy_text: str | None,
    *,
    allow_oob: bool = False,
    artifact: str | Path | dict | None = None,
    policy_source: str = "",
    profile_sha256: str | None = None,
) -> dict:
    """Return an OOB policy decision. Never performs network activity."""
    matches = scan_policy(policy_text or "")
    restrictions = [match for match in matches if match["classification"] == "restriction"]
    artifact_ok, artifact_reasons, artifact_info = (False, [], {})
    if artifact is not None:
        artifact_ok, artifact_reasons, artifact_info = check_operator_artifact(
            artifact, profile_sha256=profile_sha256
        )
    explicit = bool(allow_oob or artifact_ok)
    reasons: list[str] = []
    if restrictions:
        decision = "restricted"
        reasons.append(
            "policy text appears to restrict OOB/callback activity: "
            + restrictions[0]["excerpt"]
        )
        if explicit:
            reasons.append(
                "an explicit OOB flag/artifact does not override a policy restriction; "
                "resolve the ambiguity with the program owner"
            )
    elif matches:
        decision = "reviewed_no_restriction"
    else:
        decision = "no_oob_mentions"
    if not policy_text:
        decision = "policy_unavailable"
        reasons.append("no policy text was available; OOB permission cannot be inferred")
    if not explicit:
        reasons.append(
            "explicit OOB approval is required: pass --allow-oob after reviewing the policy, "
            "or provide an approved --operator-artifact"
        )
    reasons.extend(artifact_reasons)
    allowed = not restrictions and explicit
    return {
        "schema_version": SCHEMA_VERSION,
        "allowed": allowed,
        "decision": decision,
        "policy_source": policy_source,
        "policy_sha256": hashlib.sha256(policy_text.encode("utf-8")).hexdigest()
        if policy_text
        else None,
        "matches": matches,
        "restriction_count": len(restrictions),
        "explicit_approval": {
            "allow_oob": bool(allow_oob),
            "operator_artifact": artifact_info,
        },
        "requires": "explicit_allow_or_operator_artifact",
        "reasons": reasons,
        "checked_at": _utc_now(),
    }


def _profile_hash(profile_path: str | Path | None) -> tuple[str | None, dict | None]:
    if not profile_path:
        return None, None
    path = Path(profile_path)
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise OobPolicyError(f"cannot read profile {path}: {exc}") from exc
    try:
        profile = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise OobPolicyError(f"profile is not valid JSON: {path}") from None
    if not isinstance(profile, dict):
        raise OobPolicyError(f"profile is not a JSON object: {path}")
    return hashlib.sha256(raw).hexdigest(), profile


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Fail-closed OOB/callback policy gate")
    sub = parser.add_subparsers(dest="command", required=True)
    check = sub.add_parser("check", help="scan policy text and decide whether OOB is allowed")
    check.add_argument("--profile", help="program profile (uses source_bundle or embedded policy)")
    check.add_argument("--policy", help="policy text file, bundle JSON, or profile JSON")
    check.add_argument("--allow-oob", action="store_true", help="operator explicitly allows OOB")
    check.add_argument("--operator-artifact", help="approved operator-gate JSON artifact")
    check.add_argument("--write", help="write the decision JSON to this path")
    check.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    if args.command != "check":
        parser.error("unknown command")
    if not args.profile and not args.policy:
        print("error: --profile or --policy is required", file=sys.stderr)
        return 2
    try:
        profile_sha256, _ = _profile_hash(args.profile)
        if args.policy:
            policy_text, policy_source = load_policy_text(args.policy)
        else:
            policy_text, policy_source = policy_from_profile(args.profile)
    except OobPolicyError as exc:
        decision = {
            "schema_version": SCHEMA_VERSION,
            "allowed": False,
            "decision": "input_error",
            "policy_source": args.policy or args.profile,
            "matches": [],
            "restriction_count": 0,
            "reasons": [str(exc)],
            "checked_at": _utc_now(),
        }
        if args.json:
            print(json.dumps(decision, indent=2, sort_keys=True))
        else:
            print(f"error: {exc}", file=sys.stderr)
        return 2

    decision = evaluate(
        policy_text,
        allow_oob=args.allow_oob,
        artifact=args.operator_artifact,
        policy_source=policy_source,
        profile_sha256=profile_sha256,
    )
    if args.write:
        target = Path(args.write)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(
            json.dumps(decision, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
    if args.json:
        print(json.dumps(decision, indent=2, sort_keys=True))
    else:
        print(f"OOB allowed: {decision['allowed']} ({decision['decision']})")
        for reason in decision["reasons"]:
            print(f"reason: {reason}")
    return 0 if decision["allowed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
