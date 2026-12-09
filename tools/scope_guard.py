#!/usr/bin/env python3
"""Scope guard.

Scope is a machine-checked decision, not a prompt instruction. The guard fails
closed when the profile is missing, stale, empty, or does not explicitly include
the asset and vulnerability class.
"""
from __future__ import annotations

import fnmatch
import hashlib
import json
import posixpath
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import unquote, urlsplit, urlunsplit

WILDCARD_ACK_FIELD = "wildcard_acknowledged"

try:
    import yaml
except ImportError:  # pragma: no cover
    yaml = None


def _now() -> datetime:
    return datetime.now(timezone.utc)


def load_profile(path: Path) -> dict:
    text = Path(path).read_text(encoding="utf-8")
    if path.suffix.lower() in {".yaml", ".yml"}:
        if yaml is None:
            raise SystemExit("PyYAML required for YAML profiles")
        return yaml.safe_load(text)
    return json.loads(text)


def is_wildcard_pattern(pattern: str) -> bool:
    """Return True when an in-scope rule authorizes more than one host.

    Star patterns (``*.example.com``, ``https://*.example.com/*``) and leading-dot
    domain-suffix rules (``.example.com``) are treated as wildcards. The check is
    intentionally syntactic; prose exclusions still have to be added manually.
    """
    if not isinstance(pattern, str):
        return False
    pattern = pattern.strip()
    if not pattern:
        return False
    if "*" in pattern:
        return True
    return pattern.startswith(".") and not pattern.startswith("..")


def wildcard_scope_patterns(profile: dict) -> list[str]:
    """In-scope rules that authorize wildcard/suffix matches, in profile order."""
    patterns = profile.get("in_scope") or []
    result: list[str] = []
    for pattern in patterns:
        if isinstance(pattern, str) and is_wildcard_pattern(pattern) and pattern not in result:
            result.append(pattern)
    return result


def acknowledged_wildcard_patterns(profile: dict) -> set[str]:
    """Normalized ``wildcard_acknowledged`` entries.

    Entries may be plain pattern strings or objects with a ``pattern`` key. Objects
    can also carry ``acknowledged_by``, ``acknowledged_at``, and ``reason`` so the
    acknowledgement is auditable.
    """
    acknowledged: set[str] = set()
    for entry in profile.get(WILDCARD_ACK_FIELD) or []:
        if isinstance(entry, str):
            pattern = entry
        elif isinstance(entry, dict):
            pattern = entry.get("pattern")
        else:
            continue
        if isinstance(pattern, str) and pattern.strip():
            acknowledged.add(pattern.strip().casefold())
    return acknowledged


def unacknowledged_wildcards(profile: dict) -> list[str]:
    """Wildcard in-scope rules with no matching ``wildcard_acknowledged`` entry."""
    acknowledged = acknowledged_wildcard_patterns(profile)
    return [
        pattern
        for pattern in wildcard_scope_patterns(profile)
        if pattern.strip().casefold() not in acknowledged
    ]


def decode_path_candidates(path: str, rounds: int = 3) -> list[str]:
    """Percent-decode a path repeatedly so double encoding cannot hide traversal."""
    candidates = [path or "/"]
    current = path or "/"
    for _ in range(rounds):
        decoded = unquote(current)
        if decoded == current:
            break
        candidates.append(decoded)
        current = decoded
    return candidates


def has_dot_segments(candidates: list[str]) -> bool:
    """True when any decoded path form contains a ``.`` or ``..`` segment."""
    for candidate in candidates:
        for segment in candidate.replace("\\", "/").split("/"):
            if segment in {".", ".."}:
                return True
    return False


def normalize_url(url: str) -> tuple[str, str, bool]:
    """Return ``(normalized_url, normalized_path, has_dot_segments)``.

    Percent-encoded octets are decoded and the path is normalized before any
    in-scope prefix or path-exclusion match. Dot segments are reported so the
    caller can fail closed instead of guessing how a proxy will resolve them.
    """
    parts = urlsplit(url)
    candidates = decode_path_candidates(parts.path or "/")
    suspicious = has_dot_segments(candidates)
    normalized_path = posixpath.normpath(candidates[-1] or "/")
    if not normalized_path.startswith("/"):
        normalized_path = "/" + normalized_path
    if normalized_path.startswith("//"):
        normalized_path = "/" + normalized_path.lstrip("/")
    normalized_url = urlunsplit(
        (parts.scheme, parts.netloc, normalized_path, parts.query, parts.fragment)
    )
    return normalized_url, normalized_path, suspicious


def _match_pattern(pattern: str, url: str, host: str) -> bool:
    pattern = (pattern or "").strip()
    if not pattern:
        return False
    if pattern.startswith(("http://", "https://")):
        if fnmatch.fnmatch(url, pattern) or fnmatch.fnmatch(url.rstrip("/"), pattern.rstrip("/*")):
            return True
        return fnmatch.fnmatch(url, pattern.rstrip("/") + "/*")
    if pattern.startswith("*."):
        return host == pattern[2:] or host.endswith(pattern[1:])
    if pattern.startswith("."):
        return host.endswith(pattern) or host == pattern[1:]
    return fnmatch.fnmatch(host, pattern)


def _stale(fetched_at: str, max_age_days: int) -> tuple[bool, str]:
    if not fetched_at:
        return True, "policy_fetched_at missing"
    try:
        parsed = datetime.fromisoformat(str(fetched_at).replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
    except ValueError:
        return True, f"policy_fetched_at invalid: {fetched_at}"
    if _now() - parsed > timedelta(days=max_age_days):
        return True, f"policy is older than {max_age_days} days"
    return False, ""


def evaluate(profile: dict, url: str, vuln_type: str = "", max_policy_age_days: int = 30,
             check_policy_age: bool = True, require_wildcard_ack: bool = False) -> dict:
    reasons: list[str] = []
    matched = []
    host = (urlsplit(url).hostname or "").lower()
    match_url, normalized_path, suspicious_path = normalize_url(url)
    in_scope = profile.get("in_scope") or []
    out_scope = profile.get("out_of_scope") or []
    unacknowledged = unacknowledged_wildcards(profile)

    if not host:
        reasons.append("asset has no hostname")
    if suspicious_path:
        reasons.append("asset path contains dot segments; normalize the URL before testing")
    if not in_scope:
        reasons.append("program profile has no in_scope entries")
    if check_policy_age:
        stale, why = _stale(profile.get("policy_fetched_at", ""), max_policy_age_days)
        if stale:
            reasons.append(why)

    for pattern in out_scope:
        if _match_pattern(pattern, match_url, host):
            reasons.append(f"matches out_of_scope rule: {pattern}")
            matched.append({"scope": "out", "rule": pattern})
    if not reasons:
        for pattern in in_scope:
            if _match_pattern(pattern, match_url, host):
                matched.append({"scope": "in", "rule": pattern})
                break
        if not matched:
            reasons.append("asset does not match any in_scope rule")
        elif require_wildcard_ack:
            for rule in matched:
                if rule["rule"] in unacknowledged:
                    reasons.append(
                        "URL matched an in-scope wildcard that has no wildcard_acknowledged "
                        f"entry: {rule['rule']}"
                    )
                    break

    for pattern in profile.get("path_exclusions", []):
        candidate = unquote(str(pattern))
        if (
            fnmatch.fnmatch(normalized_path, candidate)
            or normalized_path.startswith(candidate.rstrip("*"))
        ):
            reasons.append(f"path excluded: {pattern}")
    for version in profile.get("api_version_exclusions", []):
        if version and (version in url or version in match_url):
            reasons.append(f"API version excluded: {version}")
    if vuln_type:
        excluded = {str(v).lower() for v in profile.get("excluded_vulnerability_types", [])}
        if str(vuln_type).lower() in excluded:
            reasons.append(f"vulnerability class excluded: {vuln_type}")
    if any(_match_pattern(pattern, match_url, host) for pattern in profile.get("third_party_assets", [])):
        reasons.append("asset is a third-party dependency")

    result = {
        "in_scope": not reasons,
        "host": host,
        "url": url,
        "normalized_path": normalized_path,
        "path_has_dot_segments": suspicious_path,
        "vulnerability_type": vuln_type,
        "program": profile.get("program"),
        "policy_fetched_at": profile.get("policy_fetched_at"),
        "matched_rules": matched,
        "wildcard_checks": {
            "required": bool(require_wildcard_ack),
            "in_scope_wildcards": wildcard_scope_patterns(profile),
            "unacknowledged": unacknowledged,
        },
        "reasons": reasons,
        "checked_at": _now().replace(microsecond=0).isoformat().replace("+00:00", "Z"),
    }
    digest_input = json.dumps({
        "program": result["program"], "url": url, "type": vuln_type,
        "policy": result["policy_fetched_at"], "ok": result["in_scope"], "matched": matched,
        "wildcard_required": result["wildcard_checks"]["required"],
        "wildcard_unacknowledged": result["wildcard_checks"]["unacknowledged"],
    }, sort_keys=True)
    result["decision_id"] = "scope-" + hashlib.sha256(digest_input.encode()).hexdigest()[:16]
    return result


def evaluate_finding(finding: dict, profile: dict, max_policy_age_days: int = 30,
                     require_wildcard_ack: bool = False) -> dict:
    url = finding.get("asset", {}).get("url", "")
    vuln_type = finding.get("classification", {}).get("primary_type", "")
    return evaluate(profile, url, vuln_type, max_policy_age_days=max_policy_age_days,
                    require_wildcard_ack=require_wildcard_ack)


def write_decision(path: Path, decision: dict) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(decision, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Machine-checked scope guard")
    parser.add_argument("--profile", required=True)
    parser.add_argument("--url")
    parser.add_argument("--type", default="")
    parser.add_argument("--finding-json")
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--max-policy-age-days", type=int, default=30)
    parser.add_argument(
        "--require-wildcard-ack",
        action="store_true",
        help="deny URLs matched by an in-scope wildcard without a wildcard_acknowledged entry",
    )
    parser.add_argument("--output")
    args = parser.parse_args(argv)
    profile = load_profile(Path(args.profile))
    finding = None
    if args.finding_json:
        finding = json.loads(Path(args.finding_json).read_text(encoding="utf-8"))
        decision = evaluate_finding(
            finding, profile, args.max_policy_age_days,
            require_wildcard_ack=args.require_wildcard_ack,
        )
        if args.write:
            finding.setdefault("scope_review", {}).update({
                "in_scope": decision["in_scope"],
                "scope_decision_id": decision["decision_id"],
                "scope_evidence": args.output or "",
                "policy_fetched_at": profile.get("policy_fetched_at"),
                "third_party_dependency": any("third-party" in reason for reason in decision["reasons"]),
                "decision_reasons": decision["reasons"],
            })
            Path(args.finding_json).write_text(json.dumps(finding, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    elif args.url:
        decision = evaluate(
            profile, args.url, args.type, args.max_policy_age_days,
            require_wildcard_ack=args.require_wildcard_ack,
        )
    else:
        parser.error("--url or --finding-json is required")
    if args.output:
        write_decision(Path(args.output), decision)
    print(json.dumps(decision, indent=2))
    return 0 if decision["in_scope"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
