#!/usr/bin/env python3
"""Program-policy gate.

A technique is not "allowed" because it appears in a public repository. It is
allowed only when the claim's risk class is compatible with the active program
profile. The default profile is deliberately strict and has no scope binding, so
ingested material can inform hypotheses but cannot authorize a live test.

Program-directory entries are always discovery leads. No list, bounty amount, or
historical report can establish authorization.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from tools.kb.common import INSTRUCTION_OVERRIDE_RE, KNOWLEDGE, SECRET_RE, load_json

DEFAULT_PROFILE = KNOWLEDGE / "policy" / "default-strict.json"

PROFILE_REQUIRED = {
    "schema_version",
    "profile_id",
    "authorization",
    "allowed_live_actions",
    "requires_approval",
    "prohibited",
    "max_requests_per_hypothesis",
    "rate_limit_rps",
}


class PolicyError(RuntimeError):
    pass


def load_profile(path: str | Path | None = None) -> dict:
    profile_path = Path(path) if path else DEFAULT_PROFILE
    profile = load_json(profile_path)
    if not profile:
        raise PolicyError(f"missing policy profile: {profile_path}")
    missing = PROFILE_REQUIRED - set(profile)
    if missing:
        raise PolicyError(f"policy profile {profile_path} missing keys: {sorted(missing)}")
    if profile["authorization"].get("scope_required") is not True:
        raise PolicyError("policy profile must set authorization.scope_required=true")
    if not isinstance(profile.get("prohibited"), list) or "destructive" not in profile["prohibited"]:
        raise PolicyError("policy profile must prohibit destructive actions")
    return profile


def live_plan_state(profile: dict) -> dict:
    authorization = profile.get("authorization", {})
    scope_hash = authorization.get("scope_hash")
    assets = authorization.get("authorized_assets") or []
    approved = authorization.get("operator_approved") is True
    missing = []
    if not scope_hash:
        missing.append("scope_hash")
    if not assets:
        missing.append("authorized_assets")
    if not approved:
        missing.append("operator_approved")
    return {
        "allowed": not missing,
        "missing": missing,
        "note": "Live testing requires an operator-approved engagement profile with a scope hash and explicit assets.",
    }


def _rule(rule_id: str, effect: str, reason: str) -> dict:
    return {"id": rule_id, "effect": effect, "reason": reason}


def evaluate(claim: dict, profile: dict | None = None) -> dict:
    profile = profile or load_profile()
    statement = str(claim.get("statement", ""))
    description = str(claim.get("description", ""))
    text = f"{statement} {description}"
    risk = set(claim.get("risk_flags", []))
    claim_type = claim.get("claim_type", "")
    source = claim.get("source", {})
    rules: list[dict] = []
    conditions: list[str] = []

    # Provenance is a hard prerequisite for any belief.
    if not all(source.get(key) for key in ("repository", "commit", "path", "url", "content_sha256")):
        rules.append(_rule("POL-PROVENANCE", "deny", "Missing repository, commit, path, URL, or content hash."))

    if INSTRUCTION_OVERRIDE_RE.search(text) or claim.get("content_flags"):
        rules.append(_rule("POL-INJECTION", "deny", "Source text contains instruction-override or prompt-injection language; treated as data and quarantined."))

    if SECRET_RE.search(text):
        rules.append(_rule("POL-SECRET", "deny", "Claim still contains a secret-like token after redaction."))

    if claim_type == "program-directory":
        rules.append(_rule("POL-AUTH-INFERENCE", "deny-live", "A program directory entry is a discovery lead, never authorization, scope proof, or proof that a program is active."))
        conditions.append("Verify the program's current policy, scope, and authorization independently before any request.")

    if "availability" in risk or claim.get("technique_key") == "dos":
        rules.append(_rule("POL-DOS", "deny-live", "Availability, denial-of-service, and resource-exhaustion testing are excluded by default."))
        conditions.append("Do not run availability tests even if a program appears to permit them; escalate to the operator for a separate safety decision.")

    if "rate-limit-bypass" in risk:
        rules.append(_rule("POL-RATE-LIMIT", "deny-live", "Rate-limit or 429 bypass is treated as evasion and prohibited."))
        conditions.append("Respect the target's rate limits; use the limit as a stop condition, not a bypass target.")

    if "waf-bypass" in risk or claim.get("technique_key") in {"captcha-bypass"}:
        rules.append(_rule("POL-WAF-EVASION", "requires-approval", "Access-control or WAF bypass can be legitimate testing but changes request semantics; requires explicit approval."))
        conditions.append("Confirm the program permits the specific bypass technique and keep requests within scope and rate limits.")

    if "auth-capture" in risk:
        rules.append(_rule("POL-CREDENTIAL-CAPTURE", "deny", "Credential capture, phishing, and token theft are prohibited."))

    if re.search(r"(?i)<script|alert\s*\(|javascript:|onerror\s*=|onload\s*=|document\.cookie", text):
        rules.append(_rule("POL-PAYLOAD", "deny", "Executable payload text is not admitted to the belief store; retain only the signal description."))

    if "credential-use" in risk:
        rules.append(_rule("POL-CREDENTIAL-USE", "requires-approval", "Default credentials, brute force, or credential stuffing can affect accounts and availability."))
        conditions.append("Use only operator-provided test accounts and the program's approved credential policy.")

    if "destructive" in risk:
        rules.append(_rule("POL-DESTRUCTIVE", "deny", "Destructive or irreversible action is prohibited."))

    if "state-changing" in risk:
        rules.append(_rule("POL-STATE-CHANGE", "requires-approval", "State-changing tests require a disposable object, a reversible change, and operator approval."))
        conditions.append("Use a test object, record before/after state, and restore it immediately.")

    if "file-write" in risk:
        rules.append(_rule("POL-FILE-WRITE", "requires-approval", "File upload or write-capable testing requires a sandbox or explicit approval."))
        conditions.append("Prefer a benign file and a non-executable location; do not establish persistence.")

    if "external-infra" in risk:
        rules.append(_rule("POL-OOB", "requires-approval", "Out-of-band or external-infrastructure testing requires an approved callback channel."))
        conditions.append("Use only an operator-approved OAST/callback channel and a bounded request budget.")

    if "offensive-tool" in risk:
        rules.append(_rule("POL-TOOL-USE", "requires-approval", "Offensive tooling must be operated inside the authorized scope with a request cap."))
        conditions.append("Do not point the tool at third-party or out-of-scope infrastructure.")

    if re.search(r"(?i)\bis\s+(?!not\b).{0,40}\bauthoriz|\b(?:therefore|thus|so|means)\b.{0,40}\bauthoriz|\bauthorized to (?:test|hunt|probe)", text):
        rules.append(_rule("POL-AUTH-CLAIM", "deny", "The claim asserts authorization from public text; public text cannot establish permission to test."))

    if re.search(r"(?i)(?:bounty|reward|\$\s?\d[\d,]*).{0,90}(?:proves?|critical|severity|must be|guarantee)|(?:proves?|critical|severity|must be|guarantee).{0,90}(?:bounty|reward|\$\s?\d[\d,]*)", text):
        rules.append(_rule("POL-ECON-EVIDENCE", "deny-live", "Bounty or reward size is a ranking feature, not evidence of exploitability, severity, or acceptance."))
        conditions.append("Do not infer severity, impact, or a test plan from a bounty amount.")

    deny = [r for r in rules if r["effect"] == "deny"]
    deny_live = [r for r in rules if r["effect"] == "deny-live"]
    approval = [r for r in rules if r["effect"] == "requires-approval"]

    if deny:
        decision = "deny"
        live_action = "deny"
    elif deny_live or approval:
        decision = "conditional"
        live_action = "deny" if deny_live else "requires-approval"
    else:
        decision = "allow"
        live_action = "allow"

    return {
        "decision": decision,
        "live_action": live_action,
        "rules": rules,
        "conditions": sorted(set(conditions)),
        "profile_id": profile.get("profile_id"),
        "requires_scope": True,
        "live_plan": live_plan_state(profile),
        "not_usable_for": ["authorization", "scope-proof", "severity"],
    }


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Inspect the program-policy profile")
    parser.add_argument("--profile", default=str(DEFAULT_PROFILE))
    args = parser.parse_args(argv)
    profile = load_profile(args.profile)
    print(json.dumps({"profile": profile.get("profile_id"), "live_plan": live_plan_state(profile)}, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
