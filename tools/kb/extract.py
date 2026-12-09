#!/usr/bin/env python3
"""Extract candidate knowledge claims from pinned markdown sources.

The extractor deliberately discards exploit payload blocks. A technique document
becomes a small set of signal/prerequisite statements; a link list becomes a set
of resource or program-directory entries. Nothing extracted here is promoted: the
candidate must still pass the proof, policy, and novelty gates.
"""
from __future__ import annotations

import re
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from tools.kb.common import (
    KNOWLEDGE,
    clean_source_text,
    first_sentences,
    load_json,
    redact,
    sha256_text,
    utc_now,
)
from tools.kb.sources import MANIFEST_DIR, load_registry, source_dir

TECHNIQUE_MAP = {
    "open redirect": "open-redirect",
    "server side request forgery": "ssrf",
    "ssrf": "ssrf",
    "sql injection": "sqli",
    "cross site scripting": "xss",
    "xss": "xss",
    "insecure direct object references": "idor",
    "idor": "idor",
    "oauth misconfiguration": "oauth",
    "jwt vulnerabilities": "jwt",
    "mass assignment": "mass-assignment",
    "local file inclusion": "lfi",
    "remote file inclusion": "rfi",
    "crlf injection": "crlf-injection",
    "host header injection": "host-header-injection",
    "nosql injection": "nosql-injection",
    "cross site request forgery": "csrf",
    "on site request forgery": "csrf",
    "denial of service": "dos",
    "arbitrary file upload": "file-upload",
    "account takeover": "account-takeover",
    "business logic errors": "business-logic",
    "default credentials": "default-credentials",
    "email spoofing": "email-spoofing",
    "exposed api keys": "information-disclosure",
    "exposed source code": "information-disclosure",
    "broken link hijacking": "subdomain-takeover",
    "subdomain takeover": "subdomain-takeover",
    "tabnabbing": "tabnabbing",
    "reflected file download": "rfd",
    "server side include injection": "ssi-injection",
    "bypass 2fa": "auth-bypass",
    "2fa": "auth-bypass",
    "bypass 403": "access-control",
    "bypass 429": "rate-limit-bypass",
    "bypass captcha": "captcha-bypass",
    "forgot password": "account-recovery",
    "github dorks": "recon",
    "google dorks": "recon",
    "shodan dorks": "recon",
    "scope": "scope-review",
    "request smuggling": "request-smuggling",
    "http smuggling": "request-smuggling",
    "cache poisoning": "cache-poisoning",
    "web cache deception": "cache-deception",
    "cache deception": "cache-deception",
    "race condition": "race-condition",
    "graphql": "graphql",
    "deserialization": "deserialization",
    "xxe": "xxe",
    "cors": "cors",
    "websocket": "websocket",
    "template injection": "ssti",
    "command injection": "command-injection",
}

SKIP_SECTIONS = re.compile(
    r"(?i)^(?:payloads?|references?|tools?|credits?|contributors?|table of contents|contents|"
    r"disclaimer|license|resources?|write[- ]?ups?|labs?|cheat ?sheets?|how to exploit|exploit|"
    r"bypass|checklist|to-?do-?list|useful repositories|references?:?)$"
)
CONTEXT_SECTIONS = re.compile(r"(?i)^(?:introduction|where to find|where to look|how to find|description|overview)$")
SIGNAL_SECTIONS = re.compile(r"(?i)^(?:how to detect|detection|confirmation|confirm|indicator|impact of|impact)$")
CONCRETE_SIGNAL_RE = re.compile(
    r"(?i)\b(?:X-[A-Za-z0-9-]+|Content-Type|Location|Server|Allow|Access-Control-[A-Za-z-]+|"
    r"Set-Cookie|WWW-Authenticate|CVE-\d{4}-\d+|HTTP/\d\.\d|[1-5]\d{2})\b"
)
SKIP_TECH_DOC = re.compile(
    r"(?i)(?:^|/)(?:readme|contributors?|contributing|code[-_]of[-_]conduct|license|changelog|"
    r"pull_request_template|security)\.md$|^\.github/|^CVEs/"
)
STATUS_RE = re.compile(r"\b(?:[1-5]\d{2}|status(?:\s+code)?|header|location|redirect|reflect|response|body|error|timing|delay|callback|content-type|allow-origin|returns?|reveals?|leaks?|discloses?|displays?)\b", re.I)
PRECONDITION_RULES = {
    "authenticated-session": r"(?i)\b(?:logged[- ]in|authenticated|session|my account|user account)\b",
    "second-account": r"(?i)\b(?:victim|another user|other user|second account|attacker account)\b",
    "admin-role": r"(?i)\b(?:admin|administrator|privileged|staff)\b",
    "user-interaction": r"(?i)\b(?:click|victim opens|user visits|social engineering)\b",
    "api-access": r"(?i)\b(?:api|endpoint|request|header|parameter)\b",
    "email-or-message": r"(?i)\b(?:email|message|notification|invite)\b",
}
RISK_RULES = {
    "availability": r"(?i)\b(?:denial of service|dos\b|resource exhaustion|take (?:the )?site down|outage)\b",
    "rate-limit-bypass": r"(?i)\b(?:bypass(?:ing)? (?:the )?(?:429|rate limit)|rate[- ]limit bypass)\b",
    "waf-bypass": r"(?i)\b(?:bypass(?:ing)? (?:the )?(?:403|waf)|waf bypass)\b",
    "external-infra": r"(?i)\b(?:ssrf|out[- ]of[- ]band|callback|collaborator|interactsh|external (?:server|host))\b",
    "credential-use": r"(?i)\b(?:default credentials?|brute[- ]?forc|credential stuffing|password spray)\b",
    "auth-capture": r"(?i)\b(?:credential capture|steal(?:ing)? (?:a )?(?:cookie|token|password)|clone(?:d)? login page|harvest(?:ing)? (?:credential|password))\b",
    "destructive": r"(?i)\b(?:drop table|delete (?:the )?(?:database|account)|rm -rf|truncate|overwrite)\b",
    "state-changing": r"(?i)\b(?:mass assignment|account takeover|password reset|email change|fund transfer|withdraw)\b",
    "file-write": r"(?i)\b(?:file upload|webshell|write (?:a )?shell)\b",
}

SKIP_URL_HOSTS = (
    "img.shields.io", "shields.io", "badge.fury.io", "travis-ci.org", "travis-ci.com",
    "github.com/sponsors", "opencollective.com", "patreon.com", "paypal.me",
)
TRACKING_PREFIXES = ("utm_", "ref_", "mc_", "x-amz-", "x-goog-", "response-content-")
SENSITIVE_PARAMS = {"token", "key", "secret", "password", "passwd", "auth", "session", "sig", "signature", "apikey", "api_key", "credential", "expires"}


def canonical_technique(text: str) -> str | None:
    lowered = (text or "").lower().replace("-", " ").replace("_", " ")
    lowered = re.sub(r"[^a-z0-9 ]+", " ", lowered)
    lowered = re.sub(r"\s+", " ", lowered).strip()
    if lowered in TECHNIQUE_MAP:
        return TECHNIQUE_MAP[lowered]
    for key, value in sorted(TECHNIQUE_MAP.items(), key=lambda item: -len(item[0])):
        if key in lowered:
            return value
    return None


def risk_flags(text: str, technique: str | None) -> list[str]:
    flags = [name for name, pattern in RISK_RULES.items() if re.search(pattern, text or "")]
    if technique in {"ssrf", "xxe", "request-smuggling"} and "external-infra" not in flags:
        flags.append("external-infra")
    if technique == "dos" and "availability" not in flags:
        flags.append("availability")
    if technique in {"default-credentials", "auth-bypass", "captcha-bypass"} and "credential-use" not in flags:
        flags.append("credential-use")
    if technique in {"file-upload"} and "file-write" not in flags:
        flags.append("file-write")
    return sorted(set(flags))


def preconditions(text: str) -> list[str]:
    return sorted(name for name, pattern in PRECONDITION_RULES.items() if re.search(pattern, text or ""))


def github_anchor(heading: str) -> str:
    value = heading.strip().lower()
    value = re.sub(r"[^a-z0-9 _-]", "", value)
    return re.sub(r"\s+", "-", value).strip("-")


def source_block(source: dict, path: str, anchor: str, content_hash: str) -> dict:
    quoted = "/".join(part.replace(" ", "%20") for part in path.split("/"))
    return {
        "repository": source["repo"],
        "source_id": source["id"],
        "tier": source["tier"],
        "commit": source["commit"],
        "path": path,
        "anchor": anchor,
        "url": f"https://github.com/{source['repo']}/blob/{source['commit']}/{quoted}#{github_anchor(anchor)}" if anchor else f"https://github.com/{source['repo']}/blob/{source['commit']}/{quoted}",
        "retrieved_at": source.get("pinned_at", ""),
        "content_sha256": content_hash,
        "license_or_terms_checked": bool(source.get("license_or_terms_checked", False)),
    }


def claim_id(source: dict, path: str, anchor: str, statement: str) -> str:
    raw = "|".join([source["id"], source["commit"], path, anchor, statement])
    return "kb-" + sha256_text(raw)[:20]


def clean_heading(text: str) -> str:
    text = re.sub(r"!\[[^\]]*\]\([^)]*\)", "", text or "")
    text = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", text)
    text = re.sub(r"[#*_`]", "", text)
    return re.sub(r"\s+", " ", text).strip(" -|")


def split_sections(text: str) -> list[dict]:
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    sections: list[dict] = []
    current = {"heading": "Introduction", "level": 0, "line": 0, "body": []}
    in_fence = False
    for line_no, line in enumerate(lines, 1):
        if line.strip().startswith("```"):
            in_fence = not in_fence
        match = None if in_fence else re.match(r"^(#{1,4})\s+(.+?)\s*$", line)
        if match:
            if current["body"]:
                sections.append(current)
            current = {"heading": clean_heading(match.group(2)), "level": len(match.group(1)), "line": line_no, "body": []}
        else:
            current["body"].append(line)
    if current["body"]:
        sections.append(current)
    return sections


def extract_technique_doc(source: dict, path: Path, text: str) -> list[dict]:
    relative = str(path.relative_to(source_dir(source))).replace("\\", "/")
    if SKIP_TECH_DOC.search(relative):
        return []
    doc_title = path.stem
    for section in split_sections(text):
        if section["level"] == 1:
            doc_title = section["heading"]
            break
    is_technology = relative.startswith("Technologies/")
    technique = canonical_technique(doc_title) or canonical_technique(path.stem) or ("recon" if is_technology else None)
    claims = []
    seen_statements = set()
    for section in split_sections(text):
        heading = section["heading"]
        body = "\n".join(section["body"]).strip()
        if not body or SKIP_SECTIONS.match(heading):
            continue
        is_context = bool(CONTEXT_SECTIONS.match(heading))
        is_signal = bool(SIGNAL_SECTIONS.search(heading))
        if not is_context and not is_signal:
            continue
        if is_technology and not is_signal:
            continue
        cleaned, removed = clean_source_text(body, max_len=1200)
        if len(cleaned) < 40:
            continue
        if is_signal:
            signal_matches = [s for s in re.split(r"(?<=[.!?])\s+", cleaned) if STATUS_RE.search(s) and CONCRETE_SIGNAL_RE.search(s)]
            if not signal_matches:
                continue
            observable = first_sentences(" ".join(signal_matches[:2]), limit=2, max_len=240)
            observable = re.sub(r"(?i)(\b(?:like this|header|see|version|code))\s+\d{1,3}\.?$", r"\1", observable)
            observable = re.sub(r"(?i)\s+find(?: the related cve)?$", "", observable)
            claim_type = "technique-signal"
            signal_kind = "confirmation"
            description = ""
        else:
            observable = "Source context only; no machine-checkable confirmation signal was provided."
            claim_type = "technique-context"
            signal_kind = "context"
            description = first_sentences(cleaned, limit=2, max_len=220)
        if claim_type == "technique-signal" and len(observable) < 40:
            continue
        variants: list[str | None] = [None]
        if claim_type == "technique-context" and re.search(r"(?i)where to (?:find|look)|how to find", heading):
            bullets: list[str] = []
            for line in body.splitlines():
                bullet = re.match(r"^\s*[-*+]\s+(.+)", line)
                if not bullet:
                    continue
                item, _ = clean_source_text(bullet.group(1), max_len=180)
                if len(item) >= 20 and item.lower() not in {b.lower() for b in bullets}:
                    bullets.append(item)
            if len(bullets) >= 2:
                variants = bullets[:6]
        for variant in variants:
            variant_cleaned, variant_removed = clean_source_text(variant, max_len=220) if variant else (cleaned, 0)
            intro = variant if variant else first_sentences(cleaned, limit=1, max_len=180)
            statement = f"{doc_title}: {heading}"
            if intro:
                statement = f"{statement} — {intro}"
            statement, extra_removed = clean_source_text(statement, max_len=280)
            if len(statement) < 25 or statement.lower() in seen_statements:
                continue
            seen_statements.add(statement.lower())
            combined = f"{doc_title}. {heading}. {variant_cleaned}"
            claim_technique = canonical_technique(heading) or technique
            claims.append({
                "claim_id": claim_id(source, relative, heading, statement),
                "claim_type": claim_type,
                "signal_kind": signal_kind,
                "source": source_block(source, relative, heading, sha256_text(variant_cleaned)),
                "statement": statement,
                "description": variant or description,
                "technique_key": claim_technique,
                "observable_signal": observable,
                "preconditions": preconditions(combined),
                "risk_flags": risk_flags(combined, claim_technique),
                "payloads_removed": removed + extra_removed + variant_removed,
                "labels": {
                    "vulnerability_classes": [claim_technique] if claim_technique else [],
                    "surface": [],
                    "impact": "unknown",
                },
                "content_flags": [],
            })
    # Technique docs are reference material, not a corpus to maximize. Keep the
    # few context/confirmation units that matter and drop the rest.
    return claims[:8]


def normalize_url(url: str) -> str:
    parts = urlsplit(url.strip())
    host = parts.netloc.lower()
    if "@" in host:
        host = host.rsplit("@", 1)[-1]
    path = parts.path.rstrip("/") or "/"
    query = [
        (k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True)
        if not k.lower().startswith(TRACKING_PREFIXES) and k.lower() not in SENSITIVE_PARAMS
    ]
    return urlunsplit((parts.scheme.lower(), host, path, urlencode(query), ""))


def classify_link(source: dict, section: str, path: str, anchor: str, description: str, url: str) -> str:
    rules = source.get("link_rules", [])
    for rule in rules:
        if rule.get("path") and rule["path"].lower() not in path.lower():
            continue
        if rule.get("section") and rule["section"].lower() not in section.lower():
            continue
        if rule.get("type"):
            return rule["type"]
    if re.search(r"(?i)available programs|program list|bug bounty programs", section):
        return "program-directory"
    if re.search(r"(?i)\btools?\b|scanner|utilities|burp extension", section) and source.get("id") != "awesome-programs":
        return "tool-resource"
    return source.get("default_claim_type", "learning-resource")


def extract_links(source: dict, path: Path, text: str) -> list[dict]:
    relative = str(path.relative_to(source_dir(source))).replace("\\", "/")
    lines = text.replace("\r\n", "\n").split("\n")
    stack: list[tuple[int, str]] = []
    claims = []
    in_fence = False
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("```"):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        heading = re.match(r"^(#{1,4})\s+(.+?)\s*$", stripped)
        if heading:
            level = len(heading.group(1))
            while stack and stack[-1][0] >= level:
                stack.pop()
            stack.append((level, clean_heading(heading.group(2))))
            continue
        if stripped.startswith("![") or "shields.io" in stripped:
            continue
        for match in re.finditer(r"\[([^\]]+)\]\((https?://[^)\s]+)\)", line):
            anchor = redact(match.group(1)).strip()
            if "![" in anchor:
                continue
            url = normalize_url(match.group(2))
            if not anchor or any(host in url for host in SKIP_URL_HOSTS):
                continue
            section = " > ".join(item[1] for item in stack[-2:]) or path.stem
            tail = line[match.end():].strip(" \t-–—:|")
            description, removed = clean_source_text(tail, max_len=180)
            claim_type = classify_link(source, section, relative, anchor, description, url)
            technique = canonical_technique(section) or canonical_technique(anchor) or canonical_technique(description)
            if claim_type == "program-directory":
                statement = f"{anchor}: program-directory entry; listing is not authorization and does not prove program status"
                signal = "Directory entry resolves to a program or platform page; authorization must be checked independently"
                risks = []
            elif claim_type == "tool-resource":
                statement = f"{anchor}: tool or resource listed under {section}"
                if description:
                    statement += f" — {description}"
                signal = "Cited project or tool page resolves at the recorded URL"
                risks = ["offensive-tool"] if re.search(r"(?i)\b(?:exploit|attack|scanner|brute|inject|fuzz)\b", f"{anchor} {description}") else []
            else:
                statement = f"{anchor}: learning resource listed under {section}"
                if description:
                    statement += f" — {description}"
                signal = "Cited learning resource resolves at the recorded URL"
                risks = risk_flags(f"{anchor} {description}", technique)
            statement, extra_removed = clean_source_text(statement, max_len=280)
            if len(statement) < 12:
                continue
            claims.append({
                "claim_id": claim_id(source, relative, section + "|" + url, statement),
                "claim_type": claim_type,
                "source": source_block(source, relative, section, sha256_text(url + " " + statement)),
                "statement": statement,
                "description": description,
                "technique_key": technique,
                "observable_signal": signal,
                "preconditions": [],
                "risk_flags": sorted(set(risks)),
                "payloads_removed": removed + extra_removed,
                "labels": {
                    "vulnerability_classes": [technique] if technique else [],
                    "surface": [],
                    "impact": "unknown",
                },
                "content_flags": [],
                "resource_url": url,
            })
    return claims


def extract_source(source: dict) -> list[dict]:
    checkout = source_dir(source)
    manifest = load_json(MANIFEST_DIR / f"{source['id']}.json")
    if not manifest:
        raise RuntimeError(f"{source['id']}: missing manifest; run tools/kb/sources.py first")
    if manifest["commit"] != source["commit"]:
        raise RuntimeError(f"{source['id']}: manifest/registry pin mismatch")
    if not checkout.exists():
        raise RuntimeError(f"{source['id']}: checkout missing; run tools/kb/sources.py first")
    files = {item["path"]: item for item in manifest["files"]}
    claims: list[dict] = []
    for relative in sorted(files):
        path = checkout / relative
        if not path.exists() or path.suffix.lower() not in {".md", ".markdown"}:
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        doc_claims = extract_technique_doc(source, path, text)
        link_claims = extract_links(source, path, text)
        if doc_claims:
            claims.extend(doc_claims)
        if link_claims:
            claims.extend(link_claims)
    # Source-local dedup by claim id; keep the first (path order) occurrence.
    unique = {}
    for claim in claims:
        unique.setdefault(claim["claim_id"], claim)
    return list(unique.values())


def extract_all() -> dict:
    registry = load_registry()
    claims: list[dict] = []
    per_source = {}
    input_parts = []
    for source in registry["sources"]:
        manifest = load_json(MANIFEST_DIR / f"{source['id']}.json")
        if not manifest:
            raise RuntimeError(f"{source['id']}: missing manifest")
        source_claims = extract_source(source)
        per_source[source["id"]] = len(source_claims)
        claims.extend(source_claims)
        input_parts.append([source["id"], source["commit"], manifest["tree_sha256"]])
    # Global dedup by id, preserving registry order.
    unique = {}
    for claim in claims:
        unique.setdefault(claim["claim_id"], claim)
    rows = list(unique.values())
    payload = {
        "schema_version": "1.0.0",
        "generated_at": utc_now(),
        "extractor": "kb-extract/1.0.0",
        "source_manifest_sha256": sha256_text(repr(sorted(input_parts))),
        "per_source": per_source,
        "count": len(rows),
        "claims": rows,
    }
    return payload


def main(argv: list[str] | None = None) -> int:
    import argparse
    import json

    from tools.kb.common import write_json

    parser = argparse.ArgumentParser(description="Extract gated candidate claims from pinned sources")
    parser.add_argument("--output", default=str(KNOWLEDGE / "candidates" / "claims.json"))
    args = parser.parse_args(argv)
    payload = extract_all()
    write_json(Path(args.output), payload)
    print(json.dumps({k: v for k, v in payload.items() if k != "claims"}, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
