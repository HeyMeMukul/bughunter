#!/usr/bin/env python3
"""Proof oracles for candidate knowledge claims.

Two oracle classes are implemented:

* ``synthetic-replay`` — a claim's detection logic must match a lab fixture that
  contains both a positive and a negative control. Passing proves the *signal
  definition* is coherent against recorded traffic. It never proves a live target
  is vulnerable.
* ``resource-existence`` — a cited tool/resource URL must resolve. Passing proves
  only that the resource exists at retrieval time.

A technique claim with no matching lab fixture remains a hypothesis. Documentation
text is never treated as proof.
"""
from __future__ import annotations

import json
import re
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from urllib.parse import urlsplit

from tools.kb.common import KNOWLEDGE, load_json, tokens, utc_now, write_json

LAB_DIR = KNOWLEDGE / "fixtures" / "labs"
CACHE_PATH = KNOWLEDGE / "candidates" / "oracle_cache.json"
USER_AGENT = "bughunter-kb-oracle/1.0 (+authorized offline knowledge review)"
NEGATED_CLAIM_RE = re.compile(r"(?i)\b(?:not|never|cannot|can't|doesn't|does not|fails?|no longer|isn't|is not)\b")


def _contains_token(text: str, token: str) -> bool:
    return re.search(rf"(?<!\w){re.escape(token.lower())}(?!\w)", text.lower()) is not None



def lab_files() -> list[Path]:
    return sorted(LAB_DIR.glob("*.json")) if LAB_DIR.exists() else []


def load_labs() -> list[dict]:
    labs = []
    for path in lab_files():
        lab = load_json(path)
        if lab:
            lab["_path"] = str(path)
            labs.append(lab)
    return labs


def _header(headers: dict, name: str) -> str:
    for key, value in headers.items():
        if key.lower() == name.lower():
            return str(value)
    return ""


def validate_lab(lab: dict) -> tuple[bool, list[str]]:
    checks: list[str] = []
    kind = lab.get("check_type")
    positive = lab.get("positive_control", {})
    negative = lab.get("negative_control", {})
    ok = True

    def require(condition: bool, message: str) -> None:
        nonlocal ok
        checks.append(("PASS " if condition else "FAIL ") + message)
        ok = ok and condition

    if kind == "redirect":
        pos_status = int(positive.get("status", 0))
        neg_status = int(negative.get("status", 0))
        pos_location = _header(positive.get("headers", {}), "Location")
        neg_location = _header(negative.get("headers", {}), "Location")
        require(300 <= pos_status < 400, "positive control is a redirect")
        require(bool(pos_location), "positive control has a Location header")
        require(bool(neg_location), "negative control has a Location header")
        if pos_location and neg_location:
            require(urlsplit(pos_location).netloc != urlsplit(neg_location).netloc, "positive redirect changes host while negative stays same-origin")
    elif kind == "object-access":
        pos_status = int(positive.get("status", 0))
        neg_status = int(negative.get("status", 0))
        marker = str(lab.get("object_marker", ""))
        require(pos_status == 200, "positive control returns the object")
        require(neg_status in {401, 403, 404}, "negative control denies or hides the object")
        require(bool(marker) and marker in str(positive.get("body", "")), "positive body contains the object marker")
        require(marker not in str(negative.get("body", "")), "negative body does not contain the object marker")
    elif kind == "reflection":
        marker = str(lab.get("marker", ""))
        require(bool(marker) and marker in str(positive.get("body", "")), "positive body reflects the marker")
        require(marker not in str(negative.get("body", "")) or str(lab.get("negative_encoding", "escaped")) == "escaped", "negative control does not reflect the marker unescaped")
        require(str(lab.get("positive_context", "")) != str(lab.get("negative_context", "")), "positive and negative contexts differ")
    elif kind == "oob":
        require(bool(positive.get("callback_received")) is True, "positive control records an out-of-band callback")
        require(bool(negative.get("callback_received")) is False, "negative control records no callback")
    elif kind == "cors":
        origin = str(lab.get("origin", "https://origin.invalid"))
        pos_headers = positive.get("headers", {})
        neg_headers = negative.get("headers", {})
        require(_header(pos_headers, "Access-Control-Allow-Origin") == origin, "positive control reflects the origin")
        require(_header(pos_headers, "Access-Control-Allow-Credentials").lower() == "true", "positive control allows credentials")
        require(_header(neg_headers, "Access-Control-Allow-Origin") != origin, "negative control does not reflect the origin")
    elif kind == "state-transition":
        require(positive.get("before") != positive.get("after"), "positive control changes state")
        require(negative.get("before") == negative.get("after"), "negative control preserves state")
    else:
        require(False, f"unknown lab check_type: {kind}")
    return ok, checks


def lab_match(claim: dict, lab: dict) -> tuple[bool, float, list[str]]:
    if claim.get("technique_key") != lab.get("technique_key"):
        return False, 0.0, []
    text = " ".join([
        str(claim.get("statement", "")),
        str(claim.get("observable_signal", "")),
        str(claim.get("description", "")),
    ]).lower()
    matched = [token for token in lab.get("match_tokens", []) if _contains_token(text, token)]
    required = int(lab.get("min_matches", 2))
    score = len(matched) / max(1, len(lab.get("match_tokens", [])))
    return len(matched) >= required, round(score, 3), matched


def technique_oracle(claim: dict, labs: list[dict] | None = None) -> dict:
    labs = labs if labs is not None else load_labs()
    claim_text = " ".join([str(claim.get("statement", "")), str(claim.get("observable_signal", "")), str(claim.get("description", ""))])
    if NEGATED_CLAIM_RE.search(claim_text):
        return {
            "decision": "skip",
            "oracle": "none",
            "kind": "none",
            "scope": "unverified",
            "reason": "ORACLE-CLAIM-NEGATED",
            "evidence": "The claim is negated or describes a failure condition; a positive-signal lab cannot confirm it.",
        }
    candidates = []
    for lab in labs:
        matched, score, matched_tokens = lab_match(claim, lab)
        valid, checks = validate_lab(lab)
        if matched:
            candidates.append((score, valid, lab, checks, matched_tokens))
    if not candidates:
        return {
            "decision": "skip",
            "oracle": "none",
            "kind": "none",
            "scope": "unverified",
            "reason": "ORACLE-NO-LAB-FIXTURE",
            "evidence": "No lab fixture covers this technique and signal; the claim remains a hypothesis.",
        }
    candidates.sort(key=lambda item: (-item[0], item[2].get("lab_id", "")))
    score, valid, lab, checks, matched_tokens = candidates[0]
    if not valid:
        return {
            "decision": "skip",
            "oracle": f"lab:{lab.get('lab_id')}",
            "kind": "synthetic-replay",
            "scope": "invalid-lab",
            "reason": "ORACLE-LAB-INVALID",
            "evidence": "; ".join(checks),
            "matched_tokens": matched_tokens,
        }
    return {
        "decision": "pass",
        "oracle": f"lab:{lab.get('lab_id')}",
        "kind": "synthetic-replay",
        "scope": "synthetic-replay",
        "reason": "ORACLE-SYNTHETIC-CONTROL-PASS",
        "evidence": f"{lab.get('lab_id')} positive/negative controls validated; claim matched {matched_tokens}",
        "checks": checks,
        "matched_tokens": matched_tokens,
        "match_score": score,
        "proves": "the detection signal is coherent against recorded positive and negative controls",
        "does_not_prove": "a live target is vulnerable, exploitable, in scope, or severe",
    }


def _request_once(url: str, timeout: float) -> tuple[int, str]:
    request = urllib.request.Request(url, method="GET", headers={"User-Agent": USER_AGENT, "Range": "bytes=0-0"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return int(response.status), response.geturl()
    except urllib.error.HTTPError as exc:
        return int(exc.code), url
    except (urllib.error.URLError, TimeoutError, ValueError, OSError):
        return 0, url


def check_url(url: str, timeout: float = 6.0) -> dict:
    status, final_url = _request_once(url, timeout)
    if status == 0:
        time.sleep(0.2)
        status, final_url = _request_once(url, timeout)
    if status == 0:
        decision, reason = "skip", "ORACLE-NETWORK-UNAVAILABLE"
    elif 200 <= status < 400:
        decision, reason = "pass", "ORACLE-RESOURCE-EXISTS"
    elif status in {401, 403, 405, 429} or status >= 500:
        decision, reason = "skip", f"ORACLE-AMBIGUOUS-STATUS-{status}"
    else:
        decision, reason = "fail", f"ORACLE-RESOURCE-DEAD-{status}"
    return {"decision": decision, "http_status": status, "final_url": final_url, "reason": reason}


def check_urls(urls: list[str], network: bool = False, timeout: float = 6.0, workers: int = 8) -> dict[str, dict]:
    cache = load_json(CACHE_PATH, {}) or {}
    unique = sorted(set(urls))
    missing = [u for u in unique if u not in cache]
    if network:
        with ThreadPoolExecutor(max_workers=max(1, min(workers, 12))) as pool:
            futures = {pool.submit(check_url, url, timeout): url for url in missing}
            for future in as_completed(futures):
                url = futures[future]
                try:
                    result = future.result()
                except Exception as exc:  # noqa: BLE001 - network failure becomes a skip
                    result = {"decision": "skip", "http_status": 0, "reason": f"ORACLE-ERROR-{type(exc).__name__}"}
                result["checked_at"] = utc_now()
                cache[url] = result
        write_json(CACHE_PATH, cache)
    return {url: cache.get(url, {"decision": "skip", "http_status": 0, "reason": "ORACLE-OFFLINE-UNCACHED"}) for url in unique}


def resource_oracle(claim: dict, checks: dict[str, dict]) -> dict:
    url = claim.get("resource_url")
    if claim.get("claim_type") == "program-directory":
        return {
            "decision": "na",
            "oracle": "directory-entry",
            "kind": "none",
            "scope": "directory-listing",
            "reason": "ORACLE-DIRECTORY-NOT-AUTHORIZATION",
            "evidence": "A directory entry is a discovery lead; it is not proof of program status or authorization.",
        }
    if not url:
        return {"decision": "skip", "oracle": "none", "kind": "none", "scope": "unverified", "reason": "ORACLE-NO-RESOURCE-URL", "evidence": ""}
    result = checks.get(url, {})
    decision = result.get("decision", "skip")
    checked_at = result.get("checked_at", "unknown")
    return {
        "decision": decision,
        "oracle": "resource-existence",
        "kind": "resource-existence",
        "scope": "resource-existence",
        "reason": result.get("reason", "ORACLE-OFFLINE-UNCACHED"),
        "evidence": f"HTTP {result.get('http_status', 0)} at {url}; checked_at={checked_at}",
        "proves": "the cited resource resolved at retrieval time" if decision == "pass" else "nothing",
        "does_not_prove": "the resource is accurate, safe, maintained, or suitable for an authorized target",
        "checked_at": checked_at,
    }


def evaluate(claim: dict, labs: list[dict] | None = None, url_checks: dict[str, dict] | None = None) -> dict:
    if claim.get("claim_type") == "technique-signal":
        return technique_oracle(claim, labs)
    if claim.get("claim_type") == "technique-context":
        return {
            "decision": "skip",
            "oracle": "none",
            "kind": "none",
            "scope": "context-only",
            "reason": "ORACLE-CONTEXT-ONLY",
            "evidence": "Source provides context or discovery guidance, not a confirmation signal.",
        }
    return resource_oracle(claim, url_checks or {})


def summarize_labs() -> list[dict]:
    result = []
    for lab in load_labs():
        valid, checks = validate_lab(lab)
        result.append({
            "lab_id": lab.get("lab_id"),
            "technique_key": lab.get("technique_key"),
            "check_type": lab.get("check_type"),
            "valid": valid,
            "checks": checks,
        })
    return result


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Validate proof-oracle lab fixtures")
    parser.parse_args(argv)
    print(json.dumps({"labs": summarize_labs()}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
