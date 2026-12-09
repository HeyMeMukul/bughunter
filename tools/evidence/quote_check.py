#!/usr/bin/env python3
"""Deterministic evidence quote check.

A finding may only claim what the captured bytes actually say. This module
searches the evidence bundle for each declared quote, verbatim. It is not an
LLM and it never paraphrases: a quote either appears in the recorded request,
response, oracle result, note, or replay, or it does not.

Rules (mirroring ARTEX's fact-provenance check):
  - a quote must be at least 12 runes; shorter fragments tie nothing;
  - at most 20 quotes are checked per finding;
  - whitespace runs are normalised, but the text is otherwise exact;
  - gzip/deflate bodies are decoded before the search;
  - an unreadable bundle fails closed (passed=false), it does not crash.

Usage:
    python3 tools/evidence/quote_check.py --finding FIND-001.json --bundle evidence/
    python3 tools/evidence/quote_check.py --bundle evidence/ --quote "victim-invoice-8842"
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import gzip
import json
import zlib
from datetime import datetime, timezone

from tools.evidence.hash_manifest import verify_manifest

MIN_QUOTE_RUNES = 12
MAX_QUOTES = 20
SEARCHABLE_TYPES = {"request", "response", "oracle-result", "note", "replay"}


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _normalise(text: str) -> str:
    """Flatten line endings and whitespace runs; keep the text otherwise exact."""
    return " ".join(text.replace("\r\n", "\n").replace("\r", "\n").split())


def _decode_candidates(data: bytes) -> list[str]:
    """Return every plausible text view of a raw evidence file."""
    out: list[str] = []

    def add(value: bytes | None) -> None:
        if not value:
            return
        text = value.decode("utf-8", errors="replace")
        if text not in out:
            out.append(text)

    add(data)
    # A gzip-compressed whole file (rare, but cheap to try).
    try:
        add(gzip.decompress(data))
    except Exception:  # noqa: BLE001
        pass
    try:
        add(zlib.decompress(data))
    except Exception:  # noqa: BLE001
        pass
    # A raw HTTP message: headers, blank line, then an encoded body.
    for marker in (b"\r\n\r\n", b"\n\n"):
        if marker not in data:
            continue
        head, body = data.split(marker, 1)
        add(body)
        try:
            add(gzip.decompress(body))
        except Exception:  # noqa: BLE001
            pass
        try:
            add(zlib.decompress(body))
        except Exception:  # noqa: BLE001
            pass
        break
    return out


def _confined_path(bundle_dir: Path, rel: str) -> Path | None:
    """Resolve a manifest path inside the bundle; None if it escapes."""
    try:
        root = Path(bundle_dir).resolve()
        candidate = (root / rel).resolve()
        candidate.relative_to(root)
        return candidate
    except (OSError, ValueError):
        return None


def _load_sources(bundle_dir: Path, manifest: dict | None) -> tuple[list[dict], list[str]]:
    """Load searchable entries. Returns (sources, errors)."""
    bundle_dir = Path(bundle_dir)
    if manifest is None:
        manifest_path = bundle_dir / "manifest.json"
        if not manifest_path.exists():
            return [], [f"manifest.json missing in {bundle_dir}"]
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except Exception as exc:  # noqa: BLE001
            return [], [f"manifest unreadable: {exc}"]

    errors: list[str] = []
    sources: list[dict] = []
    for entry in manifest.get("entries", []):
        if entry.get("type") not in SEARCHABLE_TYPES:
            continue
        rel = entry.get("file", "")
        if not rel:
            continue
        path = _confined_path(bundle_dir, rel)
        if path is None:
            errors.append(f"evidence path escapes the bundle: {rel}")
            continue
        if not path.exists():
            errors.append(f"missing evidence file: {rel}")
            continue
        try:
            data = path.read_bytes()
        except Exception as exc:  # noqa: BLE001
            errors.append(f"unreadable evidence file {rel}: {exc}")
            continue
        for text in _decode_candidates(data):
            normalised = _normalise(text)
            if normalised:
                sources.append({
                    "file": rel,
                    "sha256": entry.get("sha256", ""),
                    "type": entry.get("type", ""),
                    "text": normalised,
                })
    return sources, errors


def check_quotes(
    quotes: list[dict | str],
    bundle_dir: Path,
    manifest: dict | None = None,
    verify_hashes: bool = True,
) -> dict:
    """Check each quote against the bundle. Never raises on bad input."""
    bundle_dir = Path(bundle_dir)
    normalised_quotes: list[dict] = []
    for item in quotes or []:
        if isinstance(item, str):
            item = {"text": item, "source": "", "purpose": ""}
        if not isinstance(item, dict):
            continue
        text = str(item.get("text", "")).strip()
        if not text:
            continue
        normalised_quotes.append({
            "text": text,
            "source": str(item.get("source", "") or ""),
            "purpose": str(item.get("purpose", "") or ""),
        })
        if len(normalised_quotes) >= MAX_QUOTES:
            break

    result = {
        "passed": False,
        "checked": 0,
        "matched": 0,
        "skipped": 0,
        "unmatched": [],
        "matches": [],
        "sources": [],
        "errors": [],
        "checked_at": _now(),
    }

    manifest_errors: list[str] = []
    if verify_hashes:
        verification = verify_manifest(bundle_dir)
        manifest_errors.extend(verification.get("errors", []))
        if manifest is None:
            manifest = verification.get("manifest")
    if manifest is None:
        result["errors"].append("manifest unavailable")
    if manifest_errors:
        result["errors"].extend(manifest_errors)

    sources, source_errors = _load_sources(bundle_dir, manifest)
    result["errors"].extend(source_errors)
    result["sources"] = sorted({source["file"] for source in sources})

    if not normalised_quotes:
        result["errors"].append("no quotes supplied")
        return result
    if not sources:
        result["errors"].append("no searchable evidence entries")
        return result

    by_file: dict[str, list[dict]] = {}
    for source in sources:
        by_file.setdefault(source["file"], []).append(source)

    for quote in normalised_quotes:
        needle = _normalise(quote["text"])
        if len(needle) < MIN_QUOTE_RUNES:
            result["skipped"] += 1
            result["unmatched"].append(quote["text"])
            continue
        result["checked"] += 1
        candidates = by_file.get(quote["source"], []) + sources
        match = None
        seen: set[str] = set()
        for source in candidates:
            key = source["file"] + "\0" + str(id(source))
            if key in seen:
                continue
            seen.add(key)
            if needle in source["text"]:
                match = source
                break
        if match is None:
            result["unmatched"].append(quote["text"])
        else:
            result["matched"] += 1
            result["matches"].append({
                "text": quote["text"],
                "file": match["file"],
                "sha256": match["sha256"],
                "purpose": quote["purpose"],
            })

    result["passed"] = (
        result["checked"] > 0
        and result["matched"] == result["checked"]
        and not result["errors"]
    )
    return result


def check_finding(finding: dict, bundle_dir: Path) -> dict:
    """Check the quotes declared under ``proof.quotes`` of a finding."""
    proof = finding.get("proof") or {}
    quotes = proof.get("quotes") or []
    result = check_quotes(quotes, bundle_dir)
    result["evidence_version"] = proof.get("evidence_version", 0)
    result["report_evidence_version"] = proof.get("report_evidence_version", 0)
    return result


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Verify declared evidence quotes against a bundle")
    parser.add_argument("--finding", help="Canonical finding JSON with proof.quotes")
    parser.add_argument("--bundle", required=True, help="Evidence bundle directory")
    parser.add_argument("--quote", action="append", default=[], help="Quote to check (repeatable)")
    parser.add_argument("--output", help="Write the result JSON here")
    parser.add_argument("--update-finding", action="store_true", help="Write the receipt into the finding's proof.quote_check")
    parser.add_argument("--no-verify-hashes", action="store_true", help="Skip manifest hash verification")
    args = parser.parse_args(argv)

    quotes: list[dict | str] = list(args.quote)
    finding = None
    if args.finding:
        try:
            finding = json.loads(Path(args.finding).read_text(encoding="utf-8"))
        except Exception as exc:  # noqa: BLE001
            print(json.dumps({"passed": False, "errors": [f"finding unreadable: {exc}"]}, indent=2))
            return 1
        quotes.extend(
            (finding.get("proof") or {}).get("quotes") or []
            if isinstance(finding.get("proof"), dict)
            else []
        )

    result = check_quotes(quotes, Path(args.bundle), verify_hashes=not args.no_verify_hashes)
    if args.update_finding:
        if finding is None:
            print(json.dumps({"passed": False, "errors": ["--update-finding requires --finding"]}, indent=2))
            return 2
        proof = finding.setdefault("proof", {})
        if not isinstance(proof, dict):
            print(json.dumps({"passed": False, "errors": ["proof must be an object"]}, indent=2))
            return 2
        proof["quote_check"] = {
            key: result.get(key)
            for key in ("passed", "checked", "matched", "skipped", "unmatched", "sources", "checked_at")
        }
        Path(args.finding).write_text(json.dumps(finding, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if args.output:
        Path(args.output).write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
