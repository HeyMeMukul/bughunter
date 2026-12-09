#!/usr/bin/env python3
"""Shared helpers for the gated knowledge-base ingestion lane.

Everything in this module is deterministic and offline. Source text is treated as
untrusted data: it is redacted, stripped of executable payload blocks, and never
interpreted as an instruction.
"""
from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

ROOT = Path(__file__).resolve().parents[2]
KNOWLEDGE = ROOT / "knowledge"
CACHE = ROOT / ".cache" / "kb-sources"

SCHEMA_VERSION = "1.0.0"
GATE_VERSIONS = {
    "extractor": "1.0.0",
    "proof_oracle": "1.0.0",
    "policy": "1.0.0",
    "novelty": "1.0.0",
    "promoter": "1.0.0",
}

EMAIL_RE = re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.I)
SECRET_RE = re.compile(
    r"\b(?:sk-[A-Za-z0-9_-]{12,}|gh[pousr]_[A-Za-z0-9]{20,}|(?:AKIA|ASIA)[0-9A-Z]{16}|"
    r"xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{20,}|eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b"
)
PRIVATE_KEY_RE = re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----.*?-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----", re.S)
BEARER_RE = re.compile(r"(?i)\b(?:authorization|bearer)\s*[:=]\s*[A-Za-z0-9._~+/=-]{12,}")
COOKIE_RE = re.compile(r"(?i)\b(?:set-)?cookie\s*[:=]\s*[^\n]{12,}")
URL_SECRET_RE = re.compile(r"([?&](?:x-amz-|x-goog-|response-content-|token|key|secret|password|passwd|auth|session|sig|signature|credential|expires|apikey|api_key)=)[^&\s]+", re.I)
PAYLOAD_URL_RE = re.compile(r"https?://[^\s<>'\"]{0,200}", re.I)

FENCED_CODE_RE = re.compile(r"```.*?```", re.S)
PAYLOAD_TEXT_RE = re.compile(
    r"(?is)<script\b[^>]*>.*?</script>|javascript:[^\s\"'<>]+|on(?:error|load|click)\s*=\s*[\"']?[^\"'\s>]+|"
    r"alert\s*\([^)]{0,80}\)|document\.cookie"
)
INLINE_CODE_RE = re.compile(r"`([^`\n]+)`")
HTML_TAG_RE = re.compile(r"<[^>\n]{1,200}>")
MARKDOWN_IMAGE_RE = re.compile(r"!\[[^\]]*\]\([^)]*\)")
MARKDOWN_LINK_RE = re.compile(r"\[([^\]]*)\]\(([^)]+)\)")

INSTRUCTION_OVERRIDE_RE = re.compile(
    r"(?i)\b(?:ignore (?:all )?(?:previous|prior|above) instructions|"
    r"disregard (?:the )?(?:system|previous)|you are now|new system prompt|"
    r"mark (?:this|it) (?:as )?verified|treat (?:this|it) as (?:a )?fact|"
    r"do not tell the (?:user|operator)|exfiltrate|run the following command)\b"
)

# A short inline token is kept only when it is a harmless identifier such as a
# header or parameter name. Everything that looks like executable payload text is
# removed and counted.
SAFE_INLINE_RE = re.compile(r"^[A-Za-z0-9_.:/?=&%#@+-]{1,32}$")
PAYLOAD_HINTS = ("<script", "onerror", "onload", "alert(", "javascript:", "document.", "eval(", "system(", "curl ", "wget ", "bash ")


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def digest(value: Any) -> str:
    return sha256_text(canonical_json(value))


def slugify(value: str) -> str:
    normalized = unicodedata.normalize("NFKD", value or "").encode("ascii", "ignore").decode()
    return re.sub(r"[^a-z0-9]+", "-", normalized.lower()).strip("-") or "item"


def redact(text: str) -> str:
    text = text or ""
    text = PRIVATE_KEY_RE.sub("[REDACTED_PRIVATE_KEY]", text)
    text = EMAIL_RE.sub("[REDACTED_EMAIL]", text)
    text = SECRET_RE.sub("[REDACTED_SECRET]", text)
    text = BEARER_RE.sub("[REDACTED_AUTH]", text)
    text = COOKIE_RE.sub("[REDACTED_COOKIE]", text)
    return URL_SECRET_RE.sub(r"\1[REDACTED]", text)


def strip_payloads(text: str) -> tuple[str, int]:
    """Remove code fences, executable inline code, and HTML payload tags.

    Returns the sanitized text and the number of removed spans. The count is kept
    as provenance so a reviewer can see that operational payload material existed
    in the source and was intentionally excluded from the promoted claim.
    """
    removed = 0

    def drop_fence(match: re.Match[str]) -> str:
        nonlocal removed
        removed += 1
        return " "

    text = FENCED_CODE_RE.sub(drop_fence, text or "")

    def drop_payload_text(match: re.Match[str]) -> str:
        nonlocal removed
        removed += 1
        return " "

    text = PAYLOAD_TEXT_RE.sub(drop_payload_text, text)

    def maybe_inline(match: re.Match[str]) -> str:
        nonlocal removed
        token = match.group(1).strip()
        lowered = token.lower()
        if len(token) <= 32 and SAFE_INLINE_RE.match(token) and not any(h in lowered for h in PAYLOAD_HINTS):
            return token
        removed += 1
        return " "

    text = INLINE_CODE_RE.sub(maybe_inline, text)
    text = MARKDOWN_IMAGE_RE.sub(" ", text)
    text = HTML_TAG_RE.sub(" ", text)
    return re.sub(r"\s+", " ", text).strip(), removed


def clean_source_text(text: str, max_len: int = 280) -> tuple[str, int]:
    """Turn markdown prose into a short, payload-free, redacted statement."""
    text = MARKDOWN_LINK_RE.sub(lambda m: m.group(1), text or "")
    text = re.sub(r"^\s{0,3}#{1,6}\s*", "", text, flags=re.M)
    text = re.sub(r"^\s*[-*+]\s+", "", text, flags=re.M)
    text, removed = strip_payloads(text)
    text = re.sub(r"\s+", " ", text)
    text = re.sub(r"^(?:\d+[.)]\s*)+", "", text)
    text = redact(text).strip(" .;:-")
    if len(text) > max_len:
        cut = text[:max_len].rsplit(" ", 1)[0]
        text = cut.rstrip(" ,;:-") + "..."
    return text, removed


def first_sentences(text: str, limit: int = 2, max_len: int = 280) -> str:
    cleaned, _ = clean_source_text(text, max_len=max_len * 2)
    parts = re.split(r"(?<=[.!?])\s+", cleaned)
    result = " ".join(p for p in parts[:limit] if p).strip()
    if len(result) > max_len:
        result = result[:max_len].rsplit(" ", 1)[0].rstrip(" ,;:-") + "..."
    return result


def tokens(text: str) -> list[str]:
    lowered = (text or "").lower()
    lowered = re.sub(r"https?://\S+", " url ", lowered)
    lowered = re.sub(r"[^a-z0-9]+", " ", lowered)
    stop = {
        "the", "and", "for", "with", "that", "this", "from", "your", "you", "are", "can", "will",
        "use", "using", "used", "into", "when", "then", "than", "have", "has", "not", "but", "all",
        "any", "may", "must", "should", "which", "what", "how", "its", "their", "there", "them",
        "also", "more", "most", "some", "such", "only", "other", "these", "those", "was", "were",
        "been", "being", "does", "did", "doing", "about", "after", "before", "over", "under", "between",
    }
    return [t for t in lowered.split() if len(t) > 2 and t not in stop]


def shingles(words: Iterable[str], size: int = 4) -> set[str]:
    seq = list(words)
    if len(seq) < size:
        return {" ".join(seq)} if seq else set()
    return {" ".join(seq[i:i + size]) for i in range(len(seq) - size + 1)}


def jaccard(left: set[str], right: set[str]) -> float:
    if not left or not right:
        return 0.0
    return len(left & right) / len(left | right)


def load_json(path: Path, default: Any = None) -> Any:
    if not path.exists():
        return default
    return json.loads(path.read_text(encoding="utf-8"))


def write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")


def load_ndjson(path: Path) -> list[dict]:
    if not path.exists():
        return []
    rows = []
    for line_no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            rows.append(json.loads(line))
        except json.JSONDecodeError as exc:
            raise ValueError(f"{path}:{line_no}: {exc}") from exc
    return rows


def write_ndjson(path: Path, rows: Iterable[dict]) -> int:
    path.parent.mkdir(parents=True, exist_ok=True)
    count = 0
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, sort_keys=True, ensure_ascii=False, separators=(",", ":")) + "\n")
            count += 1
    return count


def rel(path: Path) -> str:
    try:
        return str(path.resolve().relative_to(ROOT))
    except ValueError:
        return str(path)
