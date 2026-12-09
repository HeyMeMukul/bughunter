#!/usr/bin/env python3
"""Novelty review against promoted claims and curated framework knowledge.

The gate answers four questions:

* ``duplicate`` — this is already known; keep the earlier record.
* ``refinement`` — overlapping but adds a signal, precondition, or counterexample.
* ``contradiction`` — same technique, opposite polarity; a human must adjudicate.
* ``new`` — no meaningful overlap.

An LLM opinion is not used here. The decision is deterministic token/shingle
similarity plus exact resource-URL matching, so it can be replayed in CI.
"""
from __future__ import annotations

import re
from pathlib import Path

from tools.kb.common import KNOWLEDGE, jaccard, load_ndjson, shingles, tokens

DUPLICATE_THRESHOLD = 0.86
REFINEMENT_THRESHOLD = 0.55
CONTRADICTION_THRESHOLD = 0.45
NEGATION_RE = re.compile(r"(?i)\b(?:not|never|cannot|can't|no longer|doesn't|does not|isn't|is not|false|untrue|fails?|blocked)\b")
CURATED_DIRS = ("disclosed_reports", "triage_intelligence", "attack_patterns")


def _norm_url(url: str | None) -> str:
    return (url or "").rstrip("/").lower()


class NoveltyIndex:
    def __init__(self) -> None:
        self.entries: dict[str, dict] = {}
        self.token_index: dict[str, set[str]] = {}
        self.shingle_cache: dict[str, set[str]] = {}
        self.url_index: dict[str, str] = {}

    def add(self, entry: dict) -> None:
        entry_id = entry["claim_id"]
        if entry_id in self.entries:
            return
        text = entry.get("text") or entry.get("statement", "")
        entry = dict(entry)
        entry["text"] = text
        self.entries[entry_id] = entry
        for token in set(tokens(text)):
            self.token_index.setdefault(token, set()).add(entry_id)
        self.shingle_cache[entry_id] = shingles(tokens(text))
        url = _norm_url(entry.get("resource_url"))
        if url:
            self.url_index.setdefault(url, entry_id)

    def _candidates(self, claim: dict, limit: int = 30) -> list[tuple[int, str]]:
        counts: dict[str, int] = {}
        for token in set(tokens(claim.get("statement", "") + " " + claim.get("observable_signal", ""))):
            for entry_id in self.token_index.get(token, set()):
                counts[entry_id] = counts.get(entry_id, 0) + 1
        return sorted(counts.items(), key=lambda item: (-item[1], item[0]))[:limit]

    def compare(self, claim: dict) -> dict:
        claim_type = claim.get("claim_type")
        claim_url = _norm_url(claim.get("resource_url"))
        is_resource = claim_type in {"tool-resource", "learning-resource", "program-directory"}

        # Resource claims are identified by URL. Templated statements such as
        # "<name>: learning resource listed under <section>" would otherwise
        # collide across genuinely different resources.
        if is_resource:
            if claim_url and claim_url in self.url_index:
                entry = self.entries[self.url_index[claim_url]]
                return {
                    "decision": "duplicate",
                    "similarity": 1.0,
                    "reason": "NOVELTY-EXACT-URL-DUPLICATE",
                    "nearest": [self._nearest(entry, 1.0)],
                }
            return {"decision": "new", "similarity": 0.0, "reason": "NOVELTY-NEW-RESOURCE", "nearest": []}

        claim_text = claim.get("statement", "") + " " + claim.get("observable_signal", "")
        claim_shingles = shingles(tokens(claim_text))
        claim_technique = claim.get("technique_key")
        best: list[dict] = []
        for entry_id, _ in self._candidates(claim):
            entry = self.entries[entry_id]
            similarity = jaccard(claim_shingles, self.shingle_cache[entry_id])
            if similarity > 0:
                best.append(self._nearest(entry, similarity))
        best.sort(key=lambda item: (-item["similarity"], item["claim_id"]))
        nearest = best[:3]
        if not best:
            return {"decision": "new", "similarity": 0.0, "reason": "NOVELTY-NO-OVERLAP", "nearest": []}

        top = best[0]
        top_entry = self.entries[top["claim_id"]]
        top_technique = top_entry.get("technique_key")
        same_family = bool(claim_technique and top_technique and claim_technique == top_technique)
        if not claim_technique and not top_technique and top_entry.get("claim_type") == claim_type:
            same_family = True
        if not same_family:
            return {"decision": "new", "similarity": top["similarity"], "reason": "NOVELTY-DIFFERENT-FAMILY", "nearest": nearest}

        if top["similarity"] >= CONTRADICTION_THRESHOLD:
            claim_negated = bool(NEGATION_RE.search(claim_text))
            entry_negated = bool(NEGATION_RE.search(top_entry.get("text", "")))
            if claim_negated != entry_negated:
                return {
                    "decision": "contradiction",
                    "similarity": top["similarity"],
                    "reason": "NOVELTY-POLARITY-CONFLICT",
                    "nearest": nearest,
                }

        if top["similarity"] >= DUPLICATE_THRESHOLD:
            return {"decision": "duplicate", "similarity": top["similarity"], "reason": "NOVELTY-NEAR-DUPLICATE", "nearest": nearest}

        if top["similarity"] >= REFINEMENT_THRESHOLD:
            return {"decision": "refinement", "similarity": top["similarity"], "reason": "NOVELTY-OVERLAP-REFINEMENT", "nearest": nearest}

        return {"decision": "new", "similarity": top["similarity"], "reason": "NOVELTY-BELOW-THRESHOLD", "nearest": nearest}

    @staticmethod
    def _nearest(entry: dict, similarity: float) -> dict:
        return {
            "claim_id": entry["claim_id"],
            "similarity": round(similarity, 3),
            "claim_type": entry.get("claim_type"),
            "belief_state": entry.get("belief_state", "curated"),
            "source": entry.get("source_id") or entry.get("source", "curated"),
            "statement": entry.get("text", "")[:160],
        }


def seed_from_curated(index: NoveltyIndex) -> int:
    count = 0
    for folder in CURATED_DIRS:
        base = KNOWLEDGE / folder
        if not base.exists():
            continue
        for path in sorted(base.glob("*.md")):
            text = path.read_text(encoding="utf-8", errors="replace")
            technique = path.stem.replace("_patterns", "").replace("_", "-").lower()
            paragraphs = re.split(r"\n(?=\s*[-*+]\s+)|\n\s*\n", text)
            for paragraph in paragraphs[:400]:
                paragraph = re.sub(r"```.*?```", " ", paragraph, flags=re.S)
                if paragraph.lstrip().startswith(("#", "|", "---", ">")):
                    continue
                clean = re.sub(r"\s+", " ", re.sub(r"[*_`#]", "", paragraph)).strip()
                if len(clean) < 80 or len(clean) > 700:
                    continue
                index.add({
                    "claim_id": f"curated-{path.stem}-{count:04d}",
                    "claim_type": "curated-pattern",
                    "technique_key": technique,
                    "text": clean,
                    "belief_state": "curated",
                    "source_id": f"knowledge/{folder}/{path.name}",
                })
                count += 1
    return count


def seed_from_promoted(index: NoveltyIndex, path: Path | None = None) -> int:
    path = path or KNOWLEDGE / "promoted" / "claims.ndjson"
    count = 0
    for row in load_ndjson(path):
        index.add({
            "claim_id": row["claim_id"],
            "claim_type": row.get("claim_type"),
            "technique_key": row.get("technique_key"),
            "text": row.get("statement", "") + " " + row.get("observable_signal", ""),
            "resource_url": row.get("resource_url"),
            "belief_state": row.get("belief", {}).get("state"),
            "source_id": row.get("source", {}).get("source_id"),
        })
        count += 1
    return count


def seed_from_corpus(index: NoveltyIndex, limit: int = 1200) -> int:
    path = KNOWLEDGE / "corpus_seed" / "expanded_high_bounty_gt1000.ndjson"
    count = 0
    for row in load_ndjson(path)[:limit]:
        content = row.get("content", {})
        text = " ".join([
            str(content.get("title_redacted", "")),
            str(content.get("abstract", "")),
            str(content.get("reasoning_pattern", "")),
        ]).strip()
        if len(text) < 60:
            continue
        labels = row.get("labels", {}).get("canonical_classes") or []
        index.add({
            "claim_id": f"corpus-{row.get('record_id', count)}",
            "claim_type": "disclosed-report",
            "technique_key": labels[0] if labels else None,
            "text": text,
            "belief_state": "corpus",
            "source_id": "hackerone-corpus",
        })
        count += 1
    return count


def build_index(include_promoted: bool = True) -> tuple[NoveltyIndex, dict]:
    index = NoveltyIndex()
    seeded = seed_from_curated(index)
    corpus = seed_from_corpus(index)
    promoted = seed_from_promoted(index) if include_promoted else 0
    return index, {
        "curated_paragraphs": seeded,
        "disclosed_records": corpus,
        "promoted_claims": promoted,
        "indexed_entries": len(index.entries),
    }


def main(argv: list[str] | None = None) -> int:
    import argparse
    import json

    parser = argparse.ArgumentParser(description="Build and summarize the novelty index")
    parser.add_argument("--no-promoted", action="store_true")
    args = parser.parse_args(argv)
    _, stats = build_index(include_promoted=not args.no_promoted)
    print(json.dumps(stats, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
