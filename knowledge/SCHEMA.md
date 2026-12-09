# Knowledge Base Schema

The knowledge base is a **retrieval and evaluation corpus**, not a source of authority and not a license to test arbitrary systems. Every record must be derived from an openly accessible source or an engagement artifact the operator is authorized to use.

## Report record

```json
{
  "record_id": "h1-197786",
  "source": {
    "platform": "hackerone",
    "url": "https://hackerone.com/reports/197786",
    "report_id": "197786",
    "retrieved_at": "2026-08-26T00:00:00Z",
    "content_sha256": "...",
    "license_or_terms_checked": true
  },
  "labels": {
    "canonical_classes": ["information-disclosure"],
    "platform_labels": ["..."],
    "application_surface": ["rest-api"],
    "trust_boundaries": ["backend-database"],
    "impact_class": "high",
    "outcome": "accepted-paid"
  },
  "economics": {"bounty_usd": 12500, "threshold_passed": true},
  "content": {
    "title_redacted": "...",
    "abstract": "one-paragraph summary with no secrets or PII",
    "reasoning_pattern": "what assumption failed and how it was validated",
    "evidence_pattern": "what minimum evidence established impact",
    "counterexample_or_limit": "when the technique would not generalize"
  },
  "quality": {
    "source_quality": "primary|mirror|secondary",
    "extraction_confidence": 0.0,
    "review_status": "unreviewed|reviewed|rejected"
  }
}
```

## Knowledge claim record

External repositories produce **claims**, not report records. A claim is stored only after the gate pipeline in
`GATES.md`; it keeps both the raw gate results and the final belief.

```json
{
  "claim_id": "kb-094af6a8ce9ec7d3b808",
  "claim_type": "technique-context|technique-signal|tool-resource|learning-resource|program-directory",
  "source": {
    "repository": "daffainfo/AllAboutBugBounty",
    "source_id": "aabb",
    "tier": "C",
    "commit": "<40-char SHA>",
    "path": "Server Side Request Forgery.md",
    "anchor": "Introduction",
    "url": "https://github.com/.../blob/<sha>/...#introduction",
    "retrieved_at": "2026-11-06",
    "content_sha256": "...",
    "license_or_terms_checked": false
  },
  "statement": "short, redacted, payload-free claim",
  "observable_signal": "what would confirm it, or an explicit context-only marker",
  "preconditions": ["authenticated-session"],
  "risk_flags": ["external-infra"],
  "belief": {
    "state": "verified-fact|supported-hypothesis|discovery-lead|quarantined|rejected",
    "scope": "synthetic-replay|resource-existence|single-source-attestation|multi-source-attestation|directory-listing|review-pending",
    "confidence": 0.0,
    "usable_for": ["hypothesis-generation"],
    "not_usable_for": ["authorization", "scope-proof", "severity"],
    "review_status": "not-required|pending|approved|rejected",
    "decision_reasons": ["ORACLE-SYNTHETIC-CONTROL-PASS", "POL-OOB"],
    "corroboration_sources": ["aabb"]
  },
  "gates": {
    "proof_oracle": {"decision": "pass|fail|skip|na", "oracle": "lab:...", "scope": "synthetic-replay", "proves": "...", "does_not_prove": "..."},
    "policy": {"decision": "allow|conditional|deny", "live_action": "allow|requires-approval|deny", "rules": [], "conditions": []},
    "novelty": {"decision": "new|refinement|duplicate|contradiction", "similarity": 0.0, "nearest": []},
    "review": {"required": false, "status": "not-required", "reasons": [], "proposed_belief": null}
  },
  "provenance": {
    "extractor": "kb-extract/1.0.0",
    "gate_versions": {"proof_oracle": "1.0.0", "policy": "1.0.0", "novelty": "1.0.0"},
    "source_commit": "<sha>",
    "source_tree_sha256": "...",
    "input_claim_sha256": "..."
  }
}
```

### Belief invariants

- A `verified-fact` must have `gates.proof_oracle.decision == "pass"` and a recorded scope. Resource existence is
  not a capability proof; synthetic replay is not live exploitability.
- A `supported-hypothesis` must not have a passing oracle. It is source-attested only.
- A `discovery-lead` must never be usable for authorization, program status, or capability.
- `quarantined` and `rejected` rows never appear in runtime retrieval.
- Every row is commit-pinned and carries the gate versions and input hash that produced it.

## Rules

A record must retain its source URL, platform, report ID when available, retrieval time, and content hash. Bounty size is a ranking feature, not a vulnerability label. Accepted, duplicate, rejected, informative, and inconclusive outcomes should be represented separately so the model learns boundaries rather than only success narratives.

Raw cookies, authorization headers, API keys, passwords, personal email addresses, private attachments, live exploit infrastructure, and unredacted HTTP bodies do not belong in the shared corpus. Store raw evidence only inside a local, access-controlled engagement directory when the operator is authorized to retain it.

Use the corpus for RAG and offline evaluation first. Fine-tuning is optional and should be considered only after licensing, redaction, deduplication, and held-out evaluation are established. A report teaches a hypothesis pattern; it does not prove a new target is vulnerable.
