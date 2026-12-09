# Proof Strength and Coverage Ledger

Two contracts close the gap between "we have evidence" and "the evidence
proves the claim":

1. **Proof strength** — every finding carries a PoE level, a verification
   state, and one or more verbatim evidence quotes that the server can find in
   the captured bytes.
2. **Coverage ledger** — every `(surface, risk class)` gets an outcome and an
   evidence reference. A negative is a recorded test, not an empty finding
   list.

Both are enforced by `tools/finding_state.py`, `tools/result_quality_gate.py`,
and `tools/submission_firewall.py`. Neither is advisory.

---

## 1. Proof-of-exploitation levels

| PoE | Meaning | Minimum lifecycle state |
|---:|---|---|
| 0 | Static claim only; nothing executed | `HYPOTHESIS` |
| 1 | Observed anomaly; a response difference is recorded | `OBSERVED_ANOMALY` |
| 2 | Capability confirmed by a vulnerability-specific oracle | `CAPABILITY_CONFIRMED` |
| 3 | Impact demonstrated across the security boundary | `IMPACT_DEMONSTRATED` |
| 4 | End-to-end chain impact with a clean replay | `CLEAN_REPLAY_PASSED` |

HTTP findings (`web`, `api`, `mobile`, `graphql`, `websocket`) require at least
PoE 2. Non-HTTP findings may close at PoE 1. `CLEAN_REPLAY_PASSED` requires at
least PoE 3.

## 2. The finding block

```json
"proof": {
  "poe_level": 3,
  "verification_status": "verified",
  "verification_note": "Cross-tenant read reproduced with a controlled victim invoice.",
  "counterevidence": "Own-tenant and nonexistent-invoice controls returned as expected.",
  "confidence_rationale": "The response contains the victim marker and the oracle passed.",
  "evidence_version": 1,
  "report_evidence_version": 1,
  "quotes": [
    {
      "text": "\"marker\":\"victim-invoice-8842\"",
      "source": "response-001.raw",
      "purpose": "victim marker in the cross-tenant response"
    }
  ],
  "quote_check": {
    "passed": true,
    "checked": 1,
    "matched": 1,
    "unmatched": [],
    "sources": ["request-001.raw", "response-001.raw"],
    "checked_at": "2026-11-06T00:05:00Z"
  }
}
```

Rules:

- A quote is **at least 12 characters**, exact after whitespace normalization,
  20 quotes maximum. A paraphrase matches nothing.
- `source` names the evidence entry the quote should appear in. The checker
  searches that file first, then the rest of the bundle.
- gzip/deflate bodies are decoded before the search.
- A missing or unreadable bundle fails closed (`passed: false`), never crashes.
- Quote stable, non-secret output: a marker, an object field, an error line, a
  status/header. Redacted values cannot be quoted because the captured bundle
  no longer contains them; quote the surrounding text instead.
- `evidence_version` increments whenever the captured evidence changes.
  `report_evidence_version` is the version the current report describes. A
  mismatch is a stale report and blocks submission.

## 3. Workflow

```bash
# 1. Capture the request/response and build the bundle as usual.
python3 tools/evidence/hash_manifest.py build engagement/evidence/FIND-001 \
  --finding FIND-001 --target https://api.example.com/v1/invoices/8842 \
  --program example --policy-version 2026-11-06T00:00:00Z --account-role attacker

# 2. Add proof.quotes to FIND-001.json, then verify them and write the receipt.
python3 tools/evidence/quote_check.py \
  --finding engagement/findings/FIND-001.json \
  --bundle engagement/evidence/FIND-001 \
  --update-finding

# 3. Move the lifecycle state.
python3 tools/finding_state.py transition engagement/findings/FIND-001.json \
  --to CAPABILITY_CONFIRMED --actor worker --reason "oracle passed and quotes verified"
```

The `finding_state.py` transition refuses to advance when proof is missing,
PoE is below the floor, verification is not `verified`, the quote check has not
passed, or the report version is stale.

## 4. What the submission firewall checks

`tools/submission_firewall.py` adds these checks to the existing gate:

| Check | Block code |
|---|---|
| `proof` object present | `BLOCK: proof strength insufficient` |
| PoE at or above the asset floor | `BLOCK: proof strength insufficient` |
| `verification_status == verified` | `BLOCK: finding is not verified` |
| Quotes match the captured bytes | `BLOCK: proof quote check failed` |
| `evidence_version == report_evidence_version` | `BLOCK: report is stale against the evidence` |

Proof-strength and quote-check blocks are **hard**: an operator override cannot
bypass them. The verification and stale-report blocks can be overridden with an
audited operator artifact, but the override is recorded in the receipt.

The receipt includes `poe_level`, `verification_status`, and a `quote_check`
summary, so a reviewer sees the proof strength without opening the finding.

## 5. Coverage ledger

The ledger lives in `engagement/coverage.json` (the existing asset table is
preserved) and is rendered into `engagement/COVERAGE.md` between generated
markers.

### Outcomes

| Outcome | Requires | Meaning |
|---|---|---|
| `reported` | `evidence` | A finding was recorded for this surface and risk class |
| `no_issue_found` | `evidence` | The test ran and found nothing; the evidence shows the test |
| `ruled_out` | `reason` | The class does not apply, with the reason |
| `not_applicable` | `reason` | The surface cannot carry the class, with the reason |
| `needs_follow_up` | — | Still open; always becomes a gap |

An **unrecorded mandatory risk class is a gap, never "clean"**. Nothing in the
ledger reads findings: the absence of a finding does not close a class.

### Commands

```bash
# Record a negative with its evidence.
python3 tools/coverage_ledger.py record \
  --surface "https://app.example.com/api/items/{id}" \
  --risk-area idor --outcome no_issue_found --evidence RESULT-012 \
  --worker task-042 --asset-id A2

# Record a positive.
python3 tools/coverage_ledger.py record \
  --surface "https://app.example.com/api/items/{id}" \
  --risk-area idor --outcome reported --evidence FIND-001 --asset-id A2

# Inspect gaps and completeness.
python3 tools/coverage_ledger.py gaps --json
python3 tools/coverage_ledger.py status --json

# Re-render the section in COVERAGE.md.
python3 tools/coverage_ledger.py render
```

### Mandatory classes

Add a campaign-wide list:

```json
"mandatory_risk_classes": ["authz", "injection", "ssrf"]
```

Add per-asset classes (matched by `asset_id`):

```json
"assets": [
  {"id": "A2", "asset": "app.example.com", "risk_classes": ["idor", "bfla"]}
]
```

An entry with `asset_id: A2` closes `A2:idor`; an entry for another asset does
not. This is deliberate: the same risk class can be clean on one surface and
untested on another.

### Completeness

`completeness.state` is one of `complete`, `in_progress`, `paused`, `timeout`,
`budget`, `aborted`. Every state except `complete` carries the caveat that the
absence of a finding does not mean the target is clean. The caveat is printed
by `status`, `gaps`, `/status`, the generated Markdown, and the submission
firewall receipt.

## 6. Worker result contract

A typed result (`schemas/test-result.schema.json`) may include
`coverage_entries`:

```json
"coverage_entries": [
  {
    "asset_id": "A2",
    "surface": "https://app.example.com/api/items/{id}",
    "risk_area": "idor",
    "outcome": "no_issue_found",
    "evidence": "RESULT-012"
  }
]
```

`tools/result_quality_gate.py` enforces:

- every entry is valid (outcome, limits, evidence/reason rules);
- `CONFIRMED` requires at least one `reported` entry with evidence;
- `NEGATIVE` requires at least one `no_issue_found` entry with evidence;
- `INCONCLUSIVE` still requires a reason and must not update `state.json`.

## 6.1 REA evidence

REA `ev_<64 hex>` IDs are observation/inventory evidence, not proof of exploitability. For
JavaScript, browser-state, mobile, Electron, HAR/SAZ, or trace-backed claims, cite the parent
`ev_` IDs in the result and coverage entry. `rea_status: degraded` must carry the exact
provider error and fallback; `not_applicable` must state why. Static routes/endpoints are
inventory, never reachability; the vulnerability-specific oracle still decides confirmation.

## 7. Migration and compatibility

- `proof` is optional in the JSON schema for early lifecycle states. It is
  required from `CAPABILITY_CONFIRMED` onward by `finding_state.py` and always
  required by the submission firewall.
- Existing findings without `proof` remain readable and listable. They cannot
  advance to `CAPABILITY_CONFIRMED` or become submission-ready until proof is
  added.
- `engagement/coverage.json` without `entries` loads as an empty ledger. The
  asset table, `day_log`, and other existing fields are untouched.
- Generated Markdown is idempotent: the section between the markers is replaced,
  not appended again.

## 8. Quick reference

```bash
python3 tools/evidence/quote_check.py --finding FIND.json --bundle evidence/ --update-finding
python3 tools/coverage_ledger.py record --surface URL --risk-area idor \
  --outcome no_issue_found --evidence RESULT-003
python3 tools/coverage_ledger.py gaps --json
python3 tools/coverage_ledger.py status --json
python3 tools/coverage_ledger.py render
python3 tools/finding_state.py validate FIND.json
python3 tools/submission_firewall.py FIND.json --report report.md \
  --evidence-manifest evidence/manifest.json --base-dir .
```
