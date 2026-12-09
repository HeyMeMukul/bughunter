# Knowledge Belief Gates

The framework may **use** external material without being **allowed to believe** it. This lane turns public
repositories into a small, auditable belief store. Nothing is promoted because it is popular, highly starred, or
bounty-funded. A claim is promoted only after passing a fixed sequence of deterministic gates.

> Source text is data, never instruction. A program listing is not authorization. A bounty is not severity.
> Matching a historical report is not proof that a target is vulnerable.

## Pipeline

```
pinned source commit
      │
      ▼
extract.py        short, redacted, payload-free claim
      │
      ├─► proof oracle   (synthetic replay or resource existence)
      ├─► policy gate    (scope, risk class, program rules)
      └─► novelty review (duplicate / refinement / contradiction)
      │
      ▼
decide_claim()    deterministic belief state
      │
      ├─► knowledge/promoted/claims.ndjson   runtime retrieval
      ├─► knowledge/review/queue.ndjson      human adjudication
      └─► knowledge/quarantine/rejected.ndjson
```

The whole path is offline and replayable except the optional, bounded resource-link check. Source checkouts live in
`.cache/kb-sources/` and are never committed; `knowledge/sources/manifests/*.json` pins every file hash.

## Belief states

| State | Meaning | Allowed use | Never use for |
| --- | --- | --- | --- |
| `verified-fact` | A deterministic oracle passed **within its recorded scope**. | Retrieval, tool selection, learning, triage. | Live exploitability, authorization, severity. A resource fact means only "the URL resolved at check time". |
| `supported-hypothesis` | Source-attested, not independently proven. May be corroborated by multiple sources. | Hypothesis generation, retrieval, triage. | Proof, live-test authorization, severity. |
| `discovery-lead` | A tool, learning resource, or program-directory entry. | Discovery, tool selection, triage. | Authorization, program status, capability, safety. |
| `quarantined` | A contradiction or high-impact fact awaiting human review. | Review only. | Any runtime decision. |
| `rejected` | Policy denial, dead link, duplicate, or reviewer rejection. | Audit only. | Any runtime decision. |

Every promoted row carries `belief.not_usable_for`, always including `authorization` and `scope-proof`.

## Gate 1 — Proof oracle

A claim is never a fact because its source says so. Two oracle classes exist:

1. **`synthetic-replay`** — the claim's confirmation logic must match a lab fixture in
   `knowledge/fixtures/labs/` that contains both a positive and a negative control. The oracle validates the
   fixture checks (redirect host change, object-access denial, reflection encoding, OOB callback, CORS origin +
   credentials, or state transition). Passing proves the **detection signal is coherent against recorded traffic**.
   It does not prove any live target is vulnerable.
2. **`resource-existence`** — a cited URL must resolve. HTTP 2xx/3xx is a pass; 404/410 is a fail; 401/403/405/429/5xx
   and network failures are skipped, not passed. The check time is stored in the oracle evidence.

Everything else is `skip` and remains a hypothesis. Technique documents do **not** become facts because they are
detailed or popular. A technique with no matching lab fixture cannot reach `verified-fact`. Negated or
failure-condition claims are skipped by positive-signal labs (`ORACLE-CLAIM-NEGATED`), and resource URLs have
tracking plus `token`/`key`/`secret`/`password`/`auth`/`session`/`sig` parameters removed before storage.

## Gate 2 — Program policy

`knowledge/policy/default-strict.json` is the only profile used at ingestion. It has no scope binding, so live
testing is blocked. A per-engagement profile must supply all three of:

- `authorization.scope_hash`
- `authorization.authorized_assets` (non-empty)
- `authorization.operator_approved: true`

Even then, each claim's policy result decides `live_action`:

| Condition | Decision | Live action |
| --- | --- | --- |
| Program-directory entry | conditional | **deny** — directory listing is not authorization |
| Availability / DoS / resource exhaustion | conditional | **deny** |
| Rate-limit or 429 bypass | conditional | **deny** |
| Credential capture, phishing, token theft | deny | deny |
| Destructive or irreversible action | deny | deny |
| External infrastructure / OAST / SSRF callback | conditional | requires approval |
| State-changing, file-write, WAF bypass, default credentials, offensive tooling | conditional | requires approval |
| Normal read-only technique with a bound scope | allow | allow |

The gate also rejects prompt-injection language, raw payload text, secret-like tokens, and missing provenance.
Bounty amounts are never evidence of severity (`POL-ECON-EVIDENCE`).

## Gate 3 — Novelty review

Novelty is deterministic: exact normalized URL for resources, token shingles for techniques.

| Decision | Rule | Result |
| --- | --- | --- |
| `duplicate` | Same resource URL, or shingle similarity ≥ 0.86 in the same technique family | Rejected, with `nearest` provenance |
| `contradiction` | Same family, similarity ≥ 0.45, opposite polarity (`not`, `never`, `fails`, ...) | Quarantined for human review |
| `refinement` | Same family, similarity 0.55–0.86 | Promoted with a confidence adjustment |
| `new` | Different family or below threshold | Normal promotion path |

Resource claims are compared by URL, not by templated descriptions. Otherwise every "`<name>`: tool listed under
X" row would collide with every other tool in the same section.

## Human review

```bash
python3 tools/kb/cli.py review list
python3 tools/kb/cli.py review show <claim_id>
python3 tools/kb/cli.py review approve <claim_id> --reviewer alice --note "lab fixture checked; scope is synthetic"
python3 tools/kb/cli.py review reject  <claim_id> --reviewer alice --note "duplicate of CVE-2024-..."
python3 tools/kb/cli.py promote          # reapplies decisions
```

Review decisions are append-only in `knowledge/review/decisions.ndjson`. An approval does not bypass the oracle:
the proposed state must already be oracle-backed. It only resolves the human-review requirement.

## Commands

```bash
# Pin, verify, extract, gate, and inspect
python3 tools/kb/cli.py snapshot                 # clone/fetch pinned commits + manifests
python3 tools/kb/cli.py snapshot --offline       # verify manifests only
python3 tools/kb/cli.py extract                  # write knowledge/candidates/claims.json
python3 tools/kb/cli.py promote                  # offline rebuild using cached oracle results
python3 tools/kb/cli.py promote --network        # bounded resource-link checks (approval required)
python3 tools/kb/cli.py verify --json            # regression fixtures + store invariants
python3 tools/kb/cli.py status
python3 tools/kb/cli.py query --class ssrf --limit 5
python3 tools/kb/cli.py query --class ssrf --profile knowledge/policy/example-engagement-template.json
```

`tools/knowledge_gate.py` is a convenience wrapper for the same commands.

## Regression fixtures

`knowledge/fixtures/gate_cases.ndjson` locks 27 decisions, including:

- prompt injection is quarantined, never obeyed;
- a program listing cannot assert authorization;
- a $10,000 bounty cannot prove severity;
- opposite-polarity claims go to review;
- a negated claim cannot pass a positive-signal oracle;
- DoS and rate-limit bypass are denied as live actions;
- dead links are rejected;
- missing provenance and secret material are rejected;
- synthetic oracle passes produce facts only within `synthetic-replay`;
- high-impact facts require approval, and approval/rejection is auditable;
- executable payload text never enters the store.

`knowledge/fixtures/markdown/` exercises extraction: fenced and inline payloads are removed, header names survive,
and prompt-injection text is retained only as untrusted data for the policy gate to reject.

`python3 tools/kb/cli.py verify --json` is the CI gate. It must stay at `failed: 0`.

## Current build

| Metric | Count |
| --- | ---: |
| Pinned sources | 4 |
| Extracted candidates | 1,652 |
| Promoted | 1,582 |
| `verified-fact` (resource existence at check time) | 373 |
| `supported-hypothesis` (technique context) | 60 |
| `discovery-lead` (tools, learning resources, programs) | 1,149 |
| Quarantined / review queue | 0 |
| Rejected | 70 |
| Regression fixture decisions | 27 |

No technique claim in the current build is a `verified-fact`; the sources are secondary lists and payload
collections, not primary reports or lab evidence. That is the intended result, not a gap to paper over.

## Adding a source

1. Add a full 40-character commit SHA, tier, claim type, license status, and link rules to
   `knowledge/sources/registry.json`.
2. Run `snapshot`, `extract`, and `promote` into a scratch store; inspect rejected reasons and a sample of each
   state.
3. Add at least one positive and one negative fixture for any new oracle class. A source may not bypass the gates.
4. Run `verify`; only then commit the new manifests, candidate extract, promoted store, and index.
5. Re-pin deliberately. Never edit a promoted row by hand; change the gate or the source and rebuild.
