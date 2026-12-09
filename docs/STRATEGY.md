# Strategy — Program Selection, Surfaces, and Disclosure Language

This document is the strategic layer above the phase workflow. It answers three
questions the execution skills do not:

1. Which programs deserve research time?
2. When should work follow a known process versus chase a new discovery?
3. What language and boundaries apply to original ("zero-day") research?

Nothing here authorizes testing. Authorization still comes only from the program
policy, the operator-confirmed `target_prompt.md`, and machine-checked
`tools/scope_guard.py` decisions.

---

## 1. Program selection

### 1.1 What the framework can and cannot see

`tools/program_score.py` consumes a JSON array of program records, either as
HackerOne MCP bundles (`{"program": {...}, "structured_scopes": [...]}`), bare
Hacker API program objects, or a saved export wrapper (`{"programs": [...]}`).

The public Hacker API exposes: handle, name, policy text, state, submission state,
`offers_bounties`, `open_scope`, `gold_standard_safe_harbor`, `triage_active`, and
structured scopes. It does **not** expose:

- actual bounty amounts or a payout table;
- reports received, hacktivity volume, or response-time statistics;
- private known-issue lists or non-disclosed prior reports;
- the program's real triage capacity or historical severity distribution.

The score therefore uses six signals and is explicit about what is missing.

| Signal | Weight | Source |
|---|---:|---|
| Payout signal | 0.25 | `offers_bounties`, optional max bounty |
| Safe harbor | 0.15 | `gold_standard_safe_harbor` |
| Triage | 0.10 | `triage_active` |
| Submission state | 0.15 | `submission_state` |
| Scope breadth | 0.20 | eligible structured scopes and asset-type diversity |
| Competition proxy | 0.15 | optional report/hacktivity volume fields |

### 1.2 Fail-closed rules

- A record missing a required signal (submission state, bounty signal, or scope) is
  reported as `insufficient_data` with `score: null`, is **not** ranked, and is
  never silently treated as favorable.
- A closed or paused submission is scored but excluded from the shortlist.
- A private or non-public program state is flagged and excluded unless the operator
  passes `--include-private` after confirming the invitation and scope.
- Missing competition data scores 0 and raises `competition_unknown`; the tool
  assumes a crowded program until volume is measured.
- Wildcard scopes are flagged for explicit acknowledgement (see the wildcard
  handling owned by Point 6 / `tools/scope_attest.py`).

### 1.3 Usage

```bash
# One exported bundle
python3 tools/program_score.py --input engagement/recon/h1/acme.bundle.json

# A saved multi-program export
python3 tools/program_score.py --input engagement/recon/h1/programs.json --top 10

# Machine-readable output for the Lead
python3 tools/program_score.py --input programs.json --json > engagement/recon/h1/score.json
```

Read the result as a **shortlist of candidates for review**, not a decision:

- The score cannot see payout reality or competition, the two largest unknowns.
- A high score on a stale bundle is stale; re-fetch policy before relying on it.
- The tool prints a disclaimer on every run. Do not strip it from reports or
  summaries, and never cite a score as evidence that a program is safe to test or
  that an asset is in scope.

### 1.4 Portfolio rules

- Work at most two or three programs at once. One primary with deep context, one
  secondary for breadth, and one paused candidate is enough.
- Prefer programs with structured, explicit scope and active triage; avoid
  programs whose only signal is a large advertised maximum.
- Re-score the portfolio monthly and after a policy change, a program pause, or a
  duplicate-heavy month.
- Keep a written reason for dropping a program; "no findings in N days" is not a
  reason, but "no reachable surface after mapping" is.
- Treat a private invitation as an operator decision, not a score outcome.

---

## 2. Process versus discovery

### 2.1 Definitions

**Process-driven work** applies a known class to a mapped surface: BOLA on every
object endpoint, SSRF on every fetch parameter, XSS on every renderer. It has a
predictable hit rate per endpoint and a high duplicate rate because scanners and
other researchers cover the same surface.

**Discovery-driven work** looks for a surface or behavior that is new, poorly
understood, or outside the scanner's model: recently shipped features,
acquisitions, API version drift, agent/tool boundaries, tenant-isolation edges,
and business-logic paths. It has a lower hit rate per hour and a much lower
duplicate rate when it lands.

### 2.2 Allocation

A practical default for a single researcher:

| Phase | Process | Discovery |
|---|---:|---:|
| First week on a new program | 70% | 30% |
| After the mapped surface is exhausted | 40% | 60% |
| New feature or acquisition appears | 30% | 70% |

These are starting points, not rules. Switch toward process when:

- mapping shows a large, uninstrumented API surface with object IDs;
- the program has a clear severity table and active triage;
- a previous discovery is blocked on operator approval or external infrastructure.

Switch toward discovery when:

- scanner-class findings are closing as duplicates;
- the program's changelog or status page shows a recent release;
- the target has an AI, agent, or CI/CD feature with no obvious prior coverage;
- a chain hypothesis needs a novel primitive rather than another endpoint.

### 2.3 Time-boxing

- Give each hypothesis a request cap, a deadline, and a stop condition in the task
  file. A hypothesis that cannot be confirmed within the cap moves to `partial`,
  not to an open-ended hunt.
- Spend no more than one working block on a single low-signal endpoint. Record the
  anomaly for later chain synthesis instead.
- Review the portfolio weekly: keep, pause, or drop each program with one sentence
  of evidence.

---

## 3. Modern surfaces

These are the surfaces where the framework's process skills are thin or where the
trust boundary is easy to misread. Each has a dedicated skill:

| Surface | Skill | Why it matters |
|---|---|---|
| AI/LLM applications | `skills/ai-llm-apps/SKILL.md` | Retrieved content becomes instructions; tool calls become actions |
| Cloud identity | `skills/cloud-identity/SKILL.md` | Metadata, workload identity, OIDC trust, CI tokens |
| Report quality | `skills/report-quality/SKILL.md` | Evidence-first scoring and feedback classification |

Adjacent surfaces that reuse existing skills:

- **APIs and GraphQL:** `graphql`, `idor`, `mass-assignment`, `business-logic`.
- **Mobile and thick clients:** `browser-sessions`, `jwt`, `oauth-ato`; treat
  client-side trust as untrusted input.
- **WebSockets and real-time:** `websocket`, `race-condition`.
- **CI/CD and supply chain:** `dependency-confusion`, `cloud-identity`,
  `source-leak-analysis`.
- **AI-assisted targets:** the LLM feature is often a front end to the same
  authorization and injection bugs; test the underlying API, not only the prompt.

### 3.1 Surface selection heuristics

- Newer features have fewer prior reports but less documentation; budget more
  mapping time.
- Features that combine identity + external content (agents, importers, webhooks,
  CI) have the highest boundary-crossing potential.
- Anything that renders model or user content in a privileged origin is an XSS
  candidate even when the chat UI looks safe.
- Anything that holds a cloud identity is an SSRF-to-metadata candidate; prove
  reachability only.

---

## 4. Zero-day language policy

"Zero-day" in this framework means **original, previously unreported research on
an authorized target**. It does not mean weaponization, exploit brokerage, or
uncoordinated disclosure.

### 4.1 Allowed

- Testing an in-scope target for a previously unknown vulnerability.
- Building a minimal proof of concept that demonstrates impact with the smallest
  necessary action.
- Reporting the root cause, affected versions/assets, and a remediation.
- Coordinating disclosure with the program or vendor under their policy.
- Publishing a technical write-up after the program permits it and after secrets,
  personal data, and live exploit details are removed.

### 4.2 Not allowed

- Developing or sharing a weaponized exploit, implant, persistence mechanism, or
  lateral-movement tool.
- Selling, brokering, or threatening to disclose a vulnerability.
- Testing beyond the minimum proof to "see how far it goes".
- Accessing real user data, production secrets, or third-party systems to prove
  impact.
- Public disclosure before the program's policy allows it, or in violation of a
  confidentiality term.
- Describing a finding as a zero-day when it is a known CVE, a scanner hit, or an
  unverified hypothesis.

### 4.3 Report language

Use precise, bounded language:

- "An authenticated user in tenant A can read tenant B's invoice metadata by
  changing `account_id`; demonstrated with synthetic accounts."
- Not: "Critical zero-day breaks all tenant isolation and exposes every customer."

State the proof boundary explicitly: what was demonstrated, what was not tested,
and what would be required to prove a larger impact. A smaller, fully proven claim
survives triage better than a larger, hedged one.

### 4.4 Gates for original research

- External infrastructure, victim-account state changes, payment/MFA/recovery
  flows, credential capture, and submission are operator gates
  (`tools/operator_gate.py`).
- The finding lifecycle must reach `CLEAN_REPLAY_PASSED`; reports are generated
  only after `tools/submission_firewall.py` returns PASS.
- If a proof would require using a credential or touching real data, stop and ask
  the operator. The answer may be "report the reachability only".

---

## 5. Measuring the strategy

Track a small set of counters per program, not vanity metrics:

| Metric | Why |
|---|---|
| Endpoints mapped per hour | Whether mapping is the bottleneck |
| Hypotheses confirmed vs tested | Calibration of the process/discovery mix |
| Duplicate rate | Whether the surface is crowded |
| Time from confirmation to submission | Whether reporting is the bottleneck |
| Triage response time | Whether the program is worth continued investment |
| Firewall failures by reason | Which evidence step is weakest |

Do not compare bounty totals across programs as a performance measure; payout
policy, program size, and luck dominate. Use the counters to decide where to spend
the next block.

---

## 6. Remaining strategic gaps

These are known limits of the current framework. Each has a safe workaround and a
candidate next step; none is solved by a document.

| Gap | Impact | Workaround | Candidate next step |
|---|---|---|---|
| No live hacktivity or payout feed | Competition and payout signals are guesses | Score 0 for unknown competition; read public disclosures manually | Add an optional, rate-limited hacktivity importer with cache and redaction |
| No private-report novelty check | Cannot prove a finding is new against non-disclosed reports | Check public known-issue lists and recent disclosures; state the limit in the report | Use program triage feedback to build per-program prior-art notes |
| Score has no calibration data | Weights are judgment, not measured prediction | Treat as a shortlist aid; review monthly | Record score vs outcome and recalibrate weights |
| No program discovery automation | Programs must be found manually | Use the HackerOne MCP and public directories | Add a discovery-lead lane with the same belief gates as `tools/kb/` |
| No mobile/thick-client skill | Mobile-only surfaces fall back to generic API skills | Use `browser-sessions`, `jwt`, `oauth-ato` and proxy the client | Add a mobile skill with certificate-pinning and deep-link coverage |
| Skill index/summary drift | Some existing skills fail `tools/skill_lint.py` | Run lint before dispatch; do not assume a skill is current | Point 5 owns `skills/index.md` and the summary cards; track completion |
| No portfolio state | Multi-program tracking is manual | Keep one `engagement/` per program; record drops in the summary | Extend `tools/multi_target.py` with per-program pointers (Point 5) |
| Report outcomes are not fed back into scores | Selection does not learn from results | Record triage feedback with `knowledge/report_quality/feedback_template.md` | Add an outcome store keyed by program handle and root-cause fingerprint |
| No severity prediction | Severity is judged per finding | Use demonstrated impact and the program's table | Keep severity manual; prediction would invite inflation |

### 6.1 What this document deliberately does not do

- It does not rank specific real programs. That would be stale, non-public, or
  misleading without live data.
- It does not claim a hit rate, acceptance rate, or bounty expectation. The
  framework has no measured dataset to support one.
- It does not replace the phase workflow, the scope gate, or the submission
  firewall.

---

## 7. Related files

- `tools/program_score.py` — deterministic program scoring
- `skills/ai-llm-apps/SKILL.md` — AI/LLM application testing
- `skills/cloud-identity/SKILL.md` — cloud identity and metadata abuse
- `skills/report-quality/SKILL.md` — report rubric and feedback loop
- `knowledge/report_quality/` — rubric, feedback template, observed patterns
- `knowledge/triage_intelligence/` — curated public-triage priors
- `docs/ARCHITECTURE_LIMITS.md` — execution and parallelism limits (Point 5)
