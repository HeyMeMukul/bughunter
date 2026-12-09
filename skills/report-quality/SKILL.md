---
name: report-quality
description: Report quality review for bug bounty submissions. Use after a finding passes clean replay and before submission to score the report against a fixed rubric, harden the impact and reproduction sections, classify triage feedback, and avoid overclaiming. The rubric is advisory; tools/submission_firewall.py remains the binding gate.
---

# Report Quality

A report is an evidence document, not a sales pitch. Triagers need to reproduce
the issue, understand who is harmed, and see why the severity is justified. Most
rejections come from missing impact, unreproducible steps, or claims the evidence
does not support — not from a missing adjective.

This skill scores the report, fixes the weak sections, and records feedback. It
does **not** guarantee acceptance or a bounty, and it must never invent impact,
affected-user counts, or "winning report" claims.

## Operating Boundary

- Write only from evidence that exists in `engagement/evidence/FIND-XXX/` and has
  passed `tools/clean_replay.py`.
- Submission requires `tools/submission_firewall.py` PASS. A rubric score cannot
  override a failed gate, a missing oracle, an unverified scope decision, or an
  open novelty review.
- One root cause per report. Split chained or repeated issues unless the chain is
  the finding.
- Redact secrets, tokens, personal data, and private program details. Do not paste
  raw session cookies or credentials into a report.
- Never state or imply a payout amount, a guaranteed severity, or prior acceptance
  as leverage.

## Rubric

The weights and band definitions live in
`knowledge/report_quality/rubric.md`. Summary:

| Criterion | Weight | Passing shape |
|---|---|---|
| Title and summary | 10 | Names the class, asset, and concrete impact in one line |
| Impact and attack scenario | 25 | States attacker, victim, precondition, and what the attacker gains |
| Reproduction steps | 25 | Numbered, exact requests, fresh-account prerequisites, deterministic result |
| Evidence quality | 20 | Request/response pairs, hashes, redaction, replay reference |
| Remediation | 10 | Specific control at the right layer, not "sanitize input" |
| Severity rationale | 10 | Vector/metric reasoning tied to demonstrated impact, not worst case |

Bands: **85–100 ready for firewall**, **70–84 revise before submission**,
**below 70 return to evidence**. The band is advisory; the firewall decision is
binding.

## Review Workflow

### 1. Confirm the gate state

- Finding lifecycle is at `CLEAN_REPLAY_PASSED` and the report is being written in
  submission mode.
- Oracle result, scope decision ID, novelty decision, and evidence manifest exist
  and agree with the report.
- If any is missing, stop: this is a **negative verdict on readiness**, not a
  writing problem.

### 2. Score each criterion

Score against the rubric, not against how impressive the bug feels. Write one
sentence of justification per criterion so the author can act on it. Use the
feedback template in `knowledge/report_quality/feedback_template.md` for the
per-finding record.

### 3. Repair the weakest section first

- **Impact:** rewrite as "An attacker with <role> can <action> against <victim
  scope>, resulting in <demonstrated loss>." Remove "could potentially".
- **Reproduction:** start from a fresh account; state every prerequisite; use the
  exact request that succeeded in replay; include the expected result at each step.
- **Evidence:** attach the minimum request/response pair and the hash manifest;
  redact, do not delete, sensitive fields.
- **Severity:** justify with the demonstrated path. A lower severity with solid
  proof is better than an inflated one that invites rejection.
- **Title:** specific asset plus impact; no "multiple vulnerabilities".

### Reasoning Checkpoint

```
[PHASE] Rubric review
[FINDING] {FIND-XXX}
[GATES] lifecycle={state} oracle={result} scope={decision-id} novelty={decision} replay={result}
[RUBRIC] title={n}/10 impact={n}/25 repro={n}/25 evidence={n}/20 fix={n}/10 severity={n}/10
[TOTAL] {n}/100
[WEAKEST] {criterion}
[DECISION] {ready for firewall / revise / return to evidence}
```

---

## Negative Verdict

Declare the report **not ready** when any of these is true:

- The firewall fails or a required gate artifact is missing.
- Reproduction depends on state that no longer exists or cannot be recreated.
- Impact is inferred rather than demonstrated; the report needs "could" to be true.
- The evidence contains unredacted secrets or real user data.
- Severity exceeds what the demonstrated path supports.
- The finding duplicates a known issue or a prior report and novelty review has
  not resolved it.

A not-ready verdict returns the finding to evidence collection or novelty review.
It is not a reason to soften the claim until it passes; fix the evidence or close
the finding.

```
[REPORT-NOT-READY]
[FINDING] {FIND-XXX}
[BLOCKER] {gate / evidence / impact / redaction / duplicate}
[ACTION] {collect evidence / replay / novelty review / close}
```

---

## Feedback Loop

When triage responds, record the outcome with the template: decision, stated
reason, severity change, duplicate reference if any, and the exact report section
that missed. Classify it as `accepted`, `duplicate`, `informative`,
`not-applicable`, or `needs-more-info`.

- Duplicate: feed the root-cause fingerprint and the missing prior-art source into
  `tools/novelty_review.py` notes; do not argue without new evidence.
- Informative / not-applicable: record the missing impact or precondition in
  `tools/fp_database.py` so the pattern is not repeated.
- Needs-more-info: answer the specific question; do not resend the same report.

Feedback is data about the report, not about the researcher. No retaliation, no
bounty-demand escalation, and no public disclosure before the program's policy
allows it.

### Reasoning Checkpoint

```
[PHASE] Feedback
[FINDING] {FIND-XXX}
[DECISION] {accepted / duplicate / informative / not-applicable / needs-more-info}
[STATED-REASON] {verbatim summary}
[ROOT-CAUSE] {same / different / unknown}
[NEXT] {update FP database / novelty notes / close / resubmit with new evidence}
```

---

## Session Re-verification

Before submission, replay the exact report steps in a **fresh session** with fresh
accounts and the recorded scope profile:

1. Re-run the reproduction from step 1 exactly as written.
2. Confirm the request/response still match the evidence manifest hashes.
3. Re-check the scope decision is unexpired and the program policy has not changed.
4. Confirm redactions still cover every secret and personal field.
5. If any step diverges, stop and update the finding; do not submit stale steps.

Record the replay result in the report's evidence section, including the replay
timestamp and the operator who performed it.

---

## Things to Do

- Lead with the demonstrated impact and the attacker/victim scenario.
- Make reproduction deterministic from a fresh account, with exact requests.
- Tie severity to the demonstrated path and state the vector rationale.
- Redact sensitive values while keeping the structure visible.
- Record triage feedback and update the false-positive/novelty stores.
- Keep the report to one root cause and one clear fix.

## Things Not to Do

- Do not submit before the firewall PASSes, regardless of rubric score.
- Do not inflate severity, affected-user counts, or exploitability.
- Do not claim a bounty, acceptance, or "winning" status in advance.
- Do not include real user data, live credentials, or private program details.
- Do not combine unrelated findings to make the report look larger.
- Do not argue with triage without new evidence or a specific factual correction.

## Cross-Skill Links

- [[report-writing]] — longer template and CVSS guidance
- [[chaining]] — when a chain is the single finding and must be explained as one
- [[ai-llm-apps]], [[cloud-identity]] — class-specific evidence expectations
- [[mapping]] — endpoint inventory that supports the affected-assets table
