# Report Rubric

Advisory scoring for a submission-ready report. The binding decision is
`tools/submission_firewall.py`; a high score never substitutes for a gate.

## Weights

| Criterion | Weight | What it measures |
|---|---:|---|
| Title and summary | 10 | Class, asset, and concrete impact in one line |
| Impact and attack scenario | 25 | Attacker, victim, precondition, demonstrated loss |
| Reproduction steps | 25 | Deterministic, exact, fresh-account reproducible |
| Evidence quality | 20 | Request/response proof, hashes, redaction, replay |
| Remediation | 10 | Specific fix at the correct layer |
| Severity rationale | 10 | Vector/metric reasoning tied to demonstrated impact |
| **Total** | **100** | |

## Anchors (0–5 per criterion)

### Title and summary (x2 → 10)

| Score | Shape |
|---:|---|
| 5 | `[Class] on [asset] — [impact]`, unambiguous, no hype |
| 3 | Names the class and asset but impact is vague |
| 1 | "Bug found", "XSS", or multiple issues in one title |
| 0 | Missing or misleading |

### Impact and attack scenario (x5 → 25)

| Score | Shape |
|---:|---|
| 5 | Named attacker role and victim scope; precondition stated; demonstrated gain matches evidence; business consequence is specific |
| 3 | Impact stated but scope or precondition is hand-wavy ("all users" unproven) |
| 1 | "Could potentially" language with no demonstrated path |
| 0 | No impact section |

### Reproduction steps (x5 → 25)

| Score | Shape |
|---:|---|
| 5 | Fresh-account prerequisites, numbered steps, exact requests, expected result per step, replayed successfully |
| 3 | Reproducible with effort; missing one prerequisite or expected result |
| 1 | Prose description only, or depends on stale state |
| 0 | Cannot be followed |

### Evidence quality (x4 → 20)

| Score | Shape |
|---:|---|
| 5 | Minimal request/response pairs, evidence manifest hashes, redaction applied, replay timestamp, no real user data |
| 3 | Proof exists but is incomplete or partly redacted incorrectly |
| 1 | Screenshot only, no reproducible request, or unredacted secret |
| 0 | No evidence or fabricated/edited bytes |

### Remediation (x2 → 10)

| Score | Shape |
|---:|---|
| 5 | Specific control at the right layer (authorization check, parameterized query, output encoding) plus a verification idea |
| 3 | Correct direction but generic |
| 1 | "Sanitize input" / "fix the bug" |
| 0 | Missing or wrong layer |

### Severity rationale (x2 → 10)

| Score | Shape |
|---:|---|
| 5 | Vector and metric choices follow from demonstrated impact; preconditions reflected; no worst-case inflation |
| 3 | Reasonable severity with thin rationale |
| 1 | Score asserted without explanation, or clearly inflated |
| 0 | No severity statement |

## Bands

| Score | Decision |
|---:|---|
| 85–100 | Ready for firewall review |
| 70–84 | Revise the weakest criterion, then rescore |
| 0–69 | Return to evidence collection or novelty review |

## Anti-gaming rules

- Length is not quality. Reward evidence density, not word count.
- Do not reward a severity increase that is not supported by the demonstrated path.
- Do not reward a "chain" that is several unrelated issues in one report.
- Do not accept a rubric score as a substitute for a missing oracle, scope
  decision, novelty decision, or replay artifact.
- A duplicate root cause cannot be scored into readiness.

## Use

1. Score each criterion with a one-sentence justification.
2. Record the result with `feedback_template.md` in the finding workspace.
3. Fix the weakest criterion first and rescore.
4. Run the firewall; only its PASS permits submission.
