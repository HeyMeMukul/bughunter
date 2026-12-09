# Report Feedback Template

Copy this record into the finding workspace (`engagement/tasks/<task-id>/` or the
finding directory). Do not put it in the report itself. Keep it factual and free
of personal data.

```markdown
## Report Feedback — FIND-XXX

- Finding: FIND-XXX
- Program / handle:
- Report version / commit or hash:
- Submitted at (UTC):
- Platform:
- Reviewer (operator):

### Rubric score

| Criterion | Score | Max | Justification |
|---|---:|---:|---|
| Title and summary |  | 10 |  |
| Impact and attack scenario |  | 25 |  |
| Reproduction steps |  | 25 |  |
| Evidence quality |  | 20 |  |
| Remediation |  | 10 |  |
| Severity rationale |  | 10 |  |
| **Total** |  | **100** |  |

Band: ready / revise / return-to-evidence

### Gate state at submission

- Lifecycle state:
- Oracle result:
- Scope decision ID:
- Novelty decision:
- Clean replay result:
- Firewall result:

### Triage outcome

- Decision: accepted / duplicate / informative / not-applicable / needs-more-info / no-response
- Stated reason (short paraphrase, no private report text):
- Severity assigned by triage:
- Bounty (only if the operator chooses to record it; never required):
- Duplicate reference (public ID only, if disclosed):
- Response time (days):

### What the report missed

- Impact:
- Reproduction:
- Evidence:
- Scope or duplicate context:
- Severity rationale:

### Follow-up

- [ ] Add counterexample or pattern to `knowledge/report_quality/accepted_patterns.md`
- [ ] Record duplicate root cause in novelty notes
- [ ] Record false-positive pattern in `tools/fp_database.py`
- [ ] Update the relevant skill (if the gap is methodological)
- [ ] Close the finding

### Provenance

- Source of feedback: platform message / email / public disclosure
- Retrieved at (UTC):
- Redaction checked: yes / no
```

## Classification codes

| Code | Meaning | Typical follow-up |
|---|---|---|
| `accepted` | Confirmed and rewarded or acknowledged | Record the winning evidence shape as a pattern |
| `duplicate` | Same root cause as a prior report | Update novelty notes and dedup fingerprint |
| `informative` | Real behavior, no security impact | Record the missing impact or precondition |
| `not-applicable` | Out of scope, by design, or not a vulnerability | Record the policy or design reason |
| `needs-more-info` | Triage asked a specific question | Answer it with new evidence; do not resend |
| `no-response` | No decision within the program's stated window | Check policy before any follow-up |

## Rules

- One record per finding per submission; append new versions instead of editing
  history.
- Quote triage only as a short paraphrase; do not paste private report content.
- Never record credentials, tokens, personal data, or non-disclosed report IDs.
- A feedback record is evidence about the report, not proof of a general rule.
