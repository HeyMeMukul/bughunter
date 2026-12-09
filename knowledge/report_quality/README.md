# Report Quality Knowledge

Internal review heuristics for `skills/report-quality/SKILL.md`. These files help a
Lead or Worker score a report before submission and record triage feedback.

## Belief state

This directory is **internal methodology**, not gated external knowledge:

- It contains no external claims and no borrowed payloads.
- It is `supported-hypothesis` at best: a heuristic that correlates with clearer
  reports, not a guarantee of acceptance, severity, or payment.
- It is not `verified-fact` and must not be cited as proof that a program pays or
  that a report will be accepted.
- It does not override `tools/submission_firewall.py`, scope decisions, or the
  program's own policy.

The public triage observations summarised here come from the curated notes in
`knowledge/triage_intelligence/`. Those notes are themselves heuristics; treat
them as priors and check the live program policy before relying on any of them.

## Files

| File | Purpose |
|---|---|
| `rubric.md` | Weighted criteria, 0–5 anchors, bands, anti-gaming rules |
| `feedback_template.md` | Copy-paste record for triage feedback and outcome classification |
| `accepted_patterns.md` | Observable patterns in accepted/clear reports, with limits |

## Rules

1. Score from evidence that exists in `engagement/evidence/FIND-XXX/`. A rubric
   score cannot create evidence.
2. Never record real personal data, live credentials, or private program details
   in this directory.
3. When feedback contradicts a pattern here, record the counterexample; do not
   silently keep the pattern.
4. Review this directory when a program's stated preferences differ; the program
   policy always wins.
