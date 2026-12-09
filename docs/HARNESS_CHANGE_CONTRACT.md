# Harness Change Contract

This document governs changes to the agent harness — prompts, skills, tool
guidance, routing, and gates. It exists so a good engagement cannot quietly
become an unreproducible rewrite loop.

The rule is simple: **live tasks propose, fixtures and benchmarks adopt.**

## 1. What may change

| Surface | Example | Adoption |
|---|---|---|
| Editable prompt body | Worker/Lead instructions | Proposal + measured replay |
| Skill Markdown | A new technique section | Proposal + review |
| Tool descriptions | Better parameter prose | Proposal + review |
| Routing and task templates | Dispatch shape | Proposal + measured replay |

## 2. What may never change through this loop

- Scope and authorization gates (`scope_guard`, `scope_gate`, operator gates).
- The proof oracles and the quote check.
- The submission firewall and the pre-submission reviewer's battery.
- Evidence redaction, hash manifests, and replay gates.
- The code-owned prompt tails (adversarial gate, operator handoff, untrusted
  data, evidence provenance).
- The reviewer's self-review guard.

An edit that needs one of these changed is a security decision, not a harness
tuning change, and requires an explicit operator decision.

## 3. Adoption requirements

A change is adopted only when all of the following exist:

1. **A proposal** with the exact diff and the hypothesis it tests.
2. **A held-out replay** using fixtures or a lab target that was not used to
   propose the edit.
3. **A baseline and a candidate run** with the same model, seed, scope, request
   cap, and judge.
4. **Per-gate results with denominators**, not a single aggregate score. Use
   `tools/outcome.py` and the relevant fixture suite.
5. **A rollback path**: one commit or one prompt version that restores the
   previous behavior.
6. **Owner approval** recorded in the engagement notes.

The evaluator must not be the model that wrote the change, and a reviewer must
pass its falsification battery before grading.

## 4. Measurement

Use the artifacts the framework already writes:

```bash
python3 -m pytest -q tests
python3 tools/outcome.py card --program <handle>
python3 tools/outcome.py status --program <handle>
python3 tools/coverage_ledger.py status --json
python3 tools/trace_index.py stats
python3 tools/skill_usage.py summary
```

Report:

- confirmed findings per 100 requests;
- false-positive and duplicate rate;
- coverage gaps closed per task;
- tokens or wall time per confirmed finding (wall time when tokens are not
  exposed);
- skill misses per task.

A rate without its denominator is not a verdict.

## 5. Prohibited shortcuts

- Adopting a change because one live task succeeded.
- Treating a bounty amount or a public report as evidence of quality.
- Editing a gate to make a candidate pass.
- Reviewing your own report or grading your own benchmark.
- Leaving a change on by default before it has a measured baseline.

## 6. Rollback

- Prompts and docs are files under git: revert the commit.
- Lessons are data: `status=retired`; never delete evidence rows.
- Schema changes are versioned: add a migration path, never silently reinterpret
  an existing field.
- A gate change requires a new fixture and a new firewall test before merge.

## 7. Relationship to `docs/ARTEX_ADOPTION.md`

The adoption plan describes which external mechanisms are worth taking. This
contract describes how any harness change is evaluated after it is written. A
mechanism from the plan still has to pass this contract before it changes an
agent's default behavior.
