---
description: Create a Phase 2 mapping task for an endpoint. Planning only, no probing.
argument-hint: <endpoint-or-surface>
---

Surface: `$ARGUMENTS`

Act as the Lead. Do not send traffic.

1. Read `target_prompt.md`, `state.json`, `phases/2-mapping/README.md` and the relevant skill.
2. Check whether this surface already has a mapping file or a duplicate hypothesis. Use `python3 tools/hypothesis_deduplicator.py` if hypotheses exist.
3. Write `tasks/task-NNN-map-<slug>.md` with:
   - scope hash and target,
   - endpoint and auth model,
   - questions to answer (business function, objects, parameters, state changes, invariants),
   - a light-probe plan inside the request cap,
   - named result path and schema,
   - deadline and stop condition.
4. Validate it:

```bash
python3 tools/task_validator.py tasks/task-NNN-map-<slug>.md
```

5. Show the task path and the one-line objective. Do not dispatch until the operator or the current plan allows it.
