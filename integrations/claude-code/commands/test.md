---
description: Create a Phase 3 testing task for one hypothesis with a named oracle. Planning only, no probing.
argument-hint: <hypothesis>
---

Hypothesis: `$ARGUMENTS`

Act as the Lead. Do not send traffic.

1. Read `target_prompt.md`, the mapping output for the surface, and the relevant skill.
2. State the hypothesis in falsifiable form: asset, role, action, expected secure behavior, expected vulnerable behavior.
3. Choose the oracle **before** testing (BOLA, XSS, SSRF, SQLi, CSRF, auth-bypass, race, file-access). If no oracle fits, the hypothesis is not ready.
4. Write `tasks/task-NNN-test-<slug>.md` with:
   - scope hash,
   - exact requests (method, path, params, headers) and the two identities,
   - OOB plan if the class needs it,
   - request cap, rate limit, deadline, stop condition,
   - evidence capture plan and named result path.
5. Validate:

```bash
python3 tools/task_validator.py tasks/task-NNN-test-<slug>.md
```

6. Show the task path, the oracle and the falsification condition. Do not dispatch a live test without the operator's phase approval.
