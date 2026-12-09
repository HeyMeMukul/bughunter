# Bughunter — generic AGENTS.md fragment

Append this to your runtime's project-rules file if it does not read `AGENTS.md` directly. Keep the full `AGENTS.md` available as a reference.

## Contract

- Authorized testing only. Require `target_prompt.md` and a confirmed scope profile before any live request.
- The Lead plans, validates, dispatches and synthesizes. The Worker executes exactly one task and returns a typed result.
- Every task has a scope hash, request cap, deadline, stop condition and named result path.
- Findings require an oracle result and an evidence manifest. `finding_state.py` and `submission_firewall.py` decide reportability.
- Redirects, wildcards, CDNs and shared hosts do not expand scope.

## Session start

1. Read `target_prompt.md`.
2. Read `state.json`.
3. Read `phases/PHASE_ARCHITECTURE.md` and the current phase index.
4. Do not load every skill or every historical result.

## Dispatch

```bash
python3 tools/task_validator.py tasks/task-NNN-*.md
python3 tools/state_manager.py lock-worker tasks/task-NNN-*.md --workspace engagement/tasks/task-NNN
```

## Worker

If the runtime has subagents, spawn one with `worker_prompt.md` and the task path. If not, run a second process:

```bash
<runtime> "Read worker_prompt.md and tasks/task-NNN-....md. Execute exactly that task. Write results/result-NNN-....json and validate it with tools/result_quality_gate.py."
```

## Close

```bash
python3 tools/state_manager.py unlock-worker
python3 tools/result_quality_gate.py results/result-NNN-*.json
```

## Forbidden

- Lead probing the target.
- `--allow-unscoped` or any force flag.
- Reportable findings without proof.
- Sending a report to a program without operator review.
