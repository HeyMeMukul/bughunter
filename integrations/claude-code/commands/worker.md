---
description: Validate, lock, dispatch and close one bounded Worker task.
argument-hint: <task-file>
---

Task file: `$ARGUMENTS`

Act as the Lead. Do not probe the target yourself.

1. Confirm `target_prompt.md` exists and the scope profile is confirmed. If not, stop.
2. Validate and reserve:

```bash
python3 tools/task_validator.py "$ARGUMENTS"
python3 tools/task_workspace.py create --task-id <task-id> --task-file "$ARGUMENTS"
python3 tools/state_manager.py lock-worker "$ARGUMENTS" --workspace engagement/tasks/<task-id>
```

3. Dispatch the `worker` subagent with the task file path and this instruction: execute exactly that task, stay inside the scope hash, stop at the request cap, write the named result, validate it with `result_quality_gate.py`, and return the result path.
4. When it returns, run:

```bash
python3 tools/state_manager.py unlock-worker
python3 tools/result_quality_gate.py results/result-NNN-....json
```

5. Read the result JSON, update `state.json`, and state the next action. If the Worker failed, record the failure class and retry count. Retry once with a correction only if the failure is recoverable.

Never dispatch two Workers against the same live surface or shared account state.
