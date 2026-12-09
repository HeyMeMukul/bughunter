# Parallel Workers and Task Workspaces

This document covers execution shape only: when two Workers may run, where their
files go, and what remains shared.

## What a worker slot means

The default state allows **two named Worker slots**. A slot is a reservation in
`state.json._concurrency.active_tasks`, not proof that a Worker process is
running. The Lead reserves a slot, dispatches a task, and releases the slot after
a result or typed failure artifact exists.

If the client executes slash commands serially, two reservations still run one
after another. Use separate bounded sessions when real concurrency is needed;
do not place two tasks into one oversized prompt.

## Safe parallelism

Parallelize only tasks that are independent and have separate output paths:

- mapping two unrelated endpoints
- extracting evidence from two existing artifacts
- classifying two hypothesis groups
- preparing two report sections from already-validated evidence

Do not parallelize:

- the same live probe or any shared endpoint sweep
- account creation, mutation, or deletion
- SSRF/OAST callbacks
- WebSocket escalation
- destructive actions
- shared-state writes (`state.json`, aggregate indexes)
- final validation

Every Worker task must carry a scope hash, explicit request cap, deadline, stop
condition, and a unique result/artifact path. The Lead merges results and writes
shared aggregate state after the Workers finish.

## Per-task workspaces

Create a workspace before reserving the slot:

```bash
python3 tools/task_workspace.py create --task-id task-001 --task-file tasks/task-001-map-EP-003.md
python3 tools/state_manager.py lock-worker tasks/task-001-map-EP-003.md --workspace engagement/tasks/task-001
```

Each workspace contains:

```text
engagement/tasks/task-001/
├── artifacts/     worker output
├── evidence/      captures and hash manifests
└── result.json    task id, task file, status, artifact/evidence indexes
```

`state_manager.py` records the workspace path on the active reservation and keeps
the last completed workspace under `_concurrency.last_completed_workspace`.
Existing `result.json` files are never overwritten by `task_workspace.py`.

This is filesystem isolation by convention, not a sandbox. Workers share the same
user, environment, browser profiles, credentials, network, and repository. Two
Workers can still interfere through the target, the browser, or files outside
their workspace.

## Reserving and releasing slots

```bash
python3 tools/state_manager.py lock-worker tasks/task-001-map-EP-003.md
python3 tools/state_manager.py lock-worker tasks/task-002-map-EP-004.md

# Start the two Worker commands only if the client supports concurrent subagents.
# Otherwise use two bounded sessions; do not merge both tasks into one prompt.

python3 tools/state_manager.py unlock-worker tasks/task-001-map-EP-003.md
python3 tools/state_manager.py unlock-worker tasks/task-002-map-EP-004.md
```

If a third task is attempted while two slots are active, the command fails closed.
Increase `_settings.parallel_workers` only after confirming the client can run
concurrent subagents and the tasks are truly independent.

## Context-minimizing Worker packet

Each Worker should receive:

```text
task_id, phase, scope_hash
one endpoint or one hypothesis group
relevant artifact paths and hashes
short phase summary
allowed tools
maximum requests and deadline
expected result schema
```

It should not receive the entire Lead transcript, all skills, every MCP schema,
raw browser snapshots, or complete HTTP bodies. Large artifacts stay on disk and
are referenced by path and selected evidence lines. Use
`python3 tools/context_audit.py` to compare the static size of prompt and skill
files before adding more material to a dispatch.

## Resume rule

Load `state.json`, the active workspace `result.json`, and one phase index first.
Select the next task, then read that task file and one skill `SUMMARY.md`. Open a
full `SKILL.md` only when the summary is insufficient. Start a new session at
phase boundaries.

## Remaining limits

See `docs/ARCHITECTURE_LIMITS.md` for the full list: shared browser sessions,
shared credentials, a single global `state.json`, no OS-level sandbox, no
automatic workspace cleanup, and a `/resume` command that still reads too much.
