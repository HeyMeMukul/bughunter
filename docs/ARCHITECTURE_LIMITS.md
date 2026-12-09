# Architecture Limits

This document states what the framework actually does, where it stops, and what
remains manual. It exists because the prose in older prompt files overstates
parallelism, context isolation, and multi-target support.

Measured with `python3 tools/context_audit.py --json` (UTF-8 characters / 4;
approximate, not usage):

| Item | Estimated context |
|---|---:|
| Current `/resume` reading list | ~47,800 tokens |
| Recommended starting ceiling | ~32,000 tokens |
| Lead startup set (`lead_prompt`, `master_prompt`, `target_prompt`, `AGENTS`, `state.json`) | ~25,500 tokens |
| All 56 `SKILL.md` files | ~148,000 tokens |
| 27 existing `SUMMARY.md` cards | ~7,100 tokens |

The `/resume` list is over the recommended ceiling. Start with `state.json` and
one phase index; load a skill summary only after selecting the next task.

## 1. `/resume` reads too much

`opencode.json` is owned by another workstream, so this change does not edit the
command. Current command text reads `master_prompt.md`, `lead_prompt.md`,
`target_prompt.md`, `methodology.md`, `bug_bounty_master_methodology_lean.md`,
`phases/PHASE_ARCHITECTURE.md`, and `state.json` before doing any work.

Replace the command template with the compact instruction printed by:

```bash
python3 tools/context_audit.py --resume
```

Suggested replacement text (for whoever owns `opencode.json`):

```text
Read state.json first, then check engagement/programs/<handle>.json for scope
freshness (operator confirmation required before overwriting target_prompt.md).
Read the current phase index and determine the next priority task. Do not read
lead_prompt.md, worker_prompt.md, methodology.md, bug_bounty_master_methodology_lean.md,
or every skill. After choosing the task, read its task file and ONE skill
SUMMARY.md. Open a full SKILL.md only when the summary is insufficient. Remember:
you are the Lead. Spawn Worker subagents via /worker, /spider, /map, /test,
/validate commands.
```

## 2. What is actually parallel-safe

The two Worker slots are **reservations**, not running processes. `state_manager.py`
enforces the slot count and records ownership; it cannot start or schedule a
Worker. If the client executes slash commands serially, reservations execute
serially. Separate bounded sessions are required for real concurrency.

Safe to run at the same time (separate output paths, no shared live state):

- mapping two unrelated endpoints that are already known and scoped
- extracting evidence from existing artifacts
- classifying two hypothesis groups
- preparing two report sections from validated evidence

Not safe to parallelize:

- the same live probe or shared endpoint sweep
- account creation, mutation, or deletion
- SSRF/OAST callbacks
- WebSocket escalation
- destructive actions
- writes to `state.json`, aggregate indexes, or shared mapping files
- final validation

Shared browser profiles (`:9222` / `:9223`), cookies, credentials, the target
itself, and the repository mean "independent" is narrower than it sounds.

## 3. Task workspace isolation is by convention

`tools/task_workspace.py` creates:

```text
engagement/tasks/<task-id>/
├── artifacts/
├── evidence/
└── result.json
```

`state_manager.py lock-worker --workspace ...` records that path on the active
reservation and keeps `last_completed_workspace` after unlock. This prevents
accidental file overwrites between tasks. It does **not** provide:

- a separate OS user, container, namespace, or filesystem
- separate browser sessions or cookie jars
- separate credentials or environment variables
- separate network egress
- write protection for `engagement/mapping/`, `engagement/spider/`, or `state.json`
- automatic cleanup or retention policy

A Worker that writes outside its workspace is still writing to the shared
repository. Review artifacts before merging them into shared indexes.

## 4. Multi-target support is bookkeeping

`tools/multi_target.py` now:

- creates `engagement/targets/<host-slug>/` with `spider/`, `mapping/`, and `findings/`
- writes `engagement/targets/<host-slug>/state.json` as a per-target pointer
- stores `workspace`, `state_pointer`, `scope_profile`, and output paths in
  `state.json.targets`
- prints scope-gated spider and handoff commands **serially**, with no `&` or `wait`
- labels correlation as a heuristic text scan, not proof

It still does **not** authorize a host. Each network tool requires
`--profile engagement/programs/<handle>.json`. It does not run commands, does not
schedule Workers, and does not make shared browser sessions safe for concurrent
use. Per-target progress fields are bookkeeping until a Worker updates them.

Correlation reads mapping profiles for JWT/Bearer mentions, ID-format words, and
admin host names. It can produce a lead; it cannot prove credential reuse or
cross-tenant access.

## 5. SUMMARY.md coverage (complete)

All 56 skills now have a `SUMMARY.md` card. `python3 tools/skill_lint.py skills`
passes 56/56, and `./tools/test_suite.sh --strict` passes with zero skips. Cards
are indexes: the full `SKILL.md` remains authoritative for procedures, payloads,
oracles, and evidence rules.

## 6. Other known gaps

- `opencode.json` uses the compact `/resume` template and one model
  (`opencode-go/deepseek-v4.1-flash#max`); the old reading list and cost prose
  were removed.
- The task workspace has no retention policy. Old workspaces remain until an
  operator removes them.
- There is no per-task request enforcement in the workspace itself. Request/cap values
  are a dispatch contract, not a global rate limiter.
- `state.json` remains a single global file. Concurrent Workers must not write it
  directly; only the Lead/state manager mutates shared state.
- The task workspace does not capture browser state or network captures
  automatically; Workers must write evidence files explicitly.

## 7. Verification

```bash
python3 tools/context_audit.py --json
python3 -m pytest -q tests/test_context_audit.py tests/test_task_workspace.py
python3 tools/state_manager.py status
python3 tools/multi_target.py status
python3 -m py_compile tools/context_audit.py tools/task_workspace.py tools/state_manager.py tools/multi_target.py
```
