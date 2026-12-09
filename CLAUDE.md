# CLAUDE.md — Bughunter on Claude Code

This repository is **Bughunter**, an authorized bug-bounty framework built around a Lead/Worker contract. Read `AGENTS.md` for the full operating rules; this file is the Claude Code entry point.

## Non-negotiables

1. **Authorization first.** No live traffic until `target_prompt.md` exists, the program scope is confirmed, and `state.json` records the scope profile.
2. **Lead never probes.** The Lead plans, validates, dispatches and synthesizes. The Worker executes.
3. **Every task is bounded.** A task file has a scope hash, request cap, deadline, stop condition and named result file.
4. **No finding without proof.** `finding_state.py` and `submission_firewall.py` decide what is reportable. Model confidence is not evidence.
5. **No scope expansion.** A redirect, wildcard, CDN or shared host does not add scope. Ask the operator.

## Roles

| Role | Where | Reads | Writes |
|------|-------|-------|--------|
| Lead | main session | `AGENTS.md`, `lead_prompt.md`, `master_prompt.md`, `target_prompt.md`, `state.json`, worker results | `tasks/task-NNN-*.md`, `state.json`, reports |
| Worker | `worker` subagent | `worker_prompt.md`, the task file | `results/result-NNN-*.json`, evidence artifacts |

Invoke the Worker with the Task tool and the `worker` subagent definition in `.claude/agents/worker.md`, or with `/worker <task-file>`.

## Reading order for a new session

1. `target_prompt.md` — scope, rules, exclusions
2. `state.json` — engagement state and current phase
3. `phases/PHASE_ARCHITECTURE.md` — phase contract
4. The current phase index (e.g. `phases/2-mapping/README.md`)
5. Only then read individual skills or worker results

Do not load every prompt, skill and historical result into context. Use `python3 tools/context_audit.py` to check.

## Before dispatching

```bash
python3 tools/task_validator.py tasks/task-NNN-*.md
python3 tools/state_manager.py lock-worker tasks/task-NNN-*.md --workspace engagement/tasks/task-NNN
```

After the Worker returns:

```bash
python3 tools/state_manager.py unlock-worker
python3 tools/result_quality_gate.py results/result-NNN-*.json
```

## Available project commands

If `.claude/commands/` is installed:

- `/status` — engagement status
- `/worker <task-file>` — run one bounded task
- `/map <endpoint>` — Phase 2 mapping
- `/test <hypothesis>` — Phase 3 testing
- `/target <handle>` — build scope from HackerOne (Lead only)

Otherwise use the prompt templates in `integrations/claude-code/commands/` directly.

## Tooling

- MCP servers: `.mcp.json` (Playwright, Obscura, Burp, GitHub, Brave, HackerOne, memory, sequential-thinking)
- Shell tools: `tools/`
- Skills: `skills/*/SKILL.md`
- Schemas: `schemas/`

Prefer dedicated tools over raw shell. If a tool is missing, report it and continue with an independent task; do not silently substitute `--allow-unscoped`.

## Reporting

Reports are written only after `tools/submission_firewall.py` passes. Quote evidence verbatim from the capture. Never invent a request, response, status code or timestamp.

Full details: `docs/HARNESSES.md`.
