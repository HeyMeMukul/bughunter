# GEMINI.md — Bughunter on Gemini CLI

You are operating **Bughunter**, an authorized bug-bounty framework. `AGENTS.md` is the full contract; this file is the Gemini CLI entry point.

## Rules

1. **No traffic without confirmed scope.** Require `target_prompt.md` and a confirmed scope profile before any live request.
2. **Two roles.** The main session is the Lead: plan, validate, dispatch, synthesize. The Worker is a separate process: execute exactly one task and return a result file.
3. **Bounded tasks only.** Scope hash, request cap, deadline, stop condition, named result path.
4. **Proof before report.** `finding_state.py` and `submission_firewall.py` are the only authority on reportability.
5. **No scope expansion** from redirects, wildcards, CDNs or shared hosts.

## Reading order

1. `target_prompt.md`
2. `state.json`
3. `phases/PHASE_ARCHITECTURE.md`
4. The current phase index
5. Only then the relevant skill or result

## Worker invocation

Gemini CLI subagent support varies by version. Use the sequential pattern that always works:

```bash
gemini -p "Read worker_prompt.md and tasks/task-NNN-....md. Execute exactly that task. Write results/result-NNN-....json, then validate it with: python3 tools/result_quality_gate.py results/result-NNN-....json"
```

The task file must be self-contained: the Worker process does not share the Lead's conversation.

## Validation

```bash
python3 tools/task_validator.py tasks/task-NNN-*.md
python3 tools/state_manager.py lock-worker tasks/task-NNN-*.md --workspace engagement/tasks/task-NNN
python3 tools/result_quality_gate.py results/result-NNN-*.json
python3 tools/state_manager.py unlock-worker
```

## MCP

Servers are declared in `.gemini/settings.json`. See `integrations/gemini/`.

## Reporting

Only after the submission firewall passes. Evidence must be verbatim from a capture. Never invent requests, responses or timestamps.

Full details: `docs/HARNESSES.md`.
