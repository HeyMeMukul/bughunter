# Bughunter conventions (Aider)

This repository is Bughunter, an authorized bug-bounty framework built on a Lead/Worker contract. Read `AGENTS.md` for the full rules.

## Non-negotiables

1. No live traffic without `target_prompt.md` and confirmed scope.
2. The Lead plans, validates and synthesizes; the Worker executes one bounded task.
3. Every task has a scope hash, request cap, deadline, stop condition and named result.
4. Findings require an oracle result and an evidence manifest. `finding_state.py` and `submission_firewall.py` decide reportability.
5. No scope expansion from redirects, wildcards, CDNs or shared hosts.

## Working with Aider

- Aider has no native MCP or subagents. Use the CLI tools directly (`tools/`).
- Browser phases need a Playwright script or a separate harness; Aider is best for mapping, analysis and report drafting.
- Run the Worker as a separate process:

```bash
aider --message "Read worker_prompt.md and tasks/task-NNN-....md. Execute exactly that task. Write results/result-NNN-....json."
```

- Validate before and after:

```bash
python3 tools/task_validator.py tasks/task-NNN-*.md
python3 tools/result_quality_gate.py results/result-NNN-*.json
```

## Style

- Do not edit `state.json` by hand; use `tools/state_manager.py`.
- Do not edit promoted knowledge rows; change the pinned source and rebuild.
- Keep engagement artifacts under `engagement/`; never commit them.
- Python: standard library first, typed where the file already uses types, no new heavy dependencies.
