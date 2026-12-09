# Codex CLI adapter

Codex reads `AGENTS.md` at the repo root. There is no native subagent primitive, so the Worker runs as a **second process** with a self-contained task file. This is the closest match to the original architecture: separate context, separate exit, typed result.

## Install

```bash
mkdir -p ~/.codex
cp integrations/codex/config.toml.example ~/.codex/config.toml
chmod 600 ~/.codex/config.toml
```

Edit the model and MCP values, then start Codex in the repository root.

## Lead loop

```bash
codex
```

Paste the Lead prompt:

```text
Read AGENTS.md, lead_prompt.md, target_prompt.md and state.json.
You are the Lead. Do not probe the target.
Validate the preflight, review coverage, write the next bounded task file,
validate it, then print the exact worker command to run.
```

## Worker loop

```bash
codex exec --full-auto \
  "Read worker_prompt.md and tasks/task-007-....md. Execute exactly that task. Stay inside the scope hash and request cap. Write results/result-007-....json and validate it with python3 tools/result_quality_gate.py."
```

Then back in the Lead session:

```text
Read results/result-007-....json and state.json. Update state and plan the next task.
```

## Notes

- `--full-auto` permits command execution inside the workspace. Review the task's request cap before you run it.
- Do not run two Worker processes against the same live surface.
- MCP configuration lives in `~/.codex/config.toml`, not in the repo. Keep it `0600`.
- If a Codex version changes MCP syntax, the CLI tools still work; MCP is an accelerator, not a requirement.

## Verify

```bash
codex "Summarize the five non-negotiables from AGENTS.md and list the MCP servers you can see."
```
