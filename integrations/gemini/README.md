# Gemini CLI adapter

Gemini CLI reads `GEMINI.md` from the repository root. MCP servers are declared in `.gemini/settings.json`.

## Install

```bash
mkdir -p .gemini
cp integrations/gemini/settings.json .gemini/settings.json
```

If `.gemini/settings.json` already exists, merge the `mcpServers` block instead of overwriting the file.

Start Gemini in the repository root:

```bash
gemini
```

## Roles

- **Main session = Lead.** It reads scope, state and results, writes tasks, validates them, and never probes.
- **Worker = second process.** Gemini's subagent support varies by version; the sequential process always works:

```bash
gemini -p "Read worker_prompt.md and tasks/task-007-....md. Execute exactly that task. Stay inside the scope hash and request cap. Write results/result-007-....json and validate it with python3 tools/result_quality_gate.py."
```

Then, in the Lead session:

```text
Read results/result-007-....json and state.json. Update state and plan the next task.
```

## Notes

- The task file must be self-contained. The Worker process does not see the Lead's conversation.
- Auto-accept inside the repo only, and never for shell commands you have not reviewed.
- If MCP tools are not visible, run `/mcp` and confirm the server list.
- Model selection: `--model` or the `model` key in settings, depending on version.

## Verify

```bash
gemini -p "Summarize the five non-negotiables from GEMINI.md and list the MCP servers available."
```
