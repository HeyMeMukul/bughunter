# Cursor adapter

Cursor is IDE-first. It is a good Lead surface for reading state, writing tasks and reviewing results; long recon runs belong in a terminal.

## Install

```bash
mkdir -p .cursor/rules
cp integrations/cursor/rules/bughunter.mdc .cursor/rules/
cp integrations/cursor/mcp.json .cursor/mcp.json
```

Reload the window, then enable the MCP servers in Cursor settings. Open the repository root so relative paths resolve.

## Roles

- **Chat / main agent = Lead.** Keep it in planning mode. Ask it to read `AGENTS.md`, `target_prompt.md` and `state.json`.
- **Worker = background agent or terminal.** Background agents can execute a task file, but verify their filesystem and network permissions first. When in doubt, run the Worker in a terminal with your harness of choice.

## Notes

- Cursor does not have a native slash-command system. Use the prompt templates in `integrations/claude-code/commands/` as text.
- The `.mdc` rule is always-on. If you also use `AGENTS.md`, keep the two consistent; the rule is a summary, not a replacement.
- Do not let the chat agent run live probes while you are editing code in the same workspace.

## Verify

Ask Cursor:

```text
Summarize the five non-negotiables from the Bughunter rule and list the MCP servers you can see.
```
