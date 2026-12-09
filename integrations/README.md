# Harness adapters

The framework runs on opencode natively. These adapters map the same Lead/Worker contract to other agent runtimes. Nothing here changes the methodology, tools or gates — only how the Worker is spawned and where MCP servers are declared.

```
integrations/
├── claude-code/      CLAUDE.md + subagent + slash commands + .mcp.json
├── codex/            config.toml + prompt templates
├── gemini/           settings.json + prompt templates
├── cursor/           rules + mcp.json
├── aider/            CONVENTIONS.md + .aider.conf.yml
└── generic/          AGENTS.md fragment for any other runtime
```

## Quick install

### Claude Code

```bash
mkdir -p .claude/agents .claude/commands
cp integrations/claude-code/agents/worker.md .claude/agents/
cp integrations/claude-code/commands/*.md .claude/commands/
cp integrations/claude-code/.mcp.json .mcp.json
# CLAUDE.md is already at the repo root
claude
```

### Codex CLI

```bash
mkdir -p ~/.codex
cp integrations/codex/config.toml.example ~/.codex/config.toml
chmod 600 ~/.codex/config.toml
# edit model + MCP paths, then:
codex
```

### Gemini CLI

```bash
mkdir -p .gemini
cp integrations/gemini/settings.json .gemini/settings.json
# merge with an existing settings file instead of overwriting
gemini
```

### Cursor

```bash
mkdir -p .cursor/rules
cp integrations/cursor/rules/bughunter.mdc .cursor/rules/
cp integrations/cursor/mcp.json .cursor/mcp.json
# reload the window, enable MCP servers in settings
```

### Aider

```bash
cp integrations/aider/CONVENTIONS.md .
cp integrations/aider/.aider.conf.yml .
aider
```

### Generic AGENTS.md runtime

Append `integrations/generic/AGENTS.fragment.md` to the runtime's rules file, or point it at `AGENTS.md` directly. Configure MCP using the canonical server list in `integrations/claude-code/.mcp.json`.

---

## What each adapter assumes

| Adapter | Assumes | If the assumption is false |
|---------|---------|----------------------------|
| Claude Code | `.claude/agents/` subagents and `.mcp.json` | Use `/worker` command or the sequential pattern |
| Codex | `~/.codex/config.toml` MCP syntax | Use CLI tools directly and skip MCP |
| Gemini | `mcpServers` in `.gemini/settings.json` | Configure MCP through the interactive `/mcp` flow |
| Cursor | `.cursor/mcp.json` and `.mdc` rules | Paste `AGENTS.md` into the chat as context |
| Aider | `--read CONVENTIONS.md` | Pass `--read AGENTS.md` as well |
| Generic | reads `AGENTS.md` or equivalent | Provide the fragment as a system prompt |

---

## MCP server list (canonical)

All adapters declare the same eight servers:

| Name | Command |
|------|---------|
| playwright | `npx @playwright/mcp@0.0.86 --caps core,pdf,vision,devtools,storage,network --viewport-size 1280x900` |
| obscura | `python3 tools/obscura.py mcp --stealth` |
| burp | `http://127.0.0.1:9876/sse` (SSE) |
| github | `docker run -i --rm -e GITHUB_PERSONAL_ACCESS_TOKEN ghcr.io/github/github-mcp-server:v2.3.0 stdio --read-only --toolsets repos,code_security` |
| brave-search | `npx -y @modelcontextprotocol/server-brave-search@0.6.2` |
| hackerone | `python3 tools/mcp/hackerone_mcp.py` |
| memory | `npx -y @modelcontextprotocol/server-memory@2.2.1` |
| sequential-thinking | `npx -y @modelcontextprotocol/server-sequential-thinking@2.2.0` |

Versions are pinned. Do not replace them with `@latest`; the opencode preflight rejects floating versions for a reason.

---

## Verification

After installing any adapter, ask the runtime to:

1. Summarize the five non-negotiables from `CLAUDE.md` / `GEMINI.md` / `AGENTS.md`.
2. List the MCP servers it can see.
3. Read a task file and confirm the request cap and stop condition.
4. Run `python3 tools/preflight.py --quick`.

If any of those fail, the adapter is not installed correctly. Do not start an engagement until all four pass.

---

## Honesty note

Only opencode is the reference implementation and the only path tested end-to-end by the maintainer at release time. Claude Code is the second-best-supported adapter. Codex, Gemini, Cursor and Aider are contract-compatible but rely on each vendor's current subagent/MCP behavior. Document what you tested; do not claim more.
