# Harness integration

The framework is **harness-neutral by design**: the methodology, task contract, result schemas, tools and gates are plain files. Only three things are runtime-specific:

1. **How a subagent is spawned** (or whether it can be).
2. **Where MCP servers are declared.**
3. **How a slash command is defined.**

Everything else is identical.

---

## Capability matrix

| Harness | Entry file | Subagents | MCP config | Commands | Status |
|---------|-----------|-----------|------------|----------|--------|
| opencode | `opencode.json` + `AGENTS.md` | Native (`build` + `general`) | `opencode.json` → `mcp` | `opencode.json` → `command` | Reference, fully supported |
| Claude Code | `CLAUDE.md` | Native Task tool + `.claude/agents/` | `.mcp.json` | `.claude/commands/` | Supported, adapter included |
| Codex CLI | `AGENTS.md` | No native subagents | `~/.codex/config.toml` | Prompt templates | Supported with sequential workers |
| Gemini CLI | `GEMINI.md` | Limited / version-dependent | `.gemini/settings.json` | Prompt templates | Supported with sequential workers |
| Cursor | `.cursor/rules/*.mdc` | Background agents | `.cursor/mcp.json` | Prompt templates | Supported, IDE-first |
| Aider | `CONVENTIONS.md` | No | No native MCP | `--read` conventions | Degraded but usable |
| Generic AGENTS.md | `AGENTS.md` | Varies | Varies | N/A | Contract-only |

> "Supported" means the Lead/Worker contract, scope gates and proof layer still apply. It does **not** mean every command is a native slash command. Where subagents are missing, the Worker runs as a second process with a task file — same inputs, same outputs.

---

## The portability contract

Five files define the whole system, regardless of harness:

| File | Role |
|------|------|
| `AGENTS.md` | Operating rules, gates, phase workflow |
| `lead_prompt.md` | Lead behavior and dispatch rules |
| `worker_prompt.md` | Worker behavior and result contract |
| `target_prompt.md` | Program scope and rules (per engagement) |
| `state.json` | Single source of truth |

A task is a Markdown file in `tasks/` with a scope hash, request cap, deadline, stop condition and named result path. A result is a JSON file in `results/` validated by `tools/result_quality_gate.py`. **No harness can change that contract.** That is why porting is a config exercise, not a rewrite.

---

## opencode (reference)

Already configured.

- Lead: `agent.build` (primary)
- Worker: `agent.general` (subagent)
- Commands: `/target`, `/prompt`, `/recon`, `/spider`, `/map`, `/test`, `/validate`, `/worker`, `/status`, `/resume`, `/report`, `/think`, `/kb`, `/dork`, `/leaks`
- MCP: all eight declared in `opencode.json`

Nothing to install beyond the base setup. This is the path of least resistance and the one to demo.

---

## Claude Code

**Entry:** `CLAUDE.md` (root). Claude Code loads it automatically.

### Install the adapter

```bash
cp CLAUDE.md .                       # already at repo root
mkdir -p .claude/agents .claude/commands
cp integrations/claude-code/agents/*.md .claude/agents/
cp integrations/claude-code/commands/*.md .claude/commands/
cp integrations/claude-code/.mcp.json .mcp.json
```

Restart Claude Code. Approve the project MCP servers when prompted.

### How the roles map

| Framework | Claude Code |
|-----------|-------------|
| Lead (`agent.build`) | Main session, `CLAUDE.md` + `lead_prompt.md` |
| Worker (`agent.general`) | `worker` subagent in `.claude/agents/worker.md`, invoked via Task |
| Slash commands | `.claude/commands/*.md` with `$ARGUMENTS` |
| MCP servers | `.mcp.json` |

The `worker` subagent is given a narrow tool allowlist and the task file path. It returns a result path, not prose.

### Limitations

- Claude Code's Task tool runs subagents with their own context. That is an advantage, but the subagent does not see the Lead's conversation — the task file must be self-contained. The framework already requires this.
- Parallel workers are possible; keep at most two and never on shared state.
- Hooks can enforce the pre-dispatch validator if you want a hard gate. Optional.

### Verify

```bash
claude
> /status
> Read CLAUDE.md and AGENTS.md. Confirm the preflight is green, then summarize the current phase.
```

---

## Codex CLI

**Entry:** `AGENTS.md` (already at repo root; Codex reads it).

### Install the adapter

```bash
mkdir -p ~/.codex
cp integrations/codex/config.toml.example ~/.codex/config.toml
# edit model, approval policy, and MCP entries
codex
```

Codex has no native subagent primitive. Use one of two patterns:

**Pattern A — sequential worker process (recommended)**

```bash
# Lead plans and writes tasks/task-007-....md
codex exec --full-auto "Read worker_prompt.md and tasks/task-007-....md. Execute exactly that task. Write results/result-007-....json and validate it with tools/result_quality_gate.py."

# Lead reads the result in the interactive session
codex "Read results/result-007-....json and continue phase planning."
```

This gives real context isolation, which is the point of the Worker role.

**Pattern B — role-switched single session**

Prefix every turn with `ROLE: LEAD` or `ROLE: WORKER`, and never let one role do the other's job. Cheaper, weaker isolation. Use only when you cannot spawn a second process.

### Limitations

- Sandbox/approval settings must allow network and local tool execution in the engagement directory. Start with `approval_policy = "on-request"` and `sandbox_mode = "workspace-write"`, then widen deliberately.
- No slash commands. Paste the prompt templates from `integrations/codex/prompts/`.

---

## Gemini CLI

**Entry:** `GEMINI.md` (root).

### Install the adapter

```bash
mkdir -p .gemini
cp integrations/gemini/settings.json .gemini/settings.json
# merge, do not blindly overwrite an existing settings file
gemini
```

### How the roles map

- Main session = Lead.
- Worker = a second `gemini -p "<task>"` invocation, or a sub-agent if your Gemini CLI version supports one. The adapter does not assume it does.
- MCP servers are declared in `.gemini/settings.json`.

### Limitations

- Context file hierarchy differs from `AGENTS.md`; keep `GEMINI.md` short and point to the real docs.
- Tool approval prompts interrupt long tasks. Configure auto-accept only inside the repo, and never for shell commands you have not reviewed.
- Subagent support changes between releases. The sequential-worker pattern always works.

---

## Cursor

**Entry:** `.cursor/rules/bughunter.mdc` (`alwaysApply: true`).

### Install

```bash
mkdir -p .cursor/rules
cp integrations/cursor/rules/bughunter.mdc .cursor/rules/
cp integrations/cursor/mcp.json .cursor/mcp.json
```

Reload the window. Enable the MCP servers in Cursor settings.

### Limitations

- Cursor is IDE-first. Long-running recon is better in a terminal.
- Background agents can execute tasks, but their filesystem scope and network permissions must be checked per version.
- No native command system; use the prompt templates.

---

## Aider

**Entry:** `CONVENTIONS.md`.

```bash
cp integrations/aider/CONVENTIONS.md .
cp integrations/aider/.aider.conf.yml .
aider --read CONVENTIONS.md
```

### Limitations

- No native MCP. Aider can still run shell commands and read files, so the CLI tools work; browser-driven phases need Playwright invoked through a script.
- No subagents. Run the Worker as a separate `aider --message` process with the task file.
- This is the **degraded** path. It is fine for mapping/reporting, weak for browser-heavy testing. Say so in the docs rather than pretending.

---

## Generic AGENTS.md runtimes

Antigravity, Agy CLI, Cline, Windsurf, Roo Code, Continue and others read `AGENTS.md` or a similar project-rules file.

1. Point the runtime at the repo root.
2. Copy `integrations/generic/AGENTS.fragment.md` into its rules file if it does not read `AGENTS.md` directly.
3. Configure MCP servers using the runtime's own config format; use `integrations/claude-code/.mcp.json` as the canonical list.
4. If the runtime has subagents, map Worker to a subagent with the `worker_prompt.md` system prompt. If not, use the sequential process pattern.

The only requirement is that the runtime can **read files, run shell commands and call MCP tools**. Everything else is optional.

---

## The no-subagent protocol (works everywhere)

When a harness cannot spawn a Worker, do this:

1. **Lead writes a task file** using `tasks/templates/example-task-001-spider.md` as the shape.
2. **Lead validates it:**

```bash
python3 tools/task_validator.py tasks/task-007-....md
python3 tools/state_manager.py lock-worker tasks/task-007-....md --workspace engagement/tasks/task-007
```

3. **Start a second process** with the Worker prompt and the task path.
4. **Worker writes** `results/result-007-....json`, validates it with `result_quality_gate.py`, then exits.
5. **Lead unlocks and reads** the result:

```bash
python3 tools/state_manager.py unlock-worker
python3 tools/result_quality_gate.py results/result-007-....json
```

This is not a workaround. It is the original design: the Worker is a bounded process, not a chat mode.

---

## Model configuration

The framework does not require a specific model. Recommended properties:

| Property | Why |
|----------|-----|
| Long context (≥128k) | Mapping and JS analysis |
| Strong tool use | MCP and shell |
| Cheap enough to run 2 workers | Cost control |
| Deterministic temperature (low) | Evidence and report consistency |

Set the model per harness:

- opencode: `opencode.json` → `model`, `small_model`, per-agent `model`
- Claude Code: `model` in `.claude/settings.json` or per-agent frontmatter
- Codex: `model` in `config.toml`
- Gemini: `model` in settings or `--model`
- Cursor: model picker per chat
- Aider: `--model`

Do not hardcode one provider into the user docs. Publish a tested combination and let users swap.

---

## Per-harness verification checklist

For any adapter, confirm:

- [ ] The harness reads the entry file (ask it to summarize the gates).
- [ ] All eight MCP servers appear, or the missing ones are explicitly disabled.
- [ ] The Worker can be invoked with a task file and returns a result path.
- [ ] `result_quality_gate.py` accepts the result.
- [ ] The Lead refuses to dispatch when `target_prompt.md` is missing.
- [ ] Scope denial stops the task.
- [ ] The harness can run `./setup.sh --preflight`.

If a harness passes six of seven, document the exception. Do not claim support you have not tested.

---

## What to tell users

> "Bughunter is opencode-native and ships adapters for Claude Code, Codex CLI, Gemini CLI, Cursor and Aider. The methodology, scope gates, tools and proof layer are identical across all of them. If your runtime reads files and runs shell commands, it can run the contract; the adapter only changes how the Worker is spawned and where MCP servers are declared."

That is true, defensible and does not overpromise.
