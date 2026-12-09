# Starter Prompt — New Engagement

Use this from a **single framework checkout**. Do not copy the whole directory for
each program; the framework archives the active program and switches workspaces.

## Paste this into OpenCode

```text
Start a new engagement.

1. If state.json is missing, run `./setup.sh --init --no-browsers` (no target traffic). Then run `python3 tools/preflight.py` and stop on errors.
2. If I gave you a HackerOne handle, use it. Otherwise run
   `python3 tools/program_discovery.py --top 10 --json`.
3. Show me the ranked shortlist: score, confidence, web fit, in-scope count,
   bounty/safe-harbor/triage flags, wildcard flags, and missing data.
   Do not auto-select a program and do not treat the score as authorization.
4. Wait for me to choose one handle.
5. Archive the current program if one is active, then follow the `/target`
   procedure: fetch the bundle, render the target prompt/profile, show me the
   in-scope and excluded lists plus every [OPERATOR CONFIRM] item, and wait for
   my explicit approval before writing target_prompt.md.
6. Update state.json with the program, handle, target, and current_focus
   phase_0_recon. Then dispatch Phase 0 recon with the scope profile.
7. Tell me the policy URL, bundle SHA-256, scope counts, and the first task.
```

Or use the built-in command:

```text
/prompt
/prompt <hackerone-handle>     # skip discovery and use this handle
```

## What happens

| Stage | Action | Gate |
|---|---|---|
| 1. Preflight | Config, credential permissions, HackerOne token, binaries, MCPs | Errors stop; optional MCP warnings are shown |
| 2. Discover | HackerOne Hacker API programs + structured scopes | Ranked shortlist only; no traffic |
| 3. Choose | Operator selects one handle | No auto-selection |
| 4. Target | `/target` fetches policy/scope, builds `target_prompt.md` and `engagement/programs/<handle>.json` | Explicit operator approval |
| 5. Archive | Previous program saved under `engagements/<handle>/` | No framework copy |
| 6. Recon | Phase 0 with the scope profile | `scope_guard` must allow the assets |

## Why not auto-pick the top program?

The HackerOne Hacker API does not expose competition volume, response time, or
private duplicate data. `program_score.py` ranks **research attention** from
payout signal, safe harbor, triage, submission state, scope breadth, and a
competition proxy. Missing competition data is scored conservatively and flagged.
A high score is not authorization, scope, payout evidence, or a finding.

The operator must confirm:

- the program handle and that you are eligible to participate;
- the in-scope assets and the prose exclusions;
- the rate limit and allowed test accounts;
- whether wildcard scopes are explicitly acknowledged.

## One active program, many archives

The root `state.json`, `target_prompt.md`, and `engagement/` are the **active**
program. `tools/engagement_switch.py` stores per-program copies under
`engagements/<handle>/`:

```bash
python3 tools/engagement_switch.py list
python3 tools/engagement_switch.py archive
python3 tools/engagement_switch.py switch <handle>
```

`engagement/.creds.sh` stays shared at the root at `0600`; it is never copied
into an archive. Per-program task files (`tasks/task-*`) and results
(`results/result-*`) are archived with the program. The switch command backs up the current root before restoring
another program.

## First-run checklist

```bash
./setup.sh --init --no-browsers     # first run only: dirs + state.json
chmod 600 engagement/.creds.sh
./setup.sh --preflight
python3 tools/program_discovery.py --top 10   # optional preview
```

Then use `/prompt` or the paste block above. The first response should be the
shortlist or the target scope review — never a recon scan.
