# Bughunter

Bughunter runs a coding agent as a two-role security testing team — a Lead that plans, a Worker that executes one bounded task — over ordinary Python and shell tools.

[![tests](https://github.com/HeyMeMukul/bughunter/actions/workflows/test.yml/badge.svg)](https://github.com/HeyMeMukul/bughunter/actions/workflows/test.yml) ![license](https://img.shields.io/badge/license-MIT-blue)

## Why this exists

I kept watching single-agent testing fail the same three ways: raw HTTP ate the context window, scope drifted until something out of bounds got probed, and a 40-byte length difference became "a finding" because the model sounded sure.

So the roles are split and the parts that matter are enforced by code, not prompt text. The Lead never touches a target. The Worker never changes the plan. A hypothesis has to pass a vulnerability-specific oracle, a clean replay, and a fail-closed firewall before anything is called a finding. This is not a scanner — it finds nothing on its own; it is an operating procedure with gates, plus the tools that make the gates run.

## How it works

```
operator
  │  /prompt → /target          HackerOne policy + structured scope
  ▼
target_prompt.md                human-readable scope, operator-approved
engagement/programs/<h>.json    machine profile for scope_guard.py
  │
  ▼
Lead ── plan ─► tasks/task-NNN.md ─► task_validator.py ─► reserve slot
  │                                                          │
  │                                                          ▼
  │                                                    Worker (one task)
  │                                                    tools → evidence
  │        results/result-NNN.json  ◄────────────────────────┘
  ▼
finding lifecycle → clean replay → submission firewall → report
```

The loop is files, not RPC: `state.json`, `tasks/task-*.md`, `results/result-*.json`. If it is not in those files, it did not happen.

| Role | Does | Never does |
|---|---|---|
| **Lead** | Plans, dispatches, reads results, synthesizes chains, writes the report | Run `curl`, touch the browser, probe the target |
| **Worker** | One bounded task, captures evidence, returns typed JSON | Change the plan or widen scope |

### Phases

Six phases, tracked through `current_focus` in `state.json`:

1. **Recon** — subdomains, ports, tech, cloud, email. `tools/recon/master_recon.sh` orchestrates four scripts.
2. **Spider** — routes, parameters, JS, source maps, historical URLs.
3. **Map** — one profile per endpoint: auth model, parameters, object inventory, hypotheses.
4. **Test** — one falsifiable hypothesis, one named oracle, OOB first where the class allows it.
5. **Validate** — fresh session, replay from the captured request, evidence bundle.
6. **Report** — Lead only, and only after the firewall passes.

Chain synthesis (`M9`, `tools/chain_automation.py`) is not a phase. It reads mapping profiles and scores gadget combinations; its output is hypotheses, never findings.

### The finding lifecycle

`tools/finding_state.py` owns the transitions and refuses to advance without the evidence each state implies:

```text
OBSERVED_ANOMALY → HYPOTHESIS → VULNERABILITY_PROOF_REQUIRED
  ├─► INCONCLUSIVE (kept, never reported)   ├─► NEGATIVE (needs coverage evidence)
  └─► CAPABILITY_CONFIRMED → IMPACT_DEMONSTRATED → SCOPE_VERIFIED
      → NOVELTY_REVIEWED → CLEAN_REPLAY_PASSED → SUBMISSION_READY → SUBMITTED
```

Proof of exploitation runs 0–4: static claim, observed anomaly, oracle-confirmed capability, cross-boundary impact, end-to-end chain with a clean replay. HTTP findings need PoE ≥ 2 to leave proof-required; `CLEAN_REPLAY_PASSED` needs ≥ 3.

## What is in the repo

58 skills under `skills/`, each `SKILL.md` plus a `SUMMARY.md` card. 117 Python and shell programs under `tools/`: recon, spider, oracles, evidence, gates, reporting. JSON Schema contracts under `schemas/`, phase rules under `phases/`, disclosed-report patterns under `knowledge/`, and adapters for Claude Code, Codex, Gemini, Cursor, and Aider under `integrations/`. `opencode.json` wires 8 MCP servers and 19 slash commands to one model.

## Quick start

Linux, macOS, or WSL2; Python 3.11+, Node 20+, Chrome. Go is needed only for the ProjectDiscovery recon and spider tooling.

```bash
git clone https://github.com/HeyMeMukul/bughunter.git
cd bughunter

./install.sh                        # user-space Go/Python tools; prints the system packages it will not install
./setup.sh --init --no-browsers     # first run only: directories and state.json, no target traffic

cp config/creds.example.sh engagement/.creds.sh
chmod 600 engagement/.creds.sh
$EDITOR engagement/.creds.sh        # H1_API_USERNAME, H1_API_TOKEN, GITHUB_PERSONAL_ACCESS_TOKEN, BRAVE_API_KEY
source engagement/.creds.sh

python3 tools/preflight.py --quick  # same checks minus MCP connections
./setup.sh --preflight              # full check, meaningful only inside opencode
```

Then start the harness and the two browser sessions you will log into by hand (9222 attacker, 9223 victim):

```bash
./setup.sh --resume
opencode
```

Inside the session, run `/prompt`. It ranks visible HackerOne programs with `program_discovery.py`, waits for you to pick a handle, fetches the policy bundle, and shows every in-scope asset, exclusion, and `[OPERATOR CONFIRM]` item before writing `target_prompt.md`. It never auto-selects a program and never starts recon before you approve the scope. With a known handle, `/target <handle>` skips discovery.

`docs/INSTALL.md` has per-platform package commands; `docs/CREDENTIALS.md` lists every key with its least-privilege scope.

## What the output looks like

A scope decision from `tools/scope_guard.py` (exit 0 = allowed, 1 = denied):

```json
{
  "in_scope": true,
  "host": "api.example.com",
  "matched_rules": [{"scope": "in", "rule": "api.example.com"}],
  "reasons": [],
  "decision_id": "scope-5b5c9ac3715f8144",
  "policy_fetched_at": "2026-12-09T18:59:42Z"
}
```

A finding is JSON; Markdown is only a rendering of it:

```json
{
  "finding_id": "FIND-001",
  "lifecycle": {"state": "CLEAN_REPLAY_PASSED"},
  "evidence": {
    "proof_oracle": "bola_cross_account_data_match",
    "clean_replay_passed": true,
    "evidence_hash": "2bf696b0ef24185d24424804e54a05ad59e68bb296afb9521cf75e2ce6261c83"
  },
  "impact": {"demonstrated_severity": "medium", "claimed_severity": "medium"},
  "proof": {
    "poe_level": 3, "verification_status": "verified",
    "quotes": [{"text": "\"marker\":\"victim-invoice-8842\"", "source": "response-001.raw"}],
    "quote_check": {"passed": true, "checked": 1, "matched": 1}
  }
}
```

The generated report leads with what was demonstrated and reproduces the request with secrets redacted:

```markdown
**Demonstrated severity:** medium
**Root cause:** `authz.object.invoice.read.missing_tenant_check`

## Reproduction steps
1. Authenticate as the attacker account.
2. Request the attacker's own invoice and record the 200 response.
3. Request the controlled victim invoice 8842 with the attacker session.
4. Observe the victim marker in the 200 response.

## Proof strength
- **PoE level**: 3
- **Evidence quotes**: 1/1 matched
- **Counterevidence**: Own-tenant and nonexistent-invoice controls returned as expected.
```

The firewall receipt is the last word. On the bundled BOLA fixture it runs 34 named checks and returns `{"status": "PASS", "poe_level": 3, "verification_status": "verified", "quote_check": {"passed": true, "checked": 1, "matched": 1}, "blocks": []}`. A failed gate returns `BLOCK:` codes and stops. There is no `--force`; a narrow `--override` takes an audited operator artifact and still cannot bypass proof-strength or quote-check blocks.

## Configuration

- **Program profile** — `engagement/programs/<handle>.json`: in-scope and out-of-scope rules, path and API-version exclusions, excluded vuln classes, third-party assets, rate limits, known issues, accepted and rejected patterns. `tools/target_prompt_builder.py` writes it; `scope_guard.py` reads it.
- **Credentials** — `engagement/.creds.sh`, mode 0600, never committed. HackerOne and GitHub tokens are required by the HackerOne and GitHub MCPs; Brave is optional and only enables dorking. `preflight.py` enforces the file mode.
- **Model and MCPs** — `opencode.json` uses one model for Lead, Worker, and `/status` (`opencode-go/deepseek-v4.1-flash#max`); MCP versions are pinned and `preflight.py` rejects `@latest`.
- **Workers** — `parallel_workers: 1` by default, 2 for independent read-only tasks. A slot is a reservation, not a process.
- **Knowledge policy** — `knowledge/GATES.md` and `knowledge/policy/default-strict.json`. Source text is data; matching a historical report is not proof that a target is vulnerable.

## Scope and safety

Authorization is yours. The framework enforces scope; it cannot grant permission, and the MIT license does not grant permission to test anything.

- `scope_guard.py` normalises percent-encoding and dot segments before matching, rejects policies older than 30 days, and applies a wildcard rule only when the profile carries an explicit `wildcard_acknowledged` entry.
- Every network tool takes `--profile engagement/programs/<handle>.json`. The shell runners (`path_fuzzer.sh`, `param_discover.sh`, `nuclei_runner.sh`, both spider scripts, `waf_detect.sh`, `sqlmap_runner.sh`) refuse to run without it; `--allow-unscoped` is a lab-only escape hatch that has to be recorded in the task file.
- `oob_policy.py` scans program policy for callback restrictions and requires `--allow-oob` or an approved operator artifact. `interactsh_launcher.sh` refuses `start` and `generate` without a passing decision.
- Operator gates (`tools/operator_gate.py`) cover victim-account changes, payments, credential validation, OOB, and submission. `operator_ping.sh` keeps beeping until a gate is answered.
- `git config core.hooksPath .githooks` enables a pre-commit hook that blocks staged engagement paths and secret patterns. Keep live work in a separate private clone — see `docs/PRIVATE_WORKSPACES.md`.

## Limitations

From `docs/ARCHITECTURE_LIMITS.md` and `OPERATOR_GUIDE.md`, plus what I hit while verifying this README:

- **Slots are bookkeeping.** `state_manager.py` records reservations; it cannot start a Worker. If your client runs slash commands serially, "parallel" tasks are serial.
- **Workspaces are directories, not sandboxes.** Browser profiles, cookies, credentials, and `state.json` stay shared. A Worker that writes outside its workspace still writes to your repo.
- **The Lead's context is real.** The full `/resume` reading list measures ~47.8k estimated tokens against a suggested 32k ceiling. Start from `state.json` and one phase index.
- **`scope_guard.py` guards tools that call it.** Direct Playwright MCP calls are prompt-gated, not intercepted in code.
- **Heuristics stay heuristics.** `js_analyzer.py` is regex-based (`jsluice` optional) and misses obfuscated code; `git_exposure.py` reports pack files without unpacking them.
- **HackerOne API limits.** Program scoring cannot see competition volume, response times, or private duplicates. A score is a shortlist aid, not authorization.
- **External tools are optional and uneven.** `gitleaks` and `sqlmap` may be absent; `tool_matrix.py --pipeline` prints what is installed and what is missing.
- **The repo ships without an engagement.** `state.json` is gitignored, so `./tools/test_suite.sh --strict` reports four `state.json` failures until you run `./setup.sh --init --no-browsers`.

## Tests

```bash
python3 -m pytest -q                  # 618 passed, 1 skipped (Ubuntu 24.04, Python 3.12)
python3 tools/schema_check.py         # 8 validated, 0 errors
python3 tools/skill_lint.py skills    # 58/58
bash -n setup.sh && find tools -name '*.sh' -print0 | xargs -0 -n1 bash -n
python3 tools/kb/cli.py verify --json
```

CI runs the same set on Python 3.11 for every push to `main` and every pull request.

## License

MIT. Authorized testing only: test systems you own or have written permission to test, and follow the program's scope, rate limits, and disclosure rules. See `LICENSE`, `SECURITY.md`, and `CONTRIBUTING.md`.
