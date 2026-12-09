# Bughunter

> Lead / Worker security testing. Scope gates, proof oracles, a clean replay and a report firewall that has to pass before a finding becomes a report. MIT licensed.

[![tests](https://github.com/HeyMeMukul/bughunter/actions/workflows/test.yml/badge.svg)](https://github.com/HeyMeMukul/bughunter/actions/workflows/test.yml) [![license](https://img.shields.io/badge/license-MIT-blue)](LICENSE) [![site](https://img.shields.io/badge/site-live-blue)](https://heymemukul.github.io/bughunter-site/)

**Bughunter runs a coding agent as a two-role security testing team** — a Lead that plans, a Worker that runs one bounded task, and a file on disk for every step between them. It is for someone who already holds written authorization for a program and wants the finding to survive triage, not a longer list of maybes.

<img src="docs/shot-hero.jpg" alt="Cropped capture of the project site: the headline SECURITY TESTING OPERATOR in lime and cream over a charcoal grid, with a circular phase dial at right showing phases Recon, Spider, Map, Test, Validate, Report and Chain" width="720">

<sub>The site at 1440 wide, dial parked on phase 0. There is no UI in the framework itself — this is the pitch. Everything below is the procedure the code actually enforces.</sub>

## Contents

- [Why the roles are split](#why-the-roles-are-split) · [How a run moves](#how-a-run-moves) · [Six phases](#six-phases-one-state-file) · [Measured numbers](#measured-numbers) · [Run it](#run-it) · [What this is not](#what-this-is-not) · [Gates](#what-the-gates-enforce) · [Limits](#limits) — 60-second version: **Lead plans, Worker executes one task, Python decides what counts. Clone, `./install.sh`, `./setup.sh --init`, `opencode`, `/prompt`.**

## Why the roles are split

Single-agent testing kept failing the same three ways: raw HTTP ate the context window, scope drifted until something out of bounds got probed, and a 40-byte length difference became a finding because the model sounded sure.

I split the roles because a model that grades its own work always finds something. The Lead never sends a request. The Worker never edits the plan. What separates a hunch from a finding is Python, not prose: a vulnerability-specific oracle, a clean replay in a fresh session, and a firewall that returns `BLOCK:` and stops.

## How a run moves

```text
operator
  |  /prompt  ->  /target <handle>
  v
engagement/programs/<handle>.json  scope_guard.py: rules, exclusions, 30-day age
target_prompt.md                   the scope you read and approved
  |
  v
LEAD   plans, never sends a request
  |   tasks/task-001-<slug>.md
  |   -> task_validator.py   sections present, files exist, hypothesis is new
  |   -> state_manager.py    lock-worker reserves a slot in state.json
  v
WORKER   one task, one skill, cannot change the plan
  |   engagement/tasks/task-001/artifacts/    tool output, screenshots
  |   engagement/tasks/task-001/evidence/     raw request and response pairs
  |   engagement/tasks/task-001/result.json   typed result, back to the Lead
  v
evidence/capture.py   ->  manifest.json       redact.py, hash_manifest.py
  v
oracles/<class>.py    ->  oracle-result.json  did the capability actually appear
  v
finding_state.py      ->  state.json          findings[]: 12 states, PoE 2 and 3 floors
  v
clean_replay.py       ->  replay-result.json  new session, same request, same bytes
  v
submission_firewall.py ->  receipt            34 named checks, PASS or BLOCK:<code>
  v
report_generator.py   ->  engagement/reports/FIND-001.report.md
```

Files are the only channel: `state.json`, `tasks/task-*.md`, `engagement/tasks/<task-id>/result.json`. The Lead repeats the loop per task and rewrites shared state once per merge; Workers never touch `state.json`. If it is not in those files, it did not happen.

## Six phases, one state file

`phases/PHASE_ARCHITECTURE.md` defines phases 0–5. Its first paragraph still says "7-phase" — the seventh node on the site dial is `CHAIN`, which is `tools/chain_automation.py` scoring gadget combinations across phases. It emits hypotheses, never findings.

| Phase | Does | Lands in |
|---|---|---|
| 0 recon | subdomains, ports, tech, cloud, email | `engagement/recon/recon.json` |
| 1 spider | routes, params, JS, source maps, history | `engagement/spider/sitemap.json` |
| 2 map | one profile per endpoint: auth, params, objects, hypotheses | `engagement/mapping/<endpoint>.profile.yaml` |
| 3 test | one falsifiable hypothesis, one named oracle, OOB first where it applies | `engagement/findings/<id>.<status>.md` |
| 4 validate | fresh session, replay from the captured request, evidence bundle | `engagement/findings/<id>.validated.md` |
| 5 report | Lead only, and only after the firewall passes | `engagement/reports/<finding>.report.md` |

The finding lifecycle lives in `tools/finding_state.py`: `OBSERVED_ANOMALY` → `HYPOTHESIS` → `VULNERABILITY_PROOF_REQUIRED`, then either `INCONCLUSIVE` or `NEGATIVE` (both kept, neither reported), or `CAPABILITY_CONFIRMED` → `IMPACT_DEMONSTRATED` → `SCOPE_VERIFIED` → `NOVELTY_REVIEWED` → `CLEAN_REPLAY_PASSED` → `SUBMISSION_READY` → `SUBMITTED`. Proof of exploitation runs 0–4. HTTP assets need PoE 2 to leave proof-required; `CLEAN_REPLAY_PASSED` needs 3.

Beyond `tools/` and `phases/`:

- `skills/` — 58 `SKILL.md` procedures, each with a `SUMMARY.md` card, so the Lead loads the index instead of the file.
- `schemas/` — the JSON contracts every gate loads; `python3 tools/schema_check.py` validates them.
- `knowledge/` — disclosed-report patterns and the gate policy at `knowledge/GATES.md`.
- `integrations/` — the same Lead/Worker contract on Claude Code, Codex, Gemini CLI, Cursor and Aider.

`opencode.json` wires 19 slash commands and 8 pinned MCP servers to one model.

## Measured numbers

Every row is a command, run on Ubuntu 24.04 with Python 3.12 against this tree.

| | Value | Reproduce |
|---|---:|---|
| Release | `4.7.0` | `cat VERSION` |
| Test modules | 65 | `find tests -name 'test_*.py' \| wc -l` |
| Tests | 618 passed, 1 skipped | `python3 -m pytest -q` |
| Skills with a card | 58 / 58 | `ls skills/*/SKILL.md \| wc -l` ; `python3 tools/skill_lint.py skills` |
| Programs in `tools/` | 117 (99 `.py`, 18 `.sh`) | `find tools -type f \( -name '*.py' -o -name '*.sh' \) \| wc -l` |
| JSON contracts | 8 validated, 0 errors | `python3 tools/schema_check.py` |
| Firewall checks, BOLA fixture | 34, status `PASS` | see below |
| Suite checks, clean clone | 223 / 227 | `bash tools/test_suite.sh --strict` |
| Slash commands / MCP servers | 19 / 8 | `python3 -c "import json;d=json.load(open('opencode.json'));print(len(d['command']),len(d['mcp']))"` |
| Finding states | 12 | `python3 -c "import sys;sys.path.insert(0,'tools');import finding_state as f;print(len(f.STATES))"` |

The firewall row, from the repo root:

```bash
python3 tools/submission_firewall.py tests/fixtures/bola_confirmed/finding.json \
  --report tests/fixtures/bola_confirmed/report.md \
  --evidence-manifest tests/fixtures/bola_confirmed/evidence/manifest.json \
  --base-dir tests/fixtures/bola_confirmed
```

```json
{"status": "PASS", "checks": 34, "poe_level": 3, "verification_status": "verified",
 "quote_check": {"passed": true, "checked": 1, "matched": 1}, "blocks": [],
 "evidence_hash": "2bf696b0ef24185d24424804e54a05ad59e68bb296afb9521cf75e2ce6261c83"}
```

Four failing suite checks on a clean clone are all `state.json` checks: the file is gitignored and does not exist until `./setup.sh --init` writes it. That is expected, not a broken checkout. The module holds 38 distinct check names; the fixture exercises 34 of them.

## Run it

| | |
|---|---|
| **Fresh install** | `git clone …/bughunter && cd bughunter && ./install.sh && ./setup.sh --init` |
| **Resume** | `./setup.sh --resume && opencode` |
| **Tests** | `python3 -m pytest -q` |

`./install.sh` installs into your user environment and never runs `sudo`; where a system package is missing it prints the command for your platform ([`docs/INSTALL.md`](docs/INSTALL.md)). `--init` is what creates `engagement/` and `state.json`, so the credential file comes after it, not before:

```bash
cp config/creds.example.sh engagement/.creds.sh   # engagement/ exists by now
chmod 600 engagement/.creds.sh

# H1 username and token, GitHub PAT, Brave key
$EDITOR engagement/.creds.sh
source engagement/.creds.sh

# config, permissions, binaries; skips the MCP connection check
python3 tools/preflight.py --quick

# relaunch the two Chrome sessions, 9222 and 9223
./setup.sh --resume
```

`./setup.sh --preflight` is the same check plus `opencode mcp list`. It validates the machine you are sitting at, under a shell where `opencode` is on `PATH` — it says nothing about a fresh clone. Run it before `--init` and it warns that `state.json` is missing, because it is.

Then log in to the left window (9222) as the attacker account and the right (9223) as the victim, start `opencode`, and run `/prompt`. It ranks visible HackerOne programs with `program_discovery.py`, waits for you to pick a handle, fetches the policy, and shows every in-scope asset, exclusion and `[OPERATOR CONFIRM]` item before writing `target_prompt.md`. `/target <handle>` skips discovery. Nothing is probed until you approve the scope.

## What this is not

- **This is not a scanner.** It ships no signature set and cannot start itself. There is no `bughunter` command, no daemon and no scheduler — only slash commands in a harness and a set of gates.
- **Not an isolation layer.** `engagement/tasks/<id>/` is a directory convention, not a sandbox. Workers share your user, browser profiles, credentials and network egress, and a write outside the workspace still lands in your repo.
- **Not an authorization.** MIT does not grant permission to test anything. `scope_guard.py` can refuse a URL your profile excludes; it cannot grant you one your profile allows.
- **Not a parallel job runner.** `parallel_workers: 2` is two reservations in `state.json`. `state_manager.py` cannot spawn a process. If your client runs slash commands serially, the work is serial.
- **Not a report writer working from memory.** Markdown is a rendering of finding JSON. A report with no evidence bundle, no matching quote, or a failed oracle is blocked, not softened.
- **Not a duplicate detector.** `novelty_review.py` builds the dossier and records a human attestation that the known-issue and hacktivity searches were done; it cannot see private duplicates or a triager's history with the program.

## What the gates enforce

- `scope_guard.py` normalises percent-encoding and dot segments before matching, rejects a policy older than 30 days, and honours a wildcard only when the profile carries an explicit `wildcard_acknowledged` entry.
- Every network tool takes `--profile engagement/programs/<handle>.json`. Seven shell runners refuse to run without it — `path_fuzzer.sh`, `param_discover.sh`, `nuclei_runner.sh`, `spider.sh`, `spider_comprehension.sh`, `waf_detect.sh`, `sqlmap_runner.sh`. `--allow-unscoped` is a lab escape hatch that has to be recorded in the task file.
- `oob_policy.py` reads callback restrictions out of the program policy; `interactsh_launcher.sh` refuses `start` and `generate` without `--allow-oob` or an approved operator artifact.
- `operator_gate.py` holds the actions that need a human: victim-account changes, payments, credential validation, OOB, submission. `operator_ping.sh` keeps beeping until the gate is answered.
- The firewall runs ~30 named checks across schema, oracle, evidence, proof, scope, novelty, report, review and approval, and returns a receipt carrying the evidence and report hashes. `--override` takes an audited operator artifact and still cannot pass a broken proof quote or a below-floor PoE.
- `git config core.hooksPath .githooks` installs a pre-commit hook that blocks staged engagement paths and secret patterns. Live work belongs in a separate private clone ([`docs/PRIVATE_WORKSPACES.md`](docs/PRIVATE_WORKSPACES.md)).

## Limits

From [`docs/ARCHITECTURE_LIMITS.md`](docs/ARCHITECTURE_LIMITS.md), plus what broke while I was verifying this file:

- **Slots are bookkeeping.** `state_manager.py` records reservations and expiry; it cannot start a Worker.
- **The Lead's context is real.** `python3 tools/context_audit.py --json` puts the `/resume` reading list at 46,008 estimated tokens against a 32,000 ceiling, and all 58 skills at 159,755. Start from `state.json` and one phase index.
- **`scope_guard.py` guards the tools that call it.** A direct Playwright MCP call is gated by prompt text, not intercepted in code.
- **Heuristics stay heuristics.** `js_analyzer.py` is regex-based unless `jsluice` is present; `git_exposure.py` reports pack files without unpacking them.
- **HackerOne scoring is a shortlist aid.** `program_score.py` cannot see competition volume, response times, or private duplicates.
- **External tools are uneven.** `gitleaks` and `sqlmap` may be absent; `python3 tools/tool_matrix.py --pipeline` prints what is installed and what is missing.

## License

MIT — see [`LICENSE`](LICENSE), and [`SECURITY.md`](SECURITY.md) for disclosure. Authorized testing only: test systems you own or have written permission to test, and follow the program's scope, rate limits and disclosure rules.

Built by Mukul Joshi — [cyb3rfy.me](https://cyb3rfy.me)
