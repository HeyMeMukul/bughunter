# Operator Guide — Current Framework

This is the operator-facing guide for the current framework. It replaces the
older v4.0/v4.1 workflow notes. The short version:

- One model: `opencode-go/deepseek-v4.1-flash#max` for Lead, Worker, small tasks,
  and `/status`.
- One active program per checkout. Per-program data is archived under
  `engagements/<handle>/`; you do **not** copy the framework directory.
- Start with `/prompt`. It discovers/shortlists HackerOne programs, you choose
  one, it builds `target_prompt.md`, and only after scope approval does Phase 0
  recon begin.
- Scope is machine-checked by `tools/scope_guard.py`; network tools require
  `--profile engagement/programs/<handle>.json`.
- All 56 skills have `SUMMARY.md` cards; `skill_lint.py` passes 56/56.

---

## 1. What the framework is

A local, single-operator bug bounty workflow:

| Layer | What it does |
|---|---|
| Lead | Plans, dispatches Workers, reads results, synthesizes chains, writes reports |
| Worker | Runs one bounded task: recon, spider, mapping, testing, validation, leaks |
| MCPs | Browser, Burp, GitHub, Brave, HackerOne, Memory, Sequential Thinking |
| Skills | 56 methodology cards; the summary is read first, full skill on demand |
| Gates | Scope guard, proof oracles, evidence manifests, clean replay, novelty, submission firewall |

The Lead is the primary OpenCode agent. Workers are subagents launched with
`/worker`, `/recon`, `/spider`, `/map`, `/test`, `/leaks`, or `/validate`.

---

## 2. First-time setup

### 2.1 Install prerequisites

Required: `python3`, `curl`, `jq`, `git`, `npx`, OpenCode, Chrome.
Optional: Burp Suite Pro, `nuclei`, `subfinder`, `httpx`, `katana`, `gau`,
`ffuf`, `dalfox`, `trufflehog`, `gitleaks`, `sqlmap`, `interactsh-client`.

Check what is present:

```bash
python3 tools/tool_matrix.py --pipeline
```

### 2.2 Credentials

```bash
cp engagement/.creds.sh.template engagement/.creds.sh
chmod 600 engagement/.creds.sh
$EDITOR engagement/.creds.sh
```

Minimum for the HackerOne flow:

```bash
export H1_API_USERNAME="your-h1-handle"
export H1_API_TOKEN="your-api-token"   # https://hackerone.com/settings/api_token/edit
```

Optional MCP keys: `GITHUB_PERSONAL_ACCESS_TOKEN`, `BRAVE_API_KEY`. Camera/Burp
sessions use the local Chrome ports, not secrets in this file.

`setup.sh` and `preflight.py` enforce mode `0600` and warn about sensitive files
that are group/world-readable.

### 2.3 Initialize and preflight

First run only (creates directories and `state.json`, starts no traffic):

```bash
./setup.sh --init --no-browsers
./setup.sh --preflight
```

Preflight checks config, credential permissions, HackerOne auth, required
binaries, and MCP connections. Required MCPs down = error; optional = warning.
Fix errors before starting.

### 2.4 Browser sessions (when needed)

```bash
./setup.sh --resume
```

Log in manually to the attacker session on port `9222` and the victim session on
`9223`. The framework does not automate login. Cookies stay in Chrome until you
extract them with `tools/cdp_browser.py` (0600 output).

---

## 3. One active program, many archives

The active program lives at the repository root:

```
state.json             active engagement state
target_prompt.md       active scope/rules
engagement/            active artifacts (recon, spider, mapping, findings, reports)
engagement/.creds.sh   shared credentials, 0600, never archived
```

Archived programs live under:

```
engagements/<handle>/
  state.json
  target_prompt.md
  artifacts/recon|spider|mapping|findings|reports|...
  work/tasks/task-*.md
  work/results/result-*
  metadata.json
```

Commands:

```bash
python3 tools/engagement_switch.py list
python3 tools/engagement_switch.py archive
python3 tools/engagement_switch.py switch <handle>
```

`switch` archives the current program, backs up the current root under
`engagements/.backup-<timestamp>/`, restores the selected program, and leaves
`.creds.sh` shared at the root. It refuses path-traversal handles. Do not copy
the framework directory per program anymore.

---

## 4. Start a new engagement

### 4.1 The `/prompt` command

```text
/prompt                 # discover and shortlist programs
/prompt <handle>        # skip discovery and use a known handle
```

The command:

1. Runs preflight; stops on errors.
2. If no handle was given, runs `tools/program_discovery.py --top 10`.
3. Shows a ranked shortlist: score, confidence, web fit, in-scope count,
   bounty/safe-harbor/triage flags, wildcard flags, missing data.
4. Waits for you to choose one handle. It never auto-selects.
5. Archives the previous active program, then follows the `/target` flow.
6. Shows the in-scope and excluded lists and every `[OPERATOR CONFIRM]` item.
7. Waits for explicit approval before writing `target_prompt.md`.
8. Updates `state.json` and dispatches Phase 0 recon with the scope profile.

The paste-ready version is in `STARTER_PROMPT.md`.

### 4.2 What the shortlist means

`tools/program_discovery.py` uses the HackerOne Hacker API to fetch visible
programs and structured scopes, then `tools/program_score.py` ranks them on:

- payout signal (`offers_bounties`, maximum bounty when available),
- gold-standard safe harbor,
- active triage,
- submission state,
- scope breadth and wildcard count,
- a competition proxy when volume data exists.

The API does **not** expose competition volume, response time, private
duplicates, or guaranteed payout. Missing signals are scored conservatively and
flagged. The web-fit annotation favors URL/API/wildcard assets because the
skill set is web-heavy.

A score is research attention only. It is not authorization, scope, payout
evidence, or a finding. You must confirm eligibility and scope on HackerOne.

### 4.3 Manual path

If you already know the handle:

```text
/target <handle>
```

`/target` fetches the program bundle, renders `target_prompt.md` and
`engagement/programs/<handle>.json`, and shows:

- in-scope assets (only `eligible_for_submission: true`),
- assets excluded from submission,
- API-reported exclusion categories,
- the verbatim policy excerpt, fenced and labelled untrusted,
- every item that needs operator confirmation.

It refuses to write `target_prompt.md` until you approve. The generated profile
is what `scope_guard.py` uses.

### 4.4 After approval

```bash
python3 tools/scope_guard.py \
  --profile engagement/programs/<handle>.json \
  --url https://first-asset.example --type idor
```

If denied, stop. If allowed, the Lead updates `state.json`:

```json
"engagement": {
  "program": "<name>",
  "program_handle": "<handle>",
  "target": "https://first-asset.example",
  "current_focus": "phase_0_recon",
  "status": "active"
}
```

Then Phase 0 recon is dispatched with the profile.

---

## 5. Phase workflow

| Phase | Goal | Main tools | Output |
|---|---|---|---|
| Pre-0 | Program discovery + target prompt | `program_discovery.py`, HackerOne MCP, `target_prompt_builder.py` | `target_prompt.md`, `engagement/programs/<handle>.json` |
| 0 Recon | Subdomains, ports, tech, cloud, email | `tools/recon/master_recon.sh` | `engagement/recon/recon.json` |
| 1 Spider | Surface discovery, JS, maps, historical URLs | `spider.sh`, `spider_comprehension.sh`, `js_analyzer.py`, `passive_urls.py` | `engagement/spider/sitemap.json`, `understanding/js/` |
| 2 Mapping | Per-endpoint profiles, params, hypotheses | mapping tools, `param_discover.sh`, `chain_automation.py` | `engagement/mapping/EP-*.profile.yaml` |
| 3 Testing | OOB-first hypothesis testing | Burp MCP, Playwright, `nuclei_runner.sh`, oracles, `key_validator.py` | typed `results/result-NNN.json` |
| 4 Validation | Fresh-session reproduction + evidence | replay, evidence capture, scope guard | `engagement/evidence/FIND-XXX/` |
| 5 Reporting | Report only after firewall PASS | `report_generator.py`, `submission_firewall.py` | `engagement/reports/` |

Every network tool requires:

```bash
--profile engagement/programs/<handle>.json
```

`--allow-unscoped` is an explicit lab-only opt-out and must be recorded in the
task file. `sqlmap_runner.sh --mode os-shell` additionally requires
`--allow-os-shell` and operator approval.

---

## 6. Commands

| Command | Agent | Use |
|---|---|---|
| `/prompt` | Lead | Discover/shortlist programs, confirm scope, build target prompt, start Phase 0 |
| `/target` | Lead | Build the target prompt/profile for a known handle |
| `/recon` | Worker | Phase 0 infrastructure recon |
| `/spider` | Worker | Phase 1 crawl/comprehension/JS/historical URLs |
| `/leaks` | Worker | JS/param/secret extraction, historical URLs, gated `.git` evidence |
| `/map` | Worker | Phase 2 endpoint mapping |
| `/test` | Worker | Phase 3 hypothesis testing |
| `/validate` | Worker | Phase 4 validation |
| `/report` | Lead | Report generation after firewall PASS |
| `/dork` | Worker | GitHub/Brave dorking |
| `/browser` | Worker | Playwright browser automation |
| `/burp` | Worker | Burp HTTP analysis |
| `/worker` | Worker | General bounded task |
| `/kb` | Lead | Knowledge belief gates |
| `/think` | Lead | Sequential reasoning |
| `/status` | Lead | Preflight + state summary |
| `/resume` | Lead | Compact resume from `state.json` + one phase index |

---

## 7. Tools by phase

### Program selection / setup

| Tool | Use |
|---|---|
| `tools/program_discovery.py` | Fetch visible HackerOne programs + scopes, build ranked shortlist |
| `tools/program_score.py` | Deterministic research score; not authorization |
| `tools/preflight.py` | Config, creds, binaries, MCP connections |
| `tools/engagement_switch.py` | Archive/restore the active program |
| `tools/target_prompt_builder.py` | Render `target_prompt.md` + program profile |
| `tools/scope_guard.py` | Machine-checked scope decisions |
| `tools/scope_filter.py` | Filter targets for nuclei/scan runners |
| `tools/scope_attest.py` | HMAC scope attestation (tamper/expiry check) |

### Recon / spider / leaks

| Tool | Use |
|---|---|
| `tools/recon/master_recon.sh` | Phase 0 orchestrator |
| `tools/recon/passive_urls.py` | Wayback/Common Crawl/gau URLs, scope-filtered |
| `tools/spider/spider.sh` | Mechanical crawl and sitemap |
| `tools/spider/spider_comprehension.sh` | Source maps, webpack, API specs, CSP, Wayback, JS analysis |
| `tools/js_analyzer.py` | Endpoints, params, masked secrets, source-map scanning |
| `tools/git_exposure.py` | Scope-gated `.git` detection, index paths, provenance |
| `tools/git_history_scan.py` | Local clone commit-history secrets |
| `tools/param_discover.sh` | Hidden parameter discovery |
| `tools/path_fuzzer.sh` | Hidden path discovery |
| `tools/waf_detect.sh` | WAF/CDN fingerprinting |

### Testing / validation

| Tool | Use |
|---|---|
| `tools/nuclei_runner.sh` | Tech-matched + bundled exposure templates |
| `tools/key_validator.py` | Dry-run key identity checks; live needs operator gate + provider-sharing ack |
| `tools/sqlmap_runner.sh` | Phase 3.5 only; `--allow-os-shell` for shell mode |
| `tools/interactsh_launcher.sh` | OOB callbacks; OOB policy gate applies |
| `tools/oob_validator.py` | Callback/payload correlation |
| `tools/response_diff.py` | 3-way baseline comparison |
| `tools/oracles/` | BOLA, XSS, SSRF, SQLi, CSRF, auth, race, file access |
| `tools/evidence/` | Redaction, capture, hash manifests, replay |
| `tools/clean_replay.py` | Fresh-session replay gate |
| `tools/novelty_review.py` | Program dossier and same-root-cause duplicate search |
| `tools/submission_firewall.py` | Final report gate; normal operation has no `--force` |

### Operations

| Tool | Use |
|---|---|
| `tools/tool_matrix.py` | Installed/missing tools + suggested pipeline |
| `tools/context_audit.py` | Prompt/skill context sizes; compact `/resume` |
| `tools/task_workspace.py` | Per-task `engagement/tasks/<task-id>/` workspace |
| `tools/state_manager.py` | Worker slots, sessions, atomic state |
| `tools/operator_gate.py` | Audited approvals for victim/state/payment/OOB/credential actions |
| `tools/operator_ping.sh` | Beep until an operator gate is answered |

---

## 8. Scope, authorization, and OOB

- `target_prompt.md` is the active scope; `engagement/programs/<handle>.json` is
  the machine profile. Both must agree.
- `scope_guard.py` normalizes percent-encoding and dot segments before matching.
  A denial stops the tool.
- Wildcards are dangerous: `*.example.com` can authorize a host the policy
  excludes in prose. The generated prompt lists wildcard rules; use
  `scope_guard.py --require-wildcard-ack` and add explicit
  `wildcard_acknowledged` entries after operator review.
- `scope_attest.py` can sign/verify the profile (HMAC, expiry). It proves local
  integrity, not authorization.
- OOB testing can violate program rules. `oob_policy.py` scans for restrictions
  and requires `--allow-oob` or an approved operator artifact;
  `interactsh_launcher.sh start|generate` refuses without a passing decision.
- Victim-account state changes, payments/recovery, credential validation, OOB,
  and submission are operator gates (`tools/operator_gate.py`).
- The public HackerOne MCP sees hacker-visible data only. It cannot prove
  private-report novelty or replace the live program page.

---

## 9. Evidence and reporting

A status, length, header, or timing difference is an **anomaly**, not a finding.
A finding requires the vulnerability-specific oracle, a clean-session replay,
scope approval, novelty review, and the submission firewall.

Minimum flow:

```bash
python3 tools/oracles/<class>_oracle.py --help
python3 tools/evidence/capture.py --help
python3 tools/clean_replay.py --help
python3 tools/novelty_review.py --help
python3 tools/submission_firewall.py <finding.json> \
  --report <report.md> --evidence-manifest <manifest.json> \
  --base-dir <finding-dir>
```

Reports are generated only in `--mode submission` after the firewall PASS. A
failed gate is a stop, not a prompt to use `--force`.

---

## 10. Parallel workers and workspaces

- Default one Worker slot (`parallel_workers: 1`); two only for independent,
  bounded tasks.
- Never parallelize the same live probe, account mutation, SSRF/OAST callback,
  WebSocket escalation, shared-state write, destructive action, or final
  validation.
- Create a workspace per task:

```bash
python3 tools/task_workspace.py create \
  --task-id task-001 --task-file tasks/task-001-map-EP-003.md
python3 tools/state_manager.py lock-worker tasks/task-001-map-EP-003.md \
  --workspace engagement/tasks/task-001
```

Workspaces isolate files by convention, not by process sandbox. Workers still
share the browser, credentials, and environment.

---

## 11. Context discipline

- Read `state.json`, the current phase index, and the active task first.
- Read a skill's `SUMMARY.md` before the full `SKILL.md`.
- `/resume` now uses a compact reading list; do not load every prompt/methodology.
- Measure with:

```bash
python3 tools/context_audit.py
python3 tools/context_audit.py --resume
```

---

## 12. Troubleshooting

| Symptom | Fix |
|---|---|
| `--profile is required` | Pass `engagement/programs/<handle>.json`; do not substitute `--allow-unscoped` |
| `scope_guard denied` | Stop. The asset is not authorized by the profile; do not edit the profile without operator approval |
| HackerOne `credentials missing` | Add `H1_API_USERNAME`/`H1_API_TOKEN` to `engagement/.creds.sh`, keep 0600 |
| HackerOne 403 | Token has no access to that program; stop |
| MCP `failed` | Required MCP: fix before dispatch. Optional Brave/Burp: warning only |
| `nuclei not found` | Install or skip; `tool_matrix.py` shows the command |
| `archive already exists` | `engagement_switch.py archive --force` only after confirming the old archive |
| `switch` rejects handle | Handles are `[A-Za-z0-9._-]`, no paths |
| Session expired / 401 | Re-login Chrome, re-extract cookies, re-baseline; mark partial |
| Tests show 0 skips but a skill fails lint | Run `python3 tools/skill_lint.py skills` and fix the named skill |

---

## 13. Maintenance and verification

```bash
./setup.sh --preflight
python3 -m pytest -q
python3 tools/schema_check.py
python3 tools/skill_lint.py skills
./tools/test_suite.sh --strict
python3 tools/preflight.py --quick --strict
python3 tools/validate_upgrade.py
```

Expected current state:

```text
pytest:                 618 passed, 1 skipped
test_suite --strict:    201 passed, 0 failed, 0 skipped
skill_lint:             56/56
schema_check:           7 validated, 0 errors
preflight --strict:     0 errors
```

---

## 14. Known limitations

- Program scoring cannot see private duplicates or competition volume; treat it
  as a shortlist aid.
- Playwright MCP navigation is prompt/operator-gated; `cdp_browser.py` is
  scope-gated, but direct MCP calls are not intercepted.
- `git_exposure.py` handles index v2/v3/v4 and reports packs without unpacking;
  it is not a full repository reconstructor.
- `js_analyzer.py` is heuristic/regex-based, with optional `jsluice`; it can miss
  dynamic/obfuscated code.
- The task workspace is filesystem isolation, not a sandbox.
- `gitleaks` and `sqlmap` are optional and may be absent.
- HackerOne private-report novelty is not available through the Hacker API; the
  official org MCP would require a HackerOne-issued client ID.

---

## 15. Quick start

```bash
./setup.sh --init --no-browsers     # first run only
chmod 600 engagement/.creds.sh      # add H1_API_TOKEN first
./setup.sh --preflight
opencode
# then:
/prompt
```

Choose one shortlisted program, approve the generated scope, and let the Lead
dispatch Phase 0. Never start from a shortlist score alone.
