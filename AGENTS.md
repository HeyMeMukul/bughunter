# AGENTS.md — Framework Agent Configuration

This file describes the AI agents used in this security testing framework and how to operate them with opencode. Bug bounty programs are one supported workflow; the same contract applies to authorized pentests and internal AppSec assessments.

> **Framework v4.7.0** — Fail-closed finding lifecycle, proof oracles, immutable evidence, scope/novelty gates, clean replay, submission firewall, and gated external knowledge. The original v4 workflow remains available in the surrounding files.

## Agent Architecture (Single Session)

| Agent | Role | How It Runs |
|-------|------|-------------|
| **Lead** | Strategic coordinator. Plans, analyzes, dispatches tasks, writes reports, runs M9 chain synthesis, and prioritizes hypotheses. | Primary agent in opencode session (`agent.build` in `opencode.json`), model `opencode-go/deepseek-v4.1-flash#max` |
| **Worker** | Tactical executor. Runs tools (recon, spider, mapping, testing, validation), writes structured results, and stays inside one hypothesis. | Spawned as subagent via `/worker` command (`agent.general` in `opencode.json`), same model `opencode-go/deepseek-v4.1-flash#max` |

Both roles use `opencode-go/deepseek-v4.1-flash#max`. Small model and `/status` use the same model.

**No separate terminals needed for normal use.** Lead runs as the primary agent and Workers are spawned on-demand. The default configuration permits two bounded Worker slots for independent tasks; if the client executes slash commands serially, use separate bounded sessions rather than pretending tasks are parallel.

**Autonomous continuation:** After authorization and scope are established, the Lead must write, validate, reserve, dispatch, process, and follow up on authorized tasks without waiting for manual slash-command invocation. A reserved slot is not a running Worker; the Lead must dispatch it and require a result or typed failure artifact. Recoverable failures trigger diagnosis, one corrected retry, an alternate safe method, or independent-task continuation. The Lead pauses only for scope/authorization ambiguity, out-of-scope access, destructive or irreversible actions, missing approval, unrefreshable credentials, or unbounded impact. **Whenever a hard gate needs a human in the loop, the Lead starts `tools/operator_ping.sh "<need>" loop` so it keeps beeping until answered, states the need, and keeps hunting unblocked work — never silent standby.**

## Agent Discipline — LEAD vs WORKER (NEVER VIOLATE)

The two-agent architecture is NOT optional. It is the single most important factor in keeping the Lead's context focused.

| Lead does | Worker does | ❌ NEVER do as Lead |
|------------------------|----------------------------|---------------------|
| Strategic planning | Endpoint probing | `bash` / `curl` commands |
| Chain synthesis (M9) | Browser interaction | Playwright evaluate/navigate |
| Task validation + dispatch | API testing | GitHub code search |
| Hypothesis prioritization | Mapping new surfaces | JS source analysis |
| Report writing | Testing hypotheses | Recon execution |
| State management | Parameter discovery | Secret scanning |
| Reading Worker results | Running tools | Raw tool output analysis |

**Every tactical operation pulls raw tool output into the Lead's context and blurs evidence ownership.** Keep tactical execution in Workers; measure static context with `python3 tools/context_audit.py`.

Exception: `/target` and `/kb` are Lead-run, non-tactical setup commands. They read HackerOne program data or pinned knowledge and write local scope/knowledge files; they never probe the target or mutate accounts.

For ALL exploratory/heavy work: write a task file → validate with `task_validator.py` → lock with `state_manager.py` → dispatch `/worker`, `/map`, `/test`, `/spider`, or `/recon`.

Lead only does: plan, dispatch, read Worker results, prioritize, chain synthesis, write reports.

## Deep Hunt Protocol (binding)

Bounty is won by depth on one target, not by breadth across many. These rules override any instinct to "wrap up" a program early.

1. **One program, multi-day commitment.** Bind to a single program and stay for days/weeks. Program switching requires explicit operator approval and a written reason in `state.json`. A slow first day is not a reason to switch.
2. **Coverage over speed.** Maintain `engagement/COVERAGE.md` (machine-readable twin: `engagement/coverage.json`) listing every in-scope asset and its state: `not_started → recon → spidered → mapped → tested → blocked|out_of_scope`. Update it after every task.
3. **No phase closes by exhaustion of ideas.** A phase closes only when every in-scope asset has an explicit disposition and the per-asset depth checklist is complete, or the asset is documented as blocked/out_of_scope.
4. **Per-asset depth checklist (minimum):** technology + edge, unauthenticated surface, JS/API inventory **via REA** (see `docs/REA_DEFAULT.md`; fallback only with a recorded degradation), auth model (anonymous / user / admin), parameter and object inventory, state-changing flows, business-logic invariants, at least 3 tested hypotheses per interesting surface, and evidence for every negative.
5. **Depth gates before "no finding":** a negative requires coverage evidence — endpoint inventory, auth-boundary verdict, hypotheses tested with oracles, and explicit unknowns. "We tried a few things" is not a negative result.
6. **Days are calendar days, not sessions.** Track worked time in `engagement/timeclock.json` with `python3 tools/hunt_clock.py` (timezone Asia/Kolkata). Import Worker task results and log direct Lead work; never label a session "Day 2" before the local date changes, and never close a day early because a phase ended. The day continues until local midnight.
7. **Every in-scope item gets touched.** Wildcards are enumerated, not sampled; every host receives at least recon + a disposition. Unprofiled items stay open, never implied "done".
8. **Respect rate limits and policy inside depth.** Deep means more analysis per request, not more requests per second. Keep the operator-confirmed rate limit, request caps, and stop conditions.
9. **Report coverage honestly.** The Lead reports `assets covered / total`, per-asset depth, open unknowns, and the next depth target — not just a task count.

### Program Commitment Rules (binding — operator directive 2026-12-02)

These rules override the Lead's instinct to "try another program". They apply to every
program and engagement.

1. **Minimum one calendar week per program.** A program gets at least **7 calendar days**
   from `engagement.started`, recorded in `state.json.commitment.commitment_until` and
   tracked by `engagement/timeclock.json`. The Lead must not propose or execute a pivot, a
   "surface exhausted" conclusion, or a program switch before that date unless the operator
   explicitly orders it or a hard blocker makes all in-scope testing impossible (no
   authorization/scope). "Negative", "hardened", "slow", or "no finding yet" is **not** a
   blocker.
2. **One scope item at a time.** Pick exactly one asset from `target_prompt.md` and record it
   in `state.json.commitment.scope_item` and `engagement/COMMITMENT.md`. Complete that
   asset's depth checklist before switching. No breadth-first sampling while the chosen
   asset still has untested flows.
3. **Pursue every lead to proof or a typed blocker.** A live candidate gets an oracle/proof
   attempt or a concrete blocker (missing account, device, scope, approval) before moving on.
   Never park a live candidate just to start a new surface.
4. **Use the clock.** Time is measured by `hunt_clock.py` and calendar days; a session is not
   a day. Do not close a day early or label a day before local midnight.
5. **Clean active state.** Root `state.json`, `target_prompt.md`, and `engagement/` belong to
   the active program only. Previous programs live under `engagements/<handle>/`. Keep mixed
   program artifacts out of the active root.
6. **No "surface exhausted" without evidence.** A negative disposition requires the
   per-asset checklist, endpoint/parameter/object inventory, auth-boundary verdict,
   hypotheses tested with oracles, and explicit unknowns. If the checklist is incomplete,
   keep going.

## REA-First Rule (binding)

REA is the default engine for any evidence that lives in JavaScript, a browser flow, a
mobile/Electron package, or a captured trace. Use it at the phase where it fits, not as an
optional extra:

- **Phase 1/2 (web/SPA):** run `analyze_web_bundle` (or `analyze_javascript_application` on a
  local bundle tree) before claiming a JS/API inventory. Record the parent `ev_<64 hex>`
  ID(s) and quote `scripts_observed`, `routes`, `endpoints`, and `completeness`.
- **Phase 2/3 (browser-state/auth/WebSocket/OAuth):** use `observe_web_execution`,
  `capture_browser_scenario`, `inspect_web_network_capture`, or `inspect_playwright_trace`
  when the evidence depends on runtime state, not a single HTTP response.
- **Mobile/desktop:** use `inspect_android_package`, `decode_android_resources`,
  `open_binary`, or the Electron/ASAR tools before drawing conclusions from a manifest or
  strings. Record JADX/OOM/timeout degradation explicitly.
- **Phase 4:** capture REA screenshots/traces into the evidence bundle and cite the `ev_` IDs
  in the report.
- **Every result:** set `rea_status` to `used`, `degraded`, or `not_applicable`. `used`
  requires `rea_evidence`; `degraded` requires the exact provider error and the fallback
  (`js_analyzer`, Playwright, apktool/baksmali); `not_applicable` requires a reason.
- **No silent fallback.** A result that claims JS/API/browser/mobile analysis without REA
  evidence or a documented degradation is incomplete. REA evidence is not authorization;
  scope and operator approval still gate every live action.

## Bounded Parallel Work

The Lead should fill available independent slots automatically. It must never parallelize a shared live probe, account mutation, SSRF/OAST callback, WebSocket escalation, shared-state write, destructive action, or final validation. Every task has a maximum request count, deadline, scope hash, artifact path, stop condition, and named result file. After a failure, the Lead records the failure class and retry count, spawns a read-only diagnosis Worker when needed, and continues with corrected or independent work rather than abandoning the engagement after one failure.


Use parallel Workers only for independent tasks with separate task files and artifact paths. Good candidates are endpoint profiling, read-only evidence extraction, hypothesis classification, and report-evidence preparation. Keep live probes, account mutations, SSRF/OAST callbacks, WebSocket escalation, shared-state writes, and final validation serialized. Each task must have a scope hash, request cap, deadline, stop condition, and named result file.

Reserve and release slots by task name, and create the matching task workspace:

```bash
python3 tools/task_workspace.py create --task-id task-001 --task-file tasks/task-001-map-EP-003.md
python3 tools/state_manager.py lock-worker tasks/task-001-map-EP-003.md --workspace engagement/tasks/task-001
python3 tools/task_workspace.py create --task-id task-002 --task-file tasks/task-002-map-EP-004.md
python3 tools/state_manager.py lock-worker tasks/task-002-map-EP-004.md --workspace engagement/tasks/task-002
python3 tools/state_manager.py unlock-worker tasks/task-001-map-EP-003.md
python3 tools/state_manager.py unlock-worker tasks/task-002-map-EP-004.md
```

The workspace path is recorded in `state.json._concurrency.active_tasks`. The directories isolate file outputs by convention; they do not sandbox the process, browser, credentials, or environment.

The Lead merges Worker results and is the only agent that performs cross-task chain reasoning or writes shared aggregate state.

## Context Discipline

Static context is finite. Start a session with `state.json` and one phase index, not every prompt and skill.

```bash
python3 tools/context_audit.py          # file sizes and estimated context tokens
python3 tools/context_audit.py --json   # machine-readable
python3 tools/context_audit.py --resume # compact /resume instruction
```

The current `/resume` command reads the full strategy and methodology stack; `context_audit.py` flags it as oversized. Until `opencode.json` is updated, use the compact instruction in `docs/ARCHITECTURE_LIMITS.md`. See `docs/PARALLEL_WORKERS.md` for what is actually safe to run at the same time.

## MCP Servers (Always-On Tools)

| Server | Purpose | Config | Runs |
|--------|---------|--------|------|
| **Playwright MCP** | Browser automation — navigate, click, fill forms, screenshots, DOM analysis, cookie management | `npx @playwright/mcp@0.0.86` | Local |
| **Obscura MCP** | Stealth/independent headless engine — 38 `browser_*` tools, Playwright-compatible CDP, screenshots/PDF, SSRF-protected; use for anti-bot/fingerprint-sensitive pages and independent controls. See `docs/OBSCURA.md` | `python3 tools/obscura.py mcp --stealth` (pinned v0.2.8) | Local |
| **REA MCP** | **Default deep-web engine** — bundle/route/endpoint recovery, JS application graphs, HAR/SAZ inspection, browser captures, Electron/ASAR. See `docs/REA_DEFAULT.md` | configured `rea` server | Local |
| **Burp Suite MCP** | HTTP testing — request crafting, Intruder (race conditions), Collaborator (OOB), passive scanning | `http://127.0.0.1:9876/sse` | Local (Burp Pro) |
| **GitHub MCP** | Code search — leaked secrets, internal configs, API endpoints in target repos; read-only | official `github/github-mcp-server` v2.3.0 (Docker, pinned digest; `--read-only --toolsets repos,code_security`) | Local (Docker, PAT) |
| **Brave Search MCP** | Web dorking — automated subdomain discovery, exposed panel search, leaked data | `npx @modelcontextprotocol/server-brave-search@0.6.2` | Cloud (API key) |
| **HackerOne MCP (local)** | Read-only HackerOne Hacker API — program policy, structured scope, scope exclusions, hacktivity, own reports; feeds `/target` | `python3 tools/mcp/hackerone_mcp.py` | Local (H1 token) |
| **Memory MCP** | Persistent knowledge graph — program profiles, FP patterns, chains, WAF intel across sessions | `npx @modelcontextprotocol/server-memory@2.2.1` | Local |
| **Sequential Thinking MCP** | Multi-step reasoning — complex chain synthesis, pivot analysis, business logic mapping | `npx @modelcontextprotocol/server-sequential-thinking@2.2.0` | Local |

All are configured in `opencode.json` and available to all agents. API keys for GitHub, Brave Search, and HackerOne are loaded from the environment or the ignored `engagement/.creds.sh`. The HackerOne MCP is first-party (`tools/mcp/hackerone_mcp.py`), read-only, and reads `H1_API_USERNAME` / `H1_API_TOKEN`; it talks directly to `api.hackerone.com`, never to the target. Private program policy, non-disclosed reports, and scope data remain non-public: do not send them to third-party services without operator approval.

## Knowledge Belief Gate

External repositories are **discovery material**, not authority. The gated lane in `tools/kb/` pins each source to a full commit, extracts short payload-free claims, and promotes only what passes three deterministic gates:

1. **Proof oracle** — `synthetic-replay` against positive/negative lab fixtures, or `resource-existence` for a cited URL. Documentation text is never proof.
2. **Program policy** — strict default profile; no scope binding means no live plan. Program-directory entries are never authorization. DoS, rate-limit bypass, credential capture, destructive actions, and payload text are denied or blocked from live use.
3. **Novelty review** — exact-URL duplicate, near-duplicate, contradiction, or new. Contradictions and high-impact facts go to `knowledge/review/queue.ndjson` for a human decision.

Belief states are binding at retrieval time: `verified-fact` (oracle-backed scope only), `supported-hypothesis` (source-attested, test before believing), `discovery-lead` (tool/program/resource entry; never authorization), `quarantined`, `rejected`.

```bash
python3 tools/kb/cli.py status
python3 tools/kb/cli.py verify --json
python3 tools/kb/cli.py query --class ssrf --limit 5
python3 tools/kb/cli.py review list
```

Read `knowledge/GATES.md` before adding a source. Never edit a promoted row by hand; change the gate or the pinned source and rebuild. Never dispatch a task based on a repository listing, bounty amount, or historical report alone.

## How to Run

### Starting a New Engagement

```bash
# 0. Preflight (config, credential permissions, tools, MCPs)
./setup.sh --preflight

# 1. Setup (creates dirs, launches Chrome sessions)
./setup.sh "https://target.com" "program-name"

# 2. Manually log in to both Chrome windows (attacker + victim)

# 3. Start opencode (Lead is the primary agent)
opencode

# 4. Start a new engagement (after adding H1_API_USERNAME / H1_API_TOKEN
#    to engagement/.creds.sh):
#    > /prompt                 # discover and shortlist programs, then confirm
#    > /prompt <handle>        # skip discovery and use a known handle
#    Review the generated scope, confirm the operator checklist, then let the
#    Lead write target_prompt.md. Or edit target_prompt.md manually.

# 5. First message: load state and indexes first; do not load every historical file
# "Read state.json and the current phase indexes. Dispatch the next bounded task set."

# Lead will automatically spawn Worker subagents via /recon, /worker, /spider,
# /map, /test, /validate commands as needed. You supervise.
```

### Resuming an Engagement

```bash
./setup.sh --resume
opencode /resume
```

### Checking Status

```bash
./setup.sh --status
# Or within opencode:
/status
```

## Available Commands

| Command | Agent | Description |
|---------|-------|-------------|
| `/prompt` | Lead (build) | Start a new engagement: shortlist HackerOne programs, confirm scope, build the target prompt, dispatch Phase 0 |
| `/target` | Lead (build) | Generate `target_prompt.md` + program profile from a known HackerOne handle (operator-approved) |
| `/recon` | Worker (general) | Run Phase 0 infrastructure reconnaissance |
| `/dork` | Worker (general) | GitHub + Brave Search dorking for leaked data, subdomains |
| `/kb` | Lead (build) | Pin, gate, review, and query external knowledge beliefs |
| `/report` | Lead (build) | Generate a submission report only after the firewall PASSes |
| `/think` | Lead (build) | Sequential multi-step reasoning for complex chain analysis |
| `/worker` | Worker (general) | Execute a framework task (spider, mapping, testing, validation) |
| `/spider` | Worker (general) | Run Phase 1 spidering |
| `/leaks` | Worker (general) | JS/param/secret extraction, historical URLs, gated `.git` evidence |
| `/map` | Worker (general) | Run Phase 2 mapping on endpoints |
| `/test` | Worker (general) | Run Phase 3 vulnerability testing |
| `/validate` | Worker (general) | Run Phase 4 finding validation |
| `/status` | Lead (build) | Show current engagement status |
| `/resume` | Lead (build) | Resume engagement from last session |

## Phase Workflow

```
Phase 0: RECON     → Infrastructure enumeration (subdomains, ports, tech, cloud, email)
Phase 1: SPIDERING → 5 tools (spider, comprehension, path_fuzzer, waf_detect, param_discover)
Phase 2: MAPPING   → Per-endpoint deep analysis with light probing (M1-M8 + M9 chain synthesis)
Phase 3: TESTING   → OOB-first hypothesis-driven vulnerability confirmation
Phase 4: VALIDATING → Clean reproduction with report-ready evidence
Phase 5: REPORTING → Professional report generation (Lead only)
```

Network tools now require `--profile engagement/programs/<handle>.json`; `--allow-unscoped` is an explicit lab-only opt-out. Authenticated curl requests do not follow redirects, and `sqlmap_runner.sh --mode os-shell` requires `--allow-os-shell` plus operator approval. `setup.sh` enforces `0600` on `engagement/.creds.sh` and reports sensitive files that are group/world-readable.

Before Phase 0, run `/target <handle>` (or edit `target_prompt.md` manually) to
bind the engagement to a HackerOne program. The command fetches policy and
structured scope through the local HackerOne MCP, renders the prompt, and writes
`engagement/programs/<handle>.json` for `tools/scope_guard.py`. Testing does not
start until the operator confirms the generated scope and the target prompt.

## File Structure

```
opencode.json          ← Agent, command, and MCP configuration
STARTER_PROMPT.md      ← Paste-ready new-engagement prompt
AGENTS.md              ← This file
state.json             ← Engagement state (single source of truth)
master_prompt.md       ← Thinking foundation for both agents
lead_prompt.md         ← Lead agent instructions
worker_prompt.md       ← Worker agent instructions
target_prompt.md       ← Current engagement scope/rules (active program)
engagements/            ← Archived per-program state/prompts/artifacts
methodology.md         ← Testing philosophy
phases/                → Phase workflow documentation
skills/                → Vulnerability-specific skill files + shared contract
schemas/               → Finding, test-result, profile, evidence, and oracle contracts
tests/                 → Unit + fixture gate tests
knowledge/             → Curated patterns, corpus seed, gated belief store (GATES.md)
docs/                  → Architecture limits, parallel-work contract, tooling research
tools/                 → Automation scripts + tools/kb gates + tools/mcp servers + tools/nuclei_templates
engagement/            → All engagement artifacts (spider, mapping, tasks, findings, reports)
tasks/                 → Lead-generated task files
results/               → Worker-generated result files
```

## New Tools (v4.0.0)

| Tool | Purpose | Description |
|------|---------|-------------|
| `tools/recon/subdomain_enum.sh` | Phase 0 | Passive + active + permutation subdomain enumeration |
| `tools/recon/port_scan.sh` | Phase 0 | Port scanning, service fingerprinting, NSE vuln detection |
| `tools/recon/tech_detect.sh` | Phase 0 | Technology stack, CMS, CDN/WAF, API framework detection |
| `tools/recon/cloud_enum.sh` | Phase 0 | S3/Azure/GCP buckets, K8s endpoints, email security |
| `tools/recon/master_recon.sh` | Phase 0 | Recon orchestrator — unified recon.json output |
| `tools/nuclei_runner.sh` | Phase 1/3 | Nuclei vulnerability scanning with tech-stack-matched templates |
| `tools/interactsh_launcher.sh` | Phase 3 | OOB testing harness (start, generate payloads, poll callbacks) |
| `tools/sqlmap_runner.sh` | Phase 3.5 | Safe SQLMap integration — only on confirmed SQLi |
| `tools/secret_scanner.sh` | Phase 0/1 | GitHub secret scanning via trufflehog + dorking |
| `tools/response_diff.py` | Phase 2/3 | Automated 3-way baseline comparison + noise elimination |
| `tools/oob_validator.py` | Phase 3 | OOB callback validation + payload correlation |
| `tools/chain_automation.py` | Phase 2 | Automated M9 chain synthesis from endpoint profiles |
| `tools/fp_database.py` | Phase 3/4 | False positive pattern database with confidence adjustment |
| `tools/context_audit.py` | All | Report static prompt/skill context sizes and flag an oversized `/resume` reading list |
| `tools/task_workspace.py` | All | Per-task `engagement/tasks/<task-id>/` workspace with artifacts, evidence, and result.json |
| `tools/skill_lint.py` | CI | Enforces skill metadata, gates, checkpoints, and summary coverage |
| `tools/knowledge_ingest.py` | KB | Imports redacted public metadata above a bounty threshold into NDJSON |
| `tools/kb/` | KB | Pinned external knowledge with proof/policy/novelty gates, review queue, and regression fixtures |
| `tools/hackerone_client.py` | Target | Read-only HackerOne Hacker API client (GET only; env/creds-file auth) |
| `tools/mcp/hackerone_mcp.py` | Target | Local stdio MCP server exposing program policy, scope, exclusions, reports, hacktivity |
| `tools/target_prompt_builder.py` | Target | Renders `target_prompt.md` and `engagement/programs/<handle>.json` from a fetched bundle |
| `tools/js_analyzer.py` | Phase 1/2 | JS/HTML endpoint, parameter, and masked-secret extraction (`--url` is scope-gated) |
| `tools/git_exposure.py` | Phase 1/2 | Scope-gated `.git` detection, evidence hashes, index paths, optional loose objects |
| `tools/git_history_scan.py` | Phase 1/3 | Local clone commit-history secret scan (trufflehog/gitleaks/git fallback), masked |
| `tools/key_validator.py` | Phase 3 | Dry-run keyhacks-style identity checks; live needs `--allow-live` + approved `credential_validation` operator gate |
| `tools/recon/passive_urls.py` | Phase 1 | Wayback + Common Crawl + `gau`, normalized and scope-filtered |
| `tools/tool_matrix.py` | All | Installed/missing external tool matrix + suggested pipeline |
| `tools/preflight.py` | Setup | Config, credential permissions, H1 credentials, binaries, and MCP connection check |
| `tools/program_discovery.py` | Pre-0 | HackerOne program discovery, structured-scope fetch, deterministic shortlist |
| `tools/program_score.py` | Pre-0 | Research-attention score for program records; not authorization |
| `tools/engagement_switch.py` | Pre-0 | Archive/restore one active program under `engagements/<handle>/` |
| `tools/scope_filter.py` | Phase 1/3 | Filters a target list through `scope_guard` for nuclei/scan runners |
| `tools/scope_gate.sh` | Phase 1/3 | Fail-closed URL gate shared by shell network tools |
| `tools/secret_output.py` | Phase 0/1 | Masks trufflehog JSONL and writes 0600 only on explicit raw opt-in |
| `tools/nuclei_templates/` | Phase 1/3 | Bundled safe exposure/misconfig templates |
| `tools/security_patterns.py` | Phase 1/3 | Shared high-confidence secret patterns and masking |

## Quality & Evidence Tools (v4.7)

| Tool | Purpose | Description |
|------|---------|-------------|
| `schemas/` | Contract | Canonical finding (including proof/PoE), typed result (including coverage entries), program profile, evidence manifest, coverage ledger, pre-submission review rules, and oracle-result schemas |
| `tools/finding_state.py` | Lifecycle | Canonical `FIND-XXX.json` state machine, proof validation, and Lead-only state sync |
| `tools/submission_firewall.py` | Submission | Fail-closed gate over lifecycle, proof strength, verbatim quotes, oracle, evidence, replay, scope, novelty, and report |
| `tools/pre_submission_review.py` | Review | Independent reviewer with a falsification battery and per-program rules; required for high/critical submissions |
| `tools/scope_guard.py` | Scope | Machine-checked in/out-of-scope decisions with policy freshness and decision IDs |
| `tools/oracles/` | Proof | BOLA, XSS, SSRF, SQLi, CSRF, auth-bypass, race-condition, and file-access proof oracles |
| `tools/evidence/` | Evidence | Redaction, capture, hash manifests, bundle validation, replay evaluation, and `quote_check.py` verbatim evidence matching |
| `tools/coverage_ledger.py` | Coverage | Risk-class × surface coverage entries, negative-result evidence, gaps, and completeness caveat |
| `tools/clean_replay.py` | Replay | Fresh-session replay gate with login/WAF/rate-limit and revert checks |
| `tools/novelty_review.py` | Novelty | Program-specific dossier, same-root-cause duplicate search, and review decision |
| `tools/root_cause_fingerprint.py` | Dedup | Canonical root-cause identity for findings and hypotheses |
| `tools/operator_gate.py` | Approval | Audited operator approval for victim/state/payment/credential/submission boundaries |
| `tools/priority_score.py` | Prioritization | Expected-value score using impact floor, evidence confidence, novelty, and test effort |
| `tools/chain_state.py` | Chains | Chain lifecycle; blocks unproven amplifiers, out-of-scope components, and weak impact |
| `tools/schema_check.py` | CI | Validates schemas and canonical fixture instances |
| `tests/` | CI | Unit and fixture tests for every gate, oracle, redaction, replay, and report path |

## Runtime, Memory, and Measurement Tools (v4.8)

| Tool | Purpose | Description |
|------|---------|-------------|
| `tools/net_policy.py` | Pacing | Per-host token bucket, jitter, 429/503 backoff, GET cache, request caps, redacted ledger |
| `tools/trace_index.py` | Memory | Per-task NDJSON trace + SQLite FTS5 search across Worker steps |
| `tools/lessons.py` | Memory | Evidence-gated lessons (cue + action + evidence), `off`/`shadow`/`inject` |
| `tools/outcome.py` | Measurement | Per-program/task outcome card from findings, results, coverage, time, requests, skill misses |
| `tools/skill_usage.py` | Measurement | Skill usage and miss ledger with a gap report |
| `tools/retest.py` | Retest | Reproduced/fixed/inconclusive ledger; original finding and evidence stay untouched |
| `tools/graph_store.py` | Lineage | SQLite assets/nodes/edges/anchors index; finding/coverage ingestion and untested queries |

## Scope, Command, and Ingest Tools (v4.8)

| Tool | Purpose | Description |
|------|---------|-------------|
| `tools/scope_http.py` | Network scope | DNS-resolved, address-pinned client; denies private/reserved/metadata and re-checks redirects |
| `tools/command_policy.py` | Approval | Deterministic 0–100 risk score; argv-prefix allow only on one simple command |
| `tools/scan_ingest.py` | Ingest | nmap XML, nuclei/httpx JSONL, ffuf JSON → typed assets/facts; free text stays inert |
| `tools/traffic_har.py` | Evidence | HAR 1.2 export from an evidence bundle |
| `tools/replay_capture.py` | Evidence | Scope-pinned replay with status/body comparison |

Guides: `docs/RUNTIME_AND_MEMORY.md`, `docs/PROOF_AND_COVERAGE.md`,
`docs/PRE_SUBMISSION_REVIEW.md`, `docs/HARNESS_CHANGE_CONTRACT.md`.

## Existing Tools (v3.2.0)

| Tool | Purpose | Description |
|------|---------|-------------|
| `tools/task_validator.py` | Dispatch | Pre-dispatch task validation (structure, files, sessions, dedup) |
| `tools/result_quality_gate.py` | Verification | Worker result schema validation + state consistency checks |
| `tools/hypothesis_deduplicator.py` | Dedup | Cross-endpoint hypothesis dedup + priority list generation |
| `tools/state_manager.py` | State | Worker slots, workspace recording, session expiry, task timeouts, and atomic state updates |
| `tools/spider_to_mapping_handoff.py` | Handoff | Auto-generate prioritized endpoint list from spider outputs |
| `tools/external_intel.py` | Intel | GitHub dorking, Shodan lookup, CVE checking |
| `tools/multi_target.py` | Multi | Multi-domain target management and cross-target correlation |

## Tool Usage in Workflow

```bash
# Phase 0 — Infrastructure Recon:
./tools/recon/master_recon.sh --target example.com --output-dir engagement/

# After recon completes:
python3 tools/nuclei_runner.sh --targets engagement/recon/subdomains/alive_hosts.txt --mode tech-stack --output-dir engagement/recon/nuclei/
python3 tools/secret_scanner.sh --target example.com --output-dir engagement/recon/secrets/

# After spider completes:
python3 tools/spider_to_mapping_handoff.py

# After mapping batches:
python3 tools/hypothesis_deduplicator.py
python3 tools/chain_automation.py --mapping-dir engagement/mapping/

# Phase 3 OOB Testing:
./tools/interactsh_launcher.sh start --output-dir engagement/oob/
./tools/interactsh_launcher.sh generate --type ssrf --output-dir engagement/oob/
./tools/interactsh_launcher.sh poll --output-dir engagement/oob/ --timeout 60
python3 tools/oob_validator.py --callbacks engagement/oob/oob_callbacks.json --payloads engagement/oob/oob_payloads.json

# Phase 3.5 Exploitation (only on confirmed findings):
./tools/sqlmap_runner.sh --url "https://target.com/api?id=1" --param id --output-dir engagement/findings/sqli_exploit/

# Response comparison:
python3 tools/response_diff.py --mode compare --baseline-valid <valid> --baseline-invalid <invalid> --probe <probe>

# False positive tracking:
python3 tools/fp_database.py add --hypothesis-id HYP-001 --vuln-type idor --confidence LOW --reason "No actual auth bypass"

# Skill contract check:
python3 tools/skill_lint.py skills

# Context and task workspace:
python3 tools/context_audit.py --json
python3 tools/task_workspace.py create --task-id task-001 --task-file tasks/task-001-map-EP-003.md

# Before every dispatch:
python3 tools/task_validator.py tasks/task-NNN-*.md
python3 tools/state_manager.py lock-worker "task-NNN-*.md" --workspace engagement/tasks/task-NNN

# After every Worker result:
python3 tools/state_manager.py unlock-worker
python3 tools/result_quality_gate.py results/result-NNN-*.md

# Session management:
python3 tools/state_manager.py check-sessions

# Multi-target bookkeeping (tracking only; commands are printed serially):
python3 tools/multi_target.py init --targets "api.example.com,admin.example.com"
python3 tools/multi_target.py spider-all --profile engagement/programs/<handle>.json
python3 tools/multi_target.py correlate
```

## Lint and Verification

After making changes to framework files, verify:
- `./setup.sh --status` runs without errors
- `python3 tools/skill_lint.py skills` is reviewed; any failures are either fixed or explicitly waived
- `python3 tools/knowledge_ingest.py` produces valid NDJSON and no secrets/PII markers
- `python3 tools/kb/cli.py verify --json` passes with `failed: 0` (gate fixtures + promoted-store invariants)
- `python3 tools/kb/cli.py status` emits valid JSON and the pinned source commits
- `python3 -c "import json; json.load(open('knowledge/sources/registry.json'))"` validates the source registry
- `python3 -m pytest -q tests` passes the unit and fixture suite (plain `pytest -q` also collects `engagement/tasks/*/artifacts` and can fail on optional imports)
- `python3 -m pytest -q tests/test_quote_check.py tests/test_coverage_ledger.py` verifies the proof and coverage gates
- `python3 -m pytest -q tests/test_pre_submission_review.py` verifies the reviewer battery and self-review guard
- `python3 tools/schema_check.py` validates finding/proof/evidence/oracle/profile/coverage/review-rule schemas
- `python3 tools/evidence/quote_check.py --finding tests/fixtures/bola_confirmed/finding.json --bundle tests/fixtures/bola_confirmed/evidence` returns `passed: true`
- `python3 tools/pre_submission_review.py --report tests/fixtures/bola_confirmed/report.md --rules tests/fixtures/pre_submission/review_rules.json --dry-run` returns 0
- `python3 tools/coverage_ledger.py status --json` reports entries, gaps, and the completeness caveat
- `python3 -m py_compile tools/evidence/quote_check.py tools/coverage_ledger.py tools/pre_submission_review.py` syntax-checks the proof, coverage, and review tools
- `python3 tools/net_policy.py profiles` prints the pacing profiles and defaults
- `python3 tools/trace_index.py stats` reports the trace index state
- `python3 tools/lessons.py list` prints the lesson library (empty until extraction)
- `python3 tools/outcome.py status` prints the current outcome card
- `python3 tools/skill_usage.py summary` reports usage and misses
- `python3 tools/command_policy.py check --command "rm -rf /"` returns exit 3 (deny)
- `python3 tools/traffic_har.py export --bundle tests/fixtures/bola_confirmed/evidence` prints a valid HAR 1.2 document
- `python3 -m py_compile tools/net_policy.py tools/trace_index.py tools/lessons.py tools/outcome.py tools/skill_usage.py tools/scope_http.py tools/command_policy.py tools/scan_ingest.py tools/retest.py tools/traffic_har.py tools/replay_capture.py tools/graph_store.py` syntax-checks the v4.8 tools
- `python3 -m pytest -q tests/test_net_policy.py tests/test_trace_index.py tests/test_lessons.py tests/test_outcome.py tests/test_skill_usage.py tests/test_scope_http.py tests/test_command_policy.py tests/test_scan_ingest.py tests/test_retest.py tests/test_traffic_har.py tests/test_graph_store.py tests/test_execution_budget.py tests/test_prompt_tails.py` verifies the v4.8 layer
- `python3 tools/submission_firewall.py tests/fixtures/bola_confirmed/finding.json --report tests/fixtures/bola_confirmed/report.md --evidence-manifest tests/fixtures/bola_confirmed/evidence/manifest.json --base-dir tests/fixtures/bola_confirmed` returns PASS for the canonical fixture
- `python3 -c "import json; json.load(open('state.json'))"` validates state.json
- `bash -n setup.sh` syntax-checks setup.sh
- `bash -n tools/recon/master_recon.sh` syntax-checks recon orchestrator
- `bash -n tools/nuclei_runner.sh` syntax-checks nuclei runner
- `bash -n tools/interactsh_launcher.sh` syntax-checks OOB harness
- `bash -n tools/secret_scanner.sh` syntax-checks secret scanner
- `bash -n tools/spider/spider.sh` syntax-checks spider.sh
- `bash -n tools/path_fuzzer.sh` syntax-checks path_fuzzer.sh
- `bash -n tools/waf_detect.sh` syntax-checks waf_detect.sh
- `bash -n tools/param_discover.sh` syntax-checks param_discover.sh
- `python3 -m py_compile tools/cdp_browser.py` syntax-checks cdp_browser.py
- `python3 -m py_compile tools/response_diff.py` syntax-checks response_diff.py
- `python3 -m py_compile tools/oob_validator.py` syntax-checks oob_validator.py
- `python3 -m py_compile tools/chain_automation.py` syntax-checks chain_automation.py
- `python3 -m py_compile tools/fp_database.py` syntax-checks fp_database.py
- `python3 -m py_compile tools/context_audit.py tools/task_workspace.py` syntax-checks the context and workspace tools
- `python3 -m pytest -q tests/test_context_audit.py tests/test_task_workspace.py` verifies Point 5 operability
- `python3 -m py_compile tools/task_validator.py` syntax-checks task_validator.py
- `python3 -m py_compile tools/result_quality_gate.py` syntax-checks result_quality_gate.py
- `python3 -m py_compile tools/hypothesis_deduplicator.py` syntax-checks hypothesis_deduplicator.py
- `python3 -m py_compile tools/state_manager.py` syntax-checks state_manager.py
- `python3 -m py_compile tools/spider_to_mapping_handoff.py` syntax-checks spider_to_mapping_handoff.py
- `python3 -m py_compile tools/external_intel.py` syntax-checks external_intel.py
- `python3 -m py_compile tools/multi_target.py` syntax-checks multi_target.py
- `python3 -m py_compile tools/hackerone_client.py` syntax-checks the HackerOne API client
- `python3 -m py_compile tools/target_prompt_builder.py` syntax-checks the target prompt builder
- `python3 -m py_compile tools/js_analyzer.py tools/git_exposure.py tools/git_history_scan.py tools/key_validator.py tools/tool_matrix.py tools/security_patterns.py` syntax-checks the new analysis tools
- `python3 -m py_compile tools/recon/passive_urls.py` syntax-checks passive URL collection
- `python3 tools/tool_matrix.py --json` reports the installed tool matrix
- `python3 tools/mcp/hackerone_mcp.py --self-test` lists the local HackerOne MCP tools
- `python3 tools/target_prompt_builder.py --bundle tests/fixtures/hackerone/program_bundle.json --summary-only` validates the bundle/profile path without writing
- `python3 tools/state_manager.py status` verifies state.json schema
