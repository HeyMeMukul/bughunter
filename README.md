# Bughunter — open-source AI security testing framework

> Lead / Worker autonomous security testing. 7 phases. 58 skills. 77 tools. OOB-first. Chain-aware. Context-disciplined. MIT licensed.

[![tests](https://github.com/HeyMeMukul/bughunter/actions/workflows/test.yml/badge.svg)](https://github.com/HeyMeMukul/bughunter/actions/workflows/test.yml)
[![license](https://img.shields.io/badge/license-MIT-c8ff4d)](LICENSE)
[![python](https://img.shields.io/badge/python-3.11%2B-blue)](https://www.python.org/)
[![live site](https://img.shields.io/badge/website-live-c8ff4d)](https://heymemukul.github.io/bughunter-site/)
[![stars](https://img.shields.io/github/stars/HeyMeMukul/bughunter?style=flat-square)](https://github.com/HeyMeMukul/bughunter)

**Bughunter** is a free, open-source framework for authorized security testing. It supports authorized pentests, internal AppSec assessments and bug bounty programs. One **Lead** session plans, validates and synthesizes. Bounded **Workers** execute one task at a time and return typed evidence. The Lead never probes; Workers never plan.

**Site:** https://heymemukul.github.io/bughunter-site/  
**Docs:** https://heymemukul.github.io/bughunter-site/docs.html

![Bughunter — SECURITY TESTING OPERATOR](docs/assets/hero.png)

---

## Why Bughunter

AI agents are confident. Most are not correct. A single agent will burn context on raw HTTP, forget the scope, and turn a hunch into a "finding". Bughunter is built around the hard part:

- **Scope before speed.** Every task carries a scope hash, a request cap, a rate limit, a deadline and a stop condition.
- **Proof before prose.** A proof oracle and a hashed evidence manifest, or it is not a finding.
- **Coverage before conclusions.** A negative verdict states what was tested, what was not, and why.
- **Separation of roles.** The Lead plans and reviews. The Worker executes one bounded task. Neither does the other's job.
- **A report firewall.** Eleven fail-closed gates sit between a hypothesis and a report.

It is not a scanner and not a chat wrapper. It orchestrates tools you already use — ProjectDiscovery, ffuf, interactsh, sqlmap, Playwright, Burp, GitHub, HackerOne — and adds scope discipline, proof oracles, immutable evidence, clean replay and a report firewall.

---

## Quick start

```bash
git clone https://github.com/HeyMeMukul/bughunter.git
cd bughunter

# install user-space Go/Python tools (never runs sudo)
./install.sh

# credentials
cp config/creds.example.sh engagement/.creds.sh
chmod 600 engagement/.creds.sh
$EDITOR engagement/.creds.sh
source engagement/.creds.sh

# verify
./setup.sh --preflight
```

Full platform-specific instructions: [`docs/INSTALL.md`](docs/INSTALL.md).  
Credentials and API scopes: [`docs/CREDENTIALS.md`](docs/CREDENTIALS.md).  
Harness adapters: [`docs/HARNESSES.md`](docs/HARNESSES.md).

### First engagement

```bash
./setup.sh "https://target.example" "program-handle"
# log in to both Chrome sessions: 9222 attacker, 9223 victim
opencode
```

Then, inside the Lead session:

```text
/target program-handle
Read state.json and the phase indexes. Dispatch the next bounded task set.
```

Review the program policy, in-scope assets, exclusions, wildcards and rate limits before any traffic. The framework enforces scope; it cannot grant authorization.

---

## What's inside

| Part | Count | What it does |
|------|-------|--------------|
| Skills | 58 | Methodology, oracles and negative-result rules per vulnerability class |
| Tools | 77 | Recon, spider, mapping, testing, evidence, coverage and reporting |
| MCP servers | 8 | Playwright, Obscura, Burp, GitHub, Brave, HackerOne, memory, sequential thinking |
| Phases | 7 | Recon, spider, map, test, validate, report, chain |
| Harness adapters | 6 | opencode, Claude Code, Codex CLI, Gemini CLI, Cursor, Aider / AGENTS.md |

### The seven phases

1. **Recon** — subdomains, ports, technology, cloud, email surface.
2. **Spider** — routes, parameters, JavaScript endpoints, WAF behaviour.
3. **Map** — auth model, object inventory, business logic, impact floor.
4. **Test** — one falsifiable hypothesis, one named oracle, OOB first.
5. **Validate** — fresh session, clean replay, revert verified.
6. **Report** — verbatim quotes, novelty review, coverage ledger, report firewall.
7. **Chain** — compose primitives into the impact nobody else saw.

### The proof layer

Scope guard · rate limit · auth boundary · proof oracle · evidence manifest · quote check · clean replay · novelty review · coverage ledger · pre-report review · report firewall.

An oracle result and an evidence manifest are mandatory. Model confidence is not evidence.

---

## Supported harnesses

| Harness | Entry | Worker |
|---------|-------|--------|
| opencode | `opencode.json` | Native subagents |
| Claude Code | `CLAUDE.md` | Task tool + `.claude/agents` |
| Codex CLI | `AGENTS.md` | Second bounded process |
| Gemini CLI | `GEMINI.md` | Second bounded process |
| Cursor | `.cursor/rules` | Background agent |
| Aider / AGENTS.md | `CONVENTIONS.md` | Sequential handoff |

Only opencode is the reference implementation. Claude Code is the second-best-supported. The rest are contract-compatible; test before relying on them.

---

## Documentation

- [Install guide](docs/INSTALL.md) — Linux, macOS, WSL2, external tools, troubleshooting.
- [Credentials](docs/CREDENTIALS.md) — HackerOne, GitHub, Brave, Shodan, least privilege.
- [Harnesses](docs/HARNESSES.md) — six runtimes, MCP config, sequential worker pattern.
- [Architecture limits](docs/ARCHITECTURE_LIMITS.md) — context, worker slots, model cost.
- [Proof and coverage](docs/PROOF_AND_COVERAGE.md) — oracles, evidence, replay, firewall.
- [Runtime and memory](docs/RUNTIME_AND_MEMORY.md) — pacing, traces, lessons, outcome cards.
- [Private workspaces](docs/PRIVATE_WORKSPACES.md) — keep engagement data and credentials out of the public repo.
- [REA default](docs/REA_DEFAULT.md) — JavaScript, browser and bundle analysis.
- [Site documentation](https://heymemukul.github.io/bughunter-site/docs.html) — hosted overview.

---

## Safety and authorized use

Bughunter is for **authorized security testing only**. Test systems you own or have explicit written permission to test. Follow the target's scope, exclusions, rate limits and disclosure rules.

The framework enforces scope at the tool layer. It does not grant authorization. The operator remains responsible for their actions and for complying with program policy and local law.

Read [`license.html`](https://heymemukul.github.io/bughunter-site/license.html) and [`SECURITY.md`](SECURITY.md).

Working on a live engagement? Keep target data in a private workspace. See [`docs/PRIVATE_WORKSPACES.md`](docs/PRIVATE_WORKSPACES.md) and enable the pre-commit guard with `git config core.hooksPath .githooks`.

---

## Contributing

Bug reports, skills, tests, harness adapters and documentation are welcome.

1. Read [`CONTRIBUTING.md`](CONTRIBUTING.md) and [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md).
2. Open an issue before a large change.
3. Run the checks below before a pull request.

```bash
python3 -m pytest -q tests
python3 tools/schema_check.py
python3 tools/kb/cli.py verify --json
bash -n setup.sh
```

Never include real target data, credentials, client evidence or personal information in an issue, test fixture or example file.

If Bughunter saves you time, star the repo. It helps other security researchers find it.

---

## License

MIT. Free to use, modify and distribute, including commercial use. See [`LICENSE`](LICENSE).

Authorized testing only. Not affiliated with HackerOne, Burp Suite, Anthropic, OpenAI, Google, GitHub or Brave.

---

**Author:** [Mukul Joshi](https://github.com/HeyMeMukul)
