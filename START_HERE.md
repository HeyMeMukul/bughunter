# Start here

Welcome to **Bughunter** — the open-source Lead/Worker security testing framework.

Use it for authorized pentests, internal AppSec assessments and bug bounty programs. This file gets you from "just cloned" to "first bounded task dispatched" without reading every internal doc. Time: about 20 minutes, plus tool installation.

**License:** MIT. No seats, no license keys, no checkout.

---

## What you have

- **58 skills** — methodology, oracles and negative-result rules per vulnerability class.
- **77 tools** — recon, spider, mapping, testing, evidence and reporting.
- **8 MCP servers** — Playwright, Obscura, Burp, GitHub, Brave, HackerOne, memory, sequential-thinking.
- **7 phases** — recon → spider → map → test → validate → report, with chain synthesis across them.
- **Harness adapters** — opencode (native), Claude Code, Codex CLI, Gemini CLI, Cursor, Aider.
- **Proof layer** — scope guard, proof oracles, evidence manifests, clean replay, novelty review, report firewall.

---

## 1. Install (15 minutes)

Full details and platform-specific commands: [`docs/INSTALL.md`](docs/INSTALL.md).  
Hosted setup guide: https://heymemukul.github.io/bughunter-site/setup.html

Minimum:

```bash
sudo apt install -y curl jq git python3 python3-pip nodejs npm golang-go nmap docker.io google-chrome-stable
python3 -m pip install --user websockets

git clone https://github.com/HeyMeMukul/bughunter.git
cd bughunter
./install.sh

cp config/creds.example.sh engagement/.creds.sh
chmod 600 engagement/.creds.sh
$EDITOR engagement/.creds.sh        # H1_API_USERNAME, H1_API_TOKEN, GITHUB_PERSONAL_ACCESS_TOKEN, BRAVE_API_KEY
source engagement/.creds.sh

./setup.sh --preflight
```

Green preflight = ready. Optional missing tools are warnings, not failures.

Full credential walkthrough: [`docs/CREDENTIALS.md`](docs/CREDENTIALS.md).

---

## 2. First engagement (5 minutes)

```bash
./setup.sh "https://target.example" "program-handle"
```

This creates `state.json`, prepares directories and launches two Chrome sessions:

- **9222** — attacker test account
- **9223** — victim test account

Log in manually in both. Use program-approved test identities, never your personal account.

Then start your harness in the repo root and generate scope:

```text
/target <program-handle>
```

Review the in-scope assets, exclusions, wildcards and rate limit. **Do not test until you confirm the scope.**

---

## 3. First task (5 minutes)

```text
Read state.json and the phase indexes. Dispatch the next bounded task set.
```

The Lead will:

1. read the scope and state,
2. write a task file with a scope hash, request cap, deadline and stop condition,
3. validate it,
4. hand it to a Worker,
5. read the typed result and update state.

You supervise. You do not paste raw HTTP into the Lead's context.

---

## The operating contract

| Role | Does | Never does |
|------|------|------------|
| **Lead** | Plan, validate, dispatch, synthesize, write reports | Touch the target |
| **Worker** | Execute one bounded task, capture evidence, return JSON | Change the plan or expand scope |

State lives in `state.json`. A task lives in `tasks/`. A result lives in `results/`. If it is not in those files, it did not happen.

---

## Pick your harness

| Harness | Install |
|---------|---------|
| opencode | Native. `opencode` in the repo root. |
| Claude Code | `cp integrations/claude-code/.mcp.json .mcp.json` + agents/commands. See `integrations/README.md` and [`docs/HARNESSES.md`](docs/HARNESSES.md). |
| Codex CLI | `cp integrations/codex/config.toml.example ~/.codex/config.toml`, edit, then `codex`. |
| Gemini CLI | `cp integrations/gemini/settings.json .gemini/settings.json`, then `gemini`. |
| Cursor | `cp integrations/cursor/mcp.json .cursor/mcp.json` and the rule in `integrations/cursor/rules/`. |
| Aider | `cp integrations/aider/CONVENTIONS.md .` and `cp integrations/aider/.aider.conf.yml .`, then `aider`. |

Only opencode is the reference implementation. Claude Code is the second-best-supported. The rest are contract-compatible; test before relying on them.

---

## What to read next

1. [`AGENTS.md`](AGENTS.md) — the full operating rules.
2. [`docs/CREDENTIALS.md`](docs/CREDENTIALS.md) — every key and its scope.
3. [`docs/INSTALL.md`](docs/INSTALL.md) — troubleshooting matrix.
4. The skill for your current phase under `skills/`.
5. [`phases/PHASE_ARCHITECTURE.md`](phases/PHASE_ARCHITECTURE.md) — how phases hand off.

Do not read everything. Read the phase you are in.

---

## Safety rules

1. **Authorization is yours.** The framework enforces scope; it cannot grant permission.
2. **No wildcard guessing.** A wildcard is acknowledged explicitly, not assumed.
3. **Stop at the request cap.** More requests is not more depth.
4. **No production data.** Use test accounts and non-destructive proofs.
5. **No third-party systems.** Redirects, CDNs and shared hosts are not scope.
6. **Report only what you can replay.** The report firewall is the final authority.

If a task feels out of scope, stop and ask. That is always the correct answer.

---

## Support

- **Setup issues:** open an issue at https://github.com/HeyMeMukul/bughunter/issues with the preflight output, OS and harness.
- **Security issue in the framework:** use GitHub private vulnerability reporting. See [`SECURITY.md`](SECURITY.md).
- **Ideas and questions:** open an issue or a discussion.

Redact tokens, cookies and target data before posting anything.

---

## Contributing

Read [`CONTRIBUTING.md`](CONTRIBUTING.md). Skills, tests, harness adapters and documentation are welcome. Run the tests before a pull request.

If Bughunter saves you time, star the repo. It helps other security researchers find it.

---

## License

MIT. Free to use, modify and distribute, including commercial use. Authorized testing only.
