# Credentials and API keys

Everything secret lives in **one file**: `engagement/.creds.sh`. Nothing else in the framework stores a credential.

- The file is git-ignored.
- `setup.sh` enforces mode `0600` on every run.
- The release builder refuses to include it.
- The HackerOne client and the local MCP parse it directly; the GitHub container reads the exported environment.

---

## The file

```bash
cp config/creds.example.sh engagement/.creds.sh
chmod 600 engagement/.creds.sh
$EDITOR engagement/.creds.sh
source engagement/.creds.sh
```

Format:

```bash
export H1_API_USERNAME="your-handle"
export H1_API_TOKEN="..."
```

`export` matters. The GitHub MCP container receives the variable from the launching shell, not from the file. If you only write the file and never `source` it, the container exits with an auth error.

Verify without printing secrets:

```bash
source engagement/.creds.sh
for v in H1_API_USERNAME H1_API_TOKEN GITHUB_PERSONAL_ACCESS_TOKEN BRAVE_API_KEY; do
  printf '%-32s %s\n' "$v" "$([ -n "${!v}" ] && echo set || echo MISSING)"
done
```

---

## Required

### `H1_API_USERNAME` + `H1_API_TOKEN`

| | |
|---|---|
| **Used by** | `tools/hackerone_client.py`, `tools/mcp/hackerone_mcp.py`, `/target`, scope fetch, hacktivity, own reports |
| **Where** | hackerone.com → your avatar → **Settings** → **API Token** |
| **Username** | Your HackerOne handle, not your email |
| **Cost** | Free |
| **Scope** | Read-only. The token inherits your visibility; it cannot see other researchers' private reports |
| **Rotation** | Regenerate in the same screen; old token dies immediately |

Walkthrough:

1. Log in at `hackerone.com`.
2. Avatar menu → **Settings**.
3. Left nav → **API Token**.
4. Create/rotate the token. Copy it once; it is not shown again.
5. Put the handle in `H1_API_USERNAME` and the token in `H1_API_TOKEN`.
6. `source engagement/.creds.sh` and run:

```bash
python3 tools/mcp/hackerone_mcp.py --self-test
```

If this fails: the token is wrong, expired, or pasted with whitespace. Regenerate rather than debugging the old one.

**What breaks without it:** `/target` cannot fetch policy or structured scope. You can still work from a manually written `target_prompt.md`, but you lose machine-checked scope decisions and policy freshness. That is a core safety feature — do not skip it casually.

**Rate limits:** the API is rate-limited per user. The client is read-only and backs off. Do not loop program fetches.

---

### `GITHUB_PERSONAL_ACCESS_TOKEN`

| | |
|---|---|
| **Used by** | `github` MCP container (code search, repo metadata, secret discovery) |
| **Where** | github.com → Settings → Developer settings → **Fine-grained tokens** |
| **Cost** | Free |
| **Required scopes** | **Public repositories: read-only.** No write, no admin, no org access |
| **Rotation** | Set a 90-day expiry; rotate on schedule |

Walkthrough:

1. GitHub → Settings → Developer settings → Personal access tokens → **Fine-grained tokens** → Generate new token.
2. Name it `bughunter-readonly`.
3. Expiration: 90 days.
4. Repository access: **Public repositories (read-only)**.
5. Permissions: leave everything at no access except **Metadata: read** (required by default). Code search works on public repos with public read access.
6. Generate, copy once, set `GITHUB_PERSONAL_ACCESS_TOKEN`.

The framework also accepts `GITHUB_TOKEN` in several scripts. Set both if you use the shell scanners:

```bash
export GITHUB_TOKEN="$GITHUB_PERSONAL_ACCESS_TOKEN"
```

**What breaks without it:** the GitHub MCP container cannot start. You lose GitHub dorking, leaked-secret discovery and repository endpoint mining. Everything else runs.

**Do not** create a classic token with `repo`, `admin:org` or `delete_repo`. The MCP is launched with `--read-only`, but least privilege is still your job.

---

### `BRAVE_API_KEY`

| | |
|---|---|
| **Used by** | `brave-search` MCP (dorking, subdomain discovery, leaked data) |
| **Where** | brave.com/search/api → dashboard → API keys |
| **Cost** | Free tier (roughly 2,000 queries/month, 1 req/s). A card is required; check current terms |
| **Scope** | Search only |
| **Rotation** | Regenerate in the dashboard |

Walkthrough:

1. Create a Brave Search API account.
2. Subscribe to the free **Data for AI** / Search plan.
3. Copy the key into `BRAVE_API_KEY`.
4. Restart the harness so the MCP picks it up.

**What breaks without it:** the `brave-search` MCP fails; the dorking skill is unavailable. Passive URL collection still works.

**Cost trap:** the free tier is per month, not per day. A broad dorking run can exhaust it. The framework's `net_policy.py` paces MCP-independent tools; the Brave MCP has its own limits.

---

## Optional

### `SHODAN_API_KEY`

| | |
|---|---|
| **Used by** | `tools/external_intel.py` (service/banner intel) |
| **Where** | account.shodan.io → API key |
| **Cost** | Free tier is limited; paid plans for query credits |
| **What breaks** | External intel lookups are skipped |

Use it for exposed-service context, not for scanning. The framework never uses Shodan to expand scope.

### `ATTACKER_EMAIL` / `ATTACKER_PASSWORD` / `VICTIM_EMAIL` / `VICTIM_PASSWORD`

Optional convenience for autofilling the two browser sessions.

- Prefer manual login with a password manager.
- Prefer MFA everywhere.
- Never use a personal or production account.
- Use a program-approved alias (for HackerOne programs, `@wearehackerone.com` where offered).

If these are absent, nothing breaks. You log in by hand.

### `TWILIO_ACCOUNT_SID` / `TWILIO_AUTH_TOKEN`

Only for programs that require SMS verification during account creation. Add them **per engagement**, use a dedicated Twilio sub-account with a hard spend limit, and remove them when the engagement ends. They are not part of a normal install.

---

## Per-engagement vs global

| Global (keep in `.creds.sh`) | Per-engagement (add, then remove) |
|------------------------------|-----------------------------------|
| H1 API token | Target test-account passwords |
| GitHub PAT | Twilio credentials |
| Brave key | Program-specific API keys found during recon |
| Shodan key | Client-provided VPN or proxy credentials |

Rotate global keys on a schedule (90 days is reasonable). Rotate anything that touched a client environment at engagement close.

---

## Team use

- **Never share a personal HackerOne token.** Each operator uses their own; the API reflects personal visibility and audit.
- A GitHub fine-grained token can be scoped to a single public-read purpose and shared, but per-operator tokens are better.
- Use 1Password, Doppler, SOPS or your OS keychain to distribute values; never Slack, Discord or email.
- In CI, inject secrets as masked environment variables; never write them to disk.
- For a team repo, add `engagement/.creds.sh` to `.gitignore` (already done) and verify with `git check-ignore -v engagement/.creds.sh`.

---

## Security rules

1. `chmod 600` always. The preflight fails otherwise.
2. Never commit, screenshot or paste a token into a report.
3. Redact before sharing logs:

```bash
python3 tools/evidence/redact.py --help   # redaction helpers
```

4. If a token leaks:
   - HackerOne: regenerate immediately; review program activity.
   - GitHub: revoke the token; review audit log and recent code searches.
   - Brave/Shodan: rotate; check quota usage.
5. Do not store tokens in shell history. Prefix commands with a space or use `read -s`:

```bash
read -rs H1_API_TOKEN && export H1_API_TOKEN
```

6. Do not put credentials in the model context. If a task needs a secret, pass an environment variable to a tool; never paste the value into a prompt.

---

## Common mistakes

| Mistake | Result | Fix |
|---------|--------|-----|
| Wrote the file but never `source`d it | GitHub MCP exits; H1 works from file | `source engagement/.creds.sh` |
| Used email instead of H1 handle | 401 | Use the handle |
| Classic GitHub token with `repo` scope | Over-privileged | Replace with fine-grained public read |
| Token has trailing newline/space | 401 | Re-copy, no quotes inside the value |
| Shared a personal H1 token with a teammate | Wrong visibility, audit confusion | Each operator uses their own |
| Committed `.creds.sh` once | Secret is in git history forever | Rotate every key, rewrite history if the repo is shared |
| Used a personal email for test accounts | Attribution and safety risk | Dedicated test identity / program alias |

---

## Verification checklist

- [ ] `engagement/.creds.sh` exists and is mode `600`.
- [ ] `git check-ignore engagement/.creds.sh` returns the path.
- [ ] `H1_API_USERNAME` is a handle, not an email.
- [ ] `python3 tools/mcp/hackerone_mcp.py --self-test` passes.
- [ ] GitHub token is fine-grained, public-read, with an expiry.
- [ ] Brave key is on the free plan or a plan you understand.
- [ ] `./setup.sh --preflight` reports zero credential errors.
- [ ] No token appears in `git log -p` (run the release builder's secret scan).
