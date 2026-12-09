# Install guide

This is the canonical installation guide for the open-source project. The hosted version is at https://heymemukul.github.io/bughunter-site/setup.html.

**Time:** 15–30 minutes on a fresh Ubuntu/Kali box, 30–45 on macOS or WSL2.
**Outcome:** `./setup.sh --preflight` reports zero errors and a test engagement can be initialized.

---

## 0. Before you start

You need:

| Thing | Why | Free path |
|-------|-----|-----------|
| A supported OS | Bash, Chrome, Python, Docker | Ubuntu 22.04+, Kali, macOS 13+, WSL2 |
| Python 3.11+ | Framework tools | System package |
| Node 20+ | Playwright and two MCP servers | nvm or system package |
| Go 1.22+ | ProjectDiscovery tools | Only needed for recon/spider |
| Docker | GitHub MCP container | Optional if you skip GitHub MCP |
| Model access | Lead + Worker | Any provider your harness supports |
| HackerOne account | Program policy and scope | Free |
| GitHub account | Code/secret search via MCP | Free |
| Brave Search API key | Dorking | Free tier (card required) |

**Reference platform:** Ubuntu 22.04/24.04. macOS and WSL2 are documented and supported, but Ubuntu is what the release is tested on. If you hit a platform-specific issue, send the preflight output.

---

## 1. Base system

### Ubuntu / Kali / Debian

```bash
sudo apt update
sudo apt install -y \
  curl jq git unzip ca-certificates gnupg lsb-release \
  python3 python3-pip python3-venv \
  nodejs npm \
  golang-go \
  nmap \
  docker.io docker-compose-v2
```

Chrome:

```bash
wget -qO- https://dl.google.com/linux/linux_signing_key.pub \
  | sudo gpg --dearmor -o /usr/share/keyrings/google-chrome.gpg
echo "deb [arch=amd64 signed-by=/usr/share/keyrings/google-chrome.gpg] http://dl.google.com/linux/chrome/deb/ stable main" \
  | sudo tee /etc/apt/sources.list.d/google-chrome.list
sudo apt update && sudo apt install -y google-chrome-stable
```

Docker group (log out and back in afterwards):

```bash
sudo usermod -aG docker "$USER"
```

Python dependency for CDP:

```bash
python3 -m pip install --user websockets
```

> Debian/Kali may need `--break-system-packages` on pip. Prefer a virtualenv if you use one for everything else.

### macOS

```bash
brew install python@3.12 node go jq nmap docker
brew install --cask google-chrome
python3 -m pip install --user websockets
```

Docker Desktop must be running before the GitHub MCP server starts. Increase its memory to at least 4 GB.

### WSL2

1. Install Ubuntu 22.04 from the Store.
2. Run the Ubuntu block.
3. Either install Chrome inside WSL (the Ubuntu block works) or expose the Windows Chrome CDP ports to WSL and set a firewall rule for 9222/9223.
4. Keep the repository inside the Linux filesystem (`~/bughunter`), not `/mnt/c/...`. File permissions, symlinks and performance all degrade on the Windows mount.

### Arch / Fedora (community-supported)

Install equivalents: `python nodejs npm go jq nmap docker google-chrome` (AUR for Chrome on Arch), then continue. Report issues; these are not in the tested matrix yet.

---

## 2. External security testing tools

The framework orchestrates these; they are not bundled. The fast path:

```bash
./install.sh            # user-space Go/Python tools; never runs sudo
./install.sh --dry-run  # show what it would install
```

If you prefer to install by hand, use the blocks below.

```bash
# Go binaries — add $(go env GOPATH)/bin to PATH
export PATH="$PATH:$(go env GOPATH)/bin"

go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install github.com/projectdiscovery/httpx/cmd/httpx@latest
go install github.com/projectdiscovery/katana/cmd/katana@latest
go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
go install github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest
go install github.com/ffuf/ffuf/v2@latest
go install github.com/lc/gau/v2/cmd/gau@latest
go install github.com/tomnomnom/waybackurls@latest
go install github.com/hahwul/dalfox/v2@latest
```

```bash
# Python / standalone
python3 -m pip install --user sqlmap

curl -sSfL https://raw.githubusercontent.com/trufflesecurity/trufflehog/main/scripts/install.sh \
  | sh -s -- -b "$HOME/.local/bin"
curl -sSfL https://raw.githubusercontent.com/gitleaks/gitleaks/master/scripts/install.sh \
  | sh -s -- -b "$HOME/.local/bin"
```

Persist PATH in `~/.bashrc` / `~/.zshrc`:

```bash
export PATH="$PATH:$(go env GOPATH)/bin:$HOME/.local/bin"
```

Then verify:

```bash
python3 tools/tool_matrix.py
```

### What each tool unlocks

| Tool | Phase | Missing consequence |
|------|-------|---------------------|
| `subfinder` | 0 | Wildcard coverage drops; passive URL sources still work |
| `httpx` | 0 | Live-host ranking and tech probing unavailable |
| `katana` | 1 | Bundled crawler fallback, lower JS coverage |
| `nuclei` | 1/3 | Tech-stack exposure templates skipped |
| `ffuf` | 1 | Path/param discovery degrades |
| `gau`, `waybackurls` | 1 | Historical URL inventory lost |
| `dalfox` | 3 | XSS verification becomes manual |
| `interactsh-client` | 3 | **OOB-first testing blocked** — install this |
| `sqlmap` | 3.5 | Confirmed SQLi exploitation becomes manual |
| `trufflehog`, `gitleaks` | 1/3 | Secret scanning falls back to regex |
| `nmap` | 0 | Port/service inventory unavailable |

---

## 3. Browsers

### Dual Chrome sessions

`setup.sh` launches two persistent profiles:

| Port | Role | Use |
|------|------|-----|
| 9222 | Attacker | The identity that attempts the action |
| 9223 | Victim | The identity that must not be affected |

Log in manually in both. Use dedicated test accounts. Where the program supports it, use a `@wearehackerone.com` alias and never your personal identity.

The launcher only adds `--ozone-platform=wayland` when `XDG_SESSION_TYPE=wayland`. On X11 it starts normally.

### Obscura (optional)

```bash
python3 tools/obscura.py install
python3 tools/obscura.py doctor
```

Pinned binary, not shipped in the archive. Use it for fingerprint-sensitive targets and as an independent second engine.

### Burp Suite (optional)

1. Burp Suite Pro + the MCP extension.
2. MCP server on `127.0.0.1:9876` over SSE.
3. Leave it running.

Without Burp you lose Collaborator and Intruder automation. Everything else runs.

---

## 4. MCP servers

Eight servers are declared for you. Six are local and start automatically; two need credentials.

| Server | Needs | Failure symptom |
|--------|-------|-----------------|
| playwright | Node + browser | Browser tools absent |
| obscura | `tools/obscura.py install` | Stealth tools absent |
| burp | Burp running on 9876 | `ECONNREFUSED` |
| github | `GITHUB_PERSONAL_ACCESS_TOKEN` + Docker | Container exits |
| brave-search | `BRAVE_API_KEY` | Dorking tools absent |
| hackerone | `H1_API_USERNAME` + `H1_API_TOKEN` | 401 on program fetch |
| memory | none | Local graph unavailable |
| sequential-thinking | none | Reasoning tool unavailable |

Pre-pull the pinned container:

```bash
docker pull ghcr.io/github/github-mcp-server:v2.3.0
```

Self-test the local HackerOne server:

```bash
python3 tools/mcp/hackerone_mcp.py --self-test
```

MCP versions are pinned deliberately. Do not replace a pinned version with `@latest`; the preflight rejects it because a registry change would alter code running inside your agent session.

Harness-specific MCP config files live in `integrations/`:

- Claude Code → `.mcp.json`
- Codex CLI → `~/.codex/config.toml`
- Gemini CLI → `.gemini/settings.json`
- Cursor → `.cursor/mcp.json`

---

## 5. Credentials

```bash
cp config/creds.example.sh engagement/.creds.sh
chmod 600 engagement/.creds.sh
$EDITOR engagement/.creds.sh
source engagement/.creds.sh
```

Full walkthrough, scopes and rotation: `03-CREDENTIALS.md`.

Minimum viable set:

```bash
export H1_API_USERNAME="your-h1-handle"
export H1_API_TOKEN="your-h1-api-token"
export GITHUB_PERSONAL_ACCESS_TOKEN="github_pat_..."
export BRAVE_API_KEY="..."
```

Optional: `SHODAN_API_KEY`, `ATTACKER_EMAIL`, `ATTACKER_PASSWORD`, `VICTIM_EMAIL`, `VICTIM_PASSWORD`.

Never commit this file. It is git-ignored and the preflight enforces `0600`.

---

## 6. Install the framework

### Public repository (recommended)

```bash
git clone https://github.com/HeyMeMukul/bughunter.git
cd bughunter
cp config/creds.example.sh engagement/.creds.sh
chmod 600 engagement/.creds.sh
./setup.sh --preflight
```

### Release archive

```bash
sha256sum -c SHA256SUMS
tar -xzf bughunter-v4.7.0.tar.gz
cd bughunter-v4.7.0
cp config/creds.example.sh engagement/.creds.sh
chmod 600 engagement/.creds.sh
./setup.sh --preflight
```

> Your archive checksum file may be named `SHA256SUMS`. Both forms are supported by `sha256sum -c`.

---

## 7. First engagement

```bash
./setup.sh "https://target.example" "program-handle"
```

Then:

1. Log in to attacker (`:9222`) and victim (`:9223`).
2. Start your harness in the repo root.
3. Generate scope: `/target <handle>` (opencode) or the equivalent adapter command.
4. Review policy, in-scope assets, exclusions, wildcards. Confirm before any traffic.
5. Dispatch:

```text
Read state.json and the phase indexes. Dispatch the next bounded task set.
```

The Lead validates a task, records a scope hash and request cap, and hands it to a Worker.

---

## 8. Verify the install

```bash
./setup.sh --preflight
python3 tools/tool_matrix.py
python3 -m pytest -q tests
python3 tools/schema_check.py
python3 tools/kb/cli.py verify --json
```

| Command | Passing looks like |
|---------|--------------------|
| `--preflight` | `errors: 0`; warnings about optional tools are fine |
| `tool_matrix.py` | Installed/missing table; missing optional is fine |
| `pytest` | All tests pass (a few skips are normal) |
| `schema_check.py` | `ok` for every schema |
| `kb verify` | `failed: 0` |

---

## 9. Upgrade

```bash
git fetch --tags
git checkout v4.8.0        # or the tag you were given
./setup.sh --preflight
```

Engagement data lives outside the tracked release paths, so upgrades do not touch `engagement/`, `state.json` or `results/`. Read `CHANGELOG.md` before jumping versions; schema changes are called out.

Archive users: extract the new version to a new directory, copy `engagement/` and `state.json` across, then run the preflight.

---

## 10. Uninstall

```bash
# stop browsers
pkill -f "remote-debugging-port=9222"
pkill -f "remote-debugging-port=9223"

# optional: remove Docker image
docker rmi ghcr.io/github/github-mcp-server:v2.3.0

# remove the framework
rm -rf ~/bughunter
```

Your engagement data is inside the repo directory. Export anything you need first.

---

## 11. Air-gapped / offline

The framework itself runs offline. What breaks:

- MCP servers fetched via `npx` on first run (pre-warm the npm cache).
- The GitHub MCP Docker image (pre-pull it).
- Brave Search, GitHub code search, Shodan (network).
- HackerOne policy fetch (use a manually written `target_prompt.md`).
- Model calls (run a local model server and point the harness at it).

Pre-warm:

```bash
npx -y @playwright/mcp@0.0.86 --help
npx -y @modelcontextprotocol/server-memory@2.2.1 --help
npx -y @modelcontextprotocol/server-sequential-thinking@2.2.0 --help
npx -y @modelcontextprotocol/server-brave-search@0.6.2 --help
docker pull ghcr.io/github/github-mcp-server:v2.3.0
```

---

## 12. Cost expectations

| Item | Typical | Notes |
|------|---------|-------|
| Model usage | $3–$20 per hunting day | Depends on provider, context size, number of workers |
| Burp Pro | $475+/year | Optional |
| Brave API | $0 | Free tier, card required |
| Shodan | $0–$49/mo | Optional |
| VPS (optional) | $5–$20/mo | Only if you do not hunt from your own machine |
| HackerOne | $0 | Free for hunters |

A cheap mode exists: one worker slot, smaller context, no screenshot-heavy passes. See `docs/ARCHITECTURE_LIMITS.md`.

---

## 13. Troubleshooting matrix

| Symptom | Likely cause | Fix |
|---------|--------------|-----|
| `opencode: command not found` | Harness not installed | Install your harness; opencode is no longer required by the preflight |
| `docker: permission denied` | Not in docker group | `sudo usermod -aG docker $USER`, re-login |
| GitHub MCP exits immediately | Token unset in the launching shell | `source engagement/.creds.sh` before starting the harness |
| HackerOne 401 | Wrong token / expired | Regenerate under Settings → API Token |
| `creds.sh is mode 0o644` | Permissions | `chmod 600 engagement/.creds.sh` |
| Playwright cannot download browser | Proxy / disk | Set `HTTPS_PROXY`; free disk space |
| Chrome 9222 not reachable | Stale process or X11 flag | `pkill -f 9222`; the launcher now detects Wayland |
| `interactsh-client` missing | Go bin not on PATH | Add `$(go env GOPATH)/bin` |
| Preflight rejects an MCP | Unpinned `@latest` | Pin an exact version |
| Tests fail on `jsonschema` | Dev deps missing | `pip install -r requirements-dev.txt` |
| `npx` hangs | npm registry blocked | Configure a mirror or pre-install globally |

If none of this helps, open an issue at https://github.com/HeyMeMukul/bughunter/issues with the `./setup.sh --preflight` output, OS, harness and the exact failing command. Redact tokens.
