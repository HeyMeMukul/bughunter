# Obscura Browser Integration

Obscura is an open-source Rust headless browser (V8 JavaScript, native rendering,
Playwright/Puppeteer-compatible CDP, MCP server, optional stealth transport).
This framework pins **v0.2.8** and the **stealth** Linux archive, which includes
rendering and stealth in one binary. Upstream: <https://github.com/h4ckf0r0day/obscura>.

Obscura is a **transport, not authorization**. It does not replace
`scope_guard`, `scope_http`, the operator gates, or the program's required
headers. A URL being renderable does not make it in scope.

## What is installed

| Item | Path |
|---|---|
| Manager | `tools/obscura.py` |
| Binary | `tools/obscura/bin/obscura` (gitignored) |
| Worker | `tools/obscura/bin/obscura-worker` (gitignored) |
| Pinned metadata | `tools/obscura/version.json` (generated, gitignored) |
| Downloads | `tools/obscura/downloads/` (gitignored) |
| Runtime | `/tmp/opencode/obscura/` (PID/ready/log/storage) |
| MCP entry | `opencode.json:mcp.obscura` → `python3 tools/obscura.py mcp --stealth` |

The installer verifies the release SHA-256 before extracting. The pinned
`v0.2.8` stealth x86_64 archive digest is
`d0238212da6f6951928826c992071d0cf77f6fd6f7061899758799dbbd25c245`.

## Install / verify

```bash
python3 tools/obscura.py install          # pinned stealth build
python3 tools/obscura.py doctor --json    # binary, MCP config, port, runtime
python3 tools/obscura.py version
```

`install --variant standard` selects the plain rendering build;
`no-render` / `no-render-stealth` are available for low-resource workers.
`--force` re-extracts the verified archive. The installer replaces binaries
atomically, so a running CDP server can keep its old inode while the next start
uses the new build.

If you install `standard`, change the MCP command to `--no-stealth` (or accept
that only fingerprint randomization is available without the stealth transport).
`no-render` builds cannot take screenshots or PDFs; keep the default stealth
build for normal browser work.

## MCP (recommended for agents)

The MCP server is configured in `opencode.json` and starts on demand. OpenCode
namespaces the tools as `obscura_browser_*` (for example
`obscura_browser_navigate`, `obscura_browser_snapshot`,
`obscura_browser_click`, `obscura_browser_fill_form`,
`obscura_browser_evaluate`, `obscura_browser_network_requests`,
`obscura_browser_screenshot`, `obscura_browser_pdf`). The server exposes 38
tools in v0.2.8.

Use `/obscura <task>` for a dedicated browser task. The command requires the
agent to scope-check every navigation and to record the engine/version in the
result.

**Header/CORS caveat:** Obscura cannot attach `X-HackerOne-Research` to
cross-origin API calls without triggering a CORS preflight. Use
`tools/scope_http.py`, Burp, or the existing authenticated Chrome for requests
that require the program header. The browser is for rendering and interaction,
not for bypassing the required-header rule.

**Session caveat:** MCP mode is a useful unauthenticated/anti-bot surface. For
Google/OAuth/cookie-transfer flows, prove the session in Obscura first; if the
identity provider blocks the engine, keep using the Playwright/Chrome session.

**Session transfer:** If a task requires an existing test session, export it from
the logged-in Chrome with `tools/cdp_browser.py extract-cookies` (0600 output)
and import it with the Obscura MCP `browser_set_cookie` /
`browser_set_storage_state` tools. Never put raw cookies or tokens in a report;
verify the account with a known self endpoint before and after the test. If the
provider rejects the engine, discard the transfer and use Chrome.

## CDP (Playwright / REA / cdp_browser)

Start a loopback CDP server:

```bash
python3 tools/obscura.py serve --port 9333 --stealth
python3 tools/obscura.py status --port 9333 --json
python3 tools/obscura.py stop --port 9333
```

The server binds `127.0.0.1` only and publishes a ready file. It exposes
`http://127.0.0.1:9333/json/version` and
`ws://127.0.0.1:9333/devtools/browser`.

Playwright:

```python
from playwright.sync_api import sync_playwright

with sync_playwright() as p:
    browser = p.chromium.connect_over_cdp("http://127.0.0.1:9333")
    context = browser.contexts[0] if browser.contexts else browser.new_context()
    page = context.new_page()
    page.goto("https://example.com", wait_until="domcontentloaded")
    print(page.title())
    page.screenshot(path="page.png")
    browser.close()
```

REA can attach with `cdp_endpoint: "http://127.0.0.1:9333"` and
`allowed_origins` covering the page and its asset/API origins. The existing
`tools/cdp_browser.py` helpers work in browser-session mode:

```bash
python3 tools/cdp_browser.py navigate --port 9333 --browser-session \
  --url https://example.com --profile engagement/programs/<handle>.json
```

Add `--browser-session` to any `cdp_browser.py` subcommand; it connects to the
browser websocket and uses `Target.attachToTarget` instead of the page-level
websocket. Obscura ties a page to its CDP connection, so a one-shot
`exec-js`/`extract-*` invocation starts a fresh blank page; use
`navigate`/`auth-recon` for one-shot work, or Playwright/REA/MCP when the page
must persist across calls.

Use `--no-stealth` when fingerprint realism matters more than anti-detection,
`--workers N` for parallel CDP connections, and `--storage-dir <dir>` for a
persistent cookie/profile jar. Do not expose the port beyond loopback.

## Scope-gated one-shot fetch

```bash
python3 tools/obscura.py fetch \
  --url https://example.com \
  --profile engagement/programs/<handle>.json \
  --dump text
```

The wrapper resolves the URL through `tools/scope_http.check_url`, enforces the
program profile, and rejects private/reserved/metadata addresses before Obscura
runs. It then invokes Obscura with its own DNS-resolution-time SSRF check as a
second layer.

Useful flags: `--dump html|text|links|markdown|assets|cookies|original`,
`--screenshot page.png`, `--eval "document.title"`, `--selector`,
`--wait-until`, `--timeout`, `--no-stealth`.

`--allow-private-network` is **lab-only** and requires `--lab`. It is for local
fixtures (`http://127.0.0.1:3000`) with a lab profile, never for production
targets.

## Security rules

- Every navigation/fetch must pass the active program profile. Obscura's MCP
  and CDP servers themselves can reach any URL, so the agent remains
  responsible for the scope decision.
- Do not bind the CDP server to `0.0.0.0`, do not enable `--allow-file-access`
  outside a lab, and do not use `--allow-private-network` on a production
  engagement.
- The storage directory can contain cookies and tokens. Treat it as sensitive,
  keep it under `/tmp/opencode`, and do not commit it.
- Obscura's stealth mode randomizes fingerprints and blocks trackers. That is
  useful for anti-bot pages but can hide analytics-based behavior; use
  `--no-stealth` for fidelity checks.
- The engine is independent of Chromium. Long-tail CSS, Web APIs, media,
  compositor effects, and font rasterization can differ. A rendering failure is
  an engine limitation, not a target negative. Use Chromium/Chrome as the
  control for visual or framework-specific bugs.
- WebGL is not installed (the separate preview archive is not used). Video and
  several Web APIs are unsupported. CDP/MCP expose a useful subset, not the full
  Chrome protocol.

## Troubleshooting

| Symptom | Fix |
|---|---|
| MCP `obscura` fails to start | `python3 tools/obscura.py install`, then `python3 tools/obscura.py doctor --json` |
| `Text file busy` during reinstall | The installer now uses atomic rename; stop/restart the server to pick up the new inode |
| Port already in use | `python3 tools/obscura.py stop --port 9333` or choose `--port 9334` |
| CDP connects but no page | Create a context/page via Playwright, or navigate with the MCP; Obscura starts with a browser target, not a user page |
| Page fails/blank | Retry with `--no-stealth`; compare against Chrome; check `browser_console_messages` |
| `scope denied` | Use the correct profile; private addresses require an explicit lab |

Logs: `/tmp/opencode/obscura/serve-<port>.log`.

## Verification

```bash
python3 tools/obscura.py doctor --json
python3 tools/obscura.py fetch --url https://example.com \
  --profile /tmp/opencode/obscura-lab-profile.json --dump text
python3 tools/obscura.py serve --port 9333 --stealth --json
python3 tools/obscura.py status --port 9333 --json
python3 tools/obscura.py stop --port 9333 --json
python3 -m pytest -q tests/test_obscura.py
```

Upstream license: Apache-2.0. The framework installs the released binary; it
does not vendor the Obscura source.
