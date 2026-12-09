# Obscura Skill — Quick Reference

> Read this first. Load `SKILL.md` for the full workflow and safety rules.

## Use It For

- Anti-bot/fingerprint-sensitive pages where Chromium is blocked.
- Fast unauthenticated render, snapshot, screenshot, PDF.
- CDP for Playwright or REA on a page where Chrome automation is detected.
- Independent second engine to confirm a client-side behavior.

## Do Not Use It For

- Authenticated Google/OAuth flows until the session is proven in Obscura.
- Requests that need `X-HackerOne-Research` on a cross-origin API
  (use `scope_http.py`, Burp, or authenticated Chrome).
- Full Chromium fidelity, WebGL, video, extensions.
- Private/loopback targets outside an explicit lab.

## Commands

```bash
python3 tools/obscura.py install
python3 tools/obscura.py doctor --json
python3 tools/obscura.py fetch --url https://example.com \
  --profile engagement/programs/<handle>.json --dump text
python3 tools/obscura.py serve --port 9333 --stealth
python3 tools/obscura.py status --port 9333 --json
python3 tools/obscura.py stop --port 9333
```

MCP tools: `obscura_browser_navigate`, `obscura_browser_snapshot`,
`obscura_browser_click`, `obscura_browser_fill_form`,
`obscura_browser_evaluate`, `obscura_browser_network_requests`,
`obscura_browser_console_messages`, `obscura_browser_screenshot`.

## Rules

1. Scope-check before every navigation/fetch.
2. Snapshot before clicking/filling; use `ref`.
3. Prove the session; Chrome is the fallback/control.
4. Capture URL, title, snapshot, screenshot/PDF, console/network.
5. Record `engine=obscura`, `version=0.2.8`, `stealth=on|off`.
6. Stop/close the server; keep storage under `/tmp/opencode/obscura/`.

## Negative Verdict

Obscura-only failure = engine limitation, not target negative. A real negative
needs scope, a performed interaction, console/network evidence, a Chrome
control where fidelity matters, and the residual unknown named.

## Stop Signals

- Scope denied or private-network request without `--lab`.
- IdP/target blocks the engine.
- Cross-origin header/CORS requirement.
- Unapproved state change or no cleanup path.
- Engine crash without a Chrome control.
