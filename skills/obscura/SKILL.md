---
name: obscura-browser
description: Use the pinned Obscura stealth headless engine for anti-bot/fingerprint-sensitive rendering, DOM interaction, screenshots, CDP/Playwright work, and app-only surfaces where Chromium is blocked or too detectable. Covers MCP tool selection, scope-gated fetch, CDP/REA attach, session transfer, engine-fidelity controls, and evidence.
---

# Obscura Browser

Obscura is a Rust headless browser with V8 JavaScript, native rendering, a
Playwright/Puppeteer-compatible CDP server, an MCP server, and an optional
stealth transport. The framework pins v0.2.8 and runs it as an **additional**
engine, not a replacement for Chrome/Playwright or for the scope gates.

Read `docs/OBSCURA.md` for installation, flags, security rules, and
troubleshooting.

## When to use it

- The page blocks or fingerprints headless Chromium, CDP flags, or the default
  Playwright user agent.
- You need a fast unauthenticated render/screenshot/PDF or DOM snapshot.
- You need CDP for Playwright or REA on a page where Chrome's automation surface
  is detected.
- You need a second independent engine to confirm that a client-side behavior is
  not a Chromium-specific artifact.

## When not to use it

- The task requires an authenticated Google/OAuth/session-cookie flow that has
  not been proven to survive in Obscura. Use the existing Playwright/Chrome
  profile; transfer cookies only after verifying the session.
- The request must carry `X-HackerOne-Research` (or another non-safelisted
  header) to a cross-origin API. The browser will trigger CORS preflight; use
  `tools/scope_http.py`, Burp, or the authenticated Chrome for that request.
- You need full Chromium fidelity, extensions, WebGL, video, or a Chrome-only
  API. Obscura's engine is independent and intentionally different.
- The target requires a private/loopback address and you are not in an explicit
  local lab with a lab profile.

## Workflow

1. **Scope first.** Read the active `engagement/programs/<handle>.json`. For
   MCP/CDP navigation, check the URL with `tools/scope_guard.py` (and
   `scope_http.py` when a request will be made). Do not navigate to an
   off-scope origin because the engine can reach it.
2. **Choose the transport.**
   - MCP (`obscura_browser_*`) for interactive DOM work, snapshots, forms,
     screenshots, and console/network inspection.
   - CDP (`python3 tools/obscura.py serve --port 9333 --stealth`) for
     Playwright scripts, REA `analyze_web_bundle`, or `cdp_browser.py`.
   - CLI (`tools/obscura.py fetch`) for a scope-gated one-shot render/dump where
     no interactive session is needed.
3. **Prove the session.** For authenticated work, navigate to an identity or
   account endpoint and confirm the expected user/session before testing.
   If Google/OAuth blocks Obscura, stop and use Chrome; do not force a new
   identity or bypass the provider.
4. **Snapshot before acting.** Use `obscura_browser_snapshot` or
   `browser_interactive_elements`; click/fill by `ref` (preferred) rather than
   guessed selectors. Re-snapshot after navigation or major DOM changes.
5. **Capture evidence.** Keep the URL, title, snapshot text, console/network
   errors, and a real screenshot/PDF in the task workspace. Record
   `engine=obscura`, `version=0.2.8`, `stealth=on|off`, and any engine
   limitations. The evidence must still pass redaction and hash manifests.
6. **Clean up.** `obscura_browser_close` or
   `python3 tools/obscura.py stop --port 9333`. Never leave a CDP server bound
   beyond loopback or a storage directory with credentials in the repo.

## Reasoning Checkpoint

```
[ENGINE] obscura 0.2.8 (stealth on/off) vs Chrome control
[SCOPE] URL -> profile rule/decision; private-network? no/lab
[AUTH] anonymous / session proven / blocked by IdP
[HEADER] X-HackerOne-Research required? yes -> API tools, not browser CORS
[EVIDENCE] URL, title, snapshot, screenshot/PDF, console/network
[FIDELITY] engine limitation vs target behavior
[DECISION] proceed / switch to Chrome / negative / blocked
```

## Things to Do

- Scope-check every URL before navigation and before a `fetch`.
- Prefer `ref` from a fresh snapshot over CSS selectors.
- Use `browser_network_requests` and `browser_console_messages` to separate a
  rendering failure from an application error.
- Compare a suspicious render against Chrome (`--no-stealth` first, then the
  existing Chrome session) before calling it a target issue.
- Record the exact pinned version and stealth state in the result.
- Keep runtime state under `/tmp/opencode/obscura/`; treat it as credential
  material.
- For CDP/REA, verify `/json/version` and create a page/context before attaching.
- Use the smallest transport: CLI for one render, MCP for interactive, CDP for
  scripted multi-step work.

## Things Not to Do

- Do not treat Obscura as authorization or as a scope bypass.
- Do not enable `--allow-private-network` or `--allow-file-access` outside an
  explicit lab with a lab profile.
- Do not bind the CDP server to `0.0.0.0`.
- Do not attach `X-HackerOne-Research` to cross-origin browser API calls and
  expect them to work; use the API tools instead.
- Do not report an Obscura-only rendering difference, missing WebGL/API, or
  anti-bot block as a target vulnerability without a Chrome control and a
  security impact.
- Do not create accounts, place orders, or mutate state through the browser
  without the task's operator approval and a cleanup plan.
- Do not commit `tools/obscura/bin/`, downloads, `version.json`, or the runtime
  storage directory.

## Negative Verdict

A negative verdict for a browser task requires:

- the URL was in scope and the scope decision is recorded;
- the page loaded in at least one engine, or the block is proven engine-specific
  with a Chrome control;
- the tested interaction was actually performed (snapshot/click/fill/network),
  not merely planned;
- console/network evidence and a real screenshot/PDF are retained;
- any engine limitation (WebGL, media, CSS, missing API) is named, not hidden.

If Obscura fails and Chrome succeeds, the result is **engine limitation**, not a
target negative. If both engines fail for the same reason, record that reason and
the residual unknown. Do not use an Obscura-only crash as proof of a target bug.

## Session Re-verification

Re-verify after every navigation that changes origin, login state, or cookie
jar:

1. Confirm the expected account/user with a known endpoint or visible identity.
2. Check `obscura_browser_get_cookies` only when the task needs cookie state;
   never paste raw tokens into a report.
3. If the session was transferred from Chrome, verify it in Obscura before
   testing and verify it again after the last action.
4. If the identity provider blocks Obscura, stop and switch to Chrome; do not
   create a new identity or weaken the provider's check.

## Stop Conditions

- Scope denied, private address without a lab, or an unacknowledged wildcard.
- The identity provider or target blocks the engine and Chrome is required.
- The task needs a header/API behavior that the browser cannot reproduce
  without CORS breakage.
- A state-changing action lacks approval or a cleanup path.
- The engine crashes or renders inconsistently and a Chrome control is not
  available; record the limitation and stop.

## Summary

Obscura is the framework's stealth/independent rendering engine: MCP for
interactive DOM, CDP for Playwright/REA, CLI for scope-gated one-shot fetches.
Scope comes first, Chrome remains the fidelity/session control, and an
Obscura-only difference is never a target finding.
