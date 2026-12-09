# EXAMPLE: Task 001 — Phase 1 Spidering

> This is an EXAMPLE of how Lead writes a Phase 1 task. Copy and customize.

## Status: PENDING
## Phase: 1 (Spidering)
## Worker Role: Tool Runner

## Objective
Run the spider tool to discover the attack surface. Both unauthenticated and authenticated.

## Prerequisites
- Both Chrome sessions launched (ports 9222, 9223)
- Manually logged in to both sessions
- target_prompt.md filled in with scope and required headers

## Commands to Run

### 1. Extract cookies from CDP browsers
```bash
python3 ./tools/cdp_browser.py extract-cookies --port 9222 \
    --output engagement/spider/cookies_a.txt --format header

python3 ./tools/cdp_browser.py extract-cookies --port 9223 \
    --output engagement/spider/cookies_b.txt --format header
```

### 2. Unauthenticated spider
```bash
./tools/spider/spider.sh "https://target.com" \
    --header "X-HackerOne-Handle: <your-handle>" \
    --output-dir engagement/spider/unauth
```

### 3. Authenticated spider
```bash
COOKIE=$(cat engagement/spider/cookies_a.txt)
./tools/spider/spider.sh "https://target.com" \
    --auth-cookie "$COOKIE" \
    --header "X-HackerOne-Handle: <your-handle>" \
    --output-dir engagement/spider/auth
```

### 4. CDP authenticated recon (SPA coverage)
```bash
python3 ./tools/cdp_browser.py auth-recon --port 9222 \
    --base-url "https://target.com" \
    --max-pages 30 \
    --output-dir engagement/spider/cdp_recon
```

### 5. REA bundle/route inventory (mandatory for JS/SPA)

Use REA MCP `analyze_web_bundle` on the authenticated page with
`allowed_origins=[page origin, asset/API origins]`, `detail="summary"`, and the
`web-bundle/summary` view. Record the parent `ev_<64 hex>` ID, then use
`inspect_analysis_view` for the endpoints view if needed. If REA fails, record
`rea_status: degraded`, the exact error, and the `tools/js_analyzer.py` fallback.

## What to Report
Write a brief result to results/result-001-spider.md confirming completion.
Do NOT analyze sitemap content — Lead will do that.
Include `rea_status`, `rea_evidence` (`ev_` IDs), `scripts_observed`, `routes`,
`endpoints`, and `completeness` (or `rea_degradation` with the fallback).
