# REA as the Default Deep-Web Engine

REA is the default engine for any question that depends on shipped JavaScript,
route tables, browser network traffic, or packaged web assets. It is not an optional
extra invoked when convenient — it is part of "mapped" for a web asset.

## When REA is mandatory

Apply REA before an asset can claim depth item 3 (JS/API inventory) or be marked
`mapped`:

- SPA route tables and lazy chunk graphs (`analyze_web_bundle`)
- endpoint/parameter recovery from bundles (`analyze_javascript_application`)
- HAR / mitmproxy / SAZ / qlog inspection (`inspect_web_network_capture`)
- browser scenario capture and replay (`capture_browser_scenario`)
- ASAR / Electron / packaged JS (`analyze_javascript_application`)
- source-map recovery when the map host is in scope

If REA cannot run (resource constraint, timeout, unavailable provider), the task
must record the degradation and use `tools/js_analyzer.py` as a fallback. A result
that says "JS inventory" without either REA evidence or a documented fallback is
incomplete.

## Evidence rules

- Every REA-backed result records the parent `ev_<64 hex>` Evidence ID(s).
- Route/endpoint counts must quote the REA summary (`scripts_observed`,
  `routes`, `endpoints`, `completeness`), not a hand count.
- Static routes/endpoints are inventory, never reachability. Say so.
- `detail: "summary"` + `inspect_analysis_view` for large outputs; do not paste
  whole graphs into a result file.
- Check `source_unknowns`, `completeness.status`, and `limitations`; carry them
  into the result.

## Standard invocations

```bash
# Browser bundle graph from a CDP page (launch your own Chrome on 9222)
google-chrome --headless=new --no-sandbox --remote-debugging-port=9222 \
  --user-data-dir=/tmp/opencode/chrome-rea --user-agent="Mozilla/5.0 ... Chrome/156" URL

# MCP:
# list_browser_targets(cdp_endpoint=http://127.0.0.1:9222, allowed_origins=[...])
# analyze_web_bundle(cdp_endpoint, target_id, allowed_origins=[page, asset hosts],
#                    detail="summary", view={kind:"web-bundle",collection:"summary"})
# inspect_analysis_view(source={kind:"retained-evidence",evidence_id:parent},
#                       view={kind:"web-bundle",collection:"endpoints"})
```

`allowed_origins` replaces the default scope: pass the page origin **and** every
asset/API origin whose scripts you need, or REA will observe zero scripts.

## Local bundle analysis

```bash
# Download scope-approved bundles, then:
analyze_javascript_application(input_path="/path/tree", detail="summary",
  analysis_timeout_ms=120000, total_analysis_timeout_ms=600000, max_heap_mb=2048)
# summary -> inspect_analysis_view for routes, endpoints, modules, unknowns
```

Large trees: select `source_paths` (exact inventory paths) or split into several
analyses. A per-script timeout is not a client timeout; raise it only after
reading the retained partial Evidence.

## Checks

```bash
python3 tools/rea_evidence_check.py results/result-*.md
```

Flags results that claim REA analysis without a single `ev_` Evidence ID.

## Phase matrix (binding)

| Phase | REA requirement | Preferred tools | Evidence to retain |
|---|---|---|---|
| 0 — Recon | Optional for pure DNS/ports; mandatory when a live web/JS or mobile asset is inspected | `inspect_web_page`, `capture_web_screenshot`, `inspect_android_package` | `ev_` ID, target URL/package, limitations |
| 1 — Spidering | Mandatory for every JS-heavy app before claiming a JS/API inventory | `analyze_web_bundle`, `analyze_javascript_application`, `inspect_web_network_capture` | parent `ev_` ID, `scripts_observed`, `routes`, `endpoints`, `completeness` |
| 2 — Mapping | Mandatory for SPA route/API/auth-flow recovery; browser-state flows use runtime observation | `analyze_web_bundle`, `observe_web_execution`, `capture_browser_scenario`, `inspect_analysis_view` | endpoints view, auth-flow steps, static vs reachable |
| 3 — Testing | Use for browser-state, OAuth/WebSocket, mobile, desktop, or trace-dependent evidence | `capture_browser_scenario`, `observe_web_execution`, `inspect_android_package`, `open_binary` | request/response correlation, screenshots, `ev_` IDs |
| 4 — Validating | Capture the clean replay as REA evidence before the report | `capture_web_screenshot`, `inspect_playwright_trace`, `inspect_android_package` | screenshot/trace IDs, hash manifest, replay notes |
| 5 — Reporting | Cite the `ev_` IDs; no new REA analysis required | — | evidence references in the report |

A result that claims JS/API/browser/mobile depth without REA evidence or a documented
degradation is **incomplete**, not a negative.

## Result contract

Add these fields to typed results where the phase/target applies:

```json
{
  "rea_status": "used",
  "rea_evidence": ["ev_<64 hex>"],
  "rea_degradation": ""
}
```

- `used` — at least one parent `ev_` ID in `rea_evidence`; markdown also cites it.
- `degraded` — `rea_degradation` states the exact provider error (for example
  `resource_constraint`, `provider_timeout`, `unavailable`), the input size, the fallback
  tool, and what remains unknown.
- `not_applicable` — `rea_degradation` states why (pure HTTP authz, DNS-only, etc.).

Markdown results may document `rea_status: degraded` (or `not_applicable`) plus a
`rea_degradation: ...` reason when no `ev_` ID exists. `rea_status: used` still requires at
least one parent `ev_` ID.

Check with:

```bash
# Legacy markdown: flag REA claims without an ev_ ID.
python3 tools/rea_evidence_check.py results/result-*.md

# New typed results: require rea_status/rea_evidence/rea_degradation.
python3 tools/rea_evidence_check.py --require-typed <new-result.json>
```

## Tool selection

| Evidence need | Tool |
|---|---|
| SPA routes, lazy chunks, endpoints, inferred params | `analyze_web_bundle` |
| Local JS bundle tree or packaged app JS | `analyze_javascript_application` |
| HAR / SAZ / mitmproxy / qlog | `inspect_web_network_capture` |
| Browser-state flow with actions | `capture_browser_scenario` |
| Precise script execution coverage | `observe_web_execution` |
| Visible-state screenshot | `capture_web_screenshot` |
| Playwright trace archive | `inspect_playwright_trace` |
| APK manifest/resources/dex | `inspect_android_package`, `decode_android_resources` |
| Native/binary/desktop | `open_binary` |
| Electron/ASAR runtime | `capture_electron_scenario`, `inspect_electron_page` |

## Degradation contract

1. Record the provider error verbatim and the input size (files/bytes/dex count).
2. Do not repeat an unchanged failing call; use the documented fallback.
3. Fallbacks: `tools/js_analyzer.py` for JS/HTML, Playwright MCP for browser state,
   `apktool`/`baksmali`/`strings` for APK/DEX.
4. Carry `source_unknowns`, `completeness.status`, and `limitations` into the result.
5. Static routes/endpoints are inventory, never reachability.
6. REA evidence is not authorization; scope, rate limits, and operator gates still apply.
