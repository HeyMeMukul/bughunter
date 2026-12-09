# Tooling Research — GitHub `bugbounty` Deep Dive (2026-11-23)

This dossier records what was reviewed, what was adopted, and what was deliberately
deferred. It is **research material, not authorization**: a repository listing, star
count, bounty table, or disclosed report never authorizes traffic to an asset.

## Method

- Pulled repository metadata through the authenticated GitHub API on 2026-11-23.
- Reviewed the repositories named by the operator.
- Pulled the top 50 repositories for `topic:bugbounty` and `topic:bug-bounty`
  (stars, last push, language, license) and compared them with the framework.
- Read the READMEs of the extraction, git-exposure, and key-validation tools.
- Reimplemented only the features that fill a real gap, in first-party Python with
  tests. No third-party source code was copied or vendored.

## What the framework already covered

| Area | Existing capability |
|---|---|
| Recon orchestration | `tools/recon/master_recon.sh` (subdomains, ports, tech, cloud) |
| Crawling | `tools/spider/spider.sh` + `spider_comprehension.sh` (source maps, webpack chunks, Wayback, CSP, API specs) |
| Path / parameter discovery | `tools/path_fuzzer.sh`, `tools/param_discover.sh` |
| Nuclei | `tools/nuclei_runner.sh` with tech-stack-aware modes |
| Secrets | `tools/secret_scanner.sh` (GitHub dorking + trufflehog) |
| OOB | `tools/interactsh_launcher.sh`, `tools/oob_validator.py` |
| Proof / lifecycle | oracles, scope guard, replay, novelty review, submission firewall |

## Adoption matrix — named repositories

| Repository | Stars | License | Decision | Framework change |
|---|---:|---|---|---|
| `trufflesecurity/trufflehog` | 29.6k | AGPL-3.0 | **Integrate** | Existing `secret_scanner.sh` runs it; `key_validator.py` now consumes its JSONL safely |
| `tillson/git-hound` | 1.5k | MIT | Defer | GitHub code search + `external_intel.py` + trufflehog cover the same lane; no extra binary |
| `streaak/keyhacks` | 6.4k | none | **Adopt concepts** | `tools/key_validator.py`: fixed identity endpoints, dry-run default, live approval gate |
| `ImAyrix/fallparams` | 444 | MIT | **Adopt concepts** | `tools/js_analyzer.py`: target-specific parameter wordlists from JS/HTML/URLs |
| `BishopFox/jsluice` | 2.0k | MIT | **Adopt concepts** | `tools/js_analyzer.py`: endpoint/secret extraction; optional binary detected by `tool_matrix.py` |
| `GerbenJavado/LinkFinder` | 4.5k | MIT | **Adopt concepts** | Regex + concatenation-aware endpoint extraction in `js_analyzer.py` |
| `internetwache/GitTools` | 4.2k | MIT | **Adopt concepts** | `tools/git_exposure.py`: HEAD/config/index detection and evidence capture |
| `arthaud/git-dumper` | 2.7k | MIT | **Adopt subset** | Index parsing + optional loose-object download; full pack reconstruction deferred |
| `R-s0n/ars0n-framework-v2` | 887 | GPL-3.0 | Study only | AI orchestration and a 150-tool MCP overlap; do not vendor a second agent runtime |
| `six2dez/reconftw` | 8.4k | MIT | Defer (optional) | `tool_matrix.py` detects it; vendoring its installer is unsafe and duplicative |
| `blacklanternsecurity/bbot` | 11.2k | AGPL-3.0 | Defer (optional) | Recursive scanner overlaps master recon; detect, don't vendor |
| `j3ssie/osmedeus` | 6.7k | MIT | Reject integration | Orchestration engine requiring its own workspace model; detect only |
| `yogeshojha/rengine` | 9.0k | GPL-3.0 | Reject integration | Web dashboard/VPS stack; out of scope for a local single-session framework |
| `projectdiscovery/nuclei` | 33.2k | MIT | **Integrate** | Existing runner; bundled templates now load by default |
| `projectdiscovery/nuclei-templates` | 13.4k | MIT | **Integrate** | `tools/nuclei_templates/` adds safe, high-signal checks |
| `projectdiscovery/subfinder` | 14.9k | MIT | Existing | Used/detected by recon and `tool_matrix.py` |
| `projectdiscovery/httpx` | 10.6k | MIT | Existing | Used/detected by recon and `tool_matrix.py` |
| `projectdiscovery/katana` | 17.9k | MIT | Existing/optional | Detected; spider already covers the core crawl |
| `lc/gau` | 5.2k | MIT | **Integrate** | `tools/recon/passive_urls.py` wraps `gau` when installed |
| `ffuf/ffuf` | 17.1k | MIT | Existing/optional | `path_fuzzer.sh` covers paths; vhost wrapper deferred |
| `hahwul/dalfox` | 5.4k | MIT | Defer | XSS skill/oracle already gates confirmation; adapter later |
| `reddelexc/hackerone-reports` | 6.8k | none | Study (KB review) | High-value prior art; ingest only through `knowledge/GATES.md` with a pinned commit |
| `swisskyrepo/PayloadsAllTheThings` | 82.9k | MIT | Study only | Payloads are not auto-injected; KB/proof gates decide what is usable |
| `The-XSS-Rat/SecurityTesting` | 1.8k | none | Study only | Checklist ideas; no code import |
| `KathanP19/HowToHunt` | 7.4k | GPL-3.0 | Study only | Methodology ideas; existing skills cover the classes |
| `daffainfo/AllAboutBugBounty` | 7.0k | none | Already pinned | Existing gated KB source |

## Additional high-signal repositories from the topic scan

| Repository | Why it was considered | Decision |
|---|---|---|
| `edoardottt/cariddi` | Crawl + endpoint/secret/extensions scanner | **Study**; `js_analyzer.py` covers the local-artifact lane; binary detected |
| `devploit/nomore403` | 403/401 bypass techniques | **Defer**; high-risk bypass traffic needs a dedicated gated adapter |
| `nikitastupin/clairvoyance` | GraphQL schema recovery when introspection is off | **Defer**; add as an optional GraphQL skill adapter |
| `haccer/subjack` | Subdomain takeover | **Defer**; existing takeover skill + recon; detected |
| `projectdiscovery/uncover` | Shodan/Censys/Fofa queries | **Defer**; `external_intel.py` already has Shodan |
| `six2dez/OneListForAll` | Web fuzzing wordlists | **Study**; do not vendor a large wordlist without license review |
| `apkleaks` | APK endpoint/secret extraction | **Reject for now**; mobile is outside the web-focused pipeline |
| `commix` | Command injection exploitation | **Defer**; existing skill/oracle gates confirmation first |
| `usestrix/strix`, `elementalsouls/Claude-BugHunter` | AI pentest agents/skill bundles | **Study only**; overlapping agent runtimes, unclear licensing for bulk reuse |

The full topic snapshot, stars, and last-push dates are in
`docs/data/github_bugbounty_2026-11.json`; re-run the API query before citing
star counts later.

## What was implemented

| Gap | New capability | Guardrail |
|---|---|---|
| JS endpoints, parameters, client-side secrets | `tools/js_analyzer.py` | Local artifacts by default; `--url` requires `--profile`; secrets masked; raw file only with `--write-raw-secrets --allow-raw-secrets` (0600) |
| Parameter wordlists | `params.txt`, `params_priority.txt` | Derived from observed URLs/forms/object literals, not a generic dump |
| Exposed `.git` | `tools/git_exposure.py` | `--profile` mandatory; GET only; no redirects; request cap; evidence hashes; object download needs `--allow-download` |
| Commit-history secrets | `tools/git_history_scan.py` | Local clone only; trufflehog/gitleaks/git fallback; masked; raw file only with `--write-raw --allow-raw-secrets` (0600) |
| Keyhacks-style validation | `tools/key_validator.py` | Dry-run default; `--allow-live` + approved `credential_validation` operator gate; fixed identity endpoints; 1-50 request cap; masked output; audit file 0600 |
| Historical URLs | `tools/recon/passive_urls.py` | Wayback + Common Crawl + optional `gau`; scope filter; no target traffic |
| Custom Nuclei checks | `tools/nuclei_templates/` (10 templates) | GET/POST only; no destructive methods; no payload fuzzing; runner loads by default |
| Tool visibility | `tools/tool_matrix.py` | Read-only `which`/`--version`; suggests a pipeline; no installs |
| Spider integration | Stage 8 in `spider_comprehension.sh` | Adds endpoint/param/secret counts to `understanding.json` |

## Deferred items (with reasons)

1. **Full git reconstruction** — parsing pack files, trees, and commits is a
   separate tool with a large untrusted-input surface. The current tool proves
   exposure, lists tracked paths, and can fetch loose objects.
2. **bbot / reconftw / osmedeus / rengine** — full frameworks duplicate the
   existing orchestrator and add installers, dashboards, or telemetry. The
   capability matrix makes them optional instead.
3. **403 bypass automation** — path/header/method bypasses are high-noise and
   can cross authorization boundaries. A dedicated, scope-gated adapter and
   operator approval are required.
4. **GraphQL schema recovery** — `clairvoyance` is useful when introspection is
   disabled; add after the GraphQL skill gains an explicit oracle path.
5. **dalfox/ffuf vhost wrappers** — the existing skills and path fuzzer already
   cover the workflow; add adapters only after measuring false-positive rates.
6. **Learning repositories** — `hackerone-reports`, `PayloadsAllTheThings`,
   `HowToHunt`, and `SecurityTesting` are study material. Ingesting them into the
   knowledge lane requires a pinned commit and the proof/policy/novelty gates.

## Safety invariants for the new tools

- No tool sends traffic to an asset unless a program profile allows it
  (`js_analyzer --url`, `git_exposure`).
- No new tool uses non-GET methods against the target. `key_validator` uses
  provider-owned identity endpoints only, never the target.
- Raw secrets are never printed. `js_analyzer` masks by default and writes
  0600 only on explicit request.
- Key validation is dry-run by default, requires an approved operator-gate artifact plus `--acknowledge-provider-sharing`, and writes an
  audit artifact under `engagement/approvals/`.
- Captured evidence is hashed; exposed repository files are untrusted and are
  never executed.
- Bundled Nuclei templates contain no destructive methods or payload fuzzing.

## Commands

```bash
# Phase 0/1: historical URLs
python3 tools/recon/passive_urls.py --domain example.com \
  --profile engagement/programs/example.json \
  --output-dir engagement/recon/urls

# Phase 1/2: JS endpoint/parameter/secret index
python3 tools/js_analyzer.py --input engagement/spider/auth \
  --base-url https://app.example.com \
  --output-dir engagement/recon/js

# Local clone commit-history scan (never clones or contacts the target)
python3 tools/git_history_scan.py --repo engagement/recon/git/acme-app \
  --output-dir engagement/recon/git-history

# Gated .git exposure check
python3 tools/git_exposure.py --url https://app.example.com \
  --profile engagement/programs/example.json \
  --output-dir engagement/evidence/git-exposure/app.example.com

# Dry-run key validation, then explicitly approve live identity checks
python3 tools/key_validator.py --input engagement/recon/secrets/candidates.json
python3 tools/key_validator.py --input engagement/recon/secrets/candidates.json \
  --allow-live --acknowledge-provider-sharing \
  --approval engagement/approvals/APR-*.json

# Capability matrix and suggested pipeline
python3 tools/tool_matrix.py --pipeline --domain example.com
```

## 2026-12 operator-named repo review

Reviewed:
- `ishandutta2007/Top-AI-repos` — a curated 217-repo AI/ML index.
- `njmulsqb/Awesome-Security-Repos` — a curated security tool/reference index.

These are **discovery indexes**, not authorization or drop-in code. No third-party source was
vendored, installed, or auto-run; each candidate is pinned and gated before use.

### Shortlist that actually fits this framework

| Repository | Why it matters | Decision | Framework change |
|---|---|---|---|
| `returntocorp/semgrep` | Lightweight SAST for JS/TS/Python; complements REA/JS inventory when source or bundled code is available | **Adopt as optional adapter** | Document install/use; run only on local/scope-approved artifacts; findings are hypotheses, not proof |
| `ticarpi/jwt_tool` | JWT decode/tamper/crack checks; useful for the auth/JWT lane | **Defer, optional** | Use only after scope/approval; our JWT oracle still decides confirmation |
| `lobuhi/byp4xx` | 40x/401/403 bypass techniques | **Defer, gated** | High-risk bypass traffic needs a dedicated adapter and rate/stop conditions |
| `browser-use/browser-use` | AI browser automation | **Study only** | Playwright MCP + REA already cover browser-state work; no second agent runtime |
| `unclecode/crawl4ai`, `mendableai/firecrawl` | Crawling/scraping for AI | **Study only** | Existing spider + Playwright cover the target lane; avoid duplicate crawlers |
| `swisskyrepo/PayloadsAllTheThings`, `six2dez/OneListForAll` | Payload/wordlist references | **Study only** | Payload text is never auto-injected; KB/proof gates decide usability |
| `streaak/keyhacks`, `trufflesecurity/trufflehog` | Key validation and secret discovery | **Already covered** | `key_validator.py`, `secret_scanner.sh`, `secret_output.py` |
| `OWASP/ASVS`, `e11i0t4lders0n/Web-Application-Pentest-Checklist`, mobile cheat sheets | Coverage/methodology | **Adopt as methodology references** | Use to enrich depth checklists; no code import |
| `prowler-cloud/prowler`, `sa7mon/S3Scanner`, `carlospolop/PurplePanda`, `nccgroup/ScoutSuite` | Cloud security | **Defer** | Requires cloud credentials/authorization; not for the current local web lane |
| `six2dez/reconftw`, `yogeshojha/rengine` | Automated recon frameworks | **Defer** | Overlap/aggressive; master recon + scope gates already cover |
| `samet-g/tornado`, `fullhunt/log4j-scan`, `epinna/tplmap` | Reverse shell/exploit scanners | **Reject** | Not appropriate for this framework's proof-first, scope-gated workflow |

### Adoption gate for any external tool

1. Pin the source commit and record the license.
2. Read the code/README; no installer or bulk vendor.
3. Add a first-party adapter or a documented optional binary; never auto-run.
4. Default to local/offline analysis; live traffic needs scope + operator approval.
5. Add tests and a `tool_matrix.py` detection entry before calling it supported.
6. Treat output as a discovery lead/hypothesis; the vulnerability-specific oracle decides proof.

### REA relationship

REA remains the primary engine for JS/browser/mobile evidence. Semgrep-style SAST is a
**supporting** signal for source-code review; `browser-use`/`crawl4ai` do not replace
`analyze_web_bundle`, `observe_web_execution`, or `capture_browser_scenario`. See
`docs/REA_DEFAULT.md` for the phase matrix and degradation contract.

## 2026-12-05 follow-up review

A second, independent review of the same two lists is in
`docs/REPO_REVIEW_2026-12-05.md`. It corrects the grouping above (only `tornado` is a
reverse shell; `log4j-scan` and `tplmap` are different exploit classes), marks semgrep as
**not implemented** rather than adopted, and confirms that mobile static analysis is in-lane
because the active program includes Android/iOS assets. Its one urgent supply-chain finding:
the configured `@modelcontextprotocol/server-github@2025.4.8` is npm-deprecated; migrate to
the official `github/github-mcp-server` in read-only mode. Read the follow-up review before
acting on any entry here.
