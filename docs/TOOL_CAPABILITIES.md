# Tool Capabilities and Gates

This registry records what the framework reviewed from
`njmulsqb/Awesome-Security-Repos`, what it adopted, and what it deliberately did
not adopt. It is **discovery and planning metadata, never authorization**. A row,
repo link, license, star count, or bounty reference never authorizes traffic.

Machine-readable source: [`knowledge/tool_capabilities.json`](../knowledge/tool_capabilities.json).
Decision rationale: [`docs/REPO_REVIEW_2026-12-05.md`](REPO_REVIEW_2026-12-05.md).

## Legend

| Field | Values | Meaning |
|---|---|---|
| `decision` | `implemented` | A first-party capability exists and is tested. |
| | `adapter` | A first-party wrapper exists; the external binary is optional and pinned. |
| | `defer` | Useful later, but a gate, credential, license, or design is missing. |
| | `study` | Reading/methodology only; never a drop-in capability. |
| | `reject` | Do not adopt or run for this framework lane. |
| `gate` | `none` | Local/offline or reference use; no target contact. |
| | `scope` | Target traffic or asset selection requires a program profile/scope check. |
| | `operator` | A human approval artifact is required before use. |
| | `credentials` | Provider/cloud credentials and explicit authorization are required. |
| | `never` | Not permitted for this framework. |

## Capability table

| Capability | Repo | Category | License | Decision | Gate | Framework status |
|---|---|---|---|---|---|---|
| jwt_inspect.py (first-party) | `tools/jwt_inspect.py` | First-party | first-party | **implemented** | none | implemented |
| Dependency-Track | `DependencyTrack/dependency-track` | Source analysis | Apache-2.0 | **reject** | never | not adopted |
| graudit | `wireghoul/graudit` | Source analysis | GPL-3.0 | **reject** | never | duplicate; not adopted |
| RegexPassive | `hahwul/RegexPassive` | Source analysis | unknown | **reject** | never | not adopted |
| secureCodeBox | `secureCodeBox/secureCodeBox` | Source analysis | Apache-2.0 | **reject** | never | not adopted |
| Semgrep | `semgrep/semgrep` | Source analysis | LGPL-2.1 | **adapter** | none | implemented optional binary adapter |
| OneListForAll | `six2dez/OneListForAll` | Wordlists/payloads | unknown | **study** | none | reference only; no vendoring |
| PayloadsAllTheThings | `swisskyrepo/PayloadsAllTheThings` | Wordlists/payloads | MIT | **study** | none | reference only; no auto-injection |
| Prowler | `prowler-cloud/prowler` | Cloud | Apache-2.0 | **defer** | credentials | deferred; no install |
| PurplePanda | `carlospolop/PurplePanda` | Cloud | unknown | **defer** | credentials | deferred; no install |
| S3Scanner | `sa7mon/S3Scanner` | Cloud | MIT | **defer** | credentials | deferred; no install |
| ScoutSuite | `nccgroup/ScoutSuite` | Cloud | GPL-2.0 | **defer** | credentials | deferred; no install |
| hakoriginfinder | `hakluke/hakoriginfinder` | Hacking tools | unknown | **defer** | scope | design-only; no tool |
| jwt_tool | `ticarpi/jwt_tool` | Hacking tools | GPL-3.0 | **defer** | operator | deferred optional binary; local decoder implemented |
| log4j-scan | `fullhunt/log4j-scan` | Hacking tools | MIT | **reject** | never | not adopted |
| Nemesis | `machinexa2/Nemesis` | Hacking tools | unknown | **reject** | never | dead link; rejected |
| Tornado | `samet-g/tornado` | Hacking tools | GPL-3.0 | **reject** | never | explicit do-not-use |
| tplmap | `epinna/tplmap` | Hacking tools | GPL-3.0 | **reject** | never | not adopted |
| reconFTW | `six2dez/reconftw` | Recon frameworks | MIT | **defer** | scope | deferred; detect only |
| reNgine | `yogeshojha/rengine` | Recon frameworks | GPL-3.0 | **reject** | never | not adopted |
| awesome-grep | `cipher387/awesome-grep` | Misc | unknown | **study** | none | reference only |
| byp4xx | `lobuhi/byp4xx` | Misc | unknown | **defer** | operator | deferred; no install |
| HowToHunt | `KathanP19/HowToHunt` | Misc | GPL-3.0 | **study** | none | methodology reference only |
| Inventory (trickest) | `trickest/inventory` | Misc | MIT | **study** | never | discovery lead only; never scope |
| keyhacks | `streaak/keyhacks` | Misc | unknown | **implemented** | operator | concepts implemented |
| TruffleHog | `trufflesecurity/trufflehog` | Misc | AGPL-3.0 | **implemented** | none | implemented wrapper |
| OWASP ASVS | `OWASP/ASVS` | Checklists | CC-BY-SA-4.0 | **study** | none | mapped methodology |
| Web Application Pentest Checklist | `e11i0t4lders0n/Web-Application-Pentest-Checklist` | Checklists | unknown | **study** | none | methodology reference only |
| MobileApp-Pentest-Cheatsheet | `tanprathan/MobileApp-Pentest-Cheatsheet` | Cheatsheets | unknown | **study** | none | concept source for implemented mobile skill |
| six2dez Android cheat sheet | `six2dez/pentest-book/blob/master/mobile/android.md` | Cheatsheets | unknown | **study** | none | concept source for implemented mobile skill |
| buggyapp | `rahulkadavil/buggyapp` | Labs | unknown | **reject** | never | not adopted |
| AD-Pentesting-Notes | `nirajkharel/AD-Pentesting-Notes` | Active Directory | unknown | **reject** | never | out of lane |
| BadBlood | `davidprowe/BadBlood` | Active Directory | GPL-3.0 | **reject** | never | out of lane |
| AndroidPentest101 | `dn0m1n8tor/AndroidPentest101` | Similar projects | unknown | **study** | none | index only |
| awesome-android-security | `saeidshirazi/awesome-android-security` | Similar projects | unknown | **study** | none | index only |
| awesome-bugbounty-tools | `vavkamil/awesome-bugbounty-tools` | Similar projects | unknown | **study** | none | index only |
| awesome-pentest | `enaqx/awesome-pentest` | Similar projects | unknown | **study** | none | index only |
| awesome-reversing | `tylerha97/awesome-reversing` | Similar projects | unknown | **study** | none | index only |

## Implemented now

These entries already have first-party code, tests, and a documented gate:

- **`tools/jwt_inspect.py`** — offline JWT header/claim decoding. No signature
  verification, JWKS/network fetch, cracking, or replay. Output is `0600`; claims
  remain hypotheses until the JWT oracle validates the boundary. See
  [`docs/JWT.md`](JWT.md).
- **`tools/sast_scan.py`** — local-only Semgrep adapter. Explicit local ruleset,
  no URL/registry config, hypotheses only, `0600` output. See
  [`docs/SAST.md`](SAST.md).
- **`skills/mobile/SKILL.md`** — static Android/iOS analysis pack. The reviewed
  mobile cheat sheets are concept sources; acquisition and device use remain
  scope-gated.
- **`tools/key_validator.py` / `tools/secret_scanner.sh` /
  `tools/git_history_scan.py`** — keyhacks-style dry-run validation and
  TruffleHog-backed secret discovery, with masking and operator gates.

## Hard stops

The following are `never` for this framework, regardless of convenience:

- `samet-g/tornado` — reverse shell over Tor.
- `fullhunt/log4j-scan` — stale one-CVE exploit scanner.
- `epinna/tplmap` — SSTI/code-injection exploitation.
- `machinexa2/Nemesis` — dead 404 and a name collision with unrelated
  infostealer repositories.
- `trickest/inventory` as a **scope source** — discovery lead only; the
  HackerOne profile and `target_prompt.md` are the only scope sources.
- `secureCodeBox`, `Dependency-Track`, `reNgine`, and the AD/lab entries — out of
  lane or heavy infrastructure, not local proof tools.

## How to promote an entry

An entry moves from `study`/`defer` to `adapter`/`implemented` only through all of
these steps, in order:

1. **Pin the source.** Record the canonical repository, the exact commit or
   release, and the date. A redirect, `latest`, or moving branch is not a pin.
2. **Record the license.** Add the SPDX identifier (or `unknown`) and confirm that
   the intended use, including rulesets and wordlists, is compatible. No license
   means no vendoring and no code copying.
3. **Write a first-party adapter.** Keep the external tool optional. Prefer a
   local-only path, explicit caps, explicit config, `0600` output, and no target
   traffic. Never auto-run an installer.
4. **Add tests and a fixture.** Cover success, malformed input, missing binary,
   cap/timeout, no-network behavior, masking, and output permissions. Findings
   must remain hypotheses until the vulnerability-specific oracle runs.
5. **Declare the gate.** Set `none`, `scope`, `operator`, or `credentials` in the
   JSON and enforce the same gate in code. `never` entries are not promotable
   without a new written review.
6. **Obtain operator approval** for any live traffic, credential use, state
   change, external infrastructure, or submission boundary. Approval is an
   audited artifact, not a chat sentence.
7. **Update this registry and the tool matrix.** Add the entry to
   `tools/tool_matrix.py` (first-party or external detection), run the full test
   suite, and record the exact commands and results in the engagement result.

## Checks

```bash
python3 -c "import json; json.load(open('knowledge/tool_capabilities.json'))"
python3 tools/tool_matrix.py --json
python3 -m pytest -q tests/test_jwt_inspect.py
```
