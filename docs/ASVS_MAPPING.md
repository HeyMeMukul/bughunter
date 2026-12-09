# ASVS Coverage Map

This map connects the OWASP Application Security Verification Standard (ASVS)
categories to the framework's existing phases, skills, tools, and evidence
gates. It is methodology-level: it uses short category labels only, copies no
ASVS requirement text, and contains no target data.

Coverage is judged against the framework's **proof-first** workflow, not against
a checkbox audit:

- **covered** — a skill, tool, oracle, and evidence path exist for the class.
- **partial** — some artifacts exist, but a checklist, oracle, or phase handoff
  is missing.
- **gap** — no framework artifact covers the category.

The ASVS standard itself is a `study` entry in
[`docs/TOOL_CAPABILITIES.md`](TOOL_CAPABILITIES.md); this map is the only
framework integration.

## Map

Phase numbers refer to `phases/0-recon` through `phases/5-reporting`.

| ASVS area | Phase(s) | Coverage | Framework artifacts | Next step |
|---|---|---|---|---|
| **Authentication** | 2-4 | partial | `skills/jwt/SKILL.md`, `skills/oauth/SKILL.md`, `skills/oauth-ato/SKILL.md`, `skills/mfa-bypass/SKILL.md`, `skills/session-management/SKILL.md`, `tools/jwt_inspect.py`, `tools/oracles/auth_bypass.py` | Add a password-policy, account-recovery, and lockout checklist to `skills/session-management/SKILL.md` (or a dedicated auth skill). Test recovery/lockout only with disposable accounts. |
| **Session Management** | 2-4 | covered | `skills/session-management/SKILL.md`, `skills/jwt/SKILL.md`, `skills/csrf/SKILL.md`, `skills/browser-sessions/SKILL.md`, `tools/clean_replay.py` | Keep cookie-attribute, rotation, invalidation, and replay checks current after auth changes. |
| **Access Control** | 2-4 | covered | `skills/idor/SKILL.md`, `skills/bfla/SKILL.md`, `skills/mass-assignment/SKILL.md`, `tools/oracles/bola.py`, `tools/oracles/auth_bypass.py` | Record each new object type and role pair in the coverage ledger; no new tool needed. |
| **Validation / Sanitization / Encoding** | 3-4 | covered | `skills/xss/SKILL.md`, `skills/sqli/SKILL.md`, `skills/ssti/SKILL.md`, `skills/xxe/SKILL.md`, `skills/command-injection/SKILL.md`, `skills/ldap-injection/SKILL.md`, `skills/xpath-injection/SKILL.md`, `skills/crlf-injection/SKILL.md`, `skills/path-traversal/SKILL.md`, `tools/oracles/`, `tools/response_diff.py` | Keep one oracle per class; add a new skill only when a parser/encoding class has no oracle. |
| **Stored Cryptography** | 1-3 | partial | `tools/secret_scanner.sh`, `tools/git_history_scan.py`, `tools/js_analyzer.py`, `tools/key_validator.py`, `tools/jwt_inspect.py`, `docs/SAST.md` | Add a weak-crypto source-review checklist and pinned local Semgrep rules (hard-coded keys, weak hashes, insecure randomness). Do not attempt key recovery or crypto breaking. |
| **Error Handling / Logging** | 2-3 | partial | `skills/mapping/SKILL.md` (M4.5 signal detection), `skills/crlf-injection/SKILL.md`, `tools/response_diff.py`, `tools/evidence/redact.py`, `docs/PROOF_AND_COVERAGE.md` | Add an error/log-leakage checklist to the mapping skill: stack traces, debug IDs, secrets in errors, and log-injection indicators. Capture only redacted evidence. |
| **Data Protection** | 3-5 | partial | `skills/_shared/SKILL_CONTRACT.md`, `tools/evidence/redact.py`, `tools/secret_output.py`, `tools/key_validator.py`, `docs/PRE_SUBMISSION_REVIEW.md` | Add a data-classification/PII handling section to the shared contract and require a redaction check before report generation. No new target traffic. |
| **Communications** | 0-2 | partial | `tools/scope_http.py` (TLS verification and address pinning), `tools/recon/tech_detect.sh`, `tools/waf_detect.sh`, `skills/recon-infra/SKILL.md` | Add a TLS/header baseline checklist (certificate, HSTS, mixed content, redirects) to recon/mapping. Use `scope_http.py` for pinned local analysis. |
| **Malicious Code** | 1-3 | partial | `skills/dependency-confusion/SKILL.md`, `skills/source-leak-analysis/SKILL.md`, `tools/sast_scan.py`, `tools/git_history_scan.py` | Add supply-chain indicators (unpinned dependencies, install scripts, suspicious packages) to the source-review checklist. No malware execution or sandbox detonation. |
| **Business Logic** | 2-4 | covered | `skills/business-logic/SKILL.md`, `skills/race-condition/SKILL.md`, `skills/mass-assignment/SKILL.md`, `skills/chaining/SKILL.md`, `tools/chain_automation.py` | Add reusable per-program invariant templates to the business-logic skill; instantiate them in the coverage ledger. |
| **Files / Resources** | 3-4 | covered | `skills/file-upload/SKILL.md`, `skills/path-traversal/SKILL.md`, `skills/xxe/SKILL.md`, `tools/oracles/file_access.py` | Keep the controlled file-access oracle as the only confirmation path; no arbitrary file dumps. |
| **API / Web Service** | 1-4 | covered | `skills/graphql/SKILL.md`, `skills/websocket/SKILL.md`, `skills/jwt/SKILL.md`, `skills/oauth/SKILL.md`, `skills/mapping/SKILL.md`, `tools/api_spider.py`, `docs/REA_DEFAULT.md` | Keep route/schema inventory REA-first; static routes are inventory, never reachability. |
| **Configuration** | 0-3 | partial | `skills/cloud-misconfig/SKILL.md`, `skills/cloud-identity/SKILL.md`, `skills/recon-infra/SKILL.md`, `tools/recon/cloud_enum.sh`, `tools/nuclei_runner.sh`, `tools/nuclei_templates/` | Add a baseline configuration/header checklist (debug flags, default credentials, directory listing, verbose errors) to recon/mapping. Cloud posture tools remain deferred behind credentials. |
| **IoT** | 0-4 if added | gap | None in the current web/mobile lane. | Out of lane. If a program adds IoT assets, write a scoped skill and an operator gate before any device traffic; do not install a lab or reuse web assumptions. |

## Coverage summary

| Coverage | Count |
|---|---:|
| covered | 6 |
| partial | 7 |
| gap | 1 |

The partial rows are the useful next investments: authentication recovery and
lockout, weak-crypto source review, error/log leakage, data classification,
communications baseline, supply-chain indicators, and configuration baseline.
Each is a checklist or small skill addition, not a new scanner.

## How to use this map

1. Pick the ASVS area that matches the asset's depth checklist item.
2. Load the named skill or tool; do not load the whole ASVS document into a
   Worker context.
3. Treat a coverage claim as a **test plan**, not a result. A negative still
   needs the per-asset coverage evidence described in
   `docs/PROOF_AND_COVERAGE.md`.
4. When a row is `partial` or `gap`, record the missing artifact as an explicit
   unknown in the result rather than implying full coverage.
5. Any live test still follows `target_prompt.md`, the program profile, and the
   operator gates. This map is not authorization.

## Maintenance

- Update the table when a skill, oracle, or tool changes name or scope.
- Keep the category labels short; do not paste ASVS requirement text.
- Re-check `docs/REPO_REVIEW_2026-12-05.md` and
  `knowledge/tool_capabilities.json` when adding an external methodology source.
