# Source Leak Analysis — Summary

**Phase:** 1 / 2 / 3 | **Tools:** `js_analyzer.py`, `git_exposure.py`, `git_history_scan.py`, `key_validator.py`, `passive_urls.py`

Four high-signal lanes:

1. `passive_urls.py` — Wayback + Common Crawl + `gau`, scope-filtered historical URLs.
2. `js_analyzer.py` — endpoints, target-specific parameter wordlists, masked client-side secrets.
3. `git_exposure.py` / `git_history_scan.py` — scope-gated `.git` evidence and local-clone history secrets.
4. `key_validator.py` — dry-run identity checks; `--allow-live` + approved operator-gate artifact + `--acknowledge-provider-sharing` required.

Rules: leads are not authorization; scope_guard is binding; secrets stay masked unless
`--write-raw`/`--write-raw-secrets` plus `--allow-raw-secrets` writes a 0600 file; never execute captured repo files.

Load the full `SKILL.md` for the workflow, gates, and negative-verdict rules.
