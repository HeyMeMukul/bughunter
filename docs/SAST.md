# Local SAST Adapter (Semgrep)

`tools/sast_scan.py` runs Semgrep over **local** source trees and emits
**hypothesis-only** JSON. It fills the source-review lane that REA, `js_analyzer.py`,
and the HTTP oracles do not cover: data-flow and pattern matches in a cloned public
repository, leaked source, or an extracted bundle.

This adapter is not a scanner service and not a finding generator. A Semgrep match is a
lead. The vulnerability-specific oracle still decides confirmation.

## Non-goals

- No `--url`, no remote repository fetch, no registry config, no auto-download.
- No installation of Semgrep, rules, or target source.
- No write to `engagement/findings/`, `FIND-XXX.json`, or any finding lifecycle state.
- No replacement for REA on JavaScript bundles, browser state, or mobile artifacts.
  Those still require the `ev_` evidence described in `docs/REA_DEFAULT.md`.

## Install (optional binary)

Semgrep is an optional external binary. Pin a release approved by the operator; do not
track `latest`:

```bash
pipx install semgrep==1.188.0
semgrep --version
```

Without Semgrep the adapter fails closed with exit code `3` and a clear message. It never
installs anything itself. No new Python dependency is required by the adapter.

## Rulesets

- `--config` is required and must be a **local** file or directory.
- Registry names (`p/...`, `r/...`), `auto`, `registry`, `default`, and URLs are rejected
  because they trigger downloads.
- Pin the ruleset to a commit and record its license. Semgrep rulesets carry their own
  licenses, separate from the Semgrep engine.
- The summary records the ruleset path, kind, file count, and SHA-256. For a directory,
  the hash covers sorted relative paths plus each file hash.

## Usage

```bash
python3 tools/sast_scan.py ./engagement/recon/source/acme-app \
  --config ./engagement/recon/source/rules/acme-rules.yml \
  --output-dir engagement/recon/sast \
  --json
```

With explicit caps:

```bash
python3 tools/sast_scan.py ./src \
  --config ./rules/ \
  --max-files 1000 \
  --max-file-bytes 1048576 \
  --max-total-bytes 33554432 \
  --max-findings 200 \
  --timeout 90
```

The adapter invokes Semgrep with:

```text
semgrep scan --json --quiet --metrics=off --disable-version-check --no-git-ignore \
  --config <local-config> --max-target-bytes <cap> --timeout 30 <local files...>
```

`--metrics=off` and `--disable-version-check` disable Semgrep telemetry and update checks.
The adapter itself makes no network calls and has no URL mode. It does not sandbox the
external binary; if the engagement requires hard egress control, run it in the local
network-isolated analysis environment.

## Output contract

Both files are mode `0600`:

| File | Contents |
|---|---|
| `sast_hypotheses.json` | `promotion: "blocked"`, a note, and `hypotheses[]` |
| `summary.json` | tool/config pins, Semgrep version, caps, counts, skip reasons, errors |

Each hypothesis has:

```json
{
  "id": "H-SAST-0001",
  "check_id": "ruleset.rule-id",
  "path": "/local/path/file.py",
  "start_line": 12,
  "end_line": 12,
  "severity": "ERROR",
  "message": "...",
  "metadata": {"category": "security"},
  "source": "semgrep",
  "status": "hypothesis",
  "promotion": "blocked",
  "requires_oracle": true
}
```

- `status` is always `hypothesis`; there is no `confirmed` value.
- `promotion` is always `blocked`; the adapter never advances the finding lifecycle.
- `requires_oracle` is always `true`.
- Source snippets (`extra.lines`) are intentionally not copied; only the rule message and
  selected metadata are retained.
- The summary uses `hypotheses`, never `findings`.

## Caps and failures

| Control | Default | Hard limit |
|---|---|---|
| `--max-files` | 2000 | 20000 |
| `--max-file-bytes` | 2 MiB | 25 MiB |
| `--max-total-bytes` | 64 MiB | 256 MiB |
| `--max-findings` | 500 | 5000 |
| `--timeout` (overall) | 120 s | 600 s |
| Per-file Semgrep timeout | 30 s | fixed |

Symlinks, binary/media extensions, oversized files, and files past the total-byte cap are
skipped and counted. A truncated scan sets `truncated: true`; it must be reported, not
silently treated as full coverage.

| Exit | Meaning |
|---|---|
| `0` | Scan completed; zero or more hypotheses |
| `2` | Usage, local path, config, or cap error |
| `3` | Semgrep missing or failed to start |
| `4` | Overall timeout |
| `5` | Semgrep returned invalid JSON |

## Scope and promotion

- Source acquisition follows the program profile. A public repository, leaked archive, or
  extracted bundle is not authorization by itself.
- A match is a hypothesis. Confirm it with the matching oracle, capture evidence, and run
  the normal finding lifecycle. Never edit a finding state from this output.
- Report the ruleset pin, file counts, skip reasons, and truncation next to every result.

## Checks

```bash
python3 -m pytest -q tests/test_sast_scan.py
python3 -m py_compile tools/sast_scan.py
python3 tools/tool_matrix.py --json
```
