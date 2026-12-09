# Runtime, Memory, and Measurement Tools

This guide covers the v4.8 layer that turns the framework from a collection of
gates into a measured loop. None of these tools changes a finding's severity or
authorizes a target; they pace, record, index, and report.

---

## 1. Pacing and the request ledger

Profiles:

| Profile | Per host | Burst | In flight | GET cache |
|---|---:|---:|---:|---:|
| `quiet` | 2 req/s | 4 | 1 | 60 s |
| `balanced` | 5 req/s | 10 | 2 | 30 s |
| `aggressive` | 20 req/s | 40 | 4 | 10 s |
| `off` | passthrough | — | — | — |

```bash
python3 tools/net_policy.py profiles
python3 tools/net_policy.py fetch --url https://example.com/api --profile quiet \
    --task TASK-001 --cap 50
python3 tools/net_policy.py summary --task TASK-001
```

- The ledger is `engagement/traces/requests/<task>.ndjson`. Query values,
  userinfo, and credential headers are redacted.
- `--cap` writes a stop artifact when reached and raises `RequestCapExceeded`.
  A capped task must stop, not retry.
- The governor retries 429/503 for bodiless GET/HEAD/OPTIONS, honors
  `Retry-After`, and caches identical GETs per task and credential set.
- Python tools use the governor directly; shell scanners get native rate flags:
  `--rate-profile` on `nuclei_runner.sh`, `path_fuzzer.sh`, and
  `param_discover.sh`.
- `result_quality_gate.py` checks `request_count` against the ledger. The
  ledger is authoritative.

## 2. Trace index

```bash
python3 tools/trace_index.py append --task TASK-042 --kind tool --tool curl \
  --summary "GET /api/items/1 returned another tenant row" \
  --detail engagement/tasks/task-042/artifacts/response-003.http
python3 tools/trace_index.py search --q "another tenant" --limit 20
python3 tools/trace_index.py get --task TASK-042 --step 7
python3 tools/trace_index.py list --task TASK-042
python3 tools/trace_index.py stats
python3 tools/trace_index.py rebuild
```

- NDJSON is the source of truth; the SQLite FTS5 index is rebuildable.
- Secrets and credential headers are masked before indexing.
- A search returns summaries and handles only; `get` returns the full detail.

## 3. Lessons

```bash
python3 tools/lessons.py extract --findings-dir engagement/findings
python3 tools/lessons.py select --program example --asset-class api --mode shadow
python3 tools/lessons.py select --program example --asset-class api --mode inject \
  --inject-task tasks/task-042-test.md
python3 tools/lessons.py adopt --id LESSON-abc12345
python3 tools/lessons.py retire --id LESSON-abc12345
```

- Admission: cue, action, and at least one evidence reference. Nothing else is
  accepted.
- Extraction creates `candidate`; only a human `adopt` changes the status.
  A `fixed` or `inconclusive` retest also produces a `caution` lesson.
- `shadow` logs what would be shown; `inject` replaces the marker block in one
  task file. The block is framed as data, not instructions.
- Scope: a program/asset-class lesson is only selected for that scope; a generic
  lesson is visible everywhere.

## 4. Outcome card

```bash
python3 tools/outcome.py card --program example
python3 tools/outcome.py card --program example --task TASK-042
python3 tools/outcome.py status --program example
```

Includes findings by disposition and severity, result verdicts, retests,
coverage entries/gaps, requests, hours, and skill misses. The card is written
to `engagement/metrics/<program>-outcome.json` and appended to
`engagement/metrics/outcomes.ndjson`.

## 5. Skill misses

```bash
python3 tools/skill_usage.py record --skill graphql-batching --miss \
  --task TASK-042 --cue "batch queries in one request"
python3 tools/skill_usage.py record --skill idor --found --task TASK-042
python3 tools/skill_usage.py gaps --limit 20
python3 tools/skill_usage.py summary
```

Use the gap report to choose the next skill to write; a miss is a backlog item,
not a task failure.

## 6. Scope-pinned HTTP

```bash
python3 tools/scope_http.py check --url https://api.example.com/x \
  --profile engagement/programs/example.json
python3 tools/scope_http.py fetch --url https://api.example.com/x \
  --profile engagement/programs/example.json --output response.http
```

- Resolves the name, checks every address against the program scope and the
  private/reserved/metadata deny ranges, then connects to the checked address
  with the original Host and TLS SNI.
- Re-checks every redirect hop.
- `--allow-private` is for a lab only; it still enforces the scope profile.

## 7. Command policy

```bash
python3 tools/command_policy.py check --command "git push --force" --prefix "git push"
python3 tools/command_policy.py check --command "rm -rf /tmp/x"
python3 tools/command_policy.py scan --file tasks/task-042-test.md
```

- Exit 0 allow, 2 ask, 3 deny.
- An argv prefix matches only one simple command. Pipes, lists, redirections,
  substitutions, wrappers, and `sh -c` never inherit an allow.
- `task_validator.py` warns on high-risk commands in task code fences.

## 8. Scanner ingest

```bash
python3 tools/scan_ingest.py --input nmap.xml --output engagement/recon/nmap.ingest.json
python3 tools/scan_ingest.py --input nuclei.jsonl --source nuclei --output ...
python3 tools/scan_ingest.py --input httpx.jsonl --source httpx --output ...
python3 tools/scan_ingest.py --input ffuf.json --source ffuf --output ...
```

- Only typed fields enter summaries; target-shaped free text is one inert
  quoted string in the fact detail.
- Caps at 50,000 items by default; dedupes assets and facts.

## 9. Retest

```bash
python3 tools/retest.py record --finding FIND-001 --verdict reproduced \
  --oracle tools/oracles/bola.py --evidence engagement/evidence/FIND-001 \
  --note "same cross-tenant row on the current build"
python3 tools/retest.py latest --finding FIND-001
python3 tools/retest.py summary
```

The ledger is `engagement/retests/FIND-*.ndjson`. The original finding and its
evidence bundle are not modified.

## 10. HAR and replay

```bash
python3 tools/traffic_har.py export --bundle engagement/evidence/FIND-001 \
  --output engagement/reports/FIND-001.har
python3 tools/replay_capture.py --bundle engagement/evidence/FIND-001 \
  --profile engagement/programs/example.json \
  --header "Authorization: Bearer <fresh>" --output replay.json
```

HAR 1.2 is the interchange format. Replay is scope-pinned and compares status
and body; a redacted bundle is not a credential store, so pass fresh auth
headers when needed.

## 11. Graph store

```bash
python3 tools/graph_store.py init
python3 tools/graph_store.py ingest-findings --findings-dir engagement/findings
python3 tools/graph_store.py ingest-coverage --coverage-file engagement/coverage.json
python3 tools/graph_store.py lineage --node 3 --depth 5
python3 tools/graph_store.py untested --program example
python3 tools/graph_store.py stats
```

SQLite index of assets, nodes, edges, and anchors. JSON/Markdown remains the
source of truth; the graph is for lineage and untested-asset queries.

## 12. Task close sequence

1. `result_quality_gate.py results/result-NNN.json` (coverage + ledger).
2. `coverage_ledger.py record ...` for every tested surface (if not in the result).
3. `trace_index.py append ...` for the final synthesis step.
4. `outcome.py card --program <handle>`.
5. `lessons.py extract`; select in `shadow`; adopt only after human review.
6. `skill_usage.py gaps` when a technique had no skill.
7. `retest.py record` when the finding was rechecked later.
