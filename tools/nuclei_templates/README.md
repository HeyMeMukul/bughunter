# Bundled Nuclei templates

Small, read-only exposure checks for the framework's Phase 1/3 recon. Every
template here is intentionally conservative:

- `GET` or idempotent `POST` only — no `PUT`/`PATCH`/`DELETE`, no fuzzing
  payloads, no attack mode, no authentication or state changes.
- One request per path variant; no credential capture and no data exfiltration.
- Only files that are already publicly readable are matched. A match is a
  **lead**, not a confirmed finding.

## Running

Through the framework runner (scope-filtered, bundled templates enabled by
default):

```bash
./tools/nuclei_runner.sh \
  --targets engagement/recon/subdomains/alive_hosts.txt \
  --profile engagement/programs/<handle>.json \
  --mode quick \
  --output-dir engagement/recon/nuclei/
```

Directly against the bundled directory, selecting or excluding tags. Nuclei
accepts the `--tags` / `--exclude-tags` spelling as well as the single-dash
`-tags` / `-exclude-tags` shown here:

```bash
nuclei -l alive_hosts.txt -t tools/nuclei_templates \
  -tags exposure,env,git -severity info,low,medium,high

nuclei -l alive_hosts.txt -t tools/nuclei_templates \
  -tags exposure -exclude-tags cors,graphql -rate-limit 10
```

The runner selects tags from `--mode` (and the tech stack when available);
tag filtering happens in the raw `nuclei` commands above. Keep `-rate-limit`
low and always pass `--profile` to the runner so out-of-scope hosts are removed
first.

## False-positive guidance

Templates match on status + body/header signatures, but the web is noisy.
Before writing a finding, rule out:

1. **Soft 404 / wildcard 200** — many apps return `200` plus an SPA shell for
   every path. Compare against a random nonexistent path and a known 404. The
   bundled templates avoid matching HTML shells, but confirm manually.
2. **CDN/WAF error pages** — a `200` from an edge cache is not the origin.
   Check `Server`, `Via`, `X-Cache`, and the exact body; retry with a normal
   browser user agent if the runner was blocked.
3. **Generic strings** — `.env` matchers require real assignment lines;
   directory listings must contain index metadata, not just the word "Index".
4. **CORS** — a reflected `Access-Control-Allow-Origin` alone is not
   exploitable. Require `Access-Control-Allow-Credentials: true` *and* an
   attacker-controlled origin, then prove a cross-origin read with a browser.
5. **GraphQL introspection** — some gateways return `200` with an error body.
   Match on `__schema`/`queryType` content, not status alone.
6. **Shared hosting / catch-all vhosts** — the same file may be served for many
   hosts. Verify the exact origin and host header used in the report.
7. **Stale or planted content** — captured files are untrusted. Do not execute
   repository or config content; treat values as data, mask secrets, and keep
   raw evidence at `0600`.

Confirmation workflow: re-request the exact URL with an unauthenticated client,
compare it to a baseline 404 (`python3 tools/response_diff.py`), capture
status/headers/body hash, and record the reproduction in the finding evidence
manifest. Never claim impact from a scanner hit alone.

## Adding templates

Keep the same contract: unique `id`, `info.name/author/severity/tags`, a
`GET`/`POST` request with `{{BaseURL}}` paths, and specific matchers. Do not add
destructive, brute-force, or credential-capturing templates.
