# Offline JWT Inspector

`tools/jwt_inspect.py` decodes the header and payload of a compact JWT and reports
the claims that matter for authorization review. It is a **local decoder**, not a
verifier, a cracker, or a replay tool.

The inspector is intentionally narrow: it helps a Worker read a token and record
evidence without putting the raw token, signature, or a target request into the
transcript. The JWT skill and the JWT oracle still decide whether the server
actually trusts a modified token.

## Usage

```bash
# Preferred: keep the token in a local file, not in shell history or argv.
python3 tools/jwt_inspect.py @engagement/evidence/token.txt

# Raw token or an Authorization value.
python3 tools/jwt_inspect.py "eyJhbGciOiJIUzI1NiJ9...."
python3 tools/jwt_inspect.py "Bearer eyJhbGciOiJIUzI1NiJ9...."

# Machine-readable report and a private file.
python3 tools/jwt_inspect.py @token.txt --json --out engagement/evidence/jwt.json

# Adjust the clock-skew window (default 60 seconds).
python3 tools/jwt_inspect.py @token.txt --skew 120
```

`@path` accepts a file containing a raw token, `Bearer <jwt>`, or an
`Authorization: Bearer <jwt>` line. A file is limited to 64 KiB. The output file
is created with mode `0600`; the tool refuses to write through a symlink.

## What it reports

| Field | Meaning |
|---|---|
| `alg` / `alg_family` | Header algorithm, classified as `none`, `HS`, `RS`, `ES`, `PS`, `other`, or `missing` |
| `typ`, `kid`, `jku`, `x5u` | Header metadata; `jku`/`x5u` are reported but never fetched |
| `exp`, `nbf`, `iat` | NumericDate, UTC ISO time, delta versus inspection time, and status under the configured skew |
| `iss` | Issuer string |
| `aud` | Audience value with `type` (`string`/`list`), `count`, and values |
| `scope` / `scp` | OAuth scopes, split into values with a count |
| `roles` / `permissions` | Authorization claims, normalized to values with a count |
| `tenant` | First present tenant-like claim (`tenant`, `tenant_id`, `tid`, `org_id`, `org`) |
| `email_verified` | Claim value when present |
| `token_profile` | Access/refresh/id classification, calculated lifetime, and long-lived flag |

Warnings are emitted for, among other things:

- `alg=none`, missing algorithms, unknown algorithms, and an empty signature on a
  signed algorithm;
- expired tokens, `nbf` in the future, `iat` in the future, and `exp <= iat`;
- missing `exp`, missing `aud`, missing `iss`, and `email_verified: false`;
- access/id lifetimes over **1 hour** and refresh lifetimes over **30 days**;
- suspicious `kid` characters and external `jku`/`x5u` key references.

Every observation is `promotion: blocked` and `requires_oracle: true`. The
document always carries a `promotion: blocked` field and a caveat.

## What it does not prove

- **No signature verification.** A decodable token is not a valid token. The
  signature may be absent, forged, or signed by a key the server does not trust.
- **No JWKS or network fetch.** `jku`, `x5u`, `iss`, and `aud` are strings in the
  token; the inspector never resolves them or contacts the issuer.
- **No cracking.** HS* classification does not test secret strength, and no
  wordlist or hashcat path exists here.
- **No replay.** The token is never sent to a target or provider.
- **No authorization conclusion.** `roles`, `permissions`, `scope`, and `tenant`
  are claims, not server-side grants. A privileged-looking claim is a hypothesis
  until the endpoint behavior is tested.
- **No vulnerability from age alone.** A long-lived or expired token is a review
  signal; only the server's acceptance/rejection behavior and the JWT oracle can
  establish impact.

## Scope and approval gates

- Token acquisition must follow the program profile, the operator checklist, and
  `target_prompt.md`. A token found in a public repository, a leaked archive, or a
  third-party index is not authorization to use it.
- The inspector is local-only and sends no traffic. It does not need a program
  profile because it never contacts an asset.
- Do not paste real tokens into chat, issue trackers, or shared logs. Keep them in
  an ignored local file and pass `@path`; the output is intended for the local
  evidence directory.
- Any test of whether the server accepts a modified token belongs to the
  [[jwt]] skill: use a disposable test account, the smallest reversible change,
  and the JWT oracle. Victim-account state changes, token replay, and
  external key infrastructure are operator-approval gates.
- `jwt_tool` is **not** installed or invoked by this tool. If an operator later
  approves the optional binary, it remains a testing aid behind the same skill
  and oracle; its GPL license and cracking features are not part of this
  implementation.

## Promotion path

1. Decode the token and record the masked descriptor and claim observations.
2. Compare the token with the baseline requests in the JWT skill.
3. Test one boundary at a time with the JWT oracle (algorithm handling, claim
   trust, key resolution, expiry enforcement, audience/issuer binding).
4. Capture request/response evidence and a clean replay.
5. Only then may a finding advance through `tools/finding_state.py` and the
   submission firewall. The inspector itself never writes a finding.

**JWT claims are evidence only after the JWT oracle validates the boundary.**

## Exit codes

| Exit | Meaning |
|---:|---|
| `0` | Decoded successfully; zero or more hypothesis observations |
| `2` | Usage error, malformed/non-JWT input, unreadable file, or output write failure |

## Checks

```bash
python3 -m pytest -q tests/test_jwt_inspect.py
python3 -m py_compile tools/jwt_inspect.py
python3 tools/tool_matrix.py --json
```
