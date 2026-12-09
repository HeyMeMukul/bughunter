---
name: cloud-identity
description: Cloud identity and metadata abuse testing. Use when a workload can reach an instance metadata service, when a CI/CD pipeline mints cloud credentials, when an IAM role trusts an OIDC provider, or when a service proxies requests from a cloud-hosted environment. Covers IMDS reachability, workload identity, OIDC trust-policy confusion, and CI token boundaries with proof-only stop conditions.
---

# Cloud Identity and Metadata Abuse

Cloud workloads usually hold identity implicitly: an instance profile, a
Kubernetes service account, a CI job token, or a federated OIDC trust. The bug is
not "the metadata endpoint exists"; it is that an **untrusted request path** can
reach identity material or make the workload act with its own privileges.

This skill proves reachability and boundary confusion. It never turns a proof into
credential use, lateral movement, or persistence.

## Operating Boundary

- Read-only, lowest-impact proof. Request the smallest metadata document that
  proves reachability; do not retrieve secret access keys, session tokens, or
  private keys.
- If a response contains credentials, **stop immediately**, do not store or reuse
  them, redact the value, and record only the field name and a hash of the
  surrounding response.
- Credential use, role assumption, cross-account access, and any state change are
  operator-approval gates. `tools/key_validator.py` is dry-run by default and live
  checks require `--allow-live` plus the `credential_validation` operator gate.
- No persistence (new users, keys, roles, trust edits), no resource enumeration
  beyond the single proof, no data access with a workload identity.
- Confirm the environment is a lab or an in-scope production asset. Metadata
  endpoints on third-party infrastructure are out of scope by default.

## Attack Classes

| Class | What to prove |
|---|---|
| IMDS reachability | A request path reaches the metadata service and returns workload identity data |
| SSRF-to-IMDS chain | An application fetch/proxy primitive reaches IMDS from the workload |
| Workload identity | A pod/task/service can obtain role credentials or a projected token it should not expose |
| OIDC trust policy | A role trusts a subject/claim an attacker can satisfy (repo, branch, environment, audience) |
| CI token boundary | A workflow token or environment secret crosses a trust boundary (fork PR, artifact, log, cache) |
| Confused deputy | A privileged service performs an identity action on behalf of an unprivileged caller |

---

## Phase 1: Baseline

1. Identify the hosting model from headers, DNS, error pages, and the app's own
   documentation: AWS EC2/ECS/EKS, GCP Compute/GKE/Cloud Run, Azure VM/AKS/App
   Service, or self-hosted.
2. Record the request path that will carry the test: SSRF parameter, webhook,
   URL preview, image fetcher, PDF generator, proxy endpoint, or CI job.
3. Confirm the path reaches an **external** host you control first
   (`[EXTERNAL INFRA REQUIRED]`). That proves the fetch primitive before any
   metadata request. Use a lab listener, not a third-party service.
4. Record the exact baseline response for a benign URL: status, length, timing,
   body markers, and whether redirects are followed.

### Reasoning Checkpoint

```
[PHASE-1] Baseline
[PROVIDER] {aws / gcp / azure / unknown}
[PATH] {ssrf param / webhook / ci job / other}
[EXTERNAL-FETCH] {confirmed / not confirmed / untested}
[REDIRECTS] {followed / blocked / unknown}
[DECISION] {Proceed / No fetch primitive — STOP}
```

---

## Phase 2: Confirmation

### 2.1 IMDS reachability

Use the smallest identity document, in this order, and stop at the first success:

| Provider | Safe proof endpoint | Notes |
|---|---|---|
| AWS IMDSv2 | `PUT /latest/api/token` then `GET /latest/meta-data/instance-id` | Token proves IMDSv2; instance-id proves reachability without secrets |
| AWS IMDSv1 | `GET /latest/meta-data/instance-id` | If v1 answers, note the missing token requirement |
| GCP | `GET http://metadata.google.internal/computeMetadata/v1/instance/id` with `Metadata-Flavor: Google` | Header control is part of the proof |
| Azure | `GET http://169.254.169.254/metadata/instance/compute/vmId?api-version=2021-02-01` with `Metadata: true` | Header control is part of the proof |
| ECS | `GET http://169.254.170.2/v2/credentials` (only if already exposed) | Prefer `/task` metadata fields; do not read credentials |
| EKS / GKE | Projected service-account token path or pod identity endpoint | Read the audience/role name, not the token body |

Do **not** request `/latest/meta-data/iam/security-credentials/<role>` on AWS or
the equivalent secret-bearing path. Listing the role name is enough to prove that
the workload has an identity; the credential itself is not needed for the report.

If the provider requires a header the primitive cannot set, record that as a
control and move to a different primitive (redirect, header injection, proxy).

### 2.2 Workload identity exposure

- Can an application endpoint return environment variables, projected tokens, or
  an internal identity document? Test with a synthetic canary variable first.
- Does a pod/task metadata endpoint expose a role or service account to a tenant
  that should not see it?
- Does a shared worker reuse identity across tenants (tenant A's job executes with
  the platform role)?

### 2.3 OIDC trust-policy confusion

Test only with an attacker-controlled repository/workflow that you own, and only
after operator approval (`[EXTERNAL INFRA REQUIRED]`).

- Read the trust policy if it is exposed (public repo, misconfigured API, error
  message). Record `sub`, `aud`, `repo:`, `ref:`, and environment conditions.
- Check for wildcards: `repo:org/*`, `repo:org/repo:*`, `ref:refs/heads/*`,
  missing `aud`, or a condition on a claim the attacker controls.
- Check fork and PR events: `pull_request` from a fork normally has a read-only
  token and no secrets; `pull_request_target` can expose secrets. Confirm which
  event the workflow uses before claiming a boundary crossing.
- Prove the trust confusion with a **no-op** role (a role that only returns its own
  ARN/identity) or by reading the role name from an error. Do not assume the role
  or access cloud resources.

### 2.4 CI token boundaries

- `GITHUB_TOKEN` / `CI_JOB_TOKEN` / cloud workload tokens: default permissions,
  fork behavior, environment protection rules, and artifact/cache poisoning.
- Can a lower-trust job write an artifact, cache entry, or container image that a
  higher-trust job consumes?
- Are secrets printed in logs, exposed in artifacts, or available to untrusted
  PR code? Test with a canary secret, never a real one.

### Confidence

| Level | Evidence |
|---|---|
| HIGH | Metadata identity document returned through the application path, or a role/OIDC trust proven assumable by an attacker-controlled subject without using it |
| MEDIUM | Reachability proven but identity fields withheld, or CI boundary crossed with a canary only |
| LOW | Error/header difference only; no identity data or boundary proof |

### Reasoning Checkpoint

```
[PHASE-2] Confirmation
[PROVIDER] {provider}
[PRIMITIVE] {ssrf / redirect / webhook / ci job / oidc}
[PROOF] {instance-id / role name / audience / canary / trust condition}
[HEADER-CONTROL] {yes / no / not needed}
[CONFIDENCE] {HIGH / MEDIUM / LOW}
[DECISION] {Proceed / Pivot once / Negative verdict}
```

---

## Negative Verdict

A **true negative** requires:

- Every applicable primitive was tried (direct fetch, redirect, header injection,
  alternate metadata host/IP form) and none returned identity data.
- The control is explainable: IMDSv2 required with hop limit 1, egress proxy
  allowlist, header requirement the primitive cannot satisfy, or no SSRF primitive.
- The baseline still reproduces and the session is valid.
- The request cap was respected; timeouts alone are not a negative.

An inconclusive result (timeouts, WAF blocks, unknown provider) stays `partial`
and is re-tested in a fresh session or with a different primitive.

```
[VULN-NEGATIVE]
[PROVIDER] {provider}
[PRIMITIVES-TESTED] {direct, redirect, header, alternate host}
[SIGNAL] {what was observed}
[CONTROL] {why the boundary held}
[ACTION] Close this hypothesis; do not report "IMDS exists" without reachability.
```

---

## Phase 3: Impact Demonstration

Enter only at HIGH confidence, and only with operator approval for anything beyond
a read-only identity document.

1. **Minimum proof:** instance-id, role name, service-account email, or token
   audience returned through the untrusted path.
2. **Boundary proof:** show that the path is reachable by an unprivileged role or
   an external attacker, not just by an already-admin user.
3. **Do not use the identity.** No `sts:AssumeRole`, no cloud API calls with the
   token, no data access. If the program requires proof of access, stop and ask
   the operator; that is a separate, gated engagement step.
4. Stop at the first sufficient proof and preserve the redacted response hash.

### Reasoning Checkpoint

```
[PHASE-3] Impact
[PROOF] {identity field returned}
[REACHABILITY] {unauthenticated / low-priv user / tenant boundary}
[CREDENTIALS-USED] NO
[STOP-REASON] {minimum sufficient impact reached}
```

---

## Session Re-verification

Re-verify when:

- cloud credentials or session tokens expire during the test;
- the source IP, region, or workload instance changes;
- IMDS responds differently after a retry (rate limiting, token requirement);
- a CI run changes runner image, permissions, or environment protection rules.

Re-send the benign external-fetch baseline and the safe metadata proof. If the
baseline fails, stop and mark `partial`; do not use a stale or throttled response
as evidence of absence.

---

## Evidence Contract

Record: hypothesis ID, provider and service, request path, exact request/response
(status, headers, body field names), redacted identity value plus SHA-256,
baseline comparison, account/role used, request count, stop reason, and whether
any credential was observed. Never store credential material in the evidence
bundle; if it appeared, record the field name and rotate/notify per program policy.

## Things to Do

- Prove the external fetch primitive before touching a metadata endpoint.
- Request the smallest identity document and stop at the first success.
- Test header requirements and redirect behavior as part of the primitive.
- Verify the caller's privilege level so the finding is a boundary crossing.
- Use canary secrets in CI tests and never real ones.
- Prefer "identity reachable" over "credential extracted" in the report.

## Things Not to Do

- Do not retrieve, store, or use IAM keys, session tokens, or service-account keys.
- Do not assume a role, call cloud APIs, or access data with a workload identity.
- Do not create users, keys, roles, trust policies, or persistence.
- Do not enumerate cloud resources beyond the single proof.
- Do not test metadata endpoints on third-party or out-of-scope infrastructure.
- Do not claim OIDC trust abuse without an attacker-controlled subject and a
  no-op proof.

## Cross-Skill Links

- [[ssrf]] — the most common path to IMDS and internal identity endpoints
- [[cloud-misconfig]] — storage, IAM, and network exposure around the same workload
- [[ai-llm-apps]] — agent tools often carry the workload identity
- [[dependency-confusion]] — CI token and package-registry boundaries
- [[report-quality]] — redaction and severity framing for identity findings
