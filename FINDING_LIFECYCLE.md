# Fail-Closed Finding Lifecycle

This is the normative path from an observation to a submission. JSON is the source of truth; Markdown is a rendering.

```
OBSERVED_ANOMALY
      │
      ▼
HYPOTHESIS
      │
      ▼
VULNERABILITY_PROOF_REQUIRED
      ├──────────────► INCONCLUSIVE   (preserved, never reported)
      ├──────────────► NEGATIVE       (adequate coverage required)
      ▼
CAPABILITY_CONFIRMED
      ▼
IMPACT_DEMONSTRATED
      ▼
SCOPE_VERIFIED
      ▼
NOVELTY_REVIEWED
      ▼
CLEAN_REPLAY_PASSED
      ▼
SUBMISSION_READY
      ▼
SUBMITTED
```

## Canonical artifacts

```
schemas/
  finding.schema.json
  test-result.schema.json
  program-profile.schema.json
  evidence-manifest.schema.json
  oracle-result.schema.json
  operator-approval.schema.json

engagement/
  findings/FIND-001.json
  evidence/FIND-001/
    manifest.json
    request-001.raw
    response-001.raw
    oracle-result-001.json
    replay-result.json
    note-001.md
  scope/FIND-001.scope.json
  novelty/FIND-001/
    program-policy.md
    known-issues.md
    hacktivity-search.md
    duplicate-candidates.md
    root-cause-analysis.md
    novelty-decision.md
  approvals/APR-*.json
  reports/report-find-001.md
```

## Commands

```bash
# 1. Create the canonical finding
python3 tools/finding_state.py init \
  --finding FIND-001 --hypothesis HYP-007 --program example \
  --url https://api.example.com/v1/invoices/8842 --type BOLA \
  --root-cause authz.object.invoice.read.missing_tenant_check

# 2. Scope decision (writes the artifact and updates the finding)
python3 tools/scope_guard.py --profile config/program_profile.json \
  --finding-json engagement/findings/FIND-001.json \
  --output engagement/scope/FIND-001.scope.json --write

# 3. Proof oracle (structured evidence, not prose)
python3 tools/oracles/__init__.py bola_cross_account_data_match evidence.json

# 4. Evidence bundle
python3 tools/evidence/capture.py --bundle-dir engagement/evidence/FIND-001 \
  --finding FIND-001 --target https://api.example.com --program example \
  --policy-version 2026-11-06T00:00:00Z \
  --account-role attacker --account-role victim \
  --request request.raw --response response.raw --purpose "cross-account invoice read" \
  --oracle-result oracle-result.json
python3 tools/evidence/validate.py engagement/evidence/FIND-001

# 5. Novelty dossier
python3 tools/novelty_review.py engagement/findings/FIND-001.json \
  --profile config/program_profile.json \
  --known-issues evidence/known-issues.md --hacktivity evidence/hacktivity.md \
  --reviewer alice --attest-searches --write-finding

# 6. Clean-session replay
python3 tools/clean_replay.py engagement/findings/FIND-001.json \
  --evidence replay-evidence.json --profile config/program_profile.json \
  --output engagement/evidence/FIND-001/replay-result.json

# 7. Root-cause identity / dedup
python3 tools/root_cause_fingerprint.py engagement/findings/FIND-001.json --update

# 8. State transitions
python3 tools/finding_state.py transition engagement/findings/FIND-001.json \
  --to CAPABILITY_CONFIRMED --actor lead --reason "oracle passed"
# ... repeat for each state

# 9. Report and firewall
python3 tools/report_generator.py --finding-json engagement/findings/FIND-001.json \
  --mode submission --evidence-manifest engagement/evidence/FIND-001/manifest.json \
  --output engagement/reports/report-find-001.md

# Operator approval artifact (required by the firewall)
python3 tools/operator_gate.py request --finding FIND-001 --action submit_report \
  --reason "report reviewed against evidence" --expected-side-effect "submit one report" \
  --stop-condition "stop if report differs from evidence" \
  --reversal-plan "withdraw if a gate failure is found"
python3 tools/operator_gate.py approve engagement/approvals/APR-XXXX.json \
  --reviewer operator --note "evidence and report reviewed"

python3 tools/submission_firewall.py engagement/findings/FIND-001.json \
  --report engagement/reports/report-find-001.md \
  --evidence-manifest engagement/evidence/FIND-001/manifest.json \
  --mark-ready
```

A PASS from the firewall is required before `SUBMISSION_READY`. The report generator refuses to write a submission report when the finding, evidence, scope, novelty, replay, operator approval, or report text fails.

## Outcome semantics

| Verdict | Required evidence | May enter reporting? |
| --- | --- | --- |
| `CONFIRMED` | Oracle pass, capability proof, evidence refs | Only after all later states pass |
| `NEGATIVE` | Skill-specific true-negative coverage | No |
| `INCONCLUSIVE` | Concrete external blocker | Never |

Never convert `INCONCLUSIVE` to `NEGATIVE` because a probe failed, or to `CONFIRMED` because a response looked unusual. Preserve it for resumption after the blocker is fixed.

## Impact

- `impact.floor` and `impact.demonstrated_severity` drive prioritization and reports.
- `impact.ceiling` may motivate a bounded next test, never a severity claim.
- A claimed severity above the demonstrated severity blocks the firewall.
- Sequential IDs, response lengths, missing headers, and generic errors are not impact evidence.

## Chains

Every chain component must be observed or explicitly marked as an untested prerequisite. The final impact must be demonstrated end-to-end with controlled accounts or safe test resources. A chain with an unproven amplifier cannot be described as High or Critical. If one fix resolves multiple components, treat it as one root cause unless a reviewer documents why not.

## Success criteria

- Fresh clone passes `pytest`, `schema_check`, and `test_suite.sh`.
- No anomaly becomes a confirmed finding without an oracle.
- Every report candidate has scope, novelty, clean replay, and firewall PASS.
- Every report has no placeholders, secrets, unsupported severity, or multiple root causes.
- Same-root-cause findings group; same-parameter/different-root-cause findings do not.
- `INCONCLUSIVE` never appears in `state.json.findings` or a report.
