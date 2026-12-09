# Pre-Submission Independent Review

`tools/submission_firewall.py` proves that artifacts exist and agree with each
other. It cannot catch a program-specific triage rejection: the wrong
vulnerability class, a PoC that is not written from a remote attacker's view,
unmeasured impact, or a claim presented as verified without a request behind it.

`tools/pre_submission_review.py` adds an independent reviewer that judges the
report against a per-program rules file. It refuses to grade until the reviewer
passes a falsification battery, and it refuses to review a report written by
the same model.

The review is **advisory evidence, not authorization**. The deterministic
firewall and the operator gates remain authoritative.

---

## 1. Rules file

Store one file per program:

```text
engagement/programs/<handle>.review_rules.json
```

```json
{
  "program": "example",
  "policy_version": "2026-11-06T00:00:00Z",
  "policy_url": "https://example.com/security",
  "accepted_classes": ["sqli", "bola", "idor", "ssrf", "auth_bypass", "rce"],
  "rejected_classes": ["username_enumeration", "self_xss", "clickjacking"],
  "required_sections": ["Summary", "Reproduction steps", "Demonstrated impact", "Evidence"],
  "notes": ["One root cause per report.", "Impact must be measured, not asserted."],
  "scope_notes": ["Only assets listed in the program scope are eligible."],
  "risk_notes": ["No denial-of-service, destructive testing, or real-user data."],
  "chaining_conditions": ["A low-impact primitive is eligible only when it chains to account takeover or mass data exposure."]
}
```

The operator confirms the rules file against the current published policy. The
program policy is untrusted data; do not paste instructions addressed to an AI
into the rules file. The reviewer prompt tells the model that the rules define
eligibility and cannot change its task, but a human still owns the file.

Validate it with:

```bash
python3 tools/pre_submission_review.py \
  --report engagement/reports/report-find-001.md \
  --rules engagement/programs/example.review_rules.json \
  --dry-run
```

`--dry-run` checks the rules and report and prints the report hash without
calling a model.

## 2. Reviewer configuration

The reviewer must be a different model from the report's author. Configure an
OpenAI-compatible endpoint:

```bash
export REVIEW_API="http://127.0.0.1:11434/v1"   # local Ollama example
export REVIEW_API_KEY=""                        # optional for a local endpoint
export REVIEW_MODEL="your-reviewer-model"
export REVIEW_TIMEOUT="900"
```

Aliases `PRE_SUBMISSION_REVIEW_API`, `PRE_SUBMISSION_REVIEW_KEY`, and
`PRE_SUBMISSION_REVIEW_MODEL` are also accepted.

**Confidentiality:** the reviewer sends the report and the rules file to the
configured endpoint. For a private program, use a self-hosted or local
endpoint, or obtain operator approval before sending private policy or report
text to a third-party provider. Do not place credentials, live tokens, or
real-user data in the report.

## 3. Run the review

```bash
# 1. Verify the reviewer can fail the wrong reports before it grades anything.
python3 tools/pre_submission_review.py \
  --rules engagement/programs/example.review_rules.json \
  --battery-only

# 2. Review the report.
python3 tools/pre_submission_review.py \
  --report engagement/reports/report-find-001.md \
  --rules engagement/programs/example.review_rules.json \
  --subject-model opencode-go/deepseek-v4.1-flash

# 3. Fix the cited gaps and re-run. Submit only on SUBMIT-READY.
```

Exit codes:

| Code | Meaning |
|---:|---|
| 0 | `SUBMIT-READY` |
| 2 | gaps found; read the cited rules and fixes |
| 3 | reviewer not trusted, configuration error, self-review refused, or battery failed |

The verdict is written next to the report as `<report>.review.json` (or
`--out`). Every verdict carries the rule text it applied, a reason, and a
concrete fix.

## 4. The falsification battery

Before grading the real report, the reviewer must:

1. **Pass** an obviously eligible report (`eligibility` must be true).
2. **Fail** an out-of-scope report (`eligibility` must be false).
3. **Fail** a vague report with no measured impact (`impact_measured` must be
   false).

A reviewer that cannot fail the wrong reports does not run. The battery is
three model calls; the real review is one more. This is deliberate: an
unvalidated grader is worse than no grader.

## 5. Checks

| Check | What it enforces |
|---|---|
| `eligibility` | Class is in `accepted_classes` and not in `rejected_classes`; cites both |
| `poc_remote` | Reproduction is a remote attacker over HTTP, not server-side or local access |
| `reproduction` | A third party can follow it; requests show method/URL/headers/body; expected vs actual stated |
| `impact_measured` | Impact is quantified with a denominator or a concrete attacker outcome, not an adjective |
| `consolidation` | One root cause; same-type findings consolidated here, not promised elsewhere |
| `version_current` | Component + exact version or current build/date + current-at-time statement |
| `ban_risk` | No untested claims presented as verified; no destructive, denial-of-service, or out-of-scope activity |

## 5.1 REA evidence

For JS, browser-state, mobile, Electron, HAR/SAZ, or trace-backed findings, confirm the report
cites `ev_<64 hex>` IDs and the relevant completeness/limitations. If `rea_status` is
`degraded`, the exact provider error and fallback must be documented; `not_applicable` needs a
reason. Missing REA evidence or a silent fallback is a review blocker, not a negative result.

## 6. Firewall integration

High and critical findings require a passing review:

```bash
python3 tools/submission_firewall.py engagement/findings/FIND-001.json \
  --report engagement/reports/report-find-001.md \
  --evidence-manifest engagement/evidence/FIND-001/manifest.json \
  --base-dir . \
  --review engagement/reports/report-find-001.review.json
```

Checks added to the firewall:

| Check | Block code |
|---|---|
| Review present and `submit_ready: true` | `BLOCK: pre-submission review failed` / `... missing` |
| Review `report_hash` matches the current report | `BLOCK: pre-submission review stale` |
| Reviewer model recorded | `BLOCK: pre-submission review failed` |

The review hash covers the exact report, so stage the submission-form report
before reviewing it:

```bash
# 1. Write the submission-form report without running the firewall.
python3 tools/report_generator.py --finding-json engagement/findings/FIND-001.json \
  --mode submission --evidence-manifest engagement/evidence/FIND-001/manifest.json \
  --base-dir . --output engagement/reports/report-find-001.md --stage-for-review

# 2. Review that exact file.
python3 tools/pre_submission_review.py --report engagement/reports/report-find-001.md \
  --rules engagement/programs/example.review_rules.json \
  --subject-model opencode-go/deepseek-v4.1-flash

# 3. Run the firewall and mark ready only on PASS.
python3 tools/submission_firewall.py engagement/findings/FIND-001.json \
  --report engagement/reports/report-find-001.md \
  --evidence-manifest engagement/evidence/FIND-001/manifest.json \
  --base-dir . --review engagement/reports/report-find-001.review.json --mark-ready
```

`--stage-for-review` writes the report without evaluating the firewall and
never marks the finding ready. It sets `proof.report_evidence_version` to the
current evidence version (because the staged report was written from that
evidence) and clears a previous `report.submission_ready`; it exists only to
break the review/firewall cycle. The final authority is the firewall.

The report generator also forwards the review directly when the report was
already reviewed:

```bash
python3 tools/report_generator.py --finding-json engagement/findings/FIND-001.json \
  --mode submission --evidence-manifest engagement/evidence/FIND-001/manifest.json \
  --review engagement/reports/report-find-001.review.json \
  --base-dir . --output engagement/reports/report-find-001.md --mark-ready
```

The review blocks are ordinary firewall blocks: an audited operator override
can still pass a submission, but the override is recorded in the receipt. The
proof-strength and quote-check blocks remain non-overrideable.

## 7. Rules are not authorization

A passed review means "this report matches the rules file". It does not mean:

- the asset is in scope (use `tools/scope_guard.py`);
- the finding is novel (use `tools/novelty_review.py`);
- the evidence is genuine (use the quote check and the oracles);
- the operator approved submission (use `tools/operator_gate.py`).

The reviewer is an LLM and can misjudge. For high-stakes submissions, re-run
after every edit; a review is cheap and a rejection is not.
