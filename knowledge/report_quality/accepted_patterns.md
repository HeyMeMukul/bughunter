# Observable Patterns in Clearer Reports

These are **heuristics**, not acceptance guarantees. Each pattern describes what a
reviewer can verify, not what a program will pay. The curated public-triage notes
in `knowledge/triage_intelligence/` are the prior; live program policy wins.

## Pattern 1 — Impact first, class second

Clear reports open with the attacker/victim/impact sentence, then name the class.
Example shape: "A user in tenant A can read tenant B's invoices by changing the
`account_id` parameter, exposing billing address and tax ID." The class (BOLA) is
supporting detail, not the headline.

Limit: some programs require a class-first title for triage routing. Follow the
program's template when one exists.

## Pattern 2 — Two-account differential

Authorization findings show the same request with two identities and the exact
response difference. The strongest form includes the attacker's token context,
the victim's object ID, and a control request that correctly returns 403.

Limit: a differential is necessary but not sufficient; the object must be one the
attacker should not reach.

## Pattern 3 — Minimum sufficient proof

The report demonstrates the smallest impact that proves the boundary crossing:
one other user's record, one canary in the sink, one role name from metadata. It
does not dump a database or enumerate tenants.

Limit: programs that require scale ("affects N users") need a safe count method,
not mass extraction.

## Pattern 4 — Exact, replayable requests

Every step has the method, path, headers that matter, body, and the observed
response. Secrets and personal values are redacted, but the structure and length
are preserved. The report states that it was replayed in a fresh session.

Limit: a request that depends on a deleted account is not replayable; recreate the
state or disclose the dependency.

## Pattern 5 — Severity tied to the demonstrated path

The severity rationale walks the vector from the demonstrated precondition to the
demonstrated impact. It does not use the worst possible outcome of the class.

Limit: a chain can legitimately raise severity, but each link must be proven and
the chain must be the finding.

## Pattern 6 — Fix at the failing layer

Remediation names the control that failed: object-level authorization on the
handler, parameterized queries, contextual output encoding, server-side
confirmation for tool actions. "Validate input" is not a fix.

Limit: the program may have its own remediation preference; the report can offer
the control without prescribing implementation detail.

## Pattern 7 — Duplicate pre-check disclosed

The report states which known-issue list was checked and why the root cause is
different. It does not argue novelty from a different endpoint alone.

Limit: private prior reports are invisible; novelty review is still a program
decision.

## Pattern 8 — Redaction that preserves proof

Tokens become `<REDACTED:32-hex>`, names become `<USER_B>`, and hashes cover the
unredacted original held locally. The reviewer can see that a real value existed
without receiving it.

Limit: some programs ask for full values in a private report; follow their policy
and keep them out of public disclosures.

## Counterexamples (do not copy)

- A long report with no request/response pair.
- A scanner screenshot presented as proof of exploitability.
- A severity table applied to a class rather than to the demonstrated path.
- A chain of unrelated low findings presented as one critical issue.
- "No rate limiting" without an attack scenario and a demonstrated consequence.

## Maintenance

Add a pattern only after at least one concrete finding or triage outcome supports
it. Record the counterexample alongside the pattern. Do not add bounty amounts or
claims about acceptance rates.
