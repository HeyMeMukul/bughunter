# Report Quality Skill — Quick Reference Card

> Read this first. Load `SKILL.md` only if you need full technique detail.

## Rubric (100)
```
Title/summary       10
Impact/scenario     25
Reproduction        25
Evidence            20
Remediation         10
Severity rationale  10
```
Bands: 85+ ready · 70–84 revise · <70 back to evidence. Firewall is binding.

## Pre-Submit Gates
1. Lifecycle at `CLEAN_REPLAY_PASSED`
2. Oracle, scope decision, novelty decision present
3. Fresh-session replay matches evidence hashes
4. Redactions cover secrets and personal data
5. `tools/submission_firewall.py` returns PASS

## Result Format
```
Status: ready | revise | not-ready
Blocker: gate | evidence | impact | redaction | duplicate
```
