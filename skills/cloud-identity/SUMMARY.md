# Cloud Identity Skill — Quick Reference Card

> Read this first. Load `SKILL.md` only if you need full technique detail.

## Workflow
```
Phase 1: Identify provider + prove an external fetch primitive
Phase 2: Safe metadata/identity proof; OIDC and CI trust checks
Phase 3: Reachability proof only — never use the credential
```

## Safe Proof Endpoints
- AWS: `PUT /latest/api/token` → `GET /latest/meta-data/instance-id`
- GCP: `.../computeMetadata/v1/instance/id` + `Metadata-Flavor: Google`
- Azure: `.../metadata/instance/compute/vmId` + `Metadata: true`

## Hard Stops
- Credential body returned → stop, redact, do not use
- No external fetch primitive → no IMDS claim
- OIDC proof needs operator approval and a no-op role
- Any `AssumeRole` / cloud API call is a separate gated step

## Result Format
```
Status: confirmed | negative | partial
Evidence: instance-id / role name / audience / canary (redacted + hash)
```
