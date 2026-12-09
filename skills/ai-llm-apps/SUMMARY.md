# AI / LLM Apps Skill — Quick Reference Card

> Read this first. Load `SKILL.md` only if you need full technique detail.

## Workflow
```
Phase 1: Baseline benign prompt + canary; map the sink
Phase 2: Direct, indirect (RAG/doc), tool, memory, output-XSS probes
Phase 3: Canary-only impact proof; stop at first sufficient signal
```

## High-Value Checks
1. Uploaded document steers a tool call the user never asked for
2. Tenant A retrieves tenant B's memory canary
3. Markdown/HTML output executes in a privileged origin
4. Tool "confirm" dialog is client-side only
5. Retrieved text controls a URL, recipient, or file path argument

## Stop Signals
- Only wording/persona changed → not a finding
- Canary never reaches a sink → negative after all paths
- Real user data would be required → stop, ask operator

## Result Format
```
Status: confirmed | negative | partial
Evidence: canary in sink / tool-call log / screenshot hash
```
