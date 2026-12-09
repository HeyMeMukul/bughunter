# GitHub MCP — Summary Card

**Phase:** 0/1/3 | **Type:** Intelligence | **MCP Tool**

Search GitHub for exposed secrets, leaked configs, internal endpoints, and subdomains.
Official `github/github-mcp-server` v2.3.0 runs in Docker with `--read-only` and
`--toolsets repos,code_security`; restart the client after config changes.

## Quick Run
```bash
# Search for leaked secrets (run each term separately; GitHub does not treat OR as a set)
search_code "target.com" password
search_code "target.com" api_key

# Find exposed dev configs
search_code "target.com" filename:.env
search_code "target.com" filename:config.json

# Discover subdomains from code
search_code "target.com" "api.target.com"
```

## Key Capability
Programmatic GitHub dorking — find what hunters spend hours searching manually.
No write tools are exposed in this mode.

## Token Cost
~500-2000 per dork session
