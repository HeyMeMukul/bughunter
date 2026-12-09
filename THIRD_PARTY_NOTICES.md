# Third-party notices

Bughunter is an open-source, MIT-licensed framework. It **does not bundle** the third-party security tools, browsers, containers, MCP servers or model providers it orchestrates. You install them yourself, under their own licenses.

This file records what the framework talks to and what you must comply with. License names reflect the upstream projects at the time of writing; verify at the version you install.

---

## External tools invoked by the framework

| Tool | Typical license | Role |
|------|-----------------|------|
| ProjectDiscovery `subfinder` | MIT | Subdomain enumeration |
| ProjectDiscovery `httpx` | MIT | HTTP probing |
| ProjectDiscovery `katana` | MIT | Crawling |
| ProjectDiscovery `nuclei` | MIT | Template scanning |
| ProjectDiscovery `interactsh-client` | MIT | OOB callbacks |
| `ffuf` | Apache-2.0 / MIT (check version) | Fuzzing |
| `gau` | MIT | Historical URLs |
| `waybackurls` | MIT | Historical URLs |
| `dalfox` | MIT | XSS verification |
| `sqlmap` | GPL-2.0 | SQL injection (invoked as a separate process) |
| `trufflehog` | AGPL-3.0 | Secret scanning |
| `gitleaks` | MIT | Secret scanning |
| `nmap` | Nmap Public Source License | Port/service inventory |
| Google Chrome | Proprietary | Browser automation |
| Burp Suite | Commercial | Optional HTTP testing |
| Docker | Apache-2.0 | Container runtime |

`sqlmap` (GPL-2.0) and `trufflehog` (AGPL-3.0) are **invoked as separate programs over a process boundary**. They are not linked into, modified by, or distributed with Bughunter. If you redistribute a bundle that includes them, you must comply with their licenses independently.

## MCP servers declared in the configuration

| Server | Package | Typical license |
|--------|---------|-----------------|
| Playwright MCP | `@playwright/mcp` | Apache-2.0 |
| Obscura | pinned binary, installed separately | Check the upstream project |
| Burp MCP | Burp extension | Commercial / upstream terms |
| GitHub MCP | `ghcr.io/github/github-mcp-server` | MIT |
| Brave Search MCP | `@modelcontextprotocol/server-brave-search` | MIT |
| HackerOne MCP | first-party, in this repository | MIT |
| Memory MCP | `@modelcontextprotocol/server-memory` | MIT |
| Sequential Thinking MCP | `@modelcontextprotocol/server-sequential-thinking` | MIT |

These packages are fetched from npm, Docker Hub or GitHub at install time. You accept their licenses when you install them.

## Knowledge sources

`knowledge/sources/registry.json` pins external public sources with a full commit hash. The framework stores **short derived statements and links**, not full-text copies. Several sources have **no license found**; the registry therefore restricts them to derived claims and forbids full-text redistribution.

Rules:

1. Do not bundle full text from a source whose license does not permit it.
2. Keep the pinned commit and source URL with every derived claim.
3. Run `python3 tools/kb/cli.py verify --json` before a release.
4. Treat every source as discovery material, never as authorization or proof.

## Site assets

- **Inter**, **JetBrains Mono**, **Anton**, **Instrument Serif** and **Space Grotesk** are loaded from Google Fonts under the SIL Open Font License.
- The logo, OG image and page design are original to this project.
- No analytics, trackers or third-party scripts are embedded by default.

## Model providers

The framework sends prompts and tool output to whichever model provider your harness is configured to use. That provider's terms, data-retention policy and acceptable-use policy apply. Bughunter does not proxy or store model traffic.

## Trademarks

HackerOne, Burp Suite, Playwright, Anthropic, OpenAI, Google, GitHub, Brave and Docker are trademarks of their respective owners. Bughunter is not affiliated with, endorsed by, or sponsored by any of them.

---

If you believe a notice is missing or incorrect, open an issue at https://github.com/HeyMeMukul/bughunter/issues with the source and version.
