#!/usr/bin/env bash
set -euo pipefail
umask 077

# =============================================================================
# secret_scanner.sh — GitHub Secret Scanning
# Wraps trufflehog + gitleaks for scanning the target's GitHub org for secrets.
# =============================================================================

VERSION="1.0.0"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TARGET=""
GITHUB_ORG=""
OUTPUT_DIR=""
GITHUB_TOKEN="${GITHUB_TOKEN:-${GITHUB_PERSONAL_ACCESS_TOKEN:-}}"
STORE_RAW="no"

usage() {
    cat <<EOF
Usage: $0 --target <domain> --output-dir <path> [options]

GitHub secret scanning for leaked credentials and exposed configs.

Options:
  --target <domain>         Target domain/company name (required)
  --github-org <org>        GitHub organization (auto-detected if not provided)
  --output-dir <path>       Output directory (required)
  --github-token <token>    GitHub personal access token (for rate limits)
  --store-raw               Keep raw trufflehog secrets in a 0600 file (default: mask)
  --help                    Show this help

Output:
  <output-dir>/secrets_github.json   — Discovered secret file paths (masked)
  <output-dir>/secrets_trufflehog.json — Masked trufflehog findings (0600)
  <output-dir>/secrets_summary.txt   — Readable summary
EOF
    exit 0
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --target) TARGET="$2"; shift 2 ;;
        --github-org) GITHUB_ORG="$2"; shift 2 ;;
        --output-dir) OUTPUT_DIR="$2"; shift 2 ;;
        --github-token) GITHUB_TOKEN="$2"; shift 2 ;;
        --store-raw) STORE_RAW="yes"; shift ;;
        --help) usage ;;
        *) echo "[ERROR] Unknown flag: $1"; usage ;;
    esac
done

if [[ -z "$TARGET" || -z "$OUTPUT_DIR" ]]; then
    echo "[ERROR] --target and --output-dir are required"
    usage
fi

if [[ ! "$TARGET" =~ ^[A-Za-z0-9._:-]+$ ]]; then
    echo "[ERROR] --target must be a domain/hostname (letters, digits, dot, colon, dash)"
    exit 2
fi
if [[ -n "$GITHUB_ORG" && ! "$GITHUB_ORG" =~ ^[A-Za-z0-9._-]+$ ]]; then
    echo "[ERROR] --github-org contains invalid characters"
    exit 2
fi
if [[ -n "$GITHUB_TOKEN" && ! "$GITHUB_TOKEN" =~ ^[A-Za-z0-9_]+$ ]]; then
    echo "[ERROR] GitHub token contains unexpected characters"
    exit 2
fi
if [[ -z "$GITHUB_TOKEN" ]]; then
    echo "[!] No GitHub token; code search will be limited by unauthenticated rate limits."
fi

mkdir -p "$OUTPUT_DIR"
# umask 077 covers new files; chmod makes the guarantee explicit for every
# branch and for a directory that already existed with looser permissions.
chmod 700 "$OUTPUT_DIR" 2>/dev/null || true

echo "============================================"
echo "  Secret Scanner — GitHub Dorking"
echo "  Target: $TARGET"
echo "============================================"

# =============================================================================
# GitHub Dorking
# =============================================================================
echo "[*] Running GitHub dorking for leaked secrets..."

DORK_RESULTS="$OUTPUT_DIR/github_dorks.json"

python3 <<PYEOF > "$DORK_RESULTS"
import json, os, urllib.request, urllib.parse, base64, re, sys

target = "${TARGET}"
domain = target.replace("https://", "").replace("http://", "").strip("/")

results = {"target": target, "findings": [], "dorks_run": []}

# ========= GitHub Code Search API (unauthenticated limited) =========
dork_queries = [
    f'"{domain}" password',
    f'"{domain}" api_key',
    f'"{domain}" secret',
    f'"{domain}" token',
    f'"{domain}" BEGIN RSA PRIVATE KEY',
    f'"{domain}" aws_access_key',
    f'"{domain}" DATABASE_URL',
    f'"{domain}" mongodb://',
    f'"{domain}" redis://',
    f'"{domain}" .env',
    f'"{domain}" config.json',
    f'"{domain}" credentials',
    f'"{domain}" DB_PASSWORD',
    f'"{domain}" AUTH_TOKEN',
    f'"{domain}" JWT_SECRET',
]

# Check if github-cli is available
import subprocess
try:
    result = subprocess.run(
        ["gh", "search", "code", f'"{domain}"', "--limit", "5"],
        capture_output=True, text=True, timeout=15,
        env={**os.environ, "GH_TOKEN": "${GITHUB_TOKEN}"},
    )
    if result.returncode == 0:
        results["gh_cli_available"] = True
        results["gh_cli_output"] = result.stdout[:500]
    else:
        results["gh_cli_available"] = False
except:
    results["gh_cli_available"] = False

# Python-based search (unauthenticated API)
for query in dork_queries:
    results["dorks_run"].append(query)
    try:
        encoded = urllib.parse.quote(query)
        url = f"https://api.github.com/search/code?q={encoded}&per_page=5"
        req = urllib.request.Request(url, headers={
            "User-Agent": "bugbounty-framework",
            "Accept": "application/vnd.github.v3+json"
        })
        
        token = "${GITHUB_TOKEN}"
        if token:
            req.add_header("Authorization", f"token {token}")
        
        resp = urllib.request.urlopen(req, timeout=10)
        data = json.loads(resp.read())
        
        for item in data.get("items", [])[:3]:
            repo_name = item.get("repository", {}).get("full_name", "unknown")
            file_path = item.get("path", "unknown")
            html_url = item.get("html_url", "")
            
            # Don't fetch actual content — just note the finding
            results["findings"].append({
                "dork": query,
                "repository": repo_name,
                "file": file_path,
                "url": html_url,
                "severity": "high" if any(kw in query for kw in ["password", "secret", "token", "key", "credentials"]) else "medium"
            })
    except Exception as e:
        continue

# Deduplicate
seen = set()
unique_findings = []
for f in results["findings"]:
    key = f["url"]
    if key not in seen:
        seen.add(key)
        unique_findings.append(f)
results["findings"] = unique_findings

results["total_findings"] = len(results["findings"])
print(json.dumps(results, indent=2))
PYEOF

DORK_COUNT=$(python3 -c "import json; d=json.load(open('$DORK_RESULTS')); print(d.get('total_findings',0))" 2>/dev/null || echo 0)
chmod 600 "$DORK_RESULTS" 2>/dev/null || true
echo "  => $DORK_COUNT potential secret files found on GitHub"

# =============================================================================
# Trufflehog (if installed)
# =============================================================================
TRUFFLEHOG_RESULTS="$OUTPUT_DIR/secrets_trufflehog.json"

if command -v trufflehog &>/dev/null; then
    echo "[*] Running trufflehog on GitHub org..."

    if [[ -n "$GITHUB_ORG" ]]; then
        trufflehog github --org="$GITHUB_ORG" --json 2>/dev/null > "$TRUFFLEHOG_RESULTS" || true
    else
        # Search for repos mentioning the domain
        trufflehog github --repo="$(echo "$TARGET" | sed 's/\..*//')" --json 2>/dev/null > "$TRUFFLEHOG_RESULTS" || true
    fi
    # Raw trufflehog output exists before masking; lock it down even if the
    # masking step below fails.
    chmod 600 "$TRUFFLEHOG_RESULTS" 2>/dev/null || true

    RAW_ARGS=()
    if [[ "$STORE_RAW" = "yes" ]]; then
        RAW_ARGS=(--raw-out "$OUTPUT_DIR/secrets_trufflehog_raw.jsonl")
    fi
    python3 "$SCRIPT_DIR/secret_output.py" \
        --input "$TRUFFLEHOG_RESULTS" \
        "${RAW_ARGS[@]}" \
        --json > "$OUTPUT_DIR/secrets_trufflehog_mask_summary.json" 2>/dev/null || true
    chmod 600 "$TRUFFLEHOG_RESULTS" "$OUTPUT_DIR/secrets_trufflehog_mask_summary.json" 2>/dev/null || true
    if [[ -f "$OUTPUT_DIR/secrets_trufflehog_raw.jsonl" ]]; then
        chmod 600 "$OUTPUT_DIR/secrets_trufflehog_raw.jsonl" 2>/dev/null || true
    fi

    TH_COUNT=$(python3 -c "import json; print(json.load(open('$OUTPUT_DIR/secrets_trufflehog_mask_summary.json'))['findings'])" 2>/dev/null || echo 0)
    echo "  => $TH_COUNT trufflehog findings (masked)"
else
    echo "  [!] trufflehog not installed — skipping"
    echo '{"findings":[]}' > "$TRUFFLEHOG_RESULTS"
    chmod 600 "$TRUFFLEHOG_RESULTS" 2>/dev/null || true
fi

# =============================================================================
# Gitleaks (if installed)
# =============================================================================
GITLEAKS_RESULTS="$OUTPUT_DIR/secrets_gitleaks.json"

if command -v gitleaks &>/dev/null; then
    echo "[*] Running gitleaks..."

    # Gitleaks needs a repo to scan — can't scan GitHub org without cloning
    echo '{"note":"gitleaks requires local git repos — run manually for specific repos"}' > "$GITLEAKS_RESULTS"
else
    echo "  [!] gitleaks not installed — skipping"
    echo '{"note":"gitleaks not installed"}' > "$GITLEAKS_RESULTS"
fi
chmod 600 "$GITLEAKS_RESULTS" 2>/dev/null || true

# =============================================================================
# Generate Summary
# =============================================================================
echo "[*] Generating secrets summary..."

python3 <<PYEOF > "$OUTPUT_DIR/secrets_summary.txt"
import json, os

def try_load(path):
    if os.path.exists(path) and os.path.getsize(path) > 0:
        with open(path) as f:
            return json.load(f)
    return {}

def count_jsonl(path):
    count = 0
    if not os.path.exists(path) or os.path.getsize(path) == 0:
        return 0
    with open(path, encoding="utf-8", errors="replace") as handle:
        for line in handle:
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(item, dict) and (item.get("masked") or item.get("DetectorName") or item.get("Raw") == "[REDACTED]"):
                count += 1
    return count

dorks = try_load("$DORK_RESULTS")
truffle_count = count_jsonl("$TRUFFLEHOG_RESULTS")

lines = []
lines.append("=" * 70)
lines.append("  SECRET SCANNING SUMMARY")
lines.append("=" * 70)
lines.append(f"\n  GitHub Dork Findings: {dorks.get('total_findings', 0)}")
lines.append(f"  Trufflehog Findings: {truffle_count}")
lines.append(f"  Domain: ${TARGET}")

if dorks.get("findings"):
    lines.append("\n--- Potential Leaked Files on GitHub ---")
    for finding in dorks["findings"][:10]:
        lines.append(f"  [{finding.get('severity','?').upper()}] {finding.get('repository','?')}/{finding.get('file','?')}")
        lines.append(f"       URL: {finding.get('url','?')}")

lines.append("\n [!] IMPORTANT: All findings are POTENTIAL leaks only.")
lines.append("     Verify manually before reporting. Secrets are masked by default.")
lines.append("     Raw trufflehog output requires --store-raw and is written mode 0600.")

print("\n".join(lines))
PYEOF
chmod 600 "$OUTPUT_DIR/secrets_summary.txt" 2>/dev/null || true

echo ""
echo "============================================"
echo "  SECRET SCANNING COMPLETE"
echo "  GitHub dorks: $DORK_RESULTS"
echo "  Summary: $OUTPUT_DIR/secrets_summary.txt"
if [[ "$STORE_RAW" = "yes" ]]; then
    echo "  Raw (0600): $OUTPUT_DIR/secrets_trufflehog_raw.jsonl"
fi
echo "============================================"
