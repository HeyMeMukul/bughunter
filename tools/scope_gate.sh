#!/usr/bin/env bash
# scope_gate.sh — fail-closed URL check for shell tools.
# Usage: ./scope_gate.sh <program-profile.json> <url>
set -euo pipefail

PROFILE="${1:?profile required}"
URL="${2:?url required}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

decision=$(python3 "$SCRIPT_DIR/scope_guard.py" --profile "$PROFILE" --url "$URL" 2>&1) || {
    echo "[SCOPE DENIED] $URL" >&2
    echo "$decision" >&2
    exit 1
}
echo "[SCOPE OK] $URL"
