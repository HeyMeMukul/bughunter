#!/usr/bin/env bash
# ============================================================
# Bughunter installer — user-space tools
# ============================================================
# Installs the Go/Python hunting tools into your user environment.
# It never runs sudo. If a system package is missing, it prints
# the exact command for your platform and continues.
#
# Usage:
#   ./install.sh              # install user-space tools + verify
#   ./install.sh --dry-run    # show what would be installed
#   ./install.sh --no-verify  # install without running the preflight
#   ./install.sh --system     # also print (not run) system packages
#
# Why no sudo: a paid framework should not silently modify your OS.
# Run the printed commands yourself, then re-run ./install.sh.
# ============================================================

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

DRY_RUN="no"
VERIFY="yes"
SHOW_SYSTEM="no"

for arg in "$@"; do
  case "$arg" in
    --dry-run) DRY_RUN="yes" ;;
    --no-verify) VERIFY="no" ;;
    --system) SHOW_SYSTEM="yes" ;;
    -h|--help)
      sed -n '2,20p' "$0" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *)
      echo "unknown option: $arg" >&2
      exit 2
      ;;
  esac
done

say()  { printf '%s\n' "$*"; }
step() { printf '\n\033[1;32m== %s\033[0m\n' "$*"; }
warn() { printf '\033[1;33m!! %s\033[0m\n' "$*"; }
ok()   { printf '\033[1;32m✓ %s\033[0m\n' "$*"; }

have() { command -v "$1" >/dev/null 2>&1; }

run() {
  if [ "$DRY_RUN" = "yes" ]; then
    printf '  would run: %s\n' "$*"
  else
    "$@"
  fi
}

SYSTEM_HINTS=()
add_hint() { SYSTEM_HINTS+=("$1"); }

detect_system() {
  if [ -f /etc/debian_version ]; then
    add_hint "sudo apt update && sudo apt install -y curl jq git unzip python3 python3-pip python3-venv nodejs npm golang-go nmap docker.io docker-compose-v2"
    add_hint "Chrome: follow the Google Chrome apt instructions in docs/INSTALL.md"
  elif [ -f /etc/fedora-release ]; then
    add_hint "sudo dnf install -y curl jq git unzip python3 python3-pip nodejs npm golang nmap docker docker-compose"
  elif [ -f /etc/arch-release ]; then
    add_hint "sudo pacman -S --needed curl jq git unzip python python-pip nodejs npm go nmap docker docker-compose"
  elif [ "$(uname -s)" = "Darwin" ]; then
    add_hint "brew install python@3.12 node go jq nmap docker && brew install --cask google-chrome"
  else
    add_hint "Install curl, jq, git, python3, node, go, nmap and docker for your platform."
  fi
  add_hint "After installing, re-run: python3 -m pip install --user websockets"
}

check_base() {
  step "Base toolchain"
  local missing=()
  for bin in curl jq git python3 node go; do
    if have "$bin"; then
      ok "$bin"
    else
      warn "$bin missing"
      missing+=("$bin")
    fi
  done
  have docker && ok "docker (optional for GitHub MCP)" || warn "docker missing (optional for GitHub MCP)"
  if [ "${#missing[@]}" -gt 0 ]; then
    warn "Missing base tools: ${missing[*]}"
    detect_system
    say ""
    say "Run these yourself, then re-run ./install.sh:"
    for hint in "${SYSTEM_HINTS[@]}"; do say "  $hint"; done
    say ""
  fi
}

install_python() {
  step "Python dependencies"
  if [ "$DRY_RUN" = "yes" ]; then
    say "  would run: python3 -m pip install --user websockets"
    return
  fi
  if python3 -c "import websockets" >/dev/null 2>&1; then
    ok "websockets already installed"
  else
    python3 -m pip install --user websockets || {
      warn "pip install failed; try: python3 -m pip install --break-system-packages websockets"
      return 1
    }
    ok "websockets installed"
  fi
}

GO_TOOLS=(
  "subfinder|github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"
  "httpx|github.com/projectdiscovery/httpx/cmd/httpx@latest"
  "katana|github.com/projectdiscovery/katana/cmd/katana@latest"
  "nuclei|github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"
  "interactsh-client|github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest"
  "ffuf|github.com/ffuf/ffuf/v2@latest"
  "gau|github.com/lc/gau/v2/cmd/gau@latest"
  "waybackurls|github.com/tomnomnom/waybackurls@latest"
  "dalfox|github.com/hahwul/dalfox/v2@latest"
)

install_go() {
  step "Go hunting tools"
  if ! have go; then
    warn "go is not installed; skipping Go tools"
    return 0
  fi
  export PATH="$PATH:$(go env GOPATH)/bin"
  for entry in "${GO_TOOLS[@]}"; do
    local name="${entry%%|*}"
    local pkg="${entry#*|}"
    if have "$name"; then
      ok "$name already installed"
    else
      say "  installing $name"
      run go install "$pkg"
    fi
  done
}

install_optional() {
  step "Optional tools"
  if have trufflehog; then ok "trufflehog"; else
    say "  trufflehog: curl -sSfL https://raw.githubusercontent.com/trufflesecurity/trufflehog/main/scripts/install.sh | sh -s -- -b \"\$HOME/.local/bin\""
  fi
  if have gitleaks; then ok "gitleaks"; else
    say "  gitleaks:  curl -sSfL https://raw.githubusercontent.com/gitleaks/gitleaks/master/scripts/install.sh | sh -s -- -b \"\$HOME/.local/bin\""
  fi
  if have sqlmap; then ok "sqlmap"; else
    say "  sqlmap:    python3 -m pip install --user sqlmap"
  fi
  say ""
  say "Burp Suite is optional. If you use it, start the MCP server on 127.0.0.1:9876."
  say "Obscura is optional. Install it with: python3 tools/obscura.py install"
}

verification() {
  step "Verification"
  python3 tools/tool_matrix.py || true
  say ""
  say "External tools above are optional unless a phase needs them."
  say "OOB testing (Phase 3) requires interactsh-client."
  if [ "$VERIFY" = "yes" ]; then
    say ""
    ./setup.sh --preflight || true
  else
    say ""
    say "Skipped preflight (--no-verify). Run ./setup.sh --preflight when ready."
  fi
}

say "Bughunter installer"
say "Repository: $ROOT"
say "Mode: $([ "$DRY_RUN" = "yes" ] && echo dry-run || echo install)"
say ""
say "This script never runs sudo. System packages are printed for you to run."

check_base
install_python || true
install_go
install_optional
verification

step "Next"
say "1. cp config/creds.example.sh engagement/.creds.sh && chmod 600 engagement/.creds.sh"
say "2. Add H1_API_USERNAME, H1_API_TOKEN, GITHUB_PERSONAL_ACCESS_TOKEN, BRAVE_API_KEY"
say "3. source engagement/.creds.sh && ./setup.sh --preflight"
say "4. Read START_HERE.md"
