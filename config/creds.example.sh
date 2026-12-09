#!/usr/bin/env bash
# ============================================================
# Bughunter credential template
# ============================================================
# Copy this file, never edit it in place:
#
#   cp config/creds.example.sh engagement/.creds.sh
#   chmod 600 engagement/.creds.sh
#   $EDITOR engagement/.creds.sh
#   source engagement/.creds.sh
#
# Rules:
#   - Never commit engagement/.creds.sh.
#   - Never paste these values into a prompt or a report.
#   - Use dedicated test accounts, not personal ones.
#   - Rotate on a schedule; 90 days is reasonable.
#
# Full walkthrough: docs/CREDENTIALS.md
# ============================================================

# ------------------------------------------------------------
# REQUIRED — HackerOne Hacker API (read-only)
# Get it: hackerone.com -> Settings -> API Token
# Username is your HackerOne handle, NOT your email.
# ------------------------------------------------------------
export H1_API_USERNAME=""
export H1_API_TOKEN=""

# ------------------------------------------------------------
# REQUIRED for GitHub MCP — fine-grained, public read-only
# Get it: github.com -> Settings -> Developer settings
#         -> Fine-grained tokens
# Scope: Public repositories (read-only), Metadata: read.
# No write, no admin, no organization access.
# ------------------------------------------------------------
export GITHUB_PERSONAL_ACCESS_TOKEN=""

# Some shell tools accept GITHUB_TOKEN instead.
export GITHUB_TOKEN="$GITHUB_PERSONAL_ACCESS_TOKEN"

# ------------------------------------------------------------
# REQUIRED for Brave dorking — free tier, card required
# Get it: brave.com/search/api -> dashboard -> API keys
# ------------------------------------------------------------
export BRAVE_API_KEY=""

# ------------------------------------------------------------
# OPTIONAL — exposed service intel
# Get it: account.shodan.io -> API key
# ------------------------------------------------------------
# export SHODAN_API_KEY=""

# ------------------------------------------------------------
# OPTIONAL — browser autofill for the two test sessions.
# Prefer manual login + a password manager. Use only
# program-approved test identities.
# Session A (port 9222) = attacker. Session B (9223) = victim.
# ------------------------------------------------------------
# export ATTACKER_EMAIL=""
# export ATTACKER_PASSWORD=""
# export VICTIM_EMAIL=""
# export VICTIM_PASSWORD=""

# ------------------------------------------------------------
# PER-ENGAGEMENT ONLY — SMS verification for account setup.
# Use a dedicated sub-account with a hard spend limit and
# remove these when the engagement ends.
# ------------------------------------------------------------
# export TWILIO_ACCOUNT_SID=""
# export TWILIO_AUTH_TOKEN=""

# ------------------------------------------------------------
# Verify without printing secrets:
#   for v in H1_API_USERNAME H1_API_TOKEN \
#            GITHUB_PERSONAL_ACCESS_TOKEN BRAVE_API_KEY; do
#     printf '%-32s %s\n' "$v" \
#       "$([ -n "${!v}" ] && echo set || echo MISSING)"
#   done
# ------------------------------------------------------------
