#!/usr/bin/env bash
set -euo pipefail

# =============================================================================
# test_suite.sh — Framework Verification Test Suite
# Syntax checks all bash scripts, compiles all python, validates state.json.
# =============================================================================

PASS=0
FAIL=0
SKIP=0
STRICT=0
for arg in "$@"; do
    [ "$arg" = "--strict" ] && STRICT=1
done
BASE_DIR="$(cd "$(dirname "$0")" && pwd)/.."

green() { echo -e "\033[32m$1\033[0m"; }
red() { echo -e "\033[31m$1\033[0m"; }
yellow() { echo -e "\033[33m$1\033[0m"; }

check() {
    local name="$1"
    local cmd="$2"
    if eval "$cmd" >/dev/null 2>&1; then
        PASS=$((PASS + 1))
    else
        FAIL=$((FAIL + 1))
        red "  FAIL: $name"
    fi
}

echo "============================================"
echo "  Framework Test Suite — v4.7.0"
echo "============================================"
echo ""

# ─── Config Validation ───────────────────────────────────────────
echo "[1] Configuration Validation"
echo "----------------------------"

check "state.json valid JSON" "python3 -c 'import json; json.load(open(\"$BASE_DIR/state.json\"))'"
check "opencode.json valid JSON" "python3 -c 'import json; json.load(open(\"$BASE_DIR/opencode.json\"))'"
check "opencode.json has 7 MCPs" "python3 -c \"import json; d=json.load(open('$BASE_DIR/opencode.json')); m=set(d.get('mcp',{}).keys()); assert len(m)>=7, f'Expected 7 MCPs, got {len(m)}: {m}'\""
check "opencode.json has 14 commands" "python3 -c \"import json; d=json.load(open('$BASE_DIR/opencode.json')); c=set(d.get('command',{}).keys()); assert len(c)>=14, f'Expected 14 commands, got {len(c)}: {c}'\""
check "engagement/.creds.sh mode 600 (if present)" "python3 -c 'import os,stat,sys; p=\"engagement/.creds.sh\"; sys.exit(0 if (not os.path.exists(p)) or stat.S_IMODE(os.stat(p).st_mode)==0o600 else 1)'"
check "state.json schema v3.0.0" "python3 -c \"import json; d=json.load(open('$BASE_DIR/state.json')); assert d.get('_meta',{}).get('schema_version')=='3.0.0'\""
check "state.json has recon section" "python3 -c \"import json; d=json.load(open('$BASE_DIR/state.json')); assert 'recon' in d\""
check "state.json current_focus is set" "python3 -c \"import json; d=json.load(open('$BASE_DIR/state.json')); f=d.get('engagement',{}).get('current_focus'); assert isinstance(f,str) and f.startswith('phase_') and len(f)>6, f\""

echo ""

# ─── Bash Syntax ─────────────────────────────────────────────────
echo "[2] Bash Script Syntax Checks"
echo "-----------------------------"

BASH_SCRIPTS=$(find "$BASE_DIR/tools" -name "*.sh" -type f | sort)
BASH_SCRIPTS="$BASH_SCRIPTS $BASE_DIR/setup.sh"

for script in $BASH_SCRIPTS; do
    name=$(echo "$script" | sed "s|$BASE_DIR/||")
    check "$name" "bash -n '$script' 2>&1"
done

echo ""

# ─── Python Compilation ──────────────────────────────────────────
echo "[3] Python Syntax Checks"
echo "------------------------"

PY_FILES=$(find "$BASE_DIR/tools" -name "*.py" -type f -not -path "*/__pycache__/*" | sort)

for pyfile in $PY_FILES; do
    name=$(echo "$pyfile" | sed "s|$BASE_DIR/||")
    check "$name" "python3 -m py_compile '$pyfile' 2>&1"
done

echo ""

# ─── Skills Directory ────────────────────────────────────────────
echo "[4] Skill File Completeness"
echo "---------------------------"

SKILL_DIRS=$(ls -d "$BASE_DIR/skills"/*/ 2>/dev/null | sort)
for skill_dir in $SKILL_DIRS; do
    skill_name=$(basename "$skill_dir")
    # _shared holds the cross-cutting contract, not a loadable domain skill.
    [[ "$skill_name" == _* ]] && continue
    has_skill=0
    has_summary=0

    if [[ -f "$skill_dir/SKILL.md" ]]; then has_skill=1; fi
    if [[ -f "$skill_dir/SUMMARY.md" ]]; then has_summary=1; fi

    if [[ $has_skill -eq 1 && $has_summary -eq 1 ]]; then
        check "skills/$skill_name (SKILL.md + SUMMARY.md)" "true"
    elif [[ $has_skill -eq 1 ]]; then
        yellow "  SKIP: skills/$skill_name (missing SUMMARY.md)"
        SKIP=$((SKIP + 1))
    else
        red "  FAIL: skills/$skill_name (missing SKILL.md)"
        FAIL=$((FAIL + 1))
    fi
done

echo ""

# ─── Tool Permissions ────────────────────────────────────────────
echo "[5] Tool Executable Permissions"
echo "-------------------------------"

EXEC_FILES=$(find "$BASE_DIR/tools" -name "*.sh" -type f | sort)
EXEC_FILES="$EXEC_FILES $BASE_DIR/setup.sh"

for f in $EXEC_FILES; do
    name=$(echo "$f" | sed "s|$BASE_DIR/||")
    check "$name executable" "test -x '$f'"
done

echo ""

# ─── Knowledge Base ──────────────────────────────────────────────
echo "[6] Knowledge Base Completeness"
echo "--------------------------------"

check "knowledge/INDEX.md exists" "test -f '$BASE_DIR/knowledge/INDEX.md'"
for expected in idor_patterns ssrf_patterns chain_patterns auth_bypass_patterns xss_patterns rce_patterns; do
    check "knowledge/disclosed_reports/${expected}.md" "test -f '$BASE_DIR/knowledge/disclosed_reports/${expected}.md'"
done
for expected in h1_acceptance_patterns bugcrowd_acceptance impact_thresholds common_duplicate_reasons; do
    check "knowledge/triage_intelligence/${expected}.md" "test -f '$BASE_DIR/knowledge/triage_intelligence/${expected}.md'"
done

echo ""

# ─── Knowledge Belief Gates ──────────────────────────────────────
echo "[7] Knowledge Belief Gates"
echo "---------------------------"

check "knowledge/sources/registry.json valid" "python3 -c 'import json; json.load(open(\"$BASE_DIR/knowledge/sources/registry.json\"))'"
check "knowledge/fixtures/gate_cases.ndjson present" "test -s '$BASE_DIR/knowledge/fixtures/gate_cases.ndjson'"
check "knowledge/promoted/claims.ndjson present" "test -s '$BASE_DIR/knowledge/promoted/claims.ndjson'"
check "knowledge/promoted/INDEX.json valid" "python3 -c 'import json; json.load(open(\"$BASE_DIR/knowledge/promoted/INDEX.json\"))'"
check "kb gate verification (fixtures + store invariants)" "python3 '$BASE_DIR/tools/kb/cli.py' verify --json"
check "kb status JSON" "python3 '$BASE_DIR/tools/kb/cli.py' status"
check "kb retrieval JSON" "python3 '$BASE_DIR/tools/kb/cli.py' query --class ssrf --limit 1"

echo ""

# ─── Quality and Evidence Gates ──────────────────────────────────
echo "[8] Quality and Evidence Gates"
echo "-------------------------------"

check "pytest unit + fixture suite" "python3 -m pytest -q tests"
check "JSON schemas and fixtures" "python3 tools/schema_check.py"
check "preflight (quick)" "python3 tools/preflight.py --quick --json"
check "submission firewall fixture PASS" "python3 -c 'import json,sys;from pathlib import Path;sys.path.insert(0,\".\");from tools.submission_firewall import evaluate_finding;r=Path(\"tests/fixtures/bola_confirmed\");f=json.loads((r/\"finding.json\").read_text());t=(r/\"report.md\").read_text();x=evaluate_finding(f,report_text=t,evidence_manifest=str(r/\"evidence/manifest.json\"),base_dir=r);assert x[\"passed\"],x[\"blocks\"]'"
check "response diff is anomaly-only" "python3 -c 'import sys;sys.path.insert(0,\".\");from tools.response_diff import ResponseDiffer;d=ResponseDiffer();r=d.compare_responses(\"HTTP/1.1 403 OK\\n\\na\",\"HTTP/1.1 404 OK\\n\\nb\",\"HTTP/1.1 200 OK\\n\\nsecret\");assert r[\"security_property_proven\"] is False and r[\"verdict\"]!=\"CONFIRMED\"'"

echo ""

# ─── Provider / Gateway Hygiene ──────────────────────────────────
# Fail closed if the OpenCode config re-introduces an OmniRoute gateway
# provider or X-OmniRoute budget headers. Point 1 owns opencode.json; this
# check only reports the regression.
echo "[9] Provider and Gateway Hygiene"
echo "--------------------------------"

if python3 - "$BASE_DIR/opencode.json" <<'PYCHECK'
import json
import re
import sys
from pathlib import Path

path = Path(sys.argv[1])
try:
    config = json.loads(path.read_text(encoding="utf-8"))
except (OSError, json.JSONDecodeError) as exc:
    print(f"cannot read {path}: {exc}", file=sys.stderr)
    raise SystemExit(2)

problems = []


def add(location, why):
    problems.append(f"{location}: {why}")


def walk(node, trail):
    if isinstance(node, dict):
        for key, value in node.items():
            key_text = str(key)
            location = ".".join(trail + [key_text])
            lowered = key_text.lower()
            if "omniroute" in lowered:
                add(location, "OmniRoute provider key")
            if lowered in {"headers", "header"} and isinstance(value, dict):
                for header in value:
                    if str(header).lower().startswith("x-omniroute"):
                        add(f"{location}.{header}", "X-OmniRoute budget header")
            walk(value, trail + [key_text])
    elif isinstance(node, list):
        for index, item in enumerate(node):
            walk(item, trail + [str(index)])
    elif isinstance(node, str):
        if re.search(r"(?i)x-omniroute(?:-[a-z0-9-]+)?", node):
            add(".".join(trail), "X-OmniRoute header reference")
        if re.search(r"(?i)omniroute", node) and any(
            part.lower() in {"provider", "providers", "npm", "baseurl", "base_url", "url", "apikey", "api_key"}
            for part in trail
        ):
            add(".".join(trail), "OmniRoute provider endpoint")


walk(config, [])
if problems:
    for problem in problems:
        print(problem, file=sys.stderr)
    raise SystemExit(1)
PYCHECK
then
    PASS=$((PASS + 1))
else
    FAIL=$((FAIL + 1))
    red "  FAIL: opencode.json has no OmniRoute provider keys or X-OmniRoute budget headers"
fi

echo ""

# ─── Summary ─────────────────────────────────────────────────────
echo "============================================"
TOTAL=$((PASS + FAIL + SKIP))
echo "  RESULTS"
echo "============================================"
green "  PASSED:  $PASS"
red   "  FAILED:  $FAIL"
yellow "  SKIPPED: $SKIP"
echo "  TOTAL:   $TOTAL"
echo ""

if [[ $FAIL -gt 0 ]]; then
    red "  ❌ $FAIL CHECK(S) FAILED"
    exit 1
elif [[ $SKIP -gt 0 ]]; then
    yellow "  ⚠ PASSED WITH $SKIP SKIP(S) — not a fully clean run"
    yellow "    Re-run with --strict to fail on skips."
    [[ $STRICT -eq 1 ]] && exit 1
    exit 0
else
    green "  ✅ ALL CHECKS PASSED"
    exit 0
fi
