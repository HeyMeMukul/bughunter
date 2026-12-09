#!/usr/bin/env python3
"""Read-only preflight for the framework.

Checks configuration, credential-file permissions, HackerOne credentials,
required binaries, and (optionally) MCP connection state. It never changes
configuration or starts a scan.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import stat
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOLS_DIR = Path(__file__).resolve().parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import hackerone_client as h1  # noqa: E402

# Harness-neutral: the framework runs under opencode, Claude Code, Codex CLI,
# Gemini CLI, Cursor, Aider or any AGENTS.md runtime. The harness binary is
# therefore optional; only the base toolchain is required.
REQUIRED_COMMANDS = ["python3", "curl", "jq", "git"]
OPTIONAL_COMMANDS = [
    "opencode", "claude", "codex", "gemini", "cursor-agent", "aider",
    "nuclei", "subfinder", "httpx", "katana", "gau", "ffuf", "dalfox",
    "trufflehog", "gitleaks", "sqlmap", "interactsh-client", "nmap", "docker",
]
REQUIRED_MCPS = {"playwright", "github", "hackerone", "memory", "sequential-thinking"}
OPTIONAL_MCPS = {"burp", "brave-search", "obscura"}

# Package launchers whose first positional argument is fetched from a registry.
NPM_LAUNCHERS = {"npx", "bunx", "pnpx", "npm", "pnpm", "yarn"}
# A launcher argument must name an exact version, not a dist-tag or a range.
PINNED_PACKAGE_RE = re.compile(
    r"^(?:@[A-Za-z0-9._-]+/)?[A-Za-z0-9._-]+@\d+\.\d+\.\d+(?:-[0-9A-Za-z.]+)?(?:\+[0-9A-Za-z.]+)?$"
)
# Files that decide what is in scope and what the agents may do next. They are
# agent-writable by design, so an over-permissive mode widens the blast radius.
GATE_FILES = ("target_prompt.md", "state.json")
GATE_DIRS = ("engagement/programs",)


def _package_argument(command: list[str]) -> str | None:
    """Return the first positional (package) argument after an npm launcher."""
    for arg in command[1:]:
        if arg in {"exec", "dlx"}:
            continue
        if arg.startswith("-"):
            continue
        return arg
    return None


def mcp_command_problems(config: dict) -> tuple[list[str], list[str]]:
    """Reject unpinned registry-fetched MCP commands in opencode.json.

    A floating tag (``@latest``) or a missing version lets a registry change the
    code that runs inside the agent session without a framework diff.
    """
    errors: list[str] = []
    warnings: list[str] = []
    servers = config.get("mcp")
    if servers is None:
        return errors, warnings
    if not isinstance(servers, dict):
        errors.append("opencode.json: mcp must be an object")
        return errors, warnings
    for name, entry in sorted(servers.items()):
        if not isinstance(entry, dict):
            warnings.append(f"mcp.{name}: entry is not an object; pin check skipped")
            continue
        command = entry.get("command")
        if command is None:
            continue  # remote servers use url instead of command
        if (
            not isinstance(command, list)
            or not command
            or not all(isinstance(part, str) and part for part in command)
        ):
            errors.append(f"mcp.{name}: command must be a non-empty array of strings")
            continue
        launcher = Path(command[0]).name
        if launcher not in NPM_LAUNCHERS:
            continue
        package = _package_argument(command)
        if package is None:
            errors.append(f"mcp.{name}: {launcher} has no package argument to pin")
            continue
        if any(part.endswith("@latest") for part in command):
            errors.append(f"mcp.{name}: @latest is not allowed; pin an exact version for {package!r}")
            continue
        if not PINNED_PACKAGE_RE.match(package):
            errors.append(
                f"mcp.{name}: unpinned package {package!r}; use name@MAJOR.MINOR.PATCH"
            )
    return errors, warnings


def gate_permission_warnings(root: Path) -> tuple[list[str], dict[str, str]]:
    """Warn when scope/state gate files are writable by anyone but the owner."""
    warnings: list[str] = []
    observed: dict[str, str] = {}
    paths: list[Path] = [root / name for name in GATE_FILES]
    for rel_dir in GATE_DIRS:
        directory = root / rel_dir
        if directory.is_dir():
            paths.extend(sorted(directory.glob("*.json")))
    for path in paths:
        if not path.exists():
            continue
        try:
            info = path.stat()
        except OSError as exc:
            warnings.append(f"cannot stat gate file {path}: {exc}")
            continue
        mode = stat.S_IMODE(info.st_mode)
        try:
            relative = str(path.relative_to(root))
        except ValueError:
            relative = str(path)
        observed[relative] = oct(mode)
        problems = []
        if mode & 0o022:
            problems.append(f"mode {oct(mode)} is group/world writable")
        if hasattr(os, "geteuid") and info.st_uid != os.geteuid():
            problems.append(f"owned by uid {info.st_uid}, not {os.geteuid()}")
        if problems:
            warnings.append(
                f"gate file {relative} can be edited outside the operator: " + "; ".join(problems)
            )
    return warnings, observed


def _run(command: list[str], timeout: float = 20.0) -> subprocess.CompletedProcess:
    return subprocess.run(command, capture_output=True, text=True, timeout=timeout)


def parse_mcp_list(text: str) -> dict[str, str]:
    statuses = {}
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        if line[0] in "✓✗!":
            marker = line[0]
            rest = line[1:].strip()
            name = rest.split()[0] if rest else ""
            if name:
                statuses[name] = {"✓": "connected", "✗": "failed", "!": "warning"}.get(marker, "unknown")
    return statuses


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--quick", action="store_true", help="skip the MCP connection check")
    parser.add_argument("--strict", action="store_true", help="fail on warnings as well as errors")
    args = parser.parse_args(argv)

    errors: list[str] = []
    warnings: list[str] = []
    report: dict = {
        "tool": "preflight.py",
        "root": str(ROOT),
        "commands": {},
        "mcps": {},
        "credentials": {},
        "errors": errors,
        "warnings": warnings,
    }

    configs: dict[str, dict] = {}
    for name in ("opencode.json",):
        path = ROOT / name
        if not path.is_file():
            errors.append(f"missing config: {name}")
            continue
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            errors.append(f"invalid JSON in {name}: {exc}")
            continue
        if isinstance(payload, dict):
            configs[name] = payload
    if "opencode.json" in configs:
        pin_errors, pin_warnings = mcp_command_problems(configs["opencode.json"])
        errors.extend(pin_errors)
        warnings.extend(pin_warnings)
    state_path = ROOT / "state.json"
    if not state_path.is_file():
        warnings.append("state.json is missing; run ./setup.sh before hunting")
    else:
        try:
            json.loads(state_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            errors.append(f"invalid JSON in state.json: {exc}")
    gate_warnings, gate_files = gate_permission_warnings(ROOT)
    warnings.extend(gate_warnings)
    report["gate_files"] = gate_files

    creds = ROOT / "engagement" / ".creds.sh"
    if creds.exists():
        mode = creds.stat().st_mode & 0o777
        report["credentials"]["creds_mode"] = oct(mode)
        if mode != 0o600:
            errors.append(f"engagement/.creds.sh is mode {oct(mode)}; expected 0o600")
    else:
        warnings.append("engagement/.creds.sh is missing")
    try:
        username, _, source = h1._resolve_credentials()
        report["credentials"].update({
            "hackerone_user": username,
            "credential_source": source,
        })
    except h1.HackerOneError as exc:
        warnings.append(str(exc))

    for command in REQUIRED_COMMANDS:
        path = shutil.which(command)
        report["commands"][command] = path
        if not path:
            errors.append(f"required command missing: {command}")
    for command in OPTIONAL_COMMANDS:
        report["commands"][command] = shutil.which(command)

    obscura_bin = ROOT / "tools" / "obscura" / "bin" / "obscura"
    obscura_worker = ROOT / "tools" / "obscura" / "bin" / "obscura-worker"
    obscura_version = None
    if obscura_bin.is_file() and os.access(obscura_bin, os.X_OK):
        try:
            result = subprocess.run([str(obscura_bin), "--version"], capture_output=True, text=True, timeout=5)
            obscura_version = (result.stdout or result.stderr or "").strip().splitlines()[0]
        except (OSError, subprocess.SubprocessError) as exc:
            warnings.append(f"Obscura binary is present but not runnable: {exc}")
    else:
        warnings.append(
            "Obscura MCP is enabled but the pinned binary is missing; "
            "run: python3 tools/obscura.py install"
        )
    report["obscura"] = {
        "binary": str(obscura_bin),
        "installed": obscura_bin.is_file() and os.access(obscura_bin, os.X_OK),
        "worker_present": obscura_worker.is_file() and os.access(obscura_worker, os.X_OK),
        "version": obscura_version,
    }
    if obscura_version and "0.2.8" not in obscura_version:
        warnings.append(f"Obscura version mismatch: {obscura_version!r}; expected 0.2.8 (pinned)")

    if not args.quick and shutil.which("opencode"):
        try:
            result = _run(["opencode", "mcp", "list"], timeout=30)
            statuses = parse_mcp_list((result.stdout or "") + "\n" + (result.stderr or ""))
            report["mcps"] = statuses
            for name in sorted(REQUIRED_MCPS):
                state = statuses.get(name)
                if state != "connected":
                    errors.append(f"required MCP not connected: {name} ({state or 'missing'})")
            for name in sorted(OPTIONAL_MCPS):
                state = statuses.get(name)
                if state != "connected":
                    warnings.append(f"optional MCP not connected: {name} ({state or 'missing'})")
        except (subprocess.SubprocessError, OSError) as exc:
            warnings.append(f"MCP status check failed: {exc}")

    strict_failed = bool(args.strict and warnings)
    report["strict_failed"] = strict_failed
    report["ok"] = not errors and not strict_failed
    failure = bool(errors or strict_failed)
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(f"preflight: {'OK' if not failure else 'FAILED'}")
        print(f"  errors:   {len(errors)}")
        print(f"  warnings: {len(warnings)}")
        for item in errors:
            print(f"  ERROR: {item}")
        for item in warnings:
            print(f"  WARN:  {item}")
        installed = [name for name, path in report["commands"].items() if path]
        missing = [name for name, path in report["commands"].items() if not path]
        print(f"  commands installed: {', '.join(installed) or 'none'}")
        if missing:
            print(f"  commands missing:   {', '.join(missing)}")
        if report["mcps"]:
            print("  MCPs: " + ", ".join(f"{name}={state}" for name, state in sorted(report["mcps"].items())))
    return 1 if failure else 0


if __name__ == "__main__":
    raise SystemExit(main())
