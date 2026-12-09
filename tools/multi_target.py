#!/usr/bin/env python3
"""
Multi-Target Manager — bookkeeping for programs that list several hosts.

What this tool does:
  - records each target with its own directory under engagement/targets/<slug>/
  - writes a per-target state pointer (state.json inside that directory)
  - prints serial spider and handoff commands
  - scans mapping profiles for text-level cross-target signals

What this tool does NOT do:
  - authorize a host (each network tool still requires --profile)
  - execute commands or run Workers
  - make targets safe to probe in parallel (browser sessions, credentials, and
    the single state.json are shared)

The spider commands are intentionally printed one per target with no `&` or
`wait`: run them one at a time unless the client actually supports bounded
concurrent subagents and the hosts are independent.

Usage:
    python3 tools/multi_target.py init --targets api.example.com,www.example.com
    python3 tools/multi_target.py init --targets api.example.com --profile engagement/programs/acme.json
    python3 tools/multi_target.py spider-all --profile engagement/programs/acme.json
    python3 tools/multi_target.py correlate
    python3 tools/multi_target.py status
"""

from __future__ import annotations

import argparse
import fcntl
import hashlib
import json
import os
import re
import shutil
import sys
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

FRAMEWORK_ROOT = Path(__file__).resolve().parent.parent
STATE_FILE = FRAMEWORK_ROOT / "state.json"
STATE_BACKUP = FRAMEWORK_ROOT / "state.json.bak"
ENGAGEMENT_DIR = FRAMEWORK_ROOT / "engagement"
MAPPING_DIR = ENGAGEMENT_DIR / "mapping"
TARGETS_DIR = ENGAGEMENT_DIR / "targets"

TARGET_RE = re.compile(
    r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*"
    r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(:\d{1,5})?$"
)


# ─── State I/O ────────────────────────────────────────────────────────────────

def load_state() -> dict:
    try:
        return json.loads(STATE_FILE.read_text(encoding="utf-8"))
    except FileNotFoundError:
        print("[ERROR] state.json not found. Run setup.sh first.", file=sys.stderr)
        sys.exit(1)
    except json.JSONDecodeError as exc:
        print(f"[ERROR] state.json is malformed: {exc}", file=sys.stderr)
        sys.exit(1)


@contextmanager
def state_lock():
    """Use the same lock file name as state_manager.py."""
    lock_path = STATE_FILE.parent / ".state.lock"
    with lock_path.open("a+") as handle:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


def save_state(state: dict) -> None:
    """Backup and atomically replace state.json. Call while holding state_lock()."""
    if STATE_FILE.exists():
        shutil.copy2(STATE_FILE, STATE_BACKUP)
    state.setdefault("_meta", {})
    state["_meta"]["last_updated_by"] = "multi_target"
    state["_meta"]["last_updated_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    tmp = STATE_FILE.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, STATE_FILE)


def _abs(path_value: str) -> Path:
    path = Path(path_value)
    return path if path.is_absolute() else FRAMEWORK_ROOT / path


def _rel(path: Path) -> str:
    try:
        return path.resolve().relative_to(FRAMEWORK_ROOT.resolve()).as_posix()
    except ValueError:
        return str(path)


# ─── Target normalization ─────────────────────────────────────────────────────

def normalize_target(raw: str) -> str:
    """Return host[:port] for a target string, refusing paths and userinfo."""
    value = raw.strip()
    if not value:
        raise ValueError("empty target")
    if "://" in value:
        parsed = urlsplit(value)
        if parsed.scheme not in {"http", "https"}:
            raise ValueError(f"unsupported scheme in target: {raw}")
        if parsed.username or parsed.password:
            raise ValueError(f"userinfo is not allowed in target: {raw}")
        if parsed.path not in {"", "/"} or parsed.query or parsed.fragment:
            raise ValueError(f"target must be a host, not a URL with a path: {raw}")
        value = parsed.netloc
    else:
        value = value.rstrip("/")
        if "/" in value:
            raise ValueError(f"target must be a host, not a URL with a path: {raw}")
    value = value.lower().rstrip(".")
    if not TARGET_RE.fullmatch(value):
        raise ValueError(f"invalid target host: {raw}")
    port = None
    if ":" in value:
        value, port = value.rsplit(":", 1)
        if not port.isdigit() or not (1 <= int(port) <= 65535):
            raise ValueError(f"invalid port in target: {raw}")
        return f"{value}:{port}"
    return value


def base_url(domain: str) -> str:
    host = domain.split(":", 1)[0]
    port = domain.split(":", 1)[1] if ":" in domain else None
    if port and port not in {"443", "80"}:
        return f"https://{host}:{port}"
    return f"https://{host}"


def target_slug(domain: str) -> str:
    """Filesystem-safe, collision-resistant directory name."""
    host = domain.split(":", 1)[0]
    readable = re.sub(r"[^a-z0-9]+", "-", host).strip("-")[:48] or "target"
    digest = hashlib.sha256(domain.encode("utf-8")).hexdigest()[:8]
    return f"{readable}-{digest}"


def detect_label(domain: str) -> str:
    prefix = domain.split(".", 1)[0].lower()
    label_map = {
        "api": "api", "app": "app", "admin": "admin", "console": "admin",
        "dashboard": "admin", "www": "www", "portal": "portal", "staging": "staging",
        "dev": "dev", "beta": "beta", "m": "mobile", "mobile": "mobile",
        "auth": "auth", "sso": "auth", "login": "auth", "cdn": "cdn",
        "static": "static", "assets": "static",
    }
    return label_map.get(prefix, prefix)


def target_paths(domain: str) -> dict:
    slug = target_slug(domain)
    workspace = TARGETS_DIR / slug
    return {
        "slug": slug,
        "workspace": _rel(workspace),
        "spider_output_dir": _rel(workspace / "spider"),
        "mapping_output_dir": _rel(workspace / "mapping"),
        "findings_output_dir": _rel(workspace / "findings"),
        "state_pointer": _rel(workspace / "state.json"),
    }


def _ensure_private_dir(path: Path) -> None:
    if path.is_symlink():
        raise ValueError(f"refusing symlinked target directory: {path}")
    path.mkdir(parents=True, exist_ok=True)
    try:
        path.chmod(0o700)
    except OSError:
        pass


def _write_private_json(path: Path, payload: dict) -> None:
    _ensure_private_dir(path.parent)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    try:
        tmp.chmod(0o600)
    except OSError:
        pass
    os.replace(tmp, path)


def write_target_pointer(domain: str, data: dict) -> Path:
    """Record the target's own state pointer inside its workspace."""
    pointer = _abs(data["state_pointer"])
    payload = {
        "schema_version": 1,
        "domain": domain,
        "label": data.get("label"),
        "base_url": data.get("base_url"),
        "parent_state": "state.json",
        "workspace": data.get("workspace"),
        "scope_profile": data.get("scope_profile"),
        "spider_status": data.get("spider_status", "not_started"),
        "mapping_status": data.get("mapping_status", "not_started"),
        "testing_status": data.get("testing_status", "not_started"),
        "updated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    _write_private_json(pointer, payload)
    return pointer


# ─── Commands ────────────────────────────────────────────────────────────────

def cmd_init(state: dict, target_strings: list[str], profile: str | None) -> dict:
    domains = []
    errors = []
    for raw in target_strings:
        try:
            domain = normalize_target(raw)
        except ValueError as exc:
            errors.append(str(exc))
            continue
        if domain not in domains:
            domains.append(domain)
    if errors:
        raise ValueError("; ".join(errors))
    if not domains:
        raise ValueError("no targets supplied")

    targets_data = state.setdefault("targets", {})
    default_profile = profile or "engagement/programs/<handle>.json"
    added, updated = [], []

    for priority, domain in enumerate(domains, start=1):
        paths = target_paths(domain)
        entry = targets_data.get(domain)
        action = "updated" if entry else "added"
        if entry is None:
            entry = {"domain": domain}
            targets_data[domain] = entry
        entry.update(
            {
                "label": detect_label(domain),
                "base_url": base_url(domain),
                "priority": priority,
                "scope_profile": profile or entry.get("scope_profile") or default_profile,
                "credentials_shared": "unknown",
                **paths,
            }
        )
        entry.setdefault("spider_status", "not_started")
        entry.setdefault("mapping_status", "not_started")
        entry.setdefault("testing_status", "not_started")
        entry.setdefault("endpoints_total", 0)
        entry.setdefault("hypotheses_total", 0)

        for key in ("spider_output_dir", "mapping_output_dir", "findings_output_dir"):
            _ensure_private_dir(_abs(entry[key]))
        write_target_pointer(domain, entry)
        (added if action == "added" else updated).append(domain)

    return {
        "targets": domains,
        "added": added,
        "updated": updated,
        "profile": profile or default_profile,
        "note": "Tracking only. This is not authorization; each network tool still requires --profile.",
    }


def cmd_spider_all(state: dict, profile: str | None, as_json: bool) -> dict:
    targets = state.get("targets", {})
    if not targets:
        raise ValueError("no targets configured; run: multi_target.py init --targets ...")

    ordered = sorted(targets.items(), key=lambda item: (item[1].get("priority", 99), item[0]))
    commands = []
    handoffs = []
    for domain, data in ordered:
        scope = profile or data.get("scope_profile") or "engagement/programs/<handle>.json"
        spider_dir = data.get("spider_output_dir") or _rel(_abs(target_paths(domain)["spider_output_dir"]))
        mapping_dir = data.get("mapping_output_dir") or _rel(_abs(target_paths(domain)["mapping_output_dir"]))
        commands.append(
            f'./tools/spider/spider.sh "{data.get("base_url", base_url(domain))}" \\\n'
            f"    --output-dir {spider_dir} \\\n"
            f"    --profile {scope}"
        )
        handoffs.append(
            "python3 tools/spider_to_mapping_handoff.py \\\n"
            f"    --sitemap {spider_dir}/sitemap.json \\\n"
            f"    --output {mapping_dir}/ENDPOINT-PRIORITY-LIST.md"
        )

    payload = {
        "targets": [domain for domain, _ in ordered],
        "commands": commands,
        "handoffs": handoffs,
        "execution": "print-only",
        "parallel_safe": False,
        "note": (
            "Run these serially, one Worker slot at a time. This tool does not execute "
            "anything and does not make shared browser sessions, credentials, or state.json "
            "safe to use concurrently."
        ),
    }
    if as_json:
        return payload

    print("# Multi-target commands (serial)")
    print("# Tracking is not authorization: every command needs an in-scope --profile.")
    print(f"# {payload['note']}")
    for index, (command, handoff) in enumerate(zip(commands, handoffs), start=1):
        print()
        print(f"# Target {index}")
        print(command)
        print()
        print(handoff)
    return payload


def _load_profiles_for_target(data: dict) -> list[tuple[str, str, str]]:
    rows = []
    mapping_value = data.get("mapping_output_dir")
    if not mapping_value:
        return rows
    mapping_dir = _abs(mapping_value)
    if mapping_dir.is_dir():
        for path in mapping_dir.glob("EP-*.profile.yaml"):
            rows.append((data.get("label", "unknown"), path.name, path.read_text(encoding="utf-8", errors="replace")))
    return rows


def cmd_correlate(state: dict) -> dict:
    targets = state.get("targets", {})
    if not targets:
        return {"targets": 0, "correlations": [], "note": "No targets configured."}

    all_profiles: list[tuple[str, str, str]] = []
    scanned = 0
    for data in targets.values():
        rows = _load_profiles_for_target(data)
        if rows:
            scanned += 1
        all_profiles.extend(rows)

    main_profiles = []
    if MAPPING_DIR.is_dir():
        main_profiles = list(MAPPING_DIR.glob("EP-*.profile.yaml"))
    all_profiles.extend(("main", path.name, path.read_text(encoding="utf-8", errors="replace")) for path in main_profiles)
    if main_profiles:
        scanned += 1

    correlations = []
    if all_profiles:
        jwt_mentions = [
            (label, name) for label, name, content in all_profiles
            if "jwt" in content.lower() or "bearer" in content.lower()
        ]
        if len({label for label, _ in jwt_mentions}) > 1:
            correlations.append({
                "type": "JWT/token sharing",
                "description": "Multiple targets mention JWT/Bearer tokens; a credential from one may be accepted by another.",
                "targets": sorted({label for label, _ in jwt_mentions}),
                "risk": "HIGH",
            })

        id_patterns: dict[str, set[str]] = {}
        for label, _, content in all_profiles:
            lowered = content.lower()
            if "sequential" in lowered:
                id_patterns.setdefault("sequential_int", set()).add(label)
            if "uuid" in lowered:
                id_patterns.setdefault("uuid", set()).add(label)
        for pattern, labels in id_patterns.items():
            if len(labels) > 1:
                correlations.append({
                    "type": f"Cross-target ID reuse ({pattern})",
                    "description": f"Same ID format on {sorted(labels)}; IDs may be usable across targets. Verify per object.",
                    "targets": sorted(labels),
                    "risk": "HIGH",
                })

    admin_targets = [domain for domain in targets if "admin" in domain.lower() or "console" in domain.lower()]
    if admin_targets:
        correlations.append({
            "type": "Admin target present",
            "description": "Admin surfaces are listed for this program; test authorization boundaries, not shared credentials.",
            "targets": admin_targets,
            "risk": "CRITICAL",
        })

    report_path = None
    if correlations:
        lines = [
            "# Cross-Target Correlation Analysis",
            "",
            f"> Generated: {datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}",
            "> Method: heuristic text scan of mapping profiles. Not proof; verify each lead.",
            "",
            "## Findings",
            "",
        ]
        for correlation in correlations:
            lines += [
                f"### {correlation['type']} — {correlation['risk']}",
                "",
                correlation["description"],
                "",
                f"**Affected targets:** {', '.join(correlation['targets'])}",
                "",
            ]
        MAPPING_DIR.mkdir(parents=True, exist_ok=True)
        report_path = MAPPING_DIR / "CROSS-TARGET-CORRELATIONS.md"
        report_path.write_text("\n".join(lines), encoding="utf-8")
        try:
            report_path.chmod(0o600)
        except OSError:
            pass

    return {
        "targets": len(targets),
        "profiles": len(all_profiles),
        "targets_with_profiles": scanned,
        "correlations": correlations,
        "report": _rel(report_path) if report_path else None,
        "method": "heuristic text scan; not proof",
    }


def cmd_status(state: dict) -> dict:
    targets = state.get("targets", {})
    if not targets:
        return {"targets": [], "note": "No multi-target configuration. Single-target mode active."}
    rows = []
    for domain, data in sorted(targets.items(), key=lambda item: (item[1].get("priority", 99), item[0])):
        rows.append({
            "domain": domain,
            "label": data.get("label", "?"),
            "priority": data.get("priority", "?"),
            "spider_status": data.get("spider_status", "not_started"),
            "mapping_status": data.get("mapping_status", "not_started"),
            "endpoints_total": data.get("endpoints_total", 0),
            "hypotheses_total": data.get("hypotheses_total", 0),
            "workspace": data.get("workspace"),
            "state_pointer": data.get("state_pointer"),
        })
    return {"targets": rows}


# ─── Main ────────────────────────────────────────────────────────────────────

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Multi-target bookkeeping for the bug bounty framework")
    parser.add_argument("--json", action="store_true", help="Machine-readable output")
    subparsers = parser.add_subparsers(dest="command", required=True)

    init_p = subparsers.add_parser("init", help="Record target workspaces and state pointers")
    init_p.add_argument("--targets", required=True, help="Comma-separated host names")
    init_p.add_argument("--profile", default=None, help="Shared scope profile for printed commands")

    spider_p = subparsers.add_parser("spider-all", help="Print serial spider and handoff commands")
    spider_p.add_argument("--profile", default=None, help="Scope profile to place in each command")

    subparsers.add_parser("correlate", help="Scan mapping profiles for text-level cross-target signals")
    subparsers.add_parser("status", help="Show per-target progress")

    args = parser.parse_args(argv)

    try:
        if args.command == "init":
            targets = [item.strip() for item in args.targets.split(",") if item.strip()]
            with state_lock():
                state = load_state()
                payload = cmd_init(state, targets, args.profile)
                save_state(state)
            if args.json:
                print(json.dumps(payload, indent=2))
            else:
                for domain in payload["targets"]:
                    data = state["targets"][domain]
                    print(f"  + {domain} -> {data['workspace']}")
                print(f"✅ Multi-target bookkeeping for {len(payload['targets'])} target(s)")
                print(f"   Scope profile for printed commands: {payload['profile']}")
                print(f"   {payload['note']}")
            return 0

        state = load_state()
        if args.command == "spider-all":
            payload = cmd_spider_all(state, args.profile, args.json)
            if args.json:
                print(json.dumps(payload, indent=2))
            return 0

        if args.command == "correlate":
            payload = cmd_correlate(state)
            if args.json:
                print(json.dumps(payload, indent=2))
            else:
                print("Cross-Target Correlation Analysis")
                print("=" * 60)
                if payload.get("note"):
                    print(payload["note"])
                    return 0
                print(f"Profiles scanned: {payload['profiles']} across {payload['targets_with_profiles']} source(s)")
                print("Method: heuristic text scan; not proof.")
                if not payload["correlations"]:
                    print("No cross-target text signals found.")
                for correlation in payload["correlations"]:
                    print(f"  [{correlation['risk']}] {correlation['type']}: {correlation['description']}")
                if payload["report"]:
                    print(f"Report: {payload['report']}")
            return 0

        if args.command == "status":
            payload = cmd_status(state)
            if args.json:
                print(json.dumps(payload, indent=2))
            elif not payload["targets"]:
                print(payload["note"])
            else:
                print("MULTI-TARGET STATUS")
                print("=" * 60)
                for row in payload["targets"]:
                    print(f"\n  [{row['priority']}] {row['domain']} ({row['label']})")
                    print(f"     Spider:  {row['spider_status']}")
                    print(f"     Mapping: {row['mapping_status']}")
                    print(f"     Endpoints: {row['endpoints_total']} | Hypotheses: {row['hypotheses_total']}")
                    print(f"     Workspace: {row['workspace']}")
                    print(f"     State pointer: {row['state_pointer']}")
            return 0
    except ValueError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
