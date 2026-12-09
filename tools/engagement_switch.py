#!/usr/bin/env python3
"""Archive and switch one active engagement without copying the framework.

The framework assumes the active program lives at the repository root
(``state.json``, ``target_prompt.md``, ``engagement/``). This tool stores each
program under ``engagements/<handle>/`` and restores it on demand.

It never archives ``engagement/.creds.sh``: credentials stay one shared file at
the root with mode 0600.
"""
from __future__ import annotations

import argparse
import json
import re
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ACTIVE_FILES = ("state.json", "target_prompt.md")
ARTIFACT_DIRS = (
    "recon", "spider", "mapping", "findings", "reports", "evidence",
    "programs", "tasks", "approvals", "novelty", "scope",
)
HANDLE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
WORK_GLOBS = ("tasks/task-*", "results/result-*")


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _slug(value: str) -> str:
    slug = re.sub(r"[^a-z0-9-]+", "-", str(value).lower()).strip("-")
    return slug or "active"


def _validate_handle(handle: str) -> str:
    handle = (handle or "").strip()
    if not HANDLE_RE.fullmatch(handle):
        raise ValueError("handle must be 1-64 characters from [A-Za-z0-9._-]")
    return handle


def _root(root: Path | None = None) -> Path:
    return Path(root).resolve() if root else ROOT


def active_handle(root: Path | None = None) -> str:
    root = _root(root)
    state_path = root / "state.json"
    if not state_path.is_file():
        raise FileNotFoundError("state.json is missing; no active engagement")
    state = json.loads(state_path.read_text(encoding="utf-8"))
    engagement = state.get("engagement") or {}
    return _validate_handle(
        str(engagement.get("program_handle") or _slug(engagement.get("program", "active")))
    )


def _copy_active_files(root: Path, destination: Path, *, require_state: bool = True) -> list[str]:
    copied = []
    for name in ACTIVE_FILES:
        source = root / name
        if source.is_file():
            destination.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, destination / name)
            copied.append(name)
        elif name == "state.json" and require_state:
            raise FileNotFoundError(f"{name} is missing")
    for directory in ARTIFACT_DIRS:
        source = root / "engagement" / directory
        if source.is_dir():
            target = destination / "artifacts" / directory
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copytree(source, target, dirs_exist_ok=True)
            copied.append(f"engagement/{directory}")
    return copied


def _copy_work_files(root: Path, destination: Path) -> list[str]:
    copied = []
    for pattern in WORK_GLOBS:
        for source in root.glob(pattern):
            if not source.is_file():
                continue
            relative = source.relative_to(root)
            target = destination / "work" / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, target)
            copied.append(str(relative))
    return copied


def _remove_work_files(root: Path) -> None:
    for pattern in WORK_GLOBS:
        for source in root.glob(pattern):
            if source.is_file():
                source.unlink()


def _restore_work_files(source: Path, destination: Path) -> None:
    work = source / "work"
    if not work.is_dir():
        return
    for path in work.rglob("*"):
        if not path.is_file():
            continue
        relative = path.relative_to(work)
        target = destination / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(path, target)


def archive(root: Path | None = None, handle: str | None = None, force: bool = False) -> dict:
    root = _root(root)
    handle = _validate_handle(handle or active_handle(root))
    destination = root / "engagements" / handle
    if destination.exists() and not force:
        raise FileExistsError(f"archive already exists: {destination} (pass --force to overwrite)")
    if destination.exists():
        shutil.rmtree(destination)
    copied = _copy_active_files(root, destination)
    copied.extend(_copy_work_files(root, destination))
    state = json.loads((root / "state.json").read_text(encoding="utf-8"))
    engagement = state.get("engagement") or {}
    metadata = {
        "handle": handle,
        "program": engagement.get("program"),
        "target": engagement.get("target"),
        "archived_at": _now(),
        "files": copied,
        "shared_credentials": "engagement/.creds.sh (not copied; remains at root)",
    }
    (destination / "metadata.json").write_text(
        json.dumps(metadata, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return {"ok": True, "archive": str(destination), **metadata}


def list_archives(root: Path | None = None) -> list[dict]:
    root = _root(root)
    base = root / "engagements"
    results = []
    if not base.is_dir():
        return results
    for path in sorted(base.iterdir()):
        if not path.is_dir() or path.name.startswith("."):
            continue
        metadata_path = path / "metadata.json"
        if metadata_path.is_file():
            try:
                metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                metadata = {}
        else:
            metadata = {}
        results.append({
            "handle": path.name,
            "program": metadata.get("program"),
            "target": metadata.get("target"),
            "archived_at": metadata.get("archived_at"),
            "path": str(path),
        })
    return results


def switch(root: Path | None = None, handle: str | None = None) -> dict:
    root = _root(root)
    handle = _validate_handle(handle or "")
    source = root / "engagements" / handle
    if not (source / "state.json").is_file():
        raise FileNotFoundError(f"archive has no state.json: {source}")
    current = None
    try:
        current = active_handle(root)
    except (FileNotFoundError, ValueError):
        current = None
    if current and current != handle:
        archive(root, handle=current, force=True)
    backup = root / "engagements" / f".backup-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}"
    if (root / "state.json").is_file():
        _copy_active_files(root, backup)
        _copy_work_files(root, backup)
    _remove_work_files(root)
    for name in ACTIVE_FILES:
        target = root / name
        if target.is_file():
            target.unlink()
    for directory in ARTIFACT_DIRS:
        target = root / "engagement" / directory
        if target.is_dir():
            shutil.rmtree(target)
    for name in ACTIVE_FILES:
        source_file = source / name
        if source_file.is_file():
            shutil.copy2(source_file, root / name)
    for directory in ARTIFACT_DIRS:
        source_dir = source / "artifacts" / directory
        if source_dir.is_dir():
            target = root / "engagement" / directory
            target.mkdir(parents=True, exist_ok=True)
            shutil.copytree(source_dir, target, dirs_exist_ok=True)
    _restore_work_files(source, root)
    creds = root / "engagement" / ".creds.sh"
    if creds.exists():
        creds.chmod(0o600)
    return {
        "ok": True,
        "active": handle,
        "restored_from": str(source),
        "backup": str(backup) if backup.exists() else None,
        "credentials": "engagement/.creds.sh remains shared at the root (0600)",
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", help="framework root (default: repository root)")
    sub = parser.add_subparsers(dest="command", required=True)
    p_archive = sub.add_parser("archive")
    p_archive.add_argument("--handle")
    p_archive.add_argument("--force", action="store_true")
    p_switch = sub.add_parser("switch")
    p_switch.add_argument("handle")
    sub.add_parser("list")
    args = parser.parse_args(argv)
    root = Path(args.root) if args.root else None
    try:
        if args.command == "archive":
            result = archive(root, args.handle, args.force)
        elif args.command == "switch":
            result = switch(root, args.handle)
        else:
            result = {"ok": True, "archives": list_archives(root)}
    except (FileNotFoundError, FileExistsError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
