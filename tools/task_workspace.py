#!/usr/bin/env python3
"""
Task Workspace — per-task artifact directories with path-traversal refusal.

Creates engagement/tasks/<task-id>/ with:
  artifacts/     worker-produced files
  evidence/      captured evidence and hash manifests
  result.json    machine-readable task result template

The workspace is a filesystem convention, not a sandbox. Workers still share the
same user, environment, browser profiles, and credentials. The point is to give
each task a unique output path so two Workers do not overwrite each other's files.

Usage:
    python3 tools/task_workspace.py create --task-id task-001 --task-file tasks/task-001-map.md
    python3 tools/task_workspace.py status --task-id task-001
    python3 tools/task_workspace.py list
    python3 tools/task_workspace.py path --task-id task-001
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

FRAMEWORK_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_ROOT = FRAMEWORK_ROOT / "engagement" / "tasks"
TASK_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


class WorkspaceError(ValueError):
    """Raised when a task id or workspace path would escape the tasks root."""


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def validate_task_id(task_id: str) -> str:
    """Return a safe task id or raise WorkspaceError."""
    if not isinstance(task_id, str):
        raise WorkspaceError("task id must be a string")
    candidate = task_id.strip()
    if not candidate:
        raise WorkspaceError("task id is empty")
    if len(candidate) > 64:
        raise WorkspaceError("task id is longer than 64 characters")
    if candidate in {".", ".."} or ".." in candidate:
        raise WorkspaceError("task id must not contain '..'")
    if "/" in candidate or "\\" in candidate or os.sep in candidate:
        raise WorkspaceError("task id must not contain path separators")
    if Path(candidate).is_absolute():
        raise WorkspaceError("task id must be relative")
    if not TASK_ID_RE.fullmatch(candidate):
        raise WorkspaceError(
            "task id must match ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$ "
            "(letters, digits, dot, underscore, hyphen)"
        )
    return candidate


def resolve_root(root: str | Path | None) -> Path:
    path = Path(root).expanduser() if root else DEFAULT_ROOT
    return path.resolve()


def workspace_path(root: str | Path | None, task_id: str) -> Path:
    task_id = validate_task_id(task_id)
    base = resolve_root(root)
    workspace = (base / task_id).resolve()
    if workspace != base and base not in workspace.parents:
        raise WorkspaceError("workspace path escapes the tasks root")
    return workspace


def _ensure_dir(path: Path) -> None:
    if path.exists():
        if path.is_symlink() or not path.is_dir():
            raise WorkspaceError(f"refusing non-directory or symlink path: {path}")
        return
    path.mkdir(parents=True)
    try:
        path.chmod(0o700)
    except OSError:
        pass


def _write_json_private(path: Path, payload: dict) -> None:
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    try:
        tmp.chmod(0o600)
    except OSError:
        pass
    os.replace(tmp, path)


def result_template(task_id: str, task_file: str | None) -> dict:
    return {
        "schema_version": 1,
        "task_id": task_id,
        "task_file": task_file,
        "status": "pending",
        "created_at": now_iso(),
        "updated_at": now_iso(),
        "scope_hash": None,
        "request_count": 0,
        "artifacts": [],
        "evidence": [],
        "stop_condition": None,
        "notes": [],
    }


def create_workspace(
    root: str | Path | None,
    task_id: str,
    task_file: str | None = None,
    workspace: str | Path | None = None,
) -> dict:
    """Create (or inspect) one task workspace. Existing results are never overwritten."""
    task_id = validate_task_id(task_id)
    base = resolve_root(root)
    ws = workspace_path(base, task_id)
    if workspace is not None:
        explicit = Path(workspace).expanduser()
        if not explicit.is_absolute():
            explicit = (FRAMEWORK_ROOT / explicit)
        explicit = explicit.resolve()
        if explicit != ws:
            raise WorkspaceError("explicit workspace does not match the task id path")
    _ensure_dir(base)
    created = not ws.exists()
    _ensure_dir(ws)
    artifacts = ws / "artifacts"
    evidence = ws / "evidence"
    _ensure_dir(artifacts)
    _ensure_dir(evidence)

    result_path = ws / "result.json"
    result_created = False
    if not result_path.exists():
        _write_json_private(result_path, result_template(task_id, task_file))
        result_created = True

    return {
        "task_id": task_id,
        "created": created,
        "result_created": result_created,
        "workspace": str(ws),
        "workspace_rel": _relative_to_framework(ws),
        "result": str(result_path),
        "artifacts": str(artifacts),
        "evidence": str(evidence),
    }


def _relative_to_framework(path: Path) -> str:
    try:
        return path.relative_to(FRAMEWORK_ROOT).as_posix()
    except ValueError:
        return str(path)


def read_result(root: str | Path | None, task_id: str) -> dict:
    ws = workspace_path(root, task_id)
    result_path = ws / "result.json"
    if not result_path.is_file():
        raise WorkspaceError(f"no result.json in workspace: {ws}")
    try:
        return json.loads(result_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise WorkspaceError(f"result.json is malformed: {exc}") from exc


def _list_files(path: Path) -> list[dict]:
    rows = []
    if not path.is_dir():
        return rows
    for item in sorted(path.rglob("*")):
        if item.is_file() and not item.is_symlink():
            rows.append({"path": _relative_to_framework(item), "bytes": item.stat().st_size})
    return rows


def workspace_status(root: str | Path | None, task_id: str) -> dict:
    ws = workspace_path(root, task_id)
    if not ws.is_dir():
        raise WorkspaceError(f"workspace does not exist: {ws}")
    result = read_result(root, task_id)
    return {
        "task_id": task_id,
        "workspace": str(ws),
        "workspace_rel": _relative_to_framework(ws),
        "result": result,
        "artifacts": _list_files(ws / "artifacts"),
        "evidence": _list_files(ws / "evidence"),
    }


def list_workspaces(root: str | Path | None) -> list[dict]:
    base = resolve_root(root)
    rows = []
    if not base.is_dir():
        return rows
    for child in sorted(p for p in base.iterdir() if p.is_dir() and not p.is_symlink()):
        result_path = child / "result.json"
        if not result_path.is_file():
            continue
        try:
            result = json.loads(result_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            result = {"status": "malformed"}
        rows.append(
            {
                "task_id": child.name,
                "workspace": str(child),
                "workspace_rel": _relative_to_framework(child),
                "status": result.get("status", "unknown"),
                "task_file": result.get("task_file"),
            }
        )
    return rows


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Per-task artifact workspace manager")
    parser.add_argument("--root", default=None, help=f"Tasks root (default: {DEFAULT_ROOT})")
    parser.add_argument("--json", action="store_true", help="Machine-readable output")
    subparsers = parser.add_subparsers(dest="command", required=True)

    create_p = subparsers.add_parser("create", help="Create a task workspace")
    create_p.add_argument("--task-id", required=True)
    create_p.add_argument("--task-file", default=None, help="Task file path recorded in result.json")

    status_p = subparsers.add_parser("status", help="Show one workspace and its files")
    status_p.add_argument("--task-id", required=True)

    subparsers.add_parser("list", help="List task workspaces")

    path_p = subparsers.add_parser("path", help="Print the workspace path")
    path_p.add_argument("--task-id", required=True)

    args = parser.parse_args(argv)

    try:
        if args.command == "create":
            payload = create_workspace(args.root, args.task_id, task_file=args.task_file)
        elif args.command == "status":
            payload = workspace_status(args.root, args.task_id)
        elif args.command == "list":
            payload = {"workspaces": list_workspaces(args.root), "root": str(resolve_root(args.root))}
        elif args.command == "path":
            ws = workspace_path(args.root, args.task_id)
            payload = {"task_id": args.task_id, "workspace": str(ws), "workspace_rel": _relative_to_framework(ws)}
        else:  # pragma: no cover - argparse enforces choices
            return 2
    except WorkspaceError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(payload, indent=2))
    elif args.command == "create":
        state = "created" if payload["created"] else "already exists"
        print(f"✅ Workspace {state}: {payload['workspace']}")
        if payload["result_created"]:
            print(f"   result template: {payload['result']}")
        else:
            print("   result.json preserved; no files were overwritten")
    elif args.command == "status":
        print(f"Task: {payload['task_id']}")
        print(f"Workspace: {payload['workspace']}")
        print(f"Status: {payload['result'].get('status', '?')}")
        print(f"Artifacts: {len(payload['artifacts'])} file(s)")
        for item in payload["artifacts"]:
            print(f"  {item['path']} ({item['bytes']:,} B)")
        print(f"Evidence: {len(payload['evidence'])} file(s)")
        for item in payload["evidence"]:
            print(f"  {item['path']} ({item['bytes']:,} B)")
    elif args.command == "list":
        rows = payload["workspaces"]
        print(f"Task workspaces ({len(rows)}) under {payload['root']}:")
        for row in rows:
            print(f"  {row['task_id']:<40} {row['status']:<12} {row['workspace_rel']}")
    else:
        print(payload["workspace"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
