#!/usr/bin/env python3
"""
State Manager — atomic state.json updates, worker slots, session expiry, and
task timeout tracking.

Features:
  - last_updated_by + timestamp tracking
  - named worker slot reservations with bounded capacity
  - Session expiry auto-detection
  - Task timeout tracking
  - Optional per-task workspace path recording
  - Atomic state updates with backup and an interprocess lock

Usage:
    python3 tools/state_manager.py status
    python3 tools/state_manager.py lock-worker "task-042-test-HYP-007.md"
    python3 tools/state_manager.py lock-worker "task-042-test-HYP-007.md" --workspace engagement/tasks/task-042
    python3 tools/state_manager.py unlock-worker
    python3 tools/state_manager.py check-sessions
    python3 tools/state_manager.py update-session session_a --verified-now
    python3 tools/state_manager.py task-timeout --check
"""

import sys
import json
import shutil
import argparse
import os
import re
import fcntl
from contextlib import contextmanager
from pathlib import Path
from datetime import datetime, timezone, timedelta

FRAMEWORK_ROOT = Path(__file__).resolve().parent.parent
STATE_FILE = FRAMEWORK_ROOT / "state.json"
STATE_BACKUP = FRAMEWORK_ROOT / "state.json.bak"
STATE_LOCK_FILE = FRAMEWORK_ROOT / ".state.lock"
TASK_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")

SESSION_EXPIRY_HOURS = 8


# ─── Core I/O ─────────────────────────────────────────────────────────────────

def load_state() -> dict:
    """Load state.json atomically."""
    try:
        return json.loads(STATE_FILE.read_text())
    except FileNotFoundError:
        print("[ERROR] state.json not found. Run setup.sh first.", file=sys.stderr)
        sys.exit(1)
    except json.JSONDecodeError as e:
        print(f"[ERROR] state.json is malformed: {e}", file=sys.stderr)
        sys.exit(1)


@contextmanager
def state_lock():
    """Serialize state read-modify-write operations across Worker processes."""
    with STATE_LOCK_FILE.open("a+") as handle:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


def save_state(state: dict, updated_by: str = "state_manager") -> None:
    """Backup and atomically replace state.json. Call while holding state_lock()."""
    if STATE_FILE.exists():
        shutil.copy2(STATE_FILE, STATE_BACKUP)
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    state.setdefault("_meta", {})
    state["_meta"]["last_updated_by"] = updated_by
    state["_meta"]["last_updated_at"] = now
    tmp = STATE_FILE.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(state, indent=2) + "\n")
    os.replace(tmp, STATE_FILE)


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def resolve_workspace(task_name: str, workspace: str | None = None) -> str | None:
    """Return a workspace path relative to the framework root, or None.

    Explicit paths must stay under engagement/tasks. Without an explicit path,
    a workspace is recorded only when engagement/tasks/<task-file-stem>/ exists.
    """
    tasks_root = (FRAMEWORK_ROOT / "engagement" / "tasks").resolve()
    if workspace:
        candidate = Path(workspace).expanduser()
        if not candidate.is_absolute():
            candidate = FRAMEWORK_ROOT / candidate
        candidate = candidate.resolve()
        if candidate != tasks_root and tasks_root not in candidate.parents:
            raise ValueError("workspace must be inside engagement/tasks")
        if not candidate.is_dir():
            raise ValueError(f"workspace does not exist: {candidate}")
        return candidate.relative_to(FRAMEWORK_ROOT.resolve()).as_posix()

    stem = Path(task_name).stem
    if TASK_ID_RE.fullmatch(stem or ""):
        candidate = tasks_root / stem
        if candidate.is_dir():
            return candidate.relative_to(FRAMEWORK_ROOT.resolve()).as_posix()

    # Task ids may differ from the task-file stem. Match result.json task_file
    # records that point at this task file.
    for result_path in sorted(tasks_root.glob("*/result.json")):
        try:
            result = json.loads(result_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        recorded = result.get("task_file")
        if not recorded:
            continue
        recorded_path = Path(recorded)
        if recorded_path == Path(task_name) or recorded_path.name == Path(task_name).name:
            return result_path.parent.relative_to(FRAMEWORK_ROOT.resolve()).as_posix()
    return None


def parse_ts(ts: str | None) -> datetime | None:
    if not ts:
        return None
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except ValueError:
        return None


# ─── Commands ────────────────────────────────────────────────────────────────


def cmd_status(state: dict) -> None:
    """Print a human-readable status summary."""
    eng = state.get("engagement", {})
    meta = state.get("_meta", {})

    print("=" * 60)
    print("ENGAGEMENT STATUS")
    print("=" * 60)
    print(f"  Program:       {eng.get('program', '?')}")
    print(f"  Target:        {eng.get('target', '?')}")
    print(f"  Status:        {eng.get('status', '?')}")
    print(f"  Current focus: {eng.get('current_focus', '?')}")
    print(f"  Started:       {eng.get('started', '?')}")
    print()

    # Concurrency status
    worker_lock = state.get("_concurrency", {})
    active_tasks = worker_lock.get("active_tasks", {})
    if worker_lock.get("worker_active") and not active_tasks:
        legacy = worker_lock.get("active_task") or "legacy-worker"
        active_tasks = {legacy: {"started_at": worker_lock.get("task_started_at"), "slot": 1}}
    if active_tasks:
        max_workers = int(state.get("_settings", {}).get("parallel_workers", 2))
        print(f"  🔒 Workers ACTIVE: {len(active_tasks)}/{max_workers}")
        for task, info in active_tasks.items():
            workspace = f" workspace={info['workspace']}" if info.get("workspace") else ""
            print(f"     Slot {info.get('slot', '?')}: {task} (started {info.get('started_at', '?')}){workspace}")
    elif worker_lock.get("worker_active"):
        print(f"  🔒 Worker ACTIVE: {worker_lock.get('active_task', '?')}")
        print(f"     Started: {worker_lock.get('task_started_at', '?')}")
    else:
        print("  ✅ Workers: idle")
    print()

    # Phase stats
    for phase in ["spider", "mapping", "testing", "validating", "reporting"]:
        d = state.get(phase, {})
        status = d.get("status", "not_started")
        icon = {"complete": "✅", "in_progress": "🔄", "not_started": "⬜"}.get(
            status, "?"
        )
        extra = ""
        if phase == "mapping":
            extra = f" ({d.get('endpoints_mapped', 0)} mapped / {d.get('endpoints_pending', []).__len__()} pending)"
        elif phase == "testing":
            extra = (
                f" ({d.get('hypotheses_tested', 0)} tested, "
                f"{d.get('hypotheses_confirmed', 0)} confirmed)"
            )
        elif phase == "validating":
            extra = f" ({d.get('validated_count', 0)} validated)"
        print(f"  {icon} {phase.upper()}: {status}{extra}")

    # Risk-class coverage ledger (P0-2). Optional: an engagement without the
    # ledger keeps the old status output.
    coverage_path = FRAMEWORK_ROOT / "engagement" / "coverage.json"
    if coverage_path.exists():
        try:
            if str(FRAMEWORK_ROOT) not in sys.path:
                sys.path.insert(0, str(FRAMEWORK_ROOT))
            from tools.coverage_ledger import build_ledger, load_ledger
            built = build_ledger(load_ledger(coverage_path))
            completeness = built["completeness"]
            print()
            print(
                f"  📊 Coverage: {len(built['entries'])} entries, "
                f"{len(built['gaps'])} gaps ({completeness['state']})"
            )
            for gap in built["gaps"][:3]:
                location = gap.get("surface") or gap.get("asset_id") or "—"
                print(f"     - {gap['kind']}: {location} / {gap['risk_area']}")
            if len(built["gaps"]) > 3:
                print(f"     ... and {len(built['gaps']) - 3} more")
        except Exception as exc:  # noqa: BLE001
            print(f"  ⚠ Coverage: unreadable ({exc})")

    # Last update
    if meta:
        print()
        print(
            f"  Last updated by: {meta.get('last_updated_by', '?')} "
            f"at {meta.get('last_updated_at', '?')}"
        )


def cmd_lock_worker(state: dict, task_name: str, workspace: str | None = None) -> None:
    """Set the worker_active lock."""
    conc = state.setdefault("_concurrency", {})
    settings = state.setdefault("_settings", {})
    max_workers = max(1, int(settings.get("parallel_workers", 2)))
    active = conc.setdefault("active_tasks", {})
    # Migrate the legacy single-worker representation once.
    if conc.get("worker_active") and not active:
        legacy = conc.get("active_task") or "legacy-worker"
        active[legacy] = {"started_at": conc.get("task_started_at") or now_iso(), "slot": 1}
    if task_name in active:
        print(f"[ERROR] Worker task is already active: {task_name}")
        sys.exit(1)
    if len(active) >= max_workers:
        print(f"[ERROR] Worker capacity is full: {len(active)}/{max_workers}")
        print("  Increase _settings.parallel_workers only for independent, bounded tasks.")
        sys.exit(1)
    used_slots = {int(v.get("slot", 0)) for v in active.values()}
    slot = next((n for n in range(1, max_workers + 1) if n not in used_slots), len(active) + 1)
    try:
        workspace_path = resolve_workspace(task_name, workspace)
    except ValueError as exc:
        print(f"[ERROR] {exc}")
        sys.exit(2)
    entry = {"started_at": now_iso(), "slot": slot}
    if workspace_path:
        entry["workspace"] = workspace_path
    active[task_name] = entry
    conc["worker_active"] = True
    conc["active_task"] = task_name
    conc["task_started_at"] = entry["started_at"]

    save_state(state, updated_by=f"lock-worker:{task_name}")
    suffix = f" workspace={workspace_path}" if workspace_path else ""
    print(f"✅ Worker slot {slot}/{max_workers} locked for task: {task_name}{suffix}")


def cmd_unlock_worker(state: dict, task_name: str | None = None) -> None:
    """Release one named worker slot, or the legacy/first slot if omitted."""
    conc = state.setdefault("_concurrency", {})
    if not conc.get("worker_active"):
        print("[INFO] Worker was not locked — nothing to do.")
        return

    active = conc.setdefault("active_tasks", {})
    # Migrate a legacy single-worker lock before resolving the requested task.
    if conc.get("active_task") and not active:
        legacy = conc.get("active_task")
        active[legacy] = {"started_at": conc.get("task_started_at") or now_iso(), "slot": 1}
    task = task_name or conc.get("active_task") or (next(iter(active)) if active else "?")
    if task not in active:
        print("[INFO] Worker task was not found — nothing to unlock.")
        return
    started = parse_ts(active[task].get("started_at"))
    duration = ""
    if started:
        elapsed = datetime.now(timezone.utc) - started
        duration = f" (ran for {elapsed})"
    slot = active[task].get("slot", "?")
    completed_workspace = active[task].get("workspace")
    active.pop(task, None)
    conc["worker_active"] = bool(active)
    conc["active_task"] = next(iter(active), None)
    conc["task_started_at"] = active.get(conc["active_task"], {}).get("started_at") if conc["active_task"] else None
    conc["last_completed_task"] = task
    conc["last_completed_at"] = now_iso()
    if completed_workspace:
        conc["last_completed_workspace"] = completed_workspace

    save_state(state, updated_by="unlock-worker")
    print(f"✅ Worker slot {slot} unlocked. Completed task: {task}{duration}")


def cmd_check_sessions(state: dict) -> None:
    """Check all sessions for expiry."""
    sessions = state.get("sessions", {})
    if not sessions:
        print("[WARN] No sessions in state.json")
        return

    now = datetime.now(timezone.utc)
    any_expired = False

    print("SESSION STATUS:")
    for session_key, session_data in sessions.items():
        last_verified = parse_ts(session_data.get("last_verified"))
        if last_verified is None:
            print(f"  ⚠️  {session_key}: no last_verified timestamp")
            any_expired = True
            continue

        age = now - last_verified
        hours_old = age.total_seconds() / 3600

        if age > timedelta(hours=SESSION_EXPIRY_HOURS):
            print(
                f"  ❌ {session_key}: EXPIRED ({hours_old:.1f}h old, "
                f"threshold {SESSION_EXPIRY_HOURS}h)"
            )
            print(
                f"     Action: Run `python3 tools/cdp_browser.py extract-cookies "
                f"--port {session_data.get('browser_port', '?')}` to refresh"
            )
            # Auto-flag in state
            session_data["status"] = "expired"
            any_expired = True
        else:
            remaining = timedelta(hours=SESSION_EXPIRY_HOURS) - age
            print(
                f"  ✅ {session_key}: valid ({hours_old:.1f}h old, "
                f"{remaining.seconds // 3600}h remaining)"
            )

    if any_expired:
        save_state(state, updated_by="check-sessions")
        print("\n⚠️  Some sessions may be expired. Re-extract cookies before dispatching tasks.")
        sys.exit(2)


def cmd_update_session(state: dict, session_key: str, verified_now: bool) -> None:
    """Update session last_verified timestamp."""
    sessions = state.setdefault("sessions", {})
    if session_key not in sessions:
        print(f"[ERROR] Session '{session_key}' not found in state.json")
        sys.exit(1)

    if verified_now:
        sessions[session_key]["last_verified"] = now_iso()
        sessions[session_key]["status"] = "active"
        save_state(state, updated_by=f"update-session:{session_key}")
        print(f"✅ Session '{session_key}' marked as verified at {now_iso()}")


def cmd_check_task_timeout(state: dict) -> None:
    """Check each active Worker slot against the configured timeout."""
    conc = state.get("_concurrency", {})
    active = conc.get("active_tasks", {})
    if not active and conc.get("worker_active"):
        task = conc.get("active_task", "?")
        active = {task: {"started_at": conc.get("task_started_at")}}
    if not active:
        print("No active Worker task — nothing to check.")
        return

    timeout = timedelta(minutes=int(state.get("_settings", {}).get("worker_timeout_minutes", 90)))
    now = datetime.now(timezone.utc)
    timed_out = []
    for task, info in list(active.items()):
        started = parse_ts(info.get("started_at"))
        if not started:
            print(f"⚠️  {task}: active but missing started_at")
            continue
        elapsed = now - started
        if elapsed > timeout:
            print(f"⚠️  TIMEOUT: {task} exceeded {timeout} (elapsed {elapsed})")
            state.setdefault("_timeouts", []).append({
                "task": task,
                "started_at": info.get("started_at"),
                "detected_at": now_iso(),
                "elapsed_minutes": int(elapsed.total_seconds() / 60),
            })
            timed_out.append(task)
        else:
            print(f"✅ {task}: {timeout - elapsed} remaining")

    for task in timed_out:
        active.pop(task, None)
    if timed_out:
        conc["active_tasks"] = active
        conc["worker_active"] = bool(active)
        conc["active_task"] = next(iter(active), None)
        conc["task_started_at"] = active.get(conc["active_task"], {}).get("started_at") if conc["active_task"] else None
        save_state(state, updated_by="task-timeout")
        sys.exit(1)


# ─── Main ────────────────────────────────────────────────────────────────────

def main(argv: list[str] | None = None):
    parser = argparse.ArgumentParser(
        description="State manager for the bug bounty framework"
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    # status
    subparsers.add_parser("status", help="Print engagement status summary")

    # lock-worker
    lock_p = subparsers.add_parser("lock-worker", help="Lock worker for a task")
    lock_p.add_argument("task_name", help="Task file name being dispatched")
    lock_p.add_argument("--workspace", default=None, help="Optional task workspace inside engagement/tasks")

    # unlock-worker
    unlock_p = subparsers.add_parser("unlock-worker", help="Release one worker slot after task completion")
    unlock_p.add_argument("task_name", nargs="?", help="Specific active task name to release")

    # check-sessions
    subparsers.add_parser("check-sessions", help="Check session freshness")

    # update-session
    upd_p = subparsers.add_parser("update-session", help="Update session timestamp")
    upd_p.add_argument("session_key", help="Session key (e.g., session_a)")
    upd_p.add_argument(
        "--verified-now",
        action="store_true",
        help="Mark session as verified right now",
    )

    # task-timeout
    tt_p = subparsers.add_parser("task-timeout", help="Check/handle task timeouts")
    tt_p.add_argument("--check", action="store_true", help="Check current task timeout")

    args = parser.parse_args(argv)
    mutating_commands = {"lock-worker", "unlock-worker", "check-sessions", "update-session", "task-timeout"}
    if args.command in mutating_commands:
        with state_lock():
            state = load_state()
            if args.command == "lock-worker":
                cmd_lock_worker(state, args.task_name, args.workspace)
            elif args.command == "unlock-worker":
                cmd_unlock_worker(state, args.task_name)
            elif args.command == "check-sessions":
                cmd_check_sessions(state)
            elif args.command == "update-session":
                cmd_update_session(state, args.session_key, args.verified_now)
            elif args.command == "task-timeout" and args.check:
                cmd_check_task_timeout(state)
    else:
        state = load_state()
        if args.command == "status":
            cmd_status(state)
    return 0


if __name__ == "__main__":
    main()
