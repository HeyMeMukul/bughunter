#!/usr/bin/env python3
"""Cross-worker trace index.

Workers append one row per meaningful step; the Lead and other Workers search
those rows by keyword without loading whole artifacts. The NDJSON file per task
is the source of truth; the SQLite index is rebuildable.

Secrets are masked before indexing: the trace is a discovery aid, not a place
to store credentials or live cookies.

Usage:
    python3 tools/trace_index.py append --task TASK-042 --kind tool --tool curl \\
        --summary "GET /api/items/1 returned another tenant row" \\
        --detail engagement/tasks/task-042/artifacts/response-003.http
    python3 tools/trace_index.py search --q "other tenant" --limit 20
    python3 tools/trace_index.py get --task TASK-042 --step 7
    python3 tools/trace_index.py list --task TASK-042
    python3 tools/trace_index.py rebuild
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import argparse
import hashlib
import json
import re
import sqlite3
from datetime import datetime, timezone

try:
    import fcntl
except ImportError:  # pragma: no cover - non-Unix fallback
    fcntl = None

try:
    from tools.security_patterns import detect as detect_secret, mask as mask_secret
except Exception:  # pragma: no cover - optional dependency path
    detect_secret = None
    mask_secret = None

TRACE_ROOT = ROOT / "engagement" / "traces"
INDEX_DB = TRACE_ROOT / "index.db"
MAX_SUMMARY = 300
MAX_DETAIL_INDEX_BYTES = 64 * 1024

HEADER_PATTERNS = (
    re.compile(r"(?i)(authorization\s*:\s*)([^\r\n]+)"),
    re.compile(r"(?i)(cookie\s*:\s*)([^\r\n]+)"),
    re.compile(r"(?i)(set-cookie\s*:\s*)([^\r\n]+)"),
    re.compile(r"(?i)(x-api-key\s*:\s*)([^\r\n]+)"),
)


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _one_line(value: object, limit: int | None = None) -> str:
    text = "" if value is None else str(value)
    text = "".join(" " if (ord(ch) < 32 or ord(ch) == 127) else ch for ch in text)
    text = " ".join(text.split())
    if limit is not None and len(text) > limit:
        text = text[: limit - 1] + "…"
    return text


def safe_text(value: object, limit: int | None = None) -> str:
    """One line, masked credentials, then capped."""
    text = _one_line(value)
    for pattern in HEADER_PATTERNS:
        text = pattern.sub(lambda match: match.group(1) + "[REDACTED]", text)
    if detect_secret is not None:
        for _ in range(20):
            found = detect_secret(text)
            if not found:
                break
            _, secret = found
            text = text.replace(secret, mask_secret(secret) if mask_secret else "[REDACTED]")
    return _one_line(text, limit)


class TraceIndex:
    def __init__(self, root: Path = TRACE_ROOT, index_db: Path | None = None):
        self.root = Path(root)
        self.index_db = Path(index_db) if index_db else self.root / "index.db"

    def task_file(self, task_id: str) -> Path:
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", task_id or ""):
            raise ValueError(f"invalid task id: {task_id!r}")
        return self.root / task_id / "trace.ndjson"

    def _connect(self) -> sqlite3.Connection:
        self.root.mkdir(parents=True, exist_ok=True)
        connection = sqlite3.connect(self.index_db, timeout=10)
        connection.execute("PRAGMA journal_mode=WAL")
        connection.execute("""
            CREATE TABLE IF NOT EXISTS steps (
                task_id TEXT NOT NULL,
                step_id INTEGER NOT NULL,
                ts TEXT,
                kind TEXT,
                tool TEXT,
                summary TEXT,
                detail_path TEXT,
                detail_sha256 TEXT,
                detail_text TEXT,
                is_error INTEGER DEFAULT 0,
                worker TEXT,
                PRIMARY KEY (task_id, step_id)
            )
        """)
        try:
            connection.execute("""
                CREATE VIRTUAL TABLE IF NOT EXISTS steps_fts USING fts5(
                    task_id UNINDEXED, step_id UNINDEXED, summary, detail_text, tool UNINDEXED
                )
            """)
            self._fts = True
        except sqlite3.OperationalError:
            self._fts = False
        return connection

    def _insert_index(self, connection: sqlite3.Connection, row: dict) -> None:
        connection.execute(
            """INSERT OR REPLACE INTO steps
               (task_id, step_id, ts, kind, tool, summary, detail_path, detail_sha256, detail_text, is_error, worker)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                row["task_id"], row["step_id"], row.get("ts", ""), row.get("kind", ""),
                row.get("tool", ""), row.get("summary", ""), row.get("detail_path", ""),
                row.get("detail_sha256", ""), row.get("detail_text", ""),
                1 if row.get("is_error") else 0, row.get("worker", ""),
            ),
        )
        if self._fts:
            connection.execute(
                "INSERT INTO steps_fts (task_id, step_id, summary, detail_text, tool) VALUES (?, ?, ?, ?, ?)",
                (row["task_id"], row["step_id"], row.get("summary", ""), row.get("detail_text", ""), row.get("tool", "")),
            )

    def append(
        self,
        task_id: str,
        *,
        kind: str,
        summary: str,
        tool: str = "",
        detail_path: str = "",
        is_error: bool = False,
        worker: str = "",
        ts: str | None = None,
    ) -> dict:
        path = self.task_file(task_id)
        path.parent.mkdir(parents=True, exist_ok=True)
        summary_safe = safe_text(summary, MAX_SUMMARY)
        if not summary_safe:
            raise ValueError("summary is required")
        detail_text = ""
        detail_sha = ""
        if detail_path:
            candidate = Path(detail_path)
            if candidate.exists() and candidate.is_file():
                try:
                    raw = candidate.read_bytes()[:MAX_DETAIL_INDEX_BYTES]
                    detail_sha = hashlib.sha256(raw).hexdigest()
                    detail_text = safe_text(raw.decode("utf-8", errors="replace"), MAX_DETAIL_INDEX_BYTES)
                except OSError:
                    detail_text = ""
        row = {
            "task_id": task_id,
            "step_id": 0,
            "ts": ts or _now(),
            "kind": safe_text(kind, 40) or "note",
            "tool": safe_text(tool, 80),
            "summary": summary_safe,
            "detail_path": str(detail_path),
            "detail_sha256": detail_sha,
            "detail_text": detail_text,
            "is_error": bool(is_error),
            "worker": safe_text(worker, 80),
        }

        with path.open("a+", encoding="utf-8") as handle:
            if fcntl is not None:
                fcntl.flock(handle, fcntl.LOCK_EX)
            try:
                handle.seek(0)
                existing = [line for line in handle.read().splitlines() if line.strip()]
                row["step_id"] = len(existing) + 1
                handle.seek(0, 2)
                handle.write(json.dumps(row, sort_keys=True) + "\n")
                handle.flush()
            finally:
                if fcntl is not None:
                    fcntl.flock(handle, fcntl.LOCK_UN)

        with self._connect() as connection:
            self._insert_index(connection, row)
        return row

    def _query(self, sql: str, params: tuple) -> list[sqlite3.Row]:
        with self._connect() as connection:
            connection.row_factory = sqlite3.Row
            return list(connection.execute(sql, params))

    def search(self, query: str, task_id: str = "", limit: int = 50) -> list[dict]:
        tokens = re.findall(r"[A-Za-z0-9_.-]{2,}", query or "")
        if not tokens:
            return []
        limit = max(1, min(int(limit), 200))
        with self._connect() as connection:
            connection.row_factory = sqlite3.Row
            if self._fts:
                fts_query = " ".join(f'"{token}"' for token in tokens)
                try:
                    rows = connection.execute(
                        """SELECT s.* FROM steps_fts f
                           JOIN steps s ON s.task_id=f.task_id AND s.step_id=f.step_id
                           WHERE steps_fts MATCH ? AND (?='' OR s.task_id=?)
                           ORDER BY rank LIMIT ?""",
                        (fts_query, task_id, task_id, limit),
                    ).fetchall()
                except sqlite3.OperationalError:
                    like = "%" + tokens[0] + "%"
                    rows = connection.execute(
                        """SELECT * FROM steps
                           WHERE (summary LIKE ? OR detail_text LIKE ?) AND (?='' OR task_id=?)
                           ORDER BY ts DESC LIMIT ?""",
                        (like, like, task_id, task_id, limit),
                    ).fetchall()
            else:
                like = "%" + tokens[0] + "%"
                rows = connection.execute(
                    """SELECT * FROM steps
                       WHERE (summary LIKE ? OR detail_text LIKE ?) AND (?='' OR task_id=?)
                       ORDER BY ts DESC LIMIT ?""",
                    (like, like, task_id, task_id, limit),
                ).fetchall()
        return [self._row_to_dict(row) for row in rows]

    def get(self, task_id: str, step_id: int) -> dict | None:
        rows = self._query("SELECT * FROM steps WHERE task_id=? AND step_id=?", (task_id, step_id))
        return self._row_to_dict(rows[0]) if rows else None

    def list(self, task_id: str = "", limit: int = 50) -> list[dict]:
        limit = max(1, min(int(limit), 500))
        rows = self._query(
            "SELECT * FROM steps WHERE (?='' OR task_id=?) ORDER BY ts DESC, step_id DESC LIMIT ?",
            (task_id, task_id, limit),
        )
        return [self._row_to_dict(row) for row in rows]

    def _row_to_dict(self, row: sqlite3.Row) -> dict:
        item = dict(row)
        item["is_error"] = bool(item.get("is_error"))
        return item

    def rebuild(self) -> dict:
        """Rebuild the SQLite index from the NDJSON source of truth."""
        self.root.mkdir(parents=True, exist_ok=True)
        tasks = 0
        steps = 0
        with self._connect() as connection:
            connection.execute("DELETE FROM steps")
            if self._fts:
                connection.execute("DELETE FROM steps_fts")
            for path in sorted(self.root.glob("*/trace.ndjson")):
                tasks += 1
                for line in path.read_text(encoding="utf-8").splitlines():
                    if not line.strip():
                        continue
                    try:
                        row = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    self._insert_index(connection, row)
                    steps += 1
        return {"tasks": tasks, "steps": steps, "index": str(self.index_db), "fts": self._fts}

    def stats(self) -> dict:
        rows = self._query("SELECT task_id, COUNT(*) AS n FROM steps GROUP BY task_id ORDER BY task_id", ())
        return {"tasks": len(rows), "steps": sum(int(row["n"]) for row in rows),
                "by_task": {row["task_id"]: int(row["n"]) for row in rows}}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Cross-worker trace index")
    parser.add_argument("--root", default=str(TRACE_ROOT), help="Trace root directory")
    sub = parser.add_subparsers(dest="command", required=True)

    append = sub.add_parser("append")
    append.add_argument("--task", required=True)
    append.add_argument("--kind", default="note", choices=["tool", "http", "note", "finding", "coverage"])
    append.add_argument("--tool", default="")
    append.add_argument("--summary", required=True)
    append.add_argument("--detail", default="")
    append.add_argument("--error", action="store_true")
    append.add_argument("--worker", default="")

    search = sub.add_parser("search")
    search.add_argument("--q", required=True)
    search.add_argument("--task", default="")
    search.add_argument("--limit", type=int, default=50)

    get = sub.add_parser("get")
    get.add_argument("--task", required=True)
    get.add_argument("--step", type=int, required=True)

    listing = sub.add_parser("list")
    listing.add_argument("--task", default="")
    listing.add_argument("--limit", type=int, default=50)

    sub.add_parser("rebuild")
    sub.add_parser("stats")

    args = parser.parse_args(argv)
    index = TraceIndex(Path(args.root))
    try:
        if args.command == "append":
            row = index.append(
                args.task, kind=args.kind, tool=args.tool, summary=args.summary,
                detail_path=args.detail, is_error=args.error, worker=args.worker,
            )
            print(json.dumps(row, indent=2, sort_keys=True))
            return 0
        if args.command == "search":
            print(json.dumps(index.search(args.q, args.task, args.limit), indent=2, sort_keys=True))
            return 0
        if args.command == "get":
            row = index.get(args.task, args.step)
            if row is None:
                print(json.dumps({"ok": False, "error": "step not found"}, indent=2))
                return 1
            print(json.dumps(row, indent=2, sort_keys=True))
            return 0
        if args.command == "list":
            print(json.dumps(index.list(args.task, args.limit), indent=2, sort_keys=True))
            return 0
        if args.command == "rebuild":
            print(json.dumps(index.rebuild(), indent=2, sort_keys=True))
            return 0
        print(json.dumps(index.stats(), indent=2, sort_keys=True))
        return 0
    except ValueError as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
