#!/usr/bin/env python3
"""SQLite asset / exploration lineage store.

A queryable index over what exists and what was tried, without replacing the
JSON/Markdown source of truth. Nodes are goals, intents, facts, findings, and
coverage entries; anchors tie them to assets.

Usage:
    python3 tools/graph_store.py init
    python3 tools/graph_store.py ingest-findings --findings-dir engagement/findings
    python3 tools/graph_store.py ingest-coverage --coverage-file engagement/coverage.json
    python3 tools/graph_store.py lineage --node 3 --depth 5
    python3 tools/graph_store.py untested --program example
    python3 tools/graph_store.py stats
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import argparse
import json
import sqlite3
import urllib.parse
from datetime import datetime, timezone

DEFAULT_DB = ROOT / "engagement" / "graph.db"


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


class GraphStore:
    def __init__(self, path: Path = DEFAULT_DB):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as connection:
            connection.executescript("""
                CREATE TABLE IF NOT EXISTS assets (
                    id INTEGER PRIMARY KEY,
                    host TEXT NOT NULL,
                    url TEXT NOT NULL DEFAULT '',
                    asset_type TEXT NOT NULL DEFAULT '',
                    program TEXT NOT NULL DEFAULT '',
                    state TEXT NOT NULL DEFAULT '',
                    metadata TEXT NOT NULL DEFAULT '{}',
                    created_at TEXT NOT NULL,
                    UNIQUE(host, url)
                );
                CREATE TABLE IF NOT EXISTS nodes (
                    id INTEGER PRIMARY KEY,
                    kind TEXT NOT NULL,
                    label TEXT NOT NULL,
                    task_id TEXT NOT NULL DEFAULT '',
                    state TEXT NOT NULL DEFAULT '',
                    payload TEXT NOT NULL DEFAULT '{}',
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS edges (
                    id INTEGER PRIMARY KEY,
                    src INTEGER NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
                    rel TEXT NOT NULL,
                    dst INTEGER NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
                    UNIQUE(src, rel, dst)
                );
                CREATE TABLE IF NOT EXISTS anchors (
                    node_id INTEGER NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
                    asset_id INTEGER NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
                    role TEXT NOT NULL DEFAULT '',
                    UNIQUE(node_id, asset_id, role)
                );
                CREATE INDEX IF NOT EXISTS idx_nodes_kind ON nodes(kind);
                CREATE INDEX IF NOT EXISTS idx_anchors_asset ON anchors(asset_id);
                CREATE INDEX IF NOT EXISTS idx_edges_src ON edges(src);
                CREATE INDEX IF NOT EXISTS idx_edges_dst ON edges(dst);
            """)

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=10)
        connection.execute("PRAGMA journal_mode=WAL")
        connection.execute("PRAGMA foreign_keys=ON")
        connection.row_factory = sqlite3.Row
        return connection

    # ── writes ───────────────────────────────────────────────────────────

    def upsert_asset(self, host: str, *, url: str = "", asset_type: str = "",
                     program: str = "", state: str = "", metadata: dict | None = None) -> int:
        host = (host or "").strip()
        if not host:
            raise ValueError("asset host is required")
        with self._connect() as connection:
            connection.execute(
                """INSERT INTO assets (host, url, asset_type, program, state, metadata, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?)
                   ON CONFLICT(host, url) DO UPDATE SET
                     asset_type=excluded.asset_type,
                     program=excluded.program,
                     state=excluded.state,
                     metadata=excluded.metadata""",
                (host, url or "", asset_type or "", program or "", state or "",
                 json.dumps(metadata or {}, sort_keys=True), _now()),
            )
            row = connection.execute("SELECT id FROM assets WHERE host=? AND url=?", (host, url or "")).fetchone()
            return int(row["id"])

    def add_node(self, kind: str, label: str, *, task_id: str = "", state: str = "",
                 payload: dict | None = None) -> int:
        if not kind or not label:
            raise ValueError("node kind and label are required")
        with self._connect() as connection:
            existing = connection.execute(
                "SELECT id FROM nodes WHERE kind=? AND label=? AND task_id=?",
                (kind, label, task_id or ""),
            ).fetchone()
            if existing:
                return int(existing["id"])
            cursor = connection.execute(
                """INSERT INTO nodes (kind, label, task_id, state, payload, created_at)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (kind, label, task_id or "", state or "", json.dumps(payload or {}, sort_keys=True), _now()),
            )
            return int(cursor.lastrowid)

    def add_edge(self, src: int, rel: str, dst: int) -> None:
        if not rel:
            raise ValueError("edge relation is required")
        with self._connect() as connection:
            connection.execute(
                "INSERT OR IGNORE INTO edges (src, rel, dst) VALUES (?, ?, ?)",
                (int(src), rel, int(dst)),
            )

    def anchor(self, node_id: int, asset_id: int, role: str = "") -> None:
        with self._connect() as connection:
            connection.execute(
                "INSERT OR IGNORE INTO anchors (node_id, asset_id, role) VALUES (?, ?, ?)",
                (int(node_id), int(asset_id), role or ""),
            )

    # ── reads ────────────────────────────────────────────────────────────

    def lineage(self, node_id: int, depth: int = 5) -> dict:
        depth = max(1, min(int(depth), 20))
        with self._connect() as connection:
            upstream = connection.execute(
                """WITH RECURSIVE up(id, d) AS (
                       SELECT ?, 0
                       UNION
                       SELECT e.src, up.d + 1 FROM edges e JOIN up ON e.dst = up.id WHERE up.d < ?
                   ) SELECT DISTINCT id FROM up""",
                (int(node_id), depth),
            ).fetchall()
            downstream = connection.execute(
                """WITH RECURSIVE down(id, d) AS (
                       SELECT ?, 0
                       UNION
                       SELECT e.dst, down.d + 1 FROM edges e JOIN down ON e.src = down.id WHERE down.d < ?
                   ) SELECT DISTINCT id FROM down""",
                (int(node_id), depth),
            ).fetchall()
            ids = sorted({int(row["id"]) for row in upstream} | {int(row["id"]) for row in downstream})
            if not ids:
                return {"node": None, "nodes": [], "edges": [], "assets": []}
            placeholders = ",".join("?" for _ in ids)
            nodes = [dict(row) for row in connection.execute(
                f"SELECT * FROM nodes WHERE id IN ({placeholders}) ORDER BY id", ids
            ).fetchall()]
            edges = [dict(row) for row in connection.execute(
                f"SELECT * FROM edges WHERE src IN ({placeholders}) AND dst IN ({placeholders}) ORDER BY id",
                ids + ids,
            ).fetchall()]
            assets = [dict(row) for row in connection.execute(
                f"""SELECT a.*, an.node_id, an.role FROM anchors an
                    JOIN assets a ON a.id = an.asset_id
                    WHERE an.node_id IN ({placeholders}) ORDER BY a.id""",
                ids,
            ).fetchall()]
        return {"node": int(node_id), "nodes": nodes, "edges": edges, "assets": assets}

    def untested(self, program: str = "") -> list[dict]:
        with self._connect() as connection:
            rows = connection.execute(
                """SELECT a.* FROM assets a
                   WHERE (?='' OR a.program=?)
                     AND NOT EXISTS (
                       SELECT 1 FROM anchors an JOIN nodes n ON n.id=an.node_id
                       WHERE an.asset_id=a.id AND n.kind IN ('coverage','finding')
                     )
                   ORDER BY a.host""",
                (program, program),
            ).fetchall()
        return [dict(row) for row in rows]

    def stats(self) -> dict:
        with self._connect() as connection:
            counts = {}
            for table in ("assets", "nodes", "edges", "anchors"):
                counts[table] = int(connection.execute(f"SELECT COUNT(*) AS n FROM {table}").fetchone()["n"])
            by_kind = {row["kind"]: int(row["n"]) for row in connection.execute(
                "SELECT kind, COUNT(*) AS n FROM nodes GROUP BY kind ORDER BY kind"
            ).fetchall()}
        return {"db": str(self.path), **counts, "nodes_by_kind": by_kind}

    # ── ingestion ────────────────────────────────────────────────────────

    def ingest_findings(self, findings_dir: Path) -> dict:
        findings_dir = Path(findings_dir)
        count = 0
        for path in sorted(findings_dir.glob("FIND-*.json")):
            try:
                finding = json.loads(path.read_text(encoding="utf-8"))
            except Exception:  # noqa: BLE001
                continue
            asset = finding.get("asset") or {}
            host = str(asset.get("host", "")).strip()
            if not host:
                continue
            asset_id = self.upsert_asset(
                host, url=str(asset.get("url", "")), asset_type=str(asset.get("asset_type", "")),
                program=str(finding.get("program", "")), state=str(finding.get("lifecycle", {}).get("state", "")),
                metadata={"finding_id": finding.get("finding_id", "")},
            )
            finding_id = str(finding.get("finding_id", path.stem))
            node = self.add_node(
                "finding", finding_id, task_id=str(finding.get("task_id", "")),
                state=str(finding.get("lifecycle", {}).get("state", "")),
                payload={"type": finding.get("classification", {}).get("primary_type", ""),
                         "severity": finding.get("impact", {}).get("demonstrated_severity", "")},
            )
            self.anchor(node, asset_id, "finding")
            hypothesis = str(finding.get("hypothesis_id", "")).strip()
            if hypothesis:
                hypothesis_node = self.add_node("hypothesis", hypothesis, task_id=str(finding.get("task_id", "")))
                self.add_edge(hypothesis_node, "yields", node)
            count += 1
        return {"findings": count, **self.stats()}

    def ingest_coverage(self, coverage_file: Path) -> dict:
        coverage_file = Path(coverage_file)
        if not coverage_file.exists():
            raise ValueError(f"coverage file not found: {coverage_file}")
        data = json.loads(coverage_file.read_text(encoding="utf-8"))
        assets = {}
        for asset in data.get("assets", []):
            if not isinstance(asset, dict):
                continue
            asset_id = str(asset.get("id", "")).strip()
            host = str(asset.get("asset", "")).strip()
            if not host:
                continue
            assets[asset_id] = self.upsert_asset(
                host, asset_type=str(asset.get("type", "")),
                program=str(data.get("program", "")), state=str(asset.get("state", "")),
            )
        count = 0
        for entry in data.get("entries", []):
            if not isinstance(entry, dict):
                continue
            asset_id = str(entry.get("asset_id", "")).strip()
            node = self.add_node(
                "coverage",
                f"{entry.get('surface', '')}::{entry.get('risk_area', '')}",
                state=str(entry.get("outcome", "")),
                payload={"evidence": entry.get("evidence", ""), "reason": entry.get("reason", "")},
            )
            if asset_id in assets:
                self.anchor(node, assets[asset_id], "coverage")
            count += 1
        return {"coverage_entries": count, **self.stats()}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="SQLite asset / exploration lineage store")
    parser.add_argument("--db", default=str(DEFAULT_DB))
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("init")
    sub.add_parser("stats")

    findings = sub.add_parser("ingest-findings")
    findings.add_argument("--findings-dir", default=str(ROOT / "engagement" / "findings"))

    coverage = sub.add_parser("ingest-coverage")
    coverage.add_argument("--coverage-file", default=str(ROOT / "engagement" / "coverage.json"))

    lineage = sub.add_parser("lineage")
    lineage.add_argument("--node", type=int, required=True)
    lineage.add_argument("--depth", type=int, default=5)

    untested = sub.add_parser("untested")
    untested.add_argument("--program", default="")

    args = parser.parse_args(argv)
    store = GraphStore(Path(args.db))
    if args.command == "ingest-findings":
        print(json.dumps(store.ingest_findings(Path(args.findings_dir)), indent=2, sort_keys=True))
        return 0
    if args.command == "ingest-coverage":
        try:
            result = store.ingest_coverage(Path(args.coverage_file))
        except ValueError as exc:
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
            return 2
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0
    if args.command == "lineage":
        print(json.dumps(store.lineage(args.node, args.depth), indent=2, sort_keys=True))
        return 0
    if args.command == "untested":
        print(json.dumps(store.untested(args.program), indent=2, sort_keys=True))
        return 0
    print(json.dumps(store.stats(), indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
