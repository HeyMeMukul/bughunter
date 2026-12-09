#!/usr/bin/env python3
"""Pinned source registry and reproducible snapshots.

A source is usable only through an immutable commit pin. The manifest stores a
hash for every markdown file, so a future extraction can prove which bytes it
read. Third-party checkouts live under `.cache/` and are never committed.
"""
from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

from tools.kb.common import CACHE, KNOWLEDGE, canonical_json, load_json, rel, sha256_text, utc_now, write_json

REGISTRY_PATH = KNOWLEDGE / "sources" / "registry.json"
MANIFEST_DIR = KNOWLEDGE / "sources" / "manifests"


class SnapshotError(RuntimeError):
    pass


def load_registry(path: Path = REGISTRY_PATH) -> dict:
    registry = load_json(path)
    if not registry or not registry.get("sources"):
        raise SnapshotError(f"missing or empty source registry: {rel(path)}")
    seen = set()
    for source in registry["sources"]:
        for key in ("id", "repo", "commit", "tier", "default_claim_type"):
            if not source.get(key):
                raise SnapshotError(f"source {source.get('id', '?')} missing {key}")
        if source["id"] in seen:
            raise SnapshotError(f"duplicate source id: {source['id']}")
        seen.add(source["id"])
        if not source["commit"] or len(source["commit"]) < 40:
            raise SnapshotError(f"source {source['id']} is not pinned to a full commit SHA")
    return registry


def source_dir(source: dict) -> Path:
    return CACHE / source["id"]


def _git(args: list[str], cwd: Path | None = None) -> str:
    result = subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True, timeout=180)
    if result.returncode != 0:
        raise SnapshotError(result.stderr.strip() or f"git {' '.join(args)} failed")
    return result.stdout.strip()


def _head(target: Path) -> str:
    try:
        return _git(["rev-parse", "--verify", "HEAD"], cwd=target)
    except SnapshotError:
        return ""


def ensure_checkout(source: dict, force: bool = False) -> Path:
    target = source_dir(source)
    if force and target.exists():
        shutil.rmtree(target)
    if not (target / ".git").exists():
        target.mkdir(parents=True, exist_ok=True)
        _git(["init", "-q"], cwd=target)
        _git(["remote", "add", "origin", f"https://github.com/{source['repo']}.git"], cwd=target)
    current = _head(target)
    if current != source["commit"]:
        _git(["fetch", "-q", "--depth", "1", "origin", source["commit"]], cwd=target)
        _git(["checkout", "-q", "--force", "FETCH_HEAD"], cwd=target)
    resolved = _git(["rev-parse", "HEAD"], cwd=target)
    if resolved != source["commit"]:
        raise SnapshotError(f"{source['id']}: expected {source['commit']}, got {resolved}")
    return target


def build_manifest(source: dict, checkout: Path) -> dict:
    files = []
    for path in sorted(checkout.rglob("*")):
        if not path.is_file() or ".git" in path.parts:
            continue
        if path.suffix.lower() not in {".md", ".markdown", ".txt", ".yml", ".yaml"}:
            continue
        data = path.read_bytes()
        files.append({
            "path": str(path.relative_to(checkout)).replace("\\", "/"),
            "bytes": len(data),
            "sha256": sha256_text(data.decode("utf-8", errors="replace")),
        })
    if not files:
        raise SnapshotError(f"{source['id']}: no markdown/text files in checkout")
    license_files = [
        str(p.relative_to(checkout)).replace("\\", "/")
        for p in checkout.iterdir()
        if p.is_file() and p.name.lower().startswith(("license", "copying", "notice"))
    ]
    tree_hash = sha256_text(canonical_json([(f["path"], f["sha256"]) for f in files]))
    return {
        "schema_version": "1.0.0",
        "source_id": source["id"],
        "repository": source["repo"],
        "commit": source["commit"],
        "retrieved_at": source.get("pinned_at", utc_now()),
        "license_files": license_files,
        "license_or_terms_checked": bool(source.get("license_or_terms_checked", False)),
        "terms_note": source.get("terms_note", "Citation-only use; verify repository terms before redistribution."),
        "tree_sha256": tree_hash,
        "file_count": len(files),
        "files": files,
    }


def snapshot(force: bool = False, offline: bool = False) -> dict:
    registry = load_registry()
    results = []
    for source in registry["sources"]:
        if offline:
            manifest_path = MANIFEST_DIR / f"{source['id']}.json"
            manifest = load_json(manifest_path)
            if not manifest:
                raise SnapshotError(f"{source['id']}: no manifest for offline use")
            results.append({"source_id": source["id"], "status": "manifest-only", "tree_sha256": manifest["tree_sha256"]})
            continue
        checkout = ensure_checkout(source, force=force)
        manifest = build_manifest(source, checkout)
        write_json(MANIFEST_DIR / f"{source['id']}.json", manifest)
        results.append({
            "source_id": source["id"],
            "status": "snapshotted",
            "commit": manifest["commit"],
            "files": manifest["file_count"],
            "tree_sha256": manifest["tree_sha256"],
            "license_files": manifest["license_files"],
        })
    return {"registry": rel(REGISTRY_PATH), "sources": results}


def verify_manifest(source: dict) -> dict:
    manifest_path = MANIFEST_DIR / f"{source['id']}.json"
    manifest = load_json(manifest_path)
    if not manifest:
        raise SnapshotError(f"{source['id']}: missing manifest")
    if manifest.get("commit") != source["commit"]:
        raise SnapshotError(f"{source['id']}: manifest commit does not match registry pin")
    checkout = source_dir(source)
    if not (checkout / ".git").exists():
        return {"source_id": source["id"], "status": "manifest-valid-checkout-absent", "tree_sha256": manifest["tree_sha256"]}
    rebuilt = build_manifest(source, checkout)
    if rebuilt["tree_sha256"] != manifest["tree_sha256"]:
        raise SnapshotError(f"{source['id']}: live checkout no longer matches pinned manifest")
    return {"source_id": source["id"], "status": "ok", "tree_sha256": manifest["tree_sha256"]}


def main(argv: list[str] | None = None) -> int:
    import argparse
    import json

    parser = argparse.ArgumentParser(description="Pin and verify external knowledge sources")
    parser.add_argument("--force", action="store_true", help="re-clone pinned commits")
    parser.add_argument("--offline", action="store_true", help="verify manifests only")
    args = parser.parse_args(argv)
    print(json.dumps(snapshot(force=args.force, offline=args.offline), indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
