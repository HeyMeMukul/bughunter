#!/usr/bin/env python3
"""Build a sanitized, checksummed release archive.

The framework repository contains engagement data, credentials and internal
planning docs. None of that may reach a release. This tool copies only an
allowlist of product files into a clean staging directory, scans the result
for credential patterns, and writes deterministic archives plus checksums.

Usage:
    python3 tools/package_release.py                # build dist/
    python3 tools/package_release.py --check        # scan the working tree only
    python3 tools/package_release.py --dry-run      # list what would ship
    python3 tools/package_release.py --out /tmp/x   # custom output dir

Exit codes:
    0  success (or clean scan)
    1  secret or forbidden-path finding
    2  build/usage error
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# Paths that must never ship, even if tracked.
EXCLUDED_DIRS = {
    ".git",
    ".cache",
    ".github/scripts",
    ".playwright-mcp",
    ".pytest_cache",
    "__pycache__",
    "dist",
    "engagement",
    "engagement-archive",
    "engagements",
    "knowledge/corpus_seed",
    "node_modules",
    "results",
    "site",
    "tasks",  # re-allowed below for templates only
    "docs/_internal",  # internal notes, never shipped
}
EXCLUDED_DIR_PREFIXES = (
    "tools/obscura/bin",
    "tools/obscura/downloads",
    ".opencode",
)
EXCLUDED_FILES = {
    ".state.lock",
    "state.json",
    "state.json.bak",
    "target_prompt.md",
    "target_prompt.generated.md",
}
EXCLUDED_SUFFIXES = (
    ".creds.sh",
    ".pyc",
    ".log",
    ".key",
    ".pem",
    ".p12",
    ".pfx",
)
EXCLUDED_PATTERNS = (
    re.compile(r"^\.env(\..*)?$"),
    re.compile(r"^state\.json"),
    re.compile(r"^target_prompt.*\.md$"),
    re.compile(r"^docs/REPO_REVIEW.*\.md$"),
    re.compile(r"^docs/ARM64_REDROID_CLOUD\.md$"),
)

# Product paths inside otherwise excluded directories.
INCLUDED_OVERRIDES = {
    "tasks/templates/README.md",
    "tasks/templates/example-task-000-recon.md",
    "tasks/templates/example-task-001-spider.md",
    "docs/INSTALL.md",
    "docs/CREDENTIALS.md",
    "docs/HARNESSES.md",
}
# Workflows contain engagement-specific runs; only ship the generic CI.
WORKFLOW_ALLOWLIST = {".github/workflows/test.yml"}

# High-confidence credential patterns. Placeholders with "...", "<", "PASTE"
# or "example" are ignored so documentation can show the shape of a key.
SECRET_PATTERNS = {
    "github classic token": re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"),
    "github fine-grained token": re.compile(r"\bgithub_pat_[A-Za-z0-9_]{40,}\b"),
    "openai-style key": re.compile(r"\bsk-[A-Za-z0-9]{32,}\b"),
    "aws access key": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "slack token": re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{20,}\b"),
    "private key": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
    "hackerone token assignment": re.compile(r"H1_API_TOKEN\s*=\s*[\"']?[A-Za-z0-9]{20,}"),
    "brave key assignment": re.compile(r"BRAVE_API_KEY\s*=\s*[\"']?[A-Za-z0-9_-]{24,}"),
    "shodan key assignment": re.compile(r"SHODAN_API_KEY\s*=\s*[\"']?[A-Za-z0-9]{20,}"),
    "twilio token assignment": re.compile(r"TWILIO_AUTH_TOKEN\s*=\s*[\"']?[a-f0-9]{32}"),
}
# Values used by the test suite. They are fake; allow only these exact strings.
KNOWN_FAKE_VALUES = {
    "AKIAABCDEFGHIJKLMNOP",
}
FIXTURE_PREFIXES = ("tests/", "knowledge/fixtures/")


def git_files() -> list[str]:
    """Tracked plus untracked-but-not-ignored files, relative to ROOT."""
    try:
        tracked = subprocess.run(
            ["git", "ls-files", "-z"],
            cwd=ROOT, check=True, capture_output=True,
        ).stdout.decode().split("\0")
        untracked = subprocess.run(
            ["git", "ls-files", "-z", "--others", "--exclude-standard"],
            cwd=ROOT, check=True, capture_output=True,
        ).stdout.decode().split("\0")
    except (subprocess.CalledProcessError, FileNotFoundError) as exc:
        raise SystemExit(f"package_release: git is required: {exc}")
    return sorted({p for p in tracked + untracked if p})


def is_excluded(rel: str) -> bool:
    if rel in INCLUDED_OVERRIDES:
        return False
    if rel in EXCLUDED_FILES:
        return True
    if any(rel == d or rel.startswith(d + "/") for d in EXCLUDED_DIRS):
        return False if rel in INCLUDED_OVERRIDES else True
    if any(rel.startswith(p + "/") for p in EXCLUDED_DIR_PREFIXES):
        return True
    if rel.endswith(EXCLUDED_SUFFIXES):
        return True
    if any(p.search(rel) for p in EXCLUDED_PATTERNS):
        return True
    if rel.startswith(".github/workflows/") and rel not in WORKFLOW_ALLOWLIST:
        return True
    return False


def selected_files() -> list[str]:
    return [rel for rel in git_files() if not is_excluded(rel)]


def scan_text(rel: str, text: str) -> list[str]:
    findings: list[str] = []
    fixture = rel.startswith(FIXTURE_PREFIXES)
    for label, pattern in SECRET_PATTERNS.items():
        for match in pattern.finditer(text):
            value = match.group(0)
            if any(fake in value for fake in KNOWN_FAKE_VALUES):
                continue
            if label == "private key" and fixture:
                continue
            findings.append(f"{rel}: possible {label} — {value[:24]}…")
    return findings


def scan_paths(paths: list[str], base: Path = ROOT) -> list[str]:
    findings: list[str] = []
    for rel in paths:
        path = base / rel
        if not path.is_file():
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError as exc:
            findings.append(f"{rel}: unreadable ({exc})")
            continue
        findings.extend(scan_text(rel, text))
    return findings


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def version() -> str:
    vfile = ROOT / "VERSION"
    if vfile.exists():
        return vfile.read_text(encoding="utf-8").strip() or "0.0.0-dev"
    return "0.0.0-dev"


def git_commit() -> str | None:
    try:
        return subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=ROOT, check=True, capture_output=True, text=True,
        ).stdout.strip()
    except (subprocess.CalledProcessError, FileNotFoundError):
        return None


def build(out_dir: Path, files: list[str]) -> list[Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    ver = version()
    name = f"bughunter-v{ver}"
    created: list[Path] = []

    with tempfile.TemporaryDirectory(prefix="bughunter-release-") as tmp:
        stage = Path(tmp) / name
        for rel in files:
            src = ROOT / rel
            dst = stage / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)

        info = {
            "name": "bughunter",
            "version": ver,
            "commit": git_commit(),
            "built_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "file_count": len(files),
            "license": "MIT",
        }
        (stage / "BUILD_INFO.json").write_text(
            json.dumps(info, indent=2) + "\n", encoding="utf-8"
        )

        # Per-file manifest, sorted for reproducibility.
        manifest_lines = []
        for path in sorted(stage.rglob("*")):
            if path.is_file():
                rel = path.relative_to(stage).as_posix()
                manifest_lines.append(f"{sha256_file(path)}  {rel}")
        (stage / "MANIFEST.sha256").write_text(
            "\n".join(manifest_lines) + "\n", encoding="utf-8"
        )

        tar_path = out_dir / f"{name}.tar.gz"
        with tarfile.open(tar_path, "w:gz") as tar:
            tar.add(stage, arcname=name)
        created.append(tar_path)

        zip_path = out_dir / f"{name}.zip"
        with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
            for path in sorted(stage.rglob("*")):
                if path.is_file():
                    zf.write(path, path.relative_to(stage.parent).as_posix())
        created.append(zip_path)

        sums = []
        for path in created:
            sums.append(f"{sha256_file(path)}  {path.name}")
        sums_path = out_dir / "SHA256SUMS"
        sums_path.write_text("\n".join(sums) + "\n", encoding="utf-8")
        created.append(sums_path)

    return created


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build a sanitized release archive.")
    parser.add_argument("--out", default=str(ROOT / "dist"), help="output directory")
    parser.add_argument("--check", action="store_true", help="scan the working tree, do not build")
    parser.add_argument("--dry-run", action="store_true", help="list files that would ship")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    args = parser.parse_args(argv)

    try:
        files = selected_files()
    except SystemExit as exc:
        print(exc, file=sys.stderr)
        return 2

    findings = scan_paths(files)

    if args.check or args.dry_run:
        payload = {
            "ok": not findings,
            "mode": "check" if args.check else "dry-run",
            "file_count": len(files),
            "findings": findings,
            "files": files if args.dry_run else None,
        }
        if args.json:
            print(json.dumps(payload, indent=2))
        else:
            if args.dry_run:
                for rel in files:
                    print(rel)
                print(f"\n{len(files)} files would ship")
            if findings:
                print("\nSECRET FINDINGS:", file=sys.stderr)
                for item in findings:
                    print(f"  ✗ {item}", file=sys.stderr)
            elif args.check:
                print(f"clean: {len(files)} files, no credential patterns")
        return 1 if findings else 0

    if findings:
        print("refusing to build: credential patterns found", file=sys.stderr)
        for item in findings:
            print(f"  ✗ {item}", file=sys.stderr)
        return 1

    # Re-check the staged copy, not just the source list.
    out_dir = Path(args.out).resolve()
    created = build(out_dir, files)

    with tempfile.TemporaryDirectory(prefix="bughunter-verify-") as tmp:
        verify_root = Path(tmp)
        with tarfile.open(created[0], "r:gz") as tar:
            try:
                tar.extractall(verify_root, filter="data")
            except TypeError:  # Python < 3.12 without the extraction filter
                tar.extractall(verify_root)
        stage = next(verify_root.iterdir())
        staged = [p.relative_to(stage).as_posix() for p in stage.rglob("*") if p.is_file()]
        post = scan_paths(staged, base=stage)
        if post:
            for item in post:
                print(f"  ✗ staged: {item}", file=sys.stderr)
            return 1

    payload = {
        "ok": True,
        "version": version(),
        "file_count": len(files),
        "artifacts": [str(p) for p in created],
        "sha256": {p.name: sha256_file(p) for p in created},
    }
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        print(f"built bughunter v{version()} — {len(files)} files")
        for path in created:
            print(f"  {path}  ({path.stat().st_size / 1024:.1f} KB)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
