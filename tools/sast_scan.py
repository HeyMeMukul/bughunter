#!/usr/bin/env python3
"""Local-only Semgrep adapter that emits hypothesis-only SAST results.

This tool scans local files or directories only. It has no URL mode, performs no
network access, and never downloads rules. An explicit local ``--config`` file or
directory is required and pinned by SHA-256 in the summary.

Semgrep matches are **hypotheses**. They are never written to the finding
lifecycle, never assigned a ``FIND-`` ID, and always require a vulnerability-
specific oracle before promotion. Output files are mode 0600.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

TOOL_VERSION = "1.0.0"

MAX_FILES_LIMIT = 20000
MAX_FILE_BYTES_LIMIT = 25 * 1024 * 1024
MAX_TOTAL_BYTES_LIMIT = 256 * 1024 * 1024
MAX_TIMEOUT_SECONDS = 600.0
MAX_FINDINGS_LIMIT = 5000
MAX_COMMAND_BYTES = 1_000_000
SEMGREP_FILE_TIMEOUT_SECONDS = 30

SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "vendor", "__pycache__", ".venv",
    "venv", "dist", "build", ".cache", ".idea", ".vscode",
}
SKIP_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf", ".zip", ".gz",
    ".tar", ".bz2", ".xz", ".7z", ".rar", ".jar", ".war", ".apk", ".ipa",
    ".exe", ".dll", ".so", ".dylib", ".bin", ".woff", ".woff2", ".ttf", ".otf",
    ".mp3", ".mp4", ".mov", ".avi", ".class", ".pyc", ".pyo",
}
METADATA_KEYS = (
    "category", "confidence", "impact", "likelihood", "subcategory",
    "technology", "references", "source", "shortlink",
)


class AdapterError(Exception):
    """A typed local adapter failure with an exit code."""

    def __init__(self, message: str, code: int = 2):
        super().__init__(message)
        self.code = code


def _utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _hash_config(config: Path) -> dict:
    if config.is_file():
        return {
            "path": str(config),
            "kind": "file",
            "sha256": _sha256_file(config),
            "files": 1,
        }
    digest = hashlib.sha256()
    files = 0
    for path in sorted(config.rglob("*")):
        if not path.is_file() or path.is_symlink():
            continue
        relative = path.relative_to(config).as_posix()
        digest.update(relative.encode("utf-8"))
        digest.update(b"\0")
        digest.update(_sha256_file(path).encode("ascii"))
        digest.update(b"\n")
        files += 1
    return {
        "path": str(config),
        "kind": "directory",
        "sha256": digest.hexdigest(),
        "files": files,
    }


def _is_forbidden_config(value: str) -> str | None:
    lowered = value.strip().lower()
    if "://" in lowered:
        return "URL configs are not allowed"
    if lowered in {"auto", "registry", "default"} or lowered.startswith(("p/", "r/")):
        return "registry/auto configs would download rules"
    return None


def _looks_like_url(value: str) -> bool:
    return "://" in value or value.lower().startswith(("http:", "https:", "git:", "ssh:"))


def _iter_candidates(target: Path):
    if target.is_file():
        yield target
        return
    for root, dirs, files in os.walk(target, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and not d.startswith("."))
        for name in sorted(files):
            yield Path(root) / name


def _collect_targets(
    raw_targets: list[str],
    max_files: int,
    max_file_bytes: int,
    max_total_bytes: int,
) -> dict:
    selected: list[Path] = []
    skipped = {"symlink": 0, "extension": 0, "too_large": 0, "unreadable": 0, "total_bytes": 0}
    total_bytes = 0
    discovered = 0
    truncated = False

    for raw in raw_targets:
        target = Path(raw).expanduser()
        if not target.exists():
            raise AdapterError(f"local target does not exist: {target}")
        for path in _iter_candidates(target):
            discovered += 1
            if len(selected) >= max_files or total_bytes >= max_total_bytes:
                truncated = True
                break
            if path.is_symlink():
                skipped["symlink"] += 1
                continue
            if path.suffix.lower() in SKIP_EXTENSIONS:
                skipped["extension"] += 1
                continue
            try:
                size = path.stat().st_size
            except OSError:
                skipped["unreadable"] += 1
                continue
            if size > max_file_bytes:
                skipped["too_large"] += 1
                continue
            if total_bytes + size > max_total_bytes:
                skipped["total_bytes"] += 1
                truncated = True
                break
            selected.append(path.resolve())
            total_bytes += size
        if truncated:
            break

    return {
        "selected": selected,
        "discovered": discovered,
        "skipped": skipped,
        "total_bytes": total_bytes,
        "truncated": truncated,
    }


def _resolve_semgrep(explicit: str | None) -> Path:
    if explicit:
        path = Path(explicit).expanduser()
        if not path.is_file() or not os.access(path, os.X_OK):
            raise AdapterError(f"semgrep is not executable: {path}", 3)
        return path.resolve()
    found = shutil.which("semgrep")
    if not found:
        raise AdapterError(
            "semgrep is not installed; install a pinned release locally "
            "(for example pipx install semgrep==1.188.0) or pass --semgrep PATH",
            3,
        )
    return Path(found).resolve()


def _version(semgrep: Path) -> str | None:
    try:
        result = subprocess.run(
            [str(semgrep), "--version"],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=5,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    output = (result.stdout or result.stderr or "").strip().splitlines()
    if not output:
        return None
    return output[0][:160]


def _safe_metadata(value) -> dict:
    metadata = {}
    if not isinstance(value, dict):
        return metadata
    for key in METADATA_KEYS:
        item = value.get(key)
        if isinstance(item, (str, int, float, bool)):
            metadata[key] = str(item)[:500]
        elif isinstance(item, list) and all(isinstance(entry, (str, int, float, bool)) for entry in item):
            metadata[key] = [str(entry)[:300] for entry in item][:10]
    return metadata


def _parse_results(payload: dict) -> tuple[list[dict], list[dict]]:
    raw_results = payload.get("results")
    raw_errors = payload.get("errors")
    results = raw_results if isinstance(raw_results, list) else []
    errors = raw_errors if isinstance(raw_errors, list) else []
    return results, errors


def _hypotheses(results: list[dict], max_findings: int) -> tuple[list[dict], bool]:
    hypotheses = []
    seen = set()
    truncated = False
    for item in results:
        if not isinstance(item, dict):
            continue
        start = item.get("start") if isinstance(item.get("start"), dict) else {}
        end = item.get("end") if isinstance(item.get("end"), dict) else {}
        extra = item.get("extra") if isinstance(item.get("extra"), dict) else {}
        check_id = str(item.get("check_id") or "")
        path = str(item.get("path") or "")
        line = start.get("line")
        key = (check_id, path, line)
        if key in seen:
            continue
        seen.add(key)
        if len(hypotheses) >= max_findings:
            truncated = True
            break
        hypotheses.append({
            "id": f"H-SAST-{len(hypotheses) + 1:04d}",
            "check_id": check_id,
            "path": path,
            "start_line": line,
            "end_line": end.get("line"),
            "severity": str(extra.get("severity") or ""),
            "message": str(extra.get("message") or "")[:1000],
            "metadata": _safe_metadata(extra.get("metadata")),
            "source": "semgrep",
            "status": "hypothesis",
            "promotion": "blocked",
            "requires_oracle": True,
        })
    return hypotheses, truncated


def _safe_errors(errors: list[dict]) -> list[dict]:
    safe = []
    for item in errors[:20]:
        if not isinstance(item, dict):
            continue
        safe.append({
            "type": str(item.get("type") or item.get("code") or "")[:80],
            "level": str(item.get("level") or "")[:40],
            "path": str(item.get("path") or "")[:500],
            "message": str(item.get("message") or "")[:300],
        })
    return safe


def _write_private(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write(text)
    os.chmod(path, 0o600)


def _write_outputs(output_dir: Path, summary: dict, hypotheses: list[dict]) -> tuple[Path, Path]:
    hypotheses_path = output_dir / "sast_hypotheses.json"
    summary_path = output_dir / "summary.json"
    summary["output"] = str(hypotheses_path)
    _write_private(
        hypotheses_path,
        json.dumps(
            {
                "tool": "sast_scan.py",
                "version": TOOL_VERSION,
                "promotion": "blocked",
                "note": "Semgrep matches are hypotheses; confirm with an oracle before any finding state.",
                "hypotheses": hypotheses,
            },
            indent=2,
            sort_keys=True,
        ) + "\n",
    )
    _write_private(summary_path, json.dumps(summary, indent=2, sort_keys=True) + "\n")
    return hypotheses_path, summary_path


def _command(semgrep: Path, config: Path, selected: list[Path], max_file_bytes: int) -> list[str]:
    command = [
        str(semgrep),
        "scan",
        "--json",
        "--quiet",
        "--metrics=off",
        "--disable-version-check",
        "--no-git-ignore",
        "--config",
        str(config),
        "--max-target-bytes",
        str(max_file_bytes),
        "--timeout",
        str(SEMGREP_FILE_TIMEOUT_SECONDS),
    ]
    command.extend(str(path) for path in selected)
    if sum(len(part) + 1 for part in command) > MAX_COMMAND_BYTES:
        raise AdapterError(
            "selected target list is too large for one invocation; lower --max-files",
            2,
        )
    return command


def _base_summary(args, config_info: dict, semgrep: Path, semgrep_version: str | None) -> dict:
    return {
        "ok": False,
        "tool": "sast_scan.py",
        "version": TOOL_VERSION,
        "checked_at": _utc_now(),
        "targets": [str(Path(value).expanduser().resolve()) for value in args.paths],
        "config": config_info,
        "semgrep": {"path": str(semgrep), "version": semgrep_version},
        "limits": {
            "max_files": args.max_files,
            "max_file_bytes": args.max_file_bytes,
            "max_total_bytes": args.max_total_bytes,
            "max_findings": args.max_findings,
            "timeout_seconds": args.timeout,
        },
        "network": "disabled",
        "promotion": "blocked",
        "note": "Semgrep matches are hypotheses; confirm with an oracle before any finding state.",
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Local-only Semgrep adapter; matches are hypotheses, never findings."
    )
    parser.add_argument("paths", nargs="+", help="local files or directories to scan")
    parser.add_argument(
        "--config",
        required=True,
        help="explicit local rules file or directory (no registry names or URLs)",
    )
    parser.add_argument("--output-dir", default="engagement/recon/sast")
    parser.add_argument("--semgrep", help="path to the semgrep executable")
    parser.add_argument("--max-files", type=int, default=2000)
    parser.add_argument("--max-file-bytes", type=int, default=2 * 1024 * 1024)
    parser.add_argument("--max-total-bytes", type=int, default=64 * 1024 * 1024)
    parser.add_argument("--max-findings", type=int, default=500)
    parser.add_argument("--timeout", type=float, default=120.0, help="overall adapter timeout")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    if not 1 <= args.max_files <= MAX_FILES_LIMIT:
        print(f"error: --max-files must be 1-{MAX_FILES_LIMIT}", file=sys.stderr)
        return 2
    if not 1 <= args.max_file_bytes <= MAX_FILE_BYTES_LIMIT:
        print(f"error: --max-file-bytes must be 1-{MAX_FILE_BYTES_LIMIT}", file=sys.stderr)
        return 2
    if not 1 <= args.max_total_bytes <= MAX_TOTAL_BYTES_LIMIT:
        print(f"error: --max-total-bytes must be 1-{MAX_TOTAL_BYTES_LIMIT}", file=sys.stderr)
        return 2
    if not 1 <= args.max_findings <= MAX_FINDINGS_LIMIT:
        print(f"error: --max-findings must be 1-{MAX_FINDINGS_LIMIT}", file=sys.stderr)
        return 2
    if not 0 < args.timeout <= MAX_TIMEOUT_SECONDS:
        print(f"error: --timeout must be >0 and <= {MAX_TIMEOUT_SECONDS:g}", file=sys.stderr)
        return 2
    for value in args.paths:
        if _looks_like_url(value):
            print(f"error: local paths only; URL targets are not supported: {value}", file=sys.stderr)
            return 2

    forbidden = _is_forbidden_config(args.config)
    if forbidden:
        print(f"error: --config must be a local file or directory: {forbidden}", file=sys.stderr)
        return 2
    config = Path(args.config).expanduser()
    if not config.exists() or not (config.is_file() or config.is_dir()):
        print(f"error: --config does not exist locally: {config}", file=sys.stderr)
        return 2
    config = config.resolve()

    try:
        semgrep = _resolve_semgrep(args.semgrep)
        semgrep_version = _version(semgrep)
        collected = _collect_targets(
            args.paths, args.max_files, args.max_file_bytes, args.max_total_bytes
        )
    except AdapterError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return exc.code

    if not collected["selected"]:
        print("error: no eligible local files were selected", file=sys.stderr)
        return 2

    output_dir = Path(args.output_dir)
    config_info = _hash_config(config)
    summary = _base_summary(args, config_info, semgrep, semgrep_version)
    summary.update({
        "files_discovered": collected["discovered"],
        "files_selected": len(collected["selected"]),
        "files_skipped": collected["skipped"],
        "bytes_selected": collected["total_bytes"],
        "truncated": collected["truncated"],
        "hypotheses": 0,
        "hypotheses_truncated": False,
        "errors": [],
    })

    try:
        command = _command(semgrep, config, collected["selected"], args.max_file_bytes)
    except AdapterError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return exc.code

    started = time.monotonic()
    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=args.timeout,
        )
    except subprocess.TimeoutExpired:
        summary["error"] = f"semgrep exceeded the {args.timeout:g}s adapter timeout"
        summary["elapsed_seconds"] = round(time.monotonic() - started, 3)
        _, summary_path = _write_outputs(output_dir, summary, [])
        print(f"error: {summary['error']}", file=sys.stderr)
        if args.json:
            print(json.dumps(summary, indent=2, sort_keys=True))
        return 4
    except OSError as exc:
        print(f"error: semgrep failed to start: {exc}", file=sys.stderr)
        return 3

    summary["elapsed_seconds"] = round(time.monotonic() - started, 3)
    summary["semgrep_exit_code"] = completed.returncode
    try:
        payload = json.loads(completed.stdout)
        if not isinstance(payload, dict):
            raise json.JSONDecodeError("not an object", completed.stdout or "", 0)
    except json.JSONDecodeError:
        summary["error"] = "semgrep did not return valid JSON"
        summary["semgrep_stderr"] = (completed.stderr or "")[-1000:]
        _, summary_path = _write_outputs(output_dir, summary, [])
        print(f"error: {summary['error']}; see {summary_path}", file=sys.stderr)
        if args.json:
            print(json.dumps(summary, indent=2, sort_keys=True))
        return 5

    raw_results, raw_errors = _parse_results(payload)
    hypotheses, truncated = _hypotheses(raw_results, args.max_findings)
    summary.update({
        "ok": completed.returncode == 0,
        "hypotheses": len(hypotheses),
        "hypotheses_truncated": truncated,
        "errors": _safe_errors(raw_errors),
        "semgrep_version": str(payload.get("version") or semgrep_version or ""),
    })
    if completed.returncode != 0:
        summary["error"] = f"semgrep exited with code {completed.returncode}"
        summary["semgrep_stderr"] = (completed.stderr or "")[-1000:]
    hypotheses_path, summary_path = _write_outputs(output_dir, summary, hypotheses)
    if not summary["ok"]:
        print(f"error: {summary['error']}; see {summary_path}", file=sys.stderr)
        if args.json:
            print(json.dumps(summary, indent=2, sort_keys=True))
        return 5

    if args.json:
        print(json.dumps(summary, indent=2, sort_keys=True))
    else:
        print(f"targets: {summary['files_selected']} file(s), {summary['bytes_selected']} bytes")
        print(f"hypotheses: {len(hypotheses)} (promotion blocked; oracle required)")
        print(f"output: {hypotheses_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
