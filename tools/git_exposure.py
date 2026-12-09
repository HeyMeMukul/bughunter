#!/usr/bin/env python3
"""Detect and safely capture an exposed ``.git`` directory (GitTools/git-dumper-inspired).

The tool is read-only and scope-gated: ``--profile`` is mandatory and
``tools/scope_guard.py`` must allow the base URL. It probes the common metadata
files, captures only the responses needed to prove exposure, parses the git
index for tracked paths, and can optionally download loose objects.

It never runs ``git checkout``, never follows redirects, and never uses a
non-GET method. Downloaded objects are quarantined under the output directory.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import struct
import sys
import urllib.error
import urllib.parse
import urllib.request
import zlib
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOLS_DIR = Path(__file__).resolve().parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import scope_guard  # noqa: E402

TOOL_VERSION = "1.0.0"
USER_AGENT = "bugbounty-framework-git-exposure/1.0"
MAX_RESPONSE_BYTES = 2 * 1024 * 1024
MAX_INDEX_ENTRIES = 5000
MAX_OBJECT_BYTES = 5 * 1024 * 1024

PROBES = (
    ".git/HEAD",
    ".git/config",
    ".git/index",
    ".git/packed-refs",
    ".git/objects/info/packs",
    ".git/logs/HEAD",
    ".git/COMMIT_EDITMSG",
    ".git/description",
    ".git/refs/heads/main",
    ".git/refs/heads/master",
    ".git/info/exclude",
)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_OPENER = urllib.request.build_opener(_NoRedirectHandler)


def _utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha1(data: bytes) -> str:
    return hashlib.sha1(data).hexdigest()


def _safe_name(path: str) -> str:
    return path.replace("/", "_").replace("..", "_")


def _same_origin(base: str, candidate: str) -> bool:
    left = urllib.parse.urlsplit(base)
    right = urllib.parse.urlsplit(candidate)
    return (left.scheme, left.netloc) == (right.scheme, right.netloc)


def fetch(url: str, timeout: float, max_bytes: int, headers: dict | None = None) -> dict:
    request = urllib.request.Request(
        url,
        headers={"User-Agent": USER_AGENT, "Accept": "*/*", **(headers or {})},
        method="GET",
    )
    try:
        with _OPENER.open(request, timeout=timeout) as response:
            body = response.read(max_bytes + 1)
            return {
                "status": response.status,
                "headers": dict(response.headers.items()),
                "body": body,
                "truncated": len(body) > max_bytes,
                "error": None,
            }
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read(max_bytes + 1)
        except Exception:
            body = b""
        return {
            "status": exc.code,
            "headers": dict(exc.headers.items()) if exc.headers else {},
            "body": body,
            "truncated": len(body) > max_bytes,
            "error": None,
        }
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return {"status": 0, "headers": {}, "body": b"", "truncated": False, "error": str(exc)}


def _looks_like_html(result: dict) -> bool:
    content_type = ""
    for key, value in (result.get("headers") or {}).items():
        if key.lower() == "content-type":
            content_type = str(value).lower()
            break
    body = (result.get("body") or b"")[:512].lstrip().lower()
    return "text/html" in content_type or body.startswith((b"<!doctype html", b"<html"))


def detect_head(result: dict) -> bool:
    if result["status"] != 200 or _looks_like_html(result):
        return False
    body = result["body"].decode("utf-8", errors="replace").strip()
    return bool(re.match(r"^ref:\s+refs/heads/[^\s]+$", body)) or bool(re.fullmatch(r"[0-9a-f]{40}", body))


def detect_config(result: dict) -> bool:
    if result["status"] != 200 or _looks_like_html(result):
        return False
    body = result["body"].decode("utf-8", errors="replace")
    return "[core]" in body and "repositoryformatversion" in body


def detect_index(result: dict) -> bool:
    return result["status"] == 200 and result["body"][:4] == b"DIRC"


def _decode_offset_varint(data: bytes, offset: int) -> tuple[int, int]:
    """Decode git's offset-encoded varint (see ``varint.c`` in git)."""
    if offset >= len(data):
        raise ValueError("truncated varint")
    byte = data[offset]
    offset += 1
    value = byte & 0x7F
    while byte & 0x80:
        if offset >= len(data):
            raise ValueError("truncated varint")
        value += 1
        byte = data[offset]
        offset += 1
        value = (value << 7) + (byte & 0x7F)
        if value > 1 << 31:
            raise ValueError("varint out of range")
    return value, offset


def parse_index(data: bytes, max_entries: int = MAX_INDEX_ENTRIES) -> dict:
    if len(data) < 12 or data[:4] != b"DIRC":
        return {"valid": False, "error": "not a git index (missing DIRC header)", "entries": []}
    version, count = struct.unpack(">II", data[4:12])
    if version not in (2, 3, 4):
        return {
            "valid": False,
            "error": f"unsupported index version {version} (expected 2, 3, or 4)",
            "entries": [],
        }
    entries = []
    error = None
    offset = 12
    previous_name = b""
    for _ in range(min(count, max_entries)):
        if offset + 62 > len(data):
            error = "truncated index: fixed entry header exceeds file length"
            break
        fields = struct.unpack(">IIIIIIIIII", data[offset:offset + 40])
        sha = data[offset + 40:offset + 60].hex()
        flags = struct.unpack(">H", data[offset + 60:offset + 62])[0]
        extended = version >= 3 and bool(flags & 0x4000)
        name_start = offset + 62 + (2 if extended else 0)
        if version == 4:
            try:
                strip, name_start = _decode_offset_varint(data, name_start)
            except ValueError as exc:
                error = f"malformed index v4 path: {exc}"
                break
            name_end = data.find(b"\x00", name_start)
            if name_end < 0:
                error = "malformed index v4 path: missing NUL terminator"
                break
            if strip > len(previous_name):
                error = "malformed index v4 path: prefix strip exceeds previous path"
                break
            name_bytes = previous_name[: len(previous_name) - strip] + data[name_start:name_end]
            previous_name = name_bytes
            offset = name_end + 1  # v4 entries are not padded
        else:
            name_end = data.find(b"\x00", name_start)
            if name_end < 0:
                error = "malformed index v2/v3 entry: missing NUL terminator"
                break
            name_bytes = data[name_start:name_end]
            entry_length = ((name_end - offset) + 8) & ~7
            offset += entry_length
        entries.append({
            "path": name_bytes.decode("utf-8", errors="replace"),
            "sha1": sha,
            "size": fields[9],
            "mode": format(fields[6], "o"),
        })
    result = {
        "valid": True,
        "version": version,
        "declared_entries": count,
        "parsed_entries": len(entries),
        "entries": entries,
        "truncated": count > len(entries),
    }
    if error:
        result.update({"valid": False, "error": error})
    return result


def parse_pack_info(text: str) -> dict:
    """Parse ``.git/objects/info/packs`` without downloading any pack/idx file."""
    names = sorted(set(re.findall(r"(?m)^\s*P\s+(pack-[0-9a-fA-F]{40}\.pack)\s*$", text)))
    return {
        "referenced": len(names),
        "packs": names,
        "downloaded": False,
        "note": "pack index and object files were not downloaded",
    }


def redact_remote(value: str) -> str:
    try:
        parsed = urllib.parse.urlsplit(value)
    except ValueError:
        return value
    if not (parsed.username or parsed.password):
        return value
    netloc = "[REDACTED]@" + (parsed.hostname or "")
    if parsed.port:
        netloc += f":{parsed.port}"
    return urllib.parse.urlunsplit((parsed.scheme, netloc, parsed.path, parsed.query, parsed.fragment))


def parse_config(text: str) -> dict:
    urls = []
    branch = None
    for match in re.finditer(r"(?im)^\s*url\s*=\s*(.+?)\s*$", text):
        urls.append(redact_remote(match.group(1)))
    branch_match = re.search(r"(?im)^\s*branch\s*=\s*(\S+)", text)
    if branch_match:
        branch = branch_match.group(1)
    return {"remotes": urls, "branch": branch}


def _captured_text(captured: dict, path: str) -> str:
    result = captured.get(path)
    if not result:
        return ""
    return (result.get("body") or b"").decode("utf-8", errors="replace")


def build_provenance(manifest: dict, captured: dict) -> dict:
    """Label captured git metadata as a point-in-time exposure, not current source.

    ``self_consistent`` is true only when HEAD resolves to a captured/packed ref
    (or a verified downloaded object) *and* the captured index parses fully.
    """
    head_text = _captured_text(captured, ".git/HEAD").strip()
    head_kind = "missing"
    head_ref = None
    head_sha = None
    if head_text.startswith("ref:"):
        head_kind = "ref"
        head_ref = head_text[4:].strip()
    elif re.fullmatch(r"[0-9a-f]{40}", head_text):
        head_kind = "detached"
        head_sha = head_text

    ref_present: bool | None = None
    if head_ref:
        ref_probe = f".git/{head_ref}"
        if ref_probe in PROBES:
            ref_present = False
            value = _captured_text(captured, ref_probe).strip()
            if re.fullmatch(r"[0-9a-f]{40}", value):
                head_sha = value
                ref_present = True
        packed = _captured_text(captured, ".git/packed-refs")
        if not ref_present and packed:
            for line in packed.splitlines():
                parts = line.split()
                if len(parts) == 2 and parts[1] == head_ref and re.fullmatch(r"[0-9a-f]{40}", parts[0]):
                    head_sha = parts[0]
                    ref_present = True
                    break

    downloaded = {
        item.get("sha1")
        for item in manifest.get("objects", [])
        if item.get("status") == 200 and not item.get("error")
    }
    object_presence = "not-observed"
    if head_sha:
        if head_sha in downloaded:
            object_presence = "verified"
        elif (manifest.get("packs") or {}).get("referenced"):
            object_presence = "packed-unverified"

    index = manifest.get("index") or {}
    index_present = bool(index)
    index_self_consistent = bool(
        index.get("valid")
        and index.get("parsed_entries") == index.get("declared_entries")
    )
    self_consistent = bool(
        head_kind != "missing"
        and (ref_present or object_presence == "verified")
        and index_self_consistent
    )
    return {
        "label": "exposure, not current source",
        "statement": (
            "Captured .git artifacts prove exposure at fetch time; they are not the "
            "current source tree and may be stale, partial, or intentionally planted."
        ),
        "self_consistent": self_consistent,
        "head": {
            "kind": head_kind,
            "ref": head_ref,
            "sha": head_sha,
            "ref_present": ref_present,
            "object_presence": object_presence,
        },
        "index": {
            "present": index_present,
            "valid": bool(index.get("valid")),
            "version": index.get("version"),
            "entries": index.get("parsed_entries", 0),
            "self_consistent": index_self_consistent,
        },
        "packs": {
            "referenced": (manifest.get("packs") or {}).get("referenced", 0),
            "downloaded": False,
        },
        "limitations": [
            "ref/object presence is only observable at the probed paths",
            "a packed object is never verified unless downloaded explicitly",
            "captured timestamps describe the fetch, not the commit date",
        ],
    }


def _display_path(path: Path) -> str:
    try:
        return str(path.resolve().relative_to(ROOT))
    except (ValueError, OSError):
        return str(path)


def _write_manifest(output_dir: Path, manifest: dict) -> None:
    (output_dir / "manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )


def _summary_markdown(manifest: dict) -> str:
    lines = [
        f"# Git exposure check — {manifest['base_url']}",
        "",
        f"- Detected: **{manifest['detected']}**",
        f"- Scope decision: `{manifest['scope_decision_id']}`",
        f"- Requests made: {manifest['requests_made']}",
        f"- Captured files: {len(manifest['files'])}",
    ]
    if manifest.get("config", {}).get("remotes"):
        lines += ["", "## Remote URLs", "", *[f"- `{url}`" for url in manifest["config"]["remotes"]]]
    index = manifest.get("index") or {}
    if index.get("entries"):
        lines += ["", "## Tracked paths (from index)", ""]
        lines += [f"- `{entry['path']}`" for entry in index["entries"][:100]]
    packs = manifest.get("packs") or {}
    if packs.get("referenced"):
        lines += [
            "",
            "## Packed objects",
            "",
            f"- {packs['referenced']} pack file(s) referenced in `objects/info/packs` (not downloaded)",
        ]
    provenance = manifest.get("provenance") or {}
    if provenance:
        lines += [
            "",
            "## Provenance",
            "",
            f"- Label: **{provenance['label']}**",
            f"- Self-consistent: **{provenance['self_consistent']}**",
            f"- HEAD: `{provenance['head']['kind']}` ref={provenance['head']['ref']} "
            f"object={provenance['head']['object_presence']}",
            f"- Index: valid={provenance['index']['valid']} "
            f"entries={provenance['index']['entries']}",
            f"- {provenance['statement']}",
        ]
    if manifest.get("warnings"):
        lines += ["", "## Warnings", "", *[f"- {warning}" for warning in manifest["warnings"]]]
    lines += ["", "Treat every captured file as untrusted content. Do not execute repository files."]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", required=True, help="base URL, e.g. https://app.example.com")
    parser.add_argument("--profile", required=True, help="scope-guard program profile")
    parser.add_argument("--output-dir", help="default engagement/evidence/git-exposure/<host>")
    parser.add_argument("--max-requests", type=int, default=20)
    parser.add_argument("--timeout", type=float, default=10.0)
    parser.add_argument("--max-bytes", type=int, default=MAX_RESPONSE_BYTES)
    parser.add_argument("--download-objects", type=int, default=0, help="loose objects to download (max 50)")
    parser.add_argument("--allow-download", action="store_true", help="required with --download-objects")
    parser.add_argument(
        "--provenance", action="store_true",
        help="record ref/object self-consistency and label the capture as exposure, not current source",
    )
    parser.add_argument("--ignore-policy-age", action="store_true")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    base = args.url.rstrip("/")
    parsed = urllib.parse.urlsplit(base)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        print("error: --url must be an absolute http(s) URL", file=sys.stderr)
        return 2
    if args.max_requests < 1 or args.max_requests > 100:
        print("error: --max-requests must be 1-100", file=sys.stderr)
        return 2
    if args.download_objects and not args.allow_download:
        print("error: --download-objects requires --allow-download", file=sys.stderr)
        return 2
    if not 0 <= args.download_objects <= 50:
        print("error: --download-objects must be 0-50", file=sys.stderr)
        return 2

    profile = scope_guard.load_profile(Path(args.profile))
    decision = scope_guard.evaluate(profile, base, check_policy_age=not args.ignore_policy_age)
    if not decision["in_scope"]:
        print(json.dumps({"ok": False, "detected": False, "scope": decision}, indent=2))
        return 1

    output_dir = Path(args.output_dir) if args.output_dir else (
        ROOT / "engagement" / "evidence" / "git-exposure" / (parsed.hostname or "target")
    )
    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / "scope_decision.json").write_text(
        json.dumps(decision, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )

    manifest = {
        "schema_version": "1.0.0",
        "tool": "git_exposure.py",
        "version": TOOL_VERSION,
        "base_url": base,
        "checked_at": _utc_now(),
        "scope_decision_id": decision["decision_id"],
        "scope_profile": args.profile,
        "detected": False,
        "requests_made": 0,
        "files": [],
        "index": {},
        "config": {},
        "packs": {},
        "provenance": {},
        "objects": [],
        "warnings": [],
    }
    captured = {}
    detection_failures = []
    for relative in PROBES:
        if manifest["requests_made"] >= args.max_requests:
            manifest["warnings"].append(f"request cap reached ({args.max_requests})")
            break
        url = urllib.parse.urljoin(base + "/", relative)
        if not _same_origin(base, url):
            continue
        result = fetch(url, args.timeout, args.max_bytes)
        manifest["requests_made"] += 1
        record = {
            "path": relative,
            "url": url,
            "status": result["status"],
            "bytes": len(result["body"]),
            "sha256": _sha256(result["body"]) if result["body"] else None,
            "error": result["error"],
        }
        if result["status"] == 200 and result["body"] and not _looks_like_html(result):
            name = f"git_{_safe_name(relative)}"
            captured_path = output_dir / name
            captured_path.write_bytes(result["body"])
            os.chmod(captured_path, 0o600)
            captured[relative] = result
            record["file"] = name
        manifest["files"].append(record)
        if result["status"] not in (200, 403, 404):
            detection_failures.append(f"{relative}: HTTP {result['status']}")

    head = captured.get(".git/HEAD")
    config = captured.get(".git/config")
    index = captured.get(".git/index")
    manifest["detected"] = bool(
        (head and detect_head(head)) or (config and detect_config(config)) or (index and detect_index(index))
    )
    if config and detect_config(config):
        manifest["config"] = parse_config(config["body"].decode("utf-8", errors="replace"))
        if any("[REDACTED]@" in url for url in manifest["config"].get("remotes", [])):
            manifest["warnings"].append(
                "git config contained credentials; remote URL is redacted in the manifest"
            )
    if index and detect_index(index):
        manifest["index"] = parse_index(index["body"])
        if not manifest["index"].get("valid"):
            manifest["warnings"].append(
                "index captured but not fully parsed: " + manifest["index"].get("error", "unknown error")
            )
    packs = captured.get(".git/objects/info/packs")
    if packs:
        manifest["packs"] = parse_pack_info(packs["body"].decode("utf-8", errors="replace"))
        if manifest["packs"]["referenced"]:
            manifest["warnings"].append(
                f"{manifest['packs']['referenced']} pack file(s) referenced in objects/info/packs; "
                "they were not downloaded"
            )
    if detection_failures:
        manifest["warnings"].extend(detection_failures)
    if not head:
        manifest["warnings"].append(".git/HEAD was not captured")
    if not index:
        manifest["warnings"].append(".git/index was not captured; tracked paths unavailable")

    if args.download_objects and manifest["detected"]:
        seen = set()
        for entry in (manifest["index"].get("entries") or []):
            if len(manifest["objects"]) >= args.download_objects:
                break
            if manifest["requests_made"] >= args.max_requests:
                manifest["warnings"].append(
                    f"request cap reached during object download ({args.max_requests})"
                )
                break
            sha = entry["sha1"]
            if sha in seen:
                continue
            seen.add(sha)
            object_url = urllib.parse.urljoin(base + "/", f".git/objects/{sha[:2]}/{sha[2:]}")
            if not _same_origin(base, object_url):
                continue
            result = fetch(object_url, args.timeout, MAX_OBJECT_BYTES)
            manifest["requests_made"] += 1
            record = {"sha1": sha, "status": result["status"], "bytes": len(result["body"])}
            if result["status"] == 200 and result["body"]:
                try:
                    decompressed = zlib.decompress(result["body"])
                except zlib.error:
                    record["error"] = "zlib decompression failed"
                    manifest["objects"].append(record)
                    continue
                if _sha1(decompressed) != sha:
                    record["error"] = "sha1 mismatch"
                    manifest["objects"].append(record)
                    continue
                header, _, content = decompressed.partition(b"\x00")
                parts = header.decode("ascii", errors="replace").split()
                record.update({
                    "type": parts[0] if parts else "unknown",
                    "size": int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else len(content),
                    "sha256": _sha256(decompressed),
                })
                object_path = output_dir / "objects" / sha
                object_path.parent.mkdir(parents=True, exist_ok=True)
                object_path.write_bytes(decompressed)
            manifest["objects"].append(record)

    if manifest["detected"]:
        manifest["warnings"].append(
            "captured .git artifacts are an exposure snapshot, not the current source tree"
        )
    if args.provenance:
        manifest["provenance"] = build_provenance(manifest, captured)

    _write_manifest(output_dir, manifest)
    os.chmod(output_dir / "manifest.json", 0o600)
    (output_dir / "summary.md").write_text(_summary_markdown(manifest), encoding="utf-8")
    os.chmod(output_dir / "summary.md", 0o600)
    payload = {
        "ok": True,
        "detected": manifest["detected"],
        "base_url": base,
        "output_dir": _display_path(output_dir),
        "scope_decision_id": manifest["scope_decision_id"],
        "requests_made": manifest["requests_made"],
        "files": len(manifest["files"]),
        "index_entries": len(manifest["index"].get("entries") or []),
        "index_version": manifest["index"].get("version"),
        "packs_referenced": (manifest.get("packs") or {}).get("referenced", 0),
        "provenance": manifest.get("provenance") or None,
        "objects": len(manifest["objects"]),
        "warnings": manifest["warnings"],
    }
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        print(f"detected: {manifest['detected']}")
        print(f"output: {output_dir}")
        print(f"requests: {manifest['requests_made']} | captured: {len(manifest['files'])} | index entries: {payload['index_entries']}")
        for warning in manifest["warnings"]:
            print(f"warning: {warning}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
