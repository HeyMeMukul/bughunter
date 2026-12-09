from __future__ import annotations

import importlib.util
import json
import stat
import struct
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "tools"
MODULE_PATH = TOOLS / "git_exposure.py"


def _load():
    import sys

    if str(TOOLS) not in sys.path:
        sys.path.insert(0, str(TOOLS))
    spec = importlib.util.spec_from_file_location("git_exposure", MODULE_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


git = _load()


def make_index(entries: list[tuple[str, str, int, int]]) -> bytes:
    header = b"DIRC" + struct.pack(">II", 2, len(entries))
    body = b""
    for path, sha1, size, mode in entries:
        name = path.encode("utf-8")
        fixed = struct.pack(">IIIIIIIIII", 0, 0, 0, 0, 0, 0, mode, 0, 0, size)
        flags = len(name) & 0xFFF
        raw = fixed + bytes.fromhex(sha1) + struct.pack(">H", flags) + name + b"\x00"
        raw += b"\x00" * ((8 - (len(raw) % 8)) % 8)
        body += raw
    return header + body


def _profile(tmp_path: Path, patterns: list[str]) -> Path:
    from datetime import datetime, timezone

    profile = {
        "program": "test",
        "policy_fetched_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "in_scope": patterns,
        "out_of_scope": [],
        "known_issue_urls": [],
        "known_patterns": [],
        "accepted_patterns": [],
        "rejected_patterns": [],
        "triage_preferences": [],
        "rate_limits": {},
        "required_headers": [],
    }
    path = tmp_path / "profile.json"
    path.write_text(json.dumps(profile), encoding="utf-8")
    return path


def _server(payloads: dict[str, tuple[int, bytes, dict]], calls: list[str]):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            calls.append(self.path)
            status, body, headers = payloads.get(self.path, (404, b"not found", {"Content-Type": "text/plain"}))
            self.send_response(status)
            for key, value in headers.items():
                self.send_header(key, value)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread


def test_parse_index_extracts_paths_and_objects():
    data = make_index([
        ("src/app.py", "a" * 40, 123, 0o100644),
        ("README.md", "b" * 40, 45, 0o100644),
    ])
    parsed = git.parse_index(data)
    assert parsed["valid"] is True
    assert parsed["version"] == 2
    assert [entry["path"] for entry in parsed["entries"]] == ["src/app.py", "README.md"]
    assert parsed["entries"][0]["sha1"] == "a" * 40
    assert parsed["entries"][0]["size"] == 123


def test_parse_config_redacts_remote_credentials():
    parsed = git.parse_config(
        '[remote "origin"]\n\turl = https://user:pass@github.com/acme/app.git\n'
    )
    assert parsed["remotes"] == ["https://[REDACTED]@github.com/acme/app.git"]
    assert "user:pass" not in parsed["remotes"][0]


def test_detects_exposed_git_and_captures_evidence(tmp_path):
    index = make_index([("src/app.py", "a" * 40, 123, 0o100644)])
    payloads = {
        "/.git/HEAD": (200, b"ref: refs/heads/main\n", {"Content-Type": "text/plain"}),
        "/.git/config": (
            200,
            b'[core]\n\trepositoryformatversion = 0\n[remote "origin"]\n\turl = https://github.com/acme/app.git\n',
            {"Content-Type": "text/plain"},
        ),
        "/.git/index": (200, index, {"Content-Type": "application/octet-stream"}),
    }
    calls: list[str] = []
    server, thread = _server(payloads, calls)
    try:
        base = f"http://127.0.0.1:{server.server_port}"
        profile = _profile(tmp_path, [f"{base}/*"])
        out = tmp_path / "evidence"
        assert git.main(["--url", base, "--profile", str(profile), "--output-dir", str(out), "--json"]) == 0
        manifest = json.loads((out / "manifest.json").read_text(encoding="utf-8"))
        assert manifest["detected"] is True
        assert manifest["config"]["remotes"] == ["https://github.com/acme/app.git"]
        assert manifest["index"]["entries"][0]["path"] == "src/app.py"
        assert (out / "git_.git_HEAD").read_bytes() == b"ref: refs/heads/main\n"
        assert stat.S_IMODE((out / "git_.git_HEAD").stat().st_mode) == 0o600
        assert stat.S_IMODE((out / "manifest.json").stat().st_mode) == 0o600
        assert manifest["files"][0]["sha256"] == git._sha256(b"ref: refs/heads/main\n")
        assert (out / "scope_decision.json").exists()
        summary = (out / "summary.md").read_text(encoding="utf-8")
        assert "src/app.py" in summary
        assert "https://github.com/acme/app.git" in summary
    finally:
        server.shutdown()
        thread.join(timeout=5)


def test_scope_denial_makes_no_requests(tmp_path):
    calls: list[str] = []
    server, thread = _server({}, calls)
    try:
        base = f"http://127.0.0.1:{server.server_port}"
        profile = _profile(tmp_path, ["https://allowed.example/*"])
        assert git.main(["--url", base, "--profile", str(profile), "--output-dir", str(tmp_path / "out")]) == 1
        assert calls == []
    finally:
        server.shutdown()
        thread.join(timeout=5)


def test_request_cap_is_enforced(tmp_path):
    payloads = {
        "/.git/HEAD": (200, b"ref: refs/heads/main\n", {"Content-Type": "text/plain"}),
        "/.git/config": (200, b"[core]\n\trepositoryformatversion = 0\n", {"Content-Type": "text/plain"}),
    }
    calls: list[str] = []
    server, thread = _server(payloads, calls)
    try:
        base = f"http://127.0.0.1:{server.server_port}"
        profile = _profile(tmp_path, [f"{base}/*"])
        assert git.main([
            "--url", base, "--profile", str(profile), "--output-dir", str(tmp_path / "out"),
            "--max-requests", "2", "--json",
        ]) == 0
        assert len(calls) == 2
        manifest = json.loads((tmp_path / "out" / "manifest.json").read_text(encoding="utf-8"))
        assert any("request cap" in warning for warning in manifest["warnings"])
    finally:
        server.shutdown()
        thread.join(timeout=5)


def test_html_error_pages_are_not_treated_as_git(tmp_path):
    html = b"<!doctype html><html><body>not found</body></html>"
    payloads = {path: (200, html, {"Content-Type": "text/html"}) for path in (
        "/.git/HEAD", "/.git/config", "/.git/index",
    )}
    calls: list[str] = []
    server, thread = _server(payloads, calls)
    try:
        base = f"http://127.0.0.1:{server.server_port}"
        profile = _profile(tmp_path, [f"{base}/*"])
        out = tmp_path / "out"
        assert git.main(["--url", base, "--profile", str(profile), "--output-dir", str(out), "--json"]) == 0
        manifest = json.loads((out / "manifest.json").read_text(encoding="utf-8"))
        assert manifest["detected"] is False
        assert not list(out.glob("git_*"))
    finally:
        server.shutdown()
        thread.join(timeout=5)


def test_redirects_are_not_followed(tmp_path):
    payloads = {
        "/.git/HEAD": (302, b"", {"Location": "/evil"}),
    }
    calls: list[str] = []
    server, thread = _server(payloads, calls)
    try:
        base = f"http://127.0.0.1:{server.server_port}"
        profile = _profile(tmp_path, [f"{base}/*"])
        assert git.main(["--url", base, "--profile", str(profile), "--output-dir", str(tmp_path / "out"), "--json"]) == 0
        assert "/evil" not in calls
    finally:
        server.shutdown()
        thread.join(timeout=5)


def test_download_requires_explicit_flag(tmp_path):
    profile = _profile(tmp_path, ["https://example.com/*"])
    assert git.main([
        "--url", "https://example.com", "--profile", str(profile),
        "--download-objects", "1", "--output-dir", str(tmp_path / "out"),
    ]) == 2


def _encode_varint(value: int) -> bytes:
    out = [value & 0x7F]
    value >>= 7
    while value:
        value -= 1
        out.insert(0, 0x80 | (value & 0x7F))
        value >>= 7
    return bytes(out)


def make_index_v4(entries: list[tuple[str, str, int, int]]) -> bytes:
    header = b"DIRC" + struct.pack(">II", 4, len(entries))
    body = b""
    previous = b""
    for path, sha1, size, mode in entries:
        name = path.encode("utf-8")
        common = 0
        while common < min(len(previous), len(name)) and previous[common] == name[common]:
            common += 1
        fixed = struct.pack(">IIIIIIIIII", 0, 0, 0, 0, 0, 0, mode, 0, 0, size)
        flags = len(name) & 0xFFF
        body += (
            fixed + bytes.fromhex(sha1) + struct.pack(">H", flags)
            + _encode_varint(len(previous) - common) + name[common:] + b"\x00"
        )
        previous = name
    return header + body


def test_parse_index_v4_prefix_compression():
    data = make_index_v4([
        ("src/app.py", "a" * 40, 123, 0o100644),
        ("src/lib/util.py", "b" * 40, 45, 0o100644),
        ("README.md", "c" * 40, 7, 0o100644),
    ])
    parsed = git.parse_index(data)
    assert parsed["valid"] is True
    assert parsed["version"] == 4
    assert [entry["path"] for entry in parsed["entries"]] == [
        "src/app.py", "src/lib/util.py", "README.md",
    ]
    assert parsed["truncated"] is False


def test_parse_index_v4_multibyte_prefix_varint():
    long_path = ("a" * 120) + "/" + ("b" * 120) + "/file.py"
    data = make_index_v4([
        (long_path, "a" * 40, 1, 0o100644),
        ("unrelated/other.py", "b" * 40, 2, 0o100644),
    ])
    parsed = git.parse_index(data)
    assert parsed["valid"] is True
    assert [entry["path"] for entry in parsed["entries"]] == [long_path, "unrelated/other.py"]


def test_malformed_or_unsupported_index_returns_precise_error():
    malformed = b"DIRC" + struct.pack(">II", 4, 1) + b"\x00" * 62
    parsed = git.parse_index(malformed)
    assert parsed["valid"] is False
    assert "v4" in parsed["error"]

    unsupported = b"DIRC" + struct.pack(">II", 5, 0)
    parsed = git.parse_index(unsupported)
    assert parsed["valid"] is False
    assert "unsupported index version 5" in parsed["error"]


def test_pack_info_is_reported_without_download():
    pack = "pack-" + "a" * 40 + ".pack"
    parsed = git.parse_pack_info(f"P {pack}\n")
    assert parsed["referenced"] == 1
    assert parsed["packs"] == [pack]
    assert parsed["downloaded"] is False


def test_provenance_labels_exposure_and_checks_self_consistency(tmp_path):
    head_sha = "d" * 40
    index = make_index([("src/app.py", "a" * 40, 123, 0o100644)])
    pack = "pack-" + "b" * 40 + ".pack"
    payloads = {
        "/.git/HEAD": (200, b"ref: refs/heads/main\n", {"Content-Type": "text/plain"}),
        "/.git/refs/heads/main": (200, (head_sha + "\n").encode(), {"Content-Type": "text/plain"}),
        "/.git/index": (200, index, {"Content-Type": "application/octet-stream"}),
        "/.git/objects/info/packs": (200, f"P {pack}\n".encode(), {"Content-Type": "text/plain"}),
    }
    calls: list[str] = []
    server, thread = _server(payloads, calls)
    try:
        base = f"http://127.0.0.1:{server.server_port}"
        profile = _profile(tmp_path, [f"{base}/*"])
        out = tmp_path / "evidence"
        assert git.main([
            "--url", base, "--profile", str(profile), "--output-dir", str(out),
            "--provenance", "--json",
        ]) == 0
        manifest = json.loads((out / "manifest.json").read_text(encoding="utf-8"))
        provenance = manifest["provenance"]
        assert provenance["label"] == "exposure, not current source"
        assert provenance["self_consistent"] is True
        assert provenance["head"]["ref_present"] is True
        assert provenance["head"]["sha"] == head_sha
        assert provenance["head"]["object_presence"] == "packed-unverified"
        assert provenance["packs"]["referenced"] == 1
        assert manifest["packs"]["referenced"] == 1
        summary = (out / "summary.md").read_text(encoding="utf-8")
        assert "exposure, not current source" in summary
        assert any("not the current source" in warning for warning in manifest["warnings"])
    finally:
        server.shutdown()
        thread.join(timeout=5)


def test_provenance_without_ref_or_index_is_not_self_consistent():
    provenance = git.build_provenance(
        {"index": {}, "objects": [], "packs": {}},
        {".git/HEAD": {"body": b"ref: refs/heads/main\n"}},
    )
    assert provenance["self_consistent"] is False
    assert provenance["head"]["kind"] == "ref"
    assert provenance["head"]["ref_present"] is False
    assert provenance["index"]["present"] is False
