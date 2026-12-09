from __future__ import annotations

import argparse
import importlib.util
import io
import json
import tarfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MODULE_PATH = ROOT / "tools" / "obscura.py"


def _load():
    spec = importlib.util.spec_from_file_location("obscura_tool", MODULE_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ob = _load()


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _profile(tmp_path: Path, host: str = "127.0.0.1") -> Path:
    path = tmp_path / "profile.json"
    path.write_text(
        json.dumps(
            {
                "program": "obscura-test",
                "policy_fetched_at": _now(),
                "in_scope": [host],
                "out_of_scope": [],
                "wildcard_acknowledged": [],
            }
        ),
        encoding="utf-8",
    )
    return path


def test_pinned_assets_and_digests():
    archive, digest = ob.asset_for("stealth", "Linux", "x86_64")
    assert archive == "obscura-x86_64-linux-stealth.tar.gz"
    assert digest == "d0238212da6f6951928826c992071d0cf77f6fd6f7061899758799dbbd25c245"
    assert ob.RELEASE == "v0.2.8"
    assert ob.release_url(archive).endswith("/v0.2.8/" + archive)


def test_unknown_variant_is_rejected():
    try:
        ob.asset_for("unknown", "Linux", "x86_64")
    except SystemExit as exc:
        assert "unknown variant" in str(exc)
    else:  # pragma: no cover
        raise AssertionError("unknown variant was accepted")


def test_fetch_command_flags():
    command = ob.build_fetch_command(
        "/tmp/obscura",
        "https://example.com",
        dump="markdown",
        eval_js="document.title",
        selector="h1",
        screenshot="shot.png",
        output="out.md",
        timeout=12,
        wait_until="networkidle0",
        stealth=True,
        user_agent="ua-test",
    )
    assert command[:3] == ["/tmp/obscura", "fetch", "https://example.com"]
    assert command[command.index("--dump") + 1] == "markdown"
    assert command[command.index("--eval") + 1] == "document.title"
    assert command[command.index("--selector") + 1] == "h1"
    assert command[command.index("--screenshot") + 1] == "shot.png"
    assert command[command.index("--output") + 1] == "out.md"
    assert command[command.index("--wait-until") + 1] == "networkidle0"
    assert "--stealth" in command
    assert "--allow-private-network" not in command


def test_fetch_command_lab_private_flag():
    command = ob.build_fetch_command(
        "/tmp/obscura", "http://127.0.0.1:3000", dump="text", allow_private_network=True
    )
    assert "--allow-private-network" in command


def test_serve_command_is_loopback_and_lab_gated():
    command = ob.build_serve_command(
        "/tmp/obscura",
        port=9333,
        ready_file="/tmp/ready.json",
        storage_dir="/tmp/storage",
        stealth=True,
        workers=2,
        allow_private_network=True,
        allow_file_access=True,
    )
    assert command[:2] == ["/tmp/obscura", "serve"]
    assert command[command.index("--host") + 1] == "127.0.0.1"
    assert command[command.index("--port") + 1] == "9333"
    assert command[command.index("--ready-file") + 1] == "/tmp/ready.json"
    assert command[command.index("--storage-dir") + 1] == "/tmp/storage"
    assert command[command.index("--workers") + 1] == "2"
    assert "--stealth" in command
    assert "--allow-private-network" in command
    assert "--allow-file-access" in command


def test_fetch_scope_denies_private_by_default(tmp_path):
    profile = _profile(tmp_path)
    decision = ob.check_fetch_scope("http://127.0.0.1:9/", profile)
    assert decision["allowed"] is False
    assert any("address denied" in reason for reason in decision["reasons"])


def test_fetch_scope_allows_private_in_explicit_lab(tmp_path):
    profile = _profile(tmp_path)
    decision = ob.check_fetch_scope("http://127.0.0.1:9/", profile, allow_private=True)
    assert decision["allowed"] is True


def test_pid_roundtrip(tmp_path, monkeypatch):
    monkeypatch.setattr(ob, "RUNTIME_DIR", tmp_path)
    payload = {"pid": 12345, "port": 9333, "stealth": True}
    ob._pid_path(9333).write_text(json.dumps(payload), encoding="utf-8")
    assert ob._read_pid(9333) == payload
    assert ob._read_pid(9334) is None


def test_stop_refuses_invalid_pid(tmp_path, monkeypatch):
    monkeypatch.setattr(ob, "RUNTIME_DIR", tmp_path)
    ob._pid_path(9333).write_text(json.dumps({"pid": 0, "port": 9333}), encoding="utf-8")
    args = argparse.Namespace(port=9333, force=False, json=True)
    try:
        ob.cmd_stop(args)
    except SystemExit as exc:
        assert "invalid pid" in str(exc)
    else:  # pragma: no cover
        raise AssertionError("invalid pid was accepted")


def test_extract_binaries_atomically(tmp_path):
    archive = tmp_path / "obscura-test.tar.gz"
    files = {"obscura": b"binary", "obscura-worker": b"worker"}
    with tarfile.open(archive, "w:gz") as tar:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    destination = tmp_path / "bin"
    ob._extract_binaries(archive, destination)
    assert (destination / "obscura").read_bytes() == b"binary"
    assert (destination / "obscura-worker").read_bytes() == b"worker"
    assert (destination / "obscura").stat().st_mode & 0o111


def test_doctor_reports_missing_binary(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(ob, "BIN_DIR", tmp_path / "bin")
    monkeypatch.setattr(ob, "VERSION_FILE", tmp_path / "version.json")
    args = argparse.Namespace(port=9333, json=True)
    assert ob.cmd_doctor(args) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is False
    assert payload["checks"]["binary_exists"] is False
    assert "install" in payload["hint"]
