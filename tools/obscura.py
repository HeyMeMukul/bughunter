#!/usr/bin/env python3
"""Obscura headless-browser integration for the bug-bounty framework.

Obscura is a Rust headless browser with a Playwright/Puppeteer-compatible CDP
server, an MCP server, stealth mode, and SSRF protection. This wrapper pins the
release, verifies its SHA-256, and exposes three controlled entry points:

  * ``install`` / ``doctor``       - pinned binary management
  * ``mcp``                        - stdio MCP server for opencode
  * ``serve`` / ``stop`` / ``status`` - CDP server for Playwright / REA
  * ``fetch``                      - scope-gated one-shot rendering

It is a transport, not authorization. Every fetch checks the active program
profile and refuses private/reserved addresses unless an explicit lab opt-in is
used. The MCP/CDP servers can navigate anywhere, so the agent must scope-check
before each ``browser_navigate``. See ``docs/OBSCURA.md``.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import shutil
import signal
import socket
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OBSCURA_HOME = ROOT / "tools" / "obscura"
BIN_DIR = OBSCURA_HOME / "bin"
DOWNLOAD_DIR = OBSCURA_HOME / "downloads"
VERSION_FILE = OBSCURA_HOME / "version.json"
RUNTIME_DIR = Path(os.environ.get("OBSCURA_RUNTIME_DIR", "/tmp/opencode/obscura"))
DEFAULT_PORT = 9333
RELEASE = "v0.2.8"
DEFAULT_VARIANT = "stealth"

# Release v0.2.8 assets and digests from the GitHub release API. Only Linux
# archives are supported by this wrapper; the framework runs on Linux hosts.
ASSETS = {
    ("Linux", "x86_64", "standard"): (
        "obscura-x86_64-linux.tar.gz",
        "f651a7f478affbc386d2b1a64b8583893b7d81760fb00de7b1ce75a7f8c244ec",
    ),
    ("Linux", "x86_64", "stealth"): (
        "obscura-x86_64-linux-stealth.tar.gz",
        "d0238212da6f6951928826c992071d0cf77f6fd6f7061899758799dbbd25c245",
    ),
    ("Linux", "x86_64", "no-render"): (
        "obscura-x86_64-linux-no-render.tar.gz",
        "e83dbb78f09245b89cca32a06a238c801d6405901539ab6b6c57a0c08e9a13bf",
    ),
    ("Linux", "x86_64", "no-render-stealth"): (
        "obscura-x86_64-linux-no-render-stealth.tar.gz",
        "0779a1ad44ba25b0ccc7ba5288a77411ccd21f38aa35dfa8c534a0767ac78ac2",
    ),
    ("Linux", "aarch64", "standard"): (
        "obscura-aarch64-linux.tar.gz",
        "8992da970524571f6d41973b66f0f868098db78078e9268118e2d903608a905f",
    ),
    ("Linux", "aarch64", "stealth"): (
        "obscura-aarch64-linux-stealth.tar.gz",
        "667d7a11227ab740ade0cc8859cb0005bfd750b0c586212bed3fb9bca7518991",
    ),
    ("Linux", "aarch64", "no-render"): (
        "obscura-aarch64-linux-no-render.tar.gz",
        "b6118ee6bb285cb41752da5bb6c2d21e9d304a22f41b39908e5d9be069bbb66d",
    ),
    ("Linux", "aarch64", "no-render-stealth"): (
        "obscura-aarch64-linux-no-render-stealth.tar.gz",
        "a5ec390a9ec1b54e5b8b497c6a1b6609087a318c21b5cc3b4df9bb8276092cce",
    ),
}
VARIANTS = ("stealth", "standard", "no-render", "no-render-stealth")
ARCHIVE_MEMBERS = ("obscura", "obscura-worker")


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _emit(payload: dict, as_json: bool) -> None:
    if as_json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        for key, value in payload.items():
            if isinstance(value, (dict, list)):
                value = json.dumps(value, sort_keys=True)
            print(f"{key}: {value}")


def _arch() -> str:
    machine = platform.machine().lower()
    if machine in {"x86_64", "amd64"}:
        return "x86_64"
    if machine in {"aarch64", "arm64"}:
        return "aarch64"
    raise SystemExit(f"unsupported architecture: {machine}; Obscura Linux builds support x86_64 and aarch64")


def _platform() -> str:
    system = platform.system()
    if system != "Linux":
        raise SystemExit(f"unsupported platform: {system}; this wrapper pins Linux releases")
    return system


def asset_for(variant: str = DEFAULT_VARIANT, system: str | None = None, arch: str | None = None) -> tuple[str, str]:
    """Return (archive_name, sha256) for the pinned release and current host."""
    if variant not in VARIANTS:
        raise SystemExit(f"unknown variant {variant!r}; choose from {', '.join(VARIANTS)}")
    key = (system or _platform(), arch or _arch(), variant)
    try:
        return ASSETS[key]
    except KeyError:
        raise SystemExit(
            f"no pinned Obscura asset for {key[0]}/{key[1]}/{key[2]}; "
            f"supported: {', '.join(sorted({k[0] + '/' + k[1] for k in ASSETS}))}"
        ) from None


def release_url(archive: str) -> str:
    return f"https://github.com/h4ckf0r0day/obscura/releases/download/{RELEASE}/{archive}"


def binary_path() -> Path:
    return BIN_DIR / "obscura"


def worker_path() -> Path:
    return BIN_DIR / "obscura-worker"


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def installed_info() -> dict:
    info: dict = {}
    if VERSION_FILE.is_file():
        try:
            info.update(json.loads(VERSION_FILE.read_text(encoding="utf-8")))
        except (OSError, json.JSONDecodeError):
            pass
    binary = binary_path()
    info["binary"] = str(binary)
    info["binary_exists"] = binary.is_file() and os.access(binary, os.X_OK)
    info["worker_exists"] = worker_path().is_file() and os.access(worker_path(), os.X_OK)
    if info["binary_exists"]:
        try:
            result = subprocess.run(
                [str(binary), "--version"], capture_output=True, text=True, timeout=5
            )
            info["binary_version"] = (result.stdout or result.stderr or "").strip().splitlines()[0]
            info["stealth_supported"] = "--stealth" in subprocess.run(
                [str(binary), "fetch", "--help"], capture_output=True, text=True, timeout=5
            ).stdout
        except (OSError, subprocess.SubprocessError) as exc:
            info["binary_version_error"] = str(exc)
    return info


def build_fetch_command(
    binary: str,
    url: str,
    *,
    dump: str = "text",
    eval_js: str | None = None,
    selector: str | None = None,
    screenshot: str | None = None,
    output: str | None = None,
    timeout: int = 30,
    wait_until: str = "domcontentloaded",
    stealth: bool = True,
    user_agent: str | None = None,
    allow_private_network: bool = False,
) -> list[str]:
    command = [binary, "fetch", url, "--dump", dump, "--timeout", str(timeout), "--wait-until", wait_until, "--quiet"]
    if eval_js:
        command.extend(["--eval", eval_js])
    if selector:
        command.extend(["--selector", selector])
    if screenshot:
        command.extend(["--screenshot", screenshot])
    if output:
        command.extend(["--output", output])
    if stealth:
        command.append("--stealth")
    if user_agent:
        command.extend(["--user-agent", user_agent])
    if allow_private_network:
        command.append("--allow-private-network")
    return command


def build_serve_command(
    binary: str,
    *,
    port: int,
    ready_file: str,
    storage_dir: str,
    stealth: bool = True,
    workers: int = 1,
    proxy: str | None = None,
    user_agent: str | None = None,
    allow_private_network: bool = False,
    allow_file_access: bool = False,
) -> list[str]:
    command = [
        binary,
        "serve",
        "--host",
        "127.0.0.1",
        "--port",
        str(port),
        "--ready-file",
        ready_file,
        "--storage-dir",
        storage_dir,
    ]
    if stealth:
        command.append("--stealth")
    if workers and workers > 1:
        command.extend(["--workers", str(workers)])
    if proxy:
        command.extend(["--proxy", proxy])
    if user_agent:
        command.extend(["--user-agent", user_agent])
    if allow_private_network:
        command.append("--allow-private-network")
    if allow_file_access:
        command.append("--allow-file-access")
    return command


def _download(url: str, destination: Path, timeout: int = 300) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    partial = destination.with_suffix(destination.suffix + ".part")
    request = urllib.request.Request(url, headers={"User-Agent": "bughunter-obscura-installer/1.0"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response, partial.open("wb") as handle:
            shutil.copyfileobj(response, handle)
    except (OSError, urllib.error.URLError) as exc:
        partial.unlink(missing_ok=True)
        raise SystemExit(f"download failed: {url}: {exc}") from None
    partial.replace(destination)


def _extract_binaries(archive: Path, destination: Path) -> None:
    destination.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="obscura-extract-") as temp:
        temp_dir = Path(temp)
        with tarfile.open(archive, "r:gz") as tar:
            members = {member.name: member for member in tar.getmembers()}
            for name in ARCHIVE_MEMBERS:
                member = members.get(name)
                if member is None or not member.isfile():
                    raise SystemExit(f"archive {archive.name} is missing {name}")
                source = tar.extractfile(member)
                if source is None:
                    raise SystemExit(f"archive {archive.name} has an unreadable {name}")
                target = temp_dir / name
                with target.open("wb") as handle:
                    shutil.copyfileobj(source, handle)
                os.chmod(target, 0o755)
        for name in ARCHIVE_MEMBERS:
            # Rename over the old inode instead of writing through it. A running
            # server keeps the old executable; the next start uses the new one.
            staged = destination / f".{name}.new-{os.getpid()}"
            try:
                shutil.copy2(temp_dir / name, staged)
                os.chmod(staged, 0o755)
                os.replace(staged, destination / name)
            finally:
                staged.unlink(missing_ok=True)


def cmd_install(args: argparse.Namespace) -> int:
    archive, expected = asset_for(args.variant)
    binary = binary_path()
    current = installed_info()
    if current.get("binary_exists") and not args.force:
        if current.get("variant") == args.variant and RELEASE in str(current.get("release", "")):
            _emit({"status": "already-installed", **current}, args.json)
            return 0
        raise SystemExit(
            f"Obscura is already installed ({current.get('variant', 'unknown')}); "
            "use --force to switch variant or reinstall"
        )
    DOWNLOAD_DIR.mkdir(parents=True, exist_ok=True)
    destination = DOWNLOAD_DIR / f"{archive[:-7]}-{RELEASE}.tar.gz" if archive.endswith(".tar.gz") else DOWNLOAD_DIR / archive
    if not destination.is_file():
        print(f"downloading {release_url(archive)}", file=sys.stderr)
        _download(release_url(archive), destination)
    actual = sha256_file(destination)
    if actual != expected:
        destination.unlink(missing_ok=True)
        raise SystemExit(f"checksum mismatch for {archive}: expected {expected}, got {actual}")
    _extract_binaries(destination, BIN_DIR)
    version = installed_info().get("binary_version", "")
    info = {
        "status": "installed",
        "release": RELEASE,
        "variant": args.variant,
        "archive": archive,
        "sha256": actual,
        "binary": str(binary),
        "worker": str(worker_path()),
        "binary_version": version,
        "installed_at": _now(),
    }
    VERSION_FILE.write_text(json.dumps(info, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    _emit(info, args.json)
    return 0


def cmd_doctor(args: argparse.Namespace) -> int:
    info = installed_info()
    checks = {
        "binary_exists": bool(info.get("binary_exists")),
        "worker_exists": bool(info.get("worker_exists")),
        "version_matches": RELEASE.lstrip("v") in str(info.get("binary_version", "")),
        "stealth_supported": bool(info.get("stealth_supported")),
    }
    config_path = ROOT / "opencode.json"
    mcp_configured = False
    try:
        config = json.loads(config_path.read_text(encoding="utf-8"))
        command = config.get("mcp", {}).get("obscura", {}).get("command", [])
        mcp_configured = any("obscura" in str(part).lower() for part in command) and "mcp" in command
    except (OSError, json.JSONDecodeError):
        pass
    checks["mcp_configured"] = mcp_configured
    runtime_target = RUNTIME_DIR if RUNTIME_DIR.exists() else RUNTIME_DIR.parent
    checks["runtime_writable"] = os.access(runtime_target, os.W_OK)
    checks["port_available"] = _port_free(args.port)
    ok = all(checks.values())
    payload = {
        "ok": ok,
        "release": RELEASE,
        "checks": checks,
        "installed": info,
        "runtime_dir": str(RUNTIME_DIR),
        "hint": "python3 tools/obscura.py install" if not checks["binary_exists"] else "",
    }
    _emit(payload, args.json)
    return 0 if ok else 1


def _port_free(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind(("127.0.0.1", port))
        except OSError:
            return False
    return True


def _pid_path(port: int) -> Path:
    return RUNTIME_DIR / f"serve-{port}.pid.json"


def _ready_path(port: int) -> Path:
    return RUNTIME_DIR / f"ready-{port}.json"


def _log_path(port: int) -> Path:
    return RUNTIME_DIR / f"serve-{port}.log"


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def _is_obscura_server(pid: int) -> bool:
    """Best-effort guard against signaling a reused PID."""
    try:
        cmdline = Path(f"/proc/{pid}/cmdline").read_bytes().replace(b"\x00", b" ").decode("utf-8", "replace")
    except OSError:
        return False
    return "obscura" in cmdline.lower() and "serve" in cmdline


def _read_pid(port: int) -> dict | None:
    path = _pid_path(port)
    if not path.is_file():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def _http_version(port: int) -> dict | None:
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/json/version", timeout=3) as response:
            return json.loads(response.read().decode("utf-8"))
    except (OSError, urllib.error.URLError, json.JSONDecodeError):
        return None


def cmd_serve(args: argparse.Namespace) -> int:
    if not binary_path().is_file():
        raise SystemExit("Obscura is not installed; run: python3 tools/obscura.py install")
    if args.allow_private_network and not args.lab:
        raise SystemExit("--allow-private-network is lab-only; add --lab and a lab profile")
    if args.allow_file_access and not args.lab:
        raise SystemExit("--allow-file-access is lab-only; add --lab")
    if not _port_free(args.port):
        raise SystemExit(f"port {args.port} is already in use")
    RUNTIME_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(RUNTIME_DIR, 0o700)
    storage_dir = Path(args.storage_dir) if args.storage_dir else RUNTIME_DIR / "storage"
    storage_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(storage_dir, 0o700)
    ready = _ready_path(args.port)
    ready.unlink(missing_ok=True)
    log = _log_path(args.port)
    log.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    log.touch(exist_ok=True)
    os.chmod(log, 0o600)
    command = build_serve_command(
        str(binary_path()),
        port=args.port,
        ready_file=str(ready),
        storage_dir=str(storage_dir),
        stealth=args.stealth,
        workers=args.workers,
        proxy=args.proxy,
        user_agent=args.user_agent,
        allow_private_network=bool(args.lab and args.allow_private_network),
        allow_file_access=bool(args.lab and args.allow_file_access),
    )
    with log.open("ab") as handle:
        process = subprocess.Popen(
            command,
            stdout=handle,
            stderr=subprocess.STDOUT,
            cwd=str(ROOT),
            start_new_session=True,
        )
    deadline = time.time() + args.timeout
    ready_payload = None
    while time.time() < deadline:
        if process.poll() is not None:
            break
        if ready.is_file():
            try:
                ready_payload = json.loads(ready.read_text(encoding="utf-8"))
                break
            except (OSError, json.JSONDecodeError):
                pass
        time.sleep(0.25)
    version = _http_version(args.port) if ready_payload else None
    if not ready_payload or not version:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
        tail = ""
        try:
            tail = "\n".join(log.read_text(encoding="utf-8", errors="replace").splitlines()[-20:])
        except OSError:
            pass
        raise SystemExit(f"Obscura did not become ready; log tail:\n{tail}")
    pid_payload = {
        "pid": process.pid,
        "port": args.port,
        "stealth": args.stealth,
        "workers": args.workers,
        "storage_dir": str(storage_dir),
        "ready_file": str(ready),
        "log": str(log),
        "started_at": _now(),
        "http_endpoint": f"http://127.0.0.1:{args.port}",
        "ws_endpoint": f"ws://127.0.0.1:{args.port}{ready_payload.get('websocket_path', '/devtools/browser')}",
    }
    _pid_path(args.port).write_text(json.dumps(pid_payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.chmod(_pid_path(args.port), 0o600)
    _emit({"status": "running", **pid_payload, "browser": version}, args.json)
    return 0


def cmd_stop(args: argparse.Namespace) -> int:
    payload = _read_pid(args.port)
    if not payload:
        raise SystemExit(f"no Obscura server is recorded on port {args.port}")
    pid = int(payload.get("pid", 0))
    if pid <= 1:
        raise SystemExit(f"invalid pid {pid} in {_pid_path(args.port)}; refusing to signal")
    if not _pid_alive(pid):
        _pid_path(args.port).unlink(missing_ok=True)
        _ready_path(args.port).unlink(missing_ok=True)
        raise SystemExit(f"stale pid {pid} for port {args.port}; cleaned")
    if not _is_obscura_server(pid):
        if not args.force:
            raise SystemExit(f"pid {pid} does not look like an Obscura serve process; refusing to signal")
    try:
        os.kill(pid, signal.SIGTERM)
    except OSError as exc:
        raise SystemExit(f"failed to signal pid {pid}: {exc}") from None
    deadline = time.time() + 10
    while time.time() < deadline and _pid_alive(pid):
        time.sleep(0.2)
    if _pid_alive(pid):
        if args.force:
            os.kill(pid, signal.SIGKILL)
            time.sleep(0.5)
        else:
            raise SystemExit(f"pid {pid} did not stop after SIGTERM; use --force")
    _pid_path(args.port).unlink(missing_ok=True)
    _ready_path(args.port).unlink(missing_ok=True)
    _emit({"status": "stopped", "pid": pid, "port": args.port}, args.json)
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    payload = _read_pid(args.port)
    if not payload:
        _emit({"status": "not-running", "port": args.port}, args.json)
        return 1
    pid = int(payload.get("pid", 0))
    if pid <= 1:
        _emit({"status": "invalid-pid", **payload}, args.json)
        return 1
    alive = _pid_alive(pid)
    version = _http_version(args.port) if alive else None
    _emit({"status": "running" if alive and version else "stale", **payload, "browser": version}, args.json)
    return 0 if alive and version else 1


def cmd_mcp(args: argparse.Namespace) -> int:
    if not binary_path().is_file():
        print(
            "Obscura is not installed; run: python3 tools/obscura.py install",
            file=sys.stderr,
            flush=True,
        )
        return 2
    if args.allow_private_network and not args.lab:
        print("--allow-private-network is lab-only; add --lab", file=sys.stderr)
        return 2
    command = [str(binary_path()), "mcp"]
    if args.stealth:
        command.append("--stealth")
    if args.proxy:
        command.extend(["--proxy", args.proxy])
    if args.user_agent:
        command.extend(["--user-agent", args.user_agent])
    if args.lab and args.allow_private_network:
        command.append("--allow-private-network")
    os.execv(command[0], command)
    return 0


def check_fetch_scope(url: str, profile_path: str | Path, *, allow_private: bool = False) -> dict:
    """Scope-check a one-shot fetch URL against a program profile.

    Resolves DNS and rejects private/reserved/metadata addresses unless the
    caller is in an explicit lab. This is a pre-flight gate; Obscura performs
    its own DNS-resolution-time SSRF check as a second layer.
    """
    sys.path.insert(0, str(ROOT / "tools"))
    import scope_guard
    import scope_http

    profile = scope_guard.load_profile(Path(profile_path))
    return scope_http.check_url(url, profile, allow_private=allow_private)


def cmd_fetch(args: argparse.Namespace) -> int:
    if not binary_path().is_file():
        raise SystemExit("Obscura is not installed; run: python3 tools/obscura.py install")
    if args.allow_private_network and not args.lab:
        raise SystemExit("--allow-private-network is lab-only; add --lab")
    profile_path = Path(args.profile)
    if not profile_path.is_file():
        raise SystemExit(f"scope profile not found: {profile_path}")
    check = check_fetch_scope(
        args.url,
        profile_path,
        allow_private=bool(args.lab and args.allow_private_network),
    )
    if not check.get("allowed"):
        raise SystemExit("scope denied: " + "; ".join(check.get("reasons", ["not allowed"])))
    screenshot = args.screenshot
    if screenshot:
        Path(screenshot).parent.mkdir(parents=True, exist_ok=True)
    if args.output:
        Path(args.output).parent.mkdir(parents=True, exist_ok=True)
    command = build_fetch_command(
        str(binary_path()),
        args.url,
        dump=args.dump,
        eval_js=args.eval,
        selector=args.selector,
        screenshot=screenshot,
        output=args.output,
        timeout=args.timeout,
        wait_until=args.wait_until,
        stealth=args.stealth,
        user_agent=args.user_agent,
        allow_private_network=bool(args.lab and args.allow_private_network),
    )
    result = subprocess.run(command, cwd=str(ROOT))
    return result.returncode


def cmd_version(args: argparse.Namespace) -> int:
    info = installed_info()
    if args.json:
        print(json.dumps(info, indent=2, sort_keys=True))
    else:
        print(info.get("binary_version") or "not installed")
    return 0 if info.get("binary_exists") else 1


def _add_stealth(parser: argparse.ArgumentParser, default: bool = True) -> None:
    parser.add_argument(
        "--stealth",
        action=argparse.BooleanOptionalAction,
        default=default,
        help="stealth mode (default: enabled; use --no-stealth for fidelity)",
    )


def _add_lab(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--lab", action="store_true", help="explicit local-lab mode; required for private-network access")
    parser.add_argument(
        "--allow-private-network",
        action="store_true",
        help="allow loopback/RFC1918 in a local lab (requires --lab)",
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    install = sub.add_parser("install", help="download, verify, and extract the pinned Obscura release")
    install.add_argument("--variant", choices=VARIANTS, default=DEFAULT_VARIANT)
    install.add_argument("--force", action="store_true")
    install.add_argument("--json", action="store_true")
    install.set_defaults(func=cmd_install)

    doctor = sub.add_parser("doctor", help="check the pinned binary, MCP config, runtime, and port")
    doctor.add_argument("--port", type=int, default=DEFAULT_PORT)
    doctor.add_argument("--json", action="store_true")
    doctor.set_defaults(func=cmd_doctor)

    serve = sub.add_parser("serve", help="start the Obscura CDP server on loopback")
    serve.add_argument("--port", type=int, default=DEFAULT_PORT)
    serve.add_argument("--storage-dir", default=None)
    serve.add_argument("--workers", type=int, default=1)
    serve.add_argument("--proxy", default=None)
    serve.add_argument("--user-agent", default=None)
    serve.add_argument("--timeout", type=int, default=30)
    serve.add_argument("--allow-file-access", action="store_true")
    _add_stealth(serve)
    _add_lab(serve)
    serve.add_argument("--json", action="store_true")
    serve.set_defaults(func=cmd_serve)

    stop = sub.add_parser("stop", help="stop the recorded Obscura CDP server")
    stop.add_argument("--port", type=int, default=DEFAULT_PORT)
    stop.add_argument("--force", action="store_true")
    stop.add_argument("--json", action="store_true")
    stop.set_defaults(func=cmd_stop)

    status = sub.add_parser("status", help="show the recorded Obscura CDP server")
    status.add_argument("--port", type=int, default=DEFAULT_PORT)
    status.add_argument("--json", action="store_true")
    status.set_defaults(func=cmd_status)

    mcp = sub.add_parser("mcp", help="run the Obscura MCP server on stdio (used by opencode)")
    mcp.add_argument("--proxy", default=None)
    mcp.add_argument("--user-agent", default=None)
    _add_stealth(mcp)
    _add_lab(mcp)
    mcp.set_defaults(func=cmd_mcp)

    fetch = sub.add_parser("fetch", help="scope-gated one-shot Obscura fetch")
    fetch.add_argument("--url", required=True)
    fetch.add_argument("--profile", required=True)
    fetch.add_argument("--dump", choices=["html", "text", "links", "markdown", "assets", "cookies", "original"], default="text")
    fetch.add_argument("--eval", default=None)
    fetch.add_argument("--selector", default=None)
    fetch.add_argument("--screenshot", default=None)
    fetch.add_argument("--output", default=None)
    fetch.add_argument("--timeout", type=int, default=30)
    fetch.add_argument("--wait-until", choices=["load", "domcontentloaded", "networkidle0"], default="domcontentloaded")
    fetch.add_argument("--user-agent", default=None)
    _add_stealth(fetch)
    _add_lab(fetch)
    fetch.set_defaults(func=cmd_fetch)

    version = sub.add_parser("version", help="print the installed Obscura version")
    version.add_argument("--json", action="store_true")
    version.set_defaults(func=cmd_version)

    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
