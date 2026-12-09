# Android Emulator (local dynamic APK lab)

`tools/android_emulator.sh` runs a **pinned** `budtmo/docker-android` emulator for
in-scope APK runtime checks. It is a local lab extension of the static-first
`skills/mobile` workflow: static analysis stays the default, and a dynamic run is a
separate, operator-approved step with its own scope decision.

The wrapper is deliberately narrow: loopback-only ports, no `--privileged`, an
image digest check that fails closed, and commands that keep evidence on the host.

---

## Contract and boundaries

Use the emulator only when all of these are true:

- The app package is explicitly in the active program scope and the program permits
  installing/running the artifact (or the operator supplied the APK).
- The APK was obtained from an approved source and its SHA-256 and signer were
  recorded **before** install.
- The test uses a local lab account or no account at all. Never sign in with a
  real user's credentials, and never read or export real cookies, tokens, contacts,
  messages, photos, or location history.
- A bounded hypothesis exists, with an oracle and a stop condition. "Explore the
  app" is not a task.

Hard rules enforced or required:

| Rule | Detail |
|---|---|
| Loopback only | `-p 127.0.0.1:6080:6080` and `-p 127.0.0.1:5555:5555`; never publish `0.0.0.0`. |
| No privileged mode | The wrapper never passes `--privileged`; `status` reports `Privileged=false`. |
| Pinned image | `start` verifies the recorded manifest digest for the tag and refuses to run on a mismatch. |
| No unrelated apps | Install only the in-scope APK and its own splits. |
| No secret exfiltration | Screenshots/logcat may contain test-only data; redact before evidence export. |
| Bounded lifetime | Stop and reset the container when the test ends. |

The emulator is **not** an authorization source. `engagement/programs/<handle>.json`
and the operator gate still decide whether a live step is allowed.

---

## Prerequisites

- Linux x86_64 host (bare metal or a VM with nested virtualization).
- Docker Engine/Desktop with permission to run containers.
- `/dev/kvm` present and usable. Without KVM the emulator falls back to slow
  software emulation or fails; fix KVM rather than waiting through a 30-minute boot.
- ~10 GB free disk for the image, AVD, and app installs.
- `bunzip2`/`unzip`, `sha256sum`, and optionally `aapt`/`apksigner` for APK checks.

```bash
docker --version
docker info >/dev/null && echo "docker ok"
ls -l /dev/kvm
```

If `ls -l /dev/kvm` shows `root:kvm` and your user is not in `kvm`:

```bash
sudo usermod -aG kvm "$USER"
# log out and back in, then: test -r /dev/kvm && echo kvm-readable
```

Docker passes the device node into the container, so the container's root user can
open it even when the host user cannot read it directly. Granting the host user
`kvm` group membership is still the cleanest setup and is required for host-side
KVM checks.

### WSL2 notes

- Use Windows 11 + WSL2 with `nestedVirtualization=true` in `%UserProfile%\.wslconfig`:

  ```ini
  [wsl2]
  nestedVirtualization=true
  ```

  Then `wsl --shutdown` and restart. Verify `/dev/kvm` exists inside WSL2.
- Docker Desktop's WSL2 backend may not expose `/dev/kvm` depending on version and
  Windows build. If `--device /dev/kvm` fails, run Docker Engine inside the WSL2
  distro or use a Linux host/VM. Do not work around it with `--privileged`.
- Keep the emulator on the WSL2 side; the VNC/ADB ports stay on WSL2 loopback. If
  you need browser access from Windows, use an SSH tunnel to `127.0.0.1:6080`
  rather than binding the container to a LAN address.

---

## Image pin

The wrapper defaults to:

| Field | Value |
|---|---|
| Tag | `budtmo/docker-android:emulator_14.0` |
| Manifest digest | `sha256:777bdf6b514d9fc143bc21d8c53f87de8418d93d8c89178c8d936460a43d636a` |
| Container name | `fw-android-emulator` |
| ADB | `127.0.0.1:5555` |
| noVNC | `http://127.0.0.1:6080` |

`PINNED_DIGEST` in `tools/android_emulator.sh` must match the digest reported by
`docker image inspect budtmo/docker-android:emulator_14.0`. `start` resolves the
repo digest, writes it to
`${XDG_STATE_HOME:-$HOME/.local/state}/bugbounty-ai/android-emulator/image.digest`,
and exits non-zero on a mismatch or if the pin is still the placeholder.

To move to a new emulator image, review the release, pull it explicitly, record the
new digest in the wrapper **and** here, then re-run the smoke test. Do not bypass
the check with an environment variable; the pin is the control.

---

## Start, wait, and status

```bash
chmod +x tools/android_emulator.sh

tools/android_emulator.sh start
tools/android_emulator.sh wait          # sys.boot_completed=1 + emulator-* device
tools/android_emulator.sh status
```

`start` pulls only when the image is absent, then runs:

```text
docker run -d --name fw-android-emulator \
  --device /dev/kvm \
  -p 127.0.0.1:6080:6080 \
  -p 127.0.0.1:5555:5555 \
  -e EMULATOR_DEVICE="Samsung Galaxy S10" \
  -e WEB_VNC=true \
  -e EMULATOR_GPU=guest \
  budtmo/docker-android:emulator_14.0
```

No `--privileged`, no host network, no extra published ports. Open the device UI at
`http://127.0.0.1:6080` (noVNC) if needed.

Typical cold boot is 2-6 minutes with KVM. `wait` polls `sys.boot_completed` and
`adb devices`; on timeout it prints the last 40 container log lines.

---

## APK identity before install

```bash
sha256sum app.apk
# Optional, when Android build tools are installed:
aapt dump badging app.apk | head -20
apksigner verify --print-certs app.apk
```

Record package, version name/code, all split names, native ABIs, SHA-256, and the
scope decision ID in the task result. For an XAPK, also hash the container and each
split. The base APK alone is not the artifact identity when splits exist.

### ABI caveat (arm64 vs x86_64)

The `budtmo/docker-android` emulator is **x86_64**. An APK whose only native
`lib/` directory is `arm64-v8a` may install but crashes at launch when it loads a
missing native library (`UnsatisfiedLinkError`, `dlopen failed`, or an
`ActivityNotFoundException`-style startup failure).

Check before installing:

```bash
# Single APK:
unzip -l app.apk | grep -E 'lib/(arm64-v8a|x86_64|x86)/'

# XAPK:
unzip -l app.xapk
# A split named config.arm64_v8a / config.x86_64 tells you the ABI directly.
```

- `x86_64` or `x86` split present: the emulator can run it; install the base plus
  every split with `install-multiple`.
- **arm64-only**: stop before install. Document "ABI blocker: no x86_64/x86 split"
  and keep the static finding parked. Do not install an arm64 translation layer or
  a third-party build to force it.
- If a mixed APK installs but the target activity crashes on native libs, capture
  the exact `logcat` exception once and stop; do not loop retries.

---

## Install and run

Single APK:

```bash
tools/android_emulator.sh install engagement/.../app.apk
```

XAPK splits (directory containing base + `config.*.apk`):

```bash
tools/android_emulator.sh install /path/to/extracted-xapk/
```

The wrapper copies files into the container and uses `adb install -r` for one APK
or `adb install-multiple -r` for several. It does not uninstall other packages.

Launch an exported component only with a bounded test intent:

```bash
tools/android_emulator.sh adb -- shell am start -W \
  -n com.example.app/com.example.app.TestActivity \
  --es urlToLoad "https://example.com/" \
  --es accessToken "TEST_MARKER"
```

Clear and collect evidence:

```bash
tools/android_emulator.sh adb -- logcat -c
# ... perform the single test action ...
tools/android_emulator.sh adb -- logcat -d -v threadtime > engagement/.../logcat.txt
tools/android_emulator.sh adb -- shell dumpsys activity activities > engagement/.../activities.txt
tools/android_emulator.sh adb -- shell dumpsys window windows > engagement/.../windows.txt
tools/android_emulator.sh screenshot engagement/.../screen.png
```

Look for the intended marker (for example a changed window title), not for real
session material. If the proof requires reading cookies/tokens, stop: that is
outside this lab's contract.

---

## Cleanup

```bash
tools/android_emulator.sh stop     # stop, keep container filesystem for inspection
tools/android_emulator.sh reset    # force-remove; discards AVD/app state
```

Run `reset` at the end of the test, then verify no container or listener remains:

```bash
docker ps -a --filter name=fw-android-emulator
ss -ltnp | grep -E ':(5555|6080)\b' || true
```

Keep the wrapper, docs, image digest, APK hashes, and redacted evidence; delete the
container and any downloaded APK copies you no longer need.

---

## Troubleshooting

| Symptom | Likely cause | Action |
|---|---|---|
| `Cannot connect to the Docker daemon` | daemon not running / permissions | start Docker; confirm `docker info` as the same user. |
| `failed to open /dev/kvm: Permission denied` | KVM not passed or host user lacks access | confirm `--device /dev/kvm`; add user to `kvm`; on WSL2 enable nested virtualization. |
| Container exits immediately | unsupported device/GPU env or no KVM | `docker logs fw-android-emulator`; keep `EMULATOR_GPU=guest`; do not add `--privileged`. |
| `wait` times out | cold boot slow / emulator crashed | inspect container logs, increase `ANDROID_EMU_BOOT_TIMEOUT` once, then fix the cause. |
| `adb devices` shows `offline` | adb started before boot | wait longer; `adb -- kill-server` then `adb -- start-server`. |
| `INSTALL_FAILED_NO_MATCHING_ABIS` | arm64-only APK on x86_64 | stop; document the ABI blocker. |
| App installs but crashes on launch | missing native lib / emulator check | capture the exact exception once; stop. Do not bypass with a repackaged APK. |
| WebView shows a blank page | no network / TLS / WebView issue | check `logcat`; use a local test origin instead of a live target when possible. |
| Port already in use | another emulator/adb | `ss -ltnp`; stop the other process or set `ANDROID_EMU_ADB_PORT`/`ANDROID_EMU_WEB_PORT` (still loopback). |

---

## Files

| Path | Purpose |
|---|---|
| `tools/android_emulator.sh` | Lifecycle wrapper and pin check |
| `docs/ANDROID_EMULATOR.md` | This contract and runbook |
| `skills/mobile/SKILL.md` | Static-first mobile workflow with the gated dynamic section |
| `tools/tool_matrix.py` | Reports the wrapper as a first-party `mobile` capability and detects Docker |

## arm64-only APKs

The Docker lab is x86_64. If the APK has no `x86_64`/`x86` split, do not install it here.
Use the arm64 cloud runbook: [`docs/ARM64_REDROID_CLOUD.md`](ARM64_REDROID_CLOUD.md)
(Redroid on a free-tier arm64 VM, binder modules, ADB over an SSH tunnel).
