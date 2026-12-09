#!/usr/bin/env bash
# Android emulator lifecycle wrapper for in-scope APK runtime checks.
#
# Uses the budtmo/docker-android emulator image, pinned by tag + manifest
# digest. Ports bind to 127.0.0.1 only and the container never runs
# --privileged. See docs/ANDROID_EMULATOR.md for the operating contract.
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CONTAINER_NAME="${ANDROID_EMU_CONTAINER:-fw-android-emulator}"
IMAGE_TAG="${ANDROID_EMU_IMAGE:-budtmo/docker-android:emulator_14.0}"
# Multi-arch manifest digest for budtmo/docker-android:emulator_14.0, recorded
# when the image was pinned. A tag is mutable; start verifies this digest and
# fails closed on a mismatch. Update both tag and digest together.
PINNED_DIGEST="sha256:777bdf6b514d9fc143bc21d8c53f87de8418d93d8c89178c8d936460a43d636a"
ANDROID_API="${ANDROID_EMU_API:-14.0}"
EMULATOR_DEVICE="${ANDROID_EMU_DEVICE:-Samsung Galaxy S10}"
ADB_PORT="${ANDROID_EMU_ADB_PORT:-5555}"
WEB_PORT="${ANDROID_EMU_WEB_PORT:-6080}"
BOOT_TIMEOUT="${ANDROID_EMU_BOOT_TIMEOUT:-600}"
STATE_DIR="${ANDROID_EMU_STATE_DIR:-${XDG_STATE_HOME:-$HOME/.local/state}/bugbounty-ai/android-emulator}"
DIGEST_FILE="$STATE_DIR/image.digest"
CONTAINER_FILE="$STATE_DIR/container.id"

log()  { printf '[android-emulator] %s\n' "$*" >&2; }
die()  { printf '[android-emulator] ERROR: %s\n' "$*" >&2; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || die "missing required command: $1"; }

docker_ok() {
  command -v docker >/dev/null 2>&1 || die "docker is not installed"
  docker info >/dev/null 2>&1 || die "cannot talk to the Docker daemon"
}

container_exists() {
  docker container inspect "$CONTAINER_NAME" >/dev/null 2>&1
}

container_running() {
  [ "$(docker inspect -f '{{.State.Running}}' "$CONTAINER_NAME" 2>/dev/null || echo false)" = "true" ]
}

image_digest() {
  # Prefer the repo digest recorded by the registry pull; this is the
  # manifest-list digest that can be used as budtmo/docker-android@sha256:...
  local digest
  digest="$(docker image inspect "$IMAGE_TAG" \
    --format '{{range .RepoDigests}}{{println .}}{{end}}' 2>/dev/null \
    | grep -E "^budtmo/docker-android@sha256:[0-9a-f]{64}$" | head -n1 | cut -d@ -f2 || true)"
  if [ -z "$digest" ]; then
    digest="$(docker image inspect "$IMAGE_TAG" --format '{{.Id}}' 2>/dev/null || true)"
  fi
  printf '%s' "$digest"
}

verify_pin() {
  [ "$PINNED_DIGEST" != "sha256:PENDING_PIN" ] \
    || die "image digest is not pinned yet; set PINNED_DIGEST in tools/android_emulator.sh after reviewing the pull"
  local actual
  actual="$(image_digest)"
  [ -n "$actual" ] || die "could not resolve a digest for $IMAGE_TAG"
  if [ "$actual" != "$PINNED_DIGEST" ]; then
    die "image digest mismatch for $IMAGE_TAG: expected $PINNED_DIGEST, got $actual (refusing to start)"
  fi
  mkdir -p "$STATE_DIR"
  chmod 700 "$STATE_DIR" 2>/dev/null || true
  printf '%s  %s\n' "$PINNED_DIGEST" "$IMAGE_TAG" > "$DIGEST_FILE"
  log "image pinned: $IMAGE_TAG @ $PINNED_DIGEST"
}

ensure_image() {
  if docker image inspect "$IMAGE_TAG" >/dev/null 2>&1; then
    return 0
  fi
  log "image absent; pulling $IMAGE_TAG (this can take several minutes)"
  docker pull "$IMAGE_TAG" >&2
}

start_container() {
  docker_ok
  ensure_image
  verify_pin

  if container_exists; then
    if container_running; then
      log "container $CONTAINER_NAME already running"
      return 0
    fi
    log "removing stopped container $CONTAINER_NAME"
    docker rm "$CONTAINER_NAME" >/dev/null
  fi

  log "starting $CONTAINER_NAME (localhost-only ports, no --privileged)"
  docker run -d \
    --name "$CONTAINER_NAME" \
    --device /dev/kvm \
    -p "127.0.0.1:${WEB_PORT}:6080" \
    -p "127.0.0.1:${ADB_PORT}:5555" \
    -e "EMULATOR_DEVICE=${EMULATOR_DEVICE}" \
    -e "WEB_VNC=true" \
    -e "EMULATOR_GPU=guest" \
    "$IMAGE_TAG" >/dev/null

  mkdir -p "$STATE_DIR"
  docker inspect -f '{{.Id}}' "$CONTAINER_NAME" > "$CONTAINER_FILE"
  chmod 600 "$CONTAINER_FILE" 2>/dev/null || true

  # Defensive checks: never privileged, never published beyond loopback.
  if [ "$(docker inspect -f '{{.HostConfig.Privileged}}' "$CONTAINER_NAME")" = "true" ]; then
    die "container unexpectedly reports Privileged=true; stopping"
  fi
  local bindings
  bindings="$(docker inspect -f '{{json .HostConfig.PortBindings}}' "$CONTAINER_NAME")"
  case "$bindings" in
    *'"HostIp":"0.0.0.0"'*|*'"HostIp":"::"'*) die "port binding is not loopback-only: $bindings" ;;
  esac
  log "container started: $CONTAINER_NAME"
}

wait_for_boot() {
  docker_ok
  container_running || die "container $CONTAINER_NAME is not running"
  local deadline=$((SECONDS + BOOT_TIMEOUT))
  log "waiting for emulator boot (timeout ${BOOT_TIMEOUT}s)"
  while [ "$SECONDS" -lt "$deadline" ]; do
    local boot devices
    boot="$(docker exec "$CONTAINER_NAME" adb shell getprop sys.boot_completed 2>/dev/null | tr -d '\r\n' || true)"
    devices="$(docker exec "$CONTAINER_NAME" adb devices 2>/dev/null | tr -d '\r' || true)"
    if [ "$boot" = "1" ] && printf '%s\n' "$devices" | grep -qE '^emulator-[0-9]+[[:space:]]+device$'; then
      log "emulator booted"
      printf '%s\n' "$devices"
      return 0
    fi
    sleep 5
  done
  docker logs --tail 40 "$CONTAINER_NAME" >&2 || true
  die "emulator did not boot within ${BOOT_TIMEOUT}s"
}

require_running() {
  docker_ok
  container_running || die "container $CONTAINER_NAME is not running (run: $0 start && $0 wait)"
}

adb_passthrough() {
  require_running
  [ "$#" -gt 0 ] || die "adb requires arguments, for example: $0 adb -- devices"
  if [ "$1" = "--" ]; then shift; fi
  docker exec -i "$CONTAINER_NAME" adb "$@"
}

install_apks() {
  [ "$#" -gt 0 ] || die "install requires an APK file or a directory of splits"
  require_running
  local input="$1"
  local files=()
  if [ -d "$input" ]; then
    while IFS= read -r -d '' f; do files+=("$f"); done < <(find "$input" -maxdepth 1 -type f -name '*.apk' -print0 | sort -z)
  elif [ -f "$input" ]; then
    files=("$input")
  else
    die "no such APK or directory: $input"
  fi
  [ "${#files[@]}" -gt 0 ] || die "no .apk files found in $input"

  local remote_dir="/tmp/fw-android-install-$$"
  docker exec "$CONTAINER_NAME" mkdir -p "$remote_dir"
  local remote_files=()
  local f base
  for f in "${files[@]}"; do
    base="$(basename "$f")"
    [ -s "$f" ] || die "empty APK: $f"
    docker cp "$f" "$CONTAINER_NAME:$remote_dir/$base" >/dev/null
    remote_files+=("$remote_dir/$base")
  done

  log "installing ${#remote_files[@]} APK(s) via adb"
  if [ "${#remote_files[@]}" -eq 1 ]; then
    docker exec "$CONTAINER_NAME" adb install -r "${remote_files[0]}"
  else
    docker exec "$CONTAINER_NAME" adb install-multiple -r "${remote_files[@]}"
  fi
  docker exec "$CONTAINER_NAME" rm -rf "$remote_dir" >/dev/null 2>&1 || true
}

screenshot() {
  [ "$#" -eq 1 ] || die "screenshot requires an output path"
  require_running
  local out="$1"
  mkdir -p "$(dirname "$out")"
  docker exec "$CONTAINER_NAME" adb exec-out screencap -p > "$out"
  [ -s "$out" ] || die "screenshot is empty: $out"
  if [ "$(head -c 8 "$out" | od -An -tx1 | tr -d ' \n')" != "89504e470d0a1a0a" ]; then
    die "screenshot is not a PNG: $out"
  fi
  log "screenshot: $out"
}

status() {
  docker_ok
  printf 'image_tag: %s\n' "$IMAGE_TAG"
  printf 'pinned_digest: %s\n' "$PINNED_DIGEST"
  printf 'actual_digest: %s\n' "$(image_digest || true)"
  if container_exists; then
    printf 'container: %s\n' "$CONTAINER_NAME"
    printf 'container_id: %s\n' "$(docker inspect -f '{{.Id}}' "$CONTAINER_NAME")"
    printf 'state: %s\n' "$(docker inspect -f '{{.State.Status}}' "$CONTAINER_NAME")"
    printf 'privileged: %s\n' "$(docker inspect -f '{{.HostConfig.Privileged}}' "$CONTAINER_NAME")"
    printf 'ports: %s\n' "$(docker inspect -f '{{json .HostConfig.PortBindings}}' "$CONTAINER_NAME")"
    if container_running; then
      printf 'boot_completed: %s\n' "$(docker exec "$CONTAINER_NAME" adb shell getprop sys.boot_completed 2>/dev/null | tr -d '\r\n' || echo unknown)"
      printf 'adb_devices:\n%s\n' "$(docker exec "$CONTAINER_NAME" adb devices 2>/dev/null | tr -d '\r' || echo unknown)"
    fi
  else
    printf 'container: %s (absent)\n' "$CONTAINER_NAME"
  fi
}

stop_container() {
  docker_ok
  if container_exists; then
    log "stopping $CONTAINER_NAME"
    docker stop "$CONTAINER_NAME" >/dev/null || true
  else
    log "container $CONTAINER_NAME is absent"
  fi
}

reset_container() {
  docker_ok
  if container_exists; then
    log "removing $CONTAINER_NAME (all emulator state is discarded)"
    docker rm -f "$CONTAINER_NAME" >/dev/null || true
  fi
  rm -f "$CONTAINER_FILE"
}

usage() {
  cat <<'EOF'
Usage: tools/android_emulator.sh <command> [args]

Commands:
  start                 Pull the pinned image if absent and start the container
  wait                  Wait for sys.boot_completed=1 and an adb device
  adb -- <args...>      Run adb inside the container (example: adb -- devices)
  install <apk|dir>     Install one APK or all splits in a directory (install-multiple)
  screenshot <path>     Capture a PNG screenshot via adb exec-out screencap -p
  status                Show image digest, container state, boot and adb status
  shell                 Interactive shell inside the container
  stop                  Stop the container, preserving its filesystem
  reset                 Force-remove the container and discard emulator state

Environment overrides:
  ANDROID_EMU_CONTAINER, ANDROID_EMU_IMAGE, ANDROID_EMU_DEVICE,
  ANDROID_EMU_ADB_PORT, ANDROID_EMU_WEB_PORT, ANDROID_EMU_BOOT_TIMEOUT,
  ANDROID_EMU_STATE_DIR

Ports are published on 127.0.0.1 only. The container is never privileged.
EOF
}

cmd="${1:-}"
[ "$#" -gt 0 ] && shift || true
case "$cmd" in
  start)      start_container ;;
  wait)       wait_for_boot ;;
  adb)        adb_passthrough "$@" ;;
  install)    install_apks "$@" ;;
  screenshot) screenshot "$@" ;;
  status)     status ;;
  shell)      require_running; docker exec -it "$CONTAINER_NAME" bash ;;
  stop)       stop_container ;;
  reset)      reset_container ;;
  ""|-h|--help|help) usage ;;
  *)          usage; die "unknown command: $cmd" ;;
esac
