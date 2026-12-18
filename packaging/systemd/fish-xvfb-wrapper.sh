#!/usr/bin/env bash
# Wrapper to run Fish headless Electron runtime under a private Xvfb display
# with ordered SIGTERM shutdown (waits for Fish graceful teardown & RAM
# zeroization BEFORE stopping Xvfb to prevent fatal Xlib _XIOError).

set -euo pipefail

XVFB_PID=""
FISH_PID=""
SHUTTING_DOWN=0
WRAPPER_TMPDIR=""

cleanup_tmpdir() {
  if [ -n "${WRAPPER_TMPDIR}" ] && [ -d "${WRAPPER_TMPDIR}" ]; then
    rm -rf "${WRAPPER_TMPDIR}"
  fi
}

stop_xvfb() {
  if [ -n "${XVFB_PID}" ] && kill -0 "${XVFB_PID}" 2>/dev/null; then
    kill -TERM "${XVFB_PID}" 2>/dev/null || true
    wait "${XVFB_PID}" 2>/dev/null || true
  fi
  XVFB_PID=""
}

shutdown_handler() {
  local sig="$1"
  if [ "${SHUTTING_DOWN}" -eq 1 ]; then
    return
  fi
  SHUTTING_DOWN=1

  local fish_exit=0
  if [ -n "${FISH_PID}" ] && kill -0 "${FISH_PID}" 2>/dev/null; then
    echo "[fish-xvfb-wrapper] Received ${sig}; forwarding SIGTERM to fish-runtime (PID ${FISH_PID})..." >&2
    kill -TERM "${FISH_PID}" 2>/dev/null || true
    # Wait for fish-runtime to finish graceful exit and RAM zeroization BEFORE stopping Xvfb.
    wait "${FISH_PID}" || fish_exit=$?
  fi
  FISH_PID=""

  stop_xvfb
  cleanup_tmpdir
  exit "${fish_exit}"
}

trap 'shutdown_handler SIGTERM' TERM
trap 'shutdown_handler SIGINT' INT
trap 'stop_xvfb; cleanup_tmpdir' EXIT

if ! command -v Xvfb >/dev/null 2>&1; then
  echo "[fish-xvfb-wrapper] ERROR: Xvfb binary not found in PATH." >&2
  exit 127
fi

# Resolve fish-runtime binary across .deb (/opt/Fish), Arch (/opt/fish-runtime), and PATH.
FISH_BIN=""
if [ -n "${FISH_RUNTIME_BIN:-}" ]; then
  if [ -x "${FISH_RUNTIME_BIN}" ]; then
    FISH_BIN="${FISH_RUNTIME_BIN}"
  else
    echo "[fish-xvfb-wrapper] ERROR: FISH_RUNTIME_BIN is not executable: ${FISH_RUNTIME_BIN}" >&2
    exit 127
  fi
elif [ -x "/opt/Fish/fish-runtime" ]; then
  FISH_BIN="/opt/Fish/fish-runtime"
elif [ -x "/opt/fish-runtime/fish-runtime" ]; then
  FISH_BIN="/opt/fish-runtime/fish-runtime"
elif command -v fish-runtime >/dev/null 2>&1; then
  FISH_BIN="$(command -v fish-runtime)"
else
  echo "[fish-xvfb-wrapper] ERROR: fish-runtime binary not found (/opt/Fish/fish-runtime, /opt/fish-runtime/fish-runtime, or PATH)." >&2
  exit 127
fi

# Preflight /dev/shm free-space check (warn if < 512 MiB = 524288 KiB).
if [ -d "/dev/shm" ]; then
  SHM_AVAIL_KB="$(df -Pk /dev/shm 2>/dev/null | awk 'NR==2 {print $4}')"
  if [[ "${SHM_AVAIL_KB}" =~ ^[0-9]+$ ]] && [ "${SHM_AVAIL_KB}" -lt 524288 ]; then
    SHM_AVAIL_MIB=$((SHM_AVAIL_KB / 1024))
    echo "[fish-xvfb-wrapper] WARNING: /dev/shm has only ${SHM_AVAIL_MIB} MiB free (< 512 MiB recommended); Chromium tabs may crash under load." >&2
  fi
fi

# Allocate a race-free virtual X11 display dynamically via Xvfb -displayfd.
WRAPPER_TMPDIR="$(mktemp -d "${TMPDIR:-/tmp}/fish-xvfb.XXXXXX")"
chmod 700 "${WRAPPER_TMPDIR}"
DISPLAY_FIFO="${WRAPPER_TMPDIR}/display.fifo"
mkfifo "${DISPLAY_FIFO}"
exec 3<>"${DISPLAY_FIFO}"

Xvfb -displayfd 3 -screen 0 1920x1080x24 -nolisten tcp -ac +extension GLX +render -noreset &
XVFB_PID=$!

DISPLAY_NUM=""
for _ in $(seq 1 15); do
  if read -r -t 1 DISPLAY_NUM <&3; then
    break
  fi
  if ! kill -0 "${XVFB_PID}" 2>/dev/null; then
    exec 3>&-
    echo "[fish-xvfb-wrapper] ERROR: Xvfb exited prematurely before reporting a display number." >&2
    wait "${XVFB_PID}" || true
    XVFB_PID=""
    exit 1
  fi
done
exec 3>&-

if ! [[ "${DISPLAY_NUM}" =~ ^[0-9]+$ ]]; then
  echo "[fish-xvfb-wrapper] ERROR: Timed out waiting for Xvfb display allocation." >&2
  exit 1
fi

export DISPLAY=":${DISPLAY_NUM}"

"${FISH_BIN}" \
  --ozone-platform=x11 \
  --use-gl=angle \
  --use-angle=swiftshader \
  --enable-unsafe-swiftshader \
  "$@" &
FISH_PID=$!

FISH_EXIT=0
wait "${FISH_PID}" || FISH_EXIT=$?
FISH_PID=""

stop_xvfb
cleanup_tmpdir
exit "${FISH_EXIT}"
