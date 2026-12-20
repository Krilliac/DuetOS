#!/usr/bin/env bash
# Loop a boot-smoke profile until it fails (--until fail) or passes (--until pass),
# keep that run's serial log, and print its tail.
#
# usage: smoke-repro-loop.sh --until fail|pass [profile=bringup] [max=20]
#
# Env:
#   DUETOS_PRESET   build preset under build/ (default x86_64-debug)
#   DUETOS_LOG_DIR  where the kept log goes (default ${TMPDIR:-/tmp})
#   DUETOS_TIMEOUT  per-attempt smoke timeout in seconds (default 120)
#
# The kept log is $DUETOS_LOG_DIR/<profile>-<until>.log. Exit 0 when the wanted
# outcome was seen, 1 when it was not seen in <max> attempts, 2 on bad usage,
# 3 when the smoke was SKIPPED (profile-boot-smoke.sh rc 2: missing run.sh, qemu or python).
set -euo pipefail

usage() {
  echo "usage: smoke-repro-loop.sh --until fail|pass [profile=bringup] [max=20]" >&2
  exit 2
}

[[ "${1:-}" == "--until" ]] || usage
UNTIL="${2:-}"
[[ "$UNTIL" == "fail" || "$UNTIL" == "pass" ]] || usage
PROFILE="${3:-bringup}"
MAX="${4:-20}"
[[ "$MAX" =~ ^[1-9][0-9]*$ ]] || usage

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PRESET="${DUETOS_PRESET:-x86_64-debug}"
LOG_DIR="${DUETOS_LOG_DIR:-${TMPDIR:-/tmp}}"
BUILD_DIR="$REPO_ROOT/build/$PRESET"
KEPT="$LOG_DIR/$PROFILE-$UNTIL.log"
STDOUT_LOG="$LOG_DIR/$PROFILE-profile-stdout.log"
mkdir -p "$LOG_DIR"

rm -f "$KEPT"
for i in $(seq 1 "$MAX"); do
  echo "=== attempt ${i}/${MAX} ===" >&2
  rc=0
  DUETOS_TIMEOUT="${DUETOS_TIMEOUT:-120}" \
    "$REPO_ROOT/tools/test/profile-boot-smoke.sh" "$PROFILE" "$BUILD_DIR" >"$STDOUT_LOG" 2>&1 || rc=$?
  if [[ $rc -eq 2 ]]; then
    # profile-boot-smoke.sh exits 2 for an environment SKIP (no run.sh, qemu or
    # python). A skip is neither a pass nor a failure: stop, do not loop.
    echo "  SKIP rc=2 (environment prerequisite missing)" >&2
    tail -20 "$STDOUT_LOG" >&2 || true
    exit 3
  fi
  outcome=pass
  [[ $rc -eq 0 ]] || outcome=fail
  echo "  ${outcome^^} rc=${rc}" >&2
  if [[ "$outcome" == "$UNTIL" ]]; then
    echo "--- profile-stdout tail ---"
    tail -20 "$STDOUT_LOG" || true
    if cp -f "$BUILD_DIR/smoke-$PROFILE.log" "$KEPT" 2>/dev/null; then
      echo "--- smoke log tail (60 lines) ---"
      tail -60 "$KEPT" || true
      echo "(full log: $KEPT)"
    else
      echo "(no serial log at $BUILD_DIR/smoke-$PROFILE.log; nothing kept)"
    fi
    exit 0
  fi
done
echo "No ${UNTIL} in ${MAX} attempts" >&2
exit 1
