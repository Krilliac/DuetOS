#!/usr/bin/env bash
#
# usability-campaign.sh - run a phase of the DuetOS usability campaign at
# host-max parallelism. Wraps desktop-qmp-session.sh (which namespaces
# every per-run artifact by INSTANCE) so N guests run concurrently without
# collision. Verdict per guest = boot-log-analyze on its serial log.
#
# USAGE:
#   usability-campaign.sh capacity
#   usability-campaign.sh explore   APP[:ICONX:ICONY] [APP...]
#   usability-campaign.sh chaos     gui|pe|syscall|resource [SECS]
#   usability-campaign.sh maxchaos  [SECS]     # all vectors at once, MAX_VMS guests
#   usability-campaign.sh extreme   [SECS]     # maxchaos + SMP8 + mem pressure
#
# ENV: DUETOS_PRESET (x86_64-debug)  PER_GUEST_MIB (1024)
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DRV="${SCRIPT_DIR}/drivers"
SESSION="${SCRIPT_DIR}/desktop-qmp-session.sh"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
readonly SCRIPT_DIR DRV SESSION REPO_ROOT
PER_GUEST_MIB="${PER_GUEST_MIB:-1024}"

capacity() {
  local nproc free max
  nproc=$(nproc); free=$(free -m | awk '/^Mem:/{print $7}')
  max=$(( nproc-2 < free/PER_GUEST_MIB ? nproc-2 : free/PER_GUEST_MIB ))
  (( max < 1 )) && max=1
  echo "$max"
}

PRESET="${DUETOS_PRESET:-x86_64-debug}"
BUILD_DIR="${DUETOS_BUILD_DIR:-${REPO_ROOT}/build/${PRESET}}"
# desktop-qmp-session.sh writes the serial log to build/<preset>/sess-<INSTANCE>.serial.log
SERIAL_FOR() { echo "${BUILD_DIR}/sess-${1}.serial.log"; }

run_one() {  # INSTANCE DRIVER  [extra env already exported]
  local inst="$1" drv="$2" session_rc=0 analyze_rc=0
  bash "${SESSION}" "${inst}" "${drv}" >"/tmp/uc-${inst}.out" 2>&1 || session_rc=$?
  bash "${SCRIPT_DIR}/boot-log-analyze.sh" "$(SERIAL_FOR "${inst}")" \
    >"/tmp/uc-${inst}.verdict" 2>&1 || analyze_rc=$?
  echo "${inst} session_rc=${session_rc} analyze_rc=${analyze_rc} -> /tmp/uc-${inst}.verdict"
  (( session_rc == 0 && analyze_rc == 0 ))
}

wait_all_jobs() {
  local pid fail=0
  for pid in "$@"; do
    wait "${pid}" || fail=1
  done
  return "${fail}"
}

cmd="${1:?usage: see header}"; shift || true
case "$cmd" in
  capacity) capacity ;;
  explore)
    pids=()
    for spec in "$@"; do
      IFS=: read -r app ix iy <<<"$spec"
      if [[ -n "${ix:-}" && -n "${iy:-}" ]]; then
        launch_mode="${EXPLORE_LAUNCH:-icon}"
      else
        launch_mode="${EXPLORE_LAUNCH:-startmenu}"
      fi
      EXPLORE_APP="$app" EXPLORE_LAUNCH="${launch_mode}" \
        EXPLORE_ICON_X="${ix:-158}" EXPLORE_ICON_Y="${iy:-158}" \
        EXPLORE_SHOT_DIR="$(pwd)/docs/usability/screenshots/${app}" \
        run_one "exp-${app}" "${DRV}/explore-app-driver.py" &
      pids+=("$!")
      while (( $(jobs -r | wc -l) >= $(capacity) )); do sleep 0.5; done
    done
    wait_all_jobs "${pids[@]}" ;;
  chaos)
    vector="${1:?gui|pe|syscall|resource}"; secs="${2:-75}"
    case "$vector" in
      gui)      drv="${DRV}/chaos-gui-driver.py"; mode="gui" ;;
      pe)       drv="${DRV}/chaos-pe-driver.py"; mode="pe" ;;
      syscall)  drv="${DRV}/chaos-syscall-driver.py"; mode="syscall" ;;
      resource) drv="${DRV}/chaos-syscall-driver.py"; mode="resource" ;;
      *) echo "unknown vector $vector" >&2; exit 2 ;;
    esac
    CHAOS_MODE="${mode}" CHAOS_SECS="$secs" run_one "chaos-${vector}" "$drv" ;;
  maxchaos)
    secs="${1:-90}"
    pids=()
    for v in gui pe syscall resource; do
      drv="${DRV}/chaos-${v}-driver.py"; [[ -f "$drv" ]] || drv="${DRV}/chaos-syscall-driver.py"
      CHAOS_MODE="$v" CHAOS_SECS="$secs" run_one "max-${v}" "$drv" &
      pids+=("$!")
      while (( $(jobs -r | wc -l) >= $(capacity) )); do sleep 0.5; done
    done
    wait_all_jobs "${pids[@]}" ;;
  extreme)
    secs="${1:-120}"
    # Requires the DUETOS_SMP pass-through added to desktop-qmp-session.sh
    # in Task T-5 Step 4a (the stock script launches single-CPU).
    export DUETOS_SMP="${DUETOS_SMP:-8}"
    "${0}" maxchaos "$secs" ;;
  *) echo "unknown command $cmd" >&2; exit 2 ;;
esac
