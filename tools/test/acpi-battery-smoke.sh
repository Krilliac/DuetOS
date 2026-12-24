#!/usr/bin/env bash
# tools/test/acpi-battery-smoke.sh
#
# Prove that laptop power events reach the user. QEMU has no battery, charger,
# lid or control-method power button, so gen-power-ssdt.py builds a table that
# defines them and issues the Notify() calls real firmware would:
#
#   BAT0 at 5 % discharging    -> low-battery notification
#   Notify(LID0) lid closed    -> display off (no session to lock), then on again
#   Notify(PWR0) button press  -> orderly ACPI power-off
#
# It also checks that ACPI is sampled by time: the button is pressed at sample
# number AB_BUTTON_AT, and one sample per 2 s poll must take that long. Before
# the snapshot cache every taskbar repaint took a sample too.
#
# Usage:   tools/test/acpi-battery-smoke.sh
# Env:     DUETOS_PRESET     build preset to boot (default x86_64-debug)
#          AB_BOOT_TIMEOUT   secs to reach "All subsystems online" (default 180)
#          AB_BUTTON_AT      battery sample that presses the button (default 40)
#          AB_WAIT_SCALE     multiplies every wait after boot (default 1). A VM
#                            without KVM on a busy host takes 12 s and more
#                            for one 2 s poll.
#          AB_LOG            guest log path (default: mktemp)
# Exit:    0 PASS, 1 FAIL, 2 setup problem.
# Quick analysis:
#   grep -nE '\[env/(power|sci)\]|env/power|\[power\]' "$AB_LOG"

set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PRESET="${DUETOS_PRESET:-x86_64-debug}"
BOOT_TIMEOUT="${AB_BOOT_TIMEOUT:-180}"
BUTTON_AT="${AB_BUTTON_AT:-40}"
SCALE="${AB_WAIT_SCALE:-1}"
LOG="${AB_LOG:-$(mktemp "${TMPDIR:-/tmp}/acpi-battery-XXXX.log")}"
TABLE="$(mktemp "${TMPDIR:-/tmp}/acpi-battery-XXXX.aml")"
GUEST_PID=""

cleanup()
{
    if [[ -n "${GUEST_PID}" ]]; then
        pkill -TERM -P "${GUEST_PID}" 2>/dev/null || true
        kill -TERM "${GUEST_PID}" 2>/dev/null || true
    fi
    rm -f -- "${TABLE}"
}
trap cleanup EXIT

say() { echo "[acpi-battery-smoke] $*"; }
fail()
{
    echo "[acpi-battery-smoke] FAIL: $*" >&2
    grep -aE '\[env|env/power|\[power\]|\[shutdown\]|PANIC' "${LOG}" >&2 2>/dev/null | tail -n 25
    echo "[acpi-battery-smoke] log: ${LOG}" >&2
    exit 1
}

[[ -f "${REPO_ROOT}/build/${PRESET}/duetos.iso" ]] || { say "error: build preset ${PRESET} first" >&2; exit 2; }
python3 "${REPO_ROOT}/tools/test/gen-power-ssdt.py" "${TABLE}" --percent 5 \
    --lid-close-at "$((BUTTON_AT - 15))" --lid-open-at "$((BUTTON_AT - 8))" --button-at "${BUTTON_AT}" || exit 2

say "booting ${PRESET} (log: ${LOG})"
env DUETOS_PRESET="${PRESET}" DUETOS_AUTOLOGIN=1 DUETOS_TIMEOUT="$((BOOT_TIMEOUT + (BUTTON_AT * 4 + 60) * SCALE))" \
    "${REPO_ROOT}/tools/qemu/run.sh" -acpitable "file=${TABLE}" >"${LOG}" 2>&1 </dev/null &
GUEST_PID=$!

wait_for() # text, seconds
{
    local waited=0
    until grep -aqF -- "$1" "${LOG}" 2>/dev/null; do
        grep -aqE 'PANIC|TRIPLE|kernel oops' "${LOG}" 2>/dev/null && fail "panic while waiting for: $1"
        kill -0 "${GUEST_PID}" 2>/dev/null || fail "guest exited before: $1"
        ((waited >= $2)) && fail "not seen in $2 s: $1"
        sleep 1
        waited=$((waited + 1))
    done
}

wait_for "acpi=live" "${BOOT_TIMEOUT}"
start="$(date +%s)"
wait_for "All subsystems online" "${BOOT_TIMEOUT}"
wait_for "critical battery shown to the user" "$((30 * SCALE))"
# autologin=1 has no session to lock; the kernel must say so.
wait_for "[env/power] lid closed -> not locked, nobody signed in" "$((BUTTON_AT * 4 * SCALE))"
wait_for "[env/power] lid closed -> display off" "$((10 * SCALE))"
wait_for "[env/power] lid open or input -> display on" "$((60 * SCALE))"
wait_for "[env/sci] control-method power button -> ACPI shutdown" "$((60 * SCALE))"
elapsed=$(($(date +%s) - start))
wait_for "[shutdown] prepare done" "$((60 * SCALE))"
# One sample per 2 s poll, plus at most one per accepted event.
((elapsed >= BUTTON_AT * 3 / 2)) || fail "${BUTTON_AT} battery samples in only ${elapsed}s: something other than the poll samples ACPI"

say "PASS: notification, lid and power button acted on; ${BUTTON_AT} battery samples took ${elapsed}s"
