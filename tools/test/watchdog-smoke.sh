#!/usr/bin/env bash
# tools/test/watchdog-smoke.sh
#
# Prove that the hardware watchdog resets a machine that stopped working, and
# leaves a working one alone.
#
#   hang     boot with watchdog_test=hang: every CPU stops with interrupts off
#            and the kernel's own lockup detectors are switched off first.
#            With watchdog=1 the chipset must reset the VM 60 to 80 s later.
#   panic    watchdog_test=panic: the kernel panics. The timer is held while
#            the dump is written to the crash-dump partition of the NVMe disk,
#            and must reset the VM 60 to 80 s after the panic's last line.
#            Without this a kernel that notices its own hang would stay halted
#            for good, and an A/B slot never fall back.
#   spin     watchdog_test=spin on one CPU: it stops taking interrupts and the
#            lockup detectors stay on. With a PMU the NMI watchdog panics
#            first (then as `panic`); without one, as in QEMU without KVM,
#            this is a plain hang. Either way the VM must be reset.
#   off      the same hang without watchdog=1: the VM must still be hung after
#            WD_HUNG_SECS. This is the default and what every boot did before.
#   control  watchdog=1 and no hang: no reset during WD_CONTROL_SECS.
#   load     like control, with `stress=mix` keeping the CPUs and memory busy
#            for the whole time.
#
# A panic nobody asked for is a FAIL in `hang`, `off`, `control` and `load`,
# also when the VM is still there at the end: its reset would come 64 s after
# the dump.
#
# A guest reset ends QEMU here: run.sh passes -no-reboot, and this script undoes
# its -no-shutdown, which would leave a reset VM paused and looking hung.
#
# The VM never outlives the run: the script ends it when it exits or is
# signalled, and QEMU itself runs under a time limit (run.sh, DUETOS_TIMEOUT)
# longer than every wait below, for the case that the script is killed
# outright. Check after a cut-off run: pgrep -af 'watchdog-smoke|qemu-system'
#
# Usage:   tools/test/watchdog-smoke.sh [hang|panic|spin|off|control|load] [tco|i6300esb]
#          (default: hang tco, which is what CI runs)
# Env:     DUETOS_PRESET     build preset to boot (default x86_64-debug)
#          WD_BOOT_TIMEOUT   secs until the watchdog line appears (default 240)
#          WD_HUNG_SECS      secs a hung VM is watched in `off` (default 120)
#          WD_CONTROL_SECS   secs of running in `control` and `load` (default 600)
#          WD_RESET_MIN_SECS a reset before this many secs is a FAIL (default 58)
#          WD_RESET_MAX_SECS no reset after this many secs is a FAIL (default 80;
#                            spin 200: lockup detection and a dump come first)
# Exit:    0 PASS, 1 FAIL, 2 setup problem.
# Quick analysis:  grep -n '\[watchdog\]' <log>

set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
MODE="${1:-hang}"
TIMER="${2:-tco}"
PRESET="${DUETOS_PRESET:-x86_64-debug}"
ISO="${REPO_ROOT}/build/${PRESET}/duetos.iso"
BOOT_TIMEOUT="${WD_BOOT_TIMEOUT:-240}"
HUNG_SECS="${WD_HUNG_SECS:-120}"
CONTROL_SECS="${WD_CONTROL_SECS:-600}"
RESET_MIN="${WD_RESET_MIN_SECS:-58}"
RESET_MAX="${WD_RESET_MAX_SECS:-$([[ "${MODE}" == "spin" ]] && echo 200 || echo 80)}"

say() { echo "[watchdog-smoke] $*"; }
[[ -f "${ISO}" ]] || { say "build preset ${PRESET} first (${ISO} missing)" >&2; exit 2; }
case "${TIMER}" in
    tco) qemu_args=(-global ICH9-LPC.noreboot=false); armed="[watchdog] armed ich9-tco" ;;
    i6300esb) qemu_args=(-device i6300esb); armed="[watchdog] armed i6300esb" ;;
    *) say "unknown timer '${TIMER}'" >&2; exit 2 ;;
esac
qemu_args+=(-action shutdown=poweroff)
case "${MODE}" in
    hang) cmdline="watchdog=1 watchdog_test=hang" ;;
    panic) cmdline="watchdog=1 watchdog_test=panic"; export DUETOS_NVME_CRASHDUMP=1 ;;
    # One CPU: any other one would go on running tasks and reloading the timer.
    spin) cmdline="watchdog=1 watchdog_test=spin"; export DUETOS_SMP=1 ;;
    off) cmdline="watchdog_test=hang" ;;
    control) cmdline="watchdog=1" ;;
    # The load outlasts the watched time, so it never ends early.
    load) cmdline="watchdog=1 stress=mix stress-workers=8 stress-mib=64 stress-secs=$((CONTROL_SECS + BOOT_TIMEOUT))" ;;
    *) say "usage: $0 [hang|panic|spin|off|control|load] [tco|i6300esb]" >&2; exit 2 ;;
esac

# Longest the script itself can take: up to three waits for a boot line, then
# the watched time. The margin keeps the limit from ever passing for a reset.
case "${MODE}" in
    hang | panic | spin) watched="${RESET_MAX}" ;;
    off) watched="${HUNG_SECS}" ;;
    *) watched="${CONTROL_SECS}" ;;
esac
VM_LIMIT=$((3 * BOOT_TIMEOUT + watched + 120))

LOG="$(mktemp "${TMPDIR:-/tmp}/watchdog-${MODE}-XXXX.log")"
VM=""
cleanup() { [[ -n "${VM}" ]] && kill "${VM}" 2>/dev/null; wait 2>/dev/null; }
trap cleanup EXIT
# Without these bash sits out a signal while a `sleep` runs in the foreground.
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
fail()
{
    say "FAIL (${MODE}, ${TIMER}): $*" >&2
    grep -nF "[watchdog]" "${LOG}" >&2
    tail -n 5 "${LOG}" >&2
    say "log: ${LOG}" >&2
    exit 1
}

DUETOS_PRESET="${PRESET}" DUETOS_EXTRA_CMDLINE="${cmdline}" DUETOS_TIMEOUT="${VM_LIMIT}" \
    "${REPO_ROOT}/tools/qemu/run.sh" "${ISO}" "${qemu_args[@]}" >"${LOG}" 2>&1 </dev/null &
VM=$!

# run.sh execs `timeout`, which runs QEMU and passes a signal on to it, so
# this pid lives exactly as long as the VM.
alive() { kill -0 "${VM}" 2>/dev/null; }
# The first lines of a kernel that goes down. Only one of them says "PANIC".
panicked() { grep -qaE '\[panic(-precis)?\]|CPU EXCEPTION|DOUBLE FAULT|\[wild-kernel-rip\]|PANIC' "${LOG}"; }
wait_for()
{
    local waited=0
    until grep -qaF -- "$1" "${LOG}"; do
        alive || fail "the VM ended before '$1'"
        ((waited < BOOT_TIMEOUT)) || fail "no '$1' after ${BOOT_TIMEOUT}s"
        sleep 1
        waited=$((waited + 1))
    done
}

[[ "${MODE}" == "off" ]] || wait_for "${armed}"
[[ "${MODE}" != "load" ]] || wait_for "[stress] start"
if [[ "${MODE}" == "control" || "${MODE}" == "load" ]]; then
    start=${SECONDS}
    while ((SECONDS - start < CONTROL_SECS)); do
        panicked && fail "the guest panicked"
        alive || fail "reset after $((SECONDS - start))s of running"
        sleep 2
    done
    panicked && fail "the guest panicked"
    alive || fail "reset after $((SECONDS - start))s of running"
    grep -qaF "[stress] done" "${LOG}" && fail "the load ended before the watched time did"
    say "PASS: ${TIMER} armed, no reset in ${CONTROL_SECS}s (${MODE})"
    exit 0
fi

case "${MODE}" in
    # The countdown starts when the dump is out and the screen is drawn.
    panic)
        wait_for "[watchdog] test panic"
        wait_for "[panic] CPU halted"
        sed -n '/\[watchdog\] test panic/,/\[panic\] CPU halted/p' "${LOG}" | grep -qaF "[minidump] disk persist OK" ||
            fail "the countdown starts without a dump on disk"
        ;;
    spin) wait_for "[watchdog] test spin" ;;
    *) wait_for "[watchdog] test hang" ;;
esac
start=${SECONDS}
limit=$([[ "${MODE}" == "off" ]] && echo "${HUNG_SECS}" || echo "${RESET_MAX}")
while alive && ((SECONDS - start < limit)); do sleep 1; done
took=$((SECONDS - start))
if [[ "${MODE}" == "off" ]]; then
    alive || fail "something ended the VM after ${took}s without the watchdog"
    panicked && fail "the guest panicked: the hang was not what was tested"
    say "PASS: without watchdog=1 the VM is still hung after ${took}s"
    exit 0
fi
alive && fail "still hung after ${took}s"
((took >= RESET_MIN)) || fail "reset after only ${took}s"
note=""
if panicked; then
    [[ "${MODE}" != "hang" ]] || fail "reset after ${took}s, but the guest panicked: the hang was not what was tested"
    note=" (after a panic)"
fi
say "PASS (${MODE}): ${TIMER} reset the VM after ${took}s${note}"
