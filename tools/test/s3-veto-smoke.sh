#!/usr/bin/env bash
#
# tools/test/s3-veto-smoke.sh
#
# Negative S3 run: a guest with controllers that have no S3 restore path
# (QEMU's xHCI and display adapter) must REFUSE to suspend and name the
# refuser, instead of sleeping and waking with dead USB and a blank screen.
#
# WHY THIS EXISTS
#   s3-cycle-smoke.sh proves the suspend / resume mechanics, but its live
#   cycle runs before PowerSuspendVetoUnmanagedDevices registers the
#   S3-only vetoes (kernel/power/suspend_vetoes.cpp), so it cannot see
#   them. Host tests prove the gate refuses on a veto, but not that the
#   boot-time PCI scan registers one for the devices really present.
#   `s3test=veto` makes the kernel attempt one S3 right after that scan.
#
# WHAT IT CHECKS
#   1. `[suspend] S3 veto: xhci` and `[suspend] S3 veto: display` are each
#      logged exactly once (one veto per device kind)
#   2. `[suspend-selftest] post-veto outcome=device-refused refuser=<name>`
#      with a real refuser name (not `none`)
#   3. `[suspend] entering S3` never appears (the machine did not sleep)
#   4. no panic / triple fault
#
# USAGE
#   tools/test/s3-veto-smoke.sh
#
# ENV
#   DUETOS_PRESET     build preset to boot          (default x86_64-debug)
#   S3V_BOOT_TIMEOUT  seconds to reach the attempt  (default 180)
#   S3V_LOG           guest log path                (default mktemp)
#
# EXIT
#   0 refusal proven, 1 a check failed, 2 setup problem

set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
source "${REPO_ROOT}/tools/test/guest-log.sh"
PRESET="${DUETOS_PRESET:-x86_64-debug}"
BUILD_DIR="${REPO_ROOT}/build/${PRESET}"
BOOT_TIMEOUT="${S3V_BOOT_TIMEOUT:-180}"
LOG="${S3V_LOG:-$(mktemp "${TMPDIR:-/tmp}/s3-veto-XXXX.log")}"

if [[ ! -f "${BUILD_DIR}/duetos.iso" ]]; then
    echo "[s3-veto-smoke] error: no ISO at ${BUILD_DIR}/duetos.iso; build preset ${PRESET} first" >&2
    exit 2
fi

GUEST_PGID=""
cleanup()
{
    local self_pgid
    self_pgid="$(ps -o pgid= $$ 2>/dev/null | tr -d ' ')"
    if [[ -n "${GUEST_PGID}" && "${GUEST_PGID}" != "${self_pgid}" ]]; then
        kill -TERM "-${GUEST_PGID}" 2>/dev/null || true
        sleep 1
        kill -KILL "-${GUEST_PGID}" 2>/dev/null || true
    elif [[ -n "${GUEST_PID:-}" ]]; then
        # Never signal our own process group (it would kill this script and
        # the CI step shell); fall back to the guest pid alone.
        kill -TERM "${GUEST_PID}" 2>/dev/null || true
        sleep 1
        kill -KILL "${GUEST_PID}" 2>/dev/null || true
    fi
}
trap cleanup EXIT

say() { echo "[s3-veto-smoke] $*"; }
fail()
{
    echo "[s3-veto-smoke] FAIL: $*" >&2
    echo "---- suspend lines ----" >&2
    grep -nE '\[suspend(-selftest)?\]' "${LOG}" >&2 2>/dev/null | tail -n 20
    echo "[s3-veto-smoke] log: ${LOG}" >&2
    exit 1
}

# QEMU only emits `\_S3` when the ICH9 LPC bridge advertises it; pin it so
# the refusal comes from the vetoes, not from a firmware with no S3.
say "booting ${PRESET} with s3test=veto (log: ${LOG})"
setsid env DUETOS_PRESET="${PRESET}" DUETOS_EXTRA_CMDLINE="s3test=veto" \
    DUETOS_TIMEOUT="$((BOOT_TIMEOUT + 30))" \
    "${REPO_ROOT}/tools/qemu/run.sh" -global ICH9-LPC.disable_s3=0 >"${LOG}" 2>&1 &
GUEST_PID=$!
# setsid may not have called setsid() yet: wait (up to ~5 s) until the guest is
# its own group leader, otherwise ps reports OUR pgid and cleanup would kill us.
for _ in $(seq 1 50); do
    pgid_now="$(ps -o pgid= "${GUEST_PID}" 2>/dev/null | tr -d ' ')"
    [[ "${pgid_now}" == "${GUEST_PID}" ]] && { GUEST_PGID="${pgid_now}"; break; }
    sleep 0.1
done
[[ -n "${GUEST_PGID}" ]] || fail "guest did not become its own process group leader within 5s"

has() { grep -aqF -- "$1" "${LOG}" 2>/dev/null; }
paniced() { grep -aqE '\[panic-precis|CPU EXCEPTION|DOUBLE FAULT|wild-kernel-rip|PANIC|TRIPLE|kernel oops' "${LOG}" 2>/dev/null; }

waited=0
until result="$(finished_line "${LOG}" "[suspend-selftest] post-veto outcome=")"; do
    paniced && fail "panic / triple fault before the post-veto S3 attempt"
    has "[suspend] entering S3" && fail "the guest entered S3 with unmanaged controllers present"
    kill -0 "${GUEST_PID}" 2>/dev/null || fail "guest exited before the post-veto S3 attempt"
    ((waited >= BOOT_TIMEOUT)) && fail "no post-veto S3 attempt within ${BOOT_TIMEOUT}s"
    sleep 1
    waited=$((waited + 1))
done
# Let any late output (a suspend that slipped through) reach the log.
sleep 3

has "[suspend] entering S3" && fail "the guest entered S3 with unmanaged controllers present"
paniced && fail "panic / triple fault around the post-veto S3 attempt"

for name in xhci display; do
    n="$(grep -acE "\[suspend\] S3 veto: ${name}"$'\r'"?\$" "${LOG}")"
    [[ "${n}" == "1" ]] || fail "expected exactly one '[suspend] S3 veto: ${name}' line, got ${n}"
done

result="$(grep -aoE '\[suspend-selftest\] post-veto outcome=[a-z0-9-]+ refuser=[A-Za-z0-9_-]+' <<<"${result}")"
[[ -n "${result}" ]] || fail "malformed post-veto result line"
outcome="$(sed -nE 's/.*outcome=([a-z0-9-]+).*/\1/p' <<<"${result}")"
refuser="$(sed -nE 's/.*refuser=([A-Za-z0-9_-]+).*/\1/p' <<<"${result}")"
[[ "${outcome}" == "device-refused" ]] || fail "post-veto outcome=${outcome}; expected device-refused"
[[ -n "${refuser}" && "${refuser}" != "none" ]] || fail "post-veto refusal did not name a refuser"
# grep reads the file itself: under pipefail an early `grep -q` exit would
# SIGPIPE the producer and read as "not found".
grep -aqE "\[suspend\] S3 veto: ${refuser}"$'\r'"?\$" "${LOG}" ||
    fail "refuser '${refuser}' is not one of the logged S3 vetoes"

say "PASS: S3 refused (outcome=${outcome} refuser=${refuser}); xhci + display vetoed once each; never entered S3"
exit 0
