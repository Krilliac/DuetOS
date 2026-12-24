#!/usr/bin/env bash
# tools/test/shutdown-flush-smoke.sh
#
# Prove that an ACPI power-off flushes storage BEFORE the S5 write:
#
#   QMP system_powerdown -> ACPI power button -> SCI -> env-monitor
#   -> core::KernelHalt -> power::PowerShutdownPrepare(PowerOff)
#      Filesystem phase   (session + klog persist)
#      BlockFlush phase   [shutdown] block-flush flushed=N failed=0 ...
#      ControllerOff      [shutdown] fat32-clean clean=N dirty=D busy=0
#                         [nvme] shutdown-notify ctrl=0 shst=2
#                         [ahci] shutdown quiesce ports=P flushed=P standby=P
#   -> [shutdown] prepare done hooks=<all of shutdown_hooks.cpp> -> "trying ACPI S5" -> QEMU shutdown
#
# The default QEMU machine (tools/qemu/run.sh) carries an NVMe disk, a SATA
# disk on its own AHCI controller and a virtio-blk disk, so one run covers
# the NVMe normal-shutdown notification, ATA FLUSH CACHE EXT + STANDBY
# IMMEDIATE, and the generic block-layer flush.
#
# Before power/shutdown.{h,cpp} the power button called acpi::AcpiShutdown
# directly: none of the [shutdown] / [nvme] / [ahci] lines appear, and this
# script FAILs.
#
# Usage:   tools/test/shutdown-flush-smoke.sh
# Env:     DUETOS_PRESET           build preset to boot (default x86_64-debug)
#          SF_BOOT_TIMEOUT         secs to reach "[acpi/sci] armed" (default 180)
#          SF_PRESS_SECS           secs to keep pressing the button (default 30)
#          SF_SHUTDOWN_TIMEOUT     secs from the press to QEMU shutdown (default 90)
#          DUETOS_TPM=1            boot with swtpm (tools/qemu/run.sh) and also
#                                  require the TPM to accept TPM2_Shutdown(CLEAR)
#          SF_TPM_LINE             the TPM line to require instead of that one
#          SF_LOG                  guest log path (default: mktemp)
# Exit:    0 PASS, 1 FAIL, 2 setup problem.
# Quick analysis:
#   grep -nE '\[(shutdown|nvme|ahci|env/sci)\]|trying ACPI S5' "$SF_LOG"

set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PRESET="${DUETOS_PRESET:-x86_64-debug}"
BUILD_DIR="${REPO_ROOT}/build/${PRESET}"
ISO="${BUILD_DIR}/duetos.iso"
# Every hook that the kernel registers must have run. The ones behind an `if`
# (indented further: a TPM, watchdog=1) are not registered on this machine;
# DUETOS_TPM=1 adds the TPM's.
HOOK_COUNT="$(grep -cE '^    PowerShutdownRegister\("' "${REPO_ROOT}/kernel/power/shutdown_hooks.cpp")" || {
    echo "[shutdown-smoke] SETUP: no shutdown hooks found in kernel/power/shutdown_hooks.cpp" >&2
    exit 2
}
BOOT_TIMEOUT="${SF_BOOT_TIMEOUT:-180}"
PRESS_SECS="${SF_PRESS_SECS:-30}"
SHUTDOWN_TIMEOUT="${SF_SHUTDOWN_TIMEOUT:-90}"
LOG="${SF_LOG:-$(mktemp "${TMPDIR:-/tmp}/shutdown-flush-XXXX.log")}"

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

say() { echo "[shutdown-smoke] $*"; }
fail()
{
    echo "[shutdown-smoke] FAIL: $*" >&2
    echo "---- shutdown lines ----" >&2
    grep -nE '\[(shutdown|nvme|ahci|env/sci|power)\]|trying ACPI S5' "${LOG}" >&2 2>/dev/null | tail -n 30
    echo "---- guest log tail ----" >&2
    tail -n 20 "${LOG}" >&2 2>/dev/null || true
    echo "[shutdown-smoke] log: ${LOG}" >&2
    exit 1
}

if [[ ! -f "${ISO}" ]]; then
    echo "[shutdown-smoke] error: no ISO at ${ISO}; build preset ${PRESET} first" >&2
    exit 2
fi

say "booting ${PRESET} (log: ${LOG})"
setsid env DUETOS_PRESET="${PRESET}" DUETOS_QMP=1 \
    DUETOS_TIMEOUT="$((BOOT_TIMEOUT + PRESS_SECS + SHUTDOWN_TIMEOUT + 30))" \
    "${REPO_ROOT}/tools/qemu/run.sh" >"${LOG}" 2>&1 &
GUEST_PID=$!
# setsid may not have called setsid() yet: wait (up to ~5 s) until the guest is
# its own group leader, otherwise ps reports OUR pgid and cleanup would kill us.
for _ in $(seq 1 50); do
    pgid_now="$(ps -o pgid= "${GUEST_PID}" 2>/dev/null | tr -d ' ')"
    [[ "${pgid_now}" == "${GUEST_PID}" ]] && { GUEST_PGID="${pgid_now}"; break; }
    sleep 0.1
done
[[ -n "${GUEST_PGID}" ]] || fail "guest did not become its own process group leader within 5s"

qmp() { DUETOS_PRESET="${PRESET}" "${REPO_ROOT}/tools/qemu/qmp.sh" "$@" 2>/dev/null; }
has() { grep -qF -- "$1" "${LOG}" 2>/dev/null; }
alive() { kill -0 "${GUEST_PID}" 2>/dev/null; }
powered_off() { qmp status | grep -q '"status": *"shutdown"'; }
paniced() { grep -qE '\[panic-precis|CPU EXCEPTION|DOUBLE FAULT|wild-kernel-rip|PANIC|TRIPLE|kernel oops' "${LOG}" 2>/dev/null; }

# 1. Boot until the SCI is armed AND bring-up finished (storage attached).
waited=0
until has "[acpi/sci] armed" && has "[boot] All subsystems online"; do
    paniced && fail "panic / triple fault during boot"
    alive || fail "guest exited during boot"
    ((waited >= BOOT_TIMEOUT)) && fail "boot did not reach SCI armed + bring-up complete in ${BOOT_TIMEOUT}s"
    sleep 1
    waited=$((waited + 1))
done
say "SCI armed, bring-up complete after ~${waited}s; pressing the ACPI power button"

# 2. Press until the env monitor takes the power-off path.
pressed=0
until has "[env/sci] power button -> ACPI shutdown"; do
    ((pressed >= PRESS_SECS)) && fail "power button never reached the env monitor in ${PRESS_SECS}s"
    alive || fail "guest exited before the power button was handled"
    qmp powerdown >/dev/null 2>&1 || true
    sleep 2
    pressed=$((pressed + 2))
done

# 3. Wait for the guest to reach S5 (QEMU parks in run-state shutdown
#    because run.sh passes -no-shutdown) or exit.
waited=0
until powered_off || ! alive; do
    paniced && fail "panic / triple fault on the shutdown path"
    ((waited >= SHUTDOWN_TIMEOUT)) && fail "guest did not power off within ${SHUTDOWN_TIMEOUT}s of the button"
    sleep 1
    waited=$((waited + 1))
done
paniced && fail "panic / triple fault on the shutdown path"
say "guest powered off ~${waited}s after the button"

# 4. Every step present, once, in order, before the S5 attempt.
line_of() { grep -nF -- "$1" "${LOG}" | head -n 1 | cut -d: -f1; }
tpm_steps=()
if [[ "${DUETOS_TPM:-0}" != "0" ]]; then
    tpm_steps=("${SF_TPM_LINE:-[tpm] shutdown clear rc=0}")
    HOOK_COUNT=$((HOOK_COUNT + 1))
fi
prev=0
for step in \
    "[env/sci] power button -> ACPI shutdown" \
    "[shutdown] prepare kind=poweroff" \
    "[shutdown] block-flush flushed=" \
    "[shutdown] fat32-clean clean=" \
    "[nvme] shutdown-notify ctrl=0 shst=2" \
    "[ahci] shutdown quiesce ports=" \
    ${tpm_steps[@]+"${tpm_steps[@]}"} \
    "[shutdown] prepare done hooks=${HOOK_COUNT}" \
    "shutdown requested"; do
    n="$(line_of "${step}")"
    [[ -n "${n}" ]] || fail "missing: ${step}"
    ((n > prev)) || fail "out of order: '${step}' (line ${n}) is not after line ${prev}"
    prev="${n}"
done

[[ "$(grep -cF '[shutdown] prepare kind=' "${LOG}")" == "1" ]] || fail "shutdown preparation ran more than once"

# 5. The counts: every whole block device flushed with no failure, and every
#    online SATA port flushed AND spun down (power-off).
blk="$(grep -oE '\[shutdown\] block-flush flushed=[0-9]+ failed=[0-9]+ unsupported=[0-9]+' "${LOG}" | head -n 1)"
blk_flushed="$(sed -nE 's/.*flushed=([0-9]+).*/\1/p' <<<"${blk}")"
blk_failed="$(sed -nE 's/.*failed=([0-9]+).*/\1/p' <<<"${blk}")"
[[ -n "${blk_flushed}" && "${blk_flushed}" -ge 3 ]] ||
    fail "block-flush flushed=${blk_flushed:-?}; expected >= 3 (nvme0n1, SATA disk, virtio-blk)"
[[ "${blk_failed}" == "0" ]] || fail "block-flush reported failed=${blk_failed}"

fat="$(grep -oE '\[shutdown\] fat32-clean clean=[0-9]+ dirty=[0-9]+ busy=[0-9]+' "${LOG}" | head -n 1)"
[[ "${fat}" == *" busy=0" ]] || fail "FAT32 volumes not closed out (${fat:-no line})"

ahci="$(grep -oE '\[ahci\] shutdown quiesce ports=[0-9]+ flushed=[0-9]+ standby=[0-9]+' "${LOG}" | head -n 1)"
read -r a_ports a_flushed a_standby < <(sed -nE 's/.*ports=([0-9]+) flushed=([0-9]+) standby=([0-9]+)/\1 \2 \3/p' <<<"${ahci}")
[[ -n "${a_ports:-}" && "${a_ports}" -ge 1 ]] || fail "AHCI quiesced no port (${ahci:-no line})"
[[ "${a_flushed}" == "${a_ports}" && "${a_standby}" == "${a_ports}" ]] ||
    fail "AHCI ports=${a_ports} flushed=${a_flushed} standby=${a_standby}; every port must flush and spin down"

say "PASS: ${blk}; ${fat}; [nvme] shst=2; ${ahci}; all before the S5 write"
exit 0
