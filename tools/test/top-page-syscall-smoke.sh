#!/usr/bin/env bash
# tools/test/top-page-syscall-smoke.sh
#
# Runtime proof of the user VA ceiling and the ring-3 return-RIP gate
# (deep-pass w3s-a1 and DP-18). Boots the bringup smoke profile with
# `va_probe=top-page` on the cmdline, which makes the kernel run three probe
# legs before the profile sentinel (kernel/arch/x86_64/va_ceiling_probe.cpp):
#
#   1. top_page_probe.elf (userland/apps/top_page_probe): mmap/mremap refuse
#      the reserved page 0x7FFFFFFFF000 from ring 3, the last usable page
#      maps, a `syscall` ending exactly at the ceiling returns to the
#      canonical 0x7FFFFFFFF000 (`[smoke] top-page-syscall OK`), then a
#      deliberate fall-through ring-3 #PF there kills the task once.
#   2. rip-gate linux leg: the Linux syscall stub's gate meets an injected
#      frame->rip = 2^47 and delivers SIGSEGV SI_KERNEL; the handler reports.
#   3. rip-gate native leg: the shared IDT (`isr_common` / `int 0x80`)
#      return gate meets the same RIP with no handler; the task is cancelled
#      (reason=UserFault), never iretq'd.
#
# Verdict: tools/test/top-page-verdict.py. The default boot verdict
# (verify-boot-verdict.py) forbids every `[task-kill]`, so the expected kill
# of leg 1 would fail it. The verdict tool removes exactly that one kill
# record (announced by the probe, task top-page-probe, #PF with
# rip = cr2 = 0x7ffffffff000) and runs the unchanged strict verifier on the
# rest, then requires every leg's evidence line. Any other kill, fault, panic
# or FAIL line still fails the run.
#
# Usage: top-page-syscall-smoke.sh [cmake-binary-dir]
#   default binary dir: build/${DUETOS_PRESET:-x86_64-debug}
# Env: DUETOS_TIMEOUT (default 480), DUETOS_EXPECTED_CPUS (default 4),
#      DUETOS_SMP (QEMU -smp override), DUETOS_EXTRA_CMDLINE (appended).
#
# Exit: 0 pass, 1 regression, 2 environment skip (no QEMU / python).

set -eo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PRESET="${DUETOS_PRESET:-x86_64-debug}"
BIN_DIR="${1:-${REPO_ROOT}/build/${PRESET}}"
RUN_SCRIPT="${REPO_ROOT}/tools/qemu/run.sh"
VERDICT_TOOL="${REPO_ROOT}/tools/test/top-page-verdict.py"
PROFILE="bringup"

EXPECTED_CPUS="${DUETOS_EXPECTED_CPUS:-4}"
if ! [[ "${EXPECTED_CPUS}" =~ ^([1-9]|[12][0-9]|3[0-2])$ ]]; then
    echo "FAIL: invalid DUETOS_EXPECTED_CPUS='${EXPECTED_CPUS}' (expected 1..32)" >&2
    exit 1
fi
if [[ -n "${DUETOS_SMP:-}" ]]; then
    QEMU_SMP="${DUETOS_SMP}"
elif [[ "${EXPECTED_CPUS}" == "4" ]]; then
    QEMU_SMP="4,sockets=1,cores=2,threads=2"
else
    QEMU_SMP="${EXPECTED_CPUS},sockets=1,cores=${EXPECTED_CPUS},threads=1"
fi

if [[ ! -x "${RUN_SCRIPT}" ]]; then
    echo "SKIP: ${RUN_SCRIPT} not found" >&2
    exit 2
fi
if ! command -v qemu-system-x86_64 > /dev/null 2>&1; then
    echo "SKIP: qemu-system-x86_64 not installed" >&2
    exit 2
fi
if [[ ! -f "${VERDICT_TOOL}" ]]; then
    echo "FAIL: verdict tool missing: ${VERDICT_TOOL}" >&2
    exit 1
fi
PYTHON_BIN=""
for candidate in python3 python; do
    if command -v "${candidate}" > /dev/null 2>&1 && "${candidate}" -c 'import sys' > /dev/null 2>&1; then
        PYTHON_BIN="$(command -v "${candidate}")"
        break
    fi
done
if [[ -z "${PYTHON_BIN}" ]]; then
    echo "SKIP: python3/python not installed (required by the verdict tool)" >&2
    exit 2
fi
if [[ ! -f "${BIN_DIR}/kernel/duetos-kernel.elf" ]]; then
    echo "FAIL: no kernel at ${BIN_DIR}/kernel/duetos-kernel.elf (build the ${PRESET} preset first)" >&2
    exit 1
fi
BIN_DIR="$(cd "${BIN_DIR}" && pwd)"

SERIAL_LOG="${BIN_DIR}/smoke-top-page.log"
rm -f "${SERIAL_LOG}"

# Same COM2 gdb-port isolation as profile-boot-smoke.sh: a hint, not a pin.
if [[ -z "${DUETOS_GDB_PORT:-}" && "${DUETOS_GDB_TRANSPORT:-tcp}" == "tcp" ]]; then
    SMOKE_GDB_PORT="$(bash "${REPO_ROOT}/tools/test/gdb-port-pick.sh" "${DUETOS_GDB_BIND:-127.0.0.1}" 2> /dev/null || true)"
    if [[ -n "${SMOKE_GDB_PORT}" ]]; then
        export DUETOS_GDB_PORT_HINT="${SMOKE_GDB_PORT}"
    fi
fi

EXTRA="va_probe=top-page"
if [[ -n "${DUETOS_EXTRA_CMDLINE:-}" ]]; then
    EXTRA="${EXTRA} ${DUETOS_EXTRA_CMDLINE}"
fi

QEMU_RC=0
DUETOS_BUILD_DIR="${BIN_DIR}" \
DUETOS_TIMEOUT="${DUETOS_TIMEOUT:-480}" \
DUETOS_SMP="${QEMU_SMP}" \
DUETOS_SMOKE_PROFILE="${PROFILE}" \
DUETOS_EXTRA_CMDLINE="${EXTRA}" \
    "${RUN_SCRIPT}" > "${SERIAL_LOG}" 2>&1 || QEMU_RC=$?

# Decode the run.sh exit status exactly as profile-boot-smoke.sh does: QEMU
# exits (b<<1)|1 for an isa-debug-exit byte b; 0x10 is the pass byte.
PHASE_NAMES=(earlycon physmem paging heap idt apic time percpubsp sched smp drivers vfs userland)
EXIT_CLASS=""
EXIT_PHASE=""
if (( QEMU_RC >= 1 && QEMU_RC <= 255 && QEMU_RC % 2 == 1 )); then
    b=$(((QEMU_RC - 1) / 2))
    cls=$((b & 0xF0))
    ord=$((b & 0x0F))
    if (( ord >= 0 && ord < ${#PHASE_NAMES[@]} )); then
        EXIT_PHASE="${PHASE_NAMES[$ord]}"
    fi
    case "${cls}" in
        16)
            if [[ "${b}" == "16" ]]; then
                EXIT_CLASS="pass"
                EXIT_PHASE=""
            fi
            ;;
        32) EXIT_CLASS="hung" ;;
        64) EXIT_CLASS="phase-init-fail" ;;
        112) EXIT_CLASS="panic" ;;
    esac
fi
EXIT_RECORD="smoke: qemu_rc=${QEMU_RC} exit_class=${EXIT_CLASS:-<unstructured>} exit_phase=${EXIT_PHASE:-n/a}"
printf '%s\n' "${EXIT_RECORD}" >> "${SERIAL_LOG}"
printf '%s\n' "${EXIT_RECORD}"

if "${PYTHON_BIN}" "${VERDICT_TOOL}" "${SERIAL_LOG}" \
    --expected-cpus "${EXPECTED_CPUS}" \
    --completion-sentinel "[smoke] profile=${PROFILE} complete"; then
    echo "OK: top-page-syscall smoke passed (log ${SERIAL_LOG})"
    exit 0
fi

echo "=== top-page-syscall smoke FAILED; probe and fault lines from ${SERIAL_LOG} ==="
grep -aE '\[va-probe\]|\[top-page-probe\]|\[smoke\]|\[task-kill\]|\[arch/iretq\]|finalizing task cancellation|PANIC|\[panic' \
    "${SERIAL_LOG}" | head -80 || true
echo "=== last 120 lines ==="
tail -120 "${SERIAL_LOG}" || true
exit 1
