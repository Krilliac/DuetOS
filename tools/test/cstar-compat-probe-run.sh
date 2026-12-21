#!/usr/bin/env bash
# tools/test/cstar-compat-probe-run.sh
#
# Runtime probe runner for FL-cstar-compat-syscall (IA32_CSTAR compat SYSCALL).
# Boots the bringup profile with `cstar_probe=compat` (and optional extra
# cmdline flags such as `kpti=on`), verifies strict boot cleanliness via
# verify-boot-verdict.py, and requires the probe's PASS sentinel.
#
# Usage: cstar-compat-probe-run.sh [cmake-binary-dir]
# Env:
#   DUETOS_PRESET        (default x86_64-debug)
#   DUETOS_TIMEOUT       (default 240)
#   DUETOS_EXPECTED_CPUS (default 4)
#   DUETOS_SMP           (QEMU -smp override)
#   DUETOS_ACCEL         (e.g. kvm:tcg, kvm, tcg)
#   DUETOS_CPU           (e.g. max, qemu64, EPYC)
#   DUETOS_EXTRA_CMDLINE (appended after cstar_probe=compat)
#   CSTAR_LOG_TAG        (default default; suffix for log filename)
#   CSTAR_EXPECT_MODE    (auto | amd | non-amd; default auto)
#
# Exit: 0 pass, 1 fail, 2 environment skip (no QEMU / python).

set -eo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PRESET="${DUETOS_PRESET:-x86_64-debug}"
BIN_DIR="${1:-${REPO_ROOT}/build/${PRESET}}"
RUN_SCRIPT="${REPO_ROOT}/tools/qemu/run.sh"
VERDICT_TOOL="${REPO_ROOT}/tools/test/verify-boot-verdict.py"
PROFILE="bringup"
LOG_TAG="${CSTAR_LOG_TAG:-default}"
EXPECT_MODE="${CSTAR_EXPECT_MODE:-auto}"

EXPECTED_CPUS="${DUETOS_EXPECTED_CPUS:-4}"
if ! [[ "${EXPECTED_CPUS}" =~ ^([1-9]|[12][0-9]|3[0-2])$ ]]; then
    echo "FAIL: invalid DUETOS_EXPECTED_CPUS='${EXPECTED_CPUS}'" >&2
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
    echo "FAIL: missing ${VERDICT_TOOL}" >&2
    exit 1
fi
if [[ ! -f "${BIN_DIR}/kernel/duetos-kernel.elf" ]]; then
    echo "FAIL: no kernel at ${BIN_DIR}/kernel/duetos-kernel.elf" >&2
    exit 1
fi
BIN_DIR="$(cd "${BIN_DIR}" && pwd)"
SERIAL_LOG="${BIN_DIR}/smoke-cstar-compat-${LOG_TAG}.log"
rm -f "${SERIAL_LOG}"

if [[ -z "${DUETOS_GDB_PORT:-}" && "${DUETOS_GDB_TRANSPORT:-tcp}" == "tcp" ]]; then
    SMOKE_GDB_PORT="$(bash "${REPO_ROOT}/tools/test/gdb-port-pick.sh" "${DUETOS_GDB_BIND:-127.0.0.1}" 2> /dev/null || true)"
    if [[ -n "${SMOKE_GDB_PORT}" ]]; then
        export DUETOS_GDB_PORT_HINT="${SMOKE_GDB_PORT}"
    fi
fi

EXTRA="cstar_probe=compat"
if [[ -n "${DUETOS_EXTRA_CMDLINE:-}" ]]; then
    EXTRA="${EXTRA} ${DUETOS_EXTRA_CMDLINE}"
fi

QEMU_RC=0
DUETOS_BUILD_DIR="${BIN_DIR}" \
DUETOS_TIMEOUT="${DUETOS_TIMEOUT:-240}" \
DUETOS_SMP="${QEMU_SMP}" \
DUETOS_SMOKE_PROFILE="${PROFILE}" \
DUETOS_EXTRA_CMDLINE="${EXTRA}" \
    "${RUN_SCRIPT}" > "${SERIAL_LOG}" 2>&1 || QEMU_RC=$?

PHASE_NAMES=(earlycon physmem paging heap idt apic time percpubsp sched smp drivers vfs userland)
EXIT_CLASS=""
EXIT_PHASE=""
if (( QEMU_RC >= 1 && QEMU_RC <= 255 && QEMU_RC % 2 == 1 )); then
    b=$(((QEMU_RC - 1) / 2))
    ord=$((b & 0x0F))
    if (( ord >= 0 && ord < ${#PHASE_NAMES[@]} )); then
        EXIT_PHASE="${PHASE_NAMES[$ord]}"
    fi
    case "$((b & 0xF0))" in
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
printf 'smoke: qemu_rc=%s exit_class=%s exit_phase=%s\n' "${QEMU_RC}" "${EXIT_CLASS:-<unstructured>}" "${EXIT_PHASE:-n/a}" | tee -a "${SERIAL_LOG}"

FAIL=0
if ! python3 "${VERDICT_TOOL}" "${SERIAL_LOG}" \
    --expected-cpus "${EXPECTED_CPUS}" \
    --completion-sentinel "[smoke] profile=${PROFILE} complete" \
    --expected-exit-class pass; then
    echo "FAIL: strict boot verdict failed" >&2
    FAIL=1
fi
if ! grep -qaF "[cstar-probe] bsp cstar=" "${SERIAL_LOG}"; then
    echo "FAIL: missing [cstar-probe] bsp cstar= line" >&2
    FAIL=1
fi
if grep -qaF "[cstar-probe] FAIL" "${SERIAL_LOG}"; then
    echo "FAIL: probe reported failure" >&2
    FAIL=1
fi

AMD_PASS=0
NONAMD_PASS=0
if grep -qaF "[cstar-probe] PASS compat-syscall returned -ENOSYS (normal+rsp0+noncanon+nt1+gs+regs+ss32+flags)" "${SERIAL_LOG}" \
    && grep -qaF "[cstar-probe] t3 noncanon-rsp ok" "${SERIAL_LOG}" \
    && grep -qaF "[cstar-probe] done pid=" "${SERIAL_LOG}"; then
    AMD_PASS=1
fi
if grep -qaF "[cstar-probe] PASS non-amd-skip" "${SERIAL_LOG}"; then
    NONAMD_PASS=1
fi

case "${EXPECT_MODE}" in
    amd)
        if [[ "${AMD_PASS}" != "1" ]]; then
            echo "FAIL: expected AMD compat-syscall PASS sentinel + done line" >&2
            FAIL=1
        fi
        ;;
    non-amd)
        if [[ "${NONAMD_PASS}" != "1" ]]; then
            echo "FAIL: expected non-amd-skip PASS sentinel" >&2
            FAIL=1
        fi
        ;;
    auto)
        if [[ "${AMD_PASS}" != "1" && "${NONAMD_PASS}" != "1" ]]; then
            echo "FAIL: missing [cstar-probe] PASS sentinel" >&2
            FAIL=1
        fi
        ;;
    *)
        echo "FAIL: unknown CSTAR_EXPECT_MODE='${EXPECT_MODE}'" >&2
        FAIL=1
        ;;
esac

if [[ "${FAIL}" != "0" ]]; then
    echo "=== cstar-probe / fault lines from ${SERIAL_LOG} ===" >&2
    grep -aE '\[cstar-probe\]|\[cet\]|\[kpti|PANIC|\[panic|triple|Double Fault|Page Fault|General Protection' \
        "${SERIAL_LOG}" | head -n 60 >&2 || true
    tail -n 60 "${SERIAL_LOG}" >&2 || true
    exit 1
fi

if [[ "${AMD_PASS}" == "1" ]]; then
    echo "OK: cstar-compat probe PASS (mode=amd, tag=${LOG_TAG}, log=${SERIAL_LOG})"
else
    echo "OK: cstar-compat probe PASS (mode=non-amd-skip, tag=${LOG_TAG}, log=${SERIAL_LOG})"
fi
