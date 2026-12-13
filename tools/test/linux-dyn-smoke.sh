#!/usr/bin/env bash
# tools/test/linux-dyn-smoke.sh
#
# Boot smoke for the dynamic Linux runtime (third-party runtime plan, step 1):
# stages musl's loader/libc + a dynamically linked test ELF + a dlopen()
# plugin onto the FAT32 image root, boots DuetOS with elfexec=usr/bin/dyn_main
# and asserts the "[linux-dyn] RESULT PASS" line.
#
# The guest sees the staged tree as a normal Linux root:
#   /lib/ld-musl-x86_64.so.1  /etc/ld-musl-x86_64.path
#   /usr/bin/dyn_main         /usr/lib/libdynplugin.so
#
# Usage:   tools/test/linux-dyn-smoke.sh [bin_dir]
#   bin_dir  where the serial log and staged tree go (default: build dir)
# ENV:
#   MUSL_ROOT        unpacked musl .debs prefix (see build-linux-dyn-test.sh)
#   DUETOS_PRESET / DUETOS_BUILD_DIR   forwarded to tools/qemu/run.sh
#   DUETOS_EXPECTED_CPUS   guest vCPU count (default 4)
#   DUETOS_TIMEOUT   QEMU wall-clock cap in seconds (default 300; the run stops early on the verdict line)
# Exit: 0 PASS, 1 regression, 2 environment skip (qemu / musl-gcc missing).

set -euo pipefail

readonly SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
PRESET="${DUETOS_PRESET:-x86_64-debug}"
BIN_DIR="${1:-${DUETOS_BUILD_DIR:-${REPO_ROOT}/build/${PRESET}}}"
mkdir -p "${BIN_DIR}"
BIN_DIR="$(cd "${BIN_DIR}" && pwd)"
readonly LOG="${BIN_DIR}/smoke-linux-dyn.log"
CPUS="${DUETOS_EXPECTED_CPUS:-4}"

command -v qemu-system-x86_64 > /dev/null 2>&1 || { echo "SKIP: qemu-system-x86_64 not installed" >&2; exit 2; }
if [[ -z "${MUSL_ROOT:-}" ]] && ! command -v musl-gcc > /dev/null 2>&1; then
    echo "SKIP: musl-gcc not installed (apt-get install musl musl-tools musl-dev, or set MUSL_ROOT)" >&2
    exit 2
fi

STAGE_LINE="$("${REPO_ROOT}/tools/build/build-linux-dyn-test.sh" "${BIN_DIR}/linux-dyn" | grep '^DUETOS_STAGE_DIRS=')"
STAGE_DIRS="${STAGE_LINE#DUETOS_STAGE_DIRS=}"
STAGE_ROOT="${STAGE_DIRS#=}"

# 4 vCPUs matches the smoke profiles' default topology.
if [[ "${CPUS}" == "4" ]]; then
    SMP="4,sockets=1,cores=2,threads=2"
else
    SMP="${CPUS},sockets=1,cores=${CPUS},threads=1"
fi

SERIAL="${BIN_DIR}/run-elf-usr_bin_dyn_main.log"
rm -f "${SERIAL}"

# The kernel keeps running after the ELF exits, so a plain run only ends at the
# QEMU wall-clock cap. Run it in its own session and stop it as soon as the
# guest prints the verdict line (or when the cap expires on its own).
DUETOS_STAGE_DIRS="${STAGE_DIRS}" \
DUETOS_SMP="${SMP}" \
DUETOS_TIMEOUT="${DUETOS_TIMEOUT:-300}" \
DUETOS_LOGDIR="${BIN_DIR}" \
    setsid "${SCRIPT_DIR}/run-elf.sh" --no-ldd "${STAGE_ROOT}/usr/bin/dyn_main" usr/bin/dyn_main \
    > "${BIN_DIR}/smoke-linux-dyn.run.log" 2>&1 &
RUN_PID=$!
while kill -0 "${RUN_PID}" 2> /dev/null; do
    if grep -aqE '\[linux-dyn\] RESULT (PASS|FAIL)' "${SERIAL}" 2> /dev/null; then
        sleep 2
        kill -TERM -- "-${RUN_PID}" 2> /dev/null || true
        break
    fi
    sleep 2
done
wait "${RUN_PID}" 2> /dev/null || true

cp -f "${SERIAL}" "${LOG}" 2> /dev/null || { echo "FAIL: no serial log produced" >&2; exit 1; }

FAIL=0
for sig in "[linux-dyn] start argc=1 fmt=printf -7 0xbeef" "[linux-dyn] printf: PASS" "[linux-dyn] malloc: PASS" "[linux-dyn] pthread: PASS" \
           "[linux-dyn] dlopen: PASS" "[linux-dyn] RESULT PASS"; do
    if grep -aqF "${sig}" "${LOG}"; then
        echo "  ok: ${sig}"
    else
        echo "  MISSING: ${sig}"
        FAIL=1
    fi
done
if grep -aqE 'PANIC|TRIPLE|DUETOS CRASH|task-kill' "${LOG}"; then
    echo "  FORBIDDEN: crash/kill marker in serial log"
    grep -aE 'PANIC|TRIPLE|DUETOS CRASH|task-kill' "${LOG}" | head -5
    FAIL=1
fi
if [[ "${FAIL}" -ne 0 ]]; then
    echo "FAIL: linux-dyn smoke (log: ${LOG})"
    exit 1
fi
echo "PASS: linux-dyn smoke (log: ${LOG})"
