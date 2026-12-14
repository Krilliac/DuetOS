#!/usr/bin/env bash
# firmware-boot-rate.sh — boot one kernel ELF N times through run.sh's smoke
# ISO path and count how often the kernel is reached.
#
# Why: a GRUB/firmware failure before the kernel runs (no "[boot] DuetOS
# kernel reached long mode." line, OVMF "X64 Exception" dump instead) can be
# intermittent and depends on the kernel image layout, not on kernel code.
# One boot proves nothing; this rig gives a pass rate per ELF, so a RED/GREEN
# comparison (main vs branch, before vs after a grub.cfg change) is a number.
# Each boot rebuilds the smoke ISO (fresh grub-mkrescue timestamp), exactly
# as the CI flavor-matrix smoke does. It only waits for the kernel banner,
# not for bringup-complete; use tools/test/profile-boot-smoke.sh for that.
#
# Usage:
#   tools/qemu/firmware-boot-rate.sh <kernel.elf> [runs=5]
#
# Env:
#   FBR_WORKDIR   scratch build dir (default: mktemp -d); the ELF is copied
#                 to $FBR_WORKDIR/kernel/duetos-kernel.elf
#   FBR_TIMEOUT   seconds per boot (default 45; the banner arrives in ~10 s
#                 under TCG)
#   DUETOS_SMOKE_PROFILE is forced to bringup; other run.sh env passes through.
#
# Output: one "<n> OK|FW_EXCEPTION|OTHER [RIP]" line per boot, then
#   TALLY ok=<a> fw_exception=<b> other=<c> runs=<n>
# Exit 0 when every boot reached the kernel, 1 otherwise.
# Quick look at a failure: grep -a -A3 'X64 Exception' "$FBR_WORKDIR"/boot-*.serial

set -uo pipefail

ELF="${1:?usage: firmware-boot-rate.sh <kernel.elf> [runs]}"
RUNS="${2:-5}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORKDIR="${FBR_WORKDIR:-$(mktemp -d)}"
TIMEOUT="${FBR_TIMEOUT:-45}"

mkdir -p "${WORKDIR}/kernel"
cp -f "${ELF}" "${WORKDIR}/kernel/duetos-kernel.elf"

ok=0
fw=0
other=0
for i in $(seq 1 "${RUNS}"); do
    serial="${WORKDIR}/boot-${i}.serial"
    rm -f "${serial}"
    DUETOS_BUILD_DIR="${WORKDIR}" DUETOS_SMOKE_PROFILE=bringup DUETOS_TIMEOUT="${TIMEOUT}" \
        DUETOS_SERIAL_FILE="${serial}" \
        bash "${SCRIPT_DIR}/run.sh" > "${WORKDIR}/boot-${i}.out" 2>&1
    if grep -aq "reached long mode" "${serial}"; then
        verdict=OK
        ok=$((ok + 1))
    elif grep -aq "X64 Exception" "${serial}"; then
        verdict="FW_EXCEPTION $(grep -ao 'RIP  - [0-9A-F]*' "${serial}" | head -1)"
        fw=$((fw + 1))
    else
        verdict=OTHER
        other=$((other + 1))
    fi
    echo "${i} ${verdict}"
done
echo "TALLY ok=${ok} fw_exception=${fw} other=${other} runs=${RUNS} workdir=${WORKDIR}"
[[ ${ok} -eq ${RUNS} ]]
