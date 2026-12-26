#!/usr/bin/env bash
# high-memory-smoke.sh - RAM above 1 GiB is used, and small machines still boot.
#
# WHAT IT PROVES
#   For each RAM size the desktop comes up, the kernel's RAM total matches what
#   QEMU was given (minus the firmware's share), and `high-memory-probe=<MiB>`
#   can commit that much user memory across eight address spaces, read every
#   page back and return every frame. The 4 and 8 GiB legs commit 1.5 GiB, more
#   than the 1 GiB low map holds. One 4 GiB leg runs with kpti=on and needs
#   `[kpti-selftest] PASS`, which reads a live user root and fails if any kernel
#   map except the entry trampoline is reachable from it.
#
# HOW
#   Same harness as gpu-restart-stress-smoke.sh (own single-entry ISO, q35, COM1
#   to a file); only RAM, the command line and the expected lines differ.
#
# USAGE
#   tools/test/high-memory-smoke.sh [leg ...]     leg = <RAM MiB>:<probe MiB>[:kpti]
#   default legs: 512:128 1024:256 4096:1536 4096:1536:kpti 8192:1536
#
# ENV  DUETOS_PRESET, DUETOS_TIMEOUT (per leg), DUETOS_OVMF_* as in
#      gpu-restart-stress-smoke.sh.
#
# EXIT 0 = every leg passed.

set -euo pipefail
readonly SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
readonly BUILD_DIR="${REPO_ROOT}/build/${DUETOS_PRESET:-x86_64-debug}"

legs=("$@")
[[ ${#legs[@]} -gt 0 ]] || legs=(512:128 1024:256 4096:1536 4096:1536:kpti 8192:1536)

# probe_value <log> <name>: the number of a `[high-memory-probe] <name>=0x..` line, in decimal.
probe_value() {
    local hex
    hex="$(grep -aoE "\[high-memory-probe\] $2=0x[0-9A-Fa-f_]+" "$1" | tail -1 | sed 's/.*=//; s/_//g')"
    [[ -n "${hex}" ]] && echo $((hex))
}

failed=0
for leg in "${legs[@]}"; do
    IFS=: read -r ram probe extra <<<"${leg}"
    tag="high-memory-${ram}${extra:+-${extra}}"
    log="${BUILD_DIR}/${tag}.serial.log"
    expect="All subsystems online
[high-memory-probe] PASS"
    cmdline="boot=desktop smoke=none autologin=1 motion=off high-memory-probe=${probe}"
    if [[ "${extra:-}" == kpti ]]; then
        cmdline+=" kpti=on"
        expect+="
[kpti-selftest] PASS"
    fi
    echo "=== ${tag}: -m ${ram} probe=${probe} MiB ${extra:-}"
    rc=0
    DUETOS_SMOKE_TAG="${tag}" DUETOS_LOG="${log}" DUETOS_QEMU_RAM="${ram}M" \
        DUETOS_KERNEL_CMDLINE="${cmdline}" DUETOS_EXPECT="${expect}" \
        DUETOS_QEMU_DISPLAY_ARGS="-vga std -accel kvm -accel tcg" \
        DUETOS_FORBID='\[high-memory-probe\] FAIL|\[kpti-selftest\] FAIL|PANIC|Kernel panic|kernel panic|DUETOS CRASH|triple fault' \
        "${SCRIPT_DIR}/gpu-restart-stress-smoke.sh" || rc=$?
    grep -a "high-memory-probe\]\|kpti-selftest\]\|physical OOM" "${log}" || true
    total="$(probe_value "${log}" ram-total-frames || true)"
    want=$((ram * 256))
    if [[ -z "${total}" ]] || ((total * 100 < want * 95 || total > want)); then
        echo "FAIL: ${tag}: kernel manages ${total:-no} frames, QEMU gave ${want}"
        rc=1
    fi
    [[ "${rc}" == 0 ]] || failed=$((failed + 1))
done
echo "high-memory-smoke: legs=${#legs[@]} failed=${failed}"
[[ "${failed}" == 0 ]]
