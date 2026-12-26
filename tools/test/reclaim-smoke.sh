#!/usr/bin/env bash
# reclaim-smoke.sh - a program starts on a small machine whose RAM is all cache.
#
# WHAT IT PROVES
#   Boots a 512 MiB machine to the desktop with `reclaim-probe=1`. The probe
#   fills the page cache with 24 MiB, checks that the file copy of a DLL is
#   unused once its program has ended, pauses the kreclaim thread, takes the free
#   frames until 32 KiB is left and starts a Win32 program. Only the program's
#   own allocations can then reclaim: without that the load runs out of memory.
#   The probe fails if more than 32 KiB was free (`free-before-launch`) or the
#   launch freed nothing (`freed-by-launch`). The thread itself is not tested
#   here; its watermarks are in the host test mm_reclaim.
#
# HOW   Same harness as gpu-restart-stress-smoke.sh.
# USAGE tools/test/reclaim-smoke.sh
# ENV   DUETOS_PRESET, DUETOS_TIMEOUT, DUETOS_OVMF_* as in that script.
# EXIT  0 = the program started and memory was reclaimed.

set -euo pipefail
readonly SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly BUILD_DIR="$(cd "${SCRIPT_DIR}/../.." && pwd)/build/${DUETOS_PRESET:-x86_64-debug}"
log="${BUILD_DIR}/reclaim.serial.log"

rc=0
DUETOS_SMOKE_TAG=reclaim DUETOS_LOG="${log}" DUETOS_QEMU_RAM=512M \
    DUETOS_KERNEL_CMDLINE="boot=desktop smoke=none autologin=1 motion=off reclaim-probe=1" \
    DUETOS_EXPECT="All subsystems online
[hello-winapi] printed via kernel32.WriteFile!
[reclaim-probe] PASS" \
    DUETOS_FORBID='\[reclaim-probe\] FAIL|PANIC|Kernel panic|kernel panic|DUETOS CRASH|triple fault' \
    DUETOS_QEMU_DISPLAY_ARGS="-vga std -accel kvm -accel tcg" \
    "${SCRIPT_DIR}/gpu-restart-stress-smoke.sh" || rc=$?
grep -a "\[reclaim-probe\]" "${log}" || true
exit "${rc}"
