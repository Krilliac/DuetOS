#!/usr/bin/env bash
#
# svga2-smoke.sh -- the VMware SVGA II adapter (PCI 15AD:0405) is driven, and
# its driver survives restarts, mode switches and DPMS under load.
#
# WHAT IT PROVES
#   With QEMU's `-vga vmware` the kernel negotiates the adapter, puts it on
#   the live geometry and sees the host read the first update out of the
#   command FIFO (kernel/drivers/gpu/svga2.cpp):
#       [svga2] online mode=... first-update=done
#   `gpu-restart-stress=1` then restarts the drivers/gpu domain 16 times
#   while other tasks switch the display mode and the DPMS state, and at
#   least one of those switches must have gone through this driver:
#       [modeset] svga2 resolution changed to ...
#   QEMU has neither the extended FIFO nor the alpha cursor VMware's own
#   products offer; tests/host/test_svga2_display.cpp models the former.
#
# HOW
#   Same harness as gpu-restart-stress-smoke.sh (own single-entry ISO, q35,
#   COM1 to a file) with another display device and other expected lines. It
#   boots through SeaBIOS: Debian's and Ubuntu's OVMF have no driver for this
#   adapter, so the kernel would get no framebuffer to take over.
#
# USAGE
#   tools/test/svga2-smoke.sh
#
# ENV  DUETOS_PRESET, DUETOS_TIMEOUT, DUETOS_LOG, DUETOS_OVMF_* as in
#      gpu-restart-stress-smoke.sh.
#
# EXIT 0 = every expected line appeared and no forbidden one did.

set -euo pipefail
readonly SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

export DUETOS_SMOKE_TAG="svga2"
export DUETOS_FIRMWARE="${DUETOS_FIRMWARE:-bios}"
export DUETOS_QEMU_DISPLAY_ARGS="${DUETOS_QEMU_DISPLAY_ARGS:--vga vmware}"
export DUETOS_EXPECT="${DUETOS_EXPECT:-first-update=done
[modeset] svga2 resolution changed to
[gpu-restart-stress] PASS
scanout=svga2}"
export DUETOS_FORBID="${DUETOS_FORBID:-first-update=not-read-by-host|FIFO read pointer out of range|host does not read the FIFO|firmware framebuffer kept|not taking the display|\[gpu-restart-stress\] (FAIL|SKIP)|\[gpu-domain-selftest\] FAIL|\[gpu/display-power\] selftest FAIL|PANIC|Kernel panic|kernel panic|DUETOS CRASH|triple fault}"
exec "${SCRIPT_DIR}/gpu-restart-stress-smoke.sh"
