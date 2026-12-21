#!/usr/bin/env bash
#
# virtio-gpu-multihead-smoke.sh — a two-output virtio-gpu boots with both
# heads in the display-connector topology.
#
# WHAT IT PROVES
#   With `-device virtio-vga,max_outputs=2` the kernel reads
#   virtio_gpu_config.num_scanouts, registers one Virtual connector per
#   scanout (kernel/drivers/gpu/virtio_gpu_heads.cpp, driven from the
#   ui-ticker) and prints
#       [display] heads=2 connected=1 primary=virtio-0 mirror=0x..
#   A headless QEMU enables only output 0, so one head is connected; the
#   connect / mirror / unplug paths for the second head are covered by
#   tests/host/test_virtio_gpu_heads.cpp and
#   tests/host/test_virtio_gpu_scanout_lifetime.cpp. To see a live second
#   head, run QEMU with a UI (`-display gtk`) and enable the second output
#   from its View menu: the log then shows `head connected: virtio-1` and
#   `heads=2 connected=2`.
#
# HOW
#   Same harness as gpu-restart-stress-smoke.sh (own single-entry ISO, q35,
#   COM1 to a file); only the display device, the cmdline and the expected
#   line differ.
#
# USAGE
#   tools/test/virtio-gpu-multihead-smoke.sh
#
# ENV  DUETOS_PRESET, DUETOS_TIMEOUT, DUETOS_LOG, DUETOS_OVMF_* as in
#      gpu-restart-stress-smoke.sh.
#
# EXIT 0 = the heads line appeared, no panic / poisoned controlq.

set -euo pipefail
readonly SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

export DUETOS_SMOKE_TAG="virtio-gpu-multihead"
export DUETOS_KERNEL_CMDLINE="${DUETOS_KERNEL_CMDLINE:-boot=desktop smoke=none autologin=1 motion=off}"
export DUETOS_QEMU_DISPLAY_ARGS="${DUETOS_QEMU_DISPLAY_ARGS:--vga none -device virtio-vga,max_outputs=2}"
export DUETOS_EXPECT="${DUETOS_EXPECT:-[virtio-gpu] GET_DISPLAY_INFO: active_scanouts=
[display] heads=2 connected=1 primary=virtio-0 mirror=0x0}"
export DUETOS_FORBID="${DUETOS_FORBID:-controlq poisoned|controlq faulted|timeout waiting for used ring|scanout restore failed|scanout down after reset|RECOVERY FAILED|\[gpu-domain-selftest\] FAIL|PANIC|Kernel panic|kernel panic|DUETOS CRASH|triple fault}"
exec "${SCRIPT_DIR}/gpu-restart-stress-smoke.sh"
