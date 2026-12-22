#!/usr/bin/env bash
# Make a raw 16 MiB disk image that DuetOS self-tests may overwrite.
#
# The virtio-blk boot self-test writes only to a disk whose sector 0 starts
# with this marker (kScratchDiskMarker in kernel/drivers/storage/scratch_disk.h;
# tools/test/test-vblk-scratch-marker.py compares the two). An image that
# already exists is left as it is: without the marker it may hold real data,
# and the self-test then only reads from it.
#
# Usage: tools/qemu/make-scratch-disk.sh <image>
set -euo pipefail

MARKER="DUETOS-SCRATCH-DISK-V1"

if [[ $# -ne 1 || -z "$1" ]]; then
    echo "usage: make-scratch-disk.sh <image>" >&2
    exit 2
fi
if [[ -e "$1" ]]; then
    exit 0
fi

# Build it under a temporary name, so an interrupted run leaves no image
# without a marker behind.
tmp="$1.tmp.$$"
trap 'rm -f -- "${tmp}"' EXIT
printf '%s' "${MARKER}" > "${tmp}"
truncate -s 16M -- "${tmp}"
mv -- "${tmp}" "$1"
