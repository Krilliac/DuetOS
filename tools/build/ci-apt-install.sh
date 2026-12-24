#!/usr/bin/env bash
# tools/build/ci-apt-install.sh -- install packages in a CI job.
#
# Every workflow step that needs a package calls this script; the contract test
# tools/test/test-ci-apt-install-contract.py fails on a step that runs apt
# itself.
#
# What it saves: the runners' mirror sometimes delivers 80 to 160 kB/s, and
# jobs were killed at their time limit during the download.
#   * --no-install-recommends: QEMU recommends its GTK and SDL windows, sound
#     servers, GStreamer, SPICE and network block drivers, which no job uses.
#     What a job needs of such packages it names itself: ovmf for UEFI boots,
#     libclang-rt-18-dev for sanitizers and libFuzzer, grub-pc-bin and
#     grub-efi-amd64-bin for grub-mkrescue. The ROMs (seabios, ipxe-qemu) and
#     virtio-vga are real dependencies of qemu-system-x86, but of no other
#     qemu-system package: a job with qemu-system-arm names ipxe-qemu.
#   * Packages that the runner image already has are left alone. When it has
#     them all, not even the package lists (15 MB) are fetched.
# For mingw name gcc-mingw-w64-<arch>-win32: the package without the suffix adds
# the posix-threads compiler, 50 MB each, and x86_64-w64-mingw32-gcc is the
# win32 one with or without it.
#
# Usage: tools/build/ci-apt-install.sh PACKAGE...
# Exit:  0 all installed, 1 apt failed four times, 2 bad arguments.

set -euo pipefail

if [[ $# -eq 0 ]]; then
    echo "usage: $0 PACKAGE..." >&2
    exit 2
fi
missing=()
for package in "$@"; do
    # Also keeps apt options out: --install-recommends would undo this script.
    if [[ ! "${package}" =~ ^[a-z0-9][a-z0-9+.-]+$ ]]; then
        echo "ci-apt-install: not a package name: '${package}'" >&2
        exit 2
    fi
    if [[ "$(dpkg-query -W -f '${db:Status-Status}' "${package}" 2>/dev/null)" != installed ]]; then
        missing+=("${package}")
    fi
done
if [[ ${#missing[@]} -eq 0 ]]; then
    echo "ci-apt-install: already installed: $*"
    exit 0
fi

# Again after a pause: mirrors fail for a moment now and then. An install that
# was cut off goes on from the files it already has.
for attempt in 1 2 3 4; do
    if sudo apt-get update; then break; fi
    sleep $((attempt * 5))
done
for attempt in 1 2 3 4; do
    if sudo timeout 600 apt-get install -y --no-install-recommends "${missing[@]}"; then exit 0; fi
    if [[ "${attempt}" == 4 ]]; then break; fi
    sleep $((attempt * 5))
done
echo "ci-apt-install: apt-get install failed after 4 attempts" >&2
exit 1
