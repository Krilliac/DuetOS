#!/usr/bin/env bash
# tools/test/qemu-without-packages.sh - does QEMU still do what the CI jobs ask
# of it when some installed packages are not there?
#
# WHY: a CI job names every package it installs (tools/build/ci-apt-install.sh,
# test-ci-apt-install-contract.py). Before a package is dropped from a list this
# shows, on a machine that has it, what would be missing.
#
# USAGE (root, for a mount namespace of its own; nothing outside it changes):
#   tools/test/qemu-without-packages.sh PACKAGE...
#   tools/test/qemu-without-packages.sh PACKAGE... -- COMMAND [ARG...]
# Hides the files of the packages, then starts QEMU with each device, network
# card, display and firmware the smokes use, or runs COMMAND instead.
# Programs in /usr/bin and /usr/sbin stay visible.
#
# EXIT: 0 all of it works, 1 something is missing, 2 usage or environment.
#
# EXAMPLE, the packages dropped on 2026-12-24:
#   qemu-without-packages.sh qemu-system-gui qemu-system-modules-opengl \
#     qemu-system-modules-spice qemu-block-extra qemu-utils \
#     ipxe-qemu-256k-compat-efi-roms cpu-checker msr-tools
set -euo pipefail

check_qemu() {
    local qemu=qemu-system-x86_64 bad=0 tmp d v m n
    tmp="$(mktemp -d)"
    trap 'rm -rf "${tmp}"' RETURN
    for d in nvme ide-hd ahci intel-iommu amd-iommu qemu-xhci virtio-rng-pci virtio-net-pci virtio-blk-pci \
        virtio-keyboard-pci virtio-serial-pci virtconsole virtio-balloon-pci virtio-vga virtio-gpu-pci VGA \
        bochs-display vmware-svga cirrus-vga e1000 e1000e igb pcnet rtl8139 vfio-pci usb-kbd usb-mouse usb-tablet \
        usb-storage usb-audio usb-net usb-hub usb-ccid intel-hda ich9-intel-hda hda-duplex hda-output sdhci-pci \
        sd-card tpm-tis pcie-root-port pcie-pci-bridge pxb-pcie isa-debug-exit; do
        if ! "${qemu}" -device "${d},help" > /dev/null 2> "${tmp}/err"; then
            echo "MISSING device ${d}: $(head -1 "${tmp}/err")"
            bad=$((bad + 1))
        fi
    done
    start() {
        local rc=0
        echo quit | timeout 30 "${qemu}" -display none -monitor stdio -S "$@" > "${tmp}/out" 2>&1 || rc=$?
        if [[ ${rc} -ne 0 ]] || grep -qiE 'failed|could not|error|not a valid' "${tmp}/out"; then
            echo "FAIL rc=${rc}: $*"
            grep -vE '^QEMU|\(qemu\)' "${tmp}/out" | head -3 || true
            bad=$((bad + 1))
        fi
    }
    for m in pc q35; do
        for v in std virtio vmware cirrus none; do start -M "${m}" -vga "${v}"; done
    done
    for n in e1000 e1000e pcnet rtl8139 igb virtio-net-pci; do
        start -M q35 -nodefaults -netdev user,id=n0 -device "${n},netdev=n0"
    done
    start -M q35 -nodefaults -netdev user,id=n0 -audiodev none,id=a0 -device qemu-xhci -device usb-net,netdev=n0 \
        -device usb-kbd -device usb-mouse -device usb-tablet -device usb-audio,audiodev=a0
    # A named backend each time: the default one needs a sound card in the host.
    start -M q35 -audiodev "wav,id=a0,path=${tmp}/a.wav" -device intel-hda -device hda-output,audiodev=a0
    start -M q35 -audiodev none,id=a0 -device ich9-intel-hda -device hda-duplex,audiodev=a0
    start -M q35 -device virtio-gpu-pci -device virtio-vga -device bochs-display -device virtio-keyboard-pci \
        -device virtio-serial-pci -device virtconsole,chardev=c0 -chardev "file,id=c0,path=${tmp}/c0"
    start -M q35 -device sdhci-pci -device amd-iommu
    start -M q35,kernel-irqchip=split -device intel-iommu,intremap=on -device pxb-pcie,bus_nr=128 \
        -device pcie-root-port -device pcie-pci-bridge
    if [[ -f /usr/share/ovmf/OVMF.fd ]]; then
        start -M q35 -bios /usr/share/ovmf/OVMF.fd
    fi
    echo "qemu-without-packages: ${bad} missing"
    if [[ ${bad} -ne 0 ]]; then
        return 1 # not a bare test: set -e would skip the clean-up
    fi
}

# Second half, inside the namespace: $1 lists the files to hide.
if [[ "${1:-}" == --hidden ]]; then
    list="$2"
    shift 2
    hidden=0
    while read -r dir; do
        case "${dir}" in
            /usr/share/doc/* | /usr/share/man/* | /usr/share/lintian/* | /usr/share/locale/* | /usr/share/icons/* | \
                /usr/share/applications* | /usr/bin | /usr/sbin | /bin | /sbin) continue ;;
        esac
        # A directory of links to everything but the hidden files takes its place.
        kept="${list%/*}/kept${dir//\//_}"
        mkdir -p "${kept}"
        mount --bind "${dir}" "${kept}"
        mount -t tmpfs none "${dir}"
        for entry in "${kept}"/* "${kept}"/.[!.]*; do
            [[ -e "${entry}" || -L "${entry}" ]] || continue
            name="${entry##*/}"
            if [[ ! -d "${entry}" ]] && grep -qxF "${dir}/${name}" "${list}"; then
                hidden=$((hidden + 1))
            else
                ln -s "${entry}" "${dir}/${name}"
            fi
        done
    done < <(while read -r f; do if [[ -f "$f" || -L "$f" ]]; then echo "${f%/*}"; fi; done < "${list}" | sort -u)
    echo "qemu-without-packages: ${hidden} files hidden"
    if [[ $# -gt 0 ]]; then
        exec "$@"
    fi
    check_qemu
    exit
fi

packages=()
while [[ $# -gt 0 && "$1" != -- ]]; do
    packages+=("$1")
    shift
done
[[ $# -gt 0 ]] && shift
if [[ ${#packages[@]} -eq 0 || "$(id -u)" -ne 0 ]]; then
    echo "usage (as root): $0 PACKAGE... [-- COMMAND [ARG...]]" >&2
    exit 2
fi
work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT
if ! dpkg -L "${packages[@]}" > "${work}/all"; then
    echo "qemu-without-packages: not all of these are installed; hiding only what is not there proves nothing" >&2
    exit 2
fi
sort -u "${work}/all" > "${work}/files"
unshare -m bash -c 'mount --make-rprivate / && exec bash "$@"' _ "$(realpath "$0")" --hidden "${work}/files" "$@"
