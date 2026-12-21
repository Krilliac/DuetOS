#!/usr/bin/env bash
#
# tools/qemu/vfio-args.sh -- VFIO PCI passthrough helpers (HANDOFF 4 Route A:
# QEMU + vfio-pci on a native Linux host). Sourced by tools/qemu/run.sh and
# tools/test/profile-boot-smoke.sh; never executed directly.
#
#   duetos_vfio_normalize_bdf <bdf>  print DDDD:BB:DD.F (lowercase) or return 1
#   duetos_vfio_collect [argv...]    split `--vfio <bdf>` / `--vfio=<bdf>` out
#                                    of argv, merge DUETOS_VFIO="<bdf>[,...]",
#                                    de-duplicate, and set DUETOS_VFIO_BDFS,
#                                    DUETOS_VFIO_REST_ARGS, and
#                                    DUETOS_VFIO_DEVICE_ARGS. Returns 2 on a
#                                    malformed address or a dangling --vfio.
#   duetos_vfio_preflight <bdf>      fail-closed host checks; prints the reason
#                                    on stdout and returns 1 on failure.
#
# Env:
#   DUETOS_VFIO_HOST_ROOT       Relocates /sys and /dev/vfio lookups for
#                               hermetic contract tests (default: empty = real
#                               host root).
#   DUETOS_VFIO_ALLOW_STORAGE=1 Permits passing through a mass-storage
#                               controller (PCI class 0x01xxxx). Only set this
#                               for a wiped, disposable disk.
# Host setup: wiki/tooling/Hardware-Passthrough.md.

duetos_vfio_normalize_bdf() {
    local LC_ALL=C
    local raw="$1"
    if [[ "${raw}" == *$'\n'* || "${raw}" == *$'\r'* ]]; then
        return 1
    fi
    raw="${raw,,}"
    # Domain optional (4-8 hex digits; VMD domains exceed 4), device 00-1f,
    # function 0-7. Hex only, so the value is safe to splice into QEMU's
    # comma-separated -device option string.
    if [[ ! "${raw}" =~ ^(([0-9a-f]{4,8}):)?([0-9a-f]{2}):([01][0-9a-f])\.([0-7])$ ]]; then
        return 1
    fi
    printf '%s:%s:%s.%s\n' "${BASH_REMATCH[2]:-0000}" "${BASH_REMATCH[3]}" \
        "${BASH_REMATCH[4]}" "${BASH_REMATCH[5]}"
}

duetos_vfio_collect() {
    DUETOS_VFIO_BDFS=()
    DUETOS_VFIO_REST_ARGS=()
    DUETOS_VFIO_DEVICE_ARGS=()
    local requested=()
    local env_list="${DUETOS_VFIO:-}"
    if [[ "${env_list}" == *$'\n'* || "${env_list}" == *$'\r'* ]]; then
        echo "error: invalid PCI address in DUETOS_VFIO (contains newline)" >&2
        return 2
    fi
    if [[ -n "${env_list}" ]]; then
        local IFS=$' \t'
        read -r -a requested <<< "${env_list//,/ }"
    fi
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --vfio)
                if [[ $# -lt 2 ]]; then
                    echo "error: --vfio needs a PCI address (e.g. --vfio 0000:03:00.0)" >&2
                    return 2
                fi
                requested+=("$2")
                shift 2
                ;;
            --vfio=*)
                requested+=("${1#--vfio=}")
                shift
                ;;
            *)
                DUETOS_VFIO_REST_ARGS+=("$1")
                shift
                ;;
        esac
    done
    local item="" bdf=""
    local seen=" "
    for item in "${requested[@]}"; do
        if ! bdf="$(duetos_vfio_normalize_bdf "${item}")"; then
            echo "error: invalid PCI address '${item}' (want [DDDD:]BB:DD.F, hex)" >&2
            return 2
        fi
        if [[ "${seen}" == *" ${bdf} "* ]]; then
            continue
        fi
        seen+="${bdf} "
        DUETOS_VFIO_DEVICE_ARGS+=(-device "vfio-pci,host=${bdf},id=vfio${#DUETOS_VFIO_BDFS[@]}")
        DUETOS_VFIO_BDFS+=("${bdf}")
    done
    return 0
}

duetos_vfio_preflight() {
    local LC_ALL=C
    local raw_bdf="$1"
    local bdf=""
    if ! bdf="$(duetos_vfio_normalize_bdf "${raw_bdf}")"; then
        echo "invalid PCI address '${raw_bdf}'"
        return 1
    fi
    local root="${DUETOS_VFIO_HOST_ROOT:-}"
    root="${root%/}"
    local sysfs="${root}/sys"
    local devroot="${root}/dev/vfio"
    local dev="${sysfs}/bus/pci/devices/${bdf}"
    local driver="" group="" member="" member_driver="" pci_class="" boot_vga_val=""
    if [[ ! -d "${dev}" ]]; then
        echo "no such PCI device on this host (${dev} missing)"
        return 1
    fi
    if [[ -L "${dev}/driver" ]]; then
        driver="$(basename -- "$(readlink -- "${dev}/driver")")"
    fi
    if [[ "${driver}" != "vfio-pci" ]]; then
        echo "bound to '${driver:-<no driver>}', not vfio-pci (bind it first: wiki/tooling/Hardware-Passthrough.md)"
        return 1
    fi
    if [[ -e "${dev}/boot_vga" ]]; then
        if [[ ! -r "${dev}/boot_vga" ]]; then
            echo "cannot read ${dev}/boot_vga; refusing to risk the host's boot VGA device"
            return 1
        fi
        boot_vga_val="$(< "${dev}/boot_vga")"
        boot_vga_val="${boot_vga_val//[[:space:]]/}"
        if [[ "${boot_vga_val}" == "1" ]]; then
            echo "this is the host's boot VGA device; passing through the primary GPU is refused"
            return 1
        fi
    fi
    if [[ ! -r "${dev}/class" ]]; then
        echo "cannot read PCI class (${dev}/class missing)"
        return 1
    fi
    pci_class="$(< "${dev}/class")"
    pci_class="${pci_class//[[:space:]]/}"
    pci_class="${pci_class,,}"
    if [[ "${pci_class}" == 0x01* && "${DUETOS_VFIO_ALLOW_STORAGE:-0}" != "1" ]]; then
        echo "mass-storage controller (${pci_class}); the guest's storage self-tests and panic writers write to disks they find. Set DUETOS_VFIO_ALLOW_STORAGE=1 only for a disposable disk"
        return 1
    fi
    if [[ ! -L "${dev}/iommu_group" ]]; then
        echo "no IOMMU group (IOMMU disabled in firmware or on the host kernel cmdline?)"
        return 1
    fi
    group="$(basename -- "$(readlink -- "${dev}/iommu_group")")"
    if [[ ! "${group}" =~ ^[0-9]+$ ]]; then
        echo "invalid IOMMU group '${group}'"
        return 1
    fi
    if [[ ! -d "${dev}/iommu_group/devices" ]]; then
        echo "IOMMU group ${group} has no devices directory"
        return 1
    fi
    local saw_member=0
    for member in "${dev}/iommu_group/devices/"*; do
        [[ -e "${member}" ]] || continue
        saw_member=1
        member_driver=""
        if [[ -L "${member}/driver" ]]; then
            member_driver="$(basename -- "$(readlink -- "${member}/driver")")"
        fi
        case "${member_driver}" in
            vfio-pci | pci-stub | pcieport | "") ;;
            *)
                echo "IOMMU group ${group} also holds $(basename -- "${member}") bound to ${member_driver}; every endpoint in the group must be detached from its host driver"
                return 1
                ;;
        esac
    done
    if [[ ${saw_member} -eq 0 ]]; then
        echo "IOMMU group ${group} has no device entries"
        return 1
    fi
    if [[ ! -r "${devroot}/vfio" || ! -w "${devroot}/vfio" ]]; then
        echo "${devroot}/vfio (VFIO container) missing or not read+writable (modprobe vfio-pci; check permissions)"
        return 1
    fi
    if [[ ! -r "${devroot}/${group}" || ! -w "${devroot}/${group}" ]]; then
        echo "${devroot}/${group} is not readable+writable by $(id -un) (chown it or run as root)"
        return 1
    fi
    return 0
}
