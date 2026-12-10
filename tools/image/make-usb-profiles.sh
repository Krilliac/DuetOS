#!/usr/bin/env bash
# Turnkey builder for DuetOS bare-metal UEFI removable-media image profiles.
#
# Safety boundary: writes ONLY ordinary regular files inside --out-dir.
# Never enumerates host disks, elevates privileges, mounts filesystems, or
# writes directly to physical USB devices (even when --force is passed).

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly SCRIPT_DIR
readonly BUILDER="${SCRIPT_DIR}/build-removable-media.sh"

usage()
{
    cat >&2 <<'USAGE'
usage: tools/image/make-usb-profiles.sh \
       --kernel <duetos-kernel.elf> --out-dir <directory> \
       [--size-mib 128] [--uefi-direct <path/to/BOOTX64.EFI>] \
       [--log-partition-mib 8] [--profile all|node|main|generic|probe] [--force]

Profiles built (default --profile all):
  duetos-node.img     Node1 (Ryzen 7 255 + RX 9060 XT + RTL8125) 10.77.0.2/30 gw 10.77.0.1
  duetos-main.img     Main  (Ryzen 9 9900X3D + RTX 5070 Ti)      10.77.0.1/30 gw 10.77.0.2
  duetos-generic.img  Generic 2016-2026 PC (DHCP + safe/probe GRUB menu)
  duetos-probe.img    Auto hardware probe (boot=tty duetos-hw-probe=1 no-disk-write=1)
USAGE
    exit 2
}

KERNEL=""
OUT_DIR=""
SIZE_MIB=128
UEFI_DIRECT=""
LOG_PARTITION_MIB=8
PROFILE="all"
FORCE=0

is_device_like_path()
{
    local p="$1"
    local lower="${p,,}"
    case "${lower}" in
    /dev|/dev/*|*physicaldrive*|\\\\.\\*|\\\\?\\*|//./*|//?/*)
        return 0
        ;;
    esac
    return 1
}

strip_trailing_slashes()
{
    local p="$1"
    while [[ "${#p}" -gt 1 && "${p}" == */ ]]; do
        p="${p%/}"
    done
    printf '%s\n' "${p}"
}

check_ancestors_not_device()
{
    local cur
    cur="$(strip_trailing_slashes "$1")"
    local depth="${2:-0}"

    if [[ -z "${cur}" ]] || (( depth > 16 )); then
        return 1
    fi

    if is_device_like_path "${cur}"; then
        return 1
    fi

    while [[ ! -e "${cur}" && ! -L "${cur}" ]]; do
        local parent
        parent="$(dirname -- "${cur}")"
        if [[ "${parent}" == "${cur}" ]]; then
            break
        fi
        cur="${parent}"
        if is_device_like_path "${cur}"; then
            return 1
        fi
    done

    if [[ -e "${cur}" || -L "${cur}" ]]; then
        if is_device_like_path "${cur}" || [[ -b "${cur}" || -c "${cur}" || -p "${cur}" || -S "${cur}" ]]; then
            return 1
        fi

        if [[ -d "${cur}" ]]; then
            local resolved
            if ! resolved="$(cd -- "${cur}" 2>/dev/null && pwd -P)"; then
                return 1
            fi
            if is_device_like_path "${resolved}"; then
                return 1
            fi
        fi

        local parent_dir
        parent_dir="$(dirname -- "${cur}")"
        local base_name
        base_name="$(basename -- "${cur}")"
        local resolved_parent=""
        if [[ -d "${parent_dir}" ]]; then
            if ! resolved_parent="$(cd -- "${parent_dir}" 2>/dev/null && pwd -P)"; then
                return 1
            fi
            local resolved_candidate="${resolved_parent}"
            if [[ "${base_name}" != "/" && "${base_name}" != "." ]]; then
                resolved_candidate="${resolved_parent%/}/${base_name}"
            fi
            if is_device_like_path "${resolved_parent}" || is_device_like_path "${resolved_candidate}"; then
                return 1
            fi
        fi

        if [[ -L "${cur}" ]]; then
            if [[ ! -e "${cur}" ]]; then
                return 1
            fi
            local link_target=""
            if command -v readlink >/dev/null 2>&1; then
                link_target="$(readlink -- "${cur}" 2>/dev/null || true)"
            fi
            if [[ -z "${link_target}" ]] || is_device_like_path "${link_target}"; then
                return 1
            fi
            local next_target="${link_target}"
            if [[ "${link_target}" != /* && "${link_target}" != [A-Za-z]:* && -n "${resolved_parent}" ]]; then
                next_target="${resolved_parent%/}/${link_target}"
            fi
            if ! check_ancestors_not_device "${next_target}" $((depth + 1)); then
                return 1
            fi
        fi
    fi
    return 0
}

while [[ $# -gt 0 ]]; do
    case "$1" in
    --kernel)
        [[ $# -ge 2 ]] || usage
        KERNEL="$2"
        shift 2
        ;;
    --out-dir)
        [[ $# -ge 2 ]] || usage
        OUT_DIR="$2"
        shift 2
        ;;
    --size-mib)
        [[ $# -ge 2 ]] || usage
        SIZE_MIB="$2"
        shift 2
        ;;
    --uefi-direct)
        [[ $# -ge 2 ]] || usage
        UEFI_DIRECT="$2"
        shift 2
        ;;
    --log-partition-mib)
        [[ $# -ge 2 ]] || usage
        LOG_PARTITION_MIB="$2"
        shift 2
        ;;
    --profile)
        [[ $# -ge 2 ]] || usage
        PROFILE="$2"
        shift 2
        ;;
    --force)
        FORCE=1
        shift
        ;;
    -h|--help)
        usage
        ;;
    *)
        echo "error: unknown argument: $1" >&2
        usage
        ;;
    esac
done

[[ -n "${KERNEL}" && -n "${OUT_DIR}" ]] || usage

# Physical-device & non-regular-target gate precedes every filesystem operation.
if is_device_like_path "${OUT_DIR}"; then
    echo "error: refusing device-like --out-dir: ${OUT_DIR}" >&2
    exit 2
fi
OUT_DIR_CHECK="$(strip_trailing_slashes "${OUT_DIR}")"
if is_device_like_path "${OUT_DIR_CHECK}"; then
    echo "error: refusing device-like --out-dir: ${OUT_DIR}" >&2
    exit 2
fi
if [[ -b "${OUT_DIR_CHECK}" || -c "${OUT_DIR_CHECK}" ]]; then
    echo "error: refusing block-device --out-dir: ${OUT_DIR}" >&2
    exit 2
fi
if [[ -L "${OUT_DIR_CHECK}" || -p "${OUT_DIR_CHECK}" || -S "${OUT_DIR_CHECK}" || ( -e "${OUT_DIR_CHECK}" && ! -d "${OUT_DIR_CHECK}" ) ]]; then
    echo "error: refusing non-directory or symlink --out-dir: ${OUT_DIR}" >&2
    exit 2
fi
if ! check_ancestors_not_device "${OUT_DIR_CHECK}"; then
    echo "error: refusing device-like --out-dir ancestor: ${OUT_DIR}" >&2
    exit 2
fi

case "${PROFILE}" in
all|node|main|generic|probe)
    ;;
*)
    echo "error: --profile must be all, node, main, generic, or probe" >&2
    exit 2
    ;;
esac

if [[ ! "${SIZE_MIB}" =~ ^[0-9]+$ ]] || (( 10#${SIZE_MIB} < 64 || 10#${SIZE_MIB} > 4096 )); then
    echo "error: --size-mib must be an integer from 64 through 4096" >&2
    exit 2
fi
SIZE_MIB=$((10#${SIZE_MIB}))
if [[ ! "${LOG_PARTITION_MIB}" =~ ^[0-9]+$ ]] || (( 10#${LOG_PARTITION_MIB} < 4 || 10#${LOG_PARTITION_MIB} > 64 )); then
    echo "error: --log-partition-mib must be an integer from 4 through 64" >&2
    exit 2
fi
LOG_PARTITION_MIB=$((10#${LOG_PARTITION_MIB}))
if (( SIZE_MIB - LOG_PARTITION_MIB - 2 < 32 )); then
    echo "error: --size-mib ${SIZE_MIB} with --log-partition-mib ${LOG_PARTITION_MIB} leaves less than 32 MiB for the ESP" >&2
    exit 2
fi

if is_device_like_path "${KERNEL}" || [[ -b "${KERNEL}" || -c "${KERNEL}" || -p "${KERNEL}" || -S "${KERNEL}" || ! -f "${KERNEL}" ]]; then
    echo "error: kernel ELF not found: ${KERNEL}" >&2
    exit 2
fi
if ! check_ancestors_not_device "${KERNEL}"; then
    echo "error: refusing device-like kernel path: ${KERNEL}" >&2
    exit 2
fi

if [[ -n "${UEFI_DIRECT}" ]]; then
    if is_device_like_path "${UEFI_DIRECT}" || [[ -b "${UEFI_DIRECT}" || -c "${UEFI_DIRECT}" || -p "${UEFI_DIRECT}" || -S "${UEFI_DIRECT}" || ! -f "${UEFI_DIRECT}" ]]; then
        echo "error: UEFI direct loader not found: ${UEFI_DIRECT}" >&2
        exit 2
    fi
    if ! check_ancestors_not_device "${UEFI_DIRECT}"; then
        echo "error: refusing device-like UEFI direct loader path: ${UEFI_DIRECT}" >&2
        exit 2
    fi
fi

if [[ ! -x "${BUILDER}" && ! -f "${BUILDER}" ]]; then
    echo "error: removable-media builder not found: ${BUILDER}" >&2
    exit 2
fi

mkdir -p -- "${OUT_DIR_CHECK}"
OUT_DIR="$(cd -- "${OUT_DIR_CHECK}" && pwd -P)"

# Re-check resolved canonical directory against device roots.
if is_device_like_path "${OUT_DIR}"; then
    echo "error: refusing device-like resolved --out-dir: ${OUT_DIR}" >&2
    exit 2
fi

PROFILES_TO_BUILD=()
case "${PROFILE}" in
all)
    PROFILES_TO_BUILD=(node main generic probe)
    ;;
*)
    PROFILES_TO_BUILD=("${PROFILE}")
    ;;
esac

# Validate every target path up front before starting any build so a single
# non-regular target aborts cleanly without leaving partial sibling images.
for prof in "${PROFILES_TO_BUILD[@]}"; do
    target="${OUT_DIR}/duetos-${prof}.img"
    if is_device_like_path "${target}" || [[ -b "${target}" || -c "${target}" ]]; then
        echo "error: refusing device-like output target: ${target}" >&2
        exit 2
    fi
    if [[ -L "${target}" || -p "${target}" || -S "${target}" || ( -e "${target}" && ! -f "${target}" ) ]]; then
        echo "error: refusing non-regular output target: ${target}" >&2
        exit 2
    fi
    if [[ -e "${target}" && "${FORCE}" != 1 ]]; then
        echo "error: output already exists (use --force for a regular file): ${target}" >&2
        exit 2
    fi
done

COMMON_ARGS=(
    --kernel "${KERNEL}"
    --size-mib "${SIZE_MIB}"
    --log-partition-mib "${LOG_PARTITION_MIB}"
)
if [[ -n "${UEFI_DIRECT}" ]]; then
    COMMON_ARGS+=(--uefi-direct "${UEFI_DIRECT}")
fi
if [[ "${FORCE}" == 1 ]]; then
    COMMON_ARGS+=(--force)
fi

build_profile()
{
    local name="$1"
    local desc="$2"
    shift 2
    local out="${OUT_DIR}/duetos-${name}.img"

    echo "[usb-profiles] building duetos-${name}.img (${desc})"
    bash "${BUILDER}" "${COMMON_ARGS[@]}" --output "${out}" "$@"
}

BUILT_FILES=()
for prof in "${PROFILES_TO_BUILD[@]}"; do
    case "${prof}" in
    node)
        build_profile "node" "Node1: Ryzen 7 255 + RX 9060 XT + RTL8125; 10.77.0.2/30 gw 10.77.0.1" \
            --boot-mode interactive \
            --static-ip 10.77.0.2/30 \
            --gateway 10.77.0.1
        BUILT_FILES+=("${OUT_DIR}/duetos-node.img")
        ;;
    main)
        build_profile "main" "Main: Ryzen 9 9900X3D + RTX 5070 Ti; 10.77.0.1/30 gw 10.77.0.2" \
            --boot-mode interactive \
            --static-ip 10.77.0.1/30 \
            --gateway 10.77.0.2
        BUILT_FILES+=("${OUT_DIR}/duetos-main.img")
        ;;
    generic)
        build_profile "generic" "Generic 2016-2026 PC: DHCP + Safe/Probe GRUB menu" \
            --boot-mode interactive
        BUILT_FILES+=("${OUT_DIR}/duetos-generic.img")
        ;;
    probe)
        build_profile "probe" "Hardware Probe: auto serial/log recon, read-only" \
            --boot-mode probe
        BUILT_FILES+=("${OUT_DIR}/duetos-probe.img")
        ;;
    esac
done

echo "[usb-profiles] complete (${#BUILT_FILES[@]} image(s) in ${OUT_DIR}):"
for img in "${BUILT_FILES[@]}"; do
    if command -v sha256sum >/dev/null 2>&1; then
        digest="$(sha256sum "${img}" | awk '{print $1}')"
        echo "  ${img}  sha256=${digest}"
    else
        echo "  ${img}"
    fi
done
echo "[usb-profiles] note: write an image to removable media separately after verifying target identity."
