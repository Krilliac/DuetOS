#!/usr/bin/env bash
# Build a DuetOS UEFI removable-media image as an ordinary host file.
#
# Safety boundary: this tool never accepts a physical-device-shaped output.
# It does not discover disks, mount partitions, elevate privileges, or copy an
# image onto removable media.  Those operations are intentionally out of scope.

set -euo pipefail

usage()
{
    cat >&2 <<'USAGE'
usage: tools/image/build-removable-media.sh \
       --kernel <duetos-kernel.elf> --output <regular-file.img> \
       [--size-mib 128] [--boot-mode interactive|smoke|probe] \
       [--safe-mode] [--no-disk-write] [--autologin] [--extra-cmdline "<tokens>"] \
       [--uefi-direct <path/to/BOOTX64.EFI>] [--log-partition-mib 4..64] \
       [--static-ip <a.b.c.d/prefix>] [--static-iface 0..3] \
       [--gateway <a.b.c.d>] [--dns <a.b.c.d>] [--force]
  --autologin  lab media only: add autologin=1 (needs a DUETOS_LAB_BUILD=ON kernel;
               a shipped kernel refuses it and keeps the login gate up)
USAGE
    exit 2
}

KERNEL=""
OUTPUT=""
SIZE_MIB=128
BOOT_MODE="interactive"
SAFE_MODE=0
NO_DISK_WRITE=0
EXTRA_CMDLINE=""
EXTRA_CMDLINE_SET=0
UEFI_DIRECT=""
LOG_PARTITION_MIB=0
LOG_PARTITION_SET=0
STATIC_IP=""
STATIC_IFACE=0
STATIC_IFACE_SET=0
GATEWAY=""
DNS=""
FORCE=0
AUTOLOGIN=0

ipv4_to_u32()
{
    local text="$1"
    [[ "${text}" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]] || return 1
    local a="${BASH_REMATCH[1]}" b="${BASH_REMATCH[2]}" c="${BASH_REMATCH[3]}" d="${BASH_REMATCH[4]}"
    local octet value=0
    for octet in "${a}" "${b}" "${c}" "${d}"; do
        [[ "${octet}" =~ ^[0-9]{1,3}$ ]] || return 1
        local numeric=$((10#${octet}))
        (( numeric <= 255 )) || return 1
        value=$(((value << 8) | numeric))
    done
    printf '%u\n' "${value}"
}

ipv4_is_usable_unicast()
{
    local value="$1"
    local first=$(((value >> 24) & 255))
    (( first != 0 && first != 127 && first < 224 ))
}

ipv4_is_usable_host()
{
    local value="$1"
    local prefix="$2"
    ipv4_is_usable_unicast "${value}" || return 1
    (( prefix >= 31 )) && return 0
    local host_mask=$(((1 << (32 - prefix)) - 1))
    local host=$((value & host_mask))
    (( host != 0 && host != host_mask ))
}

is_device_like_path()
{
    local p="$1"
    case "${p}" in
    /dev/*|*PhysicalDrive*|\\\\.\\*|\\\\?\\*)
        return 0
        ;;
    esac
    return 1
}

append_token_once()
{
    local current="$1"
    local token="$2"
    case " ${current} " in
    *" ${token} "*)
        printf '%s' "${current}"
        ;;
    *)
        if [[ -n "${current}" ]]; then
            printf '%s %s' "${current}" "${token}"
        else
            printf '%s' "${token}"
        fi
        ;;
    esac
}

while [[ $# -gt 0 ]]; do
    case "$1" in
    --kernel)
        [[ $# -ge 2 ]] || usage
        KERNEL="$2"
        shift 2
        ;;
    --output)
        [[ $# -ge 2 ]] || usage
        OUTPUT="$2"
        shift 2
        ;;
    --size-mib)
        [[ $# -ge 2 ]] || usage
        SIZE_MIB="$2"
        shift 2
        ;;
    --boot-mode)
        [[ $# -ge 2 ]] || usage
        BOOT_MODE="$2"
        shift 2
        ;;
    --safe-mode)
        SAFE_MODE=1
        shift
        ;;
    --no-disk-write)
        NO_DISK_WRITE=1
        shift
        ;;
    --autologin)
        AUTOLOGIN=1
        shift
        ;;
    --extra-cmdline)
        [[ $# -ge 2 ]] || usage
        EXTRA_CMDLINE="$2"
        EXTRA_CMDLINE_SET=1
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
        LOG_PARTITION_SET=1
        shift 2
        ;;
    --static-ip)
        [[ $# -ge 2 ]] || usage
        STATIC_IP="$2"
        shift 2
        ;;
    --static-iface)
        [[ $# -ge 2 ]] || usage
        STATIC_IFACE="$2"
        STATIC_IFACE_SET=1
        shift 2
        ;;
    --gateway)
        [[ $# -ge 2 ]] || usage
        GATEWAY="$2"
        shift 2
        ;;
    --dns)
        [[ $# -ge 2 ]] || usage
        DNS="$2"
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

[[ -n "${KERNEL}" && -n "${OUTPUT}" ]] || usage

# This gate deliberately precedes every prerequisite check and file-opening
# operation. --force can replace a regular file, never weaken target identity.
if is_device_like_path "${OUTPUT}"; then
    echo "error: refusing device-like output: ${OUTPUT}" >&2
    exit 2
fi
if [[ -b "${OUTPUT}" ]]; then
    echo "error: refusing block-device output: ${OUTPUT}" >&2
    exit 2
fi
if [[ -L "${OUTPUT}" || ( -e "${OUTPUT}" && ! -f "${OUTPUT}" ) ]]; then
    echo "error: refusing non-regular output: ${OUTPUT}" >&2
    exit 2
fi
if [[ -e "${OUTPUT}" && "${FORCE}" != 1 ]]; then
    echo "error: output already exists (use --force for a regular file): ${OUTPUT}" >&2
    exit 2
fi
OUTPUT_PARENT_CHECK="$(dirname -- "${OUTPUT}")"
OUTPUT_NAME_CHECK="$(basename -- "${OUTPUT}")"
if [[ -d "${OUTPUT_PARENT_CHECK}" ]]; then
    RESOLVED_PARENT_CHECK="$(cd "${OUTPUT_PARENT_CHECK}" && pwd -P)"
    RESOLVED_OUTPUT_CHECK="${RESOLVED_PARENT_CHECK}/${OUTPUT_NAME_CHECK}"
    if is_device_like_path "${RESOLVED_OUTPUT_CHECK}"; then
        echo "error: refusing device-like output: ${OUTPUT} (resolved: ${RESOLVED_OUTPUT_CHECK})" >&2
        exit 2
    fi
    if [[ -b "${RESOLVED_OUTPUT_CHECK}" ]]; then
        echo "error: refusing block-device output: ${OUTPUT} (resolved: ${RESOLVED_OUTPUT_CHECK})" >&2
        exit 2
    fi
fi

if [[ "${BOOT_MODE}" != "interactive" && "${BOOT_MODE}" != "smoke" && "${BOOT_MODE}" != "probe" ]]; then
    echo "error: --boot-mode must be interactive, smoke, or probe" >&2
    exit 2
fi

if [[ "${EXTRA_CMDLINE_SET}" == 1 ]]; then
    if [[ -z "${EXTRA_CMDLINE}" || "${#EXTRA_CMDLINE}" -gt 512 ||
          "${EXTRA_CMDLINE}" == *$'\n'* || "${EXTRA_CMDLINE}" == *$'\r'* ||
          "${EXTRA_CMDLINE}" == *$'\t'* ||
          ! "${EXTRA_CMDLINE}" =~ ^[A-Za-z0-9_./:=,@+-]+(\ +[A-Za-z0-9_./:=,@+-]+)*$ ]]; then
        echo "error: invalid --extra-cmdline (expected safe ASCII printable tokens without quotes or newlines)" >&2
        exit 2
    fi
fi

if [[ -z "${STATIC_IP}" ]]; then
    if [[ -n "${GATEWAY}" ]]; then
        echo "error: --gateway requires --static-ip" >&2
        exit 2
    fi
    if [[ -n "${DNS}" ]]; then
        echo "error: --dns requires --static-ip" >&2
        exit 2
    fi
    if [[ "${STATIC_IFACE_SET}" == 1 ]]; then
        echo "error: --static-iface requires --static-ip" >&2
        exit 2
    fi
else
    if [[ "${STATIC_IP}" != */* || "${STATIC_IP#*/}" == */* ]]; then
        echo "error: invalid --static-ip (expected a.b.c.d/prefix)" >&2
        exit 2
    fi
    STATIC_ADDRESS="${STATIC_IP%/*}"
    STATIC_PREFIX="${STATIC_IP#*/}"
    if [[ ! "${STATIC_PREFIX}" =~ ^[0-9]+$ ]] || (( 10#${STATIC_PREFIX} < 1 || 10#${STATIC_PREFIX} > 32 )); then
        echo "error: invalid --static-ip prefix (expected 1 through 32)" >&2
        exit 2
    fi
    STATIC_PREFIX=$((10#${STATIC_PREFIX}))
    if ! STATIC_IP_VALUE="$(ipv4_to_u32 "${STATIC_ADDRESS}")" ||
       ! ipv4_is_usable_host "${STATIC_IP_VALUE}" "${STATIC_PREFIX}"; then
        echo "error: invalid --static-ip address" >&2
        exit 2
    fi
    if [[ ! "${STATIC_IFACE}" =~ ^[0-3]$ ]]; then
        echo "error: --static-iface must be an integer from 0 through 3" >&2
        exit 2
    fi
    if [[ -n "${GATEWAY}" ]]; then
        if ! GATEWAY_VALUE="$(ipv4_to_u32 "${GATEWAY}")" ||
           ! ipv4_is_usable_host "${GATEWAY_VALUE}" "${STATIC_PREFIX}"; then
            echo "error: invalid --gateway address" >&2
            exit 2
        fi
        if (( GATEWAY_VALUE == STATIC_IP_VALUE )); then
            echo "error: --gateway must differ from --static-ip" >&2
            exit 2
        fi
        if (( STATIC_PREFIX == 32 )); then
            echo "error: --gateway is not supported with a /32 static address" >&2
            exit 2
        fi
        NETWORK_MASK=$(((0xFFFFFFFF << (32 - STATIC_PREFIX)) & 0xFFFFFFFF))
        if (( (GATEWAY_VALUE & NETWORK_MASK) != (STATIC_IP_VALUE & NETWORK_MASK) )); then
            echo "error: --gateway must be on the configured subnet" >&2
            exit 2
        fi
    fi
    if [[ -n "${DNS}" ]]; then
        if ! DNS_VALUE="$(ipv4_to_u32 "${DNS}")" || ! ipv4_is_usable_unicast "${DNS_VALUE}"; then
            echo "error: invalid --dns address" >&2
            exit 2
        fi
    fi
fi

if [[ ! "${SIZE_MIB}" =~ ^[0-9]+$ ]] || (( SIZE_MIB < 64 || SIZE_MIB > 4096 )); then
    echo "error: --size-mib must be an integer from 64 through 4096" >&2
    exit 2
fi

if [[ "${LOG_PARTITION_SET}" == 1 ]]; then
    if [[ ! "${LOG_PARTITION_MIB}" =~ ^[0-9]+$ ]] || (( LOG_PARTITION_MIB < 4 || LOG_PARTITION_MIB > 64 )); then
        echo "error: --log-partition-mib must be an integer from 4 through 64" >&2
        exit 2
    fi
    if (( SIZE_MIB - LOG_PARTITION_MIB - 2 < 32 )); then
        echo "error: --size-mib ${SIZE_MIB} with --log-partition-mib ${LOG_PARTITION_MIB} leaves less than 32 MiB for the ESP" >&2
        exit 2
    fi
fi

if is_device_like_path "${KERNEL}" || [[ -b "${KERNEL}" || ! -f "${KERNEL}" ]]; then
    echo "error: kernel ELF not found: ${KERNEL}" >&2
    exit 2
fi

if [[ -n "${UEFI_DIRECT}" ]]; then
    if is_device_like_path "${UEFI_DIRECT}" || [[ -b "${UEFI_DIRECT}" || ! -f "${UEFI_DIRECT}" ]]; then
        echo "error: UEFI direct loader not found: ${UEFI_DIRECT}" >&2
        exit 2
    fi
fi

for tool in grub-mkstandalone parted mformat mmd mcopy; do
    if ! command -v "${tool}" >/dev/null 2>&1; then
        echo "error: required host tool not found: ${tool}" >&2
        exit 2
    fi
done

OUTPUT_PARENT="$(dirname -- "${OUTPUT}")"
OUTPUT_NAME="$(basename -- "${OUTPUT}")"
if [[ ! -d "${OUTPUT_PARENT}" ]]; then
    echo "error: output parent directory does not exist: ${OUTPUT_PARENT}" >&2
    exit 2
fi
OUTPUT_PARENT="$(cd "${OUTPUT_PARENT}" && pwd -P)"
OUTPUT="${OUTPUT_PARENT}/${OUTPUT_NAME}"
if is_device_like_path "${OUTPUT}"; then
    echo "error: refusing device-like resolved output: ${OUTPUT}" >&2
    exit 2
fi
if [[ -b "${OUTPUT}" ]]; then
    echo "error: refusing block-device resolved output: ${OUTPUT}" >&2
    exit 2
fi
if [[ -L "${OUTPUT}" || ( -e "${OUTPUT}" && ! -f "${OUTPUT}" ) ]]; then
    echo "error: refusing non-regular resolved output: ${OUTPUT}" >&2
    exit 2
fi
KERNEL="$(cd "$(dirname -- "${KERNEL}")" && pwd -P)/$(basename -- "${KERNEL}")"
if [[ -n "${UEFI_DIRECT}" ]]; then
    UEFI_DIRECT="$(cd "$(dirname -- "${UEFI_DIRECT}")" && pwd -P)/$(basename -- "${UEFI_DIRECT}")"
fi

TMP_DIR="$(mktemp -d -p "${OUTPUT_PARENT}" .duetos-removable.XXXXXX)"
readonly TMP_DIR
readonly IMAGE_TMP="${TMP_DIR}/image.tmp"
readonly GRUB_CFG="${TMP_DIR}/grub.cfg"
readonly EFI_BINARY="${TMP_DIR}/BOOTX64.EFI"
trap 'rm -rf "${TMP_DIR}"' EXIT

NET_ARGS=""
if [[ -n "${STATIC_IP}" ]]; then
    NET_ARGS="net.static=${STATIC_IP} net.static-iface=${STATIC_IFACE}"
    [[ -z "${GATEWAY}" ]] || NET_ARGS+=" net.gateway=${GATEWAY}"
    [[ -z "${DNS}" ]] || NET_ARGS+=" net.dns=${DNS}"
fi

COMMON_TAIL=""
if [[ -n "${NET_ARGS}" ]]; then
    COMMON_TAIL="${NET_ARGS}"
fi
if [[ "${EXTRA_CMDLINE_SET}" == 1 ]]; then
    if [[ -n "${COMMON_TAIL}" ]]; then
        COMMON_TAIL+=" ${EXTRA_CMDLINE}"
    else
        COMMON_TAIL="${EXTRA_CMDLINE}"
    fi
fi

case "${BOOT_MODE}" in
interactive)
    PRIMARY_ARGS="boot=desktop"
    ;;
smoke)
    PRIMARY_ARGS="boot=desktop autologin=1 smoke=bringup"
    ;;
probe)
    PRIMARY_ARGS="boot=tty duetos-hw-probe=1 no-disk-write=1"
    ;;
esac

if [[ "${SAFE_MODE}" == 1 ]]; then
    PRIMARY_ARGS="$(append_token_once "${PRIMARY_ARGS}" "hw-safe=1")"
    PRIMARY_ARGS="$(append_token_once "${PRIMARY_ARGS}" "nomodeset")"
    PRIMARY_ARGS="$(append_token_once "${PRIMARY_ARGS}" "iommu=off")"
    PRIMARY_ARGS="$(append_token_once "${PRIMARY_ARGS}" "no-disk-write=1")"
fi
if [[ "${NO_DISK_WRITE}" == 1 ]]; then
    PRIMARY_ARGS="$(append_token_once "${PRIMARY_ARGS}" "no-disk-write=1")"
fi
if [[ -n "${COMMON_TAIL}" ]]; then
    PRIMARY_ARGS+=" ${COMMON_TAIL}"
fi

SAFE_ARGS="boot=desktop hw-safe=1 nomodeset iommu=off no-disk-write=1"
PROBE_ARGS="boot=tty duetos-hw-probe=1 no-disk-write=1"
if [[ "${AUTOLOGIN}" == 1 ]]; then
    PRIMARY_ARGS="$(append_token_once "${PRIMARY_ARGS}" "autologin=1")"
    SAFE_ARGS="$(append_token_once "${SAFE_ARGS}" "autologin=1")"
fi
if [[ "${BOOT_MODE}" == "smoke" || "${AUTOLOGIN}" == 1 ]]; then
    echo "[removable-image] note: autologin=1 is honoured only by kernels configured with DUETOS_LAB_BUILD=ON" >&2
fi
if [[ -n "${COMMON_TAIL}" ]]; then
    SAFE_ARGS+=" ${COMMON_TAIL}"
    PROBE_ARGS+=" ${COMMON_TAIL}"
fi

if [[ "${BOOT_MODE}" == "smoke" ]]; then
    cat >"${GRUB_CFG}" <<GRUB
set timeout=0
set default=0

search --no-floppy --file --set=root /boot/duetos-kernel.elf

menuentry "DuetOS removable media" {
    multiboot2 /boot/duetos-kernel.elf ${PRIMARY_ARGS}
    # GRUB 2.12 EFI heap headroom before boot; see boot/grub/grub.cfg.
    set duetos_heap_pad="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"; for duetos_heap_i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14; do set duetos_heap_pad="\${duetos_heap_pad}\${duetos_heap_pad}"; done; unset duetos_heap_pad; unset duetos_heap_i
    boot
}
GRUB
else
    cat >"${GRUB_CFG}" <<GRUB
set timeout=5
set default=0

search --no-floppy --file --set=root /boot/duetos-kernel.elf

menuentry "DuetOS removable media" {
    multiboot2 /boot/duetos-kernel.elf ${PRIMARY_ARGS}
    # GRUB 2.12 EFI heap headroom before boot; see boot/grub/grub.cfg.
    set duetos_heap_pad="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"; for duetos_heap_i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14; do set duetos_heap_pad="\${duetos_heap_pad}\${duetos_heap_pad}"; done; unset duetos_heap_pad; unset duetos_heap_i
    boot
}

menuentry "DuetOS Safe Mode (GOP + no IOMMU + read-only)" {
    multiboot2 /boot/duetos-kernel.elf ${SAFE_ARGS}
    # GRUB 2.12 EFI heap headroom before boot; see boot/grub/grub.cfg.
    set duetos_heap_pad="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"; for duetos_heap_i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14; do set duetos_heap_pad="\${duetos_heap_pad}\${duetos_heap_pad}"; done; unset duetos_heap_pad; unset duetos_heap_i
    boot
}

menuentry "DuetOS Hardware Probe (serial/log recon, read-only)" {
    multiboot2 /boot/duetos-kernel.elf ${PROBE_ARGS}
    # GRUB 2.12 EFI heap headroom before boot; see boot/grub/grub.cfg.
    set duetos_heap_pad="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"; for duetos_heap_i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14; do set duetos_heap_pad="\${duetos_heap_pad}\${duetos_heap_pad}"; done; unset duetos_heap_pad; unset duetos_heap_i
    boot
}
GRUB
    if [[ -n "${UEFI_DIRECT}" ]]; then
        cat >>"${GRUB_CFG}" <<'GRUB_DIRECT'

menuentry "DuetOS Direct UEFI Loader (experimental)" {
    chainloader /EFI/DUETOS/DUETOS_DIRECT.EFI
}
GRUB_DIRECT
    fi
fi

GRUB_MODULES="part_gpt fat normal search search_fs_file multiboot2 efi_gop"
if [[ -n "${UEFI_DIRECT}" ]]; then
    GRUB_MODULES+=" chain"
fi

grub-mkstandalone \
    -O x86_64-efi \
    --modules="${GRUB_MODULES}" \
    -o "${EFI_BINARY}" \
    "boot/grub/grub.cfg=${GRUB_CFG}"

readonly IMAGE_BYTES=$((SIZE_MIB * 1024 * 1024))
readonly ESP_END_MIB=$((SIZE_MIB - 1 - LOG_PARTITION_MIB))
readonly ESP_BYTES=$(((ESP_END_MIB - 1) * 1024 * 1024))
readonly ESP_SECTORS=$((ESP_BYTES / 512))

truncate -s "${IMAGE_BYTES}" "${IMAGE_TMP}"
parted -s "${IMAGE_TMP}" mklabel gpt
parted -s "${IMAGE_TMP}" mkpart ESP fat32 1MiB "${ESP_END_MIB}MiB"
parted -s "${IMAGE_TMP}" set 1 esp on

if (( LOG_PARTITION_MIB > 0 )); then
    parted -s "${IMAGE_TMP}" mkpart DUETLOGS fat32 "${ESP_END_MIB}MiB" "$((SIZE_MIB - 1))MiB"
fi

# mtools' @@ syntax exposes a filesystem at a byte offset without mounting or
# elevation. -T bounds FAT32 to the GPT partition instead of the file's tail,
# preserving the backup GPT header in the final MiB.
mformat -F -T "${ESP_SECTORS}" -i "${IMAGE_TMP}@@1048576" -v DUETOS ::
mmd -i "${IMAGE_TMP}@@1048576" ::/EFI
mmd -i "${IMAGE_TMP}@@1048576" ::/EFI/BOOT
mmd -i "${IMAGE_TMP}@@1048576" ::/boot
mmd -i "${IMAGE_TMP}@@1048576" ::/boot/grub
mcopy -i "${IMAGE_TMP}@@1048576" "${EFI_BINARY}" ::/EFI/BOOT/BOOTX64.EFI
mcopy -i "${IMAGE_TMP}@@1048576" "${KERNEL}" ::/boot/duetos-kernel.elf
mcopy -i "${IMAGE_TMP}@@1048576" "${GRUB_CFG}" ::/boot/grub/grub.cfg

if [[ -n "${UEFI_DIRECT}" ]]; then
    mmd -i "${IMAGE_TMP}@@1048576" ::/EFI/DUETOS
    mcopy -i "${IMAGE_TMP}@@1048576" "${UEFI_DIRECT}" ::/EFI/DUETOS/DUETOS_DIRECT.EFI
fi

if (( LOG_PARTITION_MIB > 0 )); then
    readonly LOG_OFFSET_BYTES=$((ESP_END_MIB * 1024 * 1024))
    readonly LOG_SECTORS=$((LOG_PARTITION_MIB * 1024 * 1024 / 512))
    readonly LOG_README="${TMP_DIR}/README.TXT"
    cat >"${LOG_README}" <<'README'
DuetOS Bare-Metal Recon Log Partition (DUETLOGS)
Place or collect hardware probe logs under /logs.
Parse on host with: tools/hw-recon/duetos-baremetal-recon.sh --log <file>
README
    mformat -F -T "${LOG_SECTORS}" -i "${IMAGE_TMP}@@${LOG_OFFSET_BYTES}" -v DUETLOGS ::
    mmd -i "${IMAGE_TMP}@@${LOG_OFFSET_BYTES}" ::/logs
    mcopy -i "${IMAGE_TMP}@@${LOG_OFFSET_BYTES}" "${LOG_README}" ::/README.TXT
fi

# Construction happens in a sibling temporary directory. The final rename is
# the only operation that touches OUTPUT, so a failed tool never leaves a
# half-built artifact at the requested path.
if [[ "${FORCE}" == 1 ]]; then
    mv -f -- "${IMAGE_TMP}" "${OUTPUT}"
else
    mv -- "${IMAGE_TMP}" "${OUTPUT}"
fi

if (( LOG_PARTITION_MIB > 0 )); then
    echo "[removable-image] wrote ${OUTPUT} (${SIZE_MIB} MiB; ESP=$((ESP_END_MIB - 1)) MiB, DUETLOGS=${LOG_PARTITION_MIB} MiB, mode=${BOOT_MODE})"
else
    echo "[removable-image] wrote ${OUTPUT} (${SIZE_MIB} MiB; mode=${BOOT_MODE})"
fi
