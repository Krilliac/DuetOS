#!/usr/bin/env bash
# Turnkey regular-file USB profile builder & OVMF bare-metal recon smoke test.
#
# Builds all 4 regular-file profiles (node, main, generic, probe) via
# tools/image/make-usb-profiles.sh, inspects every GPT partition (ESP +
# DUETLOGS) and GRUB/UEFI artifact via parted + mtools without mounting, and
# (unless --no-qemu is set) boots a temporary copy of duetos-probe.img under
# OVMF QEMU and feeds both the serial capture and --log-image DUETLOGS
# extraction into tools/hw-recon/duetos-baremetal-recon.sh.
#
# Safety boundary: operates strictly on regular files inside --out-dir and a
# private temporary directory. Never touches host block devices or elevates
# privileges.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly SCRIPT_DIR
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
readonly REPO_ROOT
readonly MAKE_PROFILES="${REPO_ROOT}/tools/image/make-usb-profiles.sh"
readonly RECON="${REPO_ROOT}/tools/hw-recon/duetos-baremetal-recon.sh"
readonly QMP_ENV="${REPO_ROOT}/tools/qemu/qmp-env.sh"

usage()
{
    cat >&2 <<'USAGE'
usage: tools/test/usb-profiles-smoke.sh [options]

Options:
  --kernel <duetos-kernel.elf>   Kernel ELF (default: $DUETOS_KERNEL_ELF or build/<preset>/kernel/duetos-kernel.elf)
  --out-dir <directory>          Regular-file output directory (default: build/usb-profiles)
  --size-mib <64..4096>          Image size in MiB (default: 128)
  --log-partition-mib <4..64>    DUETLOGS FAT32 partition size in MiB (default: 8)
  --uefi-direct <BOOTX64.EFI>    Optional direct UEFI loader to stage and verify
  --timeout <seconds>            OVMF QEMU boot timeout in seconds (default: 180)
  --force                        Overwrite existing regular profile images in --out-dir
  --no-qemu                      Static image-only verification (skip OVMF QEMU boot)
  --strict-recon                 Pass --strict to duetos-baremetal-recon.sh
  -h, --help                     Show this help

Environment:
  DUETOS_KEEP_WORK=1             Keep the private temporary directory (serial
                                 log, recon output) on exit; CI sets it so the
                                 logs upload as an artifact.
USAGE
    exit 2
}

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

PRESET="${DUETOS_PRESET:-x86_64-debug}"
KERNEL_ELF="${DUETOS_KERNEL_ELF:-${REPO_ROOT}/build/${PRESET}/kernel/duetos-kernel.elf}"
OUT_DIR="${DUETOS_USB_PROFILES_DIR:-${REPO_ROOT}/build/usb-profiles}"
SIZE_MIB=128
LOG_PARTITION_MIB=8
UEFI_DIRECT="${DUETOS_UEFI_DIRECT:-}"
TIMEOUT_SECS="${DUETOS_TIMEOUT:-180}"
FORCE=0
NO_QEMU=0
STRICT_RECON=0

while [[ $# -gt 0 ]]; do
    case "$1" in
    --kernel)
        [[ $# -ge 2 ]] || usage
        KERNEL_ELF="$2"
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
    --log-partition-mib)
        [[ $# -ge 2 ]] || usage
        LOG_PARTITION_MIB="$2"
        shift 2
        ;;
    --uefi-direct)
        [[ $# -ge 2 ]] || usage
        UEFI_DIRECT="$2"
        shift 2
        ;;
    --timeout)
        [[ $# -ge 2 ]] || usage
        TIMEOUT_SECS="$2"
        shift 2
        ;;
    --force)
        FORCE=1
        shift
        ;;
    --no-qemu)
        NO_QEMU=1
        shift
        ;;
    --strict-recon)
        STRICT_RECON=1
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

# Regular-file-only safety gate precedes every filesystem operation.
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
if [[ ! "${TIMEOUT_SECS}" =~ ^[0-9]+$ ]] || (( 10#${TIMEOUT_SECS} < 10 || 10#${TIMEOUT_SECS} > 1800 )); then
    echo "error: --timeout must be an integer from 10 through 1800" >&2
    exit 2
fi
TIMEOUT_SECS=$((10#${TIMEOUT_SECS}))

if is_device_like_path "${KERNEL_ELF}" || [[ -b "${KERNEL_ELF}" || -c "${KERNEL_ELF}" || -p "${KERNEL_ELF}" || -S "${KERNEL_ELF}" || ! -f "${KERNEL_ELF}" ]]; then
    echo "error: kernel ELF not found or not a regular file: ${KERNEL_ELF}" >&2
    exit 2
fi
if ! check_ancestors_not_device "${KERNEL_ELF}"; then
    echo "error: refusing device-like kernel path: ${KERNEL_ELF}" >&2
    exit 2
fi
if [[ -n "${UEFI_DIRECT}" ]]; then
    if is_device_like_path "${UEFI_DIRECT}" || [[ -b "${UEFI_DIRECT}" || -c "${UEFI_DIRECT}" || -p "${UEFI_DIRECT}" || -S "${UEFI_DIRECT}" || ! -f "${UEFI_DIRECT}" ]]; then
        echo "error: UEFI direct loader not found or not a regular file: ${UEFI_DIRECT}" >&2
        exit 2
    fi
    if ! check_ancestors_not_device "${UEFI_DIRECT}"; then
        echo "error: refusing device-like UEFI direct loader path: ${UEFI_DIRECT}" >&2
        exit 2
    fi
fi

TOOL_PATH="${PATH}:/usr/sbin:/sbin"
for tool in parted mdir mcopy cmp; do
    if ! PATH="${TOOL_PATH}" command -v "${tool}" >/dev/null 2>&1; then
        echo "error: required host tool not found: ${tool}" >&2
        exit 2
    fi
done

TMP_DIR="$(mktemp -d -t duetos-usb-profiles-smoke.XXXXXX)"
readonly TMP_DIR
QMP_SOCK=""
QEMU_PID=""
cleanup()
{
    if [[ -n "${QEMU_PID}" ]] && kill -0 "${QEMU_PID}" 2>/dev/null; then
        kill -TERM "${QEMU_PID}" 2>/dev/null || true
        wait "${QEMU_PID}" 2>/dev/null || true
    fi
    if [[ -n "${QMP_SOCK}" && -e "${QMP_SOCK}" ]]; then
        rm -f -- "${QMP_SOCK}" 2>/dev/null || true
    fi
    if [[ "${DUETOS_KEEP_WORK:-0}" == "1" ]]; then
        echo "usb-profiles-smoke: work dir kept: ${TMP_DIR}" >&2
    else
        rm -rf -- "${TMP_DIR}"
    fi
}
trap cleanup EXIT

# 1. Build all 4 turnkey regular-file profiles.
BUILD_ARGS=(
    --kernel "${KERNEL_ELF}"
    --out-dir "${OUT_DIR_CHECK}"
    --size-mib "${SIZE_MIB}"
    --log-partition-mib "${LOG_PARTITION_MIB}"
    --profile all
)
if [[ -n "${UEFI_DIRECT}" ]]; then
    BUILD_ARGS+=(--uefi-direct "${UEFI_DIRECT}")
fi
if [[ "${FORCE}" == 1 ]]; then
    BUILD_ARGS+=(--force)
fi

echo "[usb-profiles-smoke] building all 4 turnkey regular-file profiles into ${OUT_DIR_CHECK}"
bash "${MAKE_PROFILES}" "${BUILD_ARGS[@]}"

OUT_DIR_CANON="$(cd -- "${OUT_DIR_CHECK}" && pwd -P)"
if is_device_like_path "${OUT_DIR_CANON}"; then
    echo "error: refusing device-like resolved --out-dir: ${OUT_DIR_CANON}" >&2
    exit 2
fi

# 2. Static GPT + FAT32 + GRUB/UEFI verification for all 4 profiles.
PROBE_LOG_OFFSET=""
for prof in probe node main generic; do
    img="${OUT_DIR_CANON}/duetos-${prof}.img"
    if [[ -L "${img}" || -b "${img}" || -c "${img}" || -p "${img}" || ! -f "${img}" ]]; then
        echo "[usb-profiles-smoke] FAIL: ${img} is missing or not a regular file" >&2
        exit 1
    fi

    parted_out="${TMP_DIR}/parted-${prof}.txt"
    PATH="${TOOL_PATH}" parted -sm "${img}" unit B print >"${parted_out}"

    esp_line="$(grep -E '^1:[0-9]+B:.*:fat32:ESP:boot, esp;' "${parted_out}" | head -1 || true)"
    if [[ -z "${esp_line}" ]]; then
        echo "[usb-profiles-smoke] FAIL: duetos-${prof}.img missing FAT32 ESP partition 1" >&2
        cat "${parted_out}" >&2
        exit 1
    fi
    esp_offset="${esp_line#*:}"
    esp_offset="${esp_offset%%B:*}"

    log_line="$(grep -E '^2:[0-9]+B:.*:fat32:DUETLOGS:' "${parted_out}" | head -1 || true)"
    if [[ -z "${log_line}" ]]; then
        echo "[usb-profiles-smoke] FAIL: duetos-${prof}.img missing FAT32 DUETLOGS partition 2" >&2
        cat "${parted_out}" >&2
        exit 1
    fi
    log_offset="${log_line#*:}"
    log_offset="${log_offset%%B:*}"
    if [[ "${prof}" == "probe" ]]; then
        PROBE_LOG_OFFSET="${log_offset}"
    fi

    efi_out="${TMP_DIR}/BOOTX64-${prof}.EFI"
    kern_out="${TMP_DIR}/kernel-${prof}.elf"
    grub_out="${TMP_DIR}/grub-${prof}.cfg"

    MTOOLS_SKIP_CHECK=1 mcopy -i "${img}@@${esp_offset}" ::/EFI/BOOT/BOOTX64.EFI "${efi_out}"
    MTOOLS_SKIP_CHECK=1 mcopy -i "${img}@@${esp_offset}" ::/boot/duetos-kernel.elf "${kern_out}"
    MTOOLS_SKIP_CHECK=1 mcopy -i "${img}@@${esp_offset}" ::/boot/grub/grub.cfg "${grub_out}"

    if [[ ! -s "${efi_out}" ]]; then
        echo "[usb-profiles-smoke] FAIL: duetos-${prof}.img has empty /EFI/BOOT/BOOTX64.EFI" >&2
        exit 1
    fi
    if ! cmp --silent "${KERNEL_ELF}" "${kern_out}"; then
        echo "[usb-profiles-smoke] FAIL: duetos-${prof}.img kernel differs from ${KERNEL_ELF}" >&2
        exit 1
    fi

    MTOOLS_SKIP_CHECK=1 mdir -i "${img}@@${log_offset}" ::/logs >/dev/null || {
        echo "[usb-profiles-smoke] FAIL: duetos-${prof}.img DUETLOGS missing /logs directory" >&2
        exit 1
    }

    if [[ -n "${UEFI_DIRECT}" ]]; then
        direct_out="${TMP_DIR}/DUETOS_DIRECT-${prof}.EFI"
        MTOOLS_SKIP_CHECK=1 mcopy -i "${img}@@${esp_offset}" ::/EFI/DUETOS/DUETOS_DIRECT.EFI "${direct_out}"
        if ! cmp --silent "${UEFI_DIRECT}" "${direct_out}"; then
            echo "[usb-profiles-smoke] FAIL: duetos-${prof}.img DUETOS_DIRECT.EFI differs from ${UEFI_DIRECT}" >&2
            exit 1
        fi
        if ! grep -Fq 'chainloader /EFI/DUETOS/DUETOS_DIRECT.EFI' "${grub_out}"; then
            echo "[usb-profiles-smoke] FAIL: duetos-${prof}.img missing direct UEFI chainloader menuentry" >&2
            cat "${grub_out}" >&2
            exit 1
        fi
    fi

    case "${prof}" in
    probe)
        grep -Fq 'duetos-hw-probe=1' "${grub_out}" || {
            echo "[usb-profiles-smoke] FAIL: duetos-probe.img missing duetos-hw-probe=1" >&2
            cat "${grub_out}" >&2
            exit 1
        }
        grep -Fq 'no-disk-write=1' "${grub_out}" || {
            echo "[usb-profiles-smoke] FAIL: duetos-probe.img missing no-disk-write=1" >&2
            cat "${grub_out}" >&2
            exit 1
        }
        if grep -Fq 'smoke=' "${grub_out}"; then
            echo "[usb-profiles-smoke] FAIL: duetos-probe.img must not embed smoke= token" >&2
            cat "${grub_out}" >&2
            exit 1
        fi
        ;;
    node)
        grep -Fq 'net.static=10.77.0.2/30' "${grub_out}" || {
            echo "[usb-profiles-smoke] FAIL: duetos-node.img missing 10.77.0.2/30" >&2
            cat "${grub_out}" >&2
            exit 1
        }
        grep -Fq 'net.gateway=10.77.0.1' "${grub_out}" || {
            echo "[usb-profiles-smoke] FAIL: duetos-node.img missing gateway 10.77.0.1" >&2
            cat "${grub_out}" >&2
            exit 1
        }
        ;;
    main)
        grep -Fq 'net.static=10.77.0.1/30' "${grub_out}" || {
            echo "[usb-profiles-smoke] FAIL: duetos-main.img missing 10.77.0.1/30" >&2
            cat "${grub_out}" >&2
            exit 1
        }
        grep -Fq 'net.gateway=10.77.0.2' "${grub_out}" || {
            echo "[usb-profiles-smoke] FAIL: duetos-main.img missing gateway 10.77.0.2" >&2
            cat "${grub_out}" >&2
            exit 1
        }
        ;;
    generic)
        if grep -Fq 'net.static=' "${grub_out}"; then
            echo "[usb-profiles-smoke] FAIL: duetos-generic.img must default to DHCP (no net.static=)" >&2
            cat "${grub_out}" >&2
            exit 1
        fi
        grep -Fq 'DuetOS Safe Mode' "${grub_out}" || {
            echo "[usb-profiles-smoke] FAIL: duetos-generic.img missing Safe Mode menuentry" >&2
            cat "${grub_out}" >&2
            exit 1
        }
        grep -Fq 'DuetOS Hardware Probe' "${grub_out}" || {
            echo "[usb-profiles-smoke] FAIL: duetos-generic.img missing Hardware Probe menuentry" >&2
            cat "${grub_out}" >&2
            exit 1
        }
        ;;
    esac

    echo "[usb-profiles-smoke] static PASS: duetos-${prof}.img (ESP @${esp_offset}B, DUETLOGS @${log_offset}B)"
done

if [[ "${NO_QEMU}" == 1 ]]; then
    echo "[usb-profiles-smoke] PASS (static verification only; --no-qemu set)"
    exit 0
fi

# 3. OVMF QEMU boot smoke on a pristine temporary copy of duetos-probe.img.
for tool in qemu-system-x86_64 timeout; do
    if ! command -v "${tool}" >/dev/null 2>&1; then
        echo "[usb-profiles-smoke] required host tool not found for QEMU smoke: ${tool}" >&2
        exit 2
    fi
done

OVMF_CODE="${DUETOS_OVMF_CODE:-}"
if [[ -z "${OVMF_CODE}" ]]; then
    for candidate in \
        /usr/share/ovmf/OVMF.fd \
        /usr/share/OVMF/OVMF_CODE_4M.fd \
        /usr/share/OVMF/OVMF_CODE.fd \
        /usr/share/qemu/OVMF.fd; do
        if [[ -f "${candidate}" ]]; then
            OVMF_CODE="${candidate}"
            break
        fi
    done
fi
if [[ -z "${OVMF_CODE}" || ! -f "${OVMF_CODE}" ]]; then
    echo "[usb-profiles-smoke] OVMF firmware not found (set DUETOS_OVMF_CODE or pass --no-qemu)" >&2
    exit 2
fi

readonly PROBE_ORIG="${OUT_DIR_CANON}/duetos-probe.img"
readonly PROBE_COPY="${TMP_DIR}/duetos-probe-boot.img"
readonly SERIAL_LOG="${TMP_DIR}/probe-serial.log"
readonly RECON_SERIAL_OUT="${TMP_DIR}/recon-serial.txt"
readonly RECON_IMAGE_OUT="${TMP_DIR}/recon-image.txt"

ORIG_SHA=""
if command -v sha256sum >/dev/null 2>&1; then
    ORIG_SHA="$(sha256sum "${PROBE_ORIG}" | awk '{print $1}')"
fi

cp -- "${PROBE_ORIG}" "${PROBE_COPY}"
: >"${SERIAL_LOG}"

if [[ -f "${QMP_ENV}" ]]; then
    # shellcheck source=/dev/null
    source "${QMP_ENV}"
    DUETOS_QMP_SOCK="${TMP_DIR}/qmp.sock"
    duetos_resolve_qmp_sock "${REPO_ROOT}"
    QMP_SOCK="${DUETOS_QMP_RESOLVED_SOCK}"
else
    QMP_SOCK="${XDG_RUNTIME_DIR:-/tmp}/duetos-usb-smoke-qmp-$$.sock"
fi

echo "[usb-profiles-smoke] booting temp copy of duetos-probe.img under OVMF (timeout=${TIMEOUT_SECS}s)"
timeout --foreground --preserve-status --signal=TERM "${TIMEOUT_SECS}" \
    qemu-system-x86_64 \
    -machine q35 \
    -cpu max \
    -m 512M \
    -smp 4 \
    -bios "${OVMF_CODE}" \
    -drive "format=raw,file=${PROBE_COPY},if=virtio" \
    -display none \
    -serial "file:${SERIAL_LOG}" \
    -qmp "unix:${QMP_SOCK},server=on,wait=off" \
    -no-reboot \
    -device "isa-debug-exit,iobase=0xf4,iosize=0x01" &
QEMU_PID=$!

REACHED=0
ELAPSED=0
while kill -0 "${QEMU_PID}" 2>/dev/null; do
    if grep -aqE 'metrics bringup-complete|\[hw-probe\] cpu_vendor=' "${SERIAL_LOG}" 2>/dev/null; then
        REACHED=1
        sleep 2
        kill -TERM "${QEMU_PID}" 2>/dev/null || true
        break
    fi
    if grep -aqE 'KERNEL PANIC|\[PANIC\]|DOUBLE FAULT|TRIPLE FAULT' "${SERIAL_LOG}" 2>/dev/null; then
        sleep 1
        kill -TERM "${QEMU_PID}" 2>/dev/null || true
        break
    fi
    if (( ELAPSED >= TIMEOUT_SECS )); then
        kill -TERM "${QEMU_PID}" 2>/dev/null || true
        break
    fi
    sleep 1
    ELAPSED=$((ELAPSED + 1))
done

set +e
wait "${QEMU_PID}"
QEMU_EXIT=$?
set -e
QEMU_PID=""

if (( REACHED == 0 )) && ! grep -aqE 'metrics bringup-complete|\[hw-probe\] cpu_vendor=' "${SERIAL_LOG}" 2>/dev/null; then
    echo "[usb-profiles-smoke] FAIL: probe boot did not reach bringup-complete (qemu exit=${QEMU_EXIT})" >&2
    tail -80 "${SERIAL_LOG}" >&2 || true
    exit 1
fi

RECON_ARGS=()
if [[ "${STRICT_RECON}" == 1 ]]; then
    RECON_ARGS+=(--strict)
fi

echo "[usb-profiles-smoke] analyzing OVMF serial log via duetos-baremetal-recon.sh"
if ! bash "${RECON}" "${RECON_ARGS[@]}" --log "${SERIAL_LOG}" --output "${RECON_SERIAL_OUT}"; then
    echo "[usb-profiles-smoke] FAIL: recon reported errors on OVMF probe serial log" >&2
    exit 1
fi

# Verify DUETLOGS extraction path via --log-image on the temp booted copy.
# Under no-disk-write=1, the guest must keep DUETLOGS unmodified; if /logs is
# empty, stage the captured serial log onto the temp copy so --log-image
# extraction is always exercised end-to-end without touching PROBE_ORIG.
EXISTING_DUETLOGS="$(MTOOLS_SKIP_CHECK=1 mdir -b -i "${PROBE_COPY}@@${PROBE_LOG_OFFSET}" ::/logs 2>/dev/null | grep -Ev '/$' || true)"
if [[ -z "${EXISTING_DUETLOGS}" ]]; then
    MTOOLS_SKIP_CHECK=1 mcopy -i "${PROBE_COPY}@@${PROBE_LOG_OFFSET}" "${SERIAL_LOG}" ::/logs/probe-serial.log
fi

echo "[usb-profiles-smoke] verifying --log-image DUETLOGS extraction on booted temp copy"
if ! bash "${RECON}" "${RECON_ARGS[@]}" --log-image "${PROBE_COPY}" --output "${RECON_IMAGE_OUT}"; then
    echo "[usb-profiles-smoke] FAIL: recon --log-image failed on temp booted probe copy" >&2
    exit 1
fi

if [[ -n "${ORIG_SHA}" ]]; then
    AFTER_SHA="$(sha256sum "${PROBE_ORIG}" | awk '{print $1}')"
    if [[ "${ORIG_SHA}" != "${AFTER_SHA}" ]]; then
        echo "[usb-profiles-smoke] FAIL: original ${PROBE_ORIG} was modified during QEMU smoke" >&2
        exit 1
    fi
fi

echo "[usb-profiles-smoke] PASS (all 4 profiles verified + OVMF probe & DUETLOGS recon clean)"
