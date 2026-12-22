#!/usr/bin/env bash
# DuetOS bare-metal hardware-readiness recon collector and offline log parser.
#
# Ingests one of:
#   1. A captured serial log or USB recon log file (--log <file> or <file>)
#   2. A copied/mounted DUETLOGS directory (--usb-log-dir <dir>)
#   3. A regular-file removable image's DUETLOGS partition (--log-image <file.img>)
#   4. A live DuetOS guest over DRSH (--host <ip> [--port 4322])
#
# Safety boundary: read-only analysis. Never writes to physical block devices,
# mounts partitions, elevates privileges, or echoes DRSH credentials.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly SCRIPT_DIR
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
readonly REPO_ROOT

usage()
{
    cat >&2 <<'USAGE'
usage: tools/hw-recon/duetos-baremetal-recon.sh [options] [<serial-or-usb.log>]

Input sources (pick one):
  --log <file>              Parse a captured serial or USB recon log file
  --usb-log-dir <dir>       Parse *.log / *.txt files from a DUETLOGS directory
  --log-image <file.img>    Extract /logs/* from a regular-file image's DUETLOGS
                            FAT32 partition via parted + mtools (no mounting)
  --host <ip>               Query a running DuetOS guest over DRSH (read-only)
                            using tools/security/drsh_agent.py

DRSH options (with --host):
  --port <1..65535>         DRSH TCP port (default: 4322 or $DRSH_PORT)
  --connect-timeout <sec>   DRSH connect timeout (default: 15)
  --command-timeout <sec>   Per-command timeout (default: 10)
  --save-raw <file>         Save raw collected DRSH transcript to a regular file
                            (Password is read from $DRSH_PASSWORD, never argv)

Output options:
  --output <file>           Also write the formatted report to a regular file
  --strict                  Exit 1 on warnings, safety-gated items, or missing
                            drivers (default exits 1 only on PANIC / [E] errors)
  -h, --help                Show this help

Section 3 reads the PCIe device table, which a release boot writes to serial
only with loglevel=d on the kernel command line.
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

validate_regular_output_path()
{
    local label="$1"
    local p="$2"
    local p_check
    p_check="$(strip_trailing_slashes "${p}")"
    if is_device_like_path "${p}" || is_device_like_path "${p_check}"; then
        echo "error: refusing device-like ${label}: ${p}" >&2
        exit 2
    fi
    if [[ -b "${p_check}" || -c "${p_check}" ]]; then
        echo "error: refusing block-device ${label}: ${p}" >&2
        exit 2
    fi
    if [[ -L "${p_check}" || -p "${p_check}" || -S "${p_check}" || ( -e "${p_check}" && ! -f "${p_check}" ) ]]; then
        echo "error: refusing non-regular ${label}: ${p}" >&2
        exit 2
    fi
    if ! check_ancestors_not_device "${p_check}"; then
        echo "error: refusing device-like ${label} ancestor: ${p}" >&2
        exit 2
    fi
}

LOG_FILE=""
USB_LOG_DIR=""
LOG_IMAGE=""
DRSH_HOST=""
DRSH_PORT="${DRSH_PORT:-4322}"
CONNECT_TIMEOUT=15
COMMAND_TIMEOUT=10
SAVE_RAW=""
OUTPUT_FILE=""
STRICT=0

while [[ $# -gt 0 ]]; do
    case "$1" in
    --log)
        [[ $# -ge 2 ]] || usage
        LOG_FILE="$2"
        shift 2
        ;;
    --usb-log-dir)
        [[ $# -ge 2 ]] || usage
        USB_LOG_DIR="$2"
        shift 2
        ;;
    --log-image)
        [[ $# -ge 2 ]] || usage
        LOG_IMAGE="$2"
        shift 2
        ;;
    --host)
        [[ $# -ge 2 ]] || usage
        DRSH_HOST="$2"
        shift 2
        ;;
    --port)
        [[ $# -ge 2 ]] || usage
        DRSH_PORT="$2"
        shift 2
        ;;
    --connect-timeout)
        [[ $# -ge 2 ]] || usage
        CONNECT_TIMEOUT="$2"
        shift 2
        ;;
    --command-timeout)
        [[ $# -ge 2 ]] || usage
        COMMAND_TIMEOUT="$2"
        shift 2
        ;;
    --save-raw)
        [[ $# -ge 2 ]] || usage
        SAVE_RAW="$2"
        shift 2
        ;;
    --output)
        [[ $# -ge 2 ]] || usage
        OUTPUT_FILE="$2"
        shift 2
        ;;
    --strict)
        STRICT=1
        shift
        ;;
    -h|--help)
        usage
        ;;
    -*)
        echo "error: unknown argument: $1" >&2
        usage
        ;;
    *)
        if [[ -z "${LOG_FILE}" ]]; then
            LOG_FILE="$1"
            shift
        else
            echo "error: unexpected positional argument: $1" >&2
            usage
        fi
        ;;
    esac
done

SOURCE_COUNT=0
[[ -n "${LOG_FILE}" ]] && SOURCE_COUNT=$((SOURCE_COUNT + 1))
[[ -n "${USB_LOG_DIR}" ]] && SOURCE_COUNT=$((SOURCE_COUNT + 1))
[[ -n "${LOG_IMAGE}" ]] && SOURCE_COUNT=$((SOURCE_COUNT + 1))
[[ -n "${DRSH_HOST}" ]] && SOURCE_COUNT=$((SOURCE_COUNT + 1))

if (( SOURCE_COUNT != 1 )); then
    echo "error: specify exactly one input source (--log, --usb-log-dir, --log-image, or --host)" >&2
    usage
fi

if [[ -n "${OUTPUT_FILE}" ]]; then
    validate_regular_output_path "--output" "${OUTPUT_FILE}"
fi
if [[ -n "${SAVE_RAW}" ]]; then
    validate_regular_output_path "--save-raw" "${SAVE_RAW}"
fi

TMP_DIR="$(mktemp -d -t duetos-hw-recon.XXXXXX)"
readonly TMP_DIR
readonly RAW_LOG="${TMP_DIR}/raw.log"
readonly CLEAN_LOG="${TMP_DIR}/clean.log"
readonly REPORT_TMP="${TMP_DIR}/report.txt"
trap 'rm -rf "${TMP_DIR}"' EXIT

SOURCE_LABEL=""

if [[ -n "${LOG_FILE}" ]]; then
    LOG_FILE_CHECK="$(strip_trailing_slashes "${LOG_FILE}")"
    if is_device_like_path "${LOG_FILE}" || is_device_like_path "${LOG_FILE_CHECK}" || \
       [[ -b "${LOG_FILE_CHECK}" || -c "${LOG_FILE_CHECK}" || -p "${LOG_FILE_CHECK}" || -S "${LOG_FILE_CHECK}" || -L "${LOG_FILE_CHECK}" || ! -f "${LOG_FILE_CHECK}" ]] || \
       ! check_ancestors_not_device "${LOG_FILE_CHECK}"; then
        echo "error: log file not found or not a regular file: ${LOG_FILE}" >&2
        exit 2
    fi
    cp -- "${LOG_FILE_CHECK}" "${RAW_LOG}"
    SOURCE_LABEL="file:${LOG_FILE}"
elif [[ -n "${USB_LOG_DIR}" ]]; then
    USB_LOG_DIR_CHECK="$(strip_trailing_slashes "${USB_LOG_DIR}")"
    if is_device_like_path "${USB_LOG_DIR}" || is_device_like_path "${USB_LOG_DIR_CHECK}" || \
       [[ -b "${USB_LOG_DIR_CHECK}" || -c "${USB_LOG_DIR_CHECK}" || -p "${USB_LOG_DIR_CHECK}" || -S "${USB_LOG_DIR_CHECK}" || -L "${USB_LOG_DIR_CHECK}" || ! -d "${USB_LOG_DIR_CHECK}" ]] || \
       ! check_ancestors_not_device "${USB_LOG_DIR_CHECK}"; then
        echo "error: USB log directory not found: ${USB_LOG_DIR}" >&2
        exit 2
    fi
    : >"${RAW_LOG}"
    FOUND_LOGS=0
    while IFS= read -r -d '' f; do
        base="$(basename -- "${f}")"
        [[ "${base^^}" == "README.TXT" ]] && continue
        printf '=== source: %s ===\n' "${f}" >>"${RAW_LOG}"
        cat -- "${f}" >>"${RAW_LOG}"
        printf '\n' >>"${RAW_LOG}"
        FOUND_LOGS=$((FOUND_LOGS + 1))
    done < <(find "${USB_LOG_DIR_CHECK}" -maxdepth 3 -type f \( -iname '*.log' -o -iname '*.txt' \) -print0 | sort -z)
    if (( FOUND_LOGS == 0 )); then
        echo "error: no *.log or *.txt files found in ${USB_LOG_DIR}" >&2
        exit 2
    fi
    SOURCE_LABEL="usb-dir:${USB_LOG_DIR} (${FOUND_LOGS} file(s))"
elif [[ -n "${LOG_IMAGE}" ]]; then
    LOG_IMAGE_CHECK="$(strip_trailing_slashes "${LOG_IMAGE}")"
    if is_device_like_path "${LOG_IMAGE}" || is_device_like_path "${LOG_IMAGE_CHECK}" || \
       [[ -b "${LOG_IMAGE_CHECK}" || -c "${LOG_IMAGE_CHECK}" || -p "${LOG_IMAGE_CHECK}" || -S "${LOG_IMAGE_CHECK}" || -L "${LOG_IMAGE_CHECK}" || ! -f "${LOG_IMAGE_CHECK}" ]] || \
       ! check_ancestors_not_device "${LOG_IMAGE_CHECK}"; then
        echo "error: refusing non-regular or missing --log-image: ${LOG_IMAGE}" >&2
        exit 2
    fi
    TOOL_PATH="${PATH}:/usr/sbin:/sbin"
    for tool in parted mdir mcopy; do
        if ! PATH="${TOOL_PATH}" command -v "${tool}" >/dev/null 2>&1; then
            echo "error: required host tool not found for --log-image: ${tool}" >&2
            exit 2
        fi
    done
    PART_LINE="$(PATH="${TOOL_PATH}" parted -sm "${LOG_IMAGE_CHECK}" unit B print 2>/dev/null | grep -E '^[0-9]+:[0-9]+B:.*:DUETLOGS:' | head -1 || true)"
    if [[ -z "${PART_LINE}" ]]; then
        echo "error: no DUETLOGS partition found in ${LOG_IMAGE}" >&2
        exit 2
    fi
    LOG_OFFSET="${PART_LINE#*:}"
    LOG_OFFSET="${LOG_OFFSET%%B:*}"
    if [[ ! "${LOG_OFFSET}" =~ ^[0-9]+$ ]]; then
        echo "error: could not parse DUETLOGS byte offset from parted output" >&2
        exit 2
    fi
    EXTRACT_DIR="${TMP_DIR}/duetlogs"
    mkdir -p "${EXTRACT_DIR}"
    if MTOOLS_SKIP_CHECK=1 mdir -b -i "${LOG_IMAGE_CHECK}@@${LOG_OFFSET}" ::/logs >/dev/null 2>&1; then
        MTOOLS_SKIP_CHECK=1 mcopy -s -n -i "${LOG_IMAGE_CHECK}@@${LOG_OFFSET}" ::/logs/* "${EXTRACT_DIR}/" 2>/dev/null || true
    fi
    : >"${RAW_LOG}"
    FOUND_LOGS=0
    while IFS= read -r -d '' f; do
        base="$(basename -- "${f}")"
        [[ "${base^^}" == "README.TXT" ]] && continue
        printf '=== duetlogs: %s ===\n' "${base}" >>"${RAW_LOG}"
        cat -- "${f}" >>"${RAW_LOG}"
        printf '\n' >>"${RAW_LOG}"
        FOUND_LOGS=$((FOUND_LOGS + 1))
    done < <(find "${EXTRACT_DIR}" -type f -print0 | sort -z)
    if (( FOUND_LOGS == 0 )); then
        # Fall back to root-level *.log files on DUETLOGS if /logs is empty.
        MTOOLS_SKIP_CHECK=1 mcopy -n -i "${LOG_IMAGE_CHECK}@@${LOG_OFFSET}" ::/*.log "${EXTRACT_DIR}/" 2>/dev/null || true
        while IFS= read -r -d '' f; do
            base="$(basename -- "${f}")"
            [[ "${base^^}" == "README.TXT" ]] && continue
            printf '=== duetlogs: %s ===\n' "${base}" >>"${RAW_LOG}"
            cat -- "${f}" >>"${RAW_LOG}"
            printf '\n' >>"${RAW_LOG}"
            FOUND_LOGS=$((FOUND_LOGS + 1))
        done < <(find "${EXTRACT_DIR}" -type f -print0 | sort -z)
    fi
    if (( FOUND_LOGS == 0 )); then
        echo "error: DUETLOGS partition in ${LOG_IMAGE} contains no log files under /logs" >&2
        exit 2
    fi
    SOURCE_LABEL="log-image:${LOG_IMAGE} (DUETLOGS @${LOG_OFFSET}B, ${FOUND_LOGS} file(s))"
else
    if [[ ! "${DRSH_HOST}" =~ ^[A-Za-z0-9._:-]+$ ]]; then
        echo "error: invalid --host value: ${DRSH_HOST}" >&2
        exit 2
    fi
    if [[ ! "${DRSH_PORT}" =~ ^[0-9]+$ ]] || (( 10#${DRSH_PORT} < 1 || 10#${DRSH_PORT} > 65535 )); then
        echo "error: --port must be an integer from 1 through 65535" >&2
        exit 2
    fi
    DRSH_PORT=$((10#${DRSH_PORT}))
    if [[ ! "${CONNECT_TIMEOUT}" =~ ^[0-9]+$ ]] || (( 10#${CONNECT_TIMEOUT} < 1 || 10#${CONNECT_TIMEOUT} > 600 )); then
        echo "error: --connect-timeout must be an integer from 1 through 600" >&2
        exit 2
    fi
    CONNECT_TIMEOUT=$((10#${CONNECT_TIMEOUT}))
    if [[ ! "${COMMAND_TIMEOUT}" =~ ^[0-9]+$ ]] || (( 10#${COMMAND_TIMEOUT} < 1 || 10#${COMMAND_TIMEOUT} > 600 )); then
        echo "error: --command-timeout must be an integer from 1 through 600" >&2
        exit 2
    fi
    COMMAND_TIMEOUT=$((10#${COMMAND_TIMEOUT}))
    if ! command -v python3 >/dev/null 2>&1; then
        echo "error: python3 is required for --host DRSH collection" >&2
        exit 2
    fi
    readonly DRSH_AGENT="${REPO_ROOT}/tools/security/drsh_agent.py"
    if [[ ! -f "${DRSH_AGENT}" ]]; then
        echo "error: DRSH client not found: ${DRSH_AGENT}" >&2
        exit 2
    fi
    DRSH_CMDS=(
        --command "uname"
        --command "cpuid"
        --command "cpufeatures"
        --command "smp"
        --command "lspci"
        --command "hw"
        --command "lsgpu"
        --command "fb"
        --command "lsnic"
        --command "netinfo"
        --command "lsblk"
        --command "lsgpt"
        --command "hdajacks"
        --command "smbios"
        --command "health"
    )
    if ! python3 "${DRSH_AGENT}" \
        --agent "baremetal-recon" \
        --host "${DRSH_HOST}" \
        --port "${DRSH_PORT}" \
        --connect-timeout "${CONNECT_TIMEOUT}" \
        --command-timeout "${COMMAND_TIMEOUT}" \
        "${DRSH_CMDS[@]}" >"${RAW_LOG}"; then
        echo "error: DRSH hardware recon collection failed against ${DRSH_HOST}:${DRSH_PORT}" >&2
        exit 2
    fi
    if [[ -n "${SAVE_RAW}" ]]; then
        cp -- "${RAW_LOG}" "${SAVE_RAW}"
    fi
    SOURCE_LABEL="drsh:${DRSH_HOST}:${DRSH_PORT}"
fi

# Strip CR and ANSI CSI escape sequences once so downstream regexes stay clean
# on both raw UART captures and interactive TTY/DRSH transcripts.
tr -d '\r' <"${RAW_LOG}" | sed -E $'s/\x1b\\[[0-9;]*[A-Za-z]//g' >"${CLEAN_LOG}"

g()
{
    grep -aE "$@" "${CLEAN_LOG}" 2>/dev/null || true
}

gc()
{
    local count
    count="$(grep -acE "$@" "${CLEAN_LOG}" 2>/dev/null)" || true
    printf '%s\n' "${count:-0}"
}

emit_lines()
{
    local max_lines="$1"
    shift
    { grep -aE "$@" "${CLEAN_LOG}" 2>/dev/null || true; } | awk -v max="${max_lines}" '
        {
            total++
            if (total <= max) {
                print "  " $0
            }
        }
        END {
            if (total == 0) {
                print "  (none detected)"
            } else if (total > max) {
                printf "  ... (+%d more line(s))\n", total - max
            }
        }
    '
}

hr()
{
    printf '%s\n' "------------------------------------------------------------------------"
}

readonly HARD_PAT='KERNEL PANIC|\[PANIC\]|\[panic\]|PANIC:|PANIC!|DOUBLE FAULT|TRIPLE FAULT|triple fault|KASSERT failed|kernel oops|task-kill|#GP at|#PF at|#UD at|unhandled exception|recursive-panic|\[recursive-fault\]|canary corrupted|\[panic-precis\]|\[panic-summary\]|\*\* CPU EXCEPTION \*\*|#UD Invalid opcode|#GP General protection|#PF Page fault'
readonly HARD_SKIP='selftest|self-test|deliberately|injected|expected|sanity line|LOCK-ORDER VALIDATOR|LOCKDEP: USAGE|LOCKDEP PANIC: ARG|FAULT-INJECT PANIC'
readonly ERR_SKIP='selftest\.fault-react|error-level sanity line|net/wireless/(fourway|wdev|eapol)|security/module : start: init failed.*selftest|init : callback failed.*init\.cpp:163|elf-loader : PT_LOAD segment mapping failed mid-load|arch/smp : AP never signalled online, giving up|deliberately|injected'
readonly WARN_PAT='\[W\]|WARN:|WARNING:|KLOG_WARN|timed out|map failed|program FAILED|BringUp failed|HdaBringUp failed|exhausted'
readonly SAFETY_GATE_PAT='safety-gated|read-only GOP fallback|no legacy CP_RB0 MMIO|hw-safe=1|nomodeset|CP stays inert|safe-mode|SafeMode|direct microcode upload gated|GSP boot needs real hardware \+ signed firmware|GSP RPC gated|skipping (Intel|AMD|NVIDIA) bringup'
readonly MISSING_DRV_PAT='no PCI audio controllers|no USB host controllers|no NVMe controller|no IOMMU present|driver scaffold inactive|no driver|unclaimed|missing driver|firmware.*missing|GSP firmware absent|firmware.*absent|CP microcode incomplete|unsupported device|not supported'
readonly ZERO_WRITE_PAT='no-disk-write=1|no_disk_write=1'
readonly ZERO_WRITE_SKIP_PAT='no-disk-write=1 active|no_disk_write=1|skipping .*write|skipping CRUD phases|skipping minidump::DiskPersistSelfTest'

FATAL_COUNT="$(g "${HARD_PAT}" | grep -acvE "${HARD_SKIP}" 2>/dev/null | tr -d '[:space:]' || true)"
FATAL_COUNT="${FATAL_COUNT:-0}"
ERR_COUNT="$(g '\[E\] ' | grep -acvE "${ERR_SKIP}" 2>/dev/null | tr -d '[:space:]' || true)"
ERR_COUNT="${ERR_COUNT:-0}"
WARN_COUNT="$(g "${WARN_PAT}" | grep -acvE "${HARD_SKIP}|${ERR_SKIP}" 2>/dev/null | tr -d '[:space:]' || true)"
WARN_COUNT="${WARN_COUNT:-0}"
SAFETY_GATE_COUNT="$(g "${SAFETY_GATE_PAT}" | grep -acvE "${HARD_SKIP}" 2>/dev/null | tr -d '[:space:]' || true)"
SAFETY_GATE_COUNT="${SAFETY_GATE_COUNT:-0}"
MISSING_DRV_COUNT="$(g "${MISSING_DRV_PAT}" | grep -acvE "${HARD_SKIP}" 2>/dev/null | tr -d '[:space:]' || true)"
MISSING_DRV_COUNT="${MISSING_DRV_COUNT:-0}"
ZERO_WRITE_COUNT="$(gc "${ZERO_WRITE_PAT}")"
ZERO_WRITE_CONFIRM_COUNT="$(gc "${ZERO_WRITE_SKIP_PAT}")"

BYTES="$(wc -c <"${RAW_LOG}" | tr -d '[:space:]')"
LINES="$(wc -l <"${CLEAN_LOG}" | tr -d '[:space:]')"

has_table()
{
    local pat="$1"
    local filtered
    filtered="$(grep -aE "${pat}" "${CLEAN_LOG}" 2>/dev/null | grep -avE 'present=no|table absent|mapping failed|parse rejected|selftest|self-test|not found' 2>/dev/null || true)"
    if [[ -n "${filtered}" ]]; then
        printf 'present'
    else
        printf 'absent'
    fi
}

MADT_STATE="$(has_table 'MADT|madt|\[acpi\].*lapic|\[acpi\].*cpus=')"
DMAR_STATE="$(has_table '\[dmar\] present=yes|\[dmar\] drhd\[|\[vtd\]|DMAR')"
IVRS_STATE="$(has_table '\[ivrs\] present=yes|\[ivrs\] ivhd\[|\[amdvi\]|IVRS')"
MCFG_STATE="$(has_table '\[acpi\] mcfg=|MCFG|ECAM')"
FADT_STATE="$(has_table 'FADT|\[acpi\] sci_int=|X_DSDT')"

HAS_AMD_GFX12=0
if grep -aqE 'gfx12-navi4x|gfx12|RX 9060|did=0x0*759[0-9a-fA-F]|did=0x0*755[0-9a-fA-F]|1002:759[0-9a-fA-F]|1002:755[0-9a-fA-F]' "${CLEAN_LOG}"; then
    HAS_AMD_GFX12=1
fi
HAS_NV_GB203=0
if grep -aqE 'GB203|blackwell-rtx-5000|RTX 5070|did=0x0*2[cC]05|10[dD][eE]:2[cC]05' "${CLEAN_LOG}"; then
    HAS_NV_GB203=1
fi
HAS_QEMU_GPU=0
if grep -aqE 'qemu-bochs-vga|virtio-gpu|\[bochs-vbe\]|1234:1111|1af4:1050|did=0x0*1111|did=0x0*1050' "${CLEAN_LOG}"; then
    HAS_QEMU_GPU=1
fi
HAS_RTL8125=0
if grep -aqE 'rtl8125|RTL8125|10[eE][cC]:8125|did=0x0*8125|drivers/net/rtl8125' "${CLEAN_LOG}"; then
    HAS_RTL8125=1
fi
HAS_OVMF_QEMU=0
if (( HAS_QEMU_GPU == 1 )) || grep -aqE 'OVMF|QEMU|virtio-net|bochs-vbe|Standard PC \(Q35' "${CLEAN_LOG}"; then
    HAS_OVMF_QEMU=1
fi

PLATFORM_HINT="generic / bare-metal"
if (( HAS_AMD_GFX12 == 1 && HAS_RTL8125 == 1 )); then
    PLATFORM_HINT="Node1 (AMD GFX12 RX 9060 XT + Realtek RTL8125)"
elif (( HAS_AMD_GFX12 == 1 )); then
    PLATFORM_HINT="AMD RDNA 4 / GFX12 (RX 9060 XT / Navi 4x)"
elif (( HAS_NV_GB203 == 1 )); then
    PLATFORM_HINT="Main (NVIDIA Blackwell GB203 / RTX 5070 Ti)"
elif (( HAS_OVMF_QEMU == 1 )); then
    PLATFORM_HINT="OVMF / QEMU virtual machine"
fi

{
    hr
    echo "DUETOS BARE-METAL HARDWARE READINESS REPORT"
    echo "  source      : ${SOURCE_LABEL}"
    echo "  platform    : ${PLATFORM_HINT}"
    echo "  log size    : ${BYTES} bytes (${LINES} lines)"

    CMDLINE_FLAGS=""
    for tok in hw-safe=1 nomodeset iommu=off iommu=passthrough iommu=strict no-disk-write=1 duetos-hw-probe=1 boot=tty boot=desktop; do
        if grep -aFq -- "${tok}" "${CLEAN_LOG}"; then
            CMDLINE_FLAGS+="${tok} "
        fi
    done
    if [[ "${CMDLINE_FLAGS}" != *"no-disk-write=1"* ]] && grep -aFq -- "no_disk_write=1" "${CLEAN_LOG}"; then
        CMDLINE_FLAGS+="no-disk-write=1 "
    fi
    if [[ "${CMDLINE_FLAGS}" != *"duetos-hw-probe=1"* ]] && grep -aFq -- "[hw-probe]" "${CLEAN_LOG}"; then
        CMDLINE_FLAGS+="duetos-hw-probe=1 "
    fi
    echo "  boot flags  : ${CMDLINE_FLAGS:-<not observed in log>}"

    LAST_TS="$(grep -aoE '\[t=[0-9]+\.[0-9]+ms\]' "${CLEAN_LOG}" | tail -1 || true)"
    COMPLETION="absent"
    if grep -aqE 'metrics bringup-complete|hw-probe.*complete|\[hw-probe\] cpu_vendor=|\[smoke\] profile=.* complete|phase=smp complete' "${CLEAN_LOG}"; then
        COMPLETION="reached"
    fi
    echo "  completion  : ${COMPLETION}   last_timestamp=${LAST_TS:-<none>}"

    hr
    echo "1. CPU & SMP TOPOLOGY"
    SMP_LINE="$(grep -aoE '\[smp\] online=[0-9]+/[0-9]+' "${CLEAN_LOG}" | tail -1 || true)"
    ACPI_CPUS="$(grep -aoE 'cpus=0x0*[0-9a-fA-F]+' "${CLEAN_LOG}" | tail -1 || true)"
    echo "  smp=${SMP_LINE:-n/a}  acpi=${ACPI_CPUS:-n/a}"
    emit_lines 10 '^\[cpu\]|CPU:|Vendor:|Brand:|microarch=|topology|CCD|CCX|hybrid|TSC|CPUID 0x15|LAPIC.*Hz|\[hw-probe\] cpu_vendor='

    hr
    echo "2. ACPI TABLES (MADT / DMAR / IVRS / MCFG / FADT)"
    echo "  MADT=${MADT_STATE}  DMAR=${DMAR_STATE}  IVRS=${IVRS_STATE}  MCFG=${MCFG_STATE}  FADT=${FADT_STATE}"
    emit_lines 12 '^\[acpi\]|\[acpi/|\[dmar\]|\[ivrs\]|DMAR|IVRS|MCFG|FADT|MADT'

    hr
    echo "3. PCIe DEVICES"
    PCI_DEV_COUNT="$(gc '^[[:space:]]*pci[[:space:]]+(0x)?[0-9a-fA-F]+:(0x)?[0-9a-fA-F]+\.(0x)?[0-9a-fA-F]+|^[[:space:]]*[0-9a-fA-F]{2}:[0-9a-fA-F]{2}\.[0-9]|\[pci\].*([0-9a-fA-F]{4}:[0-9a-fA-F]{4}|vid=)')"
    ABOVE4G_BAR_COUNT="$(gc '\(m64\)>4g|>4 ?GiB|above[- ]4 ?GiB|BAR1_SIZE=0x[1-9a-fA-F][0-9a-fA-F]{8,}')"
    REBAR_COUNT="$(gc '(^|[[:space:]])rebar([[:space:]]|$)|ReBAR|Resizable BAR')"
    if [[ "${PCI_DEV_COUNT}" != "0" ]]; then
        echo "  detected PCIe device lines: ${PCI_DEV_COUNT}"
        echo "  above-4GiB BARs: ${ABOVE4G_BAR_COUNT}   rebar_devices=${REBAR_COUNT}"
    else
        # No table is not "no devices": a release boot writes it only at debug level.
        echo "  detected PCIe device lines: none (table hidden, boot with loglevel=d)"
    fi
    emit_lines 16 '^[[:space:]]*pci[[:space:]]+(0x)?[0-9a-fA-F]+:|^[[:space:]]*[0-9a-fA-F]{2}:[0-9a-fA-F]{2}\.[0-9]|\[pci\]|\[pci/|ECAM|\(m64\)>4g|>4 ?GiB|(^|[[:space:]])rebar([[:space:]]|$)|ReBAR|Resizable BAR'

    hr
    echo "4. GPU & SAFETY-GATE STATUS"
    GPU_CLASSES=()
    if (( HAS_AMD_GFX12 == 1 )); then
        if grep -aqE 'gfx12.*safety-gated|safety-gated.*read-only GOP fallback|no legacy CP_RB0 MMIO' "${CLEAN_LOG}"; then
            GPU_CLASSES+=("AMD RDNA 4 / GFX12 (RX 9060 XT / Navi 4x) [fail-closed safety-gated]")
        else
            GPU_CLASSES+=("AMD RDNA 4 / GFX12 (RX 9060 XT / Navi 4x)")
        fi
    fi
    if (( HAS_NV_GB203 == 1 )); then
        if grep -aqE 'GSP firmware absent|GSP boot needs real hardware \+ signed firmware|GSP RPC gated' "${CLEAN_LOG}"; then
            GPU_CLASSES+=("NVIDIA Blackwell / GB203 (RTX 5070 Ti / 5080) [GSP gated / read-only]")
        else
            GPU_CLASSES+=("NVIDIA Blackwell / GB203 (RTX 5070 Ti / 5080)")
        fi
    fi
    if (( HAS_QEMU_GPU == 1 )); then
        GPU_CLASSES+=("QEMU / OVMF virtual GPU")
    fi
    if (( ${#GPU_CLASSES[@]} > 0 )); then
        GPU_CLASS_STR="$(IFS='; '; echo "${GPU_CLASSES[*]}")"
    else
        GPU_CLASS_STR="unclassified / none"
    fi
    echo "  gpu-class   : ${GPU_CLASS_STR}"
    if (( SAFETY_GATE_COUNT > 0 )); then
        echo "  safety-gate : ACTIVE (${SAFETY_GATE_COUNT} marker(s) — read-only GOP / safe fallback)"
    else
        echo "  safety-gate : none observed"
    fi
    emit_lines 12 '\[gpu-probe\]|^[[:space:]]*gpu [0-9a-fA-F]+:|\[gpu/|\[gpu\]|drivers/gpu|safety-gated|IP Discovery|lsgpu|GB203|blackwell|gfx12|navi4x|GSP bring-up'

    hr
    echo "5. GOP FRAMEBUFFER"
    emit_lines 8 '\[video/fb\]|\[hw-probe\]|\[fb\]|\[framebuffer\]|framebuffer|GOP|\[bochs-vbe\]|BGRX|RGBX|HiDPI|write-combining|PAT/WC'

    hr
    echo "6. IOMMU (Intel VT-d / AMD-Vi)"
    HW_PROBE_IOMMU="$(grep -aoE 'iommu=[A-Za-z0-9_:-]+' "${CLEAN_LOG}" | tail -1 || true)"
    echo "  iommu-status: DMAR=${DMAR_STATE}  IVRS=${IVRS_STATE}  mode=${HW_PROBE_IOMMU:-n/a}"
    emit_lines 10 '\[iommu\]|\[vtd\]|\[amdvi\]|\[dmar\]|\[ivrs\]|IOMMU'

    hr
    echo "7. NETWORK INTERFACES (NICs)"
    if (( HAS_RTL8125 == 1 )); then
        echo "  nic-class   : Realtek RTL8125 2.5GbE detected"
    fi
    emit_lines 12 '\[net\]|\[net-stack\]|drivers/net|rtl8125|RTL8125|10[eE][cC]:812[56]|rtl8126|rtl8111|e1000|igb|igc|i225|i226|i219|aqc1|virtio-net|iwlwifi|mt76|lsnic|iface='

    hr
    echo "8. STORAGE (NVMe / AHCI / USB / Block)"
    if (( ZERO_WRITE_COUNT > 0 )); then
        echo "  zero-write  : CONFIRMED (no-disk-write=1 active; ${ZERO_WRITE_CONFIRM_COUNT} guard marker(s))"
    else
        echo "  zero-write  : inactive (standard read/write mode)"
    fi
    emit_lines 12 'drivers/nvme|\[nvme\]|drivers/ahci|\[ahci\]|usb-msc|mass-storage|\[block\]|lsblk|no-disk-write|no_disk_write|SMART|4Kn'

    hr
    echo "9. USB / xHCI / HID"
    emit_lines 10 'drivers/usb|\[usb\]|\[xhci\]|\[hid\]|\[usb-hid\]|btusb|kbd|mouse'

    hr
    echo "10. AUDIO CODECS"
    emit_lines 10 'drivers/audio|^[[:space:]]*audio [0-9a-fA-F]+:|\[hda\]|\[hda-jack\]|hdajacks|drivers/usb/audio'

    hr
    echo "11. FLAGS & FINDINGS"
    echo "  FATAL / PANIC (${FATAL_COUNT}):"
    if (( FATAL_COUNT > 0 )); then
        { g "${HARD_PAT}" | grep -avE "${HARD_SKIP}" || true; } | awk 'NR <= 8 { print "    !! " $0 }'
    else
        echo "    (none)"
    fi

    echo "  ERRORS [E] (${ERR_COUNT}):"
    if (( ERR_COUNT > 0 )); then
        { g '\[E\] ' | grep -avE "${ERR_SKIP}" || true; } | awk 'NR <= 8 { print "    !! " $0 }'
    else
        echo "    (none)"
    fi

    echo "  WARNINGS (${WARN_COUNT}):"
    if (( WARN_COUNT > 0 )); then
        { g "${WARN_PAT}" | grep -avE "${HARD_SKIP}|${ERR_SKIP}" || true; } | awk 'NR <= 8 { print "    !  " $0 }'
    else
        echo "    (none)"
    fi

    echo "  SAFETY-GATED (${SAFETY_GATE_COUNT}):"
    if (( SAFETY_GATE_COUNT > 0 )); then
        { g "${SAFETY_GATE_PAT}" | grep -avE "${HARD_SKIP}" || true; } | awk 'NR <= 8 { print "    *  " $0 }'
    else
        echo "    (none)"
    fi

    echo "  MISSING / UNBOUND DRIVERS (${MISSING_DRV_COUNT}):"
    if (( MISSING_DRV_COUNT > 0 )); then
        { g "${MISSING_DRV_PAT}" | grep -avE "${HARD_SKIP}" || true; } | awk 'NR <= 8 { print "    ?  " $0 }'
    else
        echo "    (none)"
    fi

    hr
    echo "SUMMARY: fatal=${FATAL_COUNT}  errors=${ERR_COUNT}  warnings=${WARN_COUNT}  safety_gated=${SAFETY_GATE_COUNT}  missing_drivers=${MISSING_DRV_COUNT}"
    if (( FATAL_COUNT > 0 || ERR_COUNT > 0 )); then
        echo "VERDICT: BLOCKED (fatal faults or [E] errors detected)"
    elif (( WARN_COUNT > 0 || SAFETY_GATE_COUNT > 0 || MISSING_DRV_COUNT > 0 )); then
        echo "VERDICT: DEGRADED (warnings, safety-gated hardware, or missing drivers observed)"
    else
        echo "VERDICT: READY (no faults, errors, warnings, or missing drivers flagged)"
    fi
    hr
} >"${REPORT_TMP}"

cat -- "${REPORT_TMP}"
if [[ -n "${OUTPUT_FILE}" ]]; then
    cp -- "${REPORT_TMP}" "${OUTPUT_FILE}"
fi

if (( FATAL_COUNT > 0 || ERR_COUNT > 0 )); then
    exit 1
fi
if (( STRICT == 1 )) && (( WARN_COUNT > 0 || SAFETY_GATE_COUNT > 0 || MISSING_DRV_COUNT > 0 )); then
    exit 1
fi
exit 0
