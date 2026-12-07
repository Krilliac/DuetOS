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
USAGE
    exit 2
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

validate_regular_output_path()
{
    local label="$1"
    local p="$2"
    if is_device_like_path "${p}"; then
        echo "error: refusing device-like ${label}: ${p}" >&2
        exit 2
    fi
    if [[ -b "${p}" ]]; then
        echo "error: refusing block-device ${label}: ${p}" >&2
        exit 2
    fi
    if [[ -L "${p}" || ( -e "${p}" && ! -f "${p}" ) ]]; then
        echo "error: refusing non-regular ${label}: ${p}" >&2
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
    if is_device_like_path "${LOG_FILE}" || [[ -b "${LOG_FILE}" || ! -f "${LOG_FILE}" ]]; then
        echo "error: log file not found or not a regular file: ${LOG_FILE}" >&2
        exit 2
    fi
    cp -- "${LOG_FILE}" "${RAW_LOG}"
    SOURCE_LABEL="file:${LOG_FILE}"
elif [[ -n "${USB_LOG_DIR}" ]]; then
    if is_device_like_path "${USB_LOG_DIR}" || [[ ! -d "${USB_LOG_DIR}" ]]; then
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
    done < <(find "${USB_LOG_DIR}" -maxdepth 3 -type f \( -iname '*.log' -o -iname '*.txt' \) -print0 | sort -z)
    if (( FOUND_LOGS == 0 )); then
        echo "error: no *.log or *.txt files found in ${USB_LOG_DIR}" >&2
        exit 2
    fi
    SOURCE_LABEL="usb-dir:${USB_LOG_DIR} (${FOUND_LOGS} file(s))"
elif [[ -n "${LOG_IMAGE}" ]]; then
    if is_device_like_path "${LOG_IMAGE}" || [[ -b "${LOG_IMAGE}" || -L "${LOG_IMAGE}" || ! -f "${LOG_IMAGE}" ]]; then
        echo "error: refusing non-regular or missing --log-image: ${LOG_IMAGE}" >&2
        exit 2
    fi
    for tool in parted mdir mcopy; do
        if ! command -v "${tool}" >/dev/null 2>&1; then
            echo "error: required host tool not found for --log-image: ${tool}" >&2
            exit 2
        fi
    done
    PART_LINE="$(parted -sm "${LOG_IMAGE}" unit B print 2>/dev/null | grep -E '^[0-9]+:[0-9]+B:.*:DUETLOGS:' | head -1 || true)"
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
    if mdir -b -i "${LOG_IMAGE}@@${LOG_OFFSET}" ::/logs >/dev/null 2>&1; then
        mcopy -s -n -i "${LOG_IMAGE}@@${LOG_OFFSET}" ::/logs/* "${EXTRACT_DIR}/" 2>/dev/null || true
    fi
    : >"${RAW_LOG}"
    FOUND_LOGS=0
    while IFS= read -r -d '' f; do
        printf '=== duetlogs: %s ===\n' "$(basename -- "${f}")" >>"${RAW_LOG}"
        cat -- "${f}" >>"${RAW_LOG}"
        printf '\n' >>"${RAW_LOG}"
        FOUND_LOGS=$((FOUND_LOGS + 1))
    done < <(find "${EXTRACT_DIR}" -type f -print0 | sort -z)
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
    if [[ ! "${DRSH_PORT}" =~ ^[0-9]+$ ]] || (( DRSH_PORT < 1 || DRSH_PORT > 65535 )); then
        echo "error: --port must be an integer from 1 through 65535" >&2
        exit 2
    fi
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
    local matches
    matches="$(g "$@" | head -n "${max_lines}")"
    local total
    total="$(gc "$@")"
    if [[ -n "${matches}" ]]; then
        printf '%s\n' "${matches}" | sed 's/^/  /'
        if (( total > max_lines )); then
            echo "  ... (+$((total - max_lines)) more line(s))"
        fi
    else
        echo "  (none detected)"
    fi
}

hr()
{
    printf '%s\n' "------------------------------------------------------------------------"
}

readonly HARD_PAT='KERNEL PANIC|\[PANIC\]|PANIC:|PANIC!|DOUBLE FAULT|TRIPLE FAULT|triple fault|KASSERT failed|kernel oops|task-kill|#GP at|#PF at|#UD at|unhandled exception|recursive-panic|\[recursive-fault\]|canary corrupted|\[panic-precis\]|\[panic-summary\]|\*\* CPU EXCEPTION \*\*|#UD Invalid opcode|#GP General protection|#PF Page fault'
readonly HARD_SKIP='selftest|self-test|deliberately|injected|expected|sanity line|LOCK-ORDER VALIDATOR|FAULT-INJECT PANIC'
readonly ERR_SKIP='selftest\.fault-react|error-level sanity line|net/wireless/(fourway|wdev|eapol)|security/module : start: init failed.*selftest|init : callback failed.*init\.cpp:163|elf-loader : PT_LOAD segment mapping failed mid-load|arch/smp : AP never signalled online, giving up|deliberately|injected'
readonly WARN_PAT='\[W\]|WARN:|WARNING:|KLOG_WARN|timed out|map failed|program FAILED|BringUp failed|HdaBringUp failed|exhausted'
readonly SAFETY_GATE_PAT='safety-gated|read-only GOP fallback|no legacy CP_RB0 MMIO|hw-safe=1|nomodeset|no-disk-write=1|CP stays inert|safe-mode|SafeMode|direct microcode upload gated'
readonly MISSING_DRV_PAT='no PCI audio controllers|no USB host controllers|no NVMe controller|no IOMMU present|driver scaffold inactive|no driver|unclaimed|missing driver|firmware.*missing|CP microcode incomplete|unsupported device|not supported'

FATAL_COUNT="$(g "${HARD_PAT}" | grep -acvE "${HARD_SKIP}" 2>/dev/null || true)"
FATAL_COUNT="${FATAL_COUNT:-0}"
ERR_COUNT="$(g '\[E\] ' | grep -acvE "${ERR_SKIP}" 2>/dev/null || true)"
ERR_COUNT="${ERR_COUNT:-0}"
WARN_COUNT="$(g "${WARN_PAT}" | grep -acvE "${HARD_SKIP}|${ERR_SKIP}" 2>/dev/null || true)"
WARN_COUNT="${WARN_COUNT:-0}"
SAFETY_GATE_COUNT="$(gc "${SAFETY_GATE_PAT}")"
MISSING_DRV_COUNT="$(g "${MISSING_DRV_PAT}" | grep -acvE "${HARD_SKIP}" 2>/dev/null || true)"
MISSING_DRV_COUNT="${MISSING_DRV_COUNT:-0}"

BYTES="$(wc -c <"${RAW_LOG}" | tr -d '[:space:]')"
LINES="$(wc -l <"${CLEAN_LOG}" | tr -d '[:space:]')"

{
    hr
    echo "DUETOS BARE-METAL HARDWARE READINESS REPORT"
    echo "  source      : ${SOURCE_LABEL}"
    echo "  log size    : ${BYTES} bytes (${LINES} lines)"

    CMDLINE_FLAGS=""
    for tok in hw-safe=1 nomodeset iommu=off iommu=passthrough iommu=strict no-disk-write=1 duetos-hw-probe=1 boot=tty boot=desktop; do
        if grep -aFq -- "${tok}" "${CLEAN_LOG}"; then
            CMDLINE_FLAGS+="${tok} "
        fi
    done
    echo "  boot flags  : ${CMDLINE_FLAGS:-<not observed in log>}"

    LAST_TS="$(grep -aoE '\[t=[0-9]+\.[0-9]+ms\]' "${CLEAN_LOG}" | tail -1 || true)"
    COMPLETION="absent"
    if grep -aqE 'metrics bringup-complete|hw-probe.*complete|\[smoke\] profile=.* complete|phase=smp complete' "${CLEAN_LOG}"; then
        COMPLETION="reached"
    fi
    echo "  completion  : ${COMPLETION}   last_timestamp=${LAST_TS:-<none>}"

    hr
    echo "1. CPU & SMP TOPOLOGY"
    SMP_LINE="$(grep -aoE '\[smp\] online=[0-9]+/[0-9]+' "${CLEAN_LOG}" | tail -1 || true)"
    ACPI_CPUS="$(grep -aoE 'cpus=0x0*[0-9a-fA-F]+' "${CLEAN_LOG}" | tail -1 || true)"
    echo "  smp=${SMP_LINE:-n/a}  acpi=${ACPI_CPUS:-n/a}"
    emit_lines 10 '^\[cpu\]|CPU:|Vendor:|Brand:|microarch=|topology|CCD|CCX|hybrid|TSC|CPUID 0x15|LAPIC.*Hz'

    hr
    echo "2. ACPI TABLES (MADT / DMAR / IVRS / MCFG / FADT)"
    has_table()
    {
        if grep -aqE "$1" "${CLEAN_LOG}"; then
            printf 'present'
        else
            printf 'absent'
        fi
    }
    echo "  MADT=$(has_table 'MADT|madt|\[acpi\].*lapic|\[acpi\].*cpus=')  DMAR=$(has_table 'DMAR|\[dmar\]|\[vtd\]')  IVRS=$(has_table 'IVRS|\[ivrs\]|\[amdvi\]')  MCFG=$(has_table '\[acpi\] mcfg=|MCFG|ECAM')  FADT=$(has_table 'FADT|\[acpi\] sci_int=|X_DSDT')"
    emit_lines 12 '^\[acpi\]|\[acpi/|DMAR|IVRS|MCFG|FADT|MADT'

    hr
    echo "3. PCIe DEVICES"
    PCI_DEV_COUNT="$(gc '^[[:space:]]*[0-9a-fA-F]{2}:[0-9a-fA-F]{2}\.[0-9]|\[pci\].*([0-9a-fA-F]{4}:[0-9a-fA-F]{4}|vid=)' )"
    echo "  detected PCIe device lines: ${PCI_DEV_COUNT}"
    emit_lines 16 '^[[:space:]]*[0-9a-fA-F]{2}:[0-9a-fA-F]{2}\.[0-9]|\[pci\]|\[pci/|ECAM|ReBAR|Resizable BAR'

    hr
    echo "4. GPU & SAFETY-GATE STATUS"
    if (( SAFETY_GATE_COUNT > 0 )); then
        echo "  safety-gate : ACTIVE (${SAFETY_GATE_COUNT} marker(s) — read-only GOP / safe fallback)"
    else
        echo "  safety-gate : none observed"
    fi
    emit_lines 12 '\[gpu-probe\]|^[[:space:]]*gpu [0-9a-fA-F]+:|\[gpu/|drivers/gpu|safety-gated|IP Discovery|lsgpu'

    hr
    echo "5. GOP FRAMEBUFFER"
    emit_lines 8 '\[video/fb\]|\[hw-probe\]|\[fb\]|\[framebuffer\]|framebuffer|GOP|\[bochs-vbe\]|BGRX|RGBX|HiDPI|write-combining|PAT/WC'

    hr
    echo "6. IOMMU (Intel VT-d / AMD-Vi)"
    emit_lines 10 '\[iommu\]|\[vtd\]|\[amdvi\]|\[dmar\]|\[ivrs\]|IOMMU'

    hr
    echo "7. NETWORK INTERFACES (NICs)"
    emit_lines 12 '\[net\]|\[net-stack\]|drivers/net|rtl8125|rtl8126|rtl8111|e1000|igb|igc|i225|i226|i219|aqc1|virtio-net|iwlwifi|mt76|lsnic|iface='

    hr
    echo "8. STORAGE (NVMe / AHCI / USB / Block)"
    emit_lines 12 'drivers/nvme|\[nvme\]|drivers/ahci|\[ahci\]|usb-msc|mass-storage|\[block\]|lsblk|no-disk-write|SMART|4Kn'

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
        g "${HARD_PAT}" | grep -avE "${HARD_SKIP}" | head -n 8 | sed 's/^/    !! /'
    else
        echo "    (none)"
    fi

    echo "  ERRORS [E] (${ERR_COUNT}):"
    if (( ERR_COUNT > 0 )); then
        g '\[E\] ' | grep -avE "${ERR_SKIP}" | head -n 8 | sed 's/^/    !! /'
    else
        echo "    (none)"
    fi

    echo "  WARNINGS (${WARN_COUNT}):"
    if (( WARN_COUNT > 0 )); then
        g "${WARN_PAT}" | grep -avE "${HARD_SKIP}|${ERR_SKIP}" | head -n 8 | sed 's/^/    !  /'
    else
        echo "    (none)"
    fi

    echo "  SAFETY-GATED (${SAFETY_GATE_COUNT}):"
    if (( SAFETY_GATE_COUNT > 0 )); then
        g "${SAFETY_GATE_PAT}" | head -n 8 | sed 's/^/    *  /'
    else
        echo "    (none)"
    fi

    echo "  MISSING / UNBOUND DRIVERS (${MISSING_DRV_COUNT}):"
    if (( MISSING_DRV_COUNT > 0 )); then
        g "${MISSING_DRV_PAT}" | grep -avE "${HARD_SKIP}" | head -n 8 | sed 's/^/    ?  /'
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
