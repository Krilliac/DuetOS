#!/usr/bin/env bash
#
# Repeat a smoke profile N times in K parallel slots and record host-side
# NVMe command latency for every boot.
#
# Why this exists:
#   The intermittent bringup:4 timeout of 2026-12-12 ("fat32 LBA 0 read
#   failed" plus klog-persist create failures) was a host-side stall: QEMU
#   completed the boot's first NVMe Flush after 20-23 s, past the guest's
#   15 s command timeout, and the driver took the controller offline. The
#   guest log alone cannot show that (it never names the opcode, and the
#   host fsync is invisible to it). This rig traces the QEMU NVMe device so
#   a flaky storage symptom can be split into "the host was slow" versus
#   "the guest lost a completion" from measurements, not inference.
#
# How it works:
#   - Each slot gets a private, lightweight build dir (kernel ELF + the
#     side-by-side DLL fixture) so run.sh's per-build-dir images, ISO and
#     serial log never collide between parallel slots.
#   - A PATH shim named qemu-system-x86_64 forwards to the real QEMU and
#     adds -msg timestamp=on plus the pci_nvme_io_cmd / pci_nvme_flush_ns /
#     pci_nvme_enqueue_req_completion / pci_nvme_irq_msix trace events,
#     which land in the -D log run.sh already sets (<slot>/qemu.log).
#   - Each boot runs the unmodified tools/test/profile-boot-smoke.sh, so
#     the verdict is the same one CI uses. Per run it keeps
#     <tag>.run.log, <tag>.serial.log and <tag>.qemu.log in OUT_DIR and
#     appends "<tag> rc=<rc> secs=<s>" to OUT_DIR/summary.txt.
#   - At the end nvme_lat.py prints per-run latency per opcode (0x0 Flush,
#     0x1 Write, 0x2 Read) and any command QEMU never completed.
#
# Caveats:
#   - K parallel slots add host load (each is a 4-vCPU TCG guest). That is
#     deliberate when hunting load-dependent flakes; say so when quoting a
#     failure rate.
#   - Runs that share one host filesystem see the same fsync stalls, so
#     failures cluster in waves; count waves as well as runs.
#
# Usage:
#   tools/qemu/nvme-flush-latency/run-series.sh <build-dir> <out-dir> [count] [slots]
#     build-dir : a configured + built x86_64-debug dir (has kernel/duetos-kernel.elf)
#     out-dir   : created if missing; results/ and slot dirs go here
#     count     : boots per slot (default 8)
#     slots     : parallel slots (default 3)
#
# Env:
#   NVME_LAT_PROFILE    smoke profile (default bringup)
#   NVME_LAT_REPO_ROOT  tree whose tools/ run the boots (default: this
#                       script's repo; point it at an export of the commit
#                       under test so uncommitted work does not leak in)
#   NVME_LAT_RUN_TIMEOUT  per-boot wall-clock cap in seconds (default 900)
#   DUETOS_EXPECTED_CPUS  passed through (default 4)
#
# Quick analysis:
#   grep -c 'rc=0' <out>/results/summary.txt
#   python3 tools/qemu/nvme-flush-latency/nvme_lat.py <out>/results/*.qemu.log
#   grep -h 'drivers/nvme : completion timed out' <out>/results/*.serial.log

set -uo pipefail

if [[ $# -lt 2 ]]; then
    echo "usage: $0 <build-dir> <out-dir> [count] [slots]" >&2
    exit 2
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BUILD_DIR="$(cd "$1" && pwd)" || { echo "error: no build dir $1" >&2; exit 2; }
mkdir -p "$2"
OUT_DIR="$(cd "$2" && pwd)"
COUNT="${3:-8}"
SLOTS="${4:-3}"
PROFILE="${NVME_LAT_PROFILE:-bringup}"
REPO_ROOT="${NVME_LAT_REPO_ROOT:-$(cd "${SCRIPT_DIR}/../../.." && pwd)}"
RUN_TIMEOUT="${NVME_LAT_RUN_TIMEOUT:-900}"
SMOKE="${REPO_ROOT}/tools/test/profile-boot-smoke.sh"
RESULTS="${OUT_DIR}/results"

[[ -f "${BUILD_DIR}/kernel/duetos-kernel.elf" ]] || { echo "error: ${BUILD_DIR}/kernel/duetos-kernel.elf missing" >&2; exit 2; }
[[ -f "${SMOKE}" ]] || { echo "error: ${SMOKE} missing" >&2; exit 2; }
REAL_QEMU="$(command -v qemu-system-x86_64)" || { echo "SKIP: qemu-system-x86_64 not installed" >&2; exit 2; }

mkdir -p "${RESULTS}" "${OUT_DIR}/shim"
cat > "${OUT_DIR}/shim/qemu-system-x86_64" <<EOF
#!/usr/bin/env bash
exec "${REAL_QEMU}" "\$@" -msg timestamp=on \\
  -trace pci_nvme_io_cmd -trace pci_nvme_flush_ns \\
  -trace pci_nvme_enqueue_req_completion -trace pci_nvme_irq_msix
EOF
chmod +x "${OUT_DIR}/shim/qemu-system-x86_64"

run_slot()
{
    local slot="$1" run="${OUT_DIR}/slot$1" i tag start rc
    mkdir -p "${run}/kernel"
    cp -f "${BUILD_DIR}/kernel/duetos-kernel.elf" "${run}/kernel/"
    [[ -d "${BUILD_DIR}/sxs-fixture" ]] && cp -rf "${BUILD_DIR}/sxs-fixture" "${run}/"
    for ((i = 1; i <= COUNT; i++)); do
        tag="s${slot}r${i}"
        start=$(date +%s)
        PATH="${OUT_DIR}/shim:${PATH}" DUETOS_BUILD_DIR="${run}" \
        DUETOS_EXPECTED_CPUS="${DUETOS_EXPECTED_CPUS:-4}" \
            timeout "${RUN_TIMEOUT}" bash "${SMOKE}" "${PROFILE}" "${run}" > "${RESULTS}/${tag}.run.log" 2>&1
        rc=$?
        cp -f "${run}/smoke-${PROFILE}.log" "${RESULTS}/${tag}.serial.log" 2> /dev/null
        cp -f "${run}/qemu.log" "${RESULTS}/${tag}.qemu.log" 2> /dev/null
        echo "${tag} rc=${rc} secs=$(($(date +%s) - start))" >> "${RESULTS}/summary.txt"
    done
}

for ((s = 1; s <= SLOTS; s++)); do
    run_slot "${s}" &
done
wait

echo "== ${PROFILE}: $(grep -c ' rc=0 ' "${RESULTS}/summary.txt") of $(grep -c ' rc=' "${RESULTS}/summary.txt") passed"
python3 "${SCRIPT_DIR}/nvme_lat.py" "${RESULTS}"/*.qemu.log
