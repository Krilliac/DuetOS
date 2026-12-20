#!/usr/bin/env bash
# tools/test/sdhci-pci-smoke.sh -- prove a real SD host controller binds and
# moves data (ledger-deep-pass:raid-sdhci-unwired, SDHCI half).
#
# Boots DuetOS with QEMU's sdhci-pci (class 08h/05h) and an sd-card whose
# image has the magic "DUETSDHC" stamped at LBA 0. The kernel's SdhciPciInit
# mounts the card, registers it as sd0 and reads LBA 0 through the block layer
# into a buffer poisoned with 0xA5, printing the first 8 bytes:
#   [sdhci-pci] PASS name=sd0 lba0-read head=4455455453444843
# A command that completes without moving data leaves a5a5..., and a read
# that lands elsewhere leaves the poison or zeros, so only a real ADMA2
# transfer through the bounce window into the buffer matches.
#
# Modes (SDHCI_MODE):
#   both (default): plain, then strict; fails if either fails.
#   plain:  no IOMMU.
#   strict: intel-iommu + `iommu=strict`. Also requires the controller's own
#           isolated domain (`[iommu] domain bdf=.. driver=sdhci`), no
#           legacy-identity line for class 08/05, and no `[iommu] DMA fault`
#           line: the ADMA2 table and data reach the device only through the
#           pages mapped in its domain.
#
# Run from repo root:
#     bash tools/test/sdhci-pci-smoke.sh
#
# Env vars:
#   DUETOS_PRESET   kernel preset (default x86_64-debug)
#   DUETOS_TIMEOUT  wall-clock cap in seconds (default 150)
#   SDHCI_MODE      both (default) | plain | strict
#   LOG             serial log path (default build/<preset>/sdhci-smoke-<mode>.log;
#                   ignored with both)
#
# Exit: 0 pass, 1 fail, 2 missing prerequisite.

set -euo pipefail

PRESET="${DUETOS_PRESET:-x86_64-debug}"
TIMEOUT_SECS="${DUETOS_TIMEOUT:-150}"
MODE="${SDHCI_MODE:-both}"
case "${MODE}" in
    plain | strict) ;;
    both)
        rc=0
        SDHCI_MODE=plain LOG= bash "${BASH_SOURCE[0]}" || rc=$?
        if [[ "${rc}" -eq 0 ]]; then
            SDHCI_MODE=strict LOG= bash "${BASH_SOURCE[0]}" || rc=$?
        fi
        exit "${rc}"
        ;;
    *)
        echo "sdhci-smoke: unknown SDHCI_MODE='${MODE}' (use both|plain|strict)" >&2
        exit 2
        ;;
esac

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/../.." && pwd)"
BUILD_DIR="${REPO_ROOT}/build/${PRESET}"
LOG="${LOG:-${BUILD_DIR}/sdhci-smoke-${MODE}.log}"
KERNEL_ELF="${BUILD_DIR}/kernel/duetos-kernel.elf"
SD_IMG="${BUILD_DIR}/sdhci-smoke-${MODE}.img"

for tool in qemu-system-x86_64 grub-mkrescue timeout dd truncate; do
    if ! command -v "${tool}" >/dev/null 2>&1; then
        echo "sdhci-smoke: missing ${tool}" >&2
        exit 2
    fi
done
if [[ ! -f "${KERNEL_ELF}" ]]; then
    echo "sdhci-smoke: no kernel ELF at ${KERNEL_ELF} -- build preset ${PRESET} first" >&2
    exit 2
fi
OVMF_CODE="${OVMF_CODE:-/usr/share/OVMF/OVMF_CODE_4M.fd}"
OVMF_VARS="${BUILD_DIR}/ovmf-vars.fd"
if [[ ! -f "${OVMF_CODE}" ]]; then
    echo "sdhci-smoke: missing ${OVMF_CODE} -- install with: sudo apt-get install -y ovmf" >&2
    exit 2
fi
if [[ ! -f "${OVMF_VARS}" ]]; then
    cp /usr/share/OVMF/OVMF_VARS_4M.fd "${OVMF_VARS}"
fi

CMDLINE="boot=desktop"
QEMU_MACHINE="q35,accel=kvm:tcg"
QEMU_IOMMU_ARGS=()
if [[ "${MODE}" == "strict" ]]; then
    CMDLINE="${CMDLINE} iommu=strict"
    QEMU_MACHINE="q35,accel=kvm:tcg,kernel-irqchip=split"
    QEMU_IOMMU_ARGS=(-device "intel-iommu,intremap=off")
fi
STAGE="${BUILD_DIR}/sdhci-smoke-iso-stage-${MODE}"
ISO="${BUILD_DIR}/duetos-sdhci-smoke-${MODE}.iso"
rm -rf "${STAGE}"
mkdir -p "${STAGE}/boot/grub" "$(dirname -- "${LOG}")"
cp "${KERNEL_ELF}" "${STAGE}/boot/duetos-kernel.elf"
cat > "${STAGE}/boot/grub/grub.cfg" <<EOF
if loadfont unicode ; then
    insmod gfxterm
    if [ "\${feature_all_video_module}" = "y" ] ; then
        insmod all_video
    else
        insmod vbe
        insmod vga
        insmod efi_gop
        insmod efi_uga
    fi
    set gfxmode=1024x768x32
    set gfxpayload=keep
    terminal_output gfxterm
fi
set timeout=0
set default=0
menuentry "DuetOS -- sdhci-pci smoke" {
    multiboot2 /boot/duetos-kernel.elf ${CMDLINE}
    # GRUB 2.12 EFI heap headroom before boot; see boot/grub/grub.cfg.
    set duetos_heap_pad="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"; for duetos_heap_i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14; do set duetos_heap_pad="\${duetos_heap_pad}\${duetos_heap_pad}"; done; unset duetos_heap_pad; unset duetos_heap_i
    boot
}
EOF
grub-mkrescue --compress=xz -o "${ISO}" "${STAGE}" >/dev/null 2>&1
if [[ ! -f "${ISO}" ]]; then
    echo "sdhci-smoke: failed to build sidecar ISO ${ISO}" >&2
    exit 2
fi

# QEMU's sd-card wants a power-of-two image size.
rm -f "${SD_IMG}"
truncate -s 32M "${SD_IMG}"
printf 'DUETSDHC' | dd of="${SD_IMG}" bs=1 seek=0 conv=notrunc status=none
MAGIC_HEX="4455455453444843"

rm -f "${LOG}"
MARK_PASS="[sdhci-pci] PASS name=sd0 lba0-read head=${MAGIC_HEX}"

timeout "${TIMEOUT_SECS}" qemu-system-x86_64 \
    -machine "${QEMU_MACHINE}" \
    -cpu max \
    -smp 2 \
    -m 512M \
    -display none \
    -serial "file:${LOG}" \
    -monitor none \
    -no-reboot -no-shutdown \
    ${QEMU_IOMMU_ARGS[@]+"${QEMU_IOMMU_ARGS[@]}"} \
    -device sdhci-pci \
    -drive "if=none,id=sdcard0,format=raw,file=${SD_IMG}" \
    -device sd-card,drive=sdcard0 \
    -drive "if=pflash,format=raw,readonly=on,file=${OVMF_CODE}" \
    -drive "if=pflash,format=raw,file=${OVMF_VARS}" \
    -drive "file=${ISO},index=2,media=cdrom,readonly=on,format=raw" \
    -boot d &
QEMU_PID=$!

# Stop once the verdict line (PASS or FAIL) is in, plus a few seconds so a
# late IOMMU fault line is caught; the cap is only the worst case.
deadline=$((SECONDS + TIMEOUT_SECS))
settle_until=0
while kill -0 "${QEMU_PID}" 2>/dev/null && ((SECONDS < deadline)); do
    if [[ -f "${LOG}" ]] && grep -qE '^\[sdhci-pci\] (PASS|FAIL) ' "${LOG}"; then
        if ((settle_until == 0)); then
            settle_until=$((SECONDS + 5))
        elif ((SECONDS >= settle_until)); then
            break
        fi
    fi
    sleep 1
done
kill "${QEMU_PID}" 2>/dev/null || true
set +e
wait "${QEMU_PID}"
QEMU_RC=$?
set -e
# 143 = our SIGTERM, 124 = the timeout cap; anything else non-zero is a QEMU failure.
if [[ "${QEMU_RC}" -ne 0 && "${QEMU_RC}" -ne 124 && "${QEMU_RC}" -ne 143 ]]; then
    echo "sdhci-smoke: FAIL -- qemu exited with status ${QEMU_RC}" >&2
    tail -30 "${LOG}" >&2 || true
    exit 1
fi

fail() {
    echo "sdhci-smoke: FAIL (${MODE}) -- $1" >&2
    echo "--- sdhci lines:" >&2
    grep -aE "sdhci|\[iommu\] (domain|DMA fault|legacy)" "${LOG}" | tail -20 >&2 || true
    echo "--- last 20 serial lines (${LOG}):" >&2
    tail -20 "${LOG}" >&2 || true
    exit 1
}

grep -qF "[boot] Bringing up SD host controller(s)." "${LOG}" || fail "the guest never reached the SD host bring-up"
grep -qF "${MARK_PASS}" "${LOG}" ||
    fail "no '${MARK_PASS}' (verdict: $(grep -aE '^\[sdhci-pci\] (PASS|FAIL) ' "${LOG}" | head -1))"
if grep -qE "PANIC|DUETOS CRASH|triple fault" "${LOG}"; then
    fail "kernel panic in the log"
fi
if [[ "${MODE}" == "strict" ]]; then
    grep -qE "^\[iommu\] domain bdf=[0-9a-fA-F:.x]+ .*driver=sdhci( |$)" "${LOG}" ||
        fail "no isolated [iommu] domain line for driver=sdhci"
    if grep -qiE "^\[iommu\] legacy-identity .*class=08/05" "${LOG}"; then
        fail "the SD host was given the legacy identity domain"
    fi
    if grep -qE "^\[iommu\] DMA fault" "${LOG}"; then
        fail "IOMMU DMA fault during the run"
    fi
fi
echo "sdhci-smoke: PASS (${MODE}) -- sd0 LBA 0 read the stamped magic through the bounce window"
