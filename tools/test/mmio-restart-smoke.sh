#!/usr/bin/env bash
# tools/test/mmio-restart-smoke.sh -- driver fault-domain restarts must not
# consume MMIO arena (ledger FL-l18-mapmmio-restart-audit).
#
# The kernel MMIO arena is a bump allocator that never reclaims VA, so an
# init path that maps its BAR again on every restart eventually exhausts it
# for every driver. Boots DuetOS with `mmio-restart-probe=1` and one device
# per BAR-owning driver domain (AHCI, NVMe, e1000e, intel-hda, qemu-xhci,
# virtio-rng, sdhci-pci, std VGA + the loader framebuffer). The kernel
# restarts each domain and prints, per domain,
#   [mmio-restart-probe] domain=<name> restart=ok grown=<hex> first=<hex> leak=no
# then `[mmio-restart-probe] PASS (restarted=<n>)`.
#
# The smoke requires `restart=ok ... leak=no` for every domain in
# REQUIRED_DOMAINS: a domain whose teardown failed never re-ran its init, so
# its flat cursor would prove nothing.
#
# Run from repo root:
#     bash tools/test/mmio-restart-smoke.sh
#
# Env vars:
#   DUETOS_PRESET   kernel preset (default x86_64-debug)
#   DUETOS_TIMEOUT  wall-clock cap in seconds (default 240)
#   LOG             serial log path (default build/<preset>/mmio-restart-smoke.log)
#
# Exit: 0 pass, 1 fail, 2 missing prerequisite.

set -euo pipefail

PRESET="${DUETOS_PRESET:-x86_64-debug}"
TIMEOUT_SECS="${DUETOS_TIMEOUT:-240}"
REQUIRED_DOMAINS=(pci ahci nvme sdhci drivers/net drivers/usb/xhci drivers/virtio drivers/audio drivers/gpu framebuffer)

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/../.." && pwd)"
BUILD_DIR="${REPO_ROOT}/build/${PRESET}"
LOG="${LOG:-${BUILD_DIR}/mmio-restart-smoke.log}"
KERNEL_ELF="${BUILD_DIR}/kernel/duetos-kernel.elf"
NVME_IMG="${BUILD_DIR}/mmio-restart-smoke-nvme.img"

for tool in qemu-system-x86_64 grub-mkrescue timeout truncate; do
    if ! command -v "${tool}" >/dev/null 2>&1; then
        echo "mmio-restart-smoke: missing ${tool}" >&2
        exit 2
    fi
done
if [[ ! -f "${KERNEL_ELF}" ]]; then
    echo "mmio-restart-smoke: no kernel ELF at ${KERNEL_ELF} -- build preset ${PRESET} first" >&2
    exit 2
fi
OVMF_CODE="${OVMF_CODE:-/usr/share/OVMF/OVMF_CODE_4M.fd}"
OVMF_VARS="${BUILD_DIR}/ovmf-vars.fd"
if [[ ! -f "${OVMF_CODE}" ]]; then
    echo "mmio-restart-smoke: missing ${OVMF_CODE} -- install with: sudo apt-get install -y ovmf" >&2
    exit 2
fi
if [[ ! -f "${OVMF_VARS}" ]]; then
    cp /usr/share/OVMF/OVMF_VARS_4M.fd "${OVMF_VARS}"
fi

CMDLINE="boot=desktop mmio-restart-probe=1"
STAGE="${BUILD_DIR}/mmio-restart-smoke-iso-stage"
ISO="${BUILD_DIR}/duetos-mmio-restart-smoke.iso"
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
menuentry "DuetOS -- mmio restart smoke" {
    multiboot2 /boot/duetos-kernel.elf ${CMDLINE}
    # GRUB 2.12 EFI heap headroom before boot; see boot/grub/grub.cfg.
    set duetos_heap_pad="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"; for duetos_heap_i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14; do set duetos_heap_pad="\${duetos_heap_pad}\${duetos_heap_pad}"; done; unset duetos_heap_pad; unset duetos_heap_i
    boot
}
EOF
grub-mkrescue --compress=xz -o "${ISO}" "${STAGE}" >/dev/null 2>&1
if [[ ! -f "${ISO}" ]]; then
    echo "mmio-restart-smoke: failed to build sidecar ISO ${ISO}" >&2
    exit 2
fi

rm -f "${NVME_IMG}"
truncate -s 64M "${NVME_IMG}"

rm -f "${LOG}"

timeout -k 10 "${TIMEOUT_SECS}" qemu-system-x86_64 \
    -machine "q35,accel=kvm:tcg" \
    -cpu max \
    -smp 2 \
    -m 512M \
    -display none \
    -serial "file:${LOG}" \
    -monitor none \
    -no-reboot -no-shutdown \
    -drive "if=none,id=nvme0,format=raw,file=${NVME_IMG}" \
    -device nvme,drive=nvme0,serial=duetmmio0 \
    -device ich9-intel-hda \
    -device qemu-xhci \
    -device virtio-rng-pci \
    -device sdhci-pci \
    -drive "if=pflash,format=raw,readonly=on,file=${OVMF_CODE}" \
    -drive "if=pflash,format=raw,file=${OVMF_VARS}" \
    -drive "file=${ISO},index=2,media=cdrom,readonly=on,format=raw" \
    -boot d &
QEMU_PID=$!

# Stop once the verdict line is in, plus a few seconds so a late panic from a
# re-bound driver is caught; the cap is only the worst case.
deadline=$((SECONDS + TIMEOUT_SECS))
settle_until=0
while kill -0 "${QEMU_PID}" 2>/dev/null && ((SECONDS < deadline)); do
    if [[ -f "${LOG}" ]] && grep -qaE '^\[mmio-restart-probe\] (PASS|FAIL) ' "${LOG}"; then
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
# 143 = our SIGTERM, 124 = the timeout cap, 137 = timeout's SIGKILL.
if [[ "${QEMU_RC}" -ne 0 && "${QEMU_RC}" -ne 124 && "${QEMU_RC}" -ne 143 && "${QEMU_RC}" -ne 137 ]]; then
    echo "mmio-restart-smoke: FAIL -- qemu exited with status ${QEMU_RC}" >&2
    tail -30 "${LOG}" >&2 || true
    exit 1
fi

fail() {
    echo "mmio-restart-smoke: FAIL -- $1" >&2
    echo "--- probe lines:" >&2
    grep -aE '^\[mmio-restart-probe\]' "${LOG}" >&2 || true
    echo "--- last 20 serial lines (${LOG}):" >&2
    tail -20 "${LOG}" >&2 || true
    exit 1
}

grep -qaE '^\[mmio-restart-probe\] domain=' "${LOG}" || fail "the guest never ran the restart probe"
if grep -qaE "PANIC|DUETOS CRASH|triple fault" "${LOG}"; then
    fail "kernel panic in the log"
fi
if grep -qaE '^\[mmio-restart-probe\] .*leak=yes' "${LOG}"; then
    fail "a domain restart consumed MMIO arena"
fi
for domain in "${REQUIRED_DOMAINS[@]}"; do
    grep -qaE "^\[mmio-restart-probe\] domain=${domain} restart=ok grown=[0-9a-fA-Fx]+ first=[0-9a-fA-Fx]+ leak=no" "${LOG}" ||
        fail "domain ${domain} did not restart cleanly with a flat arena cursor"
done
grep -qaE '^\[mmio-restart-probe\] PASS \(restarted=' "${LOG}" || fail "no PASS verdict"

echo "mmio-restart-smoke: PASS"
grep -aE '^\[mmio-restart-probe\]' "${LOG}"
