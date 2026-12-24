#!/usr/bin/env bash
#
# gpu-restart-stress-smoke.sh — drivers/gpu domain restart vs flush /
# modeset / DPMS race rig (kernel/drivers/gpu/gpu_domain_selftest.cpp).
#
# WHAT IT PROVES
#   With `gpu-restart-stress=1` on the kernel cmdline, one kernel task
#   restarts the drivers/gpu domain 16 times through RestartDriverDomain
#   (the path the shell's `domain restart` and the heartbeat's fault-domain
#   tick use) while a second flushes the virtio-gpu scanout under
#   CompositorLock and a third switches display mode and DPMS state. The
#   kernel prints "[gpu-restart-stress] PASS ..." only when every restart
#   completed, the scanout came back on the framebuffer's backing, and the
#   device still takes a command. A poisoned controlq, a panic, or a FAIL
#   sentinel fails the run. The boot also runs the deterministic
#   "[gpu-domain-selftest]" (entry points fail closed under a foreign
#   owner), which must PASS with the virtio scanout live.
#
# HOW
#   Builds a single-entry ISO around the built kernel with the wanted
#   cmdline, boots it under QEMU with `-vga virtio` (override the display
#   device with DUETOS_QEMU_DISPLAY_ARGS), logs COM1 to a file and waits
#   for every DUETOS_EXPECT line (newline-separated, fixed strings).
#   Reused by tools/test/virtio-gpu-multihead-smoke.sh.
#
# USAGE
#   tools/test/gpu-restart-stress-smoke.sh
#
# ENV
#   DUETOS_PRESET            build preset (default x86_64-debug)
#   DUETOS_TIMEOUT           max secs to wait for the expected lines (default 240)
#   DUETOS_LOG               serial log path (default build/<preset>/gpu-restart-stress.serial.log)
#   DUETOS_KERNEL_CMDLINE    kernel cmdline (default: desktop boot + gpu-restart-stress=1)
#   DUETOS_QEMU_DISPLAY_ARGS QEMU display device args (default "-vga virtio")
#   DUETOS_QEMU_SMP          vCPU count (default 4: the race needs real parallelism)
#   DUETOS_QEMU_RAM          guest RAM, QEMU -m syntax (default 512M)
#   DUETOS_EXPECT            newline-separated fixed strings that must all appear
#   DUETOS_FORBID            extended regex that must not appear
#   DUETOS_FIRMWARE          uefi (default, OVMF) or bios (QEMU's own SeaBIOS)
#   DUETOS_SMOKE_TAG         file-name tag for the ISO / log (default gpu-restart-stress)
#   DUETOS_OVMF_CODE / DUETOS_OVMF_VARS  OVMF firmware overrides
#
# EXIT 0 = every expected line seen, no forbidden line. Non-zero otherwise;
# triage the printed log with tools/test/boot-log-analyze.sh.

set -euo pipefail
readonly SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

PRESET="${DUETOS_PRESET:-x86_64-debug}"
BUILD_DIR="${REPO_ROOT}/build/${PRESET}"
KERNEL_ELF="${BUILD_DIR}/kernel/duetos-kernel.elf"
TAG="${DUETOS_SMOKE_TAG:-gpu-restart-stress}"
TIMEOUT="${DUETOS_TIMEOUT:-240}"
SERIAL_LOG="${DUETOS_LOG:-${BUILD_DIR}/${TAG}.serial.log}"
CMDLINE="${DUETOS_KERNEL_CMDLINE:-boot=desktop smoke=none autologin=1 motion=off gpu-restart-stress=1}"
DISPLAY_ARGS="${DUETOS_QEMU_DISPLAY_ARGS:--vga virtio}"
SMP="${DUETOS_QEMU_SMP:-4}"
RAM="${DUETOS_QEMU_RAM:-512M}"
EXPECT="${DUETOS_EXPECT:-[gpu-domain-selftest] PASS (snapshot, flush, modeset fail closed under a foreign owner; DPMS replayed
[gpu-restart-stress] PASS
scanout=virtio}"
FORBID="${DUETOS_FORBID:-controlq poisoned|controlq faulted|timeout waiting for used ring|scanout restore failed|scanout down after reset|RECOVERY FAILED|\[gpu-restart-stress\] (FAIL|SKIP)|\[gpu-domain-selftest\] FAIL|PANIC|Kernel panic|kernel panic|DUETOS CRASH|triple fault}"
FIRMWARE="${DUETOS_FIRMWARE:-uefi}"
OVMF_CODE="${DUETOS_OVMF_CODE:-/usr/share/OVMF/OVMF_CODE_4M.fd}"
OVMF_VARS_TEMPLATE="${DUETOS_OVMF_VARS:-/usr/share/OVMF/OVMF_VARS_4M.fd}"

STAGE="${BUILD_DIR}/${TAG}-iso-stage"
SMOKE_ISO="${BUILD_DIR}/duetos-${TAG}.iso"
OVMF_VARS_COPY="${BUILD_DIR}/${TAG}-ovmf-vars.fd"
NVME_IMAGE="${BUILD_DIR}/${TAG}-nvme0.img"
SATA_IMAGE="${BUILD_DIR}/${TAG}-sata0.img"

[[ -f "${KERNEL_ELF}" ]] || { echo "error: kernel not built: ${KERNEL_ELF}" >&2; exit 1; }
command -v grub-mkrescue >/dev/null || { echo "error: grub-mkrescue missing" >&2; exit 1; }

# Single-entry smoke ISO — same shape as gfx-frames-clean-smoke.sh.
rm -rf "${STAGE}"; mkdir -p "${STAGE}/boot/grub"
cp "${KERNEL_ELF}" "${STAGE}/boot/duetos-kernel.elf"
cat > "${STAGE}/boot/grub/grub.cfg" <<GRUBCFG
set timeout=0
set default=0
menuentry "DuetOS — ${TAG}" {
    multiboot2 /boot/duetos-kernel.elf ${CMDLINE}
    # GRUB 2.12 EFI heap headroom before boot; see boot/grub/grub.cfg.
    set duetos_heap_pad="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"; for duetos_heap_i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14; do set duetos_heap_pad="\${duetos_heap_pad}\${duetos_heap_pad}"; done; unset duetos_heap_pad; unset duetos_heap_i
    boot
}
GRUBCFG
grub-mkrescue --compress=xz -o "${SMOKE_ISO}" "${STAGE}" >/dev/null 2>&1
[[ -f "${SMOKE_ISO}" ]] || { echo "error: smoke ISO build failed" >&2; exit 1; }

FIRMWARE_ARGS=()
if [[ "${FIRMWARE}" != bios ]]; then
    cp "${OVMF_VARS_TEMPLATE}" "${OVMF_VARS_COPY}"
    FIRMWARE_ARGS=(
        -drive "if=pflash,format=raw,readonly=on,file=${OVMF_CODE}"
        -drive "if=pflash,format=raw,file=${OVMF_VARS_COPY}"
    )
fi
python3 "${SCRIPT_DIR}/../qemu/make-gpt-image.py" "${NVME_IMAGE}"
python3 "${SCRIPT_DIR}/../qemu/make-gpt-image.py" "${SATA_IMAGE}"

start_qemu() {
    rm -f "${SERIAL_LOG}"
    # shellcheck disable=SC2086 # DISPLAY_ARGS is a deliberate word list
    qemu-system-x86_64 \
        "${FIRMWARE_ARGS[@]}" \
        -machine q35 -cpu max -m "${RAM}" -smp "${SMP}" \
        ${DISPLAY_ARGS} \
        -display none \
        -serial "file:${SERIAL_LOG}" \
        -monitor none \
        -no-reboot -no-shutdown \
        -drive "file=${NVME_IMAGE},if=none,id=nvme0,format=raw" \
        -device "nvme,serial=cafebabe,drive=nvme0" \
        -device "ahci,id=ahci1" \
        -drive "file=${SATA_IMAGE},if=none,id=sata0,format=raw" \
        -device "ide-hd,bus=ahci1.0,drive=sata0" \
        -net none \
        -cdrom "${SMOKE_ISO}" -boot d &
    QEMU_PID=$!
    QEMU_STARTED=${SECONDS}
}
start_qemu
trap 'kill "${QEMU_PID}" 2>/dev/null || true' EXIT

all_seen() {
    local line
    while IFS= read -r line; do
        [[ -z "${line}" ]] && continue
        grep -aqF -- "${line}" "${SERIAL_LOG}" 2>/dev/null || return 1
    done <<<"${EXPECT}"
    return 0
}

RC=1
boots=1
for ((i = 0; i < TIMEOUT; i++)); do
    # Under KVM, OVMF now and then spins before it looks at any boot device (4 of
    # 20 boots on a busy host). It prints this line before it starts GRUB, so a
    # restart here can never hide a fault in GRUB or the kernel.
    if [[ "${FIRMWARE}" != bios ]] && ((boots < 4 && SECONDS - QEMU_STARTED > 60)) &&
        ! grep -aqF "BdsDxe: starting Boot" "${SERIAL_LOG}" 2>/dev/null; then
        echo "note: the firmware did not reach the boot loader in 60 s; restarting QEMU (${boots})"
        kill "${QEMU_PID}" 2>/dev/null || true
        wait "${QEMU_PID}" 2>/dev/null || true
        boots=$((boots + 1))
        start_qemu
        i=0
    fi
    if [[ -f "${SERIAL_LOG}" ]] && grep -aqE -- "${FORBID}" "${SERIAL_LOG}"; then
        RC=2
        break
    fi
    if all_seen; then
        RC=0
        break
    fi
    kill -0 "${QEMU_PID}" 2>/dev/null || break
    sleep 1
done
# A forbidden line that lands with the last expected one still fails.
if [[ "${RC}" == 0 ]] && grep -aqE -- "${FORBID}" "${SERIAL_LOG}"; then
    RC=2
fi

echo "serial log: ${SERIAL_LOG}"
grep -anE "gpu-restart-stress|gpu-domain-selftest|\[display\]|\[svga2\]|\[modeset\]|virtio-gpu\] restore|controlq poisoned" "${SERIAL_LOG}" | tail -30 || true
case "${RC}" in
0) echo "PASS: ${TAG} (every expected line seen, no forbidden line)" ;;
2)
    echo "FAIL: ${TAG}: forbidden line in the log:"
    grep -anE -- "${FORBID}" "${SERIAL_LOG}" | head -10
    ;;
*)
    echo "FAIL: ${TAG}: expected lines missing after ${TIMEOUT}s:"
    while IFS= read -r line; do
        [[ -z "${line}" ]] && continue
        grep -aqF -- "${line}" "${SERIAL_LOG}" 2>/dev/null || echo "  missing: ${line}"
    done <<<"${EXPECT}"
    ;;
esac
exit "${RC}"
