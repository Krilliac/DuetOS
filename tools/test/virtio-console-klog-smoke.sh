#!/usr/bin/env bash
# tools/test/virtio-console-klog-smoke.sh -- prove klog lines reach the host
# over a virtio-console port (drivers-misc:virtio-console-klog).
#
# Boots DuetOS with a virtio-serial-pci controller and a virtconsole whose
# chardev is a host file, then checks that file. The kernel mirrors every
# klog line into a FIFO that the console's RX worker drains to port 0; right
# after installing the mirror it logs `klog mirror active on port 0`, which
# must arrive in the host file.
#
# Both modes boot a sidecar ISO built from the kernel ELF with the same
# cmdline, so the control differs only by `virtcon=off`:
#   VIRTCON_MODE=both (default): runs `on`, then the `off` control; fails if
#                    either fails.
#   VIRTCON_MODE=on: the host file must contain the attach banner
#                    `[duetos] virtio-console online` and the mirrored
#                    `klog mirror active on port 0` line; serial must not
#                    report `klog mirror disabled after repeated TX failures`.
#   VIRTCON_MODE=off: negative control. Serial must report
#                    `klog mirror off (virtcon=off)` and the host file must
#                    NOT contain `klog mirror active on port 0`.
#
# Run from repo root:
#     bash tools/test/virtio-console-klog-smoke.sh
#
# Env vars:
#   DUETOS_PRESET   kernel preset (default x86_64-debug)
#   DUETOS_TIMEOUT  wall-clock cap in seconds (default 120)
#   VIRTCON_MODE    both (default) | on | off
#   LOG             serial log path (default build/<preset>/virtcon-smoke-<mode>.log;
#                   ignored with both); the virtconsole host file is "${LOG}.vcon"
#
# Exit: 0 pass, 1 fail, 2 missing prerequisite.

set -euo pipefail

PRESET="${DUETOS_PRESET:-x86_64-debug}"
TIMEOUT_SECS="${DUETOS_TIMEOUT:-120}"
MODE="${VIRTCON_MODE:-both}"
case "${MODE}" in
    on | off) ;;
    both)
        rc=0
        VIRTCON_MODE=on LOG= bash "${BASH_SOURCE[0]}" || rc=$?
        if [[ "${rc}" -eq 0 ]]; then
            VIRTCON_MODE=off LOG= bash "${BASH_SOURCE[0]}" || rc=$?
        fi
        exit "${rc}"
        ;;
    *)
        echo "virtcon-smoke: unknown VIRTCON_MODE='${MODE}' (use both|on|off)" >&2
        exit 2
        ;;
esac

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/../.." && pwd)"
BUILD_DIR="${REPO_ROOT}/build/${PRESET}"
LOG="${LOG:-${BUILD_DIR}/virtcon-smoke-${MODE}.log}"
VCON="${LOG}.vcon"
KERNEL_ELF="${BUILD_DIR}/kernel/duetos-kernel.elf"

for tool in qemu-system-x86_64 grub-mkrescue timeout; do
    if ! command -v "${tool}" >/dev/null 2>&1; then
        echo "virtcon-smoke: missing ${tool}" >&2
        exit 2
    fi
done
if [[ ! -f "${KERNEL_ELF}" ]]; then
    echo "virtcon-smoke: no kernel ELF at ${KERNEL_ELF} -- build preset ${PRESET} first" >&2
    exit 2
fi
OVMF_CODE="${OVMF_CODE:-/usr/share/OVMF/OVMF_CODE_4M.fd}"
OVMF_VARS="${BUILD_DIR}/ovmf-vars.fd"
if [[ ! -f "${OVMF_CODE}" ]]; then
    echo "virtcon-smoke: missing ${OVMF_CODE} -- install with: sudo apt-get install -y ovmf" >&2
    exit 2
fi
if [[ ! -f "${OVMF_VARS}" ]]; then
    cp /usr/share/OVMF/OVMF_VARS_4M.fd "${OVMF_VARS}"
fi

CMDLINE="boot=desktop"
if [[ "${MODE}" == "off" ]]; then
    CMDLINE="${CMDLINE} virtcon=off"
fi
STAGE="${BUILD_DIR}/virtcon-smoke-iso-stage-${MODE}"
ISO="${BUILD_DIR}/duetos-virtcon-smoke-${MODE}.iso"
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
menuentry "DuetOS -- virtio-console klog smoke" {
    multiboot2 /boot/duetos-kernel.elf ${CMDLINE}
    # GRUB 2.12 EFI heap headroom before boot; see boot/grub/grub.cfg.
    set duetos_heap_pad="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"; for duetos_heap_i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14; do set duetos_heap_pad="\${duetos_heap_pad}\${duetos_heap_pad}"; done; unset duetos_heap_pad; unset duetos_heap_i
    boot
}
EOF
grub-mkrescue --compress=xz -o "${ISO}" "${STAGE}" >/dev/null 2>&1
if [[ ! -f "${ISO}" ]]; then
    echo "virtcon-smoke: failed to build sidecar ISO ${ISO}" >&2
    exit 2
fi

rm -f "${LOG}" "${VCON}"
: > "${VCON}"
MARK_ACTIVE="klog mirror active on port 0"
MARK_OFF="klog mirror off (virtcon=off)"
MARK_BANNER="[duetos] virtio-console online"
MARK_KILLED="klog mirror disabled after repeated TX failures"

# Modern-only virtio (the kernel skips transitional device ids).
timeout "${TIMEOUT_SECS}" qemu-system-x86_64 \
    -machine q35,accel=kvm:tcg \
    -cpu max \
    -smp 2 \
    -m 512M \
    -display none \
    -serial "file:${LOG}" \
    -monitor none \
    -no-reboot -no-shutdown \
    -device virtio-serial-pci,disable-legacy=on,disable-modern=off \
    -chardev "file,id=vc0,path=${VCON}" \
    -device virtconsole,chardev=vc0 \
    -drive "if=pflash,format=raw,readonly=on,file=${OVMF_CODE}" \
    -drive "if=pflash,format=raw,file=${OVMF_VARS}" \
    -drive "file=${ISO},index=2,media=cdrom,readonly=on,format=raw" \
    -boot d &
QEMU_PID=$!

# Stop as soon as the deciding lines are in; the cap is only the worst case.
# In off mode, give a would-be drain a few extra seconds after the off line.
deadline=$((SECONDS + TIMEOUT_SECS))
settle_until=0
while kill -0 "${QEMU_PID}" 2>/dev/null && ((SECONDS < deadline)); do
    if [[ "${MODE}" == "on" ]]; then
        if grep -qF "${MARK_ACTIVE}" "${VCON}" && grep -qF "${MARK_BANNER}" "${VCON}"; then
            break
        fi
    elif [[ -f "${LOG}" ]] && grep -qF "${MARK_OFF}" "${LOG}"; then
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
    echo "virtcon-smoke: FAIL -- qemu exited with status ${QEMU_RC}" >&2
    tail -30 "${LOG}" >&2 || true
    exit 1
fi

fail() {
    echo "virtcon-smoke: FAIL (${MODE}) -- $1" >&2
    echo "--- last 20 serial lines (${LOG}):" >&2
    tail -20 "${LOG}" >&2 || true
    echo "--- virtconsole host file (${VCON}, $(wc -c < "${VCON}") bytes):" >&2
    head -c 2000 "${VCON}" >&2 || true
    exit 1
}

grep -q "drivers/virtio" "${LOG}" || fail "the guest never reached virtio init"
if [[ "${MODE}" == "on" ]]; then
    grep -qF "${MARK_BANNER}" "${VCON}" || fail "no attach banner in the host file (console did not attach)"
    grep -qF "${MARK_ACTIVE}" "${LOG}" || fail "mirror was never installed (no '${MARK_ACTIVE}' on serial)"
    grep -qF "${MARK_ACTIVE}" "${VCON}" || fail "'${MARK_ACTIVE}' logged but never reached the host file"
    if grep -qF "${MARK_KILLED}" "${LOG}"; then
        fail "the mirror killed itself after TX failures"
    fi
    echo "virtcon-smoke: PASS (on) -- mirrored klog reached the host; $(wc -l < "${VCON}") lines, $(wc -c < "${VCON}") bytes"
else
    grep -qF "${MARK_OFF}" "${LOG}" || fail "no '${MARK_OFF}' on serial"
    if grep -qF "${MARK_ACTIVE}" "${VCON}" || grep -qF "${MARK_ACTIVE}" "${LOG}"; then
        fail "mirror active despite virtcon=off"
    fi
    echo "virtcon-smoke: PASS (off control) -- no mirrored klog with virtcon=off"
fi
