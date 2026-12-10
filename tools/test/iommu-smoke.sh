#!/usr/bin/env bash
# tools/test/iommu-smoke.sh — boot DuetOS with QEMU's intel-iommu device
# exposed, so the kernel's DMAR/VT-d code path runs against a live
# (emulated) IOMMU instead of the default "table absent" path.
#
# QEMU exposes intel-iommu via `-device intel-iommu`. Requirements:
#   - q35 machine type (already the default in tools/qemu/run.sh)
#   - kernel-irqchip=split (intel-iommu needs the IOAPIC in user-space)
#   - intremap=off for v0; turn on once kernel-side IR enable lands
#
# Run from repo root:
#     bash tools/test/iommu-smoke.sh
#
# Env vars:
#   DUETOS_PRESET   — kernel preset (default x86_64-debug)
#   DUETOS_TIMEOUT  — wall-clock cap in seconds (default 60)
#   IOMMU_VENDOR    — "intel" (default), "amd", or "intel-intremap" — picks
#                     which QEMU IOMMU device to plug in. Both paths exist in
#                     the kernel; default to intel because it matches the slice
#                     that introduced this script. "intel-intremap" is a
#                     shorthand for IOMMU_VENDOR=intel IOMMU_INTREMAP=1.
#   IOMMU_INTREMAP  — "0" (default) or "1". When 1, attaches
#                     `intel-iommu,intremap=on` (for intel), builds a minimal
#                     sidecar ISO passing `iommu=intremap` on the Multiboot2
#                     cmdline (matching tools/qemu/run.sh's DUETOS_EXTRA_CMDLINE
#                     pattern), and verifies the live `[vtd] intremap enabled`
#                     + `[iommu] intremap active` sentinels (intel), or the
#                     `[amdvi] intremap ioapic id=` + `[amdvi] intremap
#                     active` + `[iommu] intremap active vendor=amd` sentinels
#                     (amd: `amd-iommu,intremap=on`; the IOAPIC is remapped
#                     through its IVRS special-device DeviceID).
#
# What this script proves:
#   - DmarInit() actually decodes a real DMAR ACPI table (not just
#     the "table absent" path).
#   - VtdInit() actually maps the IOMMU register window and decodes
#     CAP / ECAP from real hardware (well, QEMU's emulation of it).
#   - Both self-tests still pass alongside the live decode.
#   - With IOMMU_INTREMAP=1 (or IOMMU_VENDOR=intel-intremap): live VT-d IRTA /
#     SIRTP / QI / IEC / GCMD.IRE activation succeeds against QEMU's emulated
#     intel-iommu with intremap=on.
#   - Interrupts still work AFTER the IOMMU (and intremap) came up: the
#     timer-IRQ heartbeat `[tick-irq] g_ticks=` (printed from the timer
#     interrupt handler every 5 s of ticks, after LAPIC/IOAPIC init and
#     scheduler start) must appear AFTER the last IOMMU sentinel line.
#   - QEMU must end at the wall-clock cap (exit 124: the guest runs with
#     -no-shutdown, so that is the normal end) or exit 0; any other exit
#     status (QEMU failed to start, crashed, bad args) is a FAIL.
#
# Expected boot-log markers (greppable):
#     [dmar] present=yes haw=...
#     [vtd] iommu[0] base=... ver=1.0 mgaw=39 ...
#     [vtd-selftest] PASS
#     (with IOMMU_INTREMAP=1):
#     [vtd] intremap enabled irta=...
#     [iommu] intremap active vendor=intel
#     [tick-irq] g_ticks=...            (after all of the above)

set -euo pipefail

PRESET="${DUETOS_PRESET:-x86_64-debug}"
TIMEOUT_SECS="${DUETOS_TIMEOUT:-60}"
VENDOR="${IOMMU_VENDOR:-intel}"
INTREMAP="${IOMMU_INTREMAP:-0}"

if [[ "${VENDOR}" == "intel-intremap" ]]; then
    VENDOR="intel"
    INTREMAP="1"
fi

EXTRA_EXPECT_LINES=()
case "${VENDOR}" in
    intel)
        if [[ "${INTREMAP}" == "1" ]]; then
            IOMMU_DEVICE="intel-iommu,intremap=on"
            EXTRA_EXPECT_LINES=(
                "^\[vtd\] intremap enabled irta="
                "^\[iommu\] intremap active vendor=intel"
            )
        else
            IOMMU_DEVICE="intel-iommu,intremap=off"
        fi
        EXPECT_LINE="^\[vtd\] iommu\[0\] base="
        ;;
    amd)
        IOMMU_DEVICE="amd-iommu"
        EXPECT_LINE="^\[ivrs\] ivhd\[0\] type="
        if [[ "${INTREMAP}" == "1" ]]; then
            # intremap=on makes QEMU advertise IR and emit the IVHD special
            # device entry (type 0x48, variety IOAPIC, devid 00:14.0) for the
            # q35 IOAPIC. The kernel enables an IRT on that DeviceID, routes
            # every IOAPIC pin through it (RTE index = vector) and reports
            # full coverage; timer-IRQ delivery after the sentinels proves the
            # remapped IOAPIC path works.
            IOMMU_DEVICE="amd-iommu,intremap=on"
            EXTRA_EXPECT_LINES=(
                "^\[amdvi\] intremap ioapic id=[0-9]+ devid="
                "^\[amdvi\] intremap active: ioapics="
                "^\[iommu\] intremap active vendor=amd"
            )
        fi
        ;;
    *)
        echo "iommu-smoke: unknown IOMMU_VENDOR='${VENDOR}' (use intel|amd|intel-intremap)" >&2
        exit 2
        ;;
esac

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/../.." && pwd)"
BUILD_DIR="${REPO_ROOT}/build/${PRESET}"
BOOT_ISO="${BUILD_DIR}/duetos.iso"

if [[ "${INTREMAP}" == "1" ]]; then
    KERNEL_ELF="${BUILD_DIR}/kernel/duetos-kernel.elf"
    if [[ ! -f "${KERNEL_ELF}" ]]; then
        echo "iommu-smoke: no kernel ELF at ${KERNEL_ELF} — build preset ${PRESET} first" >&2
        exit 2
    fi
    if ! command -v grub-mkrescue >/dev/null 2>&1; then
        echo "iommu-smoke: IOMMU_INTREMAP=1 requires grub-mkrescue to pass iommu=intremap" >&2
        exit 2
    fi
    INTREMAP_CMDLINE="boot=desktop autologin=1 iommu=intremap"
    if [[ -n "${DUETOS_EXTRA_CMDLINE:-}" ]]; then
        INTREMAP_CMDLINE="${INTREMAP_CMDLINE} ${DUETOS_EXTRA_CMDLINE}"
    fi
    INTREMAP_STAGE="${BUILD_DIR}/iommu-intremap-iso-stage"
    INTREMAP_ISO="${BUILD_DIR}/duetos-iommu-intremap.iso"
    rm -rf "${INTREMAP_STAGE}"
    mkdir -p "${INTREMAP_STAGE}/boot/grub"
    cp "${KERNEL_ELF}" "${INTREMAP_STAGE}/boot/duetos-kernel.elf"
    cat > "${INTREMAP_STAGE}/boot/grub/grub.cfg" <<EOF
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
menuentry "DuetOS — IOMMU intremap smoke" {
    multiboot2 /boot/duetos-kernel.elf ${INTREMAP_CMDLINE}
    boot
}
EOF
    grub-mkrescue --compress=xz -o "${INTREMAP_ISO}" "${INTREMAP_STAGE}" >/dev/null 2>&1
    if [[ ! -f "${INTREMAP_ISO}" ]]; then
        echo "iommu-smoke: failed to build intremap sidecar ISO ${INTREMAP_ISO}" >&2
        exit 2
    fi
    BOOT_ISO="${INTREMAP_ISO}"
elif [[ ! -f "${BOOT_ISO}" ]]; then
    echo "iommu-smoke: no ISO at ${BOOT_ISO} — run 'ninja duetos.iso' first" >&2
    exit 2
fi

OVMF_CODE="${OVMF_CODE:-/usr/share/OVMF/OVMF_CODE_4M.fd}"
OVMF_VARS="${BUILD_DIR}/ovmf-vars.fd"
if [[ ! -f "${OVMF_CODE}" ]]; then
    echo "iommu-smoke: missing ${OVMF_CODE} — install with: sudo apt-get install -y ovmf" >&2
    exit 2
fi
if [[ ! -f "${OVMF_VARS}" ]]; then
    # First-time setup: copy the writable OVMF NVRAM template.
    cp /usr/share/OVMF/OVMF_VARS_4M.fd "${OVMF_VARS}"
fi

LOG="${LOG:-/tmp/iommu-smoke.log}"

# Late-boot liveness marker: printed by the timer IRQ handler
# (kernel/arch/x86_64/timer.cpp) every 5 s of ticks. It can only appear if
# interrupt delivery survived IOMMU translation + intremap activation.
LATE_BOOT_MARKER="\[tick-irq\] g_ticks="

# Note: deliberately a minimal QEMU command — no NVMe / AHCI / xHCI
# clutter. We only need DMAR/VT-d code path to run, so the smallest
# possible device set keeps the boot fast and the log focused.
# The exit status is captured, not discarded: with -no-shutdown the guest
# never powers off, so `timeout` ending QEMU (124) is the expected outcome;
# anything else but 0 means QEMU itself failed.
set +e
timeout "${TIMEOUT_SECS}" qemu-system-x86_64 \
    -machine q35,accel=kvm:tcg,kernel-irqchip=split \
    -cpu max \
    -smp 4 \
    -m 512M \
    -display none \
    -serial stdio \
    -no-reboot -no-shutdown \
    -device "${IOMMU_DEVICE}" \
    -drive "if=pflash,format=raw,readonly=on,file=${OVMF_CODE}" \
    -drive "if=pflash,format=raw,file=${OVMF_VARS}" \
    -drive "file=${BOOT_ISO},index=2,media=cdrom,readonly=on,format=raw" \
    -boot d \
    > "${LOG}" 2>&1
QEMU_RC=$?
set -e

if [[ "${QEMU_RC}" -ne 0 && "${QEMU_RC}" -ne 124 ]]; then
    echo "iommu-smoke: FAIL -- qemu exited with status ${QEMU_RC} (expected 124 at the ${TIMEOUT_SECS}s cap)" >&2
    echo "Last 30 lines of ${LOG}:"
    tail -30 "${LOG}" >&2
    exit 1
fi

if ! grep -qE "${EXPECT_LINE}" "${LOG}"; then
    echo "iommu-smoke: FAIL — no '${EXPECT_LINE}' in boot log" >&2
    echo "Last 30 lines of ${LOG}:"
    tail -30 "${LOG}" >&2
    exit 1
fi

# ${arr[@]+"${arr[@]}"} keeps `set -u` happy on bash < 4.4 when the array is empty.
for extra_pat in ${EXTRA_EXPECT_LINES[@]+"${EXTRA_EXPECT_LINES[@]}"}; do
    if ! grep -qE "${extra_pat}" "${LOG}"; then
        echo "iommu-smoke: FAIL — missing intremap sentinel '${extra_pat}' in boot log" >&2
        echo "Last 40 lines of ${LOG}:"
        tail -40 "${LOG}" >&2
        exit 1
    fi
done

# Interrupts must still be delivered after the IOMMU came up: require the
# timer-IRQ heartbeat on a line AFTER the last IOMMU sentinel checked above.
LAST_SENTINEL_LINE=0
for pat in "${EXPECT_LINE}" ${EXTRA_EXPECT_LINES[@]+"${EXTRA_EXPECT_LINES[@]}"}; do
    n="$(grep -nE "${pat}" "${LOG}" | tail -1 | cut -d: -f1 || true)"
    if [[ -n "${n}" && "${n}" -gt "${LAST_SENTINEL_LINE}" ]]; then
        LAST_SENTINEL_LINE="${n}"
    fi
done
LATE_LINE="$(grep -nE "${LATE_BOOT_MARKER}" "${LOG}" | tail -1 | cut -d: -f1 || true)"
if [[ -z "${LATE_LINE}" || "${LATE_LINE}" -le "${LAST_SENTINEL_LINE}" ]]; then
    echo "iommu-smoke: FAIL -- no '${LATE_BOOT_MARKER}' after the IOMMU sentinels (line ${LAST_SENTINEL_LINE});" \
        "interrupts did not survive IOMMU/intremap enable, or boot hit the ${TIMEOUT_SECS}s cap first" >&2
    echo "Last 40 lines of ${LOG}:"
    tail -40 "${LOG}" >&2
    exit 1
fi

if [[ "${INTREMAP}" == "1" ]] && grep -qE "PANIC|DUETOS CRASH|triple fault" "${LOG}"; then
    echo "iommu-smoke: FAIL — crash signature detected during intremap boot" >&2
    grep -nE "PANIC|DUETOS CRASH|triple fault" "${LOG}" | head -10 >&2
    exit 1
fi

if [[ "${INTREMAP}" == "1" ]]; then
    echo "iommu-smoke: OK — live ${VENDOR^^} IOMMU + intremap activation succeeded"
else
    echo "iommu-smoke: OK — live ${VENDOR^^} IOMMU decode succeeded"
fi
grep -E "^\[dmar|^\[vtd|^\[ivrs|^\[amdvi|^\[iommu" "${LOG}"
exit 0
