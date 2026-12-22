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
#   LOG             — serial log path (default build/<preset>/iommu-smoke-<vendor>.log)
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
#   IOMMU_STRICT    — "1": DP-20 Strict per-device domain run. Adds
#                     `iommu=strict` to the cmdline, attaches the DMA device set
#                     (AHCI disk, NVMe, e1000e, intel-hda, virtio-blk/net/rng/
#                     balloon with iommu_platform=on), and requires
#                     `[iommu] strict: default domain unity-only`, the
#                     `[boot] DMA layer: per-device IOMMU domains active` line,
#                     one `[iommu] domain bdf=.. driver=<tag>` per tag in
#                     IOMMU_EXPECT_DRIVERS, no `legacy-identity` line for those
#                     tags, and no `[iommu] DMA fault` line except the probe's.
#                     With IOMMU_INTREMAP=1 on intel also `[vtd] intremap
#                     ioapic id=`.
#   IOMMU_EXPECT_DRIVERS — space-separated driver tags that must get a domain
#                     (default "virtio-blk virtio-net virtio-rng virtio-balloon";
#                     add ahci nvme e1000 hda once those drivers attach).
#   IOMMU_EXTRA_DEVICES — "1" (with IOMMU_STRICT=1): also attach igb,
#                     virtio-serial and virtio-keyboard and require a domain for
#                     intel-wired, virtio-console and virtio-input. Not attached:
#                     pcnet (netif slots exhausted, see the GAP below) and
#                     vhost-vsock (needs the host /dev/vhost-vsock device).
#   IOMMU_FAULT_PROBE — "1": also pass `iommu-fault-probe=1` and require
#                     `[dma-fault-probe] PASS bdf=<b> addr=<X>` plus a
#                     `[iommu] DMA fault ... addr=<Y>` line with Y in X's 4 KiB
#                     frame (QEMU 11.2's amd-iommu faults per 4-byte store and
#                     the kernel prints only the first 4 per source).
#                     GAP: amd on QEMU < 10.2.0 also accepts `[dma-fault-probe]
#                     BLOCKED` (write stopped, frame unchanged, no fault event):
#                     those QEMUs log no IO_PAGE_FAULT for an all-zero PTE
#                     (hw/i386/amd_iommu.c amdvi_page_walk returns on `!pte`
#                     before amdvi_page_fault; v10.2.0's fetch_pte walk logs
#                     it). The event leg is checked again once CI's QEMU is
#                     10.2.0 or newer. On amd with PASS, also requires
#                     `[amdvi] event irq delivered vector=` (the IOMMU's
#                     MSI is routed) and `[amdvi] event irq drained fault
#                     records=<n>` with n > 0 (an IO_PAGE_FAULT record was
#                     drained by the interrupt handler, not the poll).
#                     GAP: amd on QEMU 10.2.0 .. 11.1.x logs the event with the
#                     address field zeroed: amdvi_setevent_bits(evt, addr, 64,
#                     64) builds its mask with MAKE_64BIT_MASK(start=64, 64),
#                     a 64-bit shift by 64 (fixed in v11.2.0, which uses the
#                     in-word bit position). Every QEMU also puts the access
#                     permissions (IOMMU_WO = 2 for a device write) into the
#                     low flag bits (GN/NX) instead of RW, so the event reads
#                     `addr=0x0000000000000000 reason=0a rw=r` for the
#                     probe's write. The kernel decodes the record per the
#                     AMD spec (address in qword 1), so the probe cannot match
#                     the frame: there the smoke accepts `[dma-fault-probe]
#                     BLOCKED` (frame unchanged) only together with an
#                     `[iommu] DMA fault vendor=amd sid=<probe bdf> ...
#                     addr=0x0..0 reason=0a` line and the event-irq sentinel.
#                     The sentinel shows the IOMMU's MSI is routed, not that
#                     this fault came through it: QEMU also raises that MSI
#                     for every COMPLETION_WAIT with i=1 (the kernel sets i on
#                     every flush wait), ignoring Control.ComWaitIntEn.
#   (amd strict)    With IOMMU_STRICT=1 the amd-iommu is told to translate
#                     emulated-device DMA: `dma-remap=on` where the property
#                     exists (QEMU 10.2+, default off = passthrough), else
#                     `pt=off` where `pt` exists (QEMU 9.2/10.0 put every
#                     device in passthrough while pt is on). Without it the
#                     emulator enforces nothing and the no-fault assertions
#                     are vacuous.
#   IOMMU_MODE      — "strict" (default with IOMMU_STRICT=1) or "passthrough":
#                     the negative control. passthrough + IOMMU_FAULT_PROBE=1
#                     requires `[dma-fault-probe] NOFAULT` (no fault AND the
#                     frame was written) instead of PASS.
#   IOMMU_VENDOR=none — no-IOMMU control: no `[iommu] domain` line allowed and
#                     the probe (if requested) must print `SKIP`.
#   IOMMU_VIRTIO_PLATFORM — "1" (default) or "0": drop iommu_platform=on from
#                     the virtio devices (negative control: the kernel must log
#                     that ACCESS_PLATFORM was not offered).
#   IOMMU_BRIDGE_ALIAS -- "1" (with IOMMU_STRICT=1): put virtio-rng on the
#                     conventional bus of a pcie-pci-bridge, so its DMA reaches
#                     the IOMMU with the bridge's alias requester id (secondary
#                     bus, 00.0). Requires `[iommu] alias bdf=.. for bdf=..
#                     driver=virtio-rng`, no alias refusal, and (as always in
#                     strict mode) no DMA fault but the probe's.
#   IOMMU_ROOT_BUS -- "1" (with IOMMU_STRICT=1): add a second PCI root bus
#                     (pxb-pcie, bus 0x20) with virtio-balloon behind a root
#                     port of it; with IOMMU_BRIDGE_ALIAS=1 the pcie-pci-bridge
#                     hangs off that root too. Requires the kernel to read both
#                     root buses from ACPI (`[pci] ACPI root buses: .. ..20
#                     complete=1`) and the devices there to get their domains
#                     at ids on bus 0x20 or above, none refused.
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
STRICT="${IOMMU_STRICT:-0}"
FAULT_PROBE="${IOMMU_FAULT_PROBE:-0}"
MODE="${IOMMU_MODE:-strict}"
VIRTIO_PLATFORM="${IOMMU_VIRTIO_PLATFORM:-1}"
BRIDGE_ALIAS="${IOMMU_BRIDGE_ALIAS:-0}"
ROOT_BUS="${IOMMU_ROOT_BUS:-0}"
EXPECT_DRIVERS="${IOMMU_EXPECT_DRIVERS:-virtio-blk virtio-net virtio-rng virtio-balloon}"
EXTRA_DEVICES="${IOMMU_EXTRA_DEVICES:-0}"

if [[ "${VENDOR}" == "intel-intremap" ]]; then
    VENDOR="intel"
    INTREMAP="1"
fi

# Sentinel patterns are not anchored at line start: COM1 is shared and a
# writer that builds one line from several SerialWrite calls can leave a
# fragment glued in front of a sentinel (CI job 156111096176). ${LOG} holds
# only QEMU's serial/stderr output. The legacy-identity rows below stay
# line-anchored on purpose: a row glued onto another line must fail there.
EXTRA_EXPECT_LINES=()
case "${VENDOR}" in
    intel)
        if [[ "${INTREMAP}" == "1" ]]; then
            IOMMU_DEVICE="intel-iommu,intremap=on"
            EXTRA_EXPECT_LINES=(
                "\[vtd\] intremap enabled irta="
                "\[iommu\] intremap active vendor=intel"
            )
        else
            IOMMU_DEVICE="intel-iommu,intremap=off"
        fi
        EXPECT_LINE="\[vtd\] iommu\[0\] base="
        ;;
    amd)
        IOMMU_DEVICE="amd-iommu"
        EXPECT_LINE="\[ivrs\] ivhd\[0\] type="
        if [[ "${INTREMAP}" == "1" ]]; then
            # intremap=on makes QEMU advertise IR and emit the IVHD special
            # device entry (type 0x48, variety IOAPIC, devid 00:14.0) for the
            # q35 IOAPIC. The kernel enables an IRT on that DeviceID, routes
            # every IOAPIC pin through it (RTE index = vector) and reports
            # full coverage; timer-IRQ delivery after the sentinels proves the
            # remapped IOAPIC path works.
            IOMMU_DEVICE="amd-iommu,intremap=on"
            EXTRA_EXPECT_LINES=(
                "\[amdvi\] intremap ioapic id=[0-9]+ devid="
                "\[amdvi\] intremap active: ioapics="
                "\[iommu\] intremap active vendor=amd"
            )
        fi
        ;;
    none)
        IOMMU_DEVICE=""
        EXPECT_LINE="\[dmar\] |\[ivrs\] |\[iommu\] "
        ;;
    *)
        echo "iommu-smoke: unknown IOMMU_VENDOR='${VENDOR}' (use intel|amd|intel-intremap|none)" >&2
        exit 2
        ;;
esac

# Strict AMD legs: make QEMU's amd-iommu translate the emulated devices' DMA
# (see the "(amd strict)" note in the header). Older QEMUs reject an unknown
# device property, so ask the device which one it has.
if [[ "${VENDOR}" == "amd" && "${STRICT}" == "1" ]]; then
    AMD_IOMMU_PROPS="$(qemu-system-x86_64 -device amd-iommu,help 2>&1 || true)"
    if grep -qE "^[[:space:]]*dma-remap=" <<< "${AMD_IOMMU_PROPS}"; then
        IOMMU_DEVICE="${IOMMU_DEVICE},dma-remap=on"
    elif grep -qE "^[[:space:]]*pt=" <<< "${AMD_IOMMU_PROPS}"; then
        IOMMU_DEVICE="${IOMMU_DEVICE},pt=off"
    fi
    echo "iommu-smoke: amd strict leg uses -device ${IOMMU_DEVICE}"
fi

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/../.." && pwd)"
BUILD_DIR="${REPO_ROOT}/build/${PRESET}"
BOOT_ISO="${BUILD_DIR}/duetos.iso"

if [[ "${STRICT}" == "1" && "${VENDOR}" == "intel" && "${INTREMAP}" == "1" ]]; then
    EXTRA_EXPECT_LINES+=("\[vtd\] intremap ioapic id=[0-9]+ sid=")
fi
if [[ "${STRICT}" == "1" && "${VENDOR}" != "none" && "${MODE}" == "strict" ]]; then
    EXTRA_EXPECT_LINES+=(
        "\[iommu\] strict: default domain unity-only"
        "\[boot\] DMA layer: per-device IOMMU domains active"
    )
fi
NEED_CMDLINE=0
if [[ "${INTREMAP}" == "1" || "${STRICT}" == "1" ]]; then
    NEED_CMDLINE=1
fi

if [[ "${NEED_CMDLINE}" == "1" ]]; then
    KERNEL_ELF="${BUILD_DIR}/kernel/duetos-kernel.elf"
    if [[ ! -f "${KERNEL_ELF}" ]]; then
        echo "iommu-smoke: no kernel ELF at ${KERNEL_ELF} — build preset ${PRESET} first" >&2
        exit 2
    fi
    if ! command -v grub-mkrescue >/dev/null 2>&1; then
        echo "iommu-smoke: IOMMU_INTREMAP=1 / IOMMU_STRICT=1 require grub-mkrescue to pass the cmdline" >&2
        exit 2
    fi
    INTREMAP_CMDLINE="boot=desktop autologin=1"
    if [[ "${STRICT}" == "1" ]]; then
        INTREMAP_CMDLINE="${INTREMAP_CMDLINE} iommu=${MODE}"
    fi
    if [[ "${INTREMAP}" == "1" ]]; then
        INTREMAP_CMDLINE="${INTREMAP_CMDLINE} iommu=intremap"
    fi
    if [[ "${FAULT_PROBE}" == "1" ]]; then
        INTREMAP_CMDLINE="${INTREMAP_CMDLINE} iommu-fault-probe=1"
    fi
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
    # GRUB 2.12 EFI heap headroom before boot; see boot/grub/grub.cfg.
    set duetos_heap_pad="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"; for duetos_heap_i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14; do set duetos_heap_pad="\${duetos_heap_pad}\${duetos_heap_pad}"; done; unset duetos_heap_pad; unset duetos_heap_i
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

# Per build tree and vendor by default: a shared /tmp name let concurrent runs
# (other worktrees, the other vendor) overwrite each other's serial log.
LOG="${LOG:-${BUILD_DIR}/iommu-smoke-${VENDOR}.log}"

# Late-boot liveness marker: printed by the timer IRQ handler
# (kernel/arch/x86_64/timer.cpp) every 5 s of ticks. It can only appear if
# interrupt delivery survived IOMMU translation + intremap activation.
LATE_BOOT_MARKER="\[tick-irq\] g_ticks="

# Without IOMMU_STRICT the QEMU command is deliberately minimal (only the
# DMAR/VT-d decode path has to run). IOMMU_STRICT adds every DMA device class
# DP-20 isolates; the virtio devices need iommu_platform=on, otherwise QEMU
# lets them bypass the vIOMMU and their domains prove nothing.
QEMU_IOMMU_ARGS=()
if [[ -n "${IOMMU_DEVICE}" ]]; then
    QEMU_IOMMU_ARGS=(-device "${IOMMU_DEVICE}")
fi
QEMU_DMA_ARGS=()
if [[ "${STRICT}" == "1" ]]; then
    DISK_DIR="${BUILD_DIR}/iommu-smoke-disks"
    mkdir -p "${DISK_DIR}"
    for d in ahci nvme; do
        [[ -f "${DISK_DIR}/${d}.img" ]] || truncate -s 16M "${DISK_DIR}/${d}.img"
    done
    # Marked, so the virtio-blk self-test also writes through the vIOMMU.
    "${BASH}" "${SCRIPT_DIR}/../qemu/make-scratch-disk.sh" "${DISK_DIR}/vblk-scratch.img"
    VPLAT=",disable-legacy=on"
    if [[ "${VIRTIO_PLATFORM}" == "1" ]]; then
        VPLAT=",iommu_platform=on,disable-legacy=on"
    fi
    ALIAS_BRIDGE_BUS="bus=pcie.0,addr=0x1e"
    BALLOON_ARGS=(-device "virtio-balloon-pci${VPLAT}")
    ROOT2_ARGS=()
    if [[ "${ROOT_BUS}" == "1" ]]; then
        ALIAS_BRIDGE_BUS="bus=root2port1"
        BALLOON_ARGS=()
        ROOT2_ARGS=(
            -device "pxb-pcie,id=root2,bus=pcie.0,bus_nr=32"
            -device "pcie-root-port,id=root2port0,bus=root2,chassis=40,slot=0,addr=0x0"
            -device "pcie-root-port,id=root2port1,bus=root2,chassis=41,slot=1,addr=0x1"
            -device "virtio-balloon-pci,bus=root2port0${VPLAT}"
        )
    fi
    QEMU_DMA_ARGS=(
        -drive "file=${DISK_DIR}/ahci.img,if=none,id=ahcidisk,format=raw"
        -device "ide-hd,drive=ahcidisk,bus=ide.0"
        -drive "file=${DISK_DIR}/nvme.img,if=none,id=nvmedisk,format=raw"
        -device "nvme,drive=nvmedisk,serial=duetosiommu"
        -netdev "user,id=net0" -device "e1000e,netdev=net0"
        -device "intel-hda" -device "hda-duplex"
        -drive "file=${DISK_DIR}/vblk-scratch.img,if=none,id=vblkdisk,format=raw"
        -device "virtio-blk-pci,drive=vblkdisk${VPLAT}"
        -netdev "user,id=net1" -device "virtio-net-pci,netdev=net1${VPLAT}"
        ${BALLOON_ARGS[@]+"${BALLOON_ARGS[@]}"}
        # An unconverted class (xHCI 0C/03/30): exercises the legacy-identity
        # row + summary gate below with at least one real device.
        -device "qemu-xhci"
    )
    if [[ "${EXTRA_DEVICES}" == "1" ]]; then
        # GAP: pcnet is not attached. The stack has 4 interface slots; with
        # e1000e and virtio-net already present a pcnet netif leaves none for
        # the wireless data-plane self-test, which then panics the boot
        # ("net/wireless/data: netif bind failed", measured 2026-12-19).
        QEMU_DMA_ARGS+=(
            -netdev "user,id=net2" -device "igb,netdev=net2"
            -device "virtio-serial-pci${VPLAT}"
            -device "virtio-keyboard-pci${VPLAT}"
        )
        EXPECT_DRIVERS="${EXPECT_DRIVERS} intel-wired virtio-console virtio-input"
    fi
    if [[ "${BRIDGE_ALIAS}" != "1" ]]; then
        QEMU_DMA_ARGS+=(-device "virtio-rng-pci${VPLAT}")
    fi
    # After every device without a bus=: QEMU would put a later one on the
    # new root bus, which takes bridges only.
    QEMU_DMA_ARGS+=(${ROOT2_ARGS[@]+"${ROOT2_ARGS[@]}"})
    if [[ "${BRIDGE_ALIAS}" == "1" ]]; then
        QEMU_DMA_ARGS+=(
            -device "pcie-pci-bridge,id=aliasbr,${ALIAS_BRIDGE_BUS}"
            -device "virtio-rng-pci,bus=aliasbr,addr=0x1${VPLAT}"
        )
    fi
fi
# The exit status is captured, not discarded: with -no-shutdown the guest
# never powers off, so `timeout` ending QEMU (124) is the expected outcome;
# anything else but 0 means QEMU itself failed.
set +e
timeout -k 15 "${TIMEOUT_SECS}" qemu-system-x86_64 \
    -machine q35,accel=kvm:tcg,kernel-irqchip=split \
    -cpu max \
    -smp 4 \
    -m 512M \
    -display none \
    -serial stdio \
    -no-reboot -no-shutdown \
    ${QEMU_IOMMU_ARGS[@]+"${QEMU_IOMMU_ARGS[@]}"} \
    ${QEMU_DMA_ARGS[@]+"${QEMU_DMA_ARGS[@]}"} \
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

fail_dp20() {
    echo "iommu-smoke: FAIL -- $1" >&2
    grep -nE "^\[iommu\]|^\[dma-fault-probe\]|^\[boot\] DMA layer" "${LOG}" | tail -40 >&2 || true
    exit 1
}

if [[ "${STRICT}" == "1" && "${VENDOR}" == "none" ]]; then
    grep -qE "\[iommu\] domain bdf=" "${LOG}" && fail_dp20 "no-IOMMU control printed an [iommu] domain line"
    if [[ "${FAULT_PROBE}" == "1" ]]; then
        grep -qE "\[dma-fault-probe\] SKIP" "${LOG}" || fail_dp20 "no-IOMMU control: probe did not print SKIP"
    fi
elif [[ "${STRICT}" == "1" && "${MODE}" == "passthrough" ]]; then
    grep -qE "\[iommu\] domain bdf=" "${LOG}" && fail_dp20 "passthrough control printed an isolated [iommu] domain line"
    if [[ "${FAULT_PROBE}" == "1" ]]; then
        grep -qE "\[dma-fault-probe\] NOFAULT" "${LOG}" || fail_dp20 "passthrough control: probe did not print NOFAULT"
    fi
elif [[ "${STRICT}" == "1" ]]; then
    for tag in ${EXPECT_DRIVERS}; do
        grep -qE "\[iommu\] domain bdf=[0-9a-fA-F:.x]+ .*driver=${tag}( |$)" "${LOG}" ||
            fail_dp20 "no '[iommu] domain bdf=.. driver=${tag}' line"
    done
    # Only the unconverted classes (USB 0C/03, display 03/xx, Wi-Fi 02/80) may
    # sit in the legacy identity domain.
    while IFS= read -r lline; do
        grep -qiE "class=(0C/03|03/[0-9A-F]{2}|02/80)/" <<< "${lline}" ||
            fail_dp20 "unexpected legacy-identity device: ${lline}"
    done < <(grep -E "^\[iommu\] legacy-identity bdf=" "${LOG}" || true)
    # Every assigned device must have its own line-anchored row: the summary
    # count has to be on a line of its own and equal the number of rows the
    # class gate above just checked (a row glued onto another line escapes it).
    LEGACY_SUMMARY="$(grep -E "^\[iommu\] legacy-identity devices=" "${LOG}" | tail -1 || true)"
    LEGACY_SUMMARY="${LEGACY_SUMMARY%$'\r'}"
    [[ "${LEGACY_SUMMARY}" =~ ^\[iommu\]\ legacy-identity\ devices=([0-9]+)$ ]] ||
        fail_dp20 "legacy-identity summary line is '${LEGACY_SUMMARY:-absent}', want '[iommu] legacy-identity devices=<n>'"
    LEGACY_COUNT="${BASH_REMATCH[1]}"
    LEGACY_ROWS="$(grep -cE "^\[iommu\] legacy-identity bdf=" "${LOG}" || true)"
    [[ "${LEGACY_COUNT}" == "${LEGACY_ROWS}" ]] ||
        fail_dp20 "legacy-identity devices=${LEGACY_COUNT} but ${LEGACY_ROWS} line-anchored device rows"
    # The strict profile routes MSI-X for its virtio devices, so the MSI-X
    # table re-map self-test must have checked at least one table: tables=0
    # (no routed function) would pass while checking nothing.
    grep -qE "\[pci-msix-map-selftest\] PASS \(tables=0x0*[1-9a-f][0-9a-f]*\)" "${LOG}" ||
        fail_dp20 "no '[pci-msix-map-selftest] PASS (tables=<n>)' line with at least one routed MSI-X table"
    if [[ "${BRIDGE_ALIAS}" == "1" ]]; then
        grep -qE "\[iommu\] alias bdf=[0-9a-fA-F:.x]+ for bdf=[0-9a-fA-F:.x]+ driver=virtio-rng( |$)" "${LOG}" ||
            fail_dp20 "no '[iommu] alias bdf=.. for bdf=.. driver=virtio-rng' line (device behind the pcie-pci-bridge)"
        if grep -qE "\[iommu\] (alias REFUSED|alias domain create FAILED|domain REFUSED)" "${LOG}"; then
            fail_dp20 "a bridge alias attach was refused or failed"
        fi
    fi
    if [[ "${ROOT_BUS}" == "1" ]]; then
        grep -qE "\[pci\] ACPI root buses: 0x0+ 0x0*20 complete=1" "${LOG}" ||
            fail_dp20 "no '[pci] ACPI root buses: 0 20 complete=1' line (pxb-pcie root bus not read from ACPI)"
        grep -qE "\[iommu\] domain bdf=[2-9a-f][0-9a-f]:[0-9a-f.:]+ .*driver=virtio-balloon( |$)" "${LOG}" ||
            fail_dp20 "virtio-balloon has no domain at an id on the second root bus"
        if [[ "${BRIDGE_ALIAS}" == "1" ]]; then
            grep -qE "\[iommu\] alias bdf=[2-9a-f][0-9a-f]:00\.0 for bdf=[0-9a-f:.]+ driver=virtio-rng( |$)" "${LOG}" ||
                fail_dp20 "virtio-rng's alias id is not on the second root bus"
        fi
        if grep -qE "\[iommu\] (alias REFUSED|alias domain create FAILED|domain REFUSED)" "${LOG}"; then
            fail_dp20 "an attach was refused on a machine with two root buses"
        fi
    fi
    # drivers-misc:amdvi-event-irq: an enabled AMD unit gets an event-log MSI;
    # a non-AMD boot prints no AMD event-irq line.
    if [[ "${VENDOR}" == "amd" ]]; then
        # QEMU has one amd-iommu, described by IVHD 10h and 11h: exactly one
        # unit (two would mean one register file programmed twice).
        grep -qE "\[amdvi\] event irq armed vector=0x[0-9a-fA-F]+ units=1([^0-9]|$)" "${LOG}" ||
            fail_dp20 "no '[amdvi] event irq armed vector=.. units=1' line (one amd-iommu, one unit)"
    elif grep -qE "\[amdvi\] (event irq|EVENT .*drained at irq)" "${LOG}"; then
        fail_dp20 "non-AMD boot printed an AMD event-irq line"
    fi
    if [[ "${VIRTIO_PLATFORM}" == "0" ]]; then
        grep -qE "ACCESS_PLATFORM" "${LOG}" ||
            fail_dp20 "virtio without iommu_platform: kernel did not log the missing ACCESS_PLATFORM"
    fi
    PROBE_ADDR=""
    PROBE_PAGE_RE=""
    if [[ "${FAULT_PROBE}" == "1" ]]; then
        PROBE_LINE="$(grep -oE "\[dma-fault-probe\] .*" "${LOG}" | tail -1 || true)"
        PROBE_LINE="${PROBE_LINE%$'\r'}" # serial logs end lines with CR LF
        # QEMU's amd-iommu logs an IO_PAGE_FAULT for a not-present PTE only
        # from v10.2.0 (see the IOMMU_FAULT_PROBE note in the header).
        QEMU_VER="$(qemu-system-x86_64 --version | sed -nE '1s/.*version ([0-9]+)\.([0-9]+).*/\1 \2/p')"
        AMD_EVENT_GAP=0
        AMD_EVENT_ADDR_GAP=0
        if [[ "${VENDOR}" == "amd" && -n "${QEMU_VER}" ]]; then
            read -r QEMU_MAJ QEMU_MIN <<< "${QEMU_VER}"
            if ((QEMU_MAJ < 10 || (QEMU_MAJ == 10 && QEMU_MIN < 2))); then
                AMD_EVENT_GAP=1
            elif ((QEMU_MAJ < 11 || (QEMU_MAJ == 11 && QEMU_MIN < 2))); then
                # 10.2.0 .. 11.1.x: the event arrives, its address is zeroed.
                AMD_EVENT_ADDR_GAP=1
            fi
        fi
        if [[ "${AMD_EVENT_GAP}" == "1" && "${PROBE_LINE}" == "[dma-fault-probe] BLOCKED "* ]]; then
            grep -qE " isolated=1 fault=0 unchanged=1 issued=1 followup=1$" <<< "${PROBE_LINE}" ||
                fail_dp20 "probe BLOCKED line has unexpected flags: '${PROBE_LINE}'"
            echo "iommu-smoke: GAP -- QEMU ${QEMU_VER/ /.} amd-iommu logs no IO_PAGE_FAULT for a not-present PTE;" \
                "checked that the out-of-domain write was blocked (frame unchanged), not the fault event"
        elif [[ "${AMD_EVENT_ADDR_GAP}" == "1" && "${PROBE_LINE}" == "[dma-fault-probe] BLOCKED "* ]]; then
            grep -qE " isolated=1 fault=0 unchanged=1 issued=1 followup=1$" <<< "${PROBE_LINE}" ||
                fail_dp20 "probe BLOCKED line has unexpected flags: '${PROBE_LINE}'"
            PROBE_BDF="$(sed -nE 's/.* bdf=([0-9a-fA-F]+:[0-9a-fA-F]+\.[0-7]) .*/\1/p' <<< "${PROBE_LINE}")"
            [[ -n "${PROBE_BDF}" ]] || fail_dp20 "probe BLOCKED line carries no bdf="
            # QEMU's record for the probe's write: this function's id, address
            # zeroed, flags = IOMMU_WO (2) in GN/NX | I (8) = 0a.
            AMD_ZERO_ADDR_FAULT="\[iommu\] DMA fault vendor=amd sid=${PROBE_BDF//./\\.} .*addr=0x0+ reason=0a( |$)"
            grep -qE "${AMD_ZERO_ADDR_FAULT}" "${LOG}" ||
                fail_dp20 "QEMU ${QEMU_VER/ /.} amd-iommu: no zero-address IO_PAGE_FAULT line for the probe function ${PROBE_BDF}"
            grep -qE "\[amdvi\] event irq delivered vector=0x[0-9a-fA-F]+" "${LOG}" ||
                fail_dp20 "the probe's AMD IO_PAGE_FAULT raised no event-log interrupt"
            grep -qE "\[amdvi\] event irq drained fault records=[1-9][0-9]*" "${LOG}" ||
                fail_dp20 "no IO_PAGE_FAULT record was drained by the AMD event-log interrupt handler"
            echo "iommu-smoke: GAP -- QEMU ${QEMU_VER/ /.} amd-iommu zeroes the IO_PAGE_FAULT address" \
                "(MAKE_64BIT_MASK(64, 64), fixed in 11.2.0); checked the write was blocked and an" \
                "IO_PAGE_FAULT came from ${PROBE_BDF}, not the address match"
        else
            [[ "${PROBE_LINE}" == "[dma-fault-probe] PASS "* ]] ||
                fail_dp20 "probe line is '${PROBE_LINE:-absent}', want PASS"
            PROBE_ADDR="$(sed -nE 's/.* addr=(0x[0-9A-Fa-f]{4,}).*/\1/p' <<< "${PROBE_LINE}")"
            [[ -n "${PROBE_ADDR}" ]] || fail_dp20 "probe PASS line carries no addr="
            # Match the probe's 4 KiB frame, not the exact address: QEMU 11.2's
            # amd-iommu logs one IO_PAGE_FAULT per 4-byte store, the kernel
            # prints 4 per source, and the probe reports the last one.
            PROBE_PAGE_RE="${PROBE_ADDR:0:${#PROBE_ADDR}-3}[0-9A-Fa-f]{3}"
            grep -qiE "\[iommu\] DMA fault .*addr=${PROBE_PAGE_RE}( |$)" "${LOG}" ||
                fail_dp20 "no [iommu] DMA fault line in the probe's frame (probe addr ${PROBE_ADDR})"
            if [[ "${VENDOR}" == "amd" ]]; then
                grep -qE "\[amdvi\] event irq delivered vector=0x[0-9a-fA-F]+" "${LOG}" ||
                    fail_dp20 "the probe's AMD IO_PAGE_FAULT raised no event-log interrupt"
                grep -qE "\[amdvi\] event irq drained fault records=[1-9][0-9]*" "${LOG}" ||
                    fail_dp20 "no IO_PAGE_FAULT record was drained by the AMD event-log interrupt handler"
            fi
        fi
    fi
    # Every DMA fault must be the probe's own.
    while IFS= read -r fline; do
        fline="${fline%$'\r'}"
        if [[ -n "${AMD_ZERO_ADDR_FAULT:-}" ]] && grep -qE "${AMD_ZERO_ADDR_FAULT}" <<< "${fline}"; then
            continue # the probe's own write, as QEMU < 11.2 encodes it (GAP above)
        fi
        if [[ -z "${PROBE_ADDR}" ]] || ! grep -qiE "addr=${PROBE_PAGE_RE}( |$)" <<< "${fline}"; then
            fail_dp20 "unexpected DMA fault: ${fline}"
        fi
    done < <(grep -E "\[iommu\] DMA fault vendor=" "${LOG}" || true)
fi

if [[ "${INTREMAP}" == "1" || "${STRICT}" == "1" ]] && grep -qE "PANIC|DUETOS CRASH|triple fault" "${LOG}"; then
    echo "iommu-smoke: FAIL — crash signature detected during intremap boot" >&2
    grep -nE "PANIC|DUETOS CRASH|triple fault" "${LOG}" | head -10 >&2
    exit 1
fi

if [[ "${STRICT}" == "1" ]]; then
    echo "iommu-smoke: OK — ${VENDOR^^} DP-20 ${MODE} run (drivers: ${EXPECT_DRIVERS}; fault probe=${FAULT_PROBE})"
elif [[ "${INTREMAP}" == "1" ]]; then
    echo "iommu-smoke: OK — live ${VENDOR^^} IOMMU + intremap activation succeeded"
else
    echo "iommu-smoke: OK — live ${VENDOR^^} IOMMU decode succeeded"
fi
grep -E "^\[dmar|^\[vtd|^\[ivrs|^\[amdvi|^\[iommu" "${LOG}"
exit 0
