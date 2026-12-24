#!/usr/bin/env bash
#
# Launch the freshly-built DuetOS kernel in QEMU.
#
# Default boot path:  ISO + GRUB + Multiboot2.
# Reasoning:          QEMU's `-kernel` flag speaks Multiboot 1, but our
#                     kernel header is Multiboot 2. Booting the ISO lets
#                     GRUB do the Multiboot2 handoff properly.
#
# Flags chosen for early-boot diagnosis:
#   -serial stdio          : pipe COM1 to this terminal
#   -no-reboot             : halt on triple fault instead of resetting
#                            (dropped by DUETOS_ALLOW_REBOOT=1 — S3 resume
#                             legitimately goes through a platform reset)
#   -no-shutdown           : leave QEMU alive so `info registers` works
#   -d cpu_reset           : log reset causes (set DUETOS_QEMU_TRACE_FLAGS=int,cpu_reset
#                            when diagnosing a truncated boot with triage-truncated-boot.sh)
#   -D <build>/qemu.log    : dump that trace inside BUILD_DIR (override via DUETOS_QEMU_TRACE_LOG)
#   -display none          : headless (override by exporting DUETOS_DISPLAY=gtk)
#
# Extra argv is forwarded to QEMU, so `tools/qemu/run.sh -s -S` will start
# it waiting for gdb on :1234. The one exception is `--vfio <BDF>`
# (repeatable, or DUETOS_VFIO="<BDF>[,<BDF>...]"): it passes a host PCI device
# already bound to vfio-pci through to the guest. Related env:
# DUETOS_VFIO_ALLOW_STORAGE=1 (permit a mass-storage device),
# DUETOS_VFIO_HOST_ROOT (test fixture root). See
# wiki/tooling/Hardware-Passthrough.md.
#
# Requires (on Ubuntu):
#   sudo apt-get install -y qemu-system-x86 grub-common grub-pc-bin grub-efi-amd64-bin xorriso mtools ovmf
#
# OVMF is required because UEFI is the default boot firmware
# (see UEFI_MODE below). Set DUETOS_LEGACY=1 to boot via
# SeaBIOS instead and skip the OVMF requirement.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
readonly SCRIPT_DIR REPO_ROOT

PRESET="${DUETOS_PRESET:-x86_64-debug}"
BUILD_DIR="${DUETOS_BUILD_DIR:-${REPO_ROOT}/build/${PRESET}}"
# DUETOS_SMOKE_ISO swaps the canonical ISO out for a per-call
# sidecar (built by ctest-boot-smoke.sh with `pe-smokes=1` baked
# into the cmdline). Keeps the canonical grub.cfg untouched while
# letting one specific harness opt into the emulator-gated
# smokes. Mirrors the DUETOS_SMOKE_PROFILE pattern below.
ISO_IMAGE="${DUETOS_SMOKE_ISO:-${BUILD_DIR}/duetos.iso}"
KERNEL_ELF="${BUILD_DIR}/kernel/duetos-kernel.elf"
DISPLAY_MODE="${DUETOS_DISPLAY:-none}"
TIMEOUT_SECS="${DUETOS_TIMEOUT:-}"

# VFIO PCI passthrough (HANDOFF 4 Route A, wiki/tooling/Hardware-Passthrough.md).
# `--vfio <BDF>` (repeatable; `--vfio=<BDF>` also accepted) and/or
# DUETOS_VFIO="<BDF>[,<BDF>...]" hand a host PCI device that is already bound
# to vfio-pci to the guest. The option is stripped here, before the leading-.iso
# back-compat check below; every other token is still forwarded to QEMU.
# shellcheck source=vfio-args.sh
source "${SCRIPT_DIR}/vfio-args.sh"
if ! duetos_vfio_collect "$@"; then
    exit 2
fi
set -- "${DUETOS_VFIO_REST_ARGS[@]}"
VFIO_DEVICE_ARGS=("${DUETOS_VFIO_DEVICE_ARGS[@]}")

# Back-compat with the documented invocation:
#   tools/qemu/run.sh build/x86_64-debug/duetos.iso
# Treat a leading .iso path as the boot image instead of forwarding it
# to QEMU as an extra writable disk, which collides with the same file
# when ISO_IMAGE already points there. Remaining argv stays available
# for raw QEMU flags such as -s -S.
if [[ $# -gt 0 && "${1}" == *.iso ]]; then
    ISO_IMAGE="$1"
    shift
fi
# autologin=1 is honoured only by kernels configured with DUETOS_LAB_BUILD=ON
# (Debug presets, x86_64-release-lab). A non-lab kernel keeps the login gate
# up, so a headless autologin run would just time out: refuse it here.
# DUETOS_ALLOW_NONLAB_AUTOLOGIN=1 is used only by
# tools/test/autologin-release-gate-smoke.sh, which proves that refusal.
if [[ "${DUETOS_AUTOLOGIN:-0}" == "1" && "${DUETOS_ALLOW_NONLAB_AUTOLOGIN:-0}" != "1" &&
      -f "${BUILD_DIR}/CMakeCache.txt" ]] &&
   grep -qE '^DUETOS_LAB_BUILD:BOOL=(OFF|0|FALSE|NO)$' "${BUILD_DIR}/CMakeCache.txt"; then
    echo "error: DUETOS_AUTOLOGIN=1 needs a lab build, but ${BUILD_DIR} has DUETOS_LAB_BUILD=OFF;" >&2
    echo "       that kernel refuses autologin=1 and stops at the login gate." >&2
    echo "       Use: cmake --preset x86_64-release-lab (DUETOS_BUILD_DIR=build/x86_64-release-lab)" >&2
    exit 2
fi

EXTRA_CMDLINE="${DUETOS_EXTRA_CMDLINE:-}"
AUTOLOGIN_SIDECAR="${DUETOS_AUTOLOGIN:-0}"
SMOKE_PROFILE="${DUETOS_SMOKE_PROFILE:-}"

# Validate env inputs interpolated into generated grub.cfg heredocs or staging
# directory paths before any rm -rf, ISO build, or QEMU launch (gm:s51:05).
duetos_validate_grub_inputs() {
    local LC_ALL=C
    local ident_re='^[a-zA-Z0-9_-]+$'
    local extra_re='^[a-zA-Z0-9 /._:=,+%@-]+$'
    if [[ -n "${SMOKE_PROFILE}" ]]; then
        if [[ "${SMOKE_PROFILE}" == *$'\n'* || "${SMOKE_PROFILE}" == *$'\r'* \
              || ! "${SMOKE_PROFILE}" =~ ${ident_re} ]]; then
            echo "[run.sh] error: DUETOS_SMOKE_PROFILE must match ^[a-zA-Z0-9_-]+$" >&2
            exit 2
        fi
    fi
    if [[ -n "${DUETOS_BOOT_STALL:-}" ]]; then
        if [[ "${DUETOS_BOOT_STALL}" == *$'\n'* || "${DUETOS_BOOT_STALL}" == *$'\r'* \
              || ! "${DUETOS_BOOT_STALL}" =~ ${ident_re} ]]; then
            echo "[run.sh] error: DUETOS_BOOT_STALL must match ^[a-zA-Z0-9_-]+$" >&2
            exit 2
        fi
    fi
    if [[ -n "${EXTRA_CMDLINE}" ]]; then
        if [[ "${EXTRA_CMDLINE}" == *$'\n'* || "${EXTRA_CMDLINE}" == *$'\r'* \
              || ! "${EXTRA_CMDLINE}" =~ ${extra_re} ]]; then
            echo "[run.sh] error: DUETOS_EXTRA_CMDLINE contains disallowed characters (newlines or GRUB/shell metacharacters)" >&2
            exit 2
        fi
    fi
}
duetos_validate_grub_inputs
# Build a sidecar boot ISO. grub-mkrescue is chatty on success, so its output
# is shown only when it fails; `set -e` must not end the script before that.
duetos_build_iso() {
    local out_iso="$1" stage_dir="$2" output
    if ! output="$(grub-mkrescue --compress=xz -o "${out_iso}" "${stage_dir}" 2>&1)" || [[ ! -f "${out_iso}" ]]; then
        printf '%s\n' "${output}" >&2
        echo "error: ISO build failed: grub-mkrescue did not produce ${out_iso}" >&2
        exit 1
    fi
}
# Boot firmware: UEFI (OVMF) by default, SeaBIOS when
# DUETOS_LEGACY=1. UEFI is the primary target for commodity
# PC hardware post-2010; SeaBIOS stays available for
# legacy-BIOS regression tests and for hosts where OVMF isn't
# installed. The hybrid ISO carries both boot records
# (grub-mkrescue embeds El Torito entries for both), so the
# same image works with either firmware.
#
# Historical: this flag was introduced as opt-in (DUETOS_UEFI=1).
# Flipped to default 2026-04 once every self-test ran clean
# under OVMF — "boots on commodity PC hardware" is a project
# pillar, and SeaBIOS is not what modern machines ship.
LEGACY_MODE="${DUETOS_LEGACY:-0}"
if [[ -n "${DUETOS_UEFI:-}" ]]; then
    # Back-compat: honor an explicit DUETOS_UEFI setting. UEFI=0
    # means "force legacy"; UEFI=1 is redundant (it's already the
    # default) but harmless.
    if [[ "${DUETOS_UEFI}" == "0" ]]; then
        LEGACY_MODE=1
    fi
fi
UEFI_MODE=1
if [[ "${LEGACY_MODE}" == "1" ]]; then
    UEFI_MODE=0
fi

if ! command -v qemu-system-x86_64 >/dev/null 2>&1; then
    echo "error: qemu-system-x86_64 is not installed." >&2
    echo "       sudo apt-get install -y qemu-system-x86" >&2
    exit 1
fi

# Fail closed on a bad passthrough host before spending time on OVMF / ISO /
# disk-image work. Each reason names the fix (tools/qemu/vfio-args.sh).
if [[ ${#VFIO_DEVICE_ARGS[@]} -gt 0 ]]; then
    vfio_host_root="${DUETOS_VFIO_HOST_ROOT:-}"
    vfio_host_root="${vfio_host_root%/}"
    vfio_kvm_dev="${vfio_host_root}/dev/kvm"
    if [[ -z "${DUETOS_ACCEL:-}" ]] && ! [[ -r "${vfio_kvm_dev}" && -w "${vfio_kvm_dev}" ]]; then
        echo "error: --vfio needs a usable /dev/kvm (passthrough never falls back to TCG; DUETOS_ACCEL overrides)" >&2
        exit 1
    fi
    for vfio_bdf in "${DUETOS_VFIO_BDFS[@]}"; do
        if ! vfio_reason="$(duetos_vfio_preflight "${vfio_bdf}")"; then
            echo "error: --vfio ${vfio_bdf}: ${vfio_reason}" >&2
            exit 1
        fi
        echo "[run.sh] vfio passthrough: ${vfio_bdf}" >&2
    done
fi

UEFI_ARGS=()
if [[ "${UEFI_MODE}" == "1" ]]; then
    OVMF_CODE="${DUETOS_OVMF_CODE:-/usr/share/OVMF/OVMF_CODE_4M.fd}"
    OVMF_VARS_TEMPLATE="${DUETOS_OVMF_VARS:-/usr/share/OVMF/OVMF_VARS_4M.fd}"
    if [[ ! -f "${OVMF_CODE}" || ! -f "${OVMF_VARS_TEMPLATE}" ]]; then
        echo "error: UEFI is the default boot firmware but OVMF isn't installed." >&2
        echo "       Option A (recommended): sudo apt-get install -y ovmf" >&2
        echo "       Option B (skip UEFI, use SeaBIOS): DUETOS_LEGACY=1 $0 ..." >&2
        echo "       expected: ${OVMF_CODE} and ${OVMF_VARS_TEMPLATE}" >&2
        exit 1
    fi
    # Per-run writable copy of OVMF NVRAM (BootOrder / boot entries).
    # Discarded on each invocation so a previous run can't sabotage
    # the next one with a Boot#### that points at a stale path.
    OVMF_VARS_COPY="${BUILD_DIR}/ovmf-vars.fd"
    cp "${OVMF_VARS_TEMPLATE}" "${OVMF_VARS_COPY}"
    UEFI_ARGS=(
        -drive "if=pflash,format=raw,readonly=on,file=${OVMF_CODE}"
        -drive "if=pflash,format=raw,file=${OVMF_VARS_COPY}"
    )
fi

if [[ -f "${ISO_IMAGE}" ]]; then
    BOOT_SOURCE=(-drive "file=${ISO_IMAGE},index=2,media=cdrom,readonly=on,format=raw" -boot d)
elif [[ -f "${KERNEL_ELF}" ]]; then
    echo "warning: ${ISO_IMAGE} not found, falling back to -kernel (Multiboot 1)." >&2
    echo "         This will NOT boot today — the kernel uses Multiboot 2." >&2
    echo "         Install grub-pc-bin + xorriso and rebuild so the ISO target runs." >&2
    BOOT_SOURCE=(-kernel "${KERNEL_ELF}")
else
    echo "error: neither ${ISO_IMAGE} nor ${KERNEL_ELF} exists." >&2
    echo "       build first:" >&2
    echo "         cmake --preset ${PRESET}" >&2
    echo "         cmake --build build/${PRESET}" >&2
    exit 1
fi

# qemu-smoke profile selector. When DUETOS_SMOKE_PROFILE is set, we
# rebuild a per-profile ISO with `smoke=<profile>` baked into the
# grub cmdline so the kernel routes into kernel/test/smoke_profile.cpp's
# scenario-only path on boot. Each profile runs ONE focused scenario
# (bringup-only / ring3 / pe-hello / pe-winapi / pe-threads / pe-winkill / linux),
# emits a `[smoke] profile=<name> complete` sentinel, and exits QEMU
# via the isa-debug-exit device added below. CI runs the profiles in
# parallel as a job matrix. Keeping the ISO sidecar means the
# always-on boot=desktop / boot=tty entries stay unchanged for the
# default `tools/qemu/run.sh` invocation (no profile -> full boot).
# `DUETOS_EXTRA_CMDLINE` sidecar — when set, builds an ISO sidecar
# that appends the given string to the multiboot2 cmdline. Lets a
# caller select a non-default theme / cap-audit level / etc. without
# touching the canonical grub.cfg. When DUETOS_SMOKE_PROFILE is ALSO
# set, the extra string is appended to the profile's cmdline instead
# (so e.g. `bringup` + `selftests=full` can run together for a manual
# on-target crypto self-test check). Default empty (no sidecar).
#
# With neither knob set, run.sh boots the canonical ISO's default GRUB
# entry, which is the login-gated Duet desktop (boot/grub/grub.cfg never
# defaults to an autologin entry). `DUETOS_AUTOLOGIN=1` builds the same
# sidecar with no extra arguments (`boot=desktop autologin=1`) for
# harnesses that need a composed desktop without driving the login gate.
# DUETOS_AUTOLOGIN is ignored when DUETOS_SMOKE_PROFILE is set: every
# profile cmdline already carries `autologin=1`.
if [[ -z "${SMOKE_PROFILE}" && ( -n "${EXTRA_CMDLINE}" || "${AUTOLOGIN_SIDECAR}" == "1" ) ]]; then
    if ! command -v grub-mkrescue >/dev/null 2>&1; then
        echo "error: DUETOS_EXTRA_CMDLINE / DUETOS_AUTOLOGIN=1 require grub-mkrescue" >&2
        exit 1
    fi
    EXTRA_TAG="$(printf '%s' "${EXTRA_CMDLINE}" | tr -c 'a-zA-Z0-9' '_' | cut -c1-32)"
    if [[ -z "${EXTRA_TAG}" ]]; then
        EXTRA_TAG="autologin"
    fi
    EXTRA_ISO_STAGE="${BUILD_DIR}/extra-iso-stage-${EXTRA_TAG}"
    EXTRA_ISO="${BUILD_DIR}/duetos-extra-${EXTRA_TAG}.iso"
    rm -rf -- "${EXTRA_ISO_STAGE}"
    mkdir -p "${EXTRA_ISO_STAGE}/boot/grub"
    cp "${KERNEL_ELF}" "${EXTRA_ISO_STAGE}/boot/duetos-kernel.elf"
    # Mirror the video-mode setup from the canonical boot/grub/grub.cfg
    # so the multiboot2 framebuffer-request tag is honoured — without
    # this GRUB skips the gfx mode set, no framebuffer tag reaches the
    # kernel, and the compositor self-tests SKIP because
    # FramebufferAvailable() is false.
    cat > "${EXTRA_ISO_STAGE}/boot/grub/grub.cfg" <<EOF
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
menuentry "DuetOS — extra cmdline" {
    multiboot2 /boot/duetos-kernel.elf boot=desktop autologin=1 ${EXTRA_CMDLINE}
    # GRUB 2.12 EFI heap headroom before boot; see boot/grub/grub.cfg.
    set duetos_heap_pad="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"; for duetos_heap_i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14; do set duetos_heap_pad="\${duetos_heap_pad}\${duetos_heap_pad}"; done; unset duetos_heap_pad; unset duetos_heap_i
    boot
}
EOF
    duetos_build_iso "${EXTRA_ISO}" "${EXTRA_ISO_STAGE}"
    ISO_IMAGE="${EXTRA_ISO}"
    BOOT_SOURCE=(-cdrom "${ISO_IMAGE}" -boot d)
    echo "[run.sh] extra cmdline ISO: ${ISO_IMAGE}"
    echo "[run.sh] extra cmdline    : boot=desktop autologin=1 ${EXTRA_CMDLINE}"
fi

if [[ -n "${SMOKE_PROFILE}" ]]; then
    if ! command -v grub-mkrescue >/dev/null 2>&1; then
        echo "error: DUETOS_SMOKE_PROFILE=${SMOKE_PROFILE} requires grub-mkrescue" >&2
        echo "       install via: sudo apt-get install -y grub-common grub-pc-bin xorriso mtools" >&2
        exit 1
    fi
    SMOKE_ISO_STAGE="${BUILD_DIR}/smoke-iso-stage-${SMOKE_PROFILE}"
    SMOKE_ISO="${BUILD_DIR}/duetos-smoke-${SMOKE_PROFILE}.iso"
    rm -rf -- "${SMOKE_ISO_STAGE}"
    mkdir -p "${SMOKE_ISO_STAGE}/boot/grub"
    cp "${KERNEL_ELF}" "${SMOKE_ISO_STAGE}/boot/duetos-kernel.elf"
    # Single-entry grub.cfg, timeout=0, default=0 — auto-boots straight
    # into the smoke kernel cmdline. boot=desktop is preserved so the
    # post-bringup composite path still runs (compositor init, etc.);
    # the kernel routes into the smoke profile after bringup-complete.
    # Optional watchdog-proof injection: DUETOS_BOOT_STALL=<phase>
    # bakes `boot-stall=<phase>` so kernel/diag/boot_observe.cpp wedges
    # that phase and the hang watchdog can be demonstrated to fire +
    # TestExit. Off by default; debug/CI proof only.
    BOOT_STALL_ARG=""
    if [[ -n "${DUETOS_BOOT_STALL:-}" ]]; then
        BOOT_STALL_ARG=" boot-stall=${DUETOS_BOOT_STALL}"
    fi
    # Append DUETOS_EXTRA_CMDLINE to the profile cmdline when both are
    # set — e.g. `selftests=full` so the bringup profile also runs the
    # opt-in heavy crypto self-tests for a manual on-target check.
    EXTRA_ARG=""
    if [[ -n "${EXTRA_CMDLINE}" ]]; then
        EXTRA_ARG=" ${EXTRA_CMDLINE}"
        echo "[run.sh] smoke profile extra cmdline: ${EXTRA_CMDLINE}" >&2
    fi
    cat > "${SMOKE_ISO_STAGE}/boot/grub/grub.cfg" <<EOF
set timeout=0
set default=0
menuentry "DuetOS — smoke ${SMOKE_PROFILE}" {
    multiboot2 /boot/duetos-kernel.elf boot=desktop smoke=${SMOKE_PROFILE} autologin=1${BOOT_STALL_ARG}${EXTRA_ARG}
    # GRUB 2.12 EFI heap headroom before boot; see boot/grub/grub.cfg.
    set duetos_heap_pad="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"; for duetos_heap_i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14; do set duetos_heap_pad="\${duetos_heap_pad}\${duetos_heap_pad}"; done; unset duetos_heap_pad; unset duetos_heap_i
    boot
}
EOF
    duetos_build_iso "${SMOKE_ISO}" "${SMOKE_ISO_STAGE}"
    BOOT_SOURCE=(-drive "file=${SMOKE_ISO},index=2,media=cdrom,readonly=on,format=raw" -boot d)
    echo "[run.sh] smoke profile=${SMOKE_PROFILE} iso=${SMOKE_ISO}" >&2
fi

# Interactive/debug boots deliberately keep QEMU alive in the shutdown
# runstate so a debugger can inspect registers after a triple fault.  Smoke
# profiles and sidecar-ISO harnesses have a different lifecycle: the guest's
# TestExit writes to isa-debug-exit and QEMU must be allowed to terminate.
# Keeping -no-shutdown on those paths leaves QEMU paused in `shutdown` until
# the outer timeout, even though the guest already reported a completed smoke.
SHUTDOWN_ARGS=(-no-shutdown)
if [[ -n "${SMOKE_PROFILE}" || -n "${DUETOS_SMOKE_ISO:-}" ]]; then
    SHUTDOWN_ARGS=()
    echo "[run.sh] smoke profile: allowing QEMU to exit on guest TestExit" >&2
fi

# Scratch NVMe + SATA images. GPT-formatted raw files with one
# FAT32 data partition seeded by make-gpt-image.py. The FS self-
# tests mutate these images (fatwrite / fatappend / fatnew); an
# image from a previous run would fail the "fresh fixture"
# assertions (e.g. HELLO.TXT expected at 17 bytes, not 5017).
# Regenerate on every invocation — build is seconds, trades off
# nothing meaningful for determinism.
NVME_IMAGE="${BUILD_DIR}/nvme0.img"
SATA_IMAGE="${BUILD_DIR}/sata0.img"

# Side-by-side DLL fixture. SXSTEST.EXE imports SXSLIB.DLL, and neither
# is embedded in the kernel image — the ring3 PE-compat battery row can
# only pass if the loader reads the DLL off the volume next to the .exe.
# Staged automatically whenever the build produced them, and APPENDED to
# whatever the caller already asked for (run-exe.sh sets its own entry).
# Set DUETOS_NO_SXS_FIXTURE=1 to leave them off the image.
SXS_FIXTURE_DIR="${BUILD_DIR}/sxs-fixture"
if [[ -z "${DUETOS_NO_SXS_FIXTURE:-}" \
      && -f "${SXS_FIXTURE_DIR}/SXSTEST.EXE" && -f "${SXS_FIXTURE_DIR}/SXSLIB.DLL" ]]; then
    SXS_SPEC="SXSTEST.EXE=${SXS_FIXTURE_DIR}/SXSTEST.EXE;SXSLIB.DLL=${SXS_FIXTURE_DIR}/SXSLIB.DLL"
    # SXSHOST.EXE loads SXSPLUG.DLL at run time, which imports a built-in DLL.
    SXS_SPEC+=";SXSHOST.EXE=${SXS_FIXTURE_DIR}/SXSHOST.EXE;SXSPLUG.DLL=${SXS_FIXTURE_DIR}/SXSPLUG.DLL"
    # A file with a built-in DLL's name in the same folder: never to be bound.
    SXS_SPEC+=";OLEAUT32.DLL=${SXS_FIXTURE_DIR}/oleaut32.dll"
    # Copies under one name more than the kernel's DLL file cache has slots.
    for i in $(seq -f '%03g' 0 $(($(cat "${SXS_FIXTURE_DIR}/many-files") - 1))); do
        SXS_SPEC+=";SXSMANY/D${i}.DLL=${SXS_FIXTURE_DIR}/SXSPLUG.DLL"
    done
    if [[ -n "${DUETOS_STAGE_FILES:-}" ]]; then
        export DUETOS_STAGE_FILES="${DUETOS_STAGE_FILES};${SXS_SPEC}"
    else
        export DUETOS_STAGE_FILES="${SXS_SPEC}"
    fi
    echo "[run.sh] staging side-by-side DLL fixtures (SXSTEST.EXE + SXSLIB.DLL, SXSHOST.EXE + SXSPLUG.DLL)" >&2
fi

# DUETOS_NVME_CRASHDUMP=1 gives the NVMe image the 4 MiB crash-dump partition
# of an installed disk. Without it a panic writes no dump to any disk.
DUETOS_IMAGE_CRASHDUMP="${DUETOS_NVME_CRASHDUMP:-}" python3 "${SCRIPT_DIR}/make-gpt-image.py" "${NVME_IMAGE}"
# DUETOS_STAGE_SATA=0 keeps the caller's staged files off the SATA image, for
# a fixture that must sit on exactly one disk (a boot-slot record on two
# disks is ambiguous to the system-volume selection, fs/system_volume.cpp).
if [[ "${DUETOS_STAGE_SATA:-1}" == "0" ]]; then
    DUETOS_STAGE_FILES="" DUETOS_STAGE_DIRS="" python3 "${SCRIPT_DIR}/make-gpt-image.py" "${SATA_IMAGE}"
else
    python3 "${SCRIPT_DIR}/make-gpt-image.py" "${SATA_IMAGE}"
fi

# Raw scratch disk for virtio-blk (IRQ-driven completion +
# multi-in-flight self-test). Deliberately NOT GPT-formatted: the
# self-test writes patterned sectors only to a disk that carries the
# scratch marker, and only reads from any other. Created once (no
# per-run regeneration needed — the self-test re-seeds its own
# patterns every boot and never depends on prior contents).
VBLK_IMAGE="${BUILD_DIR}/vblk-scratch.img"
"${BASH}" "${SCRIPT_DIR}/make-scratch-disk.sh" "${VBLK_IMAGE}"

# Use KVM when /dev/kvm is reachable (CI runners on bare metal,
# Linux dev hosts with the right capability bits), fall through to
# TCG otherwise. The `kvm:tcg` syntax tells QEMU "try kvm first,
# downgrade silently to tcg if it fails" so the same script works
# everywhere without an env-var dance. KVM speeds the qemu-smoke
# job ~50x — the boot/test path that takes ~60s under TCG completes
# in ~1.5s under KVM, well inside the CI wall-clock budget.
#
# DUETOS_ACCEL overrides the auto-pick. Differential-boot harnesses
# (tools/test/diff-boot-smoke.sh) pin to `tcg` so two passes on the
# same host both run the modeled instruction stream — KVM would
# defeat the comparison by handing both passes the same host
# silicon and erasing the cross-emulator signal.
ACCEL="tcg"
if [[ -r /dev/kvm && -w /dev/kvm ]]; then
    ACCEL="kvm:tcg"
fi
# A passthrough device does real DMA into guest RAM; pin plain `kvm` so the
# hardware run can never silently downgrade to TCG. DUETOS_ACCEL still
# overrides (the preflight above already refused a host without /dev/kvm).
if [[ ${#VFIO_DEVICE_ARGS[@]} -gt 0 ]]; then
    ACCEL="kvm"
fi
ACCEL="${DUETOS_ACCEL:-${ACCEL}}"
# Log the acceleration choice so a slow CI run is easy to diagnose
# from the workflow log alone — without this, "did the smoke job
# actually use KVM?" required re-checking permissions on /dev/kvm
# after the fact.
echo "[run.sh] qemu accel=${ACCEL}" >&2

# Per-run binary minidump file. The kernel's crash-dump path
# emits a Windows-format .dmp via `outb 0xE9, %al` (port 0xE9
# is QEMU's `-debugcon` channel); QEMU appends each byte to
# this file as it arrives. On a successful boot with no panic
# the file stays empty / zero bytes — no harm. On a panic it
# materialises a real .dmp that Visual Studio / WinDbg /
# VSCode-cppvsdbg open directly. Truncate per-run so a stale
# dump from a prior boot doesn't masquerade as the current one.
MINIDUMP_FILE="${BUILD_DIR}/duetos.dmp"
: > "${MINIDUMP_FILE}"
echo "[run.sh] minidump sink=${MINIDUMP_FILE}" >&2

# COM2 transport selector. Set DUETOS_GDB_TRANSPORT to:
#   tcp  (default) — TCP server on DUETOS_GDB_BIND:DUETOS_GDB_PORT
#          (127.0.0.1:1234; see DUETOS_GDB_BIND below).
#   pty  — host pty whose name QEMU prints to stderr; GDB
#          attaches via `target remote /dev/pts/N`. This is the
#          software null-modem path — same UART code path the
#          kernel would drive on real hardware over USB-UART.
#   stdio — when the human log isn't on COM1 anyway. Rare;
#           supported for completeness.
# Choose the GDB port (tools/test/gdb-port-pick.sh). DUETOS_GDB_PORT
# is a pin: honour it and fail loudly (exit 2) if it's busy.
# DUETOS_GDB_PORT_HINT is a harness's pre-picked preference (the
# smoke harnesses pick one before this script rebuilds their ISO, so
# concurrent runs do not all start from 1234); with neither set the
# preference is 1234. A busy preference (typical: a leftover qemu
# from a previous run, a concurrent ctest, or something that took the
# hint during the ISO build) falls back to a free ephemeral port.
# Without the fallback the ctest boot-smoke fails to even spawn qemu
# when the port is held, yielding a blizzard of MISSING signatures
# despite the kernel being fine.
#
# DUETOS_GDB_BIND is the host address the tcp transport listens on.
# Default 127.0.0.1: the in-kernel stub answers `m`/`M` packets
# (read/write arbitrary kernel memory) for whoever connects, with no
# authentication, so an all-interfaces listener hands the debug VM's
# kernel to anyone on the developer's network. Any other IPv4 literal
# is an explicit opt-in and draws a warning. Only dotted-quad IPv4 is
# accepted: the value is spliced into QEMU's comma-separated chardev
# spec, so a free-form string could inject chardev options.
duetos_gdb_port_mode=hint
if [[ -n "${DUETOS_GDB_PORT:-}" ]]; then
    duetos_gdb_port_mode=pinned
fi
DUETOS_GDB_PORT="${DUETOS_GDB_PORT:-${DUETOS_GDB_PORT_HINT:-1234}}"
DUETOS_GDB_BIND="${DUETOS_GDB_BIND:-127.0.0.1}"
if [[ "${DUETOS_GDB_TRANSPORT:-tcp}" == "tcp" ]]; then
    if [[ ! "${DUETOS_GDB_BIND}" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]] ||
        ((10#${BASH_REMATCH[1]} > 255 || 10#${BASH_REMATCH[2]} > 255 ||
          10#${BASH_REMATCH[3]} > 255 || 10#${BASH_REMATCH[4]} > 255)); then
        echo "[run.sh] error: DUETOS_GDB_BIND=${DUETOS_GDB_BIND} is not an IPv4 address literal" >&2
        exit 2
    fi
    if [[ "${DUETOS_GDB_BIND}" != 127.* ]]; then
        echo "[run.sh] WARNING: GDB stub reachable on ${DUETOS_GDB_BIND}:${DUETOS_GDB_PORT} (unauthenticated kernel memory read/write)" >&2
    fi
fi
if [[ "${DUETOS_GDB_TRANSPORT:-tcp}" == "tcp" ]]; then
    # rc 3 = python3 missing: keep the requested port unprobed (`ss` /
    # `netstat` are missing on minimal images too). The picker prints
    # its own error for rc 2 (pinned port busy, no port bindable).
    duetos_gdb_pick_rc=0
    duetos_gdb_picked="$(bash "${REPO_ROOT}/tools/test/gdb-port-pick.sh" "${DUETOS_GDB_BIND}" \
        "${DUETOS_GDB_PORT}" "${duetos_gdb_port_mode}")" || duetos_gdb_pick_rc=$?
    if [[ ${duetos_gdb_pick_rc} -eq 0 ]]; then
        DUETOS_GDB_PORT="${duetos_gdb_picked}"
    elif [[ ${duetos_gdb_pick_rc} -ne 3 ]]; then
        exit 2
    fi
fi

case "${DUETOS_GDB_TRANSPORT:-tcp}" in
    tcp)   DUETOS_GDB_TRANSPORT_QEMU="tcp:${DUETOS_GDB_BIND}:${DUETOS_GDB_PORT},server=on,wait=off" ;;
    pty)   DUETOS_GDB_TRANSPORT_QEMU="pty" ;;
    stdio) DUETOS_GDB_TRANSPORT_QEMU="stdio" ;;
    *)
        echo "[run.sh] error: unsupported DUETOS_GDB_TRANSPORT=${DUETOS_GDB_TRANSPORT}" >&2
        exit 2
        ;;
esac
echo "[run.sh] gdb transport=${DUETOS_GDB_TRANSPORT:-tcp} -> ${DUETOS_GDB_TRANSPORT_QEMU}" >&2

# DUETOS_CPU overrides `-cpu max` for differential matrices — pinning
# qemu64 / Haswell / Skylake-Client / etc. exercises different CPUID
# leaves, MSR sets, and feature gates than `max` does, and the
# diff-boot harness uses that to surface CPUID-dependent bugs that
# `max` would silently paper over.
CPU_MODEL="${DUETOS_CPU:-max}"

# Optional knobs for stress testing the live kernel:
#   DUETOS_RAM   — sets `-m` (default 512M). Useful for forcing the
#                  memory stress driver to hit the heap ceiling early.
#   DUETOS_SMP   — sets `-smp` (default
#                  `4,sockets=1,cores=2,threads=2`). Same 4 vCPUs
#                  as before (no extra host load) but now 2
#                  physical cores x 2 SMT threads, so every boot
#                  exercises the per-CPU runqueues + work-stealing
#                  + reschedule-IPI paths AND the SMT-aware
#                  placement path (`smt-placement-selftest`
#                  PASSes). The value is passed to `-smp` as one
#                  token, so overrides work verbatim:
#                    DUETOS_SMP=4  -> flat 4-socket non-SMT boot
#                                     (smt-placement-selftest SKIPs;
#                                     verifies the byte-for-byte
#                                     EffectiveLoad identity path)
#                    DUETOS_SMP=1  -> single-CPU regression boot
#                  All boot self-tests pass under SMP and the
#                  structural sentinels stay intact, so the SMT
#                  topology is safe as the default.
RAM_SIZE="${DUETOS_RAM:-512M}"

SMP_ARGS=(-smp "${DUETOS_SMP:-4,sockets=1,cores=2,threads=2}")

# QMP control socket. A host-side unix socket, fully orthogonal to
# COM1 (-serial stdio), COM2 (the GDB transport), and the
# isa-debug-exit device — so it never disturbs the serial log or a
# live GDB session. Lets tools/qemu/qmp.sh poll guest status, grab a
# framebuffer screendump, or quit the VM cleanly without SIGKILL.
# Disable with DUETOS_QMP=0.
QMP_ARGS=()
source "${SCRIPT_DIR}/qmp-env.sh"
duetos_resolve_qmp_sock "${REPO_ROOT}"
QMP_SOCK="${DUETOS_QMP_RESOLVED_SOCK}"
if [[ "${DUETOS_QMP:-1}" != "0" ]]; then
    if [[ ${DUETOS_QMP_RELOCATED} -eq 1 ]]; then
        echo "[run.sh] qmp: ${DUETOS_QMP_SOCK_ORIG_DIR} is ${DUETOS_QMP_SOCK_FSTYPE}, which cannot host a" >&2
        echo "[run.sh]      unix socket; using ${QMP_SOCK} instead." >&2
        echo "[run.sh]      Point the client at it with DUETOS_QMP_SOCK=${QMP_SOCK}" >&2
    fi
    rm -f "${QMP_SOCK}"
    QMP_ARGS=(-qmp "unix:${QMP_SOCK},server=on,wait=off")
fi

# COM1 backend. Default `stdio` (the human log on this terminal). When
# DUETOS_SERIAL_FILE is set, COM1 goes to QEMU's *file* chardev instead,
# which write()s each chunk straight to the fd with NO stdio buffering —
# so the trailing output survives even a host-side QEMU `abort()` (e.g.
# the TCG BQL assertion) that would otherwise drop the block-buffered
# stdio→pipe tail. Essential for capturing a panic/forensic dump that
# fires just before such an abort. (Quote-stripped so the `file:` prefix
# reaches QEMU intact.)
if [[ -n "${DUETOS_SERIAL_FILE:-}" ]]; then
    COM1_ARGS=(-serial "file:${DUETOS_SERIAL_FILE}")
    echo "[run.sh] COM1 → unbuffered file: ${DUETOS_SERIAL_FILE}"
else
    COM1_ARGS=(-serial stdio)
fi

# Optional Intel VT-d IOMMU emulation. The kernel's VT-d driver no-ops
# without a DMAR table, so by default QEMU exposes none and the IOMMU
# stays inert. DUETOS_IOMMU_DEVICE=1 adds `-device intel-iommu` (DMA
# remapping only, intremap=off) plus the split irqchip QEMU requires for
# it; the kernel then programs VT-d identity translation at boot. Used to
# verify DMA-remapping enforcement under QEMU.
# `-no-reboot` turns a guest reset into a QEMU exit, which is what you
# want when diagnosing a triple fault. It is exactly wrong for ACPI S3,
# though: waking from S3 goes THROUGH a platform reset (QEMU resets the
# machine, firmware re-runs and jumps to the FACS waking vector), so
# -no-reboot converts a healthy resume into a shutdown before the guest
# executes an instruction. DUETOS_ALLOW_REBOOT=1 drops the flag; the S3
# cycle harness (tools/test/s3-cycle-smoke.sh) sets it.
REBOOT_ARGS=(-no-reboot)
if [[ "${DUETOS_ALLOW_REBOOT:-0}" != "0" ]]; then
    REBOOT_ARGS=()
    echo "[run.sh] -no-reboot dropped (DUETOS_ALLOW_REBOOT=1): a guest reset will restart, not exit" >&2
fi

MACHINE_OPTS="q35,accel=${ACCEL}"
IOMMU_DEVICE_ARGS=()
if [[ "${DUETOS_IOMMU_DEVICE:-0}" != "0" ]]; then
    MACHINE_OPTS="${MACHINE_OPTS},kernel-irqchip=split"
    if [[ ${#VFIO_DEVICE_ARGS[@]} -gt 0 ]]; then
        # QEMU refuses an assigned device behind the emulated VT-d unless the
        # vIOMMU runs in caching mode (guest invalidations shadowed to the host).
        IOMMU_DEVICE_ARGS=(-device "intel-iommu,intremap=off,caching-mode=on")
        echo "[run.sh] Intel VT-d IOMMU device enabled (intremap=off,caching-mode=on)" >&2
    else
        IOMMU_DEVICE_ARGS=(-device "intel-iommu,intremap=off")
        echo "[run.sh] Intel VT-d IOMMU device enabled (intremap=off)" >&2
    fi
fi

# Optional TPM 2.0 emulation, backed by a host `swtpm` process. Default
# off: with no TPM the kernel's TIS probe reads back an all-ones DID/VID
# from the unbacked 0xFED40000 window and reports ABSENT, which is the
# path most boots should exercise. DUETOS_TPM=1 starts a per-run swtpm
# whose state lives in a scratch dir, and attaches it as an ISA tpm-tis
# device at the architectural TIS window. QEMU then also publishes a
# TPM2 ACPI table, so this exercises the ACPI discovery path too.
#
# Requires `swtpm` on the host (apt-get install swtpm swtpm-tools); if it
# is missing we fail loudly rather than silently booting without a TPM,
# because a silent fallback would make an absent-TPM run masquerade as a
# TPM run and turn the self-test into a false green.
TPM_DEVICE_ARGS=()
TPM_STATE_DIR=""
if [[ "${DUETOS_TPM:-0}" != "0" ]]; then
    if ! command -v swtpm >/dev/null 2>&1; then
        echo "[run.sh] DUETOS_TPM=1 but swtpm is not installed" >&2
        echo "[run.sh]   apt-get install swtpm swtpm-tools" >&2
        exit 1
    fi
    TPM_STATE_DIR="${DUETOS_TPM_STATE_DIR:-$(mktemp -d -t duetos-swtpm-XXXXXX)}"
    mkdir -p "${TPM_STATE_DIR}"
    # From 0.8 swtpm sends TPM2_Shutdown itself when it stops, which would hide
    # a kernel that never does. Older versions have neither that nor the flag.
    TPM_FLAGS=()
    if swtpm socket --print-capabilities 2>/dev/null | grep -q flags-opt-disable-auto-shutdown; then
        TPM_FLAGS=(--flags disable-auto-shutdown)
    fi
    # A socket left by an earlier run with this state dir would look bound.
    rm -f "${TPM_STATE_DIR}/swtpm-sock"
    swtpm socket \
        --tpmstate "dir=${TPM_STATE_DIR}" \
        --ctrl "type=unixio,path=${TPM_STATE_DIR}/swtpm-sock" \
        --tpm2 --daemon --terminate ${TPM_FLAGS[@]+"${TPM_FLAGS[@]}"} \
        --log "file=${TPM_STATE_DIR}/swtpm.log,level=1"
    # swtpm --daemon returns before the socket is necessarily bound.
    for _ in $(seq 1 50); do
        [[ -S "${TPM_STATE_DIR}/swtpm-sock" ]] && break
        sleep 0.1
    done
    if [[ ! -S "${TPM_STATE_DIR}/swtpm-sock" ]]; then
        echo "[run.sh] swtpm failed to bind ${TPM_STATE_DIR}/swtpm-sock" >&2
        exit 1
    fi
    TPM_DEVICE_ARGS=(
        -chardev "socket,id=chrtpm,path=${TPM_STATE_DIR}/swtpm-sock"
        -tpmdev  "emulator,id=tpm0,chardev=chrtpm"
        -device  "tpm-tis,tpmdev=tpm0"
    )
    echo "[run.sh] TPM 2.0 emulation enabled (swtpm state ${TPM_STATE_DIR})" >&2
fi

# Optional host forward for the DRSH attack harness. Keeping it opt-in
# avoids reserving a host port during ordinary smoke boots.
NETDEV_USER_SPEC="user,id=net0"
if [[ -n "${DUETOS_DRSH_HOST_PORT:-}" ]]; then
    if [[ ! "${DUETOS_DRSH_HOST_PORT}" =~ ^[0-9]+$ ]] ||
       (( DUETOS_DRSH_HOST_PORT < 1 || DUETOS_DRSH_HOST_PORT > 65535 )); then
        echo "[run.sh] invalid DUETOS_DRSH_HOST_PORT=${DUETOS_DRSH_HOST_PORT}" >&2
        exit 2
    fi
    # The DRSH campaign is a local test boundary by default. An explicit
    # DUETOS_DRSH_ALLOW_EXTERNAL=1 opts the host-side forward into a wildcard
    # bind, matching `drshd start --external` inside the guest.
    DRSH_FORWARD_ADDRESS="127.0.0.1"
    if [[ "${DUETOS_DRSH_ALLOW_EXTERNAL:-0}" == "1" ]]; then
        DRSH_FORWARD_ADDRESS="0.0.0.0"
        echo "[run.sh] WARNING: DRSH host forward is externally reachable" >&2
    fi
    NETDEV_USER_SPEC+=",hostfwd=tcp:${DRSH_FORWARD_ADDRESS}:${DUETOS_DRSH_HOST_PORT}-:4322"
    echo "[run.sh] DRSH host forward tcp:${DRSH_FORWARD_ADDRESS}:${DUETOS_DRSH_HOST_PORT}-:4322" >&2
fi

# VFIO pins every page of guest RAM for device DMA; a non-root QEMU needs a
# locked-memory limit at least that large or vfio-pci fails to map guest RAM.
if [[ ${#VFIO_DEVICE_ARGS[@]} -gt 0 && ${EUID} -ne 0 ]]; then
    vfio_memlock_kib="$(ulimit -l)"
    vfio_ram_kib=0
    if [[ "${RAM_SIZE}" =~ ^([0-9]+)([GgMm]?)$ ]]; then
        case "${BASH_REMATCH[2]}" in
            [Gg]) vfio_ram_kib=$((10#${BASH_REMATCH[1]} * 1024 * 1024)) ;;
            *) vfio_ram_kib=$((10#${BASH_REMATCH[1]} * 1024)) ;;
        esac
    fi
    if [[ "${vfio_memlock_kib}" != "unlimited" && "${vfio_memlock_kib}" =~ ^[0-9]+$ ]] &&
       ((10#${vfio_memlock_kib} < vfio_ram_kib)); then
        echo "[run.sh] WARNING: locked-memory limit ${vfio_memlock_kib} KiB < guest RAM ${vfio_ram_kib} KiB; VFIO pins all guest RAM (raise ulimit -l, see wiki/tooling/Hardware-Passthrough.md)" >&2
    fi
fi

QEMU_ARGS=(
    -machine  "${MACHINE_OPTS}"
    "${IOMMU_DEVICE_ARGS[@]}"
    "${TPM_DEVICE_ARGS[@]}"
    -cpu      "${CPU_MODEL}"
    "${SMP_ARGS[@]}"
    -m        "${RAM_SIZE}"
    "${QMP_ARGS[@]}"
    -display  "${DISPLAY_MODE}"
    "${COM1_ARGS[@]}"
    # COM2 → GDB transport. Default is a TCP server on
    # ${DUETOS_GDB_BIND}:${DUETOS_GDB_PORT} (127.0.0.1:1234) — the canonical attach path under
    # QEMU. Set DUETOS_GDB_TRANSPORT=pty to instead create a
    # host-side pty (path printed in QEMU's stderr line `char
    # device redirected to /dev/pts/N`); GDB then attaches via
    # `target remote /dev/pts/N`. The pty mode is the software
    # equivalent of a null-modem cable + USB-UART on real hardware
    # — the kernel-side stub drives the same 16550 register set,
    # so this exercises the exact same code path that an iron
    # attach would. `wait=off` so QEMU doesn't block waiting for a
    # GDB connection at boot — the kernel's GDB stub stays silent
    # until the debugger actually attaches. Separate from QEMU's
    # `-gdb` flag (which is QEMU's hypervisor-side debugger).
    -serial   "${DUETOS_GDB_TRANSPORT_QEMU}"
    "${REBOOT_ARGS[@]}"
    "${SHUTDOWN_ARGS[@]}"
    -d        "${DUETOS_QEMU_TRACE_FLAGS:-cpu_reset}"
    -D        "${DUETOS_QEMU_TRACE_LOG:-${BUILD_DIR}/qemu.log}"
    -debugcon "file:${MINIDUMP_FILE}"
    # isa-debug-exit: a tiny device that lets the guest exit QEMU
    # cleanly. Writing an OUT byte B to port 0xf4 terminates QEMU
    # with exit status (B<<1)|1. arch::TestExit (kernel/arch/x86_64/
    # cpu.h) writes 0x10 → exit 0x21 = "smoke sentinel reached".
    # Always present (no-op for full boots that never call
    # TestExit); harmless on bare metal where port 0xf4 is unused.
    -device   "isa-debug-exit,iobase=0xf4,iosize=0x01"
    # cache=unsafe on every scratch disk (nvme0, sata0, vblk0): the images are
    # regenerated per run, so QEMU may complete a guest Flush without waiting
    # on the host disk. Under host load a host fsync stalled one NVMe Flush
    # for 20-23 s (3/24 bringup runs, 2026-12-12), past the guest's command
    # timeout. The guest still issues every Flush, so the driver path is
    # exercised; data still reaches the image file for multi-boot smokes.
    -drive    "file=${NVME_IMAGE},if=none,id=nvme0,format=raw,cache=unsafe"
    -device   "nvme,serial=cafebabe,drive=nvme0"
    # Separate AHCI controller with one SATA disk. The q35 machine
    # has a built-in AHCI at 0:1f.2 carrying the CD-ROM; adding a
    # dedicated "ahci,id=ahci1" plus an ide-hd on bus ahci1.0
    # gives us a clean test path with only a hard-disk device
    # (no ATAPI), which matches the v1 driver scope.
    -device   "ahci,id=ahci1"
    -drive    "file=${SATA_IMAGE},if=none,id=sata0,format=raw,cache=unsafe"
    -device   "ide-hd,bus=ahci1.0,drive=sata0"
    # xHCI host controller. q35 doesn't ship with one by default,
    # so explicitly attach so the USB stack has something to bring
    # up. We also park one usb-kbd on the bus so the port-scan
    # path has a real connected device to enumerate (Enable Slot,
    # eventually Address Device + descriptor fetch).
    -device   "qemu-xhci,id=xhci"
    -device   "usb-kbd,bus=xhci.0"
    -device   "usb-mouse,bus=xhci.0"
    # Intel e1000e (82574L) NIC on a user-mode netdev. QEMU's
    # SLIRP stack gives us one-way connectivity to the outside +
    # a loopback path that returns broadcast frames for self-test.
    # Specify mac= so the driver's EEPROM-read path sees a stable
    # value across reboots. `-device e1000e` advertises the MSI-X
    # capability so the driver's IRQ-wake path gets exercised;
    # `-device e1000` would fall back to polling.
    -netdev   "${NETDEV_USER_SPEC}"
    -device   "e1000e,netdev=net0,mac=52:54:00:12:34:56"
    # virtio transport coverage. Without at least one virtio-pci
    # device QEMU never instantiates the virtio bus, so the whole
    # virtio driver tree (transport + rng/blk/net/balloon/console/
    # input probes) probes nothing and rots untested. virtio-rng
    # needs no backing file and exercises the single-queue
    # negotiate -> queue-setup -> DRIVER_OK -> entropy-pull path;
    # virtio-balloon (also file-less) exercises the dual-queue
    # DRIVER_OK path. Neither collides with the nvme/ahci/e1000e
    # devices above.
    # disable-legacy=on forces the modern (virtio-1.0,
    # non-transitional) PCI presentation; our transport is
    # modern-only (requires VIRTIO_F_VERSION_1) and skips
    # transitional device IDs (0x1000-0x103f).
    -device   "virtio-rng-pci,disable-legacy=on"
    -device   "virtio-balloon-pci,disable-legacy=on"
    # virtio-blk on the raw scratch image above. Exercises the
    # driver's MSI-X IRQ-completion + multi-in-flight request path
    # (the boot self-test spawns concurrent readers/writers against
    # vblk0). disable-legacy=on is mandatory — VirtioInit skips
    # transitional device IDs (0x1000-0x103f).
    -drive    "file=${VBLK_IMAGE},if=none,id=vblk0,format=raw,cache=unsafe"
    -device   "virtio-blk-pci,drive=vblk0,disable-legacy=on"
    # Intel HDA controller + output codec so the audio backend's
    # BDL/stream/DMA byte path is exercised every smoke. audiodev
    # `none` = no host audio sink (silent, headless-safe) while the
    # device model + stream DMA + LPIB counter still run.
    -audiodev "none,id=duetsnd"
    -device   "intel-hda"
    -device   "hda-output,audiodev=duetsnd"
    # VFIO passthrough devices (empty unless --vfio / DUETOS_VFIO). Listed
    # after the emulated devices; the vIOMMU (IOMMU_DEVICE_ARGS, first in
    # argv) exists before an assigned device attaches behind it.
    "${VFIO_DEVICE_ARGS[@]}"
    "${UEFI_ARGS[@]}"
    "${BOOT_SOURCE[@]}"
)

if [[ -n "${TIMEOUT_SECS}" ]]; then
    # Do not preserve QEMU's status after timeout: QEMU handles SIGTERM and
    # normally returns 0, which would turn a timed-out boot into a false pass.
    # GNU timeout returns 124 on expiry and escalates if the child wedges.
    exec timeout --foreground --signal=TERM --kill-after=5 "${TIMEOUT_SECS}" \
         qemu-system-x86_64 "${QEMU_ARGS[@]}" "$@"
else
    exec qemu-system-x86_64 "${QEMU_ARGS[@]}" "$@"
fi
