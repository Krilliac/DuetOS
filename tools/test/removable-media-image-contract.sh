#!/usr/bin/env bash
# Safety and profile contract for tools/image/build-removable-media.sh and
# tools/image/make-usb-profiles.sh.
#
# These builders are allowed to create regular files only.  Device-shaped paths
# must be rejected before construction tools run, even when --force is set.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly SCRIPT_DIR
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
readonly REPO_ROOT
readonly BUILDER="${REPO_ROOT}/tools/image/build-removable-media.sh"
readonly PROFILES="${REPO_ROOT}/tools/image/make-usb-profiles.sh"
readonly RECON="${REPO_ROOT}/tools/hw-recon/duetos-baremetal-recon.sh"
TMP_DIR="$(mktemp -d -t duetos-removable-contract.XXXXXX)"
readonly TMP_DIR
trap 'rm -rf "${TMP_DIR}"' EXIT

readonly KERNEL="${TMP_DIR}/kernel.elf"
printf '\x7fELF' >"${KERNEL}"

expect_refusal()
{
    local label="$1"
    local needle="$2"
    shift 2

    local stderr_file="${TMP_DIR}/${label}.stderr"
    if bash "${BUILDER}" --kernel "${KERNEL}" "$@" 2>"${stderr_file}"; then
        echo "FAIL: ${label} was accepted" >&2
        exit 1
    fi
    if ! grep -Fq -- "${needle}" "${stderr_file}"; then
        echo "FAIL: ${label} did not report '${needle}'" >&2
        cat "${stderr_file}" >&2
        exit 1
    fi
}

expect_profiles_refusal()
{
    local label="$1"
    local needle="$2"
    shift 2

    local stderr_file="${TMP_DIR}/${label}.stderr"
    if bash "${PROFILES}" "$@" 2>"${stderr_file}"; then
        echo "FAIL: ${label} was accepted" >&2
        exit 1
    fi
    if ! grep -Fq -- "${needle}" "${stderr_file}"; then
        echo "FAIL: ${label} did not report '${needle}'" >&2
        cat "${stderr_file}" >&2
        exit 1
    fi
}

# --- build-removable-media.sh safety and argument validation ---

expect_refusal "posix-device" "refusing device-like output" --output /dev/sda
expect_refusal "posix-device-force" "refusing device-like output" --output /dev/sda --force
expect_refusal "windows-device" "refusing device-like output" --output '\\.\PhysicalDrive0'
expect_refusal "windows-nt-device-force" "refusing device-like output" --output '\\.\E:' --force

readonly EXISTING="${TMP_DIR}/existing.img"
touch "${EXISTING}"
expect_refusal "existing-output" "output already exists" --output "${EXISTING}"

readonly EXISTING_DIR="${TMP_DIR}/existing-directory"
mkdir "${EXISTING_DIR}"
expect_refusal "existing-directory-force" "refusing non-regular output" \
    --output "${EXISTING_DIR}" --force

readonly EXISTING_LINK="${TMP_DIR}/existing-link.img"
ln -s "${EXISTING}" "${EXISTING_LINK}"
expect_refusal "existing-symlink-force" "refusing non-regular output" \
    --output "${EXISTING_LINK}" --force

if [[ -d /dev ]]; then
    readonly DEV_PARENT_LINK="${TMP_DIR}/dev-parent-link"
    ln -s /dev "${DEV_PARENT_LINK}"
    expect_refusal "symlink-dev-parent-force" "refusing device-like output" \
        --output "${DEV_PARENT_LINK}/duetos-nonexistent-dev" --force
fi

expect_refusal "invalid-boot-mode" "--boot-mode must be interactive, smoke, or probe" \
    --output "${TMP_DIR}/invalid-mode.img" --boot-mode unsafe
expect_refusal "invalid-static-ip" "invalid --static-ip" \
    --output "${TMP_DIR}/invalid-static-ip.img" --static-ip 10.77.0.999/30
expect_refusal "invalid-static-ip-suffix" "invalid --static-ip" \
    --output "${TMP_DIR}/invalid-static-ip-suffix.img" --static-ip 10.77.0.2./30
expect_refusal "gateway-without-static" "--gateway requires --static-ip" \
    --output "${TMP_DIR}/gateway-without-static.img" --gateway 10.77.0.1
expect_refusal "invalid-static-iface" "--static-iface must be an integer from 0 through 3" \
    --output "${TMP_DIR}/invalid-static-iface.img" --static-ip 10.77.0.2/30 --static-iface 4
expect_refusal "off-subnet-gateway" "--gateway must be on the configured subnet" \
    --output "${TMP_DIR}/off-subnet-gateway.img" --static-ip 10.77.0.2/30 --gateway 10.77.1.1

expect_refusal "invalid-log-partition-low" "--log-partition-mib must be an integer from 4 through 64" \
    --output "${TMP_DIR}/bad-log-low.img" --log-partition-mib 2
expect_refusal "invalid-log-partition-high" "--log-partition-mib must be an integer from 4 through 64" \
    --output "${TMP_DIR}/bad-log-high.img" --log-partition-mib 65
expect_refusal "invalid-log-partition-nonint" "--log-partition-mib must be an integer from 4 through 64" \
    --output "${TMP_DIR}/bad-log-str.img" --log-partition-mib eight
expect_refusal "log-partition-too-large-for-esp" "leaves less than 32 MiB for the ESP" \
    --output "${TMP_DIR}/bad-log-fit.img" --size-mib 64 --log-partition-mib 40

expect_refusal "invalid-extra-cmdline-empty" "invalid --extra-cmdline" \
    --output "${TMP_DIR}/bad-extra-empty.img" --extra-cmdline ""
expect_refusal "invalid-extra-cmdline-quote" "invalid --extra-cmdline" \
    --output "${TMP_DIR}/bad-extra-quote.img" --extra-cmdline 'foo="bar"'
expect_refusal "invalid-extra-cmdline-newline" "invalid --extra-cmdline" \
    --output "${TMP_DIR}/bad-extra-nl.img" --extra-cmdline $'foo=1\nbar=2'
expect_refusal "invalid-extra-cmdline-semicolon" "invalid --extra-cmdline" \
    --output "${TMP_DIR}/bad-extra-semi.img" --extra-cmdline 'foo=1;reboot'

expect_refusal "missing-uefi-direct" "UEFI direct loader not found" \
    --output "${TMP_DIR}/bad-direct.img" --uefi-direct "${TMP_DIR}/nonexistent.efi"
expect_refusal "device-uefi-direct" "UEFI direct loader not found" \
    --output "${TMP_DIR}/bad-direct-dev.img" --uefi-direct /dev/null

# --- make-usb-profiles.sh safety and argument validation ---

expect_profiles_refusal "profiles-posix-device" "refusing device-like --out-dir" \
    --kernel "${KERNEL}" --out-dir /dev/sda
expect_profiles_refusal "profiles-posix-device-force" "refusing device-like --out-dir" \
    --kernel "${KERNEL}" --out-dir /dev/sda --force
expect_profiles_refusal "profiles-windows-device-force" "refusing device-like --out-dir" \
    --kernel "${KERNEL}" --out-dir '\\.\PhysicalDrive0' --force

readonly OUT_DIR_LINK="${TMP_DIR}/outdir-link"
ln -s "${EXISTING_DIR}" "${OUT_DIR_LINK}"
expect_profiles_refusal "profiles-symlink-outdir-force" "refusing non-directory or symlink --out-dir" \
    --kernel "${KERNEL}" --out-dir "${OUT_DIR_LINK}" --force
expect_profiles_refusal "profiles-regular-file-outdir-force" "refusing non-directory or symlink --out-dir" \
    --kernel "${KERNEL}" --out-dir "${EXISTING}" --force

expect_profiles_refusal "profiles-invalid-size" "--size-mib must be an integer from 64 through 4096" \
    --kernel "${KERNEL}" --out-dir "${TMP_DIR}/prof-bad-size" --size-mib 32
expect_profiles_refusal "profiles-invalid-log-part" "--log-partition-mib must be an integer from 4 through 64" \
    --kernel "${KERNEL}" --out-dir "${TMP_DIR}/prof-bad-log" --log-partition-mib 2
expect_profiles_refusal "profiles-invalid-profile" "--profile must be all, node, main, generic, or probe" \
    --kernel "${KERNEL}" --out-dir "${TMP_DIR}/prof-bad-name" --profile laptop
expect_profiles_refusal "profiles-missing-kernel" "kernel ELF not found" \
    --kernel "${TMP_DIR}/missing-kernel.elf" --out-dir "${TMP_DIR}/prof-no-k"

readonly SYMLINK_TARGET_DIR="${TMP_DIR}/prof-symlink-target"
mkdir "${SYMLINK_TARGET_DIR}"
ln -s "${EXISTING}" "${SYMLINK_TARGET_DIR}/duetos-node.img"
expect_profiles_refusal "profiles-symlink-target-force" "refusing non-regular output target" \
    --kernel "${KERNEL}" --out-dir "${SYMLINK_TARGET_DIR}" --force

# --- End-to-end image & profile contract tests (when DUETOS_KERNEL_ELF is set) ---

if [[ -n "${DUETOS_KERNEL_ELF:-}" ]]; then
    # 1. Interactive image with spaces in path, static IP, and multi-entry GRUB menu.
    readonly IMAGE="${TMP_DIR}/Duet OS removable.img"
    readonly EXTRACTED_KERNEL="${TMP_DIR}/extracted-kernel.elf"
    readonly EXTRACTED_EFI="${TMP_DIR}/BOOTX64.EFI"
    readonly EXTRACTED_GRUB_CFG="${TMP_DIR}/grub.cfg"

    bash "${BUILDER}" --kernel "${DUETOS_KERNEL_ELF}" --output "${IMAGE}" --size-mib 128 \
        --static-ip 10.77.0.2/30 --static-iface 1 --gateway 10.77.0.1 --dns 1.1.1.1

    parted -sm "${IMAGE}" unit B print >"${TMP_DIR}/parted.txt"
    if ! grep -Eq ':fat32:.*boot, esp;' "${TMP_DIR}/parted.txt"; then
        echo "FAIL: image does not contain a FAT32 ESP" >&2
        cat "${TMP_DIR}/parted.txt" >&2
        exit 1
    fi

    mcopy -i "${IMAGE}@@1048576" ::/EFI/BOOT/BOOTX64.EFI "${EXTRACTED_EFI}"
    mcopy -i "${IMAGE}@@1048576" ::/boot/duetos-kernel.elf "${EXTRACTED_KERNEL}"
    mcopy -i "${IMAGE}@@1048576" ::/boot/grub/grub.cfg "${EXTRACTED_GRUB_CFG}"
    [[ -s "${EXTRACTED_EFI}" ]] || { echo "FAIL: BOOTX64.EFI is empty" >&2; exit 1; }
    cmp --silent "${DUETOS_KERNEL_ELF}" "${EXTRACTED_KERNEL}" || {
        echo "FAIL: staged kernel differs from the input ELF" >&2
        exit 1
    }
    grep -Fq 'set timeout=5' "${EXTRACTED_GRUB_CFG}" || {
        echo "FAIL: interactive GRUB menu must set timeout=5" >&2
        cat "${EXTRACTED_GRUB_CFG}" >&2
        exit 1
    }
    grep -Fq 'set default=0' "${EXTRACTED_GRUB_CFG}" || {
        echo "FAIL: interactive GRUB menu must set default=0" >&2
        cat "${EXTRACTED_GRUB_CFG}" >&2
        exit 1
    }
    grep -Fq 'multiboot2 /boot/duetos-kernel.elf boot=desktop autologin=1 net.static=10.77.0.2/30 net.static-iface=1 net.gateway=10.77.0.1 net.dns=1.1.1.1' "${EXTRACTED_GRUB_CFG}" || {
        echo "FAIL: interactive kernel command line missing" >&2
        cat "${EXTRACTED_GRUB_CFG}" >&2
        exit 1
    }
    grep -Fq 'menuentry "DuetOS Safe Mode (GOP + no IOMMU + read-only)"' "${EXTRACTED_GRUB_CFG}" || {
        echo "FAIL: Safe Mode menuentry missing in interactive image" >&2
        cat "${EXTRACTED_GRUB_CFG}" >&2
        exit 1
    }
    grep -Fq 'boot=desktop autologin=1 hw-safe=1 nomodeset iommu=off no-disk-write=1 net.static=10.77.0.2/30 net.static-iface=1 net.gateway=10.77.0.1 net.dns=1.1.1.1' "${EXTRACTED_GRUB_CFG}" || {
        echo "FAIL: Safe Mode cmdline missing in interactive image" >&2
        cat "${EXTRACTED_GRUB_CFG}" >&2
        exit 1
    }
    grep -Fq 'menuentry "DuetOS Hardware Probe (serial/log recon, read-only)"' "${EXTRACTED_GRUB_CFG}" || {
        echo "FAIL: Hardware Probe menuentry missing in interactive image" >&2
        cat "${EXTRACTED_GRUB_CFG}" >&2
        exit 1
    }
    grep -Fq 'boot=tty duetos-hw-probe=1 no-disk-write=1 net.static=10.77.0.2/30 net.static-iface=1 net.gateway=10.77.0.1 net.dns=1.1.1.1' "${EXTRACTED_GRUB_CFG}" || {
        echo "FAIL: Hardware Probe cmdline missing in interactive image" >&2
        cat "${EXTRACTED_GRUB_CFG}" >&2
        exit 1
    }
    if grep -Fq 'smoke=' "${EXTRACTED_GRUB_CFG}"; then
        echo "FAIL: default removable image must not halt through a smoke profile" >&2
        cat "${EXTRACTED_GRUB_CFG}" >&2
        exit 1
    fi

    # 2. Smoke mode must stay single-entry with timeout=0.
    readonly SMOKE_IMAGE="${TMP_DIR}/duetos-smoke.img"
    readonly SMOKE_GRUB_CFG="${TMP_DIR}/smoke-grub.cfg"
    bash "${BUILDER}" --kernel "${DUETOS_KERNEL_ELF}" --output "${SMOKE_IMAGE}" --size-mib 128 --boot-mode smoke
    mcopy -i "${SMOKE_IMAGE}@@1048576" ::/boot/grub/grub.cfg "${SMOKE_GRUB_CFG}"
    grep -Fq 'set timeout=0' "${SMOKE_GRUB_CFG}" || {
        echo "FAIL: smoke image must keep timeout=0" >&2
        cat "${SMOKE_GRUB_CFG}" >&2
        exit 1
    }
    grep -Fq 'smoke=bringup' "${SMOKE_GRUB_CFG}" || {
        echo "FAIL: smoke image missing smoke=bringup" >&2
        cat "${SMOKE_GRUB_CFG}" >&2
        exit 1
    }
    SMOKE_ENTRIES="$(grep -c '^menuentry ' "${SMOKE_GRUB_CFG}")"
    if [[ "${SMOKE_ENTRIES}" != "1" ]]; then
        echo "FAIL: smoke image must have exactly 1 menuentry (got ${SMOKE_ENTRIES})" >&2
        cat "${SMOKE_GRUB_CFG}" >&2
        exit 1
    fi

    # 3. Probe + Safe Mode + No-Disk-Write + Extra-Cmdline + UEFI-Direct + DUETLOGS partition.
    readonly DUMMY_DIRECT_EFI="${TMP_DIR}/direct-loader.efi"
    printf 'MZDUETOS_DIRECT_TEST_STUB' >"${DUMMY_DIRECT_EFI}"
    readonly PROBE_IMAGE="${TMP_DIR}/duetos-probe-full.img"
    readonly PROBE_GRUB_CFG="${TMP_DIR}/probe-grub.cfg"
    readonly PROBE_BOOT_EFI="${TMP_DIR}/probe-boot.efi"
    readonly PROBE_DIRECT_EFI="${TMP_DIR}/probe-direct.efi"

    bash "${BUILDER}" --kernel "${DUETOS_KERNEL_ELF}" --output "${PROBE_IMAGE}" --size-mib 128 \
        --boot-mode probe --safe-mode --no-disk-write \
        --extra-cmdline "loglevel=debug console=ttyS0" \
        --uefi-direct "${DUMMY_DIRECT_EFI}" \
        --log-partition-mib 8

    parted -sm "${PROBE_IMAGE}" unit B print >"${TMP_DIR}/probe-parted.txt"
    grep -Eq '^1:1048576B:.*:fat32:ESP:boot, esp;' "${TMP_DIR}/probe-parted.txt" || {
        echo "FAIL: probe image missing partition 1 FAT32 ESP" >&2
        cat "${TMP_DIR}/probe-parted.txt" >&2
        exit 1
    }
    grep -Eq '^2:124780544B:.*:fat32:DUETLOGS:' "${TMP_DIR}/probe-parted.txt" || {
        echo "FAIL: probe image missing partition 2 FAT32 DUETLOGS" >&2
        cat "${TMP_DIR}/probe-parted.txt" >&2
        exit 1
    }
    mdir -i "${PROBE_IMAGE}@@124780544" ::/logs >/dev/null || {
        echo "FAIL: DUETLOGS partition missing /logs directory" >&2
        exit 1
    }

    mcopy -i "${PROBE_IMAGE}@@1048576" ::/EFI/BOOT/BOOTX64.EFI "${PROBE_BOOT_EFI}"
    mcopy -i "${PROBE_IMAGE}@@1048576" ::/EFI/DUETOS/DUETOS_DIRECT.EFI "${PROBE_DIRECT_EFI}"
    mcopy -i "${PROBE_IMAGE}@@1048576" ::/boot/grub/grub.cfg "${PROBE_GRUB_CFG}"

    if cmp --silent "${DUMMY_DIRECT_EFI}" "${PROBE_BOOT_EFI}"; then
        echo "FAIL: --uefi-direct must NOT overwrite /EFI/BOOT/BOOTX64.EFI" >&2
        exit 1
    fi
    cmp --silent "${DUMMY_DIRECT_EFI}" "${PROBE_DIRECT_EFI}" || {
        echo "FAIL: /EFI/DUETOS/DUETOS_DIRECT.EFI differs from input" >&2
        exit 1
    }
    grep -Fq 'multiboot2 /boot/duetos-kernel.elf boot=tty duetos-hw-probe=1 no-disk-write=1 hw-safe=1 nomodeset iommu=off loglevel=debug console=ttyS0' "${PROBE_GRUB_CFG}" || {
        echo "FAIL: probe+safe primary cmdline mismatch" >&2
        cat "${PROBE_GRUB_CFG}" >&2
        exit 1
    }
    grep -Fq 'chainloader /EFI/DUETOS/DUETOS_DIRECT.EFI' "${PROBE_GRUB_CFG}" || {
        echo "FAIL: missing experimental direct UEFI chainloader menuentry" >&2
        cat "${PROBE_GRUB_CFG}" >&2
        exit 1
    }

    # 4. Turnkey make-usb-profiles.sh builds all 4 profiles cleanly.
    readonly PROFILES_OUT="${TMP_DIR}/usb-profiles"
    bash "${PROFILES}" --kernel "${DUETOS_KERNEL_ELF}" --out-dir "${PROFILES_OUT}" \
        --size-mib 128 --log-partition-mib 8

    for name in node main generic probe; do
        img="${PROFILES_OUT}/duetos-${name}.img"
        [[ -f "${img}" && ! -L "${img}" ]] || {
            echo "FAIL: missing profile image ${img}" >&2
            exit 1
        }
        parted -sm "${img}" unit B print >"${TMP_DIR}/parted-${name}.txt"
        grep -Eq ':fat32:ESP:boot, esp;' "${TMP_DIR}/parted-${name}.txt" || {
            echo "FAIL: profile ${name} missing ESP" >&2
            exit 1
        }
        grep -Eq ':fat32:DUETLOGS:' "${TMP_DIR}/parted-${name}.txt" || {
            echo "FAIL: profile ${name} missing DUETLOGS" >&2
            exit 1
        }
        mcopy -i "${img}@@1048576" ::/boot/grub/grub.cfg "${TMP_DIR}/grub-${name}.cfg"
    done

    grep -Fq 'net.static=10.77.0.2/30 net.static-iface=0 net.gateway=10.77.0.1' "${TMP_DIR}/grub-node.cfg" || {
        echo "FAIL: duetos-node.img missing Node1 static IP" >&2
        cat "${TMP_DIR}/grub-node.cfg" >&2
        exit 1
    }
    grep -Fq 'net.static=10.77.0.1/30 net.static-iface=0 net.gateway=10.77.0.2' "${TMP_DIR}/grub-main.cfg" || {
        echo "FAIL: duetos-main.img missing Main static IP" >&2
        cat "${TMP_DIR}/grub-main.cfg" >&2
        exit 1
    }
    if grep -Fq 'net.static=' "${TMP_DIR}/grub-generic.cfg"; then
        echo "FAIL: duetos-generic.img must default to DHCP (no net.static=)" >&2
        cat "${TMP_DIR}/grub-generic.cfg" >&2
        exit 1
    fi
    grep -Fq 'multiboot2 /boot/duetos-kernel.elf boot=tty duetos-hw-probe=1 no-disk-write=1' "${TMP_DIR}/grub-probe.cfg" || {
        echo "FAIL: duetos-probe.img missing probe cmdline" >&2
        cat "${TMP_DIR}/grub-probe.cfg" >&2
        exit 1
    }

    # 5. Bare-metal recon parser reads DUETLOGS partition directly via --log-image.
    readonly SYNTH_LOG="${TMP_DIR}/recon.log"
    cat >"${SYNTH_LOG}" <<'SYNTH'
[cpu] vendor="AuthenticAMD" brand="AMD Ryzen 7 255"
[cpu] family=0x19 model=0x75 stepping=0x2 logical_cpus=0x10
[smp] online=16/16
[acpi] rsdp rev=2
[acpi] sci_int=9
[acpi] mcfg=0xf0000000 seg=0 bus=0..255
[amdvi] iommu[0] base=0xfed80000 devid=0x2 seg=0
[gpu-probe] vid=0x1002 did=0x7590 family=gfx12-navi4x
[gpu/amd] gfx12-navi4x safety-gated (read-only GOP fallback; no legacy CP_RB0 MMIO)
[video/fb] GOP 1920x1080x32 BGRX base=0x1000000000
[hw-probe] display=GOP-linear hidpi=1
[net-stack] static iface=0 ip=10.77.0.2/30 gw=10.77.0.1
[nvme] controller 0 online
[hda] codec slot=0
boot : metrics bringup-complete
SYNTH
    mcopy -i "${PROBE_IMAGE}@@124780544" "${SYNTH_LOG}" ::/logs/recon.log
    bash "${RECON}" --log-image "${PROBE_IMAGE}" >"${TMP_DIR}/recon-report.txt"
    grep -Fq 'safety-gate : ACTIVE' "${TMP_DIR}/recon-report.txt" || {
        echo "FAIL: recon tool did not report active GPU safety-gate" >&2
        cat "${TMP_DIR}/recon-report.txt" >&2
        exit 1
    }
    grep -Fq '[video/fb] GOP 1920x1080x32' "${TMP_DIR}/recon-report.txt" || {
        echo "FAIL: recon tool did not extract [video/fb] banner in Section 5" >&2
        cat "${TMP_DIR}/recon-report.txt" >&2
        exit 1
    }
    grep -Fq '[hw-probe] display=GOP-linear' "${TMP_DIR}/recon-report.txt" || {
        echo "FAIL: recon tool did not extract [hw-probe] banner in Section 5" >&2
        cat "${TMP_DIR}/recon-report.txt" >&2
        exit 1
    }
    grep -Fq 'VERDICT: DEGRADED' "${TMP_DIR}/recon-report.txt" || {
        echo "FAIL: recon tool did not produce expected DEGRADED verdict" >&2
        cat "${TMP_DIR}/recon-report.txt" >&2
        exit 1
    }
fi

echo "PASS: removable-media image safety contract"
