#!/usr/bin/env bash
#
# installer-uefi-boot-smoke.sh — prove a UEFI disk install boots: the
# installer stages GRUB (not the experimental boot/uefi loader) as the ESP's
# /EFI/BOOT/BOOTX64.EFI, and GRUB reads the generated grub.cfg and reaches
# the kernel through Multiboot2 with the install ISO removed.
#
# What it does:
#   1. Builds a one-entry install ISO (grub-mkrescue) that boots the kernel
#      with `boot=tty autologin=1`, and a blank sparse 20 GiB NVMe disk. The
#      size matters: above 8 GiB Fat32Format picks clusters over 4 KiB, which
#      the driver once refused to mount after the disk was already formatted.
#   2. Boot 1 (OVMF, ISO + blank disk): waits for the shell, logs in as
#      admin with the first-boot one-time password the kernel prints on
#      serial (`login admin <one-time> <new>`; install is admin-gated; the
#      Production block write guard stays on: the installer's scoped install
#      grant authorizes only its own PMBR / GPT writes), reads
#      the blank disk's block handle from the boot log and types
#      `install <handle> INSTALL` on COM1 (the serial input pump drives the
#      shell). Waits for the installer's `fs/installer : Install: complete`
#      log line with the install record (/SYSVOL.DAT) on the new ESP, then
#      stops QEMU.
#   3. Checks the disk from the host: GPT ESP present; /EFI/BOOT/BOOTX64.EFI
#      is a GRUB image; grub.cfg and the 1024-byte grubenv exist.
#   4. Boot 2 (OVMF, disk only, fresh NVRAM): firmware loads BOOTX64.EFI
#      from the disk, GRUB boots an entry of the generated grub.cfg, and the
#      kernel must come up ("[boot] cmdline:" + a boot-slot line or the
#      bring-up tail).
#
# Failure detection: the install is complete only on the installer's own
# `fs/installer : Install: complete` log line; a fatal `fs/installer : Install:
# ... failed` Error line (or the shell's `install: failed`) fails the run at once.
# A stage's own Error line (e.g. `fs/installer : StageBootArtifacts: ESP
# boot-skeleton write failed`) does not match by itself; Install() follows it
# with its own `Install: ESP boot-artifact staging failed`, which does.
# The non-fatal Warn lines ending `(continuing)` (sentinel writes) do NOT fail
# it: the installer carries on and still completes.
#
# The kernel must embed its own image for the installer to stage
# (DUETOS_INSTALLER_KERNEL_EMBED=ON); the script refuses another build.
#
# Usage:   tools/test/installer-uefi-boot-smoke.sh [BUILD_DIR]
# Env:     DUETOS_BOOT_TIMEOUT  seconds per boot phase (default 420)
#          DUETOS_INSTALL_TIMEOUT  seconds for the install itself (default 3600)
#          DUETOS_INSTALL_DISK_SIZE  size of the blank disk (default 20G, sparse)
#          DUETOS_KEEP_WORK=1   keep the work dir (disk image, logs)
# Needs:   qemu-system-x86_64, OVMF, grub-mkrescue + xorriso, sgdisk, mtools.
# Exit:    0 PASS, 1 FAIL, 2 missing tool / wrong build.

set -u
REPO="$(cd "$(dirname "$0")/../.." && pwd)"
source "${REPO}/tools/test/guest-log.sh"
BUILD_DIR="${1:-${DUETOS_BUILD_DIR:-${REPO}/build/x86_64-debug}}"
BUILD_DIR="$(cd "${BUILD_DIR}" && pwd)"
KERNEL="${BUILD_DIR}/kernel/duetos-kernel.elf"
TIMEOUT="${DUETOS_BOOT_TIMEOUT:-420}"
OVMF_CODE="${DUETOS_OVMF_CODE:-/usr/share/OVMF/OVMF_CODE_4M.fd}"
OVMF_VARS="${DUETOS_OVMF_VARS:-/usr/share/OVMF/OVMF_VARS_4M.fd}"
TAG="[installer-uefi]"

for tool in qemu-system-x86_64 grub-mkrescue xorriso sgdisk mdir mtype; do
    command -v "${tool}" >/dev/null 2>&1 || { echo "${TAG} missing tool: ${tool}"; exit 2; }
done
[[ -f "${OVMF_CODE}" && -f "${OVMF_VARS}" ]] || { echo "${TAG} missing OVMF"; exit 2; }
[[ -f "${KERNEL}" ]] || { echo "${TAG} missing ${KERNEL}"; exit 2; }
if ! grep -q "^DUETOS_INSTALLER_KERNEL_EMBED:BOOL=ON" "${BUILD_DIR}/CMakeCache.txt" 2>/dev/null; then
    echo "${TAG} ${BUILD_DIR} is not configured with -DDUETOS_INSTALLER_KERNEL_EMBED=ON"
    exit 2
fi

WORK="$(mktemp -d)"
QEMU_PID=""
READER_PID=""
stop_qemu()
{
    [[ -n "${QEMU_PID}" ]] && { kill "${QEMU_PID}" 2>/dev/null; wait "${QEMU_PID}" 2>/dev/null; }
    [[ -n "${READER_PID}" ]] && { kill "${READER_PID}" 2>/dev/null; wait "${READER_PID}" 2>/dev/null; }
    QEMU_PID=""
    READER_PID=""
}
cleanup()
{
    stop_qemu
    if [[ "${DUETOS_KEEP_WORK:-0}" == "1" ]]; then
        echo "${TAG} work dir kept: ${WORK}"
    else
        rm -rf "${WORK}"
    fi
}
trap cleanup EXIT

ACCEL="tcg"
[[ -r /dev/kvm && -w /dev/kvm ]] && ACCEL="kvm:tcg"
DISK="${WORK}/disk.img"
truncate -s "${DUETOS_INSTALL_DISK_SIZE:-20G}" "${DISK}"

# ---- 1. install ISO ---------------------------------------------------------------
mkdir -p "${WORK}/iso/boot/grub"
cp "${KERNEL}" "${WORK}/iso/boot/duetos-kernel.elf"
cat > "${WORK}/iso/boot/grub/grub.cfg" <<'CFG'
set timeout=0
menuentry "DuetOS installer smoke" {
    multiboot2 /boot/duetos-kernel.elf boot=tty autologin=1
    # GRUB 2.12 EFI heap headroom before boot; see boot/grub/grub.cfg.
    set duetos_heap_pad="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"; for duetos_heap_i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14; do set duetos_heap_pad="${duetos_heap_pad}${duetos_heap_pad}"; done; unset duetos_heap_pad; unset duetos_heap_i
    boot
}
CFG
grub-mkrescue -o "${WORK}/install.iso" "${WORK}/iso" >/dev/null 2>&1 || { echo "${TAG} grub-mkrescue failed"; exit 2; }

# Start QEMU with COM1 on a pipe pair (<base>.in / <base>.out); output is
# copied to <serial>. Extra args select the boot media.
start_qemu()
{
    local serial="$1"
    shift
    rm -f "${WORK}/com1.in" "${WORK}/com1.out"
    mkfifo "${WORK}/com1.in" "${WORK}/com1.out"
    cp "${OVMF_VARS}" "${WORK}/vars.fd"
    qemu-system-x86_64 -machine "q35,accel=${ACCEL}" -cpu max -m 3G -smp 2 \
        -drive "if=pflash,format=raw,readonly=on,file=${OVMF_CODE}" \
        -drive "if=pflash,format=raw,file=${WORK}/vars.fd" \
        -drive "if=none,id=disk,format=raw,file=${DISK}" -device "nvme,drive=disk,serial=w2kinst" \
        -chardev "pipe,id=com1,path=${WORK}/com1" -serial chardev:com1 \
        -display none -monitor none -no-reboot -no-shutdown "$@" \
        > "${WORK}/qemu.log" 2>&1 &
    QEMU_PID=$!
    cat "${WORK}/com1.out" > "${serial}" &
    READER_PID=$!
}

# wait_for <file> <regex> <seconds>: 0 when the regex shows up.
wait_for()
{
    local file="$1" re="$2" left="$3"
    while (( left > 0 )); do
        tr -d '\r' 2>/dev/null < "${file}" | grep -qaE "${re}" && return 0
        kill -0 "${QEMU_PID}" 2>/dev/null || return 1
        sleep 2
        left=$(( left - 2 ))
    done
    return 1
}

# ---- 2. boot 1: install --------------------------------------------------------------
S1="${WORK}/install.serial.log"
start_qemu "${S1}" -drive "file=${WORK}/install.iso,media=cdrom,readonly=on,format=raw" -boot d
if ! wait_for "${S1}" "All subsystems online" "${TIMEOUT}"; then
    echo "${TAG} FAIL: install boot never reached the shell"
    DUETOS_KEEP_WORK=1
    exit 1
fi
OTP="$(finished_lines "${S1}" | tr -d '\r' | sed -n 's/^.*\[auth\] first-boot admin one-time password: \([a-z0-9][a-z0-9]*\).*$/\1/p' | tail -1)"
[[ -n "${OTP}" ]] || { echo "${TAG} FAIL: no first-boot admin one-time password on serial"; DUETOS_KEEP_WORK=1; exit 1; }
# The boot self-tests open and close sessions too: wait for a NEW one.
sessions_before="$(tr -d '\r' < "${S1}" | grep -ac "auth : session begin")"
printf 'login admin %s %s\r' "${OTP}" "smoke-$(date +%s)-admin" > "${WORK}/com1.in"
left=120
while (( left > 0 )) && (( $(tr -d '\r' < "${S1}" | grep -ac "auth : session begin") <= sessions_before )); do
    sleep 2
    left=$(( left - 2 ))
done
if (( left <= 0 )); then
    echo "${TAG} FAIL: admin login did not open a session"
    DUETOS_KEEP_WORK=1
    exit 1
fi
echo "${TAG} logged in as admin"
HANDLE="$(finished_lines "${S1}" | tr -d '\r' | sed -n 's/^.*\[block\] registered name=nvme0n1 handle=0x0*\([0-9a-fA-F][0-9a-fA-F]*\) .*$/\1/p' | head -1)"
[[ -n "${HANDLE}" ]] || { echo "${TAG} FAIL: blank disk handle not in the boot log"; DUETOS_KEEP_WORK=1; exit 1; }
echo "${TAG} blank disk nvme0n1 handle=0x${HANDLE}; typing: install 0x${HANDLE} INSTALL"
printf "install 0x%s INSTALL\r" "${HANDLE}" > "${WORK}/com1.in"

# The ESP is GPT partition 1 (where the install record /SYSVOL.DAT lands).
esp_offset()
{
    local first
    first="$(sgdisk -i 1 "${DISK}" 2>/dev/null | sed -n 's/^First sector: \([0-9]*\).*/\1/p')"
    [[ -n "${first}" ]] && echo $(( first * 512 ))
}
installed=0
left="${DUETOS_INSTALL_TIMEOUT:-3600}" # stages the ~84 MB debug kernel on /system and the ESP; slow under TCG
while (( left > 0 )); do
    off="$(esp_offset)"
    # SYSVOL.DAT alone is not the finish line: the sysvol legacy migration can
    # write it as soon as the new volumes register, long before the installer
    # has staged the kernel and GRUB. The installer's own
    # atomic kernel log line `fs/installer : Install: complete` is; the shell's
    # `install: complete` can be split mid-word by interleaved COM1 log text.
    if tr -d '\r' < "${S1}" | grep -qa "fs/installer : Install: complete" \
        && [[ -n "${off}" ]] && mdir -i "${DISK}@@${off}" ::/SYSVOL.DAT >/dev/null 2>&1; then
        installed=1
        break
    fi
    # A log line from another task can split the shell's text mid-word on COM1
    # ("i[t=...]\nl: failed"), so also match the installer's own error line.
    # "(continuing)" lines are non-fatal Warns (sentinel writes); the install
    # still completes after them, so they must not count as a failure; an
    # unfinished line may yet end in one.
    if finished_lines "${S1}" | tr -d '\r' | grep -aE "(stall|nstall|install): failed|fs/installer : Install: .* failed" \
        | grep -qav "(continuing)"; then
        echo "${TAG} FAIL: the installer reported failure"
        break
    fi
    # mtools checks the FAT size against the cluster count; a volume it
    # rejects is malformed, not "not yet written".
    if [[ -n "${off}" ]] && mdir -i "${DISK}@@${off}" :: 2>&1 | grep -q "Too few sectors in FAT"; then
        echo "${TAG} FAIL: the installed ESP's FAT is too small for its cluster count (mtools rejects it)"
        break
    fi
    tr -d '\r' < "${S1}" | grep -qa "denied (non-admin): INSTALL" && break
    sleep 3
    left=$(( left - 3 ))
done
sleep 10 # let the final flush land before QEMU stops
stop_qemu
if (( ! installed )); then
    # Both halves of the finish line are checked above; name the one missing.
    if tr -d '\r' < "${S1}" | grep -qa "fs/installer : Install: complete"; then
        echo "${TAG} FAIL: the installer logged 'Install: complete' but /SYSVOL.DAT is not on the ESP (or no ESP partition was found)"
    else
        echo "${TAG} FAIL: install did not complete (no 'fs/installer : Install: complete' line on COM1)"
    fi
    tr -d '\r' < "${S1}" | grep -aE "installer|denied" | tail -5
    DUETOS_KEEP_WORK=1
    exit 1
fi

# ---- 3. what the installer put on the ESP ----------------------------------------------
fail=0
OFF="$(esp_offset)"
ESP="${DISK}@@${OFF}"
mtype -i "${ESP}" ::/EFI/BOOT/BOOTX64.EFI > "${WORK}/BOOTX64.EFI" 2>/dev/null
if [[ "$(head -c 2 "${WORK}/BOOTX64.EFI")" == "MZ" ]] && grep -qa "multiboot2" "${WORK}/BOOTX64.EFI"; then
    echo "${TAG} ESP /EFI/BOOT/BOOTX64.EFI is the GRUB image ($(wc -c < "${WORK}/BOOTX64.EFI") bytes)"
else
    echo "${TAG} FAIL: ESP /EFI/BOOT/BOOTX64.EFI is not a GRUB x86_64-efi image"
    fail=1
fi
if mtype -i "${ESP}" ::/boot/grub/grub.cfg 2>/dev/null | grep -q "^menuentry \"DuetOS (slot a)\"" \
    && [[ "$(mtype -i "${ESP}" ::/boot/grub/grubenv 2>/dev/null | wc -c)" == "1024" ]]; then
    echo "${TAG} ESP carries the generated grub.cfg and a 1024-byte grubenv"
else
    echo "${TAG} FAIL: generated grub.cfg / grubenv missing on the ESP"
    fail=1
fi

# ---- 4. boot 2: disk only ---------------------------------------------------------------
S2="${WORK}/disk.serial.log"
start_qemu "${S2}"
booted=0
if wait_for "${S2}" "All subsystems online|boot-slot (attempt charged|healthy)" "${TIMEOUT}"; then
    booted=1
fi
sleep 2
stop_qemu
S2TXT="$(tr -d '\r' < "${S2}")"
cmdline="$(printf '%s\n' "${S2TXT}" | sed -n 's/^.*\[boot\] cmdline: "\(.*\)"$/\1/p' | head -1)"
if (( booted )) && printf '%s\n' "${S2TXT}" | grep -qa "BdsDxe: starting Boot.*NVMe" \
    && printf '%s\n' "${S2TXT}" | grep -qa "\[boot\] "; then
    echo "${TAG} disk boot: firmware -> ESP GRUB -> kernel up (cmdline='${cmdline}')"
else
    echo "${TAG} FAIL: the installed disk did not boot the kernel (cmdline='${cmdline}')"
    printf '%s\n' "${S2TXT}" | grep -aE "BdsDxe|error:|PANIC|panic" | head -8
    fail=1
fi

if (( fail )); then
    DUETOS_KEEP_WORK=1
    echo "${TAG} FAIL"
    exit 1
fi
echo "${TAG} PASS"
exit 0
