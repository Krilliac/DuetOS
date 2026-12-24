#!/usr/bin/env bash
#
# bootslot-grubenv-smoke.sh — prove the real GRUB spends a pending A/B
# slot's tries from /boot/grub/grubenv and falls back to the active slot,
# even when the pending kernel dies before storage mounts (so the kernel
# itself never charges anything).
#
# What it does:
#   1. Dumps the ESP boot files the installer persists for "slot B just
#      installed over A" from the real generator (the host test binary in
#      W2K_GRUB_DUMP_DIR mode): grub.cfg (installer default-root variant),
#      grubenv (duetos_tries=3), duetos-slot.cfg. Test hook: appends
#      `bootslot_crash=before_storage` to slot B's multiboot2 line, so the
#      B kernel panics right before the FAT32 probe.
#   2. Builds a GPT disk with one DuetOS-owned FAT32 ESP (512 B clusters,
#      so the 1 KiB grubenv spans two clusters) holding a GRUB
#      x86_64-efi image at /EFI/BOOT/BOOTX64.EFI (prefix /boot/grub), the
#      kernel as both slot images, and those files.
#   3. Boots it under OVMF (NVMe) four times. Boots 1-3 must run slot B,
#      panic before storage, and leave grubenv at 2, 1, 0 (GRUB's save_env
#      ran before the kernel loaded). Boot 4 must run slot A, whose charge
#      folds GRUB's 0 in and rolls the install back: the record loses
#      `pending` and grubenv loses the counter.
#
# With DUETOS_BOOTSLOT_HANG=1 slot B hangs with interrupts off instead
# (`watchdog=1 watchdog_test=hang`), and each boot must end by itself: only the
# chipset watchdog can reset it. The kernel rewrites grub.cfg when it charges a
# try, so the hang is put back into slot B between boots. Takes about 6 minutes.
#
# Usage:   tools/test/bootslot-grubenv-smoke.sh [BUILD_DIR]
# Env:     DUETOS_BOOTSLOT_HOST_TEST  path to the test_w2k_boot_slot_accounting
#                                     binary (required; generates the files)
#          DUETOS_BOOT_TIMEOUT        seconds per boot before QEMU is stopped
#                                     (default 240)
#          DUETOS_KEEP_WORK=1         keep the work dir (disk image, logs)
# Needs:   qemu-system-x86_64, OVMF (/usr/share/OVMF/OVMF_CODE_4M.fd),
#          grub-mkimage + grub-efi-amd64-bin, sgdisk, mtools.
# Exit:    0 PASS, 1 FAIL, 2 missing tool.

set -u
REPO="$(cd "$(dirname "$0")/../.." && pwd)"
BUILD_DIR="${1:-${DUETOS_BUILD_DIR:-${REPO}/build/x86_64-debug}}"
BUILD_DIR="$(cd "${BUILD_DIR}" && pwd)"
KERNEL="${BUILD_DIR}/kernel/duetos-kernel.elf"
HOST_TEST="${DUETOS_BOOTSLOT_HOST_TEST:-}"
BOOT_TIMEOUT="${DUETOS_BOOT_TIMEOUT:-240}"
OVMF_CODE="${DUETOS_OVMF_CODE:-/usr/share/OVMF/OVMF_CODE_4M.fd}"
OVMF_VARS="${DUETOS_OVMF_VARS:-/usr/share/OVMF/OVMF_VARS_4M.fd}"
TAG="[bootslot-grubenv]"

for tool in qemu-system-x86_64 grub-mkimage sgdisk mformat mcopy mmd mtype; do
    command -v "${tool}" >/dev/null 2>&1 || { echo "${TAG} missing tool: ${tool}"; exit 2; }
done
[[ -f "${OVMF_CODE}" && -f "${OVMF_VARS}" ]] || { echo "${TAG} missing OVMF"; exit 2; }
[[ -x "${HOST_TEST}" ]] || { echo "${TAG} set DUETOS_BOOTSLOT_HOST_TEST to test_w2k_boot_slot_accounting"; exit 2; }
[[ -f "${KERNEL}" ]] || { echo "${TAG} missing ${KERNEL}"; exit 2; }

WORK="$(mktemp -d)"
QEMU_PID=""
cleanup()
{
    [[ -n "${QEMU_PID}" ]] && kill "${QEMU_PID}" 2>/dev/null
    if [[ "${DUETOS_KEEP_WORK:-0}" == "1" ]]; then
        echo "${TAG} work dir kept: ${WORK}"
    else
        rm -rf "${WORK}"
    fi
}
trap cleanup EXIT

# ---- 1. generated boot files + the pre-storage crash hook on slot B ---------
if ! W2K_GRUB_DUMP_DIR="${WORK}" "${HOST_TEST}"; then
    echo "${TAG} FAIL: generator dump failed"
    exit 1
fi
HOOK="bootslot_crash=before_storage"
[[ "${DUETOS_BOOTSLOT_HANG:-0}" == "1" ]] && HOOK="watchdog=1 watchdog_test=hang"
hook_slot_b() { sed -i "s|^\\(    multiboot2 /boot/duetos-kernel-b.elf slot=b\\)\$|\\1 ${HOOK}|" "${WORK}/grub.cfg"; }
hook_slot_b
grep -q "slot=b ${HOOK}" "${WORK}/grub.cfg" || { echo "${TAG} FAIL: hook not applied"; exit 1; }
grep -q "^duetos_tries=3$" "${WORK}/grubenv" || { echo "${TAG} FAIL: grubenv not at the budget"; exit 1; }

# ---- 2. GRUB EFI image + GPT/FAT32 ESP -----------------------------------------
# The image the installer stages (kernel/CMakeLists.txt DUETOS_GRUB_EFI) when
# the build made one; otherwise an equivalent one.
if [[ -s "${BUILD_DIR}/kernel/grub-efi/BOOTX64.EFI" ]]; then
    cp "${BUILD_DIR}/kernel/grub-efi/BOOTX64.EFI" "${WORK}/BOOTX64.EFI"
else
    grub-mkimage -O x86_64-efi -p /boot/grub -o "${WORK}/BOOTX64.EFI" \
        part_gpt fat normal configfile loadenv test echo multiboot2 search search_fs_file search_fs_uuid boot \
        all_video gfxterm || { echo "${TAG} grub-mkimage failed"; exit 2; }
fi
IMG="${WORK}/esp.img"
IMG_MB=512
truncate -s "${IMG_MB}M" "${IMG}"
sgdisk -o -n 1:2048:0 -t 1:EF00 "${IMG}" >/dev/null 2>&1
sgdisk -p "${IMG}" 2>/dev/null | grep -q "EF00" || { echo "${TAG} sgdisk failed"; exit 2; }
PART_SECTORS=$(( IMG_MB * 2048 - 34 - 2048 + 1 ))  # first usable 2048 .. last usable (total - 34)
ESP="${IMG}@@1048576"
# Serial CAFEBABE + label DUETOS: the kernel only adopts DuetOS-owned FAT
# volumes (fat32::kDuetOsVolumeId / kDuetOsVolumeLabel, as Fat32Format writes).
mformat -i "${ESP}" -F -T "${PART_SECTORS}" -h 1 -s 1 -c 1 -N CAFEBABE -v DUETOS :: || { echo "${TAG} mformat failed"; exit 2; }
mmd -i "${ESP}" ::/EFI ::/EFI/BOOT ::/boot ::/boot/grub
mcopy -i "${ESP}" "${WORK}/BOOTX64.EFI" ::/EFI/BOOT/BOOTX64.EFI
mcopy -i "${ESP}" "${KERNEL}" ::/boot/duetos-kernel-a.elf
mcopy -i "${ESP}" "${KERNEL}" ::/boot/duetos-kernel-b.elf
mcopy -i "${ESP}" "${WORK}/duetos-slot.cfg" ::/boot/duetos-slot.cfg
mcopy -i "${ESP}" "${WORK}/grub.cfg" ::/boot/grub/grub.cfg
mcopy -i "${ESP}" "${WORK}/grubenv" ::/boot/grub/grubenv

ACCEL="tcg"
[[ -r /dev/kvm && -w /dev/kvm ]] && ACCEL="kvm:tcg"

# boot N: run QEMU until `done_re` shows in the serial log or the timeout,
# then stop it. Echoes the kernel cmdline the boot used.
boot_once()
{
    local n="$1" done_re="$2"
    local serial="${WORK}/boot${n}.serial.log"
    cp "${OVMF_VARS}" "${WORK}/vars.fd"
    qemu-system-x86_64 -machine "q35,accel=${ACCEL}" -cpu max -m 1G -smp 2 \
        -drive "if=pflash,format=raw,readonly=on,file=${OVMF_CODE}" \
        -drive "if=pflash,format=raw,file=${WORK}/vars.fd" \
        -drive "if=none,id=esp,format=raw,file=${IMG}" -device "nvme,drive=esp,serial=w2kesp" \
        -serial "file:${serial}" -display none -monitor none -no-reboot -no-shutdown \
        > "${WORK}/boot${n}.qemu.log" 2>&1 &
    QEMU_PID=$!
    local waited=0
    while (( waited < BOOT_TIMEOUT )); do
        grep -qE "${done_re}" "${serial}" 2>/dev/null && break
        kill -0 "${QEMU_PID}" 2>/dev/null || break
        sleep 2
        waited=$(( waited + 2 ))
    done
    kill "${QEMU_PID}" 2>/dev/null
    wait "${QEMU_PID}" 2>/dev/null
    QEMU_PID=""
    tr -d '\r' < "${serial}" | sed -n 's/^.*\[boot\] cmdline: "\(.*\)"$/\1/p' | head -1
}

env_tries() { mtype -i "${ESP}" ::/boot/grub/grubenv 2>/dev/null | sed -n 's/^duetos_tries=//p'; }
env_size() { mdir -i "${ESP}" -b ::/boot/grub/grubenv >/dev/null 2>&1 && mtype -i "${ESP}" ::/boot/grub/grubenv | wc -c; }

# ---- 3a. watchdog mode: hangs of slot B, each ended by the chipset ----------
if [[ "${DUETOS_BOOTSLOT_HANG:-0}" == "1" ]]; then
    slots=""
    hangs=0
    for n in 1 2 3 4 5; do
        serial="${WORK}/hang${n}.serial.log"
        cp "${OVMF_VARS}" "${WORK}/vars.fd"
        qemu-system-x86_64 -machine "q35,accel=${ACCEL}" -cpu max -m 1G -smp 2 \
            -drive "if=pflash,format=raw,readonly=on,file=${OVMF_CODE}" \
            -drive "if=pflash,format=raw,file=${WORK}/vars.fd" \
            -drive "if=none,id=esp,format=raw,file=${IMG}" -device "nvme,drive=esp,serial=w2kesp" \
            -global ICH9-LPC.noreboot=false -no-reboot \
            -serial "file:${serial}" -display none -monitor none > "${WORK}/hang${n}.qemu.log" 2>&1 &
        QEMU_PID=$!
        waited=0
        while (( waited < BOOT_TIMEOUT )) && kill -0 "${QEMU_PID}" 2>/dev/null; do
            grep -q "boot-slot healthy" "${serial}" 2>/dev/null && break
            sleep 2
            waited=$(( waited + 2 ))
        done
        ended=reset
        kill "${QEMU_PID}" 2>/dev/null && ended=stopped
        wait "${QEMU_PID}" 2>/dev/null
        QEMU_PID=""
        slot="$(tr -d '\r' < "${serial}" | sed -n 's/^.*\[boot\] cmdline: ".*slot=\([ab]\).*"$/\1/p' | head -1)"
        slots="${slots}${slot}"
        echo "${TAG} hang boot ${n}: slot ${slot:-?}, ${ended} after ${waited}s, grubenv duetos_tries=$(mtype -i "${ESP}" ::/boot/grub/grubenv 2>/dev/null | sed -n 's/^duetos_tries=//p')"
        [[ "${ended}" == "reset" ]] && grep -q "\[watchdog\] test hang" "${serial}" || break
        hangs=$(( hangs + 1 ))
        mcopy -o -i "${ESP}" ::/boot/grub/grub.cfg "${WORK}/grub.cfg"
        hook_slot_b
        mcopy -o -i "${ESP}" "${WORK}/grub.cfg" ::/boot/grub/grub.cfg
    done
    active="$(mtype -i "${ESP}" ::/boot/duetos-slot.cfg 2>/dev/null | tr -d '\r' | sed -n 's/^active=//p')"
    if [[ "${slots}" == "bbba" && "${hangs}" == "3" && "${active}" == "a" ]] \
        && grep -q "boot-slot healthy" "${serial}"; then
        echo "${TAG} PASS: ${hangs} hangs of slot B, each reset by the watchdog, then slot A healthy"
        exit 0
    fi
    DUETOS_KEEP_WORK=1
    echo "${TAG} FAIL: slots booted='${slots}' hangs=${hangs} active='${active}'"
    exit 1
fi

# ---- 3. three pre-storage deaths of slot B, then the fallback to A --------------
fail=0
for n in 1 2 3; do
    cmdline="$(boot_once "${n}" "bootslot_crash=before_storage: forced crash")"
    want=$(( 3 - n ))
    got="$(env_tries)"
    if [[ "${cmdline}" == *"slot=b"* ]] && grep -q "bootslot_crash=before_storage: forced crash" "${WORK}/boot${n}.serial.log" \
        && [[ "${got}" == "${want}" ]] && [[ "$(env_size)" == "1024" ]]; then
        echo "${TAG} boot ${n}: slot B died before storage; grubenv duetos_tries=${got}"
    else
        echo "${TAG} FAIL boot ${n}: cmdline='${cmdline}' grubenv duetos_tries='${got}' (want ${want}) size=$(env_size)"
        fail=1
    fi
done

cmdline="$(boot_once 4 "boot-slot healthy")"
rec="$(mtype -i "${ESP}" ::/boot/duetos-slot.cfg 2>/dev/null | tr -d '\r')"
pending="$(printf '%s\n' "${rec}" | sed -n 's/^pending=//p')"
active="$(printf '%s\n' "${rec}" | sed -n 's/^active=//p')"
got="$(env_tries)"
if [[ "${cmdline}" == *"slot=a"* && "${cmdline}" != *"bootslot_crash"* && "${active}" == "a" && "${pending}" == "?" \
    && -z "${got}" && "$(env_size)" == "1024" ]]; then
    echo "${TAG} boot 4: GRUB fell back to slot A; install rolled back (pending=?), grubenv counter cleared"
else
    echo "${TAG} FAIL boot 4: cmdline='${cmdline}' active='${active}' pending='${pending}' grubenv duetos_tries='${got}'"
    fail=1
fi

if (( fail )); then
    DUETOS_KEEP_WORK=1
    echo "${TAG} FAIL"
    exit 1
fi
echo "${TAG} PASS"
exit 0
