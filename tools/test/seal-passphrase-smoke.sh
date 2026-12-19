#!/usr/bin/env bash
#
# seal-passphrase-smoke.sh — live proof of the sealed auth store's no-TPM
# path (sealing slice 4, wiki/security/Sealing.md): provision under a boot
# passphrase, reboot, unlock with it, and stay RAM-only without it.
#
# QEMU has no TPM here (no swtpm), so this is the passphrase path; the TPM
# path (PolicyPCR seal + NV rollback counter) is covered by the host tests
# (tests/host/test_seal_key_s4.cpp) only.
#
# What it does (one NVMe disk built by make-gpt-image.py; the kernel's legacy
# migration adopts its FAT32 volume as the system volume and records it):
#   A. boot with `sealpass=set`: answer "[seal] new boot passphrase: " and
#      "[seal] repeat boot passphrase: " on COM1; expect
#      "[seal] auth store created from the current accounts". Then check the
#      disk from the host: SEALKEY.DAT is 968 bytes, AUTH.DUE exists, and the
#      passphrase is in neither the disk image nor the serial log.
#   B. reboot (same disk, no sealpass): answer one wrong passphrase, then the
#      right one; expect exactly two "[seal] boot passphrase: " prompts and
#      "[seal] auth store unlocked and restored".
#   C. reboot and answer nothing: the 60 s prompt times out and the store is
#      locked for this boot ("[seal] auth/RBAC stores locked: ... RAM-only"), files
#      kept byte-identical.
#   D. reboot and type the passphrase on the emulated i8042 (PS/2) keyboard
#      through the QEMU monitor (`sendkey`, Shift for capitals), COM1 idle:
#      one prompt, "[seal] auth store unlocked and restored". Proves the
#      keyboard half of the console answers at that boot stage (the same
#      ReadSecretLine reads the Local-only REPROVISION confirmation, which
#      needs a TPM counter and so is host-tested only:
#      tests/host/test_seal_console_sc.cpp).
#
# Usage:   tools/test/seal-passphrase-smoke.sh [BUILD_DIR]
# Env:     DUETOS_BOOT_TIMEOUT  seconds per boot phase (default 600)
#          DUETOS_KEEP_WORK=1   keep the work dir (disk image, serial logs)
# Needs:   qemu-system-x86_64, OVMF, grub-mkrescue + xorriso, sgdisk, mtools.
# Exit:    0 PASS, 1 FAIL, 2 missing tool / build.
set -u
REPO="$(cd "$(dirname "$0")/../.." && pwd)"
BUILD_DIR="${1:-${DUETOS_BUILD_DIR:-${REPO}/build/x86_64-debug}}"
BUILD_DIR="$(cd "${BUILD_DIR}" && pwd)"
KERNEL="${BUILD_DIR}/kernel/duetos-kernel.elf"
TIMEOUT="${DUETOS_BOOT_TIMEOUT:-600}"
OVMF_CODE="${DUETOS_OVMF_CODE:-/usr/share/OVMF/OVMF_CODE_4M.fd}"
OVMF_VARS="${DUETOS_OVMF_VARS:-/usr/share/OVMF/OVMF_VARS_4M.fd}"
TAG="[seal-passphrase]"
PASS="s4-Smoke-pass"
WRONG="not-the-pass"

for tool in qemu-system-x86_64 grub-mkrescue xorriso sgdisk mdir mtype python3; do
    command -v "${tool}" >/dev/null 2>&1 || { echo "${TAG} missing tool: ${tool}"; exit 2; }
done
[[ -f "${OVMF_CODE}" && -f "${OVMF_VARS}" ]] || { echo "${TAG} missing OVMF"; exit 2; }
[[ -f "${KERNEL}" ]] || { echo "${TAG} missing ${KERNEL}"; exit 2; }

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
fail()
{
    echo "${TAG} FAIL: $*"
    DUETOS_KEEP_WORK=1
    exit 1
}

ACCEL="tcg"
[[ -r /dev/kvm && -w /dev/kvm ]] && ACCEL="kvm:tcg"
DISK="${WORK}/disk.img"
python3 "${REPO}/tools/qemu/make-gpt-image.py" "${DISK}" >/dev/null || { echo "${TAG} make-gpt-image failed"; exit 2; }

# make_iso <name> <extra cmdline>
make_iso()
{
    local stage="${WORK}/iso-$1"
    mkdir -p "${stage}/boot/grub"
    cp "${KERNEL}" "${stage}/boot/duetos-kernel.elf"
    cat > "${stage}/boot/grub/grub.cfg" <<CFG
set timeout=0
menuentry "DuetOS seal smoke" {
    multiboot2 /boot/duetos-kernel.elf boot=tty autologin=1 $2
    # GRUB 2.12 EFI heap headroom before boot; see boot/grub/grub.cfg.
    set duetos_heap_pad="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"; for duetos_heap_i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14; do set duetos_heap_pad="\${duetos_heap_pad}\${duetos_heap_pad}"; done; unset duetos_heap_pad; unset duetos_heap_i
    boot
}
CFG
    grub-mkrescue -o "${WORK}/$1.iso" "${stage}" >/dev/null 2>&1 || { echo "${TAG} grub-mkrescue failed"; exit 2; }
}
make_iso set "sealpass=set"
make_iso plain ""

# start_qemu <serial log> <iso>: COM1 on a pipe pair, output copied to the log.
start_qemu()
{
    rm -f "${WORK}/com1.in" "${WORK}/com1.out"
    mkfifo "${WORK}/com1.in" "${WORK}/com1.out"
    cp "${OVMF_VARS}" "${WORK}/vars.fd"
    qemu-system-x86_64 -machine "q35,accel=${ACCEL}" -cpu max -m 1G -smp 2 \
        -drive "if=pflash,format=raw,readonly=on,file=${OVMF_CODE}" \
        -drive "if=pflash,format=raw,file=${WORK}/vars.fd" \
        -drive "if=none,id=disk,format=raw,file=${DISK}" -device "nvme,drive=disk,serial=s4seal" \
        -chardev "pipe,id=com1,path=${WORK}/com1" -serial chardev:com1 \
        -display none -monitor "unix:${WORK}/mon.sock,server=on,wait=off" -no-reboot -no-shutdown \
        -drive "file=$2,media=cdrom,readonly=on,format=raw" -boot d \
        > "${WORK}/qemu.log" 2>&1 &
    QEMU_PID=$!
    cat "${WORK}/com1.out" > "$1" &
    READER_PID=$!
}

# count_in <file> <fixed string>
count_in()
{
    tr -d '\r' 2>/dev/null < "$1" | grep -aoF "$2" | wc -l
}

# wait_count <file> <fixed string> <min count> <seconds>
wait_count()
{
    local left="$4"
    while (( left > 0 )); do
        (( $(count_in "$1" "$2") >= $3 )) && return 0
        kill -0 "${QEMU_PID}" 2>/dev/null || return 1
        sleep 2
        left=$(( left - 2 ))
    done
    return 1
}

answer()
{
    printf '%s\r' "$1" > "${WORK}/com1.in"
}

# ps2_type <text>: type <text> + Enter on the guest's PS/2 keyboard via the
# QEMU monitor (letters, digits and '-' only; capitals with Shift).
ps2_type()
{
    python3 - "${WORK}/mon.sock" "$1" <<'PYEOF'
import socket, sys, time
path, text = sys.argv[1], sys.argv[2]
mon = socket.socket(socket.AF_UNIX)
mon.connect(path)
mon.settimeout(0.5)
def drain():
    try:
        while mon.recv(4096):
            pass
    except socket.timeout:
        pass
drain()
for ch in text:
    if ch.isupper():
        key = "shift-" + ch.lower()
    elif ch.isalnum():
        key = ch
    elif ch == "-":
        key = "minus"
    else:
        sys.exit("ps2_type: no key for %r" % ch)
    mon.sendall(("sendkey %s\n" % key).encode())
    time.sleep(0.2)
    drain()
mon.sendall(b"sendkey ret\n")
time.sleep(0.5)
drain()
mon.close()
PYEOF
}

# The FAT32 partition holding <file> (byte offset), or nothing.
fat_offset_of()
{
    local n first
    for n in 1 2 3 4; do
        first="$(sgdisk -i "${n}" "${DISK}" 2>/dev/null | sed -n 's/^First sector: \([0-9]*\).*/\1/p')"
        [[ -n "${first}" ]] || continue
        if mdir -i "${DISK}@@$(( first * 512 ))" "::/$1" >/dev/null 2>&1; then
            echo $(( first * 512 ))
            return
        fi
    done
}

# ---- A. provision under a boot passphrase ------------------------------------------
SA="${WORK}/boot-a.serial.log"
start_qemu "${SA}" "${WORK}/set.iso"
wait_count "${SA}" "[seal] new boot passphrase: " 1 "${TIMEOUT}" || fail "boot A never asked for a new passphrase"
answer "${PASS}"
wait_count "${SA}" "[seal] repeat boot passphrase: " 1 120 || fail "boot A never asked to repeat the passphrase"
answer "${PASS}"
wait_count "${SA}" "[seal] auth store created from the current accounts" 1 600 \
    || fail "boot A did not create the sealed store: $(tr -d '\r' < "${SA}" | grep -a '\[seal\]' | tail -3)"
echo "${TAG} boot A: provisioned under the boot passphrase"
wait_count "${SA}" "All subsystems online" 1 "${TIMEOUT}" || fail "boot A never finished bring-up"
sleep 5
stop_qemu

OFF="$(fat_offset_of SEALKEY.DAT)"
[[ -n "${OFF}" ]] || fail "no SEALKEY.DAT on any partition after boot A"
mtype -i "${DISK}@@${OFF}" ::/SEALKEY.DAT > "${WORK}/SEALKEY.DAT" 2>/dev/null
mtype -i "${DISK}@@${OFF}" ::/AUTH.DUE > "${WORK}/AUTH.DUE" 2>/dev/null
[[ "$(wc -c < "${WORK}/SEALKEY.DAT")" == "968" ]] || fail "SEALKEY.DAT is $(wc -c < "${WORK}/SEALKEY.DAT") bytes, not 968"
[[ "$(head -c 8 "${WORK}/SEALKEY.DAT")" == "DUETSEAL" ]] || fail "SEALKEY.DAT has no DUETSEAL magic"
[[ "$(head -c 8 "${WORK}/AUTH.DUE")" == "DUETAUTH" ]] || fail "AUTH.DUE missing or has no DUETAUTH magic"
mdir -i "${DISK}@@${OFF}" ::/AUTH.DUE.tmp >/dev/null 2>&1 && fail "a staged AUTH.DUE.tmp was left behind"
grep -qaF "${PASS}" "${DISK}" && fail "the passphrase is on the disk in clear"
grep -qaF "${PASS}" "${SA}" && fail "the passphrase was echoed to serial"
echo "${TAG} disk: SEALKEY.DAT 968 B + AUTH.DUE present; passphrase on neither disk nor serial"

# ---- B. reboot, one wrong answer, then the right one ---------------------------------
SB="${WORK}/boot-b.serial.log"
start_qemu "${SB}" "${WORK}/plain.iso"
wait_count "${SB}" "[seal] boot passphrase: " 1 "${TIMEOUT}" || fail "boot B never asked for the boot passphrase"
answer "${WRONG}"
wait_count "${SB}" "[seal] boot passphrase: " 2 300 || fail "boot B did not ask again after a wrong passphrase"
answer "${PASS}"
wait_count "${SB}" "[seal] auth store unlocked and restored" 1 600 \
    || fail "boot B did not restore: $(tr -d '\r' < "${SB}" | grep -a '\[seal\]' | tail -3)"
(( $(count_in "${SB}" "[seal] boot passphrase: ") == 2 )) || fail "boot B prompted more than twice"
grep -qaF "${PASS}" "${SB}" && fail "the passphrase was echoed to serial on boot B"
grep -qaF "${WRONG}" "${SB}" && fail "the wrong passphrase was echoed to serial on boot B"
echo "${TAG} boot B: wrong passphrase refused, right one restored the store"
wait_count "${SB}" "All subsystems online" 1 "${TIMEOUT}" || fail "boot B never finished bring-up"
sleep 5
stop_qemu
mtype -i "${DISK}@@${OFF}" ::/SEALKEY.DAT > "${WORK}/SEALKEY.B" 2>/dev/null
mtype -i "${DISK}@@${OFF}" ::/AUTH.DUE > "${WORK}/AUTH.B" 2>/dev/null

# ---- C. reboot, no answer: locked, RAM-only, files kept --------------------------------
SC="${WORK}/boot-c.serial.log"
start_qemu "${SC}" "${WORK}/plain.iso"
wait_count "${SC}" "[seal] boot passphrase: " 1 "${TIMEOUT}" || fail "boot C never asked for the boot passphrase"
wait_count "${SC}" "[seal] auth/RBAC stores locked: " 1 180 || fail "boot C did not lock the store after the prompt timed out"
tr -d '\r' < "${SC}" | grep -aq "auth store unlocked and restored" && fail "boot C restored without a passphrase"
wait_count "${SC}" "All subsystems online" 1 "${TIMEOUT}" || fail "boot C never finished bring-up"
sleep 5
stop_qemu
mtype -i "${DISK}@@${OFF}" ::/SEALKEY.DAT > "${WORK}/SEALKEY.C" 2>/dev/null
mtype -i "${DISK}@@${OFF}" ::/AUTH.DUE > "${WORK}/AUTH.C" 2>/dev/null
cmp -s "${WORK}/SEALKEY.B" "${WORK}/SEALKEY.C" || fail "boot C changed SEALKEY.DAT"
cmp -s "${WORK}/AUTH.B" "${WORK}/AUTH.C" || fail "boot C changed AUTH.DUE while locked"
echo "${TAG} boot C: no passphrase -> locked, RAM-only, files unchanged"

# ---- D. reboot, the passphrase typed on the PS/2 keyboard -----------------------------
SD="${WORK}/boot-d.serial.log"
start_qemu "${SD}" "${WORK}/plain.iso"
wait_count "${SD}" "[seal] boot passphrase: " 1 "${TIMEOUT}" || fail "boot D never asked for the boot passphrase"
ps2_type "${PASS}" || fail "boot D: could not type on the PS/2 keyboard through the QEMU monitor"
wait_count "${SD}" "[seal] auth store unlocked and restored" 1 300 \
    || fail "boot D: the PS/2 keyboard did not answer the prompt: $(tr -d '\r' < "${SD}" | grep -a '\[seal\]' | tail -3)"
(( $(count_in "${SD}" "[seal] boot passphrase: ") == 1 )) || fail "boot D prompted more than once"
grep -qaF "${PASS}" "${SD}" && fail "the passphrase was echoed to serial on boot D"
echo "${TAG} boot D: passphrase typed on the PS/2 keyboard restored the store"
wait_count "${SD}" "All subsystems online" 1 "${TIMEOUT}" || fail "boot D never finished bring-up"
sleep 5
stop_qemu
echo "${TAG} PASS"
exit 0
