#!/usr/bin/env bash
#
# sak-smoke.sh - live proof of the Secure Attention Key
# (wiki/security/RBAC-and-Elevation.md "Secure Attention Key"): Ctrl+Alt+Del
# typed on the emulated i8042 (PS/2) keyboard through the QEMU monitor raises
# the kernel's secure screen.
#
# What it does:
#   A. boot `boot=desktop autologin=1` (lab build; the gate is skipped and no
#      session is open): send ctrl-alt-delete until "[sak] secure screen up"
#      appears; Esc -> "[sak] secure screen dismissed"; ctrl-alt-delete again,
#      then L, which must do nothing (lock is offered only with a session
#      open), then Esc. Ctrl+Alt+K raises the login gate ("[ui] screen
#      locked"); with the gate up, ctrl-alt-delete -> "[sak] login gate
#      repainted" and no secure screen.
#   B. boot `boot=tty autologin=1`: ctrl-alt-delete -> "[sak] tty notice".
# Both boots must also print "[sak] selftest pass".
#
# Pixels, not only serial markers (boot A): a QEMU monitor screendump is taken
# at each step and the secure screen's two fill colours are counted. While the
# screen is up its background must cover most of the display and its title
# bar must be there; after each dismissal, and on the login gate, less than
# 1% of either may remain. "[sak] secure screen dismissed" is printed whether
# or not the desktop came back, so the markers alone cannot see a secure
# screen that stays on the display.
#
# Not covered here: the secure screen's lock choice with a session open (no
# test logs in through the gate; the key policy is host-tested and the lock
# body is the one Ctrl+Alt+K runs), the broker prompt moving onto the secure
# screen (tests/host/test_lg_broker_sak_prompt.cpp) and remote input being
# unable to raise the key (tests/host/test_lg_secure_attention.cpp).
#
# Usage:   tools/test/sak-smoke.sh [BUILD_DIR]
# Env:     DUETOS_BOOT_TIMEOUT  seconds per wait (default 300)
#          DUETOS_SAK_QEMU_DISPLAY  extra QEMU display-device arguments, for
#                               example "-vga virtio" (a scanout that only
#                               shows frames the kernel presented). Default:
#                               QEMU's standard VGA.
#          DUETOS_KEEP_WORK=1   keep the work dir (serial logs)
# Needs:   qemu-system-x86_64, OVMF, grub-mkrescue + xorriso, python3.
# Exit:    0 PASS, 1 FAIL, 2 missing tool / build.
set -u
REPO="$(cd "$(dirname "$0")/../.." && pwd)"
BUILD_DIR="${1:-${DUETOS_BUILD_DIR:-${REPO}/build/x86_64-debug}}"
[[ -d "${BUILD_DIR}" ]] || { echo "[sak-smoke] missing build dir ${BUILD_DIR}"; exit 2; }
BUILD_DIR="$(cd "${BUILD_DIR}" && pwd)"
KERNEL="${BUILD_DIR}/kernel/duetos-kernel.elf"
TIMEOUT="${DUETOS_BOOT_TIMEOUT:-300}"
OVMF_CODE="${DUETOS_OVMF_CODE:-/usr/share/OVMF/OVMF_CODE_4M.fd}"
OVMF_VARS="${DUETOS_OVMF_VARS:-/usr/share/OVMF/OVMF_VARS_4M.fd}"
TAG="[sak-smoke]"

for tool in qemu-system-x86_64 grub-mkrescue xorriso python3; do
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

# Word-split on purpose: zero or more QEMU arguments.
read -r -a DISPLAY_ARGS <<< "${DUETOS_SAK_QEMU_DISPLAY:-}"

ACCEL="tcg"
[[ -r /dev/kvm && -w /dev/kvm ]] && ACCEL="kvm:tcg"

# make_iso <name> <cmdline>
make_iso()
{
    local stage="${WORK}/iso-$1"
    mkdir -p "${stage}/boot/grub"
    cp "${KERNEL}" "${stage}/boot/duetos-kernel.elf"
    cat > "${stage}/boot/grub/grub.cfg" <<CFG
set timeout=0
insmod all_video
set gfxpayload=1024x768x32
menuentry "DuetOS SAK smoke" {
    multiboot2 /boot/duetos-kernel.elf $2
    # GRUB 2.12 EFI heap headroom before boot; see boot/grub/grub.cfg.
    set duetos_heap_pad="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"; for duetos_heap_i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14; do set duetos_heap_pad="\${duetos_heap_pad}\${duetos_heap_pad}"; done; unset duetos_heap_pad; unset duetos_heap_i
    boot
}
CFG
    grub-mkrescue -o "${WORK}/$1.iso" "${stage}" >/dev/null 2>&1 || { echo "${TAG} grub-mkrescue failed"; exit 2; }
}
make_iso desktop "boot=desktop autologin=1"
make_iso tty "boot=tty autologin=1"

# start_qemu <serial log> <iso>: COM1 on a pipe pair, output copied to the log.
start_qemu()
{
    rm -f "${WORK}/com1.in" "${WORK}/com1.out" "${WORK}/mon.sock"
    mkfifo "${WORK}/com1.in" "${WORK}/com1.out"
    cp "${OVMF_VARS}" "${WORK}/vars.fd"
    qemu-system-x86_64 -machine "q35,accel=${ACCEL}" -cpu max -m 1G -smp 2 \
        -drive "if=pflash,format=raw,readonly=on,file=${OVMF_CODE}" \
        -drive "if=pflash,format=raw,file=${WORK}/vars.fd" \
        -chardev "pipe,id=com1,path=${WORK}/com1" -serial chardev:com1 \
        "${DISPLAY_ARGS[@]}" \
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

# sendkey <qemu key spec>: one key or chord on the guest's PS/2 keyboard.
sendkey()
{
    python3 - "${WORK}/mon.sock" "$1" <<'PYEOF'
import socket, sys, time
mon = socket.socket(socket.AF_UNIX)
mon.connect(sys.argv[1])
mon.settimeout(0.5)
def drain():
    try:
        while mon.recv(4096):
            pass
    except socket.timeout:
        pass
drain()
mon.sendall(("sendkey %s\n" % sys.argv[2]).encode())
time.sleep(0.5)
drain()
mon.close()
PYEOF
}

# pixels <step>: screendump the guest display and count the secure screen's
# fill colours (kBg and kTitleBg in kernel/security/secure_attention.cpp).
# Sets PX_TOTAL, PX_BG and PX_TITLE; fails the run if no frame can be read.
pixels()
{
    local ppm="${WORK}/screen-$1.ppm" out=""
    rm -f "${ppm}"
    out="$(python3 - "${WORK}/mon.sock" "${ppm}" <<'PYEOF'
import os, socket, sys, time
sock, path = sys.argv[1], sys.argv[2]
mon = socket.socket(socket.AF_UNIX)
mon.connect(sock)
mon.settimeout(0.5)
def drain():
    try:
        while mon.recv(4096):
            pass
    except socket.timeout:
        pass
drain()
mon.sendall(("screendump %s\n" % path).encode())
size = -1
for _ in range(40):
    time.sleep(0.25)
    drain()
    now = os.path.getsize(path) if os.path.exists(path) else -1
    if now > 0 and now == size:
        break
    size = now
mon.close()
data = open(path, "rb").read()
# Binary PPM: "P6" width height maxval, one whitespace byte, then RGB triples.
fields, pos = [], 0
while len(fields) < 4:
    if pos >= len(data):
        sys.exit("truncated PPM header")
    while data[pos:pos + 1].isspace():
        pos += 1
    if data[pos:pos + 1] == b"#":
        pos = data.index(b"\n", pos) + 1
        continue
    end = pos
    while end < len(data) and not data[end:end + 1].isspace():
        end += 1
    fields.append(data[pos:end])
    pos = end
if fields[0] != b"P6" or fields[3] != b"255":
    sys.exit("not an 8-bit binary PPM")
width, height = int(fields[1]), int(fields[2])
body = data[pos + 1:pos + 1 + width * height * 3]
if width * height == 0 or len(body) != width * height * 3:
    sys.exit("short screendump")
def count(rgb):
    n, at = 0, body.find(rgb)
    while at >= 0:
        if at % 3 == 0:
            n += 1
            at = body.find(rgb, at + 3)
        else:
            at = body.find(rgb, at + 1)
    return n
print(width * height, count(bytes((0x10, 0x18, 0x20))), count(bytes((0x20, 0x34, 0x50))))
PYEOF
)" || fail "$1: no screendump (${out})"
    read -r PX_TOTAL PX_BG PX_TITLE <<< "${out}"
    [[ "${PX_TOTAL:-0}" -gt 0 ]] || fail "$1: empty screendump"
    echo "${TAG} pixels $1: total=${PX_TOTAL} secure-bg=${PX_BG} secure-title=${PX_TITLE}"
}

# expect_secure_screen <step>: the secure screen is what the display shows.
# Records the counts the later "gone" checks are measured against.
UP_BG=0
UP_TITLE=0
expect_secure_screen()
{
    # Up to five looks, 1 s apart: a screendump can land in the middle of a
    # repaint that writes the live framebuffer directly (background filled,
    # title bar not yet drawn). A composed frame never shows that.
    local try
    for try in 1 2 3 4 5; do
        sleep 1
        pixels "$1-try${try}"
        (( PX_BG * 2 > PX_TOTAL && PX_TITLE >= 1000 )) && break
    done
    (( PX_BG * 2 > PX_TOTAL )) || fail "$1: the secure screen is not on the display (background ${PX_BG} of ${PX_TOTAL} px)"
    (( PX_TITLE >= 1000 )) || fail "$1: the secure screen's title bar is not on the display (${PX_TITLE} px)"
    UP_BG="${PX_BG}"
    UP_TITLE="${PX_TITLE}"
}

# expect_no_secure_screen <step>: nothing of the secure screen is left on the
# display. Checked twice, 3 s apart, so a later compose cannot hide a miss.
expect_no_secure_screen()
{
    (( UP_BG > 0 && UP_TITLE > 0 )) || fail "$1: no secure-screen baseline was recorded"
    local pass
    for pass in a b; do
        sleep 3
        pixels "$1-${pass}"
        (( PX_TITLE * 100 < UP_TITLE )) || fail "$1: ${PX_TITLE} px of the secure screen's title bar are still on the display (${UP_TITLE} while it was up)"
        (( PX_BG * 100 < UP_BG )) || fail "$1: ${PX_BG} px of the secure screen's background are still on the display (${UP_BG} while it was up)"
    done
}

# sak_until <file> <fixed string> <min count> <seconds>: send Ctrl+Alt+Del
# every 6 s until the marker count is reached (the keyboard reader starts
# some time after the boot self-tests; there is no single "ready" line).
sak_until()
{
    local left="$4"
    while (( left > 0 )); do
        sendkey ctrl-alt-delete
        wait_count "$1" "$2" "$3" 6 && return 0
        kill -0 "${QEMU_PID}" 2>/dev/null || return 1
        left=$(( left - 6 ))
    done
    return 1
}

# --- A: desktop -------------------------------------------------------------
LOG_A="${WORK}/serial-desktop.log"
start_qemu "${LOG_A}" "${WORK}/desktop.iso"
wait_count "${LOG_A}" "[sak] selftest pass" 1 "${TIMEOUT}" || fail "A: no '[sak] selftest pass'"
wait_count "${LOG_A}" "[hid-kbd] selftest pass" 1 "${TIMEOUT}" || fail "A: no '[hid-kbd] selftest pass'"
sak_until "${LOG_A}" "[sak] secure screen up pending=0" 1 "${TIMEOUT}" || fail "A: Ctrl+Alt+Del did not raise the secure screen"
expect_secure_screen "A-up1"
sendkey esc
wait_count "${LOG_A}" "[sak] secure screen dismissed" 1 30 || fail "A: Esc did not dismiss the secure screen"
expect_no_secure_screen "A-dismissed1"
UP_BEFORE="$(count_in "${LOG_A}" "[sak] secure screen up")"
sendkey ctrl-alt-delete
wait_count "${LOG_A}" "[sak] secure screen up" $(( UP_BEFORE + 1 )) 30 || fail "A: second Ctrl+Alt+Del did not raise the secure screen"
expect_secure_screen "A-up2"
sendkey l
sleep 4
(( $(count_in "${LOG_A}" "[sak] lock requested") == 0 )) || fail "A: L locked with no session open"
sendkey esc
wait_count "${LOG_A}" "[sak] secure screen dismissed" 2 30 || fail "A: second Esc did not dismiss the secure screen"
expect_no_secure_screen "A-dismissed2"
sendkey ctrl-alt-k
wait_count "${LOG_A}" "[ui] screen locked" 1 30 || fail "A: Ctrl+Alt+K did not raise the login gate"
UP_BEFORE="$(count_in "${LOG_A}" "[sak] secure screen up")"
sendkey ctrl-alt-delete
wait_count "${LOG_A}" "[sak] login gate repainted" 1 30 || fail "A: Ctrl+Alt+Del did not repaint the login gate"
(( $(count_in "${LOG_A}" "[sak] secure screen up") == UP_BEFORE )) || fail "A: secure screen raised over the login gate"
expect_no_secure_screen "A-gate"
echo "${TAG} A desktop: up=$(count_in "${LOG_A}" "[sak] secure screen up") dismissed=$(count_in "${LOG_A}" "[sak] secure screen dismissed") lock=$(count_in "${LOG_A}" "[sak] lock requested") gate=$(count_in "${LOG_A}" "[sak] login gate repainted")"
stop_qemu

# --- B: tty -----------------------------------------------------------------
LOG_B="${WORK}/serial-tty.log"
start_qemu "${LOG_B}" "${WORK}/tty.iso"
wait_count "${LOG_B}" "[sak] selftest pass" 1 "${TIMEOUT}" || fail "B: no '[sak] selftest pass'"
sak_until "${LOG_B}" "[sak] tty notice pending=0" 1 "${TIMEOUT}" || fail "B: Ctrl+Alt+Del printed no TTY notice"
(( $(count_in "${LOG_B}" "[sak] secure screen up") == 0 )) || fail "B: secure screen raised in TTY mode"
echo "${TAG} B tty: notice=$(count_in "${LOG_B}" "[sak] tty notice pending=0")"
stop_qemu

echo "${TAG} PASS"
exit 0
