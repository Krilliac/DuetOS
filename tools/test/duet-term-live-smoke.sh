#!/usr/bin/env bash
#
# duet-term-live-smoke.sh -- live proof of the ring-3 terminal emulator
# (userland/native-apps/duet-term, wiki/tooling/Native-Apps.md).
#
# The host tests cover the terminal core and the PTY handle route, and the
# boot smoke's `[pty-probe] PASS` covers a shell on a PTY without a window.
# This harness covers what neither can: the window, the keyboard and the
# shell together on a booted kernel.
#
# What it does:
#   1. Boots the desktop with autologin (tools/qemu/run.sh, headless).
#   2. Reaches an administrator kernel shell and starts the service, all on
#      the emulated PS/2 keyboard (QMP `sendkey`):
#        - `exit`: after boot the keyboard belongs to the console usershell
#          (the stdin-focus owner), which has no `svc` command; ending it
#          hands the keyboard back to the kernel shell.
#        - `login admin <one-time> <new>`: `svc start` is admin-only and an
#          autologin boot has no session. The one-time password is the one
#          this boot printed on serial; the new one is random and unused.
#        - `svc start duet-term`.
#      Requires `[duet-term] ready cols=... rows=... pts=...`.
#   3. Requires `[duet-term] first frame WxH` (the window accepted a
#      presented frame) and `[duet-term] shell prompt on screen` (the
#      shell's banner and prompt went PTY -> VT interpreter -> cell grid).
#   4. Types `echo duet-term-live` and Enter into the terminal window and
#      captures the framebuffer (PPM, plus PNG when the converter works).
#      The capture is for a person to look at; it is not graded.
#   5. Types `abc` with no Enter, presses Ctrl+C, then types `exit` and
#      Enter. Ctrl+C must reach the window (`[ui] ^C -> ring-3 window`)
#      and arrive at the shell as the byte 0x03, which cancels the pending
#      line; only then is the next line `exit` rather than `abcexit`. The
#      keystrokes can only end the shell if they went keyboard -> window
#      message -> key encoding -> PTY master -> shell stdin. Requires
#      `[duet-term] exit (shell exited)`.
#   6. Fails on any `[duet-term] FAIL`, kernel panic or crash banner.
#
# With DUET_TERM_START=none step 2 is skipped: use that for a kernel whose
# service manifest already autostarts duet-term.
#
# Usage:   tools/test/duet-term-live-smoke.sh [BUILD_DIR] [OUT_DIR]
# Env:     DUETOS_BOOT_TIMEOUT  seconds for the whole boot (default 300)
#          DUET_TERM_START      keyboard (default) | none
# Needs:   qemu-system-x86_64, grub-mkrescue + xorriso, python3.
# Exit:    0 PASS, 1 FAIL, 2 missing tool / build / boot never came up.
set -u
REPO="$(cd "$(dirname "$0")/../.." && pwd)"
source "${REPO}/tools/test/guest-log.sh"
BUILD_DIR="${1:-${DUETOS_BUILD_DIR:-${REPO}/build/x86_64-debug}}"
[[ -d "${BUILD_DIR}" ]] || { echo "[duet-term-live] missing build dir ${BUILD_DIR}"; exit 2; }
BUILD_DIR="$(cd "${BUILD_DIR}" && pwd)"
OUT_DIR="${2:-${BUILD_DIR}}"
TIMEOUT="${DUETOS_BOOT_TIMEOUT:-300}"
START_MODE="${DUET_TERM_START:-keyboard}"
TAG="[duet-term-live]"

for tool in qemu-system-x86_64 grub-mkrescue xorriso python3; do
    command -v "${tool}" >/dev/null 2>&1 || { echo "${TAG} missing tool: ${tool}"; exit 2; }
done
[[ -f "${BUILD_DIR}/duetos.iso" ]] || { echo "${TAG} missing ${BUILD_DIR}/duetos.iso"; exit 2; }
mkdir -p "${OUT_DIR}" || exit 2

WORK="$(mktemp -d)"
SERIAL="${OUT_DIR}/duet-term-live-serial.log"
QMP_SOCK="${WORK}/qmp.sock"
RUN_PID=""
cleanup()
{
    if [[ -n "${RUN_PID}" ]] && kill -0 "${RUN_PID}" 2>/dev/null; then
        qmp '{"execute":"quit"}' >/dev/null 2>&1
        sleep 1
        kill "${RUN_PID}" 2>/dev/null
        wait "${RUN_PID}" 2>/dev/null
    fi
    rm -rf "${WORK}"
}
trap cleanup EXIT

# qmp <json command>...: one connection, capabilities handshake, each command
# sent in order; prints each reply.
qmp()
{
    python3 - "${QMP_SOCK}" "$@" <<'PYEOF'
import json
import socket
import sys

sock_path, commands = sys.argv[1], sys.argv[2:]
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(10)
s.connect(sock_path)
reader = s.makefile("r")


def reply():
    # Skip asynchronous events; a reply carries "return" or "error".
    while True:
        line = reader.readline()
        if not line:
            sys.exit("qmp: connection closed")
        message = json.loads(line)
        if "return" in message or "error" in message:
            return message


reader.readline()  # greeting
s.sendall(b'{"execute":"qmp_capabilities"}\n')
reply()
for command in commands:
    s.sendall(command.encode() + b"\n")
    message = reply()
    if "error" in message:
        sys.exit("qmp: %s -> %s" % (command, message["error"]))
    print(json.dumps(message))
s.close()
PYEOF
}

# ps2_type <text>: one `sendkey` per character, then Enter. Characters are
# spaced out because the kernel drops a fast repeat of the same key as
# typematic noise. ps2_type_raw <text> is the same without the Enter.
ps2_type()
{
    ps2_type_raw "$1
"
}

ps2_type_raw()
{
    python3 - "${QMP_SOCK}" "$1" <<'PYEOF'
import json
import socket
import sys
import time

sock_path, text = sys.argv[1], sys.argv[2]
names = {" ": "spc", "-": "minus", ".": "dot", "/": "slash", "\n": "ret"}
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(10)
s.connect(sock_path)
reader = s.makefile("r")


def reply():
    while True:
        line = reader.readline()
        if not line:
            sys.exit("ps2_type: connection closed")
        message = json.loads(line)
        if "return" in message or "error" in message:
            return message


reader.readline()
s.sendall(b'{"execute":"qmp_capabilities"}\n')
reply()
for ch in text:
    if ch in names:
        key = names[ch]
    elif ch.isascii() and ch.isalnum() and not ch.isupper():
        key = ch
    else:
        sys.exit("ps2_type: no key for %r" % ch)
    command = {"execute": "human-monitor-command", "arguments": {"command-line": "sendkey %s 80" % key}}
    s.sendall(json.dumps(command).encode() + b"\n")
    message = reply()
    if "error" in message:
        sys.exit("ps2_type: %s" % message["error"])
    time.sleep(0.25)
s.close()
PYEOF
}

# ps2_chord <qemu key combo>: one `sendkey` of a chord such as ctrl-c.
ps2_chord()
{
    qmp "{\"execute\":\"human-monitor-command\",\"arguments\":{\"command-line\":\"sendkey $1 80\"}}" >/dev/null
}

# wait_for <fixed string> <seconds> [extended regex]: 0 once the string (or,
# when given, the regex instead) is in the serial log.
wait_for()
{
    local left="$2"
    local mode="-F" pattern="$1"
    if [[ -n "${3:-}" ]]; then
        mode="-E"
        pattern="$3"
    fi
    while (( left > 0 )); do
        if grep -aq "${mode}" -- "${pattern}" "${SERIAL}" 2>/dev/null; then
            return 0
        fi
        if ! kill -0 "${RUN_PID}" 2>/dev/null; then
            # One last look: the line may have landed as QEMU exited.
            grep -aq "${mode}" -- "${pattern}" "${SERIAL}" 2>/dev/null
            return $?
        fi
        sleep 1
        left=$(( left - 1 ))
    done
    return 1
}

fail()
{
    echo "${TAG} FAIL: $1"
    echo "${TAG} duet-term lines in the serial log:"
    grep -aF -- '[duet-term]' "${SERIAL}" 2>/dev/null | tail -20
    echo "${TAG} last serial lines:"
    tail -15 "${SERIAL}" 2>/dev/null | tr -d '\r' | cut -c1-200
    exit 1
}

rm -f "${SERIAL}"
DUETOS_PRESET="$(basename "${BUILD_DIR}")" DUETOS_AUTOLOGIN=1 DUETOS_TIMEOUT="${TIMEOUT}" \
    DUETOS_QMP_SOCK="${QMP_SOCK}" "${REPO}/tools/qemu/run.sh" > "${SERIAL}" 2>&1 < /dev/null &
RUN_PID=$!

if ! wait_for "bringup-complete" "${TIMEOUT}"; then
    echo "${TAG} the boot never reached bringup-complete within ${TIMEOUT} s"
    tail -15 "${SERIAL}" 2>/dev/null | tr -d '\r' | cut -c1-200
    exit 2
fi
# Let the desktop settle: late boot tasks still take the compositor lock.
sleep 8
[[ -S "${QMP_SOCK}" ]] || { echo "${TAG} no QMP socket at ${QMP_SOCK}"; exit 2; }

if [[ "${START_MODE}" == "keyboard" ]]; then
    ps2_type "exit" || fail "could not type exit into the console shell"
    # The console shell is /bin/usershell.elf; the ones started on a PTY are
    # named usershell.elf. Serial lines can interleave, so a missing marker
    # is only noted: the graded check is the `ready` line below.
    wait_for '[proc] destroy pid=' 30 '\[proc\] destroy pid=0x[0-9a-f]+ name="/bin/usershell\.elf"' \
        || echo "${TAG} note: no exit marker for the console usershell yet"
    sleep 2
    OTP="$(finished_lines "${SERIAL}" | grep -aF -- '[auth] first-boot admin one-time password: ' | tail -1 | tr -d '\r' \
        | sed -n 's/.*one-time password: \([a-z0-9]*\).*/\1/p')"
    [[ -n "${OTP}" ]] || fail "no first-boot admin one-time password on serial: cannot open an admin session"
    NEW_PW="$(python3 -c 'import secrets, string; print("".join(secrets.choice(string.ascii_lowercase + string.digits) for _ in range(12)))')"
    ps2_type "login admin ${OTP} ${NEW_PW}" || fail "could not type the admin login"
    sleep 3
    ps2_type "svc start duet-term" || fail "could not type the start command"
elif [[ "${START_MODE}" != "none" ]]; then
    echo "${TAG} unknown DUET_TERM_START=${START_MODE}"
    exit 2
fi

wait_for "[duet-term] ready cols=" 60 || fail "the terminal did not start"
wait_for "[duet-term] first frame " 30 || fail "no frame was presented to the window"
wait_for "[duet-term] shell prompt on screen" 60 || fail "the shell prompt never reached the terminal grid"

ps2_type "echo duet-term-live" || fail "could not type into the terminal"
sleep 2
if qmp "{\"execute\":\"screendump\",\"arguments\":{\"filename\":\"${OUT_DIR}/duet-term-live.ppm\"}}" >/dev/null; then
    python3 "${REPO}/tools/qemu/ppm-to-png.py" "${OUT_DIR}/duet-term-live.ppm" "${OUT_DIR}/duet-term-live.png" \
        >/dev/null 2>&1 || echo "${TAG} note: PNG conversion failed; the PPM is kept"
    echo "${TAG} framebuffer capture: ${OUT_DIR}/duet-term-live.ppm"
else
    echo "${TAG} note: screendump failed (not graded)"
fi

# A pending line, cancelled by Ctrl+C. Without the cancel the shell reads
# `abcexit`, reports an unknown command and keeps running.
ps2_type_raw "abc" || fail "could not type the pending line"
ps2_chord "ctrl-c" || fail "could not send Ctrl+C"
wait_for "[ui] ^C -> ring-3 window" 15 || fail "Ctrl+C was not routed to the terminal window"
sleep 1
ps2_type "exit" || fail "could not type exit"
wait_for "[duet-term] exit (shell exited)" 60 \
    || fail "Ctrl+C then exit did not end the shell: Ctrl+C never reached it as 0x03, or the keyboard path is broken"

if grep -aqF -- '[duet-term] FAIL' "${SERIAL}"; then
    fail "the terminal reported a failure"
fi
if grep -aqE 'PANIC|DUETOS CRASH|triple fault' "${SERIAL}"; then
    fail "the kernel crashed during the session"
fi

echo "${TAG} PASS (start + first frame + prompt on grid + Ctrl+C cancelled a line + typed exit ended the shell)"
grep -aF -- '[duet-term]' "${SERIAL}" | tr -d '\r' | cut -c1-160
exit 0
