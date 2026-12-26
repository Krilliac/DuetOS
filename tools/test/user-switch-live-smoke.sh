#!/usr/bin/env bash
#
# user-switch-live-smoke.sh -- live proof that a user's programs end when
# another account signs in at the desktop, and that a lock keeps them
# (wiki/security/Auth-and-Login.md, "Programs at a user switch").
#
# The host tests cover the rules and the worker against a model of the
# scheduler. This covers the real scheduler, gate and process kill together.
#
# What it does, all on the emulated PS/2 keyboard:
#   1. Boots the desktop with autologin (tools/qemu/run.sh, headless), ends the
#      console usershell (`exit`), signs in as admin with this boot's one-time
#      password and adds the account "bob".
#   2. `peexec /bin/windowed_hello.exe`: a program with a window that, after
#      its last line, sleeps 17 s without looking at its messages. So it does
#      not close when asked, and the kill has to come before it is through.
#   3. Ctrl+Alt+K, and bob's name and password at the gate. Up to the Enter no
#      program may have been asked to close.
#   4. Enter. Requires "[desktop-turn] user switch: program asked to close",
#      then "did not close in time and was ended", both for the program's pid,
#      then its destroy line.
#   5. Fails on a kernel panic or crash banner.
#
# Usage:   tools/test/user-switch-live-smoke.sh [BUILD_DIR] [OUT_DIR]
# Env:     DUETOS_BOOT_TIMEOUT  seconds for the whole run (default 300)
# Needs:   qemu-system-x86_64, grub-mkrescue + xorriso, python3.
# Exit:    0 PASS, 1 FAIL, 2 missing tool / build / boot never came up.
set -u
REPO="$(cd "$(dirname "$0")/../.." && pwd)"
BUILD_DIR="${1:-${DUETOS_BUILD_DIR:-${REPO}/build/x86_64-debug}}"
TAG="[user-switch-live]"
[[ -f "${BUILD_DIR}/duetos.iso" ]] || { echo "${TAG} missing ${BUILD_DIR}/duetos.iso"; exit 2; }
BUILD_DIR="$(cd "${BUILD_DIR}" && pwd)"
OUT_DIR="${2:-${BUILD_DIR}}"
for tool in qemu-system-x86_64 grub-mkrescue xorriso python3; do
    command -v "${tool}" >/dev/null 2>&1 || { echo "${TAG} missing tool: ${tool}"; exit 2; }
done
mkdir -p "${OUT_DIR}" || exit 2

WORK="$(mktemp -d)"
RUN_PID=""
cleanup()
{
    if [[ -n "${RUN_PID}" ]] && kill -0 "${RUN_PID}" 2>/dev/null; then
        kill "${RUN_PID}" 2>/dev/null
        wait "${RUN_PID}" 2>/dev/null
    fi
    rm -rf "${WORK}"
}
trap cleanup EXIT

SERIAL="${OUT_DIR}/user-switch-live-serial.log"
rm -f "${SERIAL}"
DUETOS_PRESET="$(basename "${BUILD_DIR}")" DUETOS_AUTOLOGIN=1 DUETOS_TIMEOUT="${DUETOS_BOOT_TIMEOUT:-300}" \
    DUETOS_QMP_SOCK="${WORK}/qmp.sock" "${REPO}/tools/qemu/run.sh" > "${SERIAL}" 2>&1 < /dev/null &
RUN_PID=$!

python3 - "${WORK}/qmp.sock" "${SERIAL}" "${RUN_PID}" "${DUETOS_BOOT_TIMEOUT:-300}" "${TAG}" <<'PYEOF'
import json
import os
import re
import secrets
import socket
import string
import sys
import time

sock_path, serial, run_pid, boot_timeout, tag = sys.argv[1:]
KEYS = {" ": "spc", ".": "dot", "/": "slash", "_": "shift-minus", "\n": "ret", "\t": "tab"}
OTP = r"first-boot admin one-time password: ([a-z0-9]+)\s"
ASKED = r"user switch: program asked to close, pid[^\n]*?(0x[0-9a-f]+)"
ENDED = r"did not close in time and was ended, pid[^\n]*?(0x[0-9a-f]+)"


def log():
    with open(serial, "rb") as f:
        return f.read().decode("latin-1").replace("\r", "")


def stop(code, why):
    print("%s %s" % (tag, why))
    if code:
        print("\n".join(line[:200] for line in log().splitlines()[-15:]))
    sys.exit(code)


def wait(pattern, seconds, count=1):
    end = time.time() + seconds
    while True:
        found = re.findall(pattern, log())
        if len(found) >= count:
            return found
        try:
            os.kill(int(run_pid), 0)
        except OSError:
            return None
        if time.time() > end:
            return None
        time.sleep(1)


if not wait("bringup-complete", int(boot_timeout)):
    stop(2, "the boot never reached bringup-complete")
time.sleep(8)  # late boot tasks still take the compositor lock

qmp = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
qmp.settimeout(10)
qmp.connect(sock_path)
reader = qmp.makefile("r")


def command(message):
    qmp.sendall(json.dumps(message).encode() + b"\n")
    while True:  # skip asynchronous events
        reply = json.loads(reader.readline())
        if "error" in reply:
            stop(2, "qmp: %s" % reply["error"])
        if "return" in reply:
            return


reader.readline()  # greeting
command({"execute": "qmp_capabilities"})


def press(key):
    command({"execute": "human-monitor-command", "arguments": {"command-line": "sendkey %s 80" % key}})
    time.sleep(0.25)  # the kernel drops a fast repeat of the same key


def write(text):
    for ch in text:
        press(KEYS.get(ch, ch))


def password(length):
    return "".join(secrets.choice(string.ascii_lowercase + string.digits) for _ in range(length))


SHELL_BORN = r'\[proc\] create pid=0x[0-9a-f]+ name="/bin/usershell\.elf"'
SHELL_GONE = r'\[proc\] destroy pid=0x[0-9a-f]+ name="/bin/usershell\.elf"'
# The console usershell starts after bringup-complete, on a slow host half a
# minute later, and takes the keyboard. Keys typed before that go elsewhere.
if not wait(SHELL_BORN, 180):
    stop(2, "the console usershell never started")
for _ in range(6):
    time.sleep(5)
    write("exit\n")
    if wait(SHELL_GONE, 15):
        break
else:
    stop(1, "FAIL: the console usershell does not take `exit`")
time.sleep(2)
otp = re.findall(OTP, log())
if not otp:
    stop(1, "FAIL: no one-time password on serial")
sessions = len(re.findall("session begin", log()))  # the boot's own self-tests
write("login admin %s %s\n" % (otp[-1], password(12)))
if not wait("session begin", 90, sessions + 1):
    stop(1, "FAIL: admin could not sign in")
time.sleep(3)
bobs = password(6)  # short: it is typed while the program's time runs
write("useradd bob %s\n" % bobs)
time.sleep(15)  # the password's key derivation; the answer is on the screen only
SETTLED = r"\[ring3-windowed-hello\] (?:PASS|FAIL)"
CREATED = r'\[proc\] create pid=(0x[0-9a-f]+) name="[^"]*windowed_hello\.exe"'
ran, made = (len(re.findall(p, log())) for p in (SETTLED, CREATED))
write("peexec /bin/windowed_hello.exe\n")
if not wait(SETTLED, 90, ran + 1) or not wait(CREATED, 5, made + 1):
    stop(1, "FAIL: the program did not start")
pid = int(re.findall(CREATED, log())[-1], 16)
locks = len(re.findall(r"\[ui\] screen locked", log()))
press("ctrl-alt-k")
if not wait(r"\[ui\] screen locked", 30, locks + 1):
    stop(1, "FAIL: Ctrl+Alt+K did not lock")
write("bob\t%s" % bobs)
if re.search("user switch: program", log()):
    stop(1, "FAIL: a lock asked a program to close")
write("\n")
asked = wait(ASKED, 60)
if not asked or int(asked[0], 16) != pid:
    stop(1, "FAIL: pid 0x%x was not asked to close when bob signed in (asked: %s)" % (pid, asked))
ended = wait(ENDED, 60)
if not ended or int(ended[0], 16) != pid:
    stop(1, "FAIL: pid 0x%x was not ended (ended: %s)" % (pid, ended))
if not wait(r"\[proc\] destroy pid=0x0*%x name=" % pid, 30):
    stop(1, "FAIL: the ended program is still there")
if re.search(r'task blocked tid=0x[0-9a-f]+ name="desktop-turn"', log()):
    stop(1, "FAIL: the idle worker counts as a hung task")
if re.search("PANIC|DUETOS CRASH|triple fault", log()):
    stop(1, "FAIL: the kernel crashed")
stop(0, "PASS (a lock kept the program; bob's sign-in asked pid %s to close and ended it)" % ended[0])
PYEOF
