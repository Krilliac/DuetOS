#!/usr/bin/env python3
"""chaos-syscall-driver.py - live syscall/API & resource abuse. Opens the
DuetOS terminal via the built-in Start menu (UTILITIES -> TERMINAL; no
Terminal desktop icon exists in the 2x2 Aurora/Classic icon grid) and issues
a storm of shell diag/stress commands with malformed and boundary args,
watching the serial log for panic/W^X/OOB markers. Pairs with the host
libFuzzer harness (fuzz-all.sh). Invoked:
chaos-syscall-driver.py <MON_SOCK> <SERIAL_LOG>.

Env:
  CHAOS_SECS      duration in seconds (default 60)
  CHAOS_MODE      "syscall" (default) or "resource" (memory/CPU/stress mix)
  CHAOS_SHOT_DIR  directory for screendumps (default /tmp)
  TERM_LAUNCH     "startmenu" (default) or "icon" (requires TERM_ICON_X/Y)

Payloads are aligned to the REAL shell verbs in kCommandSet[]
(kernel/shell/shell_dispatch.cpp): help/mem/ps/stress/cat/ls/kill/peek/
poke/peexec/loadtest/expr/memdump/vtop/top/leakcheck are all live builtins.
"""
import os
import socket
import sys
import time

SCRW, SCRH = 1024, 768

_HMP_SPECIAL_KEYS = {
    " ": "spc",
    "-": "minus",
    "_": "shift-minus",
    "=": "equal",
    "+": "shift-equal",
    "/": "slash",
    "?": "shift-slash",
    ".": "dot",
    ",": "comma",
    "\\": "backslash",
    ":": "shift-semicolon",
    ";": "semicolon",
    "'": "apostrophe",
    '"': "shift-apostrophe",
    "!": "shift-1",
}


def encode_hmp_key(ch):
    """Map one printable ASCII character to a valid QEMU HMP `sendkey` token."""
    if "a" <= ch <= "z" or "0" <= ch <= "9":
        return ch
    if "A" <= ch <= "Z":
        return f"shift-{ch.lower()}"
    if ch in _HMP_SPECIAL_KEYS:
        return _HMP_SPECIAL_KEYS[ch]
    raise ValueError(f"unsupported HMP key character: {ch!r}")


SYSCALL_PAYLOADS = [
    "help",
    "mem",
    "ps",
    "stress mem 1 999999",
    "stress cpu -1",
    "cat /../../etc",
    "ls ////",
    "kill 999999",
    "kill -1",
    "loadtest 0xffffffffffffffff",
    "peek 0",
    "poke 0 0",
    "expr 1 / 0",
    "memdump 0",
    "vtop 0",
    "peexec X:\\nope.exe",
    # Oversize path past MAX_PATH without starving the 60s HMP budget
    # (260 keys * 40ms ~= 10s; 4096 keys took ~164s and stalled the loop).
    "cat " + "A" * 260,
]

RESOURCE_PAYLOADS = [
    "mem",
    "ps",
    "top",
    "leakcheck",
    "stress mem 64 2",
    "stress cpu 2 4",
    "stress mem 1 999999",
    "loadtest 4096",
    "cat /" + "r" * 260,
    "ls /" + "a/" * 64,
    "mem",
]


def main():
    mon_p, slog = sys.argv[1], sys.argv[2]
    duration = float(os.environ.get("CHAOS_SECS", "60"))
    mode = os.environ.get("CHAOS_MODE", "syscall").strip().lower()
    shot_dir = os.environ.get("CHAOS_SHOT_DIR", "/tmp")
    term_launch = os.environ.get("TERM_LAUNCH", "startmenu").strip().lower()
    payloads = RESOURCE_PAYLOADS if mode == "resource" else SYSCALL_PAYLOADS

    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    connected = False
    for _ in range(200):
        try:
            s.connect(mon_p)
            connected = True
            break
        except (FileNotFoundError, ConnectionRefusedError):
            time.sleep(0.25)
    if not connected:
        print(f"FAIL: could not connect to QEMU monitor socket {mon_p}", file=sys.stderr, flush=True)
        return 2
    s.settimeout(0.1)
    time.sleep(0.5)

    def drain():
        try:
            while s.recv(65536):
                pass
        except Exception:
            pass

    def hmp(line):
        s.sendall((line + "\n").encode())
        time.sleep(0.04)
        drain()

    def key(name, n=1):
        for _ in range(n):
            hmp(f"sendkey {name}")
            time.sleep(0.09)

    def typestr(text, deadline):
        for ch in text:
            if time.time() >= deadline:
                return False
            hmp(f"sendkey {encode_hmp_key(ch)}")
        hmp("sendkey ret")
        return True

    cur = [SCRW // 2, SCRH // 2]

    def move_to(tx, ty):
        tx = max(0, min(SCRW - 1, tx))
        ty = max(0, min(SCRH - 1, ty))
        while cur[0] != tx or cur[1] != ty:
            dx = max(-40, min(40, tx - cur[0]))
            dy = max(-40, min(40, ty - cur[1]))
            hmp(f"mouse_move {dx} {dy}")
            cur[0] += dx
            cur[1] += dy
            time.sleep(0.006)

    def open_terminal():
        if term_launch == "icon" and "TERM_ICON_X" in os.environ and "TERM_ICON_Y" in os.environ:
            tx = int(os.environ["TERM_ICON_X"])
            ty = int(os.environ["TERM_ICON_Y"])
            move_to(tx, ty)
            hmp("mouse_button 1")
            time.sleep(0.05)
            hmp("mouse_button 0")
            time.sleep(0.12)
            hmp("mouse_button 1")
            time.sleep(0.05)
            hmp("mouse_button 0")
            time.sleep(1.4)
            return
        # Built-in Start menu (kernel/core/boot_tasks.cpp StartMenuRebuildAndOpen):
        # Root row 1 = UTILITIES, submenu row 2 = TERMINAL.
        key("ctrl-esc")
        time.sleep(0.4)
        key("down", 1)
        key("right")
        time.sleep(0.4)
        key("down", 2)
        key("ret")
        time.sleep(1.4)

    os.makedirs(shot_dir, exist_ok=True)
    drain()
    open_terminal()

    # Confirm the terminal actually opened before the storm (vision-gradable).
    drain()
    hmp(f"screendump {os.path.join(shot_dir, f'{mode}-term-open.ppm')}")
    time.sleep(0.5)

    end = time.time() + duration
    issued = 0
    while time.time() < end:
        if not typestr(payloads[issued % len(payloads)], end):
            break
        issued += 1
        time.sleep(0.2)
    drain()
    hmp(f"screendump {os.path.join(shot_dir, f'{mode}-term-end.ppm')}")
    time.sleep(0.5)
    print(f"chaos-syscall-driver mode={mode} issued={issued} payloads (log={slog})", flush=True)
    s.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
