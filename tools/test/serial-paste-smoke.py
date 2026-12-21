#!/usr/bin/env python3
"""tools/test/serial-paste-smoke.py -- COM1 input arrives complete and promptly.

The serial console is the CI control channel. Boots the kernel to the
autologin desktop with COM1 on a unix socket, then

  1. pastes `echo <200 characters>` in one write and requires the shell to
     print all 200 characters back on a line of their own;
  2. types single characters on an idle line and measures how long each takes
     to come back, i.e. interrupt or poll, task wake-up and shell echo.

Prints `serial-paste: PASS|FAIL ... median echo N ms`. A shell that never
answers is a failure. With SERIAL_AFTER_S3=1 the machine first goes through one
S3 suspend and resume, which clears the UART and the interrupt routing.

Usage: python3 tools/test/serial-paste-smoke.py
Env:   DUETOS_PRESET (x86_64-debug), DUETOS_TIMEOUT (300 s),
       SERIAL_MAX_MEDIAN_MS (fail above this median, default 25),
       SERIAL_AFTER_S3 (0)
Exit:  0 pass, 1 fail, 2 missing prerequisite.
"""

import json
import os
import re
import shutil
import socket
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BUILD = ROOT / "build" / os.environ.get("DUETOS_PRESET", "x86_64-debug")
KERNEL = BUILD / "kernel" / "duetos-kernel.elf"
CODE = Path(os.environ.get("OVMF_CODE", "/usr/share/OVMF/OVMF_CODE_4M.fd"))
LIMIT = float(os.environ.get("DUETOS_TIMEOUT", "300"))
MAX_MEDIAN_MS = float(os.environ.get("SERIAL_MAX_MEDIAN_MS", "25"))
AFTER_S3 = os.environ.get("SERIAL_AFTER_S3", "0") == "1"
GRUB_CFG = """insmod all_video
set gfxmode=1024x768x32
set gfxpayload=keep
set timeout=0
set default=0
menuentry "DuetOS -- serial paste smoke" {
    multiboot2 /boot/duetos-kernel.elf boot=desktop autologin=1 @EXTRA@
    # GRUB 2.12 EFI heap headroom before boot; see boot/grub/grub.cfg.
    set duetos_heap_pad="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"; for duetos_heap_i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14; do set duetos_heap_pad="${duetos_heap_pad}${duetos_heap_pad}"; done; unset duetos_heap_pad; unset duetos_heap_i
    boot
}
"""


def qmp(path: Path, command: str) -> dict:
    """Run one QMP command on a fresh connection and return its result."""
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(10)
        sock.connect(str(path))
        stream = sock.makefile("rw")
        stream.readline()  # greeting
        reply: dict = {}
        for name in ("qmp_capabilities", command):
            stream.write(json.dumps({"execute": name}) + "\n")
            stream.flush()
            reply = json.loads(stream.readline())
            while "event" in reply:
                reply = json.loads(stream.readline())
        return reply.get("return", {})


class Console:
    def __init__(self, path: Path, log: Path) -> None:
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.connect(str(path))
        self.log = log.open("wb")
        self.text = b""

    def pump(self, seconds: float) -> bytes:
        self.sock.settimeout(max(seconds, 0.0005))
        try:
            data = self.sock.recv(65536)
        except (TimeoutError, socket.timeout):
            return b""
        self.log.write(data)
        self.text += data
        return data

    def wait(self, pattern: bytes, seconds: float, start: int = 0) -> bool:
        end = time.monotonic() + seconds
        while not re.search(pattern, self.text[start:]):
            if time.monotonic() > end:
                return False
            self.pump(0.2)
        return True


def run(work: Path) -> int:
    (work / "iso/boot/grub").mkdir(parents=True)
    shutil.copy(KERNEL, work / "iso/boot/duetos-kernel.elf")
    (work / "iso/boot/grub/grub.cfg").write_text(GRUB_CFG.replace("@EXTRA@", "s3test=smp" if AFTER_S3 else ""))
    subprocess.run(["grub-mkrescue", "--compress=xz", "-o", work / "s.iso", work / "iso"], check=True,
                   capture_output=True)
    shutil.copy(CODE.with_name("OVMF_VARS_4M.fd"), work / "vars.fd")
    sock = work / "com1"
    # OVMF does not jump to the waking vector; SeaBIOS does (s3-cycle-smoke.sh).
    firmware = [] if AFTER_S3 else ["-drive", f"if=pflash,format=raw,readonly=on,file={CODE}",
                                    "-drive", f"if=pflash,format=raw,file={work / 'vars.fd'}"]
    qemu = subprocess.Popen(
        ["qemu-system-x86_64", "-machine", "q35,accel=kvm:tcg", "-cpu", "max", "-smp", "4", "-m", "1024M",
         "-display", "none", "-monitor", "none", "-no-reboot", "-serial", f"unix:{sock},server=on,wait=on",
         "-qmp", f"unix:{work / 'qmp'},server=on,wait=off", *firmware,
         "-drive", f"file={work / 's.iso'},index=2,media=cdrom,readonly=on,format=raw", "-boot", "d"])
    try:
        for _ in range(100):
            if sock.exists():
                break
            time.sleep(0.1)
        con = Console(sock, BUILD / "serial-paste-smoke.log")
        if not con.wait(rb'created task .*name="serial-input"', LIMIT):
            print("serial-paste: FAIL -- the input pump never started")
            return 1
        if AFTER_S3:
            if not con.wait(rb"\[suspend\] entering S3", LIMIT):
                print("serial-paste: FAIL -- the machine never entered S3")
                return 1
            for _ in range(100):
                if qmp(work / "qmp", "query-status").get("status") == "suspended":
                    break
                time.sleep(0.1)
            else:
                print("serial-paste: FAIL -- QEMU never reported the machine suspended")
                return 1
            qmp(work / "qmp", "system_wakeup")
            if not con.wait(rb"\[suspend\] resumed from S3", 60):
                print("serial-paste: FAIL -- the machine never resumed")
                return 1
        # Let the boot chatter finish; two heartbeats is well past it.
        con.wait(rb"(?s)(heartbeat_beat_ticks.*){3}", 60)

        payload = "".join(chr(ord("a") + i % 26) for i in range(200))
        start = len(con.text)
        con.sock.sendall(b"echo " + payload.encode() + b"\r")
        # On its own line: the shell's output, not the echo of the typed
        # command. Other CPUs log into the middle of it, so their lines are
        # taken out first.
        want = re.compile(rb"[\r\n]" + payload.encode() + rb"[\r\n]")
        end = time.monotonic() + 20
        pasted = False
        while not pasted and time.monotonic() < end:
            con.pump(0.2)
            pasted = want.search(re.sub(rb"\[t=[0-9.]+ms\][^\n]*\n", b"", con.text[start:])) is not None

        samples = []
        for i in range(40):
            while con.pump(0.15):
                pass
            key = bytes([ord("A") + i % 26])
            sent = time.monotonic()
            con.sock.sendall(key)
            while time.monotonic() - sent < 2:
                if key in con.pump(0.05):
                    samples.append((time.monotonic() - sent) * 1000)
                    break
            con.sock.sendall(b"\x08")
        if len(samples) < 30:
            print(f"serial-paste: FAIL -- only {len(samples)}/40 typed characters came back")
            return 1
        median = statistics.median(samples)
        ok = pasted and median <= MAX_MEDIAN_MS
        print(f"serial-paste: {'PASS' if ok else 'FAIL'} -- 200-character paste {'complete' if pasted else 'BROKEN'}, "
              f"median echo {median:.1f} ms, worst {max(samples):.1f} ms, {len(samples)}/40 answered")
        return 0 if ok else 1
    finally:
        qemu.kill()
        qemu.wait()


def main() -> int:
    for tool in ("qemu-system-x86_64", "grub-mkrescue"):
        if shutil.which(tool) is None:
            print(f"serial-paste: missing {tool}", file=sys.stderr)
            return 2
    for path in (KERNEL, CODE):
        if not path.is_file():
            print(f"serial-paste: missing {path}", file=sys.stderr)
            return 2
    with tempfile.TemporaryDirectory(prefix="serial-paste.") as work:
        return run(Path(work))


if __name__ == "__main__":
    sys.exit(main())
