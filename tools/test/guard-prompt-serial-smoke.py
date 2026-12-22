#!/usr/bin/env python3
"""tools/test/guard-prompt-serial-smoke.py -- a COM1 admin can answer the security guard.

The shell runs a COM1 line on the serial-input task, so a guard prompt raised by
that line waits on the very task that reads COM1. Boots the autologin desktop
with a small program on the disk that the guard refuses by default (built here,
so only the kernel is needed), logs in as admin over COM1 and runs it twice:

  1. an `n` typed ahead in the same write must neither answer nor reach the
     shell; `y`, Enter must print `admin ALLOWED once`;
  2. `n`, Enter must print `user DENIED`.

No answer may reach the shell afterwards (`COMMAND NOT FOUND`), and the shell
must still take a command. A prompt that never appears is a failure.

Usage: python3 tools/test/guard-prompt-serial-smoke.py
Env:   DUETOS_PRESET (x86_64-debug), DUETOS_TIMEOUT (300 s)
Log:   build/<preset>/guard-prompt-serial-smoke.log
Exit:  0 pass, 1 fail, 2 missing prerequisite.
"""

import os
import re
import shutil
import socket
import struct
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
PASSWORD = b"Gu4rd-smoke-pass"
GRUB_CFG = """insmod all_video
set gfxmode=1024x768x32
set gfxpayload=keep
set timeout=0
set default=0
menuentry "DuetOS -- guard prompt over COM1" {
    multiboot2 /boot/duetos-kernel.elf boot=desktop autologin=1
    # GRUB 2.12 EFI heap headroom before boot; see boot/grub/grub.cfg.
    set duetos_heap_pad="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"; for duetos_heap_i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14; do set duetos_heap_pad="${duetos_heap_pad}${duetos_heap_pad}"; done; unset duetos_heap_pad; unset duetos_heap_i
    boot
}
"""


def flagged_pe() -> bytes:
    """A valid PE32+ that only exits, naming the two APIs the guard refuses together."""
    code = b"\x31\xff\x31\xc0\xcd\x80\x0f\x0b"  # xor edi,edi; xor eax,eax (SYS_EXIT); int 0x80; ud2
    text = (code + b"\0CreateRemoteThread\0WriteProcessMemory\0").ljust(0x200, b"\0")
    dos = b"MZ".ljust(0x3C, b"\0") + struct.pack("<I", 0x40)
    # x86-64, one section, 240-byte optional header; relocations stripped, executable, large addresses.
    coff = struct.pack("<HHIIIHH", 0x8664, 1, 0, 0, 0, 240, 0x23)
    optional = struct.pack("<HBBIIIII", 0x20B, 14, 0, len(text), 0, 0, 0x1000, 0x1000)
    optional += struct.pack("<QII6H", 0x400000, 0x1000, 0x200, 6, 0, 0, 0, 6, 0)
    optional += struct.pack("<IIIIHH", 0, 0x2000, 0x200, 0, 3, 0x100)  # 2 pages, console, NX
    optional += struct.pack("<QQQQII", 0x100000, 0x1000, 0x100000, 0x1000, 0, 16) + bytes(16 * 8)
    section = struct.pack("<8sIIIIIIHHI", b".text", len(text), 0x1000, len(text), 0x200, 0, 0, 0, 0, 0x60000020)
    return (dos + b"PE\0\0" + coff + optional + section).ljust(0x200, b"\0") + text


class Console:
    def __init__(self, path: Path, log: Path) -> None:
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.connect(str(path))
        self.sock.settimeout(0.2)
        self.log = log.open("wb")
        self.text = b""

    def pump(self, seconds: float) -> None:
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            try:
                data = self.sock.recv(65536)
            except (TimeoutError, socket.timeout):
                continue
            if not data:
                return
            self.log.write(data)
            self.text += data

    def since(self, start: int) -> bytes:
        """What arrived since `start`, without the `[t=...ms]` log lines and the raw `[tag] ...` lines other CPUs
        write into the shell's output (as serial-paste-smoke.py does). The `[guard]` lines are the prompt's own."""
        text = re.sub(rb"\[t=[0-9.]+ms\][^\n]*\n", b"", self.text[start:])
        return re.sub(rb"\[(?!guard\])[a-z0-9-]{2,}\] [^\n]*\n", b"", text)

    def reached_shell(self, start: int) -> bool:
        """The shell ran something it does not know since `start`. Asks the raw log as well: `since` drops a log
        fragment up to the end of its line, and with it a shell message another CPU wrote it in front of."""
        return any(b"COMMAND NOT FOUND" in text for text in (self.text[start:], self.since(start)))

    def wait(self, pattern: bytes, seconds: float, start: int | None = None) -> bool:
        """Wait for `pattern` in the shell's output since `start`, or without `start` anywhere in the raw log."""
        end = time.monotonic() + seconds
        while not re.search(pattern, self.text if start is None else self.since(start)):
            if time.monotonic() > end:
                return False
            self.pump(0.2)
        return True

    def send(self, data: bytes) -> int:
        start = len(self.text)
        self.sock.sendall(data)
        return start


def prompt_round(con: Console, typed_ahead: bytes, answer: bytes, want: bytes) -> str:
    """Run the image once and answer its prompt. Returns what went wrong, or ""."""
    start = con.send(b"peexec /fat/EVIL.EXE\r" + typed_ahead)
    if not con.wait(rb"default-deny\. > |COMMAND NOT FOUND", 60, start):
        return "no guard prompt appeared"
    if con.reached_shell(start):
        return "a key typed at the previous prompt reached the shell"
    con.pump(2.5)  # an allow needs a quiet second first
    con.send(answer)
    con.pump(0.3)
    con.send(b"\r")
    if not con.wait(rb"admin ALLOWED|user DENIED|prompt timeout|admin session gone", 15, start):
        return "the prompt never ended"
    if want not in con.since(start):
        return f"{answer.decode()}, Enter did not give '{want.decode()}'"
    con.pump(3)
    if con.reached_shell(start):
        return "the answer was run as a shell command"
    return ""


def run(work: Path) -> int:
    evil = work / "EVIL.EXE"
    evil.write_bytes(flagged_pe())
    subprocess.run([sys.executable, ROOT / "tools/qemu/make-gpt-image.py", work / "nvme0.img"], check=True,
                   env=dict(os.environ, DUETOS_STAGE_FILES=f"EVIL.EXE={evil}"), stdout=subprocess.DEVNULL)
    (work / "iso/boot/grub").mkdir(parents=True)
    shutil.copy(KERNEL, work / "iso/boot/duetos-kernel.elf")
    (work / "iso/boot/grub/grub.cfg").write_text(GRUB_CFG)
    subprocess.run(["grub-mkrescue", "--compress=xz", "-o", work / "s.iso", work / "iso"], check=True,
                   capture_output=True)
    shutil.copy(CODE.with_name("OVMF_VARS_4M.fd"), work / "vars.fd")
    sock = work / "com1"
    qemu = subprocess.Popen(
        ["qemu-system-x86_64", "-machine", "q35,accel=kvm:tcg", "-cpu", "max", "-smp", "4", "-m", "1024M",
         "-display", "none", "-monitor", "none", "-no-reboot", "-serial", f"unix:{sock},server=on,wait=on",
         "-drive", f"if=pflash,format=raw,readonly=on,file={CODE}",
         "-drive", f"if=pflash,format=raw,file={work / 'vars.fd'}",
         "-drive", f"file={work / 'nvme0.img'},if=none,id=nvme0,format=raw,cache=unsafe",
         "-device", "nvme,serial=cafebabe,drive=nvme0",
         "-drive", f"file={work / 's.iso'},index=2,media=cdrom,readonly=on,format=raw", "-boot", "d"])
    try:
        for _ in range(100):
            if sock.exists():
                break
            time.sleep(0.1)
        con = Console(sock, BUILD / "guard-prompt-serial-smoke.log")
        if not con.wait(rb'created task .*name="serial-input"', LIMIT):
            print("guard-prompt-serial: FAIL -- the input pump never started")
            return 1
        con.wait(rb"(?s)(heartbeat_beat_ticks.*){3}", 60)  # let the boot chatter finish

        first = re.search(rb"one-time password: (\S+)", con.text)
        start = con.send(b"login admin " + (first.group(1) if first else b"admin") + b" " + PASSWORD + b"\r")
        if not con.wait(rb"WELCOME, admin", 60, start):
            print("guard-prompt-serial: FAIL -- the COM1 admin login did not work")
            return 1

        for typed_ahead, answer, want in ((b"n", b"y", b"admin ALLOWED once"), (b"", b"n", b"user DENIED")):
            problem = prompt_round(con, typed_ahead, answer, want)
            if problem:
                print(f"guard-prompt-serial: FAIL -- {problem}")
                for line in re.findall(rb"[^\r\n]*(?:\[guard\]|COMMAND NOT FOUND|PEEXEC:)[^\r\n]*", con.since(start)):
                    print("   ", line.decode(errors="replace")[:160])
                return 1

        start = con.send(b"nosuchcmd77\r")
        if not con.wait(rb"COMMAND NOT FOUND: nosuchcmd77", 20, start):
            print("guard-prompt-serial: FAIL -- the shell no longer takes COM1 input after a prompt")
            return 1
        print("guard-prompt-serial: PASS -- allowed once and denied over COM1, nothing reached the shell")
        return 0
    finally:
        qemu.kill()
        qemu.wait()


def main() -> int:
    for tool in ("qemu-system-x86_64", "grub-mkrescue"):
        if shutil.which(tool) is None:
            print(f"guard-prompt-serial: missing {tool}", file=sys.stderr)
            return 2
    for path in (KERNEL, CODE):
        if not path.is_file():
            print(f"guard-prompt-serial: missing {path}", file=sys.stderr)
            return 2
    with tempfile.TemporaryDirectory(prefix="guard-serial.") as work:
        return run(Path(work))


if __name__ == "__main__":
    sys.exit(main())
