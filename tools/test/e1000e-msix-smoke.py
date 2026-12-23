#!/usr/bin/env python3
"""tools/test/e1000e-msix-smoke.py -- e1000e receive latency and interrupt mode.

Boots the kernel with one e1000e NIC on a QEMU hub shared by the user-mode
network (which gives it a DHCP address) and this script. The script asks the
guest for its MAC address over ARP and times every reply: wire to receive task
to transmit, without the shell or the 10 ms scheduler clock in between. A task
that polls every 10 ms answers after about 5 ms; an interrupt-driven one well
under 1 ms.

The guest runs without debug log lines. Each one holds a CPU with interrupts
off until the serial port took it (3 ms on a CI runner), and netd writes them
all the time: a boot that put netd on the interrupt's CPU measured the log
(median 7.5 ms, against 0.2 ms on any other CPU).

Fails unless the driver came up in the expected mode, the replies arrive, the
median is low enough and no interrupt was lost. With NIC_RESTART=1 the network
domain is first stopped and started twice (`nic-restart-selftest`), which must
hand the interrupt vector back each time. With NIC_AFTER_S3=1 the machine first
goes through one S3 suspend and resume, which clears the device and its route;
that mode fails until the kernel restores PCI config space after S3 (Roadmap).

Usage: python3 tools/test/e1000e-msix-smoke.py
Env:   DUETOS_PRESET (x86_64-debug), DUETOS_TIMEOUT (300 s), NIC_MODE (msix, or
       poll to check the `e1000-msix=0` switch), NIC_RESTART (0),
       NIC_AFTER_S3 (0), NIC_MAX_MEDIAN_MS (3 for msix, 25 for poll)
Exit:  0 pass, 1 fail, 2 missing prerequisite.
"""

import json
import os
import random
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
MODE = os.environ.get("NIC_MODE", "msix")
RESTART = os.environ.get("NIC_RESTART", "0") == "1"
AFTER_S3 = os.environ.get("NIC_AFTER_S3", "0") == "1"
MAX_MEDIAN_MS = float(os.environ.get("NIC_MAX_MEDIAN_MS", "3" if MODE == "msix" else "25"))
PROBES = 100
GUEST_IP = bytes([10, 0, 2, 15])
PEER_IP = bytes([10, 0, 2, 99])
PEER_MAC = bytes([0x52, 0x54, 0x00, 0x99, 0x99, 0x99])
GRUB_CFG = """insmod all_video
set gfxmode=1024x768x32
set gfxpayload=keep
set timeout=0
set default=0
menuentry "DuetOS -- e1000e smoke" {
    multiboot2 /boot/duetos-kernel.elf boot=desktop autologin=1 loglevel=i @EXTRA@
    # GRUB 2.12 EFI heap headroom before boot; see boot/grub/grub.cfg.
    set duetos_heap_pad="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"; for duetos_heap_i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14; do set duetos_heap_pad="${duetos_heap_pad}${duetos_heap_pad}"; done; unset duetos_heap_pad; unset duetos_heap_i
    boot
}
"""


def arp_request() -> bytes:
    frame = (b"\xff" * 6 + PEER_MAC + b"\x08\x06" + b"\x00\x01\x08\x00\x06\x04\x00\x01" + PEER_MAC + PEER_IP +
             b"\x00" * 6 + GUEST_IP)
    return frame.ljust(60, b"\x00")


def is_reply(frame: bytes) -> bool:
    return frame[12:14] == b"\x08\x06" and frame[20:22] == b"\x00\x02" and frame[28:32] == GUEST_IP


def ask(sock: socket.socket, wait: float) -> float | None:
    """One ARP round trip in milliseconds, or None without an answer."""
    sock.setblocking(False)
    try:
        while True:
            sock.recv(4096)
    except BlockingIOError:
        pass
    sock.setblocking(True)
    sent = time.monotonic()
    sock.send(arp_request())
    while (left := sent + wait - time.monotonic()) > 0:
        sock.settimeout(left)
        try:
            if is_reply(sock.recv(4096)):
                return (time.monotonic() - sent) * 1000
        except (TimeoutError, socket.timeout):
            break
        except ConnectionRefusedError:
            time.sleep(0.2)  # QEMU has not opened its end yet
    return None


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


def cycle_s3(work: Path, log: Path) -> bool:
    """Wait for the guest's own S3 test to sleep, wake it, wait for the resume."""
    end = time.monotonic() + LIMIT
    woken = False
    while time.monotonic() < end:
        if "[suspend] resumed from S3" in log.read_text(errors="replace"):
            return woken
        if not woken and (work / "qmp").exists() and qmp(work / "qmp", "query-status").get("status") == "suspended":
            qmp(work / "qmp", "system_wakeup")
            woken = True
        time.sleep(0.5)
    return False


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def run(work: Path) -> int:
    extra = ("e1000-msix=0 " if MODE == "poll" else "") + ("nic-restart-selftest " if RESTART else "") + (
        "s3test=smp" if AFTER_S3 else "")
    (work / "iso/boot/grub").mkdir(parents=True)
    shutil.copy(KERNEL, work / "iso/boot/duetos-kernel.elf")
    (work / "iso/boot/grub/grub.cfg").write_text(GRUB_CFG.replace("@EXTRA@", extra))
    subprocess.run(["grub-mkrescue", "--compress=xz", "-o", work / "s.iso", work / "iso"], check=True,
                   capture_output=True)
    shutil.copy(CODE.with_name("OVMF_VARS_4M.fd"), work / "vars.fd")
    log = BUILD / "e1000e-msix-smoke.log"
    log.write_bytes(b"")
    mine, theirs = free_port(), free_port()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", mine))
    sock.connect(("127.0.0.1", theirs))
    # OVMF does not jump to the waking vector; SeaBIOS does (s3-cycle-smoke.sh).
    firmware = [] if AFTER_S3 else ["-drive", f"if=pflash,format=raw,readonly=on,file={CODE}",
                                    "-drive", f"if=pflash,format=raw,file={work / 'vars.fd'}"]
    qemu = subprocess.Popen(
        ["qemu-system-x86_64", "-machine", "q35,accel=kvm:tcg", "-cpu", "max", "-smp", "4", "-m", "1024M",
         "-display", "none", "-monitor", "none", "-no-reboot", "-serial", f"file:{log}",
         "-qmp", f"unix:{work / 'qmp'},server=on,wait=off", *firmware,
         "-drive", f"file={work / 's.iso'},index=2,media=cdrom,readonly=on,format=raw", "-boot", "d",
         "-netdev", "user,id=slirp,restrict=on", "-netdev", "hubport,id=h0,hubid=0,netdev=slirp",
         "-netdev", f"socket,id=peer,udp=127.0.0.1:{mine},localaddr=127.0.0.1:{theirs}",
         "-netdev", "hubport,id=h1,hubid=0,netdev=peer", "-netdev", "hubport,id=h2,hubid=0",
         "-device", "e1000e,netdev=h2,mac=52:54:00:12:34:56"])
    try:
        if AFTER_S3 and not cycle_s3(work, log):
            print("e1000e-msix: FAIL -- the machine did not suspend to S3 and resume")
            return 1
        end = time.monotonic() + LIMIT
        while (text := log.read_text(errors="replace")).count("heartbeat_beat_ticks") < 3 or ask(sock, 1) is None:
            if time.monotonic() > end or qemu.poll() is not None:
                print("e1000e-msix: FAIL -- the guest never answered on the network")
                return 1
            time.sleep(1)
        samples = []
        for _ in range(PROBES):
            time.sleep(random.uniform(0.02, 0.045))  # do not lock onto the guest's clock
            rtt = ask(sock, 1)
            if rtt is not None:
                samples.append(rtt)
        text = log.read_text(errors="replace")
        modes = re.findall(r"\[e1000\] online iface=.*mode=(\w+)", text)
        bad = []
        if not modes or modes[-1] != MODE:
            bad.append(f"driver mode {modes[-1] if modes else 'unknown'}, expected {MODE}")
        if len(samples) < PROBES * 0.95:
            bad.append(f"only {len(samples)}/{PROBES} answers")
        median = statistics.median(samples) if samples else float("inf")
        if median > MAX_MEDIAN_MS:
            bad.append(f"median above {MAX_MEDIAN_MS:g} ms")
        if re.search(r"net/e1000.*interrupt lost", text):
            bad.append("an interrupt was lost")
        if RESTART and "[nic-restart-selftest] PASS" not in text:
            bad.append("the restart self-test did not pass")
        print(f"e1000e-msix: {'FAIL' if bad else 'PASS'} -- mode={modes[-1] if modes else '?'} "
              f"online={len(modes)}x, {len(samples)}/{PROBES} ARP replies, median {median:.2f} ms, "
              f"worst {max(samples, default=0):.2f} ms{': ' + '; '.join(bad) if bad else ''}")
        return 1 if bad else 0
    finally:
        qemu.kill()
        qemu.wait()
        sock.close()


def main() -> int:
    for tool in ("qemu-system-x86_64", "grub-mkrescue"):
        if shutil.which(tool) is None:
            print(f"e1000e-msix: missing {tool}", file=sys.stderr)
            return 2
    for path in (KERNEL, CODE):
        if not path.is_file():
            print(f"e1000e-msix: missing {path}", file=sys.stderr)
            return 2
    with tempfile.TemporaryDirectory(prefix="e1000e-msix.") as work:
        return run(Path(work))


if __name__ == "__main__":
    sys.exit(main())
