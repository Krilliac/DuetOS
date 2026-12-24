#!/usr/bin/env python3
"""A smoke script never takes a value out of a line the guest is still writing.

COM1 is slow and the kernel writes one log line in many pieces, so a script
that finds the start of a line in the log can read it before its end is there.
CI lost a run that way: usb-msc-smoke.sh saw "[usb-msc] online" without the
lba0-crc32 that was written 20 ms later and reported a failed disk read.

Checked by behaviour, without QEMU: the real scripts run against a stand-in
for tools/qemu/run.sh (for qemu-system-x86_64 where a script starts it itself)
that stops in the middle of the line for longer than the script's polling
interval, and the shared reader is fed a line cut at every byte.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
READER = ROOT / "tools/test/guest-log.sh"

# Stands in for run.sh. SCRIPT is Python that uses say(), cut_line(), stick_crc()
# and unplugged(); it ends when the script under test kills it.
FAKE_GUEST = r'''#!/usr/bin/env python3
import json, os, re, socket, sys, time, zlib
qmp = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
qmp.bind(os.environ["DUETOS_QMP_SOCK"])
qmp.listen(1)

def say(text):
    os.write(1, text.encode())

def cut_line(line, at, pause):
    """Write `line` up to and including `at`, stop there, then write the rest."""
    split = line.index(at) + len(at)
    say(line[:split])
    time.sleep(pause)
    say(line[split:] + "\n")

def stick_crc():
    image = next(re.search(r"file=([^,]+)", a)[1] for a in sys.argv if a.startswith("if=none,id=stick"))
    return "0x%016x" % zlib.crc32(open(image, "rb").read(512))

def unplugged():
    """Answer one QMP session and return after its device_del."""
    peer = qmp.accept()[0].makefile("rwb", buffering=0)
    peer.write(b'{"QMP": {}}\n')
    while True:
        request = json.loads(peer.readline())
        peer.write(b'{"return": {}}\n')
        if request["execute"] == "device_del":
            return

exec(os.environ["FAKE_GUEST_SCRIPT"])
'''

ONLINE = "[usb-msc] online name=usbmsc0 slot=0x0000000000000001 vendor=QEMU product=QEMU HARDDISK "
UNPLUG_LATE = """
say("[bringup-tail] ui-ticker spawned\\n")
unplugged()
say("[usb-msc] detached - block device unregistered\\n[block] unregistered name=usbmsc0\\n")
time.sleep(60)
"""
UNPLUG_EARLY = """
unplugged()
say("bulk transfer timed out - device gone\\n[block] unregistered name=usbmsc0\\nbinding retired\\n")
time.sleep(60)
"""


def run_smoke(name: str, guest: str, **env: str) -> tuple[int, str]:
    """Exit status and output of tools/test/<name> with the stand-in as its guest."""
    with tempfile.TemporaryDirectory(prefix="guest-log-") as tmp:
        tree = Path(tmp)
        for folder in ("tools/test", "tools/qemu", "build/x86_64-debug", "tmp"):
            (tree / folder).mkdir(parents=True)
        for file in (f"tools/test/{name}", "tools/test/guest-log.sh", "tools/qemu/qmp-env.sh"):
            if (ROOT / file).exists():
                shutil.copy(ROOT / file, tree / file)
        (tree / "build/x86_64-debug/duetos.iso").write_bytes(b"not booted")
        run_sh = tree / "tools/qemu/run.sh"
        run_sh.write_text(FAKE_GUEST, encoding="utf-8")
        run_sh.chmod(0o755)
        done = subprocess.run(
            ["bash", str(tree / "tools/test" / name)],
            env={**os.environ, "TMPDIR": str(tree / "tmp"), "DUETOS_PRESET": "x86_64-debug", "FAKE_GUEST_SCRIPT": guest,
                 "DUETOS_QMP_SOCK": str(tree / "qmp.sock"), **env},
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=90, check=False)
        return done.returncode, done.stdout.decode("utf-8", "replace")


class FinishedLines(unittest.TestCase):
    def shell(self, command: str, log: Path) -> subprocess.CompletedProcess[bytes]:
        return subprocess.run(["bash", "-c", f'set -uo pipefail; source "$1"; {command}', "-", str(READER), str(log)],
                              capture_output=True, timeout=20, check=False)

    def test_a_line_exists_once_its_newline_does(self) -> None:
        line = (ONLINE + "lba0-crc32=0x000000000f498b0e").encode()
        before = b"[boot] earlier line\n"
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "serial.log"
            for cut in range(0, len(line) + 1, 7):
                log.write_bytes(before + line[:cut])
                got = self.shell("finished_line \"$2\" '[usb-msc] online'", log)
                self.assertEqual((got.returncode, got.stdout), (1, b""), f"cut after {cut} bytes")
                self.assertEqual(self.shell('finished_lines "$2"', log).stdout, before)
            log.write_bytes(before + line)
            self.assertEqual(self.shell("finished_line \"$2\" '[usb-msc] online'", log).stdout, b"")
            log.write_bytes(before + line + b"\n[usb-msc] online second\nunfin")
            got = self.shell("finished_line \"$2\" '[usb-msc] online'", log)
            self.assertEqual((got.returncode, got.stdout, got.stderr), (0, line + b"\n", b""))

    def test_no_log_an_empty_log_and_bytes_that_are_no_text(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "serial.log"
            for content in (None, b"", b"no newline"):
                if content is not None:
                    log.write_bytes(content)
                got = self.shell('finished_lines "$2"', log)
                self.assertEqual((got.returncode, got.stdout, got.stderr), (0, b"", b""), f"log {content!r}")
            log.write_bytes(b"\x00\xff\x1b[0m [tag] value=1\r\ncut")
            self.assertEqual(self.shell("finished_line \"$2\" '[tag]'", log).stdout, b"\x00\xff\x1b[0m [tag] value=1\r\n")

    def test_a_long_log_does_not_end_the_reader_early(self) -> None:
        # The match is in line 1; under pipefail a killed writer would read as "not found".
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "serial.log"
            log.write_bytes(b"[tag] first\n" + b"x" * 79 + b"\n" + (b"y" * 79 + b"\n") * 40000)
            got = self.shell("finished_line \"$2\" '[tag]'", log)
            self.assertEqual((got.returncode, got.stdout), (0, b"[tag] first\n"))


class ScriptsWaitForTheWholeLine(unittest.TestCase):
    def test_smokes_against_a_guest_that_stops_inside_the_line(self) -> None:
        ok = f'cut_line({ONLINE!r} + "lba0-crc32=" + stick_crc(), %r, 2.5)'
        bad = f'cut_line({ONLINE!r} + "lba0-read=FAILED", "lba0-", 2.5)'
        lease = "[dhcp] ACK bound ip=" + ".".join(f"0x{n:016x}" for n in (10, 0, 2, 15)) + " router=0x0 lease_secs=0x1"
        veto = "[suspend-selftest] post-veto outcome=device-refused refuser=xhci"
        cases = {
            "stick, cut before the checksum": (
                "usb-msc-smoke.sh", ok % "product=QEMU" + UNPLUG_LATE, {}, 0, "PASS"),
            "stick, cut inside the checksum": (
                "usb-msc-smoke.sh", ok % "crc32=0x00000000" + UNPLUG_LATE, {}, 0, "PASS"),
            "stick, early unplug": (
                "usb-msc-smoke.sh", ok % "product=QEMU" + UNPLUG_EARLY, {"MSC_EARLY_UNPLUG": "1"}, 0, "PASS (early unplug)"),
            "stick, failed read": (
                "usb-msc-smoke.sh", bad + UNPLUG_LATE, {}, 1, "LBA 0 read failed: " + ONLINE + "lba0-read=FAILED"),
            "network lease": (
                "usb-net-hotplug-smoke.sh", f"cut_line({lease!r}, '0x000000000000000a.', 1.5)",
                {"USBNET_COLD": "1"}, 1, "FAIL: guest exited while waiting for end of boot"),
            "S3 veto": (
                "s3-veto-smoke.sh",
                f"say('[suspend] S3 veto: xhci\\n[suspend] S3 veto: display\\n'); cut_line({veto!r}, 'outcome=dev', 5)\n"
                "time.sleep(60)", {}, 0, "PASS: S3 refused (outcome=device-refused refuser=xhci)"),
        }
        with ThreadPoolExecutor(len(cases)) as pool:
            got = {what: pool.submit(run_smoke, script, guest, **env)
                   for what, (script, guest, env, _, _) in cases.items()}
        for what, (_, _, _, status, text) in cases.items():
            with self.subTest(what):
                code, output = got[what].result()
                self.assertIn(text, output)
                self.assertEqual(code, status, output)
                self.assertNotIn("Traceback", output)


# Stands in for qemu-system-x86_64 in idle-wakes-smoke.sh, which starts QEMU itself and reads the file of -serial.
FAKE_QEMU = r"""#!/usr/bin/env python3
import os, sys, time
log = open(next(a for a in sys.argv if a.startswith("file:") and a.endswith(".log"))[5:], "ab", buffering=0)

def say(text):
    log.write(text.encode())

exec(os.environ["FAKE_GUEST_SCRIPT"])
"""
IDLE_UP = "".join(line + "\n" for line in (
    "[xhci] MSI-X bound", "[I] drivers/virtio/input : MSI-X bound", "[I] drivers/virtio/net : MSI-X bound",
    "[I] drivers/virtio/console : MSI-X bound", "[e1000] online mac=52:54:00:12:34:56 mode=msix",
    *(f'[I] sched : created task id=7 name="{name}"' for name in ("serial-input", "klog-drain", "tcp-timer"))))
BEAT = '[I] kheartbeat : task_wakes_top   wakes="'
QUIET = "virtio-console-rx=30 tcp-timer=5 serial-input=2 klog-drain=1"
BUSY = "virtio-console-rx=30 serial-input=250 tcp-timer=5 klog-drain=1"


def run_idle_wakes(guest: str) -> tuple[int, str]:
    """Exit status and output of idle-wakes-smoke.sh with stand-ins for QEMU, GRUB and the firmware."""
    with tempfile.TemporaryDirectory(prefix="guest-log-") as tmp:
        tree = Path(tmp)
        for folder in ("tools/test", "tools/qemu", "build/x86_64-debug/kernel", "tmp", "bin"):
            (tree / folder).mkdir(parents=True)
        for file in ("tools/test/idle-wakes-smoke.sh", "tools/test/guest-log.sh", "tools/qemu/make-gpt-image.py"):
            shutil.copy(ROOT / file, tree / file)
        for file in ("build/x86_64-debug/kernel/duetos-kernel.elf", "code.fd", "vars.fd"):
            (tree / file).write_bytes(b"not booted")
        for name, body in (("qemu-system-x86_64", FAKE_QEMU),
                           ("grub-mkrescue", '#!/bin/bash\nwhile [ "$1" != -o ]; do shift; done\n: > "$2"\n')):
            (tree / "bin" / name).write_text(body, encoding="utf-8", newline="\n")
            (tree / "bin" / name).chmod(0o755)
        done = subprocess.run(
            ["bash", str(tree / "tools/test/idle-wakes-smoke.sh")],
            env={**os.environ, "TMPDIR": str(tree / "tmp"), "PATH": f"{tree / 'bin'}{os.pathsep}{os.environ['PATH']}",
                 "OVMF_CODE": str(tree / "code.fd"), "OVMF_VARS": str(tree / "vars.fd"), "FAKE_GUEST_SCRIPT": guest,
                 "DUETOS_PRESET": "x86_64-debug", "DUETOS_TIMEOUT": "60", "LOG": str(tree / "serial.log")},
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=90, check=False)
        return done.returncode, done.stdout.decode("utf-8", "replace")


class IdleWakesJudgesWholeLines(unittest.TestCase):
    """The smoke stops QEMU as soon as it has enough heartbeat lines: the last one must be whole."""

    def test_against_a_guest_that_stops_inside_the_last_beat(self) -> None:
        nine = f"say({IDLE_UP!r} + ({BEAT!r} + {QUIET!r} + '\"\\n') * 9)\n"
        rest = "time.sleep(2.5); say({!r} + '\"\\n'); time.sleep(60)\n"
        cases = {
            # A healthy kernel: a cut line names one task, and the others were judged by its count.
            "cut after the first task": (nine + f"say({BEAT!r} + 'virtio-console-rx=30 ')\n" + rest.format(QUIET[21:]), 0,
                                         "idle-wakes: PASS (8 tasks checked)"),
            # A task that spins in the last beat: a cut line without any task counted as a beat without wake-ups.
            "cut before the first task": (nine + f"say({BEAT!r})\n" + rest.format(BUSY), 1,
                                          "idle-wakes: FAIL serial-input: 250 wakes per 5 s (limit 15)"),
            # The guest ends inside the line: that beat was not measured.
            "the guest ends inside the line": (nine + f"say({BEAT!r})\n", 1,
                                               "idle-wakes: FAIL -- only 9 heartbeat wake lines, need 10"),
            "nothing is cut": (nine + f"say({BEAT!r} + {QUIET!r} + '\"\\n'); time.sleep(60)\n", 0,
                               "idle-wakes: PASS (8 tasks checked)"),
        }
        with ThreadPoolExecutor(len(cases)) as pool:
            got = {what: pool.submit(run_idle_wakes, guest) for what, (guest, _, _) in cases.items()}
        for what, (_, status, text) in cases.items():
            with self.subTest(what):
                code, output = got[what].result()
                self.assertIn(text, output)
                self.assertEqual(code, status, output)
                self.assertNotIn("Traceback", output)


class SmokesSeeAPanic(unittest.TestCase):
    """A dozen smokes looked for "PANIC|TRIPLE", which the kernel prints for
    almost no panic: they passed, or blamed something else, after one."""

    FIRST_LINES = (
        "[panic-precis] mm/kheap: double free caller=0x1 cpu=0x0 hv=QEMU",
        "[panic-precis] vec=0x000000000000000e rip=0xffffffff80100000",
    )

    def test_every_panic_search_matches_what_a_panic_prints(self) -> None:
        searches = 0
        for path in sorted((ROOT / "tools").rglob("*")):
            if path.suffix not in (".sh", ".py") or path == Path(__file__).resolve():
                continue
            for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                # The search as the script has it: the quoted text around it.
                for pattern in re.findall(r"""['"]([^'"]*PANIC\|TRIPLE[^'"]*)['"]""", line):
                    searches += 1
                    with self.subTest(script=path.name, line=number):
                        wanted = re.compile(pattern)
                        # A dump always follows; its summary is as good a sign.
                        dump = ("=== DUETOS CRASH DUMP BEGIN ===", "[panic-summary] subsystem=mm/kheap")
                        found = all(map(wanted.search, self.FIRST_LINES)) or any(map(wanted.search, dump))
                        self.assertTrue(found, pattern)
        self.assertGreaterEqual(searches, 15)


if __name__ == "__main__":
    unittest.main()
