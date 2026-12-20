#!/usr/bin/env python3
"""Behavioural contract: GDB port pin vs hint (DP-24).

tools/test/gdb-port-pick.sh chooses the host port for the COM2 GDB stub.
A port the caller pinned (DUETOS_GDB_PORT) is honoured or the run fails with
exit 2. A preference (run.sh's default 1234, or a smoke harness's
DUETOS_GDB_PORT_HINT) falls back to a free ephemeral port when busy.

Before DP-24 the smoke harnesses pre-picked an ephemeral port and exported it
as DUETOS_GDB_PORT, before run.sh rebuilt their ISO. run.sh took that as a
pin, so anything that grabbed the port during the ISO build made the smoke
exit 2 instead of falling back.

The run.sh cases run the real launcher with a fake `qemu-system-x86_64` first
on PATH that records its argv (the shape of test-qemu-run-gdb-bind.py), so
they check the port QEMU would receive. Needs bash, python3 and coreutils.

Usage: python3 tools/test/test-gdb-port-pick-contract.py
"""

from __future__ import annotations

import os
import re
import shutil
import socket
import subprocess
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
PICKER = ROOT / "tools/test/gdb-port-pick.sh"
RUNNER = ROOT / "tools/qemu/run.sh"
HARNESSES = (
    ROOT / "tools/test/profile-boot-smoke.sh",
    ROOT / "tools/test/top-page-syscall-smoke.sh",
)

FAKE_QEMU = """#!/usr/bin/env bash
printf '%s\\n' "$@" > "${FAKE_QEMU_ARGV}"
"""

POSIX = bool(shutil.which("bash")) and os.name == "posix" and bool(shutil.which("python3"))


def hold_port() -> socket.socket:
    """Listen on a loopback ephemeral port, the way a running QEMU would."""
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen(1)
    return s


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


@unittest.skipUnless(POSIX, "needs a POSIX bash host with python3")
class PickerContract(unittest.TestCase):
    def pick(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["bash", str(PICKER), *args],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )

    def test_no_port_prints_a_bindable_ephemeral_port(self) -> None:
        proc = self.pick("127.0.0.1")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        port = int(proc.stdout.strip())
        self.assertGreater(port, 0)
        s = socket.socket()
        s.bind(("127.0.0.1", port))
        s.close()

    def test_free_pinned_port_is_returned(self) -> None:
        port = free_port()
        proc = self.pick("127.0.0.1", str(port), "pinned")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout.strip(), str(port))

    def test_busy_pinned_port_exits_2(self) -> None:
        held = hold_port()
        try:
            port = held.getsockname()[1]
            proc = self.pick("127.0.0.1", str(port), "pinned")
        finally:
            held.close()
        self.assertEqual(proc.returncode, 2, proc.stderr)
        self.assertEqual(proc.stdout.strip(), "")
        self.assertIn(f"127.0.0.1:{port} is not bindable", proc.stderr)

    def test_free_hint_is_returned(self) -> None:
        port = free_port()
        proc = self.pick("127.0.0.1", str(port), "hint")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout.strip(), str(port))

    def test_busy_hint_falls_back(self) -> None:
        held = hold_port()
        try:
            port = held.getsockname()[1]
            proc = self.pick("127.0.0.1", str(port), "hint")
        finally:
            held.close()
        self.assertEqual(proc.returncode, 0, proc.stderr)
        got = int(proc.stdout.strip())
        self.assertNotEqual(got, port)
        self.assertIn(f"GDB port {port} busy, falling back to {got}", proc.stderr)

    def test_bad_arguments_exit_2(self) -> None:
        for args in (
            (),
            ("127.0.0.1", "1234"),
            ("127.0.0.1", "1234", "maybe"),
            ("127.0.0.1", "0", "hint"),
            ("127.0.0.1", "65536", "pinned"),
            ("127.0.0.1", "12a4", "pinned"),
        ):
            with self.subTest(args=args):
                proc = self.pick(*args)
                self.assertEqual(proc.returncode, 2, proc.stderr)
                self.assertEqual(proc.stdout.strip(), "")

    def test_unassigned_address_exits_2(self) -> None:
        # 192.0.2.1 is TEST-NET-1 (RFC 5737), never assigned to a real host.
        proc = self.pick("192.0.2.1", "1234", "hint")
        self.assertEqual(proc.returncode, 2, proc.stderr)
        self.assertIn("cannot bind any port on DUETOS_GDB_BIND=192.0.2.1", proc.stderr)


@unittest.skipUnless(POSIX, "needs a POSIX bash host with python3")
class RunShGdbPort(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="duetos-gdb-port-"))
        self.build = self.tmp / "build"
        self.build.mkdir()
        (self.build / "duetos.iso").write_bytes(b"")
        bin_dir = self.tmp / "bin"
        bin_dir.mkdir()
        fake = bin_dir / "qemu-system-x86_64"
        fake.write_text(FAKE_QEMU, encoding="utf-8")
        fake.chmod(0o755)
        self.argv_file = self.tmp / "argv.txt"
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("DUETOS_")}
        self.env.update(
            {
                "PATH": f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}",
                "FAKE_QEMU_ARGV": str(self.argv_file),
                "DUETOS_BUILD_DIR": str(self.build),
                "DUETOS_LEGACY": "1",
                "DUETOS_QMP": "0",
                "DUETOS_STAGE_SATA": "0",
                "DUETOS_NO_SXS_FIXTURE": "1",
            }
        )

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_launcher(self, **extra: str) -> subprocess.CompletedProcess[str]:
        env = dict(self.env)
        env.update(extra)
        return subprocess.run(
            ["bash", str(RUNNER)],
            env=env,
            cwd=str(self.tmp),
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )

    def com2_port(self) -> int:
        argv = self.argv_file.read_text(encoding="utf-8").splitlines()
        serial_specs = [argv[i + 1] for i, a in enumerate(argv[:-1]) if a == "-serial"]
        self.assertEqual(len(serial_specs), 2, f"expected COM1 + COM2 -serial specs, got {serial_specs}")
        m = re.fullmatch(r"tcp:127\.0\.0\.1:([0-9]+),server=on,wait=off", serial_specs[1])
        self.assertIsNotNone(m, serial_specs[1])
        return int(m.group(1))

    def test_free_hint_is_used(self) -> None:
        port = free_port()
        proc = self.run_launcher(DUETOS_GDB_PORT_HINT=str(port))
        self.assertEqual(proc.returncode, 0, proc.stderr[-2000:])
        self.assertEqual(self.com2_port(), port)

    def test_busy_hint_falls_back_instead_of_exiting(self) -> None:
        held = hold_port()
        try:
            port = held.getsockname()[1]
            proc = self.run_launcher(DUETOS_GDB_PORT_HINT=str(port))
        finally:
            held.close()
        self.assertEqual(proc.returncode, 0, proc.stderr[-2000:])
        self.assertNotEqual(self.com2_port(), port)
        self.assertIn(f"GDB port {port} busy, falling back to", proc.stderr)

    def test_busy_pin_exits_2_without_launching(self) -> None:
        held = hold_port()
        try:
            port = held.getsockname()[1]
            proc = self.run_launcher(DUETOS_GDB_PORT=str(port))
        finally:
            held.close()
        self.assertEqual(proc.returncode, 2, proc.stderr[-2000:])
        self.assertIn(f"127.0.0.1:{port} is not bindable", proc.stderr)
        self.assertFalse(self.argv_file.exists(), "QEMU must not be launched on a busy pinned port")

    def test_pin_wins_over_hint(self) -> None:
        pin = free_port()
        hint = free_port()
        proc = self.run_launcher(DUETOS_GDB_PORT=str(pin), DUETOS_GDB_PORT_HINT=str(hint))
        self.assertEqual(proc.returncode, 0, proc.stderr[-2000:])
        self.assertEqual(self.com2_port(), pin)


class HarnessesPassAHint(unittest.TestCase):
    """The smoke harnesses must pre-pick a hint, never a pin."""

    def test_harnesses_export_hint_not_pin(self) -> None:
        for path in HARNESSES:
            with self.subTest(harness=path.name):
                text = path.read_text(encoding="utf-8")
                self.assertIsNone(
                    re.search(r"^\s*export\s+DUETOS_GDB_PORT=", text, re.M),
                    f"{path.name} exports DUETOS_GDB_PORT, which run.sh treats as a pin",
                )
                self.assertRegex(text, r"(?m)^\s*export\s+DUETOS_GDB_PORT_HINT=")
                self.assertIn("tools/test/gdb-port-pick.sh", text)

    def test_runner_uses_the_shared_picker(self) -> None:
        text = RUNNER.read_text(encoding="utf-8")
        self.assertIn("tools/test/gdb-port-pick.sh", text)
        self.assertIn("DUETOS_GDB_PORT_HINT", text)


if __name__ == "__main__":
    unittest.main()
