#!/usr/bin/env python3
"""Behavioural contract: run.sh's COM2 GDB TCP server listens on loopback.

The in-kernel GDB stub (DUETOS_GDB_SERVER=ON in the x86_64-debug preset)
answers `m`/`M` packets -- arbitrary kernel memory read/write -- with no
authentication. run.sh must therefore bind QEMU's COM2 tcp chardev to
127.0.0.1 unless the caller opts in with DUETOS_GDB_BIND, and must refuse a
bind value that could inject options into the comma-separated chardev spec.

The test runs the real launcher with a fake `qemu-system-x86_64` first on
PATH that records its argv, so it checks the argv QEMU would receive rather
than the script text. Needs bash, python3 and coreutils (Linux / WSL / CI).

Usage: python3 tools/test/test-qemu-run-gdb-bind.py
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
RUNNER = ROOT / "tools/qemu/run.sh"

FAKE_QEMU = """#!/usr/bin/env bash
printf '%s\\n' "$@" > "${FAKE_QEMU_ARGV}"
"""


@unittest.skipUnless(shutil.which("bash") and os.name == "posix", "needs a POSIX bash host")
class QemuRunGdbBind(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="duetos-gdb-bind-"))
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

    def com2_spec(self) -> str:
        argv = self.argv_file.read_text(encoding="utf-8").splitlines()
        serial_specs = [argv[i + 1] for i, a in enumerate(argv[:-1]) if a == "-serial"]
        self.assertEqual(len(serial_specs), 2, f"expected COM1 + COM2 -serial specs, got {serial_specs}")
        return serial_specs[1]

    def test_default_binds_loopback_only(self) -> None:
        proc = self.run_launcher()
        self.assertEqual(proc.returncode, 0, proc.stderr[-2000:])
        spec = self.com2_spec()
        self.assertRegex(spec, r"^tcp:127\.0\.0\.1:[0-9]+,server=on,wait=off$")
        self.assertNotIn("WARNING: GDB stub reachable", proc.stderr)

    def test_explicit_bind_is_honoured_and_warned(self) -> None:
        proc = self.run_launcher(DUETOS_GDB_BIND="0.0.0.0")
        self.assertEqual(proc.returncode, 0, proc.stderr[-2000:])
        self.assertRegex(self.com2_spec(), r"^tcp:0\.0\.0\.0:[0-9]+,server=on,wait=off$")
        self.assertIn("WARNING: GDB stub reachable on 0.0.0.0", proc.stderr)

    def test_chardev_option_injection_is_refused(self) -> None:
        proc = self.run_launcher(DUETOS_GDB_BIND="127.0.0.1,server=on,wait=off,ipv4=off")
        self.assertEqual(proc.returncode, 2, proc.stderr[-2000:])
        self.assertIn("is not an IPv4 address literal", proc.stderr)
        self.assertFalse(self.argv_file.exists(), "QEMU must not be launched with a rejected bind")

    def test_out_of_range_octet_is_refused(self) -> None:
        proc = self.run_launcher(DUETOS_GDB_BIND="999.1.1.1")
        self.assertEqual(proc.returncode, 2, proc.stderr[-2000:])
        self.assertIn("is not an IPv4 address literal", proc.stderr)
        self.assertFalse(self.argv_file.exists(), "QEMU must not be launched with a rejected bind")

    @unittest.skipUnless(shutil.which("python3"), "the bind probe needs python3")
    def test_unassigned_address_fails_cleanly(self) -> None:
        # 192.0.2.1 is TEST-NET-1 (RFC 5737): never assigned to a real host,
        # so both the default-port probe and the ephemeral fallback fail.
        proc = self.run_launcher(DUETOS_GDB_BIND="192.0.2.1")
        self.assertEqual(proc.returncode, 2, proc.stderr[-2000:])
        self.assertIn("cannot bind any port on DUETOS_GDB_BIND=192.0.2.1", proc.stderr)
        self.assertNotIn("Traceback", proc.stderr)
        self.assertFalse(self.argv_file.exists(), "QEMU must not be launched without a bindable listener")

    def test_pty_transport_ignores_bind(self) -> None:
        proc = self.run_launcher(DUETOS_GDB_TRANSPORT="pty", DUETOS_GDB_BIND="not-an-ip")
        self.assertEqual(proc.returncode, 0, proc.stderr[-2000:])
        self.assertEqual(self.com2_spec(), "pty")


if __name__ == "__main__":
    unittest.main()
