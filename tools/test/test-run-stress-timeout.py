#!/usr/bin/env python3
"""The default time limit of tools/qemu/run-stress.sh fits every mode.

Most stress modes run for one window of `secs`. The scheduler benchmark runs
three, after waiting for the machine to go quiet, so a limit made for the
other modes reports a healthy kernel as FAIL.

Runs the real script in a scratch tree with a stand-in run.sh that records
the limit it was given. The time the benchmark needs comes from the constants
in kernel/diag/sched_bench.cpp.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "tools/qemu/run-stress.sh"
BENCH = (ROOT / "kernel/diag/sched_bench.cpp").read_text(encoding="utf-8")

# Firmware, GRUB and kernel bring-up: the allowance the other modes get.
BOOT_SECS = 30


def constant(name: str) -> int:
    m = re.search(rf"\b{name} = (\d+);", BENCH)
    assert m is not None, f"{name} not found in sched_bench.cpp"
    return int(m.group(1))


def bench_secs(secs: int) -> int:
    """The longest healthy run: settle, idle, wake samples, two load phases."""
    hz = constant("kTicksPerSec")
    settle = constant("kSettleWindowsMax")
    wake = 2 * constant("kWakeSamples") // hz
    pauses = 1
    windows = len(re.findall(r"static_cast<u64>\(secs\) \* kTicksPerSec", BENCH)) + 1
    assert windows == 3, "sched_bench.cpp no longer runs one idle and two load windows; update this test"
    return settle + windows * secs + wake + pauses


class RunStressTimeout(unittest.TestCase):
    def run_script(self, *args: str, limit: str | None = None) -> int:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "tools/qemu").mkdir(parents=True)
            shutil.copy(SCRIPT, root / "tools/qemu/run-stress.sh")
            fake_run = root / "tools/qemu/run.sh"
            fake_run.write_text('#!/bin/sh\necho "limit=${DUETOS_TIMEOUT}"\necho "[sched-bench] done"\necho "[stress] done"\n', newline="\n")
            fake_run.chmod(0o755)
            fake_bin = root / "bin"
            fake_bin.mkdir()
            grub = fake_bin / "grub-mkrescue"
            grub.write_text("#!/bin/sh\nexit 0\n", newline="\n")
            grub.chmod(0o755)
            boot = root / "build/x86_64-release/kernel/iso-stage/boot"
            boot.mkdir(parents=True)
            (boot / "duetos-kernel.elf").write_bytes(b"")
            (root / "build/x86_64-release/duetos.iso").write_bytes(b"")

            env = {k: v for k, v in os.environ.items() if not k.startswith("DUETOS_")}
            env["PATH"] = f"{fake_bin}{os.pathsep}{env['PATH']}"
            if limit is not None:
                env["DUETOS_TIMEOUT"] = limit
            r = subprocess.run(
                ["bash", str(root / "tools/qemu/run-stress.sh"), *args],
                env=env, capture_output=True, text=True, check=False,
            )
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            m = re.search(r"^limit=(\d+)$", r.stdout, re.M)
            self.assertIsNotNone(m, r.stdout + r.stderr)
            return int(m.group(1))

    def test_sched_limit_covers_the_longest_healthy_run(self) -> None:
        for secs in (1, 10, 13, 60):
            with self.subTest(secs=secs):
                self.assertGreaterEqual(self.run_script("sched", str(secs)), bench_secs(secs) + BOOT_SECS)
        self.assertGreaterEqual(self.run_script("sched"), bench_secs(10) + BOOT_SECS)

    def test_single_window_modes_keep_their_limit(self) -> None:
        for mode in ("cpu", "mem", "mix", "spin"):
            with self.subTest(mode=mode):
                self.assertEqual(self.run_script(mode, "10"), 10 + BOOT_SECS)

    def test_the_caller_can_still_set_the_limit(self) -> None:
        self.assertEqual(self.run_script("sched", "10", limit="77"), 77)


if __name__ == "__main__":
    unittest.main()
