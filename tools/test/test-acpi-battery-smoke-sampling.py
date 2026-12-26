#!/usr/bin/env python3
"""acpi-battery-smoke.sh notices when something besides the 2 s poll samples ACPI.

The table in the guest counts battery samples and closes the lid and presses
the button at given counts, so the time between the two says how fast the
samples came. The script used to measure from the first sample on, which is
long before the desktop is up: a boot longer than a minute alone satisfied it,
however fast the samples came afterwards.

This drives the real script in a scratch tree with a stub tools/qemu/run.sh
and a clock of its own (`date` and `sleep` stubs), so no run takes real time.

Run:
    python3 tools/test/test-acpi-battery-smoke-sampling.py
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

LIVE = "[power] chassis=desktop/server acpi=live ec=absent"
ONLINE = "0x1[boot] All subsystems online. Entering idle loop."
BATTERY = "env/power : critical battery shown to the user, percent   val=0x5 (5)"
CLOSED = "[env/power] lid closed -> not locked, nobody signed in\n[env/power] lid closed -> display off"
OPEN = "[env/power] lid open or input -> display on"
BUTTON = "[env/sci] control-method power button -> ACPI shutdown"
DONE = "[shutdown] prepare done"

SLEEP = """#!/usr/bin/env bash
/bin/sleep 0.03
echo $(($(cat "${STUB}/clock") + ${1%%.*})) >"${STUB}/clock.new" && mv "${STUB}/clock.new" "${STUB}/clock"
"""
DATE = """#!/usr/bin/env bash
cat "${STUB}/clock"
"""
# Prints each line of STUB/script when the clock reaches its time.
RUN = """#!/usr/bin/env bash
while IFS=$'\\t' read -r at text; do
    until (($(cat "${STUB}/clock") >= at)); do /bin/sleep 0.005; done
    printf '%b\\n' "${text}"
done <"${STUB}/script"
exec /bin/sleep 60
"""


class SamplingIsTimed(unittest.TestCase):
    def run_script(self, *events: tuple[int, str]) -> subprocess.CompletedProcess[str]:
        tmp = Path(tempfile.mkdtemp(prefix="ab-smoke-"))
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        for name in ("tools/test", "tools/qemu", "build/x86_64-debug", "bin", "stub"):
            (tmp / name).mkdir(parents=True)
        for name in ("acpi-battery-smoke.sh", "gen-power-ssdt.py"):
            shutil.copy(ROOT / "tools/test" / name, tmp / "tools/test" / name)
        (tmp / "build/x86_64-debug/duetos.iso").write_bytes(b"")
        (tmp / "stub/clock").write_text("1000\n")
        lines = [f"{1000 + at}\t{text}" for at, text in events]
        (tmp / "stub/script").write_text("".join(line.replace("\n", "\\n") + "\n" for line in lines))
        for path, text in (("bin/sleep", SLEEP), ("bin/date", DATE), ("tools/qemu/run.sh", RUN)):
            (tmp / path).write_text(text)
            (tmp / path).chmod(0o755)
        env = {k: v for k, v in os.environ.items() if not k.startswith(("AB_", "DUETOS_"))}
        env.update(STUB=str(tmp / "stub"), TMPDIR=str(tmp / "stub"), PATH=f"{tmp / 'bin'}:{env['PATH']}")
        return subprocess.run(
            ["bash", str(tmp / "tools/test/acpi-battery-smoke.sh")],
            env=env, capture_output=True, text=True, timeout=110,
        )

    def test_one_sample_per_poll_passes(self) -> None:
        # Sample 25 closes the lid, 32 opens it, 40 presses the button.
        res = self.run_script((5, LIVE), (15, ONLINE), (20, BATTERY), (55, CLOSED), (69, OPEN), (85, BUTTON), (87, DONE))
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

    def test_a_slow_boot_that_samples_early_passes(self) -> None:
        # As on a busy host without KVM: the lid closes before the desktop is up.
        res = self.run_script((5, LIVE), (60, BATTERY), (90, CLOSED), (110, ONLINE), (111, OPEN), (125, BUTTON), (127, DONE))
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

    def test_a_long_boot_does_not_hide_fast_samples(self) -> None:
        # Every repaint takes a sample: the last 15 of them in 5 s.
        res = self.run_script((5, LIVE), (100, ONLINE), (101, BATTERY), (104, CLOSED), (106, OPEN), (109, BUTTON), (111, DONE))
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
        self.assertIn("samples", res.stderr)

    def test_a_panic_is_named(self) -> None:
        res = self.run_script((5, LIVE), (15, "[panic-precis] mm/kheap: double free caller=0x1"))
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
        self.assertIn("panic while waiting", res.stderr)


if __name__ == "__main__":
    sys.exit(0 if unittest.main(exit=False, verbosity=1).result.wasSuccessful() else 1)
