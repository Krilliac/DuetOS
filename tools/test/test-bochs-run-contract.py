#!/usr/bin/env python3
"""Behavioural test of tools/qemu/bochs-run.sh with a stub Bochs (no emulator needed). Pins:
  - the generated config sends sound to Bochs's dummy driver: on a host without a sound card Bochs 2.8 aborts
    ("buffer overflow detected") before the guest runs otherwise;
  - Bochs gets a terminal type its text display knows, whatever the caller's TERM is (in CI it exited on "unknown");
  - a Bochs that dies at once ends the script with its status, and leaves no process behind;
  - once the sentinel or a kernel panic is in the serial log Bochs is stopped, also when it ignores SIGTERM.
"""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "tools/qemu/bochs-run.sh"

BOCHS = r"""#!/usr/bin/env bash
while [[ $# -gt 0 ]]; do [[ "$1" == -f ]] && rc="$2"; shift; done
[[ "${TERM}" == xterm ]] || exit 99  # ncurses exits on "unknown" and on no TERM
if [[ "${STUB_MODE}" == abort ]]; then exit 134; fi
trap '' TERM
serial="$(sed -n 's/^com1:.*dev=//p' "${rc}")"
if [[ "${STUB_MODE}" == panic ]]; then echo '[panic] CPU halted'; else echo '[smoke] profile=bringup complete'; fi >> "${serial}"
for _ in $(seq 400); do sleep 0.1; done
"""
GRUB = '#!/usr/bin/env bash\nwhile [[ $# -gt 0 ]]; do [[ "$1" == -o ]] && : > "$2"; shift; done\n'


@unittest.skipUnless(sys.platform.startswith("linux"), "needs Linux process handling")
class BochsRun(unittest.TestCase):
    def run_script(self, mode: str) -> tuple[int, float, str, list[str]]:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tools, build = root / "bin", root / "build"
            tools.mkdir()
            (build / "kernel").mkdir(parents=True)
            (build / "kernel/duetos-kernel.elf").write_bytes(b"elf")
            stubs = {"bochs": BOCHS, "grub-mkrescue": GRUB, "xorriso": "#!/bin/sh\n", "mcopy": "#!/bin/sh\n"}
            for name, text in stubs.items():
                (tools / name).write_text(text, encoding="utf-8")
                (tools / name).chmod(0o755)
            for rom in ("bios.bin", "vga.bin"):
                (root / rom).write_bytes(b"rom")
            env = os.environ | {
                "PATH": f"{tools}:{os.environ['PATH']}",
                "STUB_MODE": mode,
                "TERM": "unknown",  # as over ssh or in a CI job
                "DUETOS_BUILD_DIR": str(build),
                "DUETOS_SMOKE_PROFILE": "bringup",
                "DUETOS_TIMEOUT": "30",
                "DUETOS_BOCHS_BIOS": str(root / "bios.bin"),
                "DUETOS_BOCHS_VGABIOS": str(root / "vga.bin"),
            }
            start = time.monotonic()
            rc = subprocess.run([str(SCRIPT)], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode
            took = time.monotonic() - start
            time.sleep(1.5)
            left = subprocess.run(["pgrep", "-af", str(build)], capture_output=True, text=True).stdout.splitlines()
            subprocess.run(["pkill", "-KILL", "-f", str(build)], check=False)
            return rc, took, (build / "bochs-bringup.bxrc").read_text(encoding="utf-8"), left

    def test_a_dead_bochs_ends_the_script_and_leaves_nothing_behind(self) -> None:
        rc, took, config, left = self.run_script("abort")
        self.assertEqual(rc, 134)
        self.assertLess(took, 10)
        self.assertEqual(left, [])
        sound = [line for line in config.splitlines() if line.startswith("sound:")]
        self.assertEqual(sound, ["sound: waveoutdrv=dummy, waveindrv=dummy, midioutdrv=dummy"])

    def test_the_sentinel_stops_a_bochs_that_ignores_sigterm(self) -> None:
        _, took, _, left = self.run_script("ignore-term")
        self.assertLess(took, 20)
        self.assertEqual(left, [])

    def test_a_kernel_panic_ends_the_run(self) -> None:
        _, took, _, left = self.run_script("panic")
        self.assertLess(took, 20)
        self.assertEqual(left, [])


if __name__ == "__main__":
    unittest.main()
