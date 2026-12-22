#!/usr/bin/env python3
"""Contract for QEMU shutdown handling in the shared launcher."""

from __future__ import annotations

import os
import shutil
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from qemu_run_harness import launch  # noqa: E402


ROOT = Path(__file__).resolve().parents[2]


class QemuRunShutdownContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.runner = (ROOT / "tools/qemu/run.sh").read_text(encoding="utf-8")

    def test_smoke_profiles_allow_guest_test_exit_to_terminate_qemu(self) -> None:
        self.assertIn('SMOKE_PROFILE="${DUETOS_SMOKE_PROFILE:-}"', self.runner)
        self.assertIn('DUETOS_SMOKE_ISO:-', self.runner)
        self.assertIn('SHUTDOWN_ARGS=()', self.runner)
        self.assertIn('if [[ -n "${SMOKE_PROFILE}" || -n "${DUETOS_SMOKE_ISO:-}" ]]', self.runner)
        self.assertIn('"${SHUTDOWN_ARGS[@]}"', self.runner)

    def test_interactive_launcher_keeps_shutdown_state_for_diagnostics(self) -> None:
        self.assertIn('SHUTDOWN_ARGS=(-no-shutdown)', self.runner)
        self.assertIn('echo "[run.sh] smoke profile: allowing QEMU to exit on guest TestExit"', self.runner)

    def test_timeout_cannot_be_misreported_as_a_clean_qemu_exit(self) -> None:
        self.assertNotIn("--preserve-status", self.runner)
        self.assertIn("--kill-after=5", self.runner)

    def test_honors_out_of_tree_duetos_build_dir_override(self) -> None:
        self.assertIn('BUILD_DIR="${DUETOS_BUILD_DIR:-${REPO_ROOT}/build/${PRESET}}"', self.runner)


@unittest.skipUnless(shutil.which("bash") is not None and os.name == "posix", "needs a POSIX bash host")
class QemuRunShutdownEndToEnd(unittest.TestCase):
    """The argv run.sh actually hands QEMU, not just the strings in the script."""

    def test_interactive_launch_keeps_no_shutdown(self) -> None:
        res = launch(self, ["@ISO"])
        self.assertEqual(res.proc.returncode, 0, res.proc.stderr[-3000:])
        self.assertIsNotNone(res.argv, res.proc.stderr[-3000:])
        self.assertIn("-no-shutdown", res.argv)

    def test_smoke_iso_launch_drops_no_shutdown(self) -> None:
        res = launch(self, [], {"DUETOS_SMOKE_ISO": "@ISO"})
        self.assertEqual(res.proc.returncode, 0, res.proc.stderr[-3000:])
        self.assertIsNotNone(res.argv, res.proc.stderr[-3000:])
        self.assertNotIn("-no-shutdown", res.argv)

    def test_smoke_iso_with_vfio_still_drops_no_shutdown(self) -> None:
        res = launch(self, ["--vfio", "03:00.0"], {"DUETOS_SMOKE_ISO": "@ISO"})
        self.assertEqual(res.proc.returncode, 0, res.proc.stderr[-3000:])
        self.assertIsNotNone(res.argv, res.proc.stderr[-3000:])
        self.assertNotIn("-no-shutdown", res.argv)
        self.assertIn("vfio-pci,host=0000:03:00.0,id=vfio0", res.argv)

    def test_failed_iso_build_says_why_and_never_boots(self) -> None:
        reason = "xorriso : FAILURE : No space left on device"
        for env in ({"DUETOS_AUTOLOGIN": "1"}, {"DUETOS_SMOKE_PROFILE": "bringup"}):
            with self.subTest(env=env):
                res = launch(self, [], {**env, "DUETOS_TEST_GRUB_FAIL": reason})
                self.assertNotEqual(res.proc.returncode, 0)
                self.assertIn("ISO build failed", res.proc.stderr)
                self.assertIn(reason, res.proc.stderr)
                self.assertIsNone(res.argv)


if __name__ == "__main__":
    unittest.main()
