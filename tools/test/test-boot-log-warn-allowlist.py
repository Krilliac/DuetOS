#!/usr/bin/env python3
"""boot-log-analyze.sh --strict-warnings fails on a warning or worse that nobody explained."""
import pathlib
import shutil
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
SCRIPT = "tools/test/boot-log-analyze.sh"

HEALTHY = (
    "[boot] DuetOS build flavor: release +kaslr\r\n"
    "[t=1.000ms] \x1b[33m[W] \x1b[0mseal : no TPM and no boot passphrase: accounts are NOT saved to disk (RAM-only).\r\n"
    "[t=2.000ms] [I] boot : metrics bringup-complete\r\n"
)
UNEXPLAINED = "[t=3.000ms] \x1b[33m[W] \x1b[0mnet/stack : something nobody explained\r\n"
UNEXPLAINED_ERROR = "[t=3.000ms] \x1b[31m[E] \x1b[0mfs/fat32 : volume metadata corrupt, giving up\r\n"
UNEXPLAINED_CRITICAL = "[t=3.000ms] \x1b[35m[C] \x1b[0mmm/heap : something critical\r\n"
# The one error a healthy boot may print: an AP missed its window under TCG.
EXPLAINED_ERROR = "[t=3.000ms] \x1b[31m[E] \x1b[0march/smp : AP never signalled online, giving up\r\n"


def analyze(log_text: str, *flags: str) -> subprocess.CompletedProcess:
    with tempfile.TemporaryDirectory() as tmp:
        log = pathlib.Path(tmp) / "serial.log"
        log.write_bytes(log_text.encode())
        return subprocess.run(
            [shutil.which("bash"), SCRIPT, *flags, log.as_posix()], cwd=ROOT, capture_output=True, text=True
        )


class StrictWarnings(unittest.TestCase):
    def test_allow_listed_warnings_pass(self):
        result = analyze(HEALTHY, "--strict-warnings")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_an_unexplained_warning_fails_and_is_shown(self):
        result = analyze(HEALTHY + UNEXPLAINED, "--strict-warnings")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("something nobody explained", result.stdout)

    def test_an_unexplained_error_fails_and_is_shown(self):
        result = analyze(HEALTHY + UNEXPLAINED_ERROR, "--strict-warnings")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("volume metadata corrupt", result.stdout)

    def test_an_unexplained_critical_line_fails_and_is_shown(self):
        result = analyze(HEALTHY + UNEXPLAINED_CRITICAL, "--strict-warnings")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("something critical", result.stdout)

    def test_an_allow_listed_error_passes(self):
        result = analyze(HEALTHY + EXPLAINED_ERROR, "--strict-warnings")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_without_the_flag_a_warning_does_not_fail(self):
        result = analyze(HEALTHY + UNEXPLAINED)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


class CiRunsIt(unittest.TestCase):
    def test_the_release_boot_log_ci_captures_is_checked(self):
        workflow = (ROOT / ".github" / "workflows" / "build.yml").read_text(encoding="utf-8")
        self.assertIn(
            "bash tools/test/boot-log-analyze.sh --strict-warnings build/x86_64-release/autologin-gate.log", workflow
        )


if __name__ == "__main__":
    unittest.main()
