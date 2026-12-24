#!/usr/bin/env python3
"""watchdog-smoke.sh never leaves a VM behind.

A `hang i6300esb` run lost its caller on a build machine and its VM ran on
for 100 minutes with the build tree locked: the script started QEMU without
a time limit, and only its own EXIT trap ever ended the VM.

This drives the real watchdog-smoke.sh, copied into a scratch tree next to a
stub tools/qemu/run.sh (no emulator needed), and checks:

  - every mode hands run.sh a DUETOS_TIMEOUT, so QEMU ends by itself even
    when the script is killed outright and no trap runs;
  - the limit is longer than every wait the mode itself can make, so it
    never ends a run the script would still have judged;
  - the VM is gone when the script ends: after a PASS, after a FAIL, and
    after SIGTERM, SIGHUP or SIGINT in the middle of a run;
  - a panic is a FAIL wherever none was asked for, in every form the kernel
    prints it (only one of them says "PANIC"), and also when the reset would come
    only after the watched time;
  - `panic` boots a disk with a crash-dump partition and wants the dump on it
    before the countdown starts;
  - `panic` and `spin` (a kernel that notices its own hang) want the reset
    inside a window that starts when the dump is out, and `spin` boots one
    CPU, because other CPUs would keep the machine alive.

Run:
    python3 tools/test/test-watchdog-smoke-time-limit.py
"""

from __future__ import annotations

import os
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "tools/test/watchdog-smoke.sh"

# Stub VM: records the time limit it was given and its pid, prints STUB_LOG,
# then lives for STUB_LIFE seconds unless somebody ends it.
RUN_STUB = r"""#!/usr/bin/env bash
printf '%s' "${DUETOS_TIMEOUT-unset}" > "${STUB_OUT}/timeout"
printf '%s' "${DUETOS_SMP-unset}" > "${STUB_OUT}/smp"
printf '%s' "${DUETOS_EXTRA_CMDLINE-}" > "${STUB_OUT}/cmdline"
printf '%s' "${DUETOS_NVME_CRASHDUMP-unset}" > "${STUB_OUT}/crashdump"
echo $$ > "${STUB_OUT}/pid"
printf '%b\n' "${STUB_LOG:-}"
exec sleep "${STUB_LIFE:-300}"
"""

BOOT = 3  # WD_BOOT_TIMEOUT
WATCH = 2  # WD_HUNG_SECS and WD_CONTROL_SECS
ARMED = "[watchdog] armed ich9-tco timeout=64s"


def alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True


def default_signals() -> None:
    """Run in the child: bash cannot trap a signal that was ignored when it
    started, and `nohup` or a background job hands that state down."""
    for sig in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
        signal.signal(sig, signal.SIG_DFL)


class WatchdogSmokeTimeLimit(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="wd-smoke-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        (self.tmp / "tools/test").mkdir(parents=True)
        (self.tmp / "tools/qemu").mkdir(parents=True)
        (self.tmp / "build/x86_64-debug").mkdir(parents=True)
        (self.tmp / "build/x86_64-debug/duetos.iso").write_bytes(b"")
        self.out = self.tmp / "out"
        self.out.mkdir()
        self.script = self.tmp / "tools/test/watchdog-smoke.sh"
        shutil.copy(SCRIPT, self.script)
        stub = self.tmp / "tools/qemu/run.sh"
        stub.write_text(RUN_STUB)
        stub.chmod(stub.stat().st_mode | stat.S_IXUSR)
        self.addCleanup(self.end_stub)

    def end_stub(self) -> None:
        pid = self.stub_pid(wait=False)
        if pid is not None and alive(pid):
            os.kill(pid, signal.SIGKILL)

    def env(self, log: str, life: int) -> dict[str, str]:
        env = dict(os.environ)
        env.pop("DUETOS_TIMEOUT", None)
        env.pop("DUETOS_SMP", None)
        env.update(
            STUB_OUT=str(self.out),
            STUB_LOG=log,
            STUB_LIFE=str(life),
            TMPDIR=str(self.out),
            WD_BOOT_TIMEOUT=str(BOOT),
            WD_HUNG_SECS=str(WATCH),
            WD_CONTROL_SECS=str(WATCH),
        )
        return env

    def stub_pid(self, wait: bool = True) -> int | None:
        deadline = time.monotonic() + (10 if wait else 0)
        while True:
            try:
                return int((self.out / "pid").read_text())
            except (FileNotFoundError, ValueError):
                if time.monotonic() >= deadline:
                    return None
                time.sleep(0.05)

    def assert_stub_gone(self) -> None:
        pid = self.stub_pid()
        self.assertIsNotNone(pid, "the stub VM never started")
        deadline = time.monotonic() + 5
        while alive(pid) and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertFalse(alive(pid), "the VM outlived the script")

    def run_mode(
        self, mode: str, log: str, life: int = 300, extra: dict[str, str] | None = None
    ) -> subprocess.CompletedProcess[str]:
        env = self.env(log, life)
        env.update(extra or {})
        return subprocess.run(
            ["bash", str(self.script), mode, "tco"],
            env=env,
            capture_output=True,
            text=True,
            timeout=120,
        )

    def limit(self) -> int:
        text = (self.out / "timeout").read_text()
        self.assertRegex(text, r"^[1-9][0-9]*$", "run.sh got no time limit for QEMU")
        return int(text)

    def test_control_has_a_limit_and_ends_the_vm(self) -> None:
        res = self.run_mode("control", ARMED)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        # One wait for the armed line, then the watched time.
        self.assertGreater(self.limit(), BOOT + WATCH)
        self.assertLess(self.limit(), 3 * BOOT + WATCH + 300)
        self.assert_stub_gone()

    def test_load_limit_covers_both_waits(self) -> None:
        res = self.run_mode("load", ARMED + "\n[stress] start")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertGreater(self.limit(), 2 * BOOT + WATCH)
        self.assert_stub_gone()

    def test_off_limit_covers_the_hung_time(self) -> None:
        res = self.run_mode("off", "[watchdog] test hang: every CPU stops now")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertGreater(self.limit(), BOOT + WATCH)
        self.assert_stub_gone()

    def test_hang_limit_covers_the_reset_window(self) -> None:
        # The stub never "resets", so this run fails after BOOT seconds: the
        # hang line is missing. What counts is the limit it started with.
        res = self.run_mode("hang", ARMED)
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
        # Two waits (armed, hang line) and up to 80 s until the reset.
        self.assertGreater(self.limit(), 2 * BOOT + 80)
        self.assert_stub_gone()

    PANIC_START = ARMED + "\n[watchdog] test panic: the kernel panics now\n"
    ON_DISK = "[minidump] disk persist OK (NVMe)\n"
    PANIC_LOG = PANIC_START + ON_DISK + "[panic] CPU halted"

    # First lines of the ways a kernel goes down.
    CRASHES = (
        "[panic-precis] mm/kheap: double free caller=0x1 cpu=0x0 hv=QEMU",
        "[panic] mm/kheap: double free",
        "** CPU EXCEPTION **",
        "[!!! DOUBLE FAULT (vec 8) - ist1 stack ]",
        "=== [wild-kernel-rip] first wild kernel saved-RIP",
        "[init-wedge] PANIC: silent_heartbeats=0x3",
    )

    def test_a_panic_fails_a_run_that_wants_a_working_machine(self) -> None:
        # The VM is still there at the end: 64 s pass before the reset.
        for mode, start in (("control", ARMED), ("load", ARMED + "\n[stress] start"), ("off", self.HANG_LOG)):
            for crash in self.CRASHES:
                with self.subTest(mode=mode, crash=crash):
                    res = self.run_mode(mode, start + "\n" + crash)
                    self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
                    self.assertIn("panicked", res.stderr)
                    self.assert_stub_gone()

    HANG_LOG = ARMED + "\n[watchdog] test hang: every CPU stops now"

    def test_hang_that_is_reset_passes(self) -> None:
        res = self.run_mode("hang", self.HANG_LOG, life=4, extra={"WD_RESET_MIN_SECS": "2", "WD_RESET_MAX_SECS": "12"})
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

    def test_hang_that_panics_fails(self) -> None:
        # The reset came, but after a panic: the hang was not what was tested.
        for crash in self.CRASHES:
            with self.subTest(crash=crash):
                res = self.run_mode(
                    "hang",
                    self.HANG_LOG + "\n" + crash + "\n[panic] CPU halted",
                    life=4,
                    extra={"WD_RESET_MIN_SECS": "2", "WD_RESET_MAX_SECS": "12"},
                )
                self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
                self.assertIn("panicked", res.stderr)

    def test_panic_wants_the_dump_on_disk_first(self) -> None:
        window = {"WD_RESET_MIN_SECS": "2", "WD_RESET_MAX_SECS": "12"}
        end = "[panic] CPU halted"
        for log in (
            self.PANIC_START + end,
            self.PANIC_START + "[minidump] disk persist PARTIAL/FAILED bytes_written=0\n" + end,
            self.PANIC_START + end + "\n" + self.ON_DISK,
            # The line of an earlier dump (a program that crashed) is not enough.
            ARMED + "\n" + self.ON_DISK + "[watchdog] test panic: the kernel panics now\n" + end,
        ):
            with self.subTest(log=log):
                res = self.run_mode("panic", log, life=4, extra=window)
                self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
                self.assertIn("dump", res.stderr)
        self.assertEqual((self.out / "crashdump").read_text(), "1")

    def test_panic_reset_inside_the_window_passes(self) -> None:
        # The stub "resets" 4 s after it printed that the dump is out.
        res = self.run_mode(
            "panic", self.PANIC_LOG, life=4, extra={"WD_RESET_MIN_SECS": "2", "WD_RESET_MAX_SECS": "12"}
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("watchdog_test=panic", (self.out / "cmdline").read_text())
        # Three waits (armed, the panic, the end of the dump) and the window.
        self.assertGreater(self.limit(), 3 * BOOT + 12)

    def test_panic_that_stays_halted_fails(self) -> None:
        res = self.run_mode(
            "panic", self.PANIC_LOG, life=300, extra={"WD_RESET_MIN_SECS": "1", "WD_RESET_MAX_SECS": "3"}
        )
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
        self.assertIn("still", res.stderr)
        self.assert_stub_gone()

    def test_panic_reset_before_the_window_fails(self) -> None:
        res = self.run_mode(
            "panic", self.PANIC_LOG, life=1, extra={"WD_RESET_MIN_SECS": "5", "WD_RESET_MAX_SECS": "12"}
        )
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
        self.assertIn("only", res.stderr)

    def test_panic_without_the_end_of_the_dump_fails(self) -> None:
        res = self.run_mode("panic", ARMED + "\n[watchdog] test panic: the kernel panics now")
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)

    def test_spin_boots_one_cpu(self) -> None:
        res = self.run_mode(
            "spin",
            ARMED + "\n[watchdog] test spin: this CPU stops taking interrupts",
            life=4,
            extra={"WD_RESET_MIN_SECS": "2", "WD_RESET_MAX_SECS": "12"},
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertEqual((self.out / "smp").read_text(), "1")
        self.assertIn("watchdog_test=spin", (self.out / "cmdline").read_text())

    def test_vm_that_ends_early_is_a_fail(self) -> None:
        res = self.run_mode("control", ARMED, life=1)
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
        self.assertIn("reset after", res.stderr)

    def test_signals_end_the_vm(self) -> None:
        for sig in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
            with self.subTest(sig=sig.name):
                (self.out / "pid").unlink(missing_ok=True)
                env = self.env(ARMED, 300)
                env["WD_CONTROL_SECS"] = "60"
                proc = subprocess.Popen(
                    ["bash", str(self.script), "control", "tco"],
                    env=env,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    start_new_session=True,
                    preexec_fn=default_signals,
                )
                try:
                    self.assertIsNotNone(self.stub_pid(), "the stub VM never started")
                    time.sleep(0.5)
                    proc.send_signal(sig)
                    proc.wait(timeout=15)
                finally:
                    if proc.poll() is None:
                        proc.kill()
                self.assertNotEqual(proc.returncode, 0)
                self.assert_stub_gone()


if __name__ == "__main__":
    sys.exit(0 if unittest.main(exit=False, verbosity=1).result.wasSuccessful() else 1)
