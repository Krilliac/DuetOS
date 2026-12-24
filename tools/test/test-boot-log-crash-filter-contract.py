#!/usr/bin/env python3
"""A crash in a boot log must fail every tool that reads boot logs.

The scanners used to drop every fault line that contained "expected", which
also drops "KERNEL PANIC: Acquire unexpectedly failed". This test runs the real
scripts on a log cut from a clean boot (fixtures/clean-boot-log.txt), on the
same log with a crash added, and, for the scripts that boot a VM, with a fake
QEMU that replays a log and exits with a chosen code.
"""

from __future__ import annotations

import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TEST_DIR = ROOT / "tools" / "test"
CLEAN = (TEST_DIR / "fixtures" / "clean-boot-log.txt").read_text(encoding="utf-8")
UEFI_MARKERS = (
    "DuetOS UEFI loader v0\n[uefi-b1] kernel ELF: valid x86_64 image\n[uefi-b2] ok\n[uefi-b3] ok\n"
    "[boot] DuetOS kernel reached long mode.\n[boot] UEFI handoff verified\n"
)
# The second one is kernel/ipc/kobject.cpp's own message; the next two are made up
# so that the other words the old filters skipped appear in a crash as well.
CRASHES = (
    "KERNEL PANIC: Acquire unexpectedly failed",
    "[panic] ipc/kobject: Acquire unexpectedly failed on live object",
    "[PANIC] self-test task died: value differs from the expected one",
    "[panic] mm/slab: injected fault was not contained",
    "=== DUETOS CRASH DUMP BEGIN ===",
)


def find_bash() -> str | None:
    if os.name == "nt":  # not the WSL launcher in System32
        for candidate in (r"C:\Program Files\Git\bin\bash.exe", r"C:\Program Files\Git\usr\bin\bash.exe"):
            if Path(candidate).is_file():
                return candidate
        return None
    return shutil.which("bash")


def load_suite():
    path = TEST_DIR / "live-os-ux-and-security-suite.py"
    spec = importlib.util.spec_from_file_location("live_os_suite", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules["live_os_suite"] = module
    spec.loader.exec_module(module)
    return module


BASH = find_bash()


@unittest.skipIf(BASH is None, "bash not available")
class CrashFilterContract(unittest.TestCase):
    def setUp(self) -> None:
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        self.tmp = Path(holder.name)

    def write(self, name: str, text: str, executable: bool = False) -> Path:
        path = self.tmp / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")
        if executable:
            path.chmod(0o755)
        return path

    def run_script(self, script: Path, *args: str, env: dict[str, str] | None = None):
        merged = dict(os.environ, **(env or {}))
        merged["PATH"] = str(self.tmp / "bin") + os.pathsep + merged["PATH"]
        return subprocess.run(
            [BASH, script.as_posix(), *args], capture_output=True, text=True, encoding="utf-8",
            errors="replace", timeout=120, env=merged,
        )

    def scan(self, text: str) -> dict[str, bool]:
        """True for each log tool that accepts the log."""
        log = self.write("boot.txt", text)
        analyze = self.run_script(TEST_DIR / "boot-log-analyze.sh", log.as_posix())
        recon = self.run_script(ROOT / "tools/hw-recon/duetos-baremetal-recon.sh", "--log", log.as_posix())
        for name, result in (("boot-log-analyze", analyze), ("recon", recon)):
            self.assertIn(result.returncode, (0, 1), f"{name} did not judge the log:\n{result.stdout}{result.stderr}")
        return {
            "boot-log-analyze": analyze.returncode == 0,
            "baremetal-recon": recon.returncode == 0,
            "live-os-suite": bool(load_suite().analyze_serial_health(text)["ok"]),
        }

    def assert_verdict(self, text: str, accepted: bool, why: str) -> None:
        verdicts = self.scan(text)
        wrong = sorted(name for name, ok in verdicts.items() if ok != accepted)
        self.assertEqual(wrong, [], f"{why}: wrong verdict from {wrong}")

    def test_clean_boot_log_passes(self) -> None:
        self.assertIn("bringup-complete", CLEAN)
        self.assertGreater(CLEAN.count("selftest"), 50)
        self.assert_verdict(CLEAN, True, "clean boot")

    def test_crash_fails_every_tool(self) -> None:
        for crash in CRASHES:
            with self.subTest(crash=crash):
                self.assert_verdict(CLEAN + crash + "\n", False, crash)

    def test_shell_help_lines_are_not_a_crash(self) -> None:
        # kernel/shell/shell_debug.cpp and shell_logging.cpp print these.
        help_text = (
            "LOCKDEP PANIC: USAGE: LOCKDEP PANIC ON|OFF\nLOCKDEP PANIC: ARG MUST BE ON OR OFF\n"
            "    FAULT-INJECT PANIC        DELIBERATE KERNEL PANIC\n"
        )
        self.assert_verdict(CLEAN + help_text, True, "shell help")
        glued = "LOCKDEP PANIC: ARG MUST BE ON OR OFF KERNEL PANIC: real\n"
        self.assert_verdict(CLEAN + glued, False, "a crash behind an allowed line")

    def test_allow_list_lines_exist_in_the_kernel(self) -> None:
        source = "\n".join(
            p.read_text(encoding="utf-8", errors="replace") for p in (ROOT / "kernel" / "shell").glob("*.cpp"))
        lines = (TEST_DIR / "known-selftest-lines.txt").read_text(encoding="utf-8").splitlines()
        entries = [line for line in lines if line.strip() and not line.startswith("#")]
        self.assertGreater(len(entries), 0)
        for entry in entries:
            self.assertIn(entry.strip(), source, "allow-list entry that no kernel code prints")

    def vm_tree(self, script: str, log: str, exit_code: int) -> Path:
        """A copy of `script` in a tree whose QEMU replays `log`."""
        for source in TEST_DIR.glob("*.sh"):
            self.write(f"tools/test/{source.name}", source.read_text(encoding="utf-8"), executable=True)
        known = TEST_DIR / "known-selftest-lines.txt"
        if known.is_file():
            self.write("tools/test/known-selftest-lines.txt", known.read_text(encoding="utf-8"))
        replay = self.write("replay.txt", log).as_posix()
        fake = (
            "#!/usr/bin/env bash\nout=/dev/stdout\n"
            'for arg in "$@"; do case "$arg" in file:*) out="${arg#file:}" ;; esac; done\n'
            f'cat "{replay}" > "$out"\nexit {exit_code}\n'
        )
        self.write("bin/qemu-system-x86_64", fake, executable=True)
        self.write("tools/qemu/run.sh", fake, executable=True)
        return self.tmp / "tools" / "test" / script

    def guard(self, log: str, exit_code: int):
        script = self.vm_tree("guard-exploit-selftest-smoke.sh", log, exit_code)
        self.write("build/x/duetos.iso", "iso")
        return self.run_script(script, (self.tmp / "build/x").as_posix())

    def test_guard_smoke_judges_the_whole_boot(self) -> None:
        self.assertIn("[guard-mitigation-selftest] PASS", CLEAN)
        for code in (0, 33, 124):
            result = self.guard(CLEAN, code)
            self.assertEqual(result.returncode, 0, f"exit {code}: {result.stdout}{result.stderr}")
        for crash in CRASHES + ("triple fault",):
            with self.subTest(crash=crash):
                self.assertEqual(self.guard(CLEAN + crash + "\n", 124).returncode, 1)
        self.assertEqual(self.guard(CLEAN, 1).returncode, 1, "QEMU died with exit code 1")

    def uefi(self, log: str, exit_code: int):
        script = self.vm_tree("uefi-smoke.sh", log, exit_code)
        firmware = self.write("OVMF.fd", "fw").as_posix()
        text = script.read_text(encoding="utf-8")
        self.assertIn("/usr/share/ovmf/OVMF.fd", text)
        self.write("tools/test/uefi-smoke.sh", text.replace("/usr/share/ovmf/OVMF.fd", firmware), executable=True)
        self.write("build/x/boot/uefi/BOOTX64.EFI", "efi")
        self.write("build/x/kernel/duetos-kernel.elf", "elf")
        return self.run_script(script, env={"DUETOS_PRESET": "x"})

    def test_uefi_smoke_judges_the_whole_boot(self) -> None:
        for code in (0, 124):
            result = self.uefi(UEFI_MARKERS, code)
            self.assertEqual(result.returncode, 0, f"exit {code}: {result.stdout}{result.stderr}")
        for crash in CRASHES + ("triple fault",):
            with self.subTest(crash=crash):
                self.assertEqual(self.uefi(UEFI_MARKERS + crash + "\n", 124).returncode, 1)
        self.assertEqual(self.uefi(UEFI_MARKERS, 1).returncode, 1, "QEMU died with exit code 1")

    def high_contrast(self, log: str, compare: str):
        script = self.vm_tree("hc-invariant-check.sh", log, 0)
        self.write("tools/qemu/qmp.sh", '#!/usr/bin/env bash\n[ "$1" = screenshot ] && echo P6 > "$2"\nexit 0\n', True)
        self.write("bin/sleep", "#!/usr/bin/env bash\nexit 0\n", executable=True)
        self.write("bin/compare", f"#!/usr/bin/env bash\n{compare}\n", executable=True)
        return self.run_script(script, env={"DUETOS_TIMEOUT": "2", "DUETOS_LOG_DIR": (self.tmp / "out").as_posix()})

    def test_high_contrast_check_needs_a_desktop_and_a_number(self) -> None:
        marker = "[tactility-selftest] PASS (per-effect: shadow=ok, hover=ok, press=ok, glow=ok)\n"
        good = self.high_contrast(marker, "echo 12 >&2; exit 1")
        self.assertEqual(good.returncode, 0, good.stdout + good.stderr)
        self.assertEqual(self.high_contrast("no desktop\n", "echo 12 >&2; exit 1").returncode, 1, "no desktop marker")
        self.assertEqual(self.high_contrast(marker, "exit 1").returncode, 1, "compare printed nothing")
        self.assertEqual(self.high_contrast(marker, "echo 0 >&2; exit 2").returncode, 1, "compare failed")


if __name__ == "__main__":
    unittest.main(verbosity=2)
