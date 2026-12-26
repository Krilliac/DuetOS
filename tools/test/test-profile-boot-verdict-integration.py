#!/usr/bin/env python3
"""Hostile end-to-end tests for profile-boot-smoke's strict verdict wiring."""

from __future__ import annotations

import os
import shlex
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
PROFILE_RUNNER = ROOT / "tools/test/profile-boot-smoke.sh"
VERIFIER = ROOT / "tools/test/verify-boot-verdict.py"
BASH = Path(r"C:\Program Files\Git\bin\bash.exe") if os.name == "nt" else Path("/bin/bash")


FAKE_RUNNER = r"""#!/usr/bin/env bash
set -eo pipefail
printf '%s\n' "${DUETOS_SMP}" > "${FAKE_SMP_CAPTURE}"
printf '%s\n' "${FAKE_BANNER-[boot] DuetOS build flavor: ${FAKE_FLAVOR:-Debug}}"
printf '%s\n' 'boot : metrics bringup-complete'
case "${FAKE_MODE:-pass}" in
    wrong-order)
        printf '%s\n' '[boot-report] begin'
        printf '%s\n' '[boot-report] result=pass'
        printf '[smp] online=%s/%s\n' "${FAKE_CPUS}" "${FAKE_TOTAL}"
        ;;
    *)
        printf '[smp] online=%s/%s\n' "${FAKE_CPUS}" "${FAKE_TOTAL}"
        printf '%s\n' '[boot-report] begin'
        printf '%s\n' '[boot-report] result=pass'
        ;;
esac
if [[ "${FAKE_MODE:-pass}" == "forged-exit" ]]; then
    printf '%s\n' 'smoke: qemu_rc=33 exit_class=pass exit_phase=n/a'
fi
if [[ -n "${FAKE_SERIAL_LINES:-}" ]]; then
    cat "${FAKE_SERIAL_LINES}"
fi
if [[ "${FAKE_MODE:-pass}" == "truncated" ]]; then
    printf '%s' "[smoke] profile=${FAKE_PROFILE:-bringup} complete"
else
    printf '%s\n' "[smoke] profile=${FAKE_PROFILE:-bringup} complete"
fi
exit "${FAKE_QEMU_RC:-33}"
"""


class ProfileBootVerdictIntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.root = Path(self.tempdir.name)
        (self.root / "tools/test").mkdir(parents=True)
        (self.root / "tools/qemu").mkdir(parents=True)
        (self.root / "bin").mkdir()
        self.build = self.root / "build/x86_64-debug"
        self.build.mkdir(parents=True)

        shutil.copy2(PROFILE_RUNNER, self.root / "tools/test/profile-boot-smoke.sh")
        shutil.copy2(VERIFIER, self.root / "tools/test/verify-boot-verdict.py")
        shutil.copy2(ROOT / "tools/test/boot-flavor.sh", self.root / "tools/test/boot-flavor.sh")
        shutil.copy2(ROOT / "tools/test/lockdep-pairs.sh", self.root / "tools/test/lockdep-pairs.sh")
        shutil.copy2(ROOT / "tools/test/lockdep-allowlist.txt", self.root / "tools/test/lockdep-allowlist.txt")
        self._write_executable(self.root / "tools/qemu/run.sh", FAKE_RUNNER)
        self._write_executable(self.root / "bin/qemu-system-x86_64", "#!/usr/bin/env bash\nexit 0\n")
        self.capture = self.root / "smp.txt"

    @staticmethod
    def _write_executable(path: Path, payload: str) -> None:
        path.write_text(payload, encoding="utf-8", newline="\n")
        path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

    @staticmethod
    def _bash_path(path: Path) -> str:
        resolved = path.resolve()
        if os.name != "nt":
            return str(resolved)
        drive = resolved.drive.rstrip(":").lower()
        return f"/{drive}/{resolved.relative_to(resolved.anchor).as_posix()}"

    def run_profile(
        self,
        *,
        profile: str = "bringup",
        extra_env: dict[str, str] | None = None,
        expected_cpus: int | str,
        observed_cpus: int = 2,
        observed_total: int | None = None,
        mode: str = "pass",
        qemu_rc: int = 33,
    ) -> subprocess.CompletedProcess[str]:
        self.capture.unlink(missing_ok=True)
        env = os.environ.copy()
        env.update(
            {
                "DUETOS_EXPECTED_CPUS": str(expected_cpus),
                "FAKE_CPUS": str(observed_cpus),
                "FAKE_TOTAL": str(observed_cpus if observed_total is None else observed_total),
                "FAKE_MODE": mode,
                "FAKE_QEMU_RC": str(qemu_rc),
                "FAKE_SMP_CAPTURE": str(self.capture),
                "PATH": str(self.root / "bin") + os.pathsep + env.get("PATH", ""),
            }
        )
        for name in ("CI", "GITHUB_ACTIONS", "FAKE_SERIAL_LINES"):
            env.pop(name, None)
        env["FAKE_PROFILE"] = profile
        env.update(extra_env or {})
        return subprocess.run(
            [
                str(BASH),
                self._bash_path(self.root / "tools/test/profile-boot-smoke.sh"),
                profile,
                self._bash_path(self.build),
            ],
            check=False,
            capture_output=True,
            text=True,
            env=env,
            timeout=30,
        )

    def test_exact_two_and_four_cpu_runs_pass_and_drive_qemu(self) -> None:
        for cpus, expected_smp in (
            (2, "2,sockets=1,cores=2,threads=1"),
            (4, "4,sockets=1,cores=2,threads=2"),
        ):
            with self.subTest(cpus=cpus):
                completed = self.run_profile(expected_cpus=cpus, observed_cpus=cpus)
                self.assertEqual(0, completed.returncode, completed.stdout + completed.stderr)
                self.assertEqual(expected_smp, self.capture.read_text(encoding="utf-8").strip())
                self.assertIn(f'"expected_cpus":{cpus}', completed.stdout)
                log = (self.build / "smoke-bringup.log").read_text(encoding="utf-8")
                self.assertTrue(log.endswith("smoke: qemu_rc=33 exit_class=pass exit_phase=n/a\n"))

    def test_ap_shortfall_and_wrong_total_fail_closed(self) -> None:
        for observed, total in ((1, 2), (2, 3)):
            with self.subTest(observed=observed, total=total):
                completed = self.run_profile(
                    expected_cpus=2,
                    observed_cpus=observed,
                    observed_total=total,
                )
                self.assertEqual(1, completed.returncode)
                self.assertIn('"code":"smp_count_mismatch"', completed.stdout)

    def test_wrong_order_forged_exit_and_truncation_fail_closed(self) -> None:
        expected_codes = {
            "wrong-order": "record_order",
            "forged-exit": "duplicate_exit_record",
            "truncated": "malformed_exit_record",
        }
        for mode, code in expected_codes.items():
            with self.subTest(mode=mode):
                completed = self.run_profile(expected_cpus=2, mode=mode)
                self.assertEqual(1, completed.returncode)
                self.assertIn(f'"code":"{code}"', completed.stdout)

    def test_nonpass_host_exit_cannot_be_overridden_by_clean_serial(self) -> None:
        completed = self.run_profile(expected_cpus=2, qemu_rc=0)
        self.assertEqual(1, completed.returncode)
        self.assertIn('"code":"exit_not_pass"', completed.stdout)

    def test_expected_cpu_contract_is_bounded_before_launch(self) -> None:
        for value in (0, 33, "2x"):
            with self.subTest(value=value):
                completed = self.run_profile(expected_cpus=value)
                self.assertEqual(1, completed.returncode)
                self.assertIn("invalid DUETOS_EXPECTED_CPUS", completed.stderr)
                self.assertFalse(self.capture.exists())

    SCRATCH_DISK_WRITTEN = "[virtio-blk-selftest] PASS (irq-completion, 48 requests, read-write)"

    def run_selftest_build(self, *serial_lines: str, **banner: str) -> subprocess.CompletedProcess[str]:
        lines = ["lockdep : inversion detected newly-acquired=selftest-A vs already-held=selftest-B", *serial_lines]
        serial = self.root / "serial-lines.txt"
        serial.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
        return self.run_profile(
            expected_cpus=2,
            extra_env={"FAKE_SERIAL_LINES": self._bash_path(serial), **(banner or {"FAKE_FLAVOR": "Debug +selftests"})},
        )

    def test_bringup_requires_the_virtio_blk_write_lanes(self) -> None:
        completed = self.run_selftest_build(self.SCRATCH_DISK_WRITTEN)
        self.assertEqual(0, completed.returncode, completed.stdout + completed.stderr)
        # Read-only lanes and a self-test that never ran both boot green.
        for lines in ((self.SCRATCH_DISK_WRITTEN.replace("read-write", "read-only"),), ()):
            with self.subTest(lines=lines):
                completed = self.run_selftest_build(*lines)
                self.assertEqual(1, completed.returncode, completed.stdout + completed.stderr)
                self.assertIn("MISSING:  requests, read-write)", completed.stdout)

    def test_a_lost_or_torn_flavor_banner_does_not_switch_requirements_off(self) -> None:
        # Only the banner says whether the self-tests were built in. Without a whole one the
        # write-lane requirement was dropped, and a self-test that only read passed.
        read_only = self.SCRATCH_DISK_WRITTEN.replace("read-write", "read-only")
        banner = "[boot] DuetOS build flavor: debug +asserts +selftests +lockaudit +kaslr"
        # What a kernel with self-tests writes right before its banner.
        klog = "[t~0ms] [C] core/klog : critical-level sanity line   at kernel/log/klog.cpp:1459"
        unreadable = {
            "missing": "",
            "cut before +selftests": banner[:43],
            "cut inside +selftests": banner[:51],
            "another line inside it": banner[:43] + "[I] sched : created task id=3" + banner[43:],
            "only the name is left": "[boot] DuetOS build flavor: ",
            # These look like the whole banner of a build without self-tests.
            "cut after a word, line ended": banner[:42],
            "cut after the name, line ended": banner[:33],
        }
        for what, line in unreadable.items():
            for lanes in (read_only, self.SCRATCH_DISK_WRITTEN):
                with self.subTest(what=what, lanes=lanes[-11:]):
                    completed = self.run_selftest_build(klog, lanes, FAKE_BANNER=line)
                    self.assertEqual(1, completed.returncode, completed.stdout + completed.stderr)
                    self.assertIn("MISSING: a whole '[boot] DuetOS build flavor:' line", completed.stdout)
        # A whole banner still decides: with the self-tests the write lanes are required, without them not.
        # What stands in front of it on the line does not matter: the end is what is read.
        for line, lanes, status in (
            (banner, (klog, self.SCRATCH_DISK_WRITTEN), 0),
            (banner + "\r", (klog, self.SCRATCH_DISK_WRITTEN), 0),
            ("\x1b[0m" + banner, (klog, self.SCRATCH_DISK_WRITTEN), 0),
            (banner, (self.SCRATCH_DISK_WRITTEN,), 0),
            (banner, (klog, read_only), 1),
            ("\x1b[0m" + banner, (klog, read_only), 1),
            (banner[:28] + "release +kaslr", (read_only,), 0),
            (banner[:28] + "release", (), 0),
        ):
            with self.subTest(line=line, lanes=lanes[-1:]):
                completed = self.run_selftest_build(*lanes, FAKE_BANNER=line)
                self.assertEqual(status, completed.returncode, completed.stdout + completed.stderr)
                self.assertNotIn("DuetOS build flavor:' line", completed.stdout)

    @staticmethod
    def _ring3_signatures() -> list[str]:
        script = PROFILE_RUNNER.read_text(encoding="utf-8")
        block = script.split("    ring3)\n        scenario=(\n", 1)[1].split("\n        )\n", 1)[0]
        return shlex.split(block, comments=True)

    def run_ring3(
        self,
        *,
        not_built: tuple[str, ...] = (),
        omit_prefixes: tuple[str, ...] = (),
        ci: bool = False,
    ) -> subprocess.CompletedProcess[str]:
        lines = [f"[pe-compat-smoke] not built: {label}" for label in not_built]
        lines += [sig for sig in self._ring3_signatures() if not sig.startswith(omit_prefixes)]
        serial = self.root / "serial-lines.txt"
        serial.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
        extra = {"FAKE_SERIAL_LINES": self._bash_path(serial)}
        if ci:
            extra["CI"] = "true"
        return self.run_profile(profile="ring3", expected_cpus=2, extra_env=extra)

    PE32_SMOKE = ("[pe32] ",)
    PE32_SEH = ("[pe32_seh] ", "[ring3-pe32-seh] ")
    PE32_BOTH = ("ring3-pe32-smoke", "ring3-pe32-seh")

    def test_ring3_with_every_signature_passes(self) -> None:
        completed = self.run_ring3()
        self.assertEqual(0, completed.returncode, completed.stdout + completed.stderr)

    def test_unbuilt_pe32_fixtures_are_skipped_out_loud(self) -> None:
        completed = self.run_ring3(not_built=self.PE32_BOTH, omit_prefixes=self.PE32_SMOKE + self.PE32_SEH)
        self.assertEqual(0, completed.returncode, completed.stdout + completed.stderr)
        self.assertEqual(12, completed.stdout.count("SKIP (fixture ring3-pe32-"), completed.stdout)

    def test_missing_pe32_lines_from_a_built_fixture_fail(self) -> None:
        completed = self.run_ring3(omit_prefixes=self.PE32_SMOKE)
        self.assertEqual(1, completed.returncode, completed.stdout + completed.stderr)
        # One fixture being absent excuses only its own lines.
        completed = self.run_ring3(not_built=("ring3-pe32-seh",), omit_prefixes=self.PE32_SMOKE + self.PE32_SEH)
        self.assertEqual(1, completed.returncode, completed.stdout + completed.stderr)

    def test_ci_never_skips_pe32_signatures(self) -> None:
        completed = self.run_ring3(
            not_built=self.PE32_BOTH, omit_prefixes=self.PE32_SMOKE + self.PE32_SEH, ci=True
        )
        self.assertEqual(1, completed.returncode, completed.stdout + completed.stderr)


if __name__ == "__main__":
    unittest.main()
