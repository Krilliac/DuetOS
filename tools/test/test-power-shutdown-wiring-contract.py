#!/usr/bin/env python3
"""Contract: reboot / power-off flush storage first; S3 gating is wired (lane L03).

WHY
    gap-boot-install-update-power:shutdown-no-device-flush
        KernelReboot / KernelHalt reset the chipset (or wrote SLP_TYP=S5)
        with dirty device write caches and no NVMe CC.SHN. Four more entry
        points (shell `shutdown`, settings Shut Down, the ACPI power button,
        shell `halt`) went straight to acpi::AcpiShutdown or `cli; hlt`.
        power/shutdown.{h,cpp} adds the phase-ordered hook table; this
        contract pins that every terminal power path runs it first and that
        no new path bypasses it.
    gap-boot-install-update-power:suspend-no-usb-audio-gpu-fs-participants
        S3 treated drivers that never registered (xHCI, HDA, display,
        virtio-blk, IOMMU) as consenting, and flushed nothing before the
        storage prepares took the disks offline. This contract pins the
        PCI-class veto scan, the pre-prepare flush on S3 and S0ix, and the
        named refusal in the UI.

    Behaviour is proven by tests/host/test_power_shutdown.cpp,
    tests/host/test_power_suspend_gating.cpp and
    tools/test/shutdown-flush-smoke.sh; this file only pins the wiring
    those tests cannot see.

USAGE
    python3 tools/test/test-power-shutdown-wiring-contract.py
"""

from __future__ import annotations

import re
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

# Comments, string literals and character literals. A character literal must
# not follow an identifier / digit character, so C++14 digit separators
# (1'000'000) are left alone, and no literal spans a line break.
_STRIP = re.compile(
    r"//[^\n]*|/\*[\s\S]*?\*/|\"(?:\\.|[^\"\\\n])*\"|(?<![0-9A-Za-z_])'(?:\\.|[^'\\\n])*'",
    re.MULTILINE,
)


# Comments only (string literals kept): inline-asm reset sequences live in strings.
_STRIP_COMMENTS = re.compile(r"//[^\n]*|/\*[\s\S]*?\*/", re.MULTILINE)


def code_only(rel: str) -> str:
    """Source text with comments and string literals blanked out."""
    return _STRIP.sub(" ", (ROOT / rel).read_text(encoding="utf-8"))


def without_comments(rel: str) -> str:
    """Source text with comments blanked out; string literals kept."""
    return _STRIP_COMMENTS.sub(" ", (ROOT / rel).read_text(encoding="utf-8", errors="replace"))


def function_body(source: str, signature_regex: str) -> str:
    """Body (between the outer braces) of the first definition matching the regex."""
    match = re.search(signature_regex + r"[^;{]*\{", source)
    if match is None:
        raise AssertionError(f"definition not found: {signature_regex}")
    depth = 1
    pos = match.end()
    while depth > 0 and pos < len(source):
        if source[pos] == "{":
            depth += 1
        elif source[pos] == "}":
            depth -= 1
        pos += 1
    return source[match.end() : pos - 1]


def first_index(body: str, pattern: str) -> int:
    match = re.search(pattern, body)
    return -1 if match is None else match.start()


class ShutdownWiringContract(unittest.TestCase):
    def assert_before(self, body: str, first: str, second: str, what: str) -> None:
        a = first_index(body, first)
        b = first_index(body, second)
        self.assertGreaterEqual(a, 0, f"{what}: missing {first}")
        self.assertGreaterEqual(b, 0, f"{what}: missing {second}")
        self.assertLess(a, b, f"{what}: {first} must come before {second}")

    def test_kernel_reboot_and_halt_prepare_first(self) -> None:
        src = code_only("kernel/power/reboot.cpp")
        reboot = function_body(src, r"void\s+KernelReboot\s*\(\s*\)")
        halt = function_body(src, r"void\s+KernelHalt\s*\(\s*\)")
        self.assert_before(
            reboot, r"PowerShutdownPrepare\s*\(\s*power::ShutdownKind::Reboot\s*\)", r"AcpiReset\s*\(", "KernelReboot"
        )
        self.assert_before(reboot, r"PowerShutdownPrepare\s*\(", r"Outb\s*\(\s*0xCF9", "KernelReboot")
        self.assert_before(
            halt, r"PowerShutdownPrepare\s*\(\s*power::ShutdownKind::PowerOff\s*\)", r"AcpiShutdown\s*\(", "KernelHalt"
        )

    def test_shell_halt_prepares_before_parking(self) -> None:
        body = function_body(code_only("kernel/shell/shell_dispatch.cpp"), r"void\s+CmdHaltNow\s*\(\s*\)")
        self.assert_before(body, r"PowerShutdownPrepare\s*\(", r"arch::Halt\s*\(", "CmdHaltNow")

    # Direct reset / soft-off writers: the ACPI calls, the 0xCF9 chipset
    # reset, the 8042 pulse-reset (0x64 <- 0xFE) and the QEMU PM1a_CNT soft-off
    # ports (q35 0x604, piix 0xB004, 0x4004). Hex case-insensitive.
    _BYPASS_CODE = re.compile(
        r"\bAcpiReset\s*\(|\bAcpiShutdown\s*\("
        r"|\bOutb\s*\(\s*0x[cC][fF]9\b"
        r"|\bOutb\s*\(\s*0x64\s*,\s*0x[fF][eE]\b"
        r"|\bOutw\s*\(\s*0x(?:604|[bB]004|4004)\b"
    )
    # Deliberate triple fault: load an empty IDT, then raise an exception.
    _BYPASS_ASM = re.compile(r"\blidt\b[^\n]*\bint\s*\$?3\b|\blidt\b[^\n]*\bud2\b")
    # reboot.cpp is the one sanctioned writer; kernel/acpi/ implements the
    # ACPI calls; bsod.cpp's 8042 reset is the panic path, which must not run
    # sched::Mutex-taking flush hooks (ShutdownPrepare skips them on panic).
    _BYPASS_ALLOWED = ("kernel/power/reboot.cpp", "kernel/diag/bsod.cpp")

    def test_no_power_path_bypasses_kernel_reboot_or_halt(self) -> None:
        """Every chipset reset / soft-off writer outside reboot.cpp + the ACPI layer skips the flush."""
        listed = subprocess.run(
            ["git", "ls-files", "kernel/*.cpp", "kernel/*.h", "kernel/*.inc"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=True,
        ).stdout.split()
        offenders = []
        for rel in listed:
            if rel in self._BYPASS_ALLOWED or rel.startswith("kernel/acpi/"):
                continue
            for lineno, line in enumerate(code_only(rel).splitlines(), 1):
                if self._BYPASS_CODE.search(line):
                    offenders.append(f"{rel}:{lineno}: {line.strip()}")
            for lineno, line in enumerate(without_comments(rel).splitlines(), 1):
                if self._BYPASS_ASM.search(line):
                    offenders.append(f"{rel}:{lineno}: {line.strip()}")
        self.assertEqual(offenders, [], "reboot / power-off must go through core::KernelReboot / KernelHalt")

    def test_bypass_patterns_catch_every_known_writer(self) -> None:
        """The guard is only as good as its patterns: each must match the sanctioned writers."""
        reboot = code_only("kernel/power/reboot.cpp")
        for writer in (
            r"acpi::AcpiReset()",
            r"acpi::AcpiShutdown()",
            r"arch::Outb(0xCF9, 0x02)",
            r"arch::Outb(0x64, 0xFE)",
            r"arch::Outw(0x604, 0x2000)",
            r"arch::Outw(0xB004, 0x2000)",
            r"arch::Outw(0x4004, 0x3400)",
        ):
            self.assertRegex(writer, self._BYPASS_CODE)
        for needle in (r"AcpiReset\s*\(", r"AcpiShutdown\s*\(", r"Outb\s*\(\s*0x64", r"Outw\s*\(\s*0xB004"):
            self.assertRegex(reboot, needle)
        self.assertRegex(without_comments("kernel/power/reboot.cpp"), self._BYPASS_ASM)
        self.assertRegex(code_only("kernel/diag/bsod.cpp"), self._BYPASS_CODE)

    def test_platform_hooks_registered(self) -> None:
        hooks = code_only("kernel/power/shutdown_hooks.cpp")
        init = function_body(hooks, r"void\s+PowerShutdownInit\s*\(\s*\)")
        for needle in (
            r"ShutdownPhase::Filesystem\s*,\s*&SessionRestoreHook",
            r"ShutdownPhase::Filesystem\s*,\s*&QuotaSaveHook",
            r"ShutdownPhase::Filesystem\s*,\s*&KlogPersistHook",
            r"ShutdownPhase::BlockFlush\s*,\s*&BlockFlushAllHook",
            r"ShutdownPhase::ControllerOff\s*,\s*&Fat32CleanHook",
            r"ShutdownPhase::ControllerOff\s*,\s*&drivers::storage::NvmeShutdownPrepare",
            r"ShutdownPhase::ControllerOff\s*,\s*&drivers::storage::AhciShutdownPrepare",
            r"PowerSuspendSetStorageFlush\s*\(\s*&PowerFlushStorage\s*\)",
        ):
            self.assertRegex(init, needle)
        self.assertRegex(function_body(hooks, r"void\s+SessionRestoreHook\s*\("), r"SessionRestoreSave\s*\(")
        self.assertRegex(function_body(hooks, r"void\s+KlogPersistHook\s*\("), r"KlogPersistFlush\s*\(")
        # Usage is otherwise saved every 5 s: an orderly reboot must not lose it.
        self.assertRegex(function_body(hooks, r"void\s+QuotaSaveHook\s*\("), r"QuotaPolicyFlush\s*\(")
        self.assertRegex(function_body(hooks, r"void\s+BlockFlushAllHook\s*\("), r"BlockDeviceFlush\s*\(")
        # The clean mark is the last file system write: after the flush phase (which S3 also runs, so it
        # must not be in it) and before the first controller goes offline.
        self.assertRegex(function_body(hooks, r"void\s+Fat32CleanHook\s*\("), r"Fat32FreezeForShutdown\s*\(")
        self.assert_before(init, r"&Fat32CleanHook", r"&drivers::storage::NvmeShutdownPrepare", "PowerShutdownInit")
        self.assertNotRegex(code_only("kernel/power/suspend.cpp"), r"Fat32FreezeForShutdown")
        self.assertRegex(code_only("kernel/core/boot_bringup.cpp"), r"power::PowerShutdownInit\s*\(\s*\)\s*;")

    def test_suspend_flushes_before_any_prepare(self) -> None:
        src = code_only("kernel/power/suspend.cpp")
        s3 = function_body(src, r"SuspendOutcome\s+PowerSuspendToRam\s*\(\s*\)")
        self.assert_before(s3, r"FlushStorageBeforePrepare\s*\(", r"CollectVerdicts\s*\(", "PowerSuspendToRam")
        s0ix = function_body(src, r"S0ixOutcome\s+PowerEnterS0ix\s*\(\s*u32\s+wake_mask")
        self.assert_before(s0ix, r"FlushStorageBeforePrepare\s*\(", r"\.prepare\s*\(\s*\)", "PowerEnterS0ix")
        # S0ix honours only all-mode vetoes.
        self.assertRegex(s0ix, r"scope\s*!=\s*VetoScope::AllModes")

    def test_unmanaged_device_vetoes_registered_after_s3_selftests(self) -> None:
        main = code_only("kernel/core/main.cpp")
        self.assert_before(
            main,
            r"PowerSuspendSelfTest\s*\(\s*true\s*\)",
            r"power::PowerSuspendVetoUnmanagedDevices\s*\(\s*\)\s*;",
            "main.cpp",
        )
        # s3test=veto (s3-veto-smoke.sh) attempts S3 only once the vetoes exist.
        self.assert_before(
            main,
            r"power::PowerSuspendVetoUnmanagedDevices\s*\(\s*\)\s*;",
            r"power::PowerSuspendVetoSelfTest\s*\(\s*\)\s*;",
            "main.cpp",
        )
        vetoes = code_only("kernel/power/suspend_vetoes.cpp")
        scan = function_body(vetoes, r"u32\s+PowerSuspendVetoUnmanagedDevices\s*\(\s*\)")
        self.assertRegex(scan, r"ClassifyUnmanagedSuspendDevice\s*\(")
        self.assertRegex(scan, r"IommuDetectedVendor\s*\(\s*\)")
        # No TPM2_Shutdown(STATE) is sent, so a started TPM vetoes S3.
        self.assertRegex(scan, r"tpm::TpmPresent\s*\(\s*\)\s*&&\s*PowerSuspendVeto\s*\(")
        self.assertGreaterEqual(len(re.findall(r"VetoScope::S3Only", scan)), 3)
        selftest = function_body(vetoes, r"void\s+PowerSuspendVetoSelfTest\s*\(\s*\)")
        self.assert_before(selftest, r"PowerSuspendToRam\s*\(", r"PowerSuspendLastRefuser\s*\(", "VetoSelfTest")

    def test_nvme_suspend_notifies_before_disable(self) -> None:
        """S3 sends CC.SHN=01b and waits for SHST before CC.EN drops; a failed notify refuses and rolls back."""
        body = function_body(
            code_only("kernel/drivers/storage/nvme.cpp"), r"SuspendVerdict\s+NvmeSuspendPrepare\s*\(\s*\)"
        )
        self.assert_before(body, r"NvmeNormalShutdown\s*\(", r"&\s*~\s*kCcEnable", "NvmeSuspendPrepare")
        self.assertRegex(
            body,
            r"if\s*\(\s*!\s*NvmeNormalShutdown\s*\([^;]*\)\s*\)\s*\{[^}]*"
            r"NvmeSuspendResume\s*\(\s*\)\s*;[^}]*return\s+::duetos::power::SuspendVerdict::Refuse\s*;",
            "NvmeSuspendPrepare: a controller that misses SHST must refuse and roll back through NvmeSuspendResume",
        )

    def test_ahci_suspend_flushes_before_stop(self) -> None:
        """S3 issues FLUSH CACHE EXT on every port it took offline before MSI / engines stop; a failure refuses."""
        body = function_body(
            code_only("kernel/drivers/storage/ahci.cpp"), r"SuspendVerdict\s+AhciSuspendPrepare\s*\(\s*\)"
        )
        self.assert_before(body, r"PortFlushCacheLocked\s*\(", r"DisableControllerMsi\s*\(", "AhciSuspendPrepare")
        self.assert_before(body, r"PortFlushCacheLocked\s*\(", r"PortStop\s*\(", "AhciSuspendPrepare")
        self.assert_before(body, r"PortFlushCacheLocked\s*\(", r"AhciPowerSentinel\s*\(", "AhciSuspendPrepare")
        flush_block = body[first_index(body, r"PortFlushCacheLocked\s*\(") : first_index(body, r"DisableControllerMsi\s*\(")]
        self.assertRegex(flush_block, r"flush_failed\s*=\s*true")
        self.assertRegex(flush_block, r"if\s*\(\s*flush_failed\s*\)[\s\S]*SuspendVerdict::Refuse")

    def test_s3_smoke_requires_storage_notify(self) -> None:
        """The S3 cycle smoke proves the notify / flush ran before the S3 write, not just that S3 cycled."""
        smoke = (ROOT / "tools/test/s3-cycle-smoke.sh").read_text(encoding="utf-8")
        for needle in ("[nvme] suspend-notify ctrl=0 shst=2", "[ahci] suspend-flush ports="):
            self.assertTrue(needle in smoke, f"s3-cycle-smoke.sh must require {needle!r} before the S3 write")

    def test_ui_sleep_names_the_refuser(self) -> None:
        body = function_body(code_only("kernel/core/boot_tasks.cpp"), r"void\s+SleepFromUi\s*\(\s*\)")
        self.assertRegex(body, r"PowerSuspendLastRefuser\s*\(\s*\)")


if __name__ == "__main__":
    unittest.main()
