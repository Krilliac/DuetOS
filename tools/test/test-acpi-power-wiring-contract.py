#!/usr/bin/env python3
"""Contract: ACPI power / IOMMU status wiring from deep-pass lane H7.

WHY
    U18  `PowerSuspendSystem` (S3 or S0ix, picked from the ACPI tables) had
         no production caller: every UI Sleep entry called
         `PowerSuspendToRam` directly, so an S0ix-only laptop was refused.
    U20  `AcpiPowerInstallEcRouting` was called only from host tests, so EC
         `_Qxx` events were classified and counted but never reached the
         power-policy actions.
    U22  The UI showed "IOMMU active" from `IommuEnableEffective()`, which is
         eligibility (build flag + policy + firmware tables). Boot continues
         after a failed `IommuEnableAtBoot`, so the status must read the
         enable outcome, `IommuTranslationActive()`.
    U6   (acpi_sci.cpp share) The SCI route open-coded `kLapicRegId) >> 24`,
         which is wrong under x2APIC; `LapicCurrentId()` is the accessor.

USAGE
    python3 tools/test/test-acpi-power-wiring-contract.py
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def code_only(rel: str) -> str:
    """Source text with comments and string literals blanked out."""
    source = (ROOT / rel).read_text(encoding="utf-8")
    pattern = re.compile(
        r"//[^\n]*|/\*[\s\S]*?\*/|\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'",
        re.MULTILINE,
    )
    return pattern.sub(" ", source)


BOOT_TASKS = code_only("kernel/core/boot_tasks.cpp")
ENVIRONMENT = code_only("kernel/env/environment.cpp")
POWER_ACTIONS = code_only("kernel/env/power_actions.cpp")
ACPI_SCI = code_only("kernel/acpi/acpi_sci.cpp")


class AcpiPowerWiringContract(unittest.TestCase):
    def test_ui_sleep_goes_through_mode_dispatcher(self) -> None:
        self.assertNotRegex(BOOT_TASKS, r"\bPowerSuspendToRam\s*\(")
        self.assertRegex(BOOT_TASKS, r"\bPowerSuspendSystem\s*\(")
        # All three UI entry points (quick launcher, control center, Start).
        self.assertGreaterEqual(len(re.findall(r"\bSleepFromUi\s*\(\s*\)\s*;", BOOT_TASKS)), 3)

    def test_ec_power_routing_installed_in_env_monitor(self) -> None:
        self.assertRegex(ENVIRONMENT, r"\bPowerActionsInstall\s*\(\s*\)\s*;")
        self.assertRegex(ENVIRONMENT, r"\bPowerActionsRun\s*\(")
        # Real callbacks: a null argument would only count the events.
        self.assertRegex(POWER_ACTIONS, r"\bAcpiPowerInstallEcRouting\s*\(\s*&")
        self.assertRegex(POWER_ACTIONS, r"\bAcpiNotifyAddHandler\s*\(")

    def test_both_power_buttons_share_one_way_out(self) -> None:
        # The fixed button and the PNP0C0C one: one function, which ends in the
        # kernel's only power-off path and skips the press that woke the machine.
        self.assertIsNone(re.search(r"\bKernel(Halt|Reboot)\s*\(", ENVIRONMENT))
        self.assertRegex(ENVIRONMENT, r"\bPowerButtonPressed\s*\(")
        self.assertEqual(len(re.findall(r"\bKernel(?:Halt|Reboot)\s*\(", POWER_ACTIONS)), 1)
        body = POWER_ACTIONS[POWER_ACTIONS.index("void PowerButtonPressed(") :]
        body = body[: body.index("\n}")]
        self.assertLess(body.index("PowerButtonIsRequest("), body.index("KernelHalt("))
        # Every env-monitor pass notes a wake first, with or without a press.
        run = POWER_ACTIONS[POWER_ACTIONS.index("void PowerActionsRun(") :]
        run = run[: run.index("\n}")]
        self.assertLess(run.index("NoteWakePass("), run.index("PowerButtonPressed("))

    def test_iommu_status_reads_enable_outcome(self) -> None:
        self.assertNotRegex(BOOT_TASKS, r"\bIommuEnableEffective\s*\(")
        self.assertGreaterEqual(len(re.findall(r"\bIommuTranslationActive\s*\(", BOOT_TASKS)), 3)

    def test_sci_route_uses_x2apic_safe_id(self) -> None:
        self.assertNotRegex(ACPI_SCI, r"kLapicRegId\s*\)\s*>>\s*24")
        self.assertRegex(ACPI_SCI, r"\bLapicCurrentId\s*\(")


if __name__ == "__main__":
    unittest.main()
