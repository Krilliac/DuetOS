#!/usr/bin/env python3
"""Contract: the A/B boot attempt is charged as soon as storage is mounted.

WHY
    A pending (just-installed) kernel spends one of its tries per boot; after
    three failed boots GRUB falls back and the install rolls back. The charge
    used to happen only when the heartbeat thread started, at the very end of
    boot (main.cpp StartHeartbeatThread). A bad update that panicked or hung
    anywhere before that -- security state load, registry, desktop, apps --
    never spent a try, so it boot-looped forever instead of rolling back.

    BootBringupDevices now calls core::BootSlotChargeEarly() right after the
    FAT32 probe (the earliest point the ESP is readable), before everything
    else an update could break. The heartbeat only finishes a charge that
    could not complete (volume busy) or retries its persist; it never charges
    a second time.

    Boot before storage is mounted (PCI, GPU, USB, audio, the storage drivers
    themselves) is counted by GRUB's grubenv counter instead, which this
    charge folds in with min() (tools/test/test-bootslot-grubenv-contract.py).

Runtime proof: tools/test/bootslot-early-charge-smoke.sh boots with
`bootslot_crash=after_charge` and checks the try was persisted.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BRINGUP = (ROOT / "kernel/core/boot_bringup.cpp").read_text(encoding="utf-8")
HEARTBEAT = (ROOT / "kernel/diag/heartbeat.cpp").read_text(encoding="utf-8")
MAIN = (ROOT / "kernel/core/main.cpp").read_text(encoding="utf-8")


def body(src: str, signature: str) -> str:
    start = src.index(signature)
    return src[start : src.index("\n}", start) + 2]


class EarlyCharge(unittest.TestCase):
    def test_charge_right_after_storage_mount(self) -> None:
        devices = body(BRINGUP, "void BootBringupDevices(")
        mount = devices.index("duetos::fs::fat32::Fat32ProbeAllBlockDevices();")
        charge = devices.index("duetos::core::BootSlotChargeEarly();")
        self.assertLess(mount, charge, "charge before the ESP is mounted cannot read the record")
        # Nothing between the mount and the charge but comments (and the
        # close of a scope wrapped around the probe).
        between = devices[mount + len("duetos::fs::fat32::Fat32ProbeAllBlockDevices();") : charge]
        code = [
            ln
            for ln in between.splitlines()
            if ln.strip() and not ln.strip().startswith("//") and ln.strip() != "}"
        ]
        self.assertEqual(code, [], f"work slipped in before the charge: {code}")
        # Everything an update could break later in boot runs after it.
        for later in ("GuardLoadDiskExceptions", "RegistryHiveLoad"):
            self.assertLess(charge, devices.index(later), f"{later} runs before the charge")
        # The heartbeat thread starts much later, in main.cpp.
        self.assertIn("StartHeartbeatThread()", MAIN)

    def test_read_only_esp_logs_one_warn_only(self) -> None:
        # BootSlotNoVolumeHandled WARNs for a read-only ESP; the dev-boot
        # INFO must not contradict it on the same boot.
        step = body(HEARTBEAT, "bool BootSlotStep(")
        self.assertIn("!s_no_layout_logged && !read_only_esp", step)

    def test_heartbeat_never_charges_twice(self) -> None:
        early = body(HEARTBEAT, "void BootSlotChargeEarly(")
        self.assertRegex(early, r"g_boot_attempt_charged\s*=\s*BootSlotStep\(\s*/\*confirm_healthy=\*/false\s*\)")
        # Every heartbeat-side charge is gated on the early one not having
        # completed; the retry itself re-persists (BootSlotTransition).
        calls = [m.start() for m in re.finditer(r"BootSlotStep\(\s*/\*confirm_healthy=\*/false\s*\)", HEARTBEAT)]
        early_at = HEARTBEAT.index("void BootSlotChargeEarly(")
        for at in calls:
            if at > early_at:
                continue  # the early charge itself
            window = HEARTBEAT[max(0, at - 160) : at]
            self.assertIn("if (!g_boot_attempt_charged)", window, "heartbeat charges without checking the early charge")

    def test_crash_hook_fires_after_the_charge(self) -> None:
        early = body(HEARTBEAT, "void BootSlotChargeEarly(")
        self.assertLess(early.index("BootSlotStep("), early.index("bootslot_crash"))


if __name__ == "__main__":
    unittest.main()
