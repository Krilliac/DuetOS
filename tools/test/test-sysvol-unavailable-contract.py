#!/usr/bin/env python3
"""Contract: an untrusted system-volume selection never reads as "no store".

WHY
    When DuetOS volumes exist but none can be trusted this boot (the
    selection is Ambiguous / NoMatch, or a selection was revoked), there is
    no system volume (fs/system_volume.h). Consumers of the system files
    must not treat that like "no DuetOS volume at all": for the TPM sealed
    baseline that would load the store as Absent -> NoStore -> verdict
    UNPINNED, so a crafted stick could turn a detection into a silent first
    boot. So:
      - the TPM baseline store loads as IoError (-> Error -> boot integrity
        CHANGED) when SystemVolumeUnavailable(), with a loud WARN and a
        "baseline=UNAVAILABLE ... possible-tampering" serial line,
      - GUARD.DAT loading says "system volume UNAVAILABLE", not "no volume",
      - boot runs a late storage pass (new devices only, then a full
        selection pass) at the end of device bring-up and on every
        iteration of the deferred peexec / elfexec volume waits, so a disk
        registered after the first probe-all still reaches the selection.

Selection behaviour itself: tests/host/test_system_volume_w2r.cpp.
"""

from __future__ import annotations

import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TPM_BOOT = (ROOT / "kernel/drivers/tpm/tpm_baseline_boot.cpp").read_text(encoding="utf-8")
GUARD = (ROOT / "kernel/security/guard.cpp").read_text(encoding="utf-8")
BRINGUP = (ROOT / "kernel/core/boot_bringup.cpp").read_text(encoding="utf-8")
SYSVOL = (ROOT / "kernel/fs/system_volume.cpp").read_text(encoding="utf-8")


def body(src: str, signature: str) -> str:
    start = src.index(signature)
    return src[start : src.index("\n}", start) + 2]


class SysvolUnavailableContract(unittest.TestCase):
    def test_tpm_store_unavailable_is_io_error(self) -> None:
        fn = body(TPM_BOOT, "TpmStoreLoad LoadStore(")
        self.assertIn("fs::SystemVolumeUnavailable() ? TpmStoreLoad::IoError : TpmStoreLoad::Absent", fn)

    def test_tpm_initcall_reports_unavailable(self) -> None:
        fn = body(TPM_BOOT, "::duetos::core::Result<void> SealedBaselineInitcall()")
        warn = fn.index("if (fs::SystemVolumeUnavailable())")
        check = fn.index("TpmRunSealedBaselineCheck(")
        self.assertLess(warn, check)
        self.assertIn("KLOG_WARN(", fn[warn:check])
        self.assertIn("baseline=UNAVAILABLE", fn[warn:check])
        self.assertIn("possible-tampering", fn[warn:check])

    def test_guard_reports_unavailable(self) -> None:
        fn = body(GUARD, "void LoadDiskExceptions()")
        unavailable = fn.index("fs::SystemVolumeUnavailable()")
        no_volume = fn.index("no DuetOS-owned FAT32 volume")
        self.assertLess(unavailable, no_volume)
        self.assertIn("UNAVAILABLE", fn[unavailable:no_volume])

    def test_late_storage_pass_wired(self) -> None:
        devices = body(BRINGUP, "void BootBringupDevices(bool force_net_smoke)")
        self.assertEqual(devices.count("duetos::fs::SystemVolumeLateStoragePass();"), 1)
        for task in ("void PeexecDeferredTask(void*)", "void ElfexecDeferredTask(void*)"):
            fn = body(BRINGUP, task)
            loop = fn.index("for (duetos::u32 tries = 0; tries < 400; ++tries)")
            late = fn.index("duetos::fs::SystemVolumeLateStoragePass();", loop)
            first_check = fn.index("fat::Fat32Volume(0)", loop)
            self.assertLess(late, first_check, f"{task}: late pass must run before the volume-0 early stop")
        late_pass = body(SYSVOL, "void SystemVolumeLateStoragePass()")
        # Only devices new since the last probe-all pass, never RAM disks or
        # partition views (GptProbeAllBlockDevices would warn for each).
        self.assertIn("fat32::internal::Fat32ProbeAllSaw(h)", late_pass)
        self.assertIn("BlockDeviceIsRamBacked(h)", late_pass)
        self.assertIn("BlockDeviceIsPartition(h)", late_pass)
        self.assertIn("gpt::GptProbe(h, &disk_index)", late_pass)
        self.assertNotIn("gpt::GptProbeAllBlockDevices();", late_pass)
        self.assertIn("fat32::Fat32ProbeNewBlockDevices();", late_pass)


if __name__ == "__main__":
    unittest.main()
