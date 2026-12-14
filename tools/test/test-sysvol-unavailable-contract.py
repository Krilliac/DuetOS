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
      - a revoke after those reads re-publishes: the TPM verdict becomes
        CHANGED with a "baseline=UNAVAILABLE ... revoked" line, and the
        GUARD.DAT exceptions the volume supplied are withdrawn (both hooks
        registered before their read, SystemVolumeOnRevoke),
      - boot starts the "sysvol-settle" task at the end of device bring-up:
        a late storage pass (new devices only, then a full selection pass)
        every 0.5 s until 30 s after the last block registration, so a disk
        registered after the first probe-all still reaches the selection,
      - every GPT / FAT32 probe-all pass at boot (the first one, the settle
        task, the deferred peexec / elfexec volume waits) holds the one
        storage-pass mutex: GptProbe scans with static scratch.

Selection behaviour itself: tests/host/test_system_volume_w2r.cpp.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TPM_BOOT = (ROOT / "kernel/drivers/tpm/tpm_baseline_boot.cpp").read_text(encoding="utf-8")
GUARD = (ROOT / "kernel/security/guard.cpp").read_text(encoding="utf-8")
BRINGUP = (ROOT / "kernel/core/boot_bringup.cpp").read_text(encoding="utf-8")
SYSVOL = (ROOT / "kernel/fs/system_volume.cpp").read_text(encoding="utf-8")
FAT32 = (ROOT / "kernel/fs/fat32.cpp").read_text(encoding="utf-8")
TPM_MEASURE = (ROOT / "kernel/drivers/tpm/tpm_measure.cpp").read_text(encoding="utf-8")


def body(src: str, signature: str) -> str:
    start = src.index(signature)
    return src[start : src.index("\n}", start) + 2]


class SysvolUnavailableContract(unittest.TestCase):
    def test_tpm_store_unavailable_is_io_error(self) -> None:
        fn = body(TPM_BOOT, "TpmStoreLoad LoadStore(")
        self.assertIn("fs::SystemVolumeUnavailable() ? TpmStoreLoad::IoError : TpmStoreLoad::Absent", fn)

    def test_tpm_initcall_reports_unavailable(self) -> None:
        fn = body(TPM_BOOT, "::duetos::core::Result<void> SealedBaselineInitcall()")
        hook = fn.index("fs::SystemVolumeOnRevoke(&OnSystemVolumeRevoked)")
        warn = fn.index("if (fs::SystemVolumeUnavailable())")
        check = fn.index("TpmRunSealedBaselineCheck(")
        self.assertLess(hook, check)
        self.assertLess(warn, check)
        self.assertIn("KLOG_WARN(", fn[warn:check])
        self.assertIn("baseline=UNAVAILABLE", fn[warn:check])
        self.assertIn("possible-tampering", fn[warn:check])

    def test_tpm_revoke_republishes(self) -> None:
        fn = body(TPM_BOOT, "::duetos::core::Result<void> SealedBaselineInitcall()")
        applied = fn.index("TpmApplySealedBaselineOutcome(outcome);")
        checked = fn.index("__atomic_store_n(&g_checked, true", applied)
        late = fn.index("__atomic_load_n(&g_revoked", checked)
        self.assertLess(late, fn.index("RepublishUnavailable();", late) + 1)
        hook = body(TPM_BOOT, "void OnSystemVolumeRevoked()")
        self.assertLess(hook.index("g_revoked, true"), hook.index("g_checked"))
        self.assertIn("RepublishUnavailable();", hook)
        rep = body(TPM_BOOT, "void RepublishUnavailable()")
        self.assertIn("__atomic_exchange_n(&g_republished, true", rep)
        self.assertIn("TpmApplySealedBaselineOutcome(TpmSealedBaselineOutcome::Error)", rep)
        self.assertIn("baseline=UNAVAILABLE system-volume=revoked possible-tampering", rep)

    def test_guard_revoke_withdraws(self) -> None:
        load = body(GUARD, "void GuardLoadDiskExceptions()")
        self.assertLess(load.index("fs::SystemVolumeOnRevoke(&OnSystemVolumeRevoked)"),
                        load.index("LoadDiskExceptions();"))
        disk = body(GUARD, "void LoadDiskExceptions()")
        self.assertIn("g_disk_added[g_disk_added_count][k] = h[k];", disk)
        hook = body(GUARD, "void OnSystemVolumeRevoked()")
        self.assertIn("RemoveAllowedHash(g_disk_added[i])", hook)
        self.assertIn("g_disk_added_count = 0;", hook)
        # The RamVol copy is rewritten, outside g_persist_mutex.
        self.assertLess(hook.index("AdaptiveMutexUnlock(g_persist_mutex)"), hook.index("SaveAllowlist();"))

    def test_vanished_selection_noticed(self) -> None:
        fn = body(FAT32, "void Fat32ProbeNewBlockDevices()")
        notice = fn.index("Fat32SystemVolume() == nullptr")
        self.assertLess(notice, fn.index("NoteRegistryChangedForSelection();", notice))
        self.assertLess(fn.index("NoteRegistryChangedForSelection();", notice), fn.index("RunSelectionHook("))

    def test_tpm_state_atomic(self) -> None:
        self.assertIn("constinit u8 g_state", TPM_MEASURE)
        self.assertIsNone(re.search(r"^\s+g_(state|sealed_outcome) = ", TPM_MEASURE, re.M))
        apply = body(TPM_MEASURE, "void TpmApplySealedBaselineOutcome(TpmSealedBaselineOutcome outcome)")
        self.assertIn("StoreMatchUnlessChanged();", apply)
        self.assertIn("__atomic_store_n(&g_sealed_outcome", apply)

    def test_guard_reports_unavailable(self) -> None:
        fn = body(GUARD, "void LoadDiskExceptions()")
        unavailable = fn.index("fs::SystemVolumeUnavailable()")
        no_volume = fn.index("no DuetOS-owned FAT32 volume")
        self.assertLess(unavailable, no_volume)
        self.assertIn("UNAVAILABLE", fn[unavailable:no_volume])

    def test_late_storage_pass_wired(self) -> None:
        devices = body(BRINGUP, "void BootBringupDevices(bool force_net_smoke)")
        self.assertEqual(devices.count("duetos::fs::SystemVolumeSettleStart();"), 1)
        # The first boot probes hold the storage-pass mutex.
        for probe in ("duetos::fs::gpt::GptProbeAllBlockDevices();", "duetos::fs::fat32::Fat32ProbeAllBlockDevices();"):
            at = devices.index(probe)
            scope = devices.rfind("duetos::fs::SystemVolumeStoragePassScope storage_pass;", 0, at)
            self.assertNotEqual(scope, -1, probe)
            self.assertNotIn("}", devices[scope:at], probe)
        for task in ("void PeexecDeferredTask(void*)", "void ElfexecDeferredTask(void*)"):
            fn = body(BRINGUP, task)
            # The probe-all pass lives in the shared WaitForBootExecMounts helper.
            self.assertIn("WaitForBootExecMounts(", fn)
            helper = body(BRINGUP, "const duetos::fs::fat32::Volume* WaitForBootExecMounts(const char* tag)")
            self.assertIn("duetos::fs::SystemVolumeStorageProbeAll();", helper)
            # Their per-device Fat32Probe retry loops hold the mutex too.
            probe = fn.index("(void)fat::Fat32Probe(h, nullptr);")
            scope = fn.rfind("duetos::fs::SystemVolumeStoragePassScope storage_pass;", 0, probe)
            self.assertNotEqual(scope, -1, task)
            self.assertNotIn("}", fn[scope:probe], task)
            self.assertNotIn("GptProbeAllBlockDevices", fn)
            self.assertNotIn("Fat32ProbeAllBlockDevices", fn)
        late_pass = body(SYSVOL, "void SystemVolumeLateStoragePass()")
        self.assertLess(late_pass.index("SystemVolumeStoragePassScope guard;"), late_pass.index("gpt::GptProbe("))
        # Only devices new since the last probe-all pass, never RAM disks or
        # partition views (GptProbeAllBlockDevices would warn for each).
        self.assertIn("fat32::internal::Fat32ProbeAllSaw(h)", late_pass)
        self.assertIn("BlockDeviceIsRamBacked(h)", late_pass)
        self.assertIn("BlockDeviceIsPartition(h)", late_pass)
        self.assertIn("gpt::GptProbe(h, &disk_index)", late_pass)
        self.assertNotIn("gpt::GptProbeAllBlockDevices();", late_pass)
        self.assertIn("fat32::Fat32ProbeNewBlockDevices();", late_pass)
        full = body(SYSVOL, "void SystemVolumeStorageProbeAll()")
        self.assertIn("SystemVolumeStoragePassScope guard;", full)
        settle = body(SYSVOL, "void SettleTask(void*)")
        # The window is checked after each sleep, right before the pass.
        sleep = settle.index("sched::SchedSleepTicks(kSystemVolumeSettlePeriodTicks);")
        check = settle.index("if (!SystemVolumeSettleOpen(start, last_change, sched::SchedNowTicks()))", sleep)
        self.assertLess(check, settle.index("SystemVolumeLateStoragePass();", check))
        self.assertIn("last_change = sched::SchedNowTicks();", settle)
        start = body(SYSVOL, "void SystemVolumeSettleStart()")
        self.assertIn('sched::SchedCreate(&SettleTask, nullptr, "sysvol-settle")', start)


if __name__ == "__main__":
    unittest.main()
