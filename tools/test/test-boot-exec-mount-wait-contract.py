#!/usr/bin/env python3
"""Contract: the boot-time exec tasks wait on a published mount loop, boundedly and never silently.

WHY
    PeexecDeferredTask and ElfexecDeferredTask (kernel/core/boot_bringup.cpp)
    spawn the image named by `peexec=` / `elfexec=` once storage is ready. The
    /disk/N FAT32 mounts come from a one-shot loop in BootBringupDevices, so a
    volume 0 that registers after that loop is never mounted at /disk/0. A wait
    keyed on the /disk/0 mount alone stalled the whole bound (about 180 s) and
    then went ahead silently. This contract pins the fix:
      - the mount loop publishes g_boot_disk_mounts_published with a release
        store, after the loop body and before the next boot step;
      - the shared wait loads it with acquire, and calls VfsMountResolve only
        once the flag is seen (that ordering is what covers the unlocked
        mount-table read);
      - /tmp must be RamVol and FAT volume 0 must exist before the spawn;
      - a /disk/0 mismatch and a timeout of the bound both KLOG_WARN;
      - both deferred tasks use the shared wait and keep no private loop.

USAGE
    python3 tools/test/test-boot-exec-mount-wait-contract.py
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BOOT = (ROOT / "kernel/core/boot_bringup.cpp").read_text(encoding="utf-8")
FLAG = "g_boot_disk_mounts_published"


def body(src: str, signature: str) -> str:
    """Body of the definition (not a forward declaration) starting at `signature`."""
    start = src.index(signature)
    while src.find(";", start, src.find("{", start)) != -1:
        start = src.index(signature, start + 1)
    return src[start : src.index("\n}", start) + 2]


class BootExecMountWaitContract(unittest.TestCase):
    def test_flag_is_published_with_release_after_the_mount_loop(self) -> None:
        self.assertIn(f"constinit bool {FLAG} = false;", BOOT)
        devices = body(BOOT, "void BootBringupDevices(")
        loop_mount = devices.index("(void)duetos::fs::VfsMount(mp, duetos::fs::FsType::Fat32, i);")
        store = devices.index(f"__atomic_store_n(&{FLAG}, true, __ATOMIC_RELEASE);")
        guard = devices.index("GuardLoadDiskExceptions();")
        self.assertLess(loop_mount, store, "publish after the /disk/N mounts")
        self.assertLess(store, guard, "publish before the next boot step")
        # Exactly one writer, and it is the release store.
        self.assertEqual(len(re.findall(rf"__atomic_store_n\(&{FLAG}", BOOT)), 1)
        self.assertEqual(len(re.findall(rf"\b{FLAG}\s*=[^=]", BOOT)), 1, "only the constinit declaration assigns")

    def test_wait_acquires_before_resolving_mounts(self) -> None:
        wait = body(BOOT, "const duetos::fs::fat32::Volume* WaitForBootExecMounts(")
        acquire = wait.index(f"__atomic_load_n(&{FLAG}, __ATOMIC_ACQUIRE)")
        self.assertLess(acquire, wait.index('VfsMountResolve("/tmp"'))
        self.assertLess(acquire, wait.index('VfsMountResolve("/disk/0"'))
        self.assertLess(wait.index('VfsMountResolve("/tmp"'), wait.index('VfsMountResolve("/disk/0"'))
        self.assertIn("duetos::fs::FsType::RamVol", wait)
        self.assertIn("tries < 1800", wait)
        self.assertIn("SchedSleepTicks(10)", wait)

    def test_mismatch_and_timeout_both_warn(self) -> None:
        wait = body(BOOT, "const duetos::fs::fat32::Volume* WaitForBootExecMounts(")
        disk = wait.index('VfsMountResolve("/disk/0"')
        mismatch_warn = wait.index("KLOG_WARN(tag,", disk)
        self.assertLess(mismatch_warn, wait.index("return v;", disk))
        loop_end = wait.rindex("SchedSleepTicks(10)")
        self.assertIn("KLOG_WARN_S(tag,", wait[loop_end:])

    def test_both_tasks_use_the_shared_wait(self) -> None:
        pe = body(BOOT, "void PeexecDeferredTask(")
        elf = body(BOOT, "void ElfexecDeferredTask(")
        self.assertIn('WaitForBootExecMounts("peexec")', pe)
        self.assertIn('WaitForBootExecMounts("elfexec")', elf)
        for task in (pe, elf):
            self.assertNotIn('VfsMountResolve("/disk/0"', task)
            self.assertNotIn("tries < ", task)


if __name__ == "__main__":
    unittest.main()
