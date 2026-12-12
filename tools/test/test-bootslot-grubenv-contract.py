#!/usr/bin/env python3
"""Contract: GRUB counts A/B boot attempts in /boot/grub/grubenv.

WHY
    The kernel can only charge a pending slot's attempt once storage is
    mounted (BootSlotChargeEarly). A pending kernel that died earlier -- PCI,
    GPU, USB, the storage drivers -- never spent a try and GRUB selected it
    forever. GRUB now keeps its own counter (`duetos_tries`) in grubenv: the
    generated pending menuentry decrements and save_env's it before
    multiboot2, and the top level boots the active slot once it is spent.

    The slot record stays the single source of truth. grubenv is a mirror the
    installer persist path rewrites (under the same SystemFileWriteScope as
    the record and grub.cfg) on every slot-state persist, and GRUB may only
    lower it. The boot charge folds GRUB's count in with min()
    (BeginBootAttemptWithLoaderTries), so a boot both counters saw is charged
    once, and a forged grubenv (it carries no MAC) can only end an install
    early.

Behaviour: tests/host/test_w2k_boot_slot_accounting.cpp runs the generated
grub.cfg through a GRUB-subset interpreter. Runtime proof with the real
GRUB: tools/test/bootslot-grubenv-smoke.sh.
"""

from __future__ import annotations

import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BOOT_SLOT = (ROOT / "kernel/fs/boot_slot.cpp").read_text(encoding="utf-8")
INSTALLER = (ROOT / "kernel/fs/installer.cpp").read_text(encoding="utf-8")
UPDATER = (ROOT / "kernel/fs/updater.cpp").read_text(encoding="utf-8")


def body(src: str, signature: str) -> str:
    start = src.index(signature)
    return src[start : src.index("\n}", start) + 2]


class GrubEnvCounter(unittest.TestCase):
    def test_persist_writes_grubenv_under_the_system_scope(self) -> None:
        persist = body(INSTALLER, "bool PersistSlotStateWithRoot(")
        scope = persist.index("SystemFileWriteScope system_scope(vol);")
        cfg = persist.index("WriteFileReplacing(vol, bs::kGrubCfgPath")
        env = persist.index("WriteFileReplacing(vol, bs::kGrubEnvPath")
        self.assertLess(scope, cfg)
        self.assertLess(cfg, env, "grubenv must follow grub.cfg (see the crash-window comment)")
        self.assertIn("bs::GrubEnvGenerate(state, env, sizeof(env)) != bs::kGrubEnvBytes", persist)
        self.assertLess(env, persist.index("fat32::Fat32Sync(vol)"))

    def test_boot_charge_folds_the_loader_count(self) -> None:
        begin = body(UPDATER, "UpdateStatus UpdaterBeginBootAttempt(")
        self.assertIn("BeginBootAttemptWithLoaderTries(cur, running, LoadGrubEnvTries(esp_vol))", begin)
        self.assertNotIn("boot_slot::BeginBootAttempt(cur, running)", begin)

    def test_generator_spends_before_multiboot2(self) -> None:
        gen = body(BOOT_SLOT, "u64 GrubCfgGenerateWithRoot(")
        self.assertIn('"load_env -f "', gen)
        save = gen.index('"; save_env -f "')
        boot = gen.index('"    multiboot2 "')
        self.assertLess(save, boot, "the try must be saved before the kernel is loaded")
        self.assertNotIn("// GAP: tries are charged only by the kernel", BOOT_SLOT)

    def test_grubenv_has_no_authority_beyond_the_budget(self) -> None:
        fold = body(BOOT_SLOT, "State BeginBootAttemptWithLoaderTries(")
        # Only lowers: a loader count at or above the charged record changes nothing.
        self.assertIn("if (static_cast<u32>(loader_tries) >= next.tries_remaining)", fold)
        self.assertNotRegex(fold, r"\.active = ")
        self.assertNotRegex(fold, r"\.pending = ")


if __name__ == "__main__":
    unittest.main()
