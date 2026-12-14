#!/usr/bin/env python3
"""Contract: GRUB counts A/B boot attempts in /boot/grub/grubenv.

WHY
    The kernel can only charge a pending slot's attempt once storage is
    mounted (BootSlotChargeEarly). A pending kernel that died earlier -- PCI,
    GPU, USB, the storage drivers -- never spent a try and GRUB selected it
    forever. GRUB now keeps its own counter (`duetos_tries`) in grubenv: the
    generated pending menuentry decrements and save_env's it before
    multiboot2, and the top level boots the pending slot only while the
    counter reads 1..budget (missing or spent: the active slot). load_env and
    save_env name one fixed file on the device grub.cfg came from.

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
        self.assertLess(cfg, env, "grubenv follows grub.cfg (see the crash-window comment)")
        self.assertIn("bs::GrubEnvGenerate(state, env, sizeof(env)) != bs::kGrubEnvBytes", persist)
        self.assertLess(env, persist.index("fat32::Fat32Sync(vol)"))

    def test_boot_charge_folds_the_loader_count(self) -> None:
        begin = body(UPDATER, "UpdateStatus UpdaterBeginBootAttempt(")
        self.assertIn("BeginBootAttemptWithLoaderTries(cur, running, LoadGrubEnvTries(esp_vol))", begin)
        self.assertNotIn("boot_slot::BeginBootAttempt(cur, running)", begin)

    def test_generator_spends_before_multiboot2(self) -> None:
        gen = body(BOOT_SLOT, "u64 GrubCfgGenerateWithRoot(")
        self.assertIn(r'"load_env -f \"${duetos_env}\" duetos_tries\n"', gen)
        save = gen.index(r'"; save_env -f \"${duetos_env}\" duetos_tries; fi\n"')
        boot = gen.index('"    multiboot2 "')
        self.assertLess(save, boot, "the try must be saved before the kernel is loaded")
        self.assertNotIn("// GAP: tries are charged only by the kernel", BOOT_SLOT)

    def test_load_and_save_name_one_fixed_file(self) -> None:
        # load_env runs before, save_env after an entry's `set root` /
        # search; both must name the device grub.cfg came from, captured at
        # the top level, or the decrements land on another disk.
        gen = body(BOOT_SLOT, "u64 GrubCfgGenerateWithRoot(")
        capture = gen.index(r'"set duetos_env=\"(${root})"')
        self.assertLess(capture, gen.index('"load_env -f '))
        self.assertNotRegex(gen, r'"(load|save)_env -f "\);\s*\n\s*pos = AppendStr\(buf, buf_cap, pos, kGrubEnvPath\)')

    def test_missing_counter_boots_the_active_slot(self) -> None:
        # Crash between the grub.cfg and grubenv writes of a persist: pending
        # grub.cfg, counter-free grubenv. The static default must be the
        # active slot so that window cannot loop on the pending one.
        gen = body(BOOT_SLOT, "u64 GrubCfgGenerateWithRoot(")
        # The static default is always the active slot.
        default_then_fallback = (
            "pos = AppendCh(buf, buf_cap, pos, EntryIndexChar(state.active));\n"
            "    pos = AppendStr(buf, buf_cap, pos, " + r'"\nset fallback=\"2\"\n"'
        )
        self.assertIn(default_then_fallback, gen)
        # ...and its static fallback is legacy alone: a failing active entry
        # never reaches a pending, rolled-back or superseded slot uncharged.
        self.assertIn(r'"\nset fallback=\"2\"\n"', gen)
        self.assertNotIn("EntryIndexChar(Other(", gen)
        self.assertNotIn("if [ -n", gen)
        current = body(INSTALLER, "bool BootSlotGrubCfgCurrent(")
        self.assertIn("FileEquals(vol, bs::kGrubEnvPath, env, sizeof(env))", current)

    def test_grubenv_has_no_authority_beyond_the_budget(self) -> None:
        fold = body(BOOT_SLOT, "State BeginBootAttemptWithLoaderTries(")
        # Only lowers: a loader count at or above the charged record changes nothing.
        self.assertIn("if (static_cast<u32>(loader_tries) >= next.tries_remaining)", fold)
        self.assertNotRegex(fold, r"\.active = ")
        self.assertNotRegex(fold, r"\.pending = ")


if __name__ == "__main__":
    unittest.main()
