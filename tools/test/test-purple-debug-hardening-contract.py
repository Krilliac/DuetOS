#!/usr/bin/env python3
"""Contract checks for live x86_64-debug `--run-purple` kernel hardening fixes:

1. `AttackBranchNopPatch` / `RestoreBranchNopPatch` in `kernel/security/attack_sim.cpp`
   decode the exact assembled Jcc length (2-byte `70..7F` or 6-byte `0F 80..8F`)
   against `AttackSimGatedAccess_jcc_end - AttackSimGatedAccess_jcc` instead of
   blindly overwriting 2 bytes (which broke Clang-18 `-Og` 6-byte near `je`).
2. `kernel/arch/x86_64/traps.cpp` computes the #PF CR2 flanking window through
   `core::ComputeFlankingDumpWindow` (no raw `(cr2 - 32)` underflow on `cr2 == 0`),
   and `kernel/diag/hexdump.cpp` verifies page mapping via `SnapshotPageWalk` +
   reads via `SafeReadKernel` instead of raw pointer dereferences.
3. `SchedTaskTrampoline` in `kernel/sched/context_switch.S` preserves the task
   argument in callee-saved `r12` and zeroes `rbp` (`xor ebp, ebp`) before
   calling C++ helpers or `call rbx`, so `CheckTaskStackRips()` terminates at
   `rbp == 0` instead of walking into `arg` (e.g. `drshd-session`'s
   `DrshClientSession*` pointer).
"""

from __future__ import annotations

import pathlib
import re
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
ATTACK_SIM_CPP = REPO_ROOT / "kernel" / "security" / "attack_sim.cpp"
TRAPS_CPP = REPO_ROOT / "kernel" / "arch" / "x86_64" / "traps.cpp"
HEXDUMP_CPP = REPO_ROOT / "kernel" / "diag" / "hexdump.cpp"
CONTEXT_SWITCH_S = REPO_ROOT / "kernel" / "sched" / "context_switch.S"


def source_between(text: str, start_marker: str, end_marker: str) -> str:
    start = text.index(start_marker)
    end = text.index(end_marker, start)
    return text[start:end]


class PurpleDebugHardeningContractTests(unittest.TestCase):
    def test_attack_branch_nop_patch_uses_exact_jcc_length(self) -> None:
        src = ATTACK_SIM_CPP.read_text(encoding="utf-8")
        self.assertIn("AttackSimGatedAccess_jcc_end:", src)
        body = source_between(src, "void AttackBranchNopPatch()", "void RestoreBranchNopPatch()")
        self.assertIn("AttackSimJccInstructionLength(", body)
        self.assertIn("AttackSimApplyBranchNopPatch(", body)
        self.assertNotIn("p[0] = 0x90;", body)
        self.assertNotIn("p[1] = 0x90;", body)
        restore = source_between(src, "void RestoreBranchNopPatch()", "AttackSavedRipOverwrite")
        self.assertIn("AttackSimRestoreBranchNopPatch(", restore)

    def test_traps_cr2_window_and_hexdump_are_underflow_and_fault_safe(self) -> None:
        traps = TRAPS_CPP.read_text(encoding="utf-8")
        self.assertNotIn("(cr2 - 32)", traps)
        self.assertIn("ComputeFlankingDumpWindow(cr2, 32, 96)", traps)

        hexdump = HEXDUMP_CPP.read_text(encoding="utf-8")
        self.assertIn("SnapshotPageWalk(", hexdump)
        region_fn = source_between(hexdump, "void DumpHexRegionSafe(", "void Expect(")
        self.assertIn("ClampHexDumpLineLength(", region_fn)
        self.assertIn("IsKernelPageMapped(", region_fn)
        self.assertIn("SafeReadKernel(", region_fn)
        self.assertIn("HexDumpStepWraps(", region_fn)
        self.assertNotIn("WriteHexByte(p[i])", region_fn)

    def test_sched_task_trampoline_terminates_rbp_chain(self) -> None:
        asm = CONTEXT_SWITCH_S.read_text(encoding="utf-8")
        trampoline_raw = source_between(asm, "SchedTaskTrampoline:", ".size SchedTaskTrampoline")
        trampoline = re.sub(r"/\*.*?\*/", "", trampoline_raw, flags=re.DOTALL)
        stash_match = re.search(r"^\s*mov\s+r12\s*,\s*rbp\b", trampoline, flags=re.MULTILINE)
        zero_match = re.search(r"^\s*xor\s+(?:ebp\s*,\s*ebp|rbp\s*,\s*rbp)\b", trampoline, flags=re.MULTILINE)
        finish_match = re.search(r"^\s*call\s+SchedFinishTaskSwitch\b", trampoline, flags=re.MULTILINE)
        arg_match = re.search(r"^\s*mov\s+rdi\s*,\s*r12\b", trampoline, flags=re.MULTILINE)
        call_entry_match = re.search(r"^\s*call\s+rbx\b", trampoline, flags=re.MULTILINE)

        self.assertIsNotNone(stash_match, "SchedTaskTrampoline must stash arg from rbp into r12")
        self.assertIsNotNone(zero_match, "SchedTaskTrampoline must zero rbp to terminate frame walks")
        self.assertIsNotNone(finish_match)
        self.assertIsNotNone(arg_match, "SchedTaskTrampoline must pass stashed r12 arg in rdi")
        self.assertIsNotNone(call_entry_match)

        assert stash_match and zero_match and finish_match and arg_match and call_entry_match
        self.assertLess(stash_match.start(), zero_match.start())
        self.assertLess(zero_match.start(), finish_match.start())
        self.assertLess(finish_match.start(), arg_match.start())
        self.assertLess(arg_match.start(), call_entry_match.start())


if __name__ == "__main__":
    unittest.main()
