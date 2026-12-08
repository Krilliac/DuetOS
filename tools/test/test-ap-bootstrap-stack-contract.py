#!/usr/bin/env python3
"""Hostile structural contract for guarded AP bootstrap stacks."""

from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[2]
SMP = (ROOT / "kernel/arch/x86_64/smp.cpp").read_text(encoding="utf-8")
KSTACK = (ROOT / "kernel/mm/kstack.h").read_text(encoding="utf-8")


class ApBootstrapStackContract(unittest.TestCase):
    def test_smp_uses_guarded_arena(self) -> None:
        self.assertIn('#include "mm/kstack.h"', SMP)
        self.assertRegex(
            SMP,
            r"AllocateKernelStack\s*\(\s*mm::kKernelStackUsableBytes\s*\)",
        )

    def test_trampoline_receives_exact_arena_top(self) -> None:
        # Initial AP bringup computes the exact top of the guarded arena slot,
        # saves it in g_ap_bootstrap_stack_tops[cpu_id], and publishes it to the
        # trampoline parameter block.
        self.assertRegex(
            SMP,
            r"const\s+u64\s+stack_top\s*=\s*"
            r"reinterpret_cast<u64>\s*\(\s*stack\s*\+\s*"
            r"mm::kKernelStackUsableBytes\s*\)\s*;\s*"
            r"g_ap_bootstrap_stack_tops\s*\[\s*cpu_id\s*\]\s*=\s*stack_top\s*;\s*"
            r"TrampU64At\s*\(\s*kOffStack\s*\)\s*=\s*stack_top\s*;",
        )
        # S3 resume reuses the persisted per-AP guarded-arena top and refuses
        # a zero/uninitialized entry before publishing kOffStack.
        self.assertRegex(
            SMP,
            r"const\s+u64\s+stack_top\s*=\s*g_ap_bootstrap_stack_tops\s*\[\s*cpu_id\s*\]\s*;\s*"
            r"if\s*\(\s*ap_pcpu\s*==\s*nullptr\s*\|\|\s*stack_top\s*==\s*0\s*\)",
        )
        # Every runtime write to g_ap_bootstrap_stack_tops and TrampU64At(kOffStack)
        # must source from stack_top so no heap stack can be smuggled in on any path.
        self.assertRegex(
            SMP,
            r"constinit\s+u64\s+g_ap_bootstrap_stack_tops\s*\[\s*acpi::kMaxCpus\s*\]\s*=\s*\{\s*\}\s*;",
        )
        top_writes = re.findall(r"(?<!u64 )g_ap_bootstrap_stack_tops\s*\[[^\]]+\]\s*=\s*([^;]+);", SMP)
        self.assertEqual([w.strip() for w in top_writes], ["stack_top"])
        tramp_writes = re.findall(r"TrampU64At\s*\(\s*kOffStack\s*\)\s*=\s*([^;]+);", SMP)
        self.assertGreaterEqual(len(tramp_writes), 2)
        self.assertTrue(all(rhs.strip() == "stack_top" for rhs in tramp_writes))

    def test_heap_bootstrap_stack_cannot_return(self) -> None:
        self.assertNotRegex(SMP, r"KMalloc\s*\(\s*kApStackBytes\s*\)")
        self.assertNotIn("KMalloc failed for AP stack", SMP)

    def test_persistent_lifetime_is_explicit(self) -> None:
        allocation = re.search(
            r"Persistent per-AP bootstrap stack(?P<body>.*?)"
            r"auto\* stack = static_cast<u8\*>\(",
            SMP,
            re.DOTALL,
        )
        self.assertIsNotNone(allocation)
        body = allocation.group("body")
        self.assertIn("remains mapped for the CPU lifetime", body)
        self.assertIn("rejected AP parks", body)

    def test_public_scope_documentation_matches_implementation(self) -> None:
        self.assertIn("SMP AP bootstrap stacks use guarded arena slots", KSTACK)
        self.assertNotIn("APs today only run `cli; hlt`", KSTACK)
        self.assertNotIn("own 16 KiB stack", SMP)
        self.assertIn("Single slot size (128 KiB usable)", KSTACK)
        self.assertIn("96 KiB-used line", KSTACK)


if __name__ == "__main__":
    unittest.main()
