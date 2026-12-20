#!/usr/bin/env python3
"""Contract: spawn syscalls derive the child's budgets from the caller.

WHY
    SYS_SPAWN used to hand every child mm::kFrameBudgetTrusted and
    kTickBudgetTrusted, and SYS_PROCESS_SPAWN[_EX] a fixed 32768-frame budget,
    so a sandboxed process lifted its own limits by spawning. The child must
    get min(requested, parent frames) and the parent's REMAINING ticks
    (proc/spawn_budget.h, ProcessDeriveSpawnBudgets). The Linux fork path must
    inherit the remaining ticks too. Execve keeps the Process and its AS, so
    it cannot launder a budget; fork copies parent->frame_budget.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def case_body(text: str, label: str) -> str:
    m = re.search(r"case\s+" + re.escape(label) + r"\s*:", text)
    if not m:
        raise SystemExit(f"FAIL: no `case {label}:` in syscall.cpp")
    nxt = re.search(r"\n    case\s+SYS_[A-Z0-9_]+\s*:", text[m.end():])
    end = m.end() + nxt.start() if nxt else len(text)
    return text[m.start():end]


def main() -> int:
    errors: list[str] = []
    sc = read("kernel/syscall/syscall.cpp")
    body = case_body(sc, "SYS_SPAWN")
    for call in re.finditer(r"SpawnElfFile\(.*?\);", body, re.S):
        if re.search(r"kFrameBudgetTrusted\s*,\s*(core::)?kTickBudgetTrusted", call.group(0)):
            errors.append("SYS_SPAWN passes kFrameBudgetTrusted, kTickBudgetTrusted to SpawnElfFile")
    if "ProcessDeriveSpawnBudgets(" not in body:
        errors.append("SYS_SPAWN does not call ProcessDeriveSpawnBudgets")

    sp = read("kernel/subsystems/win32/spawn_syscall.cpp")
    if re.search(r"constexpr\s+u64\s+kFrameBudget\s*=\s*32768", sp):
        errors.append("spawn_syscall.cpp still has `constexpr u64 kFrameBudget = 32768`")
    if sp.count("ProcessDeriveSpawnBudgets(") < 2:
        errors.append("SysProcessSpawn and SysProcessSpawnEx must both call ProcessDeriveSpawnBudgets")
    if re.search(r"child_tick_budget\s*=\s*(::duetos::)?core::ProcessTickBudgetSnapshot", sp):
        errors.append("spawn_syscall.cpp copies the parent's full tick budget")

    cl = read("kernel/subsystems/linux/syscall_clone.cpp")
    if "ProcessDeriveSpawnBudgets(" not in cl:
        errors.append("syscall_clone.cpp DoFork does not derive the remaining tick budget")
    if re.search(r"child_tick_budget\s*=\s*core::ProcessTickBudgetSnapshot", cl):
        errors.append("DoFork copies the parent's full tick budget")

    hdr = ROOT / "kernel" / "proc" / "spawn_budget.h"
    if not hdr.exists():
        errors.append("kernel/proc/spawn_budget.h is missing")

    if errors:
        for e in errors:
            print("FAIL:", e)
        return 1
    print("test-spawn-budget-contract: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
