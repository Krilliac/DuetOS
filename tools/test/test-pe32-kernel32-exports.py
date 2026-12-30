#!/usr/bin/env python3
"""PE32 kernel32 export contract.

A PE32 import that kernel32_32 does not export is bound to a stub that ends the
process with 0xDEAD0042 (kernel/loader/pe_loader.cpp), so:

1. every name a Visual C++ runtime needs before or around main must be in
   userland/libs/kernel32_32/kernel32_32.def;
2. the difference between the PE32+ and PE32 kernel32 export lists is pinned in
   pe32-kernel32-export-gap.txt ("-Name": only PE32+ has it, "+Name": only PE32).
   A new difference fails, and so does a listed one that no longer exists, so
   the gap can only shrink.

Run with --write to regenerate the gap file after closing part of it.
"""

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DEF32 = ROOT / "userland/libs/kernel32_32/kernel32_32.def"
BUILD64 = ROOT / "tools/build/build-kernel32-dll.sh"
SRC64 = ROOT / "userland/libs/kernel32"
GAP = Path(__file__).with_name("pe32-kernel32-export-gap.txt")

STARTUP = """
InitializeSListHead InterlockedPushEntrySList InterlockedPopEntrySList InterlockedFlushSList QueryDepthSList
EncodePointer DecodePointer FlsAlloc FlsFree FlsGetValue FlsSetValue GetTickCount64 GetConsoleCP GetConsoleOutputCP
lstrlenA lstrlenW lstrcpyA lstrcpyW lstrcmpA lstrcmpW lstrcatA lstrcatW DeleteFileW CreateDirectoryW
FindFirstFileW FindFirstFileExA FindFirstFileExW FindNextFileW GetFullPathNameW
""".split()


def exports32() -> set[str]:
    names, in_exports = set(), False
    for line in DEF32.read_text(encoding="utf-8").splitlines():
        line = line.split(";", 1)[0].strip()
        if line == "EXPORTS":
            in_exports = True
        elif in_exports and line:
            names.add(line.split()[0].split("=")[0])
    return names


def exports64() -> set[str]:
    """/export: switches of the DLL build plus the __declspec(dllexport) functions."""
    names = set(re.findall(r"^\s*/export:([A-Za-z_]\w*)", BUILD64.read_text(encoding="utf-8"), re.MULTILINE))
    for source in SRC64.glob("*.c"):
        names |= set(re.findall(r"__declspec\(dllexport\)[^;{}()=]*?\b([A-Za-z_]\w*)\s*\(", source.read_text("utf-8")))
    return names - {"__declspec"}


def main() -> int:
    have32, have64 = exports32(), exports64()
    if len(have32) < 100 or len(have64) < 500:
        print(f"FAIL: export lists not parsed (PE32 {len(have32)}, PE32+ {len(have64)})")
        return 1
    gap = sorted("-" + n for n in have64 - have32) + sorted("+" + n for n in have32 - have64)
    if "--write" in sys.argv[1:]:
        GAP.write_text("".join(f"{entry}\n" for entry in gap), encoding="utf-8", newline="\n")
        return 0
    failures = [f"startup export missing from kernel32_32.def: {n}" for n in STARTUP if n not in have32]
    pinned = set(GAP.read_text(encoding="utf-8").split())
    failures += [f"new PE32 / PE32+ export difference: {e}" for e in gap if e not in pinned]
    failures += [f"closed difference still listed in {GAP.name}: {e}" for e in sorted(pinned - set(gap))]
    for failure in failures:
        print("FAIL:", failure)
    print(f"PE32 {len(have32)} exports, PE32+ {len(have64)}, {len(gap)} differences, {len(failures)} failure(s)")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
