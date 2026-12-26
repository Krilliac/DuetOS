#!/usr/bin/env python3
"""The kernel32 DLLs and the C runtimes pass SYS_WIN32_EXT_OP operation numbers as bare literals
(inline asm and freestanding helpers), which no compiler checks against the
kernel. Every literal annotated with a kernel constant's name, `/* <Name> */` or
`/* kWin32Ext<Name> */`, must equal it, so a renumbering cannot leave one behind.
A stale literal would call a different operation on the caller's handle.

Usage: test-kernel32-ext-op-numbers.py
"""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
# name -> annotated call sites expected at least
NAMES = {"RemoveDirectory": 1, "FileDuplicate": 2, "PipeFlush": 2, "FileSeek64": 1, "ThreadIdOfHandle": 6}


def main():
    header = (ROOT / "kernel/subsystems/win32/compat_ext_syscall.h").read_text(encoding="utf-8")
    failures = []
    constants = {m.group(1): int(m.group(2)) for m in re.finditer(r"\bu64 kWin32Ext(\w+)\s*=\s*(\d+)\s*;", header)}
    for name in NAMES.keys() - constants.keys():
        failures.append(f"kWin32Ext{name} is not defined in compat_ext_syscall.h")
    for name, kernel in constants.items():
        least = NAMES.get(name, 0)
        sites = 0
        for dll in ("kernel32", "kernel32_32", "msvcrt", "ucrtbase", "ucrtbase_32", "msvcp140"):
            for path in sorted((ROOT / "userland/libs" / dll).glob("*.[ch]")):
                text = path.read_text(encoding="utf-8")
                for literal in re.finditer(rf"\b(\d+)u?\)?\s*/\* (?:kWin32Ext)?{name} \*/", text):
                    sites += 1
                    if int(literal.group(1)) != kernel:
                        line = text.count("\n", 0, literal.start()) + 1
                        failures.append(f"{path.name}:{line}: {name} is {literal.group(1)}, the kernel says {kernel}")
        if sites < least:
            failures.append(f"{name}: found {sites} annotated call sites, expected at least {least}")
    for failure in failures:
        print(f"FAIL: {failure}")
    if not failures:
        print("PASS: kernel32 ext-op literals match the kernel")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
