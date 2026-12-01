#!/usr/bin/env python3
"""
Structural contract test for kernel/shell/shell_dispatch.cpp.

Verifies:
1. Every command dispatched via `StrEq(cmd, "<name>")` inside `Dispatch()` is
   registered in `kCommandSet[]` (so `which` and tab-completion recognize it).
2. `kCommandSet[]` contains no duplicate command names.
3. Every entry in `kCommandSet[]` is actually handled in `Dispatch()` (no dead
   tab-completion entries).
"""

from __future__ import annotations

import pathlib
import re
import sys


def repo_root() -> pathlib.Path:
    return pathlib.Path(__file__).resolve().parents[2]


def main() -> int:
    dispatch_cpp = repo_root() / "kernel" / "shell" / "shell_dispatch.cpp"
    src = dispatch_cpp.read_text(encoding="utf-8")

    m = re.search(r"kCommandSet\[\]\s*=\s*\{(.*?)\};", src, re.S)
    if not m:
        print("FAIL: could not locate kCommandSet[] in shell_dispatch.cpp", file=sys.stderr)
        return 1
    cmd_entries = re.findall(r'"([^"]+)"', m.group(1))
    cmd_set = set(cmd_entries)

    # Check 1: no duplicates in kCommandSet[]
    seen: set[str] = set()
    dups: list[str] = []
    for name in cmd_entries:
        if name in seen and name not in dups:
            dups.append(name)
        seen.add(name)
    if dups:
        print(f"FAIL: duplicate entries in kCommandSet[]: {dups}", file=sys.stderr)
        return 1

    # Extract Dispatch() body
    disp_idx = src.find("void Dispatch(char* line)")
    if disp_idx < 0:
        print("FAIL: could not locate Dispatch(char* line) in shell_dispatch.cpp", file=sys.stderr)
        return 1
    disp_body = src[disp_idx:]
    dispatched = set(re.findall(r'StrEq\(\s*cmd\s*,\s*"([^"]+)"\s*\)', disp_body))

    # Check 2: every dispatched command is in kCommandSet[]
    missing_from_set = sorted(dispatched - cmd_set)
    if missing_from_set:
        print(
            f"FAIL: commands dispatched in Dispatch() but missing from kCommandSet[]: {missing_from_set}",
            file=sys.stderr,
        )
        return 1

    # Check 3: every entry in kCommandSet[] is dispatched
    dead_in_set = sorted(cmd_set - dispatched)
    if dead_in_set:
        print(
            f"FAIL: commands in kCommandSet[] that are never dispatched in Dispatch(): {dead_in_set}",
            file=sys.stderr,
        )
        return 1

    print(
        f"[test-shell-dispatch-commandset-contract] PASS ({len(cmd_set)} commands synced, 0 duplicates, 0 missing)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
