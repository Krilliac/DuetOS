#!/usr/bin/env python3
"""
Structural contract test for the kernel shell's command table.

The table (`kCommandSet[]` in kernel/shell/shell_command_table.h) carries each
command's name, help group and usage text; `help`, `man`, `which` and
tab-completion read it. Dispatch lives in kernel/shell/shell_dispatch.cpp.

Verifies:
1. Every command dispatched via `StrEq(cmd, "<name>")` inside `Dispatch()` or
   `DispatchFreeText()` has a row in `kCommandSet[]` (so it has help text and
   `which` / tab-completion recognize it).
2. `kCommandSet[]` contains no duplicate command names.
3. Every row in `kCommandSet[]` is actually handled by the dispatcher (no
   help or tab-completion entry for a command that does not exist).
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

    table_h = repo_root() / "kernel" / "shell" / "shell_command_table.h"
    table_src = table_h.read_text(encoding="utf-8")
    m = re.search(r"kCommandSet\[\]\s*=\s*\{(.*?)\n\};", table_src, re.S)
    if not m:
        print("FAIL: could not locate kCommandSet[] in shell_command_table.h", file=sys.stderr)
        return 1
    # A row starts `{"<name>", ShellHelpGroup::<Group>,`.
    cmd_entries = re.findall(r'\{\s*"([^"]+)"\s*,\s*ShellHelpGroup::\w+\s*,', m.group(1))
    if not cmd_entries:
        print("FAIL: kCommandSet[] in shell_command_table.h has no rows", file=sys.stderr)
        return 1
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

    # Extract the DispatchFreeText() body (echo / set / alias) and the
    # Dispatch() body (everything else). DispatchFreeText ends at the first
    # column-0 closing brace; Dispatch runs to the end of the file.
    free_idx = src.find("void DispatchFreeText(char* line)")
    disp_idx = src.find("void Dispatch(char* line)")
    if disp_idx < 0 or free_idx < 0:
        print("FAIL: could not locate Dispatch / DispatchFreeText in shell_dispatch.cpp", file=sys.stderr)
        return 1
    free_end = src.find("\n}\n", free_idx)
    disp_body = src[free_idx:free_end] + src[disp_idx:]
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
