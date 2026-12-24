#!/usr/bin/env python3
"""Contract: every QEMU command a reader can copy gives the guest enough RAM.

WHY
    QEMU's default is 128 MiB. DuetOS halts before its first frame there, so
    the README's own command ended in a black screen after GRUB. Measured on
    the x86_64-release-lab ISO (2 CPUs, UEFI): 224 MiB stays black, 256 MiB
    reaches the login screen. 512 MiB is the documented minimum.

    Checks each `qemu-system-x86_64` command inside a fenced code block of
    README.md and wiki/**/*.md, continuation lines included: it must pass
    `-m` with at least MIN_MIB.

Usage: python3 tools/test/test-doc-qemu-command-contract.py
"""

import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
MIN_MIB = 512


def fenced_commands(text):
    """(line number, command) of each QEMU start in a fenced block."""
    fence = None
    start, joined = 0, ""
    for number, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        mark = re.match(r"(`{3,}|~{3,})", stripped)
        if mark and fence is None:
            fence = mark.group(1)
            continue
        if fence is not None and stripped.startswith(fence) and not stripped.strip(fence[0]):
            fence, joined = None, ""
            continue
        if fence is None:
            continue
        if not joined:
            start = number
        if stripped.endswith("\\"):
            joined += stripped[:-1] + " "
            continue
        command, joined = joined + stripped, ""
        # The program itself, not a package name, a comment or an error text.
        if re.match(r"(\$ )?(sudo )?(\w+=\S+ )*(\S*/)?qemu-system-x86_64\s+-", command):
            yield start, command


def ram_mib(command):
    """MiB given with -m, or None."""
    found = re.search(r"\s-m\s+(?:size=)?(\d+)([MmGg]?)\b", command)
    if found is None:
        return None
    return int(found.group(1)) * (1024 if found.group(2) in ("G", "g") else 1)


def problem(command):
    ram = ram_mib(command)
    if ram is None:
        return "no -m: QEMU defaults to 128 MiB and the screen stays black"
    if ram < MIN_MIB:
        return f"-m gives {ram} MiB, below the documented minimum of {MIN_MIB} MiB"
    return None


def self_check():
    sample = "```bash\nsudo apt install qemu-system-x86\nqemu-system-x86_64 \\\n  -cdrom a.iso \\\n  -m 2G\n```\n"
    assert [(n, problem(c)) for n, c in fenced_commands(sample)] == [(3, None)]
    assert problem("qemu-system-x86_64 -cdrom a.iso") is not None
    assert problem("qemu-system-x86_64 -m 256 -cdrom a.iso") is not None
    assert problem("qemu-system-x86_64 -machine q35 -cdrom a.iso") is not None
    assert problem("qemu-system-x86_64 -m 512M") is None
    assert not list(fenced_commands("qemu-system-x86_64 -cdrom a.iso\n"))


def main():
    self_check()
    failures, seen = [], 0
    for path in [REPO / "README.md", *sorted((REPO / "wiki").rglob("*.md"))]:
        for number, command in fenced_commands(path.read_text(encoding="utf-8")):
            seen += 1
            why = problem(command)
            if why:
                failures.append(f"{path.relative_to(REPO).as_posix()}:{number}: {why}")
    if seen == 0:
        failures.append("no QEMU command found in README.md or wiki/: the check looked at nothing")
    for failure in failures:
        print(f"FAIL {failure}")
    print(f"doc-qemu-command-contract: commands={seen} failures={len(failures)}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
