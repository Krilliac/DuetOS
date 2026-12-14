#!/usr/bin/env python3
"""Contract: every DuetOS GRUB menu entry reserves heap headroom before `boot`.

WHY
    GRUB 2.12 x86_64-efi grows its heap through BootServices->AllocatePages.
    The multiboot2 `boot` path calls ExitBootServices (OVMF then clears
    SystemTable->BootServices) and only afterwards allocates the relocator's
    scratch arrays. With no free heap block big enough, GRUB calls through the
    NULL pointer and OVMF reports #UD at RIP ~0x2129 before the kernel runs.
    A release-asserts kernel 2 MiB larger than main hit it on 10 of 10 local
    boots (2026-12-14). boot/grub/grub.cfg defines `duetos_heap_headroom`,
    which builds and frees a 1 MiB string after `multiboot2`; the generated
    grub.cfgs in tools/ inline the same line. A new generator or menu entry
    that drops it brings the firmware #UD back, so this test pins it.

CHECKS
    - boot/grub/grub.cfg defines the function with the tested pad line, and
      the line after every `multiboot2 /boot/duetos-kernel.elf` calls it;
    - in every other file that emits such a line (tools/), the next line is
      the comment and the line after that is the pad line, with `\\$` in
      unquoted shell heredocs so GRUB, not bash, expands the variable.
"""

from __future__ import annotations

import re
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
GRUB_CFG = ROOT / "boot" / "grub" / "grub.cfg"
PAD_RE = re.compile(
    r'set duetos_heap_pad="(?:0123456789abcdef){4}"; '
    r"for duetos_heap_i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14; "
    r'do set duetos_heap_pad="\\?\$\{duetos_heap_pad\}\\?\$\{duetos_heap_pad\}"; done; '
    r"unset duetos_heap_pad; unset duetos_heap_i"
)
MB_LINE = re.compile(r"^\s*multiboot2 /boot/duetos-kernel\.elf\b")
# Files that only grep for, or patch, an existing multiboot2 line.
NOT_GENERATORS = {
    "tools/test/removable-media-image-contract.sh",
    "tools/test/test-live-os-ux-security-contract.py",
    "tools/test/test-grub-heap-headroom-contract.py",
}


def generator_files() -> list[str]:
    out = subprocess.run(
        ["git", "-C", str(ROOT), "grep", "-l", "multiboot2 /boot/duetos-kernel.elf", "--", "tools"],
        capture_output=True, text=True, check=True,
    ).stdout.split()
    return [f for f in out if f not in NOT_GENERATORS]


class GrubHeapHeadroomContract(unittest.TestCase):
    def test_canonical_grub_cfg(self) -> None:
        text = GRUB_CFG.read_text(encoding="utf-8")
        self.assertRegex(text, r"function duetos_heap_headroom \{\n    " + PAD_RE.pattern + r"\n\}")
        lines = text.splitlines()
        entries = [i for i, line in enumerate(lines) if MB_LINE.match(line)]
        self.assertGreater(len(entries), 0)
        for i in entries:
            self.assertEqual(lines[i + 1].strip(), "duetos_heap_headroom", f"grub.cfg:{i + 1}")

    def test_generated_grub_cfgs(self) -> None:
        files = generator_files()
        self.assertGreater(len(files), 10, "generator scan matched almost nothing")
        for rel in files:
            lines = (ROOT / rel).read_text(encoding="utf-8").splitlines()
            hits = [i for i, line in enumerate(lines) if "multiboot2 /boot/duetos-kernel.elf" in line]
            self.assertGreater(len(hits), 0, rel)
            for i in hits:
                where = f"{rel}:{i + 1}"
                self.assertIn("GRUB 2.12 EFI heap headroom", lines[i + 1], where)
                pad = lines[i + 2]
                self.assertRegex(pad, PAD_RE, where)
                if rel.endswith(".sh"):
                    unquoted = self._heredoc_unquoted(lines, i)
                    self.assertEqual("\\${" in pad, unquoted, f"{where}: heredoc quoting vs \\$ escape")

    @staticmethod
    def _heredoc_unquoted(lines: list[str], i: int) -> bool:
        for j in range(i, max(-1, i - 60), -1):
            m = re.search(r"<<-?\s*(['\"]?)(\w+)\1", lines[j])
            if m:
                return not m.group(1)
        raise AssertionError(f"no heredoc found above line {i + 1}")


if __name__ == "__main__":
    sys.exit(0 if unittest.main(exit=False).result.wasSuccessful() else 1)
