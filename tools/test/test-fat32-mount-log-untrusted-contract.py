#!/usr/bin/env python3
"""Contract: the FAT32 mount trace prints directory names as untrusted text.

A long file name comes from the disk as UTF-16; fat32_dir.cpp keeps every unit
up to 0x7F, control characters included. With the serial trace on, Fat32Probe
prints the root directory (LogEntry in fat32.cpp), so a name must go through
arch::SerialWriteUntrusted: written raw it could start a log line of its own
or carry a terminal escape. Hosted builds compile LogEntry's kernel branch
out (DUETOS_HOST_TEST), so this is pinned on the source.

DUETOS_CONTRACT_ROOT overrides the tree under test.
"""

from __future__ import annotations

import os
import re
import unittest
from pathlib import Path


ROOT = Path(os.environ.get("DUETOS_CONTRACT_ROOT") or Path(__file__).resolve().parents[2])


def function_body(source: str, signature: str) -> str:
    start = source.find(signature)
    if start < 0:
        raise AssertionError(f"missing {signature!r}")
    brace = source.find("{", start)
    depth = 0
    for i in range(brace, len(source)):
        if source[i] == "{":
            depth += 1
        elif source[i] == "}":
            depth -= 1
            if depth == 0:
                return source[brace : i + 1]
    raise AssertionError(f"unterminated {signature!r}")


class Fat32MountLogContract(unittest.TestCase):
    def test_log_entry_filters_the_name(self) -> None:
        source = (ROOT / "kernel/fs/fat32.cpp").read_text(encoding="utf-8")
        body = function_body(source, "void LogEntry(const DirEntry& e)")
        kernel_branch = body[body.index("#else") : body.index("#endif")]
        self.assertIn("arch::SerialWriteUntrusted(e.name);", kernel_branch)
        self.assertIsNone(re.search(r"(?<![A-Za-z:])SerialWrite\(e\.name\)", kernel_branch))


if __name__ == "__main__":
    unittest.main()
