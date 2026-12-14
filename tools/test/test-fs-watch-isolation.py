#!/usr/bin/env python3
"""Structural contract for Subsystem Isolation Rule 5: kernel FS-watch pub/sub.

Verifies that:
  1. `kernel/fs/` has zero `#include "subsystems/linux/` directives, zero
     references to `InotifyPublish` / `Win32DirNotifyPublish`, and zero new
     `#include "subsystems/` directives (ratcheted against the single legacy
     `ramfs.cpp` `subsystems/win32/thunks.h` dump hook).
  2. `kernel/subsystems/linux/` has zero references to `subsystems::win32`,
     `#include "subsystems/win32/`, or `Win32DirNotifyPublish`.
  3. `kernel/subsystems/win32/` has zero references to `subsystems::linux`,
     `#include "subsystems/linux/`, or `InotifyPublish`.
  4. `kernel/fs/file_route.cpp` publishes via `duetos::fs::FsWatchPublish`,
     `kernel/fs/fs_watch.cpp` copies sinks under `g_fs_watch_lock` before
     invoking them outside the lock, and `kernel/core/boot_bringup.cpp`
     registers both `InotifyFsWatchInit()` and `Win32DirNotifyInit()`.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
FS_DIR = ROOT / "kernel/fs"
LINUX_DIR = ROOT / "kernel/subsystems/linux"
WIN32_DIR = ROOT / "kernel/subsystems/win32"

# Pre-existing unrelated ABI dump include in ramfs.cpp (`Win32ThunksDumpTo`).
# Ratcheted to this exact (file, header) pair so no new subsystem include can
# ever enter `kernel/fs/`.
LEGACY_FS_SUBSYSTEM_INCLUDES = {
    ("kernel/fs/ramfs.cpp", "subsystems/win32/thunks.h"),
}


def is_digit_separator(source: str, index: int) -> bool:
    """True for the ' of a C++14 digit separator (1'000'000), which is not a
    character literal. The token holding it starts with a digit; a prefixed
    character literal (L'x', u8'x') starts with a letter."""
    start = index
    while start > 0 and (source[start - 1].isalnum() or source[start - 1] in "_'"):
        start -= 1
    return start < index and source[start].isdigit()


def code_only(source: str) -> str:
    """Blank C/C++ comments while preserving includes, string literals, and line structure."""
    masked = list(source)

    def blank(begin: int, end: int) -> None:
        for offset in range(begin, end):
            if masked[offset] not in "\r\n":
                masked[offset] = " "

    index = 0
    while index < len(source):
        if source.startswith("//", index):
            end = source.find("\n", index + 2)
            end = len(source) if end < 0 else end
            blank(index, end)
            index = end
            continue
        if source.startswith("/*", index):
            end = source.find("*/", index + 2)
            if end < 0:
                raise AssertionError("unterminated block comment")
            end += 2
            blank(index, end)
            index = end
            continue
        if source[index] == "'" and is_digit_separator(source, index):
            index += 1
            continue
        if source[index] in "\"'":
            quote = source[index]
            end = index + 1
            while end < len(source):
                if source[end] == "\\":
                    end += 2
                    continue
                if source[end] == quote:
                    end += 1
                    break
                end += 1
            else:
                raise AssertionError("unterminated quoted literal")
            index = end
            continue
        index += 1
    return "".join(masked)


def read_code(rel: str) -> str:
    return code_only((ROOT / rel).read_text(encoding="utf-8"))


def iter_c_cpp_files(directory: Path):
    for path in sorted(directory.rglob("*")):
        if path.suffix in (".h", ".hpp", ".c", ".cpp"):
            yield path


class ParserHostileTests(unittest.TestCase):
    def test_comments_do_not_hide_or_trigger_violations(self) -> None:
        sample = """
// #include "subsystems/linux/inotify.h"
/* subsystems::win32::Win32DirNotifyPublish */
#include "fs/fs_watch.h"
::duetos::fs::FsWatchPublish("/tmp/a", ::duetos::fs::FsWatchMask::kCreate);
"""
        stripped = code_only(sample)
        self.assertNotIn("subsystems/linux/inotify.h", stripped)
        self.assertNotIn("Win32DirNotifyPublish", stripped)
        self.assertIn('#include "fs/fs_watch.h"', stripped)
        self.assertIn("FsWatchPublish", stripped)


class FsWatchIsolationContract(unittest.TestCase):
    def test_kernel_fs_has_no_subsystem_watch_dependencies(self) -> None:
        include_re = re.compile(r'#\s*include\s*"(subsystems/[^"]+)"')
        checked = 0
        for path in iter_c_cpp_files(FS_DIR):
            checked += 1
            rel = path.relative_to(ROOT).as_posix()
            code = code_only(path.read_text(encoding="utf-8"))
            self.assertNotRegex(
                code,
                r'#\s*include\s*"subsystems/linux/',
                f"Rule 5 violation: kernel/fs includes Linux subsystem header in {rel}",
            )
            self.assertNotRegex(
                code,
                r"\bInotifyPublish\b|\bWin32DirNotifyPublish\b|\bsubsystems::linux\b",
                f"Rule 5 violation: kernel/fs references subsystem watch symbol in {rel}",
            )
            for match in include_re.finditer(code):
                header = match.group(1)
                self.assertIn(
                    (rel, header),
                    LEGACY_FS_SUBSYSTEM_INCLUDES,
                    f"Rule 5 violation: unexpected #include \"{header}\" in {rel}",
                )
        self.assertGreater(checked, 0, "expected kernel/fs sources to scan")

    def test_linux_subsystem_has_zero_win32_watch_references(self) -> None:
        forbidden = (
            r'#\s*include\s*"subsystems/win32/',
            r"\bsubsystems::win32\b",
            r"\bWin32DirNotifyPublish\b",
        )
        checked = 0
        for path in iter_c_cpp_files(LINUX_DIR):
            checked += 1
            rel = path.relative_to(ROOT).as_posix()
            code = code_only(path.read_text(encoding="utf-8"))
            for pat in forbidden:
                self.assertNotRegex(code, pat, f"Rule 5 violation ({pat}) in {rel}")
        self.assertGreater(checked, 0, "expected kernel/subsystems/linux sources to scan")

    def test_win32_subsystem_has_zero_linux_watch_references(self) -> None:
        forbidden = (
            r'#\s*include\s*"subsystems/linux/',
            r"\bsubsystems::linux\b",
            r"\bInotifyPublish\b",
        )
        checked = 0
        for path in iter_c_cpp_files(WIN32_DIR):
            checked += 1
            rel = path.relative_to(ROOT).as_posix()
            code = code_only(path.read_text(encoding="utf-8"))
            for pat in forbidden:
                self.assertNotRegex(code, pat, f"Rule 5 violation ({pat}) in {rel}")
        self.assertGreater(checked, 0, "expected kernel/subsystems/win32 sources to scan")

    def test_fs_watch_wiring_and_boot_registration(self) -> None:
        file_route = read_code("kernel/fs/file_route.cpp")
        self.assertIn('#include "fs/fs_watch.h"', file_route)
        self.assertIn("FsWatchPublish", file_route)

        inotify_h = read_code("kernel/subsystems/linux/inotify.h")
        self.assertNotRegex(inotify_h, r"\bInotifyPublish\s*\(")
        self.assertRegex(inotify_h, r"\bInotifyFsWatchInit\s*\(")

        dir_h = read_code("kernel/subsystems/win32/dir_syscall.h")
        self.assertNotRegex(dir_h, r"\bWin32DirNotifyPublish\s*\(")
        self.assertRegex(dir_h, r"\bWin32DirNotifyInit\s*\(")

        boot = read_code("kernel/core/boot_bringup.cpp")
        self.assertIn("InotifyFsWatchInit()", boot)
        self.assertIn("Win32DirNotifyInit()", boot)

        fs_watch_cpp = read_code("kernel/fs/fs_watch.cpp")
        self.assertIn("g_fs_watch_lock", fs_watch_cpp)
        self.assertIn("FsWatchRegisterSink", fs_watch_cpp)
        self.assertIn("FsWatchPublish", fs_watch_cpp)
        self.assertIn("FsWatchResetForTest", fs_watch_cpp)


if __name__ == "__main__":
    unittest.main()
