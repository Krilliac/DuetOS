#!/usr/bin/env python3
"""Contract: content-changing paths publish FsWatchMask::kModify (deep-pass S16/U11).

Until this lane no producer ever published kModify, so IN_MODIFY and Win32
FILE_ACTION_MODIFIED watches never fired. Every content change must reach
`FsWatchPublishOnVolume(..., kModify)`:

  * Win32 / native handle path (kernel/fs/file_route.cpp):
      WriteForProcessImpl and the handle TruncateForProcess go through
      PublishHandleModify (RamVol + FAT32 handles carry a watchable path);
      the path-addressed TruncateForProcess publishes per backend.
  * Linux write(2) / pwrite / fallocate: FinishRegularWrite
      (kernel/subsystems/linux/syscall_io.cpp) publishes through
      PublishLinuxFdModify (kernel/subsystems/linux/fs_modify_notify.h).
  * Linux truncate(2) / ftruncate(2): kernel/subsystems/linux/syscall_fs_mut.cpp.

The check is source-level (the publish sites sit inside kernel-only functions
the host harness cannot link); it pins that each named function still reaches
a kModify publish so a refactor cannot silently drop it again.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def strip_comments(src: str) -> str:
    """Blank C/C++ comments, honouring string and character literals."""
    out = []
    i = 0
    n = len(src)
    while i < n:
        two = src[i : i + 2]
        if two == "//":
            j = src.find("\n", i)
            i = n if j < 0 else j
        elif two == "/*":
            j = src.find("*/", i + 2)
            j = n if j < 0 else j + 2
            out.append("\n" * src.count("\n", i, j))
            i = j
        elif src[i] in "\"'":
            quote = src[i]
            j = i + 1
            while j < n and src[j] != quote and src[j] != "\n":
                j += 2 if src[j] == "\\" else 1
            # A digit separator (1'000) is not a literal start.
            if quote == "'" and i > 0 and src[i - 1].isalnum() and (j >= n or src[j] != "'"):
                out.append(src[i])
                i += 1
                continue
            out.append(src[i : j + 1])
            i = j + 1
        else:
            out.append(src[i])
            i += 1
    return "".join(out)


def function_body(src: str, signature: str) -> str:
    """Body of the first definition whose line starts with `signature(`."""
    match = re.search(r"^" + re.escape(signature) + r"\(", src, flags=re.M)
    if match is None:
        raise AssertionError(f"definition not found: {signature}")
    start = src.index("\n{", match.start())
    end = src.index("\n}", start)
    return src[start:end]


def read(rel: str) -> str:
    return strip_comments((ROOT / rel).read_text(encoding="utf-8"))


class ModifyPublisherTests(unittest.TestCase):
    def test_file_route_write_publishes_modify(self) -> None:
        src = read("kernel/fs/file_route.cpp")
        body = function_body(src, "static u64 WriteForProcessImpl")
        self.assertGreaterEqual(body.count("PublishHandleModify(h)"), 5)
        helper = function_body(src, "void PublishHandleModify")
        self.assertIn("FsWatchMask::kModify", helper)
        self.assertIn("FsWatchPublishOnVolume", helper)

    def test_file_route_handle_truncate_publishes_modify(self) -> None:
        src = read("kernel/fs/file_route.cpp")
        body = function_body(src, "u64 TruncateForProcess")
        self.assertGreaterEqual(body.count("PublishHandleModify(h)"), 2)

    def test_file_route_path_truncate_publishes_modify_per_backend(self) -> None:
        src = read("kernel/fs/file_route.cpp")
        body = function_body(src, "bool TruncateForProcess")
        self.assertGreaterEqual(len(re.findall(r"FsWatchMask::kModify", body)), 4)

    def test_linux_write_publishes_modify(self) -> None:
        src = read("kernel/subsystems/linux/syscall_io.cpp")
        body = function_body(src, "i64 FinishRegularWrite")
        self.assertIn("PublishLinuxFdModify", body)
        header = read("kernel/subsystems/linux/fs_modify_notify.h")
        self.assertIn("FsWatchMask::kModify", header)

    def test_linux_truncate_publishes_modify(self) -> None:
        src = read("kernel/subsystems/linux/syscall_fs_mut.cpp")
        trunc = function_body(src, "i64 DoTruncate")
        self.assertGreaterEqual(trunc.count("FsWatchMask::kModify"), 3)
        ftrunc = function_body(src, "i64 DoFtruncate")
        self.assertIn("PublishLinuxFdModify", ftrunc)

    def test_linux_copy_file_range_publishes_modify(self) -> None:
        src = read("kernel/subsystems/linux/extra_syscalls.cpp")
        body = function_body(src, "i64 DoCopyFileRange")
        self.assertIn("destination_modified = total > 0", body)
        self.assertIn("PublishLinuxFdModify(p, output_snapshot)", body)
        # The publish runs after the guards are released.
        self.assertLess(body.index("exit_guards();\n    core::LinuxFdAcquiredRelease(&output)"),
                        body.index("PublishLinuxFdModify(p, output_snapshot)"))

    def test_linux_fat32_modify_key_has_leading_slash(self) -> None:
        header = read("kernel/subsystems/linux/fs_modify_notify.h")
        self.assertIn("if (path[0] != '/')", header)
        self.assertIn("PublishFat32FileEvent(snap.vfs_volume, snap.path, mask)", header)
        self.assertIn("PublishLinuxFdEvent(process, snap, fs::FsWatchMask::kModify)", header)

    def test_policy_checks_are_wired(self) -> None:
        dirsys = read("kernel/subsystems/win32/dir_syscall.cpp")
        body = function_body(dirsys, "i64 SysDirNotify")
        self.assertIn("DirNotifyAdmit(owned_slots, free_slots)", body)
        self.assertRegex(body, r"admitted\s*&&\s*i\s*<\s*kDirNotifyPoolCap")
        fan = read("kernel/subsystems/linux/fanotify.cpp")
        init = function_body(fan, "i64 DoFanotifyInit")
        self.assertRegex(init, r"if \(!FanotifyInitClassSupported\(flags\)\)\s*return kEINVAL;")
        mark = function_body(fan, "i64 DoFanotifyMark")
        self.assertRegex(mark, r"if \(!FanotifyMarkMaskSupported\(mask\)\)\s*return kEINVAL;")

    def test_win32_dir_notify_keeps_first_pending_record(self) -> None:
        src = read("kernel/subsystems/win32/dir_syscall.cpp")
        body = function_body(src, "void Win32DirNotifyPublish")
        self.assertRegex(body, r"if \(s\.last_action != 0\)\s*continue;")


if __name__ == "__main__":
    unittest.main()
