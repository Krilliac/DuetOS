#!/usr/bin/env python3
"""Structural contract for Subsystem Isolation Rule 5: kernel-owned pipe pool.

Verifies that:
  1. No file under kernel/subsystems/win32/ includes subsystems/linux/* or
     references linux::internal / linux/internal pipe symbols.
  2. Core kernel layers (kernel/ipc/, kernel/fs/file_route.cpp,
     kernel/net/socket.cpp) and tests/fuzz/host_shim/net_stubs.cpp route pipe
     operations through kernel/ipc/pipe_pool.h (`duetos::ipc::Pipe*`), not
     kernel/subsystems/linux/syscall_pipe.h.
  3. kernel/subsystems/linux/syscall_pipe.h no longer exports any Pipe*
     symbols, and kernel/subsystems/linux/syscall_pipe.cpp contains no dead
     `#if 0` legacy pipe blocks or raw `arch::Cli`/`arch::Sti` pairs.
  4. kernel/ipc/pipe_pool.cpp owns the pipe pool under `namespace duetos::ipc`
     and tags `g_pipe_lock` with `sync::kLockClassPipePool` (registered in
     kernel/sync/lockdep.cpp).
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
WIN32_DIR = ROOT / "kernel/subsystems/win32"
IPC_DIR = ROOT / "kernel/ipc"


def is_digit_separator(source: str, index: int) -> bool:
    """True for the ' of a C++14 digit separator (1'000'000), which is not a
    character literal. The token holding it starts with a digit; a prefixed
    character literal (L'x', u8'x') starts with a letter."""
    start = index
    while start > 0 and (source[start - 1].isalnum() or source[start - 1] in "_'"):
        start -= 1
    return start < index and source[start].isdigit()


def code_only(source: str) -> str:
    """Blank comments while preserving includes, string literals, and lines."""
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


class ParserHostileTests(unittest.TestCase):
    def test_comments_do_not_hide_or_trigger_violations(self) -> None:
        sample = """
// #include "subsystems/linux/syscall_pipe.h"
/* linux::internal::PipeAlloc() */
#include "ipc/pipe_pool.h"
const auto x = ::duetos::ipc::PipeAlloc();
"""
        stripped = code_only(sample)
        self.assertNotIn("subsystems/linux/syscall_pipe.h", stripped)
        self.assertNotIn("linux::internal", stripped)
        self.assertIn('#include "ipc/pipe_pool.h"', stripped)
        self.assertIn("::duetos::ipc::PipeAlloc()", stripped)

    def test_digit_separators_are_not_character_literals(self) -> None:
        # An odd number of separators used to open a "literal" that swallowed
        # the rest of the file, so an apostrophe in a later comment decided
        # whether the parse failed.
        sample = """
const u64 ns = 1'000'000'000ull;
// the caller's mask
const char c = L'x';
const auto y = ::duetos::ipc::PipeAlloc();
"""
        stripped = code_only(sample)
        self.assertNotIn("caller", stripped)
        self.assertIn("L'x'", stripped)
        self.assertIn("::duetos::ipc::PipeAlloc()", stripped)


class SubsystemIsolationPipeContract(unittest.TestCase):
    def test_win32_has_zero_linux_pipe_includes_or_calls(self) -> None:
        forbidden_patterns = (
            r'#\s*include\s*"subsystems/linux/',
            r"\blinux::internal::Pipe\w*",
            r"\bsubsystems::linux::internal\b",
            r"\blinux/internal\b",
            r"subsystems/linux/syscall_pipe\.h",
        )
        checked = 0
        for path in sorted(WIN32_DIR.rglob("*")):
            if path.suffix not in (".h", ".hpp", ".c", ".cpp"):
                continue
            checked += 1
            code = code_only(path.read_text(encoding="utf-8"))
            rel = path.relative_to(ROOT).as_posix()
            for pat in forbidden_patterns:
                self.assertNotRegex(code, pat, f"Rule 5 violation ({pat}) in {rel}")
        self.assertGreater(checked, 0, "expected Win32 subsystem files to scan")

    def test_win32_pipe_syscalls_call_kernel_ipc_pipe_pool(self) -> None:
        for rel in (
            "kernel/subsystems/win32/pipe_syscall.cpp",
            "kernel/subsystems/win32/named_pipe_syscall.cpp",
        ):
            code = read_code(rel)
            self.assertIn('#include "ipc/pipe_pool.h"', code, rel)
            self.assertIn("::duetos::ipc::PipeAlloc", code, rel)
            self.assertIn("::duetos::ipc::PipeReleaseRead", code, rel)
            self.assertIn("::duetos::ipc::PipeReleaseWrite", code, rel)

    def test_core_kernel_and_fuzz_shim_do_not_call_linux_pipe_pool(self) -> None:
        targets = (
            "kernel/ipc/named_pipes.cpp",
            "kernel/fs/file_route.cpp",
            "kernel/net/socket.cpp",
            "tests/fuzz/host_shim/net_stubs.cpp",
        )
        for rel in targets:
            code = read_code(rel)
            self.assertIn('#include "ipc/pipe_pool.h"', code, rel)
            self.assertNotIn("subsystems/linux/syscall_pipe.h", code, rel)
            self.assertNotRegex(code, r"\blinux::internal::Pipe\w*", rel)

        for path in sorted(IPC_DIR.rglob("*")):
            if path.suffix not in (".h", ".hpp", ".c", ".cpp"):
                continue
            code = code_only(path.read_text(encoding="utf-8"))
            rel = path.relative_to(ROOT).as_posix()
            self.assertNotIn("subsystems/linux/", code, f"kernel/ipc must not depend on linux subsystem: {rel}")

    def test_linux_pipe_surface_routes_through_kernel_ipc(self) -> None:
        pipe_hdr = read_code("kernel/subsystems/linux/syscall_pipe.h")
        self.assertNotRegex(pipe_hdr, r"\bPipe(?:Alloc|Read|Write|Retain|Release|Splice|Tee)\w*\s*\(")

        pipe_cpp = read_code("kernel/subsystems/linux/syscall_pipe.cpp")
        self.assertIn('#include "ipc/pipe_pool.h"', pipe_cpp)
        self.assertIn("::duetos::ipc::PipeAlloc", pipe_cpp)
        self.assertIn("::duetos::ipc::PipeReleaseRead", pipe_cpp)
        self.assertIn("::duetos::ipc::PipeReleaseWrite", pipe_cpp)
        self.assertNotRegex(
            pipe_cpp,
            re.compile(r"^\s*#\s*if\s+0\b", re.MULTILINE),
            "dead #if 0 legacy block remains in syscall_pipe.cpp",
        )
        self.assertNotRegex(pipe_cpp, r"\barch::(?:Cli|Sti)\s*\(", "raw Cli/Sti remains in syscall_pipe.cpp")

        for rel, expected in (
            ("kernel/subsystems/linux/syscall_io.cpp", ("::duetos::ipc::PipeRead", "::duetos::ipc::PipeWrite")),
            (
                "kernel/subsystems/linux/syscall_async_io.cpp",
                ("::duetos::ipc::PipeReadReady", "::duetos::ipc::PipeWriteReady"),
            ),
            (
                "kernel/subsystems/linux/pidfd_splice.cpp",
                ("::duetos::ipc::PipeSpliceFromPipe", "::duetos::ipc::PipeTeeFromPipe", "::duetos::ipc::PipeWrite"),
            ),
        ):
            code = read_code(rel)
            self.assertIn('#include "ipc/pipe_pool.h"', code, rel)
            for sym in expected:
                self.assertIn(sym, code, f"{rel} missing {sym}")

    def test_kernel_pipe_pool_owns_implementation_and_lock_class(self) -> None:
        hdr = read_code("kernel/ipc/pipe_pool.h")
        cpp = read_code("kernel/ipc/pipe_pool.cpp")
        lockdep_h = read_code("kernel/sync/lockdep.h")
        lockdep_cpp = read_code("kernel/sync/lockdep.cpp")

        self.assertIn("namespace duetos::ipc", hdr)
        self.assertIn("namespace duetos::ipc", cpp)
        for symbol in (
            "PipeAlloc",
            "PipeRead",
            "PipeWrite",
            "PipeReadKernel",
            "PipeWriteKernel",
            "PipeReleaseRead",
            "PipeReleaseWrite",
            "PipeRetainRead",
            "PipeRetainWrite",
            "PipeReadReady",
            "PipeWriteReady",
            "PipeSpliceFromPipe",
            "PipeTeeFromPipe",
        ):
            self.assertRegex(hdr, rf"\b{symbol}\s*\(", f"pipe_pool.h missing {symbol}")
            self.assertRegex(cpp, rf"\b{symbol}\s*\(", f"pipe_pool.cpp missing {symbol}")

        self.assertIn("sync::kLockClassPipePool", cpp)
        self.assertIn("kLockClassPipePool", lockdep_h)
        self.assertIn('LockdepRegisterClass(kLockClassPipePool, "pipe-pool", LockKind::Spin)', lockdep_cpp)

    def test_shell_and_spawn_syscall_route_pipes_through_kernel_ipc_only(self) -> None:
        spawn_sys = read_code("kernel/subsystems/win32/spawn_syscall.cpp")
        self.assertIn('#include "ipc/pipe_pool.h"', spawn_sys)
        self.assertIn('#include "proc/spawn.h"', spawn_sys)
        self.assertIn("::duetos::core::SpawnAttachPipeStdio", spawn_sys)
        self.assertIn("::duetos::ipc::PipeRetainRead", spawn_sys)
        self.assertIn("::duetos::ipc::PipeRetainWrite", spawn_sys)
        self.assertIn("::duetos::ipc::PipeReleaseRead", spawn_sys)
        self.assertIn("::duetos::ipc::PipeReleaseWrite", spawn_sys)
        self.assertNotIn("subsystems/linux/", spawn_sys)

        shell_dispatch = read_code("kernel/shell/shell_dispatch.cpp")
        self.assertIn('#include "ipc/pipe_pool.h"', shell_dispatch)
        self.assertIn("::duetos::ipc::PipeAlloc", shell_dispatch)
        self.assertIn("::duetos::ipc::PipeReleaseRead", shell_dispatch)
        self.assertIn("::duetos::ipc::PipeReleaseWrite", shell_dispatch)

        shell_exec = read_code("kernel/shell/shell_exec.cpp")
        self.assertIn("SpawnAttachPipeStdio", shell_exec)
        self.assertIn("kProcessSpawnFlagLinuxAbi", read_code("kernel/subsystems/win32/spawn_syscall.h"))
        self.assertIn("kProcessSpawnFlagLinuxAbi", spawn_sys)
        self.assertIn("DUET_SPAWN_FLAG_LINUX_ABI", read_code("userland/libc/include/duet/syscall.h"))
        self.assertIn("DUET_SPAWN_FLAG_LINUX_ABI", read_code("userland/shell/shell.c"))

        shell_dir = ROOT / "kernel/shell"
        for path in sorted(shell_dir.rglob("*")):
            if path.suffix not in (".h", ".hpp", ".c", ".cpp"):
                continue
            code = code_only(path.read_text(encoding="utf-8"))
            rel = path.relative_to(ROOT).as_posix()
            self.assertNotIn('subsystems/linux/', code, f"kernel/shell must not include linux subsystem: {rel}")
            self.assertNotIn('subsystems/win32/pipe_syscall', code, f"kernel/shell must not call win32 pipe_syscall: {rel}")

    def test_userland_libc_and_shell_remain_wx_stateless(self) -> None:
        # Native ELFs linked with userland/libc/usershell.lds map a single R+X
        # PT_LOAD segment (W^X enforced, no writable .data/.bss mapping).
        for rel in ("userland/libc/src/syscall.c", "userland/shell/shell.c"):
            code = read_code(rel)
            for line_no, raw_line in enumerate(code.splitlines(), start=1):
                stripped = raw_line.strip()
                if stripped.startswith("static ") and "(" not in stripped and ";" in stripped:
                    self.assertIn(
                        "const ",
                        stripped,
                        f"{rel}:{line_no} introduces mutable static storage under R+X usershell.lds: {stripped}",
                    )


if __name__ == "__main__":
    unittest.main()
