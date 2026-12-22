#!/usr/bin/env python3
"""Meta-tests for tools/test/check-syscall-arg-contracts.py."""

from __future__ import annotations

import importlib.machinery
import importlib.util
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT_PATH = ROOT / "tools/test/check-syscall-arg-contracts.py"


def load_checker():
    loader = importlib.machinery.SourceFileLoader("check_syscall_arg_contracts", str(SCRIPT_PATH))
    spec = importlib.util.spec_from_file_location("check_syscall_arg_contracts", str(SCRIPT_PATH), loader=loader)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


CHECKER = load_checker()

MINIMAL_SYSCALL_H = """\
#pragma once
namespace duetos::core {
enum VkOp : u64 {
    kVkOpCreateInstance = 0,
    kVkOpDestroyInstance = 1,
    kVkOpCreateDevice = 3,
};
inline constexpr u64 kSockOpCreate = 1;
inline constexpr u64 kSockOpSendto = 6;
inline constexpr u64 kSockOpGetLease = 13;
}
"""

MINIMAL_SYSCALL_VK = """\
namespace duetos::syscall {
u64 OpCreateInstance(arch::TrapFrame* frame) { return frame->rdx; }
u64 OpDestroyInstance(arch::TrapFrame* frame) { return frame->rdx; }
u64 OpCreateDevice(arch::TrapFrame* frame) { return frame->rdx + frame->r10; }
void DoVkCall(arch::TrapFrame* frame) {
    switch (frame->rdi) {
    case kVkOpCreateInstance: frame->rax = OpCreateInstance(frame); return;
    case kVkOpDestroyInstance: frame->rax = OpDestroyInstance(frame); return;
    case kVkOpCreateDevice: frame->rax = OpCreateDevice(frame); return;
    }
}
}
"""

MINIMAL_SYSCALL_CPP = """\
void Dispatch(arch::TrapFrame* frame) {
    switch (frame->rax) {
    case SYS_SOCKET_OP: {
        switch (frame->rdi) {
        case kSockOpCreate:
            frame->rax = frame->rsi + frame->rdx;
            break;
        case kSockOpSendto:
            (void)frame->rsi; (void)frame->rdx; (void)frame->r10;
            if (frame->r8 != 0) { (void)frame->r9; }
            break;
        case kSockOpGetLease:
            (void)frame->rsi; (void)frame->rdx;
            break;
        }
    }
    }
}
"""


def write_fixture_repo(td: str, files: dict[str, str]) -> Path:
    base = Path(td)
    base_files = {
        "kernel/syscall/syscall.h": MINIMAL_SYSCALL_H,
        "kernel/syscall/syscall_vk.cpp": MINIMAL_SYSCALL_VK,
        "kernel/syscall/syscall.cpp": MINIMAL_SYSCALL_CPP,
    }
    base_files.update(files)
    for rel, content in base_files.items():
        p = base / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    (base / "userland/libs").mkdir(parents=True, exist_ok=True)
    return base


class SyscallArgContractCheckerTests(unittest.TestCase):
    def test_clean_64bit_and_32bit_wrappers_pass(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = write_fixture_repo(
                td,
                {
                    "userland/libs/clean64/clean64.c": """
enum { VkOp_CreateInstance = 0, VkOp_CreateDevice = 3 };
static inline long long vk_syscall2(long long op, long long a1, long long a2) {
    long long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long long)211), "D"(op), "S"(a1), "d"(a2) : "memory");
    return rv;
}
static inline long long vk_syscall3(long long op, long long a1, long long a2, long long a3) {
    long long rv;
    register long long r10 __asm__("r10") = a3;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long long)211), "D"(op), "S"(a1), "d"(a2), "r"(r10) : "memory");
    return rv;
}
static long long ws2_op(long long op, long long a1, long long a2, long long a3, long long a4, long long a5) {
    long long rv;
    __asm__ volatile("mov %5, %%r10\\n\\tmov %6, %%r8\\n\\tmov %7, %%r9\\n\\tint $0x80"
                     : "=a"(rv)
                     : "a"((long long)153), "D"(op), "S"(a1), "d"(a2), "r"(a3), "r"(a4), "r"(a5)
                     : "r10", "r8", "r9", "memory");
    return rv;
}
long long run64(long long p, long long q) {
    return vk_syscall2(VkOp_CreateInstance, 0, p) + vk_syscall3(VkOp_CreateDevice, 0, p, q) +
           ws2_op(6, 1, p, 16, q, 16);
}
""",
                    "userland/libs/clean_32/clean_32.c": """
static inline int duet_syscall6(int nr, unsigned a1, unsigned a2, unsigned a3, unsigned a4, unsigned a5, unsigned a6) {
    int rv;
    unsigned s6 = a6;
    __asm__ volatile("xchg %%ebp, %[a6]\\n\\tint $0x80\\n\\txchg %%ebp, %[a6]"
                     : "=a"(rv), [a6] "+r"(s6)
                     : "a"(nr), "b"(a1), "c"(a2), "d"(a3), "S"(a4), "D"(a5)
                     : "memory");
    return rv;
}
""",
                },
            )
            res = CHECKER.audit_repo(repo)
            self.assertEqual(res.findings, [])
            self.assertEqual(res.asm_sites_checked, 4)

    def test_detects_fixed_reg_alias_and_dropped_r_input(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = write_fixture_repo(
                td,
                {
                    "userland/libs/ntdll/bad.c": """
long long bad_iocp(long long h, long long k, long long v, long long st) {
    long long rv;
    __asm__ volatile("mov %4, %%r10\\n\\tint $0x80"
                     : "=a"(rv)
                     : "a"((long long)213), "D"(h), "S"(k), "d"(v), "r"(st)
                     : "r10", "memory");
    return rv;
}
"""
                },
            )
            codes = [f.code for f in CHECKER.audit_repo(repo).findings]
            self.assertIn("FIXED_REG_ALIAS", codes)
            self.assertIn("DROPPED_R_INPUT", codes)

    def test_detects_invalid_64bit_constraint_pinned_reg_and_missing_clobber(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = write_fixture_repo(
                td,
                {
                    "userland/libs/user32/bad.c": """
long long bad_c(long long hdc, long long col) {
    long long rv;
    register long long badp __asm__("rcx") = col;
    __asm__ volatile("mov %[x], %%r10\\n\\tint $0x80"
                     : "=a"(rv)
                     : "a"((long long)66), "D"(hdc), "c"(col), "r"(badp), [x] "r"(col)
                     : "memory");
    return rv;
}
"""
                },
            )
            codes = {f.code for f in CHECKER.audit_repo(repo).findings}
            self.assertEqual(codes, {"INVALID_64BIT_CONSTRAINT", "BAD_PINNED_REG", "MISSING_CLOBBER"})

    def test_detects_vk_and_sock_subop_mismatches_and_dropped_wrapper_param(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = write_fixture_repo(
                td,
                {
                    "userland/libs/vulkan_1/bad_vk.c": """
enum { VkOp_DestroyInstance = 1, VkOp_CreateDevice = 3 };
static inline long long vk_syscall1(long long op, long long a1) {
    long long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long long)211), "D"(op), "S"(a1) : "memory");
    return rv;
}
static inline long long vk_syscall2(long long op, long long a1, long long a2) {
    long long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long long)211), "D"(op), "S"(a1), "d"(a2) : "memory");
    return rv;
}
long long broken(long long dev, long long out) {
    return vk_syscall1(VkOp_DestroyInstance, dev) + vk_syscall2(VkOp_CreateDevice, dev, out);
}
""",
                    "userland/libs/ws2_32_32/bad_ws2.c": """
static int ws2op5(int op, int a1, int a2, int a3, int a4, int a5) {
    int rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"(153), "b"(op), "c"(a1), "d"(a2), "S"(a3), "D"(a4) : "memory");
    (void)a5;
    return rv;
}
int sendto_broken(int s, int b, int n, int addr, int cb) {
    return ws2op5(6, s, b, n, addr, cb);
}
""",
                },
            )
            findings = CHECKER.audit_repo(repo).findings
            codes = [f.code for f in findings]
            self.assertEqual(codes.count("VK_SUBOP_REG_MISMATCH"), 2)
            self.assertIn("DROPPED_WRAPPER_PARAM", codes)
            self.assertIn("SOCK_SUBOP_REG_MISMATCH", codes)

    def test_numeric_0x80_prefix_is_not_a_trampoline(self) -> None:
        # 0x8000u (MEM_RELEASE) contains the substring "0x80"; a plain helper
        # that ignores a parameter must not be audited as a syscall trampoline,
        # while a real `int $0x80` wrapper that drops one still is.
        with tempfile.TemporaryDirectory() as td:
            repo = write_fixture_repo(
                td,
                {
                    "userland/libs/heapish/heapish.c": """
int VirtualFree(void* p, unsigned n, unsigned t);
static void release(void* base, unsigned bytes) {
    (void)bytes;
    (void)VirtualFree(base, 0u, 0x8000u);
}
static long long dropper(long long a1, long long a2) {
    long long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long long)1), "D"(a1) : "memory");
    (void)a2;
    return rv;
}
long long use(void* b) { release(b, 4u); return dropper(1, 2); }
""",
                },
            )
            findings = CHECKER.audit_repo(repo).findings
            dropped = [f for f in findings if f.code == "DROPPED_WRAPPER_PARAM"]
            self.assertEqual(len(dropped), 1, [f.message for f in findings])
            self.assertIn("'dropper'", dropped[0].message)

    def test_vacuous_repo_exits_2_and_live_repo_ratchet_passes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            empty_repo = write_fixture_repo(td, {"userland/libs/empty/empty.c": "int x = 0;\n"})
            proc_empty = subprocess.run(
                [sys.executable, str(SCRIPT_PATH), "--root", str(empty_repo)],
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc_empty.returncode, 2)

        proc_strict = subprocess.run(
            [sys.executable, str(SCRIPT_PATH), "--root", str(ROOT)],
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc_strict.returncode, 0, proc_strict.stdout + proc_strict.stderr)

        proc_live = subprocess.run(
            [sys.executable, str(SCRIPT_PATH), "--root", str(ROOT), "--ratchet"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc_live.returncode, 0, proc_live.stdout + proc_live.stderr)
        self.assertEqual(CHECKER.BASELINE, {})
        live = CHECKER.audit_repo(ROOT)
        self.assertEqual(live.findings, [])
        self.assertGreaterEqual(live.asm_sites_checked, 350)
        self.assertGreaterEqual(live.vk_calls_checked, 70)
        self.assertGreaterEqual(live.sock_calls_checked, 30)
        flagged_files = {f.file for f in live.findings}
        for clean_file in (
            "userland/libs/vulkan_1/vulkan_1.c",
            "userland/libs/dx_vk.h",
            "userland/libs/iphlpapi/iphlpapi.c",
            "userland/libs/ws2_32/ws2_32.c",
            "userland/libs/ntdll/ntdll_facades.c",
            "userland/libs/ntdll/ntdll_info.c",
            "userland/libs/ntdll/ntdll_token.c",
            "userland/libs/user32/user32.c",
            "userland/libs/ws2_32_32/ws2_32_32.c",
        ):
            self.assertNotIn(clean_file, flagged_files)

    def test_zero_baseline_ratchet_rejects_regression_in_former_baseline_files(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = write_fixture_repo(
                td,
                {
                    "userland/libs/ntdll/ntdll_facades.c": """
long long bad_iocp(long long h, long long k, long long v, long long st) {
    long long rv;
    __asm__ volatile("mov %4, %%r10\\n\\tint $0x80"
                     : "=a"(rv)
                     : "a"((long long)213), "D"(h), "S"(k), "d"(v), "r"(st)
                     : "r10", "memory");
    return rv;
}
"""
                },
            )
            proc = subprocess.run(
                [sys.executable, str(SCRIPT_PATH), "--root", str(repo), "--ratchet"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
            self.assertIn("RATCHET-FAIL", proc.stdout)

    def test_short_file_syscall_is_flagged(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = write_fixture_repo(
                td,
                {
                    "userland/libs/crt_32/crt_32.c": """
static inline int duet_syscall1(int nr, unsigned a1) {
    int rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"(nr), "b"(a1) : "memory");
    return rv;
}
int bad_unlink(unsigned p) { return duet_syscall1(143 /* SYS_FILE_UNLINK */, p); }
int bad_attr(unsigned p) { return duet_syscall2(SYS_FILE_QUERY_ATTRIBUTES, p, 4); }
int good_open(unsigned p, unsigned n) { return duet_syscall2(20, p, n); }
""",
                },
            )
            res = CHECKER.audit_repo(repo)
            short = [f for f in res.findings if f.code == "SHORT_FILE_SYSCALL"]
            self.assertEqual([f.line for f in short], [7, 8], res.findings)


if __name__ == "__main__":
    unittest.main()
