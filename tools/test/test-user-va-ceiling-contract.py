#!/usr/bin/env python3
"""Contract: the top user page is unmappable and every ring-3 return checks RIP.

WHY
    A 64-bit `iretq` to a non-canonical RIP raises #GP at CPL0, after the
    return stub's swapgs. The kernel-mode fault path treats that as a kernel
    bug and panics. User space used to reach 0x00007FFFFFFFFFFF, so a process
    could map the last canonical page, put `syscall` (0F 05) at
    0x7FFFFFFFFFFE, and the stub would iretq to RCX = 0x800000000000: any
    unprivileged process could crash the machine. `int 0x80`, `int3` or a
    single-step trap ending at 2^47 do the same through isr_common.

    Two layers close it:
      1. The last canonical page is never mappable (Linux TASK_SIZE_MAX =
         2^47 - PAGE_SIZE). mm/uaccess_bounds.h owns the limit, every kernel
         copy names it, and the AddressSpace mapping chokepoint refuses the
         page without panicking.
      2. Every ring-3 return stub re-checks frame->rip (bits 63..47 clear)
         before swapgs/iretq and hands a bad frame to a C slow path that
         delivers SIGSEGV or cancels the task.

    This test pins both layers so a re-introduced literal limit, a removed
    gate, or a panic in place of the refusal fails CI.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
KERNEL = ROOT / "kernel"
BOUNDS = KERNEL / "mm/uaccess_bounds.h"

# Hex values that spell the old user limit (or its last page / exclusive top).
FORBIDDEN_VALUES = {
    0x0000800000000000: "user canonical top (exclusive)",
    0x00007FFFFFFFFFFF: "user canonical max",
    0x00007FFFFFFFF000: "top user page / new exclusive ceiling",
}

# Files that legitimately spell these values for reasons other than the user
# VA policy. Each entry names why.
ALLOWED_FILES = {
    # The single owner of the limits.
    "kernel/mm/uaccess_bounds.h",
    # Hardware VA-region classifier (canonical vs non-canonical) and its
    # self-test vectors; not a mapping policy.
    "kernel/diag/diag_decode.cpp",
    # KCFI self-test vector for a non-canonical call target.
    "kernel/core/livepatch.cpp",
}

SOURCE_SUFFIXES = {".c", ".cc", ".cpp", ".h", ".hpp", ".inc", ".def", ".S", ".s"}

HEX_RE = re.compile(r"\b0[xX][0-9a-fA-F']+")
BLOCK_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
LINE_COMMENT_RE = re.compile(r"//[^\n]*")


def strip_comments(text: str) -> str:
    # Keep line structure so reported line numbers stay right.
    text = BLOCK_COMMENT_RE.sub(lambda m: "\n" * m.group(0).count("\n"), text)
    return LINE_COMMENT_RE.sub("", text)


def fn_body(src: str, signature: str) -> str:
    start = src.index(signature)
    return src[start : src.index("\n}", start) + 2]


def return_path(src: str, call: str, end_marker: str = ".size") -> str:
    """Code (comments blanked) from the dispatcher call to `end_marker`."""
    start = src.index(f"call    {call}")
    return strip_comments(src[start : src.index(end_marker, start)])


def first_insn(path: str, mnemonic: str) -> int:
    match = re.search(rf"^\s*{mnemonic}\s*$", path, re.MULTILINE)
    if match is None:
        raise AssertionError(f"no `{mnemonic}` instruction on the return path")
    return match.start()


class LimitHasOneOwner(unittest.TestCase):
    def test_bounds_header_reserves_the_top_page(self) -> None:
        text = BOUNDS.read_text(encoding="utf-8")
        self.assertIn("kUserCanonicalTopExclusive = 0x0000800000000000ULL", text)
        self.assertIn("kUserVaTopExclusive = kUserCanonicalTopExclusive - 0x1000ULL", text)
        self.assertIn("kUserVaMax = kUserVaTopExclusive - 1", text)
        self.assertIn('static_assert(kUserVaTopExclusive == 0x00007FFFFFFFF000ULL', text)
        self.assertRegex(text, r"return is_pe32 \? kPe32UserMax : kUserVaMax;",
                         "64-bit user copies and mappings must stop below the reserved top page")
        self.assertNotIn("kCanonicalUserMax", text,
                         "the old name described the canonical max, which is no longer the user max")

    def test_no_literal_copy_of_the_limit(self) -> None:
        offenders: list[str] = []
        for path in sorted(KERNEL.rglob("*")):
            if path.suffix not in SOURCE_SUFFIXES or not path.is_file():
                continue
            rel = path.relative_to(ROOT).as_posix()
            if rel in ALLOWED_FILES:
                continue
            code = strip_comments(path.read_text(encoding="utf-8", errors="replace"))
            for lineno, line in enumerate(code.splitlines(), start=1):
                for match in HEX_RE.finditer(line):
                    try:
                        value = int(match.group(0).replace("'", ""), 16)
                    except ValueError:
                        continue
                    if value in FORBIDDEN_VALUES:
                        offenders.append(f"{rel}:{lineno}: {match.group(0)} ({FORBIDDEN_VALUES[value]})")
        self.assertEqual(offenders, [],
                         "name mm::kUserVaTopExclusive / kUserVaMax / kUserVaLastPage "
                         "(policy) or kUserCanonical* (hardware) instead:\n" + "\n".join(offenders))


class ChokepointRefusesTopPage(unittest.TestCase):
    SRC = (KERNEL / "mm/address_space.cpp").read_text(encoding="utf-8")

    def test_map_owned_user_page_refuses_without_panic(self) -> None:
        body = fn_body(self.SRC, "bool MapOwnedUserPage(")
        canonical = body.index("if (virt > kUserCanonicalMax)")
        refusal = body.index("if (virt > kUserVaMax)")
        self.assertLess(canonical, refusal)
        tail = body[refusal : body.index("}", refusal) + 1]
        self.assertIn("return false;", tail)
        self.assertNotIn("Panic", tail, "a missed caller must fail its request, not panic the kernel")

    def test_borrowed_range_refuses_without_panic(self) -> None:
        body = fn_body(self.SRC, "bool AddressSpaceMapBorrowedRange(")
        refusal = body.index("if (virt > kUserVaLastPage || last_page_offset > kUserVaLastPage - virt)")
        tail = body[refusal : body.index("}", refusal) + 1]
        self.assertIn("return false;", tail)
        self.assertNotIn("Panic", tail)

    def test_file_mappings_and_fault_fill_use_the_policy_ceiling(self) -> None:
        self.assertIn("constexpr u64 kUserVaEnd = kUserVaTopExclusive;", self.SRC)

    def test_boot_self_test_pins_the_refusal(self) -> None:
        body = fn_body(self.SRC, "void AddressSpaceSelfTest()")
        self.assertIn("AddressSpaceMapUserPage(a, kUserVaTopExclusive,", body)
        self.assertIn("AddressSpaceMapUserPage(a, kUserVaLastPage,", body)
        self.assertIn("[mm/as] user-va-ceiling self-test OK", body)


class LinuxMmapUsesTheSharedBound(unittest.TestCase):
    SRC = (KERNEL / "subsystems/linux/syscall_mm.cpp").read_text(encoding="utf-8")

    def test_map_fixed_validates_with_the_mode_bound(self) -> None:
        self.assertIn("IsUserAddressRangeForMode(base, aligned, p->user_is_pe32)", self.SRC)

    def test_brk_and_mremap_use_the_policy_ceiling(self) -> None:
        self.assertIn("constexpr u64 kBrkUserMaxExclusive = ::duetos::mm::kUserVaTopExclusive;", self.SRC)
        self.assertIn("constexpr u64 kMremapUserMaxExclusive = ::duetos::mm::kUserVaTopExclusive;", self.SRC)

    def test_auto_mmap_cursor_stops_below_the_top_page(self) -> None:
        proc = (KERNEL / "proc/process.cpp").read_text(encoding="utf-8")
        body = fn_body(proc, "bool ProcessReserveMmapRange(")
        self.assertIn("constexpr u64 kUserMaxExclusive = ::duetos::mm::kUserVaTopExclusive;", body)


GATE = re.compile(
    r"mov\s+rax,\s*\[rsp \+ 136\][^\n]*\n\s*shr\s+rax,\s*47\n\s*j(?:nz|z)\s+\S+",
)


class ReturnStubsGateTheRip(unittest.TestCase):
    STUBS = {
        "kernel/subsystems/linux/syscall_entry.S": "LinuxSyscallDispatch",
        "kernel/subsystems/win32/nt_syscall_entry.S": "NtSyscallEntryDispatch",
    }

    def test_syscall_stubs_check_rip_before_swapgs(self) -> None:
        for rel, call in self.STUBS.items():
            with self.subTest(stub=rel):
                path = return_path((ROOT / rel).read_text(encoding="utf-8"), call)
                gate = GATE.search(path)
                self.assertIsNotNone(gate, "return path lost the frame->rip canonical check")
                self.assertLess(gate.start(), first_insn(path, "swapgs"),
                                "the check must run on kernel GS, before swapgs")
                self.assertLess(gate.start(), first_insn(path, "iretq"))
                self.assertIn("call    UserReturnNonCanonicalRip", path)

    def test_isr_common_checks_ring3_rip_before_swapgs(self) -> None:
        src = (KERNEL / "arch/x86_64/exceptions.S").read_text(encoding="utf-8")
        path = return_path(src, "TrapDispatch", ".Liretq_wild:")
        gate = GATE.search(path)
        self.assertIsNotNone(gate, "isr_common lost the ring-3 frame->rip canonical check")
        self.assertLess(gate.start(), first_insn(path, "swapgs"))
        self.assertLess(gate.start(), first_insn(path, "iretq"))
        self.assertIn("call    UserReturnNonCanonicalRip", path)

    def test_slow_path_signals_or_cancels_and_never_panics(self) -> None:
        traps = (KERNEL / "arch/x86_64/traps.cpp").read_text(encoding="utf-8")
        body = fn_body(traps, 'extern "C" void UserReturnNonCanonicalRip(')
        self.assertIn("LinuxSignalForceFault(frame, lx::kLinuxSigsegv, lx::kLinuxSiKernel, 0)", body)
        self.assertIn("mm::IsCanonicalUserReturnRip(frame->rip)", body,
                      "a handler frame must itself be canonical before returning to the stub")
        self.assertIn("SchedRequestCurrentExit(sched::KillReason::UserFault)", body)
        self.assertIn("ScopedTaskCancellationDeferral", body)
        self.assertNotIn("Panic", body, "a user-reachable condition must never panic")


class DebuggerRegisterWriteValidates(unittest.TestCase):
    """BpWriteRegs is a frame->rip writer (debugger register edit); it must
    refuse a RIP/RSP outside the canonical user half before it mutates the
    stopped frame (deep-pass w3s-a1 residual)."""

    def test_bp_write_regs_refuses_non_canonical_rip_and_rsp(self) -> None:
        src = strip_comments((KERNEL / "debug/breakpoints.cpp").read_text(encoding="utf-8"))
        body = fn_body(src, "BpError BpWriteRegs(")
        check = body.index("if (!mm::IsCanonicalUserReturnRip(in->rip) || !mm::IsCanonicalUserReturnRip(in->rsp))")
        tail = body[check : body.index(";", check) + 1]
        self.assertIn("return BpError::InvalidAddress;", tail)
        self.assertLess(check, body.index("tf->rip = in->rip;"), "validate before the frame is touched")
        self.assertLess(check, body.index("tf->rax = in->rax;"), "validate before the frame is touched")


class ReturnGateRuntimeProbe(unittest.TestCase):
    """DP-18: the gate's slow path has a runtime probe (va_probe=top-page)
    that enters the live Linux SYSCALL (`syscall_entry.S`) and shared IDT
    (`exceptions.S` `isr_common`) return gates with frame->rip = 2^47."""

    def test_stub_gates_export_the_probe_entry_labels(self) -> None:
        # 1. Linux SYSCALL return gate: alias sits directly on GATE.
        lx_code = strip_comments((ROOT / "kernel/subsystems/linux/syscall_entry.S").read_text(encoding="utf-8"))
        at = lx_code.index(".Llinux_return_gate:")
        gate = GATE.search(lx_code, at)
        self.assertIsNotNone(gate)
        between = lx_code[at : gate.start()]
        self.assertIn(".global linux_syscall_return_gate", between)
        self.assertIn("linux_syscall_return_gate:", between, "the alias must sit on the gate itself")
        self.assertNotRegex(
            between.replace("linux_syscall_return_gate:", "").replace(".Llinux_return_gate:", ""),
            r"(?m)^\s*[a-z]+\s",
            "no instruction between the alias and the gate",
        )

        # 2. Shared IDT / native `int 0x80` return gate (`exceptions.S`):
        # alias sits immediately before the ring-3 CS.RPL test, which falls
        # directly into GATE (`mov rax, [rsp + 136] / shr rax, 47 / jz`).
        exc_code = strip_comments((KERNEL / "arch/x86_64/exceptions.S").read_text(encoding="utf-8"))
        isr_at = exc_code.index(".Lisr_user_return_gate:")
        rpl_match = re.search(
            r"test\s+qword\s+ptr\s+\[rsp \+ 144\],\s*3\n\s*jz\s+\S+\n\s*(?:\d+:)?\s*\n?",
            exc_code[isr_at:],
        )
        self.assertIsNotNone(rpl_match, "isr_user_return_gate must precede the CS.RPL == 3 check")
        assert rpl_match is not None
        before_rpl = exc_code[isr_at : isr_at + rpl_match.start()]
        self.assertIn(".global isr_user_return_gate", before_rpl)
        self.assertIn("isr_user_return_gate:", before_rpl, "the alias must sit on the CS.RPL test")
        self.assertNotRegex(
            before_rpl.replace("isr_user_return_gate:", "").replace(".Lisr_user_return_gate:", ""),
            r"(?m)^\s*[a-z]+\s",
            "no instruction between isr_user_return_gate and the CS.RPL check",
        )
        after_rpl = isr_at + rpl_match.end()
        isr_gate = GATE.search(exc_code, after_rpl)
        self.assertIsNotNone(isr_gate, "CS.RPL check must lead directly into the canonical-RIP gate")
        assert isr_gate is not None
        between_rpl_and_gate = exc_code[after_rpl : isr_gate.start()]
        self.assertNotRegex(
            between_rpl_and_gate,
            r"(?m)^\s*[a-z]+\s",
            "no unrelated instruction between the CS.RPL check and the canonical-RIP gate",
        )

    def test_probe_jumps_to_both_gates_with_a_full_frame(self) -> None:
        code = strip_comments((KERNEL / "arch/x86_64/va_ceiling_probe.S").read_text(encoding="utf-8"))
        self.assertIn("jmp     linux_syscall_return_gate", code)
        self.assertIn("jmp     isr_user_return_gate", code)
        self.assertIn(".rept 15", code, "15 GPR slots, as the stubs push")
        self.assertIn("push    0x80", code, "vector slot, as the stubs push")
        self.assertIn("shl     rax, 47", code, "the linux-leg handler checks uc rip == 2^47")
        self.assertIn("cmp     dword ptr [rsi + 8], 0x80", code, "si_code == SI_KERNEL")

    def test_probe_is_cmdline_gated_and_runs_before_the_smoke_sentinel(self) -> None:
        cpp = (KERNEL / "arch/x86_64/va_ceiling_probe.cpp").read_text(encoding="utf-8")
        self.assertIn('core::CmdlineValue(cmdline, "va_probe", value, sizeof(value))', cpp)
        self.assertIn('core::StrEqual(value, "top-page")', cpp)
        self.assertIn("VaProbeEnterLinuxReturnGate(mm::kUserCanonicalTopExclusive,", cpp)
        self.assertIn("VaProbeEnterNativeReturnGate(mm::kUserCanonicalTopExclusive,", cpp)
        main = strip_comments((KERNEL / "core/main.cpp").read_text(encoding="utf-8"))
        self.assertLess(main.index("duetos::arch::VaCeilingProbeRunIfRequested();"),
                        main.index("duetos::test::SmokeProfileSleepAndExit();"))


if __name__ == "__main__":
    unittest.main()
