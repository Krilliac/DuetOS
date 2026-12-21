#!/usr/bin/env python3
"""Contract: compat-mode SYSCALL (IA32_CSTAR) routes to a KPTI-safe ENDBR64 refuse stub.

USAGE
    python3 tools/test/test-cstar-compat-contract.py
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def strip_c_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    text = re.sub(r"//.*", "", text)
    return text


def function_body(src: str, needle: str) -> str:
    start = src.find(needle)
    assert start != -1, f"missing function: {needle}"
    brace = src.find("{", start)
    assert brace != -1, f"missing opening brace for: {needle}"
    depth = 0
    for idx in range(brace, len(src)):
        if src[idx] == "{":
            depth += 1
        elif src[idx] == "}":
            depth -= 1
            if depth == 0:
                return src[start : idx + 1]
    raise AssertionError(f"unterminated function: {needle}")


def first_instruction_after_label(src: str, label: str) -> str:
    code = strip_c_comments(src)
    m = re.search(rf"(?m)^{re.escape(label)}:\s*(.*?)(?=^[.\w]+:|\Z)", code, flags=re.S)
    assert m is not None, f"missing label: {label}"
    for line in m.group(1).splitlines():
        s = line.strip()
        if s and not s.startswith("."):
            return s
    raise AssertionError(f"no instruction after label: {label}")


class CstarCompatContract(unittest.TestCase):
    def test_entry_stub_invariants(self) -> None:
        stub = (ROOT / "kernel/arch/x86_64/cstar_entry.S").read_text(encoding="utf-8")
        code = strip_c_comments(stub)
        self.assertIn('.section .entry.text, "ax", @progbits', code)
        self.assertEqual(first_instruction_after_label(stub, "cstar_compat_syscall_entry"), "endbr64")
        self.assertNotIn("sysret", code)
        self.assertNotRegex(code, r"(?m)^\s*call\s+")
        swapgs = code.index("swapgs")
        kpti_cmp = code.index("cmp     byte ptr [rip + g_kpti_active], 0")
        kpti_jmp = code.index("jne     .Lcstar_kpti_enter")
        krsp = code.index("mov     rsp, gs:[PERCPU_KERNEL_RSP]")
        btr_nt = code.index("btr     r11, 14")
        push_r11 = code.index("push    r11")
        zext = code.index("mov     ecx, ecx")
        enosys = code.index("mov     rax, -38")
        kpti_ret = code.index("jne     kpti_return_to_user")
        iretq = code.index("iretq")
        self.assertLess(swapgs, kpti_cmp)
        self.assertLess(kpti_cmp, kpti_jmp)
        self.assertLess(kpti_jmp, krsp)
        self.assertLess(krsp, btr_nt)
        self.assertLess(btr_nt, push_r11)
        self.assertLess(push_r11, zext)
        self.assertLess(zext, enosys)
        self.assertLess(enosys, kpti_ret)
        self.assertLess(kpti_ret, iretq)
        self.assertIn("push    USER_DS32", code)
        self.assertIn("push    USER_CS32", code)
        self.assertIn(".set USER_CS32, 0x3B", code)
        self.assertIn(".set USER_DS32, 0x43", code)
        self.assertIn("mov     gs:[KPTI_GS_SCRATCH], rsp", code)
        self.assertIn("inc     qword ptr gs:[KPTI_GS_CNT_SYSCALL]", code)
        self.assertIn('.section .note.GNU-stack, "", @progbits', code)

    def test_bsp_ap_s3_cet_and_checker_wired(self) -> None:
        cet = strip_c_comments((ROOT / "kernel/arch/x86_64/cet.cpp").read_text(encoding="utf-8"))
        self.assertIn("cstar_compat_syscall_entry", function_body(cet, "CetAuditKernelEntryLandingPads()"))
        self.assertIn("pads.checked == 260u", function_body(cet, "void CetSelfTest()"))

        sc = strip_c_comments((ROOT / "kernel/subsystems/linux/syscall.cpp").read_text(encoding="utf-8"))
        self.assertIn("kMsrCstar = 0xC0000083", sc)
        sc_init = function_body(sc, "void SyscallInit()")
        self.assertIn("&cstar_compat_syscall_entry", sc_init)
        self.assertIn("WriteMsr(kMsrCstar, cstar);", sc_init)
        self.assertIn("1u << 14", sc_init)

        smp = strip_c_comments((ROOT / "kernel/arch/x86_64/smp.cpp").read_text(encoding="utf-8"))
        ap_init = function_body(smp, "inline void ProgramSyscallMsrsForCurrentCpu()")
        self.assertIn("kMsrCstar = 0xC0000083", ap_init)
        self.assertIn("&cstar_compat_syscall_entry", ap_init)
        self.assertIn('"c"(kMsrCstar)', ap_init)
        self.assertIn("1u << 14", ap_init)

        wake_s = strip_c_comments((ROOT / "kernel/arch/x86_64/acpi_wakeup.S").read_text(encoding="utf-8"))
        self.assertIn(".set CTX_CSTAR,         128", wake_s)
        self.assertIn(".set MSR_CSTAR,         0xC0000083", wake_s)
        self.assertIn("mov     [rdi + CTX_CSTAR], rax", wake_s)
        self.assertIn("mov     rax, [rdi + CTX_CSTAR]", wake_s)

        wake_cpp = strip_c_comments((ROOT / "kernel/arch/x86_64/acpi_wakeup.cpp").read_text(encoding="utf-8"))
        self.assertIn('__builtin_offsetof(AcpiWakeContext, cstar) == 128, "CTX_CSTAR"', wake_cpp)
        self.assertIn('sizeof(AcpiWakeContext) == 136', wake_cpp)

        rc = strip_c_comments((ROOT / "kernel/diag/runtime_checker.cpp").read_text(encoding="utf-8"))
        heal = function_body(rc, "bool HealSyscallMsrs()")
        self.assertIn("WriteMsr(kMsrIa32Cstar, g_baseline_cstar);", heal)
        self.assertIn("ReadMsr(kMsrIa32Cstar) == g_baseline_cstar", heal)

    def test_syscall_msr_has_no_wrmsr_and_probe_is_cmdline_gated(self) -> None:
        msr = strip_c_comments((ROOT / "kernel/arch/x86_64/syscall_msr.cpp").read_text(encoding="utf-8"))
        self.assertNotIn("wrmsr", msr)
        probe = strip_c_comments((ROOT / "kernel/arch/x86_64/cstar_compat_probe.cpp").read_text(encoding="utf-8"))
        self.assertIn('core::CmdlineValue(cmdline, "cstar_probe", value, sizeof(value))', probe)
        self.assertIn('core::StrEqual(value, "compat")', probe)
        runner = (ROOT / "tools/test/cstar-compat-probe-run.sh").read_text(encoding="utf-8")
        self.assertIn('cstar_probe=compat', runner)
        self.assertIn("verify-boot-verdict.py", runner)

    def test_negative_controls(self) -> None:
        bad_stub = "cstar_compat_syscall_entry:\n    swapgs\n    endbr64\n"
        self.assertNotEqual(first_instruction_after_label(bad_stub, "cstar_compat_syscall_entry"), "endbr64")
        commented_endbr = "cstar_compat_syscall_entry:\n    /* endbr64 */\n    swapgs\n"
        self.assertNotEqual(first_instruction_after_label(commented_endbr, "cstar_compat_syscall_entry"), "endbr64")


if __name__ == "__main__":
    unittest.main()
