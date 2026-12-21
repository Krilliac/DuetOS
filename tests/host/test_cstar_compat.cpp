// SPDX-License-Identifier: MIT
//
// Host tests for compat-mode SYSCALL (IA32_CSTAR, FL-cstar-compat-syscall):
//   1. `cstar_compat_syscall_entry` lives in `.entry.text`, opens with
//      `endbr64`, swaps GS, switches CR3 under KPTI using the entry-area
//      slots, switches RSP to `PerCpu::kernel_rsp`, zero-extends ECX, returns
//      `-ENOSYS` (`-38`) via `kpti_return_to_user` (KPTI on) or `swapgs; iretq`
//      (KPTI off) to `USER_CS32` (0x3B) / `USER_DS32` (0x43), and never calls C
//      code or executes `sysret`.
//   2. Constant parity between `cstar_entry.S` and `percpu.h` / `kpti.h` /
//      `gdt.h`.
//   3. Wired into `cet.cpp` (`CetAuditKernelEntryLandingPads` + 260 targets),
//      `linux::SyscallInit` (`syscall.cpp`), AP bring-up (`smp.cpp`), S3
//      save/restore (`acpi_wakeup.{h,S,cpp}`), and `runtime_checker.cpp`
//      (`HealSyscallMsrs`).

#include "host_test_helper.h"

#include "arch/x86_64/gdt.h"
#include "arch/x86_64/kpti.h"
#include "cpu/percpu.h"

#include <cstddef>
#include <fstream>
#include <sstream>
#include <string>

#ifndef DUETOS_SOURCE_DIR
#define DUETOS_SOURCE_DIR "."
#endif

namespace
{

std::string ReadRepoFile(const char* rel_path, bool required = true)
{
    const std::string full_path = std::string(DUETOS_SOURCE_DIR) + "/" + rel_path;
    std::ifstream ifs(full_path, std::ios::binary);
    if (required)
    {
        EXPECT_TRUE(ifs.good());
    }
    if (!ifs.good())
    {
        return {};
    }
    std::ostringstream oss;
    oss << ifs.rdbuf();
    return oss.str();
}

std::string ExtractFunctionBlock(const std::string& src, const std::string& signature_needle)
{
    const std::size_t sig = src.find(signature_needle);
    EXPECT_TRUE(sig != std::string::npos);
    if (sig == std::string::npos)
    {
        return {};
    }
    const std::size_t open = src.find('{', sig);
    EXPECT_TRUE(open != std::string::npos);
    if (open == std::string::npos)
    {
        return {};
    }
    int depth = 0;
    for (std::size_t i = open; i < src.size(); ++i)
    {
        if (src[i] == '{')
        {
            ++depth;
        }
        else if (src[i] == '}')
        {
            --depth;
            if (depth == 0)
            {
                return src.substr(sig, i - sig + 1);
            }
        }
    }
    EXPECT_TRUE(false);
    return {};
}

std::string FirstInstructionAfterLabel(const std::string& src, const std::string& label)
{
    const std::string needle = "\n" + label + ":";
    std::size_t pos = src.find(needle);
    EXPECT_TRUE(pos != std::string::npos);
    if (pos == std::string::npos)
    {
        return {};
    }
    pos = src.find('\n', pos + needle.size());
    bool in_block_comment = false;
    while (pos != std::string::npos && pos < src.size())
    {
        const std::size_t next = src.find('\n', pos + 1);
        std::string line = src.substr(pos + 1, (next == std::string::npos ? src.size() : next) - pos - 1);
        pos = next;
        std::size_t b = line.find_first_not_of(" \t\r");
        if (b == std::string::npos)
        {
            continue;
        }
        line = line.substr(b);
        if (in_block_comment)
        {
            const std::size_t end = line.find("*/");
            if (end == std::string::npos)
            {
                continue;
            }
            in_block_comment = false;
            line = line.substr(end + 2);
            b = line.find_first_not_of(" \t\r");
            if (b == std::string::npos)
            {
                continue;
            }
            line = line.substr(b);
        }
        if (line.rfind("/*", 0) == 0)
        {
            if (line.find("*/") == std::string::npos)
            {
                in_block_comment = true;
            }
            continue;
        }
        if (line.rfind("//", 0) == 0)
        {
            continue;
        }
        const std::size_t e = line.find_last_not_of(" \t\r");
        return line.substr(0, e + 1);
    }
    EXPECT_TRUE(false);
    return {};
}

std::string StripAsmComments(const std::string& src)
{
    std::string out;
    out.reserve(src.size());
    bool in_block = false;
    for (std::size_t i = 0; i < src.size(); ++i)
    {
        if (in_block)
        {
            if (src[i] == '*' && i + 1 < src.size() && src[i + 1] == '/')
            {
                in_block = false;
                ++i;
            }
            else if (src[i] == '\n')
            {
                out.push_back('\n');
            }
            continue;
        }
        if (src[i] == '/' && i + 1 < src.size() && src[i + 1] == '*')
        {
            in_block = true;
            ++i;
            continue;
        }
        if (src[i] == '/' && i + 1 < src.size() && src[i + 1] == '/')
        {
            while (i < src.size() && src[i] != '\n')
            {
                ++i;
            }
            if (i < src.size())
            {
                out.push_back('\n');
            }
            continue;
        }
        out.push_back(src[i]);
    }
    return out;
}

void TestConstantParity()
{
    EXPECT_EQ(offsetof(duetos::cpu::PerCpu, kernel_rsp), 32u);
    EXPECT_EQ(offsetof(duetos::cpu::PerCpu, user_rsp_scratch), 40u);
    EXPECT_EQ(duetos::arch::kKptiGsScratch, -48);
    EXPECT_EQ(duetos::arch::kKptiGsCntSyscall, -24);
    EXPECT_EQ(duetos::arch::kUserCode32Selector, 0x3Bu);
    EXPECT_EQ(duetos::arch::kUserData32Selector, 0x43u);
}

void TestCstarEntryStub()
{
    const std::string asm_raw = ReadRepoFile("kernel/arch/x86_64/cstar_entry.S");
    if (asm_raw.empty())
    {
        return;
    }
    const std::string asm_src = StripAsmComments(asm_raw);
    EXPECT_TRUE(asm_src.find(".section .entry.text, \"ax\", @progbits") != std::string::npos);
    EXPECT_TRUE(asm_src.find(".global cstar_compat_syscall_entry") != std::string::npos);
    EXPECT_TRUE(FirstInstructionAfterLabel(asm_raw, "cstar_compat_syscall_entry") == "endbr64");
    EXPECT_TRUE(asm_src.find(".set USER_CS32, 0x3B") != std::string::npos);
    EXPECT_TRUE(asm_src.find(".set USER_DS32, 0x43") != std::string::npos);
    EXPECT_TRUE(asm_src.find(".set PERCPU_KERNEL_RSP,       32") != std::string::npos);
    EXPECT_TRUE(asm_src.find(".set PERCPU_USER_RSP_SCRATCH, 40") != std::string::npos);
    EXPECT_TRUE(asm_src.find(".set KPTI_GS_SCRATCH,     -48") != std::string::npos);
    EXPECT_TRUE(asm_src.find(".set KPTI_GS_CNT_SYSCALL, -24") != std::string::npos);
    EXPECT_TRUE(asm_src.find(".set CR3_ROOT_PCID_CLEAR, -6145") != std::string::npos);

    const std::size_t swapgs_pos = asm_src.find("swapgs");
    const std::size_t kpti_cmp_pos = asm_src.find("cmp     byte ptr [rip + g_kpti_active], 0");
    const std::size_t kpti_jmp_pos = asm_src.find("jne     .Lcstar_kpti_enter");
    const std::size_t krsp_pos = asm_src.find("mov     rsp, gs:[PERCPU_KERNEL_RSP]");
    const std::size_t push_ds_pos = asm_src.find("push    USER_DS32");
    const std::size_t btr_nt_pos = asm_src.find("btr     r11, 14");
    const std::size_t push_r11_pos = asm_src.find("push    r11");
    const std::size_t push_cs_pos = asm_src.find("push    USER_CS32");
    const std::size_t zext_rcx_pos = asm_src.find("mov     ecx, ecx");
    const std::size_t enosys_pos = asm_src.find("mov     rax, -38");
    const std::size_t kpti_ret_pos = asm_src.find("jne     kpti_return_to_user");
    const std::size_t iretq_pos = asm_src.find("\n    iretq");

    EXPECT_TRUE(swapgs_pos != std::string::npos);
    EXPECT_TRUE(kpti_cmp_pos != std::string::npos && swapgs_pos < kpti_cmp_pos);
    EXPECT_TRUE(kpti_jmp_pos != std::string::npos && kpti_cmp_pos < kpti_jmp_pos);
    EXPECT_TRUE(krsp_pos != std::string::npos && kpti_jmp_pos < krsp_pos);
    EXPECT_TRUE(push_ds_pos != std::string::npos && krsp_pos < push_ds_pos);
    EXPECT_TRUE(btr_nt_pos != std::string::npos && push_ds_pos < btr_nt_pos);
    EXPECT_TRUE(push_r11_pos != std::string::npos && btr_nt_pos < push_r11_pos);
    EXPECT_TRUE(push_cs_pos != std::string::npos && push_r11_pos < push_cs_pos);
    EXPECT_TRUE(zext_rcx_pos != std::string::npos && push_cs_pos < zext_rcx_pos);
    EXPECT_TRUE(enosys_pos != std::string::npos && zext_rcx_pos < enosys_pos);
    EXPECT_TRUE(kpti_ret_pos != std::string::npos && enosys_pos < kpti_ret_pos);
    EXPECT_TRUE(iretq_pos != std::string::npos && kpti_ret_pos < iretq_pos);
    EXPECT_TRUE(asm_src.find("mov     gs:[KPTI_GS_SCRATCH], rsp") != std::string::npos);
    EXPECT_TRUE(asm_src.find("inc     qword ptr gs:[KPTI_GS_CNT_SYSCALL]") != std::string::npos);
    EXPECT_TRUE(asm_src.find("sysret") == std::string::npos);
    EXPECT_TRUE(asm_src.find("\n    call ") == std::string::npos);
    EXPECT_TRUE(asm_src.find(".section .note.GNU-stack, \"\", @progbits") != std::string::npos);
}

void TestCetAndMsrWiring()
{
    const std::string cet = ReadRepoFile("kernel/arch/x86_64/cet.cpp");
    const std::string audit = ExtractFunctionBlock(cet, "CetLandingPadReport CetAuditKernelEntryLandingPads()");
    EXPECT_TRUE(audit.find("NoteLandingPad(report, CodeBytes(&cstar_compat_syscall_entry), "
                           "\"cstar_compat_syscall_entry\", kCetNotAnIdtVector);") != std::string::npos);
    const std::string cet_test = ExtractFunctionBlock(cet, "void CetSelfTest()");
    EXPECT_TRUE(cet_test.find("KASSERT(pads.checked == 260u,") != std::string::npos);

    const std::string sc = ReadRepoFile("kernel/subsystems/linux/syscall.cpp");
    EXPECT_TRUE(sc.find("constexpr u32 kMsrCstar = 0xC0000083;") != std::string::npos);
    const std::string sc_init = ExtractFunctionBlock(sc, "void SyscallInit()");
    EXPECT_TRUE(sc_init.find("reinterpret_cast<u64>(&cstar_compat_syscall_entry)") != std::string::npos);
    EXPECT_TRUE(sc_init.find("WriteMsr(kMsrCstar, cstar);") != std::string::npos);
    EXPECT_TRUE(sc_init.find("1u << 14") != std::string::npos);

    const std::string smp = ReadRepoFile("kernel/arch/x86_64/smp.cpp");
    const std::string ap_init = ExtractFunctionBlock(smp, "inline void ProgramSyscallMsrsForCurrentCpu()");
    EXPECT_TRUE(ap_init.find("constexpr u32 kMsrCstar = 0xC0000083;") != std::string::npos);
    EXPECT_TRUE(ap_init.find("reinterpret_cast<u64>(&cstar_compat_syscall_entry)") != std::string::npos);
    EXPECT_TRUE(ap_init.find("cstar_lo") != std::string::npos);
    EXPECT_TRUE(ap_init.find("cstar_hi") != std::string::npos);
    EXPECT_TRUE(ap_init.find("\"c\"(kMsrCstar)") != std::string::npos);
    EXPECT_TRUE(ap_init.find("1u << 14") != std::string::npos);

    const std::string rc = ReadRepoFile("kernel/diag/runtime_checker.cpp");
    const std::string heal = ExtractFunctionBlock(rc, "bool HealSyscallMsrs()");
    EXPECT_TRUE(heal.find("WriteMsr(kMsrIa32Cstar, g_baseline_cstar);") != std::string::npos);
    EXPECT_TRUE(heal.find("ReadMsr(kMsrIa32Cstar) == g_baseline_cstar") != std::string::npos);
}

void TestS3SaveRestoreWiring()
{
    const std::string hdr = ReadRepoFile("kernel/arch/x86_64/acpi_wakeup.h");
    EXPECT_TRUE(hdr.find("u64 cstar;") != std::string::npos);

    const std::string cpp = ReadRepoFile("kernel/arch/x86_64/acpi_wakeup.cpp");
    EXPECT_TRUE(cpp.find("static_assert(__builtin_offsetof(AcpiWakeContext, cstar) == 128, \"CTX_CSTAR\");") !=
                std::string::npos);
    EXPECT_TRUE(cpp.find("static_assert(sizeof(AcpiWakeContext) == 136, \"AcpiWakeContext is 136 bytes\");") !=
                std::string::npos);

    const std::string asm_src = ReadRepoFile("kernel/arch/x86_64/acpi_wakeup.S");
    EXPECT_TRUE(asm_src.find(".set CTX_CSTAR,         128") != std::string::npos);
    EXPECT_TRUE(asm_src.find(".set MSR_CSTAR,         0xC0000083") != std::string::npos);
    const std::size_t save = asm_src.find("mov     [rdi + CTX_CSTAR], rax");
    const std::size_t restore = asm_src.find("mov     rax, [rdi + CTX_CSTAR]");
    EXPECT_TRUE(save != std::string::npos);
    EXPECT_TRUE(restore != std::string::npos && save < restore);
    const std::size_t wrmsr = asm_src.find("mov     ecx, MSR_CSTAR\n    wrmsr", restore);
    EXPECT_TRUE(wrmsr != std::string::npos);
}

} // namespace

int main()
{
    TestConstantParity();
    TestCstarEntryStub();
    TestCetAndMsrWiring();
    TestS3SaveRestoreWiring();
    return ::duetos_host_test::finish_main("test_cstar_compat");
}
