// SPDX-License-Identifier: MIT
//
// Host tests for the x86_64 ring-0 entry policy (LG-x86-entry-cet):
//   1. SYSCALL is a Linux-ABI-only gate (`arch::SyscallInstrAbiPermitted`,
//      kernel/arch/x86_64/syscall_msr.cpp), and LinuxSyscallDispatch asks it
//      before any handler runs. The per-task LSTAR retarget and the second
//      SYSCALL stub are gone (delete-by-design, triage-A U17).
//   2. Only vector 0x80 may carry a DPL=3 IDT gate; 0x2E stays DPL=0
//      (`IdtVectorIsUserAbiGate`, kernel/arch/x86_64/idt.h, triage-B U21).
//   3. Every ring-0 entry opens with an ENDBR64 IBT landing pad: the
//      matcher (`CetIsEndbr64`), the SYSCALL entry stub, and the IDT setters
//      that refuse a handler without one (roadmap "Intel CET enable").
//
// The production TU syscall_msr.cpp is included directly; source-contract
// checks read the repo through DUETOS_SOURCE_DIR.

#include "host_test_helper.h"

#include "arch/x86_64/cet.h"
#include "arch/x86_64/idt.h"
#include "arch/x86_64/syscall_msr.h"
#include "proc/process.h"

#include <fstream>
#include <memory>
#include <sstream>
#include <string>

#include "arch/x86_64/syscall_msr.cpp"

#ifndef DUETOS_SOURCE_DIR
#define DUETOS_SOURCE_DIR "."
#endif

namespace
{

using duetos::u32;
using duetos::u8;

bool RepoFileExists(const char* rel_path)
{
    const std::string full_path = std::string(DUETOS_SOURCE_DIR) + "/" + rel_path;
    std::ifstream ifs(full_path, std::ios::binary);
    return ifs.good();
}

std::string ReadRepoFile(const char* rel_path)
{
    const std::string full_path = std::string(DUETOS_SOURCE_DIR) + "/" + rel_path;
    std::ifstream ifs(full_path, std::ios::binary);
    EXPECT_TRUE(ifs.good());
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

// First instruction after `label:` in a .S file, skipping blank lines and
// /* ... */ or // comments. Returns the trimmed line.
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

std::unique_ptr<duetos::core::Process> MakeProcess(u8 abi, duetos::u64 pe_image_base)
{
    auto proc = std::make_unique<duetos::core::Process>(); // value-initialized
    proc->abi_flavor = abi;
    proc->pe_image_base = pe_image_base;
    return proc;
}

void TestSyscallInstrAbiGate()
{
    using duetos::arch::SyscallInstrAbiPermitted;

    EXPECT_FALSE(SyscallInstrAbiPermitted(nullptr));

    const auto linux_proc = MakeProcess(duetos::core::kAbiLinux, 0);
    EXPECT_TRUE(SyscallInstrAbiPermitted(linux_proc.get()));

    const auto native_proc = MakeProcess(duetos::core::kAbiNative, 0);
    EXPECT_FALSE(SyscallInstrAbiPermitted(native_proc.get()));

    // A Win32 PE is a native-ABI process with a recorded image base.
    const auto pe_proc = MakeProcess(duetos::core::kAbiNative, 0x140000000ULL);
    EXPECT_FALSE(SyscallInstrAbiPermitted(pe_proc.get()));

    // Any value that is not kAbiLinux fails closed.
    for (u32 abi = 0; abi < 256; ++abi)
    {
        const auto p = MakeProcess(static_cast<u8>(abi), 0);
        EXPECT_EQ(SyscallInstrAbiPermitted(p.get()), abi == duetos::core::kAbiLinux);
    }
}

void TestSyscallGateSourceContracts()
{
    const std::string sc = ReadRepoFile("kernel/subsystems/linux/syscall.cpp");
    const std::string dispatch =
        ExtractFunctionBlock(sc, "extern \"C\" void LinuxSyscallDispatch(arch::TrapFrame* frame)");
    const std::size_t gate = dispatch.find("if (!arch::SyscallInstrAbiPermitted(proc))");
    const std::size_t sw = dispatch.find("switch (nr)");
    const std::size_t trace = dispatch.find("CleanroomTraceRecord(");
    EXPECT_TRUE(gate != std::string::npos);
    EXPECT_TRUE(sw != std::string::npos);
    EXPECT_TRUE(gate < sw);
    EXPECT_TRUE(gate < trace);
    // The refusal writes -ENOSYS and returns before any handler. Guarded so
    // a missing gate reports EXPECT failures instead of throwing from substr.
    if (gate != std::string::npos && sw != std::string::npos && gate < sw)
    {
        const std::string refusal = dispatch.substr(gate, sw - gate);
        EXPECT_TRUE(refusal.find("frame->rax = static_cast<u64>(kENOSYS);") != std::string::npos);
        EXPECT_TRUE(refusal.find("return;") != std::string::npos);
    }

    // Delete-by-design: no second SYSCALL stub, no LSTAR retarget helper.
    EXPECT_FALSE(RepoFileExists("kernel/arch/x86_64/native_syscall_entry.S"));
    const std::string msr = ReadRepoFile("kernel/arch/x86_64/syscall_msr.cpp");
    EXPECT_TRUE(msr.find("void SyscallRetargetForAbi(") == std::string::npos);
    EXPECT_TRUE(msr.find("wrmsr") == std::string::npos);
    const std::string anchor = ReadRepoFile("kernel/arch/x86_64/asm_entry_table.cpp");
    EXPECT_TRUE(anchor.find("native_syscall_entry") == std::string::npos);
    EXPECT_TRUE(anchor.find("SyscallRetargetForAbi") == std::string::npos);
}

void TestIdtUserGateAllowlist()
{
    using duetos::arch::IdtVectorIsUserAbiGate;

    EXPECT_TRUE(IdtVectorIsUserAbiGate(0x80));
    EXPECT_FALSE(IdtVectorIsUserAbiGate(0x2E)); // legacy NT int gate == IRQ14
    EXPECT_FALSE(IdtVectorIsUserAbiGate(0x03)); // #BP
    EXPECT_FALSE(IdtVectorIsUserAbiGate(0x04)); // #OF
    u32 allowed = 0;
    for (u32 v = 0; v < 256; ++v)
    {
        if (IdtVectorIsUserAbiGate(static_cast<u8>(v)))
        {
            ++allowed;
        }
    }
    EXPECT_EQ(allowed, 1u);

    const std::string idt = ReadRepoFile("kernel/arch/x86_64/idt.cpp");
    const std::string user_gate = ExtractFunctionBlock(idt, "void IdtSetUserGate(u8 vector, u64 handler)");
    const std::size_t check = user_gate.find("IdtVectorIsUserAbiGate(vector)");
    const std::size_t install = user_gate.find("SetGate(vector, handler, kGateInterruptDpl3)");
    EXPECT_TRUE(check != std::string::npos);
    EXPECT_TRUE(install != std::string::npos);
    EXPECT_TRUE(check < install);
    // IdtInit never hands out DPL=3 itself.
    const std::string init = ExtractFunctionBlock(idt, "void IdtInit()");
    EXPECT_TRUE(init.find("kGateInterruptDpl3") == std::string::npos);
}

void TestEndbrLandingPads()
{
    using duetos::arch::CetIsEndbr64;
    using duetos::arch::kCetEndbr64Bytes;

    EXPECT_TRUE(CetIsEndbr64(kCetEndbr64Bytes));
    const u8 endbr32[4] = {0xF3, 0x0F, 0x1E, 0xFB};
    const u8 swapgs[4] = {0x0F, 0x01, 0xF8, 0x90};
    const u8 nopl[4] = {0x0F, 0x1F, 0x40, 0x00};
    EXPECT_FALSE(CetIsEndbr64(endbr32));
    EXPECT_FALSE(CetIsEndbr64(swapgs));
    EXPECT_FALSE(CetIsEndbr64(nopl));
    EXPECT_FALSE(CetIsEndbr64(nullptr));
    static_assert(duetos::arch::CetIsEndbr64(duetos::arch::kCetEndbr64Bytes), "constexpr ENDBR64 matcher");

    // The SYSCALL target (MSR_LSTAR) and the NT int gate open with ENDBR64.
    const std::string lx = ReadRepoFile("kernel/subsystems/linux/syscall_entry.S");
    EXPECT_TRUE(FirstInstructionAfterLabel(lx, "linux_syscall_entry") == "endbr64");
    const std::string nt = ReadRepoFile("kernel/subsystems/win32/nt_syscall_entry.S");
    EXPECT_TRUE(FirstInstructionAfterLabel(nt, "nt_syscall_entry") == "endbr64");

    // Late-bound IDT handlers must carry the landing pad too.
    const std::string idt = ReadRepoFile("kernel/arch/x86_64/idt.cpp");
    EXPECT_TRUE(ExtractFunctionBlock(idt, "void IdtSetGate(u8 vector, u64 handler)").find("CetIsEndbr64(") !=
                std::string::npos);
    EXPECT_TRUE(ExtractFunctionBlock(idt, "void IdtSetUserGate(u8 vector, u64 handler)").find("CetIsEndbr64(") !=
                std::string::npos);

    // CetEnable refuses IBT unless the runtime audit is clean; the boot
    // self-test asserts the audit.
    const std::string cet = ReadRepoFile("kernel/arch/x86_64/cet.cpp");
    const std::string enable = ExtractFunctionBlock(cet, "void CetEnable(");
    const std::size_t audit = enable.find("CetAuditKernelEntryLandingPads()");
    const std::size_t plan = enable.find("CetComputeEnablePlan(");
    EXPECT_TRUE(audit != std::string::npos);
    EXPECT_TRUE(audit < plan);
    const std::string selftest = ExtractFunctionBlock(cet, "void CetSelfTest()");
    EXPECT_TRUE(selftest.find("pads.missing == 0") != std::string::npos);

    // The compile-time-gated DUETOS_KERNEL_HAS_ENDBR IBT enable path in
    // mm/paging.cpp must also refuse to enable IBT unless the entry
    // landing-pad audit passes.
    const std::string paging = ReadRepoFile("kernel/mm/paging.cpp");
    const std::size_t has_endbr = paging.find("#if defined(DUETOS_KERNEL_HAS_ENDBR)");
    EXPECT_TRUE(has_endbr != std::string::npos);
    if (has_endbr != std::string::npos)
    {
        const std::size_t else_pos = paging.find("#else", has_endbr);
        EXPECT_TRUE(else_pos != std::string::npos);
        if (else_pos != std::string::npos)
        {
            const std::string ibt_block = paging.substr(has_endbr, else_pos - has_endbr);
            const std::size_t paging_audit = ibt_block.find("CetAuditKernelEntryLandingPads().missing == 0");
            const std::size_t paging_msr = ibt_block.find("WriteMsr(kIa32_S_Cet");
            EXPECT_TRUE(paging_audit != std::string::npos);
            EXPECT_TRUE(paging_msr != std::string::npos);
            EXPECT_TRUE(paging_audit < paging_msr);
        }
    }
}

} // namespace

int main()
{
    TestSyscallInstrAbiGate();
    TestSyscallGateSourceContracts();
    TestIdtUserGateAllowlist();
    TestEndbrLandingPads();
    return ::duetos_host_test::finish_main("test_x86_entry_gates");
}
