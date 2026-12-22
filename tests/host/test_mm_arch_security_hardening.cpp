// SPDX-License-Identifier: MIT
//
// Host tests for Audit #6 security hardening:
//   - C1: Win32 fiber start_address validation + Ring-0 swapped-GS recovery
//   - C2: Linux mmap/mprotect W^X enforcement and AddressSpaceProtectUserPage
//   - H1: SMAP RFLAGS.AC in IA32_SFMASK + cld/clac in exceptions.S
//   - H2: DoMadvise / DoMunmap bounded VM traversal
//   - M1: Direct-map NX hardening + post-SMP boot_pml4[0] isolation
//   - M2: CR4.UMIP + IDT/KASLR infoleak suppression
//   - L1: exceptions.S vector==0x80 gate, me_psp_guard & vmap_syscall overflow

#include "host_test_helper.h"

#include "log/klog.h"
#include "mm/uaccess_bounds.h"
#include "net/firewall.h"
#include "security/me_psp_guard.h"

#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <limits>
#include <sstream>
#include <string>

#ifndef DUETOS_SOURCE_DIR
#define DUETOS_SOURCE_DIR "."
#endif

namespace duetos::arch
{

void SerialWrite(const char* s)
{
    (void)s;
}

void SerialWriteHex(duetos::u64 value)
{
    (void)value;
}

} // namespace duetos::arch

namespace duetos::core
{

void Log(LogLevel level, const char* subsystem, const char* message, const char* file, u32 line)
{
    (void)level;
    (void)subsystem;
    (void)message;
    (void)file;
    (void)line;
}

[[noreturn]] void Panic(const char* subsystem, const char* message)
{
    std::fprintf(stderr, "PANIC %s: %s\n", subsystem ? subsystem : "?", message ? message : "?");
    std::abort();
}

[[noreturn]] void PanicWithValue(const char* subsystem, const char* message, u64 value)
{
    std::fprintf(stderr, "PANIC %s: %s (0x%llx)\n", subsystem ? subsystem : "?", message ? message : "?",
                 static_cast<unsigned long long>(value));
    std::abort();
}

} // namespace duetos::core

namespace duetos::net::firewall
{

u32 FwAdd(const Rule& rule)
{
    (void)rule;
    return 0;
}

u32 FwSnapshot(Rule* out, u32 cap)
{
    (void)out;
    (void)cap;
    return 0;
}

} // namespace duetos::net::firewall

namespace
{

using duetos::u64;

std::string ReadRepoFile(const char* rel_path)
{
    const std::string full_path = std::string(DUETOS_SOURCE_DIR) + "/" + rel_path;
    std::ifstream ifs(full_path, std::ios::binary);
    EXPECT_TRUE(ifs.good());
    std::ostringstream oss;
    oss << ifs.rdbuf();
    return oss.str();
}

std::string ExtractFunctionBlock(const std::string& src, const char* anchor)
{
    const size_t pos = src.find(anchor);
    EXPECT_TRUE(pos != std::string::npos);
    if (pos == std::string::npos)
        return {};
    const size_t brace_open = src.find('{', pos);
    EXPECT_TRUE(brace_open != std::string::npos);
    if (brace_open == std::string::npos)
        return {};
    int depth = 0;
    for (size_t i = brace_open; i < src.size(); ++i)
    {
        if (src[i] == '{')
            ++depth;
        else if (src[i] == '}')
        {
            --depth;
            if (depth == 0)
                return src.substr(pos, i - pos + 1);
        }
    }
    return src.substr(pos);
}

void TestMePspGuardWraparoundHardening()
{
    using namespace duetos::security;
    MePspGuardInit();

    FencedDevice mid{};
    mid.kind = CoProcessor::IntelMeCsme;
    mid.vendor_id = 0x8086;
    mid.device_id = 0x1234;
    mid.bus = 0;
    mid.device = 22;
    mid.function = 0;
    mid.mmio_phys = 0xFED00000ULL;
    mid.mmio_size = 0x1000ULL;
    EXPECT_EQ(MePspGuardRegister(mid), 0u);

    FencedDevice top{};
    top.kind = CoProcessor::AmdPspCcp;
    top.vendor_id = 0x1022;
    top.device_id = 0x14CA;
    top.bus = 0;
    top.device = 8;
    top.function = 0;
    top.mmio_phys = 0xFFFFFFFFFFFFF000ULL;
    top.mmio_size = 0x1000ULL;
    EXPECT_EQ(MePspGuardRegister(top), 1u);

    // Built-in boot self-test remains green.
    MePspGuardSelfTest();

    // Disjoint queries stay allowed.
    EXPECT_FALSE(MePspGuardIsForbiddenMmio(0xFED01000ULL, 0x1000ULL));
    EXPECT_FALSE(MePspGuardIsForbiddenMmio(0xFECFF000ULL, 0x1000ULL));
    EXPECT_FALSE(MePspGuardIsForbiddenMmio(0xFFFFFFFFFFFFE000ULL, 0x1000ULL));
    EXPECT_FALSE(MePspGuardIsForbiddenMmio(0xFFFFFFFFFFFFF000ULL, 0ULL));

    // Exact & sub-page overlaps at top-most 4 KiB page (previously wrapped end_aligned to 0).
    EXPECT_TRUE(MePspGuardIsForbiddenMmio(0xFFFFFFFFFFFFF000ULL, 0x1000ULL));
    EXPECT_TRUE(MePspGuardIsForbiddenMmio(0xFFFFFFFFFFFFF800ULL, 0x800ULL));
    EXPECT_TRUE(MePspGuardIsForbiddenMmio(0xFFFFFFFFFFFFFFFFULL, 1ULL));

    // Multi-Exabyte size wraparound attempts must fail closed, never wrap out_size to 0.
    EXPECT_TRUE(MePspGuardIsForbiddenMmio(0x1000ULL, 0xFFFFFFFFFFFFFFFFULL));
    EXPECT_TRUE(MePspGuardIsForbiddenMmio(0xFED00000ULL, 0xFFFFFFFFFFFFF000ULL));
    EXPECT_TRUE(MePspGuardIsForbiddenMmio(0xFFFFFFFFFFFFF000ULL, 0x2000ULL));
    EXPECT_TRUE(MePspGuardIsForbiddenMmio(0xFFFFFFFFFFFFE000ULL, 0x3000ULL));
}

void TestFiberAndUserBoundsForModes()
{
    using duetos::mm::IsUserAddressRangeForMode;

    // 64-bit native fibers / mappings allow low canonical addresses below the
    // reserved top page, refuse that page, the hole, and the kernel half.
    EXPECT_TRUE(IsUserAddressRangeForMode(0x0000004000001000ULL, 1ULL, false));
    EXPECT_TRUE(IsUserAddressRangeForMode(0x00007FFFFFFFEFFFULL, 1ULL, false));
    EXPECT_FALSE(IsUserAddressRangeForMode(0x00007FFFFFFFFFFFULL, 1ULL, false));
    EXPECT_FALSE(IsUserAddressRangeForMode(0x0000800000000000ULL, 1ULL, false));
    EXPECT_FALSE(IsUserAddressRangeForMode(0xFFFF800000001000ULL, 1ULL, false));

    // PE32 compat fibers / mappings strictly refuse anything >= 4 GiB.
    EXPECT_TRUE(IsUserAddressRangeForMode(0x00401000ULL, 1ULL, true));
    EXPECT_TRUE(IsUserAddressRangeForMode(0xFFFFFFFFULL, 1ULL, true));
    EXPECT_FALSE(IsUserAddressRangeForMode(0x0000000100000000ULL, 1ULL, true));
    EXPECT_FALSE(IsUserAddressRangeForMode(0x0000004000001000ULL, 1ULL, true));
    EXPECT_FALSE(IsUserAddressRangeForMode(0xFFFF800000001000ULL, 1ULL, true));
}

void TestVmapOverflowModelAndContract()
{
    constexpr u64 kPageSize = 4096ULL;
    auto try_ceil_pages = [](u64 size_bytes, u64& out_pages) -> bool
    {
        if (size_bytes == 0 || size_bytes > (~u64(0) - (kPageSize - 1)))
            return false;
        out_pages = (size_bytes + kPageSize - 1) / kPageSize;
        return out_pages > 0;
    };

    u64 pages = 0;
    EXPECT_FALSE(try_ceil_pages(0ULL, pages));
    EXPECT_FALSE(try_ceil_pages(std::numeric_limits<u64>::max(), pages));
    EXPECT_FALSE(try_ceil_pages(std::numeric_limits<u64>::max() - 4094ULL, pages));
    EXPECT_TRUE(try_ceil_pages(std::numeric_limits<u64>::max() - 4095ULL, pages));
    EXPECT_TRUE(pages > 32ULL); // rejected cleanly against r.pages

    const std::string vmap = ReadRepoFile("kernel/subsystems/win32/vmap_syscall.cpp");
    EXPECT_TRUE(vmap.find("TryCeilPagesForVmap") != std::string::npos);
    // The bounds checks live in the tracker cores DoVirtualFree /
    // DoVirtualProtect share with SYS_VM_FREE / SYS_VM_PROTECT.
    const std::string vfree = ExtractFunctionBlock(vmap, "Win32VmapTrackedResult Win32VmapFreeTracked(");
    const std::string vprot = ExtractFunctionBlock(vmap, "Win32VmapTrackedResult Win32VmapProtectTracked(");
    EXPECT_TRUE(vfree.find("TryCeilPagesForVmap(size_bytes, pages)") != std::string::npos);
    EXPECT_TRUE(vfree.find("first_page > (r.pages - pages)") != std::string::npos);
    EXPECT_TRUE(vprot.find("TryCeilPagesForVmap(size_bytes, pages)") != std::string::npos);
    EXPECT_TRUE(vprot.find("first_page > (r.pages - pages)") != std::string::npos);
}

void TestExceptionsAndSmapContracts()
{
    const std::string exc = ReadRepoFile("kernel/arch/x86_64/exceptions.S");

    // H1: cld + conditional clac before TrapDispatch.
    const size_t isr_common = exc.find("isr_common:");
    const size_t call_trap = exc.find("call    TrapDispatch", isr_common);
    EXPECT_TRUE(isr_common != std::string::npos);
    EXPECT_TRUE(call_trap != std::string::npos);
    const std::string entry = exc.substr(isr_common, call_trap - isr_common);
    EXPECT_TRUE(entry.find("cld") != std::string::npos);
    EXPECT_TRUE(entry.find("g_smap_enabled") != std::string::npos);
    EXPECT_TRUE(entry.find("clac") != std::string::npos);

    // C1: Ring-0 swapped GSBASE detection + restore.
    EXPECT_TRUE(entry.find("0xC0000101") != std::string::npos);
    EXPECT_TRUE(entry.find("0xC0000102") != std::string::npos);
    const size_t exit_iretq = exc.find("\n    iretq", call_trap);
    EXPECT_TRUE(exit_iretq != std::string::npos);
    const std::string exit_seq = exc.substr(call_trap, exit_iretq - call_trap);
    EXPECT_TRUE(exit_seq.find("test    r15d, r15d") != std::string::npos);
    EXPECT_TRUE(exit_seq.find("swapgs") != std::string::npos);

    // L1: Both 0x3B compat blocks verify vector == 0x80 ([rsp + 120] == 0x80).
    size_t pos_3b_1 = exc.find("cmp     word ptr [rsp + 144], 0x3B", isr_common);
    size_t pos_vec_1 = exc.find("cmp     qword ptr [rsp + 120], 0x80", pos_3b_1);
    EXPECT_TRUE(pos_3b_1 != std::string::npos && pos_vec_1 != std::string::npos);
    EXPECT_TRUE(pos_vec_1 - pos_3b_1 < 64);

    size_t pos_3b_2 = exc.find("cmp     word ptr [rsp + 144], 0x3B", call_trap);
    size_t pos_vec_2 = exc.find("cmp     qword ptr [rsp + 120], 0x80", pos_3b_2);
    EXPECT_TRUE(pos_3b_2 != std::string::npos && pos_vec_2 != std::string::npos);
    EXPECT_TRUE(pos_vec_2 - pos_3b_2 < 64);

    // H1: IA32_SFMASK clears RFLAGS.AC (1u << 18) in both Linux & native setup.
    const std::string linux_sc = ReadRepoFile("kernel/subsystems/linux/syscall.cpp");
    const std::string smp = ReadRepoFile("kernel/arch/x86_64/smp.cpp");
    EXPECT_TRUE(linux_sc.find("1u << 18") != std::string::npos);
    EXPECT_TRUE(smp.find("1u << 18") != std::string::npos);
}

void TestLinuxMmHardeningContracts()
{
    const std::string mm_sc = ReadRepoFile("kernel/subsystems/linux/syscall_mm.cpp");

    const std::string dommap = ExtractFunctionBlock(mm_sc, "i64 DoMmap(");
    EXPECT_TRUE(dommap.find("return kEACCES;") != std::string::npos);
    EXPECT_TRUE(dommap.find("IsUserAddressRangeForMode(base, aligned, p->user_is_pe32)") != std::string::npos);
    EXPECT_TRUE(dommap.find("if ((prot & kProtWrite) != 0)") != std::string::npos);
    EXPECT_TRUE(dommap.find("if ((prot & kProtExec) == 0)") != std::string::npos);

    const std::string domprotect = ExtractFunctionBlock(mm_sc, "i64 DoMprotect(");
    EXPECT_TRUE(domprotect.find("ADVISORY") == std::string::npos);
    EXPECT_TRUE(domprotect.find("AddressSpaceProbePteRaw") != std::string::npos);
    EXPECT_TRUE(domprotect.find("AddressSpaceProtectUserPage") != std::string::npos);
    EXPECT_TRUE(domprotect.find("return kEACCES;") != std::string::npos);

    const std::string domadvise = ExtractFunctionBlock(mm_sc, "i64 DoMadvise(");
    // Unprivileged ranges are bounded by what is mapped, never walked by length.
    EXPECT_TRUE(domadvise.find("AddressSpaceNextPresentPage") != std::string::npos);
    EXPECT_TRUE(domadvise.find("page_va += kPageSize") == std::string::npos);
    EXPECT_TRUE(domadvise.find("AddressSpaceProbePteRaw") != std::string::npos);

    const std::string domunmap = ExtractFunctionBlock(mm_sc, "i64 DoMunmap(");
    EXPECT_TRUE(domunmap.find("AddressSpaceTrySnapshotUserRegionSummary") != std::string::npos);
    EXPECT_TRUE(domunmap.find("UnmapOwnedPages") != std::string::npos);
    const std::string unmap_owned = ExtractFunctionBlock(mm_sc, "u64 UnmapOwnedPages(");
    EXPECT_TRUE(unmap_owned.find("AddressSpaceNextPresentPage") != std::string::npos);

    const std::string fiber = ReadRepoFile("kernel/subsystems/win32/fiber_syscall.cpp");
    const std::string dofiber = ExtractFunctionBlock(fiber, "void DoFiberCreate(");
    EXPECT_TRUE(dofiber.find("IsUserAddressRangeForMode(start_address, 1, proc->user_is_pe32)") != std::string::npos);
}

void TestPagingUmipSmpKaslrAndCanaryContracts()
{
    const std::string paging = ReadRepoFile("kernel/mm/paging.cpp");
    EXPECT_TRUE(paging.find("kCpuidLeaf7Ecx_Umip") != std::string::npos);
    EXPECT_TRUE(paging.find("kCr4_Umip") != std::string::npos);
    const std::string protect = ExtractFunctionBlock(paging, "void ProtectKernelImage(");
    EXPECT_TRUE(protect.find("kPageNoExecute") != std::string::npos);
    const std::string guard = ExtractFunctionBlock(paging, "void InstallBootStackGuard(");
    EXPECT_TRUE(guard.find("kPageNoExecute") != std::string::npos);

    const std::string smp = ReadRepoFile("kernel/arch/x86_64/smp.cpp");
    const std::string lockdown = ExtractFunctionBlock(smp, "void LockDownBootLowIdentityMap(");
    EXPECT_TRUE(lockdown.find("BootPml4Virt()[0]") != std::string::npos);
    EXPECT_TRUE(lockdown.find("kAcpiWakePhys") != std::string::npos);
    EXPECT_TRUE(lockdown.find("KernelTlbReclaimBarrier") != std::string::npos);

    const std::string idt_init = ExtractFunctionBlock(ReadRepoFile("kernel/arch/x86_64/idt.cpp"), "void IdtInit(");
    EXPECT_TRUE(idt_init.find("KLOG_INFO_V") == std::string::npos);
    EXPECT_TRUE(idt_init.find("KLOG_INFO(\"arch/idt\", \"lidt loaded\")") != std::string::npos);

    const std::string kaslr_init = ExtractFunctionBlock(ReadRepoFile("kernel/security/kaslr.cpp"), "void KaslrInit(");
    EXPECT_TRUE(kaslr_init.find("KLOG_INFO_V") == std::string::npos);
    EXPECT_TRUE(kaslr_init.find("KLOG_INFO(\"security/kaslr\", \"KASLR candidate slide computed\")") !=
                std::string::npos);

    const std::string canary = ReadRepoFile("kernel/security/stack_canary.cpp");
    const std::string rand_fn = ExtractFunctionBlock(canary, "RandomizeStackCanary()");
    EXPECT_TRUE(rand_fn.find("has_rdseed") != std::string::npos);
    EXPECT_TRUE(rand_fn.find("has_rdrand") != std::string::npos);
    EXPECT_TRUE(rand_fn.find("cpuid") != std::string::npos);
}

} // namespace

int main()
{
    TestMePspGuardWraparoundHardening();
    TestFiberAndUserBoundsForModes();
    TestVmapOverflowModelAndContract();
    TestExceptionsAndSmapContracts();
    TestLinuxMmHardeningContracts();
    TestPagingUmipSmpKaslrAndCanaryContracts();
    return ::duetos_host_test::finish_main("test_mm_arch_security_hardening");
}
