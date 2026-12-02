// tests/host/test_linux_broad_abi.cpp
//
// Hosted ASan+UBSan and TSan unit tests for DuetOS's broad Linux ABI loader
// and process-lifecycle primitives:
//   1. ELF64 header inspection (`ElfType`, `ElfIsPie`, `ElfReadInterp`,
//      `ElfComputePhdrVa`) for static ET_EXEC, PIE ET_DYN, dynamic PT_INTERP
//      (glibc & musl), missing-PT_PHDR fallback, and hostile/overflow inputs.
//   2. SysV AMD64 Linux initial stack builder (`ElfBuildLinuxInitialStack`):
//      16-byte RSP alignment for even & odd argv+envc parity, exact argv/envp
//      pointer roundtrip, complete auxv (AT_PHDR..AT_EXECFN, AT_NULL,
//      16-byte AT_RANDOM, deliberate omission of AT_SYSINFO_EHDR), tight
//      1-page smoke budget headroom, and overflow rejection.
//   3. `ForkUserFrame` ABI layout contract matching `usermode.S`.
//   4. Linux ABI loader constants, uname contract, and concurrent TSan safety.

#include "host_test_helper.h"

#include "arch/x86_64/usermode.h"
#include "loader/elf_loader.h"

#include <cstdint>
#include <cstring>
#include <fstream>
#include <string>
#include <thread>
#include <vector>

namespace
{

using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;

void PutU16(u8* p, u16 v)
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8) & 0xFFu);
}

void PutU32(u8* p, u32 v)
{
    for (u64 i = 0; i < 4; ++i)
        p[i] = static_cast<u8>((v >> (i * 8)) & 0xFFu);
}

void PutU64(u8* p, u64 v)
{
    for (u64 i = 0; i < 8; ++i)
        p[i] = static_cast<u8>((v >> (i * 8)) & 0xFFu);
}

u64 GetU64(const u8* p)
{
    u64 v = 0;
    for (u64 i = 0; i < 8; ++i)
        v |= static_cast<u64>(p[i]) << (i * 8);
    return v;
}

struct SyntheticElfOpts
{
    u16 e_type = duetos::core::kElfTypeExec;
    u64 e_entry = 0x401000;
    bool emit_pt_phdr = true;
    u64 pt_phdr_vaddr = 0x400040;
    u64 pt_load_vaddr = 0x400000;
    const char* interp = nullptr;
};

std::vector<u8> MakeSyntheticElf(const SyntheticElfOpts& o)
{
    const u16 phnum = static_cast<u16>((o.emit_pt_phdr ? 1 : 0) + 1 + (o.interp != nullptr ? 1 : 0));
    std::vector<u8> buf(0x2000, 0);
    buf[0] = 0x7F;
    buf[1] = 'E';
    buf[2] = 'L';
    buf[3] = 'F';
    buf[4] = 2; // ELFCLASS64
    buf[5] = 1; // ELFDATA2LSB
    buf[6] = 1; // EV_CURRENT
    PutU16(buf.data() + 16, o.e_type);
    PutU16(buf.data() + 18, 0x3E); // EM_X86_64
    PutU32(buf.data() + 20, 1);
    PutU64(buf.data() + 24, o.e_entry);
    PutU64(buf.data() + 32, 64); // e_phoff
    PutU16(buf.data() + 54, 56); // e_phentsize
    PutU16(buf.data() + 56, phnum);

    u64 ph_off = 64;
    auto write_ph = [&](u32 type, u32 flags, u64 offset, u64 vaddr, u64 filesz, u64 memsz, u64 align)
    {
        u8* p = buf.data() + ph_off;
        PutU32(p + 0, type);
        PutU32(p + 4, flags);
        PutU64(p + 8, offset);
        PutU64(p + 16, vaddr);
        PutU64(p + 24, vaddr);
        PutU64(p + 32, filesz);
        PutU64(p + 40, memsz);
        PutU64(p + 48, align);
        ph_off += 56;
    };

    if (o.emit_pt_phdr)
    {
        write_ph(duetos::core::kElfPtPhdr, duetos::core::kElfPfR, 64, o.pt_phdr_vaddr, static_cast<u64>(phnum) * 56,
                 static_cast<u64>(phnum) * 56, 8);
    }

    if (o.interp != nullptr)
    {
        const u64 interp_off = 0x300;
        const u64 interp_len = std::strlen(o.interp) + 1;
        std::memcpy(buf.data() + interp_off, o.interp, interp_len);
        write_ph(duetos::core::kElfPtInterp, duetos::core::kElfPfR, interp_off, o.pt_load_vaddr + interp_off,
                 interp_len, interp_len, 1);
    }

    // PT_LOAD covering the ELF header + program headers + interp string.
    write_ph(duetos::core::kElfPtLoad, duetos::core::kElfPfR | duetos::core::kElfPfX, 0, o.pt_load_vaddr, 0x1000,
             0x1000, 0x1000);
    return buf;
}

void TestElfTypeAndPieClassification()
{
    EXPECT_EQ(duetos::core::ElfType(nullptr, 64), 0);
    u8 tiny[32]{};
    EXPECT_EQ(duetos::core::ElfType(tiny, sizeof(tiny)), 0);
    EXPECT_FALSE(duetos::core::ElfIsPie(tiny, sizeof(tiny)));

    SyntheticElfOpts static_opts{};
    static_opts.e_type = duetos::core::kElfTypeExec;
    auto static_elf = MakeSyntheticElf(static_opts);
    EXPECT_EQ(duetos::core::ElfType(static_elf.data(), static_elf.size()), duetos::core::kElfTypeExec);
    EXPECT_FALSE(duetos::core::ElfIsPie(static_elf.data(), static_elf.size()));

    SyntheticElfOpts pie_opts{};
    pie_opts.e_type = duetos::core::kElfTypeDyn;
    pie_opts.e_entry = 0x1040;
    pie_opts.pt_phdr_vaddr = 0x40;
    pie_opts.pt_load_vaddr = 0;
    auto pie_elf = MakeSyntheticElf(pie_opts);
    EXPECT_EQ(duetos::core::ElfType(pie_elf.data(), pie_elf.size()), duetos::core::kElfTypeDyn);
    EXPECT_TRUE(duetos::core::ElfIsPie(pie_elf.data(), pie_elf.size()));
}

void TestElfReadInterpHandlesValidAndHostileInputs()
{
    char out[256]{};

    SyntheticElfOpts static_opts{};
    static_opts.interp = nullptr;
    auto static_elf = MakeSyntheticElf(static_opts);
    EXPECT_FALSE(duetos::core::ElfReadInterp(static_elf.data(), static_elf.size(), out, sizeof(out)));

    SyntheticElfOpts glibc_opts{};
    glibc_opts.e_type = duetos::core::kElfTypeDyn;
    glibc_opts.pt_phdr_vaddr = 0x40;
    glibc_opts.pt_load_vaddr = 0;
    glibc_opts.interp = "/lib64/ld-linux-x86-64.so.2";
    auto glibc_elf = MakeSyntheticElf(glibc_opts);
    EXPECT_TRUE(duetos::core::ElfReadInterp(glibc_elf.data(), glibc_elf.size(), out, sizeof(out)));
    EXPECT_STREQ(out, "/lib64/ld-linux-x86-64.so.2");

    // Undersized output buffer must fail closed (never silently truncate).
    char small[12]{};
    EXPECT_FALSE(duetos::core::ElfReadInterp(glibc_elf.data(), glibc_elf.size(), small, sizeof(small)));

    SyntheticElfOpts musl_opts{};
    musl_opts.e_type = duetos::core::kElfTypeDyn;
    musl_opts.pt_phdr_vaddr = 0x40;
    musl_opts.pt_load_vaddr = 0;
    musl_opts.interp = "/lib/ld-musl-x86_64.so.1";
    auto musl_elf = MakeSyntheticElf(musl_opts);
    EXPECT_TRUE(duetos::core::ElfReadInterp(musl_elf.data(), musl_elf.size(), out, sizeof(out)));
    EXPECT_STREQ(out, "/lib/ld-musl-x86_64.so.1");

    // Hostile p_offset + p_filesz overflow must fail cleanly.
    auto hostile = glibc_elf;
    // PT_INTERP is the 2nd phdr (offset 64 + 56 = 120): set p_offset near U64_MAX.
    PutU64(hostile.data() + 64 + 56 + 8, ~u64(0) - 8);
    EXPECT_FALSE(duetos::core::ElfReadInterp(hostile.data(), hostile.size(), out, sizeof(out)));

    // Empty PT_INTERP string must be rejected.
    auto empty_interp = glibc_elf;
    empty_interp[0x300] = 0;
    EXPECT_FALSE(duetos::core::ElfReadInterp(empty_interp.data(), empty_interp.size(), out, sizeof(out)));
}

void TestElfComputePhdrVaDirectAndFallback()
{
    SyntheticElfOpts static_opts{};
    static_opts.e_type = duetos::core::kElfTypeExec;
    static_opts.emit_pt_phdr = true;
    static_opts.pt_phdr_vaddr = 0x400040;
    static_opts.pt_load_vaddr = 0x400000;
    auto static_elf = MakeSyntheticElf(static_opts);
    EXPECT_EQ(duetos::core::ElfComputePhdrVa(static_elf.data(), static_elf.size(), 0), 0x400040ULL);

    SyntheticElfOpts pie_opts{};
    pie_opts.e_type = duetos::core::kElfTypeDyn;
    pie_opts.emit_pt_phdr = true;
    pie_opts.pt_phdr_vaddr = 0x40;
    pie_opts.pt_load_vaddr = 0;
    auto pie_elf = MakeSyntheticElf(pie_opts);
    EXPECT_EQ(duetos::core::ElfComputePhdrVa(pie_elf.data(), pie_elf.size(), duetos::core::kElfPieDefaultBase),
              duetos::core::kElfPieDefaultBase + 0x40ULL);

    // Fallback via PT_LOAD containing e_phoff when PT_PHDR is absent.
    SyntheticElfOpts no_phdr_opts{};
    no_phdr_opts.e_type = duetos::core::kElfTypeDyn;
    no_phdr_opts.emit_pt_phdr = false;
    no_phdr_opts.pt_load_vaddr = 0;
    auto no_phdr_pie = MakeSyntheticElf(no_phdr_opts);
    EXPECT_EQ(duetos::core::ElfComputePhdrVa(no_phdr_pie.data(), no_phdr_pie.size(), duetos::core::kElfPieDefaultBase),
              duetos::core::kElfPieDefaultBase + 64ULL);

    // Kernel-half load_bias must fail closed with 0.
    EXPECT_EQ(duetos::core::ElfComputePhdrVa(pie_elf.data(), pie_elf.size(), 0xFFFF'8000'0000'0000ULL), 0ULL);
}

void TestSysvInitialStackLayoutAlignmentAndAuxv()
{
    const u64 stack_top = duetos::core::kElfStackTopVa;
    const u64 stack_va = stack_top - duetos::core::kElfLinuxStackPages * 4096ULL;
    const char* argv_odd[] = {"/usr/bin/python3", "-c", "print(42)"};
    const char* envp_even[] = {"PATH=/usr/bin:/bin", "HOME=/root"};

    auto verify_layout = [&](const char* const* argv, u64 argc, const char* const* envp, u64 envc)
    {
        duetos::core::ElfLinuxStackSpec spec{};
        spec.stack_va = stack_va;
        spec.stack_top = stack_top;
        spec.phdr_va = duetos::core::kElfPieDefaultBase + 0x40ULL;
        spec.phentsize = 56;
        spec.phnum = 9;
        spec.interp_base = duetos::core::kElfInterpDefaultBase;
        spec.main_entry_va = duetos::core::kElfPieDefaultBase + 0x1040ULL;
        spec.clktck = 100;
        spec.execfn = "/usr/bin/python3";
        spec.argv = argv;
        spec.argc = argc;
        spec.envp = envp;
        spec.envc = envc;
        for (u8 i = 0; i < 16; ++i)
            spec.random_bytes[i] = static_cast<u8>(0xA0u + i);

        std::vector<u8> stage(65536, 0xCC);
        u64 rsp_init = 0;
        u64 bytes_used = 0;
        const bool built =
            duetos::core::ElfBuildLinuxInitialStack(spec, stage.data(), stage.size(), &rsp_init, &bytes_used);
        EXPECT_TRUE(built);
        if (!built)
            return;
        EXPECT_EQ(rsp_init % 16ULL, 0ULL);
        EXPECT_TRUE(rsp_init >= stack_va);
        EXPECT_EQ(rsp_init + bytes_used, stack_top);

        auto va_ptr = [&](u64 va) -> const u8*
        {
            EXPECT_TRUE(va >= rsp_init);
            EXPECT_TRUE(va < stack_top);
            return stage.data() + (stage.size() - (stack_top - va));
        };

        u64 cur = rsp_init;
        EXPECT_EQ(GetU64(va_ptr(cur)), argc);
        cur += 8;
        for (u64 i = 0; i < argc; ++i)
        {
            const u64 arg_va = GetU64(va_ptr(cur));
            cur += 8;
            EXPECT_STREQ(reinterpret_cast<const char*>(va_ptr(arg_va)), argv[i]);
        }
        EXPECT_EQ(GetU64(va_ptr(cur)), 0ULL); // argv NULL terminator
        cur += 8;

        for (u64 i = 0; i < envc; ++i)
        {
            const u64 env_va = GetU64(va_ptr(cur));
            cur += 8;
            EXPECT_STREQ(reinterpret_cast<const char*>(va_ptr(env_va)), envp[i]);
        }
        EXPECT_EQ(GetU64(va_ptr(cur)), 0ULL); // envp NULL terminator
        cur += 8;

        bool seen_phdr = false;
        bool seen_phent = false;
        bool seen_phnum = false;
        bool seen_pagesz = false;
        bool seen_base = false;
        bool seen_entry = false;
        bool seen_clktck = false;
        bool seen_random = false;
        bool seen_execfn = false;
        bool seen_null = false;
        while (cur + 16 <= stack_top)
        {
            const u64 key = GetU64(va_ptr(cur));
            const u64 val = GetU64(va_ptr(cur + 8));
            cur += 16;
            EXPECT_NE(key, 33ULL); // AT_SYSINFO_EHDR must NOT be emitted
            if (key == duetos::core::kAtNull)
            {
                EXPECT_EQ(val, 0ULL);
                seen_null = true;
                break;
            }
            if (key == duetos::core::kAtPhdr)
            {
                EXPECT_EQ(val, spec.phdr_va);
                seen_phdr = true;
            }
            else if (key == duetos::core::kAtPhent)
            {
                EXPECT_EQ(val, 56ULL);
                seen_phent = true;
            }
            else if (key == duetos::core::kAtPhnum)
            {
                EXPECT_EQ(val, 9ULL);
                seen_phnum = true;
            }
            else if (key == duetos::core::kAtPagesz)
            {
                EXPECT_EQ(val, 4096ULL);
                seen_pagesz = true;
            }
            else if (key == duetos::core::kAtBase)
            {
                EXPECT_EQ(val, duetos::core::kElfInterpDefaultBase);
                seen_base = true;
            }
            else if (key == duetos::core::kAtEntry)
            {
                EXPECT_EQ(val, spec.main_entry_va);
                seen_entry = true;
            }
            else if (key == duetos::core::kAtClktck)
            {
                EXPECT_EQ(val, 100ULL);
                seen_clktck = true;
            }
            else if (key == duetos::core::kAtRandom)
            {
                EXPECT_EQ(val % 16ULL, 0ULL);
                const u8* rnd = va_ptr(val);
                for (u8 i = 0; i < 16; ++i)
                    EXPECT_EQ(rnd[i], static_cast<u8>(0xA0u + i));
                seen_random = true;
            }
            else if (key == duetos::core::kAtExecfn)
            {
                EXPECT_STREQ(reinterpret_cast<const char*>(va_ptr(val)), "/usr/bin/python3");
                seen_execfn = true;
            }
        }
        EXPECT_TRUE(seen_phdr);
        EXPECT_TRUE(seen_phent);
        EXPECT_TRUE(seen_phnum);
        EXPECT_TRUE(seen_pagesz);
        EXPECT_TRUE(seen_base);
        EXPECT_TRUE(seen_entry);
        EXPECT_TRUE(seen_clktck);
        EXPECT_TRUE(seen_random);
        EXPECT_TRUE(seen_execfn);
        EXPECT_TRUE(seen_null);
    };

    // Test both parities of (argc + envc) to prove RSP % 16 == 0 always holds.
    verify_layout(argv_odd, 3, envp_even, 2);
    verify_layout(argv_odd, 2, envp_even, 2);
    verify_layout(argv_odd, 1, nullptr, 0);
}

void TestSysvInitialStackTightBudgetAndRejections()
{
    // Tight 1-page smoke stack must fit with > 3 KiB headroom.
    const char* smoke_argv[] = {"linux-elf-smoke"};
    duetos::core::ElfLinuxStackSpec spec{};
    spec.stack_va = 0x7FFFE000ULL;
    spec.stack_top = 0x7FFFF000ULL;
    spec.main_entry_va = 0x400078ULL;
    spec.execfn = "linux-elf-smoke";
    spec.argv = smoke_argv;
    spec.argc = 1;

    u8 page_buf[4096]{};
    u64 rsp_init = 0;
    u64 bytes_used = 0;
    EXPECT_TRUE(duetos::core::ElfBuildLinuxInitialStack(spec, page_buf, sizeof(page_buf), &rsp_init, &bytes_used));
    EXPECT_EQ(rsp_init % 16ULL, 0ULL);
    EXPECT_TRUE(bytes_used < 512ULL);

    // Undersized buffer must reject cleanly without OOB write.
    u8 tiny[128]{};
    EXPECT_FALSE(duetos::core::ElfBuildLinuxInitialStack(spec, tiny, sizeof(tiny), &rsp_init, &bytes_used));

    // Unaligned stack_top must reject cleanly.
    spec.stack_top = 0x7FFFF008ULL;
    EXPECT_FALSE(duetos::core::ElfBuildLinuxInitialStack(spec, page_buf, sizeof(page_buf), &rsp_init, &bytes_used));
}

void TestForkUserFrameAndLoaderConstants()
{
    EXPECT_EQ(sizeof(duetos::arch::ForkUserFrame), 0xA0ULL);
    EXPECT_EQ(__builtin_offsetof(duetos::arch::ForkUserFrame, rax), 0x00ULL);
    EXPECT_EQ(__builtin_offsetof(duetos::arch::ForkUserFrame, rbx), 0x08ULL);
    EXPECT_EQ(__builtin_offsetof(duetos::arch::ForkUserFrame, rbp), 0x30ULL);
    EXPECT_EQ(__builtin_offsetof(duetos::arch::ForkUserFrame, r12), 0x58ULL);
    EXPECT_EQ(__builtin_offsetof(duetos::arch::ForkUserFrame, r15), 0x70ULL);
    EXPECT_EQ(__builtin_offsetof(duetos::arch::ForkUserFrame, rip), 0x78ULL);
    EXPECT_EQ(__builtin_offsetof(duetos::arch::ForkUserFrame, rsp), 0x80ULL);
    EXPECT_EQ(__builtin_offsetof(duetos::arch::ForkUserFrame, rflags), 0x88ULL);
    EXPECT_EQ(__builtin_offsetof(duetos::arch::ForkUserFrame, fs_base), 0x90ULL);
    EXPECT_EQ(__builtin_offsetof(duetos::arch::ForkUserFrame, gs_base), 0x98ULL);

    EXPECT_EQ(duetos::core::kElfLinuxStackPages, 128ULL);
    EXPECT_EQ(duetos::core::kElfPieDefaultBase, 0x0000'5555'5555'4000ULL);
    EXPECT_EQ(duetos::core::kElfInterpDefaultBase, 0x0000'7F00'0000'0000ULL);
}

#if defined(DUETOS_SOURCE_DIR)
void TestLinuxUnameContractIsGlibcCompatible()
{
    const std::string path = std::string(DUETOS_SOURCE_DIR) + "/kernel/subsystems/linux/syscall_misc.cpp";
    std::ifstream in(path);
    EXPECT_TRUE(in.is_open());
    if (!in.is_open())
        return;
    const std::string content((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    EXPECT_NE(content.find("set_field(0, \"Linux\")"), std::string::npos);
    EXPECT_NE(content.find("set_field(2, \"6.6.0-duetos\")"), std::string::npos);
    EXPECT_NE(content.find("set_field(4, \"x86_64\")"), std::string::npos);
}
#endif

void TestConcurrentElfInspectionAndStackBuildUnderTsan()
{
    SyntheticElfOpts opts{};
    opts.e_type = duetos::core::kElfTypeDyn;
    opts.e_entry = 0x1040;
    opts.emit_pt_phdr = true;
    opts.pt_phdr_vaddr = 0x40;
    opts.pt_load_vaddr = 0;
    opts.interp = "/lib64/ld-linux-x86-64.so.2";
    auto pie_dyn = MakeSyntheticElf(opts);

    std::vector<std::thread> workers;
    for (int t = 0; t < 4; ++t)
    {
        workers.emplace_back(
            [&, t]()
            {
                for (int iter = 0; iter < 50; ++iter)
                {
                    char interp[256]{};
                    EXPECT_TRUE(duetos::core::ElfIsPie(pie_dyn.data(), pie_dyn.size()));
                    EXPECT_TRUE(duetos::core::ElfReadInterp(pie_dyn.data(), pie_dyn.size(), interp, sizeof(interp)));
                    EXPECT_EQ(duetos::core::ElfComputePhdrVa(pie_dyn.data(), pie_dyn.size(),
                                                             duetos::core::kElfPieDefaultBase),
                              duetos::core::kElfPieDefaultBase + 0x40ULL);

                    const char* argv[] = {"/bin/busybox", "sh"};
                    const char* envp[] = {"PATH=/bin"};
                    duetos::core::ElfLinuxStackSpec spec{};
                    spec.stack_va = 0x7FF7F000ULL;
                    spec.stack_top = 0x7FFFF000ULL;
                    spec.phdr_va = duetos::core::kElfPieDefaultBase + 0x40ULL;
                    spec.phentsize = 56;
                    spec.phnum = 3;
                    spec.interp_base = duetos::core::kElfInterpDefaultBase;
                    spec.main_entry_va = duetos::core::kElfPieDefaultBase + 0x1040ULL;
                    spec.execfn = "/bin/busybox";
                    spec.argv = argv;
                    spec.argc = 2;
                    spec.envp = envp;
                    spec.envc = 1;
                    spec.random_bytes[0] = static_cast<u8>(t);
                    spec.random_bytes[15] = static_cast<u8>(iter);

                    u8 buf[4096]{};
                    u64 rsp = 0;
                    u64 used = 0;
                    EXPECT_TRUE(duetos::core::ElfBuildLinuxInitialStack(spec, buf, sizeof(buf), &rsp, &used));
                    EXPECT_EQ(rsp % 16ULL, 0ULL);
                }
            });
    }
    for (auto& w : workers)
        w.join();
}

} // namespace

int main()
{
    TestElfTypeAndPieClassification();
    TestElfReadInterpHandlesValidAndHostileInputs();
    TestElfComputePhdrVaDirectAndFallback();
    TestSysvInitialStackLayoutAlignmentAndAuxv();
    TestSysvInitialStackTightBudgetAndRejections();
    TestForkUserFrameAndLoaderConstants();
#if defined(DUETOS_SOURCE_DIR)
    TestLinuxUnameContractIsGlibcCompatible();
#endif
    TestConcurrentElfInspectionAndStackBuildUnderTsan();
    return ::duetos_host_test::finish_main("test_linux_broad_abi");
}
