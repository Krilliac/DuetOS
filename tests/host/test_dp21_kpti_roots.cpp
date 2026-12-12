// dp21 (DP-21 KPTI): user/kernel page-table root pair construction and
// invariants (mm/kpti_roots.h), CR3 encoding, and the kpti= decision table.
// The same templates run in the kernel against the direct map; here they
// run against simulated physical memory.

#include "arch/x86_64/kpti.h"
#include "mm/kpti_roots.h"

#include <cstdio>
#include <cstring>
#include <memory>
#include <vector>

using namespace duetos;
using namespace duetos::mm::kpti;

namespace
{

int g_failures = 0;

void Expect(bool cond, const char* what)
{
    if (!cond)
    {
        std::printf("FAIL: %s\n", what);
        ++g_failures;
    }
}

// Simulated physical memory: page i lives at phys kPhysBase + i * 4096.
// A root pair is one contiguous 8 KiB block, as in the kernel's direct map.
constexpr u64 kPhysBase = 0x200000; // 8 KiB aligned
struct PhysPages
{
    std::vector<std::unique_ptr<u64[]>> blocks;
    std::vector<u64*> page_ptr; // index = (phys - kPhysBase) / 4096

    u64 AllocBlock(u64 npages)
    {
        blocks.emplace_back(new u64[512 * npages]());
        const u64 first = kPhysBase + page_ptr.size() * 4096;
        for (u64 i = 0; i < npages; ++i)
        {
            page_ptr.push_back(blocks.back().get() + 512 * i);
        }
        return first;
    }
    u64 Alloc() { return AllocBlock(1); }
    // Two adjacent pages, the first 8 KiB aligned (the KPTI root pair).
    u64 AllocPair()
    {
        if (page_ptr.size() % 2 != 0)
        {
            Alloc();
        }
        return AllocBlock(2);
    }
    u64* Virt(u64 phys) { return page_ptr[(phys - kPhysBase) / 4096]; }
};

PhysPages g_mem;

u64* ToVirt(u64 phys)
{
    return g_mem.Virt(phys);
}

u64 AllocTable()
{
    return g_mem.Alloc();
}

// Kernel root layout under test.
constexpr u64 kEntryTextVa = 0xFFFFFFFF80200000ULL;  // 3 pages
constexpr u64 kEntryDataVa = 0xFFFFFFFF80400000ULL;  // 2 pages
constexpr u64 kPerCpuAreaVa = 0xFFFFFFFF83000000ULL; // 2 pages
constexpr u64 kKernelTextVa = 0xFFFFFFFF80600000ULL; // mapped only in the kernel root
constexpr u64 kUserVa = 0x0000000040001000ULL;

bool IsEntryVa(u64 va)
{
    return (va >= kEntryTextVa && va < kEntryTextVa + 3 * 4096) ||
           (va >= kEntryDataVa && va < kEntryDataVa + 2 * 4096) ||
           (va >= kPerCpuAreaVa && va < kPerCpuAreaVa + 2 * 4096);
}

struct Fixture
{
    u64 kernel_root_phys = 0;
    u64* kernel = nullptr;
    u64 tramp_pdpt_phys = 0;
    u64 tramp_pml4e = 0;
};

// Kernel half: PML4[511] -> PDPT -> PD with 2 MiB PS pages (the boot direct
// map shape). User half: PML4[0] -> PDPT -> PD -> PT with one 4 KiB user page.
Fixture Build()
{
    Fixture f;
    f.kernel_root_phys = g_mem.AllocPair();
    f.kernel = ToVirt(f.kernel_root_phys);

    const u64 kpdpt = g_mem.Alloc();
    const u64 kpd = g_mem.Alloc();
    f.kernel[511] = kpdpt | kPtePresent | kPteWritable;
    ToVirt(kpdpt)[510] = kpd | kPtePresent | kPteWritable;
    for (u64 i = 0; i < 512; ++i)
    {
        ToVirt(kpd)[i] = (i << 21) | kPtePresent | kPteWritable | kPteHuge;
    }

    const u64 updpt = g_mem.Alloc();
    const u64 upd = g_mem.Alloc();
    const u64 upt = g_mem.Alloc();
    SetUserHalfPml4e(f.kernel, 0, updpt | kPtePresent | kPteWritable | kPteUser, false);
    ToVirt(updpt)[1] = upd | kPtePresent | kPteWritable | kPteUser;
    ToVirt(upd)[0] = upt | kPtePresent | kPteWritable | kPteUser;
    ToVirt(upt)[1] = 0x7000 | kPtePresent | kPteUser;

    f.tramp_pdpt_phys = g_mem.Alloc();
    f.tramp_pml4e = f.tramp_pdpt_phys | kPtePresent | kPteWritable;
    u64* tramp = ToVirt(f.tramp_pdpt_phys);
    for (u64 i = 0; i < 3; ++i)
    {
        Expect(TrampMapPage(tramp, kEntryTextVa + i * 4096, 0x200000 + i * 4096, 0, AllocTable, ToVirt),
               "map entry text");
    }
    for (u64 i = 0; i < 2; ++i)
    {
        Expect(TrampMapPage(tramp, kEntryDataVa + i * 4096, 0x400000 + i * 4096, kPteWritable | kPteNx, AllocTable,
                            ToVirt),
               "map entry data");
        Expect(TrampMapPage(tramp, kPerCpuAreaVa + i * 4096, 0x3000000 + i * 4096, kPteWritable | kPteNx, AllocTable,
                            ToVirt),
               "map per-CPU entry area");
    }
    BuildUserRoot(f.kernel, f.tramp_pml4e);
    return f;
}

UserRootFault Check(const Fixture& f)
{
    return ValidateUserRoot(f.kernel, f.tramp_pml4e, ToVirt, IsEntryVa).fault;
}

void TestConstructionAndWalk()
{
    Fixture f = Build();
    const auto report = ValidateUserRoot(f.kernel, f.tramp_pml4e, ToVirt, IsEntryVa);
    Expect(report.fault == UserRootFault::kNone, "fresh user root satisfies every invariant");
    Expect(report.leaves == 7, "trampoline holds exactly the 7 entry-set pages");

    const u64* user = UserRootOf(f.kernel);
    Expect(!RootMapsVa(user, kKernelTextVa, ToVirt), "user root lacks kernel text");
    Expect(RootMapsVa(f.kernel, kKernelTextVa, ToVirt), "kernel root maps kernel text (2 MiB leaf)");
    Expect(RootMapsVa(user, kEntryTextVa, ToVirt), "user root maps entry text");
    Expect(RootMapsVa(user, kUserVa, ToVirt), "user root maps user memory");
    Expect(RootMapsVa(f.kernel, kUserVa, ToVirt), "kernel root maps user memory");
    for (u64 i = 256; i < 511; ++i)
    {
        if (user[i] != 0)
        {
            Expect(false, "user root kernel half empty below 511");
            break;
        }
    }
}

void TestUserHalfSync()
{
    Fixture f = Build();
    // A later user-half PML4 install through the single writer keeps both roots equal.
    const u64 fresh = g_mem.Alloc();
    SetUserHalfPml4e(f.kernel, 5, fresh | kPtePresent | kPteWritable | kPteUser, true);
    Expect(Check(f) == UserRootFault::kNone, "SetUserHalfPml4e install mirrors into the user root");
    Expect(UserRootOf(f.kernel)[5] == f.kernel[5], "both roots agree on PML4[5]");
    SetUserHalfPml4e(f.kernel, 5, 0, true);
    Expect(Check(f) == UserRootFault::kNone, "SetUserHalfPml4e clear mirrors into the user root");
    Expect(UserRootOf(f.kernel)[5] == 0, "user root PML4[5] cleared");

    // The CPU sets Accessed in whichever root it walked: not a divergence.
    UserRootOf(f.kernel)[0] |= kPteAccessed;
    Expect(Check(f) == UserRootFault::kNone, "hardware Accessed bit in one root is tolerated");
    UserRootOf(f.kernel)[511] |= kPteAccessed;
    Expect(Check(f) == UserRootFault::kNone, "hardware Accessed bit on the trampoline PML4 entry is tolerated");

    // A writer that bypasses the helper is caught by the walk.
    f.kernel[6] = fresh | kPtePresent | kPteWritable | kPteUser;
    const auto report = ValidateUserRoot(f.kernel, f.tramp_pml4e, ToVirt, IsEntryVa);
    Expect(report.fault == UserRootFault::kUserHalfMismatch && report.index_or_va == 6,
           "unmirrored user-half write is reported at its index");
}

void TestLeaksAreCaught()
{
    {
        Fixture f = Build();
        u64* tramp = ToVirt(f.tramp_pdpt_phys);
        Expect(TrampMapPage(tramp, kKernelTextVa, 0x600000, kPteNx, AllocTable, ToVirt), "map a stray page");
        const auto report = ValidateUserRoot(f.kernel, f.tramp_pml4e, ToVirt, IsEntryVa);
        Expect(report.fault == UserRootFault::kOutsideEntrySet && report.index_or_va == kKernelTextVa,
               "kernel page outside the entry set is reported");
        TrampUnmapPage(tramp, kKernelTextVa, ToVirt);
        Expect(Check(f) == UserRootFault::kNone, "unmap removes it again");
    }
    {
        Fixture f = Build();
        UserRootOf(f.kernel)[300] = f.kernel[511];
        Expect(Check(f) == UserRootFault::kKernelHalfPresent, "kernel-half PML4 entry in the user root is caught");
    }
    {
        Fixture f = Build();
        UserRootOf(f.kernel)[511] = f.kernel[511];
        Expect(Check(f) == UserRootFault::kTrampMismatch, "full kernel PDPT at user PML4[511] is caught");
    }
    {
        Fixture f = Build();
        u64* pd = ToVirt(ToVirt(f.tramp_pdpt_phys)[510] & kPteAddrMask);
        pd[100] = 0xC800000 | kPtePresent | kPteHuge;
        Expect(Check(f) == UserRootFault::kHugeLeaf, "huge trampoline leaf is caught");
    }
    {
        Fixture f = Build();
        u64* pd = ToVirt(ToVirt(f.tramp_pdpt_phys)[510] & kPteAddrMask);
        u64* pt = ToVirt(pd[(kEntryDataVa >> 21) & 0x1FF] & kPteAddrMask);
        pt[0] |= kPteUser;
        Expect(Check(f) == UserRootFault::kUserLeaf, "user-accessible trampoline leaf is caught");
    }
}

void TestTrampMapRules()
{
    Fixture f = Build();
    u64* tramp = ToVirt(f.tramp_pdpt_phys);
    Expect(TrampMapPage(tramp, kEntryTextVa, 0x200000, 0, AllocTable, ToVirt), "remap to the same frame is idempotent");
    Expect(!TrampMapPage(tramp, kEntryTextVa, 0x900000, 0, AllocTable, ToVirt), "remap to another frame is refused");
    Expect(!TrampMapPage(tramp, 0xFFFF800000000000ULL, 0x1000, 0, AllocTable, ToVirt), "VA outside PML4[511] refused");
    Expect(!TrampMapPage(tramp, kEntryTextVa + 1, 0x1000, 0, AllocTable, ToVirt), "unaligned VA refused");
    Expect(TrampMapPage(tramp, kEntryTextVa + 3 * 4096, 0x1000, kPteUser | kPteGlobal, AllocTable, ToVirt),
           "map with U|G requested");
    const auto report = ValidateUserRoot(f.kernel, f.tramp_pml4e, ToVirt,
                                         [](u64 va) { return IsEntryVa(va) || va == kEntryTextVa + 3 * 4096; });
    Expect(report.fault == UserRootFault::kNone, "TrampMapPage strips U and G from leaves");
    Expect(!TrampMapPage(
               tramp, 0xFFFFFFFFC0000000ULL, 0x1000, 0, [] { return 0ULL; }, ToVirt),
           "table allocation failure reported");
}

void TestCr3Encoding()
{
    constexpr u64 k = 0x1234000ULL & ~0x1FFFULL;
    static_assert(UserCr3(0x200000, false, false) == 0x201000, "no PCID: user root is bit 12 only");
    static_assert(UserCr3(0x200000, false, true) == 0x201000, "no PCID: flush flag irrelevant");
    static_assert(UserCr3(0x200000, true, false) == (0x201800ULL | kCr3NoFlush), "PCID: user PCID + NOFLUSH");
    static_assert(UserCr3(0x200000, true, true) == 0x201800ULL, "PCID flush: no NOFLUSH");
    static_assert(KernelCr3FromUser(0x201000) == 0x200000, "no PCID: kernel root, PCID 0, no NOFLUSH");
    static_assert(KernelCr3FromUser(0x201800ULL | kCr3NoFlush) == (0x200000ULL | kCr3NoFlush),
                  "PCID: kernel PCID 0 with NOFLUSH");
    static_assert(KernelCr3FromUser(0x201800ULL) == (0x200000ULL | kCr3NoFlush), "PCID decode ignores old NOFLUSH");
    static_assert(Cr3IsUserRoot(0x201000) && !Cr3IsUserRoot(0x200000), "bit 12 marks the user root");
    Expect((KernelCr3FromUser(UserCr3(k, true, false)) & ~kCr3NoFlush) == k, "PCID round trip");
    Expect(KernelCr3FromUser(UserCr3(k, false, false)) == k, "non-PCID round trip");
    // The asm uses `and reg, -6145` to clear bits 11 and 12 while keeping 63.
    Expect(static_cast<u64>(-6145LL) == ~(kCr3UserRootBit | kCr3UserPcid), "entry-stub mask constant");
}

void TestDecision()
{
    using arch::KptiMode;
    static_assert(arch::KptiParseMode("on") == KptiMode::kOn, "on");
    static_assert(arch::KptiParseMode("off") == KptiMode::kOff, "off");
    static_assert(arch::KptiParseMode("auto") == KptiMode::kAuto, "auto");
    static_assert(arch::KptiParseMode("onx") == KptiMode::kAuto, "unknown -> auto");
    static_assert(arch::KptiParseMode(nullptr) == KptiMode::kAuto, "absent -> auto");
    Expect(arch::KptiShouldEnable(KptiMode::kAuto, true, false), "auto + affected -> on");
    Expect(!arch::KptiShouldEnable(KptiMode::kAuto, false, false), "auto + unaffected -> off");
    Expect(arch::KptiShouldEnable(KptiMode::kOn, false, false), "forced on");
    Expect(!arch::KptiShouldEnable(KptiMode::kOff, true, false), "forced off");
    Expect(!arch::KptiShouldEnable(KptiMode::kOn, true, true), "CET supervisor shadow stacks block KPTI");
}

} // namespace

int main()
{
    TestConstructionAndWalk();
    TestUserHalfSync();
    TestLeaksAreCaught();
    TestTrampMapRules();
    TestCr3Encoding();
    TestDecision();
    if (g_failures != 0)
    {
        std::printf("dp21_kpti_roots: %d failure(s)\n", g_failures);
        return 1;
    }
    std::printf("dp21_kpti_roots: PASS\n");
    return 0;
}
