// dp21 (DP-21 KPTI): user-PCID flush marking at the CR3-reload TLB flush
// sites. A CR3 write without NOFLUSH drops only the CURRENT PCID's
// translations; under KPTI + PCID the kernel runs in PCID 0 while ring 3
// runs in PCID 0x800, so every kernel-side flush of user translations must
// also mark the per-CPU flush-pending slot (arch::KptiNoteUserTlbFlush) or
// the next NOFLUSH return to ring 3 keeps stale user entries.
//
// The flush sites are compiled from the kernel sources verbatim
// (host_kernel_function): mm/address_space.cpp ReloadCr3 (ConfirmedUserTlb-
// FlushAll, used after fork's COW write-protect and the dirty-bit clear)
// and arch/x86_64/smp.cpp FlushLocalCr3Callback. The CPU, its PCID-tagged
// TLB and the kpti_return_to_user CR3 choice are modelled here.

#include <cstdint>
#include <cstdio>
#include <fstream>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace duetos
{
using u8 = std::uint8_t;
using u16 = std::uint16_t;
using u32 = std::uint32_t;
using u64 = std::uint64_t;

namespace arch
{

constexpr u64 kCr3NoFlush = 1ULL << 63;
constexpr u64 kCr3UserRoot = 1ULL << 12;
constexpr u64 kCr3UserPcid = 0x800;
constexpr u64 kCr3PcidMask = 0xFFF;

// One CPU: CR3, a TLB of (pcid, va) -> writable translations, and the
// entry area's flush-pending slot.
struct FakeCpu
{
    u64 cr3 = 0;
    std::set<std::pair<u64, u64>> writable_tlb;
    bool flush_pending = false;
};

FakeCpu* g_cpu = nullptr;
u8 g_kpti_pcid = 1;

u64 ReadCr3()
{
    return g_cpu->cr3 & ~kCr3NoFlush;
}

// CR4.PCIDE = 1 semantics: a write without bit 63 invalidates the
// non-global translations of the PCID being loaded, and only that PCID.
void WriteCr3(u64 value)
{
    const u64 pcid = value & kCr3PcidMask;
    if ((value & kCr3NoFlush) == 0)
    {
        for (auto it = g_cpu->writable_tlb.begin(); it != g_cpu->writable_tlb.end();)
        {
            it = (it->first == pcid) ? g_cpu->writable_tlb.erase(it) : std::next(it);
        }
    }
    g_cpu->cr3 = value & ~kCr3NoFlush;
}

// Mirror of kpti.h KptiNoteUserTlbFlush (the gs:-56 store).
void KptiNoteUserTlbFlush()
{
    if (g_kpti_pcid != 0)
    {
        g_cpu->flush_pending = true;
    }
}

// Real kernel flush site #2 (arch/x86_64/smp.cpp).
#include "dp21_flush_local_cr3_callback.inc"

} // namespace arch

namespace mm
{
// Real kernel flush site #1 (mm/address_space.cpp).
#include "dp21_reload_cr3.inc"
} // namespace mm
} // namespace duetos

namespace
{

using namespace duetos;
using namespace duetos::arch;

int g_failures = 0;

void Expect(bool cond, const char* what)
{
    if (!cond)
    {
        std::printf("FAIL: %s\n", what);
        ++g_failures;
    }
}

constexpr u64 kKernelRoot = 0x00000000001F4000ULL; // 8 KiB aligned
constexpr u64 kSharedPage = 0x0000000000400000ULL; // user VA the parent wrote

// kpti_entry.S kpti_idt_entry / SYSCALL entry: kernel root, kernel PCID 0,
// NOFLUSH (the kernel PCID keeps its translations across the entry).
void EnterKernel(FakeCpu& cpu)
{
    g_cpu = &cpu;
    WriteCr3((ReadCr3() & ~(kCr3UserRoot | kCr3UserPcid)) | kCr3NoFlush);
}

// kpti_entry.S kpti_return_to_user: user root + user PCID, NOFLUSH unless
// the flush-pending slot is set (then the slot is cleared).
void ReturnToUser(FakeCpu& cpu)
{
    g_cpu = &cpu;
    u64 cr3 = ReadCr3() | kCr3UserRoot | kCr3UserPcid;
    if (!cpu.flush_pending)
    {
        cr3 |= kCr3NoFlush;
    }
    cpu.flush_pending = false;
    WriteCr3(cr3);
}

// The parent runs in ring 3 and writes kSharedPage: the CPU caches a
// writable user-PCID translation.
FakeCpu ParentAfterUserWrite()
{
    FakeCpu cpu;
    cpu.cr3 = kKernelRoot | kCr3UserRoot | kCr3UserPcid;
    cpu.writable_tlb.insert({kCr3UserPcid, kSharedPage});
    return cpu;
}

bool UserStillHasWritableEntry(const FakeCpu& cpu)
{
    return cpu.writable_tlb.count({kCr3UserPcid, kSharedPage}) != 0;
}

// fork: the parent enters the kernel, the COW write-protect clears the PTE's
// W bit, ConfirmedUserTlbFlushAll reloads CR3 via ReloadCr3 on this CPU,
// and the parent returns to ring 3. Its next write must fault (COW), so no
// writable user-PCID translation may survive.
void TestForkCowWriteProtectLocal()
{
    FakeCpu cpu = ParentAfterUserWrite();
    EnterKernel(cpu);
    Expect(UserStillHasWritableEntry(cpu), "model: NOFLUSH entry keeps the user PCID's translations");
    mm::ReloadCr3(nullptr);
    ReturnToUser(cpu);
    Expect(!UserStillHasWritableEntry(cpu),
           "fork COW write-protect: ReloadCr3 + NOFLUSH return leaves a writable user-PCID entry (COW broken)");
    Expect(!cpu.flush_pending, "flush-pending slot consumed by the return");
}

// The same flush on a peer CPU that runs the AS: IPI callback ReloadCr3.
void TestForkCowWriteProtectPeerIpi()
{
    FakeCpu peer = ParentAfterUserWrite();
    EnterKernel(peer); // the IPI interrupts ring 3
    mm::ReloadCr3(nullptr);
    ReturnToUser(peer);
    Expect(!UserStillHasWritableEntry(peer), "peer IPI ReloadCr3 leaves a writable user-PCID entry");
}

// smp.cpp FlushLocalCr3Callback (whole-TLB shootdown IPI).
void TestSmpFlushLocalCr3Callback()
{
    FakeCpu cpu = ParentAfterUserWrite();
    EnterKernel(cpu);
    arch::FlushLocalCr3Callback(nullptr);
    ReturnToUser(cpu);
    Expect(!UserStillHasWritableEntry(cpu), "FlushLocalCr3Callback leaves a writable user-PCID entry");
}

// Without a flush the NOFLUSH return must keep the user PCID warm (the
// point of PCID): the mark is set only by real flush sites.
void TestNoFlushKeepsUserPcid()
{
    FakeCpu cpu = ParentAfterUserWrite();
    EnterKernel(cpu);
    ReturnToUser(cpu);
    Expect(UserStillHasWritableEntry(cpu), "a syscall round trip without a flush keeps the user PCID");
}

// PCID off: KptiNoteUserTlbFlush is a no-op (every CR3 write flushes).
void TestNoPcidNoMark()
{
    g_kpti_pcid = 0;
    FakeCpu cpu = ParentAfterUserWrite();
    g_cpu = &cpu;
    mm::ReloadCr3(nullptr);
    Expect(!cpu.flush_pending, "PCID off: no flush-pending mark");
    g_kpti_pcid = 1;
}

// Every flush site that cannot be compiled standalone (the CR3 reloads
// inside LockDownBootLowIdentityMap, the AP CR3 reload, the AP-trampoline
// map/unmap, the shootdown handler's invlpg loop, AddressSpaceActivate) is
// checked in the kernel source text: each TLB-invalidating instruction must
// be followed, within a few lines, by KptiNoteUserTlbFlush. The expected
// site counts make a vacuous scan (renamed file, changed spelling) fail.
struct ScanResult
{
    int sites = 0;
    int unmarked = 0;
};

ScanResult ScanFlushSites(const char* path)
{
    ScanResult r;
    std::ifstream in(path);
    if (!in)
    {
        std::printf("cannot open %s\n", path);
        r.unmarked = 1;
        return r;
    }
    std::vector<std::string> lines;
    for (std::string line; std::getline(in, line);)
    {
        lines.push_back(line);
    }
    constexpr std::size_t kWindow = 5;
    for (std::size_t i = 0; i < lines.size(); ++i)
    {
        const std::string& l = lines[i];
        const bool cr3_write =
            l.find("WriteCr3(") != std::string::npos || l.find("\"mov %0, %%cr3\"") != std::string::npos;
        const bool invlpg = l.find("\"invlpg (%0)\"") != std::string::npos;
        if ((!cr3_write && !invlpg) || l.find("inline void WriteCr3") != std::string::npos)
        {
            continue;
        }
        ++r.sites;
        bool marked = false;
        for (std::size_t j = i + 1; j < lines.size() && j <= i + kWindow; ++j)
        {
            marked = marked || lines[j].find("KptiNoteUserTlbFlush()") != std::string::npos;
        }
        if (!marked)
        {
            std::printf("unmarked user-TLB flush site %s:%zu: %s\n", path, i + 1, l.c_str());
            ++r.unmarked;
        }
    }
    return r;
}

void TestEverySourceFlushSiteIsMarked()
{
    const ScanResult smp = ScanFlushSites(DP21_KERNEL_DIR "/arch/x86_64/smp.cpp");
    Expect(smp.unmarked == 0, "smp.cpp: every CR3 reload / invlpg marks the user-PCID flush");
    // Shootdown invlpg loop, FlushLocalCr3Callback, LockDownBootLowIdentityMap,
    // the AP CR3 reload, the AP-trampoline map/unmap.
    Expect(smp.sites == 5, "smp.cpp: expected 5 TLB flush sites (update the count with the code)");

    const ScanResult as = ScanFlushSites(DP21_KERNEL_DIR "/mm/address_space.cpp");
    Expect(as.unmarked == 0, "address_space.cpp: every CR3 reload / invlpg marks the user-PCID flush");
    // Invlpg helper, ReloadCr3, AddressSpaceActivate.
    Expect(as.sites == 3, "address_space.cpp: expected 3 TLB flush sites (update the count with the code)");
}

} // namespace

int main()
{
    TestForkCowWriteProtectLocal();
    TestForkCowWriteProtectPeerIpi();
    TestSmpFlushLocalCr3Callback();
    TestNoFlushKeepsUserPcid();
    TestNoPcidNoMark();
    TestEverySourceFlushSiteIsMarked();
    if (g_failures != 0)
    {
        std::printf("dp21_kpti_tlb: %d failure(s)\n", g_failures);
        return 1;
    }
    std::printf("dp21_kpti_tlb: PASS\n");
    return 0;
}
