// w3s-a2 (triage S2): the lockless user-copy prewalk (mm/user_pte_walk.h)
// against page-table reclaim. The kernel runs the same template against the
// direct map; here it runs against simulated physical memory, and the
// confirmed TLB shootdown that every table-frame free waits on is modelled
// as an IPI that is delivered at the first point where the walker has IRQs
// enabled. A walk that leaves IRQs on between two entry loads lets the
// reclaimer free a table it is about to dereference.

#include "mm/user_pte_walk.h"

#include <cstdio>
#include <functional>
#include <map>
#include <memory>

using namespace duetos;
using namespace duetos::mm::uwalk;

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

constexpr u64 kTableFlags = kPtePresent | kPteWritable | kPteUser;
constexpr u64 kUserRw = kPtePresent | kPteWritable | kPteUser;
constexpr u64 kUserRo = kPtePresent | kPteUser;

u64 Index(u64 virt, u32 shift)
{
    return (virt >> shift) & 511;
}

// Simulated physical memory plus the walker's IRQ state. Frames are never
// returned to the host allocator, so a "freed" frame stays readable and the
// test can count accesses to it instead of crashing.
struct SimPlatform
{
    std::map<u64, std::unique_ptr<u64[]>> frames;
    std::map<u64, bool> freed;
    u64 next_phys = 0x100000;
    u64 root_phys = 0;

    bool irqs_on = true;        // the walker CPU's IF
    std::function<void()> ipi;  // pending shootdown callback + free behind it
    int freed_table_derefs = 0; // Table() on a frame the reclaimer released
    int loads_with_irqs_on = 0; // entry loads outside the masked window
    std::map<const u64*, int> loads_this_walk;
    int max_loads_per_slot = 0;

    u64 Alloc()
    {
        const u64 phys = next_phys;
        next_phys += kWalkPageSize;
        frames[phys] = std::make_unique<u64[]>(512);
        for (u64 i = 0; i < 512; ++i)
        {
            frames[phys][i] = 0;
        }
        freed[phys] = false;
        return phys;
    }

    u64* Raw(u64 phys) { return frames.at(phys).get(); }

    // Deliver the pending IPI iff IF is set: an interrupt can be taken at
    // any instruction boundary while IRQs are enabled.
    void InterruptPoint()
    {
        if (irqs_on && ipi)
        {
            auto pending = ipi;
            ipi = nullptr;
            pending();
        }
    }

    // --- uwalk platform contract -----------------------------------------
    bool MaskIrqs()
    {
        InterruptPoint();
        const bool was_on = irqs_on;
        irqs_on = false;
        return was_on;
    }

    void RestoreIrqs(bool was_on)
    {
        if (was_on)
        {
            irqs_on = true;
            InterruptPoint();
        }
    }

    const u64* ActiveRoot()
    {
        InterruptPoint();
        loads_this_walk.clear(); // a page walk always starts at the root
        return Raw(root_phys);
    }

    const u64* Table(u64 phys)
    {
        InterruptPoint();
        if (freed.at(phys))
        {
            ++freed_table_derefs;
        }
        return Raw(phys);
    }

    u64 LoadEntry(const u64* slot)
    {
        InterruptPoint();
        if (irqs_on)
        {
            ++loads_with_irqs_on;
        }
        const int n = ++loads_this_walk[slot];
        if (n > max_loads_per_slot)
        {
            max_loads_per_slot = n;
        }
        return *slot;
    }
};

// Build PML4 -> PDPT -> PD -> PT for `virt`, sharing existing tables, and
// install `leaf` in the PTE. Returns the PT's physical address.
u64 MapPage(SimPlatform& p, u64 virt, u64 leaf_flags)
{
    u64 table = p.root_phys;
    const u32 shifts[3] = {39, 30, 21};
    for (u32 shift : shifts)
    {
        u64& entry = p.Raw(table)[Index(virt, shift)];
        if ((entry & kPtePresent) == 0)
        {
            entry = p.Alloc() | kTableFlags;
        }
        table = entry & kPteAddrMask;
    }
    p.Raw(table)[Index(virt, 12)] = p.Alloc() | leaf_flags;
    return table;
}

// The reclaimer's half of UnmapOwnedUserPage for the last leaf of a PT:
// clear the PTE, prune the PD entry, then (after the shootdown ack) free the
// PT frame and let the allocator reuse it with garbage that has Present and
// PS set everywhere, so a stale walk that follows it would read nonsense.
void ArmReclaim(SimPlatform& p, u64 virt)
{
    u64 table = p.root_phys;
    const u32 shifts[2] = {39, 30};
    for (u32 shift : shifts)
    {
        table = p.Raw(table)[Index(virt, shift)] & kPteAddrMask;
    }
    u64* pd = p.Raw(table);
    u64& pd_entry = pd[Index(virt, 21)];
    const u64 pt_phys = pd_entry & kPteAddrMask;
    p.Raw(pt_phys)[Index(virt, 12)] = 0;
    pd_entry = 0; // the prune is published before the shootdown starts
    p.ipi = [&p, pt_phys]()
    {
        p.freed[pt_phys] = true;
        for (u64 i = 0; i < 512; ++i)
        {
            p.Raw(pt_phys)[i] = 0xFFFFFFFFFFFFFFFFULL;
        }
    };
}

SimPlatform* Fresh()
{
    auto* p = new SimPlatform();
    p->root_phys = p->Alloc();
    return p;
}

void TestPermissions()
{
    std::unique_ptr<SimPlatform> p(Fresh());
    constexpr u64 kRw = 0x0000000040000000ULL;
    constexpr u64 kRo = kRw + kWalkPageSize;
    MapPage(*p, kRw, kUserRw);
    MapPage(*p, kRo, kUserRo);
    MapPage(*p, kRo + kWalkPageSize, kPtePresent | kPteWritable); // supervisor leaf

    Expect(UserRangeAccessible(*p, kRw, 0, true), "len 0 is vacuously accessible");
    Expect(UserRangeAccessible(*p, kRw + 8, 16, true), "rw page writable");
    Expect(UserRangeAccessible(*p, kRo, kWalkPageSize, false), "ro page readable");
    Expect(!UserRangeAccessible(*p, kRo, 1, true), "ro page refused for write");
    Expect(UserRangeAccessible(*p, kRw + kWalkPageSize - 1, 2, false), "range spans rw+ro pages for read");
    Expect(!UserRangeAccessible(*p, kRw + kWalkPageSize - 1, 2, true), "rw+ro span refused for write");
    Expect(!UserRangeAccessible(*p, kRo + kWalkPageSize, 1, false), "supervisor leaf refused");
    Expect(!UserRangeAccessible(*p, 0x0000700000000000ULL, 1, false), "missing PDPT reads unmapped");
    Expect(!UserRangeAccessible(*p, kRw + 3 * kWalkPageSize, 1, false), "missing PTE reads unmapped");
    Expect(p->irqs_on, "caller IF=1 restored");
    Expect(p->loads_with_irqs_on == 0, "every entry load ran IRQ-masked");
    Expect(p->max_loads_per_slot == 1, "each entry read exactly once per walk");
}

void TestHugeEntriesFailClosed()
{
    std::unique_ptr<SimPlatform> p(Fresh());
    // PDPT-level 1 GiB PS entry and PD-level 2 MiB PS entry, both with User.
    constexpr u64 kGiga = 0x0000008000000000ULL;
    u64& pml4e = p->Raw(p->root_phys)[Index(kGiga, 39)];
    pml4e = p->Alloc() | kTableFlags;
    p->Raw(pml4e & kPteAddrMask)[Index(kGiga, 30)] = 0x40000000ULL | kUserRw | kPteHuge;
    Expect(!UserRangeAccessible(*p, kGiga, 1, false), "1 GiB PS entry fails closed");

    constexpr u64 kTwoMeg = 0x0000010000000000ULL;
    u64& pml4e2 = p->Raw(p->root_phys)[Index(kTwoMeg, 39)];
    pml4e2 = p->Alloc() | kTableFlags;
    u64& pdpte = p->Raw(pml4e2 & kPteAddrMask)[Index(kTwoMeg, 30)];
    pdpte = p->Alloc() | kTableFlags;
    p->Raw(pdpte & kPteAddrMask)[Index(kTwoMeg, 21)] = 0x200000ULL | kUserRw | kPteHuge;
    Expect(!UserRangeAccessible(*p, kTwoMeg, 1, false), "2 MiB PS entry fails closed");
}

// The S2 race: the walker has loaded the PD entry for page B and is about to
// dereference the PT. With the walk IRQ-masked the shootdown IPI cannot be
// acked until the page is done, so the free lands between pages and page B's
// fresh walk sees the pruned PD entry. A walk with IRQs on at that point
// follows the PD entry into the freed, garbage-filled frame.
void TestReclaimWaitsForMaskedWalk()
{
    std::unique_ptr<SimPlatform> p(Fresh());
    // A is the last page of one PT, B the first page of the next PD slot's
    // PT: two adjacent pages that live in different page tables.
    constexpr u64 kB = 0x0000000040200000ULL;
    constexpr u64 kA = kB - kWalkPageSize;
    MapPage(*p, kA, kUserRw);
    MapPage(*p, kB, kUserRw);

    // Deliver the reclaim exactly when the walker is about to follow page
    // B's PD entry: snapshot that entry first, then prune + arm.
    bool armed = false;
    SimPlatform& sim = *p;
    struct Wrap
    {
        SimPlatform& s;
        bool& armed;
        u64 b;
        bool MaskIrqs() { return s.MaskIrqs(); }
        void RestoreIrqs(bool on) { s.RestoreIrqs(on); }
        const u64* ActiveRoot() { return s.ActiveRoot(); }
        const u64* Table(u64 phys) { return s.Table(phys); }
        u64 LoadEntry(const u64* slot)
        {
            const u64 v = s.LoadEntry(slot);
            // The PD entry for B was just read (non-huge, present, in a PD):
            // a concurrent munmap on another CPU now prunes it and starts
            // the shootdown.
            u64 pd_phys = s.Raw(s.root_phys)[Index(b, 39)] & kPteAddrMask;
            pd_phys = s.Raw(pd_phys)[Index(b, 30)] & kPteAddrMask;
            if (!armed && slot == &s.Raw(pd_phys)[Index(b, 21)])
            {
                armed = true;
                ArmReclaim(s, b);
            }
            return v;
        }
    } wrap{sim, armed, kB};

    const bool ok = UserRangeAccessible(wrap, kA, (kB - kA) + 8, false);
    Expect(armed, "race window reached");
    Expect(p->freed_table_derefs == 0, "walker never dereferenced a freed table frame");
    Expect(!p->ipi, "shootdown acked once the walker unmasked");
    // B's walk held the IPI off and read the leaf through the still-live PT,
    // whose PTE the prune had already cleared: B reads as unmapped.
    Expect(!ok, "page B reads as unmapped after the prune");
    Expect(p->irqs_on, "caller IF=1 restored after reclaim");
}

// A caller already running IF=0 (SYSCALL entry) must stay IF=0: the walk
// must never enable interrupts on its own.
void TestIfZeroCallerStaysMasked()
{
    std::unique_ptr<SimPlatform> p(Fresh());
    constexpr u64 kA = 0x0000000040000000ULL;
    MapPage(*p, kA, kUserRw);
    MapPage(*p, kA + kWalkPageSize, kUserRw);
    p->irqs_on = false;
    bool delivered = false;
    p->ipi = [&delivered]() { delivered = true; };
    Expect(UserRangeAccessible(*p, kA, 2 * kWalkPageSize, true), "IF=0 caller: two rw pages");
    Expect(!p->irqs_on, "IF=0 caller left with IF=0");
    Expect(!delivered, "no interrupt window opened for an IF=0 caller");
}

// The last user page must terminate without stepping past it.
void TestLastPageTerminates()
{
    std::unique_ptr<SimPlatform> p(Fresh());
    constexpr u64 kTop = 0x00007FFFFFFFE000ULL;
    MapPage(*p, kTop, kUserRw);
    Expect(UserRangeAccessible(*p, kTop, kWalkPageSize, true), "top user page");
}

} // namespace

int main()
{
    TestPermissions();
    TestHugeEntriesFailClosed();
    TestReclaimWaitsForMaskedWalk();
    TestIfZeroCallerStaysMasked();
    TestLastPageTerminates();
    if (g_failures != 0)
    {
        std::printf("w3sa2_user_pte_walk: %d failure(s)\n", g_failures);
        return 1;
    }
    std::printf("w3sa2_user_pte_walk: OK\n");
    return 0;
}
